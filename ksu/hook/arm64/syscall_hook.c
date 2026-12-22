/* kprobe based syscall interception for the RMX3361 5.4 vendor kernel.
 *
 * The original SukiSU design patches sys_call_table[] with fixmap + stop_machine
 * and redirects through the sys_enter tracepoint. Neither works here:
 *   - init_mm / __set_fixmap / __flush_dcache_area / sys_call_table are not
 *     exported, so kernel text and rodata cannot be written at all;
 *   - __tracepoint_sys_enter is not exported either.
 * kprobes are exported and resolve symbols internally, so we probe the syscall
 * wrappers directly and let the real syscall continue afterwards.
 *
 * ksu_syscall_table[] therefore points at a table of no-op stubs: the existing
 * handlers all end with "return ksu_syscall_table[orig_nr](regs);" and in
 * kprobe mode that simply means "let the outer syscall run".
 */
#ifdef __aarch64__

#include "../syscall_hook.h"

#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "arch.h"
#include "hook/setuid_hook.h"
#include "policy/allowlist.h"
#include "klog.h" // IWYU pragma: keep

static ksu_syscall_hook_fn ksu_hooks[__NR_syscalls];

/* no-op "original" syscall */
static long ksu_nop_syscall(const struct pt_regs *regs)
{
    (void)regs;
    return 0;
}

static syscall_fn_t ksu_nop_table[__NR_syscalls];
syscall_fn_t *ksu_syscall_table = ksu_nop_table;
int ksu_dispatcher_nr = -1;

bool ksu_kprobe_mode = true;

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= (int)ARRAY_SIZE(ksu_hooks))
        return -EINVAL;
    if (READ_ONCE(ksu_hooks[nr]))
        return -EEXIST;
    WRITE_ONCE(ksu_hooks[nr], fn);
    pr_info("kprobe hook: registered nr=%d\n", nr);
    return 0;
}

void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= (int)ARRAY_SIZE(ksu_hooks))
        return;
    WRITE_ONCE(ksu_hooks[nr], NULL);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= (int)ARRAY_SIZE(ksu_hooks))
        return false;
    return READ_ONCE(ksu_hooks[nr]) != NULL;
}

/* ------------------------------------------------------------------ probes */

struct ksu_kprobe_slot {
    struct kprobe kp;
    int nr;
};

static int ksu_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct ksu_kprobe_slot *s = container_of(p, struct ksu_kprobe_slot, kp);
    ksu_syscall_hook_fn fn = READ_ONCE(ksu_hooks[s->nr]);
    struct pt_regs *real;

    if (!fn)
        return 0;

    /*
     * A kprobe on __arm64_sys_xxx() sees the *wrapper's* arguments: x0 holds
     * the struct pt_regs * of the user context, not the syscall's own first
     * argument. Passing the kprobe regs straight to the handler made
     * strncpy_from_user() read a kernel pointer and fail with -EFAULT.
     */
    real = PT_REAL_REGS(regs);
    if ((unsigned long)real < 0xffff000000000000UL)
        return 0;
    if ((s32)real->syscallno != s->nr)
        return 0;

    /*
     * stat/access are among the hottest syscalls in the system. Only walk the
     * user path for uids we actually care about (root, manager, granted apps),
     * otherwise every stat() in every process pays for a strncpy_from_user.
     */
    if (s->nr == __NR_newfstatat || s->nr == __NR_faccessat || s->nr == __NR_statx) {
        if (!ksu_is_uid_granted_root(current_uid().val))
            return 0;
    }

    fn(s->nr, real);

    /* never skip the real syscall: the handler only rewrites arguments */
    return 0;
}

static int ksu_kp_pre(struct kprobe *p, struct pt_regs *regs);

#define KSU_KP(NAME, NR)                                                                                               \
    { .kp = { .symbol_name = NAME, .pre_handler = ksu_kp_pre }, .nr = NR }

static struct ksu_kprobe_slot ksu_kps[] = {
    KSU_KP("__arm64_sys_execve", __NR_execve),
    KSU_KP("__arm64_sys_execveat", __NR_execveat),
    KSU_KP("__arm64_sys_newfstatat", __NR_newfstatat),
    KSU_KP("__arm64_sys_faccessat", __NR_faccessat),
    KSU_KP("__arm64_sys_statx", __NR_statx),
};

static bool ksu_kp_registered[ARRAY_SIZE(ksu_kps)];

/* setresuid needs the result of the syscall, so it is a kretprobe. */
struct ksu_setresuid_data {
    uid_t old_uid;
};

static int ksu_setresuid_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ksu_setresuid_data *d = (void *)ri->data;

    (void)regs;
    d->old_uid = current_uid().val;
    return 0;
}

static int ksu_setresuid_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ksu_setresuid_data *d = (void *)ri->data;
    long ret = (long)regs->regs[0];

    if (ret < 0)
        return 0;

    if (ksu_has_syscall_hook(__NR_setresuid))
        ksu_handle_setresuid(d->old_uid, current_uid().val);

    return 0;
}

static struct kretprobe ksu_setresuid_rp = {
    .kp.symbol_name = "__arm64_sys_setresuid",
    .entry_handler = ksu_setresuid_entry,
    .handler = ksu_setresuid_ret,
    .data_size = sizeof(struct ksu_setresuid_data),
    .maxactive = 0,
};

/* The direct sys_call_table patching API cannot work here (no text write). */
void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    (void)nr;
    (void)fn;
    if (old)
        *old = NULL;
    pr_info("kprobe hook: syscall_table_hook(%d) unsupported, ignored\n", nr);
}

void ksu_syscall_table_unhook(int nr)
{
    (void)nr;
}

void __init ksu_syscall_hook_init(void)
{
    unsigned long i;
    int ret;

    for (i = 0; i < ARRAY_SIZE(ksu_nop_table); i++)
        ksu_nop_table[i] = ksu_nop_syscall;

    for (i = 0; i < ARRAY_SIZE(ksu_kps); i++) {
        ret = register_kprobe(&ksu_kps[i].kp);
        pr_info("kprobe hook: %s -> %d (addr %px)\n", ksu_kps[i].kp.symbol_name, ret,
                (void *)ksu_kps[i].kp.addr);
        if (ret)
            memset(&ksu_kps[i].kp, 0, sizeof(ksu_kps[i].kp));
        else
            ksu_kp_registered[i] = true;
    }

    ret = register_kretprobe(&ksu_setresuid_rp);
    pr_info("kretprobe hook: setresuid -> %d\n", ret);
    if (ret)
        memset(&ksu_setresuid_rp, 0, sizeof(ksu_setresuid_rp));
}

void __exit ksu_syscall_hook_exit(void)
{
    unsigned long i;

    for (i = 0; i < ARRAY_SIZE(ksu_kps); i++) {
        if (!ksu_kp_registered[i])
            continue;
        unregister_kprobe(&ksu_kps[i].kp);
        ksu_kp_registered[i] = false;
    }

    if (ksu_setresuid_rp.kp.addr)
        unregister_kretprobe(&ksu_setresuid_rp);
}

#endif
