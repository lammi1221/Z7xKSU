/* arm64 5.4 direct sys_call_table hooks.
 *
 * The Z7x vendor kernel cannot be hooked through kprobes for sucompat (the
 * kprobe pre_handler path hard-resets the box).  Instead we go back to the
 * classic approach used by the Z5/Z7 5.4 ports: snapshot the live table, and
 * overwrite each entry with a per-number wrapper that takes the syscall
 * handler prototype directly.
 *
 * The original table is kept in ksu_syscall_table so handlers can call the
 * unhooked handler.  Real __arm64_sys_execve / __arm64_sys_execveat entry
 * points are resolved through kallsyms at init; sucompat calls those directly
 * (via a raw asm blr) because the table entries are CFI jump slots.
 */
#ifdef __aarch64__

#include "../syscall_hook.h"
#include "../patch_memory.h"

#include <linux/compiler.h>
#include <linux/compiler_types.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

#include "arch.h"
#include "infra/kcall.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

static ksu_syscall_hook_fn ksu_hooks[__NR_syscalls];

/* no-op "original" syscall, used until sys_call_table is resolved */
static long ksu_nop_syscall(const struct pt_regs *regs)
{
    (void)regs;
    return 0;
}

static syscall_fn_t ksu_nop_table[__NR_syscalls];

/* Snapshot of the unmodified table.  Handlers call these, not the live table,
 * otherwise a hook on __NR_execve would call itself. */
static syscall_fn_t ksu_orig_table[__NR_syscalls];

syscall_fn_t *ksu_syscall_table = ksu_nop_table;
int ksu_dispatcher_nr = -1;

/* Live sys_call_table[] pointer, obtained through kallsyms at init. */
static syscall_fn_t *ksu_live_table;

/* Real (non-CFI-jump-slot) entry points resolved through kallsyms. */
static unsigned long ksu_direct_syscalls[__NR_syscalls];

/* Hooked entries, so module unload can restore them. */
struct ksu_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(ksu_hooked_lock);
static struct ksu_hook_entry ksu_hooked[16];
static int ksu_hooked_count;

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= (int)ARRAY_SIZE(ksu_hooks))
        return -EINVAL;
    if (READ_ONCE(ksu_hooks[nr]))
        return -EEXIST;
    WRITE_ONCE(ksu_hooks[nr], fn);
    pr_info("syscall hook: registered nr=%d\n", nr);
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

/* ------------------------------------------------------------------ table */

static int ksu_patch_table_entry(int nr, syscall_fn_t fn)
{
    syscall_fn_t value = fn;

    if (!ksu_live_table || nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    return ksu_patch_text(&ksu_live_table[nr], &value, sizeof(value),
                          KSU_PATCH_TEXT_FLUSH_DCACHE);
}

void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    syscall_fn_t orig;
    int i;
    bool found = false;

    if (!ksu_live_table || nr < 0 || nr >= __NR_syscalls) {
        pr_warn("syscall table hook: invalid nr=%d\n", nr);
        if (old)
            *old = NULL;
        return;
    }

    mutex_lock(&ksu_hooked_lock);

    orig = READ_ONCE(ksu_live_table[nr]);
    if (old)
        *old = orig;

    for (i = 0; i < ksu_hooked_count; i++) {
        if (ksu_hooked[i].nr == nr) {
            found = true;
            break;
        }
    }
    if (!found) {
        if (ksu_hooked_count < ARRAY_SIZE(ksu_hooked)) {
            ksu_hooked[ksu_hooked_count].nr = nr;
            ksu_hooked[ksu_hooked_count].orig = orig;
            ksu_hooked_count++;
        } else {
            pr_warn("syscall table hook: tracking table full, nr=%d not restorable\n", nr);
        }
    }

    if (ksu_patch_table_entry(nr, fn))
        pr_err("syscall table hook: patch nr=%d failed\n", nr);

    mutex_unlock(&ksu_hooked_lock);
}

void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (!ksu_live_table || nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&ksu_hooked_lock);

    for (i = 0; i < ksu_hooked_count; i++) {
        if (ksu_hooked[i].nr == nr) {
            ksu_patch_table_entry(nr, ksu_hooked[i].orig);
            ksu_hooked[i] = ksu_hooked[--ksu_hooked_count];
            mutex_unlock(&ksu_hooked_lock);
            return;
        }
    }

    mutex_unlock(&ksu_hooked_lock);
}

/* Call the real handler for @nr, bypassing the live table. */
long ksu_call_orig_syscall(int nr, const struct pt_regs *regs)
{
    unsigned long fn;

    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    fn = READ_ONCE(ksu_direct_syscalls[nr]);
    if (!fn && ksu_syscall_table)
        fn = (unsigned long)READ_ONCE(ksu_syscall_table[nr]);
    if (!fn)
        return -ENOSYS;

    /* Raw blr: the resolved entry is not a CFI jump slot. */
    return (long)ksu_kcall((void *)fn, (unsigned long)regs, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ wrappers */

#define KSU_TABLE_HOOK(NR, NAME)                                                                      \
    static long __nocfi ksu_table_hook_##NAME(const struct pt_regs *regs)                             \
    {                                                                                                 \
        ksu_syscall_hook_fn fn = READ_ONCE(ksu_hooks[NR]);                                            \
        if (likely(fn))                                                                               \
            return fn(NR, regs);                                                                      \
        return ksu_call_orig_syscall(NR, regs);                                                       \
    }

KSU_TABLE_HOOK(__NR_execve, execve)
KSU_TABLE_HOOK(__NR_execveat, execveat)
KSU_TABLE_HOOK(__NR_newfstatat, newfstatat)
KSU_TABLE_HOOK(__NR_faccessat, faccessat)
KSU_TABLE_HOOK(__NR_statx, statx)
KSU_TABLE_HOOK(__NR_setresuid, setresuid)

void __init ksu_syscall_hook_init(void)
{
    static const int nrs[] = {
        __NR_execve, __NR_execveat, __NR_newfstatat,
        __NR_faccessat, __NR_statx, __NR_setresuid,
    };
    static const syscall_fn_t wrappers[] = {
        ksu_table_hook_execve, ksu_table_hook_execveat, ksu_table_hook_newfstatat,
        ksu_table_hook_faccessat, ksu_table_hook_statx, ksu_table_hook_setresuid,
    };
    unsigned long table_addr;
    unsigned long i;

    for (i = 0; i < ARRAY_SIZE(ksu_nop_table); i++)
        ksu_nop_table[i] = ksu_nop_syscall;

    ksu_patch_memory_init();

    table_addr = ksu_lookup_kln("sys_call_table");
    pr_info("syscall hook: sys_call_table=%px\n", (void *)table_addr);
    if (!table_addr) {
        pr_err("syscall hook: cannot resolve sys_call_table, hooks disabled\n");
        return;
    }

    ksu_live_table = (syscall_fn_t *)table_addr;
    memcpy(ksu_orig_table, ksu_live_table, sizeof(ksu_orig_table));
    ksu_syscall_table = ksu_orig_table;

    ksu_direct_syscalls[__NR_execve] = ksu_lookup_kln("__arm64_sys_execve");
    ksu_direct_syscalls[__NR_execveat] = ksu_lookup_kln("__arm64_sys_execveat");
    pr_info("syscall hook: real execve=%px execveat=%px\n",
            (void *)ksu_direct_syscalls[__NR_execve],
            (void *)ksu_direct_syscalls[__NR_execveat]);

    for (i = 0; i < ARRAY_SIZE(nrs); i++)
        ksu_syscall_table_hook(nrs[i], wrappers[i], NULL);

    pr_info("syscall hook: direct sys_call_table hooks installed\n");
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    if (!ksu_live_table)
        goto clear;

    mutex_lock(&ksu_hooked_lock);
    for (i = 0; i < ksu_hooked_count; i++)
        ksu_patch_table_entry(ksu_hooked[i].nr, ksu_hooked[i].orig);
    ksu_hooked_count = 0;
    mutex_unlock(&ksu_hooked_lock);

clear:
    memset(ksu_hooks, 0, sizeof(ksu_hooks));
    ksu_dispatcher_nr = -1;
    pr_info("syscall hook: direct syscall-table hooks restored\n");
}

#endif
