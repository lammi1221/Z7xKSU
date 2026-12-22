/* 5.4 direct syscall-table hooking.
 *
 * The tracepoint + ni-slot dispatcher design used by newer KernelSU targets
 * 5.10+; on this 5.4 vendor kernel the safest approach is the classic one:
 * patch the table entry of each hooked syscall with a wrapper and keep the
 * original handler to call through. The wrappers take the syscall handler
 * prototype directly, so no orig-number trampoline (x8) or tracepoint
 * redirection is needed. */
#include <linux/ptrace.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <asm/syscall.h>
#include <asm/pgtable.h>
#include "hook/patch_memory.h"

#include "klog.h" // IWYU pragma: keep
#include "hook/syscall_hook.h"
#include "arch.h"
#include "hook/syscall_event_bridge.h"
#include "hook/ksu54_hooks.h"
#include "manager/manager_identity.h"

extern syscall_fn_t *ksu_syscall_table;
extern void ksu54_disable_seccomp_for_current(void);
extern bool ksu_su_compat_enabled;

/* Snapshot of the original table: internal code ("call the original handler")
 * must not go through the patched table, or it would recurse into our wrappers. */
syscall_fn_t *ksu54_orig_table;

static long ksu_nocfi ksu54_hook_execve_common(const struct pt_regs *regs, bool at)
{
    return at ? ksu_hook_execveat(__NR_execveat, regs) : ksu_hook_execve(__NR_execve, regs);
}

/* The KSU manager bootstraps its userspace ("magica") by exec'ing the
 * libksud.so shipped inside its own APK.  That child inherits the app's
 * seccomp filter, and this OPPO ROM's app seccomp policy blocks the reboot(2)
 * magic syscall KSU needs to obtain the driver fd (SIGSYS).  Detect that exec
 * and give the child root with seccomp disabled, exactly like the su path. */
static bool ksu54_is_manager_ksud(const char __user *fn)
{
    char path[256];
    long ret;

    if (!fn)
        return false;
    ret = strncpy_from_user(path, fn, sizeof(path));
    if (ret <= 0)
        return false;
    path[sizeof(path) - 1] = '\0';
    return strstr(path, "libksud.so") != NULL;
}

/* Only the Manager's own ksud bootstrap needs the app seccomp filter gone;
 * otherwise any app could clear its filter with a bogus execve path. */
static void ksu54_maybe_drop_seccomp_for_manager(const struct pt_regs *regs, bool execveat)
{
    const char __user *fn = (const char __user *)(execveat ? PT_REGS_PARM2(regs) : PT_REGS_PARM1(regs));

    if (unlikely((is_manager() || current_uid().val == 0) && ksu54_is_manager_ksud(fn))) {
        pr_info("ksu54: manager ksud bootstrap%s, seccomp off (uid=%d)\n",
                execveat ? " (execveat)" : "", current_uid().val);
        ksu54_disable_seccomp_for_current();
    }
}

static long ksu_nocfi ksu54_hook_execve(const struct pt_regs *regs)
{
    ksu54_maybe_drop_seccomp_for_manager(regs, false);
    return ksu54_hook_execve_common(regs, false);
}

static long ksu_nocfi ksu54_hook_execveat(const struct pt_regs *regs)
{
    ksu54_maybe_drop_seccomp_for_manager(regs, true);
    return ksu54_hook_execve_common(regs, true);
}

static long ksu_nocfi ksu54_hook_newfstatat(const struct pt_regs *regs)
{
    return ksu_hook_newfstatat(__NR_newfstatat, regs);
}

static long ksu_nocfi ksu54_hook_faccessat(const struct pt_regs *regs)
{
    return ksu_hook_faccessat(__NR_faccessat, regs);
}

static long ksu_nocfi ksu54_hook_setresuid(const struct pt_regs *regs)
{
    return ksu_hook_setresuid(__NR_setresuid, regs);
}

#ifdef KSU_54
#define KSU54_GATE_COUNT 5

typedef struct ksu54_gate_ctx {
    atomic_t inflight; /* offset 0 */
    u32 pad;           /* offset 4 */
    void *fn;          /* offset 8, module wrapper */
    void *orig;        /* offset 16, original kernel handler */
} ksu54_gate_ctx_t;

extern const char ksu54_gate_template_start[];
extern const char ksu54_gate_template_end[];
extern const char ksu54_gate_template_lit[];
extern unsigned long ksu54_call9(void *fn, const unsigned long *args);
extern u64 kimage_vaddr;

static ksu54_gate_ctx_t *ksu54_gate_ctx;
static void *ksu54_gate_page;
static struct {
    unsigned long stub;
    u32 orig_insn;
    unsigned long gate;
} ksu54_gate_slot[KSU54_GATE_COUNT];
static bool ksu54_gates_installed;

static int ksu54_decode_b(unsigned long from, u32 insn, unsigned long *target)
{
    s32 imm;

    if ((insn & 0xfc000000U) != 0x14000000U)
        return -EINVAL;

    imm = (s32)(insn & 0x03ffffffU);
    if (imm & 0x02000000)
        imm |= (s32)0xfc000000U;

    *target = (unsigned long)((s64)from + ((s64)imm << 2));
    return 0;
}

static u32 ksu54_encode_b(unsigned long from, unsigned long to)
{
    s64 off = (s64)to - (s64)from;

    if (off < -0x08000000LL || off > 0x07fffffcLL || (off & 3))
        return 0;

    return 0x14000000U | ((u32)(off >> 2) & 0x03ffffffU);
}

/* Allocate one executable page for the gates above the kernel image but
 * within +/-128MB of the CFI jump slots (dead branch range). */
static void *ksu54_alloc_gate_page(unsigned long stub)
{
    unsigned long img_end = ksu54_lookup_sym("_end");
    unsigned long lo = stub + 0x03000000UL;
    unsigned long hi = stub + 0x07800000UL;
    unsigned long fn;
    unsigned long args[9];

    if (!img_end)
        img_end = (unsigned long)READ_ONCE(kimage_vaddr) + 0x05000000UL;
    if (img_end + 0x01000000UL > lo)
        lo = img_end + 0x01000000UL;

    lo = PAGE_ALIGN(lo);
    hi &= PAGE_MASK;
    if (hi <= lo || hi - lo < PAGE_SIZE)
        return NULL;

    fn = ksu54_lookup_sym("__vmalloc_node_range");
    if (!fn)
        return NULL;

    args[0] = PAGE_SIZE;
    args[1] = PAGE_SIZE;
    args[2] = lo;
    args[3] = hi;
    args[4] = (unsigned long)GFP_KERNEL;
    args[5] = (unsigned long)pgprot_val(PAGE_KERNEL);
    args[6] = 0;                 /* vm_flags */
    args[7] = (unsigned long)-1; /* NUMA_NO_NODE */
    args[8] = 0;                 /* caller */

    return (void *)ksu54_call9((void *)fn, args);
}
#endif /* KSU_54 */

void ksu54_install_table_hooks(void)
{
#ifdef KSU_54
    static const int nrs[KSU54_GATE_COUNT] = {
        __NR_execve, __NR_execveat, __NR_newfstatat, __NR_faccessat, __NR_setresuid,
    };
    static const syscall_fn_t wrappers[KSU54_GATE_COUNT] = {
        ksu54_hook_execve, ksu54_hook_execveat, ksu54_hook_newfstatat,
        ksu54_hook_faccessat, ksu54_hook_setresuid,
    };
    unsigned long stubs[KSU54_GATE_COUNT], targets[KSU54_GATE_COUNT];
    u32 insns[KSU54_GATE_COUNT];
    size_t tlen, lit_off, stride;
    unsigned long fn;
    int i, ret, patched = 0;

    BUILD_BUG_ON(offsetof(ksu54_gate_ctx_t, fn) != 8);
    BUILD_BUG_ON(offsetof(ksu54_gate_ctx_t, orig) != 16);

    if (!ksu_syscall_table) {
        pr_err("ksu54: sys_call_table missing, hooks not installed\n");
        return;
    }
    if (ksu54_gates_installed) {
        pr_info("ksu54: gates already installed\n");
        return;
    }

    if (!ksu54_orig_table) {
        ksu54_orig_table = kmemdup(ksu_syscall_table, sizeof(syscall_fn_t) * __NR_syscalls, GFP_KERNEL);
        if (!ksu54_orig_table) {
            pr_err("ksu54: cannot snapshot sys_call_table, hooks not installed\n");
            return;
        }
    }

    /* The table entries must be CFI jump slots; rewrite only the slot's
     * branch, never the table entry itself, so CFI's fast-path check keeps
     * passing. */
    for (i = 0; i < KSU54_GATE_COUNT; i++) {
        u32 insn;

        stubs[i] = (unsigned long)READ_ONCE(ksu_syscall_table[nrs[i]]);
        if (!stubs[i]) {
            pr_err("ksu54: syscall %d has no handler\n", nrs[i]);
            return;
        }
        insn = READ_ONCE(*(u32 *)stubs[i]);
        if (ksu54_decode_b(stubs[i], insn, &targets[i])) {
            pr_err("ksu54: syscall %d entry %px is not a CFI jump slot (0x%08x)\n",
                   nrs[i], (void *)stubs[i], insn);
            return;
        }
        insns[i] = insn;
    }

    ksu54_gate_ctx = kzalloc(sizeof(*ksu54_gate_ctx) * KSU54_GATE_COUNT, GFP_KERNEL);
    if (!ksu54_gate_ctx) {
        pr_err("ksu54: no memory for gate contexts\n");
        return;
    }

    ksu54_gate_page = ksu54_alloc_gate_page(stubs[0]);
    if (!ksu54_gate_page) {
        pr_err("ksu54: cannot allocate permanent gate page\n");
        return;
    }

    tlen = (size_t)(ksu54_gate_template_end - ksu54_gate_template_start);
    lit_off = (size_t)(ksu54_gate_template_lit - ksu54_gate_template_start);
    stride = ALIGN(tlen, 16);
    if (!tlen || stride * KSU54_GATE_COUNT > PAGE_SIZE) {
        pr_err("ksu54: bad gate template size %zu\n", tlen);
        return;
    }

    for (i = 0; i < KSU54_GATE_COUNT; i++) {
        u8 *gate = (u8 *)ksu54_gate_page + i * stride;
        unsigned long addr = (unsigned long)gate;

        if (!ksu54_encode_b(stubs[i], addr)) {
            pr_err("ksu54: gate for syscall %d out of branch range\n", nrs[i]);
            return;
        }

        memcpy(gate, ksu54_gate_template_start, tlen);
        *(unsigned long *)(gate + lit_off) = (unsigned long)&ksu54_gate_ctx[i];
        atomic_set(&ksu54_gate_ctx[i].inflight, 0);
        ksu54_gate_ctx[i].fn = (void *)wrappers[i];
        ksu54_gate_ctx[i].orig = (void *)targets[i];

        ksu54_gate_slot[i].stub = stubs[i];
        ksu54_gate_slot[i].orig_insn = insns[i];
        ksu54_gate_slot[i].gate = addr;
    }

    fn = ksu54_lookup_sym("__flush_icache_range");
    if (!fn) {
        pr_err("ksu54: __flush_icache_range missing\n");
        return;
    }
    ksu54_blr((void *)fn, (unsigned long)ksu54_gate_page,
              (unsigned long)ksu54_gate_page + stride * KSU54_GATE_COUNT, 0, 0, 0);

    fn = ksu54_lookup_sym("set_memory_x");
    if (!fn || ksu54_blr((void *)fn, (unsigned long)ksu54_gate_page, 1, 0, 0, 0)) {
        pr_err("ksu54: cannot make gate page executable\n");
        return;
    }
    fn = ksu54_lookup_sym("set_memory_ro");
    if (fn) {
        ret = (int)ksu54_blr((void *)fn, (unsigned long)ksu54_gate_page, 1, 0, 0, 0);
        if (ret)
            pr_warn("ksu54: gate page left writable (set_memory_ro=%d)\n", ret);
    }

    /* Wrappers must call the real handlers, not the hijacked CFI slots,
     * before any slot is patched. */
    for (i = 0; i < KSU54_GATE_COUNT; i++)
        ksu54_orig_table[nrs[i]] = (syscall_fn_t)targets[i];

    for (i = 0; i < KSU54_GATE_COUNT; i++) {
        u32 new_insn = ksu54_encode_b(stubs[i], ksu54_gate_slot[i].gate);

        if (!new_insn ||
            ksu_patch_text((void *)stubs[i], &new_insn, 4, KSU_PATCH_TEXT_FLUSH_ICACHE)) {
            pr_err("ksu54: failed to patch CFI slot for syscall %d\n", nrs[i]);
            goto restore;
        }
        patched++;
    }

    ksu54_gates_installed = true;
    pr_info("ksu54: permanent CFI-slot gates installed (%d)\n", KSU54_GATE_COUNT);
    return;

restore:
    for (i = 0; i < patched; i++) {
        u32 insn = ksu54_gate_slot[i].orig_insn;

        ksu_patch_text((void *)ksu54_gate_slot[i].stub, &insn, 4, KSU_PATCH_TEXT_FLUSH_ICACHE);
    }
    pr_err("ksu54: gate installation failed, hooks disabled\n");
#else
    if (!ksu_syscall_table) {
        pr_err("ksu54: sys_call_table missing, hooks not installed\n");
        return;
    }

    ksu54_orig_table = kmemdup(ksu_syscall_table, sizeof(syscall_fn_t) * __NR_syscalls, GFP_KERNEL);
    if (!ksu54_orig_table) {
        pr_err("ksu54: cannot snapshot sys_call_table, hooks not installed\n");
        return;
    }

    ksu_syscall_table_hook(__NR_execve, ksu54_hook_execve, NULL);
    ksu_syscall_table_hook(__NR_execveat, ksu54_hook_execveat, NULL);
    ksu_syscall_table_hook(__NR_newfstatat, ksu54_hook_newfstatat, NULL);
    ksu_syscall_table_hook(__NR_faccessat, ksu54_hook_faccessat, NULL);
    ksu_syscall_table_hook(__NR_setresuid, ksu54_hook_setresuid, NULL);

    pr_info("ksu54: direct syscall-table hooks installed\n");
#endif
}

void ksu54_uninstall_table_hooks(void)
{
#ifdef KSU_54
    int i;

    if (!ksu54_gates_installed)
        return;

    /* Pair with the gate's (inc; dmb; load fn) sequence.  Once every fn is
     * NULL, a gate that raced with us either saw NULL and only calls the
     * original handler, or incremented before the barrier and is waited
     * for below. */
    for (i = 0; i < KSU54_GATE_COUNT; i++)
        WRITE_ONCE(ksu54_gate_ctx[i].fn, NULL);
    smp_mb();

    for (i = 0; i < KSU54_GATE_COUNT; i++) {
        int n = atomic_read(&ksu54_gate_ctx[i].inflight);

        if (n)
            pr_info("ksu54: waiting for %d in-flight hook(s) at gate %d\n", n, i);
        while (atomic_read(&ksu54_gate_ctx[i].inflight) > 0)
            msleep(1);
    }

    for (i = 0; i < KSU54_GATE_COUNT; i++) {
        u32 insn = ksu54_gate_slot[i].orig_insn;

        if (ksu_patch_text((void *)ksu54_gate_slot[i].stub, &insn, 4, KSU_PATCH_TEXT_FLUSH_ICACHE))
            pr_err("ksu54: failed to restore CFI slot %px\n", (void *)ksu54_gate_slot[i].stub);
    }

    ksu54_gates_installed = false;

    /* ksu54_gate_page and ksu54_gate_ctx are intentionally leaked: a CPU may
     * still have fetched one of the old slot instructions before the restore
     * above, so the gate must stay mapped and valid forever. */
    pr_info("ksu54: permanent CFI-slot gates uninstalled\n");
#endif
}
