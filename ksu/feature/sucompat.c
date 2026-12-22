#include <linux/string.h>
#include <linux/moduleparam.h>
#include "linux/file.h"
#include "linux/fcntl.h"
#include "linux/namei.h"
#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>
#include <linux/compiler.h>
#include <linux/workqueue.h>

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "infra/kmk.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "policy/app_profile.h"
#include "hook/syscall_hook.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
#include "ksu.h"
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
    *value = ksu_su_compat_enabled ? 1 : 0;
    return 0;
}

static int su_compat_feature_set(u64 value)
{
    bool enable = value != 0;
    ksu_su_compat_enabled = enable;
    pr_info("su_compat: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
};

/* Where to send a "su" exec. Default is the real ksud; can be overridden at
 * insmod time (e.g. su_exec=/system/bin/sh) to tell a ksud-only hang apart
 * from a kernel-side hang. */
static char *ksu_su_exec = "/data/local/tmp/ksud";
module_param_named(su_exec, ksu_su_exec, charp, 0);

/*
 * Persistent sucompat step log.  The execve/faccessat/stat hooks run inside a
 * kprobe pre_handler (preemption disabled), so they must not do file I/O
 * themselves: record the step in a small ring in memory and let an unbound
 * workqueue item append the new entries to /data/local/tmp/ksu_boot.log.
 *
 * The queue must be UNBOUND: with plain schedule_work() the worker is tied to
 * the CPU whose syscall is stuck, so once that CPU stops scheduling the last
 * steps never reach the file (observed: log ended at "path-stack-ok" while
 * everything after it was lost).  An unbound worker runs on another CPU and
 * still flushes the most recent steps during the watchdog window.
 */
#define SUC_RING_SZ 64
static const char *suc_ring[SUC_RING_SZ];
static unsigned int suc_ring_prod;
static unsigned int suc_ring_cons;
static struct workqueue_struct *suc_wq;

static void suc_work_fn(struct work_struct *w)
{
    unsigned int prod;
    const char *s;

    (void)w;
    for (;;) {
        prod = READ_ONCE(suc_ring_prod);
        if (suc_ring_cons == prod)
            break;
        smp_rmb();
        s = READ_ONCE(suc_ring[suc_ring_cons % SUC_RING_SZ]);
        suc_ring_cons++;
        if (s)
            ksu_markf("suc: %s", s);
    }
}

static DECLARE_WORK(suc_work, suc_work_fn);

#define SUC_STEP(x)                                                                                                    \
    do {                                                                                                               \
        unsigned int __i = READ_ONCE(suc_ring_prod);                                                                   \
        WRITE_ONCE(suc_ring[__i % SUC_RING_SZ], (x));                                                                  \
        smp_wmb();                                                                                                     \
        WRITE_ONCE(suc_ring_prod, __i + 1);                                                                            \
        if (suc_wq)                                                                                                    \
            queue_work(suc_wq, &suc_work);                                                                             \
        else                                                                                                           \
            schedule_work(&suc_work);                                                                                  \
    } while (0)

/* Rewrite the "su" path to the target without allocating a user buffer:
 * when the lengths match we overwrite the caller's own string in place (that
 * page is mapped, we just read it). userspace_stack_buffer() writes below the
 * user stack pointer, which can land on an unmapped page and fault - fatal in
 * kprobe context. */
static void ksu_set_new_path(const struct pt_regs *regs, const char __user **filename_user,
                             const char *path, const char *newpath)
{
    static const unsigned long offs[] = { 64, 256, 1024, 4096 };
    size_t n = strlen(newpath) + 1;
    unsigned long i;
    char c;

    /* 1) same length: the caller's own string is mapped for sure - just
     *    overwrite it. mksh may keep a read-only copy though, so verify. */
    if (strlen(path) + 1 == n) {
        if (copy_to_user((void __user *)*filename_user, newpath, n) == 0) {
            SUC_STEP("path-inplace-ok");
            return;
        }
    }

    /* 2) otherwise use the area just below the user stack pointer, but only
     *    after probing that the page is actually mapped (get_user goes
     *    through the exception table, so it cannot sleep or fault). */
    for (i = 0; i < ARRAY_SIZE(offs); i++) {
        char __user *p = (char __user *)((PT_REGS_SP(regs) - offs[i]) & ~15UL);

        if (__get_user(c, p) || __get_user(c, p + n - 1))
            continue;
        if (copy_to_user(p, newpath, n) == 0) {
            *filename_user = p;
            SUC_STEP("path-stack-ok");
            return;
        }
    }

    SUC_STEP("path-fail");
    pr_warn("ksu_set_new_path: no writable user buffer\n");
}

/* Credential escalation must not run inside a kprobe handler (preemption is
 * disabled there and prepare_creds()/commit_creds() may sleep). Queue it as
 * task_work: it runs on the way back to user mode, i.e. before the freshly
 * exec'd program executes its first instruction. */
struct ksu_esc_tw {
    struct callback_head cb;
};

static void ksu_esc_tw_func(struct callback_head *cb)
{
    kfree(cb);

    ksu_mark("suc: tw-enter");

    /* Only escalate if the exec actually landed on our target. */
    if (strcmp(current->comm, "ksud") && strcmp(current->comm, "sh")) {
        ksu_mark("suc: tw-skip-comm");
        return;
    }

    ksu_mark("suc: tw-escape");
    if (escape_with_root_profile()) {
        ksu_mark("suc: tw-escape-fail");
        pr_err("deferred escape failed\n");
    } else {
        ksu_markf("suc: tw-escape-ok uid=%d", current_uid().val);
        pr_info("deferred escape ok: uid=%d\n", current_uid().val);
    }
}

static bool ksu_schedule_escape(void)
{
    struct ksu_esc_tw *tw = kzalloc(sizeof(*tw), GFP_ATOMIC);

    if (!tw)
        return false;

    tw->cb.func = ksu_esc_tw_func;
    if (ksu_task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        return false;
    }
    return true;
}

static char __user *ksud_user_path(void)
{
    static const char ksud_path[] = KSUD_PATH;

    return userspace_stack_buffer(ksu_su_exec, strlen(ksu_su_exec) + 1);
}

static char __user *empty_user_path(void)
{
    return userspace_stack_buffer("", sizeof(""));
}

static const char su_path[] = SU_PATH;




/* Cached at init: kern_path() may sleep and must not run in kprobe context. */
bool ksu_ksud_present;

static bool is_ksud_exists(void)
{
    return ksu_ksud_present;
}

long ksu_handle_faccessat_sucompat(int orig_nr, struct pt_regs *regs)
{
    const char __user **filename_user, *orig_filename;
    long ret;
    const struct cred *old_cred;

    if (!ksu_kprobe_mode && !ksu_is_allow_uid_for_current(current_uid().val)) {
        goto do_orig_facessat;
    }

    filename_user = (const char __user **)&PT_REGS_PARM2(regs);

    char path[sizeof(su_path) + 1];
    memset(path, 0, sizeof(path));
    strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        SUC_STEP("faccessat-su-match");
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("faccessat su->ksud!\n");
            if (ksu_kprobe_mode) {
                /* kprobe mode: let the real syscall continue with the new path */
                ksu_set_new_path(regs, filename_user, path, ksu_su_exec);
                revert_creds(old_cred);
                return 0;
            }
            orig_filename = *filename_user;
            ksu_set_new_path(regs, filename_user, path, ksu_su_exec);
            ret = ksu_syscall_table[orig_nr](regs);
            revert_creds(old_cred);
            *filename_user = orig_filename;
            return ret;
        } else {
            revert_creds(old_cred);
        }
    }

do_orig_facessat:
    return ksu_syscall_table[orig_nr](regs);
}

long ksu_handle_stat_sucompat(int orig_nr, struct pt_regs *regs)
{
    const char __user **filename_user, *orig_filename;
    long ret;
    const struct cred *old_cred;

    if (!ksu_kprobe_mode && !ksu_is_allow_uid_for_current(current_uid().val)) {
        goto do_orig_stat;
    }

    filename_user = (const char __user **)&PT_REGS_PARM2(regs);

    char path[sizeof(su_path) + 1];
    memset(path, 0, sizeof(path));
    strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su_path, sizeof(su_path)))) {
        SUC_STEP("stat-su-match");
        old_cred = override_creds(ksu_cred);
        if (is_ksud_exists()) {
            pr_info("newfstatat su->ksud!\n");
            if (ksu_kprobe_mode) {
                ksu_set_new_path(regs, filename_user, path, ksu_su_exec);
                revert_creds(old_cred);
                return 0;
            }
            orig_filename = *filename_user;
            ksu_set_new_path(regs, filename_user, path, ksu_su_exec);
            ret = ksu_syscall_table[orig_nr](regs);
            revert_creds(old_cred);
            *filename_user = orig_filename;
            return ret;
        } else {
            revert_creds(old_cred);
        }
    }

do_orig_stat:
    return ksu_syscall_table[orig_nr](regs);
}

static long ksu_handle_execve_sucompat_common(const char __user **filename_user,
                                              const char __user *const __user *argv_user, unsigned long envp,
                                              bool execveat, int orig_nr, struct pt_regs *regs)
{
    const char __user *fn;
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    char path[sizeof(su_path) + 1];
    long ret, orig_regs[5];
    unsigned long addr;
    int su_fd = -1;
    int tmp_fd;
    struct file *ksud_file;
    const struct cred *old_cred;

    if (execveat && ((int)PT_REGS_SYSCALL_PARM1(regs) != AT_FDCWD || (int)PT_REGS_PARM5(regs) != 0))
        goto do_orig_execve;

    if (unlikely(!filename_user))
        goto do_orig_execve;

    if (!ksu_is_allow_uid_for_current(current_uid().val))
        goto do_orig_execve;

    addr = untagged_addr((unsigned long)*filename_user);
    fn = (const char __user *)addr;
    memset(path, 0, sizeof(path));

    ret = strncpy_from_user(path, fn, sizeof(path));

    if (ret < 0) {
        pr_warn("Access filename when execve failed: %ld", ret);
        goto do_orig_execve;
    }

    if (ksu_kprobe_mode) {
        /* accept any ".../su" (system/bin, system/xbin, PATH dir, ...) */
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        /* "su" is the request; "ksud" is the in-place rewritten form the
         * caller ends up exec'ing after our stat/faccessat hook. */
        if (strcmp(base, "su") && strcmp(base, "ksud"))
            goto do_orig_execve;
    } else if (likely(memcmp(path, su_path, sizeof(su_path)))) {
        goto do_orig_execve;
    }

    SUC_STEP("execve match");
    pr_info("sys_execve su found\n");

    if (ksu_kprobe_mode) {
        if (!is_ksud_exists()) {
            SUC_STEP("ksud-missing");
            pr_info("kprobe sucompat: ksud missing\n");
            goto do_orig_execve;
        }

        SUC_STEP("sched-enter");
        if (!ksu_schedule_escape()) {
            SUC_STEP("sched-fail");
            pr_err("kprobe sucompat: cannot queue escape\n");
            goto do_orig_execve;
        }

        SUC_STEP("sched-ok");
        SUC_STEP("path-enter");
        ksu_set_new_path(regs, filename_user, path, ksu_su_exec);
        SUC_STEP("path-done");
        pr_info("kprobe sucompat: su -> %s, escape queued\n", ksu_su_exec);
        SUC_STEP("exec-rewrite-return");
        return 0;
    }

    tmp_fd = get_unused_fd_flags(O_CLOEXEC);
    if (tmp_fd < 0) {
        pr_err("alloc tmp fd err: %d\n", tmp_fd);
        goto do_orig_execve;
    }

    old_cred = override_creds(ksu_cred);
    ksud_file = filp_open(KSUD_PATH, O_PATH, 0);
    revert_creds(old_cred);
    if (IS_ERR(ksud_file)) {
        pr_err("open ksud err: %ld\n", PTR_ERR(ksud_file));
        put_unused_fd(tmp_fd);
        goto do_orig_execve;
    }

    fd_install(tmp_fd, ksud_file);

    pending_sucompat = ksu_sulog_capture_sucompat(*filename_user, argv_user, GFP_KERNEL);
    // execve(file, argv, environ)
    // execveat(fd, file, argv, environ, flags)
    orig_regs[0] = PT_REGS_SYSCALL_PARM1(regs);
    orig_regs[1] = regs->__PT_PARM2_REG;
    orig_regs[2] = regs->__PT_PARM3_REG;
    orig_regs[3] = regs->__PT_SYSCALL_PARM4_REG;
    orig_regs[4] = regs->__PT_PARM5_REG;
    regs->__PT_PARM5_REG = AT_EMPTY_PATH;
    regs->__PT_SYSCALL_PARM4_REG = envp;
    regs->__PT_PARM3_REG = (unsigned long)argv_user;
    regs->__PT_PARM2_REG = empty_user_path();
    PT_REGS_SYSCALL_PARM1(regs) = tmp_fd;

    ret = escape_with_root_profile();
    if (ret) {
        pr_err("escape_with_root_profile failed: %ld\n", ret);
    }
    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);

    ret = ksu_syscall_table[__NR_execveat](regs);
    if (ret < 0) {
        ksu_close_fd(tmp_fd);
        PT_REGS_SYSCALL_PARM1(regs) = orig_regs[0];
        regs->__PT_PARM2_REG = orig_regs[1];
        regs->__PT_PARM3_REG = orig_regs[2];
        regs->__PT_SYSCALL_PARM4_REG = orig_regs[3];
        regs->__PT_PARM5_REG = orig_regs[4];
    } else {
        // Only grant the scoped driver capability after the selected root
        // profile has been applied successfully.
        su_fd = ksu_install_su_fd();
        if (su_fd < 0) {
            pr_warn("install su session fd failed: %d\n", su_fd);
        }
    }
    return ret;

do_orig_execve:
    return ksu_syscall_table[orig_nr](regs);
}

long ksu_handle_execve_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM2(regs),
                                             PT_REGS_PARM3(regs), false, orig_nr, regs);
}

long ksu_handle_execveat_sucompat(const char __user **filename_user, int orig_nr, struct pt_regs *regs)
{
    return ksu_handle_execve_sucompat_common(filename_user, (const char __user *const __user *)PT_REGS_PARM3(regs),
                                             PT_REGS_SYSCALL_PARM4(regs), true, orig_nr, regs);
}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{
    ksu_mark("sucompat: enter");
    /*
     * On this vendor kernel the kernel-side path lookup (kern_path) from
     * module init reset the phone right after this marker. ksud is always
     * pushed next to the module, so assume it is present and skip the lookup
     * entirely; the feature handler registration below is all that is needed.
     */
    ksu_ksud_present = true;
    ksu_mark("sucompat: ksud assumed");

    suc_wq = alloc_workqueue("ksu_suc", WQ_UNBOUND, 1);
    if (!suc_wq)
        pr_warn("suc: alloc_workqueue failed\n");

    if (ksu_register_feature_handler(&su_compat_handler)) {
        pr_err("Failed to register su_compat feature handler\n");
    }
    ksu_mark("sucompat: done");
}

void __exit ksu_sucompat_exit()
{
    cancel_work_sync(&suc_work);
    if (suc_wq) {
        destroy_workqueue(suc_wq);
        suc_wq = NULL;
    }
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
