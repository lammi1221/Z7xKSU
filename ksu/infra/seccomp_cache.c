#include <linux/version.h>
#include <linux/fs.h>
#include <linux/nsproxy.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include "klog.h" // IWYU pragma: keep
#include "infra/seccomp_cache.h"
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
/* 5.4 has no seccomp action bitmap (5.9+). Instead of whitelisting __NR_reboot
 * we simply drop the whole filter for this task: KSU reaches the kernel through
 * a magic reboot() call, and Android's app seccomp profile blocks it.
 *
 * CAVEAT (deliberate): this is not a per-syscall exception. Once dropped, the
 * task (and anything it forks afterwards) runs with NO seccomp filter at all
 * until it execs a fresh image, and `/proc/<pid>/status` will report
 * `Seccomp: 0` for it. That is visible to any app that looks.
 *
 * We also do not free the old filter (filter = NULL leaks one reference on
 * purpose): freeing here would need seccomp_filter_release(), which does not
 * exist on 5.4, and the reference is what we hand back if we ever restore it.
 */
void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
    (void)filter;
    (void)nr;
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
    (void)filter;
    (void)nr;
}

void ksu_seccomp_disable_current(void)
{
    struct task_struct *t = current;

    if (!t || t->seccomp.mode != SECCOMP_MODE_FILTER || !t->seccomp.filter)
        return;

    spin_lock_irq(&t->sighand->siglock);
    clear_thread_flag(TIF_SECCOMP);
    t->seccomp.mode = 0;
    t->seccomp.filter = NULL;
    spin_unlock_irq(&t->sighand->siglock);

    pr_info("seccomp: filter dropped for pid %d (%s)\n", t->pid, t->comm);
}
#else

struct action_cache {
    DECLARE_BITMAP(allow_native, SECCOMP_ARCH_NATIVE_NR);
#ifdef SECCOMP_ARCH_COMPAT
    DECLARE_BITMAP(allow_compat, SECCOMP_ARCH_COMPAT_NR);
#endif
};

struct seccomp_filter {
    refcount_t refs;
    refcount_t users;
    bool log;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    bool wait_killable_recv;
#endif
    struct action_cache cache;
    struct seccomp_filter *prev;
    struct bpf_prog *prog;
    struct notification *notif;
    struct mutex notify_lock;
    wait_queue_head_t wqh;
};

void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
    if (!filter) {
        return;
    }

    if (nr >= 0 && nr < SECCOMP_ARCH_NATIVE_NR) {
        clear_bit(nr, filter->cache.allow_native);
    }

#ifdef SECCOMP_ARCH_COMPAT
    if (nr >= 0 && nr < SECCOMP_ARCH_COMPAT_NR) {
        clear_bit(nr, filter->cache.allow_compat);
    }
#endif
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
    if (!filter) {
        return;
    }

    if (nr >= 0 && nr < SECCOMP_ARCH_NATIVE_NR) {
        set_bit(nr, filter->cache.allow_native);
    }

#ifdef SECCOMP_ARCH_COMPAT
    if (nr >= 0 && nr < SECCOMP_ARCH_COMPAT_NR) {
        set_bit(nr, filter->cache.allow_compat);
    }
#endif
}
#endif /* LINUX_VERSION_CODE < 5.9 */
