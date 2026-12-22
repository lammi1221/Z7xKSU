/* 5.4 compat stubs: features that depend on >=5.7 SELinux policy internals
 * (policydb/sidtab duplication) are not supported on this kernel. */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include "klog.h"


/* 5.4 has no copy_{from,to}_user_nofault; probe_kernel_{read,write} use
 * set_fs(KERNEL_DS) internally and are exported, so they cover both user and
 * kernel pointers without faulting the kernel. */
long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t n)
{
    return probe_kernel_read(dst, src, n);
}

long ksu_copy_to_user_nofault(void __user *dst, const void *src, size_t n)
{
    return probe_kernel_write(dst, src, n);
}

struct seccomp_filter;
void ksu_seccomp_clear_cache(struct seccomp_filter *filter, int nr)
{
    (void)filter; (void)nr;
}

void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)
{
    (void)filter; (void)nr;
}

int ksu_observer_init(void) { return 0; }
void ksu_observer_exit(void) { }
