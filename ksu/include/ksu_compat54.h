/* KernelSU <-> Linux 5.4 compatibility shims (RMX3361 / SM7325, 5.4.254) */
#ifndef __KSU_COMPAT54_H
#define __KSU_COMPAT54_H

#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/rwsem.h>
#include <linux/compiler.h>

/* task_work_add() took a plain bool before 5.8; TWA_* came later. */
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#ifndef TWA_NONE
#define TWA_NONE false
#endif

/* linux/pgtable.h does not exist before 5.8; provided via include/linux/pgtable.h */

static inline int ksu54_copy_to_kernel_nofault(void *dst, const void *src, size_t size)
{
	return (int)probe_kernel_write(dst, src, size);
}
#define copy_to_kernel_nofault ksu54_copy_to_kernel_nofault

/* 5.4 has no strncpy_from_user_nofault(); the plain strncpy_from_user() is
 * exception-table based and works from kprobe context (probe_kernel_read on a
 * user address returns -EFAULT there). */
static inline long ksu54_strncpy_from_user_nofault(char *dst,
						   const void __user *unsafe_addr,
						   long count)
{
	return strncpy_from_user(dst, unsafe_addr, count);
}
#define strncpy_from_user_nofault ksu54_strncpy_from_user_nofault

/* copy_{to,from}_user_nofault() arrived in 5.8. 5.4's probe_kernel_read/write
 * take any address (set_fs(KERNEL_DS) + pagefault_disable) so they line up. */
static inline long ksu54_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
	return probe_kernel_read(dst, (const void *)src, size);
}
#define copy_from_user_nofault ksu54_copy_from_user_nofault

static inline long ksu54_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
	return probe_kernel_write((void *)dst, src, size);
}
#define copy_to_user_nofault ksu54_copy_to_user_nofault

/* security_inode_init_security_anon() arrived in 5.13 (SELinux anon inode
 * labelling). 5.4 has no anon-inode label hook; skip labelling. */
#define security_inode_init_security_anon(inode, qname, ctx) (0)

#endif /* __KSU_COMPAT54_H */
