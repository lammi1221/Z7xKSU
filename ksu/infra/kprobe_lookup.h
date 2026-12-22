/* Runtime symbol lookup by kprobe.
 *
 * This 5.4 vendor kernel exports neither kallsyms_lookup_name() nor
 * kallsyms_on_each_symbol(), and kptr_restrict=2 zeroes /proc/kallsyms, so the
 * usual out-of-tree tricks are unavailable. register_kprobe() *is* exported and
 * resolves a symbol name through the kernel's own kallsyms internally, so a
 * throw-away kprobe gives us the address of any function.
 */
#ifndef __KSU_KPROBE_LOOKUP_H
#define __KSU_KPROBE_LOOKUP_H

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/task_work.h>

unsigned long ksu_kprobe_lookup(const char *name);
unsigned long ksu_resolve_once(const char *name);
void ksu_kprobe_warmup(void);

/* task_work_add() is not exported on this kernel. */
int ksu_task_work_add(struct task_struct *task, struct callback_head *work, bool notify);

/* alloc_uid()/free_uid() are not exported on this kernel. */
struct user_struct *ksu_alloc_uid(kuid_t uid);
void ksu_free_uid(struct user_struct *up);

#endif
