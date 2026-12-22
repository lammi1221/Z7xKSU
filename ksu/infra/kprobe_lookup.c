#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "infra/kprobe_lookup.h"
#include "klog.h" // IWYU pragma: keep

/*
 * register_kprobe() must never run from inside a kprobe/kretprobe handler:
 * it patches text via stop_machine/IPIs, so doing it there deadlocks the box
 * (the PMIC watchdog then reboots it). Every symbol we need is therefore
 * resolved once, at module init, and cached here.
 */
#define KSU_RESOLVE_MAX 16

static struct {
    const char *name;
    unsigned long addr;
} ksu_sym_cache[KSU_RESOLVE_MAX];
static int ksu_sym_count;

unsigned long ksu_resolve_once(const char *name)
{
    int i;

    for (i = 0; i < ksu_sym_count; i++) {
        if (!strcmp(ksu_sym_cache[i].name, name))
            return ksu_sym_cache[i].addr;
    }

    if (ksu_sym_count < KSU_RESOLVE_MAX) {
        ksu_sym_cache[ksu_sym_count].name = name;
        ksu_sym_cache[ksu_sym_count].addr = ksu_kprobe_lookup(name);
        return ksu_sym_cache[ksu_sym_count++].addr;
    }

    return 0;
}

unsigned long ksu_kprobe_lookup(const char *name)
{
    struct kprobe kp;
    unsigned long addr;

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = name;

    if (register_kprobe(&kp)) {
        pr_info("kprobe lookup: %s not found\n", name);
        return 0;
    }

    addr = (unsigned long)kp.addr;
    unregister_kprobe(&kp);
    return addr;
}

/* Resolve everything up-front, while we are still in plain process context. */
void ksu_kprobe_warmup(void)
{
    static const char *const names[] = {
        "task_work_add", "alloc_uid", "free_uid",
        "filp_open", "kernel_write", "filp_close", "vfs_fsync",
        "__arm64_sys_close",
    };
    unsigned long i;

    for (i = 0; i < ARRAY_SIZE(names); i++)
        ksu_resolve_once(names[i]);
}

int ksu_task_work_add(struct task_struct *task, struct callback_head *work, bool notify)
{
    int (*fn)(struct task_struct *, struct callback_head *, bool);

    fn = (void *)ksu_resolve_once("task_work_add");
    if (!fn)
        return -ENOSYS;
    return fn(task, work, notify);
}

struct user_struct *ksu_alloc_uid(kuid_t uid)
{
    struct user_struct *(*fn)(kuid_t);

    fn = (void *)ksu_resolve_once("alloc_uid");
    if (!fn)
        return NULL;
    return fn(uid);
}

void ksu_free_uid(struct user_struct *up)
{
    void (*fn)(struct user_struct *);

    fn = (void *)ksu_resolve_once("free_uid");
    if (!fn)
        return;
    fn(up);
}
