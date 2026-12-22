/* RMX3361 5.4 vendor kernel: runtime LSM slot patching is not possible.
 *
 * ksu_lsm_hook() has to rewrite the function pointer inside an already
 * registered struct security_hook_list, i.e. write read-only-after-init memory.
 * That needs ksu_patch_text(), which needs init_mm / __set_fixmap /
 * __flush_dcache_area - none of which are exported here. Keep the API so the
 * feature code still links, but every registration fails cleanly.
 */
#include <linux/types.h>

#include "hook/lsm_hook.h"
#include "klog.h" // IWYU pragma: keep

int ksu_lsm_hook(struct ksu_lsm_hook *hook)
{
    (void)hook;
    return -EOPNOTSUPP;
}

void ksu_lsm_unhook(struct ksu_lsm_hook *hook)
{
    (void)hook;
}

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook)
{
    (void)hook;
    return -EOPNOTSUPP;
}

void ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook)
{
    (void)hook;
}

void ksu_lsm_hook_init(void)
{
    pr_info("lsm_hook: runtime LSM patching unsupported on this kernel, disabled\n");
}

void ksu_lsm_hook_exit(void)
{
}
