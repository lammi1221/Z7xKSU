/* 5.4 status: selinux_hide rewrites the live policydb and the selinux status
 * page, which needs the post-5.5 policy split. Compiled out here; the feature
 * simply reports itself as unavailable to the manager.
 */
#include <linux/types.h>
#include <linux/version.h>

#include "klog.h" // IWYU pragma: keep

void ksu_selinux_hide_init(void)
{
    pr_info("selinux_hide: not supported on this 5.4 kernel, skipped\n");
}

void __exit ksu_selinux_hide_exit(void)
{
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
}

void ksu_selinux_hide_handle_second_stage(void)
{
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
}
