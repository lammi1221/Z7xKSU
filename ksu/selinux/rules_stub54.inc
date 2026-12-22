/* 5.4 status: see sepolicy_stub54.inc -- policy injection is not available. */
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "klog.h" // IWYU pragma: keep
#include "sepolicy.h"

struct selinux_policy *backup_sepolicy;

void apply_kernelsu_rules(void)
{
    pr_info("sepolicy: policy injection disabled on this 5.4 kernel\n");
}

int handle_sepolicy(void __user *user_data, u64 data_len)
{
    return -EOPNOTSUPP;
}
