/* RMX3361 5.4 vendor kernel: path_mount(), set_fs_pwd(), ns_get_path(),
 * mntns_operations and __arm64_sys_setns/unshare/close are all unavailable.
 * The su process therefore keeps the caller's mount namespace.
 */
#include <linux/types.h>

#include "infra/su_mount_ns.h"
#include "klog.h" // IWYU pragma: keep

void setup_mount_ns(int32_t ns_mode)
{
    pr_info("su_mount_ns: namespace switching disabled on this kernel (mode=%d)\n", ns_mode);
}
