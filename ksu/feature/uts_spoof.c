/* RMX3361 5.4 vendor kernel: uts_sem is not exported, and the whole version
 * spoof is optional, so it is compiled out.
 */
#include <linux/types.h>

#include "feature/uts_spoof.h"
#include "klog.h" // IWYU pragma: keep

void ksu_spoof_version(const char *spoof_release, const char *spoof_version)
{
    (void)spoof_release;
    (void)spoof_version;
    pr_info("uts_spoof: disabled on this kernel\n");
}

int ksu_set_spoof_version(const char *release, const char *version)
{
    (void)release;
    (void)version;
    return -EOPNOTSUPP;
}
