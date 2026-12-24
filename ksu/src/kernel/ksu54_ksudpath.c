/* 5.4: use the manager APK's bundled libksud.so as the su backend instead of a
 * copy in /data/adb/ksud.  The manager's native library directory is derived
 * from the manager base.apk path found by the throne tracker at init:
 *   /data/app/~~xxx==/me.weishu.kernelsu-yyy==/base.apk
 *   -> .../lib/arm64/libksud.so
 * If the apk-provided lib is not found, fall back to /data/adb/ksud.
 */
#ifdef KSU_54

#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/printk.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/types.h>

#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "runtime/ksud.h"

static char ksu54_ksud_path[256] __read_mostly;
static bool ksu54_stale_path_warned;

static bool ksu54_path_exists(const char *path)
{
    struct path p;
    const struct cred *old_cred;
    int ret;

    if (!path || !path[0] || !ksu_cred)
        return false;

    old_cred = override_creds(ksu_cred);
    ret = kern_path(path, 0, &p);
    if (ret == 0)
        path_put(&p);
    revert_creds(old_cred);
    return ret == 0;
}

const char *ksu54_get_ksud_path(void)
{
    /* The manager APK path is cached once at late-load.  An in-place manager
     * update moves the APK and leaves that path stale, which breaks all su
     * calls (including adb shell) while the manager still reports working.
     * Re-check at use time and fall back to the stable /data/adb/ksud copy. */
    if (ksu54_ksud_path[0]) {
        if (ksu54_path_exists(ksu54_ksud_path))
            return ksu54_ksud_path;
        if (!ksu54_stale_path_warned) {
            pr_warn("ksu54: cached ksud path missing, fallback to /data/adb/ksud\n");
            ksu54_stale_path_warned = true;
        }
    }
    return "/data/adb/ksud";
}

int ksu54_set_ksud_path_from_apk(const char *apk_path)
{
    char dir[192];
    char cand[256];
    struct path p;
    const char *slash;

    if (!apk_path || !apk_path[0])
        return -EINVAL;

    slash = strrchr(apk_path, '/');
    if (!slash || slash == apk_path)
        return -EINVAL;
    if ((size_t)(slash - apk_path) >= sizeof(dir))
        return -ENAMETOOLONG;

    memcpy(dir, apk_path, slash - apk_path);
    dir[slash - apk_path] = '\0';

    snprintf(cand, sizeof(cand), "%s/lib/arm64/libksud.so", dir);
    if (kern_path(cand, 0, &p) < 0) {
        pr_warn("ksu54: %s not found, keep %s\n", cand, ksu54_get_ksud_path());
        return -ENOENT;
    }
    path_put(&p);

    strscpy(ksu54_ksud_path, cand, sizeof(ksu54_ksud_path));
    pr_info("ksu54: ksud path -> %s\n", ksu54_ksud_path);
    return 0;
}

#endif /* KSU_54 */
