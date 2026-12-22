/* Boot-progress markers that survive a panic.
 *
 * When the module takes the kernel down during init, dmesg is gone after the
 * reboot and pstore is not readable on this device. So every init step appends
 * a line to /data/local/tmp/ksu_boot.log and fsyncs it: whatever is in that
 * file after the reboot is exactly how far we got.
 */
#include <linux/fs.h>
#include <linux/string.h>
#include <linux/types.h>

#include "infra/kprobe_lookup.h"
#include "infra/kmk.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_MARK_PATH "/data/local/tmp/ksu_boot.log"

void ksu_mark(const char *msg)
{
    static struct file *(*p_filp_open)(const char *, int, umode_t);
    static ssize_t (*p_kernel_write)(struct file *, const void *, size_t, loff_t *);
    static int (*p_filp_close)(struct file *, fl_owner_t);
    static int (*p_vfs_fsync)(struct file *, int, int);
    struct file *f;
    loff_t pos = 0;

    if (!p_filp_open) {
        p_filp_open = (void *)ksu_resolve_once("filp_open");
        p_kernel_write = (void *)ksu_resolve_once("kernel_write");
        p_filp_close = (void *)ksu_resolve_once("filp_close");
        p_vfs_fsync = (void *)ksu_resolve_once("vfs_fsync");
    }

    if (!p_filp_open || !p_kernel_write)
        return;

    f = p_filp_open(KSU_MARK_PATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (IS_ERR(f))
        return;

    p_kernel_write(f, msg, strlen(msg), &pos);
    p_kernel_write(f, "\n", 1, &pos);

    if (p_vfs_fsync)
        p_vfs_fsync(f, 0, 1);
    if (p_filp_close)
        p_filp_close(f, NULL);
}

void ksu_markf(const char *fmt, ...)
{
    char buf[192];
    va_list args;

    va_start(args, fmt);
    vscnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    ksu_mark(buf);
}
