/* RMX3361 5.4 vendor kernel: selinux_blob_sizes is not exported, so the SELinux
 * inode/superblock blob offsets cannot be computed. Nothing critical depends on
 * them here (the kernel is kept permissive), so report "no blob".
 */
#include <linux/types.h>
#include <linux/fs.h>

#include "selinux/selinux.h"
#include "klog.h" // IWYU pragma: keep

struct inode_security_struct *ksu_selinux_inode(const struct inode *inode)
{
    (void)inode;
    return NULL;
}

struct superblock_security_struct *ksu_selinux_superblock(const struct super_block *sb)
{
    (void)sb;
    return NULL;
}
