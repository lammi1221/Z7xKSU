#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/stddef.h>

static int __init tst_init(void)
{
    /* 真机 5.4.281-qgki-g7c719d840c5e 的布局校验。
     * 不匹配就让编译直接失败，避免再拿错误头文件去 insmod 看门狗。 */
    BUILD_BUG_ON(offsetof(struct inode, i_fsnotify_marks) != 0x278);
    BUILD_BUG_ON(sizeof(struct module) != 0x3c0);
    pr_info("z7xtest: init ok, inode.i_fsnotify_marks=%#lx sizeof(module)=%#lx\n",
            (unsigned long)offsetof(struct inode, i_fsnotify_marks),
            (unsigned long)sizeof(struct module));
    return 0;
}

static void __exit tst_exit(void)
{
    pr_info("z7xtest: exit\n");
}

module_init(tst_init);
module_exit(tst_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("z7x insmod smoke test");
