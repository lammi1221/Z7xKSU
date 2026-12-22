#include <linux/module.h>
#include <linux/kernel.h>

static int __init tst_init(void)
{
    pr_info("z7xtest: init ok\n");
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
