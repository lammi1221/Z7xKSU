#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 5, 0)
#include "selinux_hide_modern.inc"
#else
#include "selinux_hide_stub54.inc"
#endif
