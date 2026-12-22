#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 5, 0)
#include "sepolicy_modern.inc"
#else
#include "sepolicy_stub54.inc"
#endif
