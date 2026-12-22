#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 5, 0)
#include "rules_modern.inc"
#else
#include "rules_stub54.inc"
#endif
