#ifndef __KSU_KMK_H
#define __KSU_KMK_H

#include <linux/types.h>

/* Append a line to /data/local/tmp/ksu_boot.log and fsync it, so the marker
 * survives a kernel panic. */
void __nocfi ksu_mark(const char *msg);
void ksu_markf(const char *fmt, ...);

#endif
