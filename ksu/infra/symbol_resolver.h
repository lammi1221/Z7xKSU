#ifndef __KSU_SYMBOL_RESOLVER_H
#define __KSU_SYMBOL_RESOLVER_H

#include <linux/types.h>

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name);
unsigned long find_kernel_symbol_exact(const char *symbol_name);
int ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count);
void ksu_init_symbol_resolver();

/*
 * Resolve any kernel symbol (function or data) by calling the real
 * kallsyms_lookup_name(), whose address is itself found through a throw-away
 * kprobe.  Only valid in process context (module init), never from a hook.
 */
unsigned long ksu_lookup_kln(const char *symbol_name);

#endif
