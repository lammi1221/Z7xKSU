/* Symbol resolution by kprobe.
 *
 * kallsyms_lookup_name(), kallsyms_on_each_symbol() and
 * kallsyms_lookup_size_offset() are all unexported on this kernel, and
 * kptr_restrict=2 zeroes /proc/kallsyms even for root. register_kprobe() is
 * exported and resolves names internally, so it is the only way left to turn a
 * symbol name into an address - works for functions, not for data.
 */
#include <linux/types.h>

#include "infra/symbol_resolver.h"
#include "infra/kprobe_lookup.h"
#include "klog.h" // IWYU pragma: keep

void *ksu_resolve_symbol_for_functable_hook(const char *symbol_name)
{
    return (void *)ksu_kprobe_lookup(symbol_name);
}

unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
    return ksu_kprobe_lookup(symbol_name);
}

int ksu_lookup_kernel_symbols(const char *const *names, unsigned long *addrs, u32 count)
{
    u32 i;

    for (i = 0; i < count; i++)
        addrs[i] = ksu_kprobe_lookup(names[i]);

    return 0;
}

void ksu_init_symbol_resolver(void)
{
    pr_info("symbol resolver: kprobe mode\n");
}
