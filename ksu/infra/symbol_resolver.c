/* Symbol resolution by kprobe.
 *
 * kallsyms_lookup_name(), kallsyms_on_each_symbol() and
 * kallsyms_lookup_size_offset() are all unexported on this kernel, and
 * kptr_restrict=2 zeroes /proc/kallsyms even for root. register_kprobe() is
 * exported and resolves names internally, so it is the only way left to turn a
 * symbol name into an address - works for functions, not for data.
 */
#include <linux/types.h>
#include <linux/compiler.h>

#include "infra/symbol_resolver.h"
#include "infra/kprobe_lookup.h"
#include "infra/kcall.h"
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

/*
 * kallsyms_lookup_name() is unexported but it is still a normal text symbol,
 * so a throw-away kprobe can hand us its address.  Calling it lets us resolve
 * data symbols too (sys_call_table, kimage_voffset, ...), which register_kprobe
 * cannot do because it only accepts kernel text addresses.
 */
unsigned long ksu_lookup_kln(const char *symbol_name)
{
    static unsigned long kln;
    unsigned long fn;

    if (!symbol_name)
        return 0;

    fn = READ_ONCE(kln);
    if (!fn) {
        fn = ksu_kprobe_lookup("kallsyms_lookup_name");
        if (!fn) {
            pr_err("kln: kallsyms_lookup_name not found\n");
            return 0;
        }
        WRITE_ONCE(kln, fn);
    }

    return ksu_kcall((void *)fn, (unsigned long)symbol_name, 0, 0, 0, 0);
}
