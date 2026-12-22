/* RMX3361 5.4 vendor kernel: there is no way to write kernel text.
 *
 * phys_from_virt() needs init_mm (not exported), the fixmap poke needs
 * __set_fixmap() (not exported), the cache maintenance needs
 * __flush_dcache_area() (not exported), and aarch64_insn_write()/set_memory_rw()/
 * text_poke() are not exported either. Everything that used to patch text or
 * rodata (LSM hook slots, sys_call_table) therefore falls back to kprobes.
 */
#ifdef __aarch64__

#include "../patch_memory.h"
#include "klog.h" // IWYU pragma: keep

unsigned long phys_from_virt(unsigned long addr, int *err)
{
    (void)addr;
    *err = -EOPNOTSUPP;
    return 0;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
    (void)dst;
    (void)src;
    (void)len;
    (void)flags;
    return -EOPNOTSUPP;
}

#endif
