/* arm64 5.4 vendor kernel text/rodata patching.
 *
 * Ported from the Z7 5.4 vendor port.  sys_call_table lives in the kernel
 * image, which is mapped read-only; we translate the virtual address through
 * kimage_voffset, temporarily map the physical page at FIX_TEXT_POKE0 with the
 * resolved __set_fixmap(), write with probe_kernel_write() while all CPUs are
 * stopped, then drop the mapping and flush the caches.
 *
 * kimage_voffset / __set_fixmap / __flush_* are not exported on this kernel,
 * so they are resolved once at init through kallsyms_lookup_name().
 */
#ifdef __aarch64__

#include "../patch_memory.h"

#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/stop_machine.h>
#include <linux/uaccess.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm-generic/fixmap.h>
#include <asm/pgtable.h>
#include <asm/barrier.h>

#include "infra/kcall.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep

static unsigned long ksu_kimage_voffset_addr;
static unsigned long ksu_set_fixmap_fn;
static unsigned long ksu_flush_icache_fn;
static unsigned long ksu_flush_dcache_fn;

void ksu_patch_memory_init(void)
{
    ksu_kimage_voffset_addr = ksu_lookup_kln("kimage_voffset");
    ksu_set_fixmap_fn = ksu_lookup_kln("__set_fixmap");
    ksu_flush_icache_fn = ksu_lookup_kln("__flush_icache_range");
    ksu_flush_dcache_fn = ksu_lookup_kln("__flush_dcache_area");

    pr_info("patch_memory: kimage_voffset=%px set_fixmap=%px flush_ic=%px flush_dc=%px\n",
            (void *)ksu_kimage_voffset_addr, (void *)ksu_set_fixmap_fn,
            (void *)ksu_flush_icache_fn, (void *)ksu_flush_dcache_fn);
}

unsigned long phys_from_virt(unsigned long addr, int *err)
{
    unsigned long voffset;

    if (!ksu_kimage_voffset_addr) {
        *err = -ENOENT;
        return 0;
    }

    /* Value of the kernel's kimage_voffset, i.e. virt - phys for the image. */
    voffset = READ_ONCE(*(unsigned long *)ksu_kimage_voffset_addr);
    if (!voffset) {
        *err = -ENOENT;
        return 0;
    }

    *err = 0;
    return addr - voffset;
}

struct patch_text_info {
    void *dst;
    void *src;
    size_t len;
    atomic_t cpu_count;
    int flags;
};

/* Runs under stop_machine(); must not sleep. */
static int ksu_patch_text_nosync(void *dst, void *src, size_t len, int flags)
{
    unsigned long p = (unsigned long)dst;
    unsigned long phy;
    void *map;
    int phy_err;
    long ret;

    if (!ksu_set_fixmap_fn)
        return -EOPNOTSUPP;

    phy = phys_from_virt(p, &phy_err);
    if (phy_err) {
        pr_err("patch_memory: no phy addr for 0x%lx (err=%d)\n", p, phy_err);
        return phy_err;
    }

    ksu_kcall((void *)ksu_set_fixmap_fn, FIX_TEXT_POKE0, phy,
              (unsigned long)pgprot_val(PAGE_KERNEL), 0, 0);
    map = (void *)(fix_to_virt(FIX_TEXT_POKE0) + (phy & ~PAGE_MASK));
    ret = probe_kernel_write(map, src, len);
    ksu_kcall((void *)ksu_set_fixmap_fn, FIX_TEXT_POKE0, 0, 0, 0, 0);

    if (!ret) {
        if ((flags & KSU_PATCH_TEXT_FLUSH_ICACHE) && ksu_flush_icache_fn)
            ksu_kcall((void *)ksu_flush_icache_fn, p, p + len, 0, 0, 0);
        if ((flags & KSU_PATCH_TEXT_FLUSH_DCACHE) && ksu_flush_dcache_fn)
            ksu_kcall((void *)ksu_flush_dcache_fn, p, len, 0, 0, 0);
    }

    return (int)ret;
}

static int ksu_patch_text_cb(void *arg)
{
    struct patch_text_info *pp = arg;
    int ret = 0;

    /* The last CPU to arrive becomes the master and does the write. */
    if (atomic_inc_return(&pp->cpu_count) == num_online_cpus()) {
        ret = ksu_patch_text_nosync(pp->dst, pp->src, pp->len, pp->flags);
        atomic_inc(&pp->cpu_count);
    } else {
        while (atomic_read(&pp->cpu_count) <= num_online_cpus())
            cpu_relax();
        isb();
    }

    return ret;
}

int ksu_patch_text(void *dst, void *src, size_t len, int flags)
{
    struct patch_text_info info = {
        .dst = dst,
        .src = src,
        .len = len,
        .cpu_count = ATOMIC_INIT(0),
        .flags = flags,
    };
    int ret;

    ret = stop_machine(ksu_patch_text_cb, &info, cpu_online_mask);
    if (ret)
        pr_err("patch_memory: patch 0x%lx failed: %d\n", (unsigned long)dst, ret);
    return ret;
}

#endif
