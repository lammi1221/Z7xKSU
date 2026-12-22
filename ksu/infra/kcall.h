/* Raw AAPCS64 indirect call that bypasses Clang CFI instrumentation.
 *
 * Functions resolved at runtime through kallsyms_lookup_name() are real entry
 * points, not CFI jump slots, so a normal C call through a function pointer
 * would fail the compiler's CFI check.  The Z7 5.4 port uses the same inline
 * asm trampoline for exactly this reason.
 */
#ifndef __KSU_KCALL_H
#define __KSU_KCALL_H

#include <linux/types.h>

#if defined(__aarch64__)
static inline unsigned long ksu_kcall(void *fn, unsigned long a0, unsigned long a1,
                                      unsigned long a2, unsigned long a3, unsigned long a4)
{
    register unsigned long x0 asm("x0") = a0;
    register unsigned long x1 asm("x1") = a1;
    register unsigned long x2 asm("x2") = a2;
    register unsigned long x3 asm("x3") = a3;
    register unsigned long x4 asm("x4") = a4;
    register unsigned long x9 asm("x9") = (unsigned long)fn;

    asm volatile("mov x8, x9\n\tblr x8"
                 : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x9)
                 :
                 : "x5", "x6", "x7", "x8", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
                   "x17", "lr", "cc", "memory");
    return x0;
}
#else
static inline unsigned long ksu_kcall(void *fn, unsigned long a0, unsigned long a1,
                                      unsigned long a2, unsigned long a3, unsigned long a4)
{
    unsigned long (*f)(unsigned long, unsigned long, unsigned long, unsigned long, unsigned long) = fn;

    return f(a0, a1, a2, a3, a4);
}
#endif

#endif
