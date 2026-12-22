/*
 * 5.4 permanent syscall gate.
 *
 * On this kernel sys_call_table[] points at the CFI jump-table (cfi_jt)
 * slots, and oplus_invoke_syscall() verifies the slot address against the
 * syscall function type's jump-table range before calling it.  We keep the
 * table entry intact and rewrite the slot's single "b" instruction to branch
 * to this gate.  The gate is copied into a permanent executable vmalloc page
 * (above the kernel image, within branch range of the slots) and is never
 * freed on module unload, so syscalls that raced with unload can never run
 * unmapped module text.
 *
 * The gate is raw assembly because it must be position independent and must
 * not carry any reference to module data.  The literal at
 * ksu54_gate_template_lit is patched with the per-syscall context pointer
 * before the copy starts being used.
 */
	.section .rodata.ksu54_gate_template,"a"
	.p2align 3
	.global ksu54_gate_template_start
	.type ksu54_gate_template_start, %object
ksu54_gate_template_start:
	stp	x29, x30, [sp, #-32]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	mov	x19, x0			/* regs */
	ldr	x20, ksu54_gate_template_lit
1:	ldxr	w9, [x20]
	add	w9, w9, #1
	stxr	w10, w9, [x20]
	cbnz	w10, 1b
	dmb	ish
	ldr	x9, [x20, #8]		/* fn */
	cbz	x9, 2f
	mov	x0, x19
	blr	x9
	b	3f
2:	dmb	ish
4:	ldxr	w9, [x20]
	sub	w9, w9, #1
	stxr	w10, w9, [x20]
	cbnz	w10, 4b
	ldr	x9, [x20, #16]		/* orig */
	mov	x0, x19
	blr	x9
	b	5f
3:	dmb	ish
6:	ldxr	w9, [x20]
	sub	w9, w9, #1
	stxr	w10, w9, [x20]
	cbnz	w10, 6b
5:	ldp	x19, x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
	.p2align 3
	.global ksu54_gate_template_lit
	.type ksu54_gate_template_lit, %object
ksu54_gate_template_lit:
	.quad	0
	.global ksu54_gate_template_end
	.type ksu54_gate_template_end, %object
ksu54_gate_template_end:

/*
 * unsigned long ksu54_call9(void *fn, const unsigned long *args)
 * args[0..7] in x0..x7 and args[8] on the stack, matching __vmalloc_node_range()
 * which is not exported on this kernel.
 */
	.text
	.p2align 2
	.global ksu54_call9
	.type ksu54_call9, %function
ksu54_call9:
	stp	x29, x30, [sp, #-32]!
	mov	x29, sp
	stp	x19, x20, [sp, #16]
	mov	x19, x0
	mov	x20, x1
	sub	sp, sp, #16
	ldr	x9, [x20, #64]
	str	x9, [sp]
	ldp	x0, x1, [x20, #0]
	ldp	x2, x3, [x20, #16]
	ldp	x4, x5, [x20, #32]
	ldp	x6, x7, [x20, #48]
	blr	x19
	add	sp, sp, #16
	ldp	x19, x20, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
	.size ksu54_call9, .-ksu54_call9
