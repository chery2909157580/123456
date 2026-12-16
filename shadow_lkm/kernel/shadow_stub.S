/* SPDX-License-Identifier: GPL-2.0 */
/*
 * shadow_stub.S - entry stubs for hk_inline_hook_stub().
 *
 * Each stub runs with the target's SP/LR untouched.  It saves the argument
 * registers, calls the C decision helper, and either consumes the fault
 * (returns a value directly) or jumps to the trampoline that replays the
 * original function entry (PAC-safe).  LR is restored before every return.
 */

	.text

	.macro SH_SAVE_ARGS
	sub	sp, sp, #208
	stp	x0,  x1,  [sp, #0]
	stp	x2,  x3,  [sp, #16]
	stp	x4,  x5,  [sp, #32]
	stp	x6,  x7,  [sp, #48]
	stp	x8,  x9,  [sp, #64]
	stp	x10, x11, [sp, #80]
	stp	x12, x13, [sp, #96]
	stp	x14, x15, [sp, #112]
	stp	x16, x17, [sp, #128]
	stp	x18, x30, [sp, #144]
	.endm

	.macro SH_RESTORE_ARGS
	ldp	x0,  x1,  [sp, #0]
	ldp	x2,  x3,  [sp, #16]
	ldp	x4,  x5,  [sp, #32]
	ldp	x6,  x7,  [sp, #48]
	ldp	x8,  x9,  [sp, #64]
	ldp	x10, x11, [sp, #80]
	ldp	x12, x13, [sp, #96]
	ldp	x14, x15, [sp, #112]
	ldp	x16, x17, [sp, #128]
	ldp	x18, x30, [sp, #144]
	.endm

/* ------------------------------------------------------------------ */
/* do_page_fault(unsigned long far, unsigned int esr, struct pt_regs *regs)
 *   shadow_df_before(far, esr, regs) -> 0 = consume (return 0), 1 = call orig
 */
	.globl	shadow_df_stub
	.type	shadow_df_stub, %function
shadow_df_stub:
	SH_SAVE_ARGS
	bl	shadow_df_before
	cmp	w0, #0
	b.ne	.Ldf_orig
	/* consumed: return 0 */
	mov	w0, #0
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
.Ldf_orig:
	SH_RESTORE_ARGS
	ldr	x16, =shadow_df_tramp
	ldr	x16, [x16]
	blr	x16
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_df_stub, . - shadow_df_stub

/* ------------------------------------------------------------------ */
/* follow_page_pte(vma, address, pmd, flags, pgmap) -> struct page *
 *   frame layout: [0..144] saved args, [160..] sh_gup_state (40 bytes)
 *   shadow_fpt_before(vma, address, flags, &state) -> 0 = swapped
 *   call original
 *   shadow_fpt_after(&state)
 */
	.globl	shadow_fpt_stub
	.type	shadow_fpt_stub, %function
shadow_fpt_stub:
	SH_SAVE_ARGS
	add	x3, sp, #160
	mov	x2, x3                 /* 4th arg of before = &state (x3 was flags) */
	/* before args: x0=vma, x1=address, x2=flags, x3=&state.
	 * Rebuild: original flags is at [sp,#24] (x3 slot). */
	ldr	x2, [sp, #24]
	add	x3, sp, #160
	bl	shadow_fpt_before
	str	w0, [sp, #204]         /* remember before result */

	SH_RESTORE_ARGS
	ldr	x16, =shadow_fpt_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #200]         /* save struct page* return */

	add	x0, sp, #160
	bl	shadow_fpt_after

	ldr	x0, [sp, #200]         /* restore return value */
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_fpt_stub, . - shadow_fpt_stub

/* trampoline slots shadow_df_tramp / shadow_fpt_tramp are defined in C
 * (shadow_fault.c / shadow_gup.c) and filled by hk_inline_hook_stub(). */
