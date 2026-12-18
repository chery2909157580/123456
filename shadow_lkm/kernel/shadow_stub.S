/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Entry stubs for hk_inline_hook_stub().  PAC-safe: each stub runs with the
 * target's SP/LR untouched, saves argument registers, calls a C decision
 * helper, and either consumes (returns directly) or jumps to the trampoline
 * that replays the original function entry.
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
/* do_page_fault(far, esr, regs): 0 = consume, !0 = call original.      */
	.globl	shadow_df_stub
	.type	shadow_df_stub, %function
shadow_df_stub:
	SH_SAVE_ARGS
	bl	shadow_df_before
	cmp	w0, #0
	b.ne	.Ldf_orig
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
/* follow_page_pte(vma, address, pmd, flags, pgmap) -> struct page *     */
/* frame: [0..152] saved args, [160..] sh_gup_state, [200] ret, [204] rc  */
	.globl	shadow_fpt_stub
	.type	shadow_fpt_stub, %function
shadow_fpt_stub:
	SH_SAVE_ARGS
	/* before(vma=x0, address=x1, flags=x3, &state=x2) */
	ldr	x2, [sp, #24]          /* original flags (x3) */
	add	x3, sp, #160           /* &state */
	bl	shadow_fpt_before
	str	w0, [sp, #204]
	SH_RESTORE_ARGS
	ldr	x16, =shadow_fpt_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #200]         /* save returned struct page * */
	add	x0, sp, #160
	bl	shadow_fpt_after
	ldr	x0, [sp, #200]
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_fpt_stub, . - shadow_fpt_stub

/* ------------------------------------------------------------------ */
/* exit_mmap(mm) - void, before helper restores all shadow PTEs for mm.  */
	.globl	shadow_exit_mmap_stub
	.type	shadow_exit_mmap_stub, %function
shadow_exit_mmap_stub:
	SH_SAVE_ARGS
	ldr	x0, [sp, #0]           /* mm */
	bl	shadow_exit_mmap_before
	SH_RESTORE_ARGS
	ldr	x16, =shadow_exit_mmap_tramp
	ldr	x16, [x16]
	blr	x16
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_exit_mmap_stub, . - shadow_exit_mmap_stub

/* ------------------------------------------------------------------ */
/* dup_mmap(mm, oldmm) -> int - before helper restores parent's shadow    */
/* PTEs so the child never inherits a shadow PFN.                         */
	.globl	shadow_dup_stub
	.type	shadow_dup_stub, %function
shadow_dup_stub:
	SH_SAVE_ARGS
	ldr	x0, [sp, #8]           /* oldmm (parent) */
	bl	shadow_dup_before
	SH_RESTORE_ARGS
	ldr	x16, =shadow_dup_tramp
	ldr	x16, [x16]
	blr	x16
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_dup_stub, . - shadow_dup_stub

/* ------------------------------------------------------------------ */
/* brk_handler(far, esr, regs): 0 = consume, !0 = call original.         */
	.globl	shadow_brk_stub
	.type	shadow_brk_stub, %function
shadow_brk_stub:
	SH_SAVE_ARGS
	bl	shadow_brk_before
	cmp	w0, #0
	b.ne	.Lbrk_orig
	mov	w0, #0
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
.Lbrk_orig:
	SH_RESTORE_ARGS
	ldr	x16, =shadow_brk_tramp
	ldr	x16, [x16]
	blr	x16
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_brk_stub, . - shadow_brk_stub

/* ------------------------------------------------------------------ */
/* single_step_handler(far, esr, regs): 0 = consume, !0 = original.      */
	.globl	shadow_step_stub
	.type	shadow_step_stub, %function
shadow_step_stub:
	SH_SAVE_ARGS
	bl	shadow_step_before
	cmp	w0, #0
	b.ne	.Lstep_orig
	mov	w0, #0
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
.Lstep_orig:
	SH_RESTORE_ARGS
	ldr	x16, =shadow_step_tramp
	ldr	x16, [x16]
	blr	x16
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_step_stub, . - shadow_step_stub

/* ------------------------------------------------------------------ */
/* handle_mm_fault(vma=x0, address=x1, flags=x2) -> vm_fault_t (w0).
 * before(vma, address, flags, &state) records a candidate; then the real
 * handle_mm_fault runs (PTE becomes valid); after(&state, ret) installs the
 * shadow NOP.  frame: [0..152] saved args, [160..] sh_mm_state, [200] ret.
 */
	.globl	shadow_mm_stub
	.type	shadow_mm_stub, %function
shadow_mm_stub:
	SH_SAVE_ARGS
	add	x3, sp, #160         /* &state */
	bl	shadow_mm_before
	SH_RESTORE_ARGS
	ldr	x16, =shadow_mm_tramp
	ldr	x16, [x16]
	blr	x16
	str	w0, [sp, #200]        /* save vm_fault_t */
	add	x0, sp, #160          /* &state */
	ldr	w1, [sp, #200]        /* ret */
	bl	shadow_mm_after
	ldr	w0, [sp, #200]        /* restore return value */
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_mm_stub, . - shadow_mm_stub

/* ------------------------------------------------------------------ */
/* copy_process(clone_flags, ...) -> task_struct *                     */
/* Pause the parent's shadow PTEs around the mm copy, then resume them.  */
/* frame: [160] paused flag, [200] returned task                        */
	.globl	shadow_copy_stub
	.type	shadow_copy_stub, %function
shadow_copy_stub:
	SH_SAVE_ARGS
	ldr	x0, [sp, #0]           /* clone_flags */
	bl	shadow_copy_before
	str	w0, [sp, #160]
	SH_RESTORE_ARGS
	ldr	x16, =shadow_copy_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #200]         /* returned task_struct * */
	ldr	x0, [sp, #0]           /* clone_flags */
	ldr	w1, [sp, #160]         /* paused flag */
	bl	shadow_copy_after
	ldr	x0, [sp, #200]
	ldr	x30, [sp, #152]
	add	sp, sp, #208
	ret
	.size	shadow_copy_stub, . - shadow_copy_stub
