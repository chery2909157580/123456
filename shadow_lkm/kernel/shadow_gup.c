// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_gup.c - intercept follow_page_pte so cross-process reads
 * (process_vm_readv, /proc/pid/mem, ptrace) resolve to the original page
 * even while the VA's live PTE points at the shadow.
 *
 * follow_page_pte(vma, address, pmd, flags, pgmap) -> struct page *
 *
 * We do not need real before/after fargs here.  The assembly stub wraps the
 * trampoline: before it we swap the leaf PTE to original (WITHOUT a TLB
 * flush, so the target's cached exec mapping stays on shadow), call the real
 * follow_page_pte, then restore the shadow PTE.  The struct page handed back
 * therefore describes the original PFN.
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/highmem.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "shadow.h"

#define SH_FOLL_WRITE 0x01

unsigned long shadow_fpt_tramp;
EXPORT_SYMBOL_GPL(shadow_fpt_tramp);

/*
 * State handed between the stub's before/after halves, living on the stub's
 * own stack frame (one per call, per CPU).  Kept small and POD.
 */
struct sh_gup_state {
    struct shadow_page *sp;
    pte_t *ptep;
    spinlock_t *ptl;
    u64 saved_pte;
    bool swapped;
};

/*
 * Locate the leaf PTE with the page-table lock held.
 * (shadow_pgtable.c keeps an identical private copy; duplicate here so the
 * GUP path does not take the module's global list lock in a hot path.)
 */
static pte_t *sh_pte_locked(struct mm_struct *mm, unsigned long va,
                            spinlock_t **ptl)
{
    pgd_t *pgd = pgd_offset(mm, va);
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;

    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return NULL;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return NULL;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud))
        return NULL;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_trans_huge(*pmd) || pmd_bad(*pmd))
        return NULL;
    return pte_offset_map_lock(mm, pmd, va, ptl);
}

/*
 * Before the real follow_page_pte: if this is a read of a tracked VA whose
 * PTE currently points at shadow, temporarily write the original PTE.
 * Return 0 in *st on success (stub calls after-half); nonzero to skip.
 *
 * shadow_fpt_before(vma, address, flags, struct sh_gup_state *st)
 */
noinline int shadow_fpt_before(void *vma, unsigned long address,
                               unsigned int flags, struct sh_gup_state *st)
{
    struct mm_struct *mm;
    struct shadow_page *sp;
    pte_t *ptep;
    spinlock_t *ptl;

    st->swapped = false;
    st->sp = NULL;
    if (flags & SH_FOLL_WRITE)
        return -1;

    mm = ((struct vm_area_struct *)vma)->vm_mm;
    if (!mm)
        return -1;

    sp = shadow_find_page(mm, address);
    if (!sp)
        return -1;
    if (sp->state != SH_STATE_SHADOW) {
        shadow_page_put(sp);
        return -1;
    }

    ptep = sh_pte_locked(mm, sp->va, &ptl);
    if (!ptep) {
        shadow_page_put(sp);
        return -1;
    }

    st->saved_pte = pte_val(*ptep);
    set_pte_at(mm, sp->va, ptep, __pte(sp->pte_original));
    /* intentionally no flush_tlb_page(): target keeps its exec TLB entry */
    pte_unmap_unlock(ptep, ptl);

    st->sp = sp;
    st->ptep = ptep;
    st->ptl = ptl;
    st->swapped = true;
    return 0;
}
EXPORT_SYMBOL_GPL(shadow_fpt_before);

/*
 * After the real follow_page_pte: restore the shadow PTE.
 * shadow_fpt_after(struct sh_gup_state *st)
 */
noinline void shadow_fpt_after(struct sh_gup_state *st)
{
    if (!st || !st->swapped || !st->sp)
        return;

    /* Restore the shadow PTE; the target's TLB still caches the exec mapping. */
    set_pte_at(st->sp->mm, st->sp->va, st->ptep, __pte(st->sp->pte_shadow));
    shadow_page_put(st->sp);
    st->swapped = false;
    st->sp = NULL;
}
EXPORT_SYMBOL_GPL(shadow_fpt_after);

void shadow_gup_init(void) { }
void shadow_gup_exit(void) { }
