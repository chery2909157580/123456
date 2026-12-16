// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_gup.c - intercept follow_page_pte so cross-process reads
 * (process_vm_readv, /proc/pid/mem, ptrace) resolve to the ORIGINAL page
 * even while the VA's live PTE points at shadow.
 *
 * before: swap the leaf PTE from SHADOW_X (--x) to the hidden original (r--)
 *         WITHOUT a TLB flush, so the target's cached exec mapping stays.
 * after:  re-walk the leaf PTE and restore the shadow PTE.  We deliberately
 *         do NOT cache the pte_t* across the original call: pte_offset_map()
 *         pointers are only valid while the PT lock is held (a UAF in v0).
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "shadow.h"

#define SH_FOLL_WRITE 0x01

unsigned long shadow_fpt_tramp;
EXPORT_SYMBOL_GPL(shadow_fpt_tramp);

/* State passed between the stub's before/after halves, on the stub stack. */
struct sh_gup_state {
    struct shadow_page *sp;
    unsigned long va;
    bool swapped;
};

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
 * shadow_fpt_before(vma, address, flags, struct sh_gup_state *st)
 * Returns 0 if a swap was performed (after half will restore), else nonzero.
 */
noinline int shadow_fpt_before(void *vma, unsigned long address,
                               unsigned int flags, struct sh_gup_state *st)
{
    struct mm_struct *mm;
    struct shadow_page *sp;
    pte_t *ptep;
    spinlock_t *ptl;
    enum shadow_page_state stt;

    st->swapped = false;
    st->sp = NULL;
    st->va = address & PAGE_MASK;

    if (flags & SH_FOLL_WRITE)
        return -1;

    mm = ((struct vm_area_struct *)vma)->vm_mm;
    if (!mm)
        return -1;

    sp = shadow_find_page(mm, st->va);
    if (!sp)
        return -1;

    spin_lock(&shadow_lock);
    stt = sp->state;
    if (sp->fork_paused) {
        spin_unlock(&shadow_lock);
        shadow_page_put(sp);
        return -1;
    }
    spin_unlock(&shadow_lock);
    if (stt != SH_STATE_SHADOW_X) {
        shadow_page_put(sp);
        return -1;
    }

    ptep = sh_pte_locked(mm, st->va, &ptl);
    if (!ptep) {
        shadow_page_put(sp);
        return -1;
    }
    /* write hidden original, no flush: target keeps cached --x exec entry */
    set_pte_at(mm, st->va, ptep, __pte(sp->pte_original));
    pte_unmap_unlock(ptep, ptl);

    st->sp = sp;                   /* ref held from find_page */
    st->swapped = true;
    return 0;
}
EXPORT_SYMBOL_GPL(shadow_fpt_before);

/*
 * shadow_fpt_after(struct sh_gup_state *st)
 * Re-walk the PTE (do not reuse a stale pointer) and restore SHADOW_X.
 */
noinline void shadow_fpt_after(struct sh_gup_state *st)
{
    struct shadow_page *sp;
    pte_t *ptep;
    spinlock_t *ptl;
    enum shadow_page_state stt;

    if (!st || !st->swapped || !st->sp)
        return;

    sp = st->sp;
    spin_lock(&shadow_lock);
    stt = sp->state;
    spin_unlock(&shadow_lock);

    if (!sp->dead && stt == SH_STATE_SHADOW_X) {
        ptep = sh_pte_locked(sp->mm, sp->va, &ptl);
        if (ptep) {
            set_pte_at(sp->mm, sp->va, ptep, __pte(sp->pte_shadow));
            pte_unmap_unlock(ptep, ptl);
        }
    }
    shadow_page_put(sp);
    st->swapped = false;
    st->sp = NULL;
}
EXPORT_SYMBOL_GPL(shadow_fpt_after);

void shadow_gup_init(void) { }
void shadow_gup_exit(void) { }
