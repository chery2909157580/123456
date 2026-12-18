// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_pgtable.c - page-table side of the read/execute split.
 *
 * PTE construction is attribute-preserving: we snapshot the original leaf
 * PTE and derive r--/--x/r-x variants by replacing only the PFN and the
 * AP/UXN permission bits, exactly like wxshadow's build_*_pte helpers.
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/cacheflush.h>

#include "shadow.h"

struct shadow_ksyms shadow_ksym;
LIST_HEAD(shadow_pages);
DEFINE_SPINLOCK(shadow_lock);

/* >0 while a fork (dup_mmap) window is open: installs must not interleave,
 * or the child inherits a shadow PTE whose page has no mapcount -> "Bad
 * page map" at exit.  Checked inside shadow_install_page (airtight). */
atomic_t shadow_fork_win = ATOMIC_INIT(0);
EXPORT_SYMBOL_GPL(shadow_fork_win);

#define SH_PTE_PFN_MASK 0x0000fffffffff000UL
#define SH_PTE_TO_PFN(p) (((unsigned long)(p) & SH_PTE_PFN_MASK) >> PAGE_SHIFT)

/*
 * Locate the leaf PTE for a user VA with its PT lock held.
 * Caller releases with pte_unmap_unlock(ptep, ptl).
 */
static pte_t *shadow_pte_locked(struct mm_struct *mm, unsigned long va,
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
 * Build a PTE from an attribute template + target PFN + permission prot.
 * Keeps the original PTE's memory attributes (attrindx, shareability, AF...)
 * while overriding PFN and AP[1:2]/UXN, matching wxshadow make_pte().
 */
u64 shadow_build_pte(unsigned long pfn, u64 attr_base, u64 prot)
{
    u64 e = attr_base;

    e &= ~SH_PTE_PFN_MASK;
    e &= ~(SH_PTE_USER | SH_PTE_RDONLY | SH_PTE_UXN);
    e |= (pfn << PAGE_SHIFT) & SH_PTE_PFN_MASK;
    e |= prot;
    e |= SH_PTE_VALID | SH_PTE_TYPE_PAGE | SH_PTE_AF;
    return e;
}

struct shadow_page *shadow_find_page(struct mm_struct *mm, unsigned long va)
{
    struct shadow_page *sp, *ret = NULL;

    va &= PAGE_MASK;
    spin_lock(&shadow_lock);
    list_for_each_entry(sp, &shadow_pages, list) {
        if (sp->mm == mm && sp->va == va && !sp->dead) {
            sp->refs++;
            ret = sp;
            break;
        }
    }
    spin_unlock(&shadow_lock);
    return ret;
}

void shadow_page_put(struct shadow_page *sp)
{
    bool free_it = false;

    if (!sp)
        return;
    spin_lock(&shadow_lock);
    if (--sp->refs == 0 && sp->dead)
        free_it = true;
    spin_unlock(&shadow_lock);
    if (free_it)
        shadow_free_page(sp);
}

void shadow_free_page(struct shadow_page *sp)
{
    if (!sp)
        return;
    if (sp->shadow_kva)
        __free_page(virt_to_page(sp->shadow_kva));
    kfree(sp);
}

static void shadow_flush_va(struct mm_struct *mm, unsigned long va)
{
    struct vm_area_struct *vma = find_vma(mm, va);

    if (vma)
        flush_tlb_page(vma, va);
}

/*
 * Install a shadow mapping for [va, va+PAGE).
 * The page starts in ORIGINAL (r--) state: readers see clean bytes; the first
 * instruction fetch faults and the fault handler flips to SHADOW_X.
 */
int shadow_install_page(struct mm_struct *mm, unsigned long va,
                        const void *patch, unsigned int len, unsigned int off)
{
    struct shadow_page *sp, *tmp;
    struct page *orig_page, *shadow_pg;
    pte_t *ptep;
    spinlock_t *ptl;
    u64 orig_val, attr_base;
    unsigned long pfn_orig, pfn_shadow;
    void *orig_kva;

    /* fork/exit windows must not see a fresh shadow PTE. */
    if (atomic_read(&shadow_fork_win))
        return -EBUSY;

    va &= PAGE_MASK;
    tmp = shadow_find_page(mm, va);
    if (tmp) {
        shadow_page_put(tmp);
        return -EEXIST;
    }
    if (len > PAGE_SIZE || off >= PAGE_SIZE || off + len > PAGE_SIZE)
        return -EINVAL;

    sp = kzalloc(sizeof(*sp), GFP_KERNEL);
    if (!sp)
        return -ENOMEM;
    shadow_pg = alloc_page(GFP_KERNEL);
    if (!shadow_pg) {
        kfree(sp);
        return -ENOMEM;
    }

    ptep = shadow_pte_locked(mm, va, &ptl);
    if (!ptep)
        goto err_pte;

    orig_val = pte_val(*ptep);
    if (!(orig_val & SH_PTE_VALID))
        goto err_pte_unlock;

    pfn_orig = SH_PTE_TO_PFN(orig_val);
    orig_page = pfn_to_page(pfn_orig);
    orig_kva = page_address(orig_page);
    if (!orig_kva)
        goto err_pte_unlock;

    /* Copy original bytes into shadow, then apply the hidden patch/BRK. */
    memcpy(page_address(shadow_pg), orig_kva, PAGE_SIZE);
    if (patch && len)
        memcpy((char *)page_address(shadow_pg) + off, patch, len);

    /* DIAG: read back what the shadow page actually contains at the patch
     * site.  Confirms the exec-path byte is really our patch, not stale/orig. */
    {
        u32 rb_orig = 0, rb_shadow = 0;
        memcpy(&rb_orig, (char *)orig_kva + off, 4);
        memcpy(&rb_shadow, (char *)page_address(shadow_pg) + off, 4);
        pr_info("shadow_lkm: PATCH_DIAG off=0x%x orig=%08x shadow=%08x want=%08x\n",
                off, rb_orig, rb_shadow,
                patch ? *(const u32 *)patch : 0);
    }

    /*
     * Clean dcache to PoU by KERNEL VA.  The target's user VA may not be
     * mapped in this process (cross-process install), so cleaning by user VA
     * would be a NOP.  Dcache is PIPT, so this cleans the same physical line
     * that instruction fetch via the target's user VA will read.
     */
    {
        unsigned long addr, end, kva = (unsigned long)page_address(shadow_pg);
        u64 ctr_el0, line_size;

        asm volatile("mrs %0, ctr_el0" : "=r"(ctr_el0));
        line_size = 4UL << ((ctr_el0 >> 16) & 0xf);
        end = kva + PAGE_SIZE;
        for (addr = kva & ~(line_size - 1); addr < end; addr += line_size)
            asm volatile("dc cvau, %0" : : "r"(addr) : "memory");
        asm volatile("dsb ish" : : : "memory");
        for (addr = kva & ~(line_size - 1); addr < end; addr += line_size)
            asm volatile("ic ivau, %0" : : "r"(addr) : "memory");
        asm volatile("dsb ish" : : : "memory");
        asm volatile("isb" : : : "memory");
    }

    /*
     * Attribute template is the ORIGINAL PTE with PFN and permission bits
     * stripped.  Derive all four states from it (wxshadow semantics).
     */
    attr_base = orig_val & ~SH_PTE_PFN_MASK;
    attr_base &= ~(SH_PTE_USER | SH_PTE_RDONLY | SH_PTE_UXN);
    attr_base |= SH_PTE_VALID | SH_PTE_TYPE_PAGE | SH_PTE_AF;

    pfn_shadow = page_to_pfn(shadow_pg);
    sp->mm = mm;
    sp->va = va;
    sp->pfn_original = pfn_orig;
    sp->pfn_shadow = pfn_shadow;
    sp->shadow_kva = page_address(shadow_pg);
    sp->pte_original = shadow_build_pte(pfn_orig, attr_base, SH_PROT_ORIGINAL);
    sp->pte_shadow   = shadow_build_pte(pfn_shadow, attr_base, SH_PROT_SHADOW);
    sp->pte_stepping = shadow_build_pte(pfn_orig, attr_base, SH_PROT_STEPPING);
    sp->pte_restore  = shadow_build_pte(pfn_orig, attr_base, SH_PROT_RESTORE);
    sp->state = SH_STATE_ORIGINAL;
    sp->stepping_task = NULL;
    sp->refs = 1;              /* list reference */
    sp->dead = false;
    sp->fork_paused = false;
    INIT_LIST_HEAD(&sp->list);

    /* Start with the hidden original (r--): reads see clean bytes. */
    set_pte_at(mm, va, ptep, __pte(sp->pte_original));
    pte_unmap_unlock(ptep, ptl);
    shadow_flush_va(mm, va);

    spin_lock(&shadow_lock);
    list_add(&sp->list, &shadow_pages);
    spin_unlock(&shadow_lock);

    pr_info("shadow_lkm: installed va=%lx mm=%px orig=%lx shadow=%lx\n",
            va, mm, pfn_orig, pfn_shadow);
    return 0;

err_pte_unlock:
    pte_unmap_unlock(ptep, ptl);
err_pte:
    __free_page(shadow_pg);
    kfree(sp);
    return -ENOENT;
}

/*
 * Flip a shadowed VA between ORIGINAL (r--) and SHADOW_X (--x).
 * Caller holds a ref on sp (from shadow_find_page).
 */
int shadow_switch_pte(struct shadow_page *sp, bool to_shadow)
{
    pte_t *ptep;
    spinlock_t *ptl;
    u64 val;
    int rc = 0;

    ptep = shadow_pte_locked(sp->mm, sp->va, &ptl);
    if (!ptep)
        return -ENOENT;

    spin_lock(&shadow_lock);
    if (sp->dead) {
        spin_unlock(&shadow_lock);
        pte_unmap_unlock(ptep, ptl);
        return -ESRCH;
    }
    val = to_shadow ? sp->pte_shadow : sp->pte_original;
    sp->state = to_shadow ? SH_STATE_SHADOW_X : SH_STATE_ORIGINAL;
    spin_unlock(&shadow_lock);

    set_pte_at(sp->mm, sp->va, ptep, __pte(val));
    pte_unmap_unlock(ptep, ptl);
    shadow_flush_va(sp->mm, sp->va);

    /* ROOT-CAUSE FIX 2026-12-18: on ORIGINAL -> SHADOW_X, the CPU's I-cache
     * can still hold the OLD instruction line fetched through the user VA
     * (flushing by kernel VA via ic ivau misses VIPT aliases).  The exec
     * fault then "succeeds" but refetch hits the stale line and executes the
     * original bytes -- which is why the suicide BL ran even though the PTE
     * pointed at the patched shadow page.  Invalidate ALL I-cache in the IS
     * domain (VA-independent) so the next fetch sees the shadow bytes. */
    if (to_shadow) {
        asm volatile("dsb ish" : : : "memory");
        asm volatile("ic ialluis" : : : "memory");
        asm volatile("dsb ish" : : : "memory");
        asm volatile("isb" : : : "memory");
    }
    return rc;
}

/* BRK -> STEPPING: map original r-x so the trapped instruction can retire. */
int shadow_begin_stepping(struct shadow_page *sp, struct task_struct *task)
{
    pte_t *ptep;
    spinlock_t *ptl;
    int rc = 0;

    ptep = shadow_pte_locked(sp->mm, sp->va, &ptl);
    if (!ptep)
        return -ENOENT;

    spin_lock(&shadow_lock);
    if (sp->dead || sp->state != SH_STATE_SHADOW_X) {
        rc = sp->dead ? -ESRCH : -EINVAL;
        spin_unlock(&shadow_lock);
        pte_unmap_unlock(ptep, ptl);
        return rc;
    }
    sp->state = SH_STATE_STEPPING;
    sp->stepping_task = task;
    spin_unlock(&shadow_lock);

    set_pte_at(sp->mm, sp->va, ptep, __pte(sp->pte_stepping));
    pte_unmap_unlock(ptep, ptl);
    shadow_flush_va(sp->mm, sp->va);
    return 0;
}

/* Single-step done -> SHADOW_X: restore --x patched mapping. */
int shadow_finish_stepping(struct shadow_page *sp, struct task_struct *task)
{
    pte_t *ptep;
    spinlock_t *ptl;
    int rc = 0;

    ptep = shadow_pte_locked(sp->mm, sp->va, &ptl);
    if (!ptep)
        return -ENOENT;

    spin_lock(&shadow_lock);
    if (sp->dead || sp->state != SH_STATE_STEPPING ||
        sp->stepping_task != task) {
        rc = -EINVAL;
        spin_unlock(&shadow_lock);
        pte_unmap_unlock(ptep, ptl);
        return rc;
    }
    sp->state = SH_STATE_SHADOW_X;
    sp->stepping_task = NULL;
    spin_unlock(&shadow_lock);

    set_pte_at(sp->mm, sp->va, ptep, __pte(sp->pte_shadow));
    pte_unmap_unlock(ptep, ptl);
    shadow_flush_va(sp->mm, sp->va);
    return 0;
}

/* Restore the original mapping and drop the list reference. */
static void shadow_teardown_page(struct shadow_page *sp)
{
    pte_t *ptep;
    spinlock_t *ptl;

    ptep = shadow_pte_locked(sp->mm, sp->va, &ptl);
    if (ptep) {
        set_pte_at(sp->mm, sp->va, ptep, __pte(sp->pte_restore));
        pte_unmap_unlock(ptep, ptl);
        shadow_flush_va(sp->mm, sp->va);
    }
    shadow_page_put(sp);       /* release list ref */
}

int shadow_release_page(struct shadow_page *sp)
{
    if (!sp)
        return -EINVAL;

    spin_lock(&shadow_lock);
    if (sp->dead) {
        spin_unlock(&shadow_lock);
        return -ESRCH;
    }
    list_del(&sp->list);
    sp->dead = true;
    spin_unlock(&shadow_lock);

    shadow_teardown_page(sp);  /* restore original PTE + drop list ref */
    return 0;
}

/*
 * fork() copies the parent's page tables.  If a shadow PFN is live at that
 * moment the child inherits it and rmap/RSS accounting becomes attached to
 * our private page, which later trips "Bad page map" on teardown.  Pause the
 * parent's shadow mappings back to the original r-- page before fork and
 * reactivate them afterwards, exactly like wxshadow's DORMANT fork pause.
 */
#define SH_FORK_BATCH 64

void shadow_fork_pause(struct mm_struct *mm)
{
    struct shadow_page *batch[SH_FORK_BATCH];
    struct shadow_page *sp;
    int nr = 0, i;

    if (!mm)
        return;

    atomic_inc(&shadow_fork_win);

    spin_lock(&shadow_lock);
    list_for_each_entry(sp, &shadow_pages, list) {
        if (nr >= SH_FORK_BATCH)
            break;
        if (sp->mm != mm || sp->dead || sp->fork_paused ||
            sp->state != SH_STATE_SHADOW_X)
            continue;
        sp->refs++;
        batch[nr++] = sp;
    }
    spin_unlock(&shadow_lock);

    for (i = 0; i < nr; i++) {
        if (shadow_switch_pte(batch[i], false) == 0) {
            spin_lock(&shadow_lock);
            batch[i]->fork_paused = true;
            spin_unlock(&shadow_lock);
        }
        shadow_page_put(batch[i]);
    }
}

void shadow_fork_resume(struct mm_struct *mm)
{
    struct shadow_page *batch[SH_FORK_BATCH];
    struct shadow_page *sp;
    int nr = 0, i;

    if (!mm)
        return;

    atomic_dec(&shadow_fork_win);

    spin_lock(&shadow_lock);
    list_for_each_entry(sp, &shadow_pages, list) {
        if (nr >= SH_FORK_BATCH)
            break;
        if (sp->mm != mm || sp->dead || !sp->fork_paused)
            continue;
        sp->refs++;
        batch[nr++] = sp;
    }
    spin_unlock(&shadow_lock);

    for (i = 0; i < nr; i++) {
        if (shadow_switch_pte(batch[i], true) == 0) {
            spin_lock(&shadow_lock);
            batch[i]->fork_paused = false;
            spin_unlock(&shadow_lock);
        }
        shadow_page_put(batch[i]);
    }
}

void shadow_teardown_mm(struct mm_struct *mm)
{
    struct shadow_page *sp, *tmp;

    spin_lock(&shadow_lock);
    list_for_each_entry_safe(sp, tmp, &shadow_pages, list) {
        if (sp->mm != mm)
            continue;
        list_del(&sp->list);
        sp->dead = true;
        spin_unlock(&shadow_lock);
        shadow_teardown_page(sp);
        spin_lock(&shadow_lock);
    }
    spin_unlock(&shadow_lock);
}

void shadow_teardown_all(void)
{
    struct shadow_page *sp, *tmp;

    spin_lock(&shadow_lock);
    list_for_each_entry_safe(sp, tmp, &shadow_pages, list) {
        list_del(&sp->list);
        sp->dead = true;
        spin_unlock(&shadow_lock);
        shadow_teardown_page(sp);
        spin_lock(&shadow_lock);
    }
    spin_unlock(&shadow_lock);
}
