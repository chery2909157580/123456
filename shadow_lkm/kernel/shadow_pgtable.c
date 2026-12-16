// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_pgtable.c - page table side of the read/execute split.
 *
 * PFN extraction uses the AArch64 stage-1 PTE address mask [47:12].
 * Mappings are installed with the kernel's own set_pte_at() so the
 * attribute/affinity bits of the original PTE are preserved.
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/highmem.h>
#include <linux/sched.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "shadow.h"

struct shadow_ksyms shadow_ksym;
LIST_HEAD(shadow_pages);
DEFINE_SPINLOCK(shadow_lock);

/* AArch64 PTE [47:12] -> PFN. */
#define SH_PTE_PFN_MASK 0x0000fffffffff000UL
#define SH_PTE_TO_PFN(p) (((unsigned long)(p) & SH_PTE_PFN_MASK) >> PAGE_SHIFT)

/*
 * Locate the leaf PTE for a user VA and return it with its PT lock held.
 * Caller must release with pte_unmap_unlock(ptep, ptl).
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

struct shadow_page *shadow_find_page(struct mm_struct *mm, unsigned long va)
{
    struct shadow_page *sp, *ret = NULL;

    va &= SHADOW_PAGE_MASK;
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
    if (!sp)
        return;
    spin_lock(&shadow_lock);
    if (--sp->refs == 0 && sp->dead) {
        spin_unlock(&shadow_lock);
        shadow_free_page(sp);
        return;
    }
    spin_unlock(&shadow_lock);
}

void shadow_free_page(struct shadow_page *sp)
{
    if (!sp)
        return;
    if (sp->shadow_kva) {
        struct page *p = virt_to_page(sp->shadow_kva);

        if (p && !PageCompound(p))
            __free_page(p);
    }
    kfree(sp);
}

/*
 * Build a PTE for a target PFN, mirroring wxshadow's make_pte():
 *   prot = SH_PTE_USER|SH_PTE_RDONLY|SH_PTE_UXN  -> r-- (original)
 *   prot = SH_PTE_USER|SH_PTE_RDONLY             -> r-x (stepping)
 *   prot = 0                                     -> --x (shadow)
 * Attributes VALID|TYPE_PAGE|AF|SHARED|NG|ATTRINDX_NORMAL are always set.
 */
#define SH_ATTRINDX_NORMAL (0UL << 2)
u64 shadow_build_pte(unsigned long pfn, u64 prot)
{
    u64 entry = (pfn << PAGE_SHIFT) & SH_PTE_PFN_MASK;

    entry |= prot;
    entry |= SH_PTE_VALID | SH_PTE_TYPE_PAGE | SH_PTE_AF |
             SH_PTE_SHARED | SH_PTE_NG | SH_ATTRINDX_NORMAL;
    return entry;
}

int shadow_write_patch(struct shadow_page *sp, const void *src,
                       unsigned int off, unsigned int len)
{
    if (!sp || !sp->shadow_kva)
        return -EINVAL;
    if (off >= SHADOW_PAGE_SIZE || len > SHADOW_PAGE_SIZE - off)
        return -EINVAL;
    memcpy(sp->shadow_kva + off, src, len);
    /* Make the new instructions visible to the I-cache. */
    flush_icache_range((unsigned long)sp->shadow_kva + off,
                       (unsigned long)sp->shadow_kva + off + len);
    return 0;
}

/*
 * Establish a shadow mapping for [va, va+PAGE).
 * 1. find original PTE, snapshot it
 * 2. allocate a page, copy original bytes, apply caller's patch
 * 3. leave the PTE in original/r-- state; the fault handler will flip it
 */
int shadow_install_page(struct mm_struct *mm, unsigned long va,
                        const void *patch, unsigned int len, unsigned int off)
{
    struct shadow_page *sp;
    struct page *orig_page, *shadow_pg;
    pte_t *ptep;
    spinlock_t *ptl;
    u64 orig_val, orig_pte, shadow_pte;
    unsigned long pfn_shadow;
    unsigned long pfn_orig;
    void *orig_kva;
    int ret = 0;

    va &= SHADOW_PAGE_MASK;
    {
        struct shadow_page *tmp = shadow_find_page(mm, va);
        if (tmp) {
            shadow_page_put(tmp);
            return -EEXIST;
        }
    }

    sp = kzalloc(sizeof(*sp), GFP_KERNEL);
    if (!sp)
        return -ENOMEM;

    shadow_pg = alloc_page(GFP_KERNEL);
    if (!shadow_pg) {
        kfree(sp);
        return -ENOMEM;
    }

    ptep = shadow_pte_locked(mm, va, &ptl);
    if (!ptep) {
        __free_page(shadow_pg);
        kfree(sp);
        return -ENOENT;
    }

    orig_val = pte_val(*ptep);
    if (!(orig_val & SH_PTE_VALID)) {
        pte_unmap_unlock(ptep, ptl);
        __free_page(shadow_pg);
        kfree(sp);
        return -ENOENT;
    }

    pfn_orig = SH_PTE_TO_PFN(orig_val);
    orig_page = pfn_to_page(pfn_orig);
    orig_kva = page_address(orig_page);
    if (!orig_kva) {
        pte_unmap_unlock(ptep, ptl);
        __free_page(shadow_pg);
        kfree(sp);
        return -EFAULT;
    }

    /* copy original bytes into the shadow page, then apply patch */
    memcpy(page_address(shadow_pg), orig_kva, SHADOW_PAGE_SIZE);
    if (patch && len)
        memcpy((char *)page_address(shadow_pg) + off, patch, len);
    flush_icache_range((unsigned long)page_address(shadow_pg),
                       (unsigned long)page_address(shadow_pg) + SHADOW_PAGE_SIZE);

    /* Snapshot PTEs using wxshadow's three-state prot encoding. */
    pfn_shadow = page_to_pfn(shadow_pg);
    orig_pte = shadow_build_pte(pfn_orig, SH_PROT_ORIGINAL);
    shadow_pte = shadow_build_pte(pfn_shadow, SH_PROT_SHADOW);

    /* write the original/r-- PTE; readers see clean bytes */
    set_pte_at(mm, va, ptep, __pte(orig_pte));
    pte_unmap_unlock(ptep, ptl);
    {
        struct vm_area_struct *vma = find_vma(mm, va);
        if (vma)
            flush_tlb_page(vma, va);
    }

    sp->mm = mm;
    sp->va = va;
    sp->pfn_original = pfn_orig;
    sp->pte_original = orig_pte;
    sp->pfn_shadow = pfn_shadow;
    sp->shadow_kva = page_address(shadow_pg);
    sp->pte_shadow = shadow_pte;
    sp->state = SH_STATE_ORIGINAL;
    sp->refs = 1;
    sp->dead = false;
    INIT_LIST_HEAD(&sp->list);

    spin_lock(&shadow_lock);
    list_add(&sp->list, &shadow_pages);
    spin_unlock(&shadow_lock);

    pr_info("shadow_lkm: installed VA %lx orig_pfn=%lx shadow_pfn=%lx\n",
            va, pfn_orig, sp->pfn_shadow);
    return ret;
}

/*
 * Flip the PTE for a shadowed VA to either original(r--) or shadow(--x).
 * Called from the fault handler with mmap_lock held by the fault path.
 */
int shadow_switch_pte(struct mm_struct *mm, unsigned long va, bool to_shadow)
{
    struct shadow_page *sp;
    struct vm_area_struct *vma;
    pte_t *ptep;
    spinlock_t *ptl;
    u64 val;

    sp = shadow_find_page(mm, va & SHADOW_PAGE_MASK);
    if (!sp)
        return -ENOENT;

    ptep = shadow_pte_locked(mm, sp->va, &ptl);
    if (!ptep) {
        shadow_page_put(sp);
        return -ENOENT;
    }

    val = to_shadow ? sp->pte_shadow : sp->pte_original;
    set_pte_at(mm, sp->va, ptep, __pte(val));
    sp->state = to_shadow ? SH_STATE_SHADOW : SH_STATE_ORIGINAL;
    pte_unmap_unlock(ptep, ptl);

    vma = find_vma(mm, sp->va);
    if (vma)
        flush_tlb_page(vma, sp->va);

    shadow_page_put(sp);
    return 0;
}
EXPORT_SYMBOL_GPL(shadow_switch_pte);

void shadow_teardown_mm(struct mm_struct *mm)
{
    struct shadow_page *sp, *tmp;

    spin_lock(&shadow_lock);
    list_for_each_entry_safe(sp, tmp, &shadow_pages, list) {
        if (sp->mm == mm) {
            list_del(&sp->list);
            sp->dead = true;
            if (sp->refs == 0) {
                spin_unlock(&shadow_lock);
                shadow_free_page(sp);
                spin_lock(&shadow_lock);
            }
        }
    }
    spin_unlock(&shadow_lock);
}
