// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_mm.c - shellcode-decrypt-timed shadow install.
 *
 * Idea (validated 2026-12-18): the ICBC bangbang packer decrypts libDexHelper.so
 * in-place into its own file-backed RWXP mapping (vma vm_pgoff==0).  The suicide
 * BL lives at file offset 0x5e624, on the page at file offset 0x5e000.  That
 * page is materialised exactly once, through a WRITE handle_mm_fault at the
 * moment the packer decrypts it.  Installing a shadow page in the AFTER half of
 * that fault (PTE already points at the freshly decrypted physical page, user
 * mode has not yet resumed) lets us hide a NOP over the suicide BL while reads
 * still see the original decrypted bytes.
 *
 * Why AFTER and not a kprobe: the inline stub runs in normal process context
 * (GFP_KERNEL alloc + icache flush in shadow_install_page are safe); a kprobe
 * handler runs atomic and cannot safely do those.  do_page_fault's own stub is
 * BEFORE-only, so we add a dedicated handle_mm_fault stub with before/after.
 */
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "shadow.h"

/* mode 0 = direct physical-page byte patch (default; no shadow teardown race)
 * mode 1 = shadow_install_page (read-original/exec-patched, racy if re-written)
 */
static int sh_mm_mode;
/* comm prefix filter; empty means match any process.  Set via "mmon" args. */
static char sh_mm_comm[16] = "com.icbc";
/* Configurable via /proc/shadow_ctl (mmon / mmoff / mmpatch). */
static unsigned long sh_mm_fileoff = 0x5e000UL;  /* target page file offset */
static unsigned int  sh_mm_patchoff = 0x624;     /* byte offset within page */
static u8            sh_mm_patch[16] = { 0x1f,0x20,0x03,0xd5 }; /* NOP */
static int           sh_mm_patchlen = 4;
static bool          sh_mm_on;
atomic_t sh_mm_seen, sh_mm_installed, sh_mm_skip_flag, sh_mm_skip_fptr;
EXPORT_SYMBOL_GPL(sh_mm_seen);
EXPORT_SYMBOL_GPL(sh_mm_installed);
EXPORT_SYMBOL_GPL(sh_mm_skip_flag);
EXPORT_SYMBOL_GPL(sh_mm_skip_fptr);

unsigned long shadow_mm_tramp;
EXPORT_SYMBOL_GPL(shadow_mm_tramp);

/* State carried on the stub stack between before and after halves. */
struct sh_mm_state {
    struct mm_struct *mm;
    unsigned long va;
    bool candidate;
};

void shadow_mm_setmode(int mode)
{
    sh_mm_mode = mode ? 1 : 0;
    pr_info("shadow_mm: mode=%d (%s)\n", sh_mm_mode,
            sh_mm_mode ? "shadow" : "direct");
}

int shadow_mm_cfg(bool on, unsigned long fileoff, unsigned int patchoff,
                  const u8 *patch, int patchlen)
{
    if (patchlen <= 0 || patchlen > (int)sizeof(sh_mm_patch) || (patchoff & 3))
        return -EINVAL;
    sh_mm_fileoff = fileoff & PAGE_MASK;
    sh_mm_patchoff = patchoff;
    memcpy(sh_mm_patch, patch, patchlen);
    sh_mm_patchlen = patchlen;
    sh_mm_on = on;
    atomic_set(&sh_mm_seen, 0);
    atomic_set(&sh_mm_installed, 0);
    pr_info("shadow_mm: cfg on=%d fileoff=0x%lx patchoff=0x%x len=%d\n",
            on, sh_mm_fileoff, sh_mm_patchoff, sh_mm_patchlen);
    return 0;
}

/*
 * before(vma=x0, address=x1, flags=x2, st=x3): decide if this fault is the
 * packer's decrypt-write of the suicide page for a watched process.
 * Returns 0 always (never consume the fault); st carries the decision.
 */
noinline int shadow_mm_before(void *vma_p, unsigned long address,
                              unsigned int flags, struct sh_mm_state *st)
{
    struct vm_area_struct *vma = vma_p;
    struct mm_struct *mm;
    unsigned long file_off;

    st->mm = NULL;
    st->va = address & PAGE_MASK;
    st->candidate = false;

    if (!sh_mm_on || !vma)
        return 0;
    if (!(flags & 0x1))                 /* FAULT_FLAG_WRITE */
        return 0;
    mm = vma->vm_mm;
    if (!mm)
        return 0;
    /* comm-based match: the app is launched after config, pid unknown.
     * "com.icbc" is 9 chars; current->comm (TASK_COMM_LEN=16) holds it. */
    if (sh_mm_comm[0] && strncmp(current->comm, sh_mm_comm, sizeof(current->comm)))
        return 0;
    if (!vma->vm_file || vma->vm_pgoff != 0)
        return 0;
    if (address < vma->vm_start || address >= vma->vm_end)
        return 0;

    file_off = (unsigned long)(vma->vm_pgoff << PAGE_SHIFT) +
               (address - vma->vm_start);
    file_off &= PAGE_MASK;
    if (file_off != sh_mm_fileoff)
        return 0;

    atomic_inc(&sh_mm_seen);
    st->mm = mm;
    st->va = (vma->vm_start + (sh_mm_fileoff - (vma->vm_pgoff << PAGE_SHIFT))) & PAGE_MASK;
    st->candidate = true;
    pr_info("shadow_mm: CANDIDATE tgid=%d va=%lx flags=0x%x fileoff=0x%lx\n",
            current->tgid, st->va, flags, file_off);
    return 0;
}
EXPORT_SYMBOL_GPL(shadow_mm_before);

/* Walk to the leaf PTE of an already-resident VA and directly overwrite bytes
 * in the backing physical page.  Used in mode 0: no PTE permission change, so
 * the user's in-flight write (which just returned from handle_mm_fault) cannot
 * trigger our df WRITE-teardown.  I-cache is cleaned by kernel VA to PoU. */
static int sh_direct_patch(struct mm_struct *mm, unsigned long va,
                           const u8 *patch, int len, unsigned int off)
{
    pgd_t *pgd = pgd_offset(mm, va);
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep;
    spinlock_t *ptl;
    unsigned long pfn;
    void *kva;
    unsigned long a, end, line_size;
    u64 ctr_el0;

    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return -ENOENT;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return -ENOENT;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud))
        return -ENOENT;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_trans_huge(*pmd) || pmd_bad(*pmd))
        return -ENOENT;
    ptep = pte_offset_map_lock(mm, pmd, va, &ptl);
    if (!ptep)
        return -ENOENT;
    if (!(pte_val(*ptep) & (1UL << 0))) {   /* !PTE_VALID */
        pte_unmap_unlock(ptep, ptl);
        return -ENOENT;
    }
    pfn = (pte_val(*ptep) & 0x0000fffffffff000UL) >> PAGE_SHIFT;
    pte_unmap_unlock(ptep, ptl);
    if (!pfn_valid(pfn))
        return -ENOENT;
    kva = page_address(pfn_to_page(pfn));
    if (!kva)
        return -ENOMEM;

    memcpy((char *)kva + off, patch, len);

    /* Clean D-cache to PoU then invalidate I-cache by kernel VA, avoiding
     * flush_icache_range() which expands to mte_sync_tags() (unexported on
     * this 5.10 GKI, caused insmod -ENOENT). */
    asm volatile("mrs %0, ctr_el0" : "=r"(ctr_el0));
    line_size = 4UL << ((ctr_el0 >> 16) & 0xf);
    end = (unsigned long)kva + PAGE_SIZE;
    for (a = (unsigned long)kva & ~(line_size - 1); a < end; a += line_size)
        asm volatile("dc cvau, %0" : : "r"(a) : "memory");
    asm volatile("dsb ish" : : : "memory");
    for (a = (unsigned long)kva & ~(line_size - 1); a < end; a += line_size)
        asm volatile("ic ivau, %0" : : "r"(a) : "memory");
    asm volatile("dsb ish" : : : "memory");
    asm volatile("isb" : : : "memory");
    return 0;
}

/*
 * after(st, ret): ret is the vm_fault_t from handle_mm_fault.  On success the
 * leaf PTE now points at the freshly decrypted page, so patch it.  User mode
 * has not yet resumed, so the next instruction fetch sees our NOP.
 * VM_FAULT error-ish bits (0xf00) mean the page isn't ready -> skip.
 */
noinline void shadow_mm_after(struct sh_mm_state *st, unsigned int ret)
{
    int rc;

    if (!st || !st->candidate || !st->mm)
        return;
    if (ret & 0xf00) {
        pr_info("shadow_mm: skip patch ret=0x%x\n", ret);
        return;
    }
    if (sh_mm_mode == 0)
        rc = sh_direct_patch(st->mm, st->va, sh_mm_patch, sh_mm_patchlen,
                             sh_mm_patchoff);
    else
        rc = shadow_install_page(st->mm, st->va, sh_mm_patch, sh_mm_patchlen,
                                 sh_mm_patchoff);
    if (rc == 0) {
        atomic_inc(&sh_mm_installed);
        pr_info("shadow_mm: PATCHED mode=%d va=%lx off=0x%x tgid=%d\n",
                sh_mm_mode, st->va, sh_mm_patchoff, current->tgid);
    } else {
        pr_info("shadow_mm: patch rc=%d mode=%d va=%lx\n", rc, sh_mm_mode, st->va);
    }
}
EXPORT_SYMBOL_GPL(shadow_mm_after);
