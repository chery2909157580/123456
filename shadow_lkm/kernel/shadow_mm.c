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
#include <linux/workqueue.h>
#include <linux/delay.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "shadow.h"

/* mode 0 = direct physical-page byte patch (default; no shadow teardown race)
 * mode 1 = shadow_install_page (read-original/exec-patched, racy if re-written)
 */
static int sh_mm_mode;
/* comm prefix filter; empty means match any process.  Set via "mmon" args. */
static char sh_mm_comm[16] = "com.icbc";
/* Configurable via /proc/shadow_ctl (mmon / mmoff / mmpatch).
 * Multiple patch segments in ONE page are supported (the bangbang packer
 * has several suicide guards in the same 0x38000 page). */
#define SH_MAX_SEGS 12
struct sh_seg {
    unsigned int off;
    u8 bytes[16];
    int len;
};
static unsigned long sh_mm_fileoff = 0x5e000UL;  /* target page file offset */
static unsigned int  sh_mm_patchoff = 0x624;     /* legacy: segment 0 off */
static u8            sh_mm_patch[16] = { 0x1f,0x20,0x03,0xd5 }; /* legacy */
static int           sh_mm_patchlen = 4;
static struct sh_seg sh_segs[SH_MAX_SEGS];
static int           sh_nsegs;
static bool          sh_mm_on;
atomic_t sh_mm_seen, sh_mm_installed, sh_mm_skip_flag, sh_mm_skip_fptr;
atomic_t sh_mm_queued, sh_mm_readback_ok;
EXPORT_SYMBOL_GPL(sh_mm_queued);
EXPORT_SYMBOL_GPL(sh_mm_readback_ok);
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

/* Deferred patch: the WRITE fault fires at the START of the packer's page
 * decrypt; patching in the fault AFTER gets overwritten by the in-flight
 * memcpy.  Queue a delayed work that runs after decrypt has settled. */
static unsigned int sh_delay_ms = 120;   /* < 2s suicide window, > decrypt write */
struct sh_mm_job {
    struct delayed_work work;
    struct mm_struct *mm;
    unsigned long va;
    int rounds;                          /* remaining re-patch rounds */
};
static struct sh_mm_job sh_job;
static bool sh_job_init;

void shadow_mm_setdelay(unsigned int ms)
{
    if (ms > 2000) ms = 2000;
    sh_delay_ms = ms;
    pr_info("shadow_mm: delay=%ums\n", sh_delay_ms);
}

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
    /* cancel any pending deferred work and release its mm reference */
    if (sh_job_init) {
        cancel_delayed_work_sync(&sh_job.work);
        if (sh_job.mm) { mmput(sh_job.mm); sh_job.mm = NULL; }
    }
    sh_mm_fileoff = fileoff & PAGE_MASK;
    sh_mm_patchoff = patchoff;
    memcpy(sh_mm_patch, patch, patchlen);
    sh_mm_patchlen = patchlen;
    /* reset the segment list; segments are added via shadow_mm_addseg() */
    sh_nsegs = 0;
    if (on) {
        sh_segs[0].off = patchoff;
        sh_segs[0].len = patchlen;
        memcpy(sh_segs[0].bytes, patch, patchlen);
        sh_nsegs = 1;
    }
    sh_mm_on = on;
    atomic_set(&sh_mm_seen, 0);
    atomic_set(&sh_mm_installed, 0);
    atomic_set(&sh_mm_queued, 0);
    atomic_set(&sh_mm_readback_ok, 0);
    pr_info("shadow_mm: cfg on=%d fileoff=0x%lx patchoff=0x%x len=%d\n",
            on, sh_mm_fileoff, sh_mm_patchoff, sh_mm_patchlen);
    return 0;
}

/* Append a patch segment (same page as sh_mm_fileoff).  Call after cfg(on). */
int shadow_mm_addseg(unsigned int off, const u8 *patch, int patchlen)
{
    if (patchlen <= 0 || patchlen > (int)sizeof(sh_segs[0].bytes) || (off & 3))
        return -EINVAL;
    if (sh_nsegs >= SH_MAX_SEGS)
        return -ENOSPC;
    sh_segs[sh_nsegs].off = off;
    sh_segs[sh_nsegs].len = patchlen;
    memcpy(sh_segs[sh_nsegs].bytes, patch, patchlen);
    sh_nsegs++;
    pr_info("shadow_mm: addseg off=0x%x len=%d (total %d)\n", off, patchlen, sh_nsegs);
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

    /* ROOT-CAUSE FIX 2026-12-18:
     * Direct byte patches read back fresh but the CPU still executed the
     * ORIGINAL instruction stream (tombstone x12=0xb6a215dd proved the
     * 0x33070 `and` ran).  Cause: `ic ivau` is VA-indexed; we invalidated by
     * KERNEL va (kva) while the CPU fetches by USER va.  On a VIPT I-cache
     * those alias, so the stale line survived.
     * Fix: clean D-cache to PoU by kernel VA (D-cache is PIPT, alias-safe),
     * then invalidate ALL I-cache in the inner-shareable domain with
     * `ic ialluis` -- VA-independent, reaches every PE.  Avoid
     * flush_icache_range() (expands to unexported mte_sync_tags on this
     * 5.10 GKI -> insmod -ENOENT). */
    asm volatile("mrs %0, ctr_el0" : "=r"(ctr_el0));
    line_size = 4UL << ((ctr_el0 >> 16) & 0xf);
    end = (unsigned long)kva + PAGE_SIZE;
    for (a = (unsigned long)kva & ~(line_size - 1); a < end; a += line_size)
        asm volatile("dc cvau, %0" : : "r"(a) : "memory");
    asm volatile("dsb ish" : : : "memory");
    asm volatile("ic ialluis" : : : "memory");
    asm volatile("dsb ish" : : : "memory");
    asm volatile("isb" : : : "memory");
    return 0;
}

/* Resolve the physical page backing va -> kernel VA (read-only walk). */
static void *sh_page_kva(struct mm_struct *mm, unsigned long va)
{
    pgd_t *pgd = pgd_offset(mm, va);
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep;
    spinlock_t *ptl;
    unsigned long pfn = 0;
    void *kva = NULL;

    if (pgd_none(*pgd) || pgd_bad(*pgd)) return NULL;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d)) return NULL;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud)) return NULL;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_trans_huge(*pmd) || pmd_bad(*pmd)) return NULL;
    ptep = pte_offset_map_lock(mm, pmd, va, &ptl);
    if (!ptep) return NULL;
    if (pte_val(*ptep) & (1UL << 0))
        pfn = (pte_val(*ptep) & 0x0000fffffffff000UL) >> PAGE_SHIFT;
    pte_unmap_unlock(ptep, ptl);
    if (pfn && pfn_valid(pfn))
        kva = page_address(pfn_to_page(pfn));
    return kva;
}

/* Deferred worker: runs sh_delay_ms after the WRITE fault, once the packer's
 * in-place decrypt memcpy has settled.  Patches + reads back, re-arms a few
 * times in case decrypt is still trickling in. */
static void sh_patch_worker(struct work_struct *w)
{
    struct sh_mm_job *job = container_of(w, struct sh_mm_job, work.work);
    struct mm_struct *mm = job->mm;
    void *kva;
    u32 before = 0, after = 0;
    int rc;

    if (!mm)
        return;

    /* mode 1: deferred shadow install.  Done here (NOT in fault AFTER) so the
     * packer's decrypt memcpy has settled -- otherwise the follow-on WRITE
     * fault hits our r-- original PTE and shadow_df's WRITE-teardown removes
     * the freshly installed shadow.  At +120ms the page is no longer written,
     * so the r-- original / --x shadow split stays stable. */
    if (sh_mm_mode == 1) {
        /* install with segment 0, then append the rest into the same shadow
         * page.  This lets one install cover all suicide guards in a page. */
        rc = shadow_install_page(mm, job->va,
                                 sh_nsegs ? sh_segs[0].bytes : sh_mm_patch,
                                 sh_nsegs ? sh_segs[0].len : sh_mm_patchlen,
                                 sh_nsegs ? sh_segs[0].off : sh_mm_patchoff);
        if (rc == 0 || rc == -EEXIST) {
            int i;
            struct shadow_page *sp = shadow_find_page(mm, job->va);
            if (sp && sp->shadow_kva) {
                for (i = 1; i < sh_nsegs; i++)
                    memcpy((char *)sp->shadow_kva + sh_segs[i].off,
                           sh_segs[i].bytes, sh_segs[i].len);
                if (sh_nsegs > 1) {
                    asm volatile("dsb ish" : : : "memory");
                    asm volatile("ic ialluis" : : : "memory");
                    asm volatile("dsb ish" : : : "memory");
                    asm volatile("isb" : : : "memory");
                }
                pr_info("shadow_mm: appended %d extra segs to va=%lx\n",
                        sh_nsegs - 1, job->va);
                shadow_page_put(sp);
            }
            atomic_inc(&sh_mm_installed);
            atomic_inc(&sh_mm_readback_ok);
            pr_info("shadow_mm: SHADOW INSTALLED va=%lx segs=%d rc=%d\n",
                    job->va, sh_nsegs, rc);
            mmput(mm);
            job->mm = NULL;
            return;
        }
        pr_info("shadow_mm: shadow install rc=%d va=%lx r=%d\n",
                rc, job->va, job->rounds);
        goto rearm;
    }

    /* mode 0: direct physical-page byte patch (diagnostic; read-back fresh
     * but execution still stale -- retained for A/B against mode 1). */
    kva = sh_page_kva(mm, job->va);
    if (!kva) {
        pr_info("shadow_mm: worker va=%lx no page\n", job->va);
        goto rearm;
    }
    memcpy(&before, (char *)kva + sh_mm_patchoff, 4);
    rc = sh_direct_patch(mm, job->va, sh_mm_patch, sh_mm_patchlen,
                         sh_mm_patchoff);
    kva = sh_page_kva(mm, job->va);
    if (kva) {
        memcpy(&after, (char *)kva + sh_mm_patchoff, 4);
        pr_info("shadow_mm: worker va=%lx before=%08x after=%08x rc=%d r=%d\n",
                job->va, before, after, rc, job->rounds);
        if (after == *(u32 *)sh_mm_patch) {
            atomic_inc(&sh_mm_installed);
            atomic_inc(&sh_mm_readback_ok);
            pr_info("shadow_mm: VERIFIED PATCH va=%lx off=0x%x\n",
                    job->va, sh_mm_patchoff);
            mmput(mm);
            job->mm = NULL;
            return;
        }
    }
rearm:
    if (--job->rounds > 0)
        schedule_delayed_work(&job->work, msecs_to_jiffies(sh_delay_ms));
    else {
        pr_info("shadow_mm: worker gave up va=%lx\n", job->va);
        mmput(mm);
        job->mm = NULL;
    }
}

/* after(): on a candidate WRITE fault, queue the deferred patch instead of
 * patching in-fault (that copy gets overwritten by the decrypt memcpy). */
noinline void shadow_mm_after(struct sh_mm_state *st, unsigned int ret)
{
    if (!st || !st->candidate || !st->mm)
        return;
    if (ret & 0xf00) {
        pr_info("shadow_mm: skip ret=0x%x\n", ret);
        return;
    }
    /* Both modes defer to the worker.  mode1 used to install here in the
     * fault AFTER, but that collided with decrypt's follow-on WRITE fault and
     * got torn down; deferring past the decrypt window keeps it stable. */
    if (sh_job.mm == st->mm)          /* already queued for this mm */
        return;
    if (!sh_job_init) {
        INIT_DELAYED_WORK(&sh_job.work, sh_patch_worker);
        sh_job_init = true;
    }
    cancel_delayed_work_sync(&sh_job.work);
    if (sh_job.mm) { mmput(sh_job.mm); sh_job.mm = NULL; }
    sh_job.mm = st->mm;
    mmget(st->mm);                      /* hold mm across delayed work */
    sh_job.va = st->va;
    sh_job.rounds = 12;
    atomic_inc(&sh_mm_queued);
    pr_info("shadow_mm: QUEUED va=%lx delay=%ums tgid=%d\n",
            st->va, sh_delay_ms, current->tgid);
    schedule_delayed_work(&sh_job.work, msecs_to_jiffies(sh_delay_ms));
}
EXPORT_SYMBOL_GPL(shadow_mm_after);
