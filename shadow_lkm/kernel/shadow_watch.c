// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_watch.c - kernel-side signature sweeper (decrypt-chase without race).
 *
 * Problem: packer decrypts detector functions into anonymous r-x blobs as a
 * moving target; userspace sweeps (~100ms cycle) land after the ~2s judgment
 * has already run the unpatched copy.
 *
 * Fix: kernel kthread sweeps watched processes' anonymous executable regions
 * every SH_SWEEP_MS, scans each resident page for user-registered signatures,
 * and installs a shadow page (patched) the moment a match appears - long
 * before the function is first executed.  Exec fault on the installed page
 * flips to the patched shadow (existing df path).
 *
 * ctl commands (written to /proc/shadow_ctl):
 *   "sig <hexbytes>"     register one signature (max SH_MAX_SIGS, len<=SH_SIG_MAX)
 *   "sigclear"           drop all signatures
 *   "watch <pid>"        watch a process (pid == tgid of the app process)
 *   "unwatch <pid>"      stop watching
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/highmem.h>
#include <asm/pgtable.h>

#include "shadow.h"

#define SH_SWEEP_MS   5
#define SH_MAX_SIGS   8
#define SH_SIG_MAX    32
#define SH_MAX_WATCH  16

static u8 sh_sigs[SH_MAX_SIGS][SH_SIG_MAX];
static int sh_sig_len[SH_MAX_SIGS];
static int sh_nsigs;
static DEFINE_SPINLOCK(sh_sig_lock);

static pid_t sh_watch[SH_MAX_WATCH];
static int sh_nwatch;
static DEFINE_SPINLOCK(sh_watch_lock);

static struct task_struct *sh_thread;
atomic_t sh_sweeps, sh_hits, sh_installs;
atomic_t sh_dbg_vmas, sh_dbg_pages, sh_dbg_nullpg, sh_dbg_sigbytes;
atomic_t sh_dbg_shadowed, sh_dbg_nsig, sh_dbg_nwatch;

/* Watch-mode patch bytes are configurable at runtime via `wpatch <hex>`
 * on /proc/shadow_ctl.  Default is the original `mov w0,#0 ; ret` demo patch.
 * For ICBC we set a 4-byte NOP (1f2003d5) to neutralize the suicide BL 0x5e624.
 * Max length SH_SIG_MAX (32); install requires 4-byte alignment. */
static u8 sh_patch_cfg[SH_SIG_MAX] = { 0x00,0x00,0x80,0x52, 0xc0,0x03,0x5f,0xd6 };
static int sh_patch_len = 8;

int shadow_patch_set(const u8 *bytes, int len)
{
    if (len <= 0 || len > SH_SIG_MAX || (len & 3))
        return -EINVAL;
    memcpy(sh_patch_cfg, bytes, len);
    sh_patch_len = len;
    return 0;
}

int shadow_sig_add(const u8 *bytes, int len)
{
    int idx = -ENOSPC;

    if (len <= 0 || len > SH_SIG_MAX)
        return -EINVAL;
    spin_lock(&sh_sig_lock);
    if (sh_nsigs < SH_MAX_SIGS) {
        idx = sh_nsigs++;
        memcpy(sh_sigs[idx], bytes, len);
        sh_sig_len[idx] = len;
    }
    spin_unlock(&sh_sig_lock);
    return idx;
}

void shadow_sig_clear(void)
{
    spin_lock(&sh_sig_lock);
    sh_nsigs = 0;
    spin_unlock(&sh_sig_lock);
}

int shadow_watch_add(pid_t pid)
{
    int i, idx = -ENOSPC;

    spin_lock(&sh_watch_lock);
    for (i = 0; i < sh_nwatch; i++)
        if (sh_watch[i] == pid) {
            spin_unlock(&sh_watch_lock);
            return -EEXIST;
        }
    if (sh_nwatch < SH_MAX_WATCH) {
        sh_watch[sh_nwatch++] = pid;
        idx = sh_nwatch - 1;
    }
    spin_unlock(&sh_watch_lock);
    return idx;
}

int shadow_watch_del(pid_t pid)
{
    int i, rc = -ENOENT;

    spin_lock(&sh_watch_lock);
    for (i = 0; i < sh_nwatch; i++)
        if (sh_watch[i] == pid) {
            sh_watch[i] = sh_watch[--sh_nwatch];
            rc = 0;
            break;
        }
    spin_unlock(&sh_watch_lock);
    return rc;
}

bool shadow_watch_hit(pid_t pid)
{
    int i;
    bool rc = false;

    spin_lock(&sh_watch_lock);
    for (i = 0; i < sh_nwatch; i++)
        if (sh_watch[i] == pid) {
            rc = true;
            break;
        }
    spin_unlock(&sh_watch_lock);
    return rc;
}

/* mms inside exit_mmap: never install into them (orphan shadow PTEs hit
 * unmap_page_range with no mapcount -> "Bad page map" -> panic_on_taint). */
static struct mm_struct *sh_banned_mm[16];
static int sh_nbanned;
static DEFINE_SPINLOCK(sh_ban_lock);

void shadow_watch_ban_mm(struct mm_struct *mm)
{
    spin_lock(&sh_ban_lock);
    if (sh_nbanned < 16)
        sh_banned_mm[sh_nbanned++] = mm;
    else {
        memmove(sh_banned_mm, sh_banned_mm + 1, sizeof(void *) * 15);
        sh_banned_mm[15] = mm;
    }
    spin_unlock(&sh_ban_lock);
}

bool shadow_watch_mm_banned(struct mm_struct *mm)
{
    int i;
    bool rc = false;

    spin_lock(&sh_ban_lock);
    for (i = 0; i < sh_nbanned; i++)
        if (sh_banned_mm[i] == mm) {
            rc = true;
            break;
        }
    spin_unlock(&sh_ban_lock);
    return rc;
}

/* search needle in haystack (kernel memmem) */
static const void *sh_memmem(const void *h, size_t hl, const void *n, size_t nl)
{
    const u8 *p;

    if (nl > hl)
        return NULL;
    for (p = h; p <= (const u8 *)h + hl - nl; p++)
        if (*p == *(const u8 *)n && !memcmp(p, n, nl))
            return p;
    return NULL;
}

/* walk to leaf pte with lock held (same logic as shadow_pte_locked) */
static pte_t *sh_pte_walk(struct mm_struct *mm, unsigned long va,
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
    if (pmd_none(*pmd) || pmd_bad(*pmd))
        return NULL;
    return pte_offset_map_lock(mm, pmd, va, ptl);
}

/*
 * Resolve the struct page backing va, handling THP huge pmds (the packer
 * blob may be THP-collapsed; skipping trans_huge pmds made the sweeper scan
 * nothing).  Read-only peek - no install from here, install_page re-walks.
 */
static struct page *sh_page_at(struct mm_struct *mm, unsigned long va)
{
    pgd_t *pgd = pgd_offset(mm, va);
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep;
    spinlock_t *ptl;
    unsigned long pfn;
    struct page *pg = NULL;

    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return NULL;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return NULL;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud))
        return NULL;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_bad(*pmd))
        return NULL;
    if (pmd_trans_huge(*pmd)) {
        pfn = pmd_pfn(*pmd) + ((va & ~PMD_MASK) >> PAGE_SHIFT);
        if (pfn_valid(pfn))
            pg = pfn_to_page(pfn);
        return pg;
    }
    ptep = pte_offset_map_lock(mm, pmd, va, &ptl);
    if (!ptep)
        return NULL;
    if (pte_present(*ptep)) {
        pfn = pte_pfn(*ptep);
        if (pfn_valid(pfn))
            pg = pfn_to_page(pfn);
    }
    pte_unmap_unlock(ptep, ptl);
    return pg;
}

static void sweep_mm(struct mm_struct *mm)
{
    struct vm_area_struct *vma;
    u8 sigbuf[SH_MAX_SIGS][SH_SIG_MAX];
    int siglens[SH_MAX_SIGS];
    int nsig = 0;

    if (shadow_watch_mm_banned(mm))
        return;

    down_read(&mm->mmap_lock);
    spin_lock(&sh_sig_lock);
    nsig = sh_nsigs;
    memcpy(sigbuf, sh_sigs, sizeof(sh_sigs));
    memcpy(siglens, sh_sig_len, sizeof(sh_sig_len));
    spin_unlock(&sh_sig_lock);
    if (!nsig) {
        up_read(&mm->mmap_lock);
        atomic_inc(&sh_sweeps);
        return;
    }
    for (vma = mm->mmap; vma; vma = vma->vm_next) {
        unsigned long a;

        /* Scan ALL executable VMAs of a watched process, file-backed too.
         * Bangbang decrypts libDexHelper in-place into its own file-backed
         * RWXP mapping (verified: ... libDexHelper.so rwxp), not an anon blob;
         * the old `if (vma->vm_file) continue` skipped exactly that mapping.
         * The signature match keeps this safe: unrelated exec pages won't hit. */
        if (!(vma->vm_flags & VM_EXEC))
            continue;
        atomic_inc(&sh_dbg_vmas);
        /* NOTE: do NOT exclude VM_WRITE - the packer's decrypt blob is RWX
         * (trampoline segment).  Writes to a shadowed page take the df
         * WRITE path (teardown + resweep), so churn is bounded. */
        for (a = vma->vm_start; a < vma->vm_end; a += PAGE_SIZE) {
            struct shadow_page *sp;
            struct page *pg;
            void *kva;
            int i, installed = 0;

            atomic_inc(&sh_dbg_pages);
            pg = sh_page_at(mm, a);
            if (!pg) {
                atomic_inc(&sh_dbg_nullpg);
                continue;
            }

            sp = shadow_find_page(mm, a);
            if (sp) {
                atomic_inc(&sh_dbg_shadowed);
                shadow_page_put(sp);
                continue;                   /* already shadowed */
            }

            kva = kmap_atomic(pg);
            for (i = 0; i < nsig && !installed; i++) {
                const u8 *hit = sh_memmem(kva, PAGE_SIZE, sigbuf[i],
                                          siglens[i]);
                unsigned long off;

                if (!hit)
                    continue;
                off = (unsigned long)(hit - (const u8 *)kva);
                if (off + sh_patch_len > PAGE_SIZE || (off & 3))
                    continue;
                if (shadow_install_page(mm, a, sh_patch_cfg, sh_patch_len, off) == 0) {
                    atomic_inc(&sh_installs);
                    installed = 1;
                    pr_info("shadow_watch: tgid=%d sig#%d va=%lx off=%lx patched\n",
                            current ? current->tgid : -1, i, a, off);
                }
            }
            kunmap_atomic(kva);
        }
    }
    up_read(&mm->mmap_lock);
    atomic_set(&sh_dbg_nsig, nsig);
    atomic_inc(&sh_sweeps);
}

static int sh_sweeper(void *arg)
{
    while (!kthread_should_stop()) {
        pid_t local[SH_MAX_WATCH];
        int n, i;

        spin_lock(&sh_watch_lock);
        memcpy(local, sh_watch, sizeof(pid_t) * sh_nwatch);
        n = sh_nwatch;
        spin_unlock(&sh_watch_lock);

        for (i = 0; i < n; i++) {
            struct task_struct *task;
            struct mm_struct *mm;

            rcu_read_lock();
            task = find_task_by_vpid(local[i]);
            if (task)
                get_task_struct(task);
            rcu_read_unlock();
            if (!task) {
                shadow_watch_del(local[i]);   /* process gone */
                continue;
            }
            mm = get_task_mm(task);
            put_task_struct(task);
            if (!mm)
                continue;
            if (hooks_enabled)
                sweep_mm(mm);
            mmput(mm);
        }
        msleep_interruptible(SH_SWEEP_MS);
    }
    return 0;
}

int shadow_watch_init(void)
{
    sh_thread = kthread_run(sh_sweeper, NULL, "shadow_sweeper");
    return PTR_ERR_OR_ZERO(sh_thread);
}

void shadow_watch_exit(void)
{
    if (!IS_ERR_OR_NULL(sh_thread))
        kthread_stop(sh_thread);
    sh_thread = NULL;
}
