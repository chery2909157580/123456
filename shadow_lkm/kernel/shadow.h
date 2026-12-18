/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * shadow_lkm - read/execute split shadow pages, standard LKM port of
 * KernelPatch's wxshadow.  Semantics mirror wxshadow 1.1.0:
 *
 *   one user VA maps one of three physical pages / permissions:
 *     SHADOW_X  -> patched copy, --x (prot=0: no PTE_USER, UXN clear)
 *     ORIGINAL  -> original page, r-- (PTE_USER|RDONLY|UXN)
 *     STEPPING  -> original page, r-x (PTE_USER|RDONLY, UXN clear)
 *
 *   do_page_fault: read fault on SHADOW_X -> ORIGINAL; exec fault on
 *                  ORIGINAL -> SHADOW_X.  Only permission faults count.
 *   BRK (imm=0x007) on SHADOW_X -> STEPPING + single-step; step -> SHADOW_X.
 *   follow_page_pte: GUP read of SHADOW_X temporarily resolves to ORIGINAL.
 *
 * Per-process granularity: pages are keyed by (mm, va).  No process is
 * affected until it is explicitly injected via /proc/shadow_ctl.
 */

#ifndef _SHADOW_LKM_SHADOW_H_
#define _SHADOW_LKM_SHADOW_H_

#include <linux/types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/mm_types.h>

#define SH_PTE_VALID          (1UL << 0)
#define SH_PTE_TYPE_PAGE      (3UL << 0)
#define SH_PTE_USER           (1UL << 6)   /* AP[1] */
#define SH_PTE_RDONLY         (1UL << 7)   /* AP[2] */
#define SH_PTE_SHARED         (3UL << 8)
#define SH_PTE_AF             (1UL << 10)
#define SH_PTE_NG             (1UL << 11)
#define SH_PTE_ATTRINDX_NORMAL (0UL << 2)
#define SH_PTE_UXN            (1UL << 54)

/* Permissions passed to shadow_build_pte (wxshadow make_pte semantics). */
#define SH_PROT_SHADOW   (0UL)                          /* --x */
#define SH_PROT_STEPPING (SH_PTE_USER | SH_PTE_RDONLY)  /* r-x */
#define SH_PROT_ORIGINAL (SH_PTE_USER | SH_PTE_RDONLY | SH_PTE_UXN) /* r-- */
#define SH_PROT_RESTORE  (SH_PTE_USER | SH_PTE_RDONLY)  /* r-x baseline */

#define SH_BRK_IMM        0x007u
#define SH_BRK_INSN       (0xd4200000u | (SH_BRK_IMM << 5)) /* brk #7 */

#define SHADOW_MAX_PAGES 64

/* ARM64 ESR */
#define SH_ESR_EC_SHIFT   26
#define SH_ESR_EC_MASK    (0x3fUL << SH_ESR_EC_SHIFT)
#define SH_ESR_EC(esr)    (((esr) & SH_ESR_EC_MASK) >> SH_ESR_EC_SHIFT)
#define SH_ESR_WNR        (1UL << 6)
#define SH_ESR_S1PTW      (1UL << 7)
#define SH_ESR_CM         (1UL << 8)
#define SH_ESR_IABT_LOWER 0x20
#define SH_ESR_DABT_LOWER 0x24
/* Data Abort FSC permission fault: (FSC & 0x3c) == 0x0c */
#define SH_ESR_IS_PERM(esr) ((((esr) & 0x3f) & 0x3c) == 0x0c)

enum shadow_page_state {
    SH_STATE_NONE = 0,
    SH_STATE_ORIGINAL,   /* VA -> original r-- */
    SH_STATE_SHADOW_X,   /* VA -> shadow   --x */
    SH_STATE_STEPPING,   /* VA -> original r-x, one instruction stepping */
};

struct shadow_page {
    struct list_head list;
    struct mm_struct *mm;
    unsigned long va;              /* page-aligned user virtual address */

    unsigned long pfn_original;
    unsigned long pfn_shadow;
    void *shadow_kva;              /* page_address() of the shadow page */

    /* Snapshots built from the ORIGINAL pte's attribute bits. */
    u64 pte_original;             /* r-- (hidden original) */
    u64 pte_shadow;               /* --x (patched shadow) */
    u64 pte_stepping;            /* r-x (original, executable for one insn) */
    u64 pte_restore;             /* r-x baseline for release */

    enum shadow_page_state state;
    struct task_struct *stepping_task;
    unsigned int refs;            /* list ref = 1 + find_page refs */
    bool dead;
    bool fork_paused;             /* temporarily mapped original for fork */
};

/* Kernel symbols resolved at init through kallsyms_on_each_symbol. */
struct shadow_ksyms {
    unsigned long do_page_fault;
    unsigned long follow_page_pte;
    unsigned long exit_mmap;
    unsigned long dup_mmap;
    unsigned long brk_handler;
    unsigned long single_step_handler;
    unsigned long copy_process;
    unsigned long user_enable_single_step;
    unsigned long user_disable_single_step;
    unsigned long register_user_break_hook;
    unsigned long register_user_step_hook;
    unsigned long unregister_user_break_hook;
    unsigned long unregister_user_step_hook;
};

extern struct shadow_ksyms shadow_ksym;
extern struct list_head shadow_pages;
extern spinlock_t shadow_lock;
extern bool hooks_enabled;
extern atomic_t shadow_fork_win;

/* shadow_watch.c - kernel sweeper */
int shadow_sig_add(const u8 *bytes, int len);
int shadow_patch_set(const u8 *bytes, int len);
void shadow_sig_clear(void);
extern atomic_t sh_sweeps, sh_hits, sh_installs;
extern atomic_t sh_dbg_vmas, sh_dbg_pages, sh_dbg_nullpg, sh_dbg_sigbytes;
extern atomic_t sh_dbg_shadowed, sh_dbg_nsig, sh_dbg_nwatch;
int shadow_watch_add(pid_t pid);
int shadow_watch_del(pid_t pid);
bool shadow_watch_hit(pid_t pid);
void shadow_watch_ban_mm(struct mm_struct *mm);
bool shadow_watch_mm_banned(struct mm_struct *mm);
int shadow_watch_init(void);
void shadow_watch_exit(void);

/* symbol_resolver.c (SUSFS kallrecon-based, CFI-safe on device) */
unsigned long find_kernel_symbol_exact(const char *name);
int ksu_init_symbol_resolver(void);
static inline unsigned long shadow_lookup_symbol(const char *n)
{ return find_kernel_symbol_exact(n); }
static inline unsigned long shadow_hk_resolve(const char *n)
{ return find_kernel_symbol_exact(n); }

/* shadow_pgtable.c */
u64 shadow_build_pte(unsigned long pfn, u64 attr_base, u64 prot);
int shadow_install_page(struct mm_struct *mm, unsigned long va,
                        const void *patch, unsigned int len, unsigned int off);
struct shadow_page *shadow_find_page(struct mm_struct *mm, unsigned long va);
void shadow_page_put(struct shadow_page *sp);
int shadow_mm_addseg(unsigned int off, const u8 *patch, int patchlen);
void shadow_free_page(struct shadow_page *sp);
int shadow_switch_pte(struct shadow_page *sp, bool to_shadow);
int shadow_begin_stepping(struct shadow_page *sp, struct task_struct *task);
int shadow_finish_stepping(struct shadow_page *sp, struct task_struct *task);
int shadow_release_page(struct shadow_page *sp);
void shadow_fork_pause(struct mm_struct *mm);
void shadow_fork_resume(struct mm_struct *mm);
void shadow_teardown_mm(struct mm_struct *mm);
void shadow_teardown_all(void);

/* shadow_fault.c */
void shadow_fault_init(void);
void shadow_fault_exit(void);

/* shadow_mm.c - decrypt-timed install on handle_mm_fault AFTER */
extern unsigned long shadow_mm_tramp;
extern atomic_t sh_mm_seen, sh_mm_installed, sh_mm_skip_flag, sh_mm_skip_fptr;
extern atomic_t sh_mm_queued, sh_mm_readback_ok;
struct sh_mm_state;
int shadow_mm_before(void *vma, unsigned long address, unsigned int flags,
                     struct sh_mm_state *st);
void shadow_mm_after(struct sh_mm_state *st, unsigned int ret);
int shadow_mm_cfg(bool on, unsigned long fileoff, unsigned int patchoff,
                  const u8 *patch, int patchlen);
void shadow_mm_setmode(int mode);
void shadow_mm_setdelay(unsigned int ms);

/* shadow_gup.c */
void shadow_gup_init(void);
void shadow_gup_exit(void);

/* shadow_bp.c - BRK / single-step handlers */
void shadow_bp_init(void);
void shadow_bp_exit(void);

#endif /* _SHADOW_LKM_SHADOW_H_ */
