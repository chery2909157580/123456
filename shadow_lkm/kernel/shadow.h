/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * shadow_lkm - read/execute separated shadow pages, standard LKM port.
 *
 * Mechanism (same as wxshadow, KPM dependency removed):
 *   one user VA maps either
 *     - the original page, r-- (PTE_UXN set): what readers/GUP see, or
 *     - a shadow page,   --x (PTE_UXN clear): what the CPU executes.
 *   do_page_fault switches on instruction vs data abort; follow_page_pte
 *   forces GUP (/proc/pid/mem, process_vm_readv, ptrace) back to original.
 *
 * Research PoC. Not a shipping module.
 */

#ifndef SHADOW_LKM_SHADOW_H
#define SHADOW_LKM_SHADOW_H

#include <linux/types.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>

#define SHADOW_PAGE_SHIFT 12
#define SHADOW_PAGE_SIZE  (1UL << SHADOW_PAGE_SHIFT)
#define SHADOW_PAGE_MASK  (~(SHADOW_PAGE_SIZE - 1))

/* AArch64 stage-1 PTE bits (Linux encoding). */
#define SH_PTE_VALID        (1UL << 0)
#define SH_PTE_TYPE_PAGE    (3UL << 0)
#define SH_PTE_USER         (1UL << 6)   /* EL0 accessible (AP[1]) */
#define SH_PTE_RDONLY       (1UL << 7)   /* AP[2]: read-only */
#define SH_PTE_SHARED       (3UL << 8)
#define SH_PTE_AF           (1UL << 10)
#define SH_PTE_NG           (1UL << 11)
#define SH_PTE_UXN          (1UL << 54)  /* unprivileged execute-never */
#define SH_PTE_ATTRINDX_MASK (7UL << 2)

/* AArch64 ESR EC codes for faults we care about. */
#define SH_ESR_EC_IABT_LOWER  0x20  /* instruction abort, EL0 */
#define SH_ESR_EC_DABT_LOWER  0x24  /* data abort, EL0 */

/* prctl option namespace: "WX" magic, keep wxshadow's ABI. */
#define SH_PR_SET_PATCH      0x57580006
#define SH_PR_RELEASE        0x57580008
#define SH_PR_QUERY          0x57580009

/* Maximum patched pages tracked at once. */
#define SHADOW_MAX_PAGES 64

enum shadow_page_state {
    SH_STATE_ORIGINAL = 0,  /* VA -> original, r-- */
    SH_STATE_SHADOW,        /* VA -> shadow, --x */
};

/*
 * One shadowed page. pte_original is the EL0 PTE snapshot with UXN set
 * (readable, non-executable). pte_shadow has UXN clear and its PFN points
 * at the patched copy.
 */
struct shadow_page {
    struct list_head list;
    struct mm_struct *mm;
    unsigned long va;              /* page-aligned user virtual address */

    unsigned long pfn_original;
    u64 pte_original;             /* r-- PTE (original PFN) */
    unsigned long pfn_shadow;
    void *shadow_kva;             /* vmalloc'd patched copy */
    u64 pte_shadow;              /* --x PTE (shadow PFN) */

    enum shadow_page_state state;
    unsigned int refs;
    bool dead;
};

/* Kernel symbol pointers, resolved at init via kallsyms. */
struct shadow_ksyms {
    unsigned long do_page_fault;
    unsigned long follow_page_pte;
    unsigned long exit_mmap;
    unsigned long dup_mmap;
    unsigned long set_pte_at;
    unsigned long flush_tlb_page;
    unsigned long flush_tlb_range;
    unsigned long register_user_break_hook;
    unsigned long register_user_step_hook;
    unsigned long user_enable_single_step;
    unsigned long user_disable_single_step;
};

extern struct shadow_ksyms shadow_ksym;

/* shadow_main.c */
extern struct list_head shadow_pages;
extern spinlock_t shadow_lock;

/* PTE prot values (wxshadow semantics). */
#define SH_PROT_ORIGINAL (SH_PTE_USER | SH_PTE_RDONLY | SH_PTE_UXN) /* r-- */
#define SH_PROT_STEPPING (SH_PTE_USER | SH_PTE_RDONLY)             /* r-x */
#define SH_PROT_SHADOW   (0UL)                                     /* --x */

/* shadow_pgtable.c */
u64 shadow_build_pte(unsigned long pfn, u64 prot);
int shadow_walk_ptep(struct mm_struct *mm, unsigned long va, pte_t **ptep_out,
                     spinlock_t **ptl_out);
int shadow_install_page(struct mm_struct *mm, unsigned long va,
                        const void *patch, unsigned int len, unsigned int off);
void shadow_free_page(struct shadow_page *sp);
struct shadow_page *shadow_find_page(struct mm_struct *mm, unsigned long va);
void shadow_page_put(struct shadow_page *sp);
int shadow_switch_pte(struct mm_struct *mm, unsigned long va, bool to_shadow);
void shadow_teardown_mm(struct mm_struct *mm);

/* shadow_fault.c */
void shadow_fault_init(void);
void shadow_fault_exit(void);

/* shadow_gup.c */
void shadow_gup_init(void);
void shadow_gup_exit(void);

/* shadow_patch.c - user patch writer into shadow copy */
int shadow_write_patch(struct shadow_page *sp, const void *src,
                       unsigned int off, unsigned int len);

#endif /* SHADOW_LKM_SHADOW_H */
