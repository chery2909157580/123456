// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_fault.c - do_page_fault interception.
 *
 * do_page_fault(far, esr, regs).  We intercept BEFORE the original via a
 * PAC-safe assembly stub.  Only PERMISSION faults on a tracked VA are ours:
 *   - instruction abort (exec) on ORIGINAL -> flip to SHADOW_X
 *   - data abort (read) on SHADOW_X        -> flip to ORIGINAL
 *   - write on tracked VA                  -> tear down this mm's shadows
 * Everything else falls through to the real do_page_fault via the trampoline.
 */

#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/kallsyms.h>
#include <asm/esr.h>
#include <asm/ptrace.h>

#include "shadow.h"

/* Trampoline slot filled by hk_inline_hook_stub(). */
unsigned long shadow_df_tramp;
EXPORT_SYMBOL_GPL(shadow_df_tramp);

enum sh_fault_access { SH_FAULT_NONE = 0, SH_FAULT_EXEC, SH_FAULT_READ, SH_FAULT_WRITE };

static enum sh_fault_access sh_classify(unsigned int esr)
{
    unsigned int ec = SH_ESR_EC(esr);

    /* wxshadow: a fault is ours only if it is a permission fault. */
    if (!SH_ESR_IS_PERM(esr))
        return SH_FAULT_NONE;

    if (ec == SH_ESR_IABT_LOWER)
        return SH_FAULT_EXEC;
    if (ec != SH_ESR_DABT_LOWER)
        return SH_FAULT_NONE;
    if (esr & SH_ESR_S1PTW)
        return SH_FAULT_NONE;
    if (esr & SH_ESR_CM)
        return SH_FAULT_READ;
    return (esr & SH_ESR_WNR) ? SH_FAULT_WRITE : SH_FAULT_READ;
}

/*
 * Called from the assembly stub with the ORIGINAL do_page_fault arguments.
 * Returns 0 -> fault consumed (stub returns 0, skips original).
 * Returns 1 -> stub jumps to the trampoline (real do_page_fault).
 */
noinline int shadow_df_before(unsigned long far, unsigned int esr,
                              struct pt_regs *regs)
{
    struct mm_struct *mm;
    struct shadow_page *sp;
    enum sh_fault_access access = sh_classify(esr);
    unsigned long va = far & PAGE_MASK;
    enum shadow_page_state st;
    int rc;

    if (access == SH_FAULT_NONE)
        return 1;

    mm = current->mm;
    if (!mm)
        return 1;

    sp = shadow_find_page(mm, va);
    if (!sp)
        return 1;

    spin_lock(&shadow_lock);
    st = sp->state;
    if (sp->fork_paused) {
        spin_unlock(&shadow_lock);
        shadow_page_put(sp);
        return 1;                  /* fork window: keep original mapping */
    }
    spin_unlock(&shadow_lock);

    if (access == SH_FAULT_EXEC && st == SH_STATE_ORIGINAL) {
        rc = shadow_switch_pte(sp, true);
        pr_info("shadow_lkm: DF_EXEC_SWITCH va=%lx tgid=%d rc=%d (->shadow)\n",
                sp->va, current->tgid, rc);
        shadow_page_put(sp);
        return rc == 0 ? 0 : 1;
    }
    if (access == SH_FAULT_READ && st == SH_STATE_SHADOW_X) {
        rc = shadow_switch_pte(sp, false);
        pr_info("shadow_lkm: DF_READ_SWITCH va=%lx tgid=%d rc=%d (->orig)\n",
                sp->va, current->tgid, rc);
        shadow_page_put(sp);
        return rc == 0 ? 0 : 1;
    }
    if (access == SH_FAULT_WRITE) {
        /* A write to a tracked page: retire all this mm's shadows to be safe. */
        pr_info("shadow_lkm: DF_WRITE_TEARDOWN va=%lx tgid=%d state=%d\n",
                sp->va, current->tgid, st);
        shadow_page_put(sp);
        shadow_teardown_mm(mm);
        return 1;                  /* let the real fault handler do the write */
    }

    shadow_page_put(sp);
    return 1;
}
EXPORT_SYMBOL_GPL(shadow_df_before);

void shadow_fault_init(void) { }
void shadow_fault_exit(void) { }
