// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_fault.c - do_page_fault interception + BRK/single-step state machine.
 *
 * do_page_fault(far, esr, regs) runs in the fault path.  We intercept BEFORE
 * the original: for a tracked VA:
 *   - instruction abort (exec) -> flip PTE to shadow (--x), consume fault
 *   - data abort (read)        -> flip PTE to original (r--), consume fault
 *   - write                    -> leave to original (or tear down)
 * For anything else we call the trampoline (real do_page_fault).
 *
 * The trampoline form is required so a PAC/prologue entry is replayed
 * correctly; see shadow_stub.S.
 */

#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <linux/kallsyms.h>
#include <asm/esr.h>
#include <asm/ptrace.h>

#include "shadow.h"

/* ESR EC helpers, arm64. */
#define SH_ESR_EC_MASK   (0x3fUL << 26)
#define SH_ESR_EC(x)     (((x) & SH_ESR_EC_MASK) >> 26)
#define SH_ESR_WNR       (1UL << 6)
#define SH_ESR_S1PTW     (1UL << 7)
#define SH_ESR_CM        (1UL << 8)

/* Trampoline address filled by hk_inline_hook_stub. */
unsigned long shadow_df_tramp;
EXPORT_SYMBOL_GPL(shadow_df_tramp);

enum sh_fault_access { SH_FAULT_NONE = 0, SH_FAULT_EXEC, SH_FAULT_READ, SH_FAULT_WRITE };

static enum sh_fault_access sh_classify(unsigned int esr)
{
    unsigned int ec = SH_ESR_EC(esr);

    if (ec != SH_ESR_EC_IABT_LOWER && ec != SH_ESR_EC_DABT_LOWER)
        return SH_FAULT_NONE;
    if (ec == SH_ESR_EC_IABT_LOWER)
        return SH_FAULT_EXEC;
    if (esr & SH_ESR_S1PTW)
        return SH_FAULT_NONE;
    if (esr & SH_ESR_CM)
        return SH_FAULT_READ;
    return (esr & SH_ESR_WNR) ? SH_FAULT_WRITE : SH_FAULT_READ;
}

/*
 * Called from assembly stub with the ORIGINAL do_page_fault arguments.
 * Returns 0 -> fault consumed (stub returns 0, skips original).
 * Returns 1 -> stub must call the trampoline.
 *
 * __nocfi: called from assembly, not through a CFI-checked site.
 */
noinline int shadow_df_before(unsigned long far, unsigned int esr,
                              struct pt_regs *regs)
{
    struct mm_struct *mm;
    struct shadow_page *sp;
    enum sh_fault_access access = sh_classify(esr);
    unsigned long va = far & SHADOW_PAGE_MASK;
    int rc;

    if (access == SH_FAULT_NONE)
        return 1;

    mm = current->mm;
    if (!mm)
        return 1;

    sp = shadow_find_page(mm, va);
    if (!sp)
        return 1;

    if (access == SH_FAULT_EXEC && sp->state == SH_STATE_ORIGINAL) {
        rc = shadow_switch_pte(mm, va, true);   /* -> shadow, --x */
        shadow_page_put(sp);
        return rc == 0 ? 0 : 1;
    }
    if (access == SH_FAULT_READ && sp->state == SH_STATE_SHADOW) {
        rc = shadow_switch_pte(mm, va, false);  /* -> original, r-- */
        shadow_page_put(sp);
        return rc == 0 ? 0 : 1;
    }
    if (access == SH_FAULT_WRITE) {
        /* A write to the tracked page: tear the hook down to stay safe. */
        shadow_teardown_mm(mm);
        shadow_page_put(sp);
        return 1;
    }

    shadow_page_put(sp);
    return 1;
}
EXPORT_SYMBOL_GPL(shadow_df_before);
