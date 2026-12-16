// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_bp.c - BRK and single-step state machine (wxshadow semantics).
 *
 * A shadow page carries a `brk #SH_BRK_IMM` at the patched site.  When the
 * CPU hits it we switch the VA to the original page mapped r-x (STEPPING),
 * enable single-step on the current task, let the original instruction
 * retire, then the step handler switches back to the --x shadow page.
 *
 * On CFI-enabled GKI we do NOT call register_user_break_hook() through a
 * kallsyms-resolved raw pointer (verified panic: __cfi_check_fail).  Instead
 * shadow_main.c installs PAC-safe entry stubs on brk_handler and
 * single_step_handler with the same hk_inline engine already proven for
 * do_page_fault/follow_page_pte/exit_mmap.  This preserves wxshadow's
 * method-2 direct handler hook path without an indirect CFI-checked call.
 */

#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <asm/ptrace.h>

#include "shadow.h"

unsigned long shadow_brk_tramp;
EXPORT_SYMBOL_GPL(shadow_brk_tramp);
unsigned long shadow_step_tramp;
EXPORT_SYMBOL_GPL(shadow_step_tramp);

static void (*enable_step)(struct task_struct *);
static void (*disable_step)(struct task_struct *);

/* ESR ISS[15:0] is the BRK comment immediate on arm64. */
#define SH_ESR_BRK_IMM(esr) ((unsigned int)(esr) & 0xffffu)

static int sh_brk_handler(struct pt_regs *regs, unsigned int esr)
{
    struct mm_struct *mm = current->mm;
    struct shadow_page *sp;
    unsigned long va;
    int rc;

    if (!mm || !user_mode(regs))
        return -1;                 /* not handled -> kernel delivers SIGTRAP */
    va = regs->pc & PAGE_MASK;
    sp = shadow_find_page(mm, va);
    if (!sp)
        return -1;

    spin_lock(&shadow_lock);
    if (sp->dead || sp->fork_paused || sp->state != SH_STATE_SHADOW_X) {
        spin_unlock(&shadow_lock);
        shadow_page_put(sp);
        return -1;
    }
    spin_unlock(&shadow_lock);

    /* Enter STEPPING (r-x) so the original instruction is executable. */
    rc = shadow_begin_stepping(sp, current);
    shadow_page_put(sp);
    if (rc)
        return -1;

    if (enable_step)
        enable_step(current);       /* one instruction, then step fault */
    return 0;                       /* handled: skip kernel BRK default */
}

static int sh_step_handler(struct pt_regs *regs, unsigned int esr)
{
    struct mm_struct *mm = current->mm;
    struct shadow_page *sp = NULL, *it;
    unsigned long va = regs->pc & PAGE_MASK;
    int rc;

    if (disable_step)
        disable_step(current);

    if (!mm || !user_mode(regs))
        return -1;

    /*
     * Prefer the page at the current PC; fall back to scanning for the page
     * whose stepping_task == current (the stepped instruction may land on a
     * different PC, e.g. a branch).  This mirrors wxshadow's lookup.
     */
    sp = shadow_find_page(mm, va);
    if (sp) {
        bool mine = false;
        spin_lock(&shadow_lock);
        mine = (sp->state == SH_STATE_STEPPING && sp->stepping_task == current);
        spin_unlock(&shadow_lock);
        if (!mine) {
            shadow_page_put(sp);
            sp = NULL;
        }
    }
    if (!sp) {
        spin_lock(&shadow_lock);
        list_for_each_entry(it, &shadow_pages, list) {
            if (it->mm == mm && !it->dead &&
                it->state == SH_STATE_STEPPING && it->stepping_task == current) {
                it->refs++;
                sp = it;
                break;
            }
        }
        spin_unlock(&shadow_lock);
    }
    if (!sp)
        return -1;

    rc = shadow_finish_stepping(sp, current);
    shadow_page_put(sp);
    return rc == 0 ? 0 : -1;
}

/*
 * Entry-stub decision helpers called from shadow_stub.S.  Return 0 when the
 * exception was consumed, nonzero to fall through to the real kernel handler.
 */
noinline int shadow_brk_before(unsigned long far, unsigned int esr,
                               struct pt_regs *regs)
{
    if (!user_mode(regs))
        return 1;
    if (SH_ESR_BRK_IMM(esr) != SH_BRK_IMM)
        return 1;
    return sh_brk_handler(regs, esr) == 0 ? 0 : 1;
}
EXPORT_SYMBOL_GPL(shadow_brk_before);

noinline int shadow_step_before(unsigned long far, unsigned int esr,
                                struct pt_regs *regs)
{
    if (!user_mode(regs))
        return 1;
    return sh_step_handler(regs, esr) == 0 ? 0 : 1;
}
EXPORT_SYMBOL_GPL(shadow_step_before);

void shadow_bp_init(void)
{
    enable_step = (void *)shadow_lookup_symbol("user_enable_single_step");
    disable_step = (void *)shadow_lookup_symbol("user_disable_single_step");

    if (!enable_step || !disable_step)
        pr_warn("shadow_lkm: single-step helpers unresolved; BRK path disabled\n");
    else
        pr_info("shadow_lkm: BRK/step state machine ready (direct hook path)\n");
}

void shadow_bp_exit(void)
{
    /* Hooks are installed/uninstalled by shadow_main.c via hk_inline. */
}
