// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_bp.c - BRK and single-step state machine (wxshadow semantics).
 *
 * A shadow page carries a `brk #SH_BRK_IMM` at the patched site.  When the
 * CPU hits it we switch the VA to the original page mapped r-x (STEPPING),
 * enable single-step on the current task, let the original instruction
 * retire, then the step handler switches back to the --x shadow page.
 *
 * We register through the kernel's official register_user_break_hook() /
 * register_user_step_hook() API (wxshadow's preferred REGISTER path), so no
 * direct patching of brk_handler / single_step_handler is needed.
 */

#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <asm/ptrace.h>

#include "shadow.h"

/* Kernel's private hook structs (stable on 5.10 arm64) - see wxshadow.h. */
struct sh_user_break_hook {
    struct list_head node;
    int (*fn)(struct pt_regs *regs, unsigned int esr);
    u16 imm;
    u16 mask;
};

struct sh_user_step_hook {
    struct list_head node;
    int (*fn)(struct pt_regs *regs, unsigned int esr);
};

static struct sh_user_break_hook brk_hook;
static struct sh_user_step_hook step_hook;

static void (*reg_brk)(struct sh_user_break_hook *);
static void (*reg_step)(struct sh_user_step_hook *);
static void (*unreg_brk)(struct sh_user_break_hook *);
static void (*unreg_step)(struct sh_user_step_hook *);
static void (*enable_step)(struct task_struct *);
static void (*disable_step)(struct task_struct *);
static bool bp_registered;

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
    if (sp->dead || sp->state != SH_STATE_SHADOW_X) {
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

void shadow_bp_init(void)
{
    reg_brk     = (void *)shadow_lookup_symbol("register_user_break_hook");
    reg_step    = (void *)shadow_lookup_symbol("register_user_step_hook");
    unreg_brk   = (void *)shadow_lookup_symbol("unregister_user_break_hook");
    unreg_step  = (void *)shadow_lookup_symbol("unregister_user_step_hook");
    enable_step = (void *)shadow_lookup_symbol("user_enable_single_step");
    disable_step = (void *)shadow_lookup_symbol("user_disable_single_step");

    if (!reg_brk || !reg_step || !enable_step) {
        pr_warn("shadow_lkm: BRK/step registry symbols missing; BRK path disabled\n");
        return;
    }

    INIT_LIST_HEAD(&brk_hook.node);
    brk_hook.imm = SH_BRK_IMM;
    brk_hook.mask = 0xffff;        /* match full 16-bit comment */
    brk_hook.fn = sh_brk_handler;
    reg_brk(&brk_hook);

    INIT_LIST_HEAD(&step_hook.node);
    step_hook.fn = sh_step_handler;
    reg_step(&step_hook);

    bp_registered = true;
    pr_info("shadow_lkm: BRK/step hooks registered (imm=%#x)\n", SH_BRK_IMM);
}

void shadow_bp_exit(void)
{
    if (!bp_registered)
        return;
    if (unreg_step)
        unreg_step(&step_hook);
    if (unreg_brk)
        unreg_brk(&brk_hook);
    bp_registered = false;
}
