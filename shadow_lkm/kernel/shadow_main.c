// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_main.c - module entry, hook installation, procfs control.
 *
 * Installs:
 *   do_page_fault   -> shadow_df_stub   (before hook, shadow_fault.c)
 *   follow_page_pte -> shadow_fpt_stub  (GUP hide, shadow_gup.c)
 * Uses the kernel's official register_user_break_hook()/step_hook() for the
 * BRK/single-step state machine (both symbols exist on the target kernel).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <asm/pgtable.h>

#include "shadow.h"
#include "hk.h"
#include "hk_inline.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("research PoC");
MODULE_DESCRIPTION("read/execute separated shadow pages (LKM port)");
MODULE_VERSION("0.1-poc");

/* Assembly stubs (shadow_stub.S). */
extern void shadow_df_stub(void);
extern void shadow_fpt_stub(void);

/* Trampoline slots filled by hk_inline_hook_stub(). */
extern unsigned long shadow_df_tramp;
extern unsigned long shadow_fpt_tramp;

/* Symbol resolver from symbol_resolver.c. */
extern unsigned long shadow_hk_resolve(const char *name);
extern unsigned long shadow_lookup_symbol(const char *name);

static struct hk_inline hk_df;
static struct hk_inline hk_fpt;
static bool hooks_installed;

/* ---- BRK / step hooks -------------------------------------------------- */

/*
 * Mirror the kernel's user_break_hook / user_step_hook layouts.  These are
 * private structs, so we declare compatible shadows and call the exported
 * register_user_break_hook() / register_user_step_hook() through typed
 * pointers resolved at init.  This avoids patching brk_handler itself.
 *
 * NOTE: struct layout is kernel-version specific (verified against 5.10).
 */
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

static struct sh_user_break_hook sh_brk_hook;
static struct sh_user_step_hook sh_step_hook;

static void (*sh_register_brk)(struct sh_user_break_hook *);
static void (*sh_register_step)(struct sh_user_step_hook *);
static void (*sh_unregister_brk)(struct sh_user_break_hook *);
static void (*sh_unregister_step)(struct sh_user_step_hook *);
static bool brk_step_registered;

static int sh_brk_fn(struct pt_regs *regs, unsigned int esr)
{
    struct mm_struct *mm = current->mm;
    struct shadow_page *sp;

    if (!mm)
        return -1;
    sp = shadow_find_page(mm, regs->pc & SHADOW_PAGE_MASK);
    if (!sp)
        return -1;
    shadow_switch_pte(mm, sp->va, false);   /* shadow -> original (r--) */
    shadow_page_put(sp);
    /* single-step the original instruction, then sh_step_fn flips back */
    return 0;
}

static int sh_step_fn(struct pt_regs *regs, unsigned int esr)
{
    struct mm_struct *mm = current->mm;
    struct shadow_page *sp;

    if (!mm)
        return -1;
    sp = shadow_find_page(mm, regs->pc & SHADOW_PAGE_MASK);
    if (!sp)
        return -1;
    shadow_switch_pte(mm, sp->va, true);    /* original -> shadow (--x) */
    shadow_page_put(sp);
    user_disable_single_step(current);
    return 0;
}

static void sh_register_brk_step(void)
{
    unsigned long a;

    a = shadow_lookup_symbol("register_user_break_hook");
    sh_register_brk = (void *)a;
    a = shadow_lookup_symbol("register_user_step_hook");
    sh_register_step = (void *)a;
    a = shadow_lookup_symbol("unregister_user_break_hook");
    sh_unregister_brk = (void *)a;
    a = shadow_lookup_symbol("unregister_user_step_hook");
    sh_unregister_step = (void *)a;

    if (!sh_register_brk || !sh_register_step) {
        pr_warn("shadow_lkm: brk/step registry symbols missing; BRK path off\n");
        return;
    }

    INIT_LIST_HEAD(&sh_brk_hook.node);
    sh_brk_hook.imm = 0x007;    /* WXSHADOW_BRK_IMM */
    sh_brk_hook.mask = 0xffff;  /* u16 */
    sh_brk_hook.fn = sh_brk_fn;
    sh_register_brk(&sh_brk_hook);

    INIT_LIST_HEAD(&sh_step_hook.node);
    sh_step_hook.fn = sh_step_fn;
    sh_register_step(&sh_step_hook);

    brk_step_registered = true;
    pr_info("shadow_lkm: BRK/step hooks registered\n");
}

/* ---- procfs control ---------------------------------------------------- */

static int sh_proc_show(struct seq_file *m, void *v)
{
    struct shadow_page *sp;

    seq_puts(m, "va               orig_pfn         shadow_pfn       state\n");
    spin_lock(&shadow_lock);
    list_for_each_entry(sp, &shadow_pages, list)
        seq_printf(m, "0x%016lx 0x%016lx 0x%016lx %s\n",
                   sp->va, sp->pfn_original, sp->pfn_shadow,
                   sp->state == SH_STATE_SHADOW ? "shadow" : "original");
    spin_unlock(&shadow_lock);
    return 0;
}

static int sh_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, sh_proc_show, NULL);
}

/*
 * Control write:
 *   "install <pid> <va_hex> <off_dec> <hexbytes>\n"
 *   "release <pid> <va_hex>\n"
 * Patch bytes are written into the shadow copy; VA must be page aligned.
 */
static ssize_t sh_proc_write(struct file *file, const char __user *buf,
                             size_t count, loff_t *pos)
{
    char kbuf[512];
    char cmd[16];
    int pid, off, n = 0;
    unsigned long va;
    char hex[256] = {0};
    size_t copy = min(count, sizeof(kbuf) - 1);
    struct task_struct *task;
    struct mm_struct *mm;
    struct shadow_page *sp;

    if (copy_from_user(kbuf, buf, copy))
        return -EFAULT;
    kbuf[copy] = 0;

    if (sscanf(kbuf, "%15s %d %lx %d %255s %n",
               cmd, &pid, &va, &off, hex, &n) < 4)
        return -EINVAL;

    rcu_read_lock();
    task = find_task_by_vpid(pid);
    if (!task) {
        rcu_read_unlock();
        return -ESRCH;
    }
    mm = get_task_mm(task);
    rcu_read_unlock();
    if (!mm)
        return -ESRCH;

    if (!strcmp(cmd, "install")) {
        unsigned char patch[128];
        int len = strlen(hex) / 2, i;

        if (len > (int)sizeof(patch) || len == 0) {
            mmput(mm);
            return -EINVAL;
        }
        for (i = 0; i < len; i++) {
            unsigned int b;
            if (sscanf(hex + i * 2, "%2x", &b) != 1) {
                mmput(mm);
                return -EINVAL;
            }
            patch[i] = (unsigned char)b;
        }
        n = shadow_install_page(mm, va, patch, len, off);
    } else if (!strcmp(cmd, "release")) {
        sp = shadow_find_page(mm, va & SHADOW_PAGE_MASK);
        if (sp) {
            spin_lock(&shadow_lock);
            sp->dead = true;
            list_del(&sp->list);
            spin_unlock(&shadow_lock);
            shadow_page_put(sp);
            n = 0;
        } else {
            n = -ENOENT;
        }
    } else {
        n = -EINVAL;
    }

    mmput(mm);
    return n < 0 ? n : count;
}

static const struct proc_ops sh_proc_ops = {
    .proc_open    = sh_proc_open,
    .proc_read    = seq_read,
    .proc_write   = sh_proc_write,
    .proc_lseek   = seq_lseek,
    .proc_release = single_release,
};

static struct proc_dir_entry *sh_proc;

/* ---- init / exit ------------------------------------------------------- */

static int __init shadow_init(void)
{
    struct hk_cfg cfg = { .resolve = shadow_hk_resolve };
    int rc;

    pr_info("shadow_lkm: init (PoC, unverified on device)\n");

    rc = hk_init(&cfg);
    if (rc) {
        pr_err("shadow_lkm: hk_init failed %d\n", rc);
        return rc;
    }

    /* do_page_fault: before hook via custom stub. */
    rc = hk_inline_hook_stub(&hk_df, "do_page_fault",
                             (unsigned long)shadow_df_stub, &shadow_df_tramp);
    if (rc) {
        pr_err("shadow_lkm: hook do_page_fault failed %d\n", rc);
        goto out_df;
    }

    /* follow_page_pte: GUP hide via custom stub. */
    rc = hk_inline_hook_stub(&hk_fpt, "follow_page_pte",
                             (unsigned long)shadow_fpt_stub, &shadow_fpt_tramp);
    if (rc) {
        pr_warn("shadow_lkm: hook follow_page_pte failed %d (GUP hide off)\n", rc);
    }

    hooks_installed = true;

    sh_proc = proc_create("shadow_ctl", 0600, NULL, &sh_proc_ops);
    if (!sh_proc) {
        pr_err("shadow_lkm: proc_create failed\n");
        rc = -ENOMEM;
        goto out_fpt;
    }

    sh_register_brk_step();

    pr_info("shadow_lkm: ready; do_page_fault hooked, /proc/shadow_ctl up\n");
    return 0;

out_fpt:
    if (shadow_fpt_tramp)
        hk_inline_unhook(&hk_fpt);
    hk_inline_unhook(&hk_df);
out_df:
    hk_exit();
    return rc;
}

static void __exit shadow_exit(void)
{
    struct shadow_page *sp, *tmp;

    if (sh_proc)
        remove_proc_entry("shadow_ctl", NULL);

    if (brk_step_registered) {
        if (sh_unregister_step)
            sh_unregister_step(&sh_step_hook);
        if (sh_unregister_brk)
            sh_unregister_brk(&sh_brk_hook);
    }

    spin_lock(&shadow_lock);
    list_for_each_entry_safe(sp, tmp, &shadow_pages, list) {
        list_del(&sp->list);
        sp->dead = true;
        if (sp->refs == 0) {
            spin_unlock(&shadow_lock);
            shadow_free_page(sp);
            spin_lock(&shadow_lock);
        }
    }
    spin_unlock(&shadow_lock);

    if (shadow_fpt_tramp)
        hk_inline_unhook(&hk_fpt);
    if (hooks_installed)
        hk_inline_unhook(&hk_df);
    hk_inline_exit();
    hk_exit();
    pr_info("shadow_lkm: exit\n");
}

module_init(shadow_init);
module_exit(shadow_exit);
