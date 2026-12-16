// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_main.c - module entry, hook installation, procfs control.
 *
 * Installs (all before-hooks via PAC-safe assembly stubs):
 *   do_page_fault   read/exec split      (shadow_fault.c)
 *   follow_page_pte GUP hiding           (shadow_gup.c)
 *   exit_mmap       process-exit cleanup (this file)
 *   dup_mmap        fork protection       (this file)
 * BRK/single-step uses register_user_{break,step}_hook (shadow_bp.c).
 * Per-process granularity: only mm/VA pairs injected via /proc/shadow_ctl
 * are affected; all other processes fall through untouched.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/mm.h>

#include "shadow.h"
#include "hk.h"
#include "hk_inline.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("research PoC - wxshadow LKM port");
MODULE_DESCRIPTION("read/execute separated shadow pages");
MODULE_VERSION("0.2-poc");

/* Assembly stubs and their trampoline slots (shadow_stub.S). */
extern void shadow_df_stub(void);
extern void shadow_fpt_stub(void);
extern void shadow_exit_mmap_stub(void);
extern void shadow_dup_stub(void);
extern unsigned long shadow_df_tramp;    /* defined in shadow_fault.c */
extern unsigned long shadow_fpt_tramp;   /* defined in shadow_gup.c */

/* Trampoline slots filled by hk_inline_hook_stub(). */
unsigned long shadow_exit_mmap_tramp;
unsigned long shadow_dup_tramp;

static struct hk_inline hk_df, hk_fpt, hk_exit, hk_dup;

/* ---- before helpers called from assembly stubs ------------------------ */

noinline void shadow_exit_mmap_before(void *mm)
{
    if (mm)
        shadow_teardown_mm((struct mm_struct *)mm);
}
EXPORT_SYMBOL_GPL(shadow_exit_mmap_before);

noinline void shadow_dup_before(void *oldmm)
{
    /*
     * NOTE: dup_mmap runs under mmap_write_lock; doing PTE rewrites + TLB
     * flushes here can deadlock.  Full wxshadow fork protection needs a
     * before/after pair with careful locking.  For the PoC we do nothing:
     * the worst case is that a forked child sees a patched mapping, which is
     * acceptable for controlled single-process tests.  Do not run untrusted
     * forking workloads with an injected process.
     */
}
EXPORT_SYMBOL_GPL(shadow_dup_before);

/* ---- procfs control ---------------------------------------------------- */

static int sh_proc_show(struct seq_file *m, void *v)
{
    struct shadow_page *sp;

    seq_puts(m, "va               orig_pfn         shadow_pfn       state\n");
    spin_lock(&shadow_lock);
    list_for_each_entry(sp, &shadow_pages, list)
        seq_printf(m, "0x%016lx 0x%016lx 0x%016lx %s\n",
                   sp->va, sp->pfn_original, sp->pfn_shadow,
                   sp->state == SH_STATE_SHADOW_X ? "shadow" :
                   sp->state == SH_STATE_STEPPING ? "stepping" : "original");
    spin_unlock(&shadow_lock);
    return 0;
}

static int sh_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, sh_proc_show, NULL);
}

/*
 * Write commands:
 *   "install <pid> <va_hex> <off_dec> <hexbytes>\n"   patch copy, no BRK
 *   "brk <pid> <va_hex> <off_dec> <hexbytes>\n"       append brk #7 at off
 *   "release <pid> <va_hex>\n"
 *   "release_all\n"
 */
static ssize_t sh_proc_write(struct file *file, const char __user *buf,
                             size_t count, loff_t *pos)
{
    char kbuf[512], cmd[16], hex[256] = {0};
    int pid, off, n = 0;
    unsigned long va;
    size_t copy = min(count, sizeof(kbuf) - 1);
    struct task_struct *task;
    struct mm_struct *mm = NULL;
    struct shadow_page *sp;

    if (copy_from_user(kbuf, buf, copy))
        return -EFAULT;
    kbuf[copy] = 0;

    if (!strcmp(kbuf, "release_all\n") || !strcmp(kbuf, "release_all")) {
        shadow_teardown_all();
        return count;
    }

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

    if (!strcmp(cmd, "install") || !strcmp(cmd, "brk")) {
        unsigned char patch[128];
        int len = (int)strlen(hex) / 2, i;
        bool is_brk = !strcmp(cmd, "brk");

        if (!is_brk && (len <= 0 || len > (int)sizeof(patch) - 4)) {
            mmput(mm);
            return -EINVAL;
        }
        if (is_brk && len > (int)sizeof(patch) - 4) {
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
        if (is_brk) {
            u32 insn = SH_BRK_INSN;
            memcpy(patch + len, &insn, 4);   /* append brk #7 */
            len += 4;
            n = shadow_install_page(mm, va, patch, len, off);
        } else {
            n = shadow_install_page(mm, va, patch, len, off);
        }
    } else if (!strcmp(cmd, "release")) {
        sp = shadow_find_page(mm, va & PAGE_MASK);
        if (sp) {
            shadow_page_put(sp);         /* drop lookup ref */
            shadow_teardown_mm(mm);      /* restores and frees all this mm's pages */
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

    pr_info("shadow_lkm: init v0.2 (per-process read/exec split)\n");

    rc = hk_init(&cfg);
    if (rc) {
        pr_err("shadow_lkm: hk_init failed %d\n", rc);
        return rc;
    }

    rc = hk_inline_hook_stub(&hk_df, "do_page_fault",
                             (unsigned long)shadow_df_stub, &shadow_df_tramp);
    if (rc) {
        pr_err("shadow_lkm: hook do_page_fault failed %d\n", rc);
        goto out_hk;
    }

    rc = hk_inline_hook_stub(&hk_fpt, "follow_page_pte",
                             (unsigned long)shadow_fpt_stub, &shadow_fpt_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook follow_page_pte failed %d (GUP hide off)\n", rc);

    rc = hk_inline_hook_stub(&hk_exit, "exit_mmap",
                             (unsigned long)shadow_exit_mmap_stub,
                             &shadow_exit_mmap_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook exit_mmap failed %d (exit cleanup off)\n", rc);

    /* dup_mmap fork-guard intentionally NOT installed (see shadow_dup_before). */
    shadow_bp_init();

    sh_proc = proc_create("shadow_ctl", 0600, NULL, &sh_proc_ops);
    if (!sh_proc) {
        pr_err("shadow_lkm: proc_create failed\n");
        rc = -ENOMEM;
        goto out_unhook;
    }

    pr_info("shadow_lkm: ready; /proc/shadow_ctl up\n");
    return 0;

out_unhook:
    if (shadow_exit_mmap_tramp) hk_inline_unhook(&hk_exit);
    if (shadow_fpt_tramp) hk_inline_unhook(&hk_fpt);
    hk_inline_unhook(&hk_df);
    shadow_bp_exit();
out_hk:
    hk_exit();
    return rc;
}

static void __exit shadow_exit(void)
{
    if (sh_proc)
        remove_proc_entry("shadow_ctl", NULL);

    shadow_bp_exit();
    shadow_teardown_all();

    if (shadow_exit_mmap_tramp) hk_inline_unhook(&hk_exit);
    if (shadow_fpt_tramp) hk_inline_unhook(&hk_fpt);
    hk_inline_unhook(&hk_df);
    hk_exit();
    pr_info("shadow_lkm: exit\n");
}

module_init(shadow_init);
module_exit(shadow_exit);
