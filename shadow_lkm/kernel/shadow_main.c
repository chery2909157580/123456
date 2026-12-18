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

#ifndef CLONE_VM
#define CLONE_VM 0x00000100
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("research PoC - wxshadow LKM port");
MODULE_DESCRIPTION("read/execute separated shadow pages");
MODULE_VERSION("0.6-full");

/* Assembly stubs and their trampoline slots (shadow_stub.S). */
extern void shadow_df_stub(void);
extern void shadow_fpt_stub(void);
extern void shadow_exit_mmap_stub(void);

/* shadow_sig.c: opt-in kprobe guard against com.icbc low-addr suicide SIGSEGV */
int shadow_sig_init(void);
void shadow_sig_exit(void);
extern void shadow_dup_stub(void);
extern void shadow_brk_stub(void);
extern void shadow_step_stub(void);
extern void shadow_copy_stub(void);
extern void shadow_mm_stub(void);
extern unsigned long shadow_df_tramp;    /* defined in shadow_fault.c */
extern unsigned long shadow_fpt_tramp;   /* defined in shadow_gup.c */
extern unsigned long shadow_brk_tramp;   /* defined in shadow_bp.c */
extern unsigned long shadow_step_tramp;  /* defined in shadow_bp.c */

/* Trampoline slots filled by hk_inline_hook_stub(). */
unsigned long shadow_exit_mmap_tramp;
unsigned long shadow_dup_tramp;
unsigned long shadow_copy_tramp;

static struct hk_inline hk_df, hk_fpt, hk_ex, hk_dup;
static struct hk_inline hk_brk, hk_step, hk_copy, hk_mm;
bool hooks_enabled;
static bool hk_engine_ready;

/* forward decls (sh_proc_write uses these before their definition) */
static int shadow_hooks_enable(void);
static void shadow_hooks_disable(void);

/* ---- before helpers called from assembly stubs ------------------------ */

noinline void shadow_exit_mmap_before(void *mm)
{
    if (mm) {
        shadow_watch_ban_mm((struct mm_struct *)mm);
        shadow_teardown_mm((struct mm_struct *)mm);
    }
}
EXPORT_SYMBOL_GPL(shadow_exit_mmap_before);

noinline void shadow_dup_before(void *oldmm)
{
    /* copy_process hook is the primary fork barrier; dup_mmap is optional. */
    if (oldmm)
        shadow_fork_pause((struct mm_struct *)oldmm);
}
EXPORT_SYMBOL_GPL(shadow_dup_before);

/*
 * copy_process(clone_flags, ...): fork barrier installed as a PAC-safe entry
 * stub.  CLONE_VM threads share the mm, so no page-table copy happens and no
 * pause is needed.  Return 1 when we paused the parent so the after half
 * knows to resume it.
 */
noinline int shadow_copy_before(unsigned long clone_flags)
{
    struct mm_struct *mm;

    if (clone_flags & CLONE_VM)
        return 0;
    /* run the after half for watched parents too, so watch inheritance
     * works even before any shadow page exists (bootstrap problem). */
    if (shadow_watch_hit(current->tgid))
        return 1;
    if (list_empty(&shadow_pages))
        return 0;
    mm = get_task_mm(current);
    if (!mm)
        return 0;
    shadow_fork_pause(mm);
    mmput(mm);
    return 1;
}
EXPORT_SYMBOL_GPL(shadow_copy_before);

noinline void shadow_copy_after(unsigned long clone_flags, int paused)
{
    struct mm_struct *mm;

    if (paused) {
        mm = get_task_mm(current);
        if (mm) {
            shadow_fork_resume(mm);
            mmput(mm);
        }
    }
    /* watch inheritance: a forked child of a watched process is watched
     * from birth (closes the spawn->decrypt timing gap).  copy_process
     * already linked the child into current->children (list tail). */
    if (shadow_watch_hit(current->tgid)) {
        struct list_head *lp = current->children.prev;
        struct task_struct *c = NULL;

        if (lp != &current->children)
            c = list_entry(lp, struct task_struct, sibling);
        if (c && c->real_parent == current && c->tgid != current->tgid &&
            !shadow_watch_hit(c->tgid)) {
            int rc = shadow_watch_add(c->tgid);
            pr_info("shadow_lkm: inherit watch -> %d rc=%d\n", c->tgid, rc);
        }
    }
}
EXPORT_SYMBOL_GPL(shadow_copy_after);

/* ---- procfs control ---------------------------------------------------- */

static int sh_proc_show(struct seq_file *m, void *v)
{
    struct shadow_page *sp;

    seq_printf(m, "hooks_enabled=%d\n", hooks_enabled);
    seq_printf(m, "df=%d fpt=%d exit=%d brk=%d step=%d fork=%d\n",
               !!shadow_df_tramp, !!shadow_fpt_tramp, !!shadow_exit_mmap_tramp,
               !!shadow_brk_tramp, !!shadow_step_tramp, !!shadow_copy_tramp);
    seq_printf(m, "sweep=%d vmas=%d pages=%d nullpg=%d shadowed=%d nsig=%d\n",
               atomic_read(&sh_sweeps), atomic_read(&sh_dbg_vmas),
               atomic_read(&sh_dbg_pages), atomic_read(&sh_dbg_nullpg),
               atomic_read(&sh_dbg_shadowed), atomic_read(&sh_dbg_nsig));
    seq_printf(m, "mm_seen=%d mm_queued=%d mm_installed=%d mm_readback_ok=%d\n",
               atomic_read(&sh_mm_seen), atomic_read(&sh_mm_queued),
               atomic_read(&sh_mm_installed), atomic_read(&sh_mm_readback_ok));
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

    if (!strcmp(kbuf, "enable\n") || !strcmp(kbuf, "enable")) {
        n = shadow_hooks_enable();
        return n < 0 ? n : count;
    }
    if (!strcmp(kbuf, "disable\n") || !strcmp(kbuf, "disable")) {
        shadow_hooks_disable();
        return count;
    }
    if (!strcmp(kbuf, "release_all\n") || !strcmp(kbuf, "release_all")) {
        shadow_teardown_all();
        return count;
    }
    /* Deterministic 4-byte signature: "sig4 <8hexchars>".  The generic
     * `sig` parser above truncates to 2 bytes on some shells; use this for
     * fixed-width arm64 instruction signatures such as 1052ff97. */
    if (!strncmp(kbuf, "sig4 ", 5)) {
        unsigned char sb4[4];
        int k;
        for (k = 0; k < 4; k++) {
            int hi = kbuf[5 + k*2], lo = kbuf[6 + k*2];
            int hv, lv;
            if (hi >= '0' && hi <= '9') hv = hi - '0';
            else if (hi >= 'a' && hi <= 'f') hv = hi - 'a' + 10;
            else if (hi >= 'A' && hi <= 'F') hv = hi - 'A' + 10;
            else return -EINVAL;
            if (lo >= '0' && lo <= '9') lv = lo - '0';
            else if (lo >= 'a' && lo <= 'f') lv = lo - 'a' + 10;
            else if (lo >= 'A' && lo <= 'F') lv = lo - 'A' + 10;
            else return -EINVAL;
            sb4[k] = (hv << 4) | lv;
        }
        n = shadow_sig_add(sb4, 4);
        pr_info("shadow_lkm: sig4#%d registered (4 bytes)\n", n);
        return n < 0 ? n : count;
    }

    {
        unsigned char sb[33];
        int p = 0;

        if (sscanf(kbuf, "sig %n", &p) == 0 && p > 0) {
            int len = 0;
            while (len < 32 && kbuf[p + len * 2] && kbuf[p + len * 2 + 1]) {
                unsigned int b;
                if (sscanf(kbuf + p + len * 2, "%2x", &b) != 1)
                    return -EINVAL;
                sb[len++] = (unsigned char)b;
            }
            if (!len)
                return -EINVAL;
            n = shadow_sig_add(sb, len);
            pr_info("shadow_lkm: sig#%d registered (%d bytes)\n", n, len);
            return n < 0 ? n : count;
        }
    }
    if (!strcmp(kbuf, "sigclear\n") || !strcmp(kbuf, "sigclear")) {
        shadow_sig_clear();
        return count;
    }
    {
        unsigned char pb[32];
        int p = 0;
        if (sscanf(kbuf, "wpatch %n", &p) == 0 && p > 0) {
            int len = 0;
            while (len < 32 && kbuf[p + len * 2] && kbuf[p + len * 2 + 1]) {
                unsigned int b;
                if (sscanf(kbuf + p + len * 2, "%2x", &b) != 1)
                    return -EINVAL;
                pb[len++] = (unsigned char)b;
            }
            if (!len)
                return -EINVAL;
            n = shadow_patch_set(pb, len);
            pr_info("shadow_lkm: watch patch set (%d bytes)\n", len);
            return n < 0 ? n : count;
        }
    }
    if (!strncmp(kbuf, "mmmode ", 7)) {
        int mode = 0;
        if (sscanf(kbuf + 7, "%d", &mode) < 1)
            return -EINVAL;
        shadow_mm_setmode(mode);
        return count;
    }
    if (!strncmp(kbuf, "mmdelay ", 8)) {
        unsigned int ms = 0;
        if (sscanf(kbuf + 8, "%u", &ms) < 1)
            return -EINVAL;
        shadow_mm_setdelay(ms);
        return count;
    }
    /* "mmon <fileoff_hex> <patchoff_hex> <hexbytes>\n" - arm decrypt-timed
     * install.  e.g. "mmon 5e000 624 1f2003d5".  "mmoff" disables it. */
    if (!strncmp(kbuf, "mmon ", 5) || !strcmp(kbuf, "mmon")) {
        unsigned long fo = 0;
        unsigned int po = 0;
        if (!strcmp(kbuf, "mmon")) {
            const u8 def[4] = { 0x1f, 0x20, 0x03, 0xd5 };
            n = shadow_mm_cfg(false, 0x5e000, 0x624, def, 4);
            return n < 0 ? n : count;
        }
        {
            unsigned char mb[16];
            int k = 0;
            n = 0;
            if (sscanf(kbuf + 5, "%lx %x %n", &fo, &po, &n) < 2)
                return -EINVAL;
            while (k < (int)sizeof(mb) && kbuf[5 + n + k*2] &&
                   kbuf[5 + n + 2*k + 1]) {
                unsigned int b;
                if (sscanf(kbuf + 5 + n + k*2, "%2x", &b) != 1)
                    return -EINVAL;
                mb[k++] = (unsigned char)b;
            }
            if (k <= 0)
                return -EINVAL;
            n = shadow_mm_cfg(true, fo, po, mb, k);
            return n < 0 ? n : count;
        }
    }
    /* "mmadd <patchoff_hex> <hexbytes>" - append a patch segment to the
     * current mmon page (call after mmon). e.g. "mmadd 3e8 47010014". */
    if (!strncmp(kbuf, "mmadd ", 6)) {
        unsigned int po = 0;
        unsigned char mb[16];
        int k = 0, consumed = 0;
        if (sscanf(kbuf + 6, "%x %n", &po, &consumed) < 1)
            return -EINVAL;
        while (k < 16 && kbuf[6 + consumed + k*2] &&
               kbuf[6 + consumed + 2*k + 1]) {
            unsigned int b;
            if (sscanf(kbuf + 6 + consumed + k*2, "%2x", &b) != 1)
                return -EINVAL;
            mb[k++] = (unsigned char)b;
        }
        if (k <= 0)
            return -EINVAL;
        n = shadow_mm_addseg(po, mb, k);
        return n < 0 ? n : count;
    }
    if (!strncmp(kbuf, "mmoff", 5)) {
        shadow_mm_cfg(false, 0, 0, (const u8 *)"\x1f\x20\x03\xd5", 4);
        return count;
    }

    if (!strncmp(kbuf, "watch ", 6)) {
        if (sscanf(kbuf + 6, "%d", &pid) < 1)
            return -EINVAL;
        n = shadow_watch_add(pid);
        pr_info("shadow_lkm: watch %d rc=%d\n", pid, n);
        return n < 0 ? n : count;
    }
    if (!strncmp(kbuf, "unwatch ", 8)) {
        if (sscanf(kbuf + 8, "%d", &pid) < 1)
            return -EINVAL;
        n = shadow_watch_del(pid);
        return n < 0 ? n : count;
    }

    /* Parse the command first: release has only 3 tokens, install/brk have 5. */
    n = 0;
    if (sscanf(kbuf, "%15s %n", cmd, &n) < 1)
        return -EINVAL;
    if (!strcmp(cmd, "release")) {
        if (sscanf(kbuf + n, "%d %lx", &pid, &va) < 2)
            return -EINVAL;
    } else if (!strcmp(cmd, "install") || !strcmp(cmd, "brk")) {
        int got = sscanf(kbuf + n, "%d %lx %d %255s", &pid, &va, &off, hex);
        /* "brk <pid> <va> <off>" is valid with no initial patch bytes. */
        if (got < 3 || (strcmp(cmd, "brk") && got < 4))
            return -EINVAL;
    } else {
        return -EINVAL;
    }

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

        if (!hooks_enabled) {
            mmput(mm);
            return -EPERM;         /* enable hooks first */
        }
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
            n = shadow_release_page(sp); /* restores only this page */
            shadow_page_put(sp);         /* drop lookup ref */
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

/* ---- hook enable/disable (explicit, for safe loading) ------------------ */

/*
 * Loading the module does NOT patch any kernel hot path.  Only an explicit
 * "enable" write installs the do_page_fault / follow_page_pte / exit_mmap
 * hooks.  This keeps insmod itself bootloop-safe: if enabling crashes,
 * a reboot returns to a clean kernel because the module is not auto-loaded.
 */
static int shadow_hooks_enable(void)
{
    struct hk_cfg cfg = { .resolve = shadow_hk_resolve };
    int rc;

    if (hooks_enabled)
        return 0;
    if (!hk_engine_ready) {
        rc = hk_init(&cfg);
        if (rc) {
            pr_err("shadow_lkm: hk_init failed %d\n", rc);
            return rc;
        }
        hk_engine_ready = true;
    }

    rc = hk_inline_hook_stub(&hk_df, "do_page_fault",
                             (unsigned long)shadow_df_stub, &shadow_df_tramp);
    if (rc) {
        pr_err("shadow_lkm: hook do_page_fault failed %d\n", rc);
        return rc;
    }
    rc = hk_inline_hook_stub(&hk_fpt, "follow_page_pte",
                             (unsigned long)shadow_fpt_stub, &shadow_fpt_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook follow_page_pte failed %d (GUP hide off)\n", rc);
    rc = hk_inline_hook_stub(&hk_ex, "exit_mmap",
                             (unsigned long)shadow_exit_mmap_stub,
                             &shadow_exit_mmap_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook exit_mmap failed %d (exit cleanup off)\n", rc);
    rc = hk_inline_hook_stub(&hk_brk, "brk_handler",
                             (unsigned long)shadow_brk_stub, &shadow_brk_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook brk_handler failed %d (BRK off)\n", rc);
    rc = hk_inline_hook_stub(&hk_step, "single_step_handler",
                             (unsigned long)shadow_step_stub, &shadow_step_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook single_step_handler failed %d (step off)\n", rc);
    rc = hk_inline_hook_stub(&hk_copy, "copy_process",
                             (unsigned long)shadow_copy_stub, &shadow_copy_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook copy_process failed %d (fork barrier off)\n", rc);
    rc = hk_inline_hook_stub(&hk_mm, "handle_mm_fault",
                             (unsigned long)shadow_mm_stub, &shadow_mm_tramp);
    if (rc)
        pr_warn("shadow_lkm: hook handle_mm_fault failed %d (decrypt-timed install off)\n", rc);

    hooks_enabled = true;
    pr_info("shadow_lkm: HOOKS ENABLED (df=%d fpt=%d exit=%d brk=%d step=%d fork=%d mm=%d)\n",
            !!shadow_df_tramp, !!shadow_fpt_tramp, !!shadow_exit_mmap_tramp,
            !!shadow_brk_tramp, !!shadow_step_tramp, !!shadow_copy_tramp,
            !!shadow_mm_tramp);
    return 0;
}

static void shadow_hooks_disable(void)
{
    if (!hooks_enabled)
        return;
    shadow_bp_exit();
    shadow_teardown_all();
    {
        const u8 def[4] = { 0x1f, 0x20, 0x03, 0xd5 };
        shadow_mm_cfg(false, 0x5e000, 0x624, def, 4);
    }
    if (shadow_mm_tramp)        { hk_inline_unhook(&hk_mm);  shadow_mm_tramp = 0; }
    if (shadow_copy_tramp)      { hk_inline_unhook(&hk_copy); shadow_copy_tramp = 0; }
    if (shadow_step_tramp)      { hk_inline_unhook(&hk_step); shadow_step_tramp = 0; }
    if (shadow_brk_tramp)       { hk_inline_unhook(&hk_brk); shadow_brk_tramp = 0; }
    if (shadow_exit_mmap_tramp) { hk_inline_unhook(&hk_ex); shadow_exit_mmap_tramp = 0; }
    if (shadow_fpt_tramp)       { hk_inline_unhook(&hk_fpt); shadow_fpt_tramp = 0; }
    if (shadow_df_tramp)        { hk_inline_unhook(&hk_df);  shadow_df_tramp = 0; }
    hooks_enabled = false;
    pr_info("shadow_lkm: HOOKS DISABLED\n");
}

/* ---- init / exit ------------------------------------------------------- */

static int __init shadow_init(void)
{
    int rc;

    /* Initialize symbol resolver (kallrecon) - safe, no kernel patching. */
    rc = ksu_init_symbol_resolver();
    if (rc) {
        pr_err("shadow_lkm: symbol resolver init failed %d (CFI/kallsyms)\n", rc);
        return rc;
    }

    /* Resolve single-step helpers; no kernel hot path is touched here. */
    shadow_bp_init();

    /* Safe load: no kernel hot path is touched until "enable" is written. */
    sh_proc = proc_create("shadow_ctl", 0600, NULL, &sh_proc_ops);
    if (!sh_proc) {
        pr_err("shadow_lkm: proc_create failed\n");
        return -ENOMEM;
    }
    rc = shadow_watch_init();
    if (rc) {
        pr_err("shadow_lkm: sweeper init failed %d\n", rc);
        remove_proc_entry("shadow_ctl", NULL);
        return rc;
    }
    /* sigguard: signal-level suicide fallback, OFF until explicitly enabled */
    rc = shadow_sig_init();
    if (rc)
        pr_warn("shadow_lkm: sigguard init failed %d (non-fatal)\n", rc);
    pr_info("shadow_lkm: loaded SAFE (hooks OFF, resolver ready). "
            "write 'enable' to /proc/shadow_ctl to install hooks; "
            "'enable' to /proc/sigguard for suicide SIGSEGV guard.\n");
    return 0;
}

static void __exit shadow_exit(void)
{
    shadow_sig_exit();
    shadow_watch_exit();
    shadow_hooks_disable();
    if (sh_proc)
        remove_proc_entry("shadow_ctl", NULL);
    if (hk_engine_ready)
        hk_exit();
    pr_info("shadow_lkm: exit\n");
}

module_init(shadow_init);
module_exit(shadow_exit);
