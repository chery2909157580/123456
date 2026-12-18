// SPDX-License-Identifier: GPL-2.0-only
/*
 * shadow_sig - swallow Bangbang anti-hook suicide signals for com.icbc.
 *
 * The  ICBC banking shell (Bangbang libDexHelper.so) kills its own process by
 * executing `mov sp,#0; br <low-unmapped-addr>`.  That faults at a very low
 * virtual address (0x15dc / 0x88c / ... observed in tombstones) and the arm64
 * fault handler sends SIGSEGV via:
 *
 *     do_page_fault() -> arm64_force_sig_fault(SIGSEGV, SEGV_MAPERR, far, name)
 *
 * with x0=signo, x1=code, x2=far (the fault address).  The suicide blocks are
 * numerous (10+ static, plus runtime-decrypted ones) so patching them one by
 * one is a dead end.  Instead we intercept the single signal-production point.
 *
 * A kprobe on arm64_force_sig_fault checks:
 *   - current->comm == "com.icbc"      (target app only)
 *   - signo == SIGSEGV (11)
 *   - far < 0x10000                    (自杀特征: 跳未映射低地址)
 * rewrites the signal number in x0 from SIGSEGV to SIGCONT (a harmless
 * "continue" signal with default action = ignore/continue).  The function then
 * runs to completion normally - no PC/stack manipulation, no skipped prologue,
 * no emulated return - but the process receives SIGCONT instead of SIGSEGV and
 * therefore does not die.  The faulting thread resumes after the `br`, so the
 * shell's suicide simply has no effect while our hook stays installed and can
 * capture plaintext.
 *
 * CRITICAL discrimination (learned from first experiment): normal Java NPEs in
 * ART ALSO raise force_sig_fault(SIGSEGV, ..., low addr) at very high frequency
 * (~2e5/s) - that is how ART implements null checks.  Matching on signo+low
 * far alone misclassifies every NPE as suicide and wedges the app.  The suicide
 * blocks first execute `mov x0,#0; mov sp,x0`, so at the real suicide the
 * interrupted USER stack pointer is exactly 0, which never happens for a Java
 * NPE.  We therefore require current_pt_regs()->sp == 0 (plus low far).  A
 * `npe` counter tracks the low-addr SIGSEGVs we deliberately leave alone.
 *
 * Everything is gated by an off-by-default switch and a procfs control node:
 *   echo enable  > /proc/sigguard
 *   echo disable > /proc/sigguard
 *   cat  /proc/sigguard
 *
 * Safety: kprobe uses symbol_resolver (kallsyms via kallrecon) because the
 * device has kptr_restrict.  No user memory, code bytes, or ArtMethod fields
 * are modified.  Completely reversible via `disable` or module unload.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/kprobes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <asm/ptrace.h>

#include "symbol_resolver.h"

#define SIGGUARD_PROC   "sigguard"
#define TARGET_COMM     "com.icbc"
#define SIGGUARD_SIG    "arm64_force_sig_fault"

#define SIGSEGV_NR      11
#define SIGCONT_NR      18
#define LOW_ADDR_LIMIT  0x10000UL

static struct kprobe sig_kp;
static bool sig_kp_armed;
static bool sigguard_enabled;                 /* off by default */
static atomic64_t sg_seen  = ATOMIC64_INIT(0); /* suicide SIGSEGVs intercepted (sp==0) */
static atomic64_t sg_total = ATOMIC64_INIT(0); /* all arm64_force_sig_fault hits for target */
static atomic64_t sg_npe   = ATOMIC64_INIT(0); /* low-addr SIGSEGV left alone (sp!=0) */

/* comm check: comm is 16 bytes, NUL padded; compare exact 8-byte target plus boundary */
static inline bool is_target_comm(void)
{
	return strncmp(current->comm, TARGET_COMM, sizeof(TARGET_COMM) - 1) == 0;
}

/*
 * arm64_force_sig_fault(int signo, int code, unsigned long far, const char *str)
 *   arm64 pre-handler pt_regs: x0=regs[0]=signo, x1=regs[1]=code,
 *                              x2=regs[2]=far, x3=regs[3]=str
 */
static int sig_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
	int signo;
	unsigned long far;

	(void)p;
	if (!READ_ONCE(sigguard_enabled))
		return 0;
	if (!is_target_comm())
		return 0;

	atomic64_inc(&sg_total);
	signo = (int)regs->regs[0];
	far   = (unsigned long)regs->regs[2];

	if (signo == SIGSEGV_NR && far < LOW_ADDR_LIMIT) {
		/*
		 * current_pt_regs() is the interrupted user context of the faulting
		 * thread.  A real Bangbang suicide has just run `mov x0,#0; mov sp,x0`
		 * so user sp == 0.  A normal ART null-check NPE has a healthy sp.
		 * Without this test every Java NPE (~2e5/s) would be misclassified.
		 */
		struct pt_regs *uregs = current_pt_regs();
		unsigned long usp = uregs ? uregs->sp : ~0UL;

		if (usp == 0) {
			atomic64_inc(&sg_seen);
			/* Rewrite signo in x0; function runs to completion, sends SIGCONT
			 * instead of a fatal SIGSEGV.  No stack/PC manipulation. */
			regs->regs[0] = SIGCONT_NR;
			return 0;
		}
		/* ordinary low-addr SIGSEGV (Java NPE): leave untouched */
		atomic64_inc(&sg_npe);
	}
	return 0;
}

static int sigguard_arm(void)
{
	unsigned long addr;
	int ret;

	if (sig_kp_armed)
		return 0;

	addr = find_kernel_symbol_exact(SIGGUARD_SIG);
	if (!addr) {
		pr_err("sigguard: cannot resolve %s\n", SIGGUARD_SIG);
		return -ENOENT;
	}

	memset(&sig_kp, 0, sizeof(sig_kp));
	sig_kp.addr = (kprobe_opcode_t *)addr;
	sig_kp.pre_handler = sig_kp_pre;
	ret = register_kprobe(&sig_kp);
	if (ret) {
		pr_err("sigguard: register_kprobe(%s @0x%lx) failed %d\n",
		       SIGGUARD_SIG, addr, ret);
		return ret;
	}
	sig_kp_armed = true;
	pr_info("sigguard: armed on %s @0x%lx\n", SIGGUARD_SIG, addr);
	return 0;
}

static void sigguard_disarm(void)
{
	if (!sig_kp_armed)
		return;
	unregister_kprobe(&sig_kp);
	sig_kp_armed = false;
	pr_info("sigguard: disarmed\n");
}

/* ---- procfs control: /proc/sigguard ---- */
static int sg_show(struct seq_file *m, void *v)
{
	seq_printf(m, "enabled=%d armed=%d seen=%lld npe=%lld total=%lld target=%s sym=%s\n",
		   READ_ONCE(sigguard_enabled) ? 1 : 0,
		   sig_kp_armed ? 1 : 0,
		   (long long)atomic64_read(&sg_seen),
		   (long long)atomic64_read(&sg_npe),
		   (long long)atomic64_read(&sg_total),
		   TARGET_COMM, SIGGUARD_SIG);
	return 0;
}

static int sg_open(struct inode *inode, struct file *file)
{
	return single_open(file, sg_show, NULL);
}

static ssize_t sg_write(struct file *file, const char __user *buf,
			size_t len, loff_t *ppos)
{
	char kbuf[32];
	size_t n = min(len, sizeof(kbuf) - 1);
	int ret;

	if (copy_from_user(kbuf, buf, n))
		return -EFAULT;
	kbuf[n] = '\0';

	if (strncmp(kbuf, "enable", 6) == 0) {
		ret = sigguard_arm();
		if (ret)
			return ret;
		atomic64_set(&sg_seen, 0);
		atomic64_set(&sg_total, 0);
		atomic64_set(&sg_npe, 0);
		WRITE_ONCE(sigguard_enabled, true);
		pr_info("sigguard: ENABLED (swallow low-addr SIGSEGV for %s)\n",
			TARGET_COMM);
	} else if (strncmp(kbuf, "disable", 7) == 0) {
		WRITE_ONCE(sigguard_enabled, false);
		sigguard_disarm();
		pr_info("sigguard: DISABLED\n");
	} else {
		return -EINVAL;
	}
	return len;
}

static const struct proc_ops sg_fops = {
	.proc_open    = sg_open,
	.proc_read    = seq_read,
	.proc_write   = sg_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

static struct proc_dir_entry *sg_proc;

int __init shadow_sig_init(void)
{
	sg_proc = proc_create(SIGGUARD_PROC, 0600, NULL, &sg_fops);
	if (!sg_proc) {
		pr_err("sigguard: proc_create failed\n");
		return -ENOMEM;
	}
	/* resolver must be up; shadow_main calls ksu_init_symbol_resolver in its init */
	pr_info("sigguard: ready, write 'enable' to /proc/%s to arm (OFF by default)\n",
		SIGGUARD_PROC);
	return 0;
}

void shadow_sig_exit(void)
{
	WRITE_ONCE(sigguard_enabled, false);
	sigguard_disarm();
	if (sg_proc)
		remove_proc_entry(SIGGUARD_PROC, NULL);
}
