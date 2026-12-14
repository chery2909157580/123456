/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope_phys.c - /proc/susfs_inject_scope node (P layer)
 *
 * The node is the interface the userspace side drives.  It is a proc node
 * rather than a module parameter because the scope it carries changes while the
 * module is loaded - a parameter is fixed at insmod time, which is exactly the
 * thing that has to be dynamic here.
 *
 * Protocol (one command per write):
 *
 *   set <uid>[,<uid>...]   replace the set; an empty list clears it
 *   add <uid>              add one uid
 *   del <uid>              remove one uid
 *   clear                  drop every uid
 *   enable <0|1>           turn the restriction on/off
 *
 * Reading the node prints the current set and the state of the switch.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>	/* kmalloc(), kfree() */
#include <linux/uaccess.h>
#include <linux/kstrtox.h>	/* kstrtol() */

#include "ksu_allow_gate.h"	/* susfs_control_visible() */
#include "susfs_control.h"
#include "susfs_inject_scope_data.h"
#include "susfs_inject_scope_phys.h"
#include "susfs_log.h"
#include "susfs_main_data.h"	/* susfs_expose_proc */

/* Long enough for a whole uid list: the set holds up to 1024 uids and those
 * with a separator each need about 7 KiB, so the parser's own limit plus room
 * for the command word is what this has to cover.
 *
 * The buffer is NOT on the stack.  A kernel stack is 16 KiB, and the 6.1+
 * kernels refuse a stack frame larger than 2 KiB with -Werror=frame-larger-than,
 * so a list that does not fit in 2 KiB has to live on the heap.  These two
 * functions are the only ones that touch it, and neither is on a hot path. */
#define INJECT_SCOPE_CMD_MAX	(SUSFS_INJECT_SCOPE_LIST_MAX + 32)

/* Split a command buffer on whitespace, in place.  Same shape as the parser
 * susfs_open_redirect.c uses for its own node; it is a file-local static
 * there, so this file carries its own copy rather than reaching across. */
static int inject_scope_split_ws(char *buf, char **argv, int max)
{
	int argc = 0;
	char *p = buf;

	while (argc < max) {
		while (*p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (*p == '\0')
			break;
		argv[argc++] = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n')
			p++;
		if (*p)
			*p++ = '\0';
	}
	return argc;
}

static int inject_scope_proc_show(struct seq_file *m, void *v)
{
	char *list;
	int n;

	/* On the heap, not on the stack - see INJECT_SCOPE_CMD_MAX. */
	list = kmalloc(INJECT_SCOPE_CMD_MAX, GFP_KERNEL);
	if (!list) {
		/* The state of the switch is still worth answering with: a reader
		 * that cannot get the list still learns whether the restriction is
		 * on. */
		seq_printf(m, "enabled=%d\n", susfs_inject_scope_enabled() ? 1 : 0);
		seq_printf(m, "count=0\n");
		seq_printf(m, "uids=\n");
		return 0;
	}

	n = susfs_inject_scope_snapshot(list, INJECT_SCOPE_CMD_MAX);
	seq_printf(m, "enabled=%d\n", susfs_inject_scope_enabled() ? 1 : 0);
	seq_printf(m, "count=%d\n", n);
	seq_printf(m, "uids=%s\n", list);
	kfree(list);
	return 0;
}

static int inject_scope_proc_open(struct inode *inode, struct file *file)
{
	/* Same contract as the other nodes: the ENOENT for a non-root caller
	 * comes from sus_path's hidden set, and a restrictive mode would answer
	 * EACCES - which would leak that the node exists. */
	if (!susfs_control_visible())
		return -ENOENT;
	return single_open(file, inject_scope_proc_show, NULL);
}

static ssize_t inject_scope_proc_write(struct file *file, const char __user *buf,
				       size_t len, loff_t *off)
{
	char *cmd;
	char *argv[4];
	int argc, err;

	/* An fd opened before the opener dropped privileges must not become a way
	 * in. */
	if (!susfs_control_visible())
		return -ENOENT;

	/* A command longer than the buffer is refused rather than cut short: a
	 * truncated uid list would apply a list nobody asked for. */
	if (len >= INJECT_SCOPE_CMD_MAX)
		return -E2BIG;

	/* On the heap, not on the stack - see INJECT_SCOPE_CMD_MAX. */
	cmd = kmalloc(INJECT_SCOPE_CMD_MAX, GFP_KERNEL);
	if (!cmd)
		return -ENOMEM;
	if (copy_from_user(cmd, buf, len)) {
		kfree(cmd);
		return -EFAULT;
	}
	cmd[len] = 0;

	argc = inject_scope_split_ws(cmd, argv, 4);
	if (argc == 0) {
		kfree(cmd);
		return len;
	}

	err = -EINVAL;
	if (!strcmp(argv[0], "set") && argc == 2) {
		err = susfs_inject_scope_set_from_string(argv[1]);
	} else if (!strcmp(argv[0], "add") && argc == 2) {
		long v;

		/* kstrtol, not simple_strtol: the latter is not an exported symbol in
		 * a GKI kernel, and this module imports what it uses by name
		 * (imports_guard.c).  kstrtol is the one the other rule parsers use
		 * (susfs_open_redirect.c). */
		if (kstrtol(argv[1], 10, &v) || v < 0)
			err = -EINVAL;
		else
			err = susfs_inject_scope_add((uid_t)v);
	} else if (!strcmp(argv[0], "del") && argc == 2) {
		long v;

		if (kstrtol(argv[1], 10, &v) || v < 0)
			err = -EINVAL;
		else
			err = susfs_inject_scope_del((uid_t)v);
	} else if (!strcmp(argv[0], "clear") && argc == 1) {
		err = susfs_inject_scope_clear();
	} else if (!strcmp(argv[0], "enable") && argc == 2) {
		if (!strcmp(argv[1], "0") || !strcmp(argv[1], "1")) {
			susfs_inject_scope_set_enabled(argv[1][0] == '1');
			err = 0;
		}
	}

	if (err) {
		/* The command word is bounded in the log.  The node is writable by
		 * everyone the control gate lets through, and an unbounded string
		 * here would be a way to fill the kernel log with one write.
		 *
		 * It is read before the buffer is freed: argv points into it. */
		pr_warn("inject_scope proc write '%.32s' -> err %d\n", argv[0], err);
		kfree(cmd);
		return err;
	}
	kfree(cmd);
	return len;
}

static const struct proc_ops inject_scope_proc_ops = {
	.proc_open = inject_scope_proc_open,
	.proc_read = seq_read,
	.proc_write = inject_scope_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static struct proc_dir_entry *inject_scope_proc_entry;

int susfs_inject_scope_proc_init(void)
{
	if (susfs_control_node_allowed()) {
		inject_scope_proc_entry = proc_create("susfs_inject_scope", 0777, NULL,
						      &inject_scope_proc_ops);
		if (!inject_scope_proc_entry) {
			pr_warn("proc_create(susfs_inject_scope) failed\n");
			return -ENOMEM;
		}
		SUSFS_LOGI("inject_scope: armed (proc: /proc/susfs_inject_scope)\n");
	} else {
		SUSFS_LOGI("inject_scope: /proc node not created (expose_proc=%d lsm=%d)\n",
			   (int)susfs_expose_proc, (int)sus_path_lsm_active());
	}
	return 0;
}

void susfs_inject_scope_proc_exit(void)
{
	if (inject_scope_proc_entry) {
		proc_remove(inject_scope_proc_entry);
		inject_scope_proc_entry = NULL;
	}
}
