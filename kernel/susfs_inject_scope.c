/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope.c - the inject-scope feature (F layer)
 *
 * The feature owns the /proc/susfs_inject_scope node and the set behind it:
 * the bitmaps are in the data layer, the node in the phys layer.
 *
 * A failure to allocate the bitmaps is not fatal: the set stays empty and the
 * restriction stays off, which is the stock behaviour of the open_redirect
 * rules.  The node is still created, so that a retry is possible after the
 * memory pressure is gone.
 */

#include <linux/kernel.h>
#include <linux/module.h>

#include "susfs_inject_scope.h"
#include "susfs_inject_scope_data.h"
#include "susfs_inject_scope_phys.h"
#include "susfs_log.h"

int susfs_inject_scope_init(void)
{
	int err;

	err = susfs_inject_scope_data_init();
	if (err) {
		pr_warn("inject_scope: bitmap allocation failed (%d) - the open_redirect rules keep the stock uid_scheme behaviour\n",
			err);
	} else {
		SUSFS_LOGI("inject_scope: set ready (100000 app id bits)\n");
	}

	/* The node is created either way: with an empty set the restriction is
	 * off, so the node behaves like a no-op until it is told otherwise. */
	susfs_inject_scope_proc_init();
	return 0;
}

void susfs_inject_scope_exit(void)
{
	susfs_inject_scope_proc_exit();
	susfs_inject_scope_data_exit();
}
