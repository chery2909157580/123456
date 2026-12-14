/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope.c - the inject-scope feature (F layer)
 *
 * The feature owns the /proc/susfs_inject_scope node and the set behind it:
 * the bitmaps are in the data layer, the node in the phys layer.
 *
 * A failure to allocate the bitmaps is not fatal: the open_redirect rules
 * keep their stock behaviour.  The node is not created in that case - there
 * is no set for it to describe, and data_init() is only called once at module
 * init, so creating a node whose every write fails would offer no way back.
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
		/* The feature is optional.  No node, no set, stock rules - but do
		 * not hand out an interface that cannot do anything. */
		pr_warn("inject_scope: bitmap allocation failed (%d) - the open_redirect rules keep the stock uid_scheme behaviour\n",
			err);
		return 0;
	}

	SUSFS_LOGI("inject_scope: set ready (100000 app id bits)\n");
	/* The restriction itself is off until userspace writes to the node, so
	 * an armed node on its own still behaves exactly like the stock build. */
	susfs_inject_scope_proc_init();
	return 0;
}

void susfs_inject_scope_exit(void)
{
	susfs_inject_scope_proc_exit();
	susfs_inject_scope_data_exit();
}
