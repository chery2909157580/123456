/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope_phys.h - /proc/susfs_inject_scope node (P layer)
 */

#ifndef __SUSFS_INJECT_SCOPE_PHYS_H
#define __SUSFS_INJECT_SCOPE_PHYS_H

int susfs_inject_scope_proc_init(void);
void susfs_inject_scope_proc_exit(void);

#endif /* __SUSFS_INJECT_SCOPE_PHYS_H */
