/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope.h - the inject-scope feature interface (F layer)
 *
 * The feature exists to answer one question for the open_redirect rules: which
 * uids are the rules meant to cover?  The answer is a set that userspace keeps
 * in step with an injection scope, and it is deliberately NOT the KernelSU
 * umount list: that list is a root/exclusion permission decision, and widening
 * it to reach the rules would grant root exemptions to apps nobody injected.
 *
 * The set lives in susfs_inject_scope_data.c, the /proc node in
 * susfs_inject_scope_phys.c, and the open_redirect gate that consumes it in
 * susfs_or_entry_phys.c.
 */
#ifndef __SUSFS_INJECT_SCOPE_H
#define __SUSFS_INJECT_SCOPE_H

int susfs_inject_scope_init(void);
void susfs_inject_scope_exit(void);

#endif /* __SUSFS_INJECT_SCOPE_H */
