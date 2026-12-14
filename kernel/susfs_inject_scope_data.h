/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope_data.h - the UID set the open_redirect rules are restricted to (D layer)
 */

#ifndef __SUSFS_INJECT_SCOPE_DATA_H
#define __SUSFS_INJECT_SCOPE_DATA_H

#include <linux/types.h>

/* One bit per app id.  Android's per-user range is 100000, so an app id is
 * uid % 100000 - the same reduction upstream's uid_scheme code does
 * (susfs_open_view.h:119).  Storing the app id rather than the raw uid means
 * the list survives a secondary user: uid 10123 (user 0) and uid 110123
 * (user 1) are the same app and must not need two entries. */
#define SUSFS_INJECT_SCOPE_BITS	100000

/* Longest UID list the set parser accepts, in characters.  The parser works on
 * a heap copy of the string, so this limit is about the size of a list and not
 * about the stack: the set holds up to 1024 uids, and those with a separator
 * each need about 7 KiB.  A longer list is rejected rather than truncated, so
 * the caller is never left guessing what was applied. */
#define SUSFS_INJECT_SCOPE_LIST_MAX	8192

/* Whether the open_redirect rules are restricted to this set at all.
 *
 * The default is OFF, i.e. the module behaves exactly as the stock build does:
 * uid_scheme 3/4 answer "would KernelSU umount for this uid".  Turning the
 * restriction on replaces that answer with "is this uid in the set" - the set
 * then IS the scope, and a uid outside it is not redirected whatever its
 * umount state is.
 *
 * The switch exists so that a module loaded without a list keeps the stock
 * behaviour instead of redirecting nobody (an empty set with the restriction
 * on would silently disable every open_redirect rule). */
bool susfs_inject_scope_enabled(void);
void susfs_inject_scope_set_enabled(bool on);

/* Allocation of the two bitmaps.  Called from the feature init; a failure
 * here leaves the set empty and the restriction off, i.e. the stock behaviour. */
int susfs_inject_scope_data_init(void);
void susfs_inject_scope_data_exit(void);

/* Membership test.  Read by the open_redirect name layer on every open, so it
 * is a plain bit test on a READ_ONCE'd word - no locking, no allocation. */
bool susfs_inject_scope_contains(uid_t uid);

/* Set maintenance.  All of them take the write lock themselves and are safe to
 * call from the /proc node's write handler. */
int susfs_inject_scope_add(uid_t uid);
int susfs_inject_scope_del(uid_t uid);
int susfs_inject_scope_clear(void);
int susfs_inject_scope_set_from_string(const char *s);

/* Snapshot for the /proc node's read side: copies the current app ids into
 * buf (NUL terminated).  Returns the number of app ids in the set. */
int susfs_inject_scope_snapshot(char *buf, int buflen);

#endif /* __SUSFS_INJECT_SCOPE_DATA_H */
