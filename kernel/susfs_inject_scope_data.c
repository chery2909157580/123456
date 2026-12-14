/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_inject_scope_data.c - the UID set the open_redirect rules are restricted to (D layer)
 *
 * The set answers one question: "is this uid in the scope that the open_redirect
 * rules are meant to cover?".  It is fed from userspace (the /proc node below),
 * which is what makes it track an injection scope that changes while the module
 * is loaded - the point of the whole exercise, and the reason this is a set of
 * app ids rather than a load-time module parameter.
 *
 * Layout: one bit per app id (uid % 100000), in a bitmap.  The read path is a
 * single bit test on a bitmap that is published as a whole, so the open path
 * never takes a lock and never allocates.
 *
 * The bitmap is allocated, not on the stack: 100000 bits is 12.5 KiB, and a
 * kernel stack is 16 KiB in total - a stack copy of the bitmap would be one
 * stack frame away from an overflow.  Two buffers are kept so a writer can
 * build the next set while the readers keep using the current one.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/bitmap.h>	/* set_bit(), clear_bit(), test_bit(), bitmap_zero() */
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/kstrtox.h>	/* kstrtol() */

#include "susfs_inject_scope_data.h"

/* Words in the bitmap. */
#define INJECT_SCOPE_WORDS	(BITS_TO_LONGS(SUSFS_INJECT_SCOPE_BITS))

/* Two bitmaps and an index.  A writer fills the one that is NOT published and
 * then swaps the index, so a reader sees either the old set or the new one and
 * never a half-updated one.  This is why the readers below take no lock: the
 * index they read is consistent, and the worst a stale read costs is that one
 * open uses the previous set. */
static unsigned long *inject_scope_buf[2];
static unsigned int inject_scope_cur;

static DEFINE_SPINLOCK(inject_scope_lock);

/* Whether the restriction is active.  A separate flag rather than "the set is
 * not empty": an empty set with the restriction ON means "redirect nobody",
 * which is a legitimate state (it disables every rule that asks for it), while
 * an empty set with the restriction OFF means "behave like the stock build". */
static bool inject_scope_on;

/* The app id of a uid: the same reduction upstream's uid_scheme code does
 * (susfs_open_view.h:119), so a user-0 uid and its user-1 counterpart share one
 * entry. */
static inline u32 inject_scope_appid(uid_t uid)
{
	return (u32)(uid % SUSFS_INJECT_SCOPE_BITS);
}

bool susfs_inject_scope_enabled(void)
{
	return READ_ONCE(inject_scope_on);
}

void susfs_inject_scope_set_enabled(bool on)
{
	WRITE_ONCE(inject_scope_on, on);
}

int susfs_inject_scope_data_init(void)
{
	int i;

	/* Two buffers: the published one and the one a writer builds into.  The
	 * allocation is GFP_KERNEL: this runs from the module init, which may
	 * sleep, and the buffers are freed at exit. */
	for (i = 0; i < 2; i++) {
		inject_scope_buf[i] = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long),
					      GFP_KERNEL);
		if (!inject_scope_buf[i]) {
			while (--i >= 0) {
				kfree(inject_scope_buf[i]);
				inject_scope_buf[i] = NULL;
			}
			return -ENOMEM;
		}
	}
	WRITE_ONCE(inject_scope_cur, 0);
	return 0;
}

void susfs_inject_scope_data_exit(void)
{
	int i;

	for (i = 0; i < 2; i++) {
		kfree(inject_scope_buf[i]);
		inject_scope_buf[i] = NULL;
	}
}

/* The hot path: one bit test, no lock.  The bitmap is only ever replaced as a
 * whole, never modified in place under the readers' feet. */
bool susfs_inject_scope_contains(uid_t uid)
{
	const unsigned long *bits;
	u32 appid;
	unsigned int cur;

	if (!READ_ONCE(inject_scope_on))
		return false;

	appid = inject_scope_appid(uid);
	cur = READ_ONCE(inject_scope_cur);
	/* Pair with the writer's smp_wmb(): on a weakly ordered CPU the new index
	 * becoming visible is not by itself proof that the bitmap it names has
	 * finished being copied. */
	smp_rmb();
	bits = READ_ONCE(inject_scope_buf[cur & 1]);
	if (!bits)
		return false;

	return test_bit(appid, bits) ? true : false;
}

/* The published bitmap, or NULL when data_init() failed and there is no set.
 * Called with the lock held. */
static inline const unsigned long *inject_scope_current_locked(void)
{
	return inject_scope_buf[inject_scope_cur & 1];
}

/* Publish a copy of the given bitmap under the lock, then swap.  The caller
 * holds the lock.  The source may be the currently published buffer (for the
 * add/del paths) or a scratch buffer (for the set path).
 *
 * -ENOMEM when the bitmaps were never allocated: a writer must learn that its
 * command did nothing instead of being told it succeeded. */
static int inject_scope_publish_locked(const unsigned long *src)
{
	unsigned int cur = inject_scope_cur;
	unsigned long *dst = inject_scope_buf[(cur + 1) & 1];

	if (!dst)
		return -ENOMEM;
	memcpy(dst, src, INJECT_SCOPE_WORDS * sizeof(unsigned long));
	/* The new bitmap is complete before the index that points at it is
	 * published. */
	smp_wmb();
	WRITE_ONCE(inject_scope_cur, cur + 1);
	return 0;
}

int susfs_inject_scope_add(uid_t uid)
{
	unsigned long *snapshot;
	const unsigned long *cur;
	u32 appid = inject_scope_appid(uid);
	int err;

	snapshot = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;

	spin_lock(&inject_scope_lock);
	cur = inject_scope_current_locked();
	if (!cur) {
		err = -ENOMEM;
	} else {
		memcpy(snapshot, cur, INJECT_SCOPE_WORDS * sizeof(unsigned long));
		set_bit(appid, snapshot);
		err = inject_scope_publish_locked(snapshot);
	}
	spin_unlock(&inject_scope_lock);

	kfree(snapshot);
	return err;
}

int susfs_inject_scope_del(uid_t uid)
{
	unsigned long *snapshot;
	const unsigned long *cur;
	u32 appid = inject_scope_appid(uid);
	int err;

	snapshot = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;

	spin_lock(&inject_scope_lock);
	cur = inject_scope_current_locked();
	if (!cur) {
		err = -ENOMEM;
	} else {
		memcpy(snapshot, cur, INJECT_SCOPE_WORDS * sizeof(unsigned long));
		clear_bit(appid, snapshot);
		err = inject_scope_publish_locked(snapshot);
	}
	spin_unlock(&inject_scope_lock);

	kfree(snapshot);
	return err;
}

int susfs_inject_scope_clear(void)
{
	unsigned long *snapshot;
	int err;

	snapshot = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long), GFP_KERNEL);
	if (!snapshot)
		return -ENOMEM;

	spin_lock(&inject_scope_lock);
	err = inject_scope_publish_locked(snapshot);
	spin_unlock(&inject_scope_lock);

	kfree(snapshot);
	return err;
}

/* Parse a comma separated list of uids: "10123,10124,10125".  An empty string
 * clears the set.  A malformed element rejects the whole command - a half
 * applied list would be worse than none, because the caller cannot tell which
 * half took effect.
 *
 * The list is split first and each piece parsed on its own, the way the other
 * rule parsers in this module work (susfs_open_redirect.c, susfs_kstat.c):
 * kstrtol is then always handed a bare number, so what it accepts and what it
 * rejects does not depend on where it stops reading. */
int susfs_inject_scope_set_from_string(const char *s)
{
	unsigned long *newset;
	char *buf;
	char *p;
	int err = 0;

	if (!s)
		return -EINVAL;

	if (strlen(s) >= SUSFS_INJECT_SCOPE_LIST_MAX)
		return -EINVAL;

	buf = kzalloc(SUSFS_INJECT_SCOPE_LIST_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	strscpy(buf, s, SUSFS_INJECT_SCOPE_LIST_MAX);

	newset = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long), GFP_KERNEL);
	if (!newset) {
		kfree(buf);
		return -ENOMEM;
	}

	p = buf;
	while (*p) {
		char *endp;
		long v;
		u32 appid;

		while (*p == ',' || *p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (!*p)
			break;

		/* The piece ends at the next separator or at the end of the buffer;
		 * kstrtol then sees a bare number. */
		endp = p;
		while (*endp && *endp != ',' && *endp != ' ' && *endp != '\t' && *endp != '\n')
			endp++;
		if (*endp)
			*endp++ = '\0';

		/* kstrtol, not simple_strtol: the latter is not an exported symbol
		 * in a GKI kernel, and this module imports what it uses by name
		 * (imports_guard.c).  kstrtol is the one the other rule parsers
		 * use (susfs_open_redirect.c). */
		if (kstrtol(p, 10, &v) || v < 0) {
			err = -EINVAL;
			break;
		}

		appid = inject_scope_appid((uid_t)v);
		set_bit(appid, newset);
		p = endp;
	}

	if (!err) {
		spin_lock(&inject_scope_lock);
		err = inject_scope_publish_locked(newset);
		spin_unlock(&inject_scope_lock);
	}

	kfree(newset);
	kfree(buf);
	return err;
}

int susfs_inject_scope_snapshot(char *buf, int buflen)
{
	unsigned long *snapshot;
	const unsigned long *cur;
	int n = 0;
	int off = 0;
	u32 appid;

	if (!buf || buflen <= 0)
		return 0;

	snapshot = kzalloc(INJECT_SCOPE_WORDS * sizeof(unsigned long), GFP_KERNEL);
	if (!snapshot)
		return 0;

	/* The copy is what the reader formats from; the lock only keeps the copy
	 * consistent against a concurrent writer.  An allocation failure at init
	 * leaves no bitmap at all - report an empty set, never memcpy from NULL. */
	spin_lock(&inject_scope_lock);
	cur = inject_scope_current_locked();
	if (cur)
		memcpy(snapshot, cur, INJECT_SCOPE_WORDS * sizeof(unsigned long));
	spin_unlock(&inject_scope_lock);

	for (appid = 0; appid < SUSFS_INJECT_SCOPE_BITS; appid++) {
		char num[12];
		int nlen;

		if (!test_bit(appid, snapshot))
			continue;
		nlen = scnprintf(num, sizeof(num), "%u", appid);
		/* Check the whole entry - separator, digits and the final NUL -
		 * before writing any of it.  Writing the separator first and
		 * formatting into the remainder used to count an app id that did
		 * not fit, so count= and uids= disagreed at the buffer edge. */
		if (off + nlen + (off ? 1 : 0) >= buflen)
			break;
		if (off)
			buf[off++] = ',';
		memcpy(buf + off, num, nlen);
		off += nlen;
		n++;
	}
	buf[off] = 0;

	kfree(snapshot);
	return n;
}
