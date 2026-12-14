#!/usr/bin/env python3
"""Syntax-check the new module files locally with zig's bundled clang.

The real build needs the DDK kernel tree (in the container image), but most
mistakes - a missing include, a wrong type, a bad argument - show up with a
syntax-only compile against stub headers.  This catches them without a CI
round trip.
"""
import os
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
K = os.path.join(ROOT, "kernel")
WORK = os.path.join(ROOT, "syntax_check")

STUBS = {}

STUBS["linux/kernel.h"] = r"""
#ifndef _STUB_LINUX_KERNEL_H
#define _STUB_LINUX_KERNEL_H
#include <stddef.h>
#include <stdint.h>
typedef _Bool bool;
#ifndef true
#define true 1
#define false 0
#endif
/* The kernel's error numbers, spelled out so the stub needs no libc. */
#define EPERM 1
#define ENOENT 2
#define EINTR 4
#define EIO 5
#define ENOMEM 12
#define EACCES 13
#define EINVAL 22
#define ENAMETOOLONG 36
#define EFAULT 14
#define ENODEV 19
#define E2BIG 7
#define ERANGE 34
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef unsigned long ulong; typedef unsigned int uint;
typedef int32_t s32; typedef s32 __s32; typedef s32 __le32;
typedef uint64_t __u64; typedef u64 loff_t; typedef u64 sector_t;
typedef long ssize_t;
typedef unsigned short umode_t;
typedef unsigned int mode_t;
typedef unsigned long size_t;
#define __user
#define __init __attribute__((__init__))
#define __exit __attribute__((__exit__))
#define __nocfi
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define __maybe_unused __attribute__((unused))
#define __always_inline inline __attribute__((always_inline))
#define noinline __attribute__((noinline))
#define EXPORT_SYMBOL(x)
#define EXPORT_SYMBOL_GPL(x)
#define READ_ONCE(x) (*(volatile const typeof(x) *)&(x))
#define WRITE_ONCE(x, val) (*(volatile typeof(x) *)&(x) = (val))
#define smp_wmb() do { } while (0)
#define smp_rmb() do { } while (0)
#define barrier() do { } while (0)
static inline int scnprintf(char *buf, size_t size, const char *fmt, ...) { (void)buf;(void)size;(void)fmt; return 0; }
static inline int strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (int)(unsigned char)*a - (int)(unsigned char)*b; }
#define MODULE_LICENSE(x)
#define MODULE_AUTHOR(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_VERSION(x)
#define module_init(x) static void *__stub_module_init_##x
#define module_exit(x) static void *__stub_module_exit_##x
#define module_param_named(n, v, t, p) static void *__stub_param_##n
#define module_param(n, v, t, p) static void *__stub_param_##n
#define BITS_PER_LONG (8 * sizeof(unsigned long))
#define BITS_TO_LONGS(n) (((n) + BITS_PER_LONG - 1) / BITS_PER_LONG)
#define DECLARE_BITMAP(n, l) unsigned long n[BITS_TO_LONGS(l)]
#define GFP_KERNEL 0
#define ERR_PTR(x) ((void *)0)
#define PTR_ERR(x) (0)
#define IS_ERR(x) (0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#ifndef pr_fmt
#define pr_fmt(fmt) fmt
#endif
#define pr_info(fmt, ...) printk(fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...) printk(fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...) printk(fmt, ##__VA_ARGS__)
#define printk(fmt, ...) stub_printk(fmt, ##__VA_ARGS__)
static inline int stub_printk(const char *f, ...) { return 0; }
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE(a, b, c) KERNEL_VERSION(a, b, c)
#endif
"""

STUBS["linux/module.h"] = r"""
#ifndef _STUB_LINUX_MODULE_H
#define _STUB_LINUX_MODULE_H
#include <linux/kernel.h>
struct module;
#endif
"""

STUBS["linux/types.h"] = r"""
#ifndef _STUB_LINUX_TYPES_H
#define _STUB_LINUX_TYPES_H
#include <linux/kernel.h>
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned int kuid_t;
typedef unsigned int kgid_t;
typedef unsigned int pid_t;
#endif
"""

STUBS["linux/bitmap.h"] = r"""
#ifndef _STUB_LINUX_BITMAP_H
#define _STUB_LINUX_BITMAP_H
#include <linux/kernel.h>
static inline void stub_set_bit(int nr, unsigned long *addr) { addr[nr / BITS_PER_LONG] |= (1UL << (nr % BITS_PER_LONG)); }
static inline void stub_clear_bit(int nr, unsigned long *addr) { addr[nr / BITS_PER_LONG] &= ~(1UL << (nr % BITS_PER_LONG)); }
static inline int stub_test_bit(int nr, const unsigned long *addr) { return (addr[nr / BITS_PER_LONG] >> (nr % BITS_PER_LONG)) & 1; }
static inline void stub_bitmap_zero(unsigned long *dst, unsigned long nbits) { unsigned long i; for (i = 0; i < BITS_TO_LONGS(nbits); i++) dst[i] = 0; }
#define set_bit(nr, addr) stub_set_bit(nr, addr)
#define clear_bit(nr, addr) stub_clear_bit(nr, addr)
#define test_bit(nr, addr) stub_test_bit(nr, addr)
#define bitmap_zero(dst, nbits) stub_bitmap_zero(dst, nbits)
#endif
"""

STUBS["linux/slab.h"] = r"""
#ifndef _STUB_LINUX_SLAB_H
#define _STUB_LINUX_SLAB_H
#include <linux/kernel.h>
static inline void *kzalloc(unsigned long n, int flags) { (void)flags; static char pool[65536]; static size_t used; if (used + n > sizeof(pool)) return 0; void *r = pool + used; used += (n + 7) & ~7UL; return r; }
static inline void *kmalloc(unsigned long n, int flags) { return kzalloc(n, flags); }
static inline void kfree(const void *p) { (void)p; }
#endif
"""

STUBS["linux/spinlock.h"] = r"""
#ifndef _STUB_LINUX_SPINLOCK_H
#define _STUB_LINUX_SPINLOCK_H
#include <linux/kernel.h>
typedef struct { int x; } spinlock_t;
#define DEFINE_SPINLOCK(n) spinlock_t n = { 0 }
static inline void spin_lock(spinlock_t *l) { (void)l; }
static inline void spin_unlock(spinlock_t *l) { (void)l; }
#endif
"""

STUBS["linux/string.h"] = r"""
#ifndef _STUB_LINUX_STRING_H
#define _STUB_LINUX_STRING_H
#include <linux/kernel.h>
static inline size_t stub_strlen(const char *s) { size_t n = 0; while (s && s[n]) n++; return n; }
static inline void *stub_memcpy(void *d, const void *s, size_t n) { char *dd = d; const char *ss = s; while (n--) *dd++ = *ss++; return d; }
static inline size_t strscpy(char *d, const char *s, size_t n) { size_t l = stub_strlen(s); if (l >= n) l = n - 1; stub_memcpy(d, s, l); d[l] = 0; return l; }
#define strlen(s) stub_strlen(s)
#define memcpy(d, s, n) stub_memcpy(d, s, n)
#endif
"""

STUBS["linux/kstrtox.h"] = r"""
#ifndef _STUB_LINUX_KSTRTOX_H
#define _STUB_LINUX_KSTRTOX_H
#include <linux/kernel.h>
static inline int kstrtol(const char *s, unsigned int base, long *res) {
	const char *p = s;
	long v = 0;
	int any = 0;
	if (!s || !*s)
		return -22;
	while (*p == ' ' || *p == '\t')
		p++;
	while (*p >= '0' && *p <= '9') {
		v = v * 10 + (*p - '0');
		p++;
		any = 1;
	}
	if (!any)
		return -22;
	*res = v;
	return 0;
}
#endif
"""

STUBS["linux/cred.h"] = r"""
#ifndef _STUB_LINUX_CRED_H
#define _STUB_LINUX_CRED_H
#include <linux/kernel.h>
struct uid_gid { unsigned int val; };
struct cred { struct uid_gid uid; };
static inline struct uid_gid current_uid(void) { struct uid_gid u; u.val = 10000; return u; }
static inline struct cred *current_cred(void) { static struct cred c; c.uid.val = 10000; return &c; }
#endif
"""

STUBS["linux/proc_fs.h"] = r"""
#ifndef _STUB_LINUX_PROC_FS_H
#define _STUB_LINUX_PROC_FS_H
#include <linux/kernel.h>
struct inode; struct file;
struct proc_dir_entry;
struct seq_file;
struct proc_ops {
	int (*proc_open)(struct inode *, struct file *);
	ssize_t (*proc_read)(struct file *, char __user *, size_t, loff_t *);
	ssize_t (*proc_write)(struct file *, const char __user *, size_t, loff_t *);
	loff_t (*proc_lseek)(struct file *, loff_t, int);
	int (*proc_release)(struct inode *, struct file *);
};
static inline struct proc_dir_entry *proc_create(const char *n, umode_t m, struct proc_dir_entry *p, const struct proc_ops *o) { (void)n;(void)m;(void)p;(void)o; return (struct proc_dir_entry *)1; }
static inline void proc_remove(struct proc_dir_entry *p) { (void)p; }
#endif
"""

STUBS["linux/seq_file.h"] = r"""
#ifndef _STUB_LINUX_SEQ_FILE_H
#define _STUB_LINUX_SEQ_FILE_H
#include <linux/kernel.h>
struct seq_file;
int seq_printf(struct seq_file *m, const char *fmt, ...);
ssize_t seq_read(struct file *f, char __user *buf, size_t len, loff_t *p);
loff_t seq_lseek(struct file *f, loff_t off, int whence);
int single_open(struct file *f, int (*show)(struct seq_file *, void *), void *data);
int single_release(struct inode *i, struct file *f);
#endif
"""

STUBS["linux/uaccess.h"] = r"""
#ifndef _STUB_LINUX_UACCESS_H
#define _STUB_LINUX_UACCESS_H
#include <linux/kernel.h>
#include <linux/string.h>
static inline unsigned long copy_from_user(void *to, const void __user *from, unsigned long n) { memcpy(to, from, n); return 0; }
static inline unsigned long copy_to_user(void __user *to, const void *from, unsigned long n) { memcpy(to, from, n); return 0; }
#endif
"""

STUBS["linux/limits.h"] = r"""
#ifndef _STUB_LINUX_LIMITS_H
#define _STUB_LINUX_LIMITS_H
#include <linux/kernel.h>
#endif
"""

STUBS["linux/version.h"] = r"""
#ifndef _STUB_LINUX_VERSION_H
#define _STUB_LINUX_VERSION_H
#include <linux/kernel.h>
#endif
"""

# Module-local headers the new files include.
STUBS["susfs_control.h"] = r"""
#ifndef _STUB_SUSFS_CONTROL_H
#define _STUB_SUSFS_CONTROL_H
#include <linux/kernel.h>
extern bool susfs_expose_proc;
bool sus_path_lsm_active(void);
static inline bool susfs_control_node_allowed(void) { return susfs_expose_proc && sus_path_lsm_active(); }
#endif
"""

STUBS["susfs_main_data.h"] = r"""
#ifndef _STUB_SUSFS_MAIN_DATA_H
#define _STUB_SUSFS_MAIN_DATA_H
#include <linux/kernel.h>
extern bool susfs_expose_proc;
#endif
"""

STUBS["ksu_allow_gate.h"] = r"""
#ifndef _STUB_KSU_ALLOW_GATE_H
#define _STUB_KSU_ALLOW_GATE_H
#include <linux/kernel.h>
static inline bool susfs_control_visible(void) { return true; }
#endif
"""

STUBS["susfs_log.h"] = r"""
#ifndef _STUB_SUSFS_LOG_H
#define _STUB_SUSFS_LOG_H
#include <linux/kernel.h>
#define SUSFS_LOGI(fmt, ...) pr_info(fmt, ##__VA_ARGS__)
#endif
"""

STUBS["sus_path.h"] = r"""
#ifndef _STUB_SUS_PATH_H
#define _STUB_SUS_PATH_H
#include <linux/kernel.h>
bool sus_path_lsm_active(void);
#endif
"""

STUBS["ksu_umount_gate.h"] = r"""
#ifndef _STUB_KSU_UMOUNT_GATE_H
#define _STUB_KSU_UMOUNT_GATE_H
#include <linux/kernel.h>
static inline bool susfs_is_current_proc_umounted_app(void) { return false; }
static inline bool susfs_is_current_proc_umounted(void) { return false; }
#endif
"""


def write_stubs():
    for rel, text in STUBS.items():
        p = os.path.join(WORK, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
    # The new module headers are used as-is; they only need linux/types.h etc.
    for h in ("susfs_inject_scope.h", "susfs_inject_scope_data.h", "susfs_inject_scope_phys.h",
              "susfs_inject_scope.c", "susfs_inject_scope_data.c", "susfs_inject_scope_phys.c"):
        src = os.path.join(K, h)
        dst = os.path.join(WORK, h)
        with open(src, encoding="utf-8") as f:
            content = f.read()
        with open(dst, "w", encoding="utf-8") as f:
            f.write(content)


TARGETS = [
    "susfs_inject_scope.c",
    "susfs_inject_scope_data.c",
    "susfs_inject_scope_phys.c",
]


def main():
    write_stubs()
    fails = 0
    # zig's `cc` driver fails on Windows at the final cache rename, so the
    # compile goes through `build-obj`, which keeps its cache next to the
    # output.  The stub headers are what this pass is about - the C syntax,
    # the types and the argument lists - not the libc, so a musl target with
    # no libc headers is enough.
    for t in TARGETS:
        cmd = [
            sys.executable, "-m", "ziglang", "build-obj",
            t,
            "-target", "aarch64-linux-musl",
            "--cache-dir", "./.zc",
            "-I", ".",
            "-femit-bin=./out_" + t.replace(".c", "") + ".o",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=WORK)
        ok = r.returncode == 0
        print("%-32s %s" % (t, "ok" if ok else "FAIL"))
        if not ok:
            fails += 1
            err = r.stderr or ""
            for line in err.splitlines()[:40]:
                print("   " + line)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
