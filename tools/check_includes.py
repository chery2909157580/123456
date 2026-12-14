#!/usr/bin/env python3
"""Check that every external symbol the new files use is reachable.

The C compiler is the real authority, but it lives in a container image; this
is the cheap pre-pass that catches a missing include before a CI round trip.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
K = os.path.join(ROOT, "kernel")

FILES = ["susfs_inject_scope.c", "susfs_inject_scope.h", "susfs_inject_scope_data.c",
         "susfs_inject_scope_data.h", "susfs_inject_scope_phys.c", "susfs_inject_scope_phys.h",
         "susfs_or_entry_phys.c", "susfs_main.c"]


def read(name):
    with open(os.path.join(K, name), encoding="utf-8") as f:
        return f.read()


def strip_comments_strings(text):
    out = []
    i = 0
    n = len(text)
    state = "code"
    while i < n:
        c = text[i]
        nx = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nx == "*":
                state = "blk"; i += 2; continue
            if c == "/" and nx == "/":
                state = "ln"; i += 2; continue
            if c == '"':
                state = "str"; i += 1; continue
            out.append(c); i += 1
        elif state == "blk":
            if c == "*" and nx == "/":
                state = "code"; i += 2; continue
            i += 1
        elif state == "ln":
            if c == "\n":
                state = "code"; out.append(c)
            i += 1
        else:
            if c == "\\":
                i += 2; continue
            if c == '"':
                state = "code"; i += 1; continue
            i += 1
    return "".join(out)


# Symbols that come from kernel headers (linux/*.h) rather than from the
# module's own headers.
KERNEL_HEADERS = {
    "susfs_control_visible": "ksu_allow_gate.h",
    "susfs_control_node_allowed": "susfs_control.h",
    "sus_path_lsm_active": "sus_path.h",
    "susfs_expose_proc": "susfs_main_data.h",
    "susfs_log_enabled": "susfs_enable_log_data.h",
    "susfs_inject_scope_enabled": "susfs_inject_scope_data.h",
    "susfs_inject_scope_set_enabled": "susfs_inject_scope_data.h",
    "susfs_inject_scope_contains": "susfs_inject_scope_data.h",
    "susfs_inject_scope_add": "susfs_inject_scope_data.h",
    "susfs_inject_scope_del": "susfs_inject_scope_data.h",
    "susfs_inject_scope_clear": "susfs_inject_scope_data.h",
    "susfs_inject_scope_set_from_string": "susfs_inject_scope_data.h",
    "susfs_inject_scope_snapshot": "susfs_inject_scope_data.h",
    "susfs_inject_scope_data_init": "susfs_inject_scope_data.h",
    "susfs_inject_scope_data_exit": "susfs_inject_scope_data.h",
    "susfs_inject_scope_proc_init": "susfs_inject_scope_phys.h",
    "susfs_inject_scope_proc_exit": "susfs_inject_scope_phys.h",
    "susfs_is_current_proc_umounted_app": "ksu_umount_gate.h",
    "susfs_is_current_proc_umounted": "ksu_umount_gate.h",
}

# Kernel API used, with the header that declares it.
KERNEL_API = {
    "kstrtol": "linux/kstrtox.h",
    "kzalloc": "linux/slab.h",
    "kfree": "linux/slab.h",
    "memcpy": "linux/string.h",
    "strscpy": "linux/string.h",
    "strlen": "linux/string.h",
    "scnprintf": "linux/kernel.h",
    "proc_create": "linux/proc_fs.h",
    "proc_remove": "linux/proc_fs.h",
    "single_open": "linux/seq_file.h",
    "single_release": "linux/seq_file.h",
    "seq_read": "linux/seq_file.h",
    "seq_printf": "linux/seq_file.h",
    "seq_lseek": "linux/seq_file.h",
    "copy_from_user": "linux/uaccess.h",
    "spin_lock": "linux/spinlock.h",
    "spin_unlock": "linux/spinlock.h",
    "bitmap_zero": "linux/bitmap.h",
    "set_bit": "linux/bitmap.h",
    "clear_bit": "linux/bitmap.h",
    "test_bit": "linux/bitmap.h",
    "current_uid": "linux/cred.h",
}

issues = []

for name in FILES:
    raw = read(name)
    code = strip_comments_strings(raw)
    includes = set(re.findall(r'#\s*include\s*"([^"]+)"', raw))
    includes |= set(re.findall(r"#\s*include\s*<([^>]+)>", raw))
    own_header = name  # a header declares its own functions

    for sym, hdr in KERNEL_HEADERS.items():
        if not re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % sym, code):
            continue
        # a local definition in this file is fine
        if re.search(r"\b%s\s*\([^;]*\)\s*\{" % sym, code):
            continue
        # a header declaring its own functions needs no include of itself
        if hdr == own_header:
            continue
        if hdr in includes:
            continue
        # the header may come in transitively, but the module's own headers are
        # included directly elsewhere - check whether the header was included
        # by another module header this file includes (one level).
        ok = False
        for inc in includes:
            p = os.path.join(K, inc)
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    if ('"%s"' % hdr) in f.read():
                        ok = True
                        break
        if not ok:
            issues.append("%s uses %s but does not include %s" % (name, sym, hdr))

    for sym, hdr in KERNEL_API.items():
        if not re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % sym, code):
            continue
        if hdr.split("/")[-1] in [i.split("/")[-1] for i in includes]:
            continue
        issues.append("%s uses %s but does not include %s" % (name, sym, hdr))

print("=== issues ===")
print("\n".join(sorted(set(issues))) if issues else "none")
sys.exit(1 if issues else 0)
