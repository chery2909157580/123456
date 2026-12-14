#!/usr/bin/env python3
"""Static consistency check for the inject-scope feature (no compiler needed)."""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
K = os.path.join(ROOT, "kernel")


def read(name):
    with open(os.path.join(K, name), encoding="utf-8") as f:
        return f.read()


def strip_cs(text):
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


issues = []
NEW = ["susfs_inject_scope.c", "susfs_inject_scope.h", "susfs_inject_scope_data.c",
       "susfs_inject_scope_data.h", "susfs_inject_scope_phys.c", "susfs_inject_scope_phys.h",
       "susfs_or_entry_phys.c", "susfs_main.c"]

for f in NEW:
    t = read(f)
    c = strip_cs(t)
    for a, b in (("{", "}"), ("(", ")"), ("[", "]")):
        if c.count(a) != c.count(b):
            issues.append("%s: %s%s unbalanced %d vs %d" % (f, a, b, c.count(a), c.count(b)))

dh = read("susfs_inject_scope_data.h")
dc = read("susfs_inject_scope_data.c")
d_names = set(re.findall(r"\b(?:bool|void|int)\s+(susfs_inject_scope_\w+)\s*\(", dh))
f_names = set(re.findall(r"\b(?:bool|void|int)\s+(susfs_inject_scope_\w+)\s*\([^;]*\)\s*\{", dc))
print("data.h declared but not defined:", sorted(d_names - f_names) or "none")
print("data.c defined but not declared:", sorted(f_names - d_names) or "none")
if d_names - f_names:
    issues.append("data.h has declarations without definitions")

pc = read("susfs_inject_scope_phys.c")
called = set(re.findall(r"\b(susfs_inject_scope_\w+)\s*\(", pc))
phys_h = read("susfs_inject_scope_phys.h")
phys_names = set(re.findall(r"\b(?:bool|void|int)\s+(susfs_inject_scope_\w+)\s*\(", phys_h))
unknown = called - d_names - phys_names - {"susfs_inject_scope_split_ws"}
print("phys.c calls not declared in data.h/phys.h:", sorted(unknown) or "none")
if unknown:
    issues.append("phys.c calls undeclared functions: %s" % sorted(unknown))

oe = read("susfs_or_entry_phys.c")
print("or_entry_phys uses or_caller_is_umounted_app:", "or_caller_is_umounted_app()" in oe)
print("or_entry_phys uses or_caller_is_umounted:", "or_caller_is_umounted()" in oe)
print("or_entry_phys includes inject_scope_data.h:", "susfs_inject_scope_data.h" in oe)
for stale in ("ov.caller_is_umounted_app = susfs_is_current_proc_umounted_app();",
              "ov.caller_is_umounted = susfs_is_current_proc_umounted();"):
    if stale in oe:
        issues.append("or_entry_phys still calls the umount gate directly: %s" % stale)

mc = read("susfs_main.c")
for tok in ("SUSFS_L_INJECT_SCOPE", "susfs_inject_scope_init", "susfs_inject_scope_exit",
            '"inject_scope"', '#include "susfs_inject_scope.h"'):
    if tok not in mc:
        issues.append("main.c missing %s" % tok)

enum_block = mc[mc.index("enum susfs_layer_id"):mc.index("} susfs_layers[]")]
enum_n = len(re.findall(r"SUSFS_L_\w+,", enum_block))
tbl_block = mc[mc.index("} susfs_layers[]"):mc.index("} susfs_load_plan[]")]
tbl_n = len(re.findall(r'\{\s*"', tbl_block))
plan_block = mc[mc.index("susfs_load_plan[] = {"):]
plan_block = plan_block[:plan_block.index("};")]
plan_n = len(re.findall(r"\{\s*SUSFS_L_", plan_block))
print("layer counts: enum=%d table=%d plan=%d" % (enum_n, tbl_n, plan_n))
if not (enum_n == tbl_n == plan_n):
    issues.append("layer count mismatch enum=%d table=%d plan=%d" % (enum_n, tbl_n, plan_n))

mk = read("Makefile")
objs = set(re.findall(r"([A-Za-z0-9_.-]+)\.o\b", mk))
for n in ("susfs_inject_scope", "susfs_inject_scope_data", "susfs_inject_scope_phys"):
    if n not in objs:
        issues.append("Makefile missing %s.o" % n)
print("Makefile has all three new objects:",
      all(n in objs for n in ("susfs_inject_scope", "susfs_inject_scope_data", "susfs_inject_scope_phys")))

# simple_strtol must not appear in CODE (a mention in a comment is fine)
for f in NEW:
    if "simple_strtol" in strip_cs(read(f)):
        issues.append("%s uses simple_strtol in code (not exported in GKI)" % f)

print("")
print("=== issues ===")
print("\n".join(issues) if issues else "none")
sys.exit(1 if issues else 0)
