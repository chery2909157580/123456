import re, os, sys

root = os.path.dirname(os.path.abspath(__file__))
jni = os.path.join(root, "jni")
src = open(os.path.join(jni, "module.c"), encoding="utf-8").read()
hdr = open(os.path.join(jni, "zygisk_next_api.h"), encoding="utf-8").read()

errors = []

# 1. brace balance (strip comments/strings roughly)
code = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
code = re.sub(r"//[^\n]*", "", code)
code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
for a, b, name in [("{", "}", "brace"), ("(", ")", "paren")]:
    if code.count(a) != code.count(b):
        errors.append(f"{name} imbalance: {a}={code.count(a)} {b}={code.count(b)}")

# 2. every g_api->X must exist as a field in ZygiskNextAPI in header
used = sorted(set(re.findall(r"g_api->(\w+)", src)))
hdr_fields = set(re.findall(r"\(\*(\w+)\)\(", hdr))
for u in used:
    if u not in hdr_fields:
        errors.append(f"g_api->{u} not declared in ZygiskNextAPI")

# 3. zn_module struct fields must exist in header
zn = re.search(r"struct ZygiskNextModule zn_module = \{(.*?)\};", src, re.S)
if not zn:
    errors.append("zn_module definition not found")
else:
    for f in re.findall(r"\.(\w+)\s*=", zn.group(1)):
        if f not in ("target_api_version", "onModuleLoaded", "onModuleConnected", "onCompanionLoaded"):
            # check against header struct
            blk = re.search(r"struct ZygiskNextModule \{(.*?)\};", hdr, re.S)
            if not blk or f not in blk.group(1):
                errors.append(f"zn_module field .{f} not in struct")

# 4. export.map must export zn_module
exp = open(os.path.join(jni, "export.map"), encoding="utf-8").read()
if "zn_module" not in exp:
    errors.append("export.map missing zn_module")

# 5. workflow references build.sh and out pattern present
wf = ""
try:
    wf = open(os.path.join(os.path.dirname(root), ".github/workflows/build-zygisk.yml"), encoding="utf-8").read()
except FileNotFoundError:
    pass
for token in ["build.sh", "libzygisk_riskstub.so", "zn_module", "r26b"]:
    if token not in wf:
        errors.append(f"workflow missing token: {token}")

# 6. build.sh ABI coverage
bs = open(os.path.join(root, "build.sh"), encoding="utf-8").read()
for abi in ["arm64-v8a", "armeabi-v7a"]:
    if abi not in bs:
        errors.append(f"build.sh missing ABI: {abi}")

print("API fields used:", used)
print("API fields in header:", sorted(hdr_fields))
if errors:
    print("\nERRORS:")
    for e in errors: print("  -", e)
    sys.exit(1)
print("\nVALIDATION OK: structure/API references consistent")
