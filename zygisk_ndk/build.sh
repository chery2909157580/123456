#!/usr/bin/env bash
# Cross-compile zygisk_riskstub for arm64-v8a and armeabi-v7a using Android NDK clang directly.
# Direct clang (no CMake) matches the repo's proven tools-ndk CI job exactly.
# Usage: ANDROID_NDK=/path/to/ndk bash build.sh
set -euo pipefail

: "${ANDROID_NDK:?set ANDROID_NDK to your NDK root (r26b tested)}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/out"
JNI="$ROOT/jni"
rm -rf "$OUT"
mkdir -p "$OUT"

TP="$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CFLAGS="-O2 -Wall -Wextra -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections"
LDFLAGS="-shared -Wl,--gc-sections -Wl,--version-script=$JNI/export.map"

echo "=== arm64-v8a ==="
"$TP/aarch64-linux-android21-clang" $CFLAGS -I"$JNI" \
  "$JNI/module.c" $LDFLAGS -o "$OUT/arm64-v8a_libzygisk_riskstub.so"

echo "=== armeabi-v7a ==="
"$TP/armv7a-linux-androideabi21-clang" $CFLAGS -I"$JNI" \
  "$JNI/module.c" $LDFLAGS -o "$OUT/armeabi-v7a_libzygisk_riskstub.so"

echo "== built =="
ls -la "$OUT"/*.so
