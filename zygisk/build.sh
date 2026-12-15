#!/usr/bin/env bash
# Cross-compile zygisk_riskstub for arm64-v8a and armeabi-v7a using Android NDK.
# Usage: ANDROID_NDK=/path/to/ndk bash build.sh
set -euo pipefail

: "${ANDROID_NDK:?set ANDROID_NDK to your NDK root (r26b tested)}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/out"
rm -rf "$OUT"
mkdir -p "$OUT"

cmake -S "$ROOT/jni" -B "$OUT/build" \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-28 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$OUT/build" -j2
cp "$OUT/build/libzygisk_riskstub.so" "$OUT/arm64-v8a_libzygisk_riskstub.so"

rm -rf "$OUT/build"
cmake -S "$ROOT/jni" -B "$OUT/build" \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=armeabi-v7a \
  -DANDROID_PLATFORM=android-28 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$OUT/build" -j2
cp "$OUT/build/libzygisk_riskstub.so" "$OUT/armeabi-v7a_libzygisk_riskstub.so"

echo "== built =="
ls -la "$OUT"/*.so
