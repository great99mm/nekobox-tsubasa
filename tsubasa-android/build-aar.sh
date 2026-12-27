#!/usr/bin/env bash
set -euo pipefail

# 从 tsubasa-android 源码交叉编译 arm64-v8a libtsubasajni.so 并打包标准 tsubasa-engine.aar。
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE_DIR="$ROOT_DIR/tsubasa-android"
OUT_AAR="${1:-$ROOT_DIR/app/libs/tsubasa-engine.aar}"
case "$OUT_AAR" in
    /*) ;;
    *) OUT_AAR="$(pwd)/$OUT_AAR" ;;
esac
TSUBASA_VERSION="313.05"

# 自动定位 Android NDK 中的 arm64 clang 交叉编译器（优先 API 26，匹配 app minSdk=26）。
find_ndk_root() {
    local candidates=()
    [ -n "${ANDROID_NDK_LATEST_HOME:-}" ] && candidates+=("$ANDROID_NDK_LATEST_HOME")
    [ -n "${ANDROID_NDK_ROOT:-}" ] && candidates+=("$ANDROID_NDK_ROOT")
    [ -n "${ANDROID_NDK_HOME:-}" ] && candidates+=("$ANDROID_NDK_HOME")
    if [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
        while IFS= read -r dir; do
            candidates+=("$dir")
        done < <(ls -1d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -Vr)
    fi
    for dir in "${candidates[@]}"; do
        if [ -d "$dir/toolchains/llvm/prebuilt" ]; then
            echo "$dir"
            return 0
        fi
    done
    return 1
}

NDK_ROOT="$(find_ndk_root)" || {
    echo "ERROR: Android NDK not found (checked ANDROID_NDK_LATEST_HOME/ANDROID_NDK_ROOT/ANDROID_HOME)" >&2
    exit 1
}

HOST_TAG="$(ls -1 "$NDK_ROOT/toolchains/llvm/prebuilt" | head -n 1)"
TOOLCHAIN_BIN="$NDK_ROOT/toolchains/llvm/prebuilt/$HOST_TAG/bin"
NDK_CC=""
for api in 26 24 28 29 30 21; do
    if [ -x "$TOOLCHAIN_BIN/aarch64-linux-android${api}-clang" ]; then
        NDK_CC="$TOOLCHAIN_BIN/aarch64-linux-android${api}-clang"
        break
    fi
done
if [ -z "$NDK_CC" ]; then
    echo "ERROR: aarch64-linux-android clang not found in $TOOLCHAIN_BIN" >&2
    exit 1
fi

echo "Using Go: $(go version)"
echo "Using NDK CC: $NDK_CC"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

AAR_DIR="$WORK_DIR/aar"
CLASSES_DIR="$WORK_DIR/classes"
mkdir -p "$AAR_DIR/jni/arm64-v8a" "$CLASSES_DIR"

# 1. 交叉编译纯 C/cgo JNI 动态库 libtsubasajni.so（无 gomobile、无 go/Seq 或 libgojni 冲突）。
(
    cd "$MODULE_DIR"
    CGO_ENABLED=1 \
    GOOS=android \
    GOARCH=arm64 \
    CC="$NDK_CC" \
    CGO_CFLAGS="-O2 -fPIC" \
    go build -v -trimpath -buildmode=c-shared \
        -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=${TSUBASA_VERSION} -extldflags '-Wl,-soname,libtsubasajni.so -Wl,-z,max-page-size=16384'" \
        -o "$AAR_DIR/jni/arm64-v8a/libtsubasajni.so" \
        ./jni
)

# 2. 校验导出符号与版本标记完整。
SO_PATH="$AAR_DIR/jni/arm64-v8a/libtsubasajni.so"
READELF_BIN="$(command -v readelf || echo "$TOOLCHAIN_BIN/llvm-readelf")"
echo "Verifying JNI exports in $SO_PATH ..."
DYNSYMS="$("$READELF_BIN" --dyn-syms -W "$SO_PATH")"
for sym in JNI_OnLoad Java_com_tsubasa_android_engine_Engine_start Java_com_tsubasa_android_engine_Engine_stop tsubasaSupportsCap312 tsubasaSupportsV313; do
    if ! grep -q "$sym" <<< "$DYNSYMS"; then
        echo "ERROR: missing exported symbol $sym in $SO_PATH" >&2
        exit 1
    fi
    echo "  OK symbol: $sym"
done

if ! strings "$SO_PATH" | grep -q "313.05"; then
    echo "ERROR: version marker 313.05 not found in $SO_PATH" >&2
    exit 1
fi
if ! strings "$SO_PATH" | grep -q "Cap312"; then
    echo "ERROR: Cap312 marker not found in $SO_PATH" >&2
    exit 1
fi
if ! strings "$SO_PATH" | grep -q "Cap313"; then
    echo "ERROR: Cap313 marker not found in $SO_PATH" >&2
    exit 1
fi
echo "  OK strings: 313.05, Cap312 and Cap313 verified"

# 3. 编译 3 个极简 Java 接口类并打包 classes.jar（Java 8 字节码兼容项目配置）。
javac --release 8 -encoding UTF-8 -d "$CLASSES_DIR" \
    "$MODULE_DIR/java/com/tsubasa/android/engine/Protector.java" \
    "$MODULE_DIR/java/com/tsubasa/android/engine/Events.java" \
    "$MODULE_DIR/java/com/tsubasa/android/engine/Engine.java"

jar cf "$AAR_DIR/classes.jar" -C "$CLASSES_DIR" .

# 4. 组装标准 Android AAR 并校验不含任何 gomobile 冲突文件。
cp "$MODULE_DIR/aar/AndroidManifest.xml" "$AAR_DIR/AndroidManifest.xml"
cp "$MODULE_DIR/aar/proguard.txt" "$AAR_DIR/proguard.txt"
: > "$AAR_DIR/R.txt"

mkdir -p "$(dirname "$OUT_AAR")"
rm -f "$OUT_AAR"
(
    cd "$AAR_DIR"
    zip -q -r "$OUT_AAR" AndroidManifest.xml classes.jar proguard.txt R.txt jni/arm64-v8a/libtsubasajni.so
)

echo "Built AAR: $OUT_AAR"
unzip -l "$OUT_AAR"
if unzip -l "$OUT_AAR" | grep -E "go/Seq\.class|libgojni\.so"; then
    echo "ERROR: unexpected gomobile conflict entry detected in AAR" >&2
    exit 1
fi
