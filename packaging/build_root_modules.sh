#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Assembles flashable KernelSU/ZygiskNext and Magisk module archives.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${DAINSLEIF_DIST_DIR:-$REPO_ROOT/packaging/dist}"
ARM64_BUILD="${DAINSLEIF_ARM64_BUILD:-$REPO_ROOT/build-android-arm64-v8a}"
X86_64_BUILD="${DAINSLEIF_X86_64_BUILD:-$REPO_ROOT/build-android-x86_64}"
VERSION="${DAINSLEIF_VERSION:-v0.1.0}"

mkdir -p "$OUT_DIR"

copy_abi_libs() {
    abi="$1"
    build_dir="$2"
    stage_dir="$3"
    if [ -f "$build_dir/loaders/libdainsleif_zygisk.so" ]; then
        cp "$build_dir/loaders/libdainsleif_zygisk.so" "$stage_dir/zygisk/${abi}.so"
    fi
    mkdir -p "$stage_dir/lib/$abi"
    if [ -f "$build_dir/core/libdainsleif_core.so" ]; then
        cp "$build_dir/core/libdainsleif_core.so" "$stage_dir/lib/$abi/libdainsleif_core.so"
    fi
    for dep_pair in \
        "SHADOWHOOK:shadowhook" \
        "BYTEHOOK:bytehook" \
        "LSPLANT:lsplant"
    do
        pkg="${dep_pair%%:*}"
        mod="${dep_pair##*:}"
        dep_so="$build_dir/_prefab_cache/$pkg/prefab/modules/$mod/libs/android.$abi/lib${mod}.so"
        if [ -f "$dep_so" ]; then
            cp "$dep_so" "$stage_dir/lib/$abi/lib${mod}.so"
        fi
    done
    # ShadowHook 2.0.1 requires libshadowhook_nothing.so on the linker path at runtime
    # to probe Android 14-16 linker64 soinfo offsets during shadowhook_init().
    sh_nothing="$build_dir/_prefab_cache/SHADOWHOOK/jni/$abi/libshadowhook_nothing.so"
    if [ -f "$sh_nothing" ]; then
        cp "$sh_nothing" "$stage_dir/lib/$abi/libshadowhook_nothing.so"
    fi
}

build_variant() {
    variant_name="$1"
    src_dir="$2"
    zip_out="$OUT_DIR/dainsleif-${variant_name}-${VERSION}.zip"
    stage_dir="$(mktemp -d)"

    cp -R "$src_dir"/. "$stage_dir"/
    mkdir -p "$stage_dir/zygisk"

    copy_abi_libs "arm64-v8a" "$ARM64_BUILD" "$stage_dir"
    copy_abi_libs "x86_64" "$X86_64_BUILD" "$stage_dir"

    rm -f "$zip_out"
    (
        cd "$stage_dir" || exit 1
        zip -rq "$zip_out" .
    )
    rm -rf "$stage_dir"
    printf 'Built %s\n' "$zip_out"
}

build_variant "ksu" "$SCRIPT_DIR/ksu_module"
build_variant "magisk" "$SCRIPT_DIR/magisk_module"
