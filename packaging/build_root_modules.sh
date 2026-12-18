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

build_variant() {
    variant_name="$1"
    src_dir="$2"
    zip_out="$OUT_DIR/dainsleif-${variant_name}-${VERSION}.zip"
    stage_dir="$(mktemp -d)"

    cp -R "$src_dir"/. "$stage_dir"/
    mkdir -p "$stage_dir/zygisk"

    if [ -f "$ARM64_BUILD/loaders/libdainsleif_zygisk.so" ]; then
        cp "$ARM64_BUILD/loaders/libdainsleif_zygisk.so" "$stage_dir/zygisk/arm64-v8a.so"
    fi
    if [ -f "$X86_64_BUILD/loaders/libdainsleif_zygisk.so" ]; then
        cp "$X86_64_BUILD/loaders/libdainsleif_zygisk.so" "$stage_dir/zygisk/x86_64.so"
    fi
    if [ -f "$ARM64_BUILD/core/libdainsleif_core.so" ]; then
        mkdir -p "$stage_dir/lib/arm64-v8a"
        cp "$ARM64_BUILD/core/libdainsleif_core.so" "$stage_dir/lib/arm64-v8a/libdainsleif_core.so"
    fi
    if [ -f "$X86_64_BUILD/core/libdainsleif_core.so" ]; then
        mkdir -p "$stage_dir/lib/x86_64"
        cp "$X86_64_BUILD/core/libdainsleif_core.so" "$stage_dir/lib/x86_64/libdainsleif_core.so"
    fi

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
