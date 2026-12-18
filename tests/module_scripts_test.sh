#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Unit tests for KernelSU & Magisk Layer 0 CA mount & installer scripts.

set -eu

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)"
TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
    expected="$1"
    actual="$2"
    label="$3"
    if [ "$expected" = "$actual" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '[PASS] %s\n' "$label"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf '[FAIL] %s: expected=%s actual=%s\n' "$label" "$expected" "$actual" >&2
    fi
}

assert_file_exists() {
    path="$1"
    label="$2"
    if [ -f "$path" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '[PASS] %s\n' "$label"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf '[FAIL] %s: missing file %s\n' "$label" "$path" >&2
    fi
}

assert_file_not_exists() {
    path="$1"
    label="$2"
    if [ ! -e "$path" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '[PASS] %s\n' "$label"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf '[FAIL] %s: unexpected file %s\n' "$label" "$path" >&2
    fi
}

# 1. Syntax check every shell script in packaging/.
for sh_file in \
    "$REPO_ROOT/packaging/ksu_module/customize.sh" \
    "$REPO_ROOT/packaging/ksu_module/post-fs-data.sh" \
    "$REPO_ROOT/packaging/ksu_module/service.sh" \
    "$REPO_ROOT/packaging/ksu_module/uninstall.sh" \
    "$REPO_ROOT/packaging/ksu_module/ca_ctl.sh" \
    "$REPO_ROOT/packaging/ksu_module/action.sh" \
    "$REPO_ROOT/packaging/magisk_module/customize.sh" \
    "$REPO_ROOT/packaging/magisk_module/post-fs-data.sh" \
    "$REPO_ROOT/packaging/magisk_module/service.sh" \
    "$REPO_ROOT/packaging/magisk_module/uninstall.sh" \
    "$REPO_ROOT/packaging/magisk_module/ca_ctl.sh" \
    "$REPO_ROOT/packaging/magisk_module/action.sh" \
    "$REPO_ROOT/packaging/magisk_module/META-INF/com/google/android/update-binary" \
    "$REPO_ROOT/packaging/build_root_modules.sh"
do
    if sh -n "$sh_file"; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '[PASS] sh -n %s\n' "$(basename "$sh_file")"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf '[FAIL] sh -n %s\n' "$sh_file" >&2
    fi
done

# 2. Validate module.prop ID == dainsleif for both KernelSU and Magisk.
for variant in ksu_module magisk_module; do
    mod_id="$(grep '^id=' "$REPO_ROOT/packaging/$variant/module.prop" | cut -d= -f2)"
    assert_eq "dainsleif" "$mod_id" "$variant module.prop id == dainsleif"
done

# 3. Test both variants through Android 14-16 APEX mount, Legacy mount, kill-switch,
#    symlink/invalid-filename filtering, service.sh namespace propagation & uninstall.
for variant in ksu_module magisk_module; do
    mod_dir="$REPO_ROOT/packaging/$variant"

    # 3a. customize.sh initializes root data dirs & disabled example config.
    tdir="$TMP_BASE/${variant}_customize"
    mkdir -p "$tdir/mod/zygisk" "$tdir/data"
    touch "$tdir/mod/zygisk/arm64-v8a.so"
    MODPATH="$tdir/mod" DAINSLEIF_DATA_DIR="$tdir/data" ARCH="arm64" API="35" \
        DAINSLEIF_ZYGISKNEXT_DIR="$tdir/nonexistent" \
        sh "$mod_dir/customize.sh" >/dev/null
    assert_file_exists "$tdir/data/config.json.example" "$variant customize.sh writes config.json.example"
    if grep -q '"enabled": false' "$tdir/data/config.json.example"; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf '[PASS] %s customize.sh template is disabled by default\n' "$variant"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf '[FAIL] %s customize.sh template must be disabled by default\n' "$variant" >&2
    fi

    # 3b. Android 14-16 APEX CA mount merges stock + valid custom CAs, rejects symlink & bad names.
    tdir="$TMP_BASE/${variant}_apex"
    mkdir -p "$tdir/data/cacerts" "$tdir/apex_cacerts" "$tdir/legacy_cacerts" "$tdir/staging"
    printf 'STOCK-CA\n' > "$tdir/apex_cacerts/11111111.0"
    printf 'CUSTOM-QA-CA\n' > "$tdir/data/cacerts/9a5ba575.0"
    printf 'BAD-NAME-CA\n' > "$tdir/data/cacerts/not_a_hash.pem"
    printf 'SYMLINK-TARGET\n' > "$tdir/evil.0"
    ln -s "$tdir/evil.0" "$tdir/data/cacerts/deadbeef.0"

    DAINSLEIF_DATA_DIR="$tdir/data" \
    DAINSLEIF_APEX_CACERTS="$tdir/apex_cacerts" \
    DAINSLEIF_LEGACY_CACERTS="$tdir/legacy_cacerts" \
    DAINSLEIF_STAGING_DIR="$tdir/staging" \
    DAINSLEIF_DRY_RUN=1 \
        sh "$mod_dir/post-fs-data.sh"

    mode_val="$(cat "$tdir/data/state/layer0_mode")"
    assert_eq "apex_system_ca" "$mode_val" "$variant post-fs-data selects apex_system_ca"
    assert_file_exists "$tdir/staging/11111111.0" "$variant APEX staging retains stock CA"
    assert_file_exists "$tdir/staging/9a5ba575.0" "$variant APEX staging includes valid custom CA"
    assert_file_not_exists "$tdir/staging/not_a_hash.pem" "$variant APEX staging skips invalid CA filename"
    assert_file_not_exists "$tdir/staging/deadbeef.0" "$variant APEX staging skips symlink CA"

    # 3c. service.sh propagates to zygote PID lacking tmpfs mount and skips already-mounted PID.
    mkdir -p "$tdir/proc/1001/ns" "$tdir/proc/1002/ns"
    touch "$tdir/proc/1001/ns/mnt" "$tdir/proc/1002/ns/mnt"
    printf '42 1 0:25 / %s rw - tmpfs tmpfs rw\n' "$tdir/apex_cacerts" > "$tdir/proc/1001/mountinfo"
    printf '42 1 253:0 / %s ro - ext4 /dev/block/apex ro\n' "$tdir/apex_cacerts" > "$tdir/proc/1002/mountinfo"
    printf '{}\n' > "$tdir/data/config.json"
    chmod 0666 "$tdir/data/config.json"

    DAINSLEIF_DATA_DIR="$tdir/data" \
    DAINSLEIF_APEX_CACERTS="$tdir/apex_cacerts" \
    DAINSLEIF_STAGING_DIR="$tdir/staging" \
    DAINSLEIF_PROC_ROOT="$tdir/proc" \
    DAINSLEIF_ZYGOTE_PIDS="1001 1002" \
    DAINSLEIF_SKIP_BOOT_WAIT=1 \
    DAINSLEIF_DRY_RUN=1 \
        sh "$mod_dir/service.sh"

    prop_count="$(cat "$tdir/data/state/ns_propagated_count")"
    assert_eq "1" "$prop_count" "$variant service.sh propagates only to unmounted zygote PID"

    # 3d. Legacy Android <= 13 fallback when APEX dir absent.
    tdir="$TMP_BASE/${variant}_legacy"
    mkdir -p "$tdir/data/cacerts" "$tdir/legacy_cacerts" "$tdir/staging"
    printf 'LEGACY-STOCK\n' > "$tdir/legacy_cacerts/22222222.0"
    printf 'CUSTOM-LEGACY\n' > "$tdir/data/cacerts/abcdef01.0"

    DAINSLEIF_DATA_DIR="$tdir/data" \
    DAINSLEIF_APEX_CACERTS="$tdir/does_not_exist" \
    DAINSLEIF_LEGACY_CACERTS="$tdir/legacy_cacerts" \
    DAINSLEIF_STAGING_DIR="$tdir/staging" \
    DAINSLEIF_DRY_RUN=1 \
        sh "$mod_dir/post-fs-data.sh"

    mode_val="$(cat "$tdir/data/state/layer0_mode")"
    assert_eq "legacy_system_ca" "$mode_val" "$variant post-fs-data falls back to legacy_system_ca"
    assert_file_exists "$tdir/staging/abcdef01.0" "$variant legacy staging includes custom CA"

    # 3e. Kill-switch disable file prevents mount.
    tdir="$TMP_BASE/${variant}_disabled"
    mkdir -p "$tdir/data/cacerts" "$tdir/apex_cacerts" "$tdir/staging"
    printf 'CUSTOM\n' > "$tdir/data/cacerts/9a5ba575.0"
    touch "$tdir/data/disable"

    DAINSLEIF_DATA_DIR="$tdir/data" \
    DAINSLEIF_APEX_CACERTS="$tdir/apex_cacerts" \
    DAINSLEIF_STAGING_DIR="$tdir/staging" \
    DAINSLEIF_DRY_RUN=1 \
        sh "$mod_dir/post-fs-data.sh"

    mode_val="$(cat "$tdir/data/state/layer0_mode")"
    assert_eq "disabled" "$mode_val" "$variant post-fs-data honors kill-switch disable file"
    assert_file_not_exists "$tdir/staging/9a5ba575.0" "$variant disabled mode stages zero CAs"

    # 3f. uninstall.sh removes state dir while preserving user config.
    DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/uninstall.sh"
    assert_file_not_exists "$tdir/data/state/layer0_mode" "$variant uninstall.sh removes state dir"
    assert_file_exists "$tdir/data/cacerts/9a5ba575.0" "$variant uninstall.sh preserves user certs"

    # 3g. ca_ctl.sh validate-then-inject, config guardrail, killswitch & remove.
    tdir="$TMP_BASE/${variant}_cactl"
    mkdir -p "$tdir/data" "$tdir/in"
    if command -v openssl >/dev/null 2>&1; then
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -nodes -days 7 -subj "/CN=DainsleifUnitTestCA" \
            -keyout "$tdir/in/ca.key" -out "$tdir/in/ca.pem" >/dev/null 2>&1
        printf 'NOT A CERT\n' > "$tdir/in/bad.pem"

        val_ok="$(DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" validate "$tdir/in/ca.pem")"
        if printf '%s' "$val_ok" | grep -q '"valid":true'; then
            PASS_COUNT=$((PASS_COUNT + 1))
            printf '[PASS] %s ca_ctl.sh validate accepts valid X.509 PEM\n' "$variant"
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
            printf '[FAIL] %s ca_ctl.sh validate failed: %s\n' "$variant" "$val_ok" >&2
        fi

        if DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" validate "$tdir/in/bad.pem" >/dev/null 2>&1; then
            FAIL_COUNT=$((FAIL_COUNT + 1))
            printf '[FAIL] %s ca_ctl.sh validate must reject malformed cert\n' "$variant" >&2
        else
            PASS_COUNT=$((PASS_COUNT + 1))
            printf '[PASS] %s ca_ctl.sh validate rejects malformed cert\n' "$variant"
        fi

        inj_ok="$(DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" inject "$tdir/in/ca.pem")"
        if printf '%s' "$inj_ok" | grep -q '"ok":true'; then
            PASS_COUNT=$((PASS_COUNT + 1))
            printf '[PASS] %s ca_ctl.sh inject installs Layer 0 PEM + Companion DER\n' "$variant"
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
            printf '[FAIL] %s ca_ctl.sh inject failed: %s\n' "$variant" "$inj_ok" >&2
        fi

        printf '{"schema_version":1,"trust_all":true,"targets":[]}\n' > "$tdir/in/bad_cfg.json"
        if DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" set-config "$tdir/in/bad_cfg.json" >/dev/null 2>&1; then
            FAIL_COUNT=$((FAIL_COUNT + 1))
            printf '[FAIL] %s ca_ctl.sh set-config must reject trust_all\n' "$variant" >&2
        else
            PASS_COUNT=$((PASS_COUNT + 1))
            printf '[PASS] %s ca_ctl.sh set-config rejects trust_all\n' "$variant"
        fi

        DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" killswitch on >/dev/null
        assert_file_exists "$tdir/data/disable" "$variant ca_ctl.sh killswitch on creates disable flag"
        DAINSLEIF_DATA_DIR="$tdir/data" sh "$mod_dir/ca_ctl.sh" killswitch off >/dev/null
        assert_file_not_exists "$tdir/data/disable" "$variant ca_ctl.sh killswitch off removes disable flag"
    fi
done

# 4. Test build_root_modules.sh assembly into flashable KSU & Magisk zips.
dist_dir="$TMP_BASE/dist"
fake_arm64="$TMP_BASE/build-arm64"
fake_x64="$TMP_BASE/build-x64"
mkdir -p "$fake_arm64/loaders" "$fake_arm64/core" "$fake_x64/loaders" "$fake_x64/core"
printf 'ELF-ZYGISK-ARM64' > "$fake_arm64/loaders/libdainsleif_zygisk.so"
printf 'ELF-CORE-ARM64' > "$fake_arm64/core/libdainsleif_core.so"
printf 'ELF-ZYGISK-X64' > "$fake_x64/loaders/libdainsleif_zygisk.so"
printf 'ELF-CORE-X64' > "$fake_x64/core/libdainsleif_core.so"

DAINSLEIF_DIST_DIR="$dist_dir" \
DAINSLEIF_ARM64_BUILD="$fake_arm64" \
DAINSLEIF_X86_64_BUILD="$fake_x64" \
    sh "$REPO_ROOT/packaging/build_root_modules.sh" >/dev/null

assert_file_exists "$dist_dir/dainsleif-ksu-v0.1.0.zip" "build_root_modules produces KSU zip"
assert_file_exists "$dist_dir/dainsleif-magisk-v0.1.0.zip" "build_root_modules produces Magisk zip"

if unzip -l "$dist_dir/dainsleif-ksu-v0.1.0.zip" | grep -q "zygisk/arm64-v8a.so" && \
   unzip -l "$dist_dir/dainsleif-ksu-v0.1.0.zip" | grep -q "webroot/index.html" && \
   unzip -l "$dist_dir/dainsleif-ksu-v0.1.0.zip" | grep -q "ca_ctl.sh" && \
   unzip -l "$dist_dir/dainsleif-magisk-v0.1.0.zip" | grep -q "webroot/index.html" && \
   unzip -l "$dist_dir/dainsleif-magisk-v0.1.0.zip" | grep -q "META-INF/com/google/android/update-binary"; then
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] packaged module zips contain expected Zygisk & Magisk structure\n'
else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] packaged module zips missing expected entries\n' >&2
fi

printf '\nModule Script Tests Summary: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[ "$FAIL_COUNT" -eq 0 ]
