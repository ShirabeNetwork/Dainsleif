#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Layer 0 Persistent System CA Mount (post-fs-data stage)
# Supports Android 14-16 APEX (/apex/com.android.conscrypt/cacerts) and
# legacy Android <= 13 (/system/etc/security/cacerts).
# Secure-by-default: skips symlinks, validates hash filenames, honors disable switch.

set -u

DATA_DIR="${DAINSLEIF_DATA_DIR:-/data/adb/dainsleif}"
CUSTOM_CA_DIR="${DATA_DIR}/cacerts"
STATE_DIR="${DATA_DIR}/state"
STATE_FILE="${STATE_DIR}/layer0_mode"
DISABLE_FLAG="${DATA_DIR}/disable"

APEX_CACERTS="${DAINSLEIF_APEX_CACERTS:-/apex/com.android.conscrypt/cacerts}"
LEGACY_CACERTS="${DAINSLEIF_LEGACY_CACERTS:-/system/etc/security/cacerts}"
STAGING_DIR="${DAINSLEIF_STAGING_DIR:-${STATE_DIR}/cacerts_staging}"

MOUNT_CMD="${DAINSLEIF_MOUNT_CMD:-mount}"
CHCON_CMD="${DAINSLEIF_CHCON_CMD:-chcon}"
DRY_RUN="${DAINSLEIF_DRY_RUN:-0}"

dainsleif_write_state() {
    mkdir -p "$STATE_DIR"
    chmod 0700 "$STATE_DIR"
    printf '%s\n' "$1" > "$STATE_FILE"
    chmod 0600 "$STATE_FILE"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$STATE_DIR" "$STATE_FILE"
    fi
}

dainsleif_is_valid_ca_filename() {
    # Android system CA filenames follow <8-lowercase-hex-hash>.<single-digit> (e.g., 9a5ba575.0)
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# Kill switch: never touch system CA store when disabled.
if [ -f "$DISABLE_FLAG" ]; then
    dainsleif_write_state "disabled"
    exit 0
fi

# Verify custom CA directory exists and contains at least one valid, non-symlink CA file.
if [ ! -d "$CUSTOM_CA_DIR" ] || [ -L "$CUSTOM_CA_DIR" ]; then
    dainsleif_write_state "none"
    exit 0
fi

VALID_CA_COUNT=0
for ca_entry in "$CUSTOM_CA_DIR"/*; do
    [ -e "$ca_entry" ] || continue
    [ -L "$ca_entry" ] && continue
    [ -f "$ca_entry" ] || continue
    ca_base="$(basename "$ca_entry")"
    if dainsleif_is_valid_ca_filename "$ca_base"; then
        VALID_CA_COUNT=$((VALID_CA_COUNT + 1))
    fi
done

if [ "$VALID_CA_COUNT" -eq 0 ]; then
    dainsleif_write_state "none"
    exit 0
fi

# Select Layer 0 target directory: prefer Android 14-16 Conscrypt APEX path when present.
TARGET_CACERTS=""
LAYER0_MODE="none"
if [ -d "$APEX_CACERTS" ]; then
    TARGET_CACERTS="$APEX_CACERTS"
    LAYER0_MODE="apex_system_ca"
elif [ -d "$LEGACY_CACERTS" ]; then
    TARGET_CACERTS="$LEGACY_CACERTS"
    LAYER0_MODE="legacy_system_ca"
else
    dainsleif_write_state "unavailable"
    exit 0
fi

# Prepare isolated staging directory (tmpfs in live root boot; regular staging dir in dry-run).
mkdir -p "$STAGING_DIR"
chmod 0755 "$STAGING_DIR"

if [ "$DRY_RUN" != "1" ]; then
    "$MOUNT_CMD" -t tmpfs -o mode=0755,uid=0,gid=0 tmpfs "$STAGING_DIR" || {
        dainsleif_write_state "mount_failed"
        exit 0
    }
fi

# Copy existing stock system CA certificates so platform trust anchors remain intact.
for stock_ca in "$TARGET_CACERTS"/*; do
    [ -e "$stock_ca" ] || continue
    [ -f "$stock_ca" ] || continue
    cp -f "$stock_ca" "$STAGING_DIR/" || true
done

# Overlay validated custom authorized test CA certificates (strictly skipping symlinks).
for custom_ca in "$CUSTOM_CA_DIR"/*; do
    [ -e "$custom_ca" ] || continue
    [ -L "$custom_ca" ] && continue
    [ -f "$custom_ca" ] || continue
    ca_base="$(basename "$custom_ca")"
    if ! dainsleif_is_valid_ca_filename "$ca_base"; then
        continue
    fi
    cp -f "$custom_ca" "$STAGING_DIR/$ca_base" || continue
    chmod 0644 "$STAGING_DIR/$ca_base"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$STAGING_DIR/$ca_base"
    fi
done

# Restore SELinux file context for Android Conscrypt / system_file readability.
if [ "$DRY_RUN" != "1" ] && command -v "$CHCON_CMD" >/dev/null 2>&1; then
    "$CHCON_CMD" -R u:object_r:system_file:s0 "$STAGING_DIR" 2>/dev/null || true
fi

# Bind-mount merged CA store onto target system CA directory.
if [ "$DRY_RUN" != "1" ]; then
    "$MOUNT_CMD" --bind "$STAGING_DIR" "$TARGET_CACERTS" || {
        dainsleif_write_state "bind_failed"
        exit 0
    }
fi

dainsleif_write_state "$LAYER0_MODE"
exit 0
