#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Late-start service script (Android 14-16 APEX mount namespace propagation
# & strict root-only permission hardening for Root Companion config/certs).

set -u

DATA_DIR="${DAINSLEIF_DATA_DIR:-/data/adb/dainsleif}"
STATE_DIR="${DATA_DIR}/state"
STATE_FILE="${STATE_DIR}/layer0_mode"
STAGING_DIR="${DAINSLEIF_STAGING_DIR:-${STATE_DIR}/cacerts_staging}"
APEX_CACERTS="${DAINSLEIF_APEX_CACERTS:-/apex/com.android.conscrypt/cacerts}"
DISABLE_FLAG="${DATA_DIR}/disable"

NSENTER_CMD="${DAINSLEIF_NSENTER_CMD:-nsenter}"
MOUNT_CMD="${DAINSLEIF_MOUNT_CMD:-/bin/mount}"
PROC_ROOT="${DAINSLEIF_PROC_ROOT:-/proc}"
SKIP_BOOT_WAIT="${DAINSLEIF_SKIP_BOOT_WAIT:-0}"
DRY_RUN="${DAINSLEIF_DRY_RUN:-0}"

# Wait briefly for Android boot completion unless skipped by test harness.
if [ "$SKIP_BOOT_WAIT" != "1" ] && command -v getprop >/dev/null 2>&1; then
    wait_count=0
    while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$wait_count" -lt 60 ]; do
        sleep 1
        wait_count=$((wait_count + 1))
    done
fi

# Enforce strict root-only permissions on Companion configuration & DER cert files.
if [ -d "$DATA_DIR" ] && [ ! -L "$DATA_DIR" ]; then
    chmod 0700 "$DATA_DIR"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$DATA_DIR"
    fi
fi

if [ -f "$DATA_DIR/config.json" ] && [ ! -L "$DATA_DIR/config.json" ]; then
    chmod 0600 "$DATA_DIR/config.json"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$DATA_DIR/config.json"
    fi
fi

if [ -d "$DATA_DIR/certs" ] && [ ! -L "$DATA_DIR/certs" ]; then
    chmod 0700 "$DATA_DIR/certs"
    for der_file in "$DATA_DIR/certs"/*.der; do
        [ -f "$der_file" ] || continue
        [ -L "$der_file" ] && continue
        chmod 0600 "$der_file"
        if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
            chown 0:0 "$der_file"
        fi
    done
fi

if [ -f "$DISABLE_FLAG" ]; then
    exit 0
fi

# Propagate Android 14-16 APEX CA bind-mount into Zygote mount namespaces if needed.
CURRENT_MODE=""
if [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ]; then
    CURRENT_MODE="$(tr -d ' \t\r\n' < "$STATE_FILE" 2>/dev/null || printf '')"
fi

if [ "$CURRENT_MODE" != "apex_system_ca" ]; then
    exit 0
fi

if [ ! -d "$STAGING_DIR" ] || [ ! -d "$APEX_CACERTS" ]; then
    exit 0
fi

# Resolve zygote/zygote64 PIDs (overridable via DAINSLEIF_ZYGOTE_PIDS for unit tests).
if [ -n "${DAINSLEIF_ZYGOTE_PIDS:-}" ]; then
    ZYGOTE_PIDS="$DAINSLEIF_ZYGOTE_PIDS"
elif command -v pidof >/dev/null 2>&1; then
    ZYGOTE_PIDS="$(pidof zygote64 zygote 2>/dev/null || printf '')"
else
    ZYGOTE_PIDS=""
fi

PROPAGATED_COUNT=0
remaining_pids="$(printf '%s' "$ZYGOTE_PIDS" | tr '\t\r\n' '   ') "
while [ -n "$remaining_pids" ]; do
    zpid="${remaining_pids%% *}"
    remaining_pids="${remaining_pids#* }"
    case "$zpid" in
        ''|*[!0-9]*)
            continue
            ;;
    esac
    mountinfo_path="${PROC_ROOT}/${zpid}/mountinfo"
    ns_mnt_path="${PROC_ROOT}/${zpid}/ns/mnt"

    # Idempotency check: skip if target namespace already has tmpfs mounted on APEX cacerts.
    if [ -r "$mountinfo_path" ] && grep -F " $APEX_CACERTS " "$mountinfo_path" 2>/dev/null | grep -q "tmpfs"; then
        continue
    fi

    if [ ! -e "$ns_mnt_path" ]; then
        continue
    fi

    if [ "$DRY_RUN" = "1" ]; then
        PROPAGATED_COUNT=$((PROPAGATED_COUNT + 1))
    elif command -v "$NSENTER_CMD" >/dev/null 2>&1; then
        if "$NSENTER_CMD" --mount="$ns_mnt_path" -- "$MOUNT_CMD" --bind "$STAGING_DIR" "$APEX_CACERTS" 2>/dev/null; then
            PROPAGATED_COUNT=$((PROPAGATED_COUNT + 1))
        fi
    fi
done

if [ -d "$STATE_DIR" ]; then
    printf '%s\n' "$PROPAGATED_COUNT" > "$STATE_DIR/ns_propagated_count"
    chmod 0600 "$STATE_DIR/ns_propagated_count"
fi

exit 0
