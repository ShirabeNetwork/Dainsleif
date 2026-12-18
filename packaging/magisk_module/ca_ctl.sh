#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — Root Module CA Validate-Then-Inject & Diagnostics Controller
# Used by KernelSU WebUI, Magisk KsuWebUI/MMRL, action.sh, and local Mac adb bridge.

set -u

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
DATA_DIR="${DAINSLEIF_DATA_DIR:-/data/adb/dainsleif}"
CUSTOM_CA_DIR="${DATA_DIR}/cacerts"
CERTS_DIR="${DATA_DIR}/certs"
STATE_DIR="${DATA_DIR}/state"
STATE_FILE="${STATE_DIR}/layer0_mode"
CONFIG_FILE="${DATA_DIR}/config.json"
DISABLE_FLAG="${DATA_DIR}/disable"
APEX_CACERTS="${DAINSLEIF_APEX_CACERTS:-/apex/com.android.conscrypt/cacerts}"
LEGACY_CACERTS="${DAINSLEIF_LEGACY_CACERTS:-/system/etc/security/cacerts}"
MOD_DIR="${DAINSLEIF_MOD_DIR:-$SCRIPT_DIR}"
MAX_CERT_BYTES=32768
MAX_CONFIG_BYTES=262144

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | tr '\n' ' '
}

is_valid_hash_name() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].[0-9])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_valid_sha256() {
    case "$1" in
        *[!0-9a-f]*)
            return 1
            ;;
    esac
    [ "${#1}" -eq 64 ]
}

file_size_bytes() {
    wc -c < "$1" 2>/dev/null | tr -d ' \t\r\n'
}

ensure_data_dirs() {
    mkdir -p "$CUSTOM_CA_DIR" "$CERTS_DIR" "$STATE_DIR"
    chmod 0700 "$DATA_DIR" "$CUSTOM_CA_DIR" "$CERTS_DIR" "$STATE_DIR"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$DATA_DIR" "$CUSTOM_CA_DIR" "$CERTS_DIR" "$STATE_DIR"
    fi
}

cmd_status() {
    layer0_mode="none"
    if [ -f "$STATE_FILE" ] && [ ! -L "$STATE_FILE" ]; then
        layer0_mode="$(tr -d ' \t\r\n' < "$STATE_FILE" 2>/dev/null || printf 'none')"
    fi
    disabled="false"
    [ -f "$DISABLE_FLAG" ] && disabled="true"

    apex_present="false"
    [ -d "$APEX_CACERTS" ] && apex_present="true"

    apex_mounted="false"
    if [ -r /proc/self/mountinfo ] && grep -F " $APEX_CACERTS " /proc/self/mountinfo 2>/dev/null | grep -q "tmpfs"; then
        apex_mounted="true"
    fi

    legacy_present="false"
    [ -d "$LEGACY_CACERTS" ] && legacy_present="true"

    config_present="false"
    [ -f "$CONFIG_FILE" ] && [ ! -L "$CONFIG_FILE" ] && config_present="true"

    zygisk_present="false"
    if [ -f "$MOD_DIR/zygisk/arm64-v8a.so" ] || [ -f "$MOD_DIR/zygisk/x86_64.so" ]; then
        zygisk_present="true"
    fi

    cas_json="["
    first_ca=1
    if [ -d "$CUSTOM_CA_DIR" ]; then
        for ca_f in "$CUSTOM_CA_DIR"/*; do
            [ -f "$ca_f" ] || continue
            [ -L "$ca_f" ] && continue
            ca_name="$(basename "$ca_f")"
            is_valid_hash_name "$ca_name" || continue
            ca_sz="$(file_size_bytes "$ca_f")"
            if [ "$first_ca" -eq 0 ]; then
                cas_json="${cas_json},"
            fi
            first_ca=0
            cas_json="${cas_json}{\"filename\":\"$(json_escape "$ca_name")\",\"size_bytes\":${ca_sz:-0}}"
        done
    fi
    cas_json="${cas_json}]"

    ders_json="["
    first_der=1
    if [ -d "$CERTS_DIR" ]; then
        for der_f in "$CERTS_DIR"/*.der; do
            [ -f "$der_f" ] || continue
            [ -L "$der_f" ] && continue
            der_name="$(basename "$der_f")"
            if [ "$first_der" -eq 0 ]; then
                ders_json="${ders_json},"
            fi
            first_der=0
            ders_json="${ders_json}\"$(json_escape "$der_name")\""
        done
    fi
    ders_json="${ders_json}]"

    printf '{"layer0_mode":"%s","disabled":%s,"apex_present":%s,"apex_mounted":%s,"legacy_present":%s,"config_present":%s,"zygisk_present":%s,"custom_cas":%s,"companion_ders":%s}\n' \
        "$(json_escape "$layer0_mode")" \
        "$disabled" \
        "$apex_present" \
        "$apex_mounted" \
        "$legacy_present" \
        "$config_present" \
        "$zygisk_present" \
        "$cas_json" \
        "$ders_json"
}

# Validates a candidate certificate file BEFORE injection.
# Sets global variables: VAL_FORMAT, VAL_SUBJECT, VAL_ISSUER, VAL_NOT_BEFORE,
# VAL_NOT_AFTER, VAL_HASH_NAME, VAL_SHA256, VAL_SIZE, VAL_ERROR.
validate_cert_internal() {
    cert_path="$1"
    VAL_FORMAT=""
    VAL_SUBJECT=""
    VAL_ISSUER=""
    VAL_NOT_BEFORE=""
    VAL_NOT_AFTER=""
    VAL_HASH_NAME=""
    VAL_SHA256=""
    VAL_SIZE=0
    VAL_ERROR=""

    if [ -z "$cert_path" ] || [ ! -e "$cert_path" ]; then
        VAL_ERROR="certificate file does not exist"
        return 1
    fi
    if [ -L "$cert_path" ]; then
        VAL_ERROR="symlinks are forbidden for CA certificates"
        return 1
    fi
    if [ ! -f "$cert_path" ]; then
        VAL_ERROR="certificate path is not a regular file"
        return 1
    fi

    VAL_SIZE="$(file_size_bytes "$cert_path")"
    if [ -z "$VAL_SIZE" ] || [ "$VAL_SIZE" -le 0 ]; then
        VAL_ERROR="certificate file is empty"
        return 1
    fi
    if [ "$VAL_SIZE" -gt "$MAX_CERT_BYTES" ]; then
        VAL_ERROR="certificate exceeds maximum allowed size (32 KiB)"
        return 1
    fi

    if grep -q -- "-----BEGIN CERTIFICATE-----" "$cert_path" 2>/dev/null; then
        if ! grep -q -- "-----END CERTIFICATE-----" "$cert_path" 2>/dev/null; then
            VAL_ERROR="truncated PEM certificate (missing END CERTIFICATE)"
            return 1
        fi
        VAL_FORMAT="PEM"
    else
        VAL_FORMAT="DER"
    fi

    if command -v openssl >/dev/null 2>&1; then
        if ! openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout >/dev/null 2>&1; then
            VAL_ERROR="openssl failed to parse X.509 certificate ($VAL_FORMAT)"
            return 1
        fi
        VAL_SUBJECT="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -subject 2>/dev/null | sed 's/^subject=//')"
        VAL_ISSUER="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
        VAL_NOT_BEFORE="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -startdate 2>/dev/null | sed 's/^notBefore=//')"
        VAL_NOT_AFTER="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
        hash_prefix="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -subject_hash_old 2>/dev/null | tr -d ' \t\r\n' | tr 'A-F' 'a-f')"
        if [ "${#hash_prefix}" -ne 8 ]; then
            VAL_ERROR="failed to compute Android subject_hash_old"
            return 1
        fi
        VAL_HASH_NAME="${hash_prefix}.0"
        VAL_SHA256="$(openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//' | tr -d ': \t\r\n' | tr 'A-F' 'a-f')"
        if ! is_valid_sha256 "$VAL_SHA256"; then
            VAL_ERROR="failed to compute canonical SHA-256 DER fingerprint"
            return 1
        fi
    else
        # Fallback when Android device lacks openssl binary: require PEM + caller-provided hash/sha256
        if [ "$VAL_FORMAT" != "PEM" ]; then
            VAL_ERROR="openssl unavailable on device; supply validated PEM with metadata from bridge"
            return 1
        fi
    fi
    return 0
}

cmd_validate() {
    cert_path="${1:-}"
    if validate_cert_internal "$cert_path"; then
        already="false"
        if [ -n "$VAL_HASH_NAME" ] && [ -f "$CUSTOM_CA_DIR/$VAL_HASH_NAME" ]; then
            already="true"
        fi
        printf '{"valid":true,"format":"%s","size_bytes":%s,"android_hash_filename":"%s","sha256_der_hex":"%s","subject":"%s","issuer":"%s","not_before":"%s","not_after":"%s","already_installed":%s}\n' \
            "$(json_escape "$VAL_FORMAT")" \
            "$VAL_SIZE" \
            "$(json_escape "$VAL_HASH_NAME")" \
            "$(json_escape "$VAL_SHA256")" \
            "$(json_escape "$VAL_SUBJECT")" \
            "$(json_escape "$VAL_ISSUER")" \
            "$(json_escape "$VAL_NOT_BEFORE")" \
            "$(json_escape "$VAL_NOT_AFTER")" \
            "$already"
        return 0
    else
        printf '{"valid":false,"error":"%s"}\n' "$(json_escape "$VAL_ERROR")"
        return 1
    fi
}

cmd_inject() {
    cert_path="${1:-}"
    override_hash="${2:-}"
    override_sha256="${3:-}"
    apply_now="${4:-0}"

    if ! validate_cert_internal "$cert_path"; then
        printf '{"ok":false,"error":"validation failed: %s"}\n' "$(json_escape "$VAL_ERROR")"
        return 1
    fi

    final_hash="$VAL_HASH_NAME"
    final_sha256="$VAL_SHA256"
    if [ -z "$final_hash" ] && [ -n "$override_hash" ]; then
        final_hash="$override_hash"
    fi
    if [ -z "$final_sha256" ] && [ -n "$override_sha256" ]; then
        final_sha256="$override_sha256"
    fi

    if ! is_valid_hash_name "$final_hash"; then
        printf '{"ok":false,"error":"invalid Android CA hash filename: %s"}\n' "$(json_escape "$final_hash")"
        return 1
    fi

    ensure_data_dirs

    target_pem="$CUSTOM_CA_DIR/$final_hash"
    if command -v openssl >/dev/null 2>&1; then
        openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -outform PEM -out "$target_pem" 2>/dev/null || {
            printf '{"ok":false,"error":"failed converting certificate to PEM"}\n'
            return 1
        }
        if is_valid_sha256 "$final_sha256"; then
            openssl x509 -inform "$VAL_FORMAT" -in "$cert_path" -outform DER -out "$CERTS_DIR/${final_sha256}.der" 2>/dev/null || true
            chmod 0600 "$CERTS_DIR/${final_sha256}.der" 2>/dev/null || true
            if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
                chown 0:0 "$CERTS_DIR/${final_sha256}.der" 2>/dev/null || true
            fi
        fi
    else
        cp -f "$cert_path" "$target_pem" || {
            printf '{"ok":false,"error":"failed copying PEM certificate"}\n'
            return 1
        }
    fi

    chmod 0644 "$target_pem"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$target_pem"
    fi

    applied_live="false"
    if [ "$apply_now" = "1" ] && [ -f "$MOD_DIR/post-fs-data.sh" ]; then
        sh "$MOD_DIR/post-fs-data.sh" >/dev/null 2>&1 || true
        if [ -f "$MOD_DIR/service.sh" ]; then
            DAINSLEIF_SKIP_BOOT_WAIT=1 sh "$MOD_DIR/service.sh" >/dev/null 2>&1 || true
        fi
        applied_live="true"
    fi

    printf '{"ok":true,"android_hash_filename":"%s","sha256_der_hex":"%s","installed_path":"%s","applied_live":%s}\n' \
        "$(json_escape "$final_hash")" \
        "$(json_escape "$final_sha256")" \
        "$(json_escape "$target_pem")" \
        "$applied_live"
    return 0
}

cmd_remove() {
    hash_name="${1:-}"
    if ! is_valid_hash_name "$hash_name"; then
        printf '{"ok":false,"error":"invalid CA hash filename"}\n'
        return 1
    fi
    target_pem="$CUSTOM_CA_DIR/$hash_name"
    if [ ! -f "$target_pem" ] || [ -L "$target_pem" ]; then
        printf '{"ok":false,"error":"CA certificate not found"}\n'
        return 1
    fi
    rm -f "$target_pem"
    printf '{"ok":true,"removed":"%s"}\n' "$(json_escape "$hash_name")"
    return 0
}

cmd_set_config() {
    src_json="${1:-}"
    if [ -z "$src_json" ] || [ ! -f "$src_json" ] || [ -L "$src_json" ]; then
        printf '{"ok":false,"error":"invalid config JSON file"}\n'
        return 1
    fi
    cfg_sz="$(file_size_bytes "$src_json")"
    if [ -z "$cfg_sz" ] || [ "$cfg_sz" -le 0 ] || [ "$cfg_sz" -gt "$MAX_CONFIG_BYTES" ]; then
        printf '{"ok":false,"error":"config JSON size out of bounds"}\n'
        return 1
    fi
    # Reject forbidden global trust-all directives before writing.
    if grep -qE '"(trust_all|trust_all_certificates|global_unpin|disable_ssl_verification)"[[:space:]]*:[[:space:]]*true' "$src_json"; then
        printf '{"ok":false,"error":"security policy violation: unconditional trust-all is strictly forbidden"}\n'
        return 1
    fi

    ensure_data_dirs
    tmp_cfg="${CONFIG_FILE}.tmp.$$"
    cp -f "$src_json" "$tmp_cfg"
    chmod 0600 "$tmp_cfg"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$tmp_cfg"
    fi
    mv -f "$tmp_cfg" "$CONFIG_FILE"
    printf '{"ok":true,"config_path":"%s","size_bytes":%s}\n' "$(json_escape "$CONFIG_FILE")" "$cfg_sz"
    return 0
}

cmd_killswitch() {
    mode="${1:-}"
    ensure_data_dirs
    case "$mode" in
        on|enable|1)
            : > "$DISABLE_FLAG"
            chmod 0600 "$DISABLE_FLAG"
            printf '{"ok":true,"disabled":true}\n'
            ;;
        off|disable|0)
            rm -f "$DISABLE_FLAG"
            printf '{"ok":true,"disabled":false}\n'
            ;;
        *)
            printf '{"ok":false,"error":"usage: killswitch on|off"}\n'
            return 1
            ;;
    esac
}

cmd_logs() {
    lines="${1:-80}"
    case "$lines" in
        ''|*[!0-9]*) lines=80 ;;
    esac
    if command -v logcat >/dev/null 2>&1; then
        logcat -d -t "$lines" -s Dainsleif:V Zygisk:I 2>/dev/null || true
    else
        printf 'logcat unavailable in current environment\n'
    fi
}

ACTION="${1:-status}"
shift 1 2>/dev/null || true

case "$ACTION" in
    status) cmd_status ;;
    validate) cmd_validate "$@" ;;
    inject) cmd_inject "$@" ;;
    remove) cmd_remove "$@" ;;
    set-config) cmd_set_config "$@" ;;
    killswitch) cmd_killswitch "$@" ;;
    logs) cmd_logs "$@" ;;
    *)
        printf '{"ok":false,"error":"unknown command: %s"}\n' "$(json_escape "$ACTION")"
        exit 1
        ;;
esac
