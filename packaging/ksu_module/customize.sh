#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif — KernelSU / ZygiskNext installer script (module ID: dainsleif)

MOD_DIR="${MODPATH:-/data/adb/modules/dainsleif}"
DATA_DIR="${DAINSLEIF_DATA_DIR:-/data/adb/dainsleif}"
DEVICE_ARCH="${ARCH:-arm64}"
DEVICE_API="${API:-0}"
ZYGISKNEXT_DIR="${DAINSLEIF_ZYGISKNEXT_DIR:-/data/adb/modules/zygisksu}"
REZYGISK_DIR="${DAINSLEIF_REZYGISK_DIR:-/data/adb/modules/rezygisk}"

dainsleif_print() {
    if command -v ui_print >/dev/null 2>&1; then
        ui_print "$1"
    else
        printf '%s\n' "$1"
    fi
}

dainsleif_print "=================================================="
dainsleif_print " Dainsleif v0.1.0 — KernelSU / ZygiskNext Module"
dainsleif_print " Authorized security & TLS trust-policy testing only"
dainsleif_print "=================================================="

case "$DEVICE_ARCH" in
    arm64|x64)
        dainsleif_print "- Detected supported 64-bit ABI: $DEVICE_ARCH"
        ;;
    *)
        dainsleif_print "! Warning: ABI '$DEVICE_ARCH' is outside MVP tier (arm64-v8a / x86_64)."
        dainsleif_print "! Layer 0 CA mount will remain available; native hooks will be skipped."
        ;;
esac

if [ "$DEVICE_API" -ge 34 ] 2>/dev/null; then
    dainsleif_print "- Android 14+ (API $DEVICE_API): Layer 0 APEX CA mount (/apex/com.android.conscrypt/cacerts) enabled."
elif [ "$DEVICE_API" -ge 29 ] 2>/dev/null; then
    dainsleif_print "- Android 10-13 (API $DEVICE_API): Layer 0 legacy CA mount (/system/etc/security/cacerts) enabled."
elif [ "$DEVICE_API" -gt 0 ] 2>/dev/null; then
    dainsleif_print "! Warning: API $DEVICE_API is below tested baseline (API 29+)."
fi

if [ ! -d "$ZYGISKNEXT_DIR" ] && [ ! -d "$REZYGISK_DIR" ]; then
    dainsleif_print "! Note: ZygiskNext / ReZygisk not detected."
    dainsleif_print "! Layer 0 CA mount works standalone; install ZygiskNext for Tier 1/2 adapters."
fi

# Prepare root-only configuration, certificate, and state directories.
mkdir -p "$DATA_DIR/cacerts" "$DATA_DIR/certs" "$DATA_DIR/state"
chmod 0700 "$DATA_DIR" "$DATA_DIR/cacerts" "$DATA_DIR/certs" "$DATA_DIR/state"
if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
    chown 0:0 "$DATA_DIR" "$DATA_DIR/cacerts" "$DATA_DIR/certs" "$DATA_DIR/state"
fi

# Deploy a disabled-by-default example config (never auto-targets any app!).
if [ ! -f "$DATA_DIR/config.json.example" ]; then
    cat <<'EOF' > "$DATA_DIR/config.json.example"
{
  "schema_version": 1,
  "enabled": false,
  "deployment_mode": "root_zygisk",
  "log_level": "info",
  "targets": [
    {
      "package_name": "com.example.authorized.testapp",
      "allowed_domains": ["api.staging.example.test"],
      "trusted_cas": [
        {
          "label": "ReplaceWithYourTestCa",
          "sha256_der_hex": "0000000000000000000000000000000000000000000000000000000000000000"
        }
      ],
      "allow_pin_relaxation": false,
      "enable_native_tls_hooks": true,
      "enable_art_hooks": true,
      "enable_tier2_adapters": false
    }
  ]
}
EOF
    chmod 0600 "$DATA_DIR/config.json.example"
    if [ "$(id -u)" -eq 0 ] 2>/dev/null; then
        chown 0:0 "$DATA_DIR/config.json.example"
    fi
fi

# Set strict module binary & script permissions if present.
for dainsleif_script in "$MOD_DIR/post-fs-data.sh" "$MOD_DIR/service.sh" "$MOD_DIR/uninstall.sh" "$MOD_DIR/ca_ctl.sh" "$MOD_DIR/action.sh"; do
    if [ -f "$dainsleif_script" ]; then
        chmod 0755 "$dainsleif_script"
    fi
done

if [ -d "$MOD_DIR/zygisk" ]; then
    for dainsleif_so in "$MOD_DIR/zygisk"/*.so; do
        [ -f "$dainsleif_so" ] || continue
        chmod 0644 "$dainsleif_so"
    done
fi

# Stage matching 64-bit runtime shared libraries into system/lib64 so Zygote & Companion resolve DT_NEEDED cleanly.
TARGET_ABI_DIR=""
case "$DEVICE_ARCH" in
    arm64) TARGET_ABI_DIR="$MOD_DIR/lib/arm64-v8a" ;;
    x64) TARGET_ABI_DIR="$MOD_DIR/lib/x86_64" ;;
esac
if [ -n "$TARGET_ABI_DIR" ] && [ -d "$TARGET_ABI_DIR" ]; then
    mkdir -p "$MOD_DIR/system/lib64"
    for dainsleif_dep in "$TARGET_ABI_DIR"/*.so; do
        [ -f "$dainsleif_dep" ] || continue
        cp -f "$dainsleif_dep" "$MOD_DIR/system/lib64/"
        chmod 0644 "$MOD_DIR/system/lib64/$(basename "$dainsleif_dep")"
    done
fi

dainsleif_print "- Installation complete. Place authorized CA files in $DATA_DIR/cacerts/"
dainsleif_print "  and explicit target policy in $DATA_DIR/config.json (mode 0600, root:root)."
