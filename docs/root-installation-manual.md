# Dainsleif Root Installation & Operations Manual (KernelSU / Magisk + Zygisk)

> [!WARNING]
> **EXPERIMENTAL / WORK IN PROGRESS (WIP)**
>
> Dainsleif is under active development. Install and test **only on dedicated lab devices or Android emulators (AVDs)** and **only against applications you own or have explicit authorization to test**. See [SECURITY_AND_COMPLIANCE.md](../SECURITY_AND_COMPLIANCE.md).

Dainsleif contains **no MITM proxy, no traffic forwarder, and no TLS decryption**. In Root mode it combines:
- **Layer 0 (System CA Mount)**: mounts explicitly validated test CAs into Android 14–16 APEX `/apex/com.android.conscrypt/cacerts` (propagated into Zygote / app mount namespaces) with automatic fallback to `/system/etc/security/cacerts` on Android 11–13.
- **Layer 1–2 (Zygisk API v4 + Root Companion IPC)**: delivers least-privilege, per-package policy and CA DER bytes over a framed Unix socket (`SO_PEERCRED` verified) into `libdainsleif_core.so`, activating `ShadowHook 2.0.1` + `ByteHook 1.1.2` and `LSPlant 6.4` only inside explicitly targeted packages. Non-targeted processes immediately `DLCLOSE` the module library.

---

## 1. Prerequisites

| Requirement | Supported / Verified | Notes |
| :--- | :--- | :--- |
| **Android Version** | Android 11–16 (API 30–36) | Live-verified on **Android 15 (API 35, `arm64-v8a`)** |
| **ABI** | `arm64-v8a` (full Native + ART + Flutter) / `x86_64` (Layer 0 + PLT) | All shared libraries are built with **16 KB ELF page alignment** |
| **Root Manager (Option A)** | **KernelSU / KernelSU-Next + ZygiskNext** | Flash `dainsleif-ksu.zip` |
| **Root Manager (Option B)** | **Magisk v27+ / v31.1+ with Zygisk enabled** | Flash `dainsleif-magisk.zip`. On **Android 15**, use **Magisk v31.1+** (older Magisk 26.x crashes `zygote64`) |
| **External Testing Proxy** | Surge, mitmproxy, Burp Suite, Charles, etc. | Dainsleif does not intercept traffic itself |

---

## 2. Obtaining or Building the Flashable Module ZIP

### Option A — Download Prebuilt Archives from GitHub Releases (or CI Artifacts)

1. Open [GitHub Releases](https://github.com/ShirabeNetwork/Dainsleif/releases) (or the latest green **Dainsleif CI** run artifacts).
2. Download the matching flashable ZIP and verify against `SHA256SUMS.txt`:
   - `dainsleif-ksu-<version>.zip` (for KernelSU + ZygiskNext)
   - `dainsleif-magisk-<version>.zip` (for Magisk + Zygisk)

### Option B — Build Locally from Source (Android NDK)

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk

for ABI in arm64-v8a x86_64; do
  cmake -S . -B "build-android-${ABI}" \
    -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="${ABI}" \
    -DANDROID_PLATFORM=android-29 \
    -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release \
    -DDAINSLEIF_BUILD_TESTS=OFF
  cmake --build "build-android-${ABI}" -j
done

# Assembles packaging/dist/dainsleif-ksu.zip and packaging/dist/dainsleif-magisk.zip
sh packaging/build_root_modules.sh
```

> [!NOTE]
> `build_root_modules.sh` automatically bundles `libdainsleif_core.so`, `libshadowhook.so`, `libshadowhook_nothing.so`, `libbytehook.so`, and `liblsplant.so` under `lib/<abi>/`, and `customize.sh` stages the device's matching 64-bit libraries into `$MODPATH/system/lib64/` at flash time so Zygote and the Companion resolve all `DT_NEEDED` dependencies cleanly.

---

## 3. Installing the Module

### KernelSU / KernelSU-Next + ZygiskNext

1. Confirm **ZygiskNext** is installed and active in KernelSU Manager.
2. Push `dainsleif-ksu.zip` to the device:
   ```bash
   adb push packaging/dist/dainsleif-ksu.zip /sdcard/Download/
   ```
3. Open **KernelSU Manager → Modules → Install**, select `dainsleif-ksu.zip` (or via CLI: `adb shell su -c "ksud module install /sdcard/Download/dainsleif-ksu.zip"`).
4. **Reboot** the device.

### Magisk + Zygisk

1. In **Magisk Manager → Settings**, enable **Zygisk** (and reboot once if you just enabled it).
2. Push `dainsleif-magisk.zip` to the device:
   ```bash
   adb push packaging/dist/dainsleif-magisk.zip /sdcard/Download/
   ```
3. Install via **Magisk Manager → Modules → Install from storage** or CLI:
   ```bash
   adb shell su -c "magisk --install-module /sdcard/Download/dainsleif-magisk.zip"
   ```
4. **Reboot** the device.

> [!IMPORTANT]
> **Secure-by-Default After Install**: Immediately after flashing, Dainsleif creates `/data/adb/dainsleif/config.json.example` with `"enabled": false` and stages **zero** custom CA certificates. Nothing is hooked and no CA is trusted until you explicitly validate and inject a CA and write `/data/adb/dainsleif/config.json`.

---

## 4. Validating & Injecting Your Test CA Certificate

Dainsleif enforces a **Validate-Then-Inject** workflow so malformed certificates or invalid filenames are never mounted into the system trust store.

### Method A — Built-in Module WebUI (KernelSU / Magisk Manager or Mac/Linux ADB Bridge)

- **On-device (KernelSU / Magisk WebUI)**: Open the **Dainsleif** module's WebUI (`webroot/index.html`) in KernelSU Manager / Magisk Manager, paste or upload your public CA `.pem`, click **Validate CA**, then **Inject CA**.
- **From your workstation over ADB**:
  ```bash
  python3 tools/dainsleif_adb_monitor.py webui --port 8765
  # Opens a local Validate-Then-Inject WebUI & live logcat dashboard at http://127.0.0.1:8765
  ```

### Method B — Command Line (`ca_ctl.sh` + `openssl`)

1. Compute the Android legacy subject hash (`<hash>.0`) and DER SHA-256 fingerprint of your **public** CA certificate (never copy private keys to the device!):
   ```bash
   CA_PEM=/path/to/your_test_ca.pem
   CA_HASH="$(openssl x509 -in "$CA_PEM" -noout -subject_hash_old).0"
   CA_SHA256="$(openssl x509 -in "$CA_PEM" -outform DER | shasum -a 256 | awk '{print $1}')"
   echo "Android CA filename: $CA_HASH"
   echo "SHA-256 DER hex:     $CA_SHA256"
   ```
2. Push the public PEM + DER and inject via `ca_ctl.sh`:
   ```bash
   adb push "$CA_PEM" /data/local/tmp/test_ca.pem
   adb shell su -c "/data/adb/modules/dainsleif/ca_ctl.sh inject /data/local/tmp/test_ca.pem $CA_HASH"
   adb shell su -c "rm -f /data/local/tmp/test_ca.pem"

   # Also stage the DER file for Zygisk Companion IPC (used by native TLS providers)
   openssl x509 -in "$CA_PEM" -outform DER -out /tmp/test_ca.der
   adb shell su -c "mkdir -p /data/adb/dainsleif/certs && chmod 0700 /data/adb/dainsleif/certs"
   adb push /tmp/test_ca.der "/data/local/tmp/${CA_SHA256}.der"
   adb shell su -c "mv /data/local/tmp/${CA_SHA256}.der /data/adb/dainsleif/certs/${CA_SHA256}.der && chmod 0644 /data/adb/dainsleif/certs/${CA_SHA256}.der"
   rm -f /tmp/test_ca.der
   ```
3. **Reboot** (so `post-fs-data.sh` & `service.sh` cleanly mount `/apex/com.android.conscrypt/cacerts` across Zygote and every newly spawned app namespace).

---

## 5. Writing `/data/adb/dainsleif/config.json`

Create `/data/adb/dainsleif/config.json` (`0600`, owned by `root:root`) with explicit target packages, scoped domains, and CA SHA-256 DER fingerprints:

```json
{
  "schema_version": 1,
  "enabled": true,
  "deployment_mode": "root_zygisk",
  "log_level": "info",
  "targets": [
    {
      "package_name": "com.example.ownedapp",
      "allowed_domains": [
        "api.staging.example.com",
        "*.lab.example.com"
      ],
      "trusted_cas": [
        {
          "label": "LabTestRootCA",
          "sha256_der_hex": "<64-hex-sha256-of-your-ca-der>"
        }
      ],
      "allow_pin_relaxation": true,
      "enable_native_tls_hooks": true,
      "enable_art_hooks": true,
      "enable_tier2_adapters": true
    }
  ]
}
```

Push and lock permissions:
```bash
adb push config.json /data/local/tmp/dainsleif_config.json
adb shell su -c "mv /data/local/tmp/dainsleif_config.json /data/adb/dainsleif/config.json && chmod 0600 /data/adb/dainsleif/config.json"
```

> [!CAUTION]
> **Enforced Security Invariants (Fail-Closed)**:
> - Wildcard `package_name` (e.g. `*`, `com.example.*`), bare/TLD wildcards (`*`, `*.com`), and global `trust_all` flags are **hard-rejected** by the config validator.
> - Changing `config.json` takes effect on the **next cold launch** of the target app (`adb shell am force-stop <pkg>`); no reboot is required for policy edits.

---

## 6. Routing Traffic to Your External Testing Proxy

Point the device/AVD at your workstation's proxy (for example Surge on `:6152` or mitmproxy on `:8080`):

```bash
# Forward device loopback port to host proxy over USB/ADB
adb reverse tcp:6152 tcp:6152
adb shell settings put global http_proxy 127.0.0.1:6152

# Clear proxy when finished
adb shell settings put global http_proxy :0
adb reverse --remove-all
```

> [!NOTE]
> **HTTP/3 (QUIC) is not supported.** Configure your test network or external proxy to force HTTP/2 or HTTP/1.1 over TLS/TCP (e.g., reject UDP/443 on the test proxy).

---

## 7. Verification, Monitoring & Troubleshooting

### Check Module & Layer 0 Status

```bash
python3 tools/dainsleif_adb_monitor.py status
# or directly on-device:
adb shell su -c "/data/adb/modules/dainsleif/ca_ctl.sh status"
```

Healthy Android 14–16 output shows:
- `"layer0_mode": "apex_system_ca"`
- `"apex_mounted": true`
- `"disabled": false`
- Your `<hash>.0` file under `"custom_cas"` and `<sha256>.der` under `"companion_ders"`.

### Stream Live Telemetry

```bash
python3 tools/dainsleif_adb_monitor.py monitor
# or raw logcat:
adb logcat -s Dainsleif
```

Expected healthy startup log sequence for a targeted app on Android 15 `arm64-v8a`:
1. `[core.lifecycle] configuration loaded successfully`
2. `[engine.shadowhook] ShadowHook initialized ...` & `[engine.bytehook] ByteHook initialized ...`
3. `[tls.openssl]` / `[tls.boringssl]` attached to Conscrypt `libcrypto.so` & `libssl.so`
4. `[engine.shadowhook] indexed ... libart.so symbols (including .gnu_debugdata)` & `mapped Android 15+ ART symbol GarbageCollectCache -> DoCollection`
5. `[engine.art] ART engine active: LSPlant-6.4`
6. `[engine.lsplant] deferred ART hook installed via app ClassLoader: okhttp3/CertificatePinner#check$okhttp(...)`

### Verify Zero-Touch on Untargeted Apps

Launch any non-targeted app (e.g. `com.android.settings`) and check its memory map:
```bash
PID=$(adb shell pidof com.android.settings)
adb shell su -c "grep -iE 'dainsleif|shadowhook|bytehook|lsplant' /proc/$PID/maps || echo CLEAN_UNLOADED"
```
Expected output: `CLEAN_UNLOADED`.

### Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `avc: denied { read }` in `logcat` after manual `.so` hot-push | `adb push` sets `u:object_r:adb_data_file:s0` | Always install via module ZIP, or run `chcon u:object_r:system_file:s0` on pushed `.so` files and reboot |
| Pinning not relaxed for a domain | Hostname missing from `allowed_domains` or presented CA not in `trusted_cas` | Add the exact domain (or `*.sub.domain`) and CA DER SHA-256 to `/data/adb/dainsleif/config.json`, then force-stop and relaunch the app |
| `ART engine safely degraded` on `x86_64` AVD | ShadowHook inline hooking is ARM64-only; `x86_64` uses Layer 0 + ByteHook PLT | Use an `arm64-v8a` device or Apple Silicon `arm64-v8a` AVD for full OkHttp/ART unpinning |
| Android 15 AVD bootloops after rooting | Legacy Magisk 26.x crashes Android 15 `zygote64` | Patch `ramdisk.img` using **Magisk v31.1+** (`Google APIs` non-Play system image) |

---

## 8. Emergency Kill-Switch & Clean Uninstall

- **Instant Kill-Switch (disables Layer 0 mount & all hooks without uninstalling)**:
  ```bash
  adb shell su -c "/data/adb/modules/dainsleif/ca_ctl.sh killswitch on"
  # Re-enable:
  adb shell su -c "/data/adb/modules/dainsleif/ca_ctl.sh killswitch off"
  ```
- **Uninstall**: Remove the `dainsleif` module in KernelSU Manager / Magisk Manager and reboot. `uninstall.sh` removes `/data/adb/dainsleif/state` while preserving any user-managed certificates under `/data/misc/user/`.
