# Dainsleif

> [!WARNING]
> **EXPERIMENTAL / WORK IN PROGRESS (WIP)**
>
> Dainsleif is under active development and live Android 15/16 verification. Interfaces, module packaging, and adapter coverage may change without notice. **Do not use in production or on daily-driver devices** until exhaustive end-to-end validation is complete.

- **License**: Unmodified **GNU GPLv3** (standalone non-commercial open-source project completely decoupled from commercial/desktop products).
- **Compliance**: Authorized and owned test applications only — read [SECURITY_AND_COMPLIANCE.md](SECURITY_AND_COMPLIANCE.md) before use.

## Overview

**Dainsleif** (`libdainsleif_core.so`, Zygisk/KernelSU/Magisk module `dainsleif`, Non-Root loader `libdainsleif_embedded.so`) is a standalone, modular, lightweight Android TLS trust-policy testing toolkit supporting both **Root** and **Non-Root** environments.

- **Zero MITM / Zero Proxy**: Dainsleif does **not** embed a MITM proxy and does **not** forward, intercept, or decrypt network traffic itself. It strictly manages controlled certificate trust injection and selective SSL unpinning for explicitly authorized test targets.
- **Secure-by-Default**: Preserves platform default TLS verification everywhere outside explicit target rules (`package_name` + scoped `allowed_domains` + explicit `trusted_cas` / `allowed_spki_sha256`). Wildcard packages, bare/TLD wildcard domains, and global trust-all overrides are rejected at parse and policy evaluation time.
- **Compile-Time Extensibility Only**: Third-party TLS stacks (`wolfSSL` / `LibreSSL` / `mbedTLS`) extend Dainsleif through the compile-time `DainsleifTlsProvider` SPI. Runtime loading of external `.so` plugins is strictly prohibited.

## Implemented Architecture

| Layer | Directory | Highlights |
| :--- | :--- | :--- |
| **Shared Core** | `core/` | `libdainsleif_core.so` (C++20): lifecycle state machine, strict config parser/validator, SHA-256 constant-time policy engine, diagnostics, fail-safe isolation & emergency rollback |
| **Hook Engines** | `engines/` | Native Engine (`ShadowHook 2.0.1` Inline + `ByteHook 1.1.2` PLT, lazy `dlopen` monitor, per-module multi-instance isolation & thread-local re-entrancy guard); ART Engine (`LSPlant 6.4` with Android 15/16 `.gnu_debugdata` symbol/prefix resolution, `JitCodeCache::DoCollection` mapping, in-memory JNI trampoline DEX, deferred app-`ClassLoader` hooking & safe degradation) |
| **Native TLS Foundation** | `tls_providers/` | Stable compile-time `DainsleifTlsProvider` SPI; official Tier 1 `BoringSSL` & `OpenSSL` providers; community examples for `wolfSSL`, `LibreSSL`, and `mbedTLS` |
| **Backend Adapters** | `adapters/` | **Tier 1**: Conscrypt (`TrustManagerImpl` + `NetworkSecurityTrustManager.checkPins`), OkHttp/Retrofit/React Native (`CertificatePinner` `check` / `check$okhttp`), Official Android `libcronet` (`X509Util` + `CronetEngine.Builder.addPublicKeyPins` + BoringSSL reuse). **Tier 2 (Best-Effort)**: Flutter (`libflutter.so` ARM64-first `r-xp` pattern matching), `.NET MAUI`, WebView (`isolatedProcess` guard) |
| **Dual Loaders** | `loaders/` | **Root**: `libdainsleif_zygisk.so` (Zygisk API v4 + Root Companion framed Unix Socket IPC with `SO_PEERCRED`, symlink/permission checks, least-privilege package filtering, `isolatedProcess` pre-delivery). **Non-Root**: `libdainsleif_embedded.so` (`JNI_OnLoad`, APK asset / controlled directory loader, optional constructor) |
| **Layer 0 & Packaging** | `packaging/` | KernelSU/ZygiskNext & Magisk modules (`id=dainsleif`) with Android 14–16 APEX CA mount (`/apex/com.android.conscrypt/cacerts`) + legacy CA fallback; zero-dependency Python 3 Non-Root APK Patcher (`dainsleif_patcher.py`) with domain-scoped `network_security_config.xml`, 16 KB ZIP `.so` alignment, and commercial packer refusal |
| **Tests & CI** | `tests/`, `.github/workflows/` | Host C++20 ASan/UBSan unit & E2E suites, Layer 0 shell script tests + `shellcheck`, APK Patcher Python tests, Zero-MITM compliance audit, Android Demo App regression matrix (`tests/android_demo/`), and `x86_64` AVD regression workflow |

## Building & Testing

### Host C++20 Build & Full Test Suite (ASan/UBSan)

```bash
cmake -S . -B build-host \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DDAINSLEIF_BUILD_TESTS=ON \
  -DDAINSLEIF_BUILD_COMMUNITY_EXAMPLES=ON \
  -DDAINSLEIF_ENABLE_SANITIZERS=ON
cmake --build build-host -j
ctest --test-dir build-host --output-on-failure
```

### Android NDK Build (`arm64-v8a` & `x86_64`, 16 KB ELF Page Alignment)

```bash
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

# Assemble flashable KernelSU / Magisk modules (packaging/dist/)
sh packaging/build_root_modules.sh
```

### Layer 0 Script, APK Patcher & Compliance Tests

```bash
sh tests/module_scripts_test.sh
python3 tests/packaging_tests.py -v
python3 tests/verify_demo_and_compliance.py
```

## Known Limitations & Out-of-Scope

- **HTTP/3 (QUIC) is NOT supported**: There is currently no clean, stable MITM interception workflow for QUIC / HTTP/3 on Android. External debugging proxies must negotiate or fall back to **HTTP/2 or HTTP/1.1 over TLS/TCP** (for example by blocking UDP/443 on the test network/proxy).
- **Commercial Packers / Integrity Bypass**: Commercial obfuscation/anti-tamper shells, Play Integrity / SafetyNet bypass, Xamarin legacy runtime, and heavily modified symbol-stripped proprietary TLS/Cronet forks are explicitly out of scope.
- **Flutter ARM64 Signatures**: `libflutter.so` symbol-less BoringSSL offset matching is Tier 2 best-effort and depends on the specific Flutter engine build; unmatched versions degrade safely without crashing.

## Documents

- **[GitHub Releases](https://github.com/ShirabeNetwork/Dainsleif/releases)** — Prebuilt experimental KernelSU/Magisk flashable ZIPs, Non-Root bundles, and `SHA256SUMS.txt`
- **[Root Installation & Operations Manual (`docs/root-installation-manual.md`)](docs/root-installation-manual.md)** — KernelSU/ZygiskNext & Magisk flashing, CA validation/injection, `config.json`, ADB monitor & kill-switch
- **[Non-Root APK Patcher Usage (`packaging/apk_patcher/README.md`)](packaging/apk_patcher/README.md)** — Domain-scoped `network_security_config.xml` + embedded loader patching
- **[Android 15 Live Unpinning & MITM Verification Report (`docs/android15-mitm-verification-report.md`)](docs/android15-mitm-verification-report.md)** — Surge CLI / MCP verification & per-HTTPS-implementation result matrix
- [Security, Compliance & Risk Notice (`SECURITY_AND_COMPLIANCE.md`)](SECURITY_AND_COMPLIANCE.md)
- [Android Demo App Regression Matrix (`tests/android_demo/README.md`)](tests/android_demo/README.md)
- [Community TLS Provider Examples (`tls_providers/community_examples/README.md`)](tls_providers/community_examples/README.md)
- [License (`LICENSE`)](LICENSE) — unmodified GNU General Public License v3.0.

## Contact

- **Security vulnerabilities**: `security@shirabe.de`
- **Development issues & feature requests**: `developer@shirabe.de`

*(Dainsleif is a standalone non-commercial open-source project; no commercial licensing, SLA, or paid customization services are offered.)*
