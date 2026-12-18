# Android 15 Live Unpinning & MITM Verification Report (Surge CLI / MCP + Lab Origins)

> [!WARNING]
> **EXPERIMENTAL / WORK IN PROGRESS (WIP)**
>
> This report documents live experimental verification of Dainsleif (`350d6e4`–`c589f03`) against open-source test applications and local lab HTTPS origins. All testing was conducted exclusively on a local Android 15 emulator against authorized test targets and user-owned proxy/lab CAs.

---

## 1. Test Environment & Scope

| Component | Configuration |
| :--- | :--- |
| **Target Device** | Android 15 (`API 35`, `arm64-v8a`, `google_apis` AVD) |
| **Root & Loader Stack** | Magisk `v31.1 (31100)` + Zygisk API v4 + Dainsleif module (`id=dainsleif`) |
| **External MITM Proxy** | **Surge for Mac `6.13.0`** (`127.0.0.1:6152`, verified via `surge-cli` & Surge MCP `list_requests`; zero MITM code inside Dainsleif) |
| **Local Lab HTTPS Origins** | `lab/test_https_server.py`: Authorized CA origin (`https://10.0.2.2:8443`) + Untrusted Rogue CA negative-control origin (`https://10.0.2.2:8444`) |
| **Injected Public Test CAs** | `a102aea2.0` (`Surge Generated CA C07B892B`, SHA-256 `38b1a093...86af`), `d14666d9.0` (`Dainsleif Local Test Root CA`, SHA-256 `3c4f3076...91fe`) |
| **Target Test Applications** | HTTP Toolkit `pinning-demo` v1.7.1, Privacy Browser 81, Immich v3.4.3 (Flutter 3.x), Rocket.Chat v4.79.0 (React Native), Termux v0.118.3 (OpenSSL 3.x) |

---

## 2. Surge CLI / MCP End-to-End Unpin & MITM Verification Flow

### 2.1 Setup & Policy Enforcement

1. **Layer 0 Android 15 APEX CA Verification**:
   `ca_ctl.sh status` confirmed `"layer0_mode": "apex_system_ca"`, `"apex_mounted": true`, and `/proc/<pid>/root/apex/com.android.conscrypt/cacerts/{a102aea2.0,d14666d9.0}` visible inside every targeted app mount namespace.
2. **Untargeted Process Zero-Touch Check**:
   Launching `com.android.settings` triggered immediate `DLCLOSE_MODULE_LIBRARY`; `/proc/<pid>/maps` contained zero `dainsleif`, `shadowhook`, `bytehook`, or `lsplant` mappings.
3. **Fail-Closed Policy Enforcement Checks**:
   - **Unlisted domain check**: Before `testserver.host` / `*.testserver.host` were added to `/data/adb/dainsleif/config.json`, both `NetworkSecurityTrustManager.checkPins` and `okhttp3.CertificatePinner.check$okhttp` intercepted the calls, evaluated `PolicyEngine::EvaluatePinRelaxation`, saw `"hostname outside explicit allowed_domains"`, and invoked the original methods — both requests **failed closed** with `SSLHandshakeException` / `SSLPeerUnverifiedException`.
   - **Untrusted Rogue CA negative control (`:8444`)**: Stock Conscrypt (`TlsProbe`), Immich (Flutter 3.4.3), and Rocket.Chat (React Native 4.79.0) all **rejected** the rogue CA with zero HTTP requests reaching `:8444`.

### 2.2 Live Decrypted Evidence Observed on Surge (`surge-cli` & Surge MCP)

After adding the explicit lab test hostnames (`example.com`, `httptoolkit.com`, `*.httptoolkit.com`, `testserver.host`, `*.testserver.host`, `10.0.2.2`) to `/data/adb/dainsleif/config.json` and forwarding `adb reverse tcp:6152 tcp:6152`:

- **Direct Android 15 Conscrypt Probe (`TlsProbe`) via Surge**:
  - `https://example.com/` → **HTTP 200**, `Subject=CN=example.com,O=SURGE`, `Issuer=CN=Surge Generated CA C07B892B`
  - `https://httptoolkit.com/` → **HTTP 200**, `Subject=CN=httptoolkit.com,O=SURGE`, `Issuer=CN=Surge Generated CA C07B892B`
  - `https://10.0.2.2:8443/health` (Authorized Lab CA) → **HTTP 200**
  - `https://10.0.2.2:8444/health` (Rogue CA) → **REJECTED** (`CertPathValidatorException: Trust anchor for certification path not found`)
- **Surge Decrypted Request Capture (`surge-cli dump recent` / Surge MCP `list_requests`)**:
  - Confirmed decrypted `GET` (not opaque `CONNECT`/`HTTPS` tunnel) records for:
    - `GET https://example.com/` (Privacy Browser WebView & Conscrypt probe)
    - `GET https://testserver.host/` (`pinning_demo` Unpinned & Unpinned WebView, 49,497 B response)
    - `GET https://rsa2048--untrusted-root.testserver.host/` (`pinning_demo` NetworkSecurityConfig `<pin-set>` pinned request, HTTP 200)
    - `GET https://rsa8192--untrusted-root.testserver.host/` (`pinning_demo` Custom `SSLContext`, OkHttp 4 `CertificatePinner`, and Volley pinned requests, HTTP 200)
    - `GET https://rsa4096--untrusted-root.testserver.host/` (`pinning_demo` TrustKit pinned request, HTTP 200)
    - `GET https://tls-v1-3--tls-v1-2.testserver.host/` (`pinning_demo` Native CT request, HTTP 200)
    - `GET https://tls-v1-2--tls-v1-3.testserver.host/` (`pinning_demo` Appmattus CT request, HTTP 200)
    - `GET https://http2--http1.testserver.host/` (`pinning_demo` Appmattus + OkHttp CT request, HTTP 200)
- **Dainsleif Audit Log Confirmation (`adb logcat -s Dainsleif`)**:
  - `[adapter.conscrypt] relaxed NetworkSecurityConfig checkPins for 'rsa2048--untrusted-root.testserver.host': pin relaxation allowed for explicitly authorized chain`
  - `[adapter.conscrypt] overrode TrustManagerImpl.verifyChain for 'rsa8192--untrusted-root.testserver.host': matched explicitly configured trusted CA or SPKI fingerprint`
  - `[adapter.okhttp] relaxed CertificatePinner.check$okhttp for 'rsa8192--untrusted-root.testserver.host': pin relaxation allowed for explicitly authorized chain`
  - `[adapter.conscrypt] relaxed Appmattus CertificateTransparency for 'http2--http1.testserver.host': pin relaxation allowed for explicitly authorized chain`

> [!NOTE]
> Because HTTP Toolkit's `*.untrusted-root.testserver.host` endpoints deliberately present an untrusted upstream root certificate to the proxy itself, Surge's `[MITM]` required `skip-server-cert-verify = true` temporarily during the `pinning_demo` run and was restored immediately afterward.

---

## 3. Per-HTTPS-Implementation MITM & Unpinning Results

| # | HTTPS / TLS Implementation | Test Target | Result | Mechanism Activated | Rogue CA Fail-Closed |
|---:| :--- | :--- | :---: | :--- | :---: |
| 1 | **Android Conscrypt Default (`HttpsURLConnection`)** | `TlsProbe`, `pinning_demo` (`UNPINNED REQUEST`) | ✅ **PASS** | Layer 0 APEX `/apex/com.android.conscrypt/cacerts` | ✅ Verified |
| 2 | **Android Network Security Config (`<pin-set>`)** | `pinning_demo` (`CONFIG-PINNED REQUEST`) | ✅ **PASS** | `NetworkSecurityTrustManager.checkPins(List)` (policy + root CA SHA-256 verified) | ✅ Verified |
| 3 | **Custom `SSLContext` / `TrustManagerImpl`** | `pinning_demo` (`CONTEXT-PINNED REQUEST`) | ✅ **PASS** | `TrustManagerImpl.verifyChain` override after CA SHA-256 verification | ✅ Verified |
| 4 | **OkHttp 4 / Retrofit (`CertificatePinner`)** | `pinning_demo` (`OKHTTP PINNED REQUEST`) | ✅ **PASS** | Deferred App-`ClassLoader` LSPlant hook on `okhttp3.CertificatePinner.check$okhttp` | ✅ Verified |
| 5 | **Volley** | `pinning_demo` (`VOLLEY PINNED REQUEST`) | ✅ **PASS** | `TrustManagerImpl.verifyChain` | ✅ Verified |
| 6 | **TrustKit** | `pinning_demo` (`TRUSTKIT PINNED REQUEST`) | ✅ **PASS** | `TrustManagerImpl.verifyChain` + `NetworkSecurityTrustManager.checkPins` | ✅ Verified |
| 7 | **Android Native Certificate Transparency** | `pinning_demo` (`NATIVE CT REQUEST`) | ✅ **PASS** | Layer 0 APEX + Conscrypt | ✅ Verified |
| 8 | **Appmattus CT (`CTHostnameVerifier`)** | `pinning_demo` (`APPMATTUS CT REQUEST`) | ✅ **PASS** | `CertificateTransparencyBase.verifyCertificateTransparency` → `DisabledForHost` | ✅ Verified |
| 9 | **Appmattus CT + OkHttp (`CTInterceptor`)** | `pinning_demo` (`APPMATTUS+OKHTTP CT REQUEST`) | ✅ **PASS** | OkHttp `CertificatePinner` + Appmattus CT hooks combined | ✅ Verified |
| 10 | **Appmattus Raw TLS Custom `X509TrustManager`** | `pinning_demo` (`APPMATTUS+RAW TLS CT`) | ❌ **FAIL** | Isolated custom `X509TrustManager` + Raw Socket path bypassed `TrustManagerImpl` fallback; tracked for follow-up | ✅ Verified |
| 11 | **System WebView (Chromium)** | `Privacy Browser`, `pinning_demo` (`UNPINNED WEBVIEW`) | ✅ **PASS** | Layer 0 APEX + `WebViewClient.onReceivedSslError` bridge | ✅ Verified |
| 12 | **Flutter 3.x (`dart:io` / `libflutter.so`)** | `Immich 3.4.3`, `pinning_demo` (`FLUTTER REQUEST`) | ✅ **PASS** | Layer 0 APEX trusted (`GET /api/.well-known/immich`, `/api/server/ping` HTTP 200); safe `r-xp` segment scanner prevents `PROT_NONE` crash | ✅ Verified |
| 13 | **React Native + OkHttp (R8-minified)** | `Rocket.Chat 4.79.0` | ✅ **PASS** | Layer 0 APEX + Native/ART engines active (`GET /api/info` HTTP 200) | ✅ Verified |
| 14 | **Official Android Cronet** | `pinning_demo`, `Immich` | ⚠️ **PARTIAL** | `CronetEngine$Builder.addPublicKeyPins` auto-hooked via deferred App-`ClassLoader`; dedicated live pinned-Cronet app test pending | N/A |
| 15 | **Native OpenSSL 3.x CLI (`Termux curl`)** | `Termux v0.118.3` | ⚠️ **CAVEAT** | Explicit `--cacert .../d14666d9.0` returns HTTP 200; `--capath` fails because OpenSSL 3.x hashes with SHA-1 (`-subject_hash`) vs Android MD5 (`-subject_hash_old`), and Termux child binaries run via `fork+exec` outside Zygote | ✅ Verified |
| 16 | **HTTP/3 (QUIC)** | `pinning_demo` (`UNPINNED HTTP/3 REQUEST`) | ⏭️ **OUT OF SCOPE** | No clean, stable MITM model for QUIC on Android; require HTTP/2 or HTTP/1.1 TLS/TCP fallback | N/A |
| 17 | **Non-Root APK Patcher (`dainsleif_patcher.py`)** | `Privacy Browser` real APK | ✅ **PASS** | Domain-scoped `network_security_config.xml` + `libdainsleif_embedded.so` + `libdainsleif_core.so` embedded with 16 KB ZIP `.so` alignment verified | ✅ Unit-tested |

---

## 4. Real-World Android 15 Defects Caught & Fixed During Verification

Live testing on Android 15 (`API 35`) uncovered six real defects that host unit tests alone could not catch — all six are now fixed on `main`:

1. **`ShadowHook 2.0.1` `init-errno: 12` on Android 15** (`350d6e4`): `libshadowhook.so` internally `dlopen`s `libshadowhook_nothing.so` to probe Android 15 `linker64`. Bundled `libshadowhook_nothing.so` into the Root modules and staged all 5 shared libraries into `$MODPATH/system/lib64/`.
2. **`OpenSslProvider` global `dlsym` bleed into `app_process64`** (`350d6e4`): Removed global `::dlopen`/`::dlsym` fallback once ShadowHook is active to preserve strict per-module ELF isolation.
3. **`FlutterAdapter` `SIGSEGV (SEGV_ACCERR)` on `libflutter.so`** (`350d6e4`): Replaced linear `[base, base+mapped_size)` scanning with `/proc/self/maps` `r-xp`-only segment scanning so `PROT_NONE` ELF guard gaps are never read.
4. **`LSPlant 6.4` initialization failure on Android 15 `libart.so`** (`350d6e4`): Added `.gnu_debugdata` XZ decompression via system `liblzma.so` (indexing 21,130 ART symbols), wired `art_symbol_prefix_resolver` for `.__uniq.*` symbols, and mapped Android 15's renamed `JitCodeCache::GarbageCollectCache` → `JitCodeCache::DoCollection`.
5. **Zygisk `postAppSpecialize` ClassLoader timing & JNI ref handling** (`350d6e4`): Embedded a 1,080-byte in-memory `DainsleifHookTrampoline` DEX (`InMemoryDexClassLoader`) and hooked `LoadedApk.getClassLoader()` + `Instrumentation.callApplicationOnCreate()` so APK-resident classes (`okhttp3.CertificatePinner`, `CronetEngine$Builder`, `CertificateTransparencyBase`) attach automatically before app code runs.
6. **Non-Root Patcher multi-line PEM validation error** (`1a42734`): Stripped whitespace before `base64.b64decode(..., validate=True)` in `packaging/apk_patcher/dainsleif_patcher.py` so standard 64-column OpenSSL PEM files parse cleanly.

---

## 5. Known Open Items Before Exiting Experimental / WIP

- **Appmattus Raw TLS Custom `X509TrustManager`** (`APPMATTUS+RAW TLS CT`): requires safe inspection/handling of custom `SSLContext.init` / isolated `X509TrustManager` wrappers without weakening fail-closed invariants.
- **Flutter Bundled-Only CA Builds**: offline inspection of `Immich 3.4.3` and `pinning_demo` confirmed a unique `ssl_client` + `ssl_x509.cc` `ADRP+ADD` anchor to `ssl_crypto_x509_session_verify_cert_chain`; integrating a policy-gated original-call-first trampoline is planned for Flutter apps that ignore Android system roots.
- **KernelSU + ZygiskNext Physical Device Matrix**: live tests above ran on Android 15 AVD with Magisk v31.1; physical Android 14/15/16 devices with KernelSU + ZygiskNext remain to be added to the verification matrix.
