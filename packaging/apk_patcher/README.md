# Dainsleif Non-Root APK Patcher (`dainsleif_patcher.py`)

Standalone Python 3 CLI (zero external dependencies) for patching **owned and explicitly authorized test APKs** in Non-Root environments.

## Capabilities

1. **Layer 0 First (`network_security_config.xml`)**:
   - Generates strictly domain-scoped `<domain-config>` XML trusting only explicitly listed domains and custom test CAs (`@raw/dainsleif_ca_*`).
   - Preserves default `<base-config>` system-only trust anchors; never injects global trust-all overrides.
2. **Optional `dainsleif-embedded` Injection**:
   - Embeds least-privilege filtered `assets/dainsleif/config.json` and SHA-256 verified `assets/dainsleif/certs/<sha256>.der`.
   - Embeds `libdainsleif_core.so` and `libdainsleif_embedded.so` (`arm64-v8a` / `x86_64`) uncompressed (`ZIP_STORED`) with **16 KB ZIP data-offset alignment** for Android 15/16 (`extractNativeLibs="false"`).
3. **Explicit Non-Goal & Compliance Guardrails**:
   - Refuses APKs containing known commercial packers or anti-tamper shells (Jiagu, SecNeo, Legu, Pairip, etc.).
   - Rejects wildcard packages, bare `*` or TLD wildcard domains, missing trust anchors, and `trust_all: true`.

## Usage Examples

```bash
# 1. Generate a validated config.json from an authorized test CA
python3 packaging/apk_patcher/dainsleif_patcher.py generate-config \
  --package com.example.testapp \
  --domain api.staging.example.test \
  --ca-cert test_ca.pem \
  --allow-pin-relaxation \
  -o config.json

# 2. Inspect target APK for ABIs, packers, and 16 KB alignment
python3 packaging/apk_patcher/dainsleif_patcher.py inspect-apk app-debug.apk

# 3. Patch APK with Layer 0 NSC + optional embedded loader
python3 packaging/apk_patcher/dainsleif_patcher.py patch-apk app-debug.apk \
  -o app-patched.apk \
  --package com.example.testapp \
  --config config.json \
  --ca-cert test_ca.pem \
  --embed-loader \
  --native-lib arm64-v8a=build-android-arm64-v8a/core/libdainsleif_core.so \
  --native-lib arm64-v8a=build-android-arm64-v8a/loaders/libdainsleif_embedded.so
```

> **Note**: Repackaged APKs strip prior `META-INF` signatures and must be re-signed with your own test keystore (`--sign-keystore` / `apksigner`). After an app store overwrite update, re-patching is required.
