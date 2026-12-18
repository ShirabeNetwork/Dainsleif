# Dainsleif Android Demo App & Regression Matrix (`tests/android_demo`)

Standalone Android Gradle test harness verifying Dainsleif on real `arm64-v8a` devices and `x86_64` AVD CI emulators (Android 10–16, API 29–36, including 16 KB ELF page-size images).

## Scenario Matrix

| Scenario Class | Tier | What It Verifies |
| :--- | :--- | :--- |
| `ConscryptScenario` | Tier 1 | Java `HttpsURLConnection` / Conscrypt `TrustManagerImpl` + Layer 0 CA trust |
| `OkHttpPinningScenario` | Tier 1 | `OkHttpClient` + `CertificatePinner` selective unpinning vs fail-closed enforcement |
| `CronetOfficialScenario` | Tier 1 | Official Maven `cronet-embedded` (`libcronet.so`) PKP pinning + `BoringSslProvider` reuse |
| `FlutterBoringSslScenario` | Tier 2 | ARM64-first Flutter `libflutter.so` BoringSSL matching + safe degradation on `x86_64` / absence |
| `WebViewSslScenario` | Tier 2 | System WebView `onReceivedSslError` fail-closed behavior & `isolatedProcess` isolation |

## Running Locally or on x86_64 AVD

```bash
cd tests/android_demo
gradle assembleDebug assembleDebugAndroidTest
# With an x86_64 AVD (API 35) booted:
gradle connectedDebugAndroidTest
```

This project is also exercised automatically by `.github/workflows/android-avd-regression.yml`.
