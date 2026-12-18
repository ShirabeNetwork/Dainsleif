# Community TLS Provider Extensions (Compile-Time SPI)

Official Dainsleif releases provide built-in Tier 1 Native TLS support for **OpenSSL** and **BoringSSL** only (`tls_providers/openssl/` and `tls_providers/boringssl/`).

Other TLS libraries — such as **`wolfSSL`**, **`LibreSSL`**, and **`mbedTLS`** — have divergent symbol sets and internal verification APIs, so their runtime dependencies are **not bundled** in official builds. Instead, `dainsleif_core` exposes a stable C++20 compile-time SPI (`tls_providers/provider_api/tls_provider.hpp`) so community forks or upstream PRs can extend support cleanly.

## Security Policy: Compile-Time Registration Only

- **NO runtime `.so` plugin loading**: Dainsleif intentionally prohibits `dlopen`-based external plugin discovery at runtime to avoid Android Linker Namespace and SELinux security hazards.
- Providers MUST implement `dainsleif::DainsleifTlsProvider`, register via `DAINSLEIF_REGISTER_TLS_PROVIDER(...)` (or explicit compile-time registration), and route every certificate verification override through `dainsleif::TlsVerifyBridge::Evaluate(...)` so explicit package/domain/CA-fingerprint constraints are always enforced.

## Included Examples

| Example File | Target Stack | Primary Probed Symbols |
| :--- | :--- | :--- |
| `wolfssl_provider_example.cpp` | `wolfSSL` | `wolfSSL_CTX_set_verify`, `wolfSSL_set_verify`, `wolfSSL_get_peer_certificate`, `wolfSSL_X509_get_der` |
| `libressl_provider_example.cpp` | `LibreSSL` (`libtls`) | `tls_config_verify`, `tls_init`, `X509_verify_cert` |
| `mbedtls_provider_example.cpp` | `mbedTLS` | `mbedtls_x509_crt_verify`, `mbedtls_ssl_conf_verify`, `mbedtls_ssl_get_peer_cert` |

## Building the Examples

Enable `-DDAINSLEIF_BUILD_COMMUNITY_EXAMPLES=ON` during CMake configuration to compile-check these examples alongside the core test suite:

```bash
cmake -S . -B build-host -DDAINSLEIF_BUILD_COMMUNITY_EXAMPLES=ON
cmake --build build-host
ctest --test-dir build-host --output-on-failure
```
