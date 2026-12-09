# Dainsleif

> **Status**: Planning / Architecture Specification Only (**Post-1.0** — scheduled to start after the first stable 1.0 desktop release).  
> **Visibility**: Private during planning; open-source license: **GNU GPLv3** (unmodified, standalone project completely decoupled from commercial/desktop products).  
> **Code Status**: No implementation code yet.

## Overview

**Dainsleif** (`libdainsleif_core.so`, Magisk/KernelSU module `dainsleif`) is a planned standalone, modular, lightweight Android TLS trust-policy testing toolkit supporting both **Root** and **Non-Root** environments.

It does **not** embed a MITM proxy and does **not** forward or decrypt network traffic itself. It focuses strictly on controlled TLS trust-policy testing and backend-specific adapters for **owned and explicitly authorized test applications**, working alongside external proxies.

## Documents

- [Architecture & Feasibility Plan (`docs/architecture-plan.md`)](docs/architecture-plan.md) — full technical specification, approved engine selection (`ShadowHook + ByteHook` + `LSPlant`), Layer 0 CA mounting, `OpenSSL`/`BoringSSL` foundation, extensible TLS Provider SPI, Tier 1 / Tier 2 / Non-Goal scope matrix, and PoC constraints.
- [Security, Compliance & Risk Notice (`SECURITY_AND_COMPLIANCE.md`)](SECURITY_AND_COMPLIANCE.md) — authorized-testing scope, stability & no-warranty notice, non-commercial independence, and contact channels (informational notice only; does not modify GPLv3).
- [License (`LICENSE`)](LICENSE) — unmodified GNU General Public License v3.0.

## Planned Scope Summary

- **Layer 0 (Zero-Hook Foundation)**: Root Android 14–16 APEX system CA mount (`/apex/com.android.conscrypt/cacerts` + legacy system CA path); Non-Root standard `network_security_config.xml` injection.
- **Tier 1 (Full Support)**: Layer 0, **OpenSSL / BoringSSL low-level TLS Hook foundation** (reused by upper-layer adapters), Java HTTPS / Conscrypt / OkHttp / Retrofit, React Native (OkHttp/Conscrypt), and official Android `libcronet` (Java `X509Util` / pinning layer + BoringSSL foundation).
- **Tier 2 (Best-Effort)**: Flutter (`libflutter.so`, ARM64-first pattern matching built on the BoringSSL foundation with safe fallback), `.NET MAUI` (default `AndroidMessageHandler` reuses Tier 1; non-default `SocketsHttpHandler` via PoC), and WebView (`isolatedProcess` boundary).
- **Community-Extensible TLS Provider API**: Official support does **not** include `wolfSSL`, `LibreSSL`, or `mbedTLS` due to differing symbol/API surfaces, but `dainsleif_core` defines a clean compile-time **TLS Backend Provider contract** so community forks or upstream PRs can extend them cleanly.
- **Explicit Non-Goals**: Xamarin, stripped/proprietary custom Native TLS or privately forked stripped Cronet, commercial packers / anti-tamper / Play Integrity bypass in Non-Root mode.

## Contact

- **Security vulnerabilities**: `security@shirabe.de`
- **Development issues & feature requests**: `developer@shirabe.de`

*(Dainsleif is a standalone non-commercial open-source project; no commercial licensing, SLA, or paid customization services are offered.)*

## License

Licensed under the unmodified **GNU General Public License v3.0** — see [LICENSE](LICENSE). Please also read [SECURITY_AND_COMPLIANCE.md](SECURITY_AND_COMPLIANCE.md) before using or deploying Dainsleif.
