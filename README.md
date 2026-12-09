# Shirabe Android Companion (`shirabe-android-companion`)

> **Status**: Planning / Architecture Specification Only (**Post-1.0** — scheduled to start after the first stable 1.0 release of Shirabe / Kirika).  
> **Visibility**: Private during planning; planned open-source license: **GPLv3** (standalone module, decoupled from desktop applications).  
> **Code Status**: No implementation code yet.

## Overview

`shirabe-android-companion` is a planned standalone, modular, lightweight Android network security & TLS trust testing companion toolkit supporting both **Root** and **Non-Root** environments.

It does **not** embed a MITM proxy and does **not** forward or decrypt network traffic itself. Instead, it focuses purely on controlled TLS trust-policy testing and backend-specific adapters for owned and authorized test applications, working cleanly alongside external desktop/gateway proxies.

## Documents

- [Architecture & Feasibility Plan (`docs/architecture-plan.md`)](docs/architecture-plan.md) — full technical specification, approved engine selection (`ShadowHook + ByteHook` + `LSPlant`), Layer 0 CA mounting, Tier 1 / Tier 2 / Non-Goal scope matrix, and PoC roadmap.

## Planned Scope Summary

- **Layer 0 (Zero-Hook Foundation)**: Root Android 14–16 APEX system CA mount (`/apex/com.android.conscrypt/cacerts` + legacy system CA path); Non-Root standard `network_security_config.xml` injection.
- **Tier 1 (Full Support)**: Layer 0, **OpenSSL / BoringSSL low-level TLS Hook foundation** (reused by upper-layer adapters), Java HTTPS / Conscrypt / OkHttp / Retrofit, React Native (OkHttp/Conscrypt), and official Android `libcronet` (Java `X509Util` / pinning layer + BoringSSL foundation).
- **Tier 2 (Best-Effort)**: Flutter (`libflutter.so`, ARM64-first pattern matching built on the BoringSSL foundation with safe fallback), `.NET MAUI` (default `AndroidMessageHandler` reuses Tier 1; non-default `SocketsHttpHandler` via PoC), and WebView (`isolatedProcess` boundary).
- **Community-Extensible TLS Provider API**: Official support does **not** include `wolfSSL`, `LibreSSL`, or `mbedTLS` due to differing symbol/API surfaces, but Shared Core will define a clean, stable **TLS Backend Provider contract** so community forks, plugins, or upstream PRs can add them without modifying core orchestration.
- **Explicit Non-Goals**: Xamarin, stripped/proprietary custom Native TLS or privately forked stripped Cronet, commercial packers / anti-tamper / Play Integrity bypass in Non-Root mode.

## License

Planned under **GNU General Public License v3.0 (GPL-3.0)**.
