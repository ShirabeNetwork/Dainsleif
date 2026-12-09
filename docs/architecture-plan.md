# Dainsleif — Android 辅助套件架构设计与可行性评估计划书

> **项目名称**：`Dainsleif`（仓库：`ShirabeNetwork/Dainsleif`；核心库：`libdainsleif_core.so`；Root 模块 ID：`dainsleif`）  
> **项目定位**：独立开源（**原版未修改 GPLv3**）、与桌面主应用及任何商业服务完全解耦的 Android 网络安全与 TLS 信任策略测试辅助工具  
> **启动排期**：**Post-1.0**（第一个正式版 1.0 发布后启动；当前阶段仅保留架构文档、许可与合规声明，暂不编写实现代码）  
> **评审修订日期**：2026-12-09  
> **合规与免责说明**：使用与研究前请同时阅读 [LICENSE](../LICENSE) 与 [SECURITY_AND_COMPLIANCE.md](../SECURITY_AND_COMPLIANCE.md)

---

## 0. 已拍板评审修订与范围边界（2026-12-09 定版）

在原始方案基础上，以下 6 条架构、选型与合规修订已明确拍板，作为后续详细设计与 MVP PoC 的硬性基准：

1. **补齐 Layer 0（免 Hook 基础层，优先生效）**：
   - **Root 模式**：在 `dainsleif` KernelSU / Magisk 模块打包层内置 Android 14–16 APEX 系统证书目录（`/apex/com.android.conscrypt/cacerts`）与传统 `/system/etc/security/cacerts` 的持久化挂载；
   - **Non-Root 模式**：APK Patch 优先注入标准 `network_security_config.xml`；
   - 仅在遇到 SSL Pinning 或不遵循系统 CA 的网络后端时按需触发 Hook 引擎，最大限度降低崩溃风险。
2. **Hook 引擎选型更新（替换 `Dobby`）**：
   - **Native Hook Engine**：将原候选 `Dobby` 替换为字节跳动开源的 **`ShadowHook`（Inline Hook，MIT）+ `ByteHook`（PLT Hook，MIT）**，兼顾 GPLv3 兼容、大厂持续维护、Android 15/16 **16 KB 内存页对齐**及 ARM64 PAC/BTI 稳定性。
   - **ART Hook Engine**：保留 **`LSPlant`（LGPL-3.0，与 GPLv3 兼容）**，显式跟进 Android 15/16（API 35/36）ART 符号适配分支；`dainsleif_core` 必须实现 **ART Engine 初始化失败时的安全降级机制**（绝不导致宿主进程崩溃，自动退化保留 Layer 0 与 Native 能力）。
3. **SELinux 跨进程配置投递（Root 模式硬约束）**：
   - Zygisk 注入后运行在 `untrusted_app` 上下文（WebView 渲染/网络位于 `isolatedProcess`），无权直接读取 `/data/adb` 或 `/data/local/tmp`；
   - Root Loader（`dainsleif-zygisk`）必须通过 **Zygisk Companion（root 侧伴生进程）经 Unix Socket** 向目标进程内的 `dainsleif_core` 安全分发配置、策略与自定义信任证书。
4. **网络框架与 TLS 底层设施分级支持范围（明确锁死边界）**：
   - **Tier 1 — 完全支持（MVP 必过 AVD 自动化 CI 回归）**：
     - Layer 0 基础层（APEX 系统 CA / `network_security_config`）
     - **底层 Native TLS 基础设施（OpenSSL / BoringSSL）**：基于 `ShadowHook` + `ByteHook` 提供官方一等支持的 OpenSSL / BoringSSL 底层 Hook 基础设施，向上层框架 Adapter（如官方 `libcronet`、Conscrypt Native、Flutter 等）开放复用，避免上层各自重复造轮子；
     - **Java / 上层框架**：Java HTTPS / Conscrypt / OkHttp / Retrofit、React Native（复用 OkHttp / Conscrypt 后端）、**官方版 Android `libcronet`**（Google Play Services Cronet / 官方 Maven `cronet-embedded`，优先复用 Java `org.chromium.net.X509Util` / Pinning 层及 BoringSSL 基础设施）；
   - **Community-Extensible — 统一 TLS Provider API 约定（开放社区扩展 / 反哺）**：
     - **`wolfSSL` / `LibreSSL` / `mbedTLS`**：因符号命名与内部校验 API 差异较大，**官方主线暂不直接内置支持**；
     - `dainsleif_core` 将制定清晰、稳定的统一 **`DainsleifTlsProvider` 抽象接口与编译期注册约定**（涵盖库探测、符号解析、策略校验回调桥接、失败降级与卸载），允许社区通过 Fork 或 PR 反哺原项目的方式无缝接入 `wolfSSL` / `LibreSSL` / `mbedTLS` 等其他 TLS 栈。
   - **Tier 2 — 尽力而为（Best-Effort，明确声明版本边界，失败静默安全降级）**：
     - Flutter（`libflutter.so` BoringSSL，ARM64 优先特征码扫描，匹配失败安全跳过）
     - `.NET MAUI`（默认 `AndroidMessageHandler` 直接复用 Tier 1 Java/Conscrypt；非默认托管 `SocketsHttpHandler` 视 PoC 结果推进）
     - WebView / Chromium（需验证多进程与 `isolatedProcess` 通信边界）
   - **明确不做（Non-Goal）**：
     - **砍掉 Xamarin**
     - **砍掉无符号 / 私有魔改自研 Native TLS 与剥离符号的私有 Cronet**
     - 明确声明 Non-Root 模式不支持商业加固壳、强签名 / Play Integrity 校验应用，且应用商店覆盖更新后需重新 Patch。
5. **ABI、测试与合规基线**：
   - MVP 优先覆盖 **`arm64-v8a`（真机）+ `x86_64`（AVD 模拟器自动化回归 CI）**，暂不投入 `armeabi-v7a` 内联 Hook 适配；
   - 保持默认安全校验行为，仅对显式配置的自有及授权测试目标生效，禁止全局无条件信任任意证书；
   - 严格保持原版未修改 GPLv3，独立发布 [SECURITY_AND_COMPLIANCE.md](../SECURITY_AND_COMPLIANCE.md) 合规与风险声明，与商业对公渠道完全切割（仅保留 `security@shirabe.de` 安全漏洞通道与 `developer@shirabe.de` 开发/需求反馈通道）。
6. **Android 底层装载与扩展约束（PoC 硬要求）**：
   - **支持延迟加载（Lazy `dlopen`）**：Native Engine 必须通过 `ShadowHook` 原生 `dlopen` 回调监听新加载的共享库，确保运行时延迟载入的 `libcronet.so`、`libflutter.so` 或第三方 `libssl.so` 能在进入内存瞬间触发对应 `DainsleifTlsProvider` / Adapter 热挂接，而非仅在启动时扫描一次；
   - **Per-Module 多实例隔离与防重入**：同一个 App 进程常同时存在多份 BoringSSL/OpenSSL（如系统 Conscrypt + `libcronet.so` + 第三方 SDK），`DainsleifTlsProvider` 必须按已加载 ELF 模块维度独立探测与记录已 Hook 函数地址，并明确 `ByteHook`（PLT）与 `ShadowHook`（Inline）职责边界，避免对同一目标重复 Hook 导致递归死循环或崩溃；
   - **社区扩展走编译期 Provider Registry（禁止运行时加载外部 `.so` 插件）**：`wolfSSL` / `LibreSSL` / `mbedTLS` 等扩展通过稳定的 C++ 编译期 `DainsleifTlsProvider` 注册接口以 PR 反哺或 Fork 自编译方式接入，避免在受限的 Android Linker Namespace 与 SELinux 环境下引入运行时任意 `.so` 加载风险。

---

## 1. 项目背景

**Dainsleif** 旨在构建一个模块化、轻量化、可独立运行的 Android 网络安全与 TLS 信任策略测试辅助框架，同时支持 Root 和 Non-Root 环境，并针对不同开发框架及网络后端提供专门的适配能力。

当前阶段仅保存架构设计、选型结论、许可与合规基线，待桌面端首个正式版（1.0）发布后再正式启动 PoC 与实现。

---

## 2. 核心设计要求

- 同时支持 Root 和 Non-Root Android 设备。
- Root 模式不修改原始 APK，不改变应用签名。
- Non-Root 模式允许 APK Patch、重新打包和签名（仅适用于未加固、无强签名校验的自有及授权测试应用）。
- 两种模式尽可能共享同一套 Codebase 与同一 Native Core Library（`libdainsleif_core.so`）。
- 支持 Standalone 运行，不依赖外部电脑、Frida Server 或远程控制端。
- 支持持久化部署，在设备或应用重启后恢复相应功能（注：Non-Root 模式在应用被商店覆盖更新后需重新 Patch）。
- **不内置 MITM Proxy**，不承担网络流量代理、转发或解密职责。
- 面向自有及授权测试应用提供 TLS 信任策略测试能力，支持受控测试环境中的自定义信任配置。
- 针对不同网络后端提供专用 Adapter，而不是强行使用单一 Hook 引擎。
- 尽可能降低运行时体积、资源占用和维护成本。

---

## 3. 总体架构

采用 **Layer 0 Foundation + Dual Loader + Shared Core (`dainsleif_core`) + Multi-Engine + Native TLS Foundation + Backend Adapters** 架构：

```text
Root Environment                        Non-Root Environment
       |                                         |
 KernelSU / Magisk (`dainsleif`)           APK Packaging
  ├─ Layer 0: APEX System CA Mount          ├─ Layer 0: network_security_config
  └─ dainsleif-zygisk (+ Companion)         └─ dainsleif-embedded
       |                                         |
       +--------------------+--------------------+
                            |
                 dainsleif_core (Shared)
                  (Lifecycle / Policy / Config
                   Diagnostics / Fallback Guard)
                            |
       +--------------------+--------------------+
       |                                         |
 Native Engine                              ART Engine
 ShadowHook + ByteHook                      LSPlant (Safe Fallback)
       |                                         |
       v                                         |
 Native TLS Foundation (DainsleifTlsProvider)    |
  ├─ Official Built-in: OpenSSL / BoringSSL      |
  └─ Community Extensible: wolfSSL / LibreSSL    |
     / mbedTLS (compile-time Provider registry)  |
       |                                         |
       +--------------------+--------------------+
                            |
                     Backend Adapters
                            |
  +-------------------------+-------------------------+
  | Tier 1 (Full Support)   | Tier 2 (Best-Effort)    |
  | - Java HTTPS/Conscrypt  | - Flutter (libflutter)  |
  | - OkHttp / Retrofit     | - .NET MAUI (non-def)   |
  | - React Native (OkHttp) | - WebView (isolated)    |
  | - Official libcronet    |                         |
  | - OpenSSL / BoringSSL   |                         |
  +-------------------------+-------------------------+
```

### 核心设计原则

- **Deployment-independent Core**：按照权限等级区分部署方式，按照实际网络后端区分适配逻辑；Root 和 Non-Root 的差异限制在 Loader、配置投递与 Packaging 层。
- **Layer 0 First**：优先使用系统原生信任配置能力，非必要不 Hook。
- **Fail-Safe Isolation**：任何 Engine 或 Adapter 初始化失败必须静默安全降级，不得引起宿主应用崩溃。
- **Secure-by-Default Testing**：TLS 测试策略与网络后端适配逻辑解耦，保留默认安全校验行为，严禁在生产环境无条件信任任意服务器证书。

---

## 4. 技术选型（修订定版）

| 组件 | 定版选型 | 许可证 / 兼容性说明 |
| :--- | :--- | :--- |
| **总体项目许可证** | **原版未修改 GPLv3** | 独立非商业开源项目，另附独立非许可性质的 `SECURITY_AND_COMPLIANCE.md` |
| **Shared Core** | C++20（`libdainsleif_core.so`） | 跨 Root / Non-Root 共用核心 `.so` |
| **Native Hook Engine** | **`ShadowHook` (Inline) + `ByteHook` (PLT)** | MIT（兼容 GPLv3）；原生支持 Android 15/16 16 KB 页对齐与 `dlopen` 回调，替换原候选 Dobby |
| **ART Hook Engine** | **`LSPlant`** | LGPL-3.0（兼容 GPLv3）；需跟进 Android 15/16 ART 符号分支并内置失败降级 |
| **Java/Native Bridge** | JNI | — |
| **Root Loader** | `dainsleif-zygisk`（Zygisk API + Companion Unix Socket） | 解决 `untrusted_app` SELinux 策略下配置投递问题 |
| **KernelSU 兼容层** | ZygiskNext | 支持 KernelSU 与 Magisk 生态 |
| **Non-Root Loader** | `dainsleif-embedded`（Embedded Native Loader） | 配合 `network_security_config.xml` 注入 |
| **构建系统** | CMake + Android NDK（Native）+ Gradle（Android） | 开启 16 KB ELF 对齐编译选项 |
| **目标 ABI（MVP）** | `arm64-v8a` + `x86_64` | 覆盖现代真机与 CI AVD 模拟器，暂不投入 `armeabi-v7a` |
| **开发调试辅助** | Frida（仅限开发期对照调试，不作为运行时依赖） | — |

---

## 5. 网络框架覆盖矩阵（修订定版）

| 框架 / 后端 | 支持级别 | 实际传输后端与适配方向 | 备注 |
| :--- | :---: | :--- | :--- |
| **Layer 0 系统信任层** | **Tier 1** | Root APEX 系统 CA 挂载 / Non-Root `network_security_config` | 零 Hook 覆盖绝大多数无 Pinning 应用 |
| **OpenSSL / BoringSSL 底层设施** | **Tier 1 (Foundation)** | 基于 `ShadowHook` + `ByteHook` 挂接标准校验入口（`SSL_CTX_set_custom_verify` 等），按 ELF 模块独立隔离 | **核心底层设施**，直接供上层框架 Adapter 复用 |
| **Java HTTPS / Conscrypt** | **Tier 1** | ART / Java (`TrustManagerImpl` 等) | 与 Layer 0 联动 |
| **OkHttp / Retrofit** | **Tier 1** | ART / Java (`CertificatePinner` 等)，Retrofit 直接复用 | 主流 Android 应用核心后端 |
| **React Native** | **Tier 1** | 优先复用底层 OkHttp / Conscrypt Adapter | 不额外引入冗余 Hook 引擎 |
| **官方版 Android `libcronet`** | **Tier 1** | 优先复用 Java 桥接层（`org.chromium.net.X509Util` / Pinning）+ BoringSSL 底层设施 | 仅承诺官方 Play Services / Maven 发行版，不含私有魔改剥离符号版 |
| **`wolfSSL` / `LibreSSL` / `mbedTLS`** | **Community Extensible** | 通过 `dainsleif_core` 统一编译期 `DainsleifTlsProvider` SPI 约定接入 | 官方主线暂不内置，开放标准接口供社区扩展、Fork 或 PR 反哺 |
| **Flutter** | **Tier 2 (Best-Effort)** | `libflutter.so` BoringSSL 特征码定位（ARM64 优先），复用 BoringSSL 策略回调 | 版本升级可能漂移，需 PoC 与自动化测试矩阵，匹配失败安全跳过 |
| **`.NET MAUI`** | **Tier 2 (Best-Effort)** | 默认 `AndroidMessageHandler` 自动走 Tier 1；非默认 `SocketsHttpHandler` 视 PoC 推进 | 不承诺全面覆盖 Mono AOT 托管栈 |
| **WebView** | **Tier 2 (Best-Effort)** | Chromium / 系统 WebView | 需处理 `isolatedProcess` 权限隔离与配置传递 |
| **Xamarin** | **Non-Goal** | — | 已明确砍掉 |
| **无符号/私有魔改自研 Native TLS** | **Non-Goal** | — | 已明确砍掉 |

---

## 6. `dainsleif_core`（Shared Core）职责

`dainsleif_core` 不直接依赖 Root 权限，不绑定 Zygisk 或特定 APK 加载机制，负责：

- 生命周期管理与启动阶段调度；
- 配置与测试策略管理（由 Loader 通过统一接口注入，Root 侧来自 Companion Socket，Non-Root 侧来自包内受控配置）；
- 日志、诊断与能力自检（Capability Detection）；
- 运行时、延迟 `dlopen` 共享库与网络后端识别；
- Engine 抽象接口（Native / ART）、Per-Module 防重入与冲突规避；
- 编译期 `DainsleifTlsProvider` 注册表与 Adapter 按需激活管理；
- 错误隔离、安全降级、禁用与回滚机制。

---

## 7. 参考目录结构（规划）

```text
Dainsleif/
├── core/                # libdainsleif_core.so
│   ├── lifecycle/
│   ├── config/
│   ├── logging/
│   ├── diagnostics/
│   ├── policy/
│   └── adapter_manager/
├── engines/
│   ├── native/
│   │   └── shadowhook/  # ShadowHook + ByteHook + lazy dlopen hook
│   └── art/
│       └── lsplant/
├── tls_providers/       # 统一 Native TLS Provider SPI（编译期注册）
│   ├── provider_api/    # 稳定 DainsleifTlsProvider 接口与注册契约
│   ├── openssl/         # 官方内置 Tier 1 基础设施
│   ├── boringssl/       # 官方内置 Tier 1 基础设施（供 Cronet/Flutter 复用）
│   └── community_examples/ # wolfSSL / LibreSSL / mbedTLS 扩展接口示例与文档
├── adapters/
│   ├── conscrypt/
│   ├── okhttp/
│   ├── cronet_official/
│   ├── flutter/
│   ├── maui/
│   └── webview/
├── loaders/
│   ├── dainsleif-zygisk/    # 含 Root Companion Socket 服务端
│   └── dainsleif-embedded/
├── packaging/
│   ├── ksu_module/          # 模块 ID: dainsleif（含 Layer 0 APEX CA 挂载脚本）
│   ├── magisk_module/       # 模块 ID: dainsleif
│   └── apk_patcher/
├── tests/                   # AVD x86_64 自动化回归 Demo App 矩阵
├── docs/
│   └── architecture-plan.md
├── LICENSE                  # 原版未修改 GPLv3
├── SECURITY_AND_COMPLIANCE.md
├── README.md
└── CMakeLists.txt
```

---

## 8. 能力成熟度分级（启动 PoC 前核查基准）

- **已验证能力**：
  - Root 侧 Android 14–16 APEX 系统 CA 挂载；
  - Non-Root 标准 `network_security_config.xml` 注入；
  - `ShadowHook` / `ByteHook` 在 Android 15/16（含 16 KB 页）上的 Native Hook 与 `dlopen` 监听；
  - Java / Conscrypt / OkHttp / React Native 的 ART 层适配。
- **根据文档与源码推断可行（需 PoC 验证）**：
  - Root / Non-Root 共享同一 `libdainsleif_core.so` 与统一配置抽象；
  - Zygisk Companion 跨 SELinux 投递自定义 CA 与策略至目标应用及 WebView 进程；
  - 官方版 Android `libcronet`（`X509Util` + Pinning + BoringSSL）跨版本稳定性；
  - `LSPlant` 在 Android 16（API 36）社区适配分支的启动稳定性与失败降级；
  - Flutter 主流版本 ARM64 特征码匹配及 `.NET MAUI` `SocketsHttpHandler` 适配。
- **当前明确无法可靠实现（不作承诺）**：
  - Non-Root 重打包应对商业加固壳、强签名校验与 Play Integrity；
  - Non-Root 模式在应用商店自动更新后的持久化保留；
  - 剥离全部符号的私有魔改 Native TLS / 私有魔改 Cronet。

---

## 9. 分阶段路线（Post-1.0 启动后）

- **Phase 0（PoC 验证）**：
  - 在 Android 14 / 15 / 16（含 16 KB 页模拟器与 ARM64 真机）跑通：Layer 0 APEX CA 挂载 + Zygisk Companion Socket 分发 + `ShadowHook`/`ByteHook`（含延迟 `dlopen` 与 Per-Module 隔离）+ `LSPlant` 安全降级 + OpenSSL/BoringSSL 底层设施 + OkHttp/Conscrypt/官方 Cronet Demo App 验证。
- **Phase 1（MVP — Tier 1 全绿）**：
  - 完成 Dual Loader + `libdainsleif_core.so` + 全部 Tier 1 Adapter + 稳定编译期 `DainsleifTlsProvider` SPI + AVD `x86_64` CI 自动化回归矩阵 + Magisk/KernelSU 模块打包与基础 Non-Root Patcher。
- **Phase 2（Tier 2 扩展）**：
  - 补齐 Flutter（ARM64 优先特征码库与版本矩阵）、WebView `isolatedProcess` 适配与 `.NET MAUI` 进阶验证。
