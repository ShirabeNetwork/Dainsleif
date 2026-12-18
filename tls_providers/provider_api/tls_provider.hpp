// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Stable Compile-Time Native TLS Provider SPI
//
// SECURITY INVARIANT: Providers MUST be registered at compile time (via static
// factory registration or PR/fork compilation). Runtime dynamic loading of
// external third-party `.so` plugins is strictly prohibited.

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/policy/policy_engine.hpp"
#include "engines/native/native_engine.hpp"

namespace dainsleif {

inline constexpr uint32_t kTlsProviderApiVersion = 1;

enum class TlsStackKind : uint8_t {
    OpenSSL = 1,
    BoringSSL = 2,
    WolfSSL = 3,
    LibreSSL = 4,
    MbedTLS = 5,
    CustomCommunity = 99,
};

DAINSLEIF_API const char* TlsStackKindToString(TlsStackKind kind) noexcept;

struct DAINSLEIF_API TlsModuleProbeResult {
    bool matched = false;
    TlsStackKind stack_kind = TlsStackKind::CustomCommunity;
    std::string detail;
    // Resolved per-module function pointers keyed by symbol name.
    std::map<std::string, void*> resolved_symbols;
};

struct DAINSLEIF_API TlsVerifyEvent {
    std::string module_key;
    std::string package_name;
    std::string hostname;
    bool original_verify_ok = false;
    int original_error_code = 0;
    CertificateChainView chain;
};

struct DAINSLEIF_API TlsVerifyOutcome {
    bool allow_connection = false;
    bool overridden_by_policy = false;
    PolicyDecision policy_decision;
};

struct DAINSLEIF_API TlsProviderContext {
    std::string package_name;
    const PolicyEngine* policy_engine = nullptr;
    NativeEngine* native_engine = nullptr;
    Diagnostics* diagnostics = nullptr;
};

// Shared policy evaluation bridge invoked by all TLS Providers and upper-layer adapters.
// Enforces secure-by-default semantics and thread-local re-entrancy protection.
class DAINSLEIF_API TlsVerifyBridge {
public:
    static TlsVerifyOutcome Evaluate(const PolicyEngine* policy, const TlsVerifyEvent& event);
};

// Stable compile-time SPI contract for Native TLS stacks.
class DAINSLEIF_API DainsleifTlsProvider {
public:
    virtual ~DainsleifTlsProvider() = default;

    [[nodiscard]] virtual uint32_t ApiVersion() const noexcept { return kTlsProviderApiVersion; }
    [[nodiscard]] virtual std::string_view Name() const noexcept = 0;
    [[nodiscard]] virtual TlsStackKind StackKind() const noexcept = 0;
    [[nodiscard]] virtual bool IsOfficialBuiltIn() const noexcept = 0;

    // Higher priority providers probe earlier when a module could satisfy multiple heuristics
    // (e.g., BoringSSL probes before OpenSSL because BoringSSL exports a subset of OpenSSL names).
    [[nodiscard]] virtual int ProbePriority() const noexcept { return 100; }

    // Inspects a single loaded ELF module instance without installing hooks.
    [[nodiscard]] virtual TlsModuleProbeResult ProbeModule(
        const LoadedModuleInfo& module,
        NativeEngine& native_engine) const = 0;

    // Installs isolated hooks for this specific ELF module instance.
    virtual Status AttachModule(const LoadedModuleInfo& module,
                                const TlsModuleProbeResult& probe,
                                const TlsProviderContext& ctx) = 0;

    // Cleanly removes all hooks attached to `module_key` (e.g., on dlclose).
    virtual void DetachModule(std::string_view module_key,
                              NativeEngine& native_engine) noexcept = 0;

    // Tears down all hooks owned by this provider across all modules (rollback).
    virtual void DetachAll(NativeEngine& native_engine) noexcept = 0;

    [[nodiscard]] virtual size_t AttachedModuleCount() const = 0;
};

using TlsProviderFactory = std::function<std::unique_ptr<DainsleifTlsProvider>()>;

// Compile-time Provider Registry (NO runtime external `.so` plugin loading).
class DAINSLEIF_API TlsProviderRegistry {
public:
    TlsProviderRegistry() = default;
    ~TlsProviderRegistry();

    TlsProviderRegistry(const TlsProviderRegistry&) = delete;
    TlsProviderRegistry& operator=(const TlsProviderRegistry&) = delete;

    // Registers a compile-time provider factory into the global static registry.
    static void RegisterStaticFactory(std::string name, TlsProviderFactory factory);

    // Instantiates all compile-time registered providers into this registry instance.
    void LoadCompileTimeProviders();

    // Directly registers a provider instance (used in unit tests or explicit bootstrap).
    Status RegisterProvider(std::unique_ptr<DainsleifTlsProvider> provider);

    // Finds a registered provider by name (e.g. "boringssl", "openssl") for upper-layer reuse.
    [[nodiscard]] DainsleifTlsProvider* FindProvider(std::string_view name) const;

    // Subscribes to NativeEngine's lazy dlopen/dlclose listener so both existing and
    // dynamically loaded ELF modules are probed and attached automatically.
    Status AttachToNativeEngine(const TlsProviderContext& ctx);

    // Detaches all providers from all modules and unregisters the lazy dlopen listener.
    void DetachAll() noexcept;

    // Manually triggers probe & attach on a single module (useful for direct adapter reuse).
    Status ProbeAndAttachModule(const LoadedModuleInfo& module, const TlsProviderContext& ctx);

    [[nodiscard]] size_t ProviderCount() const;
    [[nodiscard]] size_t AttachedModuleCount() const;
    [[nodiscard]] std::vector<std::string> RegisteredProviderNames() const;
    [[nodiscard]] std::string ProviderForModule(std::string_view module_key) const;

private:
    void OnModuleLoaded(const LoadedModuleInfo& module);
    void OnModuleUnloaded(const LoadedModuleInfo& module);

    mutable std::mutex mu_;
    std::vector<std::unique_ptr<DainsleifTlsProvider>> providers_;
    std::map<std::string, DainsleifTlsProvider*> module_to_provider_;
    TlsProviderContext bound_ctx_{};
    NativeEngine::ListenerId listener_id_ = 0;
    bool attached_to_engine_ = false;
};

// Compile-time registration macro for built-in and community TLS providers.
#define DAINSLEIF_REGISTER_TLS_PROVIDER(ProviderClass, ProviderNameStr)                      \
    namespace {                                                                              \
    struct DainsleifProviderStaticReg_##ProviderClass {                                      \
        DainsleifProviderStaticReg_##ProviderClass() {                                       \
            ::dainsleif::TlsProviderRegistry::RegisterStaticFactory(                         \
                ProviderNameStr,                                                             \
                []() -> std::unique_ptr<::dainsleif::DainsleifTlsProvider> {                 \
                    return std::make_unique<ProviderClass>();                                \
                });                                                                          \
        }                                                                                    \
    };                                                                                       \
    static DainsleifProviderStaticReg_##ProviderClass                                        \
        g_dainsleif_provider_reg_##ProviderClass;                                            \
    }

}  // namespace dainsleif
