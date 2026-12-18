// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 .NET MAUI Adapter implementation

#include "adapters/maui/maui_adapter.hpp"

#include "core/logging/logger.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

bool MauiAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled() &&
           ctx.target_policy.enable_tier2_adapters;
}

Status MauiAdapter::Activate(const AdapterContext& ctx) {
    auto* native_engine = static_cast<NativeEngine*>(ctx.native_engine);
    auto* tls_registry = static_cast<TlsProviderRegistry*>(ctx.tls_registry);

    bool has_dotnet_runtime = false;
    bool has_crypto_native = false;
    LoadedModuleInfo crypto_native_mod{};

    if (native_engine != nullptr && native_engine->IsInitialized()) {
        for (const auto& mod : native_engine->KnownModules()) {
            if (mod.soname == "libmonosgen-2.0.so" || mod.soname == "libcoreclr.so") {
                has_dotnet_runtime = true;
            }
            if (mod.soname == "libSystem.Security.Cryptography.Native.Android.so" ||
                mod.soname == "libSystem.Security.Cryptography.Native.OpenSsl.so") {
                has_crypto_native = true;
                crypto_native_mod = mod;
            }
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (!has_dotnet_runtime && !has_crypto_native) {
        detected_ = MauiHttpBackendDetected::NotDetected;
        return Status::Error(ErrorCode::SymbolNotFound,
                             ".NET MAUI runtime not present in process");
    }

    // Default .NET MAUI AndroidMessageHandler delegates directly to Android Conscrypt (Tier 1).
    if (!has_crypto_native) {
        detected_ = MauiHttpBackendDetected::DefaultAndroidMessageHandler;
        Logger::Instance().Info(
            "adapter.maui",
            ".NET MAUI detected using default AndroidMessageHandler -> covered by Tier 1 Conscrypt/Layer 0");
        return Status::Ok();
    }

    // Non-default SocketsHttpHandler detected: attempt TLS provider delegation if OpenSSL/BoringSSL
    // symbols are present, otherwise safely degrade with explicit boundary notice.
    detected_ = MauiHttpBackendDetected::ManagedSocketsHttpHandler;
    if (tls_registry != nullptr && native_engine != nullptr) {
        TlsProviderContext tctx{ctx.package_name, ctx.policy_engine, native_engine, ctx.diagnostics};
        Status st = tls_registry->ProbeAndAttachModule(crypto_native_mod, tctx);
        if (st.ok()) {
            Logger::Instance().Info(
                "adapter.maui",
                "attached .NET MAUI SocketsHttpHandler native crypto bridge via TLS provider");
            return Status::Ok();
        }
    }

    Logger::Instance().Warn(
        "adapter.maui",
        ".NET MAUI non-default SocketsHttpHandler uses managed/AndroidCrypto shim; "
        "preserving Tier 1 AndroidMessageHandler + Layer 0 (safe degradation)");
    return Status::Error(ErrorCode::NotSupported,
                         "MAUI non-default SocketsHttpHandler safely degraded");
}

Status MauiAdapter::Deactivate() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    detected_ = MauiHttpBackendDetected::NotDetected;
    return Status::Ok();
}

MauiHttpBackendDetected MauiAdapter::DetectedBackend() const {
    std::lock_guard<std::mutex> lock(mu_);
    return detected_;
}

}  // namespace dainsleif
