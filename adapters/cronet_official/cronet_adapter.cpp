// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 Official Android Cronet Adapter implementation

#include "adapters/cronet_official/cronet_adapter.hpp"

#include <algorithm>
#include <cctype>

#include "core/logging/logger.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

JavaMethodSpec CronetOfficialAdapter::X509UtilVerifySpec() {
    return JavaMethodSpec{
        "org/chromium/net/X509Util",
        "verifyServerCertificates",
        "([[BLjava/lang/String;Ljava/lang/String;)Lorg/chromium/net/AndroidCertVerifyResult;",
        true,
    };
}

JavaMethodSpec CronetOfficialAdapter::BuilderAddPublicKeyPinsSpec() {
    return JavaMethodSpec{
        "org/chromium/net/CronetEngine$Builder",
        "addPublicKeyPins",
        "(Ljava/lang/String;Ljava/util/Set;ZLjava/util/Date;)Lorg/chromium/net/CronetEngine$Builder;",
        false,
    };
}

bool CronetOfficialAdapter::IsOfficialCronetSoname(std::string_view soname) noexcept {
    std::string lower;
    lower.reserve(soname.size());
    for (char c : soname) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return (lower == "libcronet.so" || lower.starts_with("libcronet.") ||
            lower.starts_with("libgms_cronet"));
}

bool CronetOfficialAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled();
}

Status CronetOfficialAdapter::Activate(const AdapterContext& ctx) {
    std::lock_guard<std::mutex> lock(mu_);

    bool any_layer_active = false;
    const PolicyEngine* policy = ctx.policy_engine;
    const std::string pkg = ctx.package_name;

    // Layer A: Java bridge (org.chromium.net.X509Util + CronetEngine.Builder pins)
    auto* art = static_cast<ArtEngine*>(ctx.art_engine);
    if (ctx.target_policy.enable_art_hooks && art != nullptr && art->IsActive()) {
        art_engine_ = art;
        jni_env_ = ctx.jni_env;

        auto x509_interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
            CertificateChainView chain;
            chain.cert_sha256_hex = inv.cert_sha256_hex;
            chain.spki_sha256_hex = inv.spki_sha256_hex;
            const PolicyDecision dec = policy->EvaluateTlsTrust(pkg, inv.hostname, chain);
            return dec.ShouldOverrideTrustFailure()
                       ? JavaHookDecision{true, true, dec.reason}
                       : JavaHookDecision{false, false, dec.reason};
        };

        ArtHookHandle h1{};
        if (art->HookJavaMethod(ctx.jni_env, X509UtilVerifySpec(), x509_interceptor, &h1).ok()) {
            art_hook_ids_.push_back(h1.id);
            any_layer_active = true;
        }

        if (ctx.target_policy.allow_pin_relaxation) {
            auto pin_interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
                const PolicyDecision dec = policy->EvaluatePinRelaxation(pkg, inv.hostname, nullptr);
                return dec.ShouldRelaxPinning()
                           ? JavaHookDecision{true, true, dec.reason}
                           : JavaHookDecision{false, false, dec.reason};
            };
            ArtHookHandle h2{};
            if (art->HookJavaMethod(ctx.jni_env, BuilderAddPublicKeyPinsSpec(), pin_interceptor, &h2)
                    .ok()) {
                art_hook_ids_.push_back(h2.id);
                any_layer_active = true;
            }
        }
    }

    // Layer B: Reuse BoringSSL TLS Provider foundation for lazily loaded official libcronet*.so
    auto* native_engine = static_cast<NativeEngine*>(ctx.native_engine);
    auto* tls_registry = static_cast<TlsProviderRegistry*>(ctx.tls_registry);
    if (ctx.target_policy.enable_native_tls_hooks && native_engine != nullptr &&
        native_engine->IsInitialized() && tls_registry != nullptr) {
        native_engine_ = native_engine;
        TlsProviderContext tctx{ctx.package_name, ctx.policy_engine, native_engine, ctx.diagnostics};

        // Release lock before RegisterModuleListener since replay invokes callback immediately.
        mu_.unlock();
        const auto lid = native_engine->RegisterModuleListener(
            [this, tls_registry, tctx](const LoadedModuleInfo& mod) {
                if (!IsOfficialCronetSoname(mod.soname)) {
                    return;
                }
                // Delegate to BoringSSL foundation; stripped private forks lacking symbols
                // return SymbolNotFound and are skipped cleanly (explicit Non-Goal).
                Status st = tls_registry->ProbeAndAttachModule(mod, tctx);
                if (st.ok()) {
                    std::lock_guard<std::mutex> inner_lock(mu_);
                    ++attached_cronet_modules_;
                    Logger::Instance().Info(
                        "adapter.cronet_official",
                        "attached official libcronet via BoringSSL foundation: " + mod.InstanceKey());
                } else if (tctx.diagnostics) {
                    tctx.diagnostics->RecordEvent(
                        "adapter.cronet_official", st.code,
                        "skipping non-official or stripped libcronet (" + mod.soname + "): " +
                            st.detail);
                }
            },
            nullptr,
            /*replay_existing=*/true);
        mu_.lock();
        native_listener_id_ = lid;
        any_layer_active = true;
    }

    if (!any_layer_active) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "neither ART nor Native BoringSSL engine available for Cronet");
    }
    return Status::Ok();
}

Status CronetOfficialAdapter::Deactivate() noexcept {
    ArtEngine* art = nullptr;
    NativeEngine* native = nullptr;
    void* jni = nullptr;
    std::vector<uint64_t> art_ids;
    NativeEngine::ListenerId lid = 0;

    {
        std::lock_guard<std::mutex> lock(mu_);
        art = art_engine_;
        native = native_engine_;
        jni = jni_env_;
        art_ids = std::move(art_hook_ids_);
        lid = native_listener_id_;
        art_engine_ = nullptr;
        native_engine_ = nullptr;
        jni_env_ = nullptr;
        native_listener_id_ = 0;
        attached_cronet_modules_ = 0;
    }

    if (native != nullptr && lid != 0) {
        native->UnregisterModuleListener(lid);
    }
    if (art != nullptr) {
        for (uint64_t id : art_ids) {
            (void)art->UnhookJavaMethod(jni, id);
        }
    }
    return Status::Ok();
}

size_t CronetOfficialAdapter::AttachedCronetModules() const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_cronet_modules_;
}

}  // namespace dainsleif
