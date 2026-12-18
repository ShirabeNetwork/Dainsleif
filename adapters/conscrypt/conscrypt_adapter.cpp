// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 Conscrypt Adapter implementation

#include "adapters/conscrypt/conscrypt_adapter.hpp"

#include "core/logging/logger.hpp"

namespace dainsleif {

JavaMethodSpec ConscryptAdapter::VerifyChainSpec() {
    return JavaMethodSpec{
        "com/android/org/conscrypt/TrustManagerImpl",
        "verifyChain",
        "(Ljava/util/List;Ljava/util/List;Ljava/lang/String;Z[B[B)Ljava/util/List;",
        false,
    };
}

JavaMethodSpec ConscryptAdapter::CheckTrustedRecursiveSpec() {
    return JavaMethodSpec{
        "com/android/org/conscrypt/TrustManagerImpl",
        "checkTrustedRecursive",
        "([Ljava/security/cert/X509Certificate;[B[BLjava/lang/String;ZLjava/util/ArrayList;"
        "Ljava/util/ArrayList;Ljava/util/Set;)Ljava/util/List;",
        false,
    };
}

JavaMethodSpec ConscryptAdapter::NetworkSecurityCheckPinsSpec() {
    return JavaMethodSpec{
        "android/security/net/config/NetworkSecurityTrustManager",
        "checkPins",
        "(Ljava/util/List;)V",
        false,
    };
}

JavaMethodSpec ConscryptAdapter::AppmattusVerifyCtSpec() {
    return JavaMethodSpec{
        "com/appmattus/certificatetransparency/internal/verifier/CertificateTransparencyBase",
        "verifyCertificateTransparency",
        "(Ljava/lang/String;Ljava/util/List;)Lcom/appmattus/certificatetransparency/VerificationResult;",
        false,
    };
}

bool ConscryptAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled();
}

Status ConscryptAdapter::Activate(const AdapterContext& ctx) {
    std::lock_guard<std::mutex> lock(mu_);

    // Layer 0 coordination: log when system CA / network_security_config is already present.
    const bool layer0_ready =
        ctx.diagnostics != nullptr &&
        (ctx.diagnostics->Capabilities().layer0_state == Layer0State::ApexSystemCaMounted ||
         ctx.diagnostics->Capabilities().layer0_state == Layer0State::LegacySystemCaMounted ||
         ctx.diagnostics->Capabilities().layer0_state == Layer0State::NetworkSecurityConfigInjected);

    if (!ctx.target_policy.enable_art_hooks) {
        Logger::Instance().Info(
            "adapter.conscrypt",
            layer0_ready ? "ART hooks disabled by target policy; relying on Layer 0 CA trust"
                         : "ART hooks disabled by target policy");
        return Status::Ok();
    }

    auto* art = static_cast<ArtEngine*>(ctx.art_engine);
    if (art == nullptr || !art->IsActive()) {
        // Fail-safe degradation: preserve Layer 0 and Native BoringSSL coverage without failing.
        Logger::Instance().Warn(
            "adapter.conscrypt",
            "ART engine unavailable/degraded; Conscrypt falling back to Layer 0 + BoringSSL");
        return Status::Error(ErrorCode::EngineUnavailable,
                             "ART engine unavailable; Layer 0 + BoringSSL fallback active");
    }

    art_engine_ = art;
    jni_env_ = ctx.jni_env;

    const PolicyEngine* policy = ctx.policy_engine;
    const std::string pkg = ctx.package_name;

    auto interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
        CertificateChainView chain;
        chain.cert_sha256_hex = inv.cert_sha256_hex;
        chain.spki_sha256_hex = inv.spki_sha256_hex;

        const PolicyDecision dec = policy->EvaluateTlsTrust(pkg, inv.hostname, chain);
        if (dec.ShouldOverrideTrustFailure()) {
            return JavaHookDecision{true, true, dec.reason};
        }
        return JavaHookDecision{false, false, dec.reason};
    };

    ArtHookHandle h1{};
    Status st1 = art->HookJavaMethod(ctx.jni_env, VerifyChainSpec(), interceptor, &h1);
    if (st1.ok()) {
        hook_ids_.push_back(h1.id);
    }

    ArtHookHandle h2{};
    Status st2 = art->HookJavaMethod(ctx.jni_env, CheckTrustedRecursiveSpec(), interceptor, &h2);
    if (st2.ok()) {
        hook_ids_.push_back(h2.id);
    }

    if (ctx.target_policy.allow_pin_relaxation) {
        auto pin_interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
            CertificateChainView chain;
            chain.cert_sha256_hex = inv.cert_sha256_hex;
            chain.spki_sha256_hex = inv.spki_sha256_hex;
            const bool has_chain = !chain.cert_sha256_hex.empty() || !chain.spki_sha256_hex.empty();
            const PolicyDecision dec =
                policy->EvaluatePinRelaxation(pkg, inv.hostname, has_chain ? &chain : nullptr);
            if (dec.ShouldRelaxPinning()) {
                return JavaHookDecision{true, true, dec.reason};
            }
            return JavaHookDecision{false, false, dec.reason};
        };
        ArtHookHandle h3{};
        if (art->HookJavaMethod(ctx.jni_env, NetworkSecurityCheckPinsSpec(), pin_interceptor, &h3)
                .ok()) {
            hook_ids_.push_back(h3.id);
        }
        ArtHookHandle h4{};
        if (art->HookJavaMethod(ctx.jni_env, AppmattusVerifyCtSpec(), pin_interceptor, &h4).ok()) {
            hook_ids_.push_back(h4.id);
        }
    }

    if (hook_ids_.empty()) {
        return st1.ok() ? st2 : st1;
    }

    Logger::Instance().Info("adapter.conscrypt",
                            "activated " + std::to_string(hook_ids_.size()) +
                                " Conscrypt ART hooks (layer0=" +
                                (layer0_ready ? "ready" : "none") + ")");
    return Status::Ok();
}

Status ConscryptAdapter::Deactivate() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (art_engine_ != nullptr) {
        for (uint64_t id : hook_ids_) {
            (void)art_engine_->UnhookJavaMethod(jni_env_, id);
        }
    }
    hook_ids_.clear();
    art_engine_ = nullptr;
    jni_env_ = nullptr;
    return Status::Ok();
}

}  // namespace dainsleif
