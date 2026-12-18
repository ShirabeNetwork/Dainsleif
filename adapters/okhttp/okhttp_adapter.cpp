// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 OkHttp / Retrofit / React Native Adapter implementation

#include "adapters/okhttp/okhttp_adapter.hpp"

#include "core/logging/logger.hpp"

namespace dainsleif {

JavaMethodSpec OkHttpAdapter::CheckListSpec() {
    return JavaMethodSpec{
        "okhttp3/CertificatePinner",
        "check",
        "(Ljava/lang/String;Ljava/util/List;)V",
        false,
    };
}

JavaMethodSpec OkHttpAdapter::CheckArraySpec() {
    return JavaMethodSpec{
        "okhttp3/CertificatePinner",
        "check",
        "(Ljava/lang/String;[Ljava/security/cert/Certificate;)V",
        false,
    };
}

JavaMethodSpec OkHttpAdapter::CheckKotlinSpec() {
    return JavaMethodSpec{
        "okhttp3/CertificatePinner",
        "check$okhttp",
        "(Ljava/lang/String;Lkotlin/jvm/functions/Function0;)V",
        false,
    };
}

bool OkHttpAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled() &&
           ctx.target_policy.allow_pin_relaxation && ctx.target_policy.enable_art_hooks;
}

Status OkHttpAdapter::Activate(const AdapterContext& ctx) {
    std::lock_guard<std::mutex> lock(mu_);
    auto* art = static_cast<ArtEngine*>(ctx.art_engine);
    if (art == nullptr || !art->IsActive()) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "OkHttp CertificatePinner adapter requires active ART engine");
    }

    art_engine_ = art;
    jni_env_ = ctx.jni_env;

    const PolicyEngine* policy = ctx.policy_engine;
    const std::string pkg = ctx.package_name;

    // Strictly policy-gated: only relaxes pinning on explicitly authorized domains
    // (and verified test CA/SPKI when chain fingerprints are provided).
    auto interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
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

    ArtHookHandle h1{};
    Status st1 = art->HookJavaMethod(ctx.jni_env, CheckListSpec(), interceptor, &h1);
    if (st1.ok()) {
        hook_ids_.push_back(h1.id);
    }

    ArtHookHandle h2{};
    Status st2 = art->HookJavaMethod(ctx.jni_env, CheckKotlinSpec(), interceptor, &h2);
    if (st2.ok()) {
        hook_ids_.push_back(h2.id);
    }

    ArtHookHandle h3{};
    Status st3 = art->HookJavaMethod(ctx.jni_env, CheckArraySpec(), interceptor, &h3);
    if (st3.ok()) {
        hook_ids_.push_back(h3.id);
    }

    if (hook_ids_.empty()) {
        return st1.ok() ? (st2.ok() ? st3 : st2) : st1;
    }

    Logger::Instance().Info("adapter.okhttp",
                            "activated OkHttp/Retrofit/ReactNative CertificatePinner hooks (" +
                                std::to_string(hook_ids_.size()) + " overloads)");
    return Status::Ok();
}

Status OkHttpAdapter::Deactivate() noexcept {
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
