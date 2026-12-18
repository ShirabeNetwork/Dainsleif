// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 WebView & isolatedProcess Boundary Adapter implementation

#include "adapters/webview/webview_adapter.hpp"

#include "core/logging/logger.hpp"

namespace dainsleif {

JavaMethodSpec WebViewAdapter::WebViewClientOnReceivedSslErrorSpec() {
    return JavaMethodSpec{
        "android/webkit/WebViewClient",
        "onReceivedSslError",
        "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;Landroid/net/http/SslError;)V",
        false,
    };
}

JavaMethodSpec WebViewAdapter::AwContentsClientBridgeAllowCertErrorSpec() {
    return JavaMethodSpec{
        "org/chromium/android_webview/AwContentsClientBridge",
        "allowCertificateError",
        "(I[BLjava/lang/String;I)Z",
        false,
    };
}

bool WebViewAdapter::IsIsolatedProcessUid(uint32_t uid) noexcept {
    const uint32_t app_id = uid % 100000U;
    return app_id >= 90000U && app_id <= 99999U;
}

bool WebViewAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled() &&
           ctx.target_policy.enable_tier2_adapters;
}

Status WebViewAdapter::Activate(const AdapterContext& ctx) {
    std::lock_guard<std::mutex> lock(mu_);

    // Enforce isolatedProcess boundary: in WebView renderer/network isolated processes,
    // filesystem access to /data/adb is blocked by SELinux; policy MUST already have been
    // delivered pre-sandbox via Zygisk Companion Socket (or embedded asset).
    if (ctx.diagnostics != nullptr && ctx.diagnostics->Capabilities().isolated_process) {
        if (!ctx.policy_engine->IsEnabled()) {
            Logger::Instance().Warn(
                "adapter.webview",
                "running in WebView isolatedProcess without pre-delivered policy; degrading safely");
            return Status::Error(ErrorCode::NotSupported,
                                 "isolatedProcess lacks pre-delivered Companion policy");
        }
        Logger::Instance().Info(
            "adapter.webview",
            "WebView isolatedProcess detected with pre-delivered Companion policy; "
            "relying on BoringSSL native provider & Chromium bridge");
        return Status::Ok();
    }

    auto* art = static_cast<ArtEngine*>(ctx.art_engine);
    if (!ctx.target_policy.enable_art_hooks || art == nullptr || !art->IsActive()) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "WebView Java bridge requires active ART engine (Layer 0 preserved)");
    }

    art_engine_ = art;
    jni_env_ = ctx.jni_env;

    const PolicyEngine* policy = ctx.policy_engine;
    const std::string pkg = ctx.package_name;

    auto ssl_error_interceptor = [policy, pkg](const JavaMethodInvocation& inv) -> JavaHookDecision {
        CertificateChainView chain;
        chain.cert_sha256_hex = inv.cert_sha256_hex;
        chain.spki_sha256_hex = inv.spki_sha256_hex;

        // Strictly policy-gated: NEVER blindly call handler.proceed() for untrusted certs!
        const PolicyDecision dec = policy->EvaluateTlsTrust(pkg, inv.hostname, chain);
        if (dec.ShouldOverrideTrustFailure()) {
            return JavaHookDecision{true, true, dec.reason};
        }
        return JavaHookDecision{false, false, dec.reason};
    };

    ArtHookHandle h1{};
    if (art->HookJavaMethod(ctx.jni_env, WebViewClientOnReceivedSslErrorSpec(),
                            ssl_error_interceptor, &h1)
            .ok()) {
        hook_ids_.push_back(h1.id);
    }

    ArtHookHandle h2{};
    if (art->HookJavaMethod(ctx.jni_env, AwContentsClientBridgeAllowCertErrorSpec(),
                            ssl_error_interceptor, &h2)
            .ok()) {
        hook_ids_.push_back(h2.id);
    }

    if (hook_ids_.empty()) {
        return Status::Error(ErrorCode::SymbolNotFound,
                             "WebView classes not loaded in current process");
    }

    Logger::Instance().Info("adapter.webview",
                            "activated WebView SSL error bridge (" +
                                std::to_string(hook_ids_.size()) + " hooks)");
    return Status::Ok();
}

Status WebViewAdapter::Deactivate() noexcept {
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
