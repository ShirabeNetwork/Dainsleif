// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Official Built-in Tier 1 BoringSSL TLS Provider implementation

#include "tls_providers/boringssl/boringssl_provider.hpp"

#include <atomic>

#include "core/logging/logger.hpp"

namespace dainsleif {

namespace {

// Active process-wide BoringSslProvider pointer for C trampolines (cleared on DetachAll).
std::atomic<BoringSslProvider*> g_active_boringssl_provider{nullptr};

}  // namespace

TlsModuleProbeResult BoringSslProvider::ProbeModule(const LoadedModuleInfo& module,
                                                    NativeEngine& native_engine) const {
    TlsModuleProbeResult res;
    res.stack_kind = TlsStackKind::BoringSSL;

    // BoringSSL signature symbols (SSL_CTX_set_custom_verify & SSL_set_custom_verify are
    // BoringSSL-specific and absent in stock OpenSSL).
    void* fn_ctx_cv = native_engine.ResolveSymbol(module, "SSL_CTX_set_custom_verify");
    void* fn_ssl_cv = native_engine.ResolveSymbol(module, "SSL_set_custom_verify");
    void* fn_x509 = native_engine.ResolveSymbol(module, "X509_verify_cert");

    if (fn_ctx_cv == nullptr && fn_ssl_cv == nullptr) {
        res.matched = false;
        res.detail = "BoringSSL custom_verify symbols absent";
        return res;
    }

    res.matched = true;
    res.detail = "matched BoringSSL custom_verify surface";
    if (fn_ctx_cv) res.resolved_symbols["SSL_CTX_set_custom_verify"] = fn_ctx_cv;
    if (fn_ssl_cv) res.resolved_symbols["SSL_set_custom_verify"] = fn_ssl_cv;
    if (fn_x509) res.resolved_symbols["X509_verify_cert"] = fn_x509;

    // Optional inspection helpers resolved strictly within this same ELF module instance.
    for (const char* helper : {"SSL_get_servername",
                               "SSL_get0_peer_certificates",
                               "CRYPTO_BUFFER_data",
                               "CRYPTO_BUFFER_len",
                               "OPENSSL_sk_num",
                               "OPENSSL_sk_value",
                               "sk_num",
                               "sk_value"}) {
        if (void* ptr = native_engine.ResolveSymbol(module, helper)) {
            res.resolved_symbols[helper] = ptr;
        }
    }
    return res;
}

Status BoringSslProvider::AttachModule(const LoadedModuleInfo& module,
                                       const TlsModuleProbeResult& probe,
                                       const TlsProviderContext& ctx) {
    if (ctx.native_engine == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "native_engine is null");
    }

    const std::string key = module.InstanceKey();
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (attached_modules_.find(key) != attached_modules_.end()) {
            return Status::Ok();  // Per-module isolation: never double-hook.
        }
        ctx_ = ctx;
    }
    g_active_boringssl_provider.store(this, std::memory_order_release);

    BoringSslModuleState state;
    state.module = module;

    auto find_sym = [&](const char* name) -> void* {
        auto it = probe.resolved_symbols.find(name);
        return (it != probe.resolved_symbols.end()) ? it->second : nullptr;
    };

    state.fn_ssl_ctx_set_custom_verify = find_sym("SSL_CTX_set_custom_verify");
    state.fn_ssl_set_custom_verify = find_sym("SSL_set_custom_verify");
    state.fn_x509_verify_cert = find_sym("X509_verify_cert");
    state.fn_ssl_get_servername = find_sym("SSL_get_servername");
    state.fn_ssl_get0_peer_certificates = find_sym("SSL_get0_peer_certificates");
    state.fn_crypto_buffer_data = find_sym("CRYPTO_BUFFER_data");
    state.fn_crypto_buffer_len = find_sym("CRYPTO_BUFFER_len");
    state.fn_sk_num = find_sym("OPENSSL_sk_num") ? find_sym("OPENSSL_sk_num") : find_sym("sk_num");
    state.fn_sk_value =
        find_sym("OPENSSL_sk_value") ? find_sym("OPENSSL_sk_value") : find_sym("sk_value");

    const auto caps = ctx.native_engine->Capabilities();
    const HookKind preferred_kind = caps.inline_supported ? HookKind::Inline : HookKind::Plt;

    auto try_hook = [&](const char* sym, void* target_addr, void* replacement,
                        void*& orig_out) -> bool {
        if (target_addr == nullptr && preferred_kind == HookKind::Inline) {
            return false;
        }
        HookRequest req;
        req.kind = preferred_kind;
        req.module_key = key;
        if (preferred_kind == HookKind::Plt) {
            req.caller_module = !module.full_path.empty() ? module.full_path : module.soname;
        }
        req.symbol_name = sym;
        req.target_address = target_addr;
        req.replacement = replacement;

        InstalledHook installed;
        Status st = ctx.native_engine->InstallHook(req, &installed);
        if (st.ok()) {
            state.hook_ids.push_back(installed.id);
            orig_out = installed.original_func;
            return true;
        }
        return false;
    };

    bool any_hooked = false;
    if (state.fn_ssl_ctx_set_custom_verify) {
        any_hooked |= try_hook("SSL_CTX_set_custom_verify",
                               state.fn_ssl_ctx_set_custom_verify,
                               reinterpret_cast<void*>(&BoringSslProvider::HookSslCtxSetCustomVerify),
                               state.orig_ssl_ctx_set_custom_verify);
    }
    if (state.fn_ssl_set_custom_verify) {
        any_hooked |= try_hook("SSL_set_custom_verify",
                               state.fn_ssl_set_custom_verify,
                               reinterpret_cast<void*>(&BoringSslProvider::HookSslSetCustomVerify),
                               state.orig_ssl_set_custom_verify);
    }
    if (state.fn_x509_verify_cert) {
        any_hooked |= try_hook("X509_verify_cert",
                               state.fn_x509_verify_cert,
                               reinterpret_cast<void*>(&BoringSslProvider::HookX509VerifyCert),
                               state.orig_x509_verify_cert);
    }

    if (!any_hooked) {
        return Status::Error(ErrorCode::HookFailed,
                             "failed to install any BoringSSL hooks for module");
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        attached_modules_.emplace(key, std::move(state));
    }

    Logger::Instance().Info("tls.boringssl", "attached isolated BoringSSL hooks to " + key);
    return Status::Ok();
}

void BoringSslProvider::DetachModule(std::string_view module_key,
                                     NativeEngine& native_engine) noexcept {
    std::vector<uint64_t> ids;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = attached_modules_.find(std::string(module_key));
        if (it == attached_modules_.end()) {
            return;
        }
        ids = std::move(it->second.hook_ids);
        attached_modules_.erase(it);

        for (auto wit = wrapped_callbacks_.begin(); wit != wrapped_callbacks_.end();) {
            if (wit->second.module_key == module_key) {
                wit = wrapped_callbacks_.erase(wit);
            } else {
                ++wit;
            }
        }
    }
    for (uint64_t id : ids) {
        (void)native_engine.RemoveHook(id);
    }
}

void BoringSslProvider::DetachAll(NativeEngine& native_engine) noexcept {
    std::vector<uint64_t> ids;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& [_, state] : attached_modules_) {
            ids.insert(ids.end(), state.hook_ids.begin(), state.hook_ids.end());
        }
        attached_modules_.clear();
        wrapped_callbacks_.clear();
    }
    for (uint64_t id : ids) {
        (void)native_engine.RemoveHook(id);
    }
    BoringSslProvider* expected = this;
    g_active_boringssl_provider.compare_exchange_strong(expected, nullptr,
                                                        std::memory_order_acq_rel);
}

size_t BoringSslProvider::AttachedModuleCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_modules_.size();
}

bool BoringSslProvider::HasAttachedModule(std::string_view module_key) const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_modules_.find(std::string(module_key)) != attached_modules_.end();
}

BoringSslVerifyResult BoringSslProvider::EvaluateCustomVerify(
    std::string_view module_key,
    std::string_view hostname,
    const CertificateChainView& chain,
    BoringSslVerifyResult original_result) const {
    if (original_result == BoringSslVerifyResult::Ok ||
        original_result == BoringSslVerifyResult::Retry) {
        return original_result;
    }

    const PolicyEngine* policy = nullptr;
    std::string pkg;
    {
        std::lock_guard<std::mutex> lock(mu_);
        policy = ctx_.policy_engine;
        pkg = ctx_.package_name;
    }

    TlsVerifyEvent evt;
    evt.module_key = std::string(module_key);
    evt.package_name = std::move(pkg);
    evt.hostname = std::string(hostname);
    evt.original_verify_ok = false;
    evt.original_error_code = static_cast<int>(original_result);
    evt.chain = chain;

    const TlsVerifyOutcome outcome = TlsVerifyBridge::Evaluate(policy, evt);
    return outcome.allow_connection ? BoringSslVerifyResult::Ok : BoringSslVerifyResult::Invalid;
}

Status BoringSslProvider::AttachVerifyEntrypointByAddress(const LoadedModuleInfo& module,
                                                          std::string_view symbol_label,
                                                          void* target_address,
                                                          void* replacement_fn,
                                                          const TlsProviderContext& ctx,
                                                          InstalledHook* out_hook) {
    if (ctx.native_engine == nullptr || target_address == nullptr || replacement_fn == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument,
                             "invalid arguments for AttachVerifyEntrypointByAddress");
    }

    const std::string key = module.InstanceKey();
    HookRequest req;
    req.kind = HookKind::Inline;
    req.module_key = key;
    req.symbol_name = std::string(symbol_label);
    req.target_address = target_address;
    req.replacement = replacement_fn;

    InstalledHook installed;
    Status st = ctx.native_engine->InstallHook(req, &installed);
    if (!st.ok()) {
        return st;
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        ctx_ = ctx;
        auto& state = attached_modules_[key];
        state.module = module;
        state.hook_ids.push_back(installed.id);
    }
    g_active_boringssl_provider.store(this, std::memory_order_release);

    if (out_hook) {
        *out_hook = installed;
    }
    return Status::Ok();
}

void BoringSslProvider::RecordOriginalCustomVerify(void* ssl_or_ctx,
                                                   std::string_view module_key,
                                                   BoringSslCustomVerifyFn original_cb) {
    if (ssl_or_ctx == nullptr) return;
    std::lock_guard<std::mutex> lock(mu_);
    wrapped_callbacks_[ssl_or_ctx] = WrappedCallbackEntry{std::string(module_key), original_cb};
}

BoringSslCustomVerifyFn BoringSslProvider::LookupOriginalCustomVerify(void* ssl_or_ctx) const {
    if (ssl_or_ctx == nullptr) return nullptr;
    std::lock_guard<std::mutex> lock(mu_);
    auto it = wrapped_callbacks_.find(ssl_or_ctx);
    return (it != wrapped_callbacks_.end()) ? it->second.original_cb : nullptr;
}

void BoringSslProvider::ForgetCustomVerify(void* ssl_or_ctx) {
    if (ssl_or_ctx == nullptr) return;
    std::lock_guard<std::mutex> lock(mu_);
    wrapped_callbacks_.erase(ssl_or_ctx);
}

void BoringSslProvider::HookSslCtxSetCustomVerify(void* ctx,
                                                  int mode,
                                                  BoringSslCustomVerifyFn callback) {
    auto* self = g_active_boringssl_provider.load(std::memory_order_acquire);
    if (!self) return;

    using Fn = void (*)(void*, int, BoringSslCustomVerifyFn);
    Fn orig = nullptr;
    std::string mod_key;
    {
        std::lock_guard<std::mutex> lock(self->mu_);
        for (const auto& [key, state] : self->attached_modules_) {
            if (state.orig_ssl_ctx_set_custom_verify != nullptr) {
                orig = reinterpret_cast<Fn>(state.orig_ssl_ctx_set_custom_verify);
                mod_key = key;
                break;
            }
        }
    }
    if (callback != nullptr && ctx != nullptr) {
        self->RecordOriginalCustomVerify(ctx, mod_key, callback);
    }
    if (orig != nullptr) {
        orig(ctx, mode, callback);
    }
}

void BoringSslProvider::HookSslSetCustomVerify(void* ssl,
                                               int mode,
                                               BoringSslCustomVerifyFn callback) {
    auto* self = g_active_boringssl_provider.load(std::memory_order_acquire);
    if (!self) return;

    using Fn = void (*)(void*, int, BoringSslCustomVerifyFn);
    Fn orig = nullptr;
    std::string mod_key;
    {
        std::lock_guard<std::mutex> lock(self->mu_);
        for (const auto& [key, state] : self->attached_modules_) {
            if (state.orig_ssl_set_custom_verify != nullptr) {
                orig = reinterpret_cast<Fn>(state.orig_ssl_set_custom_verify);
                mod_key = key;
                break;
            }
        }
    }
    if (callback != nullptr && ssl != nullptr) {
        self->RecordOriginalCustomVerify(ssl, mod_key, callback);
    }
    if (orig != nullptr) {
        orig(ssl, mode, callback);
    }
}

int BoringSslProvider::HookX509VerifyCert(void* store_ctx) {
    auto* self = g_active_boringssl_provider.load(std::memory_order_acquire);
    if (!self) return 0;

    using Fn = int (*)(void*);
    Fn orig = nullptr;
    std::string mod_key;
    {
        std::lock_guard<std::mutex> lock(self->mu_);
        for (const auto& [key, state] : self->attached_modules_) {
            if (state.orig_x509_verify_cert != nullptr) {
                orig = reinterpret_cast<Fn>(state.orig_x509_verify_cert);
                mod_key = key;
                break;
            }
        }
    }
    if (orig == nullptr) {
        return 0;
    }

    const uint64_t guard_key = MakeReentrancyKey(mod_key, "X509_verify_cert");
    ScopedReentrancyGuard guard(guard_key);
    const int orig_rc = orig(store_ctx);
    if (!guard.Entered() || orig_rc == 1) {
        return orig_rc;
    }

    // Without verified DER chain + hostname matching explicit policy, preserve original failure.
    return orig_rc;
}

}  // namespace dainsleif
