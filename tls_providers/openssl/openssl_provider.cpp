// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Official Built-in Tier 1 OpenSSL TLS Provider implementation

#include "tls_providers/openssl/openssl_provider.hpp"

#include <atomic>

#include "core/logging/logger.hpp"
#include "tls_providers/boringssl/boringssl_provider.hpp"

namespace dainsleif {

namespace {

std::atomic<OpenSslProvider*> g_active_openssl_provider{nullptr};

}  // namespace

TlsModuleProbeResult OpenSslProvider::ProbeModule(const LoadedModuleInfo& module,
                                                  NativeEngine& native_engine) const {
    TlsModuleProbeResult res;
    res.stack_kind = TlsStackKind::OpenSSL;

    // If BoringSSL-specific custom verify API is present, defer to BoringSslProvider.
    if (native_engine.ResolveSymbol(module, "SSL_CTX_set_custom_verify") != nullptr ||
        native_engine.ResolveSymbol(module, "SSL_set_custom_verify") != nullptr) {
        res.matched = false;
        res.detail = "BoringSSL detected; deferring to boringssl provider";
        return res;
    }

    // LibreSSL marker exclusion (LibreSSL libtls exports tls_config_verify).
    if (native_engine.ResolveSymbol(module, "tls_config_verify") != nullptr) {
        res.matched = false;
        res.detail = "LibreSSL detected; deferring to community libressl provider";
        return res;
    }

    void* fn_x509 = native_engine.ResolveSymbol(module, "X509_verify_cert");
    void* fn_ctx_verify = native_engine.ResolveSymbol(module, "SSL_CTX_set_verify");
    void* fn_ssl_verify = native_engine.ResolveSymbol(module, "SSL_set_verify");
    void* fn_cert_cb = native_engine.ResolveSymbol(module, "SSL_CTX_set_cert_verify_callback");

    if (fn_x509 == nullptr && fn_cert_cb == nullptr) {
        res.matched = false;
        res.detail = "OpenSSL verification entrypoints absent";
        return res;
    }

    res.matched = true;
    res.detail = "matched OpenSSL X509/SSL verification surface";
    if (fn_x509) res.resolved_symbols["X509_verify_cert"] = fn_x509;
    if (fn_ctx_verify) res.resolved_symbols["SSL_CTX_set_verify"] = fn_ctx_verify;
    if (fn_ssl_verify) res.resolved_symbols["SSL_set_verify"] = fn_ssl_verify;
    if (fn_cert_cb) res.resolved_symbols["SSL_CTX_set_cert_verify_callback"] = fn_cert_cb;

    for (const char* helper : {"X509_STORE_CTX_get0_cert", "X509_STORE_CTX_get0_chain",
                               "i2d_X509", "OpenSSL_version_num"}) {
        if (void* ptr = native_engine.ResolveSymbol(module, helper)) {
            res.resolved_symbols[helper] = ptr;
        }
    }
    return res;
}

Status OpenSslProvider::AttachModule(const LoadedModuleInfo& module,
                                     const TlsModuleProbeResult& probe,
                                     const TlsProviderContext& ctx) {
    if (ctx.native_engine == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "native_engine is null");
    }

    const std::string key = module.InstanceKey();
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (attached_modules_.find(key) != attached_modules_.end()) {
            return Status::Ok();
        }
        ctx_ = ctx;
    }
    g_active_openssl_provider.store(this, std::memory_order_release);

    OpenSslModuleState state;
    state.module = module;

    auto find_sym = [&](const char* name) -> void* {
        auto it = probe.resolved_symbols.find(name);
        return (it != probe.resolved_symbols.end()) ? it->second : nullptr;
    };

    state.fn_x509_verify_cert = find_sym("X509_verify_cert");
    state.fn_ssl_ctx_set_verify = find_sym("SSL_CTX_set_verify");
    state.fn_ssl_set_verify = find_sym("SSL_set_verify");
    state.fn_ssl_ctx_set_cert_verify_callback = find_sym("SSL_CTX_set_cert_verify_callback");
    state.fn_x509_store_ctx_get0_cert = find_sym("X509_STORE_CTX_get0_cert");
    state.fn_i2d_x509 = find_sym("i2d_X509");

    const auto caps = ctx.native_engine->Capabilities();
    const HookKind preferred_kind = caps.inline_supported ? HookKind::Inline : HookKind::Plt;

    if (state.fn_x509_verify_cert == nullptr) {
        return Status::Error(ErrorCode::SymbolNotFound, "X509_verify_cert not found in OpenSSL module");
    }

    HookRequest req;
    req.kind = preferred_kind;
    req.module_key = key;
    if (preferred_kind == HookKind::Plt) {
        req.caller_module = !module.full_path.empty() ? module.full_path : module.soname;
    }
    req.symbol_name = "X509_verify_cert";
    req.target_address = state.fn_x509_verify_cert;
    req.replacement = reinterpret_cast<void*>(&OpenSslProvider::HookX509VerifyCert);

    InstalledHook installed;
    Status st = ctx.native_engine->InstallHook(req, &installed);
    if (!st.ok()) {
        return st;
    }

    state.hook_ids.push_back(installed.id);
    state.orig_x509_verify_cert = installed.original_func;

    {
        std::lock_guard<std::mutex> lock(mu_);
        attached_modules_.emplace(key, std::move(state));
    }

    Logger::Instance().Info("tls.openssl", "attached isolated OpenSSL hooks to " + key);
    return Status::Ok();
}

void OpenSslProvider::DetachModule(std::string_view module_key,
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
    }
    for (uint64_t id : ids) {
        (void)native_engine.RemoveHook(id);
    }
}

void OpenSslProvider::DetachAll(NativeEngine& native_engine) noexcept {
    std::vector<uint64_t> ids;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& [_, state] : attached_modules_) {
            ids.insert(ids.end(), state.hook_ids.begin(), state.hook_ids.end());
        }
        attached_modules_.clear();
    }
    for (uint64_t id : ids) {
        (void)native_engine.RemoveHook(id);
    }
    OpenSslProvider* expected = this;
    g_active_openssl_provider.compare_exchange_strong(expected, nullptr,
                                                      std::memory_order_acq_rel);
}

size_t OpenSslProvider::AttachedModuleCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_modules_.size();
}

bool OpenSslProvider::HasAttachedModule(std::string_view module_key) const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_modules_.find(std::string(module_key)) != attached_modules_.end();
}

int OpenSslProvider::EvaluateX509VerifyResult(std::string_view module_key,
                                              std::string_view hostname,
                                              const CertificateChainView& chain,
                                              int original_rc) const {
    if (original_rc == 1) {
        return 1;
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
    evt.original_error_code = original_rc;
    evt.chain = chain;

    const TlsVerifyOutcome outcome = TlsVerifyBridge::Evaluate(policy, evt);
    return outcome.allow_connection ? 1 : original_rc;
}

int OpenSslProvider::HookX509VerifyCert(void* store_ctx) {
    auto* self = g_active_openssl_provider.load(std::memory_order_acquire);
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

    const uint64_t guard_key = MakeReentrancyKey(mod_key, "openssl_X509_verify_cert");
    ScopedReentrancyGuard guard(guard_key);
    const int orig_rc = orig(store_ctx);
    if (!guard.Entered() || orig_rc == 1) {
        return orig_rc;
    }
    return orig_rc;
}

void RegisterBuiltInTlsProviders(TlsProviderRegistry& registry) {
    (void)registry.RegisterProvider(std::make_unique<BoringSslProvider>());
    (void)registry.RegisterProvider(std::make_unique<OpenSslProvider>());
}

DAINSLEIF_REGISTER_TLS_PROVIDER(BoringSslProvider, "boringssl")
DAINSLEIF_REGISTER_TLS_PROVIDER(OpenSslProvider, "openssl")

}  // namespace dainsleif
