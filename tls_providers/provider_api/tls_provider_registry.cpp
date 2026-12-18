// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Compile-time TLS Provider Registry & Policy Bridge implementation

#include "tls_providers/provider_api/tls_provider.hpp"

#include <algorithm>
#include <exception>

#include "core/logging/logger.hpp"

namespace dainsleif {

namespace {

struct StaticFactoryTable {
    std::mutex mu;
    std::map<std::string, TlsProviderFactory> factories;
};

StaticFactoryTable& GlobalFactoryTable() {
    static StaticFactoryTable table;
    return table;
}

}  // namespace

const char* TlsStackKindToString(TlsStackKind kind) noexcept {
    switch (kind) {
        case TlsStackKind::OpenSSL: return "OpenSSL";
        case TlsStackKind::BoringSSL: return "BoringSSL";
        case TlsStackKind::WolfSSL: return "wolfSSL";
        case TlsStackKind::LibreSSL: return "LibreSSL";
        case TlsStackKind::MbedTLS: return "mbedTLS";
        case TlsStackKind::CustomCommunity: return "Community";
    }
    return "Unknown";
}

TlsVerifyOutcome TlsVerifyBridge::Evaluate(const PolicyEngine* policy,
                                           const TlsVerifyEvent& event) {
    TlsVerifyOutcome out;

    // Preserve default valid TLS handshakes without intervention.
    if (event.original_verify_ok) {
        out.allow_connection = true;
        out.overridden_by_policy = false;
        out.policy_decision.action = PolicyAction::PassThroughDefault;
        out.policy_decision.reason = "native stack already validated peer certificate";
        return out;
    }

    if (policy == nullptr || !policy->IsEnabled()) {
        out.allow_connection = false;
        out.overridden_by_policy = false;
        out.policy_decision.action = PolicyAction::PassThroughDefault;
        out.policy_decision.reason = "policy engine inactive; preserving native verification error";
        return out;
    }

    const uint64_t guard_key = MakeReentrancyKey(event.module_key, "tls_verify_bridge");
    ScopedReentrancyGuard guard(guard_key);
    if (!guard.Entered()) {
        out.allow_connection = false;
        out.overridden_by_policy = false;
        out.policy_decision.action = PolicyAction::PassThroughDefault;
        out.policy_decision.reason = "re-entrant verification detected; passing through safely";
        return out;
    }

    out.policy_decision =
        policy->EvaluateTlsTrust(event.package_name, event.hostname, event.chain);

    if (out.policy_decision.ShouldOverrideTrustFailure()) {
        out.allow_connection = true;
        out.overridden_by_policy = true;
    } else {
        // Explicit DenyUntrusted or PassThroughDefault -> NEVER blindly accept failed cert!
        out.allow_connection = false;
        out.overridden_by_policy = false;
    }
    return out;
}

TlsProviderRegistry::~TlsProviderRegistry() {
    DetachAll();
}

void TlsProviderRegistry::RegisterStaticFactory(std::string name, TlsProviderFactory factory) {
    if (name.empty() || !factory) {
        return;
    }
    auto& table = GlobalFactoryTable();
    std::lock_guard<std::mutex> lock(table.mu);
    table.factories.insert_or_assign(std::move(name), std::move(factory));
}

void TlsProviderRegistry::LoadCompileTimeProviders() {
    std::vector<TlsProviderFactory> factories_copy;
    {
        auto& table = GlobalFactoryTable();
        std::lock_guard<std::mutex> lock(table.mu);
        factories_copy.reserve(table.factories.size());
        for (const auto& [_, fn] : table.factories) {
            factories_copy.push_back(fn);
        }
    }
    for (const auto& fn : factories_copy) {
        if (!fn) continue;
        auto provider = fn();
        if (provider) {
            (void)RegisterProvider(std::move(provider));
        }
    }
}

Status TlsProviderRegistry::RegisterProvider(std::unique_ptr<DainsleifTlsProvider> provider) {
    if (!provider || provider->Name().empty()) {
        return Status::Error(ErrorCode::InvalidArgument, "provider and name must be non-empty");
    }
    if (provider->ApiVersion() != kTlsProviderApiVersion) {
        return Status::Error(ErrorCode::NotSupported, "incompatible DainsleifTlsProvider API version");
    }
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& existing : providers_) {
        if (existing->Name() == provider->Name()) {
            return Status::Error(ErrorCode::AlreadyInitialized, "duplicate TLS provider name");
        }
    }
    providers_.push_back(std::move(provider));
    std::stable_sort(providers_.begin(), providers_.end(),
                     [](const std::unique_ptr<DainsleifTlsProvider>& a,
                        const std::unique_ptr<DainsleifTlsProvider>& b) {
                         return a->ProbePriority() < b->ProbePriority();
                     });
    return Status::Ok();
}

DainsleifTlsProvider* TlsProviderRegistry::FindProvider(std::string_view name) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& p : providers_) {
        if (p->Name() == name) {
            return p.get();
        }
    }
    return nullptr;
}

Status TlsProviderRegistry::AttachToNativeEngine(const TlsProviderContext& ctx) {
    if (ctx.native_engine == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "native_engine must not be null");
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (attached_to_engine_) {
            return Status::Ok();
        }
        bound_ctx_ = ctx;
        attached_to_engine_ = true;
    }

    // RegisterModuleListener replays already-loaded modules outside the NativeEngine lock
    // and subscribes for all future lazy dlopen/dlclose events.
    listener_id_ = ctx.native_engine->RegisterModuleListener(
        [this](const LoadedModuleInfo& mod) { OnModuleLoaded(mod); },
        [this](const LoadedModuleInfo& mod) { OnModuleUnloaded(mod); },
        /*replay_existing=*/true);

    return Status::Ok();
}

void TlsProviderRegistry::DetachAll() noexcept {
    NativeEngine* engine = nullptr;
    NativeEngine::ListenerId lid = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        engine = bound_ctx_.native_engine;
        lid = listener_id_;
        listener_id_ = 0;
        attached_to_engine_ = false;
    }

    if (engine != nullptr && lid != 0) {
        engine->UnregisterModuleListener(lid);
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (engine != nullptr) {
        for (auto& p : providers_) {
            try {
                p->DetachAll(*engine);
            } catch (...) {
            }
        }
    }
    module_to_provider_.clear();
}

Status TlsProviderRegistry::ProbeAndAttachModule(const LoadedModuleInfo& module,
                                                 const TlsProviderContext& ctx) {
    if (ctx.native_engine == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "native_engine is null");
    }

    const std::string key = module.InstanceKey();
    std::vector<DainsleifTlsProvider*> candidates;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (module_to_provider_.find(key) != module_to_provider_.end()) {
            return Status::Ok();  // Already attached to a provider; enforce per-module isolation.
        }
        candidates.reserve(providers_.size());
        for (const auto& p : providers_) {
            candidates.push_back(p.get());
        }
    }

    for (DainsleifTlsProvider* provider : candidates) {
        TlsModuleProbeResult probe;
        try {
            probe = provider->ProbeModule(module, *ctx.native_engine);
        } catch (const std::exception& ex) {
            Logger::Instance().Warn(
                "tls.registry",
                std::string("provider ") + std::string(provider->Name()) +
                    " ProbeModule threw: " + ex.what());
            continue;
        } catch (...) {
            continue;
        }

        if (!probe.matched) {
            continue;
        }

        Status st = Status::Ok();
        try {
            st = provider->AttachModule(module, probe, ctx);
        } catch (const std::exception& ex) {
            st = Status::Error(ErrorCode::InternalError, "provider AttachModule exception");
            Logger::Instance().Warn(
                "tls.registry",
                std::string("provider ") + std::string(provider->Name()) +
                    " AttachModule threw: " + ex.what());
        } catch (...) {
            st = Status::Error(ErrorCode::InternalError, "provider AttachModule unknown exception");
        }

        if (st.ok()) {
            std::lock_guard<std::mutex> lock(mu_);
            module_to_provider_.emplace(key, provider);
            if (ctx.diagnostics) {
                ctx.diagnostics->UpdateComponentHealth(
                    std::string("tls.") + std::string(provider->Name()),
                    ComponentHealth::Active,
                    "attached to " + module.soname);
            }
            Logger::Instance().Info(
                "tls.registry",
                "attached provider '" + std::string(provider->Name()) + "' to module " + key);
            return Status::Ok();
        }

        if (ctx.diagnostics) {
            ctx.diagnostics->RecordEvent(
                std::string("tls.") + std::string(provider->Name()),
                st.code,
                "failed attaching to " + key + ": " + st.detail);
        }
        // Fail-safe: do NOT fall through to attach a second conflicting provider if the
        // matched stack failed due to engine unavailability; log and degrade cleanly.
        return st;
    }

    return Status::Error(ErrorCode::SymbolNotFound, "no TLS provider matched ELF module");
}

void TlsProviderRegistry::OnModuleLoaded(const LoadedModuleInfo& module) {
    TlsProviderContext ctx_copy;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!attached_to_engine_) return;
        ctx_copy = bound_ctx_;
    }
    (void)ProbeAndAttachModule(module, ctx_copy);
}

void TlsProviderRegistry::OnModuleUnloaded(const LoadedModuleInfo& module) {
    const std::string key = module.InstanceKey();
    DainsleifTlsProvider* owner = nullptr;
    NativeEngine* engine = nullptr;
    {
        std::lock_guard<std::mutex> lock(mu_);
        engine = bound_ctx_.native_engine;
        auto it = module_to_provider_.find(key);
        if (it != module_to_provider_.end()) {
            owner = it->second;
            module_to_provider_.erase(it);
        }
    }
    if (owner && engine) {
        owner->DetachModule(key, *engine);
    }
}

size_t TlsProviderRegistry::ProviderCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return providers_.size();
}

size_t TlsProviderRegistry::AttachedModuleCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return module_to_provider_.size();
}

std::vector<std::string> TlsProviderRegistry::RegisteredProviderNames() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    out.reserve(providers_.size());
    for (const auto& p : providers_) {
        out.emplace_back(p->Name());
    }
    return out;
}

std::string TlsProviderRegistry::ProviderForModule(std::string_view module_key) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = module_to_provider_.find(std::string(module_key));
    if (it == module_to_provider_.end() || !it->second) {
        return {};
    }
    return std::string(it->second->Name());
}

}  // namespace dainsleif
