// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — ART Engine coordinator with Android 15/16 symbol probing & fail-safe degradation

#include "engines/art/lsplant/art_engine.hpp"

#include <exception>

#include "core/logging/logger.hpp"

namespace dainsleif {

std::vector<std::string> RequiredArtSymbolsForApiLevel(int32_t android_api_level) {
    // Core ART internal symbols needed by LSPlant across Android 11–16 (API 30–36).
    std::vector<std::string> symbols = {
        "_ZN3art9ArtMethod12PrettyMethodEb",
        "_ZN3art6Thread14CurrentFromGdbEv",
        "_ZN3art11ClassLinker37MakeInitializedClassesVisiblyInitializedEPNS_6ThreadEb",
    };

    if (android_api_level >= 35) {
        // Android 15 (API 35) & Android 16 (API 36) JIT / deoptimization entrypoints
        // tracked by LSPlant's API 35/36 adaptation branch.
        symbols.push_back("_ZN3art3jit12JitCodeCache18MoveObsoleteMethodEPNS_9ArtMethodES3_");
        symbols.push_back("_ZN3art15Instrumentation26UpdateMethodsCodeForJavaDebuggableEPNS_9ArtMethodEPKv");
    }
    if (android_api_level >= 36) {
        // Android 16 (API 36) additional ArtMethod / Runtime verification probe.
        symbols.push_back("_ZN3art7Runtime9instance_E");
    }
    return symbols;
}

ArtEngine::ArtEngine(std::unique_ptr<IArtHookBackend> backend)
    : backend_(std::move(backend)) {}

ArtEngine::~ArtEngine() {
    Shutdown(nullptr);
}

Status ArtEngine::Initialize(void* jni_env,
                             int32_t android_api_level,
                             Diagnostics* diagnostics) {
    std::lock_guard<std::mutex> lock(mu_);
    diagnostics_ = diagnostics;

    if (active_) {
        return Status::Ok();
    }

    auto mark_degraded = [&](ErrorCode code, const char* short_msg, const std::string& detail) {
        active_ = false;
        degraded_ = true;
        if (diagnostics_) {
            auto cap = diagnostics_->Capabilities();
            cap.art_engine_available = false;
            diagnostics_->SetCapabilities(cap);
            diagnostics_->UpdateComponentHealth("engine.art", ComponentHealth::Degraded, detail);
            diagnostics_->RecordEvent("engine.art", code, detail);
        }
        Logger::Instance().Warn(
            "engine.art",
            "ART engine safely degraded (Layer 0 + Native hooks preserved): " + detail);
        return Status::Error(code, short_msg);
    };

    if (!backend_) {
        return mark_degraded(ErrorCode::EngineUnavailable,
                             "no ART backend configured",
                             "no ART hook backend attached");
    }

    try {
        last_probe_ = backend_->ProbeArtSymbols(android_api_level);
    } catch (const std::exception& ex) {
        return mark_degraded(ErrorCode::InternalError,
                             "ART symbol probe exception",
                             std::string("ProbeArtSymbols threw: ") + ex.what());
    } catch (...) {
        return mark_degraded(ErrorCode::InternalError,
                             "ART symbol probe unknown exception",
                             "ProbeArtSymbols threw unknown exception");
    }

    if (!last_probe_.all_required_present) {
        std::string missing = "missing ART symbols for API " + std::to_string(android_api_level) + ": ";
        for (size_t i = 0; i < last_probe_.missing_symbols.size(); ++i) {
            if (i > 0) missing += ", ";
            missing += last_probe_.missing_symbols[i];
        }
        return mark_degraded(ErrorCode::SymbolNotFound,
                             "required ART symbols missing; degrading safely",
                             missing);
    }

    Status init_st = Status::Ok();
    try {
        init_st = backend_->Initialize(jni_env, android_api_level);
    } catch (const std::exception& ex) {
        return mark_degraded(ErrorCode::InternalError,
                             "ART init exception",
                             std::string("backend Init threw: ") + ex.what());
    } catch (...) {
        return mark_degraded(ErrorCode::InternalError,
                             "ART init unknown exception",
                             "backend Init threw unknown exception");
    }

    if (!init_st.ok()) {
        return mark_degraded(init_st.code,
                             init_st.detail,
                             std::string(backend_->BackendName()) + " init failed: " + init_st.detail);
    }

    active_ = true;
    degraded_ = false;
    if (diagnostics_) {
        auto cap = diagnostics_->Capabilities();
        cap.art_engine_available = true;
        diagnostics_->SetCapabilities(cap);
        diagnostics_->UpdateComponentHealth(
            "engine.art", ComponentHealth::Active,
            std::string(backend_->BackendName()) + " active (API " +
                std::to_string(android_api_level) + ")");
    }
    Logger::Instance().Info("engine.art",
                            std::string("ART engine active: ") +
                                std::string(backend_->BackendName()));
    return Status::Ok();
}

void ArtEngine::Shutdown(void* jni_env) noexcept {
    UnhookAll(jni_env);
    std::lock_guard<std::mutex> lock(mu_);
    if (backend_ && active_) {
        backend_->Shutdown(jni_env);
    }
    active_ = false;
    if (diagnostics_) {
        diagnostics_->UpdateComponentHealth(
            "engine.art", ComponentHealth::RolledBack, "ART engine shut down");
    }
}

bool ArtEngine::IsActive() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return active_;
}

bool ArtEngine::IsDegraded() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return degraded_;
}

ArtSymbolProbeReport ArtEngine::LastProbeReport() const {
    std::lock_guard<std::mutex> lock(mu_);
    return last_probe_;
}

Status ArtEngine::HookJavaMethod(void* jni_env,
                                 const JavaMethodSpec& spec,
                                 JavaMethodInterceptor interceptor,
                                 ArtHookHandle* out) {
    if (spec.class_name.empty() || spec.method_name.empty() || !interceptor) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid JavaMethodSpec or interceptor");
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (!active_ || !backend_) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "ART engine unavailable or degraded");
    }

    const std::string key = spec.CanonicalKey();
    if (key_to_id_.find(key) != key_to_id_.end()) {
        return Status::Error(ErrorCode::AlreadyInitialized, "Java method already hooked");
    }

    void* cookie = nullptr;
    Status st = backend_->HookMethod(jni_env, spec, std::move(interceptor), &cookie);
    if (!st.ok()) {
        if (diagnostics_) {
            diagnostics_->RecordEvent("engine.art", st.code,
                                      "HookMethod failed for " + key + ": " + st.detail);
        }
        return st;
    }

    ArtHookHandle handle{next_id_++, spec, cookie};
    key_to_id_.emplace(key, handle.id);
    hooks_by_id_.emplace(handle.id, handle);
    if (out) {
        *out = handle;
    }
    return Status::Ok();
}

Status ArtEngine::UnhookJavaMethod(void* jni_env, uint64_t hook_id) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = hooks_by_id_.find(hook_id);
    if (it == hooks_by_id_.end()) {
        return Status::Error(ErrorCode::InvalidArgument, "unknown ART hook id");
    }
    const ArtHookHandle handle = it->second;
    Status st = backend_ ? backend_->UnhookMethod(jni_env, handle.backend_cookie) : Status::Ok();
    key_to_id_.erase(handle.spec.CanonicalKey());
    hooks_by_id_.erase(it);
    return st;
}

void ArtEngine::UnhookAll(void* jni_env) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = hooks_by_id_.rbegin(); it != hooks_by_id_.rend(); ++it) {
        if (backend_) {
            (void)backend_->UnhookMethod(jni_env, it->second.backend_cookie);
        }
    }
    hooks_by_id_.clear();
    key_to_id_.clear();
}

size_t ArtEngine::ActiveHookCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return hooks_by_id_.size();
}

bool ArtEngine::IsMethodHooked(const JavaMethodSpec& spec) const {
    std::lock_guard<std::mutex> lock(mu_);
    return key_to_id_.find(spec.CanonicalKey()) != key_to_id_.end();
}

}  // namespace dainsleif
