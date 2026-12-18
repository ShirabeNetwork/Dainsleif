// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Shared Core Runtime Lifecycle implementation

#include "core/lifecycle/runtime.hpp"

#include <exception>

#include "core/logging/logger.hpp"

namespace dainsleif {

const char* LifecycleStateToString(LifecycleState state) noexcept {
    switch (state) {
        case LifecycleState::Uninitialized: return "Uninitialized";
        case LifecycleState::Configured: return "Configured";
        case LifecycleState::Active: return "Active";
        case LifecycleState::Degraded: return "Degraded";
        case LifecycleState::Disabled: return "Disabled";
        case LifecycleState::RolledBack: return "RolledBack";
    }
    return "Unknown";
}

DainsleifRuntime::~DainsleifRuntime() {
    Rollback();
}

DainsleifRuntime& DainsleifRuntime::Global() {
    static DainsleifRuntime instance;
    return instance;
}

Status DainsleifRuntime::Configure(DainsleifConfig config, std::string* error_out) {
    std::lock_guard<std::mutex> lock(mu_);
    Logger::Instance().SetMinLevel(config.log_level);

    Status st = policy_.LoadConfig(std::move(config), error_out);
    if (!st.ok()) {
        diagnostics_.RecordEvent("core.config", st.code,
                                 error_out ? *error_out : std::string(st.detail));
        return st;
    }

    state_ = policy_.IsEnabled() ? LifecycleState::Configured : LifecycleState::Disabled;
    diagnostics_.UpdateComponentHealth("core.policy", ComponentHealth::Active, "policy loaded");
    Logger::Instance().Info("core.lifecycle", "configuration loaded successfully");
    return Status::Ok();
}

Status DainsleifRuntime::ConfigureFromJson(std::string_view json_text, std::string* error_out) {
    auto parsed = ParseConfigJson(json_text);
    if (!parsed.status.ok()) {
        if (error_out) {
            *error_out = parsed.error_message;
        }
        diagnostics_.RecordEvent("core.config", parsed.status.code, parsed.error_message);
        return parsed.status;
    }
    return Configure(std::move(parsed.config), error_out);
}

Status DainsleifRuntime::Start(const BootstrapOptions& options) {
    std::lock_guard<std::mutex> lock(mu_);

    if (state_ == LifecycleState::Uninitialized) {
        return Status::Error(ErrorCode::NotInitialized, "runtime must be configured before Start");
    }
    if (state_ == LifecycleState::Disabled || !policy_.IsEnabled()) {
        diagnostics_.UpdateComponentHealth(
            "core.lifecycle", ComponentHealth::Skipped, "runtime disabled by config");
        return Status::Ok();
    }
    if (state_ == LifecycleState::Active || state_ == LifecycleState::Degraded) {
        return Status::Error(ErrorCode::AlreadyInitialized, "runtime already started");
    }

    current_package_ = options.package_name;
    diagnostics_.DetectRuntimeCapabilities(options.deployment_mode);
    engine_teardown_hook_ = options.engine_teardown_hook;

    // Secure-by-default: do NOT initialize hook engines or adapters for untargeted packages.
    TargetPolicy target_policy;
    if (!policy_.GetTargetPolicy(options.package_name, target_policy)) {
        state_ = LifecycleState::Disabled;
        diagnostics_.UpdateComponentHealth(
            "core.lifecycle", ComponentHealth::Skipped,
            "package not in explicit target scope; zero hooks installed");
        Logger::Instance().Info(
            "core.lifecycle",
            "package '" + options.package_name + "' not targeted; leaving process untouched");
        return Status::Ok();
    }

    bool degraded = false;
    if (options.engine_init_hook) {
        try {
            Status est = options.engine_init_hook(diagnostics_);
            if (!est.ok()) {
                degraded = true;
                diagnostics_.RecordEvent("core.engines", est.code, est.detail);
                Logger::Instance().Warn(
                    "core.lifecycle",
                    std::string("engine initialization partially degraded: ") + est.detail);
            }
        } catch (const std::exception& ex) {
            degraded = true;
            diagnostics_.RecordEvent("core.engines", ErrorCode::InternalError, ex.what());
            Logger::Instance().Error(
                "core.lifecycle",
                std::string("engine init exception isolated (degrading): ") + ex.what());
        } catch (...) {
            degraded = true;
            diagnostics_.RecordEvent("core.engines", ErrorCode::InternalError, "unknown exception");
            Logger::Instance().Error(
                "core.lifecycle", "engine init unknown exception isolated (degrading)");
        }
    }

    AdapterContext actx;
    actx.package_name = options.package_name;
    actx.target_policy = target_policy;
    actx.policy_engine = &policy_;
    actx.diagnostics = &diagnostics_;
    actx.native_engine = options.native_engine;
    actx.art_engine = options.art_engine;
    actx.tls_registry = options.tls_registry;
    actx.jni_env = options.jni_env;

    AdapterActivationSummary summary = adapters_.ActivateAll(actx);
    if (summary.degraded > 0 || summary.failed > 0) {
        degraded = true;
    }

    state_ = degraded ? LifecycleState::Degraded : LifecycleState::Active;
    diagnostics_.UpdateComponentHealth(
        "core.lifecycle",
        degraded ? ComponentHealth::Degraded : ComponentHealth::Active,
        degraded ? "running in degraded mode (Layer 0 / partial hooks preserved)" : "active");

    Logger::Instance().Info(
        "core.lifecycle",
        "started for package '" + options.package_name + "' in state " +
            LifecycleStateToString(state_));
    return Status::Ok();
}

void DainsleifRuntime::Disable() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    adapters_.DeactivateAll();
    if (engine_teardown_hook_) {
        try {
            engine_teardown_hook_();
        } catch (...) {
        }
    }
    policy_.ClearAndDisable();
    state_ = LifecycleState::Disabled;
    diagnostics_.UpdateComponentHealth(
        "core.lifecycle", ComponentHealth::RolledBack, "disabled via kill switch");
}

void DainsleifRuntime::Rollback() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    adapters_.DeactivateAll();
    if (engine_teardown_hook_) {
        try {
            engine_teardown_hook_();
        } catch (...) {
        }
        engine_teardown_hook_ = nullptr;
    }
    policy_.ClearAndDisable();
    state_ = LifecycleState::RolledBack;
    diagnostics_.UpdateComponentHealth(
        "core.lifecycle", ComponentHealth::RolledBack, "full rollback completed");
}

LifecycleState DainsleifRuntime::State() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return state_;
}

std::string DainsleifRuntime::CurrentPackage() const {
    std::lock_guard<std::mutex> lock(mu_);
    return current_package_;
}

}  // namespace dainsleif

extern "C" {

const char* dainsleif_core_version(void) {
    return dainsleif::kVersionString;
}

uint32_t dainsleif_core_get_state(void) {
    return static_cast<uint32_t>(dainsleif::DainsleifRuntime::Global().State());
}

}  // extern "C"
