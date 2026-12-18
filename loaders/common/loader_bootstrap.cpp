// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Shared Dual-Loader Runtime Bootstrapper implementation

#include "loaders/common/loader_bootstrap.hpp"

#include <utility>

#include "adapters/registry.hpp"
#include "core/logging/logger.hpp"
#include "tls_providers/openssl/openssl_provider.hpp"

#if defined(__ANDROID__)
#include <android/api-level.h>
#endif

namespace dainsleif {

int32_t DetectRuntimeAndroidApiLevel() noexcept {
#if defined(__ANDROID__)
    return static_cast<int32_t>(android_get_device_api_level());
#else
    return 0;
#endif
}

LoaderBootstrap::LoaderBootstrap(DainsleifRuntime& runtime) : runtime_(runtime) {}

LoaderBootstrap::~LoaderBootstrap() {
    Rollback();
}

LoaderBootstrap& LoaderBootstrap::Global() {
    static LoaderBootstrap instance(DainsleifRuntime::Global());
    return instance;
}

Status LoaderBootstrap::InitializeAndStart(DainsleifConfig config,
                                           LoaderBootstrapRequest request,
                                           std::string* error_out) {
    std::lock_guard<std::mutex> lock(mu_);

    if (!IsValidPackageName(request.package_name)) {
        if (error_out) {
            *error_out = "invalid package_name passed to LoaderBootstrap";
        }
        return Status::Error(ErrorCode::InvalidArgument, "invalid package_name");
    }

    if (request.deployment_mode != DeploymentMode::Unknown) {
        config.deployment_mode = request.deployment_mode;
    }

    // Configure core policy first (re-validates all security invariants).
    Status cfg_st = runtime_.Configure(std::move(config), error_out);
    if (!cfg_st.ok()) {
        return cfg_st;
    }

    // Populate runtime capabilities (Layer 0 & isolatedProcess hints from Loader).
    runtime_.GetDiagnostics().DetectRuntimeCapabilities(request.deployment_mode);
    CapabilityReport caps = runtime_.GetDiagnostics().Capabilities();
    if (request.layer0_state != Layer0State::Unknown) {
        caps.layer0_state = request.layer0_state;
    }
    caps.isolated_process = request.isolated_process;
    if (request.android_api_level > 0) {
        caps.android_api_level = request.android_api_level;
    }
    runtime_.GetDiagnostics().SetCapabilities(caps);

    // Secure-by-default fast path: if package is NOT explicitly targeted, do NOT allocate
    // engines or register hooks; delegate directly to Runtime::Start() so Diagnostics records
    // Skipped cleanly.
    TargetPolicy target_policy{};
    if (!runtime_.Policy().GetTargetPolicy(request.package_name, target_policy)) {
        BootstrapOptions opts;
        opts.package_name = request.package_name;
        opts.deployment_mode = request.deployment_mode;
        return runtime_.Start(opts);
    }

    if (!adapters_registered_) {
        RegisterDefaultAdapters(runtime_.Adapters());
        adapters_registered_ = true;
    }

    // Prepare engine instances (will only be initialized if target policy enables them).
    auto native_backend = request.custom_native_backend
                              ? std::move(request.custom_native_backend)
                              : CreatePlatformNativeBackend();
    auto art_backend = request.custom_art_backend
                           ? std::move(request.custom_art_backend)
                           : CreatePlatformArtBackend();

    native_engine_ = std::make_unique<NativeEngine>(std::move(native_backend));
    art_engine_ = std::make_unique<ArtEngine>(std::move(art_backend));
    tls_registry_ = std::make_unique<TlsProviderRegistry>();
    RegisterBuiltInTlsProviders(*tls_registry_);
    tls_registry_->LoadCompileTimeProviders();

    last_jni_env_ = request.jni_env;
    const int32_t api_level = request.android_api_level > 0
                                  ? request.android_api_level
                                  : DetectRuntimeAndroidApiLevel();
    const std::string pkg = request.package_name;

    BootstrapOptions opts;
    opts.package_name = request.package_name;
    opts.deployment_mode = request.deployment_mode;
    opts.native_engine = native_engine_.get();
    opts.art_engine = art_engine_.get();
    opts.tls_registry = tls_registry_.get();
    opts.jni_env = request.jni_env;

    opts.engine_init_hook = [this, target_policy, pkg, api_level,
                             layer0_state = request.layer0_state,
                             isolated_process = request.isolated_process,
                             jni_env = request.jni_env](Diagnostics& diag) -> Status {
        // Re-apply loader-supplied capability hints after Runtime::Start() refreshes defaults.
        CapabilityReport cur_caps = diag.Capabilities();
        if (layer0_state != Layer0State::Unknown) {
            cur_caps.layer0_state = layer0_state;
        }
        cur_caps.isolated_process = isolated_process;
        if (api_level > 0) {
            cur_caps.android_api_level = api_level;
        }
        diag.SetCapabilities(cur_caps);

        bool degraded = false;

        if (target_policy.enable_native_tls_hooks && native_engine_) {
            Status nst = native_engine_->Initialize(&diag);
            if (!nst.ok()) {
                degraded = true;
                Logger::Instance().Warn(
                    "loader.bootstrap",
                    std::string("NativeEngine degraded: ") + nst.detail);
            } else if (tls_registry_) {
                TlsProviderContext tctx;
                tctx.package_name = pkg;
                tctx.policy_engine = &runtime_.Policy();
                tctx.native_engine = native_engine_.get();
                tctx.diagnostics = &diag;
                Status tst = tls_registry_->AttachToNativeEngine(tctx);
                if (!tst.ok()) {
                    degraded = true;
                    Logger::Instance().Warn(
                        "loader.bootstrap",
                        std::string("TlsProviderRegistry attach degraded: ") + tst.detail);
                }
            }
        } else {
            diag.UpdateComponentHealth("engine.native", ComponentHealth::Skipped,
                                       "disabled by target policy");
        }

        if (target_policy.enable_art_hooks && art_engine_) {
            // ART initialization is fail-safe: missing Android 15/16 symbols or null JNIEnv
            // degrades gracefully while preserving Layer 0 and Native TLS providers.
            Status ast = art_engine_->Initialize(jni_env, api_level, &diag);
            if (!ast.ok()) {
                degraded = true;
                Logger::Instance().Warn(
                    "loader.bootstrap",
                    std::string("ArtEngine degraded safely (Layer 0 + Native preserved): ") +
                        ast.detail);
            }
        } else {
            diag.UpdateComponentHealth("engine.art", ComponentHealth::Skipped,
                                       "disabled by target policy");
        }

        return degraded ? Status::Error(ErrorCode::EngineUnavailable,
                                        "one or more hook engines degraded safely")
                        : Status::Ok();
    };

    opts.engine_teardown_hook = [this]() { TeardownEnginesLocked(); };

    return runtime_.Start(opts);
}

Status LoaderBootstrap::InitializeFromJsonAndStart(std::string_view config_json,
                                                   LoaderBootstrapRequest request,
                                                   std::string* error_out) {
    ConfigParseResult parsed = ParseConfigJson(config_json);
    if (!parsed.status.ok()) {
        if (error_out) {
            *error_out = parsed.error_message;
        }
        return parsed.status;
    }
    return InitializeAndStart(std::move(parsed.config), std::move(request), error_out);
}

void LoaderBootstrap::TeardownEnginesLocked() noexcept {
    if (tls_registry_) {
        tls_registry_->DetachAll();
    }
    if (native_engine_) {
        native_engine_->Shutdown();
    }
    if (art_engine_) {
        art_engine_->Shutdown(last_jni_env_);
    }
}

void LoaderBootstrap::Disable() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    runtime_.Disable();
    TeardownEnginesLocked();
}

void LoaderBootstrap::Rollback() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    runtime_.Rollback();
    TeardownEnginesLocked();
    tls_registry_.reset();
    art_engine_.reset();
    native_engine_.reset();
    last_jni_env_ = nullptr;
}

LifecycleState LoaderBootstrap::State() const noexcept {
    return runtime_.State();
}

NativeEngine* LoaderBootstrap::GetNativeEngine() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return native_engine_.get();
}

ArtEngine* LoaderBootstrap::GetArtEngine() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return art_engine_.get();
}

TlsProviderRegistry* LoaderBootstrap::GetTlsRegistry() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return tls_registry_.get();
}

}  // namespace dainsleif
