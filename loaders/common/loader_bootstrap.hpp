// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Shared Dual-Loader Runtime Bootstrapper
// Bridges Root (Zygisk) and Non-Root (Embedded) loaders onto the exact same
// libdainsleif_core.so, NativeEngine, ArtEngine, TlsProviderRegistry, and Adapters.

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

#include "core/common/export.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/lifecycle/runtime.hpp"
#include "engines/art/lsplant/art_engine.hpp"
#include "engines/native/native_engine.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

struct DAINSLEIF_API LoaderBootstrapRequest {
    std::string package_name;
    DeploymentMode deployment_mode = DeploymentMode::Unknown;
    Layer0State layer0_state = Layer0State::Unknown;
    bool isolated_process = false;
    void* jni_env = nullptr;
    int32_t android_api_level = 0;

    // Optional dependency injection for host unit/integration tests.
    // When null, CreatePlatformNativeBackend() / CreatePlatformArtBackend() are used.
    std::unique_ptr<INativeHookBackend> custom_native_backend;
    std::unique_ptr<IArtHookBackend> custom_art_backend;
};

class DAINSLEIF_API LoaderBootstrap {
public:
    // Constructs a bootstrapper bound to an explicit runtime (for isolated tests).
    explicit LoaderBootstrap(DainsleifRuntime& runtime);
    ~LoaderBootstrap();

    LoaderBootstrap(const LoaderBootstrap&) = delete;
    LoaderBootstrap& operator=(const LoaderBootstrap&) = delete;

    // Process-wide shared bootstrapper bound to DainsleifRuntime::Global().
    static LoaderBootstrap& Global();

    // Configures and starts the shared runtime with a validated DainsleifConfig.
    // Secure-by-default: untargeted packages remain untouched with zero hooks installed.
    Status InitializeAndStart(DainsleifConfig config,
                              LoaderBootstrapRequest request,
                              std::string* error_out = nullptr);

    // Convenience wrapper that parses JSON before delegating to InitializeAndStart().
    Status InitializeFromJsonAndStart(std::string_view config_json,
                                      LoaderBootstrapRequest request,
                                      std::string* error_out = nullptr);

    void Disable() noexcept;
    void Rollback() noexcept;

    [[nodiscard]] LifecycleState State() const noexcept;
    [[nodiscard]] DainsleifRuntime& Runtime() noexcept { return runtime_; }
    [[nodiscard]] NativeEngine* GetNativeEngine() const noexcept;
    [[nodiscard]] ArtEngine* GetArtEngine() const noexcept;
    [[nodiscard]] TlsProviderRegistry* GetTlsRegistry() const noexcept;

private:
    void TeardownEnginesLocked() noexcept;

    DainsleifRuntime& runtime_;
    mutable std::mutex mu_;
    bool adapters_registered_ = false;
    std::unique_ptr<NativeEngine> native_engine_;
    std::unique_ptr<ArtEngine> art_engine_;
    std::unique_ptr<TlsProviderRegistry> tls_registry_;
    void* last_jni_env_ = nullptr;
};

// Detects Android API level at runtime on Android (0 on non-Android host).
DAINSLEIF_API int32_t DetectRuntimeAndroidApiLevel() noexcept;

}  // namespace dainsleif
