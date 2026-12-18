// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Shared Core Runtime Lifecycle, Fail-Safe Isolation, and Rollback

#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>

#include "core/adapter_manager/adapter_manager.hpp"
#include "core/common/export.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/policy/policy_engine.hpp"

namespace dainsleif {

enum class LifecycleState : uint8_t {
    Uninitialized = 0,
    Configured = 1,
    Active = 2,
    Degraded = 3,
    Disabled = 4,
    RolledBack = 5,
};

DAINSLEIF_API const char* LifecycleStateToString(LifecycleState state) noexcept;

struct DAINSLEIF_API BootstrapOptions {
    std::string package_name;
    DeploymentMode deployment_mode = DeploymentMode::Unknown;
    void* native_engine = nullptr;
    void* art_engine = nullptr;
    void* tls_registry = nullptr;
    void* jni_env = nullptr;
    // Optional callback invoked after policy & capability checks succeed, before adapters activate.
    std::function<Status(Diagnostics&)> engine_init_hook;
    // Optional callback invoked on Disable() or Rollback() to release engine hooks.
    std::function<void()> engine_teardown_hook;
};

class DAINSLEIF_API DainsleifRuntime {
public:
    DainsleifRuntime() = default;
    ~DainsleifRuntime();

    DainsleifRuntime(const DainsleifRuntime&) = delete;
    DainsleifRuntime& operator=(const DainsleifRuntime&) = delete;

    // Shared process-wide instance used by Root (Zygisk) and Non-Root (Embedded) loaders.
    static DainsleifRuntime& Global();

    // Injects validated configuration (deployment-independent: caller provides config from
    // Companion Socket, APK assets, or test fixture).
    Status Configure(DainsleifConfig config, std::string* error_out = nullptr);

    // Convenience helper to parse and configure directly from JSON.
    Status ConfigureFromJson(std::string_view json_text, std::string* error_out = nullptr);

    // Starts the runtime for the current process package.
    // Secure-by-default: if `options.package_name` is NOT explicitly targeted in config,
    // no hooks or adapters are activated and the runtime remains cleanly inactive.
    Status Start(const BootstrapOptions& options);

    // Emergency kill switch: disables policy overrides and deactivates all adapters/engines.
    void Disable() noexcept;

    // Full rollback: tears down all active adapters/engines, clears policy, marks RolledBack.
    void Rollback() noexcept;

    [[nodiscard]] LifecycleState State() const noexcept;
    [[nodiscard]] std::string CurrentPackage() const;

    PolicyEngine& Policy() noexcept { return policy_; }
    const PolicyEngine& Policy() const noexcept { return policy_; }

    Diagnostics& GetDiagnostics() noexcept { return diagnostics_; }
    const Diagnostics& GetDiagnostics() const noexcept { return diagnostics_; }

    AdapterManager& Adapters() noexcept { return adapters_; }
    const AdapterManager& Adapters() const noexcept { return adapters_; }

private:
    mutable std::mutex mu_;
    LifecycleState state_ = LifecycleState::Uninitialized;
    std::string current_package_;
    PolicyEngine policy_;
    Diagnostics diagnostics_;
    AdapterManager adapters_;
    std::function<void()> engine_teardown_hook_;
};

}  // namespace dainsleif

extern "C" {
DAINSLEIF_API const char* dainsleif_core_version(void);
DAINSLEIF_API uint32_t dainsleif_core_get_state(void);
}
