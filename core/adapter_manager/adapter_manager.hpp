// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Adapter Manager with tier ordering and fail-safe isolation

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/policy/policy_engine.hpp"

namespace dainsleif {

enum class AdapterTier : uint8_t {
    Tier1 = 1,
    Tier2 = 2,
};

DAINSLEIF_API const char* AdapterTierToString(AdapterTier tier) noexcept;

struct DAINSLEIF_API AdapterContext {
    std::string package_name;
    TargetPolicy target_policy;
    const PolicyEngine* policy_engine = nullptr;
    Diagnostics* diagnostics = nullptr;
    void* native_engine = nullptr;   // Typed in engines/native
    void* art_engine = nullptr;      // Typed in engines/art
    void* tls_registry = nullptr;    // Typed in tls_providers/provider_api
    void* jni_env = nullptr;         // Optional JNIEnv* when ART is available
};

class DAINSLEIF_API IAdapter {
public:
    virtual ~IAdapter() = default;

    [[nodiscard]] virtual std::string_view Name() const noexcept = 0;
    [[nodiscard]] virtual AdapterTier Tier() const noexcept = 0;

    // Lower number activates earlier within the same tier.
    [[nodiscard]] virtual int Priority() const noexcept { return 100; }

    // Probe whether the target framework appears present or applicable in this process.
    [[nodiscard]] virtual bool IsApplicable(const AdapterContext& ctx) const = 0;

    // Install hooks or register lazy callbacks. Must never crash the host process.
    virtual Status Activate(const AdapterContext& ctx) = 0;

    // Undo hooks / detach listeners cleanly on disable or rollback.
    virtual Status Deactivate() noexcept = 0;
};

struct DAINSLEIF_API AdapterActivationSummary {
    size_t attempted = 0;
    size_t active = 0;
    size_t skipped = 0;
    size_t degraded = 0;
    size_t failed = 0;
};

class DAINSLEIF_API AdapterManager {
public:
    AdapterManager() = default;
    ~AdapterManager();

    // Registers an adapter; duplicates by Name() are rejected.
    Status RegisterAdapter(std::unique_ptr<IAdapter> adapter);

    // Activates all registered adapters applicable to `ctx`, sorted by (Tier, Priority).
    // Tier 2 adapters are only activated if `ctx.target_policy.enable_tier2_adapters` is true.
    // Any exception or failure inside an adapter is caught and isolated so sibling adapters
    // and the host process continue safely.
    AdapterActivationSummary ActivateAll(const AdapterContext& ctx);

    // Safely deactivates all active adapters in reverse activation order (rollback).
    void DeactivateAll() noexcept;

    [[nodiscard]] size_t RegisteredCount() const;
    [[nodiscard]] size_t ActiveCount() const;
    [[nodiscard]] std::vector<std::string> ActiveAdapterNames() const;

private:
    struct Entry {
        std::unique_ptr<IAdapter> adapter;
        bool active = false;
    };

    mutable std::mutex mu_;
    std::vector<Entry> entries_;
    std::vector<size_t> activation_order_;
};

}  // namespace dainsleif
