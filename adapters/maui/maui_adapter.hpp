// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 Best-Effort Adapter: .NET MAUI
// Default AndroidMessageHandler routes automatically through Tier 1 Conscrypt/Layer 0.
// Non-default SocketsHttpHandler is probed defensively with explicit degradation boundary.
// NOTE: Legacy Xamarin is an explicit Non-Goal and is NOT supported.

#pragma once

#include <mutex>
#include <string>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/native/native_engine.hpp"

namespace dainsleif {

enum class MauiHttpBackendDetected : uint8_t {
    NotDetected = 0,
    DefaultAndroidMessageHandler = 1,  // Covered by Tier 1 Conscrypt + Layer 0
    ManagedSocketsHttpHandler = 2,     // Non-default managed TLS stack (best-effort boundary)
};

class DAINSLEIF_API MauiAdapter final : public IAdapter {
public:
    MauiAdapter() = default;
    ~MauiAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "adapter.maui"; }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier2; }
    [[nodiscard]] int Priority() const noexcept override { return 50; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    [[nodiscard]] MauiHttpBackendDetected DetectedBackend() const;

private:
    mutable std::mutex mu_;
    MauiHttpBackendDetected detected_ = MauiHttpBackendDetected::NotDetected;
};

}  // namespace dainsleif
