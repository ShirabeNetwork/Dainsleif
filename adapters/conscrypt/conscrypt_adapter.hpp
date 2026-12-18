// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 Adapter: Java HTTPS / Android Conscrypt

#pragma once

#include <mutex>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/art/lsplant/art_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API ConscryptAdapter final : public IAdapter {
public:
    ConscryptAdapter() = default;
    ~ConscryptAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "adapter.conscrypt"; }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier1; }
    [[nodiscard]] int Priority() const noexcept override { return 10; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    // Canonical Java method specs targeted by this adapter.
    static JavaMethodSpec VerifyChainSpec();
    static JavaMethodSpec CheckTrustedRecursiveSpec();
    static JavaMethodSpec NetworkSecurityCheckPinsSpec();
    static JavaMethodSpec AppmattusVerifyCtSpec();

private:
    mutable std::mutex mu_;
    ArtEngine* art_engine_ = nullptr;
    void* jni_env_ = nullptr;
    std::vector<uint64_t> hook_ids_;
};

}  // namespace dainsleif
