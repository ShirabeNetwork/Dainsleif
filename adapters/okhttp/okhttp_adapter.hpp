// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 Adapter: OkHttp / Retrofit / React Native CertificatePinner

#pragma once

#include <mutex>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/art/lsplant/art_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API OkHttpAdapter final : public IAdapter {
public:
    OkHttpAdapter() = default;
    ~OkHttpAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "adapter.okhttp"; }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier1; }
    [[nodiscard]] int Priority() const noexcept override { return 20; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    static JavaMethodSpec CheckListSpec();
    static JavaMethodSpec CheckArraySpec();
    static JavaMethodSpec CheckKotlinSpec();

private:
    mutable std::mutex mu_;
    ArtEngine* art_engine_ = nullptr;
    void* jni_env_ = nullptr;
    std::vector<uint64_t> hook_ids_;
};

}  // namespace dainsleif
