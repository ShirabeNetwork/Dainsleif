// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 Best-Effort Adapter: Chromium / System WebView + isolatedProcess guard

#pragma once

#include <cstdint>
#include <mutex>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/art/lsplant/art_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API WebViewAdapter final : public IAdapter {
public:
    WebViewAdapter() = default;
    ~WebViewAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "adapter.webview"; }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier2; }
    [[nodiscard]] int Priority() const noexcept override { return 60; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    static JavaMethodSpec WebViewClientOnReceivedSslErrorSpec();
    static JavaMethodSpec AwContentsClientBridgeAllowCertErrorSpec();

    // Checks Android isolatedProcess UID ranges ([90000, 99999] modulo 100000).
    static bool IsIsolatedProcessUid(uint32_t uid) noexcept;

private:
    mutable std::mutex mu_;
    ArtEngine* art_engine_ = nullptr;
    void* jni_env_ = nullptr;
    std::vector<uint64_t> hook_ids_;
};

}  // namespace dainsleif
