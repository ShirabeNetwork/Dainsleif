// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 Adapter: Official Android libcronet (Play Services / Maven cronet-embedded)
// Prioritizes Java org.chromium.net.X509Util / Pinning bridge + reuses BoringSSL foundation.
// Explicitly skips stripped/proprietary private Cronet forks (Non-Goal).

#pragma once

#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/art/lsplant/art_engine.hpp"
#include "engines/native/native_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API CronetOfficialAdapter final : public IAdapter {
public:
    CronetOfficialAdapter() = default;
    ~CronetOfficialAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override {
        return "adapter.cronet_official";
    }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier1; }
    [[nodiscard]] int Priority() const noexcept override { return 30; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    static JavaMethodSpec X509UtilVerifySpec();
    static JavaMethodSpec BuilderAddPublicKeyPinsSpec();

    // Returns true if soname matches official Android libcronet naming conventions
    // (e.g., "libcronet.so", "libcronet.129.0.6668.70.so", "libgms_cronet.so").
    static bool IsOfficialCronetSoname(std::string_view soname) noexcept;

    [[nodiscard]] size_t AttachedCronetModules() const;

private:
    mutable std::mutex mu_;
    ArtEngine* art_engine_ = nullptr;
    NativeEngine* native_engine_ = nullptr;
    void* jni_env_ = nullptr;
    std::vector<uint64_t> art_hook_ids_;
    NativeEngine::ListenerId native_listener_id_ = 0;
    size_t attached_cronet_modules_ = 0;
};

}  // namespace dainsleif
