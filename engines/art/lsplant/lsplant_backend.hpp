// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Real LSPlant 6.4 ART Hook Backend for Android (backed by ShadowHook)

#pragma once

#include <mutex>

#include "engines/art/lsplant/art_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API LsplantArtBackend final : public IArtHookBackend {
public:
    LsplantArtBackend() = default;
    ~LsplantArtBackend() override = default;

    [[nodiscard]] std::string_view BackendName() const noexcept override {
        return "LSPlant-6.4";
    }

    ArtSymbolProbeReport ProbeArtSymbols(int32_t android_api_level) override;
    Status Initialize(void* jni_env, int32_t android_api_level) override;

    Status HookMethod(void* jni_env,
                      const JavaMethodSpec& spec,
                      JavaMethodInterceptor interceptor,
                      void** cookie_out) override;

    Status UnhookMethod(void* jni_env, void* cookie) noexcept override;
    void Shutdown(void* jni_env) noexcept override;

private:
    std::mutex mu_;
    bool initialized_ = false;
};

}  // namespace dainsleif
