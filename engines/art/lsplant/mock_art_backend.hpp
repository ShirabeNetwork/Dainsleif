// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Deterministic host mock backend for ArtEngine testing

#pragma once

#include <map>
#include <mutex>
#include <set>
#include <string>

#include "engines/art/lsplant/art_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API MockArtHookBackend final : public IArtHookBackend {
public:
    MockArtHookBackend() = default;

    // Configures which ART symbols exist in the simulated runtime (or marks all present).
    void SetAllSymbolsPresent(bool all_present);
    void AddMissingSymbol(std::string symbol_name);
    void SetInitFailure(Status failure_status);

    // Simulates a Java method call hitting an installed hook and returns the interceptor decision.
    JavaHookDecision SimulateInvocation(const JavaMethodSpec& spec,
                                        const JavaMethodInvocation& invocation) const;

    [[nodiscard]] size_t ActiveCookieCount() const;

    [[nodiscard]] std::string_view BackendName() const noexcept override {
        return "MockLSPlant";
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
    struct HookedEntry {
        JavaMethodSpec spec;
        JavaMethodInterceptor interceptor;
    };

    mutable std::mutex mu_;
    bool all_symbols_present_ = true;
    std::set<std::string> missing_symbols_;
    Status init_failure_ = Status::Ok();
    uintptr_t next_cookie_ = 0x5000;
    std::map<void*, HookedEntry> cookies_;
};

}  // namespace dainsleif
