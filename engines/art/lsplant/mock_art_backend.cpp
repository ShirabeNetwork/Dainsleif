// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — MockArtHookBackend implementation

#include "engines/art/lsplant/mock_art_backend.hpp"

namespace dainsleif {

void MockArtHookBackend::SetAllSymbolsPresent(bool all_present) {
    std::lock_guard<std::mutex> lock(mu_);
    all_symbols_present_ = all_present;
}

void MockArtHookBackend::AddMissingSymbol(std::string symbol_name) {
    std::lock_guard<std::mutex> lock(mu_);
    missing_symbols_.insert(std::move(symbol_name));
}

void MockArtHookBackend::SetInitFailure(Status failure_status) {
    std::lock_guard<std::mutex> lock(mu_);
    init_failure_ = failure_status;
}

ArtSymbolProbeReport MockArtHookBackend::ProbeArtSymbols(int32_t android_api_level) {
    std::lock_guard<std::mutex> lock(mu_);
    ArtSymbolProbeReport report;
    report.android_api_level = android_api_level;
    report.probed = true;
    for (const auto& sym : RequiredArtSymbolsForApiLevel(android_api_level)) {
        if (!all_symbols_present_ || missing_symbols_.count(sym) > 0) {
            report.missing_symbols.push_back(sym);
        } else {
            report.resolved_symbols.push_back(sym);
        }
    }
    report.all_required_present = report.missing_symbols.empty();
    return report;
}

Status MockArtHookBackend::Initialize(void*, int32_t) {
    std::lock_guard<std::mutex> lock(mu_);
    return init_failure_;
}

Status MockArtHookBackend::HookMethod(void*,
                                      const JavaMethodSpec& spec,
                                      JavaMethodInterceptor interceptor,
                                      void** cookie_out) {
    std::lock_guard<std::mutex> lock(mu_);
    void* cookie = reinterpret_cast<void*>(next_cookie_++);
    cookies_.emplace(cookie, HookedEntry{spec, std::move(interceptor)});
    if (cookie_out) {
        *cookie_out = cookie;
    }
    return Status::Ok();
}

Status MockArtHookBackend::UnhookMethod(void*, void* cookie) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    cookies_.erase(cookie);
    return Status::Ok();
}

void MockArtHookBackend::Shutdown(void*) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    cookies_.clear();
}

JavaHookDecision MockArtHookBackend::SimulateInvocation(
    const JavaMethodSpec& spec,
    const JavaMethodInvocation& invocation) const {
    JavaMethodInterceptor fn;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::string key = spec.CanonicalKey();
        for (const auto& [_, entry] : cookies_) {
            if (entry.spec.CanonicalKey() == key) {
                fn = entry.interceptor;
                break;
            }
        }
    }
    if (!fn) {
        return JavaHookDecision{false, false, "not hooked"};
    }
    return fn(invocation);
}

size_t MockArtHookBackend::ActiveCookieCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return cookies_.size();
}

}  // namespace dainsleif
