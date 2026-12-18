// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Diagnostics & runtime capability detection implementation

#include "core/diagnostics/diagnostics.hpp"

#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace dainsleif {

namespace {

bool PathExistsDir(const char* path) noexcept {
    struct stat st{};
    return (::stat(path, &st) == 0) && S_ISDIR(st.st_mode);
}

std::string DetectAbiString() {
#if defined(__aarch64__)
    return "arm64-v8a";
#elif defined(__x86_64__)
    return "x86_64";
#elif defined(__arm__)
    return "armeabi-v7a";
#elif defined(__i386__)
    return "x86";
#elif defined(__riscv)
    return "riscv64";
#else
    return "unknown";
#endif
}

int32_t DetectAndroidApiLevel() noexcept {
#if defined(__ANDROID__)
    char buf[PROP_VALUE_MAX] = {};
    if (__system_property_get("ro.build.version.sdk", buf) > 0) {
        int val = 0;
        for (const char* p = buf; *p >= '0' && *p <= '9'; ++p) {
            val = val * 10 + (*p - '0');
        }
        return val;
    }
    return __ANDROID_API__;
#else
    return 0;
#endif
}

bool DetectIsolatedProcess() noexcept {
#if defined(__ANDROID__)
    // Android isolated process UIDs reside in [99000, 99999] (and app-zygote isolated [90000, 98999])
    // modulo 100000 (per-user AID).
    const uid_t app_id = ::getuid() % 100000U;
    return (app_id >= 90000U && app_id <= 99999U);
#else
    return false;
#endif
}

std::string EscapeJson(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 2);
    out.push_back('"');
    for (char c : input) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(c);
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (static_cast<unsigned char>(c) >= 0x20U) {
            out.push_back(c);
        }
    }
    out.push_back('"');
    return out;
}

}  // namespace

const char* ComponentHealthToString(ComponentHealth health) noexcept {
    switch (health) {
        case ComponentHealth::NotAttempted: return "NotAttempted";
        case ComponentHealth::Active: return "Active";
        case ComponentHealth::Degraded: return "Degraded";
        case ComponentHealth::Skipped: return "Skipped";
        case ComponentHealth::Failed: return "Failed";
        case ComponentHealth::RolledBack: return "RolledBack";
    }
    return "Unknown";
}

const char* Layer0StateToString(Layer0State state) noexcept {
    switch (state) {
        case Layer0State::Unknown: return "Unknown";
        case Layer0State::ApexSystemCaMounted: return "ApexSystemCaMounted";
        case Layer0State::LegacySystemCaMounted: return "LegacySystemCaMounted";
        case Layer0State::NetworkSecurityConfigInjected: return "NetworkSecurityConfigInjected";
        case Layer0State::Unavailable: return "Unavailable";
    }
    return "Unknown";
}

Diagnostics::Diagnostics(size_t max_events)
    : max_events_(max_events > 0 ? max_events : kDefaultMaxEvents) {}

void Diagnostics::DetectRuntimeCapabilities(DeploymentMode mode) {
    CapabilityReport cap;
    cap.abi = DetectAbiString();
    cap.android_api_level = DetectAndroidApiLevel();
    const long ps = ::sysconf(_SC_PAGESIZE);
    cap.page_size_bytes = ps > 0 ? static_cast<size_t>(ps) : 4096U;
    cap.page_16kb_ready = true;  // Built with -Wl,-z,max-page-size=16384 on Android.
    cap.deployment_mode = mode;
    cap.isolated_process = DetectIsolatedProcess();

    if (mode == DeploymentMode::RootZygisk) {
        if (PathExistsDir("/apex/com.android.conscrypt/cacerts")) {
            cap.layer0_state = Layer0State::ApexSystemCaMounted;
        } else if (PathExistsDir("/system/etc/security/cacerts")) {
            cap.layer0_state = Layer0State::LegacySystemCaMounted;
        } else {
            cap.layer0_state = Layer0State::Unavailable;
        }
    } else if (mode == DeploymentMode::NonRootEmbedded) {
        cap.layer0_state = Layer0State::NetworkSecurityConfigInjected;
    } else {
        cap.layer0_state = Layer0State::Unknown;
    }

    std::lock_guard<std::mutex> lock(mu_);
    capabilities_ = std::move(cap);
}

void Diagnostics::SetCapabilities(const CapabilityReport& report) {
    std::lock_guard<std::mutex> lock(mu_);
    capabilities_ = report;
}

CapabilityReport Diagnostics::Capabilities() const {
    std::lock_guard<std::mutex> lock(mu_);
    return capabilities_;
}

void Diagnostics::UpdateComponentHealth(std::string_view name,
                                        ComponentHealth health,
                                        std::string_view detail) {
    std::lock_guard<std::mutex> lock(mu_);
    ComponentStatusRecord rec;
    rec.name = std::string(name);
    rec.health = health;
    rec.detail = std::string(detail);
    components_.insert_or_assign(rec.name, std::move(rec));
}

ComponentStatusRecord Diagnostics::GetComponentHealth(std::string_view name) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = components_.find(std::string(name));
    if (it == components_.end()) {
        return ComponentStatusRecord{std::string(name), ComponentHealth::NotAttempted, ""};
    }
    return it->second;
}

std::vector<ComponentStatusRecord> Diagnostics::AllComponentHealth() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ComponentStatusRecord> out;
    out.reserve(components_.size());
    for (const auto& kv : components_) {
        out.push_back(kv.second);
    }
    return out;
}

void Diagnostics::RecordEvent(std::string_view component,
                              ErrorCode code,
                              std::string_view message) {
    std::lock_guard<std::mutex> lock(mu_);
    if (events_.size() >= max_events_) {
        events_.pop_front();
    }
    events_.push_back(DiagnosticEvent{
        next_seq_++,
        std::string(component),
        code,
        std::string(message),
    });
}

std::vector<DiagnosticEvent> Diagnostics::RecentEvents() const {
    std::lock_guard<std::mutex> lock(mu_);
    return {events_.begin(), events_.end()};
}

void Diagnostics::Reset() {
    std::lock_guard<std::mutex> lock(mu_);
    components_.clear();
    events_.clear();
    next_seq_ = 1;
}

std::string Diagnostics::ExportSummaryJson() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::ostringstream os;
    os << "{";
    os << "\"version\":" << EscapeJson(kVersionString) << ",";
    os << "\"abi\":" << EscapeJson(capabilities_.abi) << ",";
    os << "\"android_api_level\":" << capabilities_.android_api_level << ",";
    os << "\"page_size_bytes\":" << capabilities_.page_size_bytes << ",";
    os << "\"page_16kb_ready\":" << (capabilities_.page_16kb_ready ? "true" : "false") << ",";
    os << "\"deployment_mode\":"
       << EscapeJson(DeploymentModeToString(capabilities_.deployment_mode)) << ",";
    os << "\"layer0_state\":"
       << EscapeJson(Layer0StateToString(capabilities_.layer0_state)) << ",";
    os << "\"native_inline_available\":"
       << (capabilities_.native_inline_available ? "true" : "false") << ",";
    os << "\"native_plt_available\":"
       << (capabilities_.native_plt_available ? "true" : "false") << ",";
    os << "\"lazy_dlopen_available\":"
       << (capabilities_.lazy_dlopen_available ? "true" : "false") << ",";
    os << "\"art_engine_available\":"
       << (capabilities_.art_engine_available ? "true" : "false") << ",";
    os << "\"isolated_process\":"
       << (capabilities_.isolated_process ? "true" : "false") << ",";
    os << "\"components\":[";
    bool first = true;
    for (const auto& [_, rec] : components_) {
        if (!first) os << ",";
        first = false;
        os << "{\"name\":" << EscapeJson(rec.name)
           << ",\"health\":" << EscapeJson(ComponentHealthToString(rec.health))
           << ",\"detail\":" << EscapeJson(rec.detail) << "}";
    }
    os << "],\"event_count\":" << events_.size() << "}";
    return os.str();
}

}  // namespace dainsleif
