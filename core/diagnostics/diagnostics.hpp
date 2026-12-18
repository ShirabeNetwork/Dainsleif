// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Diagnostics, capability detection, and fail-safe event recorder

#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/config/config.hpp"

namespace dainsleif {

enum class ComponentHealth : uint8_t {
    NotAttempted = 0,
    Active = 1,
    Degraded = 2,
    Skipped = 3,
    Failed = 4,
    RolledBack = 5,
};

DAINSLEIF_API const char* ComponentHealthToString(ComponentHealth health) noexcept;

enum class Layer0State : uint8_t {
    Unknown = 0,
    ApexSystemCaMounted = 1,
    LegacySystemCaMounted = 2,
    NetworkSecurityConfigInjected = 3,
    Unavailable = 4,
};

DAINSLEIF_API const char* Layer0StateToString(Layer0State state) noexcept;

struct DAINSLEIF_API CapabilityReport {
    std::string abi;
    int32_t android_api_level = 0;
    size_t page_size_bytes = 0;
    bool page_16kb_ready = false;
    DeploymentMode deployment_mode = DeploymentMode::Unknown;
    Layer0State layer0_state = Layer0State::Unknown;

    bool native_inline_available = false;
    bool native_plt_available = false;
    bool lazy_dlopen_available = false;
    bool art_engine_available = false;
    bool isolated_process = false;
};

struct DAINSLEIF_API ComponentStatusRecord {
    std::string name;
    ComponentHealth health = ComponentHealth::NotAttempted;
    std::string detail;
};

struct DAINSLEIF_API DiagnosticEvent {
    uint64_t seq = 0;
    std::string component;
    ErrorCode code = ErrorCode::Ok;
    std::string message;
};

class DAINSLEIF_API Diagnostics {
public:
    static constexpr size_t kDefaultMaxEvents = 256;

    explicit Diagnostics(size_t max_events = kDefaultMaxEvents);

    // Populates runtime ABI, page size, Android API level (if on Android), and Layer 0 status.
    void DetectRuntimeCapabilities(DeploymentMode mode);

    void SetCapabilities(const CapabilityReport& report);
    [[nodiscard]] CapabilityReport Capabilities() const;

    void UpdateComponentHealth(std::string_view name,
                               ComponentHealth health,
                               std::string_view detail = {});
    [[nodiscard]] ComponentStatusRecord GetComponentHealth(std::string_view name) const;
    [[nodiscard]] std::vector<ComponentStatusRecord> AllComponentHealth() const;

    void RecordEvent(std::string_view component, ErrorCode code, std::string_view message);
    [[nodiscard]] std::vector<DiagnosticEvent> RecentEvents() const;

    void Reset();

    // Renders a safe structured summary (never includes raw private key or sensitive secrets).
    [[nodiscard]] std::string ExportSummaryJson() const;

private:
    mutable std::mutex mu_;
    size_t max_events_;
    uint64_t next_seq_ = 1;
    CapabilityReport capabilities_{};
    std::map<std::string, ComponentStatusRecord> components_;
    std::deque<DiagnosticEvent> events_;
};

}  // namespace dainsleif
