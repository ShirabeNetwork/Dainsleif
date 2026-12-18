// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Zygisk Loader Controller (SELinux-safe pre/post specialization flow)

#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "core/common/export.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "loaders/common/loader_bootstrap.hpp"

namespace dainsleif {

struct DAINSLEIF_API ZygiskProcessInfo {
    uint32_t uid = 0;
    uint32_t pid = 0;
    bool is_child_zygote = false;
    std::string nice_name;
    std::string app_data_dir;
};

struct DAINSLEIF_API PreSpecializeDecision {
    bool should_activate = false;
    bool request_dlclose = true;
    bool isolated_process = false;
    Layer0State layer0_state = Layer0State::Unknown;
    std::string resolved_package;
    DainsleifConfig delivered_config;
    std::string detail;
};

// Coordinates Zygisk preAppSpecialize (Companion IPC before entering untrusted_app /
// isolatedProcess SELinux context) and postAppSpecialize (in-memory bootstrap of core).
class DAINSLEIF_API ZygiskLoaderController {
public:
    ZygiskLoaderController() = default;

    // Runs BEFORE SELinux sandbox transition; queries Root Companion via `companion_fd`.
    // Does NOT close `companion_fd` (caller owns the fd lifetime).
    PreSpecializeDecision HandlePreAppSpecialize(
        const ZygiskProcessInfo& proc,
        int companion_fd,
        int timeout_ms = 3000);

    // Runs AFTER SELinux sandbox transition using strictly the pre-delivered in-memory config.
    // Never touches /data/adb or any root filesystem path.
    Status HandlePostAppSpecialize(
        LoaderBootstrap& bootstrap,
        void* jni_env,
        int32_t android_api_level = 0,
        std::unique_ptr<INativeHookBackend> custom_native_backend = nullptr,
        std::unique_ptr<IArtHookBackend> custom_art_backend = nullptr,
        std::string* error_out = nullptr);

    // Clears cached pre-delivered state (e.g., for system_server or after rollback).
    void Reset() noexcept;

    [[nodiscard]] const PreSpecializeDecision& LastDecision() const noexcept { return decision_; }

private:
    PreSpecializeDecision decision_{};
};

}  // namespace dainsleif
