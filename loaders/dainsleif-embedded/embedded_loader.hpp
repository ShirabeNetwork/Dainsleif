// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Non-Root Embedded Loader (APK Asset / App-Private Controlled Config)
// Drives the exact same libdainsleif_core.so as the Root Zygisk loader.

#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "loaders/common/loader_bootstrap.hpp"
#include "loaders/dainsleif-zygisk/companion_protocol.hpp"

namespace dainsleif {

struct DAINSLEIF_API EmbeddedLoadOptions {
    // Explicit Android package name of the host APK.
    std::string package_name;
    // Controlled app-private directory containing config.json and optional certs/<sha256>.der.
    std::string config_dir;
    std::string config_filename = "config.json";
    std::string certs_subdir = "certs";
    // Indicates Layer 0 network_security_config.xml was injected into the APK.
    bool network_security_config_present = true;
    void* jni_env = nullptr;
    int32_t android_api_level = 0;

    // Optional dependency injection for host unit/integration tests.
    std::unique_ptr<INativeHookBackend> custom_native_backend;
    std::unique_ptr<IArtHookBackend> custom_art_backend;
};

class DAINSLEIF_API EmbeddedLoader {
public:
    // Rejects untrusted shared/world-accessible locations (e.g. /data/local/tmp, /sdcard, /storage)
    // and path traversal sequences ("..").
    [[nodiscard]] static bool IsAllowedConfigDirectory(std::string_view dir_path) noexcept;

    // Reads current process package name from /proc/self/cmdline on Linux/Android.
    [[nodiscard]] static std::string DetectCurrentProcessPackage();

    // Initializes shared core runtime from in-memory JSON (e.g. read from APK AssetManager)
    // plus optional verified DER CA blobs.
    static Status InitializeFromJson(LoaderBootstrap& bootstrap,
                                     EmbeddedLoadOptions options,
                                     std::string_view config_json,
                                     const std::vector<CompanionCaBlob>& ca_blobs = {},
                                     std::string* error_out = nullptr);

    // Initializes shared core runtime from a controlled local directory with strict
    // symlink/regular-file/non-world-writable checks.
    static Status InitializeFromDirectory(LoaderBootstrap& bootstrap,
                                          EmbeddedLoadOptions options,
                                          std::string* error_out = nullptr);
};

}  // namespace dainsleif

extern "C" {
DAINSLEIF_API int32_t dainsleif_embedded_init_from_json(const char* package_name,
                                                        const char* config_json,
                                                        int32_t has_network_security_config,
                                                        void* jni_env,
                                                        int32_t android_api_level);

DAINSLEIF_API int32_t dainsleif_embedded_init_from_dir(const char* package_name,
                                                       const char* config_dir,
                                                       int32_t has_network_security_config,
                                                       void* jni_env,
                                                       int32_t android_api_level);

DAINSLEIF_API void dainsleif_embedded_disable(void);
DAINSLEIF_API void dainsleif_embedded_rollback(void);
DAINSLEIF_API uint32_t dainsleif_embedded_get_state(void);
}
