// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — ART Hook Engine abstraction (LSPlant with Android 15/16 safe degradation)

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/diagnostics/diagnostics.hpp"

namespace dainsleif {

struct DAINSLEIF_API JavaMethodSpec {
    // JNI class descriptor or dotted Java class name (e.g. "okhttp3/CertificatePinner").
    std::string class_name;
    std::string method_name;
    // JNI method signature (e.g. "(Ljava/lang/String;Ljava/util/List;)V").
    std::string method_signature;
    bool is_static = false;

    [[nodiscard]] std::string CanonicalKey() const {
        return class_name + "#" + method_name + method_signature;
    }
};

struct DAINSLEIF_API JavaMethodInvocation {
    std::string class_name;
    std::string method_name;
    std::string hostname;
    std::vector<std::string> cert_sha256_hex;
    std::vector<std::string> spki_sha256_hex;
    void* jni_env = nullptr;
    void* this_object = nullptr;
    void* backup_method = nullptr;
};

struct DAINSLEIF_API JavaHookDecision {
    bool skip_original = false;
    bool allow_override = false;
    std::string reason;
};

using JavaMethodInterceptor = std::function<JavaHookDecision(const JavaMethodInvocation&)>;

struct DAINSLEIF_API ArtSymbolProbeReport {
    int32_t android_api_level = 0;
    bool probed = false;
    bool all_required_present = false;
    std::vector<std::string> resolved_symbols;
    std::vector<std::string> missing_symbols;
};

struct DAINSLEIF_API ArtHookHandle {
    uint64_t id = 0;
    JavaMethodSpec spec;
    void* backend_cookie = nullptr;
};

class DAINSLEIF_API IArtHookBackend {
public:
    virtual ~IArtHookBackend() = default;

    [[nodiscard]] virtual std::string_view BackendName() const noexcept = 0;

    // Explicitly probes required libart.so symbols for the detected Android API level
    // (including Android 15 API 35 and Android 16 API 36 ART symbol layouts).
    virtual ArtSymbolProbeReport ProbeArtSymbols(int32_t android_api_level) = 0;

    // Initializes LSPlant (or mock backend). Must never crash if unsupported.
    virtual Status Initialize(void* jni_env, int32_t android_api_level) = 0;

    // Installs a Java method hook; returns an opaque cookie via `cookie_out`.
    virtual Status HookMethod(void* jni_env,
                              const JavaMethodSpec& spec,
                              JavaMethodInterceptor interceptor,
                              void** cookie_out) = 0;

    // Removes a previously installed Java method hook.
    virtual Status UnhookMethod(void* jni_env, void* cookie) noexcept = 0;

    virtual void Shutdown(void* jni_env) noexcept = 0;
};

class DAINSLEIF_API ArtEngine {
public:
    explicit ArtEngine(std::unique_ptr<IArtHookBackend> backend);
    ~ArtEngine();

    ArtEngine(const ArtEngine&) = delete;
    ArtEngine& operator=(const ArtEngine&) = delete;

    // Initializes ART hooking with mandatory symbol probing and fail-safe degradation:
    // if Android 15/16 ART symbols are missing or LSPlant initialization fails, ArtEngine
    // marks itself Degraded and preserves Layer 0 + Native Engine without crashing.
    Status Initialize(void* jni_env,
                      int32_t android_api_level,
                      Diagnostics* diagnostics = nullptr);

    void Shutdown(void* jni_env = nullptr) noexcept;

    [[nodiscard]] bool IsActive() const noexcept;
    [[nodiscard]] bool IsDegraded() const noexcept;
    [[nodiscard]] ArtSymbolProbeReport LastProbeReport() const;

    Status HookJavaMethod(void* jni_env,
                          const JavaMethodSpec& spec,
                          JavaMethodInterceptor interceptor,
                          ArtHookHandle* out = nullptr);

    Status UnhookJavaMethod(void* jni_env, uint64_t hook_id) noexcept;
    void UnhookAll(void* jni_env = nullptr) noexcept;

    [[nodiscard]] size_t ActiveHookCount() const;
    [[nodiscard]] bool IsMethodHooked(const JavaMethodSpec& spec) const;

private:
    std::unique_ptr<IArtHookBackend> backend_;
    mutable std::mutex mu_;
    bool active_ = false;
    bool degraded_ = false;
    Diagnostics* diagnostics_ = nullptr;
    ArtSymbolProbeReport last_probe_{};
    uint64_t next_id_ = 1;
    std::map<uint64_t, ArtHookHandle> hooks_by_id_;
    std::map<std::string, uint64_t> key_to_id_;
};

// Returns required ART symbol probe table for the given Android API level (34/35/36+).
DAINSLEIF_API std::vector<std::string> RequiredArtSymbolsForApiLevel(int32_t android_api_level);

// Factory returning real LSPlant backend on Android or safe host stub.
DAINSLEIF_API std::unique_ptr<IArtHookBackend> CreatePlatformArtBackend();

}  // namespace dainsleif
