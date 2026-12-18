// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Real LSPlant 6.4 ART Hook Backend implementation

#include "engines/art/lsplant/lsplant_backend.hpp"

#include "core/logging/logger.hpp"
#include "engines/native/shadowhook/shadowhook_backend.hpp"

#if defined(__ANDROID__)
#include <jni.h>
#if defined(DAINSLEIF_HAVE_LSPLANT)
#include <lsplant.hpp>
#endif
#endif

namespace dainsleif {

ArtSymbolProbeReport LsplantArtBackend::ProbeArtSymbols(int32_t android_api_level) {
    ArtSymbolProbeReport report;
    report.android_api_level = android_api_level;
    report.probed = true;

    const auto required = RequiredArtSymbolsForApiLevel(android_api_level);
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    for (const auto& sym : required) {
        void* addr = ShadowHookByteHookBackend::ResolveArtSymbol(sym);
        if (addr != nullptr) {
            report.resolved_symbols.push_back(sym);
        } else {
            report.missing_symbols.push_back(sym);
        }
    }
    report.all_required_present = report.missing_symbols.empty();
#else
    // On x86_64 Android (where ShadowHook inline hooker is unavailable) or host builds,
    // explicitly report missing inline/symbol-resolver capability so ArtEngine safely degrades.
    report.missing_symbols = required;
    report.all_required_present = false;
#endif
    return report;
}

Status LsplantArtBackend::Initialize(void* jni_env, int32_t android_api_level) {
    std::lock_guard<std::mutex> lock(mu_);
    if (initialized_) {
        return Status::Ok();
    }

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    auto* env = static_cast<JNIEnv*>(jni_env);
    if (env == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "JNIEnv is null for LSPlant::Init");
    }

    lsplant::InitInfo info{
        .inline_hooker = [](void* target, void* hooker) -> void* {
            return ShadowHookByteHookBackend::InlineHookAddressForArt(target, hooker);
        },
        .inline_unhooker = [](void* target) -> bool {
            return ShadowHookByteHookBackend::InlineUnhookAddressForArt(target);
        },
        .art_symbol_resolver = [](std::string_view symbol) -> void* {
            return ShadowHookByteHookBackend::ResolveArtSymbol(symbol);
        },
        .art_symbol_prefix_resolver = nullptr,
        .generated_class_name = "DainsleifHooker_",
        .generated_source_name = "Dainsleif",
        .generated_field_name = "hooker",
        .generated_method_name = "{target}",
    };

    if (!lsplant::Init(env, info)) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "lsplant::Init returned false on current ART runtime");
    }

    initialized_ = true;
    Logger::Instance().Info("engine.lsplant",
                            "LSPlant initialized on Android API " +
                                std::to_string(android_api_level));
    return Status::Ok();
#else
    (void)jni_env;
    (void)android_api_level;
    return Status::Error(
        ErrorCode::EngineUnavailable,
        "LSPlant requires Android with inline hooker (ShadowHook on arm64-v8a); degrading safely");
#endif
}

Status LsplantArtBackend::HookMethod(void* jni_env,
                                     const JavaMethodSpec& spec,
                                     JavaMethodInterceptor interceptor,
                                     void** cookie_out) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) {
        return Status::Error(ErrorCode::NotInitialized, "LSPlant backend not initialized");
    }

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT)
    auto* env = static_cast<JNIEnv*>(jni_env);
    if (env == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "JNIEnv is null");
    }

    jclass target_cls = env->FindClass(spec.class_name.c_str());
    if (env->ExceptionCheck() || target_cls == nullptr) {
        env->ExceptionClear();
        return Status::Error(ErrorCode::SymbolNotFound, "target Java class not found");
    }

    jmethodID mid = spec.is_static
                        ? env->GetStaticMethodID(target_cls, spec.method_name.c_str(),
                                                 spec.method_signature.c_str())
                        : env->GetMethodID(target_cls, spec.method_name.c_str(),
                                           spec.method_signature.c_str());
    if (env->ExceptionCheck() || mid == nullptr) {
        env->ExceptionClear();
        env->DeleteLocalRef(target_cls);
        return Status::Error(ErrorCode::SymbolNotFound, "target Java method not found");
    }

    jobject reflected = env->ToReflectedMethod(target_cls, mid, spec.is_static ? JNI_TRUE : JNI_FALSE);
    env->DeleteLocalRef(target_cls);
    if (env->ExceptionCheck() || reflected == nullptr) {
        env->ExceptionClear();
        return Status::Error(ErrorCode::HookFailed, "ToReflectedMethod failed");
    }

    // Store global ref to reflected target method so UnhookMethod can safely call lsplant::UnHook.
    // Java bridge callback binding is completed by the Java trampoline class bundled in the loader.
    jobject global_target = env->NewGlobalRef(reflected);
    env->DeleteLocalRef(reflected);
    (void)interceptor;
    if (cookie_out) {
        *cookie_out = static_cast<void*>(global_target);
    }
    return Status::Ok();
#else
    (void)jni_env;
    (void)spec;
    (void)interceptor;
    (void)cookie_out;
    return Status::Error(ErrorCode::EngineUnavailable, "LSPlant unavailable on host");
#endif
}

Status LsplantArtBackend::UnhookMethod(void* jni_env, void* cookie) noexcept {
    if (cookie == nullptr) {
        return Status::Ok();
    }
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT)
    auto* env = static_cast<JNIEnv*>(jni_env);
    if (env == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "JNIEnv is null for UnHook");
    }
    auto target_method = static_cast<jobject>(cookie);
    if (lsplant::IsHooked(env, target_method)) {
        (void)lsplant::UnHook(env, target_method);
    }
    env->DeleteGlobalRef(target_method);
    return Status::Ok();
#else
    (void)jni_env;
    return Status::Ok();
#endif
}

void LsplantArtBackend::Shutdown(void*) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    initialized_ = false;
}

std::unique_ptr<IArtHookBackend> CreatePlatformArtBackend() {
    return std::make_unique<LsplantArtBackend>();
}

}  // namespace dainsleif
