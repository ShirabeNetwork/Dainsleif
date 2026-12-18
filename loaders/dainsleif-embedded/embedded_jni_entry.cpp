// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Non-Root Embedded Loader Shared Library Entrypoint (libdainsleif_embedded.so)
// Provides JNI_OnLoad, optional constructor auto-init, JNI bridge methods, and C ABI.

#include <cstdlib>
#include <string>
#include <vector>

#include "core/logging/logger.hpp"
#include "core/policy/sha256.hpp"
#include "loaders/common/loader_bootstrap.hpp"
#include "loaders/dainsleif-embedded/embedded_loader.hpp"

#if defined(__ANDROID__)
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>
#include <jni.h>
#endif

namespace {

#if defined(__ANDROID__)

std::string CopyJniString(JNIEnv* env, jstring jstr) {
    if (env == nullptr || jstr == nullptr) return {};
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (chars == nullptr) return {};
    std::string out(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return out;
}

bool ReadAssetBytes(AAssetManager* mgr,
                    const char* asset_path,
                    size_t max_bytes,
                    std::vector<uint8_t>& out) {
    out.clear();
    if (mgr == nullptr || asset_path == nullptr) return false;
    AAsset* asset = AAssetManager_open(mgr, asset_path, AASSET_MODE_BUFFER);
    if (asset == nullptr) return false;

    const off64_t len = AAsset_getLength64(asset);
    if (len < 0 || static_cast<uint64_t>(len) > max_bytes) {
        AAsset_close(asset);
        return false;
    }

    out.resize(static_cast<size_t>(len));
    size_t offset = 0;
    while (offset < out.size()) {
        const int n = AAsset_read(asset, out.data() + offset, out.size() - offset);
        if (n <= 0) {
            AAsset_close(asset);
            out.clear();
            return false;
        }
        offset += static_cast<size_t>(n);
    }
    AAsset_close(asset);
    return true;
}

void TryBootstrapFromApkAssets(JNIEnv* env) {
    if (env == nullptr) return;

    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (env->ExceptionCheck() || at_cls == nullptr) {
        env->ExceptionClear();
        return;
    }
    jmethodID cur_app_mid =
        env->GetStaticMethodID(at_cls, "currentApplication", "()Landroid/app/Application;");
    if (env->ExceptionCheck() || cur_app_mid == nullptr) {
        env->ExceptionClear();
        env->DeleteLocalRef(at_cls);
        return;
    }

    jobject app = env->CallStaticObjectMethod(at_cls, cur_app_mid);
    env->DeleteLocalRef(at_cls);
    if (env->ExceptionCheck() || app == nullptr) {
        env->ExceptionClear();
        return;
    }

    jclass ctx_cls = env->GetObjectClass(app);
    jmethodID get_pkg_mid = env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;");
    jmethodID get_assets_mid =
        env->GetMethodID(ctx_cls, "getAssets", "()Landroid/content/res/AssetManager;");
    env->DeleteLocalRef(ctx_cls);
    if (env->ExceptionCheck() || get_pkg_mid == nullptr || get_assets_mid == nullptr) {
        env->ExceptionClear();
        env->DeleteLocalRef(app);
        return;
    }

    auto jpkg = static_cast<jstring>(env->CallObjectMethod(app, get_pkg_mid));
    jobject jassets = env->CallObjectMethod(app, get_assets_mid);
    env->DeleteLocalRef(app);
    if (env->ExceptionCheck() || jpkg == nullptr || jassets == nullptr) {
        env->ExceptionClear();
        if (jpkg) env->DeleteLocalRef(jpkg);
        if (jassets) env->DeleteLocalRef(jassets);
        return;
    }

    const std::string package_name = CopyJniString(env, jpkg);
    env->DeleteLocalRef(jpkg);

    AAssetManager* mgr = AAssetManager_fromJava(env, jassets);
    std::vector<uint8_t> cfg_bytes;
    const bool has_cfg =
        ReadAssetBytes(mgr, "dainsleif/config.json", dainsleif::kMaxConfigBytes, cfg_bytes);
    if (has_cfg) {
        const std::string_view cfg_json(reinterpret_cast<const char*>(cfg_bytes.data()),
                                        cfg_bytes.size());
        std::vector<dainsleif::CompanionCaBlob> blobs;
        auto pre = dainsleif::ParseConfigJson(cfg_json);
        if (pre.status.ok()) {
            for (const auto& t : pre.config.targets) {
                if (t.package_name != package_name) continue;
                for (const auto& ca : t.trusted_cas) {
                    const std::string norm =
                        dainsleif::NormalizeSha256Fingerprint(ca.sha256_der_hex);
                    if (norm.size() != 64U) continue;
                    const std::string rel = "dainsleif/certs/" + norm + ".der";
                    std::vector<uint8_t> der;
                    if (ReadAssetBytes(mgr, rel.c_str(), dainsleif::kMaxCertDerBytes, der) &&
                        !der.empty()) {
                        blobs.push_back(dainsleif::CompanionCaBlob{norm, std::move(der)});
                    }
                }
            }
        }

        dainsleif::EmbeddedLoadOptions opts;
        opts.package_name = package_name;
        opts.network_security_config_present = true;
        opts.jni_env = env;
        opts.android_api_level = dainsleif::DetectRuntimeAndroidApiLevel();

        std::string err;
        dainsleif::Status st = dainsleif::EmbeddedLoader::InitializeFromJson(
            dainsleif::LoaderBootstrap::Global(), std::move(opts), cfg_json, blobs, &err);
        if (!st.ok()) {
            dainsleif::Logger::Instance().Warn(
                "loader.embedded", "JNI_OnLoad asset bootstrap degraded/skipped: " + err);
        }
    }

    env->DeleteLocalRef(jassets);
}

#endif  // defined(__ANDROID__)

// Optional ELF constructor for DT_NEEDED embedded usage when controlled config dir is explicitly
// configured via DAINSLEIF_EMBEDDED_CONFIG_DIR. Remains a safe no-op by default.
__attribute__((constructor)) void DainsleifEmbeddedConstructor() {
    const char* env_dir = std::getenv("DAINSLEIF_EMBEDDED_CONFIG_DIR");
    if (env_dir == nullptr || env_dir[0] == '\0') {
        return;
    }
    if (dainsleif::LoaderBootstrap::Global().State() != dainsleif::LifecycleState::Uninitialized) {
        return;
    }

    dainsleif::EmbeddedLoadOptions opts;
    opts.package_name = dainsleif::EmbeddedLoader::DetectCurrentProcessPackage();
    opts.config_dir = env_dir;
    opts.network_security_config_present = true;
    opts.android_api_level = dainsleif::DetectRuntimeAndroidApiLevel();

    std::string err;
    dainsleif::Status st = dainsleif::EmbeddedLoader::InitializeFromDirectory(
        dainsleif::LoaderBootstrap::Global(), std::move(opts), &err);
    if (!st.ok()) {
        dainsleif::Logger::Instance().Warn(
            "loader.embedded", "constructor auto-init skipped/failed safely: " + err);
    }
}

}  // namespace

extern "C" {

int32_t dainsleif_embedded_init_from_json(const char* package_name,
                                          const char* config_json,
                                          int32_t has_network_security_config,
                                          void* jni_env,
                                          int32_t android_api_level) {
    if (config_json == nullptr) {
        return static_cast<int32_t>(dainsleif::ErrorCode::InvalidArgument);
    }
    dainsleif::EmbeddedLoadOptions opts;
    opts.package_name = package_name ? package_name : "";
    opts.network_security_config_present = (has_network_security_config != 0);
    opts.jni_env = jni_env;
    opts.android_api_level = android_api_level;

    std::string err;
    dainsleif::Status st = dainsleif::EmbeddedLoader::InitializeFromJson(
        dainsleif::LoaderBootstrap::Global(), std::move(opts), config_json, {}, &err);
    return static_cast<int32_t>(st.code);
}

int32_t dainsleif_embedded_init_from_dir(const char* package_name,
                                         const char* config_dir,
                                         int32_t has_network_security_config,
                                         void* jni_env,
                                         int32_t android_api_level) {
    if (config_dir == nullptr) {
        return static_cast<int32_t>(dainsleif::ErrorCode::InvalidArgument);
    }
    dainsleif::EmbeddedLoadOptions opts;
    opts.package_name = package_name ? package_name : "";
    opts.config_dir = config_dir;
    opts.network_security_config_present = (has_network_security_config != 0);
    opts.jni_env = jni_env;
    opts.android_api_level = android_api_level;

    std::string err;
    dainsleif::Status st = dainsleif::EmbeddedLoader::InitializeFromDirectory(
        dainsleif::LoaderBootstrap::Global(), std::move(opts), &err);
    return static_cast<int32_t>(st.code);
}

void dainsleif_embedded_disable(void) {
    dainsleif::LoaderBootstrap::Global().Disable();
}

void dainsleif_embedded_rollback(void) {
    dainsleif::LoaderBootstrap::Global().Rollback();
}

uint32_t dainsleif_embedded_get_state(void) {
    return static_cast<uint32_t>(dainsleif::LoaderBootstrap::Global().State());
}

#if defined(__ANDROID__)

DAINSLEIF_API jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    if (vm == nullptr) {
        return JNI_ERR;
    }
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        return JNI_ERR;
    }

    if (dainsleif::LoaderBootstrap::Global().State() == dainsleif::LifecycleState::Uninitialized) {
        TryBootstrapFromApkAssets(env);
    }
    return JNI_VERSION_1_6;
}

DAINSLEIF_API jint JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeInitFromJson(
    JNIEnv* env,
    jclass clazz,
    jstring j_package_name,
    jstring j_config_json,
    jboolean j_has_nsc) {
    (void)clazz;
    const std::string pkg = CopyJniString(env, j_package_name);
    const std::string cfg = CopyJniString(env, j_config_json);
    return dainsleif_embedded_init_from_json(pkg.c_str(), cfg.c_str(),
                                             j_has_nsc ? 1 : 0, env,
                                             dainsleif::DetectRuntimeAndroidApiLevel());
}

DAINSLEIF_API jint JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeInitFromDir(
    JNIEnv* env,
    jclass clazz,
    jstring j_package_name,
    jstring j_config_dir,
    jboolean j_has_nsc) {
    (void)clazz;
    const std::string pkg = CopyJniString(env, j_package_name);
    const std::string dir = CopyJniString(env, j_config_dir);
    return dainsleif_embedded_init_from_dir(pkg.c_str(), dir.c_str(),
                                            j_has_nsc ? 1 : 0, env,
                                            dainsleif::DetectRuntimeAndroidApiLevel());
}

DAINSLEIF_API void JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeDisable(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    dainsleif_embedded_disable();
}

DAINSLEIF_API void JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeRollback(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    dainsleif_embedded_rollback();
}

DAINSLEIF_API jint JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeGetState(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    return static_cast<jint>(dainsleif_embedded_get_state());
}

DAINSLEIF_API jstring JNICALL
Java_org_dainsleif_embedded_DainsleifEmbedded_nativeGetDiagnosticsJson(JNIEnv* env, jclass clazz) {
    (void)clazz;
    const std::string summary =
        dainsleif::LoaderBootstrap::Global().Runtime().GetDiagnostics().ExportSummaryJson();
    return env->NewStringUTF(summary.c_str());
}

#endif  // defined(__ANDROID__)

}  // extern "C"
