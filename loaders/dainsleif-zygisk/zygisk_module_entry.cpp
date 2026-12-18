// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Zygisk API v4 Shared Library Entrypoint (libdainsleif_zygisk.so)

#include <unistd.h>

#include <string>

#include "core/logging/logger.hpp"
#include "loaders/common/loader_bootstrap.hpp"
#include "loaders/dainsleif-zygisk/companion_server.hpp"
#include "loaders/dainsleif-zygisk/zygisk_api_v4.hpp"
#include "loaders/dainsleif-zygisk/zygisk_loader.hpp"

namespace {

std::string CopyJniString(JNIEnv* env, jstring jstr) {
#if defined(__ANDROID__)
    if (env == nullptr || jstr == nullptr) {
        return {};
    }
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (chars == nullptr) {
        return {};
    }
    std::string result(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return result;
#else
    (void)env;
    (void)jstr;
    return {};
#endif
}

class DainsleifZygiskModule final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        if (api_ == nullptr || args == nullptr) {
            return;
        }

        dainsleif::ZygiskProcessInfo proc;
        proc.uid = static_cast<uint32_t>(args->uid);
        proc.pid = static_cast<uint32_t>(::getpid());
        proc.is_child_zygote = (args->is_child_zygote != nullptr && *args->is_child_zygote != 0);
        proc.nice_name = CopyJniString(env_, args->nice_name);
        proc.app_data_dir = CopyJniString(env_, args->app_data_dir);

        // Connect to Root Companion BEFORE entering untrusted_app / isolatedProcess SELinux.
        const int companion_fd = api_->connectCompanion();
        const auto decision = controller_.HandlePreAppSpecialize(proc, companion_fd);
        if (companion_fd >= 0) {
            ::close(companion_fd);
        }

        // Unload library cleanly from untargeted processes (zero overhead, zero hook surface).
        if (decision.request_dlclose) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* args) override {
        (void)args;
        if (!controller_.LastDecision().should_activate) {
            return;
        }

        std::string err;
        dainsleif::Status st = controller_.HandlePostAppSpecialize(
            dainsleif::LoaderBootstrap::Global(), env_, dainsleif::DetectRuntimeAndroidApiLevel(),
            nullptr, nullptr, &err);
        if (!st.ok()) {
            dainsleif::Logger::Instance().Error(
                "loader.zygisk", "postAppSpecialize bootstrap failed safely: " + err);
        }
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs* args) override {
        (void)args;
        // Dainsleif NEVER hooks system_server.
        controller_.Reset();
        if (api_ != nullptr) {
            api_->setOption(zygisk::Option::DLCLOSE_MODULE_LIBRARY);
        }
    }

private:
    zygisk::Api* api_ = nullptr;
    JNIEnv* env_ = nullptr;
    dainsleif::ZygiskLoaderController controller_;
};

void DainsleifZygiskCompanionHandler(int client_fd) {
    dainsleif::CompanionServerOptions opts;
    opts.config_dir = "/data/adb/dainsleif";
    opts.require_root_owner = true;
    opts.enforce_peer_cred = true;
    opts.allow_zygote_peer_uid = true;

    dainsleif::CompanionServer server(std::move(opts));
    (void)server.HandleClientFd(client_fd);
    // Zygisk closes client_fd on return, or companion closes cleanly; leave close to caller?
    // Per Zygisk API v4 spec, the companion handler owns and must close `client_fd`.
    if (client_fd >= 0) {
        ::close(client_fd);
    }
}

}  // namespace

REGISTER_ZYGISK_MODULE(DainsleifZygiskModule)
REGISTER_ZYGISK_COMPANION(DainsleifZygiskCompanionHandler)
