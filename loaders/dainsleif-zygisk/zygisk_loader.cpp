// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Zygisk Loader Controller implementation

#include "loaders/dainsleif-zygisk/zygisk_loader.hpp"

#include <utility>

#include "adapters/webview/webview_adapter.hpp"
#include "core/logging/logger.hpp"
#include "loaders/dainsleif-zygisk/companion_protocol.hpp"

namespace dainsleif {

PreSpecializeDecision ZygiskLoaderController::HandlePreAppSpecialize(
    const ZygiskProcessInfo& proc,
    int companion_fd,
    int timeout_ms) {
    decision_ = PreSpecializeDecision{};
    decision_.should_activate = false;
    decision_.request_dlclose = true;

    const bool is_isolated =
        proc.is_child_zygote || WebViewAdapter::IsIsolatedProcessUid(proc.uid) ||
        proc.nice_name.find(":sandboxed_process") != std::string::npos;
    decision_.isolated_process = is_isolated;

    const std::string base_pkg = ExtractBasePackageName(proc.nice_name, proc.app_data_dir);
    if (base_pkg.empty()) {
        decision_.detail = "non-app or invalid package name; requesting dlclose";
        return decision_;
    }
    decision_.resolved_package = base_pkg;

    if (companion_fd < 0) {
        decision_.detail = "companion socket unavailable; requesting safe dlclose";
        Logger::Instance().Warn("loader.zygisk", decision_.detail);
        return decision_;
    }

    CompanionPolicyRequest req;
    req.uid = proc.uid;
    req.pid = proc.pid;
    req.isolated_process = is_isolated;
    req.process_name = proc.nice_name;
    req.package_name = base_pkg;
    req.app_data_dir = proc.app_data_dir;

    CompanionPolicyResponse resp;
    std::string proto_err;
    Status st = RequestPolicyFromCompanion(companion_fd, req, resp, timeout_ms, &proto_err);
    if (!st.ok()) {
        decision_.detail = "companion IPC failed: " + proto_err;
        Logger::Instance().Warn("loader.zygisk", decision_.detail);
        return decision_;
    }

    if (resp.type == CompanionMsgType::ResponseNotTargeted) {
        decision_.detail = "package '" + base_pkg + "' not targeted; requesting dlclose";
        return decision_;
    }

    if (resp.type == CompanionMsgType::ResponseError) {
        decision_.detail = "companion returned error: " + resp.error_reason;
        Logger::Instance().Warn("loader.zygisk", decision_.detail);
        return decision_;
    }

    if (resp.type != CompanionMsgType::ResponsePolicy) {
        decision_.detail = "unexpected companion response type; requesting dlclose";
        return decision_;
    }

    ConfigParseResult parsed = ParseConfigJson(resp.config_json);
    if (!parsed.status.ok()) {
        decision_.detail = "invalid config JSON delivered by companion: " + parsed.error_message;
        Logger::Instance().Error("loader.zygisk", decision_.detail);
        return decision_;
    }

    std::string ca_err;
    Status ca_st = AttachVerifiedCaBlobs(parsed.config, resp.ca_blobs, &ca_err);
    if (!ca_st.ok()) {
        decision_.detail = "companion CA DER verification failed: " + ca_err;
        Logger::Instance().Error("loader.zygisk", decision_.detail);
        return decision_;
    }

    // Re-validate after attaching binary DER blobs (verifies DER digest integrity).
    std::string val_err;
    Status val_st = ValidateConfig(parsed.config, &val_err);
    if (!val_st.ok()) {
        decision_.detail = "post-attachment config validation failed: " + val_err;
        Logger::Instance().Error("loader.zygisk", decision_.detail);
        return decision_;
    }

    // Verify delivered least-privilege config actually targets our resolved package.
    DainsleifConfig filtered = parsed.config.FilterForPackage(base_pkg);
    if (filtered.targets.empty() || !filtered.enabled) {
        decision_.detail = "delivered config does not target current package; requesting dlclose";
        return decision_;
    }

    if ((resp.flags & kCompanionFlagLayer0ApexCa) != 0U) {
        decision_.layer0_state = Layer0State::ApexSystemCaMounted;
    } else if ((resp.flags & kCompanionFlagLayer0LegacyCa) != 0U) {
        decision_.layer0_state = Layer0State::LegacySystemCaMounted;
    } else {
        decision_.layer0_state = Layer0State::Unavailable;
    }

    decision_.delivered_config = std::move(filtered);
    decision_.should_activate = true;
    decision_.request_dlclose = false;
    decision_.detail = "policy pre-delivered from Root Companion for " + base_pkg;
    return decision_;
}

Status ZygiskLoaderController::HandlePostAppSpecialize(
    LoaderBootstrap& bootstrap,
    void* jni_env,
    int32_t android_api_level,
    std::unique_ptr<INativeHookBackend> custom_native_backend,
    std::unique_ptr<IArtHookBackend> custom_art_backend,
    std::string* error_out) {
    if (!decision_.should_activate) {
        return Status::Ok();
    }

    LoaderBootstrapRequest req;
    req.package_name = decision_.resolved_package;
    req.deployment_mode = DeploymentMode::RootZygisk;
    req.layer0_state = decision_.layer0_state;
    req.isolated_process = decision_.isolated_process;
    req.jni_env = jni_env;
    req.android_api_level = android_api_level;
    req.custom_native_backend = std::move(custom_native_backend);
    req.custom_art_backend = std::move(custom_art_backend);

    return bootstrap.InitializeAndStart(decision_.delivered_config, std::move(req), error_out);
}

void ZygiskLoaderController::Reset() noexcept {
    decision_ = PreSpecializeDecision{};
}

}  // namespace dainsleif
