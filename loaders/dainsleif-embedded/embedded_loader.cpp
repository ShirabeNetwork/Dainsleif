// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Non-Root Embedded Loader implementation

#include "loaders/dainsleif-embedded/embedded_loader.hpp"

#include <fstream>
#include <utility>

#include "core/logging/logger.hpp"
#include "core/policy/sha256.hpp"
#include "loaders/dainsleif-zygisk/companion_server.hpp"

namespace dainsleif {

namespace {

std::string JoinPath(const std::string& base, const std::string& rel) {
    if (base.empty()) return rel;
    if (base.back() == '/') return base + rel;
    return base + "/" + rel;
}

bool HasPrefix(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool ContainsPathTraversal(std::string_view p) noexcept {
    size_t pos = 0;
    while (pos <= p.size()) {
        const size_t slash = p.find('/', pos);
        const std::string_view seg =
            (slash == std::string_view::npos) ? p.substr(pos) : p.substr(pos, slash - pos);
        if (seg == "..") {
            return true;
        }
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }
    return false;
}

bool IsSafeFilename(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == "..") return false;
    return name.find('/') == std::string_view::npos &&
           name.find('\\') == std::string_view::npos &&
           name.find('\0') == std::string_view::npos;
}

}  // namespace

bool EmbeddedLoader::IsAllowedConfigDirectory(std::string_view dir_path) noexcept {
    if (dir_path.empty() || dir_path.front() != '/' || dir_path.size() > 1024U) {
        return false;
    }
    if (dir_path.find('\0') != std::string_view::npos || ContainsPathTraversal(dir_path)) {
        return false;
    }
    // Strictly forbid untrusted shared/world-accessible directories on Android.
    for (std::string_view forbidden : {
             std::string_view("/data/local/tmp"),
             std::string_view("/sdcard"),
             std::string_view("/storage"),
             std::string_view("/mnt/sdcard"),
             std::string_view("/data/adb"),
         }) {
        if (dir_path == forbidden ||
            (HasPrefix(dir_path, forbidden) && dir_path.size() > forbidden.size() &&
             dir_path[forbidden.size()] == '/')) {
            return false;
        }
    }
    return true;
}

std::string EmbeddedLoader::DetectCurrentProcessPackage() {
#if defined(__linux__) || defined(__ANDROID__)
    std::ifstream ifs("/proc/self/cmdline", std::ios::binary);
    if (!ifs.is_open()) {
        return {};
    }
    std::string cmdline;
    std::getline(ifs, cmdline, '\0');
    return ExtractBasePackageName(cmdline, {});
#else
    return {};
#endif
}

Status EmbeddedLoader::InitializeFromJson(LoaderBootstrap& bootstrap,
                                          EmbeddedLoadOptions options,
                                          std::string_view config_json,
                                          const std::vector<CompanionCaBlob>& ca_blobs,
                                          std::string* error_out) {
    if (options.package_name.empty()) {
        options.package_name = DetectCurrentProcessPackage();
    }
    if (!IsValidPackageName(options.package_name)) {
        if (error_out) *error_out = "invalid or undetectable package_name for embedded loader";
        return Status::Error(ErrorCode::InvalidArgument, "invalid package_name");
    }

    ConfigParseResult parsed = ParseConfigJson(config_json);
    if (!parsed.status.ok()) {
        if (error_out) *error_out = parsed.error_message;
        return parsed.status;
    }

    if (!ca_blobs.empty()) {
        Status ca_st = AttachVerifiedCaBlobs(parsed.config, ca_blobs, error_out);
        if (!ca_st.ok()) {
            return ca_st;
        }
        Status reval = ValidateConfig(parsed.config, error_out);
        if (!reval.ok()) {
            return reval;
        }
    }

    // Least-privilege package binding: only retain rule matching this host APK.
    DainsleifConfig filtered = parsed.config.FilterForPackage(options.package_name);
    filtered.deployment_mode = DeploymentMode::NonRootEmbedded;

    LoaderBootstrapRequest req;
    req.package_name = options.package_name;
    req.deployment_mode = DeploymentMode::NonRootEmbedded;
    req.layer0_state = options.network_security_config_present
                           ? Layer0State::NetworkSecurityConfigInjected
                           : Layer0State::Unavailable;
    req.isolated_process = false;
    req.jni_env = options.jni_env;
    req.android_api_level = options.android_api_level;
    req.custom_native_backend = std::move(options.custom_native_backend);
    req.custom_art_backend = std::move(options.custom_art_backend);

    return bootstrap.InitializeAndStart(std::move(filtered), std::move(req), error_out);
}

Status EmbeddedLoader::InitializeFromDirectory(LoaderBootstrap& bootstrap,
                                               EmbeddedLoadOptions options,
                                               std::string* error_out) {
    if (!IsAllowedConfigDirectory(options.config_dir)) {
        if (error_out) {
            *error_out = "embedded config directory is forbidden or unsafe: " + options.config_dir;
        }
        return Status::Error(ErrorCode::SecurityPolicyViolation,
                             "forbidden embedded config directory");
    }
    if (!IsSafeFilename(options.config_filename)) {
        if (error_out) *error_out = "unsafe embedded config filename";
        return Status::Error(ErrorCode::InvalidArgument, "unsafe config filename");
    }

    const std::string cfg_path = JoinPath(options.config_dir, options.config_filename);
    std::vector<uint8_t> raw_cfg;
    Status read_st = ReadControlledFile(cfg_path, kMaxConfigBytes, /*require_root_owner=*/false,
                                        raw_cfg, error_out);
    if (!read_st.ok()) {
        return read_st;
    }

    const std::string_view cfg_json(reinterpret_cast<const char*>(raw_cfg.data()), raw_cfg.size());

    // Pre-parse to discover declared CA SHA-256 digests and load matching DER blobs if present.
    ConfigParseResult pre = ParseConfigJson(cfg_json);
    if (!pre.status.ok()) {
        if (error_out) *error_out = pre.error_message;
        return pre.status;
    }

    std::vector<CompanionCaBlob> ca_blobs;
    if (!options.certs_subdir.empty() && IsSafeFilename(options.certs_subdir)) {
        const std::string certs_dir = JoinPath(options.config_dir, options.certs_subdir);
        for (const auto& target : pre.config.targets) {
            if (!options.package_name.empty() && target.package_name != options.package_name) {
                continue;
            }
            for (const auto& ca : target.trusted_cas) {
                const std::string norm = NormalizeSha256Fingerprint(ca.sha256_der_hex);
                if (norm.size() != 64U) continue;
                const std::string cert_path = JoinPath(certs_dir, norm + ".der");
                std::vector<uint8_t> der_bytes;
                if (!ReadControlledFile(cert_path, kMaxCertDerBytes, /*require_root_owner=*/false,
                                        der_bytes)
                         .ok()) {
                    continue;
                }
                if (der_bytes.empty()) continue;
                if (!ConstantTimeEquals(ComputeSha256Hex(der_bytes), norm)) {
                    if (error_out) {
                        *error_out = "embedded CA DER file SHA-256 mismatch: " + norm;
                    }
                    return Status::Error(ErrorCode::SecurityPolicyViolation,
                                         "embedded CA DER digest mismatch");
                }
                ca_blobs.push_back(CompanionCaBlob{norm, std::move(der_bytes)});
            }
        }
    }

    return InitializeFromJson(bootstrap, std::move(options), cfg_json, ca_blobs, error_out);
}

}  // namespace dainsleif
