// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Root Companion Server implementation

#include "loaders/dainsleif-zygisk/companion_server.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "adapters/webview/webview_adapter.hpp"
#include "core/logging/logger.hpp"
#include "core/policy/sha256.hpp"

namespace dainsleif {

namespace {

std::string JoinPath(const std::string& base, const std::string& rel) {
    if (base.empty()) return rel;
    if (base.back() == '/') return base + rel;
    return base + "/" + rel;
}

bool IsSafeSingleFilename(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == "..") return false;
    return name.find('/') == std::string_view::npos &&
           name.find('\\') == std::string_view::npos &&
           name.find('\0') == std::string_view::npos;
}

std::string TrimAscii(std::string_view sv) {
    size_t b = 0;
    while (b < sv.size() && (sv[b] == ' ' || sv[b] == '\t' || sv[b] == '\r' || sv[b] == '\n')) {
        ++b;
    }
    size_t e = sv.size();
    while (e > b && (sv[e - 1] == ' ' || sv[e - 1] == '\t' || sv[e - 1] == '\r' ||
                     sv[e - 1] == '\n')) {
        --e;
    }
    return std::string(sv.substr(b, e - b));
}

}  // namespace

SocketPeerCredentials ReadSocketPeerCredentials(int fd) noexcept {
    SocketPeerCredentials creds{};
    if (fd < 0) return creds;

#if defined(SO_PEERCRED)
    struct ucred uc{};
    socklen_t len = sizeof(uc);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &len) == 0 && len == sizeof(uc)) {
        creds.available = true;
        creds.uid = static_cast<uint32_t>(uc.uid);
        creds.gid = static_cast<uint32_t>(uc.gid);
        creds.pid = static_cast<uint32_t>(uc.pid);
    }
#elif defined(__APPLE__)
    uid_t euid = 0;
    gid_t egid = 0;
    if (::getpeereid(fd, &euid, &egid) == 0) {
        creds.available = true;
        creds.uid = static_cast<uint32_t>(euid);
        creds.gid = static_cast<uint32_t>(egid);
#if defined(LOCAL_PEERPID)
        pid_t pid = 0;
        socklen_t pid_len = sizeof(pid);
        if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &pid_len) == 0) {
            creds.pid = static_cast<uint32_t>(pid);
        }
#endif
    }
#endif
    return creds;
}

Status ReadControlledFile(const std::string& path,
                          size_t max_bytes,
                          bool require_root_owner,
                          std::vector<uint8_t>& out_bytes,
                          std::string* error_out) {
    out_bytes.clear();
    auto fail = [&](ErrorCode code, const char* msg) -> Status {
        if (error_out) *error_out = msg;
        return Status::Error(code, msg);
    };

    if (path.empty()) {
        return fail(ErrorCode::InvalidArgument, "empty file path");
    }

    struct stat lst{};
    if (::lstat(path.c_str(), &lst) != 0) {
        return fail(ErrorCode::IoError, "controlled file does not exist or cannot be stat'd");
    }
    if (S_ISLNK(lst.st_mode)) {
        return fail(ErrorCode::SecurityPolicyViolation, "symlinks are forbidden for controlled files");
    }
    if (!S_ISREG(lst.st_mode)) {
        return fail(ErrorCode::SecurityPolicyViolation, "controlled path is not a regular file");
    }
    if ((lst.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        return fail(ErrorCode::SecurityPolicyViolation,
                    "controlled file must not be group-writable or world-writable");
    }
    if (require_root_owner && lst.st_uid != 0U) {
        return fail(ErrorCode::SecurityPolicyViolation, "controlled file must be owned by root");
    }
    if (lst.st_size < 0 || static_cast<size_t>(lst.st_size) > max_bytes) {
        return fail(ErrorCode::SizeLimitExceeded, "controlled file exceeds strict size cap");
    }

    int open_flags = O_RDONLY | O_CLOEXEC;
#if defined(O_NOFOLLOW)
    open_flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) {
        return fail(ErrorCode::IoError, "failed to open controlled file");
    }

    struct stat fst{};
    if (::fstat(fd, &fst) != 0) {
        ::close(fd);
        return fail(ErrorCode::IoError, "fstat failed on controlled file");
    }

    // TOCTOU defense: verify opened inode matches lstat inode and re-check security invariants.
    if (fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino || !S_ISREG(fst.st_mode) ||
        (fst.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        (require_root_owner && fst.st_uid != 0U)) {
        ::close(fd);
        return fail(ErrorCode::SecurityPolicyViolation,
                    "controlled file failed TOCTOU or permission verification");
    }
    if (fst.st_size < 0 || static_cast<size_t>(fst.st_size) > max_bytes) {
        ::close(fd);
        return fail(ErrorCode::SizeLimitExceeded, "controlled file grew beyond size cap");
    }

    out_bytes.reserve(static_cast<size_t>(fst.st_size));
    uint8_t chunk[4096];
    for (;;) {
        const ssize_t n = ::read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            out_bytes.clear();
            return fail(ErrorCode::IoError, "read failed on controlled file");
        }
        if (n == 0) break;
        if (out_bytes.size() + static_cast<size_t>(n) > max_bytes) {
            ::close(fd);
            out_bytes.clear();
            return fail(ErrorCode::SizeLimitExceeded, "file content exceeded strict read cap");
        }
        out_bytes.insert(out_bytes.end(), chunk, chunk + n);
    }

    ::close(fd);
    return Status::Ok();
}

CompanionServer::CompanionServer(CompanionServerOptions options)
    : options_(std::move(options)) {}

uint16_t CompanionServer::DetectLayer0Flags() const {
    if (options_.state_subdir.empty()) {
        return kCompanionFlagNone;
    }
    const std::string marker_path =
        JoinPath(JoinPath(options_.config_dir, options_.state_subdir), "layer0_mode");
    std::vector<uint8_t> marker_bytes;
    if (ReadControlledFile(marker_path, 256U, options_.require_root_owner, marker_bytes).ok()) {
        const std::string mode = TrimAscii(std::string_view(
            reinterpret_cast<const char*>(marker_bytes.data()), marker_bytes.size()));
        if (mode == "apex_system_ca") {
            return kCompanionFlagLayer0ApexCa;
        }
        if (mode == "legacy_system_ca") {
            return kCompanionFlagLayer0LegacyCa;
        }
    }
    return kCompanionFlagNone;
}

void CompanionServer::LoadMatchingCaBlobs(const TargetPolicy& target,
                                          std::vector<CompanionCaBlob>& out_blobs) const {
    if (options_.certs_subdir.empty()) {
        return;
    }
    const std::string certs_dir = JoinPath(options_.config_dir, options_.certs_subdir);
    for (const auto& ca : target.trusted_cas) {
        const std::string norm = NormalizeSha256Fingerprint(ca.sha256_der_hex);
        if (norm.size() != 64U) continue;
        const std::string filename = norm + ".der";
        if (!IsSafeSingleFilename(filename)) continue;

        std::vector<uint8_t> der_bytes;
        std::string err;
        const std::string cert_path = JoinPath(certs_dir, filename);
        if (!ReadControlledFile(cert_path, kMaxCertDerBytes, options_.require_root_owner,
                                der_bytes, &err)
                 .ok()) {
            // Optional DER file missing is fine (fingerprint-only policy still works).
            continue;
        }
        if (der_bytes.empty()) continue;

        // Cryptographic integrity check: only deliver DER bytes matching declared SHA-256.
        const std::string computed = ComputeSha256Hex(der_bytes);
        if (!ConstantTimeEquals(computed, norm)) {
            Logger::Instance().Warn(
                "zygisk.companion",
                "skipping CA DER file whose SHA-256 does not match filename: " + filename);
            continue;
        }

        out_blobs.push_back(CompanionCaBlob{norm, std::move(der_bytes)});
    }
}

CompanionPolicyResponse CompanionServer::EvaluateRequest(
    const CompanionPolicyRequest& req,
    const SocketPeerCredentials* peer_cred) const {
    CompanionPolicyResponse resp;

    // 1. Validate socket peer credentials when available & enforced.
    if (options_.enforce_peer_cred && peer_cred != nullptr && peer_cred->available) {
        const bool is_zygote_peer = options_.allow_zygote_peer_uid && peer_cred->uid == 0U;
        if (!is_zygote_peer && peer_cred->uid != req.uid) {
            resp.type = CompanionMsgType::ResponseError;
            resp.error_code = ErrorCode::SecurityPolicyViolation;
            resp.error_reason = "peer UID mismatch";
            return resp;
        }
    }

    // 2. Resolve canonical target package (supports WebView isolatedProcess subprocess names).
    std::string resolved_pkg;
    if (IsValidPackageName(req.package_name)) {
        resolved_pkg = req.package_name;
    } else {
        resolved_pkg = ExtractBasePackageName(req.process_name, req.app_data_dir);
    }

    if (resolved_pkg.empty()) {
        // Untargetable / non-app process (e.g., system_server or invalid process name).
        resp.type = CompanionMsgType::ResponseNotTargeted;
        return resp;
    }

    // 3. Load and verify master config from controlled root directory.
    if (!IsSafeSingleFilename(options_.config_filename)) {
        resp.type = CompanionMsgType::ResponseError;
        resp.error_code = ErrorCode::InvalidConfig;
        resp.error_reason = "unsafe config filename";
        return resp;
    }

    const std::string cfg_path = JoinPath(options_.config_dir, options_.config_filename);
    std::vector<uint8_t> raw_cfg;
    std::string io_err;
    Status read_st = ReadControlledFile(cfg_path, kMaxConfigBytes, options_.require_root_owner,
                                        raw_cfg, &io_err);
    if (!read_st.ok()) {
        if (read_st.code == ErrorCode::IoError) {
            // No config deployed yet -> secure-by-default: treat as not targeted.
            resp.type = CompanionMsgType::ResponseNotTargeted;
            return resp;
        }
        resp.type = CompanionMsgType::ResponseError;
        resp.error_code = read_st.code;
        resp.error_reason = io_err.substr(0, kMaxCompanionErrorReasonBytes);
        return resp;
    }

    const std::string_view cfg_json(reinterpret_cast<const char*>(raw_cfg.data()), raw_cfg.size());
    ConfigParseResult parsed = ParseConfigJson(cfg_json);
    if (!parsed.status.ok()) {
        resp.type = CompanionMsgType::ResponseError;
        resp.error_code = parsed.status.code;
        resp.error_reason = parsed.error_message.substr(0, kMaxCompanionErrorReasonBytes);
        return resp;
    }

    if (!parsed.config.enabled) {
        resp.type = CompanionMsgType::ResponseNotTargeted;
        return resp;
    }

    // 4. Least-privilege filtering: NEVER leak rules or CAs belonging to other packages.
    DainsleifConfig filtered = parsed.config.FilterForPackage(resolved_pkg);
    if (filtered.targets.empty()) {
        resp.type = CompanionMsgType::ResponseNotTargeted;
        return resp;
    }

    // 5. Strict isolatedProcess gating: WebView isolatedProcess only receives policy
    // when the target explicitly opted into Tier 2 adapters.
    const bool is_isolated =
        req.isolated_process || WebViewAdapter::IsIsolatedProcessUid(req.uid);
    if (is_isolated && !filtered.targets[0].enable_tier2_adapters) {
        resp.type = CompanionMsgType::ResponseNotTargeted;
        return resp;
    }

    filtered.deployment_mode = DeploymentMode::RootZygisk;

    resp.type = CompanionMsgType::ResponsePolicy;
    resp.flags = static_cast<uint16_t>(
        DetectLayer0Flags() |
        (is_isolated ? kCompanionFlagIsolatedProcess : kCompanionFlagAppProcess));
    resp.config_json = SerializeConfigJson(filtered);
    LoadMatchingCaBlobs(filtered.targets[0], resp.ca_blobs);
    return resp;
}

Status CompanionServer::HandleClientFd(int client_fd) const {
    (void)ConfigureSocketTimeouts(client_fd, options_.socket_timeout_ms);

    const SocketPeerCredentials peer_cred = ReadSocketPeerCredentials(client_fd);

    CompanionFrameHeader hdr{};
    std::vector<uint8_t> req_payload;
    std::string err;
    Status st = RecvCompanionFrame(client_fd, kMaxCompanionRequestPayloadBytes, hdr, req_payload,
                                   &err);
    if (!st.ok()) {
        CompanionPolicyResponse err_resp;
        err_resp.type = CompanionMsgType::ResponseError;
        err_resp.error_code = st.code;
        err_resp.error_reason = err.substr(0, kMaxCompanionErrorReasonBytes);
        std::vector<uint8_t> err_payload;
        if (EncodePolicyResponse(err_resp, err_payload).ok()) {
            (void)SendCompanionFrame(client_fd, CompanionMsgType::ResponseError,
                                     kCompanionFlagNone, err_payload);
        }
        return st;
    }

    if (static_cast<CompanionMsgType>(hdr.msg_type) != CompanionMsgType::RequestPolicy) {
        CompanionPolicyResponse err_resp;
        err_resp.type = CompanionMsgType::ResponseError;
        err_resp.error_code = ErrorCode::ProtocolError;
        err_resp.error_reason = "expected RequestPolicy frame";
        std::vector<uint8_t> err_payload;
        if (EncodePolicyResponse(err_resp, err_payload).ok()) {
            (void)SendCompanionFrame(client_fd, CompanionMsgType::ResponseError,
                                     kCompanionFlagNone, err_payload);
        }
        return Status::Error(ErrorCode::ProtocolError, "unexpected frame type on companion");
    }

    CompanionPolicyRequest req;
    st = DecodePolicyRequest(req_payload, hdr.flags, req, &err);
    if (!st.ok()) {
        CompanionPolicyResponse err_resp;
        err_resp.type = CompanionMsgType::ResponseError;
        err_resp.error_code = st.code;
        err_resp.error_reason = err.substr(0, kMaxCompanionErrorReasonBytes);
        std::vector<uint8_t> err_payload;
        if (EncodePolicyResponse(err_resp, err_payload).ok()) {
            (void)SendCompanionFrame(client_fd, CompanionMsgType::ResponseError,
                                     kCompanionFlagNone, err_payload);
        }
        return st;
    }

    const CompanionPolicyResponse resp = EvaluateRequest(req, &peer_cred);
    std::vector<uint8_t> resp_payload;
    st = EncodePolicyResponse(resp, resp_payload);
    if (!st.ok()) {
        return st;
    }

    return SendCompanionFrame(client_fd, resp.type, resp.flags, resp_payload);
}

}  // namespace dainsleif
