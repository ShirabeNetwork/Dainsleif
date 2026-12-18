// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Root Companion Server (runs in Zygisk root companion daemon)
// Enforces file permission checks, peer credential validation, least-privilege
// per-package policy filtering, and SELinux-safe Unix Socket delivery.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "core/common/export.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "loaders/dainsleif-zygisk/companion_protocol.hpp"

namespace dainsleif {

struct DAINSLEIF_API CompanionServerOptions {
    std::string config_dir = "/data/adb/dainsleif";
    std::string config_filename = "config.json";
    std::string certs_subdir = "certs";
    std::string state_subdir = "state";

    // Production Android default: config & cert files must be root-owned and non-group/world-writable.
    // Host unit tests may set `require_root_owner = false` when running as an unprivileged user.
    bool require_root_owner = true;
    bool enforce_peer_cred = true;
    // In Zygisk preAppSpecialize, the companion connection is established before UID drop
    // (peer UID 0 / zygote) or under the target app UID.
    bool allow_zygote_peer_uid = true;
    int socket_timeout_ms = kDefaultCompanionSocketTimeoutMs;
};

struct DAINSLEIF_API SocketPeerCredentials {
    bool available = false;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t pid = 0;
};

// Reads kernel-verified Unix socket peer credentials (SO_PEERCRED / getpeereid).
DAINSLEIF_API SocketPeerCredentials ReadSocketPeerCredentials(int fd) noexcept;

// Safely reads a controlled regular file with strict lstat + O_NOFOLLOW + fstat checks:
// rejects symlinks, non-regular files, group/world-writable modes (0022), wrong owner,
// and files exceeding `max_bytes`.
DAINSLEIF_API Status ReadControlledFile(const std::string& path,
                                        size_t max_bytes,
                                        bool require_root_owner,
                                        std::vector<uint8_t>& out_bytes,
                                        std::string* error_out = nullptr);

class DAINSLEIF_API CompanionServer {
public:
    explicit CompanionServer(CompanionServerOptions options = {});

    // Handles one connected Zygisk companion client socket fd (does NOT close `client_fd`).
    Status HandleClientFd(int client_fd) const;

    // Evaluates a parsed policy request directly (useful for testing and auditing).
    CompanionPolicyResponse EvaluateRequest(const CompanionPolicyRequest& req,
                                            const SocketPeerCredentials* peer_cred = nullptr) const;

    [[nodiscard]] const CompanionServerOptions& Options() const noexcept { return options_; }

private:
    [[nodiscard]] uint16_t DetectLayer0Flags() const;
    void LoadMatchingCaBlobs(const TargetPolicy& target,
                             std::vector<CompanionCaBlob>& out_blobs) const;

    CompanionServerOptions options_;
};

}  // namespace dainsleif
