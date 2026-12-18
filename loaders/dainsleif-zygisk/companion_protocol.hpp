// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Root Companion Unix Socket Binary Protocol
// Framed length-prefixed IPC with magic/version validation, strict size bounds,
// and SELinux-safe policy + CA DER delivery for untrusted_app & isolatedProcess.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/config/config.hpp"

namespace dainsleif {

inline constexpr uint32_t kCompanionMagic = 0x4441494EU;  // "DAIN"
inline constexpr uint16_t kCompanionProtocolVersion = 1U;
inline constexpr size_t kCompanionHeaderBytes = 16U;

// Strict size bounds preventing memory exhaustion or malformed frame DoS.
inline constexpr uint32_t kMaxCompanionRequestPayloadBytes = 4U * 1024U;
inline constexpr uint32_t kMaxCompanionResponsePayloadBytes = 512U * 1024U;
inline constexpr size_t kMaxCompanionStringBytes = 512U;
inline constexpr size_t kMaxCompanionErrorReasonBytes = 256U;
inline constexpr int kDefaultCompanionSocketTimeoutMs = 3000;

enum class CompanionMsgType : uint16_t {
    RequestPolicy = 0x0001U,
    ResponsePolicy = 0x0002U,
    ResponseNotTargeted = 0x0003U,
    ResponseError = 0x0004U,
};

enum CompanionFlags : uint16_t {
    kCompanionFlagNone = 0x0000U,
    kCompanionFlagIsolatedProcess = 0x0001U,
    kCompanionFlagAppProcess = 0x0002U,
    kCompanionFlagLayer0ApexCa = 0x0004U,
    kCompanionFlagLayer0LegacyCa = 0x0008U,
};

struct DAINSLEIF_API CompanionFrameHeader {
    uint32_t magic = kCompanionMagic;
    uint16_t version = kCompanionProtocolVersion;
    uint16_t msg_type = 0;
    uint16_t flags = 0;
    uint16_t reserved = 0;
    uint32_t payload_len = 0;
};

struct DAINSLEIF_API CompanionPolicyRequest {
    uint32_t uid = 0;
    uint32_t pid = 0;
    bool isolated_process = false;
    std::string process_name;
    std::string package_name;
    std::string app_data_dir;
};

struct DAINSLEIF_API CompanionCaBlob {
    // 64-character lowercase SHA-256 hex digest of `der_bytes`.
    std::string sha256_der_hex;
    std::vector<uint8_t> der_bytes;
};

struct DAINSLEIF_API CompanionPolicyResponse {
    CompanionMsgType type = CompanionMsgType::ResponseNotTargeted;
    uint16_t flags = kCompanionFlagNone;
    std::string config_json;
    std::vector<CompanionCaBlob> ca_blobs;
    ErrorCode error_code = ErrorCode::Ok;
    std::string error_reason;
};

// Header serialization (explicit big-endian, zero struct-layout assumptions).
DAINSLEIF_API void EncodeFrameHeader(const CompanionFrameHeader& header,
                                     uint8_t out_buf[kCompanionHeaderBytes]) noexcept;

DAINSLEIF_API Status DecodeFrameHeader(std::span<const uint8_t> bytes,
                                       uint32_t max_payload_len,
                                       CompanionFrameHeader& out_header,
                                       std::string* error_out = nullptr);

// Request / Response payload encoding & decoding.
DAINSLEIF_API Status EncodePolicyRequest(const CompanionPolicyRequest& req,
                                         std::vector<uint8_t>& payload_out,
                                         uint16_t* flags_out = nullptr);

DAINSLEIF_API Status DecodePolicyRequest(std::span<const uint8_t> payload,
                                         uint16_t flags,
                                         CompanionPolicyRequest& req_out,
                                         std::string* error_out = nullptr);

DAINSLEIF_API Status EncodePolicyResponse(const CompanionPolicyResponse& resp,
                                          std::vector<uint8_t>& payload_out);

DAINSLEIF_API Status DecodePolicyResponse(CompanionMsgType type,
                                          uint16_t flags,
                                          std::span<const uint8_t> payload,
                                          CompanionPolicyResponse& resp_out,
                                          std::string* error_out = nullptr);

// Socket helpers (blocking with SO_RCVTIMEO/SO_SNDTIMEO and SIGPIPE suppression).
DAINSLEIF_API Status ConfigureSocketTimeouts(int fd, int timeout_ms) noexcept;

DAINSLEIF_API Status SendCompanionFrame(int fd,
                                        CompanionMsgType type,
                                        uint16_t flags,
                                        std::span<const uint8_t> payload);

DAINSLEIF_API Status RecvCompanionFrame(int fd,
                                        uint32_t max_payload_len,
                                        CompanionFrameHeader& header_out,
                                        std::vector<uint8_t>& payload_out,
                                        std::string* error_out = nullptr);

// High-level client RPC used by Zygisk module in preAppSpecialize.
DAINSLEIF_API Status RequestPolicyFromCompanion(int companion_fd,
                                                const CompanionPolicyRequest& req,
                                                CompanionPolicyResponse& resp_out,
                                                int timeout_ms = kDefaultCompanionSocketTimeoutMs,
                                                std::string* error_out = nullptr);

// Extracts canonical Android package name from process_name (e.g. "com.foo:sandboxed_process0")
// or app_data_dir (e.g. "/data/user/0/com.foo"). Returns empty string if invalid.
DAINSLEIF_API std::string ExtractBasePackageName(std::string_view process_name,
                                                 std::string_view app_data_dir);

// Verifies SHA-256 of each CA DER blob and attaches matching blobs into `config`.
DAINSLEIF_API Status AttachVerifiedCaBlobs(DainsleifConfig& config,
                                           const std::vector<CompanionCaBlob>& blobs,
                                           std::string* error_out = nullptr);

}  // namespace dainsleif
