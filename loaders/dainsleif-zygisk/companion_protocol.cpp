// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Root Companion Unix Socket Binary Protocol implementation

#include "loaders/dainsleif-zygisk/companion_protocol.hpp"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "core/policy/sha256.hpp"

namespace dainsleif {

namespace {

void WriteU16BE(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[1] = static_cast<uint8_t>(v & 0xFFU);
}

void WriteU32BE(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[3] = static_cast<uint8_t>(v & 0xFFU);
}

uint16_t ReadU16BE(const uint8_t* src) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8U) |
                                 static_cast<uint16_t>(src[1]));
}

uint32_t ReadU32BE(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24U) | (static_cast<uint32_t>(src[1]) << 16U) |
           (static_cast<uint32_t>(src[2]) << 8U) | static_cast<uint32_t>(src[3]);
}

void AppendU16(std::vector<uint8_t>& buf, uint16_t v) {
    uint8_t tmp[2];
    WriteU16BE(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 2);
}

void AppendU32(std::vector<uint8_t>& buf, uint32_t v) {
    uint8_t tmp[4];
    WriteU32BE(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 4);
}

void AppendStringU16(std::vector<uint8_t>& buf, std::string_view s) {
    AppendU16(buf, static_cast<uint16_t>(s.size()));
    buf.insert(buf.end(), reinterpret_cast<const uint8_t*>(s.data()),
               reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

void AppendBytesU32(std::vector<uint8_t>& buf, std::span<const uint8_t> data) {
    AppendU32(buf, static_cast<uint32_t>(data.size()));
    buf.insert(buf.end(), data.begin(), data.end());
}

class PayloadReader {
public:
    explicit PayloadReader(std::span<const uint8_t> data) : data_(data) {}

    bool ReadU16(uint16_t& out) noexcept {
        if (Remaining() < 2U) return false;
        out = ReadU16BE(data_.data() + pos_);
        pos_ += 2U;
        return true;
    }

    bool ReadU32(uint32_t& out) noexcept {
        if (Remaining() < 4U) return false;
        out = ReadU32BE(data_.data() + pos_);
        pos_ += 4U;
        return true;
    }

    bool ReadStringU16(size_t max_len, std::string& out) {
        uint16_t len = 0;
        if (!ReadU16(len)) return false;
        if (len > max_len || Remaining() < len) return false;
        out.assign(reinterpret_cast<const char*>(data_.data() + pos_), len);
        pos_ += len;
        return true;
    }

    bool ReadBytesU32(size_t max_len, std::vector<uint8_t>& out) {
        uint32_t len = 0;
        if (!ReadU32(len)) return false;
        if (len > max_len || Remaining() < len) return false;
        out.assign(data_.data() + pos_, data_.data() + pos_ + len);
        pos_ += len;
        return true;
    }

    [[nodiscard]] size_t Remaining() const noexcept { return data_.size() - pos_; }

private:
    std::span<const uint8_t> data_;
    size_t pos_ = 0;
};

bool IsValidMsgType(uint16_t raw) noexcept {
    switch (static_cast<CompanionMsgType>(raw)) {
        case CompanionMsgType::RequestPolicy:
        case CompanionMsgType::ResponsePolicy:
        case CompanionMsgType::ResponseNotTargeted:
        case CompanionMsgType::ResponseError:
            return true;
    }
    return false;
}

Status SendAll(int fd, std::span<const uint8_t> data) {
    if (fd < 0) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid socket fd");
    }
    size_t sent = 0;
    while (sent < data.size()) {
#if defined(MSG_NOSIGNAL)
        const int flags = MSG_NOSIGNAL;
#else
        const int flags = 0;
#endif
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return Status::Error(ErrorCode::IoError, "socket send failed");
        }
        if (n == 0) {
            return Status::Error(ErrorCode::IoError, "socket closed during send");
        }
        sent += static_cast<size_t>(n);
    }
    return Status::Ok();
}

Status RecvAll(int fd, uint8_t* dst, size_t len) {
    if (fd < 0) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid socket fd");
    }
    size_t received = 0;
    while (received < len) {
        const ssize_t n = ::recv(fd, dst + received, len - received, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return Status::Error(ErrorCode::IoError, "socket recv failed or timed out");
        }
        if (n == 0) {
            return Status::Error(ErrorCode::IoError, "unexpected EOF on companion socket");
        }
        received += static_cast<size_t>(n);
    }
    return Status::Ok();
}

}  // namespace

void EncodeFrameHeader(const CompanionFrameHeader& header,
                       uint8_t out_buf[kCompanionHeaderBytes]) noexcept {
    WriteU32BE(out_buf + 0, header.magic);
    WriteU16BE(out_buf + 4, header.version);
    WriteU16BE(out_buf + 6, header.msg_type);
    WriteU16BE(out_buf + 8, header.flags);
    WriteU16BE(out_buf + 10, header.reserved);
    WriteU32BE(out_buf + 12, header.payload_len);
}

Status DecodeFrameHeader(std::span<const uint8_t> bytes,
                         uint32_t max_payload_len,
                         CompanionFrameHeader& out_header,
                         std::string* error_out) {
    auto fail = [&](ErrorCode code, const char* msg) -> Status {
        if (error_out) *error_out = msg;
        return Status::Error(code, msg);
    };

    if (bytes.size() < kCompanionHeaderBytes) {
        return fail(ErrorCode::ProtocolError, "truncated companion frame header");
    }

    CompanionFrameHeader hdr;
    hdr.magic = ReadU32BE(bytes.data() + 0);
    hdr.version = ReadU16BE(bytes.data() + 4);
    hdr.msg_type = ReadU16BE(bytes.data() + 6);
    hdr.flags = ReadU16BE(bytes.data() + 8);
    hdr.reserved = ReadU16BE(bytes.data() + 10);
    hdr.payload_len = ReadU32BE(bytes.data() + 12);

    if (hdr.magic != kCompanionMagic) {
        return fail(ErrorCode::ProtocolError, "invalid companion protocol magic");
    }
    if (hdr.version != kCompanionProtocolVersion) {
        return fail(ErrorCode::ProtocolError, "unsupported companion protocol version");
    }
    if (!IsValidMsgType(hdr.msg_type)) {
        return fail(ErrorCode::ProtocolError, "unknown companion message type");
    }
    if (hdr.reserved != 0U) {
        return fail(ErrorCode::ProtocolError, "non-zero reserved field in companion frame");
    }
    if (hdr.payload_len > max_payload_len) {
        return fail(ErrorCode::SizeLimitExceeded, "companion payload exceeds strict size cap");
    }

    out_header = hdr;
    return Status::Ok();
}

Status EncodePolicyRequest(const CompanionPolicyRequest& req,
                           std::vector<uint8_t>& payload_out,
                           uint16_t* flags_out) {
    if (req.process_name.size() > kMaxCompanionStringBytes ||
        req.package_name.size() > kMaxCompanionStringBytes ||
        req.app_data_dir.size() > kMaxCompanionStringBytes) {
        return Status::Error(ErrorCode::SizeLimitExceeded,
                             "request string field exceeds maximum length");
    }

    payload_out.clear();
    payload_out.reserve(16U + req.process_name.size() + req.package_name.size() +
                        req.app_data_dir.size());

    AppendU32(payload_out, req.uid);
    AppendU32(payload_out, req.pid);
    AppendStringU16(payload_out, req.process_name);
    AppendStringU16(payload_out, req.package_name);
    AppendStringU16(payload_out, req.app_data_dir);

    if (payload_out.size() > kMaxCompanionRequestPayloadBytes) {
        payload_out.clear();
        return Status::Error(ErrorCode::SizeLimitExceeded, "encoded request exceeds size cap");
    }

    if (flags_out) {
        *flags_out = static_cast<uint16_t>(
            kCompanionFlagAppProcess |
            (req.isolated_process ? kCompanionFlagIsolatedProcess : kCompanionFlagNone));
    }
    return Status::Ok();
}

Status DecodePolicyRequest(std::span<const uint8_t> payload,
                           uint16_t flags,
                           CompanionPolicyRequest& req_out,
                           std::string* error_out) {
    auto fail = [&](ErrorCode code, const char* msg) -> Status {
        if (error_out) *error_out = msg;
        return Status::Error(code, msg);
    };

    if (payload.size() > kMaxCompanionRequestPayloadBytes) {
        return fail(ErrorCode::SizeLimitExceeded, "request payload exceeds maximum length");
    }

    PayloadReader reader(payload);
    CompanionPolicyRequest req;
    if (!reader.ReadU32(req.uid) || !reader.ReadU32(req.pid) ||
        !reader.ReadStringU16(kMaxCompanionStringBytes, req.process_name) ||
        !reader.ReadStringU16(kMaxCompanionStringBytes, req.package_name) ||
        !reader.ReadStringU16(kMaxCompanionStringBytes, req.app_data_dir)) {
        return fail(ErrorCode::ProtocolError, "malformed companion policy request payload");
    }
    if (reader.Remaining() != 0U) {
        return fail(ErrorCode::ProtocolError, "unexpected trailing bytes in request payload");
    }

    req.isolated_process = (flags & kCompanionFlagIsolatedProcess) != 0U;
    req_out = std::move(req);
    return Status::Ok();
}

Status EncodePolicyResponse(const CompanionPolicyResponse& resp,
                            std::vector<uint8_t>& payload_out) {
    payload_out.clear();

    if (resp.type == CompanionMsgType::ResponseNotTargeted) {
        return Status::Ok();
    }

    if (resp.type == CompanionMsgType::ResponseError) {
        if (resp.error_reason.size() > kMaxCompanionErrorReasonBytes) {
            return Status::Error(ErrorCode::SizeLimitExceeded, "error reason exceeds cap");
        }
        AppendU32(payload_out, static_cast<uint32_t>(resp.error_code));
        AppendStringU16(payload_out, resp.error_reason);
        return Status::Ok();
    }

    if (resp.type != CompanionMsgType::ResponsePolicy) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid response message type");
    }

    if (resp.config_json.size() > kMaxConfigBytes) {
        return Status::Error(ErrorCode::SizeLimitExceeded, "config JSON exceeds cap");
    }
    if (resp.ca_blobs.size() > kMaxCertsPerRule) {
        return Status::Error(ErrorCode::SizeLimitExceeded, "too many CA blobs in response");
    }

    const std::span<const uint8_t> json_span(
        reinterpret_cast<const uint8_t*>(resp.config_json.data()), resp.config_json.size());
    AppendBytesU32(payload_out, json_span);
    AppendU16(payload_out, static_cast<uint16_t>(resp.ca_blobs.size()));

    for (const auto& blob : resp.ca_blobs) {
        const std::string norm = NormalizeSha256Fingerprint(blob.sha256_der_hex);
        if (norm.size() != 64U) {
            payload_out.clear();
            return Status::Error(ErrorCode::InvalidConfig, "invalid CA blob SHA-256 fingerprint");
        }
        if (blob.der_bytes.empty() || blob.der_bytes.size() > kMaxCertDerBytes) {
            payload_out.clear();
            return Status::Error(ErrorCode::SizeLimitExceeded, "invalid CA DER blob size");
        }
        AppendStringU16(payload_out, norm);
        AppendBytesU32(payload_out, blob.der_bytes);
    }

    if (payload_out.size() > kMaxCompanionResponsePayloadBytes) {
        payload_out.clear();
        return Status::Error(ErrorCode::SizeLimitExceeded, "encoded response exceeds 512 KiB cap");
    }
    return Status::Ok();
}

Status DecodePolicyResponse(CompanionMsgType type,
                            uint16_t flags,
                            std::span<const uint8_t> payload,
                            CompanionPolicyResponse& resp_out,
                            std::string* error_out) {
    auto fail = [&](ErrorCode code, const char* msg) -> Status {
        if (error_out) *error_out = msg;
        return Status::Error(code, msg);
    };

    if (payload.size() > kMaxCompanionResponsePayloadBytes) {
        return fail(ErrorCode::SizeLimitExceeded, "response payload exceeds 512 KiB cap");
    }

    CompanionPolicyResponse resp;
    resp.type = type;
    resp.flags = flags;

    if (type == CompanionMsgType::ResponseNotTargeted) {
        if (!payload.empty()) {
            return fail(ErrorCode::ProtocolError, "ResponseNotTargeted must have empty payload");
        }
        resp_out = std::move(resp);
        return Status::Ok();
    }

    PayloadReader reader(payload);
    if (type == CompanionMsgType::ResponseError) {
        uint32_t raw_err = 0;
        if (!reader.ReadU32(raw_err) ||
            !reader.ReadStringU16(kMaxCompanionErrorReasonBytes, resp.error_reason) ||
            reader.Remaining() != 0U) {
            return fail(ErrorCode::ProtocolError, "malformed ResponseError payload");
        }
        resp.error_code = static_cast<ErrorCode>(raw_err);
        resp_out = std::move(resp);
        return Status::Ok();
    }

    if (type != CompanionMsgType::ResponsePolicy) {
        return fail(ErrorCode::ProtocolError, "unexpected message type for companion response");
    }

    std::vector<uint8_t> json_bytes;
    if (!reader.ReadBytesU32(kMaxConfigBytes, json_bytes)) {
        return fail(ErrorCode::ProtocolError, "malformed config JSON in ResponsePolicy");
    }
    resp.config_json.assign(reinterpret_cast<const char*>(json_bytes.data()), json_bytes.size());

    uint16_t cert_count = 0;
    if (!reader.ReadU16(cert_count)) {
        return fail(ErrorCode::ProtocolError, "missing CA blob count in ResponsePolicy");
    }
    if (cert_count > kMaxCertsPerRule) {
        return fail(ErrorCode::SizeLimitExceeded, "CA blob count exceeds cap");
    }

    resp.ca_blobs.reserve(cert_count);
    for (uint16_t i = 0; i < cert_count; ++i) {
        CompanionCaBlob blob;
        if (!reader.ReadStringU16(128U, blob.sha256_der_hex) ||
            !reader.ReadBytesU32(kMaxCertDerBytes, blob.der_bytes)) {
            return fail(ErrorCode::ProtocolError, "malformed CA blob entry in ResponsePolicy");
        }
        const std::string norm = NormalizeSha256Fingerprint(blob.sha256_der_hex);
        if (norm.size() != 64U || blob.der_bytes.empty()) {
            return fail(ErrorCode::ProtocolError, "invalid CA blob digest or empty DER");
        }
        blob.sha256_der_hex = norm;
        resp.ca_blobs.push_back(std::move(blob));
    }

    if (reader.Remaining() != 0U) {
        return fail(ErrorCode::ProtocolError, "unexpected trailing bytes in ResponsePolicy");
    }

    resp_out = std::move(resp);
    return Status::Ok();
}

Status ConfigureSocketTimeouts(int fd, int timeout_ms) noexcept {
    if (fd < 0 || timeout_ms <= 0) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid fd or timeout");
    }

    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        return Status::Error(ErrorCode::IoError, "failed to configure socket timeouts");
    }

#if defined(SO_NOSIGPIPE)
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    return Status::Ok();
}

Status SendCompanionFrame(int fd,
                          CompanionMsgType type,
                          uint16_t flags,
                          std::span<const uint8_t> payload) {
    const uint32_t cap = (type == CompanionMsgType::RequestPolicy)
                             ? kMaxCompanionRequestPayloadBytes
                             : kMaxCompanionResponsePayloadBytes;
    if (payload.size() > cap) {
        return Status::Error(ErrorCode::SizeLimitExceeded, "frame payload exceeds cap");
    }

    CompanionFrameHeader hdr;
    hdr.magic = kCompanionMagic;
    hdr.version = kCompanionProtocolVersion;
    hdr.msg_type = static_cast<uint16_t>(type);
    hdr.flags = flags;
    hdr.reserved = 0U;
    hdr.payload_len = static_cast<uint32_t>(payload.size());

    uint8_t hdr_bytes[kCompanionHeaderBytes];
    EncodeFrameHeader(hdr, hdr_bytes);

    Status st = SendAll(fd, hdr_bytes);
    if (!st.ok()) return st;
    if (!payload.empty()) {
        st = SendAll(fd, payload);
        if (!st.ok()) return st;
    }
    return Status::Ok();
}

Status RecvCompanionFrame(int fd,
                          uint32_t max_payload_len,
                          CompanionFrameHeader& header_out,
                          std::vector<uint8_t>& payload_out,
                          std::string* error_out) {
    uint8_t hdr_bytes[kCompanionHeaderBytes];
    Status st = RecvAll(fd, hdr_bytes, kCompanionHeaderBytes);
    if (!st.ok()) {
        if (error_out) *error_out = st.detail;
        return st;
    }

    st = DecodeFrameHeader(hdr_bytes, max_payload_len, header_out, error_out);
    if (!st.ok()) {
        return st;
    }

    payload_out.resize(header_out.payload_len);
    if (header_out.payload_len > 0U) {
        st = RecvAll(fd, payload_out.data(), payload_out.size());
        if (!st.ok()) {
            payload_out.clear();
            if (error_out) *error_out = st.detail;
            return st;
        }
    }
    return Status::Ok();
}

Status RequestPolicyFromCompanion(int companion_fd,
                                  const CompanionPolicyRequest& req,
                                  CompanionPolicyResponse& resp_out,
                                  int timeout_ms,
                                  std::string* error_out) {
    (void)ConfigureSocketTimeouts(companion_fd, timeout_ms);

    std::vector<uint8_t> req_payload;
    uint16_t req_flags = kCompanionFlagNone;
    Status st = EncodePolicyRequest(req, req_payload, &req_flags);
    if (!st.ok()) {
        if (error_out) *error_out = st.detail;
        return st;
    }

    st = SendCompanionFrame(companion_fd, CompanionMsgType::RequestPolicy, req_flags, req_payload);
    if (!st.ok()) {
        if (error_out) *error_out = st.detail;
        return st;
    }

    CompanionFrameHeader resp_hdr{};
    std::vector<uint8_t> resp_payload;
    st = RecvCompanionFrame(companion_fd, kMaxCompanionResponsePayloadBytes, resp_hdr, resp_payload,
                            error_out);
    if (!st.ok()) {
        return st;
    }

    return DecodePolicyResponse(static_cast<CompanionMsgType>(resp_hdr.msg_type), resp_hdr.flags,
                                resp_payload, resp_out, error_out);
}

std::string ExtractBasePackageName(std::string_view process_name,
                                   std::string_view app_data_dir) {
    // 1. Prefer process_name stripped at first ':' (handles ":sandboxed_process0:...", ":remote").
    if (!process_name.empty()) {
        const size_t colon = process_name.find(':');
        const std::string_view candidate =
            (colon == std::string_view::npos) ? process_name : process_name.substr(0, colon);
        if (IsValidPackageName(candidate)) {
            return std::string(candidate);
        }
    }

    // 2. Fall back to last path component of app_data_dir (e.g. "/data/user/0/com.example.app").
    if (!app_data_dir.empty()) {
        while (!app_data_dir.empty() && app_data_dir.back() == '/') {
            app_data_dir.remove_suffix(1);
        }
        const size_t slash = app_data_dir.rfind('/');
        const std::string_view tail =
            (slash == std::string_view::npos) ? app_data_dir : app_data_dir.substr(slash + 1);
        if (IsValidPackageName(tail)) {
            return std::string(tail);
        }
    }

    return {};
}

Status AttachVerifiedCaBlobs(DainsleifConfig& config,
                             const std::vector<CompanionCaBlob>& blobs,
                             std::string* error_out) {
    for (const auto& blob : blobs) {
        const std::string declared = NormalizeSha256Fingerprint(blob.sha256_der_hex);
        if (declared.size() != 64U || blob.der_bytes.empty() ||
            blob.der_bytes.size() > kMaxCertDerBytes) {
            if (error_out) *error_out = "invalid CA blob metadata or size";
            return Status::Error(ErrorCode::SecurityPolicyViolation, "invalid CA blob");
        }
        const std::string computed = ComputeSha256Hex(blob.der_bytes);
        if (!ConstantTimeEquals(computed, declared)) {
            if (error_out) *error_out = "CA DER blob SHA-256 digest mismatch";
            return Status::Error(ErrorCode::SecurityPolicyViolation,
                                 "CA DER blob digest mismatch");
        }

        for (auto& target : config.targets) {
            for (auto& ca : target.trusted_cas) {
                const std::string target_fp = NormalizeSha256Fingerprint(ca.sha256_der_hex);
                if (ConstantTimeEquals(target_fp, declared)) {
                    ca.der_bytes = blob.der_bytes;
                }
            }
        }
    }
    return Status::Ok();
}

}  // namespace dainsleif
