// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Configuration validation, JSON parser, and serializer

#include "core/config/config.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <map>
#include <sstream>
#include <variant>

#include "core/policy/sha256.hpp"

namespace dainsleif {

namespace {

std::string ToLowerAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool IsHostnameLabelChar(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-';
}

// Strict, dependency-free JSON parser with bounded recursion depth.
struct JsonValue;
using JsonObject = std::map<std::string, JsonValue>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, int64_t, std::string, JsonArray, JsonObject> data;

    [[nodiscard]] bool is_object() const { return std::holds_alternative<JsonObject>(data); }
    [[nodiscard]] bool is_array() const { return std::holds_alternative<JsonArray>(data); }
    [[nodiscard]] bool is_string() const { return std::holds_alternative<std::string>(data); }
    [[nodiscard]] bool is_bool() const { return std::holds_alternative<bool>(data); }
    [[nodiscard]] bool is_int() const { return std::holds_alternative<int64_t>(data); }

    [[nodiscard]] const JsonObject& as_object() const { return std::get<JsonObject>(data); }
    [[nodiscard]] const JsonArray& as_array() const { return std::get<JsonArray>(data); }
    [[nodiscard]] const std::string& as_string() const { return std::get<std::string>(data); }
    [[nodiscard]] bool as_bool() const { return std::get<bool>(data); }
    [[nodiscard]] int64_t as_int() const { return std::get<int64_t>(data); }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view src) : src_(src) {}

    bool Parse(JsonValue& out, std::string& err) {
        SkipWs();
        if (!ParseValue(out, 0, err)) {
            return false;
        }
        SkipWs();
        if (pos_ != src_.size()) {
            err = "unexpected trailing characters in JSON";
            return false;
        }
        return true;
    }

private:
    static constexpr int kMaxDepth = 16;

    void SkipWs() noexcept {
        while (pos_ < src_.size() &&
               (src_[pos_] == ' ' || src_[pos_] == '\t' ||
                src_[pos_] == '\r' || src_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool ParseValue(JsonValue& out, int depth, std::string& err) {
        if (depth > kMaxDepth) {
            err = "JSON nesting depth exceeded";
            return false;
        }
        SkipWs();
        if (pos_ >= src_.size()) {
            err = "unexpected end of JSON";
            return false;
        }
        const char c = src_[pos_];
        if (c == '{') return ParseObject(out, depth + 1, err);
        if (c == '[') return ParseArray(out, depth + 1, err);
        if (c == '"') {
            std::string s;
            if (!ParseString(s, err)) return false;
            out.data = std::move(s);
            return true;
        }
        if (c == 't' && src_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out.data = true;
            return true;
        }
        if (c == 'f' && src_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out.data = false;
            return true;
        }
        if (c == 'n' && src_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out.data = nullptr;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseInt(out, err);
        }
        err = "unexpected token in JSON";
        return false;
    }

    bool ParseObject(JsonValue& out, int depth, std::string& err) {
        ++pos_;  // '{'
        JsonObject obj;
        SkipWs();
        if (pos_ < src_.size() && src_[pos_] == '}') {
            ++pos_;
            out.data = std::move(obj);
            return true;
        }
        while (pos_ < src_.size()) {
            SkipWs();
            if (pos_ >= src_.size() || src_[pos_] != '"') {
                err = "expected string key in JSON object";
                return false;
            }
            std::string key;
            if (!ParseString(key, err)) return false;
            SkipWs();
            if (pos_ >= src_.size() || src_[pos_] != ':') {
                err = "expected ':' after JSON object key";
                return false;
            }
            ++pos_;
            JsonValue val;
            if (!ParseValue(val, depth, err)) return false;
            obj.insert_or_assign(std::move(key), std::move(val));
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                out.data = std::move(obj);
                return true;
            }
            err = "expected ',' or '}' in JSON object";
            return false;
        }
        err = "unterminated JSON object";
        return false;
    }

    bool ParseArray(JsonValue& out, int depth, std::string& err) {
        ++pos_;  // '['
        JsonArray arr;
        SkipWs();
        if (pos_ < src_.size() && src_[pos_] == ']') {
            ++pos_;
            out.data = std::move(arr);
            return true;
        }
        while (pos_ < src_.size()) {
            JsonValue val;
            if (!ParseValue(val, depth, err)) return false;
            arr.push_back(std::move(val));
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                out.data = std::move(arr);
                return true;
            }
            err = "expected ',' or ']' in JSON array";
            return false;
        }
        err = "unterminated JSON array";
        return false;
    }

    bool ParseString(std::string& out, std::string& err) {
        ++pos_;  // '"'
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') {
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20U) {
                err = "unescaped control character in JSON string";
                return false;
            }
            if (c == '\\') {
                if (pos_ >= src_.size()) {
                    err = "unterminated escape in JSON string";
                    return false;
                }
                char esc = src_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > src_.size()) {
                            err = "truncated unicode escape";
                            return false;
                        }
                        uint32_t cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = src_[pos_++];
                            cp <<= 4U;
                            if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                            else {
                                err = "invalid hex digit in unicode escape";
                                return false;
                            }
                        }
                        if (cp < 0x80U) {
                            out.push_back(static_cast<char>(cp));
                        } else if (cp < 0x800U) {
                            out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
                            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                        } else {
                            out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
                            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
                            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                        }
                        break;
                    }
                    default:
                        err = "invalid escape sequence in JSON string";
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        err = "unterminated JSON string";
        return false;
    }

    bool ParseInt(JsonValue& out, std::string& err) {
        size_t start = pos_;
        bool negative = false;
        if (src_[pos_] == '-') {
            negative = true;
            ++pos_;
        }
        if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') {
            err = "invalid integer in JSON";
            return false;
        }
        uint64_t val = 0;
        while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') {
            uint64_t digit = static_cast<uint64_t>(src_[pos_++] - '0');
            if (val > (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - digit) / 10ULL) {
                err = "integer overflow in JSON";
                return false;
            }
            val = val * 10ULL + digit;
        }
        if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            err = "floating-point numbers are not supported in config JSON";
            return false;
        }
        (void)start;
        out.data = negative ? -static_cast<int64_t>(val) : static_cast<int64_t>(val);
        return true;
    }

    std::string_view src_;
    size_t pos_ = 0;
};

std::string EscapeJsonString(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 2);
    out.push_back('"');
    for (char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20U) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

LogLevel ParseLogLevel(std::string_view text) {
    const std::string lower = ToLowerAscii(text);
    if (lower == "trace") return LogLevel::Trace;
    if (lower == "debug") return LogLevel::Debug;
    if (lower == "info") return LogLevel::Info;
    if (lower == "warn" || lower == "warning") return LogLevel::Warn;
    if (lower == "error") return LogLevel::Error;
    if (lower == "off") return LogLevel::Off;
    return LogLevel::Info;
}

DeploymentMode ParseDeploymentMode(std::string_view text) {
    const std::string lower = ToLowerAscii(text);
    if (lower == "root_zygisk" || lower == "zygisk") return DeploymentMode::RootZygisk;
    if (lower == "non_root_embedded" || lower == "embedded") return DeploymentMode::NonRootEmbedded;
    if (lower == "host_test" || lower == "test") return DeploymentMode::HostTest;
    return DeploymentMode::Unknown;
}

}  // namespace

const char* DeploymentModeToString(DeploymentMode mode) noexcept {
    switch (mode) {
        case DeploymentMode::Unknown: return "unknown";
        case DeploymentMode::RootZygisk: return "root_zygisk";
        case DeploymentMode::NonRootEmbedded: return "non_root_embedded";
        case DeploymentMode::HostTest: return "host_test";
    }
    return "unknown";
}

bool IsValidPackageName(std::string_view package_name) noexcept {
    if (package_name.size() < 3 || package_name.size() > 255) {
        return false;
    }
    // Reject any wildcard characters immediately.
    if (package_name.find('*') != std::string_view::npos ||
        package_name.find('?') != std::string_view::npos) {
        return false;
    }

    size_t segment_count = 0;
    size_t pos = 0;
    while (pos <= package_name.size()) {
        size_t dot = package_name.find('.', pos);
        std::string_view seg = (dot == std::string_view::npos)
                                   ? package_name.substr(pos)
                                   : package_name.substr(pos, dot - pos);
        if (seg.empty()) {
            return false;
        }
        // Android package segment must start with ASCII letter.
        const char first = seg[0];
        if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) {
            return false;
        }
        for (char c : seg) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '_';
            if (!ok) {
                return false;
            }
        }
        ++segment_count;
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }
    return segment_count >= 2;
}

bool IsValidDomainPattern(std::string_view pattern) noexcept {
    if (pattern.empty() || pattern.size() > 253) {
        return false;
    }
    if (pattern == "*" || pattern == "*.*") {
        return false;
    }

    bool wildcard = false;
    if (pattern.size() >= 2 && pattern[0] == '*' && pattern[1] == '.') {
        wildcard = true;
        pattern.remove_prefix(2);
    }
    // No wildcard allowed anywhere else (prevents "a*.example.com" or "*.*.com").
    if (pattern.find('*') != std::string_view::npos) {
        return false;
    }

    size_t label_count = 0;
    size_t pos = 0;
    while (pos <= pattern.size()) {
        size_t dot = pattern.find('.', pos);
        std::string_view label = (dot == std::string_view::npos)
                                     ? pattern.substr(pos)
                                     : pattern.substr(pos, dot - pos);
        if (label.empty() || label.size() > 63) {
            return false;
        }
        if (label.front() == '-' || label.back() == '-') {
            return false;
        }
        for (char c : label) {
            if (!IsHostnameLabelChar(c)) {
                return false;
            }
        }
        ++label_count;
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1;
    }

    // Wildcards require at least two concrete labels (e.g., "*.example.test"), never "*.com".
    // Exact hostnames also require at least two labels or explicit "localhost".
    if (wildcard) {
        return label_count >= 2;
    }
    return label_count >= 2 || pattern == "localhost";
}

DainsleifConfig DainsleifConfig::FilterForPackage(std::string_view package_name) const {
    DainsleifConfig filtered;
    filtered.schema_version = schema_version;
    filtered.enabled = enabled;
    filtered.deployment_mode = deployment_mode;
    filtered.log_level = log_level;
    for (const auto& rule : targets) {
        if (rule.package_name == package_name) {
            filtered.targets.push_back(rule);
        }
    }
    return filtered;
}

Status ValidateConfig(const DainsleifConfig& config, std::string* error_out) {
    auto fail = [&](ErrorCode code, const char* short_msg, std::string detail) -> Status {
        if (error_out) {
            *error_out = std::move(detail);
        }
        return Status::Error(code, short_msg);
    };

    if (config.schema_version != kConfigSchemaVersion) {
        return fail(ErrorCode::InvalidConfig, "unsupported schema_version",
                    "schema_version must equal 1");
    }
    if (config.targets.size() > kMaxTargetRules) {
        return fail(ErrorCode::SizeLimitExceeded, "too many target rules",
                    "target rule count exceeds maximum limit");
    }

    for (size_t i = 0; i < config.targets.size(); ++i) {
        const auto& rule = config.targets[i];
        if (!IsValidPackageName(rule.package_name)) {
            return fail(ErrorCode::SecurityPolicyViolation, "invalid package_name",
                        "target[" + std::to_string(i) + "] has invalid or wildcard package_name: " +
                            rule.package_name);
        }
        if (rule.allowed_domains.empty()) {
            return fail(ErrorCode::SecurityPolicyViolation, "allowed_domains required",
                        "target[" + std::to_string(i) + "] must specify explicit allowed_domains");
        }
        if (rule.allowed_domains.size() > kMaxDomainsPerRule) {
            return fail(ErrorCode::SizeLimitExceeded, "too many domains",
                        "target[" + std::to_string(i) + "] exceeds max domains per rule");
        }
        for (const auto& dom : rule.allowed_domains) {
            if (!IsValidDomainPattern(dom)) {
                return fail(ErrorCode::SecurityPolicyViolation, "invalid domain pattern",
                            "target[" + std::to_string(i) + "] contains forbidden domain pattern: " + dom);
            }
        }

        if (rule.trusted_cas.empty() && rule.allowed_spki_sha256.empty()) {
            return fail(ErrorCode::SecurityPolicyViolation, "explicit trust anchor required",
                        "target[" + std::to_string(i) +
                            "] must specify at least one trusted_ca or allowed_spki_sha256; "
                            "unconditional trust-all is strictly prohibited");
        }
        if (rule.trusted_cas.size() > kMaxCertsPerRule ||
            rule.allowed_spki_sha256.size() > kMaxCertsPerRule) {
            return fail(ErrorCode::SizeLimitExceeded, "too many trust anchors",
                        "target[" + std::to_string(i) + "] exceeds max trust anchors per rule");
        }

        for (const auto& ca : rule.trusted_cas) {
            const std::string norm = NormalizeSha256Fingerprint(ca.sha256_der_hex);
            if (norm.empty()) {
                return fail(ErrorCode::InvalidConfig, "invalid CA sha256",
                            "target[" + std::to_string(i) + "] has invalid CA SHA-256 fingerprint");
            }
            if (ca.der_bytes.size() > kMaxCertDerBytes) {
                return fail(ErrorCode::SizeLimitExceeded, "CA DER too large",
                            "target[" + std::to_string(i) + "] CA DER exceeds maximum size");
            }
            if (!ca.der_bytes.empty()) {
                const std::string computed = ComputeSha256Hex(ca.der_bytes);
                if (!ConstantTimeEquals(computed, norm)) {
                    return fail(ErrorCode::SecurityPolicyViolation, "CA DER digest mismatch",
                                "target[" + std::to_string(i) +
                                    "] embedded CA DER bytes do not match declared sha256_der_hex");
                }
            }
        }

        for (const auto& spki : rule.allowed_spki_sha256) {
            if (NormalizeSha256Fingerprint(spki).empty()) {
                return fail(ErrorCode::InvalidConfig, "invalid SPKI sha256",
                            "target[" + std::to_string(i) + "] has invalid SPKI SHA-256 fingerprint");
            }
        }
    }

    return Status::Ok();
}

ConfigParseResult ParseConfigJson(std::string_view json_text) {
    ConfigParseResult res;
    if (json_text.size() > kMaxConfigBytes) {
        res.status = Status::Error(ErrorCode::SizeLimitExceeded, "config JSON exceeds 256 KiB");
        res.error_message = "config payload exceeds maximum allowed size";
        return res;
    }

    JsonValue root;
    JsonParser parser(json_text);
    if (!parser.Parse(root, res.error_message)) {
        res.status = Status::Error(ErrorCode::InvalidConfig, "JSON parse error");
        return res;
    }
    if (!root.is_object()) {
        res.status = Status::Error(ErrorCode::InvalidConfig, "root must be JSON object");
        res.error_message = "root JSON element must be an object";
        return res;
    }

    const auto& obj = root.as_object();

    // Explicitly reject any global trust-all directive.
    for (const char* forbidden_key :
         {"trust_all", "trust_all_certificates", "global_unpin", "disable_ssl_verification"}) {
        auto it = obj.find(forbidden_key);
        if (it != obj.end() && it->second.is_bool() && it->second.as_bool()) {
            res.status = Status::Error(ErrorCode::SecurityPolicyViolation,
                                       "unconditional trust-all is strictly forbidden");
            res.error_message = std::string("forbidden global trust-all option: ") + forbidden_key;
            return res;
        }
    }

    DainsleifConfig cfg;
    if (auto it = obj.find("schema_version"); it != obj.end()) {
        if (!it->second.is_int() || it->second.as_int() <= 0) {
            res.status = Status::Error(ErrorCode::InvalidConfig, "invalid schema_version");
            res.error_message = "schema_version must be a positive integer";
            return res;
        }
        cfg.schema_version = static_cast<uint32_t>(it->second.as_int());
    }
    if (auto it = obj.find("enabled"); it != obj.end()) {
        if (!it->second.is_bool()) {
            res.status = Status::Error(ErrorCode::InvalidConfig, "enabled must be boolean");
            res.error_message = "enabled must be a boolean";
            return res;
        }
        cfg.enabled = it->second.as_bool();
    }
    if (auto it = obj.find("deployment_mode"); it != obj.end() && it->second.is_string()) {
        cfg.deployment_mode = ParseDeploymentMode(it->second.as_string());
    }
    if (auto it = obj.find("log_level"); it != obj.end() && it->second.is_string()) {
        cfg.log_level = ParseLogLevel(it->second.as_string());
    }

    if (auto it = obj.find("targets"); it != obj.end()) {
        if (!it->second.is_array()) {
            res.status = Status::Error(ErrorCode::InvalidConfig, "targets must be array");
            res.error_message = "targets must be a JSON array";
            return res;
        }
        for (const auto& item : it->second.as_array()) {
            if (!item.is_object()) {
                res.status = Status::Error(ErrorCode::InvalidConfig, "target must be object");
                res.error_message = "each entry in targets must be an object";
                return res;
            }
            const auto& tobj = item.as_object();
            if (auto ta = tobj.find("trust_all"); ta != tobj.end() && ta->second.is_bool() &&
                ta->second.as_bool()) {
                res.status = Status::Error(ErrorCode::SecurityPolicyViolation,
                                           "per-target trust_all is strictly forbidden");
                res.error_message = "per-target trust_all is prohibited; specify explicit trusted_cas";
                return res;
            }

            TargetPolicy rule;
            if (auto p = tobj.find("package_name"); p != tobj.end() && p->second.is_string()) {
                rule.package_name = p->second.as_string();
            }
            if (auto d = tobj.find("allowed_domains"); d != tobj.end() && d->second.is_array()) {
                for (const auto& dom : d->second.as_array()) {
                    if (!dom.is_string()) {
                        res.status = Status::Error(ErrorCode::InvalidConfig, "domain must be string");
                        res.error_message = "allowed_domains entries must be strings";
                        return res;
                    }
                    rule.allowed_domains.push_back(ToLowerAscii(dom.as_string()));
                }
            }
            if (auto c = tobj.find("trusted_cas"); c != tobj.end() && c->second.is_array()) {
                for (const auto& ca_val : c->second.as_array()) {
                    TrustedCaCertificate cert;
                    if (ca_val.is_string()) {
                        cert.sha256_der_hex = NormalizeSha256Fingerprint(ca_val.as_string());
                    } else if (ca_val.is_object()) {
                        const auto& ca_obj = ca_val.as_object();
                        if (auto l = ca_obj.find("label"); l != ca_obj.end() && l->second.is_string()) {
                            cert.label = l->second.as_string();
                        }
                        if (auto h = ca_obj.find("sha256"); h != ca_obj.end() && h->second.is_string()) {
                            cert.sha256_der_hex = NormalizeSha256Fingerprint(h->second.as_string());
                        } else if (auto h2 = ca_obj.find("sha256_der_hex");
                                   h2 != ca_obj.end() && h2->second.is_string()) {
                            cert.sha256_der_hex = NormalizeSha256Fingerprint(h2->second.as_string());
                        }
                    } else {
                        res.status = Status::Error(ErrorCode::InvalidConfig, "invalid trusted_ca entry");
                        res.error_message = "trusted_cas entries must be strings or objects";
                        return res;
                    }
                    rule.trusted_cas.push_back(std::move(cert));
                }
            }
            if (auto sp = tobj.find("allowed_spki_sha256");
                sp != tobj.end() && sp->second.is_array()) {
                for (const auto& pin : sp->second.as_array()) {
                    if (!pin.is_string()) {
                        res.status = Status::Error(ErrorCode::InvalidConfig, "SPKI pin must be string");
                        res.error_message = "allowed_spki_sha256 entries must be strings";
                        return res;
                    }
                    rule.allowed_spki_sha256.push_back(NormalizeSha256Fingerprint(pin.as_string()));
                }
            }
            if (auto pr = tobj.find("allow_pin_relaxation");
                pr != tobj.end() && pr->second.is_bool()) {
                rule.allow_pin_relaxation = pr->second.as_bool();
            }
            if (auto nt = tobj.find("enable_native_tls_hooks");
                nt != tobj.end() && nt->second.is_bool()) {
                rule.enable_native_tls_hooks = nt->second.as_bool();
            }
            if (auto ah = tobj.find("enable_art_hooks");
                ah != tobj.end() && ah->second.is_bool()) {
                rule.enable_art_hooks = ah->second.as_bool();
            }
            if (auto t2 = tobj.find("enable_tier2_adapters");
                t2 != tobj.end() && t2->second.is_bool()) {
                rule.enable_tier2_adapters = t2->second.as_bool();
            }

            cfg.targets.push_back(std::move(rule));
        }
    }

    res.status = ValidateConfig(cfg, &res.error_message);
    if (res.status.ok()) {
        res.config = std::move(cfg);
    }
    return res;
}

std::string SerializeConfigJson(const DainsleifConfig& config) {
    std::ostringstream os;
    os << "{";
    os << "\"schema_version\":" << config.schema_version << ",";
    os << "\"enabled\":" << (config.enabled ? "true" : "false") << ",";
    os << "\"deployment_mode\":" << EscapeJsonString(DeploymentModeToString(config.deployment_mode)) << ",";
    os << "\"log_level\":" << EscapeJsonString(LogLevelToString(config.log_level)) << ",";
    os << "\"targets\":[";
    for (size_t i = 0; i < config.targets.size(); ++i) {
        const auto& t = config.targets[i];
        if (i > 0) os << ",";
        os << "{";
        os << "\"package_name\":" << EscapeJsonString(t.package_name) << ",";
        os << "\"allowed_domains\":[";
        for (size_t j = 0; j < t.allowed_domains.size(); ++j) {
            if (j > 0) os << ",";
            os << EscapeJsonString(t.allowed_domains[j]);
        }
        os << "],";
        os << "\"trusted_cas\":[";
        for (size_t j = 0; j < t.trusted_cas.size(); ++j) {
            if (j > 0) os << ",";
            os << "{\"label\":" << EscapeJsonString(t.trusted_cas[j].label)
               << ",\"sha256_der_hex\":" << EscapeJsonString(t.trusted_cas[j].sha256_der_hex) << "}";
        }
        os << "],";
        os << "\"allowed_spki_sha256\":[";
        for (size_t j = 0; j < t.allowed_spki_sha256.size(); ++j) {
            if (j > 0) os << ",";
            os << EscapeJsonString(t.allowed_spki_sha256[j]);
        }
        os << "],";
        os << "\"allow_pin_relaxation\":" << (t.allow_pin_relaxation ? "true" : "false") << ",";
        os << "\"enable_native_tls_hooks\":" << (t.enable_native_tls_hooks ? "true" : "false") << ",";
        os << "\"enable_art_hooks\":" << (t.enable_art_hooks ? "true" : "false") << ",";
        os << "\"enable_tier2_adapters\":" << (t.enable_tier2_adapters ? "true" : "false");
        os << "}";
    }
    os << "]}";
    return os.str();
}

}  // namespace dainsleif
