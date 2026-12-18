// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Deployment-independent configuration schema and parser

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/logging/logger.hpp"

namespace dainsleif {

inline constexpr uint32_t kConfigSchemaVersion = 1;
inline constexpr size_t kMaxConfigBytes = 256U * 1024U;
inline constexpr size_t kMaxTargetRules = 64U;
inline constexpr size_t kMaxDomainsPerRule = 64U;
inline constexpr size_t kMaxCertsPerRule = 32U;
inline constexpr size_t kMaxCertDerBytes = 32U * 1024U;

enum class DeploymentMode : uint8_t {
    Unknown = 0,
    RootZygisk = 1,
    NonRootEmbedded = 2,
    HostTest = 3,
};

DAINSLEIF_API const char* DeploymentModeToString(DeploymentMode mode) noexcept;

struct DAINSLEIF_API TrustedCaCertificate {
    std::string label;
    // Canonical 64-character lowercase SHA-256 hex of X.509 DER certificate.
    std::string sha256_der_hex;
    // Optional raw X.509 DER bytes (delivered via Companion Socket or APK asset).
    std::vector<uint8_t> der_bytes;
};

struct DAINSLEIF_API TargetPolicy {
    // Explicit Android package name (e.g., "com.example.testapp"). Wildcards are forbidden.
    std::string package_name;

    // Explicit hostnames ("api.staging.example.test") or scoped subdomain patterns
    // ("*.staging.example.test" with >= 2 labels). Bare "*" or TLD wildcards are forbidden.
    std::vector<std::string> allowed_domains;

    // Explicitly authorized custom test CA certificates (SHA-256 DER fingerprints).
    std::vector<TrustedCaCertificate> trusted_cas;

    // Optional explicitly authorized leaf/SPKI SHA-256 hex fingerprints.
    std::vector<std::string> allowed_spki_sha256;

    // Permit relaxing app-level certificate pinning (e.g., OkHttp CertificatePinner,
    // Cronet pins) ONLY for domains in `allowed_domains` when backed by either an
    // explicitly listed custom CA or the platform trust store.
    bool allow_pin_relaxation = false;

    // Optional Layer 0 / adapter opt-in switches for this target.
    bool enable_native_tls_hooks = true;
    bool enable_art_hooks = true;
    bool enable_tier2_adapters = false;
};

struct DAINSLEIF_API DainsleifConfig {
    uint32_t schema_version = kConfigSchemaVersion;
    bool enabled = true;
    DeploymentMode deployment_mode = DeploymentMode::Unknown;
    LogLevel log_level = LogLevel::Info;

    // Global kill-switch safeguard: Dainsleif NEVER honors unconditional trust-all.
    // Any attempt to request global trust-all is rejected during validation.
    std::vector<TargetPolicy> targets;

    // Filter configuration down to only rules matching `package_name` (used by
    // Zygisk Companion to enforce least-privilege policy delivery).
    [[nodiscard]] DainsleifConfig FilterForPackage(std::string_view package_name) const;
};

struct DAINSLEIF_API ConfigParseResult {
    Status status = Status::Ok();
    DainsleifConfig config;
    std::string error_message;
};

// Validates package names, domain scopes, SHA-256 fingerprints, and size bounds.
// Rejects wildcard packages, bare wildcard domains, and empty trust anchors.
DAINSLEIF_API Status ValidateConfig(const DainsleifConfig& config, std::string* error_out = nullptr);

// Validates an explicit Android package name (e.g., "com.example.app").
DAINSLEIF_API bool IsValidPackageName(std::string_view package_name) noexcept;

// Validates an explicit domain or scoped wildcard ("*.example.test", >= 2 labels after "*.").
DAINSLEIF_API bool IsValidDomainPattern(std::string_view pattern) noexcept;

// Parses a JSON configuration document into a validated DainsleifConfig.
DAINSLEIF_API ConfigParseResult ParseConfigJson(std::string_view json_text);

// Serializes a DainsleifConfig to canonical JSON (used for diagnostics and transport).
DAINSLEIF_API std::string SerializeConfigJson(const DainsleifConfig& config);

}  // namespace dainsleif
