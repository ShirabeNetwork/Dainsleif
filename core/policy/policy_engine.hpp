// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Secure-by-default TLS Trust Policy Engine

#pragma once

#include <cstdint>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/config/config.hpp"

namespace dainsleif {

enum class PolicyAction : uint8_t {
    // Package or hostname is not in explicit test scope; preserve platform default verification.
    PassThroughDefault = 0,
    // Target matched AND presented certificate chain matches an explicitly configured custom CA
    // or authorized SPKI fingerprint.
    AllowConfiguredTrust = 1,
    // Target matched AND pin relaxation is enabled for this domain.
    AllowPinRelaxation = 2,
    // Target matched, default verification failed, and certificate is NOT authorized by policy.
    // Dainsleif MUST NOT override verification failure.
    DenyUntrusted = 3,
};

DAINSLEIF_API const char* PolicyActionToString(PolicyAction action) noexcept;

struct DAINSLEIF_API CertificateChainView {
    // Raw X.509 DER-encoded certificates in chain order (leaf first, optional intermediates/root).
    std::vector<std::span<const uint8_t>> der_certificates;
    // Optional pre-computed SHA-256 hex fingerprints (e.g., when supplied by Java/SPKI layer).
    std::vector<std::string> spki_sha256_hex;
    // Optional pre-computed certificate DER SHA-256 hex fingerprints.
    std::vector<std::string> cert_sha256_hex;
};

struct DAINSLEIF_API PolicyDecision {
    PolicyAction action = PolicyAction::PassThroughDefault;
    std::string matched_package;
    std::string matched_domain_pattern;
    std::string matched_fingerprint;
    std::string reason;

    [[nodiscard]] bool ShouldOverrideTrustFailure() const noexcept {
        return action == PolicyAction::AllowConfiguredTrust;
    }

    [[nodiscard]] bool ShouldRelaxPinning() const noexcept {
        return action == PolicyAction::AllowPinRelaxation ||
               action == PolicyAction::AllowConfiguredTrust;
    }
};

class DAINSLEIF_API PolicyEngine {
public:
    PolicyEngine() = default;

    // Replaces active configuration after re-validating all security invariants.
    Status LoadConfig(DainsleifConfig config, std::string* error_out = nullptr);

    // Immediately disables all policy overrides (rollback / kill switch).
    void ClearAndDisable() noexcept;

    [[nodiscard]] bool IsEnabled() const noexcept;

    // Quick check for Loader / Adapter activation: true only if `package_name` is explicitly listed.
    [[nodiscard]] bool IsPackageTargeted(std::string_view package_name) const;

    // Returns a copy of the matched target policy if targeted, else nullptr-equivalent bool.
    [[nodiscard]] bool GetTargetPolicy(std::string_view package_name, TargetPolicy& out) const;

    // Evaluates whether a certificate verification failure on (package, hostname, chain)
    // matches an explicitly authorized custom CA or SPKI fingerprint.
    [[nodiscard]] PolicyDecision EvaluateTlsTrust(
        std::string_view package_name,
        std::string_view hostname,
        const CertificateChainView& chain) const;

    // Evaluates whether app-level certificate pinning (OkHttp/Cronet) may be relaxed
    // for (package, hostname) — requires explicit package, explicit domain match,
    // `allow_pin_relaxation == true`, and optionally a verified chain/CA match.
    [[nodiscard]] PolicyDecision EvaluatePinRelaxation(
        std::string_view package_name,
        std::string_view hostname,
        const CertificateChainView* optional_chain = nullptr) const;

    // Domain matcher: exact match or single-level/multi-level scoped subdomain match
    // for validated patterns like "*.staging.example.test".
    [[nodiscard]] static bool MatchDomainPattern(std::string_view pattern,
                                                 std::string_view hostname) noexcept;

private:
    mutable std::shared_mutex mu_;
    DainsleifConfig config_{};
    bool configured_ = false;
};

}  // namespace dainsleif
