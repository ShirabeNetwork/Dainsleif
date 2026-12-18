// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Secure-by-default TLS Trust Policy Engine implementation

#include "core/policy/policy_engine.hpp"

#include <cctype>
#include <mutex>

#include "core/policy/sha256.hpp"

namespace dainsleif {

namespace {

std::string NormalizeHost(std::string_view host) {
    // Strip trailing dot (FQDN form) and lowercase ASCII.
    while (!host.empty() && host.back() == '.') {
        host.remove_suffix(1);
    }
    std::string out;
    out.reserve(host.size());
    for (char c : host) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool MatchesTargetFingerprint(const TargetPolicy& rule,
                              const CertificateChainView& chain,
                              std::string& matched_fp_out) {
    // 1. Check raw DER certificates in the presented chain.
    for (const auto& der : chain.der_certificates) {
        if (der.empty()) continue;
        const std::string fp = ComputeSha256Hex(der);
        for (const auto& ca : rule.trusted_cas) {
            if (ConstantTimeEquals(fp, ca.sha256_der_hex)) {
                matched_fp_out = fp;
                return true;
            }
        }
    }

    // 2. Check pre-computed certificate DER SHA-256 hex fingerprints.
    for (const auto& raw_fp : chain.cert_sha256_hex) {
        const std::string fp = NormalizeSha256Fingerprint(raw_fp);
        if (fp.empty()) continue;
        for (const auto& ca : rule.trusted_cas) {
            if (ConstantTimeEquals(fp, ca.sha256_der_hex)) {
                matched_fp_out = fp;
                return true;
            }
        }
    }

    // 3. Check SPKI SHA-256 hex fingerprints.
    for (const auto& raw_spki : chain.spki_sha256_hex) {
        const std::string spki = NormalizeSha256Fingerprint(raw_spki);
        if (spki.empty()) continue;
        for (const auto& allowed : rule.allowed_spki_sha256) {
            if (ConstantTimeEquals(spki, allowed)) {
                matched_fp_out = spki;
                return true;
            }
        }
    }

    return false;
}

}  // namespace

const char* PolicyActionToString(PolicyAction action) noexcept {
    switch (action) {
        case PolicyAction::PassThroughDefault: return "PassThroughDefault";
        case PolicyAction::AllowConfiguredTrust: return "AllowConfiguredTrust";
        case PolicyAction::AllowPinRelaxation: return "AllowPinRelaxation";
        case PolicyAction::DenyUntrusted: return "DenyUntrusted";
    }
    return "Unknown";
}

bool PolicyEngine::MatchDomainPattern(std::string_view pattern,
                                      std::string_view hostname) noexcept {
    if (!IsValidDomainPattern(pattern) || hostname.empty()) {
        return false;
    }
    const std::string norm_pat = NormalizeHost(pattern);
    const std::string norm_host = NormalizeHost(hostname);
    if (norm_host.empty()) {
        return false;
    }

    if (norm_pat.size() >= 2 && norm_pat[0] == '*' && norm_pat[1] == '.') {
        // Pattern "*.example.test" matches "a.example.test" or "a.b.example.test",
        // NOT bare "example.test" and NOT "evilexample.test".
        const std::string_view suffix = std::string_view(norm_pat).substr(1);  // ".example.test"
        if (norm_host.size() <= suffix.size()) {
            return false;
        }
        return std::string_view(norm_host).ends_with(suffix);
    }

    return norm_pat == norm_host;
}

Status PolicyEngine::LoadConfig(DainsleifConfig config, std::string* error_out) {
    // Normalize all fingerprints and domains before storing.
    for (auto& target : config.targets) {
        for (auto& dom : target.allowed_domains) {
            dom = NormalizeHost(dom);
        }
        for (auto& ca : target.trusted_cas) {
            ca.sha256_der_hex = NormalizeSha256Fingerprint(ca.sha256_der_hex);
        }
        for (auto& spki : target.allowed_spki_sha256) {
            spki = NormalizeSha256Fingerprint(spki);
        }
    }

    Status v = ValidateConfig(config, error_out);
    if (!v.ok()) {
        return v;
    }

    std::unique_lock<std::shared_mutex> lock(mu_);
    config_ = std::move(config);
    configured_ = true;
    return Status::Ok();
}

void PolicyEngine::ClearAndDisable() noexcept {
    std::unique_lock<std::shared_mutex> lock(mu_);
    config_ = DainsleifConfig{};
    config_.enabled = false;
    configured_ = false;
}

bool PolicyEngine::IsEnabled() const noexcept {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return configured_ && config_.enabled;
}

bool PolicyEngine::IsPackageTargeted(std::string_view package_name) const {
    if (package_name.empty()) {
        return false;
    }
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!configured_ || !config_.enabled) {
        return false;
    }
    for (const auto& t : config_.targets) {
        if (t.package_name == package_name) {
            return true;
        }
    }
    return false;
}

bool PolicyEngine::GetTargetPolicy(std::string_view package_name, TargetPolicy& out) const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!configured_ || !config_.enabled) {
        return false;
    }
    for (const auto& t : config_.targets) {
        if (t.package_name == package_name) {
            out = t;
            return true;
        }
    }
    return false;
}

PolicyDecision PolicyEngine::EvaluateTlsTrust(std::string_view package_name,
                                              std::string_view hostname,
                                              const CertificateChainView& chain) const {
    PolicyDecision decision;
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!configured_ || !config_.enabled) {
        decision.action = PolicyAction::PassThroughDefault;
        decision.reason = "policy engine disabled or unconfigured";
        return decision;
    }

    for (const auto& rule : config_.targets) {
        if (rule.package_name != package_name) {
            continue;
        }

        std::string matched_dom;
        for (const auto& pat : rule.allowed_domains) {
            if (MatchDomainPattern(pat, hostname)) {
                matched_dom = pat;
                break;
            }
        }
        if (matched_dom.empty()) {
            decision.action = PolicyAction::PassThroughDefault;
            decision.matched_package = rule.package_name;
            decision.reason = "hostname outside explicit allowed_domains";
            return decision;
        }

        std::string matched_fp;
        if (MatchesTargetFingerprint(rule, chain, matched_fp)) {
            decision.action = PolicyAction::AllowConfiguredTrust;
            decision.matched_package = rule.package_name;
            decision.matched_domain_pattern = std::move(matched_dom);
            decision.matched_fingerprint = std::move(matched_fp);
            decision.reason = "matched explicitly configured trusted CA or SPKI fingerprint";
            return decision;
        }

        // Explicitly targeted package+domain, but presented chain does NOT match any configured
        // test CA or SPKI pin: refuse to blindly trust!
        decision.action = PolicyAction::DenyUntrusted;
        decision.matched_package = rule.package_name;
        decision.matched_domain_pattern = std::move(matched_dom);
        decision.reason = "certificate chain does not match any explicitly authorized CA or SPKI";
        return decision;
    }

    decision.action = PolicyAction::PassThroughDefault;
    decision.reason = "package not in explicit target list";
    return decision;
}

PolicyDecision PolicyEngine::EvaluatePinRelaxation(
    std::string_view package_name,
    std::string_view hostname,
    const CertificateChainView* optional_chain) const {
    PolicyDecision decision;
    std::shared_lock<std::shared_mutex> lock(mu_);
    if (!configured_ || !config_.enabled) {
        decision.action = PolicyAction::PassThroughDefault;
        decision.reason = "policy engine disabled or unconfigured";
        return decision;
    }

    for (const auto& rule : config_.targets) {
        if (rule.package_name != package_name) {
            continue;
        }

        std::string matched_dom;
        for (const auto& pat : rule.allowed_domains) {
            if (MatchDomainPattern(pat, hostname)) {
                matched_dom = pat;
                break;
            }
        }
        if (matched_dom.empty()) {
            decision.action = PolicyAction::PassThroughDefault;
            decision.matched_package = rule.package_name;
            decision.reason = "hostname outside explicit allowed_domains";
            return decision;
        }

        if (!rule.allow_pin_relaxation) {
            decision.action = PolicyAction::PassThroughDefault;
            decision.matched_package = rule.package_name;
            decision.matched_domain_pattern = std::move(matched_dom);
            decision.reason = "allow_pin_relaxation is false for target";
            return decision;
        }

        // If the caller provided the certificate chain, require it to match an authorized CA/SPKI.
        if (optional_chain != nullptr &&
            (!optional_chain->der_certificates.empty() ||
             !optional_chain->cert_sha256_hex.empty() ||
             !optional_chain->spki_sha256_hex.empty())) {
            std::string matched_fp;
            if (MatchesTargetFingerprint(rule, *optional_chain, matched_fp)) {
                decision.action = PolicyAction::AllowConfiguredTrust;
                decision.matched_package = rule.package_name;
                decision.matched_domain_pattern = std::move(matched_dom);
                decision.matched_fingerprint = std::move(matched_fp);
                decision.reason = "pin relaxation allowed for explicitly authorized chain";
                return decision;
            }
            decision.action = PolicyAction::DenyUntrusted;
            decision.matched_package = rule.package_name;
            decision.matched_domain_pattern = std::move(matched_dom);
            decision.reason = "pin relaxation denied: chain does not match configured test CA/SPKI";
            return decision;
        }

        decision.action = PolicyAction::AllowPinRelaxation;
        decision.matched_package = rule.package_name;
        decision.matched_domain_pattern = std::move(matched_dom);
        decision.reason = "pin relaxation authorized for explicitly configured target domain";
        return decision;
    }

    decision.action = PolicyAction::PassThroughDefault;
    decision.reason = "package not in explicit target list";
    return decision;
}

}  // namespace dainsleif
