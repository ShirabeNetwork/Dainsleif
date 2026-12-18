// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Core library unit & integration tests

#include "tests/test_framework.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/lifecycle/runtime.hpp"
#include "core/logging/logger.hpp"
#include "core/policy/policy_engine.hpp"
#include "core/policy/sha256.hpp"

using namespace dainsleif;

namespace {

std::vector<uint8_t> MakeBytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t*>(s.data()),
            reinterpret_cast<const uint8_t*>(s.data()) + s.size()};
}

class StubAdapter : public IAdapter {
public:
    StubAdapter(std::string name,
                AdapterTier tier,
                int prio,
                bool applicable,
                Status activate_status,
                bool throw_on_activate,
                std::vector<std::string>* log)
        : name_(std::move(name)),
          tier_(tier),
          prio_(prio),
          applicable_(applicable),
          activate_status_(activate_status),
          throw_on_activate_(throw_on_activate),
          log_(log) {}

    std::string_view Name() const noexcept override { return name_; }
    AdapterTier Tier() const noexcept override { return tier_; }
    int Priority() const noexcept override { return prio_; }
    bool IsApplicable(const AdapterContext&) const override { return applicable_; }

    Status Activate(const AdapterContext&) override {
        if (log_) log_->push_back("activate:" + name_);
        if (throw_on_activate_) {
            throw std::runtime_error("simulated adapter fault");
        }
        return activate_status_;
    }

    Status Deactivate() noexcept override {
        if (log_) log_->push_back("deactivate:" + name_);
        return Status::Ok();
    }

private:
    std::string name_;
    AdapterTier tier_;
    int prio_;
    bool applicable_;
    Status activate_status_;
    bool throw_on_activate_;
    std::vector<std::string>* log_;
};

}  // namespace

DAINSLEIF_TEST(Sha256KnownVectorsAndNormalization) {
    // Empty string NIST FIPS 180-4 test vector
    EXPECT_EQ(ComputeSha256Hex({}),
              std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));

    // "abc" NIST vector
    const auto abc = MakeBytes("abc");
    const std::string abc_hex = ComputeSha256Hex(abc);
    EXPECT_EQ(abc_hex,
              std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // Fingerprint normalization (prefix + colons + uppercase)
    const std::string norm = NormalizeSha256Fingerprint(
        "SHA256/BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:"
        "B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD");
    EXPECT_EQ(norm, abc_hex);
    EXPECT_TRUE(ConstantTimeEquals(norm, abc_hex));
    EXPECT_TRUE(NormalizeSha256Fingerprint("not-hex").empty());
    EXPECT_TRUE(NormalizeSha256Fingerprint("deadbeef").empty());
}

DAINSLEIF_TEST(ConfigRejectsGlobalTrustAllAndWildcards) {
    // 1. Global trust_all forbidden
    const auto r1 = ParseConfigJson(R"({
        "schema_version": 1,
        "enabled": true,
        "trust_all": true,
        "targets": []
    })");
    EXPECT_FALSE(r1.status.ok());
    EXPECT_EQ(r1.status.code, ErrorCode::SecurityPolicyViolation);

    // 2. Wildcard package forbidden
    const auto r2 = ParseConfigJson(R"({
        "schema_version": 1,
        "targets": [{
            "package_name": "com.example.*",
            "allowed_domains": ["api.example.test"],
            "trusted_cas": ["ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]
        }]
    })");
    EXPECT_FALSE(r2.status.ok());
    EXPECT_EQ(r2.status.code, ErrorCode::SecurityPolicyViolation);

    // 3. Bare "*" or TLD "*.com" domain forbidden
    EXPECT_FALSE(IsValidDomainPattern("*"));
    EXPECT_FALSE(IsValidDomainPattern("*.*"));
    EXPECT_FALSE(IsValidDomainPattern("*.com"));
    EXPECT_TRUE(IsValidDomainPattern("*.staging.example.test"));
    EXPECT_TRUE(IsValidDomainPattern("api.staging.example.test"));

    // 4. Empty trusted_cas & empty SPKI forbidden (no unconditional trust-all)
    const auto r3 = ParseConfigJson(R"({
        "schema_version": 1,
        "targets": [{
            "package_name": "com.example.demo",
            "allowed_domains": ["api.example.test"],
            "trusted_cas": []
        }]
    })");
    EXPECT_FALSE(r3.status.ok());
    EXPECT_EQ(r3.status.code, ErrorCode::SecurityPolicyViolation);
}

DAINSLEIF_TEST(ConfigParseSerializeAndPackageFilter) {
    const std::string ca1_fp = ComputeSha256Hex(MakeBytes("TEST-CA-1-DER"));
    const std::string ca2_fp = ComputeSha256Hex(MakeBytes("TEST-CA-2-DER"));

    const std::string json = R"({
        "schema_version": 1,
        "enabled": true,
        "deployment_mode": "root_zygisk",
        "log_level": "debug",
        "targets": [
            {
                "package_name": "com.example.owned",
                "allowed_domains": ["api.example.test", "*.staging.example.test"],
                "trusted_cas": [{"label": "QA-Root", "sha256": ")" + ca1_fp + R"("}],
                "allow_pin_relaxation": true,
                "enable_tier2_adapters": true
            },
            {
                "package_name": "com.example.other",
                "allowed_domains": ["other.example.test"],
                "trusted_cas": [")" + ca2_fp + R"("],
                "allow_pin_relaxation": false
            }
        ]
    })";

    const auto parsed = ParseConfigJson(json);
    EXPECT_TRUE(parsed.status.ok());
    EXPECT_EQ(parsed.config.targets.size(), 2U);
    EXPECT_EQ(parsed.config.deployment_mode, DeploymentMode::RootZygisk);

    // Least-privilege package filter
    const auto filtered = parsed.config.FilterForPackage("com.example.owned");
    EXPECT_EQ(filtered.targets.size(), 1U);
    EXPECT_EQ(filtered.targets[0].package_name, std::string("com.example.owned"));

    // Round-trip serialization
    const std::string roundtrip = SerializeConfigJson(filtered);
    const auto reparsed = ParseConfigJson(roundtrip);
    EXPECT_TRUE(reparsed.status.ok());
    EXPECT_EQ(reparsed.config.targets.size(), 1U);
    EXPECT_EQ(reparsed.config.targets[0].trusted_cas[0].sha256_der_hex, ca1_fp);
}

DAINSLEIF_TEST(PolicyEngineSecureByDefaultEvaluation) {
    const auto ca_der = MakeBytes("AUTHORIZED-TEST-CA-DER");
    const auto untrusted_der = MakeBytes("UNKNOWN-ATTACKER-CA-DER");
    const std::string ca_fp = ComputeSha256Hex(ca_der);

    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.owned";
    rule.allowed_domains = {"api.example.test", "*.staging.example.test"};
    rule.trusted_cas.push_back({"StagingCA", ca_fp, ca_der});
    rule.allow_pin_relaxation = true;
    cfg.targets.push_back(rule);

    PolicyEngine engine;
    EXPECT_TRUE(engine.LoadConfig(cfg).ok());

    // 1. Untargeted package -> PassThroughDefault
    CertificateChainView good_chain;
    good_chain.der_certificates.push_back(ca_der);
    const auto d_untargeted = engine.EvaluateTlsTrust("com.unrelated.bank", "api.example.test", good_chain);
    EXPECT_EQ(d_untargeted.action, PolicyAction::PassThroughDefault);
    EXPECT_FALSE(d_untargeted.ShouldOverrideTrustFailure());

    // 2. Targeted package, untargeted domain -> PassThroughDefault
    const auto d_domain_miss = engine.EvaluateTlsTrust("com.example.owned", "other.org", good_chain);
    EXPECT_EQ(d_domain_miss.action, PolicyAction::PassThroughDefault);

    // Wildcard must NOT match bare parent domain or suffix-spoofed domain
    EXPECT_FALSE(PolicyEngine::MatchDomainPattern("*.staging.example.test", "staging.example.test"));
    EXPECT_FALSE(PolicyEngine::MatchDomainPattern("*.staging.example.test", "evilstaging.example.test"));
    EXPECT_TRUE(PolicyEngine::MatchDomainPattern("*.staging.example.test", "app.staging.example.test"));

    // 3. Targeted package + domain + authorized CA -> AllowConfiguredTrust
    const auto d_allow = engine.EvaluateTlsTrust("com.example.owned", "sub.staging.example.test", good_chain);
    EXPECT_EQ(d_allow.action, PolicyAction::AllowConfiguredTrust);
    EXPECT_TRUE(d_allow.ShouldOverrideTrustFailure());
    EXPECT_EQ(d_allow.matched_fingerprint, ca_fp);

    // 4. Targeted package + domain + UNKNOWN cert -> DenyUntrusted (never global trust-all!)
    CertificateChainView bad_chain;
    bad_chain.der_certificates.push_back(untrusted_der);
    const auto d_deny = engine.EvaluateTlsTrust("com.example.owned", "api.example.test", bad_chain);
    EXPECT_EQ(d_deny.action, PolicyAction::DenyUntrusted);
    EXPECT_FALSE(d_deny.ShouldOverrideTrustFailure());

    // 5. Pin relaxation checks
    const auto p_ok = engine.EvaluatePinRelaxation("com.example.owned", "api.example.test", &good_chain);
    EXPECT_TRUE(p_ok.ShouldRelaxPinning());
    const auto p_bad = engine.EvaluatePinRelaxation("com.example.owned", "api.example.test", &bad_chain);
    EXPECT_EQ(p_bad.action, PolicyAction::DenyUntrusted);
    EXPECT_FALSE(p_bad.ShouldRelaxPinning());
}

DAINSLEIF_TEST(RuntimeLifecycleFailSafeIsolationAndRollback) {
    std::vector<std::string> events;
    bool engine_torn_down = false;

    const auto ca_der = MakeBytes("RUNTIME-CA-DER");
    DainsleifConfig cfg;
    cfg.deployment_mode = DeploymentMode::HostTest;
    TargetPolicy rule;
    rule.package_name = "com.example.qa";
    rule.allowed_domains = {"qa.example.test"};
    rule.trusted_cas.push_back({"QA", ComputeSha256Hex(ca_der), ca_der});
    rule.enable_tier2_adapters = true;
    cfg.targets.push_back(rule);

    DainsleifRuntime runtime;
    EXPECT_TRUE(runtime.Configure(cfg).ok());
    EXPECT_EQ(runtime.State(), LifecycleState::Configured);

    // Register Tier1 healthy adapter, Tier1 throwing adapter (must be isolated),
    // and Tier2 failing adapter (must degrade silently without crashing host).
    EXPECT_TRUE(runtime.Adapters()
                    .RegisterAdapter(std::make_unique<StubAdapter>(
                        "tier1_ok", AdapterTier::Tier1, 10, true, Status::Ok(), false, &events))
                    .ok());
    EXPECT_TRUE(runtime.Adapters()
                    .RegisterAdapter(std::make_unique<StubAdapter>(
                        "tier1_faulty", AdapterTier::Tier1, 20, true, Status::Ok(), true, &events))
                    .ok());
    EXPECT_TRUE(runtime.Adapters()
                    .RegisterAdapter(std::make_unique<StubAdapter>(
                        "tier2_miss", AdapterTier::Tier2, 10, true,
                        Status::Error(ErrorCode::SymbolNotFound, "pattern not found"), false,
                        &events))
                    .ok());

    BootstrapOptions opts;
    opts.package_name = "com.example.qa";
    opts.deployment_mode = DeploymentMode::HostTest;
    opts.engine_teardown_hook = [&]() { engine_torn_down = true; };

    EXPECT_TRUE(runtime.Start(opts).ok());
    EXPECT_EQ(runtime.State(), LifecycleState::Degraded);
    EXPECT_EQ(runtime.Adapters().ActiveCount(), 1U);
    EXPECT_EQ(runtime.GetDiagnostics().GetComponentHealth("tier1_ok").health,
              ComponentHealth::Active);
    EXPECT_EQ(runtime.GetDiagnostics().GetComponentHealth("tier2_miss").health,
              ComponentHealth::Degraded);

    const std::string diag_json = runtime.GetDiagnostics().ExportSummaryJson();
    EXPECT_TRUE(diag_json.find("\"tier1_ok\"") != std::string::npos);

    // Rollback must deactivate active adapters, run engine teardown, and clear policy
    runtime.Rollback();
    EXPECT_EQ(runtime.State(), LifecycleState::RolledBack);
    EXPECT_EQ(runtime.Adapters().ActiveCount(), 0U);
    EXPECT_TRUE(engine_torn_down);
    EXPECT_FALSE(runtime.Policy().IsEnabled());
}

DAINSLEIF_TEST(RuntimeSkipsUntargetedPackagesWithZeroHooks) {
    const auto ca_der = MakeBytes("CA-DER");
    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.onlythis";
    rule.allowed_domains = {"qa.example.test"};
    rule.trusted_cas.push_back({"QA", ComputeSha256Hex(ca_der), ca_der});
    cfg.targets.push_back(rule);

    DainsleifRuntime runtime;
    EXPECT_TRUE(runtime.Configure(cfg).ok());

    bool engine_init_called = false;
    BootstrapOptions opts;
    opts.package_name = "com.example.unrelated";
    opts.deployment_mode = DeploymentMode::HostTest;
    opts.engine_init_hook = [&](Diagnostics&) {
        engine_init_called = true;
        return Status::Ok();
    };

    EXPECT_TRUE(runtime.Start(opts).ok());
    EXPECT_FALSE(engine_init_called);
    EXPECT_EQ(runtime.State(), LifecycleState::Disabled);
}

int main() {
    Logger::Instance().SetMinLevel(LogLevel::Warn);
    return dainsleif::test::RunAllTests();
}
