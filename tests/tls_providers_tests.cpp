// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Native TLS Provider SPI, BoringSSL & OpenSSL multi-instance tests

#include "tests/test_framework.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/logging/logger.hpp"
#include "core/policy/policy_engine.hpp"
#include "core/policy/sha256.hpp"
#include "engines/native/mock_native_backend.hpp"
#include "engines/native/native_engine.hpp"
#include "tls_providers/boringssl/boringssl_provider.hpp"
#include "tls_providers/openssl/openssl_provider.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

using namespace dainsleif;

namespace {

void DummySym1() {}
void DummySym2() {}
void DummySym3() {}
void DummySym4() {}
void DummySym5() {}
void DummySym6() {}
int DummyBsslCallback(void*, uint8_t*) { return 1; }

std::vector<uint8_t> Bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t*>(s.data()),
            reinterpret_cast<const uint8_t*>(s.data()) + s.size()};
}

}  // namespace

DAINSLEIF_TEST(MultiInstanceBoringSslAndOpenSslCoexistenceAndLazyLoad) {
    auto mock = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* mock_ptr = mock.get();

    // Pre-loaded system Conscrypt BoringSSL + third-party OpenSSL SDK
    LoadedModuleInfo sys_bssl{"libssl.so", "/system/lib64/libssl.so", 0x70000000, 0x90000};
    LoadedModuleInfo sdk_ossl{"libthirdparty_ssl.so",
                              "/data/app/qa/lib/arm64/libthirdparty_ssl.so", 0x71000000, 0xa0000};

    mock_ptr->AddModule(sys_bssl, {
                                      {"SSL_CTX_set_custom_verify", reinterpret_cast<void*>(&DummySym1)},
                                      {"SSL_set_custom_verify", reinterpret_cast<void*>(&DummySym2)},
                                      {"X509_verify_cert", reinterpret_cast<void*>(&DummySym3)},
                                  });
    mock_ptr->AddModule(sdk_ossl, {
                                      {"X509_verify_cert", reinterpret_cast<void*>(&DummySym4)},
                                      {"SSL_CTX_set_verify", reinterpret_cast<void*>(&DummySym5)},
                                  });

    Diagnostics diag;
    NativeEngine native_engine(std::move(mock));
    EXPECT_TRUE(native_engine.Initialize(&diag).ok());

    const auto ca_der = Bytes("BORINGSSL-QA-ROOT-CA");
    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.qa";
    rule.allowed_domains = {"api.qa.test"};
    rule.trusted_cas.push_back({"QA-Root", ComputeSha256Hex(ca_der), ca_der});
    cfg.targets.push_back(rule);

    PolicyEngine policy;
    EXPECT_TRUE(policy.LoadConfig(cfg).ok());

    TlsProviderRegistry registry;
    RegisterBuiltInTlsProviders(registry);
    EXPECT_EQ(registry.ProviderCount(), 2U);

    TlsProviderContext ctx{"com.example.qa", &policy, &native_engine, &diag};
    EXPECT_TRUE(registry.AttachToNativeEngine(ctx).ok());

    // System libssl.so -> boringssl; third-party OpenSSL -> openssl
    EXPECT_EQ(registry.ProviderForModule(sys_bssl.InstanceKey()), std::string("boringssl"));
    EXPECT_EQ(registry.ProviderForModule(sdk_ossl.InstanceKey()), std::string("openssl"));
    EXPECT_EQ(registry.AttachedModuleCount(), 2U);

    // Lazy dlopen of libcronet.so (a SECOND BoringSSL instance in the same process!)
    LoadedModuleInfo cronet{"libcronet.129.so", "/data/app/qa/lib/arm64/libcronet.129.so",
                            0x72000000, 0x300000};
    mock_ptr->SimulateModuleLoad(
        cronet, {{"SSL_CTX_set_custom_verify", reinterpret_cast<void*>(&DummySym6)}});

    EXPECT_EQ(registry.ProviderForModule(cronet.InstanceKey()), std::string("boringssl"));
    EXPECT_EQ(registry.AttachedModuleCount(), 3U);

    auto* bssl = dynamic_cast<BoringSslProvider*>(registry.FindProvider("boringssl"));
    auto* ossl = dynamic_cast<OpenSslProvider*>(registry.FindProvider("openssl"));
    EXPECT_TRUE(bssl != nullptr);
    EXPECT_TRUE(ossl != nullptr);
    EXPECT_EQ(bssl->AttachedModuleCount(), 2U);
    EXPECT_EQ(ossl->AttachedModuleCount(), 1U);

    // Verify policy evaluation through BoringSSL & OpenSSL bridges:
    CertificateChainView authorized_chain;
    authorized_chain.der_certificates.push_back(ca_der);

    const auto unknown_der = Bytes("ROGUE-UNTRUSTED-CA");
    CertificateChainView untrusted_chain;
    untrusted_chain.der_certificates.push_back(unknown_der);

    // Authorized CA on configured domain -> allowed
    EXPECT_EQ(bssl->EvaluateCustomVerify(cronet.InstanceKey(), "api.qa.test", authorized_chain,
                                         BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Ok);
    EXPECT_EQ(ossl->EvaluateX509VerifyResult(sdk_ossl.InstanceKey(), "api.qa.test",
                                             authorized_chain, 0),
              1);

    // Unknown CA on configured domain -> DENIED (no global trust-all!)
    EXPECT_EQ(bssl->EvaluateCustomVerify(cronet.InstanceKey(), "api.qa.test", untrusted_chain,
                                         BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Invalid);
    EXPECT_EQ(ossl->EvaluateX509VerifyResult(sdk_ossl.InstanceKey(), "api.qa.test",
                                             untrusted_chain, 0),
              0);

    // Unconfigured domain even with authorized CA -> DENIED (pass-through preserves failure)
    EXPECT_EQ(bssl->EvaluateCustomVerify(cronet.InstanceKey(), "unconfigured.example.org",
                                         authorized_chain, BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Invalid);

    // Custom verify callback wrapping preservation & cleanup on dlclose
    int fake_ssl_obj = 42;
    bssl->RecordOriginalCustomVerify(&fake_ssl_obj, cronet.InstanceKey(), &DummyBsslCallback);
    EXPECT_TRUE(bssl->LookupOriginalCustomVerify(&fake_ssl_obj) == &DummyBsslCallback);

    mock_ptr->SimulateModuleUnload(cronet);
    EXPECT_EQ(bssl->AttachedModuleCount(), 1U);
    EXPECT_TRUE(bssl->LookupOriginalCustomVerify(&fake_ssl_obj) == nullptr);

    // Full rollback removes every hook cleanly
    registry.DetachAll();
    EXPECT_EQ(registry.AttachedModuleCount(), 0U);
    EXPECT_EQ(native_engine.ActiveHookCount(), 0U);
}

DAINSLEIF_TEST(TlsVerifyBridgeRespectsReentrancyAndPassThrough) {
    const auto ca_der = Bytes("REENTRANT-CA");
    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.qa";
    rule.allowed_domains = {"api.qa.test"};
    rule.trusted_cas.push_back({"QA", ComputeSha256Hex(ca_der), ca_der});
    cfg.targets.push_back(rule);

    PolicyEngine policy;
    EXPECT_TRUE(policy.LoadConfig(cfg).ok());

    TlsVerifyEvent evt;
    evt.module_key = "/system/lib64/libssl.so@0x7000";
    evt.package_name = "com.example.qa";
    evt.hostname = "api.qa.test";
    evt.original_verify_ok = false;
    evt.chain.der_certificates.push_back(ca_der);

    // Simulating an active re-entrancy lock on this thread -> safely passes through without override
    const uint64_t key = MakeReentrancyKey(evt.module_key, "tls_verify_bridge");
    {
        ScopedReentrancyGuard active(key);
        const auto outcome = TlsVerifyBridge::Evaluate(&policy, evt);
        EXPECT_FALSE(outcome.allow_connection);
        EXPECT_FALSE(outcome.overridden_by_policy);
    }

    // Outside re-entrancy -> normal authorized override succeeds
    const auto ok_outcome = TlsVerifyBridge::Evaluate(&policy, evt);
    EXPECT_TRUE(ok_outcome.allow_connection);
    EXPECT_TRUE(ok_outcome.overridden_by_policy);
}

int main() {
    Logger::Instance().SetMinLevel(LogLevel::Warn);
    return dainsleif::test::RunAllTests();
}
