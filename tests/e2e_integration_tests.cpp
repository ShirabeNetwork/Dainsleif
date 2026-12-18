// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Cross-Layer End-to-End Integration Tests
// Verifies Layer 0 -> Dual Loaders (Root Zygisk + Companion Socket & Non-Root Embedded)
// -> libdainsleif_core.so -> Native (ShadowHook+ByteHook) & ART (LSPlant) Engines
// -> Compile-Time TLS Providers (BoringSSL/OpenSSL + Community) -> Tier 1 & Tier 2 Adapters.

#include "tests/test_framework.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "adapters/conscrypt/conscrypt_adapter.hpp"
#include "adapters/cronet_official/cronet_adapter.hpp"
#include "adapters/flutter/flutter_adapter.hpp"
#include "adapters/okhttp/okhttp_adapter.hpp"
#include "adapters/webview/webview_adapter.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/lifecycle/runtime.hpp"
#include "core/logging/logger.hpp"
#include "core/policy/sha256.hpp"
#include "engines/art/lsplant/mock_art_backend.hpp"
#include "engines/native/mock_native_backend.hpp"
#include "loaders/common/loader_bootstrap.hpp"
#include "loaders/dainsleif-embedded/embedded_loader.hpp"
#include "loaders/dainsleif-zygisk/companion_protocol.hpp"
#include "loaders/dainsleif-zygisk/companion_server.hpp"
#include "loaders/dainsleif-zygisk/zygisk_loader.hpp"
#include "tls_providers/boringssl/boringssl_provider.hpp"
#include "tls_providers/openssl/openssl_provider.hpp"

using namespace dainsleif;
namespace fs = std::filesystem;

namespace {

void DummyBoringSslCtxSetCustomVerify() {}
void DummyBoringSslSetCustomVerify() {}
void DummyBoringSslX509VerifyCert() {}
void DummyOpenSslX509VerifyCert() {}
void DummyOpenSslCtxSetCertVerifyCb() {}
void DummyCronetBoringSslSetCustomVerify() {}
void DummyWolfSslCtxSetVerify() {}

std::vector<uint8_t> Bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t*>(s.data()),
            reinterpret_cast<const uint8_t*>(s.data()) + s.size()};
}

class TempDirGuard {
public:
    explicit TempDirGuard(const std::string& tag) {
        path_ = fs::temp_directory_path() /
                ("dainsleif_e2e_" + tag + "_" + std::to_string(::getpid()));
        fs::remove_all(path_);
        fs::create_directories(path_);
        ::chmod(path_.c_str(), 0700);
    }
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    [[nodiscard]] const fs::path& Path() const { return path_; }

private:
    fs::path path_;
};

void WriteFileWithMode(const fs::path& p, const std::vector<uint8_t>& data, mode_t mode) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    ofs.close();
    ::chmod(p.c_str(), mode);
}

void WriteTextWithMode(const fs::path& p, std::string_view text, mode_t mode) {
    WriteFileWithMode(p, Bytes(text), mode);
}

}  // namespace

// Scenario 1: Full Root Zygisk lifecycle — Layer 0 APEX CA -> Root Companion Unix Socket
// -> Zygisk preAppSpecialize / postAppSpecialize -> Multi-instance Lazy dlopen (libssl +
// libcronet.so) -> Conscrypt / OkHttp / Official Cronet selective verification -> Rollback.
DAINSLEIF_TEST(E2ERootZygiskFullStackLazyDlopenAndRollback) {
    TempDirGuard tmp("root_full");
    const auto qa_ca_der = Bytes("DAINSLEIF-E2E-QA-ROOT-CA-DER");
    const std::string qa_ca_fp = ComputeSha256Hex(qa_ca_der);
    const auto rogue_ca_der = Bytes("DAINSLEIF-E2E-ROGUE-UNTRUSTED-CA");
    const std::string rogue_ca_fp = ComputeSha256Hex(rogue_ca_der);

    const std::string master_cfg = R"({
      "schema_version": 1,
      "enabled": true,
      "log_level": "warn",
      "targets": [
        {
          "package_name": "org.dainsleif.demo",
          "allowed_domains": ["api.dainsleif.local", "*.staging.dainsleif.local"],
          "trusted_cas": [{"label": "DemoQARoot", "sha256_der_hex": ")" +
                                   qa_ca_fp + R"("}],
          "allow_pin_relaxation": true,
          "enable_native_tls_hooks": true,
          "enable_art_hooks": true,
          "enable_tier2_adapters": true
        },
        {
          "package_name": "com.other.isolated",
          "allowed_domains": ["private.other.test"],
          "trusted_cas": [{"label": "OtherCA", "sha256_der_hex": ")" +
                                   rogue_ca_fp + R"("}],
          "allow_pin_relaxation": false
        }
      ]
    })";

    WriteTextWithMode(tmp.Path() / "config.json", master_cfg, 0600);
    WriteFileWithMode(tmp.Path() / "certs" / (qa_ca_fp + ".der"), qa_ca_der, 0600);
    WriteTextWithMode(tmp.Path() / "state" / "layer0_mode", "apex_system_ca\n", 0600);

    CompanionServerOptions sopts;
    sopts.config_dir = tmp.Path().string();
    sopts.require_root_owner = false;
    sopts.enforce_peer_cred = true;
    CompanionServer server(sopts);

    int fds[2] = {-1, -1};
    EXPECT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    std::thread companion_thread([&]() {
        (void)server.HandleClientFd(fds[1]);
        ::close(fds[1]);
    });

    ZygiskLoaderController zygisk;
    ZygiskProcessInfo proc;
    proc.uid = static_cast<uint32_t>(::geteuid());
    proc.pid = static_cast<uint32_t>(::getpid());
    proc.nice_name = "org.dainsleif.demo";
    proc.app_data_dir = "/data/user/0/org.dainsleif.demo";

    const auto dec = zygisk.HandlePreAppSpecialize(proc, fds[0]);
    ::close(fds[0]);
    companion_thread.join();

    EXPECT_TRUE(dec.should_activate);
    EXPECT_FALSE(dec.request_dlclose);
    EXPECT_EQ(dec.layer0_state, Layer0State::ApexSystemCaMounted);
    EXPECT_EQ(dec.delivered_config.targets.size(), 1U);
    EXPECT_EQ(dec.delivered_config.targets[0].trusted_cas[0].der_bytes, qa_ca_der);

    // Prepare mock engines with pre-loaded system BoringSSL + OpenSSL before startup.
    auto mock_native = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* native_mock_ptr = mock_native.get();
    LoadedModuleInfo sys_boring{
        "libssl.so", "/apex/com.android.conscrypt/lib64/libssl.so", 0x7000000000ULL, 0x80000};
    native_mock_ptr->AddModule(
        sys_boring,
        {
            {"SSL_CTX_set_custom_verify", reinterpret_cast<void*>(&DummyBoringSslCtxSetCustomVerify)},
            {"SSL_set_custom_verify", reinterpret_cast<void*>(&DummyBoringSslSetCustomVerify)},
            {"X509_verify_cert", reinterpret_cast<void*>(&DummyBoringSslX509VerifyCert)},
        });

    LoadedModuleInfo third_party_openssl{
        "libcrypto_sdk.so", "/data/app/org.dainsleif.demo/lib/arm64/libcrypto_sdk.so", 0x7100000000ULL,
        0x90000};
    native_mock_ptr->AddModule(
        third_party_openssl,
        {
            {"X509_verify_cert", reinterpret_cast<void*>(&DummyOpenSslX509VerifyCert)},
            {"SSL_CTX_set_cert_verify_callback",
             reinterpret_cast<void*>(&DummyOpenSslCtxSetCertVerifyCb)},
        });

    auto mock_art = std::make_unique<MockArtHookBackend>();
    MockArtHookBackend* art_mock_ptr = mock_art.get();

    DainsleifRuntime runtime;
    LoaderBootstrap bootstrap(runtime);
    EXPECT_TRUE(zygisk
                    .HandlePostAppSpecialize(bootstrap, nullptr, 35, std::move(mock_native),
                                             std::move(mock_art))
                    .ok());

    // 1. Pre-loaded BoringSSL & OpenSSL modules were attached independently.
    EXPECT_EQ(bootstrap.GetTlsRegistry()->ProviderForModule(sys_boring.InstanceKey()), "boringssl");
    EXPECT_EQ(bootstrap.GetTlsRegistry()->ProviderForModule(third_party_openssl.InstanceKey()),
              "openssl");

    // 2. Lazy dlopen of official Maven libcronet.so AFTER startup triggers automatic hot-attach!
    LoadedModuleInfo lazy_cronet{
        "libcronet.129.0.6668.70.so",
        "/data/app/org.dainsleif.demo/lib/arm64/libcronet.129.0.6668.70.so",
        0x7200000000ULL,
        0x200000};
    native_mock_ptr->SimulateModuleLoad(
        lazy_cronet,
        {
            {"SSL_CTX_set_custom_verify",
             reinterpret_cast<void*>(&DummyCronetBoringSslSetCustomVerify)},
        });
    EXPECT_EQ(bootstrap.GetTlsRegistry()->ProviderForModule(lazy_cronet.InstanceKey()), "boringssl");

    // 3. BoringSSL provider evaluates custom verify strictly via policy engine.
    auto* boring =
        dynamic_cast<BoringSslProvider*>(bootstrap.GetTlsRegistry()->FindProvider("boringssl"));
    EXPECT_TRUE(boring != nullptr);

    CertificateChainView qa_chain;
    qa_chain.der_certificates.push_back(qa_ca_der);
    EXPECT_EQ(boring->EvaluateCustomVerify(lazy_cronet.InstanceKey(), "api.dainsleif.local",
                                           qa_chain, BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Ok);

    CertificateChainView rogue_chain;
    rogue_chain.der_certificates.push_back(rogue_ca_der);
    EXPECT_EQ(boring->EvaluateCustomVerify(lazy_cronet.InstanceKey(), "api.dainsleif.local",
                                           rogue_chain, BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Invalid);

    // Out-of-scope domain rejected even with QA CA!
    EXPECT_EQ(boring->EvaluateCustomVerify(lazy_cronet.InstanceKey(), "payments.external.org",
                                           qa_chain, BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Invalid);

    // 4. Tier 1 Java Adapters (OkHttp, Conscrypt, Cronet Java) & Tier 2 WebView enforce policy.
    JavaMethodInvocation ok_qa;
    ok_qa.hostname = "api.dainsleif.local";
    ok_qa.cert_sha256_hex = {qa_ca_fp};
    EXPECT_TRUE(art_mock_ptr->SimulateInvocation(OkHttpAdapter::CheckListSpec(), ok_qa).skip_original);

    JavaMethodInvocation ok_rogue;
    ok_rogue.hostname = "api.dainsleif.local";
    ok_rogue.cert_sha256_hex = {rogue_ca_fp};
    EXPECT_FALSE(
        art_mock_ptr->SimulateInvocation(OkHttpAdapter::CheckListSpec(), ok_rogue).skip_original);

    JavaMethodInvocation cs_sub;
    cs_sub.hostname = "canary.staging.dainsleif.local";
    cs_sub.cert_sha256_hex = {qa_ca_fp};
    EXPECT_TRUE(
        art_mock_ptr->SimulateInvocation(ConscryptAdapter::VerifyChainSpec(), cs_sub).allow_override);

    JavaMethodInvocation cronet_pin;
    cronet_pin.hostname = "api.dainsleif.local";
    cronet_pin.cert_sha256_hex = {qa_ca_fp};
    EXPECT_TRUE(art_mock_ptr
                    ->SimulateInvocation(CronetOfficialAdapter::BuilderAddPublicKeyPinsSpec(),
                                         cronet_pin)
                    .skip_original);

    JavaMethodInvocation webview_qa;
    webview_qa.hostname = "api.dainsleif.local";
    webview_qa.cert_sha256_hex = {qa_ca_fp};
    EXPECT_TRUE(art_mock_ptr
                    ->SimulateInvocation(WebViewAdapter::WebViewClientOnReceivedSslErrorSpec(),
                                         webview_qa)
                    .allow_override);

    // 5. Diagnostics JSON summary reflects Layer 0 APEX + RootZygisk cleanly.
    const std::string diag_json = runtime.GetDiagnostics().ExportSummaryJson();
    EXPECT_TRUE(diag_json.find("root_zygisk") != std::string::npos);
    EXPECT_TRUE(diag_json.find("ApexSystemCaMounted") != std::string::npos);

    // 6. Full Rollback tears down all Native + ART hooks and disables policy.
    bootstrap.Rollback();
    EXPECT_EQ(bootstrap.State(), LifecycleState::RolledBack);
    EXPECT_FALSE(runtime.Policy().IsEnabled());
}

// Scenario 2: Non-Root Embedded Loader (APK Patcher layout) + Android 16 ART Safe Degradation
// + Native BoringSSL/OpenSSL preservation.
DAINSLEIF_TEST(E2ENonRootEmbeddedAndroid16ArtDegradationPreservesNativeAndLayer0) {
    TempDirGuard tmp("embedded_api36");
    const auto ca_der = Bytes("NON-ROOT-EMBEDDED-QA-CA-DER");
    const std::string ca_fp = ComputeSha256Hex(ca_der);

    const std::string embedded_cfg = R"({
      "schema_version": 1,
      "enabled": true,
      "deployment_mode": "non_root_embedded",
      "log_level": "warn",
      "targets": [
        {
          "package_name": "org.dainsleif.demo",
          "allowed_domains": ["api.dainsleif.local"],
          "trusted_cas": [{"label": "NonRootQA", "sha256_der_hex": ")" +
                                     ca_fp + R"("}],
          "allow_pin_relaxation": true,
          "enable_native_tls_hooks": true,
          "enable_art_hooks": true,
          "enable_tier2_adapters": true
        }
      ]
    })";

    WriteTextWithMode(tmp.Path() / "config.json", embedded_cfg, 0600);
    WriteFileWithMode(tmp.Path() / "certs" / (ca_fp + ".der"), ca_der, 0600);

    auto mock_native = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* native_mock_ptr = mock_native.get();
    LoadedModuleInfo cronet_mod{
        "libcronet.so", "/data/app/org.dainsleif.demo/lib/arm64/libcronet.so", 0x7300000000ULL,
        0x180000};
    native_mock_ptr->AddModule(
        cronet_mod,
        {
            {"SSL_CTX_set_custom_verify", reinterpret_cast<void*>(&DummyBoringSslCtxSetCustomVerify)},
        });

    auto failing_art = std::make_unique<MockArtHookBackend>();
    failing_art->SetAllSymbolsPresent(false);  // Simulate Android 16 ART symbol mismatch.

    DainsleifRuntime runtime;
    LoaderBootstrap bootstrap(runtime);

    EmbeddedLoadOptions opts;
    opts.package_name = "org.dainsleif.demo";
    opts.config_dir = tmp.Path().string();
    opts.network_security_config_present = true;
    opts.android_api_level = 36;
    opts.custom_native_backend = std::move(mock_native);
    opts.custom_art_backend = std::move(failing_art);

    EXPECT_TRUE(EmbeddedLoader::InitializeFromDirectory(bootstrap, std::move(opts)).ok());

    // Runtime degrades safely (NO crash!) while preserving Layer 0 + Native BoringSSL!
    EXPECT_EQ(bootstrap.State(), LifecycleState::Degraded);
    EXPECT_EQ(runtime.GetDiagnostics().Capabilities().deployment_mode,
              DeploymentMode::NonRootEmbedded);
    EXPECT_EQ(runtime.GetDiagnostics().Capabilities().layer0_state,
              Layer0State::NetworkSecurityConfigInjected);
    EXPECT_TRUE(bootstrap.GetArtEngine()->IsDegraded());
    EXPECT_TRUE(bootstrap.GetNativeEngine()->IsInitialized());
    EXPECT_EQ(bootstrap.GetTlsRegistry()->ProviderForModule(cronet_mod.InstanceKey()), "boringssl");

    auto* boring =
        dynamic_cast<BoringSslProvider*>(bootstrap.GetTlsRegistry()->FindProvider("boringssl"));
    EXPECT_TRUE(boring != nullptr);
    CertificateChainView chain;
    chain.der_certificates.push_back(ca_der);
    EXPECT_EQ(boring->EvaluateCustomVerify(cronet_mod.InstanceKey(), "api.dainsleif.local", chain,
                                           BoringSslVerifyResult::Invalid),
              BoringSslVerifyResult::Ok);

    bootstrap.Rollback();
}

// Scenario 3: Compile-time Community TLS Provider (wolfSSL/LibreSSL/mbedTLS) coexistence
// with built-in BoringSSL/OpenSSL (ZERO runtime external .so plugin loading).
DAINSLEIF_TEST(E2ECompileTimeCommunityProvidersCoexistWithBuiltIns) {
    const auto ca_der = Bytes("COMMUNITY-WOLFSSL-CA");
    const std::string ca_fp = ComputeSha256Hex(ca_der);

    const std::string cfg = R"({
      "schema_version": 1,
      "enabled": true,
      "targets": [
        {
          "package_name": "org.dainsleif.community",
          "allowed_domains": ["iot.dainsleif.local"],
          "trusted_cas": [{"label": "IoTQA", "sha256_der_hex": ")" +
                            ca_fp + R"("}],
          "enable_native_tls_hooks": true,
          "enable_art_hooks": false
        }
      ]
    })";

    auto mock_native = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* native_mock_ptr = mock_native.get();
    LoadedModuleInfo wolf_mod{
        "libwolfssl.so", "/data/app/org.dainsleif.community/lib/arm64/libwolfssl.so",
        0x7400000000ULL, 0x50000};
    native_mock_ptr->AddModule(
        wolf_mod,
        {
            {"wolfSSL_CTX_set_verify", reinterpret_cast<void*>(&DummyWolfSslCtxSetVerify)},
        });

    DainsleifRuntime runtime;
    LoaderBootstrap bootstrap(runtime);

    EmbeddedLoadOptions opts;
    opts.package_name = "org.dainsleif.community";
    opts.network_security_config_present = true;
    opts.custom_native_backend = std::move(mock_native);
    opts.custom_art_backend = std::make_unique<MockArtHookBackend>();

    EXPECT_TRUE(EmbeddedLoader::InitializeFromJson(bootstrap, std::move(opts), cfg).ok());
    EXPECT_EQ(bootstrap.State(), LifecycleState::Active);

#if defined(DAINSLEIF_WITH_COMMUNITY_EXAMPLES)
    EXPECT_TRUE(bootstrap.GetTlsRegistry()->FindProvider("wolfssl_example") != nullptr);
    EXPECT_TRUE(bootstrap.GetTlsRegistry()->FindProvider("libressl_example") != nullptr);
    EXPECT_TRUE(bootstrap.GetTlsRegistry()->FindProvider("mbedtls_example") != nullptr);
    EXPECT_EQ(bootstrap.GetTlsRegistry()->ProviderForModule(wolf_mod.InstanceKey()),
              "wolfssl_example");
#endif

    // Verify policy bridge enforces strict domain + CA match for community provider events.
    TlsVerifyEvent ev;
    ev.module_key = wolf_mod.InstanceKey();
    ev.package_name = "org.dainsleif.community";
    ev.hostname = "iot.dainsleif.local";
    ev.original_verify_ok = false;
    ev.chain.der_certificates.push_back(ca_der);
    EXPECT_TRUE(TlsVerifyBridge::Evaluate(&runtime.Policy(), ev).allow_connection);

    ev.hostname = "unlisted.external.org";
    EXPECT_FALSE(TlsVerifyBridge::Evaluate(&runtime.Policy(), ev).allow_connection);

    bootstrap.Rollback();
}

int main() {
    Logger::Instance().SetMinLevel(LogLevel::Off);
    return dainsleif::test::RunAllTests();
}
