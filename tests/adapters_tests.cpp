// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 1 (Conscrypt, OkHttp, Cronet) and Tier 2 (Flutter, MAUI, WebView) adapter tests

#include "tests/test_framework.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "adapters/conscrypt/conscrypt_adapter.hpp"
#include "adapters/cronet_official/cronet_adapter.hpp"
#include "adapters/flutter/flutter_adapter.hpp"
#include "adapters/maui/maui_adapter.hpp"
#include "adapters/okhttp/okhttp_adapter.hpp"
#include "adapters/registry.hpp"
#include "adapters/webview/webview_adapter.hpp"
#include "core/adapter_manager/adapter_manager.hpp"
#include "core/config/config.hpp"
#include "core/diagnostics/diagnostics.hpp"
#include "core/logging/logger.hpp"
#include "core/policy/policy_engine.hpp"
#include "core/policy/sha256.hpp"
#include "engines/art/lsplant/art_engine.hpp"
#include "engines/art/lsplant/mock_art_backend.hpp"
#include "engines/native/mock_native_backend.hpp"
#include "engines/native/native_engine.hpp"
#include "tls_providers/boringssl/boringssl_provider.hpp"
#include "tls_providers/openssl/openssl_provider.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

using namespace dainsleif;

namespace {

void DummyCronetCustomVerify() {}

std::vector<uint8_t> Bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t*>(s.data()),
            reinterpret_cast<const uint8_t*>(s.data()) + s.size()};
}

}  // namespace

DAINSLEIF_TEST(Tier1ConscryptOkHttpAndOfficialCronetAdapters) {
    const auto ca_der = Bytes("TIER1-TEST-CA-DER");
    const std::string ca_fp = ComputeSha256Hex(ca_der);
    const std::string rogue_fp = ComputeSha256Hex(Bytes("ROGUE-UNTRUSTED-CA"));

    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.shop";
    rule.allowed_domains = {"api.shop.test", "*.staging.shop.test"};
    rule.trusted_cas.push_back({"ShopQA", ca_fp, ca_der});
    rule.allow_pin_relaxation = true;
    rule.enable_art_hooks = true;
    rule.enable_native_tls_hooks = true;
    rule.enable_tier2_adapters = false;
    cfg.targets.push_back(rule);

    PolicyEngine policy;
    EXPECT_TRUE(policy.LoadConfig(cfg).ok());

    Diagnostics diag;
    auto native_mock = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* native_mock_ptr = native_mock.get();
    NativeEngine native_engine(std::move(native_mock));
    EXPECT_TRUE(native_engine.Initialize(&diag).ok());

    auto art_mock = std::make_unique<MockArtHookBackend>();
    MockArtHookBackend* art_mock_ptr = art_mock.get();
    ArtEngine art_engine(std::move(art_mock));
    EXPECT_TRUE(art_engine.Initialize(nullptr, 35, &diag).ok());

    TlsProviderRegistry tls_registry;
    RegisterBuiltInTlsProviders(tls_registry);

    AdapterManager manager;
    RegisterDefaultAdapters(manager);
    EXPECT_EQ(manager.RegisteredCount(), 6U);

    AdapterContext actx;
    actx.package_name = "com.example.shop";
    actx.target_policy = rule;
    actx.policy_engine = &policy;
    actx.diagnostics = &diag;
    actx.native_engine = &native_engine;
    actx.art_engine = &art_engine;
    actx.tls_registry = &tls_registry;

    const auto summary = manager.ActivateAll(actx);
    EXPECT_EQ(summary.active, 3U);   // All 3 Tier 1 adapters active
    EXPECT_EQ(summary.skipped, 3U);  // All 3 Tier 2 adapters skipped when disabled

    // 1. OkHttp CertificatePinner selective unpinning
    JavaMethodInvocation ok_allowed;
    ok_allowed.hostname = "api.shop.test";
    ok_allowed.cert_sha256_hex = {ca_fp};
    EXPECT_TRUE(art_mock_ptr->SimulateInvocation(OkHttpAdapter::CheckListSpec(), ok_allowed)
                    .skip_original);

    JavaMethodInvocation ok_rogue;
    ok_rogue.hostname = "api.shop.test";
    ok_rogue.cert_sha256_hex = {rogue_fp};
    EXPECT_FALSE(art_mock_ptr->SimulateInvocation(OkHttpAdapter::CheckListSpec(), ok_rogue)
                     .skip_original);

    JavaMethodInvocation ok_other_domain;
    ok_other_domain.hostname = "payments.external.org";
    ok_other_domain.cert_sha256_hex = {ca_fp};
    EXPECT_FALSE(art_mock_ptr->SimulateInvocation(OkHttpAdapter::CheckListSpec(), ok_other_domain)
                     .skip_original);

    // 2. Conscrypt TrustManagerImpl policy enforcement
    JavaMethodInvocation cs_allowed;
    cs_allowed.hostname = "qa.staging.shop.test";
    cs_allowed.cert_sha256_hex = {ca_fp};
    EXPECT_TRUE(art_mock_ptr->SimulateInvocation(ConscryptAdapter::VerifyChainSpec(), cs_allowed)
                    .allow_override);

    JavaMethodInvocation cs_rogue = cs_allowed;
    cs_rogue.cert_sha256_hex = {rogue_fp};
    EXPECT_FALSE(art_mock_ptr->SimulateInvocation(ConscryptAdapter::VerifyChainSpec(), cs_rogue)
                     .allow_override);

    // 3. Cronet official lazy dlopen reuses BoringSSL foundation; stripped private fork skipped
    EXPECT_TRUE(CronetOfficialAdapter::IsOfficialCronetSoname("libcronet.129.0.6668.70.so"));
    EXPECT_FALSE(CronetOfficialAdapter::IsOfficialCronetSoname("libcustom_private_tls.so"));

    LoadedModuleInfo official_cronet{"libcronet.129.0.6668.70.so",
                                     "/data/app/shop/lib/arm64/libcronet.129.0.6668.70.so",
                                     0x74000000, 0x400000};
    native_mock_ptr->SimulateModuleLoad(
        official_cronet,
        {{"SSL_CTX_set_custom_verify", reinterpret_cast<void*>(&DummyCronetCustomVerify)}});
    EXPECT_EQ(tls_registry.ProviderForModule(official_cronet.InstanceKey()),
              std::string("boringssl"));

    // Stripped Cronet module lacking symbols must be ignored without crash
    LoadedModuleInfo stripped_cronet{"libcronet.stripped.so",
                                     "/data/app/shop/lib/arm64/libcronet.stripped.so",
                                     0x75000000, 0x400000};
    native_mock_ptr->SimulateModuleLoad(stripped_cronet, {});
    EXPECT_TRUE(tls_registry.ProviderForModule(stripped_cronet.InstanceKey()).empty());

    manager.DeactivateAll();
    EXPECT_EQ(art_engine.ActiveHookCount(), 0U);
}

DAINSLEIF_TEST(Tier2FlutterArm64PatternMatchingAndSafeDegradation) {
    // 1. Unique match of Flutter 3.27+ ARM64 PAC signature at aligned offset 0x20
    std::vector<uint8_t> code(128, 0x00);
    const auto& pac_sig = FlutterAdapter::BuiltInArm64Signatures()[1];
    for (size_t i = 0; i < pac_sig.pattern.size(); ++i) {
        code[0x20 + i] = pac_sig.pattern[i];
    }
    const auto hit = FlutterAdapter::ScanArm64Buffer(code);
    EXPECT_EQ(hit.outcome, PatternMatchOutcome::MatchedUnique);
    EXPECT_EQ(hit.offset, 0x20U);
    EXPECT_EQ(hit.signature_id, std::string("flutter_3_27_plus_arm64_pac"));

    // 2. Attach via BoringSslProvider reuse on unique match
    auto native_mock = std::make_unique<MockNativeHookBackend>();
    NativeEngine native_engine(std::move(native_mock));
    EXPECT_TRUE(native_engine.Initialize().ok());

    TlsProviderRegistry tls_registry;
    RegisterBuiltInTlsProviders(tls_registry);

    const auto ca_der = Bytes("FLUTTER-QA-CA");
    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.flutterapp";
    rule.allowed_domains = {"api.flutter.test"};
    rule.trusted_cas.push_back({"QA", ComputeSha256Hex(ca_der), ca_der});
    rule.enable_tier2_adapters = true;
    cfg.targets.push_back(rule);
    PolicyEngine policy;
    EXPECT_TRUE(policy.LoadConfig(cfg).ok());

    Diagnostics diag;
    CapabilityReport cap = diag.Capabilities();
    cap.abi = "arm64-v8a";
    diag.SetCapabilities(cap);

    AdapterContext actx;
    actx.package_name = "com.example.flutterapp";
    actx.target_policy = rule;
    actx.policy_engine = &policy;
    actx.diagnostics = &diag;
    actx.native_engine = &native_engine;
    actx.tls_registry = &tls_registry;

    FlutterAdapter flutter;
    LoadedModuleInfo flutter_mod{"libflutter.so", "/data/app/f/lib/arm64/libflutter.so",
                                 0x76000000, code.size()};
    EXPECT_TRUE(flutter.TryAttachFlutterModule(flutter_mod, code, actx).ok());
    EXPECT_EQ(flutter.AttachedFlutterModules(), 1U);
    EXPECT_EQ(native_engine.ActiveHookCount(), 1U);

    // 3. Ambiguous 2 matches -> MUST NOT hook (safe skip)
    for (size_t i = 0; i < pac_sig.pattern.size(); ++i) {
        code[0x60 + i] = pac_sig.pattern[i];
    }
    const auto ambig = FlutterAdapter::ScanArm64Buffer(code);
    EXPECT_EQ(ambig.outcome, PatternMatchOutcome::AmbiguousMultipleMatches);
    LoadedModuleInfo flutter_mod2{"libflutter.so", "/data/app/f2/lib/arm64/libflutter.so",
                                  0x77000000, code.size()};
    EXPECT_EQ(flutter.TryAttachFlutterModule(flutter_mod2, code, actx).code,
              ErrorCode::SymbolNotFound);

    // 4. Non-ARM64 ABI (x86_64) -> safe skip during Activate()
    cap.abi = "x86_64";
    diag.SetCapabilities(cap);
    EXPECT_EQ(flutter.Activate(actx).code, ErrorCode::NotSupported);
}

DAINSLEIF_TEST(Tier2MauiAndWebViewIsolatedProcessBoundaries) {
    // WebView isolatedProcess UID boundary checks
    EXPECT_TRUE(WebViewAdapter::IsIsolatedProcessUid(99000));
    EXPECT_TRUE(WebViewAdapter::IsIsolatedProcessUid(1099042));  // multi-user isolated
    EXPECT_TRUE(WebViewAdapter::IsIsolatedProcessUid(90001));    // app-zygote isolated
    EXPECT_FALSE(WebViewAdapter::IsIsolatedProcessUid(10234));   // normal untrusted_app
    EXPECT_FALSE(WebViewAdapter::IsIsolatedProcessUid(1000));    // system_server

    const auto ca_der = Bytes("TIER2-CA");
    const std::string ca_fp = ComputeSha256Hex(ca_der);
    DainsleifConfig cfg;
    TargetPolicy rule;
    rule.package_name = "com.example.hybrid";
    rule.allowed_domains = {"web.hybrid.test"};
    rule.trusted_cas.push_back({"QA", ca_fp, ca_der});
    rule.enable_tier2_adapters = true;
    cfg.targets.push_back(rule);
    PolicyEngine policy;
    EXPECT_TRUE(policy.LoadConfig(cfg).ok());

    // 1. WebView in isolatedProcess with pre-delivered policy succeeds safely without ART/fs I/O
    {
        Diagnostics diag;
        CapabilityReport cap = diag.Capabilities();
        cap.isolated_process = true;
        diag.SetCapabilities(cap);

        AdapterContext actx;
        actx.package_name = "com.example.hybrid";
        actx.target_policy = rule;
        actx.policy_engine = &policy;
        actx.diagnostics = &diag;

        WebViewAdapter wv;
        EXPECT_TRUE(wv.Activate(actx).ok());
    }

    // 2. WebView in host process with ART active strictly gates onReceivedSslError by CA policy
    {
        auto art_mock = std::make_unique<MockArtHookBackend>();
        MockArtHookBackend* art_mock_ptr = art_mock.get();
        ArtEngine art_engine(std::move(art_mock));
        EXPECT_TRUE(art_engine.Initialize(nullptr, 35).ok());

        AdapterContext actx;
        actx.package_name = "com.example.hybrid";
        actx.target_policy = rule;
        actx.policy_engine = &policy;
        actx.art_engine = &art_engine;

        WebViewAdapter wv;
        EXPECT_TRUE(wv.Activate(actx).ok());

        JavaMethodInvocation ok_inv;
        ok_inv.hostname = "web.hybrid.test";
        ok_inv.cert_sha256_hex = {ca_fp};
        EXPECT_TRUE(art_mock_ptr
                        ->SimulateInvocation(WebViewAdapter::WebViewClientOnReceivedSslErrorSpec(),
                                             ok_inv)
                        .allow_override);

        JavaMethodInvocation bad_inv;
        bad_inv.hostname = "web.hybrid.test";
        bad_inv.cert_sha256_hex = {ComputeSha256Hex(Bytes("ATTACKER-CA"))};
        EXPECT_FALSE(art_mock_ptr
                         ->SimulateInvocation(WebViewAdapter::WebViewClientOnReceivedSslErrorSpec(),
                                              bad_inv)
                         .allow_override);

        EXPECT_TRUE(wv.Deactivate().ok());
    }

    // 3. .NET MAUI default AndroidMessageHandler vs non-default SocketsHttpHandler degradation
    {
        auto mock = std::make_unique<MockNativeHookBackend>();
        mock->AddModule({"libmonosgen-2.0.so", "/data/app/m/libmonosgen-2.0.so", 0x78000000, 0x10000},
                        {});
        NativeEngine native_engine(std::move(mock));
        EXPECT_TRUE(native_engine.Initialize().ok());

        AdapterContext actx;
        actx.package_name = "com.example.hybrid";
        actx.target_policy = rule;
        actx.policy_engine = &policy;
        actx.native_engine = &native_engine;

        MauiAdapter maui;
        EXPECT_TRUE(maui.Activate(actx).ok());
        EXPECT_EQ(maui.DetectedBackend(), MauiHttpBackendDetected::DefaultAndroidMessageHandler);
    }

    {
        auto mock = std::make_unique<MockNativeHookBackend>();
        mock->AddModule({"libmonosgen-2.0.so", "/data/app/m/libmonosgen-2.0.so", 0x78000000, 0x10000},
                        {});
        mock->AddModule({"libSystem.Security.Cryptography.Native.Android.so",
                         "/data/app/m/libSystem.Security.Cryptography.Native.Android.so",
                         0x79000000, 0x10000},
                        {});
        NativeEngine native_engine(std::move(mock));
        EXPECT_TRUE(native_engine.Initialize().ok());

        AdapterContext actx;
        actx.package_name = "com.example.hybrid";
        actx.target_policy = rule;
        actx.policy_engine = &policy;
        actx.native_engine = &native_engine;

        MauiAdapter maui;
        EXPECT_EQ(maui.Activate(actx).code, ErrorCode::NotSupported);
        EXPECT_EQ(maui.DetectedBackend(), MauiHttpBackendDetected::ManagedSocketsHttpHandler);
    }
}

int main() {
    Logger::Instance().SetMinLevel(LogLevel::Warn);
    return dainsleif::test::RunAllTests();
}
