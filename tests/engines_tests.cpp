// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Native Engine (ShadowHook+ByteHook) and ART Engine (LSPlant) tests

#include "tests/test_framework.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "core/diagnostics/diagnostics.hpp"
#include "core/logging/logger.hpp"
#include "engines/art/lsplant/art_engine.hpp"
#include "engines/art/lsplant/mock_art_backend.hpp"
#include "engines/native/mock_native_backend.hpp"
#include "engines/native/native_engine.hpp"

using namespace dainsleif;

namespace {

void DummyReplacementA() {}
void DummyReplacementB() {}
void DummyTargetSysSsl() {}
void DummyTargetCronetSsl() {}
void DummyTargetFlutterSsl() {}

}  // namespace

DAINSLEIF_TEST(NativeEnginePerModuleMultiInstanceIsolation) {
    auto mock = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* mock_ptr = mock.get();

    LoadedModuleInfo sys_ssl{"libssl.so", "/system/lib64/libssl.so", 0x70000000, 0x80000};
    LoadedModuleInfo cronet{"libcronet.so", "/data/app/demo/lib/arm64/libcronet.so",
                            0x71000000, 0x200000};

    mock_ptr->AddModule(sys_ssl, {{"X509_verify_cert", reinterpret_cast<void*>(&DummyTargetSysSsl)}});
    mock_ptr->AddModule(cronet, {{"X509_verify_cert", reinterpret_cast<void*>(&DummyTargetCronetSsl)}});

    Diagnostics diag;
    NativeEngine engine(std::move(mock));
    EXPECT_TRUE(engine.Initialize(&diag).ok());
    EXPECT_EQ(diag.GetComponentHealth("engine.native").health, ComponentHealth::Active);

    // Hook X509_verify_cert in BOTH ELF instances independently.
    HookRequest req_sys;
    req_sys.kind = HookKind::Inline;
    req_sys.module_key = sys_ssl.InstanceKey();
    req_sys.symbol_name = "X509_verify_cert";
    req_sys.target_address = engine.ResolveSymbol(sys_ssl, "X509_verify_cert");
    req_sys.replacement = reinterpret_cast<void*>(&DummyReplacementA);

    HookRequest req_cronet;
    req_cronet.kind = HookKind::Inline;
    req_cronet.module_key = cronet.InstanceKey();
    req_cronet.symbol_name = "X509_verify_cert";
    req_cronet.target_address = engine.ResolveSymbol(cronet, "X509_verify_cert");
    req_cronet.replacement = reinterpret_cast<void*>(&DummyReplacementB);

    InstalledHook h1, h2;
    EXPECT_TRUE(engine.InstallHook(req_sys, &h1).ok());
    EXPECT_TRUE(engine.InstallHook(req_cronet, &h2).ok());
    EXPECT_NE(h1.id, h2.id);
    EXPECT_NE(h1.resolved_address, h2.resolved_address);
    EXPECT_EQ(engine.ActiveHookCount(), 2U);

    // Attempt to hook the exact same inline address under an alias module_key -> MUST reject!
    HookRequest alias_dup = req_sys;
    alias_dup.module_key = "/vendor/symlink/libssl.so@0x70000000";
    Status dup_st = engine.InstallHook(alias_dup);
    EXPECT_FALSE(dup_st.ok());
    EXPECT_EQ(dup_st.code, ErrorCode::AlreadyInitialized);

    // Separate PLT hook scoped to a specific caller module is allowed without colliding with Inline.
    HookRequest plt_req;
    plt_req.kind = HookKind::Plt;
    plt_req.module_key = sys_ssl.InstanceKey();
    plt_req.caller_module = "libjavacrypto.so";
    plt_req.symbol_name = "X509_verify_cert";
    plt_req.replacement = reinterpret_cast<void*>(&DummyReplacementA);
    EXPECT_TRUE(engine.InstallHook(plt_req).ok());
    EXPECT_EQ(engine.ActiveHookCount(), 3U);

    // Shutdown cleanly removes all stubs in reverse order.
    engine.Shutdown();
    EXPECT_EQ(engine.ActiveHookCount(), 0U);
    EXPECT_EQ(mock_ptr->InstalledStubCount(), 0U);
    EXPECT_EQ(mock_ptr->RemovedStubCount(), 3U);
}

DAINSLEIF_TEST(NativeEngineReentrancyGuardPreventsRecursion) {
    const uint64_t key_a = MakeReentrancyKey("/system/lib64/libssl.so@0x7000", "X509_verify_cert");
    const uint64_t key_b = MakeReentrancyKey("/data/app/libcronet.so@0x7100", "X509_verify_cert");
    EXPECT_NE(key_a, key_b);

    EXPECT_FALSE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_a));
    {
        ScopedReentrancyGuard outer(key_a);
        EXPECT_TRUE(outer.Entered());
        EXPECT_TRUE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_a));

        // Re-entering the same key on the same thread is blocked.
        {
            ScopedReentrancyGuard inner(key_a);
            EXPECT_FALSE(inner.Entered());
        }
        // Still active after non-entering inner guard destroyed!
        EXPECT_TRUE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_a));

        // Different module/symbol key is allowed concurrently on the same call stack.
        {
            ScopedReentrancyGuard other(key_b);
            EXPECT_TRUE(other.Entered());
            EXPECT_TRUE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_b));
        }
        EXPECT_FALSE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_b));
    }
    EXPECT_FALSE(ScopedReentrancyGuard::IsActiveOnCurrentThread(key_a));
}

DAINSLEIF_TEST(NativeEngineLazyDlopenDispatchAndUnloadCleanup) {
    auto mock = std::make_unique<MockNativeHookBackend>();
    MockNativeHookBackend* mock_ptr = mock.get();

    LoadedModuleInfo initial_mod{"libssl.so", "/system/lib64/libssl.so", 0x70000000, 0x40000};
    mock_ptr->AddModule(initial_mod, {{"SSL_set_verify", reinterpret_cast<void*>(&DummyTargetSysSsl)}});

    NativeEngine engine(std::move(mock));
    EXPECT_TRUE(engine.Initialize().ok());

    std::vector<std::string> seen_loads;
    std::vector<std::string> seen_unloads;

    auto listener_id = engine.RegisterModuleListener(
        [&](const LoadedModuleInfo& mod) {
            seen_loads.push_back(mod.soname);
            if (mod.soname == "libflutter.so") {
                HookRequest req;
                req.kind = HookKind::Inline;
                req.module_key = mod.InstanceKey();
                req.symbol_name = "ssl_crypto_x509_session_verify_cert_chain";
                req.target_address = engine.ResolveSymbol(mod, req.symbol_name);
                req.replacement = reinterpret_cast<void*>(&DummyReplacementA);
                EXPECT_TRUE(engine.InstallHook(req).ok());
            }
        },
        [&](const LoadedModuleInfo& mod) { seen_unloads.push_back(mod.soname); });

    // Initial module replayed immediately
    EXPECT_EQ(seen_loads.size(), 1U);
    EXPECT_EQ(seen_loads[0], std::string("libssl.so"));

    // Simulate runtime lazy dlopen of libflutter.so
    LoadedModuleInfo flutter_mod{"libflutter.so", "/data/app/demo/lib/arm64/libflutter.so",
                                 0x72000000, 0x500000};
    mock_ptr->SimulateModuleLoad(
        flutter_mod,
        {{"ssl_crypto_x509_session_verify_cert_chain",
          reinterpret_cast<void*>(&DummyTargetFlutterSsl)}});

    EXPECT_EQ(seen_loads.size(), 2U);
    EXPECT_EQ(seen_loads[1], std::string("libflutter.so"));
    EXPECT_EQ(engine.ActiveHookCount(), 1U);

    // Duplicate load event for same instance key must be deduplicated
    mock_ptr->SimulateModuleLoad(
        flutter_mod,
        {{"ssl_crypto_x509_session_verify_cert_chain",
          reinterpret_cast<void*>(&DummyTargetFlutterSsl)}});
    EXPECT_EQ(seen_loads.size(), 2U);

    // Unloading libflutter.so automatically triggers unload callback and cleans up its hooks
    mock_ptr->SimulateModuleUnload(flutter_mod);
    EXPECT_EQ(seen_unloads.size(), 1U);
    EXPECT_EQ(seen_unloads[0], std::string("libflutter.so"));
    EXPECT_EQ(engine.ActiveHookCount(), 0U);

    engine.UnregisterModuleListener(listener_id);
}

DAINSLEIF_TEST(NativeEnginePartialPltOnlyDegradation) {
    // Models Android x86_64 where ByteHook PLT is available and ShadowHook Inline is absent.
    auto mock = std::make_unique<MockNativeHookBackend>(
        NativeBackendCapabilities{false, true, false, "ByteHook-x86_64-PLT-Only"});
    Diagnostics diag;
    NativeEngine engine(std::move(mock));

    EXPECT_TRUE(engine.Initialize(&diag).ok());
    EXPECT_EQ(diag.GetComponentHealth("engine.native").health, ComponentHealth::Degraded);
    EXPECT_FALSE(diag.Capabilities().native_inline_available);
    EXPECT_TRUE(diag.Capabilities().native_plt_available);

    HookRequest inline_req;
    inline_req.kind = HookKind::Inline;
    inline_req.module_key = "libssl.so";
    inline_req.symbol_name = "X509_verify_cert";
    inline_req.target_address = reinterpret_cast<void*>(&DummyTargetSysSsl);
    inline_req.replacement = reinterpret_cast<void*>(&DummyReplacementA);
    EXPECT_EQ(engine.InstallHook(inline_req).code, ErrorCode::EngineUnavailable);

    HookRequest plt_req;
    plt_req.kind = HookKind::Plt;
    plt_req.module_key = "libssl.so";
    plt_req.caller_module = "libjavacrypto.so";
    plt_req.symbol_name = "X509_verify_cert";
    plt_req.replacement = reinterpret_cast<void*>(&DummyReplacementA);
    EXPECT_TRUE(engine.InstallHook(plt_req).ok());
}

DAINSLEIF_TEST(ArtEngineApi35And36SymbolProbeAndSafeDegradation) {
    // 1. Missing Android 16 (API 36) ART symbol must cleanly degrade without throwing/crashing.
    {
        auto mock = std::make_unique<MockArtHookBackend>();
        mock->AddMissingSymbol("_ZN3art7Runtime9instance_E");
        Diagnostics diag;
        ArtEngine art(std::move(mock));

        Status st = art.Initialize(nullptr, 36, &diag);
        EXPECT_FALSE(st.ok());
        EXPECT_EQ(st.code, ErrorCode::SymbolNotFound);
        EXPECT_FALSE(art.IsActive());
        EXPECT_TRUE(art.IsDegraded());
        EXPECT_FALSE(art.LastProbeReport().all_required_present);
        EXPECT_EQ(diag.GetComponentHealth("engine.art").health, ComponentHealth::Degraded);
        EXPECT_FALSE(diag.Capabilities().art_engine_available);
    }

    // 2. Full API 35 symbols present -> Active, method hooks + duplicate guard + rollback work.
    {
        auto mock = std::make_unique<MockArtHookBackend>();
        MockArtHookBackend* mock_ptr = mock.get();
        Diagnostics diag;
        ArtEngine art(std::move(mock));

        EXPECT_TRUE(art.Initialize(nullptr, 35, &diag).ok());
        EXPECT_TRUE(art.IsActive());
        EXPECT_FALSE(art.IsDegraded());
        EXPECT_EQ(diag.GetComponentHealth("engine.art").health, ComponentHealth::Active);

        JavaMethodSpec pinner{"okhttp3/CertificatePinner", "check",
                              "(Ljava/lang/String;Ljava/util/List;)V", false};
        ArtHookHandle handle;
        EXPECT_TRUE(
            art.HookJavaMethod(
                   nullptr, pinner,
                   [](const JavaMethodInvocation& inv) {
                       return JavaHookDecision{inv.hostname == "qa.example.test", true, "matched"};
                   },
                   &handle)
                .ok());
        EXPECT_TRUE(art.IsMethodHooked(pinner));
        EXPECT_EQ(art.ActiveHookCount(), 1U);

        // Duplicate hook rejected cleanly
        EXPECT_EQ(
            art.HookJavaMethod(nullptr, pinner,
                               [](const JavaMethodInvocation&) { return JavaHookDecision{}; })
                .code,
            ErrorCode::AlreadyInitialized);

        // Invoke simulated hook
        JavaMethodInvocation inv;
        inv.hostname = "qa.example.test";
        auto dec = mock_ptr->SimulateInvocation(pinner, inv);
        EXPECT_TRUE(dec.skip_original);

        art.Shutdown();
        EXPECT_EQ(art.ActiveHookCount(), 0U);
        EXPECT_EQ(mock_ptr->ActiveCookieCount(), 0U);
    }
}

int main() {
    Logger::Instance().SetMinLevel(LogLevel::Warn);
    return dainsleif::test::RunAllTests();
}
