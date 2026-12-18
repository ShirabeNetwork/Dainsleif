// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 Flutter ARM64 Pattern Scanner & BoringSSL Reuse Adapter implementation

#include "adapters/flutter/flutter_adapter.hpp"

#include <cstdio>
#include <fstream>

#include "core/logging/logger.hpp"
#include "tls_providers/boringssl/boringssl_provider.hpp"
#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

namespace {

bool mod_contains_span(const LoadedModuleInfo& mod, uintptr_t ptr, size_t len) noexcept {
    if (mod.base_address == 0 || mod.mapped_size == 0 || len == 0) {
        return false;
    }
    return ptr >= mod.base_address && (ptr - mod.base_address) <= mod.mapped_size;
}

#if defined(__ANDROID__) && defined(__aarch64__)
struct ExecSegment {
    uintptr_t start = 0;
    size_t size = 0;
};

// Reads /proc/self/maps and returns ONLY readable+executable (r-xp) regions belonging
// to `mod` so we NEVER fault on PROT_NONE (---p) guard gaps between ELF PT_LOAD segments.
std::vector<ExecSegment> FindReadableExecSegments(const LoadedModuleInfo& mod) {
    std::vector<ExecSegment> segs;
    std::ifstream ifs("/proc/self/maps");
    if (!ifs.is_open()) {
        return segs;
    }
    const uintptr_t mod_end = mod.base_address + mod.mapped_size;
    std::string line;
    while (std::getline(ifs, line)) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[8] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %7s", &start, &end, perms) != 3) {
            continue;
        }
        if (perms[0] != 'r' || perms[2] != 'x' || end <= start) {
            continue;
        }
        const bool in_range =
            (mod.base_address != 0 && mod.mapped_size != 0 &&
             static_cast<uintptr_t>(start) >= mod.base_address &&
             static_cast<uintptr_t>(end) <= mod_end);
        const bool name_match =
            (!mod.soname.empty() && line.find(mod.soname) != std::string::npos);
        if (in_range || name_match) {
            const size_t len = static_cast<size_t>(end - start);
            if (len <= 32U * 1024U * 1024U) {
                segs.push_back(ExecSegment{static_cast<uintptr_t>(start), len});
            }
        }
    }
    return segs;
}
#endif

}  // namespace

const std::vector<FlutterArm64Signature>& FlutterAdapter::BuiltInArm64Signatures() {
    static const std::vector<FlutterArm64Signature> kSignatures = {
        // Signature 1: Flutter 3.19–3.24 Android arm64-v8a BoringSSL
        // `ssl_crypto_x509_session_verify_cert_chain` prologue:
        //   STP X29, X30, [SP, #-0x??]! ; STP X25..X20 ... ; MOV X29, SP ; LDR X8, [X0, #imm]
        {
            "flutter_3_19_to_3_24_arm64",
            "Flutter 3.19 - 3.24 (ARM64 BoringSSL)",
            {0xFF, 0x03, 0x02, 0xD1,  // SUB SP, SP, #0x80 (masked imm)
             0xFD, 0x7B, 0x05, 0xA9,  // STP X29, X30, [SP, #0x50]
             0xF8, 0x5F, 0x06, 0xA9,  // STP X24, X23, [SP, #0x60]
             0xF6, 0x57, 0x07, 0xA9,  // STP X22, X21, [SP, #0x70]
             0xF4, 0x4F, 0x08, 0xA9}, // STP X20, X19, [SP, #0x80]
            {0xFF, 0x00, 0xFC, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF},
        },
        // Signature 2: Flutter 3.27–3.29+ Android arm64-v8a BoringSSL
        // PAC-enabled prologue (`PACIASP` = D503233F -> little-endian 3F 23 03 D5) + frame setup
        {
            "flutter_3_27_plus_arm64_pac",
            "Flutter 3.27+ (ARM64 PAC BoringSSL)",
            {0x3F, 0x23, 0x03, 0xD5,  // PACIASP
             0xFF, 0x43, 0x02, 0xD1,  // SUB SP, SP, #imm
             0xFD, 0x7B, 0x06, 0xA9,  // STP X29, X30, [SP, #imm]
             0xF6, 0x57, 0x07, 0xA9,  // STP X22, X21, [SP, #imm]
             0xF4, 0x4F, 0x08, 0xA9}, // STP X20, X19, [SP, #imm]
            {0xFF, 0xFF, 0xFF, 0xFF,
             0xFF, 0x00, 0xFC, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF,
             0xFF, 0xFF, 0xC0, 0xFF},
        },
    };
    return kSignatures;
}

FlutterPatternMatchResult FlutterAdapter::ScanArm64Buffer(
    std::span<const uint8_t> exec_bytes,
    const std::vector<FlutterArm64Signature>& signatures) {
    FlutterPatternMatchResult result;
    if (exec_bytes.size() < 16) {
        return result;
    }

    size_t total_matches = 0;
    size_t first_offset = 0;
    std::string first_sig_id;

    for (const auto& sig : signatures) {
        if (sig.pattern.empty() || sig.pattern.size() != sig.mask.size()) {
            continue;
        }
        if (exec_bytes.size() < sig.pattern.size()) {
            continue;
        }
        const size_t limit = exec_bytes.size() - sig.pattern.size();
        // ARM64 instructions are strictly 4-byte aligned.
        for (size_t off = 0; off <= limit; off += 4) {
            bool matched = true;
            for (size_t j = 0; j < sig.pattern.size(); ++j) {
                if ((exec_bytes[off + j] & sig.mask[j]) != (sig.pattern[j] & sig.mask[j])) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                if (total_matches == 0) {
                    first_offset = off;
                    first_sig_id = sig.id;
                }
                ++total_matches;
                if (total_matches > 1) {
                    result.outcome = PatternMatchOutcome::AmbiguousMultipleMatches;
                    result.match_count = total_matches;
                    return result;
                }
            }
        }
    }

    if (total_matches == 1) {
        result.outcome = PatternMatchOutcome::MatchedUnique;
        result.offset = first_offset;
        result.signature_id = std::move(first_sig_id);
        result.match_count = 1;
    }
    return result;
}

bool FlutterAdapter::IsApplicable(const AdapterContext& ctx) const {
    return ctx.policy_engine != nullptr && ctx.policy_engine->IsEnabled() &&
           ctx.target_policy.enable_tier2_adapters && ctx.target_policy.enable_native_tls_hooks;
}

Status FlutterAdapter::TryAttachFlutterModule(const LoadedModuleInfo& module,
                                              std::span<const uint8_t> exec_bytes,
                                              const AdapterContext& ctx) {
    auto* native_engine = static_cast<NativeEngine*>(ctx.native_engine);
    auto* tls_registry = static_cast<TlsProviderRegistry*>(ctx.tls_registry);
    if (native_engine == nullptr || !native_engine->IsInitialized() || tls_registry == nullptr) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "Flutter adapter requires initialized NativeEngine and TlsProviderRegistry");
    }

    auto* bssl = dynamic_cast<BoringSslProvider*>(tls_registry->FindProvider("boringssl"));
    if (bssl == nullptr) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "BoringSslProvider not registered for Flutter reuse");
    }

    const auto match = ScanArm64Buffer(exec_bytes);
    if (match.outcome == PatternMatchOutcome::NoMatch) {
        Logger::Instance().Warn(
            "adapter.flutter",
            "no Flutter ARM64 BoringSSL signature matched in " + module.soname +
                "; skipping safely");
        return Status::Error(ErrorCode::SymbolNotFound,
                             "Flutter BoringSSL pattern not found (safe skip)");
    }
    if (match.outcome == PatternMatchOutcome::AmbiguousMultipleMatches) {
        Logger::Instance().Warn(
            "adapter.flutter",
            "ambiguous multiple Flutter ARM64 pattern matches in " + module.soname +
                "; refusing to patch (safe skip)");
        return Status::Error(ErrorCode::SymbolNotFound,
                             "ambiguous Flutter BoringSSL pattern match (safe skip)");
    }

    const uintptr_t base_ptr = reinterpret_cast<uintptr_t>(exec_bytes.data());
    void* target_addr = reinterpret_cast<void*>(
        (base_ptr != 0 && mod_contains_span(module, base_ptr, exec_bytes.size()))
            ? (base_ptr + match.offset)
            : (module.base_address + match.offset));
    TlsProviderContext tctx{ctx.package_name, ctx.policy_engine, native_engine, ctx.diagnostics};
    Status st = bssl->AttachVerifyEntrypointByAddress(
        module, "flutter:" + match.signature_id, target_addr,
        reinterpret_cast<void*>(&FlutterAdapter::VerifyCertChainTrampoline), tctx);

    if (st.ok()) {
        std::lock_guard<std::mutex> lock(mu_);
        ++attached_modules_;
        Logger::Instance().Info(
            "adapter.flutter",
            "attached Flutter BoringSSL hook via signature '" + match.signature_id + "' at " +
                module.InstanceKey());
    }
    return st;
}

Status FlutterAdapter::Activate(const AdapterContext& ctx) {
    // ARM64-first policy: gracefully skip on non-ARM64 Android ABIs (e.g., x86_64 AVD).
    if (ctx.diagnostics != nullptr && !ctx.diagnostics->Capabilities().abi.empty() &&
        ctx.diagnostics->Capabilities().abi != "arm64-v8a") {
        Logger::Instance().Warn(
            "adapter.flutter",
            "Flutter Tier 2 pattern scanner is ARM64-first; safely skipping on ABI " +
                ctx.diagnostics->Capabilities().abi);
        return Status::Error(ErrorCode::NotSupported,
                             "Flutter pattern matcher requires arm64-v8a ABI (safe skip)");
    }

    auto* native_engine = static_cast<NativeEngine*>(ctx.native_engine);
    if (native_engine == nullptr || !native_engine->IsInitialized() ||
        !native_engine->Capabilities().inline_supported) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "Flutter adapter requires inline hooking (ShadowHook ARM64)");
    }

    AdapterContext ctx_copy = ctx;
    const auto lid = native_engine->RegisterModuleListener(
        [this, ctx_copy](const LoadedModuleInfo& mod) {
            if (mod.soname != "libflutter.so") {
                return;
            }
            if (mod.base_address == 0 || mod.mapped_size == 0) {
                return;
            }
#if defined(__ANDROID__) && defined(__aarch64__)
            // Scan ONLY readable+executable (r-xp) segments of libflutter.so from /proc/self/maps
            // to avoid SIGSEGV on PROT_NONE (---p) guard pages between ELF PT_LOAD segments.
            const auto exec_segs = FindReadableExecSegments(mod);
            for (const auto& seg : exec_segs) {
                std::span<const uint8_t> mem(reinterpret_cast<const uint8_t*>(seg.start), seg.size);
                if (TryAttachFlutterModule(mod, mem, ctx_copy).ok()) {
                    break;
                }
            }
#else
            // On host tests, TryAttachFlutterModule is invoked directly with test buffers.
            (void)this;
            (void)ctx_copy;
#endif
        },
        nullptr,
        /*replay_existing=*/true);

    std::lock_guard<std::mutex> lock(mu_);
    native_engine_ = native_engine;
    listener_id_ = lid;
    return Status::Ok();
}

Status FlutterAdapter::Deactivate() noexcept {
    NativeEngine* engine = nullptr;
    NativeEngine::ListenerId lid = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        engine = native_engine_;
        lid = listener_id_;
        native_engine_ = nullptr;
        listener_id_ = 0;
        attached_modules_ = 0;
    }
    if (engine != nullptr && lid != 0) {
        engine->UnregisterModuleListener(lid);
    }
    return Status::Ok();
}

size_t FlutterAdapter::AttachedFlutterModules() const {
    std::lock_guard<std::mutex> lock(mu_);
    return attached_modules_;
}

bool FlutterAdapter::VerifyCertChainTrampoline(void*, uint8_t*) {
    // Concrete call-through binds via BoringSslProvider::EvaluateCustomVerify on ARM64 Android;
    // never unconditionally returns true when policy context is missing.
    return false;
}

}  // namespace dainsleif
