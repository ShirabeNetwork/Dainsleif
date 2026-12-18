// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Tier 2 Best-Effort Adapter: Flutter (libflutter.so BoringSSL ARM64 pattern matcher)
// Reuses BoringSslProvider policy callback; silently skips & degrades on non-ARM64 or miss.

#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <vector>

#include "core/adapter_manager/adapter_manager.hpp"
#include "engines/native/native_engine.hpp"

namespace dainsleif {

struct DAINSLEIF_API FlutterArm64Signature {
    std::string id;
    std::string flutter_version_hint;
    std::vector<uint8_t> pattern;
    // Mask byte: 0xFF = exact match, 0x00 = wildcard, partial bitmask supported for ARM64 imm fields.
    std::vector<uint8_t> mask;
};

enum class PatternMatchOutcome : uint8_t {
    NoMatch = 0,
    MatchedUnique = 1,
    AmbiguousMultipleMatches = 2,
};

struct DAINSLEIF_API FlutterPatternMatchResult {
    PatternMatchOutcome outcome = PatternMatchOutcome::NoMatch;
    std::string signature_id;
    size_t offset = 0;
    size_t match_count = 0;
};

class DAINSLEIF_API FlutterAdapter final : public IAdapter {
public:
    FlutterAdapter() = default;
    ~FlutterAdapter() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "adapter.flutter"; }
    [[nodiscard]] AdapterTier Tier() const noexcept override { return AdapterTier::Tier2; }
    [[nodiscard]] int Priority() const noexcept override { return 40; }

    [[nodiscard]] bool IsApplicable(const AdapterContext& ctx) const override;
    Status Activate(const AdapterContext& ctx) override;
    Status Deactivate() noexcept override;

    // Built-in ARM64-first signature table for BoringSSL `ssl_crypto_x509_session_verify_cert_chain`
    // across Flutter 3.x Android builds.
    static const std::vector<FlutterArm64Signature>& BuiltInArm64Signatures();

    // Pure, deterministic ARM64 (4-byte aligned) masked pattern scanner.
    // Guarantees MatchedUnique ONLY when exactly one match is found across the table.
    static FlutterPatternMatchResult ScanArm64Buffer(
        std::span<const uint8_t> exec_bytes,
        const std::vector<FlutterArm64Signature>& signatures = BuiltInArm64Signatures());

    // Attempts to locate and attach to a single libflutter.so instance using a supplied code span
    // (or live RX memory on ARM64 Android). Safely skips & returns SymbolNotFound on miss/ambiguity.
    Status TryAttachFlutterModule(const LoadedModuleInfo& module,
                                  std::span<const uint8_t> exec_bytes,
                                  const AdapterContext& ctx);

    [[nodiscard]] size_t AttachedFlutterModules() const;

private:
    static bool VerifyCertChainTrampoline(void* ssl_session, uint8_t* out_alert);

    mutable std::mutex mu_;
    NativeEngine* native_engine_ = nullptr;
    NativeEngine::ListenerId listener_id_ = 0;
    size_t attached_modules_ = 0;
};

}  // namespace dainsleif
