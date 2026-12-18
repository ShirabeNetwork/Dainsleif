// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Official Built-in Tier 1 BoringSSL TLS Provider
// Reusable low-level foundation for official libcronet, Conscrypt native, and Flutter.

#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

// Matches BoringSSL enum ssl_verify_result_t ABI values.
enum class BoringSslVerifyResult : int {
    Ok = 0,
    Invalid = 1,
    Retry = 2,
};

using BoringSslCustomVerifyFn = int (*)(void* ssl, uint8_t* out_alert);

struct DAINSLEIF_API BoringSslModuleState {
    LoadedModuleInfo module;
    std::vector<uint64_t> hook_ids;

    // Per-module resolved function pointers (never mixed across ELF instances!).
    void* fn_ssl_ctx_set_custom_verify = nullptr;
    void* fn_ssl_set_custom_verify = nullptr;
    void* fn_x509_verify_cert = nullptr;
    void* fn_ssl_get_servername = nullptr;
    void* fn_ssl_get0_peer_certificates = nullptr;
    void* fn_crypto_buffer_data = nullptr;
    void* fn_crypto_buffer_len = nullptr;
    void* fn_sk_num = nullptr;
    void* fn_sk_value = nullptr;

    // Original trampolines returned by NativeEngine for this module instance.
    void* orig_ssl_ctx_set_custom_verify = nullptr;
    void* orig_ssl_set_custom_verify = nullptr;
    void* orig_x509_verify_cert = nullptr;
};

class DAINSLEIF_API BoringSslProvider final : public DainsleifTlsProvider {
public:
    BoringSslProvider() = default;
    ~BoringSslProvider() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "boringssl"; }
    [[nodiscard]] TlsStackKind StackKind() const noexcept override {
        return TlsStackKind::BoringSSL;
    }
    [[nodiscard]] bool IsOfficialBuiltIn() const noexcept override { return true; }
    // Probe BoringSSL before OpenSSL since BoringSSL exports a subset of OpenSSL names.
    [[nodiscard]] int ProbePriority() const noexcept override { return 10; }

    [[nodiscard]] TlsModuleProbeResult ProbeModule(
        const LoadedModuleInfo& module,
        NativeEngine& native_engine) const override;

    Status AttachModule(const LoadedModuleInfo& module,
                        const TlsModuleProbeResult& probe,
                        const TlsProviderContext& ctx) override;

    void DetachModule(std::string_view module_key,
                      NativeEngine& native_engine) noexcept override;

    void DetachAll(NativeEngine& native_engine) noexcept override;

    [[nodiscard]] size_t AttachedModuleCount() const override;

    // Direct policy-evaluation bridge reusable by upper-layer adapters (Cronet, Conscrypt, Flutter).
    [[nodiscard]] BoringSslVerifyResult EvaluateCustomVerify(
        std::string_view module_key,
        std::string_view hostname,
        const CertificateChainView& chain,
        BoringSslVerifyResult original_result) const;

    // Reusable hook helper for upper-layer adapters (e.g., Flutter ARM64 pattern-matched
    // internal BoringSSL verification entrypoints).
    Status AttachVerifyEntrypointByAddress(const LoadedModuleInfo& module,
                                           std::string_view symbol_label,
                                           void* target_address,
                                           void* replacement_fn,
                                           const TlsProviderContext& ctx,
                                           InstalledHook* out_hook = nullptr);

    // Wraps a BoringSSL custom verify callback associated with an SSL/SSL_CTX object pointer
    // while retaining the original callback pointer for safe pass-through chaining.
    void RecordOriginalCustomVerify(void* ssl_or_ctx,
                                    std::string_view module_key,
                                    BoringSslCustomVerifyFn original_cb);
    [[nodiscard]] BoringSslCustomVerifyFn LookupOriginalCustomVerify(void* ssl_or_ctx) const;
    void ForgetCustomVerify(void* ssl_or_ctx);

    [[nodiscard]] bool HasAttachedModule(std::string_view module_key) const;

private:
    struct WrappedCallbackEntry {
        std::string module_key;
        BoringSslCustomVerifyFn original_cb = nullptr;
    };

    static void HookSslCtxSetCustomVerify(void* ctx, int mode, BoringSslCustomVerifyFn callback);
    static void HookSslSetCustomVerify(void* ssl, int mode, BoringSslCustomVerifyFn callback);
    static int HookX509VerifyCert(void* store_ctx);

    mutable std::mutex mu_;
    TlsProviderContext ctx_{};
    std::map<std::string, BoringSslModuleState> attached_modules_;
    std::map<void*, WrappedCallbackEntry> wrapped_callbacks_;
};

}  // namespace dainsleif
