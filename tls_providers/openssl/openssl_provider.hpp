// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Official Built-in Tier 1 OpenSSL TLS Provider

#pragma once

#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif {

struct DAINSLEIF_API OpenSslModuleState {
    LoadedModuleInfo module;
    std::vector<uint64_t> hook_ids;

    void* fn_x509_verify_cert = nullptr;
    void* fn_ssl_ctx_set_verify = nullptr;
    void* fn_ssl_set_verify = nullptr;
    void* fn_ssl_ctx_set_cert_verify_callback = nullptr;
    void* fn_x509_store_ctx_get0_cert = nullptr;
    void* fn_i2d_x509 = nullptr;

    void* orig_x509_verify_cert = nullptr;
    void* orig_ssl_ctx_set_cert_verify_callback = nullptr;
};

class DAINSLEIF_API OpenSslProvider final : public DainsleifTlsProvider {
public:
    OpenSslProvider() = default;
    ~OpenSslProvider() override = default;

    [[nodiscard]] std::string_view Name() const noexcept override { return "openssl"; }
    [[nodiscard]] TlsStackKind StackKind() const noexcept override {
        return TlsStackKind::OpenSSL;
    }
    [[nodiscard]] bool IsOfficialBuiltIn() const noexcept override { return true; }
    // Probes right after BoringSSL so BoringSSL modules are claimed by BoringSslProvider.
    [[nodiscard]] int ProbePriority() const noexcept override { return 20; }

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
    [[nodiscard]] bool HasAttachedModule(std::string_view module_key) const;

    // Evaluates X509_verify_cert result (1 = ok, <= 0 = fail) through TlsVerifyBridge.
    [[nodiscard]] int EvaluateX509VerifyResult(std::string_view module_key,
                                               std::string_view hostname,
                                               const CertificateChainView& chain,
                                               int original_rc) const;

private:
    static int HookX509VerifyCert(void* store_ctx);

    mutable std::mutex mu_;
    TlsProviderContext ctx_{};
    std::map<std::string, OpenSslModuleState> attached_modules_;
};

// Registers official Tier 1 built-in providers (BoringSSL + OpenSSL) into `registry`.
DAINSLEIF_API void RegisterBuiltInTlsProviders(TlsProviderRegistry& registry);

}  // namespace dainsleif
