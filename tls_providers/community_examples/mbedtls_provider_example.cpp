// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Community Compile-Time Provider Example: mbedTLS
// Not linked into official runtime builds by default (-DDAINSLEIF_BUILD_COMMUNITY_EXAMPLES=ON).

#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "tls_providers/provider_api/tls_provider.hpp"

namespace dainsleif::community {

class MbedTlsProviderExample final : public DainsleifTlsProvider {
public:
    [[nodiscard]] std::string_view Name() const noexcept override { return "mbedtls_example"; }
    [[nodiscard]] TlsStackKind StackKind() const noexcept override { return TlsStackKind::MbedTLS; }
    [[nodiscard]] bool IsOfficialBuiltIn() const noexcept override { return false; }
    [[nodiscard]] int ProbePriority() const noexcept override { return 70; }

    [[nodiscard]] TlsModuleProbeResult ProbeModule(const LoadedModuleInfo& module,
                                                   NativeEngine& native_engine) const override {
        TlsModuleProbeResult res;
        res.stack_kind = TlsStackKind::MbedTLS;

        void* fn_crt = native_engine.ResolveSymbol(module, "mbedtls_x509_crt_verify");
        void* fn_conf = native_engine.ResolveSymbol(module, "mbedtls_ssl_conf_verify");
        if (fn_crt == nullptr && fn_conf == nullptr) {
            res.matched = false;
            return res;
        }
        res.matched = true;
        res.detail = "matched mbedTLS x509/ssl verification symbols";
        if (fn_crt) res.resolved_symbols["mbedtls_x509_crt_verify"] = fn_crt;
        if (fn_conf) res.resolved_symbols["mbedtls_ssl_conf_verify"] = fn_conf;
        return res;
    }

    Status AttachModule(const LoadedModuleInfo& module,
                        const TlsModuleProbeResult& probe,
                        const TlsProviderContext& ctx) override {
        if (!ctx.native_engine) {
            return Status::Error(ErrorCode::InvalidArgument, "native_engine is null");
        }
        auto it = probe.resolved_symbols.find("mbedtls_x509_crt_verify");
        if (it == probe.resolved_symbols.end()) {
            return Status::Error(ErrorCode::SymbolNotFound, "mbedtls_x509_crt_verify absent");
        }
        HookRequest req;
        req.kind = ctx.native_engine->Capabilities().inline_supported ? HookKind::Inline
                                                                      : HookKind::Plt;
        req.module_key = module.InstanceKey();
        if (req.kind == HookKind::Plt) {
            req.caller_module = !module.full_path.empty() ? module.full_path : module.soname;
        }
        req.symbol_name = "mbedtls_x509_crt_verify";
        req.target_address = it->second;
        req.replacement = reinterpret_cast<void*>(&MbedTlsProviderExample::VerifyTrampoline);

        InstalledHook hook;
        Status st = ctx.native_engine->InstallHook(req, &hook);
        if (!st.ok()) return st;

        std::lock_guard<std::mutex> lock(mu_);
        hooks_[module.InstanceKey()].push_back(hook.id);
        return Status::Ok();
    }

    void DetachModule(std::string_view module_key, NativeEngine& native_engine) noexcept override {
        std::vector<uint64_t> ids;
        {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = hooks_.find(std::string(module_key));
            if (it == hooks_.end()) return;
            ids = std::move(it->second);
            hooks_.erase(it);
        }
        for (uint64_t id : ids) (void)native_engine.RemoveHook(id);
    }

    void DetachAll(NativeEngine& native_engine) noexcept override {
        std::vector<uint64_t> ids;
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (auto& [_, v] : hooks_) ids.insert(ids.end(), v.begin(), v.end());
            hooks_.clear();
        }
        for (uint64_t id : ids) (void)native_engine.RemoveHook(id);
    }

    [[nodiscard]] size_t AttachedModuleCount() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return hooks_.size();
    }

private:
    static int VerifyTrampoline(void*, void*, void*, const char*, uint32_t*, void*, void*) {
        return 0;
    }

    mutable std::mutex mu_;
    std::map<std::string, std::vector<uint64_t>> hooks_;
};

DAINSLEIF_REGISTER_TLS_PROVIDER(MbedTlsProviderExample, "mbedtls_example")

}  // namespace dainsleif::community
