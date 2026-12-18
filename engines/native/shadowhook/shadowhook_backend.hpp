// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Android Native Hook Backend powered by ShadowHook (Inline) + ByteHook (PLT)
// Strictly NO Dobby dependency. Supports 16 KB ELF page alignment & lazy dlopen callbacks.

#pragma once

#include <mutex>
#include <string>

#if defined(__ANDROID__)
#include <link.h>
#endif

#include "engines/native/native_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API ShadowHookByteHookBackend final : public INativeHookBackend {
public:
    ShadowHookByteHookBackend() = default;
    ~ShadowHookByteHookBackend() override;

    [[nodiscard]] NativeBackendCapabilities Capabilities() const override;

    Status Initialize() override;
    void Shutdown() noexcept override;

    BackendHookResult InstallInlineHook(const HookRequest& req) override;
    BackendHookResult InstallPltHook(const HookRequest& req) override;
    Status RemoveHook(HookKind kind, void* backend_stub) noexcept override;

    void* ResolveSymbol(const LoadedModuleInfo& module, std::string_view symbol_name) override;
    std::vector<LoadedModuleInfo> EnumerateLoadedModules() override;

    Status StartModuleMonitor(ModuleLoadCallback on_load,
                              ModuleUnloadCallback on_unload) override;
    void StopModuleMonitor() noexcept override;

    // Low-level helper exported for LSPlant ART engine on Android (reuses ShadowHook inline
    // hooker and symtab/.gnu_debugdata resolver without pulling in Dobby).
    static void* InlineHookAddressForArt(void* target, void* replacement);
    static bool InlineUnhookAddressForArt(void* target);
    static void* ResolveArtSymbol(std::string_view symbol_name);
    static void* ResolveArtSymbolPrefix(std::string_view symbol_prefix);

private:
    mutable std::mutex mu_;
    bool shadowhook_ready_ = false;
    bool bytehook_ready_ = false;
    [[maybe_unused]] bool monitor_active_ = false;
    ModuleLoadCallback on_load_;
    ModuleUnloadCallback on_unload_;

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    static void OnShadowHookDlInitPost(::dl_phdr_info* info, size_t size, void* data);
    static void OnShadowHookDlFiniPre(::dl_phdr_info* info, size_t size, void* data);
#endif
};

}  // namespace dainsleif
