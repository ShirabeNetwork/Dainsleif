// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Deterministic host mock backend for NativeEngine testing

#pragma once

#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "engines/native/native_engine.hpp"

namespace dainsleif {

class DAINSLEIF_API MockNativeHookBackend final : public INativeHookBackend {
public:
    explicit MockNativeHookBackend(
        NativeBackendCapabilities caps = {true, true, true, "MockShadowHook+ByteHook"});

    void SetInitFailure(Status failure_status);
    void SetHookFailureSymbol(std::string symbol_name, Status failure_status);

    // Pre-registers a loaded module with its exported symbol table (symbol -> address).
    void AddModule(LoadedModuleInfo module, std::map<std::string, void*> symbols);

    // Simulates runtime lazy dlopen / dlclose events (fires registered monitor callbacks).
    void SimulateModuleLoad(LoadedModuleInfo module, std::map<std::string, void*> symbols);
    void SimulateModuleUnload(const LoadedModuleInfo& module);

    [[nodiscard]] size_t InstalledStubCount() const;
    [[nodiscard]] size_t RemovedStubCount() const;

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

private:
    struct MockModuleEntry {
        LoadedModuleInfo info;
        std::map<std::string, void*> symbols;
    };

    mutable std::mutex mu_;
    NativeBackendCapabilities caps_;
    Status init_failure_ = Status::Ok();
    std::map<std::string, Status> hook_failures_;
    std::map<std::string, MockModuleEntry> modules_;
    uintptr_t next_stub_token_ = 0x1000;
    std::map<void*, HookKind> active_stubs_;
    size_t removed_stubs_ = 0;
    ModuleLoadCallback on_load_;
    ModuleUnloadCallback on_unload_;
};

}  // namespace dainsleif
