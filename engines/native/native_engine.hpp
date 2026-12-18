// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Native Hook Engine abstraction (ShadowHook Inline + ByteHook PLT)
// Enforces Per-Module ELF multi-instance isolation, re-entrancy guards, and lazy dlopen dispatch.

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "core/common/export.hpp"
#include "core/diagnostics/diagnostics.hpp"

namespace dainsleif {

enum class HookKind : uint8_t {
    // PLT/GOT hook (ByteHook): scoped to a specific caller ELF module calling an imported symbol.
    Plt = 1,
    // Inline function prologue hook (ShadowHook): patches a concrete function address in an ELF.
    Inline = 2,
};

DAINSLEIF_API const char* HookKindToString(HookKind kind) noexcept;

struct DAINSLEIF_API LoadedModuleInfo {
    std::string soname;       // e.g. "libcronet.so", "libssl.so", "libflutter.so"
    std::string full_path;    // e.g. "/data/app/.../lib/arm64/libcronet.so"
    uintptr_t base_address = 0;
    size_t mapped_size = 0;

    // Canonical per-instance key separating duplicate sonames loaded at different bases.
    [[nodiscard]] std::string InstanceKey() const;
};

struct DAINSLEIF_API HookRequest {
    HookKind kind = HookKind::Inline;
    // Target ELF module key (e.g., LoadedModuleInfo::InstanceKey() or soname/path).
    std::string module_key;
    // For HookKind::Plt: caller ELF path/soname whose PLT entry is patched.
    std::string caller_module;
    // For HookKind::Plt or symbol-name inline hook: target symbol name.
    std::string symbol_name;
    // Concrete resolved function address (preferred for per-module inline isolation).
    void* target_address = nullptr;
    // Replacement trampoline target.
    void* replacement = nullptr;
};

struct DAINSLEIF_API InstalledHook {
    uint64_t id = 0;
    HookKind kind = HookKind::Inline;
    std::string module_key;
    std::string caller_module;
    std::string symbol_name;
    uintptr_t resolved_address = 0;
    void* original_func = nullptr;
    void* backend_stub = nullptr;
};

using ModuleLoadCallback = std::function<void(const LoadedModuleInfo&)>;
using ModuleUnloadCallback = std::function<void(const LoadedModuleInfo&)>;

// Thread-local re-entrancy guard preventing recursive loops when hooked TLS functions
// invoke other hooked functions or re-enter through PLT/Inline boundaries on the same thread.
class DAINSLEIF_API ScopedReentrancyGuard {
public:
    explicit ScopedReentrancyGuard(uint64_t guard_key) noexcept;
    ~ScopedReentrancyGuard() noexcept;

    ScopedReentrancyGuard(const ScopedReentrancyGuard&) = delete;
    ScopedReentrancyGuard& operator=(const ScopedReentrancyGuard&) = delete;

    // True if this thread is the outermost entry for `guard_key`; false if re-entered!
    [[nodiscard]] bool Entered() const noexcept { return entered_; }

    // Checks whether `guard_key` is already active on the calling thread.
    [[nodiscard]] static bool IsActiveOnCurrentThread(uint64_t guard_key) noexcept;

private:
    uint64_t key_;
    bool entered_;
};

// Computes a deterministic 64-bit FNV-1a key from module instance key + symbol name.
DAINSLEIF_API uint64_t MakeReentrancyKey(std::string_view module_key,
                                         std::string_view symbol_name) noexcept;

struct DAINSLEIF_API NativeBackendCapabilities {
    bool inline_supported = false;
    bool plt_supported = false;
    bool lazy_dlopen_supported = false;
    std::string backend_name;
};

struct DAINSLEIF_API BackendHookResult {
    Status status = Status::Ok();
    void* backend_stub = nullptr;
    void* original_func = nullptr;
    uintptr_t resolved_address = 0;
};

// Low-level backend implemented by ShadowHook+ByteHook on Android or MockNativeHookBackend on host.
class DAINSLEIF_API INativeHookBackend {
public:
    virtual ~INativeHookBackend() = default;

    [[nodiscard]] virtual NativeBackendCapabilities Capabilities() const = 0;

    virtual Status Initialize() = 0;
    virtual void Shutdown() noexcept = 0;

    virtual BackendHookResult InstallInlineHook(const HookRequest& req) = 0;
    virtual BackendHookResult InstallPltHook(const HookRequest& req) = 0;
    virtual Status RemoveHook(HookKind kind, void* backend_stub) noexcept = 0;

    // Resolves a symbol inside a specific loaded ELF module (dynsym or symtab).
    virtual void* ResolveSymbol(const LoadedModuleInfo& module, std::string_view symbol_name) = 0;

    // Enumerates currently loaded ELF modules in the process.
    virtual std::vector<LoadedModuleInfo> EnumerateLoadedModules() = 0;

    // Registers callbacks triggered when a new ELF module finishes loading / begins unloading.
    virtual Status StartModuleMonitor(ModuleLoadCallback on_load,
                                      ModuleUnloadCallback on_unload) = 0;
    virtual void StopModuleMonitor() noexcept = 0;
};

class DAINSLEIF_API NativeEngine {
public:
    using ListenerId = uint64_t;

    explicit NativeEngine(std::unique_ptr<INativeHookBackend> backend);
    ~NativeEngine();

    NativeEngine(const NativeEngine&) = delete;
    NativeEngine& operator=(const NativeEngine&) = delete;

    // Initializes backend and lazy dlopen monitoring; updates Diagnostics safely.
    // Never throws; degrades gracefully if inline or PLT capability is missing.
    Status Initialize(Diagnostics* diagnostics = nullptr);

    // Removes all installed hooks and stops lazy module monitoring (full rollback).
    void Shutdown() noexcept;

    [[nodiscard]] bool IsInitialized() const noexcept;
    [[nodiscard]] NativeBackendCapabilities Capabilities() const;

    // Installs a hook with strict per-module multi-instance isolation:
    //   - Distinct ELF instances (different base_address / module_key) are hooked independently.
    //   - Duplicate hook attempts on the same (module_key, symbol, kind) or same concrete inline
    //     address are rejected cleanly to prevent trampoline corruption or recursion loops.
    Status InstallHook(const HookRequest& req, InstalledHook* out = nullptr);

    // Removes a specific hook by its NativeEngine handle ID.
    Status RemoveHook(uint64_t hook_id) noexcept;

    // Removes all hooks associated with a given module instance key (e.g., on dlclose).
    void RemoveHooksForModule(std::string_view module_key) noexcept;

    // Resolves a symbol in a specific module via the underlying backend.
    void* ResolveSymbol(const LoadedModuleInfo& module, std::string_view symbol_name);

    // Registers a lazy-dlopen module listener. Immediately replays already-loaded modules
    // unless `replay_existing` is false.
    ListenerId RegisterModuleListener(ModuleLoadCallback on_load,
                                      ModuleUnloadCallback on_unload = nullptr,
                                      bool replay_existing = true);
    void UnregisterModuleListener(ListenerId id);

    [[nodiscard]] size_t ActiveHookCount() const;
    [[nodiscard]] std::vector<InstalledHook> ActiveHooks() const;
    [[nodiscard]] std::vector<LoadedModuleInfo> KnownModules() const;

private:
    struct HookSlotKey {
        HookKind kind;
        std::string module_key;
        std::string caller_module;
        std::string symbol_name;

        bool operator<(const HookSlotKey& other) const {
            if (kind != other.kind) return kind < other.kind;
            if (module_key != other.module_key) return module_key < other.module_key;
            if (caller_module != other.caller_module) return caller_module < other.caller_module;
            return symbol_name < other.symbol_name;
        }
    };

    struct ListenerEntry {
        ListenerId id = 0;
        ModuleLoadCallback on_load;
        ModuleUnloadCallback on_unload;
        std::set<std::string> delivered_module_keys;
    };

    void OnBackendModuleLoaded(const LoadedModuleInfo& module);
    void OnBackendModuleUnloaded(const LoadedModuleInfo& module);

    std::unique_ptr<INativeHookBackend> backend_;
    mutable std::mutex mu_;
    bool initialized_ = false;
    Diagnostics* diagnostics_ = nullptr;
    uint64_t next_hook_id_ = 1;
    ListenerId next_listener_id_ = 1;

    std::map<uint64_t, InstalledHook> hooks_by_id_;
    std::map<HookSlotKey, uint64_t> slot_to_id_;
    std::set<uintptr_t> hooked_inline_addresses_;
    std::map<std::string, LoadedModuleInfo> loaded_modules_;
    std::vector<ListenerEntry> listeners_;
};

// Factory returning the platform-appropriate real backend on Android
// (ShadowHook 2.0.1 + ByteHook 1.1.2) or a safe no-op capability backend on host.
DAINSLEIF_API std::unique_ptr<INativeHookBackend> CreatePlatformNativeBackend();

}  // namespace dainsleif
