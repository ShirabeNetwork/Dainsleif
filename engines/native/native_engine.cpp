// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Native Hook Engine coordinator implementation

#include "engines/native/native_engine.hpp"

#include <algorithm>
#include <cstdio>
#include <exception>

#include "core/logging/logger.hpp"

namespace dainsleif {

namespace {

thread_local std::vector<uint64_t> tls_active_reentrancy_keys;

std::string FormatHexAddr(uintptr_t addr) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(addr));
    return buf;
}

}  // namespace

const char* HookKindToString(HookKind kind) noexcept {
    switch (kind) {
        case HookKind::Plt: return "Plt";
        case HookKind::Inline: return "Inline";
    }
    return "Unknown";
}

std::string LoadedModuleInfo::InstanceKey() const {
    const std::string& label = !full_path.empty() ? full_path : soname;
    if (base_address == 0) {
        return label;
    }
    return label + "@" + FormatHexAddr(base_address);
}

uint64_t MakeReentrancyKey(std::string_view module_key, std::string_view symbol_name) noexcept {
    uint64_t hash = 14695981039346656037ULL;
    auto mix = [&](std::string_view sv) {
        for (char c : sv) {
            hash ^= static_cast<uint8_t>(c);
            hash *= 1099511628211ULL;
        }
    };
    mix(module_key);
    hash ^= static_cast<uint8_t>(':');
    hash *= 1099511628211ULL;
    mix(symbol_name);
    return hash;
}

ScopedReentrancyGuard::ScopedReentrancyGuard(uint64_t guard_key) noexcept
    : key_(guard_key), entered_(false) {
    for (uint64_t active : tls_active_reentrancy_keys) {
        if (active == key_) {
            entered_ = false;
            return;
        }
    }
    tls_active_reentrancy_keys.push_back(key_);
    entered_ = true;
}

ScopedReentrancyGuard::~ScopedReentrancyGuard() noexcept {
    if (!entered_) {
        return;
    }
    for (auto it = tls_active_reentrancy_keys.rbegin();
         it != tls_active_reentrancy_keys.rend(); ++it) {
        if (*it == key_) {
            tls_active_reentrancy_keys.erase(std::next(it).base());
            return;
        }
    }
}

bool ScopedReentrancyGuard::IsActiveOnCurrentThread(uint64_t guard_key) noexcept {
    for (uint64_t active : tls_active_reentrancy_keys) {
        if (active == guard_key) {
            return true;
        }
    }
    return false;
}

NativeEngine::NativeEngine(std::unique_ptr<INativeHookBackend> backend)
    : backend_(std::move(backend)) {}

NativeEngine::~NativeEngine() {
    Shutdown();
}

Status NativeEngine::Initialize(Diagnostics* diagnostics) {
    std::lock_guard<std::mutex> lock(mu_);
    diagnostics_ = diagnostics;

    if (!backend_) {
        if (diagnostics_) {
            diagnostics_->UpdateComponentHealth(
                "engine.native", ComponentHealth::Degraded, "no native backend configured");
        }
        return Status::Error(ErrorCode::EngineUnavailable, "no native backend configured");
    }

    if (initialized_) {
        return Status::Ok();
    }

    Status init_st = backend_->Initialize();
    const auto caps = backend_->Capabilities();

    if (diagnostics_) {
        auto report = diagnostics_->Capabilities();
        report.native_inline_available = init_st.ok() && caps.inline_supported;
        report.native_plt_available = init_st.ok() && caps.plt_supported;
        report.lazy_dlopen_available = init_st.ok() && caps.lazy_dlopen_supported;
        diagnostics_->SetCapabilities(report);
    }

    if (!init_st.ok()) {
        if (diagnostics_) {
            diagnostics_->UpdateComponentHealth(
                "engine.native", ComponentHealth::Degraded, init_st.detail);
            diagnostics_->RecordEvent("engine.native", init_st.code, init_st.detail);
        }
        Logger::Instance().Warn("engine.native",
                                std::string("native backend init degraded: ") + init_st.detail);
        return init_st;
    }

    // Snapshot currently loaded ELF modules before enabling lazy dlopen monitor.
    for (const auto& mod : backend_->EnumerateLoadedModules()) {
        loaded_modules_.insert_or_assign(mod.InstanceKey(), mod);
    }

    // Start lazy dlopen / dlclose monitoring.
    Status mon_st = backend_->StartModuleMonitor(
        [this](const LoadedModuleInfo& mod) { OnBackendModuleLoaded(mod); },
        [this](const LoadedModuleInfo& mod) { OnBackendModuleUnloaded(mod); });

    if (!mon_st.ok()) {
        Logger::Instance().Warn(
            "engine.native",
            std::string("lazy dlopen monitor unavailable (continuing with static scan): ") +
                mon_st.detail);
        if (diagnostics_) {
            auto report = diagnostics_->Capabilities();
            report.lazy_dlopen_available = false;
            diagnostics_->SetCapabilities(report);
            diagnostics_->RecordEvent("engine.native", mon_st.code, mon_st.detail);
        }
    }

    initialized_ = true;
    const bool partial = !(caps.inline_supported && caps.plt_supported);
    if (diagnostics_) {
        diagnostics_->UpdateComponentHealth(
            "engine.native",
            partial ? ComponentHealth::Degraded : ComponentHealth::Active,
            caps.backend_name + (partial ? " (partial capabilities)" : " (inline + plt ready)"));
    }
    Logger::Instance().Info("engine.native", "initialized backend: " + caps.backend_name);
    return Status::Ok();
}

void NativeEngine::Shutdown() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !backend_) {
        return;
    }
    backend_->StopModuleMonitor();

    // Unhook in reverse installation order for clean rollback.
    for (auto it = hooks_by_id_.rbegin(); it != hooks_by_id_.rend(); ++it) {
        (void)backend_->RemoveHook(it->second.kind, it->second.backend_stub);
    }
    hooks_by_id_.clear();
    slot_to_id_.clear();
    hooked_inline_addresses_.clear();
    loaded_modules_.clear();
    listeners_.clear();
    backend_->Shutdown();
    initialized_ = false;
    if (diagnostics_) {
        diagnostics_->UpdateComponentHealth(
            "engine.native", ComponentHealth::RolledBack, "native engine shut down");
    }
}

bool NativeEngine::IsInitialized() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return initialized_;
}

NativeBackendCapabilities NativeEngine::Capabilities() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!backend_) {
        return {};
    }
    return backend_->Capabilities();
}

Status NativeEngine::InstallHook(const HookRequest& req, InstalledHook* out) {
    if (req.replacement == nullptr || req.module_key.empty() ||
        (req.symbol_name.empty() && req.target_address == nullptr)) {
        return Status::Error(ErrorCode::InvalidArgument, "invalid HookRequest");
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !backend_) {
        return Status::Error(ErrorCode::NotInitialized, "NativeEngine is not initialized");
    }

    const auto caps = backend_->Capabilities();
    if (req.kind == HookKind::Inline && !caps.inline_supported) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "inline hooking unavailable on this ABI/backend");
    }
    if (req.kind == HookKind::Plt && !caps.plt_supported) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "PLT hooking unavailable on this ABI/backend");
    }
    if (req.kind == HookKind::Plt && (req.caller_module.empty() || req.symbol_name.empty())) {
        return Status::Error(ErrorCode::InvalidArgument,
                             "PLT hook requires explicit caller_module and symbol_name");
    }

    // Per-module slot deduplication (prevents double-hooking the same module + symbol).
    const HookSlotKey slot{req.kind, req.module_key, req.caller_module, req.symbol_name};
    if (slot_to_id_.find(slot) != slot_to_id_.end()) {
        return Status::Error(ErrorCode::AlreadyInitialized,
                             "hook already installed for this module/symbol slot");
    }

    // Concrete inline address deduplication (prevents hooking the same code address twice
    // through aliased sonames or symlinks, which causes infinite recursion or crash).
    const uintptr_t req_addr = reinterpret_cast<uintptr_t>(req.target_address);
    if (req.kind == HookKind::Inline && req_addr != 0 &&
        hooked_inline_addresses_.count(req_addr) > 0) {
        return Status::Error(ErrorCode::AlreadyInitialized,
                             "inline target address already hooked");
    }

    BackendHookResult res = (req.kind == HookKind::Inline)
                                ? backend_->InstallInlineHook(req)
                                : backend_->InstallPltHook(req);
    if (!res.status.ok()) {
        if (diagnostics_) {
            diagnostics_->RecordEvent(
                "engine.native", res.status.code,
                std::string(HookKindToString(req.kind)) + " hook failed on " + req.module_key +
                    ":" + req.symbol_name + " — " + res.status.detail);
        }
        return res.status;
    }

    // Verify backend-resolved inline address wasn't already hooked via another alias.
    if (req.kind == HookKind::Inline && res.resolved_address != 0 &&
        hooked_inline_addresses_.count(res.resolved_address) > 0) {
        (void)backend_->RemoveHook(req.kind, res.backend_stub);
        return Status::Error(ErrorCode::AlreadyInitialized,
                             "resolved inline address already hooked under another alias");
    }

    InstalledHook record;
    record.id = next_hook_id_++;
    record.kind = req.kind;
    record.module_key = req.module_key;
    record.caller_module = req.caller_module;
    record.symbol_name = req.symbol_name;
    record.resolved_address = res.resolved_address != 0 ? res.resolved_address : req_addr;
    record.original_func = res.original_func;
    record.backend_stub = res.backend_stub;

    if (record.kind == HookKind::Inline && record.resolved_address != 0) {
        hooked_inline_addresses_.insert(record.resolved_address);
    }
    slot_to_id_.emplace(slot, record.id);
    hooks_by_id_.emplace(record.id, record);

    if (out) {
        *out = record;
    }
    return Status::Ok();
}

Status NativeEngine::RemoveHook(uint64_t hook_id) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = hooks_by_id_.find(hook_id);
    if (it == hooks_by_id_.end()) {
        return Status::Error(ErrorCode::InvalidArgument, "unknown hook_id");
    }
    const InstalledHook rec = it->second;
    Status st = backend_ ? backend_->RemoveHook(rec.kind, rec.backend_stub) : Status::Ok();
    if (rec.kind == HookKind::Inline && rec.resolved_address != 0) {
        hooked_inline_addresses_.erase(rec.resolved_address);
    }
    slot_to_id_.erase(HookSlotKey{rec.kind, rec.module_key, rec.caller_module, rec.symbol_name});
    hooks_by_id_.erase(it);
    return st;
}

void NativeEngine::RemoveHooksForModule(std::string_view module_key) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<uint64_t> to_remove;
    for (const auto& [id, rec] : hooks_by_id_) {
        if (rec.module_key == module_key || rec.caller_module == module_key) {
            to_remove.push_back(id);
        }
    }
    for (uint64_t id : to_remove) {
        auto it = hooks_by_id_.find(id);
        if (it == hooks_by_id_.end()) continue;
        const InstalledHook rec = it->second;
        if (backend_) {
            (void)backend_->RemoveHook(rec.kind, rec.backend_stub);
        }
        if (rec.kind == HookKind::Inline && rec.resolved_address != 0) {
            hooked_inline_addresses_.erase(rec.resolved_address);
        }
        slot_to_id_.erase(
            HookSlotKey{rec.kind, rec.module_key, rec.caller_module, rec.symbol_name});
        hooks_by_id_.erase(it);
    }
}

void* NativeEngine::ResolveSymbol(const LoadedModuleInfo& module, std::string_view symbol_name) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !backend_) {
        return nullptr;
    }
    return backend_->ResolveSymbol(module, symbol_name);
}

NativeEngine::ListenerId NativeEngine::RegisterModuleListener(ModuleLoadCallback on_load,
                                                              ModuleUnloadCallback on_unload,
                                                              bool replay_existing) {
    std::vector<LoadedModuleInfo> replay_list;
    ListenerId id = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        id = next_listener_id_++;
        ListenerEntry entry;
        entry.id = id;
        entry.on_load = std::move(on_load);
        entry.on_unload = std::move(on_unload);
        if (replay_existing && entry.on_load) {
            for (const auto& [key, mod] : loaded_modules_) {
                entry.delivered_module_keys.insert(key);
                replay_list.push_back(mod);
            }
        }
        listeners_.push_back(std::move(entry));
    }

    // Replay outside lock so listeners can safely call InstallHook() inside callback!
    ModuleLoadCallback cb_copy;
    {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& l : listeners_) {
            if (l.id == id) {
                cb_copy = l.on_load;
                break;
            }
        }
    }
    if (cb_copy) {
        for (const auto& mod : replay_list) {
            try {
                cb_copy(mod);
            } catch (const std::exception& ex) {
                Logger::Instance().Warn(
                    "engine.native",
                    std::string("module listener exception isolated: ") + ex.what());
            } catch (...) {
                Logger::Instance().Warn("engine.native",
                                        "module listener unknown exception isolated");
            }
        }
    }
    return id;
}

void NativeEngine::UnregisterModuleListener(ListenerId id) {
    std::lock_guard<std::mutex> lock(mu_);
    listeners_.erase(
        std::remove_if(listeners_.begin(), listeners_.end(),
                       [id](const ListenerEntry& e) { return e.id == id; }),
        listeners_.end());
}

void NativeEngine::OnBackendModuleLoaded(const LoadedModuleInfo& module) {
    const std::string key = module.InstanceKey();
    std::vector<ModuleLoadCallback> to_notify;
    {
        std::lock_guard<std::mutex> lock(mu_);
        loaded_modules_.insert_or_assign(key, module);
        for (auto& l : listeners_) {
            if (l.on_load && l.delivered_module_keys.insert(key).second) {
                to_notify.push_back(l.on_load);
            }
        }
    }
    for (const auto& cb : to_notify) {
        try {
            cb(module);
        } catch (const std::exception& ex) {
            Logger::Instance().Warn(
                "engine.native",
                std::string("lazy dlopen listener exception isolated: ") + ex.what());
        } catch (...) {
            Logger::Instance().Warn("engine.native",
                                    "lazy dlopen listener unknown exception isolated");
        }
    }
}

void NativeEngine::OnBackendModuleUnloaded(const LoadedModuleInfo& module) {
    const std::string key = module.InstanceKey();
    std::vector<ModuleUnloadCallback> to_notify;
    {
        std::lock_guard<std::mutex> lock(mu_);
        loaded_modules_.erase(key);
        for (auto& l : listeners_) {
            l.delivered_module_keys.erase(key);
            if (l.on_unload) {
                to_notify.push_back(l.on_unload);
            }
        }
    }
    for (const auto& cb : to_notify) {
        try {
            cb(module);
        } catch (...) {
        }
    }
    RemoveHooksForModule(key);
}

size_t NativeEngine::ActiveHookCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return hooks_by_id_.size();
}

std::vector<InstalledHook> NativeEngine::ActiveHooks() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<InstalledHook> out;
    out.reserve(hooks_by_id_.size());
    for (const auto& [_, rec] : hooks_by_id_) {
        out.push_back(rec);
    }
    return out;
}

std::vector<LoadedModuleInfo> NativeEngine::KnownModules() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<LoadedModuleInfo> out;
    out.reserve(loaded_modules_.size());
    for (const auto& [_, mod] : loaded_modules_) {
        out.push_back(mod);
    }
    return out;
}

}  // namespace dainsleif
