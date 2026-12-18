// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — MockNativeHookBackend implementation

#include "engines/native/mock_native_backend.hpp"

namespace dainsleif {

MockNativeHookBackend::MockNativeHookBackend(NativeBackendCapabilities caps)
    : caps_(std::move(caps)) {}

void MockNativeHookBackend::SetInitFailure(Status failure_status) {
    std::lock_guard<std::mutex> lock(mu_);
    init_failure_ = failure_status;
}

void MockNativeHookBackend::SetHookFailureSymbol(std::string symbol_name, Status failure_status) {
    std::lock_guard<std::mutex> lock(mu_);
    hook_failures_.insert_or_assign(std::move(symbol_name), failure_status);
}

void MockNativeHookBackend::AddModule(LoadedModuleInfo module,
                                      std::map<std::string, void*> symbols) {
    std::lock_guard<std::mutex> lock(mu_);
    const std::string key = module.InstanceKey();
    modules_.insert_or_assign(key, MockModuleEntry{std::move(module), std::move(symbols)});
}

void MockNativeHookBackend::SimulateModuleLoad(LoadedModuleInfo module,
                                               std::map<std::string, void*> symbols) {
    ModuleLoadCallback cb;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::string key = module.InstanceKey();
        modules_.insert_or_assign(key, MockModuleEntry{module, std::move(symbols)});
        cb = on_load_;
    }
    if (cb) {
        cb(module);
    }
}

void MockNativeHookBackend::SimulateModuleUnload(const LoadedModuleInfo& module) {
    ModuleUnloadCallback cb;
    {
        std::lock_guard<std::mutex> lock(mu_);
        modules_.erase(module.InstanceKey());
        cb = on_unload_;
    }
    if (cb) {
        cb(module);
    }
}

size_t MockNativeHookBackend::InstalledStubCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return active_stubs_.size();
}

size_t MockNativeHookBackend::RemovedStubCount() const {
    std::lock_guard<std::mutex> lock(mu_);
    return removed_stubs_;
}

NativeBackendCapabilities MockNativeHookBackend::Capabilities() const {
    std::lock_guard<std::mutex> lock(mu_);
    return caps_;
}

Status MockNativeHookBackend::Initialize() {
    std::lock_guard<std::mutex> lock(mu_);
    return init_failure_;
}

void MockNativeHookBackend::Shutdown() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    active_stubs_.clear();
    on_load_ = nullptr;
    on_unload_ = nullptr;
}

BackendHookResult MockNativeHookBackend::InstallInlineHook(const HookRequest& req) {
    std::lock_guard<std::mutex> lock(mu_);
    BackendHookResult res;
    if (auto it = hook_failures_.find(req.symbol_name); it != hook_failures_.end()) {
        res.status = it->second;
        return res;
    }

    void* resolved = req.target_address;
    if (resolved == nullptr) {
        auto mit = modules_.find(req.module_key);
        if (mit != modules_.end()) {
            auto sit = mit->second.symbols.find(req.symbol_name);
            if (sit != mit->second.symbols.end()) {
                resolved = sit->second;
            }
        }
    }
    if (resolved == nullptr) {
        res.status = Status::Error(ErrorCode::SymbolNotFound, "symbol not found in mock module");
        return res;
    }

    void* stub = reinterpret_cast<void*>(next_stub_token_++);
    active_stubs_.emplace(stub, HookKind::Inline);
    res.status = Status::Ok();
    res.backend_stub = stub;
    res.original_func = resolved;
    res.resolved_address = reinterpret_cast<uintptr_t>(resolved);
    return res;
}

BackendHookResult MockNativeHookBackend::InstallPltHook(const HookRequest& req) {
    std::lock_guard<std::mutex> lock(mu_);
    BackendHookResult res;
    if (auto it = hook_failures_.find(req.symbol_name); it != hook_failures_.end()) {
        res.status = it->second;
        return res;
    }

    void* resolved = req.target_address;
    if (resolved == nullptr) {
        auto mit = modules_.find(req.module_key);
        if (mit != modules_.end()) {
            auto sit = mit->second.symbols.find(req.symbol_name);
            if (sit != mit->second.symbols.end()) {
                resolved = sit->second;
            }
        }
    }

    void* stub = reinterpret_cast<void*>(next_stub_token_++);
    active_stubs_.emplace(stub, HookKind::Plt);
    res.status = Status::Ok();
    res.backend_stub = stub;
    res.original_func = resolved;
    res.resolved_address = reinterpret_cast<uintptr_t>(resolved);
    return res;
}

Status MockNativeHookBackend::RemoveHook(HookKind, void* backend_stub) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = active_stubs_.find(backend_stub);
    if (it == active_stubs_.end()) {
        return Status::Error(ErrorCode::InvalidArgument, "unknown mock stub");
    }
    active_stubs_.erase(it);
    ++removed_stubs_;
    return Status::Ok();
}

void* MockNativeHookBackend::ResolveSymbol(const LoadedModuleInfo& module,
                                           std::string_view symbol_name) {
    std::lock_guard<std::mutex> lock(mu_);
    auto mit = modules_.find(module.InstanceKey());
    if (mit == modules_.end()) {
        return nullptr;
    }
    auto sit = mit->second.symbols.find(std::string(symbol_name));
    return (sit == mit->second.symbols.end()) ? nullptr : sit->second;
}

std::vector<LoadedModuleInfo> MockNativeHookBackend::EnumerateLoadedModules() {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<LoadedModuleInfo> out;
    out.reserve(modules_.size());
    for (const auto& [_, entry] : modules_) {
        out.push_back(entry.info);
    }
    return out;
}

Status MockNativeHookBackend::StartModuleMonitor(ModuleLoadCallback on_load,
                                                 ModuleUnloadCallback on_unload) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!caps_.lazy_dlopen_supported) {
        return Status::Error(ErrorCode::EngineUnavailable, "mock lazy dlopen disabled");
    }
    on_load_ = std::move(on_load);
    on_unload_ = std::move(on_unload);
    return Status::Ok();
}

void MockNativeHookBackend::StopModuleMonitor() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    on_load_ = nullptr;
    on_unload_ = nullptr;
}

}  // namespace dainsleif
