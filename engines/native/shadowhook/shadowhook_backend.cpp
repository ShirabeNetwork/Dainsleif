// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — ShadowHook 2.0.1 + ByteHook 1.1.2 Android Native Backend implementation

#include "engines/native/shadowhook/shadowhook_backend.hpp"

#include <cstring>
#include <map>
#include <mutex>

#include "core/logging/logger.hpp"

#if defined(__ANDROID__)
#include <dlfcn.h>
#include <link.h>
#if defined(DAINSLEIF_HAVE_SHADOWHOOK)
#include <shadowhook.h>
#endif
#if defined(DAINSLEIF_HAVE_BYTEHOOK)
#include <bytehook.h>
#endif
#endif

namespace dainsleif {

namespace {

#if defined(__ANDROID__)
std::string BasenameOfPath(std::string_view path) {
    const size_t pos = path.find_last_of('/');
    if (pos == std::string_view::npos) {
        return std::string(path);
    }
    return std::string(path.substr(pos + 1));
}
#endif

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
std::mutex g_art_stub_mu;
std::map<void*, void*> g_art_target_to_stub;
void* g_libart_shadowhook_handle = nullptr;

LoadedModuleInfo MakeModuleFromPhdr(const struct dl_phdr_info* info) {
    LoadedModuleInfo mod;
    if (info && info->dlpi_name) {
        mod.full_path = info->dlpi_name;
        mod.soname = BasenameOfPath(mod.full_path);
    }
    if (info) {
        mod.base_address = static_cast<uintptr_t>(info->dlpi_addr);
        size_t max_end = 0;
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
            if (info->dlpi_phdr[i].p_type == PT_LOAD) {
                const size_t seg_end =
                    static_cast<size_t>(info->dlpi_phdr[i].p_vaddr + info->dlpi_phdr[i].p_memsz);
                if (seg_end > max_end) {
                    max_end = seg_end;
                }
            }
        }
        mod.mapped_size = max_end;
    }
    return mod;
}
#endif

}  // namespace

ShadowHookByteHookBackend::~ShadowHookByteHookBackend() {
    Shutdown();
}

NativeBackendCapabilities ShadowHookByteHookBackend::Capabilities() const {
    NativeBackendCapabilities caps;
#if defined(__ANDROID__)
#if defined(DAINSLEIF_HAVE_SHADOWHOOK)
    caps.inline_supported = true;
    caps.lazy_dlopen_supported = true;
#endif
#if defined(DAINSLEIF_HAVE_BYTEHOOK)
    caps.plt_supported = true;
#endif
    if (caps.inline_supported && caps.plt_supported) {
        caps.backend_name = "ShadowHook+ByteHook";
    } else if (caps.plt_supported) {
        caps.backend_name = "ByteHook (PLT-only; inline unavailable on ABI)";
    } else if (caps.inline_supported) {
        caps.backend_name = "ShadowHook (Inline-only)";
    } else {
        caps.backend_name = "Android-NoHookDeps";
    }
#else
    caps.inline_supported = false;
    caps.plt_supported = false;
    caps.lazy_dlopen_supported = false;
    caps.backend_name = "Host-Stub";
#endif
    return caps;
}

Status ShadowHookByteHookBackend::Initialize() {
    std::lock_guard<std::mutex> lock(mu_);

#if defined(__ANDROID__)
#if defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (!shadowhook_ready_) {
        const int rc = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
        if (rc == SHADOWHOOK_ERRNO_OK) {
            shadowhook_ready_ = true;
            Logger::Instance().Info("engine.shadowhook",
                                    std::string("ShadowHook initialized v") +
                                        shadowhook_get_version());
        } else {
            Logger::Instance().Warn("engine.shadowhook",
                                    std::string("ShadowHook init failed: ") +
                                        shadowhook_to_errmsg(shadowhook_get_init_errno()));
        }
    }
#endif

#if defined(DAINSLEIF_HAVE_BYTEHOOK)
    if (!bytehook_ready_) {
        const int brc = bytehook_init(BYTEHOOK_MODE_AUTOMATIC, false);
        if (brc == BYTEHOOK_STATUS_CODE_OK) {
            bytehook_ready_ = true;
            Logger::Instance().Info("engine.bytehook",
                                    std::string("ByteHook initialized v") +
                                        bytehook_get_version());
        } else {
            Logger::Instance().Warn("engine.bytehook",
                                    "ByteHook init failed with status " + std::to_string(brc));
        }
    }
#endif

    if (!shadowhook_ready_ && !bytehook_ready_) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "neither ShadowHook nor ByteHook could be initialized");
    }
    return Status::Ok();
#else
    return Status::Error(ErrorCode::NotSupported,
                         "ShadowHook/ByteHook runtime requires Android; use MockNativeHookBackend on host");
#endif
}

void ShadowHookByteHookBackend::Shutdown() noexcept {
    StopModuleMonitor();
    std::lock_guard<std::mutex> lock(mu_);
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    {
        std::lock_guard<std::mutex> art_lock(g_art_stub_mu);
        if (g_libart_shadowhook_handle != nullptr) {
            shadowhook_dlclose(g_libart_shadowhook_handle);
            g_libart_shadowhook_handle = nullptr;
        }
        g_art_target_to_stub.clear();
    }
#endif
    shadowhook_ready_ = false;
    bytehook_ready_ = false;
}

BackendHookResult ShadowHookByteHookBackend::InstallInlineHook(const HookRequest& req) {
    BackendHookResult out;
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (!shadowhook_ready_) {
        out.status = Status::Error(ErrorCode::EngineUnavailable, "ShadowHook not initialized");
        return out;
    }

    void* orig = nullptr;
    void* stub = nullptr;
    uintptr_t resolved = reinterpret_cast<uintptr_t>(req.target_address);

    if (req.target_address != nullptr) {
        stub = shadowhook_hook_func_addr(req.target_address, req.replacement, &orig);
    } else if (!req.module_key.empty() && !req.symbol_name.empty()) {
        // Strip "@0x..." suffix if caller passed LoadedModuleInfo::InstanceKey().
        std::string lib_name = req.module_key;
        const size_t at_pos = lib_name.find('@');
        if (at_pos != std::string::npos) {
            lib_name.resize(at_pos);
        }
        stub = shadowhook_hook_sym_name(lib_name.c_str(), req.symbol_name.c_str(),
                                        req.replacement, &orig);
    } else {
        out.status = Status::Error(ErrorCode::InvalidArgument, "missing inline target");
        return out;
    }

    if (stub == nullptr) {
        out.status = Status::Error(ErrorCode::HookFailed,
                                   shadowhook_to_errmsg(shadowhook_get_errno()));
        return out;
    }

    out.status = Status::Ok();
    out.backend_stub = stub;
    out.original_func = orig;
    out.resolved_address = resolved;
    return out;
#else
    (void)req;
    out.status = Status::Error(ErrorCode::EngineUnavailable,
                               "ShadowHook inline backend unavailable on this platform/ABI");
    return out;
#endif
}

BackendHookResult ShadowHookByteHookBackend::InstallPltHook(const HookRequest& req) {
    BackendHookResult out;
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_BYTEHOOK)
    if (!bytehook_ready_) {
        out.status = Status::Error(ErrorCode::EngineUnavailable, "ByteHook not initialized");
        return out;
    }

    std::string caller = req.caller_module;
    const size_t at_pos = caller.find('@');
    if (at_pos != std::string::npos) {
        caller.resize(at_pos);
    }

    bytehook_stub_t stub = bytehook_hook_single(
        caller.c_str(),
        nullptr,
        req.symbol_name.c_str(),
        req.replacement,
        nullptr,
        nullptr);

    if (stub == nullptr) {
        out.status = Status::Error(ErrorCode::HookFailed, "bytehook_hook_single returned null");
        return out;
    }

    out.status = Status::Ok();
    out.backend_stub = stub;
    out.original_func = nullptr;  // In BYTEHOOK_MODE_AUTOMATIC callers use BYTEHOOK_CALL_PREV.
    out.resolved_address = 0;
    return out;
#else
    (void)req;
    out.status = Status::Error(ErrorCode::EngineUnavailable,
                               "ByteHook PLT backend unavailable on this platform/ABI");
    return out;
#endif
}

Status ShadowHookByteHookBackend::RemoveHook(HookKind kind, void* backend_stub) noexcept {
    if (backend_stub == nullptr) {
        return Status::Ok();
    }
#if defined(__ANDROID__)
    if (kind == HookKind::Inline) {
#if defined(DAINSLEIF_HAVE_SHADOWHOOK)
        const int rc = shadowhook_unhook(backend_stub);
        return (rc == SHADOWHOOK_ERRNO_OK)
                   ? Status::Ok()
                   : Status::Error(ErrorCode::HookFailed, "shadowhook_unhook failed");
#else
        return Status::Error(ErrorCode::EngineUnavailable, "ShadowHook unavailable");
#endif
    }
    if (kind == HookKind::Plt) {
#if defined(DAINSLEIF_HAVE_BYTEHOOK)
        const int rc = bytehook_unhook(backend_stub);
        return (rc == BYTEHOOK_STATUS_CODE_OK)
                   ? Status::Ok()
                   : Status::Error(ErrorCode::HookFailed, "bytehook_unhook failed");
#else
        return Status::Error(ErrorCode::EngineUnavailable, "ByteHook unavailable");
#endif
    }
#else
    (void)kind;
#endif
    return Status::Error(ErrorCode::NotSupported, "RemoveHook unsupported on host stub");
}

void* ShadowHookByteHookBackend::ResolveSymbol(const LoadedModuleInfo& module,
                                               std::string_view symbol_name) {
    if (symbol_name.empty()) {
        return nullptr;
    }
#if defined(__ANDROID__)
    const std::string target_lib = !module.full_path.empty() ? module.full_path : module.soname;
    const std::string sym(symbol_name);
#if defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (shadowhook_ready_ && !target_lib.empty()) {
        void* handle = shadowhook_dlopen(target_lib.c_str());
        if (handle != nullptr) {
            void* addr = shadowhook_dlsym_dynsym(handle, sym.c_str());
            if (addr == nullptr) {
                addr = shadowhook_dlsym_symtab(handle, sym.c_str());
            }
            shadowhook_dlclose(handle);
            if (addr != nullptr) {
                return addr;
            }
        }
    }
#endif
    if (!target_lib.empty()) {
        void* h = ::dlopen(target_lib.c_str(), RTLD_NOW | RTLD_NOLOAD);
        if (h != nullptr) {
            void* addr = ::dlsym(h, sym.c_str());
            ::dlclose(h);
            return addr;
        }
    }
#else
    (void)module;
#endif
    return nullptr;
}

std::vector<LoadedModuleInfo> ShadowHookByteHookBackend::EnumerateLoadedModules() {
    std::vector<LoadedModuleInfo> modules;
#if defined(__ANDROID__)
    auto cb = [](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* vec = static_cast<std::vector<LoadedModuleInfo>*>(data);
        if (info && info->dlpi_name && info->dlpi_name[0] != '\0') {
            LoadedModuleInfo mod;
            mod.full_path = info->dlpi_name;
            mod.soname = BasenameOfPath(mod.full_path);
            mod.base_address = static_cast<uintptr_t>(info->dlpi_addr);
            size_t max_end = 0;
            for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
                if (info->dlpi_phdr[i].p_type == PT_LOAD) {
                    const size_t seg_end = static_cast<size_t>(
                        info->dlpi_phdr[i].p_vaddr + info->dlpi_phdr[i].p_memsz);
                    if (seg_end > max_end) {
                        max_end = seg_end;
                    }
                }
            }
            mod.mapped_size = max_end;
            vec->push_back(std::move(mod));
        }
        return 0;
    };
    ::dl_iterate_phdr(cb, &modules);
#endif
    return modules;
}

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
void ShadowHookByteHookBackend::OnShadowHookDlInitPost(struct dl_phdr_info* info,
                                                       size_t,
                                                       void* data) {
    auto* self = static_cast<ShadowHookByteHookBackend*>(data);
    if (!self || !info || !info->dlpi_name || info->dlpi_name[0] == '\0') {
        return;
    }
    ModuleLoadCallback cb;
    {
        std::lock_guard<std::mutex> lock(self->mu_);
        cb = self->on_load_;
    }
    if (cb) {
        cb(MakeModuleFromPhdr(info));
    }
}

void ShadowHookByteHookBackend::OnShadowHookDlFiniPre(struct dl_phdr_info* info,
                                                      size_t,
                                                      void* data) {
    auto* self = static_cast<ShadowHookByteHookBackend*>(data);
    if (!self || !info || !info->dlpi_name || info->dlpi_name[0] == '\0') {
        return;
    }
    ModuleUnloadCallback cb;
    {
        std::lock_guard<std::mutex> lock(self->mu_);
        cb = self->on_unload_;
    }
    if (cb) {
        cb(MakeModuleFromPhdr(info));
    }
}
#endif

Status ShadowHookByteHookBackend::StartModuleMonitor(ModuleLoadCallback on_load,
                                                     ModuleUnloadCallback on_unload) {
    std::lock_guard<std::mutex> lock(mu_);
    on_load_ = std::move(on_load);
    on_unload_ = std::move(on_unload);

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (!shadowhook_ready_) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "ShadowHook dl_init callback unavailable");
    }
    const int rc_init = shadowhook_register_dl_init_callback(
        nullptr, &ShadowHookByteHookBackend::OnShadowHookDlInitPost, this);
    const int rc_fini = shadowhook_register_dl_fini_callback(
        &ShadowHookByteHookBackend::OnShadowHookDlFiniPre, nullptr, this);
    if (rc_init != SHADOWHOOK_ERRNO_OK) {
        return Status::Error(ErrorCode::HookFailed,
                             "shadowhook_register_dl_init_callback failed");
    }
    (void)rc_fini;
    monitor_active_ = true;
    return Status::Ok();
#else
    return Status::Error(ErrorCode::EngineUnavailable,
                         "lazy dl_init monitor requires ShadowHook (ARM64 Android)");
#endif
}

void ShadowHookByteHookBackend::StopModuleMonitor() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (monitor_active_) {
        (void)shadowhook_unregister_dl_init_callback(
            nullptr, &ShadowHookByteHookBackend::OnShadowHookDlInitPost, this);
        (void)shadowhook_unregister_dl_fini_callback(
            &ShadowHookByteHookBackend::OnShadowHookDlFiniPre, nullptr, this);
        monitor_active_ = false;
    }
#endif
    on_load_ = nullptr;
    on_unload_ = nullptr;
}

void* ShadowHookByteHookBackend::InlineHookAddressForArt(void* target, void* replacement) {
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (!target || !replacement) return nullptr;
    void* orig = nullptr;
    void* stub = shadowhook_hook_func_addr(target, replacement, &orig);
    if (stub == nullptr) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_art_stub_mu);
    g_art_target_to_stub[target] = stub;
    return orig;
#else
    (void)target;
    (void)replacement;
    return nullptr;
#endif
}

bool ShadowHookByteHookBackend::InlineUnhookAddressForArt(void* target) {
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    void* stub = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_art_stub_mu);
        auto it = g_art_target_to_stub.find(target);
        if (it == g_art_target_to_stub.end()) {
            return false;
        }
        stub = it->second;
        g_art_target_to_stub.erase(it);
    }
    return shadowhook_unhook(stub) == SHADOWHOOK_ERRNO_OK;
#else
    (void)target;
    return false;
#endif
}

void* ShadowHookByteHookBackend::ResolveArtSymbol(std::string_view symbol_name) {
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    std::lock_guard<std::mutex> lock(g_art_stub_mu);
    if (g_libart_shadowhook_handle == nullptr) {
        g_libart_shadowhook_handle = shadowhook_dlopen("libart.so");
    }
    if (g_libart_shadowhook_handle == nullptr) {
        return nullptr;
    }
    const std::string sym(symbol_name);
    void* addr = shadowhook_dlsym_symtab(g_libart_shadowhook_handle, sym.c_str());
    if (addr == nullptr) {
        addr = shadowhook_dlsym_dynsym(g_libart_shadowhook_handle, sym.c_str());
    }
    return addr;
#else
    (void)symbol_name;
    return nullptr;
#endif
}

std::unique_ptr<INativeHookBackend> CreatePlatformNativeBackend() {
    return std::make_unique<ShadowHookByteHookBackend>();
}

}  // namespace dainsleif
