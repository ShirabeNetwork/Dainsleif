// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — ShadowHook 2.0.1 + ByteHook 1.1.2 Android Native Backend implementation

#include "engines/native/shadowhook/shadowhook_backend.hpp"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <unordered_map>

#include "core/logging/logger.hpp"

#if defined(__ANDROID__)
#include <dlfcn.h>
#include <elf.h>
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

// Lazy-loaded ELF64 symbol index for libart.so covering .dynsym, .symtab, and
// XZ-compressed .gnu_debugdata (required on Android 15/16 for .__uniq.* prefix symbols).
struct LibArtSymbolIndex {
    bool loaded = false;
    uintptr_t load_bias = 0;
    std::vector<std::pair<std::string, uintptr_t>> symbols;
    std::unordered_map<std::string, uintptr_t> exact_map;
};

LibArtSymbolIndex g_libart_sym_index;

struct SzAlloc {
    void* (*Alloc)(const void* p, size_t size);
    void (*Free)(const void* p, void* address);
};

void* SzMalloc(const void*, size_t size) {
    return std::malloc(size);
}

void SzFree(const void*, void* addr) {
    std::free(addr);
}

bool DecompressXzViaSystemLiblzma(const uint8_t* src,
                                  size_t src_size,
                                  std::vector<uint8_t>& dst) {
    if (!src || src_size == 0) {
        return false;
    }
    void* lzma_handle = shadowhook_dlopen("liblzma.so");
    if (lzma_handle == nullptr) {
        lzma_handle = shadowhook_dlopen("/apex/com.android.art/lib64/liblzma.so");
    }
    if (lzma_handle == nullptr) {
        lzma_handle = shadowhook_dlopen("/system/lib64/liblzma.so");
    }
    if (lzma_handle == nullptr) {
        return false;
    }

    using VoidFn = void (*)();
    using ConstructFn = void (*)(void*, const SzAlloc*);
    using FreeFn = void (*)(void*);
    using CodeFn = int (*)(void*, uint8_t*, size_t*, const uint8_t*, size_t*, int, int, int*);
    using FinishedFn = int (*)(const void*);

    auto crc_init = reinterpret_cast<VoidFn>(shadowhook_dlsym_dynsym(lzma_handle, "CrcGenerateTable"));
    auto crc64_init =
        reinterpret_cast<VoidFn>(shadowhook_dlsym_dynsym(lzma_handle, "Crc64GenerateTable"));
    auto construct =
        reinterpret_cast<ConstructFn>(shadowhook_dlsym_dynsym(lzma_handle, "XzUnpacker_Construct"));
    auto code = reinterpret_cast<CodeFn>(shadowhook_dlsym_dynsym(lzma_handle, "XzUnpacker_Code"));
    auto free_fn =
        reinterpret_cast<FreeFn>(shadowhook_dlsym_dynsym(lzma_handle, "XzUnpacker_Free"));
    auto is_finished = reinterpret_cast<FinishedFn>(
        shadowhook_dlsym_dynsym(lzma_handle, "XzUnpacker_IsStreamWasFinished"));

    if (!construct || !code || !free_fn) {
        shadowhook_dlclose(lzma_handle);
        return false;
    }

    if (crc_init) crc_init();
    if (crc64_init) crc64_init();

    // Oversized aligned state buffer safely accommodates CXzUnpacker across Android 11–16.
    alignas(16) uint8_t unpacker_state[4096];
    std::memset(unpacker_state, 0, sizeof(unpacker_state));
    const SzAlloc alloc{&SzMalloc, &SzFree};
    construct(unpacker_state, &alloc);

    dst.clear();
    constexpr size_t kChunkBytes = 256 * 1024;
    constexpr size_t kMaxDecompressedBytes = 16 * 1024 * 1024;

    size_t src_pos = 0;
    bool ok = false;
    while (dst.size() < kMaxDecompressedBytes) {
        const size_t old_size = dst.size();
        dst.resize(old_size + kChunkBytes);

        size_t out_len = kChunkBytes;
        size_t in_len = src_size - src_pos;
        int status = 0;
        const int res = code(unpacker_state,
                             dst.data() + old_size,
                             &out_len,
                             src + src_pos,
                             &in_len,
                             1 /* srcWasFinished */,
                             0 /* CODER_FINISH_ANY */,
                             &status);
        dst.resize(old_size + out_len);
        src_pos += in_len;

        if (res != 0) {
            ok = false;
            break;
        }
        if ((is_finished && is_finished(unpacker_state) != 0) || status == 1) {
            ok = !dst.empty();
            break;
        }
        if (in_len == 0 && out_len == 0) {
            ok = !dst.empty();
            break;
        }
    }

    free_fn(unpacker_state);
    shadowhook_dlclose(lzma_handle);
    return ok;
}

void IndexElf64Symbols(const uint8_t* elf,
                       size_t elf_size,
                       uintptr_t load_bias,
                       LibArtSymbolIndex& out,
                       std::vector<uint8_t>* debugdata_out) {
    if (!elf || elf_size < sizeof(Elf64_Ehdr)) {
        return;
    }
    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(elf);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        return;
    }
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0 || ehdr->e_shentsize < sizeof(Elf64_Shdr)) {
        return;
    }
    const uint64_t sh_table_end =
        ehdr->e_shoff + static_cast<uint64_t>(ehdr->e_shnum) * ehdr->e_shentsize;
    if (sh_table_end > elf_size || ehdr->e_shstrndx >= ehdr->e_shnum) {
        return;
    }

    auto get_shdr = [&](uint16_t idx) -> const Elf64_Shdr* {
        return reinterpret_cast<const Elf64_Shdr*>(elf + ehdr->e_shoff +
                                                   static_cast<size_t>(idx) * ehdr->e_shentsize);
    };

    const Elf64_Shdr* shstr = get_shdr(ehdr->e_shstrndx);
    if (shstr->sh_offset + shstr->sh_size > elf_size) {
        return;
    }
    const char* shstrtab = reinterpret_cast<const char*>(elf + shstr->sh_offset);

    auto index_symtab = [&](const Elf64_Shdr* sym_sec) {
        if (!sym_sec || sym_sec->sh_entsize < sizeof(Elf64_Sym) ||
            sym_sec->sh_link >= ehdr->e_shnum ||
            sym_sec->sh_offset + sym_sec->sh_size > elf_size) {
            return;
        }
        const Elf64_Shdr* str_sec = get_shdr(static_cast<uint16_t>(sym_sec->sh_link));
        if (str_sec->sh_offset + str_sec->sh_size > elf_size) {
            return;
        }
        const char* strtab = reinterpret_cast<const char*>(elf + str_sec->sh_offset);
        const size_t strtab_size = static_cast<size_t>(str_sec->sh_size);
        const size_t count = static_cast<size_t>(sym_sec->sh_size / sym_sec->sh_entsize);
        for (size_t i = 0; i < count; ++i) {
            const auto* sym = reinterpret_cast<const Elf64_Sym*>(
                elf + sym_sec->sh_offset + i * sym_sec->sh_entsize);
            if (sym->st_value == 0 || sym->st_name == 0 || sym->st_name >= strtab_size) {
                continue;
            }
            const char* name_ptr = strtab + sym->st_name;
            const size_t max_len = strtab_size - sym->st_name;
            const void* nul = std::memchr(name_ptr, '\0', max_len);
            if (!nul) {
                continue;
            }
            const size_t name_len = static_cast<size_t>(static_cast<const char*>(nul) - name_ptr);
            if (name_len == 0) {
                continue;
            }
            std::string name(name_ptr, name_len);
            const uintptr_t runtime_addr = load_bias + static_cast<uintptr_t>(sym->st_value);
            if (out.exact_map.emplace(name, runtime_addr).second) {
                out.symbols.emplace_back(std::move(name), runtime_addr);
            }
        }
    };

    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        const Elf64_Shdr* sec = get_shdr(i);
        if (sec->sh_type == SHT_DYNSYM || sec->sh_type == SHT_SYMTAB) {
            index_symtab(sec);
        } else if (debugdata_out != nullptr && sec->sh_name < shstr->sh_size &&
                   sec->sh_offset + sec->sh_size <= elf_size) {
            const char* sec_name = shstrtab + sec->sh_name;
            if (std::strcmp(sec_name, ".gnu_debugdata") == 0) {
                debugdata_out->assign(elf + sec->sh_offset, elf + sec->sh_offset + sec->sh_size);
            }
        }
    }
}

void EnsureLibArtSymbolIndexLoadedLocked() {
    if (g_libart_sym_index.loaded) {
        return;
    }
    g_libart_sym_index.loaded = true;

    struct FindArtCtx {
        std::string path;
        uintptr_t load_bias = 0;
    } ctx;

    ::dl_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<FindArtCtx*>(data);
            if (!info || !info->dlpi_name) return 0;
            const std::string_view name(info->dlpi_name);
            if (name == "libart.so" ||
                (name.size() > 10 && name.substr(name.size() - 10) == "/libart.so")) {
                c->path = std::string(name);
                c->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
                return 1;
            }
            return 0;
        },
        &ctx);

    if (ctx.path.empty()) {
        return;
    }
    g_libart_sym_index.load_bias = ctx.load_bias;

    std::ifstream ifs(ctx.path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return;
    }
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0 || sz > 64 * 1024 * 1024) {
        return;
    }
    std::vector<uint8_t> elf_bytes(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char*>(elf_bytes.data()), sz)) {
        return;
    }

    std::vector<uint8_t> debugdata_xz;
    IndexElf64Symbols(elf_bytes.data(), elf_bytes.size(), ctx.load_bias, g_libart_sym_index,
                      &debugdata_xz);

    if (!debugdata_xz.empty()) {
        std::vector<uint8_t> mini_elf;
        if (DecompressXzViaSystemLiblzma(debugdata_xz.data(), debugdata_xz.size(), mini_elf)) {
            IndexElf64Symbols(mini_elf.data(), mini_elf.size(), ctx.load_bias, g_libart_sym_index,
                              nullptr);
        }
    }

    Logger::Instance().Info(
        "engine.shadowhook",
        "indexed " + std::to_string(g_libart_sym_index.symbols.size()) +
            " libart.so symbols (including .gnu_debugdata) from " + ctx.path);
}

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
        const int rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (rc == SHADOWHOOK_ERRNO_OK) {
            shadowhook_ready_ = true;
            Logger::Instance().Info("engine.shadowhook",
                                    std::string("ShadowHook initialized v") +
                                        shadowhook_get_version());
        } else {
            Logger::Instance().Warn("engine.shadowhook",
                                    std::string("ShadowHook init failed: ") +
                                        shadowhook_to_errmsg(shadowhook_get_errno()));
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
        g_libart_sym_index = LibArtSymbolIndex{};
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
            return addr;
        }
        return nullptr;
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
void ShadowHookByteHookBackend::OnShadowHookDlInitPost(::dl_phdr_info* info,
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

void ShadowHookByteHookBackend::OnShadowHookDlFiniPre(::dl_phdr_info* info,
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
    void* stub = shadowhook_hook_sym_addr(target, replacement, &orig);
    if (stub == nullptr) {
        stub = shadowhook_hook_func_addr(target, replacement, &orig);
    }
    if (stub == nullptr) {
        Logger::Instance().Warn(
            "engine.shadowhook",
            std::string("InlineHookAddressForArt failed: ") +
                shadowhook_to_errmsg(shadowhook_get_errno()));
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

    auto resolve_exact = [&](std::string_view sym_view) -> void* {
        const std::string sym(sym_view);
        if (g_libart_shadowhook_handle != nullptr) {
            void* addr = shadowhook_dlsym_symtab(g_libart_shadowhook_handle, sym.c_str());
            if (addr == nullptr) {
                addr = shadowhook_dlsym_dynsym(g_libart_shadowhook_handle, sym.c_str());
            }
            if (addr != nullptr) {
                return addr;
            }
        }
        EnsureLibArtSymbolIndexLoadedLocked();
        auto it = g_libart_sym_index.exact_map.find(sym);
        if (it != g_libart_sym_index.exact_map.end()) {
            return reinterpret_cast<void*>(it->second);
        }
        return nullptr;
    };

    if (void* addr = resolve_exact(symbol_name); addr != nullptr) {
        return addr;
    }

    // Android 15 (API 35) & Android 16 (API 36) ART compatibility alias:
    // JitCodeCache::GarbageCollectCache(Thread*) was renamed to JitCodeCache::DoCollection(Thread*)
    // with the identical C++ method signature.
    if (symbol_name == "_ZN3art3jit12JitCodeCache19GarbageCollectCacheEPNS_6ThreadE") {
        void* alias = resolve_exact("_ZN3art3jit12JitCodeCache12DoCollectionEPNS_6ThreadE");
        if (alias != nullptr) {
            Logger::Instance().Info(
                "engine.shadowhook",
                "mapped Android 15+ ART symbol GarbageCollectCache -> DoCollection");
            return alias;
        }
    }
    return nullptr;
#else
    (void)symbol_name;
    return nullptr;
#endif
}

void* ShadowHookByteHookBackend::ResolveArtSymbolPrefix(std::string_view symbol_prefix) {
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    if (symbol_prefix.empty()) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(g_art_stub_mu);
    EnsureLibArtSymbolIndexLoadedLocked();
    for (const auto& [name, addr] : g_libart_sym_index.symbols) {
        if (name.size() >= symbol_prefix.size() &&
            std::memcmp(name.data(), symbol_prefix.data(), symbol_prefix.size()) == 0) {
            return reinterpret_cast<void*>(addr);
        }
    }
    return nullptr;
#else
    (void)symbol_prefix;
    return nullptr;
#endif
}

std::unique_ptr<INativeHookBackend> CreatePlatformNativeBackend() {
    return std::make_unique<ShadowHookByteHookBackend>();
}

}  // namespace dainsleif
