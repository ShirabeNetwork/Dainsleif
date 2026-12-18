// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Self-contained Zygisk API v4 ABI declarations
// Binary-compatible with Magisk Zygisk v4 and KernelSU ZygiskNext v4.

#pragma once

#include <cstdint>
#include <sys/types.h>

#if defined(__ANDROID__)
#include <jni.h>
#else
// Minimal JNI forward types for non-Android host compilation of protocol/controller code.
struct _JNIEnv;
using JNIEnv = _JNIEnv;
using jint = int32_t;
using jlong = int64_t;
using jboolean = uint8_t;
using jobject = void*;
using jstring = void*;
using jintArray = void*;
using jobjectArray = void*;
struct JNINativeMethod {
    const char* name;
    const char* signature;
    void* fnPtr;
};
#endif

#define ZYGISK_API_VERSION 4

namespace zygisk {

struct Api;
class ModuleBase;

struct AppSpecializeArgs {
    jint& uid;
    jint& gid;
    jintArray& gids;
    jint& runtime_flags;
    jobjectArray& rlimits;
    jint& mount_external;
    jstring& se_info;
    jstring& nice_name;
    jstring& instruction_set;
    jstring& app_data_dir;

    jintArray* const fds_to_ignore;
    jboolean* const is_child_zygote;
    jboolean* const is_top_app;
    jobjectArray* const pkg_data_info_list;
    jobjectArray* const whitelisted_data_info_list;
    jboolean* const mount_data_storage_dirs;
    jboolean* const mount_sysprop_overrides;

    AppSpecializeArgs() = delete;
};

struct ServerSpecializeArgs {
    jint& uid;
    jint& gid;
    jintArray& gids;
    jint& runtime_flags;
    jlong& permitted_capabilities;
    jlong& effective_capabilities;

    ServerSpecializeArgs() = delete;
};

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

enum StateFlag : uint32_t {
    PROCESS_GRANTED_ROOT = (1u << 0),
    PROCESS_ON_DENYLIST = (1u << 1),
};

class ModuleBase {
public:
    virtual ~ModuleBase() = default;
    virtual void onLoad(Api* api, JNIEnv* env) {}
    virtual void preAppSpecialize(AppSpecializeArgs* args) {}
    virtual void postAppSpecialize(const AppSpecializeArgs* args) {}
    virtual void preServerSpecialize(ServerSpecializeArgs* args) {}
    virtual void postServerSpecialize(const ServerSpecializeArgs* args) {}
};

namespace internal {

struct module_abi {
    long api_version;
    ModuleBase* impl;

    void (*preAppSpecialize)(void*, AppSpecializeArgs*);
    void (*postAppSpecialize)(void*, const AppSpecializeArgs*);
    void (*preServerSpecialize)(void*, ServerSpecializeArgs*);
    void (*postServerSpecialize)(void*, const ServerSpecializeArgs*);

    explicit module_abi(ModuleBase* module) : api_version(ZYGISK_API_VERSION), impl(module) {
        preAppSpecialize = [](void* self, AppSpecializeArgs* args) {
            static_cast<ModuleBase*>(self)->preAppSpecialize(args);
        };
        postAppSpecialize = [](void* self, const AppSpecializeArgs* args) {
            static_cast<ModuleBase*>(self)->postAppSpecialize(args);
        };
        preServerSpecialize = [](void* self, ServerSpecializeArgs* args) {
            static_cast<ModuleBase*>(self)->preServerSpecialize(args);
        };
        postServerSpecialize = [](void* self, const ServerSpecializeArgs* args) {
            static_cast<ModuleBase*>(self)->postServerSpecialize(args);
        };
    }
};

struct api_table {
    void* impl;
    bool (*registerModule)(api_table*, module_abi*);

    void (*hookJniNativeMethods)(JNIEnv*, const char*, JNINativeMethod*, int);
    void (*pltHookRegister)(dev_t, ino_t, const char*, void*, void**);
    bool (*exemptFd)(int);
    bool (*pltHookCommit)();
    int (*connectCompanion)(void*);
    void (*setOption)(void*, Option);
    int (*getModuleDir)(void*);
    uint32_t (*getFlags)(void*);
};

template <class T>
void entry_impl(api_table* table, JNIEnv* env) {
    static T module;
    static module_abi abi(&module);
    if (!table->registerModule(table, &abi)) {
        return;
    }
    auto* api = reinterpret_cast<Api*>(table);
    module.onLoad(api, env);
}

}  // namespace internal

struct Api {
    int connectCompanion() { return tbl.connectCompanion(tbl.impl); }
    int getModuleDir() { return tbl.getModuleDir(tbl.impl); }
    void setOption(Option opt) { tbl.setOption(tbl.impl, opt); }
    uint32_t getFlags() { return tbl.getFlags(tbl.impl); }
    bool exemptFd(int fd) { return tbl.exemptFd(fd); }

    void hookJniNativeMethods(JNIEnv* env, const char* className,
                              JNINativeMethod* methods, int numMethods) {
        tbl.hookJniNativeMethods(env, className, methods, numMethods);
    }

    void pltHookRegister(dev_t dev, ino_t inode, const char* symbol,
                         void* newFunc, void** oldFunc) {
        tbl.pltHookRegister(dev, inode, symbol, newFunc, oldFunc);
    }

    bool pltHookCommit() { return tbl.pltHookCommit(); }

private:
    internal::api_table tbl;
};

}  // namespace zygisk

#define REGISTER_ZYGISK_MODULE(clazz)                                                      \
    extern "C" [[gnu::visibility("default")]] void zygisk_module_entry(                    \
        zygisk::internal::api_table* table, JNIEnv* env) {                                 \
        ::zygisk::internal::entry_impl<clazz>(table, env);                                 \
    }

#define REGISTER_ZYGISK_COMPANION(func)                                                    \
    extern "C" [[gnu::visibility("default")]] void zygisk_companion_entry(int client) {    \
        func(client);                                                                      \
    }
