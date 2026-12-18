// SPDX-License-Identifier: GPL-3.0-or-later
// Dainsleif — Real LSPlant 6.4 ART Hook Backend implementation
// Includes Android 15/16 prefix/.gnu_debugdata symbol resolution, in-memory JNI trampoline DEX,
// and deferred app-ClassLoader hooking (LoadedApk.getClassLoader / Instrumentation.callApplicationOnCreate).

#include "engines/art/lsplant/lsplant_backend.hpp"

#include <atomic>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/logging/logger.hpp"
#include "core/policy/sha256.hpp"
#include "engines/native/shadowhook/shadowhook_backend.hpp"

#if defined(__ANDROID__)
#include <jni.h>
#if defined(DAINSLEIF_HAVE_LSPLANT)
#include <lsplant.hpp>
#include "engines/art/lsplant/trampoline_dex.hpp"
#endif
#endif

namespace dainsleif {

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
namespace {

enum class InternalHookKind {
    UserInterceptor,
    LoadedApkGetClassLoader,
    InstrumentationCallAppOnCreate,
};

struct HookRecord {
    uint64_t id = 0;
    JavaMethodSpec spec;
    JavaMethodInterceptor interceptor;
    InternalHookKind kind = InternalHookKind::UserInterceptor;
    bool pending = false;
    bool hooked = false;
    bool unhooked = false;
    jobject global_target_method = nullptr;
    jobject global_backup_method = nullptr;
    jobject global_hooker_obj = nullptr;
};

struct TrampolineState {
    std::mutex mu;
    bool ready = false;
    jclass trampoline_cls = nullptr;
    jmethodID trampoline_ctor = nullptr;
    jobject callback_reflected = nullptr;
    jobject cached_app_loader = nullptr;
    std::atomic<uint64_t> next_id{1};
    std::unordered_map<uint64_t, std::shared_ptr<HookRecord>> records;
    std::vector<std::shared_ptr<HookRecord>> pending_records;
};

TrampolineState& GetTrampolineState() {
    static TrampolineState state;
    return state;
}

std::string JStringToStd(JNIEnv* env, jstring jstr) {
    if (!env || !jstr) return {};
    const char* chars = env->GetStringUTFChars(jstr, nullptr);
    if (!chars) {
        env->ExceptionClear();
        return {};
    }
    std::string out(chars);
    env->ReleaseStringUTFChars(jstr, chars);
    return out;
}

std::string SlashToDot(const std::string& slash_name) {
    std::string out = slash_name;
    for (char& c : out) {
        if (c == '/') c = '.';
    }
    return out;
}

jclass FindClassWithLoader(JNIEnv* env, const std::string& slash_name, jobject class_loader) {
    if (!env || slash_name.empty()) return nullptr;
    if (class_loader == nullptr) {
        jclass cls = env->FindClass(slash_name.c_str());
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return nullptr;
        }
        return cls;
    }

    jclass class_cls = env->FindClass("java/lang/Class");
    if (env->ExceptionCheck() || !class_cls) {
        env->ExceptionClear();
        return nullptr;
    }
    jmethodID for_name = env->GetStaticMethodID(
        class_cls, "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;");
    if (env->ExceptionCheck() || !for_name) {
        env->ExceptionClear();
        env->DeleteLocalRef(class_cls);
        return nullptr;
    }

    const std::string dotted = SlashToDot(slash_name);
    jstring jname = env->NewStringUTF(dotted.c_str());
    jobject loaded =
        env->CallStaticObjectMethod(class_cls, for_name, jname, JNI_FALSE, class_loader);
    env->DeleteLocalRef(jname);
    env->DeleteLocalRef(class_cls);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return nullptr;
    }
    return static_cast<jclass>(loaded);
}

std::string ExtractHostFromUrl(const std::string& url) {
    const size_t scheme_pos = url.find("://");
    const size_t start = (scheme_pos == std::string::npos) ? 0 : scheme_pos + 3;
    if (start >= url.size()) return {};
    size_t end = url.find_first_of(":/?#", start);
    if (end == std::string::npos) end = url.size();
    return url.substr(start, end - start);
}

void AppendCertObjectFingerprints(JNIEnv* env,
                                  jobject cert_obj,
                                  bool extract_hosts,
                                  std::vector<std::string>& cert_fps,
                                  std::vector<std::string>& spki_fps,
                                  std::vector<std::string>* leaf_hosts_out) {
    if (!env || !cert_obj) return;

    jclass cert_cls = env->GetObjectClass(cert_obj);
    if (!cert_cls) return;

    // 1. Certificate DER SHA-256
    jmethodID get_encoded = env->GetMethodID(cert_cls, "getEncoded", "()[B");
    if (!env->ExceptionCheck() && get_encoded) {
        auto* der_arr = static_cast<jbyteArray>(env->CallObjectMethod(cert_obj, get_encoded));
        if (!env->ExceptionCheck() && der_arr) {
            const jsize len = env->GetArrayLength(der_arr);
            if (len > 0 && len <= 65536) {
                std::vector<uint8_t> buf(static_cast<size_t>(len));
                env->GetByteArrayRegion(der_arr, 0, len, reinterpret_cast<jbyte*>(buf.data()));
                if (!env->ExceptionCheck()) {
                    cert_fps.push_back(ComputeSha256Hex(buf));
                } else {
                    env->ExceptionClear();
                }
            }
            env->DeleteLocalRef(der_arr);
        } else {
            env->ExceptionClear();
        }
    } else {
        env->ExceptionClear();
    }

    // 2. SPKI DER SHA-256
    jmethodID get_pub = env->GetMethodID(cert_cls, "getPublicKey", "()Ljava/security/PublicKey;");
    if (!env->ExceptionCheck() && get_pub) {
        jobject pub_obj = env->CallObjectMethod(cert_obj, get_pub);
        if (!env->ExceptionCheck() && pub_obj) {
            jclass key_cls = env->GetObjectClass(pub_obj);
            jmethodID key_encoded = key_cls ? env->GetMethodID(key_cls, "getEncoded", "()[B") : nullptr;
            if (!env->ExceptionCheck() && key_encoded) {
                auto* spki_arr = static_cast<jbyteArray>(env->CallObjectMethod(pub_obj, key_encoded));
                if (!env->ExceptionCheck() && spki_arr) {
                    const jsize len = env->GetArrayLength(spki_arr);
                    if (len > 0 && len <= 16384) {
                        std::vector<uint8_t> buf(static_cast<size_t>(len));
                        env->GetByteArrayRegion(spki_arr, 0, len,
                                                reinterpret_cast<jbyte*>(buf.data()));
                        if (!env->ExceptionCheck()) {
                            spki_fps.push_back(ComputeSha256Hex(buf));
                        } else {
                            env->ExceptionClear();
                        }
                    }
                    env->DeleteLocalRef(spki_arr);
                } else {
                    env->ExceptionClear();
                }
            } else {
                env->ExceptionClear();
            }
            if (key_cls) env->DeleteLocalRef(key_cls);
            env->DeleteLocalRef(pub_obj);
        } else {
            env->ExceptionClear();
        }
    } else {
        env->ExceptionClear();
    }

    // 3. Optional DNS SAN + Subject CN extraction for leaf X509Certificate (used by checkPins).
    if (extract_hosts && leaf_hosts_out != nullptr) {
        jclass x509_cls = env->FindClass("java/security/cert/X509Certificate");
        if (!env->ExceptionCheck() && x509_cls && env->IsInstanceOf(cert_obj, x509_cls)) {
            jmethodID get_sans =
                env->GetMethodID(x509_cls, "getSubjectAlternativeNames", "()Ljava/util/Collection;");
            if (!env->ExceptionCheck() && get_sans) {
                jobject sans_col = env->CallObjectMethod(cert_obj, get_sans);
                if (!env->ExceptionCheck() && sans_col) {
                    jclass col_cls = env->FindClass("java/util/Collection");
                    jclass iter_cls = env->FindClass("java/util/Iterator");
                    jclass list_cls = env->FindClass("java/util/List");
                    jclass int_cls = env->FindClass("java/lang/Integer");
                    jclass str_cls = env->FindClass("java/lang/String");
                    if (col_cls && iter_cls && list_cls && int_cls && str_cls) {
                        jmethodID iter_mid =
                            env->GetMethodID(col_cls, "iterator", "()Ljava/util/Iterator;");
                        jmethodID has_next = env->GetMethodID(iter_cls, "hasNext", "()Z");
                        jmethodID next_mid =
                            env->GetMethodID(iter_cls, "next", "()Ljava/lang/Object;");
                        jmethodID list_size = env->GetMethodID(list_cls, "size", "()I");
                        jmethodID list_get =
                            env->GetMethodID(list_cls, "get", "(I)Ljava/lang/Object;");
                        jmethodID int_val = env->GetMethodID(int_cls, "intValue", "()I");
                        jobject it = env->CallObjectMethod(sans_col, iter_mid);
                        while (!env->ExceptionCheck() && it &&
                               env->CallBooleanMethod(it, has_next)) {
                            jobject entry = env->CallObjectMethod(it, next_mid);
                            if (entry && env->IsInstanceOf(entry, list_cls) &&
                                env->CallIntMethod(entry, list_size) >= 2) {
                                jobject tag_obj = env->CallObjectMethod(entry, list_get, 0);
                                jobject val_obj = env->CallObjectMethod(entry, list_get, 1);
                                if (tag_obj && val_obj && env->IsInstanceOf(tag_obj, int_cls) &&
                                    env->CallIntMethod(tag_obj, int_val) == 2 /* dNSName */ &&
                                    env->IsInstanceOf(val_obj, str_cls)) {
                                    std::string dns =
                                        JStringToStd(env, static_cast<jstring>(val_obj));
                                    if (!dns.empty()) leaf_hosts_out->push_back(std::move(dns));
                                }
                                if (tag_obj) env->DeleteLocalRef(tag_obj);
                                if (val_obj) env->DeleteLocalRef(val_obj);
                            }
                            if (entry) env->DeleteLocalRef(entry);
                        }
                        if (it) env->DeleteLocalRef(it);
                    }
                    if (col_cls) env->DeleteLocalRef(col_cls);
                    if (iter_cls) env->DeleteLocalRef(iter_cls);
                    if (list_cls) env->DeleteLocalRef(list_cls);
                    if (int_cls) env->DeleteLocalRef(int_cls);
                    if (str_cls) env->DeleteLocalRef(str_cls);
                    env->DeleteLocalRef(sans_col);
                }
                env->ExceptionClear();
            } else {
                env->ExceptionClear();
            }

            // Fallback Subject CN from getSubjectX500Principal().getName()
            jmethodID get_subj = env->GetMethodID(
                x509_cls, "getSubjectX500Principal", "()Ljavax/security/auth/x500/X500Principal;");
            if (!env->ExceptionCheck() && get_subj) {
                jobject princ = env->CallObjectMethod(cert_obj, get_subj);
                if (!env->ExceptionCheck() && princ) {
                    jclass princ_cls = env->GetObjectClass(princ);
                    jmethodID get_name =
                        princ_cls ? env->GetMethodID(princ_cls, "getName", "()Ljava/lang/String;")
                                  : nullptr;
                    if (!env->ExceptionCheck() && get_name) {
                        auto* jdn = static_cast<jstring>(env->CallObjectMethod(princ, get_name));
                        if (!env->ExceptionCheck() && jdn) {
                            const std::string dn = JStringToStd(env, jdn);
                            const size_t cn_pos = dn.find("CN=");
                            if (cn_pos != std::string::npos) {
                                size_t end = dn.find(',', cn_pos + 3);
                                std::string cn = dn.substr(
                                    cn_pos + 3,
                                    (end == std::string::npos) ? std::string::npos
                                                               : (end - (cn_pos + 3)));
                                if (!cn.empty()) leaf_hosts_out->push_back(std::move(cn));
                            }
                            env->DeleteLocalRef(jdn);
                        }
                    }
                    if (princ_cls) env->DeleteLocalRef(princ_cls);
                    env->DeleteLocalRef(princ);
                }
                env->ExceptionClear();
            } else {
                env->ExceptionClear();
            }
        }
        if (x509_cls) env->DeleteLocalRef(x509_cls);
        env->ExceptionClear();
    }

    env->DeleteLocalRef(cert_cls);
}

void ExtractCertListFingerprints(JNIEnv* env,
                                 jobject list_obj,
                                 std::vector<std::string>& cert_fps,
                                 std::vector<std::string>& spki_fps,
                                 std::vector<std::string>* leaf_hosts_out = nullptr) {
    if (!env || !list_obj) return;
    jclass list_cls = env->FindClass("java/util/List");
    if (env->ExceptionCheck() || !list_cls) {
        env->ExceptionClear();
        return;
    }
    if (!env->IsInstanceOf(list_obj, list_cls)) {
        env->DeleteLocalRef(list_cls);
        return;
    }
    jmethodID size_mid = env->GetMethodID(list_cls, "size", "()I");
    jmethodID get_mid = env->GetMethodID(list_cls, "get", "(I)Ljava/lang/Object;");
    if (!env->ExceptionCheck() && size_mid && get_mid) {
        const jint count = env->CallIntMethod(list_obj, size_mid);
        if (!env->ExceptionCheck()) {
            const jint capped = (count > 16) ? 16 : count;
            for (jint i = 0; i < capped; ++i) {
                jobject cert = env->CallObjectMethod(list_obj, get_mid, i);
                if (!env->ExceptionCheck() && cert) {
                    AppendCertObjectFingerprints(env, cert, (i == 0 && leaf_hosts_out != nullptr),
                                                 cert_fps, spki_fps, leaf_hosts_out);
                    env->DeleteLocalRef(cert);
                } else {
                    env->ExceptionClear();
                }
            }
        } else {
            env->ExceptionClear();
        }
    } else {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(list_cls);
}

void ExtractCertArrayFingerprints(JNIEnv* env,
                                  jobjectArray cert_arr,
                                  std::vector<std::string>& cert_fps,
                                  std::vector<std::string>& spki_fps) {
    if (!env || !cert_arr) return;
    const jsize count = env->GetArrayLength(cert_arr);
    const jsize capped = (count > 16) ? 16 : count;
    for (jsize i = 0; i < capped; ++i) {
        jobject cert = env->GetObjectArrayElement(cert_arr, i);
        if (!env->ExceptionCheck() && cert) {
            AppendCertObjectFingerprints(env, cert, false, cert_fps, spki_fps, nullptr);
            env->DeleteLocalRef(cert);
        } else {
            env->ExceptionClear();
        }
    }
}

jobject InvokeBackup(JNIEnv* env, jobject backup_method, bool is_static, jobjectArray args) {
    if (!env || !backup_method) {
        return nullptr;
    }
    jclass method_cls = env->FindClass("java/lang/reflect/Method");
    if (env->ExceptionCheck() || !method_cls) {
        env->ExceptionClear();
        return nullptr;
    }
    jmethodID invoke_mid = env->GetMethodID(
        method_cls, "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    if (env->ExceptionCheck() || !invoke_mid) {
        env->ExceptionClear();
        env->DeleteLocalRef(method_cls);
        return nullptr;
    }

    jobject this_obj = nullptr;
    jobjectArray call_args = nullptr;
    bool free_this = false;
    bool free_call_args = false;

    const jsize total = args ? env->GetArrayLength(args) : 0;
    if (!is_static && total >= 1) {
        this_obj = env->GetObjectArrayElement(args, 0);
        free_this = (this_obj != nullptr);
        if (total > 1) {
            jclass obj_cls = env->FindClass("java/lang/Object");
            call_args = env->NewObjectArray(total - 1, obj_cls, nullptr);
            env->DeleteLocalRef(obj_cls);
            for (jsize i = 1; i < total; ++i) {
                jobject el = env->GetObjectArrayElement(args, i);
                env->SetObjectArrayElement(call_args, i - 1, el);
                if (el) env->DeleteLocalRef(el);
            }
            free_call_args = true;
        }
    } else {
        call_args = args;
    }

    jobject result = env->CallObjectMethod(backup_method, invoke_mid, this_obj, call_args);

    if (env->ExceptionCheck()) {
        jthrowable ex = env->ExceptionOccurred();
        env->ExceptionClear();
        jclass ite_cls = env->FindClass("java/lang/reflect/InvocationTargetException");
        jthrowable to_throw = ex;
        if (ite_cls && ex && env->IsInstanceOf(ex, ite_cls)) {
            jmethodID get_target =
                env->GetMethodID(ite_cls, "getTargetException", "()Ljava/lang/Throwable;");
            if (!env->ExceptionCheck() && get_target) {
                auto* unwrapped = static_cast<jthrowable>(env->CallObjectMethod(ex, get_target));
                if (!env->ExceptionCheck() && unwrapped) {
                    to_throw = unwrapped;
                } else {
                    env->ExceptionClear();
                }
            } else {
                env->ExceptionClear();
            }
        }
        if (ite_cls) env->DeleteLocalRef(ite_cls);
        if (free_call_args && call_args) env->DeleteLocalRef(call_args);
        if (free_this && this_obj) env->DeleteLocalRef(this_obj);
        env->DeleteLocalRef(method_cls);
        if (to_throw) {
            env->Throw(to_throw);
            if (to_throw != ex) env->DeleteLocalRef(to_throw);
        }
        if (ex) env->DeleteLocalRef(ex);
        return nullptr;
    }

    if (free_call_args && call_args) env->DeleteLocalRef(call_args);
    if (free_this && this_obj) env->DeleteLocalRef(this_obj);
    env->DeleteLocalRef(method_cls);
    return result;
}

bool InstallLsplantHookForRecord(JNIEnv* env,
                                 const std::shared_ptr<HookRecord>& rec,
                                 jobject class_loader) {
    auto& ts = GetTrampolineState();
    jclass trampoline_cls = nullptr;
    jmethodID trampoline_ctor = nullptr;
    jobject callback_reflected = nullptr;
    {
        std::lock_guard<std::mutex> lock(ts.mu);
        if (!ts.ready) return false;
        trampoline_cls = ts.trampoline_cls;
        trampoline_ctor = ts.trampoline_ctor;
        callback_reflected = ts.callback_reflected;
    }

    jclass target_cls = FindClassWithLoader(env, rec->spec.class_name, class_loader);
    if (!target_cls) {
        return false;
    }

    jmethodID mid = rec->spec.is_static
                        ? env->GetStaticMethodID(target_cls, rec->spec.method_name.c_str(),
                                                 rec->spec.method_signature.c_str())
                        : env->GetMethodID(target_cls, rec->spec.method_name.c_str(),
                                           rec->spec.method_signature.c_str());
    if (env->ExceptionCheck() || !mid) {
        env->ExceptionClear();
        env->DeleteLocalRef(target_cls);
        return false;
    }

    jobject reflected =
        env->ToReflectedMethod(target_cls, mid, rec->spec.is_static ? JNI_TRUE : JNI_FALSE);
    env->DeleteLocalRef(target_cls);
    if (env->ExceptionCheck() || !reflected) {
        env->ExceptionClear();
        return false;
    }

    jobject hooker_obj =
        env->NewObject(trampoline_cls, trampoline_ctor, static_cast<jlong>(rec->id));
    if (env->ExceptionCheck() || !hooker_obj) {
        env->ExceptionClear();
        env->DeleteLocalRef(reflected);
        return false;
    }

    jobject backup = lsplant::Hook(env, reflected, hooker_obj, callback_reflected);
    if (env->ExceptionCheck() || !backup) {
        env->ExceptionClear();
        env->DeleteLocalRef(hooker_obj);
        env->DeleteLocalRef(reflected);
        Logger::Instance().Warn("engine.lsplant",
                                "lsplant::Hook returned null for " + rec->spec.CanonicalKey());
        return false;
    }

    // Make backup method accessible so Method.invoke succeeds on private/package-private methods.
    jclass accessible_cls = env->FindClass("java/lang/reflect/AccessibleObject");
    if (accessible_cls) {
        jmethodID set_acc = env->GetMethodID(accessible_cls, "setAccessible", "(Z)V");
        if (!env->ExceptionCheck() && set_acc) {
            env->CallVoidMethod(backup, set_acc, JNI_TRUE);
            env->ExceptionClear();
        }
        env->DeleteLocalRef(accessible_cls);
    }

    const bool backup_is_local = (env->GetObjectRefType(backup) == JNILocalRefType);

    {
        std::lock_guard<std::mutex> lock(ts.mu);
        if (rec->unhooked) {
            (void)lsplant::UnHook(env, reflected);
            if (backup_is_local) {
                env->DeleteLocalRef(backup);
            } else {
                env->DeleteGlobalRef(backup);
            }
            env->DeleteLocalRef(hooker_obj);
            env->DeleteLocalRef(reflected);
            return false;
        }
        rec->global_target_method = env->NewGlobalRef(reflected);
        rec->global_backup_method = backup_is_local ? env->NewGlobalRef(backup) : backup;
        rec->global_hooker_obj = env->NewGlobalRef(hooker_obj);
        rec->pending = false;
        rec->hooked = true;
    }

    if (backup_is_local) {
        env->DeleteLocalRef(backup);
    }
    env->DeleteLocalRef(hooker_obj);
    env->DeleteLocalRef(reflected);
    return true;
}

bool IsBootClassLoader(JNIEnv* env, jobject cl) {
    if (!env || !cl) return true;
    jclass cls = env->GetObjectClass(cl);
    if (!cls) return true;
    jclass class_cls = env->FindClass("java/lang/Class");
    jmethodID get_name = class_cls ? env->GetMethodID(class_cls, "getName", "()Ljava/lang/String;")
                                   : nullptr;
    bool is_boot = false;
    if (get_name) {
        auto* jname = static_cast<jstring>(env->CallObjectMethod(cls, get_name));
        if (!env->ExceptionCheck() && jname) {
            const std::string name = JStringToStd(env, jname);
            is_boot = (name == "java.lang.BootClassLoader");
            env->DeleteLocalRef(jname);
        } else {
            env->ExceptionClear();
        }
    }
    if (class_cls) env->DeleteLocalRef(class_cls);
    env->DeleteLocalRef(cls);
    return is_boot;
}

void AttachPendingHooksWithClassLoader(JNIEnv* env, jobject app_cl) {
    if (!env || !app_cl) return;
    thread_local bool in_attach = false;
    if (in_attach) return;
    in_attach = true;

    if (IsBootClassLoader(env, app_cl)) {
        in_attach = false;
        return;
    }

    auto& ts = GetTrampolineState();
    std::vector<std::shared_ptr<HookRecord>> to_try;
    {
        std::lock_guard<std::mutex> lock(ts.mu);
        if (ts.cached_app_loader == nullptr) {
            ts.cached_app_loader = env->NewGlobalRef(app_cl);
        }
        to_try = ts.pending_records;
    }

    if (to_try.empty()) {
        in_attach = false;
        return;
    }

    std::vector<uint64_t> attached_ids;
    for (const auto& rec : to_try) {
        if (!rec || rec->unhooked || rec->hooked) continue;
        if (InstallLsplantHookForRecord(env, rec, app_cl)) {
            attached_ids.push_back(rec->id);
            Logger::Instance().Info(
                "engine.lsplant",
                "deferred ART hook installed via app ClassLoader: " + rec->spec.CanonicalKey());
        }
    }

    if (!attached_ids.empty()) {
        std::lock_guard<std::mutex> lock(ts.mu);
        std::vector<std::shared_ptr<HookRecord>> remaining;
        for (const auto& rec : ts.pending_records) {
            if (rec && rec->pending && !rec->hooked && !rec->unhooked) {
                remaining.push_back(rec);
            }
        }
        ts.pending_records = std::move(remaining);
    }

    in_attach = false;
}

jobject JNICALL NativeHookDispatch(JNIEnv* env, jclass, jlong cookie, jobjectArray args) {
    auto& ts = GetTrampolineState();
    std::shared_ptr<HookRecord> rec;
    jobject backup_method = nullptr;
    {
        std::lock_guard<std::mutex> lock(ts.mu);
        auto it = ts.records.find(static_cast<uint64_t>(cookie));
        if (it != ts.records.end()) {
            rec = it->second;
            backup_method = rec->global_backup_method;
        }
    }
    if (!rec || !backup_method) {
        return nullptr;
    }

    // 1. Internal lifecycle hooks for deferred APK ClassLoader discovery.
    if (rec->kind == InternalHookKind::LoadedApkGetClassLoader) {
        jobject cl = InvokeBackup(env, backup_method, false, args);
        if (!env->ExceptionCheck() && cl != nullptr) {
            AttachPendingHooksWithClassLoader(env, cl);
        }
        return cl;
    }
    if (rec->kind == InternalHookKind::InstrumentationCallAppOnCreate) {
        const jsize n = args ? env->GetArrayLength(args) : 0;
        if (n >= 2) {
            jobject app = env->GetObjectArrayElement(args, 1);
            if (app) {
                jclass ctx_cls = env->GetObjectClass(app);
                jmethodID get_cl =
                    ctx_cls ? env->GetMethodID(ctx_cls, "getClassLoader", "()Ljava/lang/ClassLoader;")
                            : nullptr;
                if (!env->ExceptionCheck() && get_cl) {
                    jobject cl = env->CallObjectMethod(app, get_cl);
                    if (!env->ExceptionCheck() && cl) {
                        AttachPendingHooksWithClassLoader(env, cl);
                        env->DeleteLocalRef(cl);
                    } else {
                        env->ExceptionClear();
                    }
                } else {
                    env->ExceptionClear();
                }
                if (ctx_cls) env->DeleteLocalRef(ctx_cls);
                env->DeleteLocalRef(app);
            }
        }
        return InvokeBackup(env, backup_method, false, args);
    }

    // 2. User-registered adapter interceptors.
    const jsize argc = args ? env->GetArrayLength(args) : 0;
    const std::string& cls = rec->spec.class_name;
    const std::string& mname = rec->spec.method_name;

    JavaMethodInvocation inv;
    inv.class_name = cls;
    inv.method_name = mname;
    inv.jni_env = env;
    inv.backup_method = backup_method;

    // 2a. OkHttp CertificatePinner: check$okhttp / check(String, List) / check(String, Certificate[])
    if (cls == "okhttp3/CertificatePinner") {
        if (argc >= 2) {
            jobject jhost = env->GetObjectArrayElement(args, 1);
            if (jhost) {
                inv.hostname = JStringToStd(env, static_cast<jstring>(jhost));
                env->DeleteLocalRef(jhost);
            }
        }

        if (argc >= 3) {
            jobject arg2 = env->GetObjectArrayElement(args, 2);
            if (arg2) {
                if (mname == "check$okhttp") {
                    // Invoke Kotlin Function0.invoke() to obtain OkHttp's Conscrypt-cleaned chain
                    // [leaf, ..., rootCA], which includes the Layer 0 / configured test root CA.
                    jclass fn_cls = env->GetObjectClass(arg2);
                    jmethodID invoke_fn =
                        fn_cls ? env->GetMethodID(fn_cls, "invoke", "()Ljava/lang/Object;")
                               : nullptr;
                    if (!env->ExceptionCheck() && invoke_fn) {
                        jobject cleaned_list = env->CallObjectMethod(arg2, invoke_fn);
                        if (!env->ExceptionCheck() && cleaned_list) {
                            ExtractCertListFingerprints(env, cleaned_list, inv.cert_sha256_hex,
                                                        inv.spki_sha256_hex);
                            env->DeleteLocalRef(cleaned_list);
                        } else {
                            env->ExceptionClear();
                        }
                    } else {
                        env->ExceptionClear();
                    }
                    if (fn_cls) env->DeleteLocalRef(fn_cls);
                } else if (rec->spec.method_signature == "(Ljava/lang/String;Ljava/util/List;)V") {
                    ExtractCertListFingerprints(env, arg2, inv.cert_sha256_hex,
                                                inv.spki_sha256_hex);
                } else {
                    ExtractCertArrayFingerprints(env, static_cast<jobjectArray>(arg2),
                                                 inv.cert_sha256_hex, inv.spki_sha256_hex);
                }
                env->DeleteLocalRef(arg2);
            }
        }

        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        if (dec.skip_original && dec.allow_override) {
            Logger::Instance().Info("adapter.okhttp",
                                    "relaxed CertificatePinner." + mname + " for '" +
                                        inv.hostname + "': " + dec.reason);
            return nullptr;
        }
        return InvokeBackup(env, backup_method, rec->spec.is_static, args);
    }

    // 2b. Android NetworkSecurityTrustManager.checkPins(List<X509Certificate>)
    if (cls == "android/security/net/config/NetworkSecurityTrustManager" && mname == "checkPins") {
        (void)InvokeBackup(env, backup_method, false, args);
        if (!env->ExceptionCheck()) {
            return nullptr;
        }
        jthrowable orig_ex = env->ExceptionOccurred();
        env->ExceptionClear();

        std::vector<std::string> leaf_hosts;
        if (argc >= 2) {
            jobject chain_list = env->GetObjectArrayElement(args, 1);
            if (chain_list) {
                ExtractCertListFingerprints(env, chain_list, inv.cert_sha256_hex,
                                            inv.spki_sha256_hex, &leaf_hosts);
                env->DeleteLocalRef(chain_list);
            }
        }
        for (const auto& host : leaf_hosts) {
            inv.hostname = host;
            const JavaHookDecision dec =
                rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
            if (dec.skip_original && dec.allow_override) {
                Logger::Instance().Info("adapter.conscrypt",
                                        "relaxed NetworkSecurityConfig checkPins for '" + host +
                                            "': " + dec.reason);
                if (orig_ex) env->DeleteLocalRef(orig_ex);
                return nullptr;
            }
        }
        if (orig_ex) {
            env->Throw(orig_ex);
            env->DeleteLocalRef(orig_ex);
        }
        return nullptr;
    }

    // 2c. Conscrypt TrustManagerImpl.verifyChain / checkTrustedRecursive
    // Run original verification first so Layer 0 APEX CAs return full verified chains untouched;
    // only consult policy if original verification throws CertificateException.
    if (cls == "com/android/org/conscrypt/TrustManagerImpl") {
        jobject res = InvokeBackup(env, backup_method, false, args);
        if (!env->ExceptionCheck()) {
            return res;
        }
        jthrowable orig_ex = env->ExceptionOccurred();
        env->ExceptionClear();

        jobject fallback_list = nullptr;
        if (mname == "verifyChain" && argc >= 4) {
            jobject untrusted = env->GetObjectArrayElement(args, 1);
            jobject jhost = env->GetObjectArrayElement(args, 3);
            if (jhost) {
                inv.hostname = JStringToStd(env, static_cast<jstring>(jhost));
                env->DeleteLocalRef(jhost);
            }
            if (untrusted) {
                ExtractCertListFingerprints(env, untrusted, inv.cert_sha256_hex,
                                            inv.spki_sha256_hex);
                fallback_list = untrusted;
            }
        } else if (mname == "checkTrustedRecursive" && argc >= 7) {
            jobject certs_arr = env->GetObjectArrayElement(args, 1);
            jobject jhost = env->GetObjectArrayElement(args, 4);
            jobject untrusted = env->GetObjectArrayElement(args, 6);
            if (jhost) {
                inv.hostname = JStringToStd(env, static_cast<jstring>(jhost));
                env->DeleteLocalRef(jhost);
            }
            if (certs_arr) {
                ExtractCertArrayFingerprints(env, static_cast<jobjectArray>(certs_arr),
                                             inv.cert_sha256_hex, inv.spki_sha256_hex);
                env->DeleteLocalRef(certs_arr);
            }
            if (untrusted) {
                ExtractCertListFingerprints(env, untrusted, inv.cert_sha256_hex,
                                            inv.spki_sha256_hex);
                fallback_list = untrusted;
            }
        }

        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        if (dec.skip_original && dec.allow_override && fallback_list != nullptr) {
            Logger::Instance().Info("adapter.conscrypt",
                                    "overrode TrustManagerImpl." + mname + " for '" +
                                        inv.hostname + "': " + dec.reason);
            if (orig_ex) env->DeleteLocalRef(orig_ex);
            return fallback_list;
        }

        if (fallback_list) env->DeleteLocalRef(fallback_list);
        if (orig_ex) {
            env->Throw(orig_ex);
            env->DeleteLocalRef(orig_ex);
        }
        return nullptr;
    }

    // 2d. WebViewClient.onReceivedSslError(WebView, SslErrorHandler, SslError)
    if (cls == "android/webkit/WebViewClient" && mname == "onReceivedSslError" && argc >= 4) {
        jobject handler = env->GetObjectArrayElement(args, 2);
        jobject ssl_err = env->GetObjectArrayElement(args, 3);
        if (ssl_err) {
            jclass err_cls = env->GetObjectClass(ssl_err);
            jmethodID get_url =
                err_cls ? env->GetMethodID(err_cls, "getUrl", "()Ljava/lang/String;") : nullptr;
            if (!env->ExceptionCheck() && get_url) {
                auto* jurl = static_cast<jstring>(env->CallObjectMethod(ssl_err, get_url));
                if (!env->ExceptionCheck() && jurl) {
                    inv.hostname = ExtractHostFromUrl(JStringToStd(env, jurl));
                    env->DeleteLocalRef(jurl);
                }
                env->ExceptionClear();
            } else {
                env->ExceptionClear();
            }
            jmethodID get_cert = err_cls ? env->GetMethodID(
                                               err_cls, "getCertificate",
                                               "()Landroid/net/http/SslCertificate;")
                                         : nullptr;
            if (!env->ExceptionCheck() && get_cert) {
                jobject ssl_cert = env->CallObjectMethod(ssl_err, get_cert);
                if (!env->ExceptionCheck() && ssl_cert) {
                    jclass sc_cls = env->GetObjectClass(ssl_cert);
                    jmethodID get_x509 =
                        sc_cls ? env->GetMethodID(sc_cls, "getX509Certificate",
                                                  "()Ljava/security/cert/X509Certificate;")
                               : nullptr;
                    if (!env->ExceptionCheck() && get_x509) {
                        jobject x509 = env->CallObjectMethod(ssl_cert, get_x509);
                        if (!env->ExceptionCheck() && x509) {
                            AppendCertObjectFingerprints(env, x509, false, inv.cert_sha256_hex,
                                                         inv.spki_sha256_hex, nullptr);
                            env->DeleteLocalRef(x509);
                        }
                        env->ExceptionClear();
                    }
                    if (sc_cls) env->DeleteLocalRef(sc_cls);
                    env->DeleteLocalRef(ssl_cert);
                }
                env->ExceptionClear();
            }
            if (err_cls) env->DeleteLocalRef(err_cls);
            env->DeleteLocalRef(ssl_err);
        }

        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        if (dec.skip_original && dec.allow_override && handler) {
            jclass h_cls = env->GetObjectClass(handler);
            jmethodID proceed = h_cls ? env->GetMethodID(h_cls, "proceed", "()V") : nullptr;
            if (!env->ExceptionCheck() && proceed) {
                env->CallVoidMethod(handler, proceed);
                env->ExceptionClear();
                Logger::Instance().Info("adapter.webview",
                                        "policy-approved WebViewClient.onReceivedSslError for '" +
                                            inv.hostname + "'");
                if (h_cls) env->DeleteLocalRef(h_cls);
                env->DeleteLocalRef(handler);
                return nullptr;
            }
            if (h_cls) env->DeleteLocalRef(h_cls);
        }
        if (handler) env->DeleteLocalRef(handler);
        return InvokeBackup(env, backup_method, false, args);
    }

    // 2e. AwContentsClientBridge.allowCertificateError(int, byte[], String, int) -> boolean
    if (cls == "org/chromium/android_webview/AwContentsClientBridge" &&
        mname == "allowCertificateError" && argc >= 4) {
        jobject der_obj = env->GetObjectArrayElement(args, 2);
        jobject url_obj = env->GetObjectArrayElement(args, 3);
        if (url_obj) {
            inv.hostname = ExtractHostFromUrl(JStringToStd(env, static_cast<jstring>(url_obj)));
            env->DeleteLocalRef(url_obj);
        }
        if (der_obj) {
            auto* der_arr = static_cast<jbyteArray>(der_obj);
            const jsize len = env->GetArrayLength(der_arr);
            if (len > 0 && len <= 65536) {
                std::vector<uint8_t> buf(static_cast<size_t>(len));
                env->GetByteArrayRegion(der_arr, 0, len, reinterpret_cast<jbyte*>(buf.data()));
                if (!env->ExceptionCheck()) {
                    inv.cert_sha256_hex.push_back(ComputeSha256Hex(buf));
                } else {
                    env->ExceptionClear();
                }
            }
            env->DeleteLocalRef(der_obj);
        }
        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        if (dec.skip_original && dec.allow_override) {
            jclass bool_cls = env->FindClass("java/lang/Boolean");
            jfieldID true_fid =
                bool_cls ? env->GetStaticFieldID(bool_cls, "TRUE", "Ljava/lang/Boolean;") : nullptr;
            jobject ret =
                (bool_cls && true_fid) ? env->GetStaticObjectField(bool_cls, true_fid) : nullptr;
            if (bool_cls) env->DeleteLocalRef(bool_cls);
            return ret;
        }
        return InvokeBackup(env, backup_method, false, args);
    }

    // 2f. Official CronetEngine$Builder.addPublicKeyPins(String host, Set<byte[]> pins, ...) -> Builder
    // Must return `this` (args[0]) when relaxed so chained builder calls never NPE.
    if (cls == "org/chromium/net/CronetEngine$Builder" && mname == "addPublicKeyPins") {
        if (argc >= 2) {
            jobject jhost = env->GetObjectArrayElement(args, 1);
            if (jhost) {
                inv.hostname = JStringToStd(env, static_cast<jstring>(jhost));
                env->DeleteLocalRef(jhost);
            }
        }
        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        if (dec.skip_original && dec.allow_override && argc >= 1) {
            Logger::Instance().Info("adapter.cronet_official",
                                    "relaxed CronetEngine.Builder.addPublicKeyPins for '" +
                                        inv.hostname + "': " + dec.reason);
            return env->GetObjectArrayElement(args, 0);
        }
        return InvokeBackup(env, backup_method, false, args);
    }

    // 2g. Appmattus CertificateTransparencyBase.verifyCertificateTransparency(String host, List<Certificate>)
    // Returns VerificationResult$Success$DisabledForHost(host) ONLY when host & chain (if cleanable)
    // are explicitly authorized by PolicyEngine; otherwise preserves full original CT verification.
    if (cls == "com/appmattus/certificatetransparency/internal/verifier/CertificateTransparencyBase" &&
        mname == "verifyCertificateTransparency" && argc >= 3) {
        jobject this_obj = env->GetObjectArrayElement(args, 0);
        jobject jhost_obj = env->GetObjectArrayElement(args, 1);
        jobject certs_obj = env->GetObjectArrayElement(args, 2);
        if (jhost_obj) {
            inv.hostname = JStringToStd(env, static_cast<jstring>(jhost_obj));
        }

        // Try cleaning the certificate chain through this.getCleaner().clean(certs, host) so
        // PolicyEngine can verify the root CA SHA-256 directly whenever available.
        if (this_obj && certs_obj && jhost_obj) {
            jclass base_cls = env->GetObjectClass(this_obj);
            jmethodID get_cleaner =
                base_cls ? env->GetMethodID(
                               base_cls, "getCleaner",
                               "()Lcom/appmattus/certificatetransparency/chaincleaner/"
                               "CertificateChainCleaner;")
                         : nullptr;
            if (!env->ExceptionCheck() && get_cleaner) {
                jobject cleaner = env->CallObjectMethod(this_obj, get_cleaner);
                if (!env->ExceptionCheck() && cleaner) {
                    jclass cleaner_cls = env->GetObjectClass(cleaner);
                    jmethodID clean_mid =
                        cleaner_cls
                            ? env->GetMethodID(cleaner_cls, "clean",
                                               "(Ljava/util/List;Ljava/lang/String;)Ljava/util/List;")
                            : nullptr;
                    if (!env->ExceptionCheck() && clean_mid) {
                        jobject cleaned =
                            env->CallObjectMethod(cleaner, clean_mid, certs_obj, jhost_obj);
                        if (!env->ExceptionCheck() && cleaned) {
                            ExtractCertListFingerprints(env, cleaned, inv.cert_sha256_hex,
                                                        inv.spki_sha256_hex);
                            env->DeleteLocalRef(cleaned);
                        } else {
                            env->ExceptionClear();
                        }
                    } else {
                        env->ExceptionClear();
                    }
                    if (cleaner_cls) env->DeleteLocalRef(cleaner_cls);
                    env->DeleteLocalRef(cleaner);
                } else {
                    env->ExceptionClear();
                }
            } else {
                env->ExceptionClear();
            }
            if (base_cls) env->DeleteLocalRef(base_cls);
        }

        const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
        jobject disabled_result = nullptr;
        if (dec.skip_original && dec.allow_override && this_obj && jhost_obj) {
            jclass this_cls = env->GetObjectClass(this_obj);
            jclass class_cls = env->FindClass("java/lang/Class");
            jmethodID get_cl =
                class_cls ? env->GetMethodID(class_cls, "getClassLoader", "()Ljava/lang/ClassLoader;")
                          : nullptr;
            jobject app_cl = (this_cls && get_cl) ? env->CallObjectMethod(this_cls, get_cl) : nullptr;
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                app_cl = nullptr;
            }
            jclass ok_cls = FindClassWithLoader(
                env,
                "com/appmattus/certificatetransparency/VerificationResult$Success$DisabledForHost",
                app_cl);
            if (ok_cls) {
                jmethodID ctor = env->GetMethodID(ok_cls, "<init>", "(Ljava/lang/String;)V");
                if (!env->ExceptionCheck() && ctor) {
                    disabled_result = env->NewObject(ok_cls, ctor, jhost_obj);
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                        disabled_result = nullptr;
                    }
                } else {
                    env->ExceptionClear();
                }
                env->DeleteLocalRef(ok_cls);
            }
            if (app_cl) env->DeleteLocalRef(app_cl);
            if (class_cls) env->DeleteLocalRef(class_cls);
            if (this_cls) env->DeleteLocalRef(this_cls);
        }

        if (certs_obj) env->DeleteLocalRef(certs_obj);
        if (jhost_obj) env->DeleteLocalRef(jhost_obj);
        if (this_obj) env->DeleteLocalRef(this_obj);

        if (disabled_result != nullptr) {
            Logger::Instance().Info(
                "adapter.conscrypt",
                "relaxed Appmattus CertificateTransparency for '" + inv.hostname + "': " +
                    dec.reason);
            return disabled_result;
        }
        return InvokeBackup(env, backup_method, false, args);
    }

    // 2h. Generic interceptor fallback.
    const JavaHookDecision dec = rec->interceptor ? rec->interceptor(inv) : JavaHookDecision{};
    if (dec.skip_original) {
        return nullptr;
    }
    return InvokeBackup(env, backup_method, rec->spec.is_static, args);
}

bool LoadTrampolineClass(JNIEnv* env) {
    auto& ts = GetTrampolineState();
    {
        std::lock_guard<std::mutex> lock(ts.mu);
        if (ts.ready) return true;
    }

    jbyteArray dex_arr = env->NewByteArray(static_cast<jsize>(sizeof(art_detail::kDainsleifTrampolineDex)));
    if (env->ExceptionCheck() || !dex_arr) {
        env->ExceptionClear();
        return false;
    }
    env->SetByteArrayRegion(
        dex_arr, 0, static_cast<jsize>(sizeof(art_detail::kDainsleifTrampolineDex)),
        reinterpret_cast<const jbyte*>(art_detail::kDainsleifTrampolineDex));

    jclass bb_cls = env->FindClass("java/nio/ByteBuffer");
    jmethodID wrap_mid =
        bb_cls ? env->GetStaticMethodID(bb_cls, "wrap", "([B)Ljava/nio/ByteBuffer;") : nullptr;
    if (env->ExceptionCheck() || !wrap_mid) {
        env->ExceptionClear();
        if (bb_cls) env->DeleteLocalRef(bb_cls);
        env->DeleteLocalRef(dex_arr);
        return false;
    }
    jobject byte_buf = env->CallStaticObjectMethod(bb_cls, wrap_mid, dex_arr);
    env->DeleteLocalRef(bb_cls);
    env->DeleteLocalRef(dex_arr);
    if (env->ExceptionCheck() || !byte_buf) {
        env->ExceptionClear();
        return false;
    }

    jclass obj_cls = env->FindClass("java/lang/Object");
    jclass class_cls = env->FindClass("java/lang/Class");
    jmethodID get_cl =
        class_cls ? env->GetMethodID(class_cls, "getClassLoader", "()Ljava/lang/ClassLoader;")
                  : nullptr;
    jobject boot_cl = (obj_cls && get_cl) ? env->CallObjectMethod(obj_cls, get_cl) : nullptr;
    if (obj_cls) env->DeleteLocalRef(obj_cls);
    if (class_cls) env->DeleteLocalRef(class_cls);
    env->ExceptionClear();

    jclass imdcl_cls = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    jmethodID imdcl_ctor =
        imdcl_cls
            ? env->GetMethodID(imdcl_cls, "<init>",
                               "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V")
            : nullptr;
    jmethodID load_cls_mid =
        imdcl_cls
            ? env->GetMethodID(imdcl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
            : nullptr;
    if (env->ExceptionCheck() || !imdcl_ctor || !load_cls_mid) {
        env->ExceptionClear();
        if (imdcl_cls) env->DeleteLocalRef(imdcl_cls);
        if (boot_cl) env->DeleteLocalRef(boot_cl);
        env->DeleteLocalRef(byte_buf);
        return false;
    }

    jobject loader = env->NewObject(imdcl_cls, imdcl_ctor, byte_buf, boot_cl);
    env->DeleteLocalRef(byte_buf);
    if (boot_cl) env->DeleteLocalRef(boot_cl);
    if (env->ExceptionCheck() || !loader) {
        env->ExceptionClear();
        env->DeleteLocalRef(imdcl_cls);
        return false;
    }

    jstring cls_name = env->NewStringUTF("io.dainsleif.art.DainsleifHookTrampoline");
    auto* local_trampoline_cls =
        static_cast<jclass>(env->CallObjectMethod(loader, load_cls_mid, cls_name));
    env->DeleteLocalRef(cls_name);
    env->DeleteLocalRef(loader);
    env->DeleteLocalRef(imdcl_cls);
    if (env->ExceptionCheck() || !local_trampoline_cls) {
        env->ExceptionClear();
        return false;
    }

    const JNINativeMethod native_method{
        "nativeDispatch",
        "(J[Ljava/lang/Object;)Ljava/lang/Object;",
        reinterpret_cast<void*>(&NativeHookDispatch),
    };
    if (env->RegisterNatives(local_trampoline_cls, &native_method, 1) != JNI_OK ||
        env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(local_trampoline_cls);
        return false;
    }

    jmethodID ctor = env->GetMethodID(local_trampoline_cls, "<init>", "(J)V");
    jmethodID cb_mid = env->GetMethodID(local_trampoline_cls, "callback",
                                        "([Ljava/lang/Object;)Ljava/lang/Object;");
    if (env->ExceptionCheck() || !ctor || !cb_mid) {
        env->ExceptionClear();
        env->DeleteLocalRef(local_trampoline_cls);
        return false;
    }

    jobject cb_reflected = env->ToReflectedMethod(local_trampoline_cls, cb_mid, JNI_FALSE);
    if (env->ExceptionCheck() || !cb_reflected) {
        env->ExceptionClear();
        env->DeleteLocalRef(local_trampoline_cls);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(ts.mu);
        ts.trampoline_cls = static_cast<jclass>(env->NewGlobalRef(local_trampoline_cls));
        ts.trampoline_ctor = ctor;
        ts.callback_reflected = env->NewGlobalRef(cb_reflected);
        ts.ready = true;
    }
    env->DeleteLocalRef(cb_reflected);
    env->DeleteLocalRef(local_trampoline_cls);
    return true;
}

void InstallLifecycleClassLoaderHooks(JNIEnv* env) {
    auto& ts = GetTrampolineState();

    auto register_internal = [&](JavaMethodSpec spec, InternalHookKind kind) {
        auto rec = std::make_shared<HookRecord>();
        rec->id = ts.next_id.fetch_add(1);
        rec->spec = std::move(spec);
        rec->kind = kind;
        {
            std::lock_guard<std::mutex> lock(ts.mu);
            ts.records.emplace(rec->id, rec);
        }
        if (InstallLsplantHookForRecord(env, rec, nullptr)) {
            Logger::Instance().Info(
                "engine.lsplant",
                "installed app-ClassLoader lifecycle hook: " + rec->spec.CanonicalKey());
        } else {
            std::lock_guard<std::mutex> lock(ts.mu);
            ts.records.erase(rec->id);
        }
    };

    register_internal(
        JavaMethodSpec{"android/app/LoadedApk", "getClassLoader", "()Ljava/lang/ClassLoader;", false},
        InternalHookKind::LoadedApkGetClassLoader);
    register_internal(
        JavaMethodSpec{"android/app/Instrumentation", "callApplicationOnCreate",
                       "(Landroid/app/Application;)V", false},
        InternalHookKind::InstrumentationCallAppOnCreate);
}

}  // namespace
#endif

ArtSymbolProbeReport LsplantArtBackend::ProbeArtSymbols(int32_t android_api_level) {
    ArtSymbolProbeReport report;
    report.android_api_level = android_api_level;
    report.probed = true;

    const auto required = RequiredArtSymbolsForApiLevel(android_api_level);
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    for (const auto& sym : required) {
        void* addr = ShadowHookByteHookBackend::ResolveArtSymbol(sym);
        if (addr != nullptr) {
            report.resolved_symbols.push_back(sym);
        } else {
            report.missing_symbols.push_back(sym);
        }
    }
    report.all_required_present = report.missing_symbols.empty();
#else
    report.missing_symbols = required;
    report.all_required_present = false;
#endif
    return report;
}

Status LsplantArtBackend::Initialize(void* jni_env, int32_t android_api_level) {
    std::lock_guard<std::mutex> lock(mu_);
    if (initialized_) {
        return Status::Ok();
    }

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    auto* env = static_cast<JNIEnv*>(jni_env);
    if (env == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "JNIEnv is null for LSPlant::Init");
    }

    lsplant::InitInfo info{
        .inline_hooker = [](void* target, void* hooker) -> void* {
            return ShadowHookByteHookBackend::InlineHookAddressForArt(target, hooker);
        },
        .inline_unhooker = [](void* target) -> bool {
            return ShadowHookByteHookBackend::InlineUnhookAddressForArt(target);
        },
        .art_symbol_resolver = [](std::string_view symbol) -> void* {
            return ShadowHookByteHookBackend::ResolveArtSymbol(symbol);
        },
        .art_symbol_prefix_resolver = [](std::string_view prefix) -> void* {
            return ShadowHookByteHookBackend::ResolveArtSymbolPrefix(prefix);
        },
        .generated_class_name = "DainsleifHooker_",
        .generated_source_name = "Dainsleif",
        .generated_field_name = "hooker",
        .generated_method_name = "{target}",
    };

    if (!lsplant::Init(env, info)) {
        return Status::Error(ErrorCode::EngineUnavailable,
                             "lsplant::Init returned false on current ART runtime");
    }

    if (!LoadTrampolineClass(env)) {
        return Status::Error(ErrorCode::InternalError,
                             "failed to load in-memory DainsleifHookTrampoline DEX");
    }

    InstallLifecycleClassLoaderHooks(env);

    initialized_ = true;
    Logger::Instance().Info("engine.lsplant",
                            "LSPlant initialized with JNI trampoline on Android API " +
                                std::to_string(android_api_level));
    return Status::Ok();
#else
    (void)jni_env;
    (void)android_api_level;
    return Status::Error(
        ErrorCode::EngineUnavailable,
        "LSPlant requires Android with inline hooker (ShadowHook on arm64-v8a); degrading safely");
#endif
}

Status LsplantArtBackend::HookMethod(void* jni_env,
                                     const JavaMethodSpec& spec,
                                     JavaMethodInterceptor interceptor,
                                     void** cookie_out) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) {
        return Status::Error(ErrorCode::NotInitialized, "LSPlant backend not initialized");
    }

#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    auto* env = static_cast<JNIEnv*>(jni_env);
    if (env == nullptr) {
        return Status::Error(ErrorCode::InvalidArgument, "JNIEnv is null");
    }

    auto& ts = GetTrampolineState();
    auto rec = std::make_shared<HookRecord>();
    rec->id = ts.next_id.fetch_add(1);
    rec->spec = spec;
    rec->interceptor = std::move(interceptor);
    rec->kind = InternalHookKind::UserInterceptor;

    jobject cached_cl = nullptr;
    {
        std::lock_guard<std::mutex> tlock(ts.mu);
        ts.records.emplace(rec->id, rec);
        cached_cl = ts.cached_app_loader;
    }

    // Try BootClasspath first, then cached app ClassLoader if already available.
    bool installed = InstallLsplantHookForRecord(env, rec, nullptr);
    if (!installed && cached_cl != nullptr) {
        installed = InstallLsplantHookForRecord(env, rec, cached_cl);
    }

    if (installed) {
        Logger::Instance().Info("engine.lsplant", "hooked Java method: " + spec.CanonicalKey());
    } else {
        // Class is likely inside the app's APK PathClassLoader (not yet bound during Zygisk
        // postAppSpecialize). Queue for automatic attachment as soon as LoadedApk.getClassLoader()
        // or Instrumentation.callApplicationOnCreate() fires.
        std::lock_guard<std::mutex> tlock(ts.mu);
        rec->pending = true;
        ts.pending_records.push_back(rec);
        Logger::Instance().Info(
            "engine.lsplant",
            "queued deferred app-ClassLoader hook: " + spec.CanonicalKey());
    }

    if (cookie_out) {
        *cookie_out = reinterpret_cast<void*>(static_cast<uintptr_t>(rec->id));
    }
    return Status::Ok();
#else
    (void)jni_env;
    (void)spec;
    (void)interceptor;
    (void)cookie_out;
    return Status::Error(ErrorCode::EngineUnavailable, "LSPlant unavailable on host");
#endif
}

Status LsplantArtBackend::UnhookMethod(void* jni_env, void* cookie) noexcept {
    if (cookie == nullptr) {
        return Status::Ok();
    }
#if defined(__ANDROID__) && defined(DAINSLEIF_HAVE_LSPLANT) && defined(DAINSLEIF_HAVE_SHADOWHOOK)
    auto* env = static_cast<JNIEnv*>(jni_env);
    const uint64_t id = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(cookie));
    auto& ts = GetTrampolineState();
    std::shared_ptr<HookRecord> rec;
    {
        std::lock_guard<std::mutex> tlock(ts.mu);
        auto it = ts.records.find(id);
        if (it == ts.records.end()) {
            return Status::Ok();
        }
        rec = it->second;
        rec->unhooked = true;
        rec->pending = false;
        ts.records.erase(it);
    }

    if (env != nullptr && rec) {
        if (rec->global_target_method != nullptr) {
            if (lsplant::IsHooked(env, rec->global_target_method)) {
                (void)lsplant::UnHook(env, rec->global_target_method);
            }
            env->DeleteGlobalRef(rec->global_target_method);
            rec->global_target_method = nullptr;
        }
        if (rec->global_backup_method != nullptr) {
            env->DeleteGlobalRef(rec->global_backup_method);
            rec->global_backup_method = nullptr;
        }
        if (rec->global_hooker_obj != nullptr) {
            env->DeleteGlobalRef(rec->global_hooker_obj);
            rec->global_hooker_obj = nullptr;
        }
    }
    return Status::Ok();
#else
    (void)jni_env;
    return Status::Ok();
#endif
}

void LsplantArtBackend::Shutdown(void*) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    initialized_ = false;
}

std::unique_ptr<IArtHookBackend> CreatePlatformArtBackend() {
    return std::make_unique<LsplantArtBackend>();
}

}  // namespace dainsleif
