/*
 * module_std.cpp - Standard Zygisk module: neutralise libRiskStub decision JNI methods.
 * Research PoC. For use ONLY on devices/accounts you own.
 *
 * Entry: zygisk_module_entry (standard Zygisk ABI, what ZN 1.5.3 actually loads;
 *        the earlier zn_module-only build was registered but never injected).
 *
 * Hook: replace JNIEnv->functions->RegisterNatives POINTER (libart .data.rel.ro),
 *       NOT libart .text  -> CheckInlineHook (byte compare of .text) cannot see it.
 *       At RegisterNatives time the packer passes the relocated 46-entry method
 *       table with fn pointers already filled; we copy it, swap decision-method
 *       fns with constant stubs, forward the copy -> ART registers the stub, and
 *       the packer can no longer overwrite it (unlike page patches).
 *       No ArtMethod access_flags (checkMethodNative), no GOT (ReadGot), no libart
 *       .text touched.  This matches the only self-consistent route in the
 *       RiskStub static analysis (sections 12/14).
 */

#include <jni.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define ZYGISK_API_VERSION 5

namespace zygisk {
struct Api; struct AppSpecializeArgs; struct ServerSpecializeArgs;
class ModuleBase {
public:
    virtual void onLoad(Api *api, JNIEnv *env) {}
    virtual void preAppSpecialize(AppSpecializeArgs *args) {}
    virtual void postAppSpecialize(const AppSpecializeArgs *args) {}
    virtual void preServerSpecialize(ServerSpecializeArgs *args) {}
    virtual void postServerSpecialize(const ServerSpecializeArgs *args) {}
};
struct AppSpecializeArgs {
    jint &uid; jint &gid; jintArray &gids; jint &runtime_flags;
    jobjectArray &rlimits; jint &mount_external; jstring &se_info;
    jstring &nice_name; jstring &instruction_set; jstring &app_data_dir;
    jintArray *const fds_to_ignore; jboolean *const is_child_zygote;
    jboolean *const is_top_app; jobjectArray *const pkg_data_info_list;
    jobjectArray *const whitelisted_data_info_list; jboolean *const mount_data_dirs;
    jboolean *const mount_storage_dirs; jboolean *const mount_sysprop_overrides;
    AppSpecializeArgs() = delete;
};
struct ServerSpecializeArgs {
    jint &uid; jint &gid; jintArray &gids; jint &runtime_flags;
    jlong &permitted_capabilities; jlong &effective_capabilities;
    ServerSpecializeArgs() = delete;
};
namespace internal { struct api_table; template <class T> void entry_impl(api_table *, JNIEnv *); }
struct Api {
    int connectCompanion(); void hookJniNativeMethods(JNIEnv*,const char*,JNINativeMethod*,int);
    void pltHookRegister(dev_t,ino_t,const char*,void*,void**); bool pltHookCommit();
    bool exemptFd(int); void setOption(int); int getModuleDir(); uint32_t getFlags();
    internal::api_table *tbl;
};
namespace internal {
struct module_abi {
    long api_version; ModuleBase *impl;
    void (*preAppSpecialize)(ModuleBase *, AppSpecializeArgs *);
    void (*postAppSpecialize)(ModuleBase *, const AppSpecializeArgs *);
    void (*preServerSpecialize)(ModuleBase *, ServerSpecializeArgs *);
    void (*postServerSpecialize)(ModuleBase *, const ServerSpecializeArgs *);
    module_abi(ModuleBase *m) : api_version(ZYGISK_API_VERSION), impl(m) {
        preAppSpecialize = [](ModuleBase *x, AppSpecializeArgs *a){ x->preAppSpecialize(a); };
        postAppSpecialize = [](ModuleBase *x, const AppSpecializeArgs *a){ x->postAppSpecialize(a); };
        preServerSpecialize = [](ModuleBase *x, ServerSpecializeArgs *a){ x->preServerSpecialize(a); };
        postServerSpecialize = [](ModuleBase *x, const ServerSpecializeArgs *a){ x->postServerSpecialize(a); };
    }
};
struct api_table {
    void *impl; bool (*registerModule)(api_table *, module_abi *);
    void (*hookJniNativeMethods)(JNIEnv*,const char*,JNINativeMethod*,int);
    void (*pltHookRegister)(dev_t,ino_t,const char*,void*,void**);
    bool (*exemptFd)(int); bool (*pltHookCommit)();
    int  (*connectCompanion)(void*); void (*setOption)(void*,int);
    int  (*getModuleDir)(void*); uint32_t (*getFlags)(void*);
};
template <class T> void entry_impl(api_table *table, JNIEnv *env) {
    static Api api; api.tbl = table;
    static T module; ModuleBase *m = &module;
    static module_abi abi(m);
    if (!table->registerModule(table, &abi)) return;
    m->onLoad(&api, env);
}
} // namespace internal
inline void Api::hookJniNativeMethods(JNIEnv*e,const char*c,JNINativeMethod*m,int n){ if(tbl->hookJniNativeMethods) tbl->hookJniNativeMethods(e,c,m,n); }
inline void Api::pltHookRegister(dev_t d,ino_t i,const char*s,void*n,void**o){ if(tbl->pltHookRegister) tbl->pltHookRegister(d,i,s,n,o); }
inline bool Api::pltHookCommit(){ return tbl->pltHookCommit && tbl->pltHookCommit(); }
inline bool Api::exemptFd(int f){ return tbl->exemptFd && tbl->exemptFd(f); }
inline int Api::connectCompanion(){ return tbl->connectCompanion ? tbl->connectCompanion(tbl->impl) : -1; }
inline void Api::setOption(int o){ if(tbl->setOption) tbl->setOption(tbl->impl,o); }
inline int Api::getModuleDir(){ return tbl->getModuleDir ? tbl->getModuleDir(tbl->impl) : -1; }
inline uint32_t Api::getFlags(){ return tbl->getFlags ? tbl->getFlags(tbl->impl) : 0; }
} // namespace zygisk

#define LOG_PATH "/data/adb/modules/zygisk_riskstub_v2/zrs.log"
static void logln(const char *s) {
    int fd = open(LOG_PATH, O_WRONLY|O_CREAT|O_APPEND, 0666);
    if (fd < 0) return;
    ssize_t n = (ssize_t)strlen(s);
    if (write(fd, s, (size_t)n) != n) {}
    if (write(fd, "\n", 1) != 1) {}
    close(fd);
}
static void logp(const char *tag, void *p) {
    char b[160]; snprintf(b, sizeof(b), "%s=%p", tag, p); logln(b);
}

typedef struct { const char *name; const char *sig; void *fn; } JNM;

/* universal zero stub: ARM64 return in w0/x0; 0 == JNI_FALSE / NULL / 0 */
static jboolean stub_zero(JNIEnv *, jclass) { return (jboolean)0; }

static const char *const TARGET_NAMES[] = { "bcm", "cpsnu", "no", "sb", "se", "iz" };
#define NTARGET (sizeof(TARGET_NAMES)/sizeof(TARGET_NAMES[0]))

static void **g_rn_slot = nullptr;
static void  *g_orig_rn = nullptr;

typedef int (*rn_fn)(JNIEnv *, jclass, const JNM *, jint);
static int my_RegisterNatives(JNIEnv *env, jclass clazz, const JNM *methods, jint n) {
    logln("[RN] entered");
    if (!methods || n <= 0) return ((rn_fn)g_orig_rn)(env, clazz, methods, n);
    JNM *copy = (JNM *)malloc(sizeof(JNM) * (size_t)n);
    if (!copy) return ((rn_fn)g_orig_rn)(env, clazz, methods, n);
    memcpy(copy, methods, sizeof(JNM) * (size_t)n);
    int hits = 0;
    for (jint i = 0; i < n; ++i) {
        if (!copy[i].name) continue;
        for (unsigned t = 0; t < NTARGET; ++t) {
            if (strcmp(copy[i].name, TARGET_NAMES[t]) == 0) {
                char b[200];
                snprintf(b, sizeof(b), "[RN] PATCH %s sig=%s fn=%p", copy[i].name, copy[i].sig ? copy[i].sig : "?", copy[i].fn);
                logln(b);
                copy[i].fn = (void *)stub_zero;
                ++hits; break;
            }
        }
    }
    char b[96]; snprintf(b, sizeof(b), "[RN] n=%d hits=%d", n, hits); logln(b);
    int rc = ((rn_fn)g_orig_rn)(env, clazz, copy, n);
    free(copy);
    snprintf(b, sizeof(b), "[RN] orig rc=%d", rc); logln(b);
    return rc;
}

static void install_hook(JNIEnv *env) {
    logln("[std] install_hook");
    void **fns = *(void ***)env;              /* JNINativeInterface table */
    logp("[i] fns", fns);
    if (!fns) { logln("[!] null fns"); return; }
    /* sanity: GetVersion at slot 4 */
    int ver = ((int (*)(JNIEnv *))fns[4])(env);
    char b[96]; snprintf(b, sizeof(b), "[i] GetVersion=0x%x", (unsigned)ver); logln(b);
    void **slot = &fns[0x6b8 / 8];            /* RegisterNatives */
    logp("[i] orig RN", *slot);
    g_orig_rn = *slot; g_rn_slot = slot;
    uintptr_t page = (uintptr_t)slot & ~(uintptr_t)4095;
    if (mprotect((void *)page, 4096, PROT_READ|PROT_WRITE) != 0) { logln("[!] mprotect RW fail"); return; }
    *slot = (void *)my_RegisterNatives;
    mprotect((void *)page, 4096, PROT_READ);
    logp("[i] hooked RN", *slot);
    logln("[✓] hook installed");
}

class RiskStubModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        (void)api;
        logln("[std] onLoad");
        logp("[i] env", env);
        if (env) install_hook(env);
        else logln("[!] null env in onLoad");
    }
};

extern "C" {
[[gnu::visibility("default")]] void zygisk_module_entry(zygisk::internal::api_table *table, JNIEnv *env) {
    zygisk::internal::entry_impl<RiskStubModule>(table, env);
}
}
