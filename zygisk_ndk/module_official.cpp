// retrigger build: zn_module retain verify
/*
 * module_official.cpp - Standard Zygisk module (official header + macro).
 * Research PoC. For use ONLY on devices/accounts you own.
 *
 * Uses the official zygisk.hpp ABI and REGISTER_ZYGISK_MODULE macro (same as
 * LSPosed, which is known to inject fine on this device). In onLoad we replace
 * JNIEnv->functions->RegisterNatives pointer (libart .data.rel.ro, NOT .text),
 * and at RegisterNatives time swap libRiskStub decision-method fns to stubs.
 */

#include "zygisk.hpp"
#include "zygisk_next_api.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

#define LOG_PATH "/data/adb/modules/zygisk_riskstub_v2/zrs.log"
static void logln(const char *s) {
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0666);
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
static jboolean stub_zero(JNIEnv *, jclass) { return (jboolean)0; }
static const char *const TARGETS[] = { "bcm", "cpsnu", "no", "sb", "se", "iz" };
#define NTARGET (sizeof(TARGETS)/sizeof(TARGETS[0]))

static void *g_orig_rn = nullptr;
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
            if (strcmp(copy[i].name, TARGETS[t]) == 0) {
                char b[220];
                snprintf(b, sizeof(b), "[RN] PATCH %s sig=%s fn=%p",
                         copy[i].name, copy[i].sig ? copy[i].sig : "?", copy[i].fn);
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

class RiskStubModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        (void)api;
        logln("[off] onLoad");
        logp("[i] env", env);
        if (!env) { logln("[!] null env"); return; }
        void **fns = *(void ***)env;
        logp("[i] fns", fns);
        if (!fns) { logln("[!] null fns"); return; }
        int ver = ((int (*)(JNIEnv *))fns[4])(env);   /* GetVersion */
        char b[96]; snprintf(b, sizeof(b), "[i] GetVersion=0x%x", (unsigned)ver); logln(b);
        void **slot = &fns[0x6b8 / 8];                /* RegisterNatives */
        logp("[i] orig RN", *slot);
        g_orig_rn = *slot;
        uintptr_t page = (uintptr_t)slot & ~(uintptr_t)4095;
        if (mprotect((void *)page, 4096, PROT_READ | PROT_WRITE) != 0) {
            logln("[!] mprotect RW fail"); return;
        }
        *slot = (void *)my_RegisterNatives;
        mprotect((void *)page, 4096, PROT_READ);
        logp("[i] hooked RN", *slot);
        logln("[✓] hook installed");
    }
};

__attribute__((constructor)) static void on_dlopen(void) {
    logln("[CTOR] so dlopen'd, pid=");
    char b[64]; snprintf(b,sizeof(b),"[CTOR] pid=%d",(int)getpid()); logln(b);
}

REGISTER_ZYGISK_MODULE(RiskStubModule)

static void companion_handler(int client) { (void)client; }
REGISTER_ZYGISK_COMPANION(companion_handler)

/* ZN-specific symbol. ZN 1.5.3 only injects "zn modules" (with zn_module +
 * scope) into app processes; plain zygisk modules stay in the daemon. */
extern "C" {

static void zn_on_loaded(void *self, const struct ZygiskNextAPI *api) {
    (void)self;
    logln("[ZN] onModuleLoaded");
    if (!api) { logln("[!] null ZN api"); return; }
    struct ZnSymbolResolver *r = api->newSymbolResolver("libart.so", nullptr);
    if (!r) { logln("[!] no libart resolver"); return; }
    void *p = api->symbolLookup(r, "JNI_GetCreatedJavaVMs", false, nullptr);
    if (!p) { logln("[!] no GetCreatedJavaVMs"); return; }
    void *vm = nullptr; int nvm = 0;
    int rc = ((int (*)(void **, int, void *))p)(&vm, 1, nullptr);
    char b[160];
    snprintf(b, sizeof(b), "[ZN] getVM rc=%d vm=%p", rc, vm); logln(b);
    if (rc || !vm) return;
    void **ivt = *(void ***)vm;
    void *env = nullptr;
    rc = ((int (*)(void *, void **, int))ivt[6])(vm, &env, 0x00010006);
    snprintf(b, sizeof(b), "[ZN] GetEnv rc=%d env=%p", rc, env); logln(b);
    if (rc || !env) return;
    void **fns = *(void ***)env;
    void **slot = &fns[0x6b8 / 8];
    logp("[ZN] orig RN", *slot);
    g_orig_rn = *slot;
    uintptr_t page = (uintptr_t)slot & ~(uintptr_t)4095;
    if (mprotect((void *)page, 4096, PROT_READ | PROT_WRITE) != 0) {
        logln("[!] mprotect fail"); return;
    }
    *slot = (void *)my_RegisterNatives;
    mprotect((void *)page, 4096, PROT_READ);
    logln("[✓] ZN hook installed");
}

[[gnu::visibility("default"), gnu::used, gnu::retain]]
struct ZygiskNextModule zn_module = {
    .target_api_version = 1,
    .onModuleLoaded = zn_on_loaded,
};

} // extern "C"
