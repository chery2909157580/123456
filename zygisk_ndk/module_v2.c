/*
 * module_v2.c - Zygisk Next module: neutralise libRiskStub risk-decision JNI methods.
 *
 * Research PoC. For use ONLY on devices/accounts you own.
 *
 * v2 fix (vs v1 which polled /proc/self/maps for a lib that is always anonymous):
 *   - Hook is installed on JNIEnv->functions->RegisterNatives POINTER (a data
 *     slot in libart's JNINativeInterface table, .data.rel.ro), NOT on libart
 *     .text.  CheckInlineHook only byte-compares libart .text, so this is invisible.
 *   - At the moment packer calls RegisterNatives for libRiskStub, it passes the
 *     relocated 46-entry JNINativeMethod table (fn pointers already filled).
 *     We copy it, swap the fn of decision methods with a constant stub, and
 *     forward the copy to the original RegisterNatives.  ART then registers the
 *     stub directly -- the packer cannot overwrite it later (unlike page patches).
 *   - No dlsym / no dlopen: symbol resolution via ZN's own symbolResolver.
 *
 * Target decision methods (exact name+sig from b.smali):
 *   bcm ()Z, cpsnu ()Z, no (I)Z, sb (String,String)Z, se (String)Z  -> false
 *   iz  (...)String  (hook_checker_check_java_ishooked)             -> NULL
 * Everything else (ed/aesKey/cdz/... crypto + collection) is left intact.
 */

#include "zygisk_next_api.h"

#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define LOG_PATH "/data/local/tmp/zrs.log"

static void logln(const char *s)
{
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    ssize_t n = (ssize_t)strlen(s);
    if (write(fd, s, (size_t)n) != n) { /* best effort */ }
    if (write(fd, "\n", 1) != 1) { /* best effort */ }
    close(fd);
}
static void logp(const char *tag, void *p)
{
    char b[160];
    snprintf(b, sizeof(b), "%s=%p", tag, p);
    logln(b);
}

typedef struct {
    const char *name;
    const char *sig;
    void       *fn;
} JNINativeMethod2;

/* Universal zero stub: ARM64 returns in x0/w0. 0 == JNI_FALSE / 0 / NULL / 0.0 */
static int stub_zero(void *env, void *clazz, ...)
{
    (void)env; (void)clazz;
    return 0;
}

struct target { const char *name; const char *sig; };
static const struct target TARGETS[] = {
    { "bcm",   "()Z" },
    { "cpsnu", "()Z" },
    { "no",    "(I)Z" },
    { "sb",    "(Ljava/lang/String;Ljava/lang/String;)Z" },
    { "se",    "(Ljava/lang/String;)Z" },
    { "iz",    "(ZILjava/lang/String;Ljava/lang/String;Ljava/lang/String;ZLjava/lang/reflect/Method;)Ljava/lang/String;" },
};

static void **g_rn_slot;      /* address of RegisterNatives pointer inside JNINativeInterface */
static void  *g_orig_rn;      /* original RegisterNatives implementation */

typedef int (*rn_fn)(void *env, void *clazz, const JNINativeMethod2 *methods, int32_t n);

static int my_RegisterNatives(void *env, void *clazz,
                              const JNINativeMethod2 *methods, int32_t n)
{
    logln("[RN] my_RegisterNatives entered");
    if (!methods || n <= 0) {
        return ((rn_fn)g_orig_rn)(env, clazz, methods, n);
    }

    /* copy: the packer's table lives in .data.rel.ro and may be read-only */
    JNINativeMethod2 *copy = (JNINativeMethod2 *)malloc(sizeof(JNINativeMethod2) * (size_t)n);
    if (!copy) {
        logln("[RN] malloc failed, forward untouched");
        return ((rn_fn)g_orig_rn)(env, clazz, methods, n);
    }
    memcpy(copy, methods, sizeof(JNINativeMethod2) * (size_t)n);

    int hits = 0;
    for (int32_t i = 0; i < n; ++i) {
        const char *nm = copy[i].name;
        const char *sg = copy[i].sig;
        if (!nm || !sg) continue;
        for (unsigned t = 0; t < sizeof(TARGETS) / sizeof(TARGETS[0]); ++t) {
            if (strcmp(nm, TARGETS[t].name) == 0 && strcmp(sg, TARGETS[t].sig) == 0) {
                char b[256];
                snprintf(b, sizeof(b), "[RN] PATCH %s %s fn %p -> %p",
                         nm, sg, copy[i].fn, (void *)stub_zero);
                logln(b);
                copy[i].fn = (void *)stub_zero;
                ++hits;
                break;
            }
        }
    }
    char b[96];
    snprintf(b, sizeof(b), "[RN] n=%d hits=%d", n, hits);
    logln(b);

    int rc = ((rn_fn)g_orig_rn)(env, clazz, copy, n);
    free(copy);
    snprintf(b, sizeof(b), "[RN] original rc=%d", rc);
    logln(b);
    return rc;
}

static int is_target_process(void)
{
    char cmd[512] = { 0 };
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) return 0;
    static const char *const PKGS[] = {
        "com.chinamworld.bocmbci",
        "com.android.bankabc",
        "com.chinamworld.main",
    };
    for (unsigned i = 0; i < sizeof(PKGS) / sizeof(PKGS[0]); ++i) {
        if (strstr(cmd, PKGS[i])) return 1;
    }
    return 0;
}

typedef int (*getvm_fn)(void **vm, int32_t nVMs, void *reserved);
typedef int (*getenv_fn)(void *vm, void **env, int32_t version);

static void on_module_loaded(void *self_handle, const struct ZygiskNextAPI *api)
{
    (void)self_handle;
    logln("=== onModuleLoaded v2 ===");
    if (!api) { logln("[!] null api"); return; }
    if (!is_target_process()) { logln("[.] skip (not target)"); return; }

    /* Resolve JNI_GetCreatedJavaVMs through ZN (no dlsym) */
    struct ZnSymbolResolver *r = api->newSymbolResolver("libart.so", NULL);
    logp("[i] resolver", r);
    if (!r) { logln("[!] no libart resolver"); return; }
    void *p_getvm = api->symbolLookup(r, "JNI_GetCreatedJavaVMs", false, NULL);
    logp("[i] JNI_GetCreatedJavaVMs", p_getvm);
    if (!p_getvm) { logln("[!] no GetCreatedJavaVMs"); return; }

    void *vm = NULL;
    int32_t nvm = 0;
    int rc = ((getvm_fn)p_getvm)(&vm, 1, NULL);
    char b[160];
    snprintf(b, sizeof(b), "[i] getVM rc=%d nvm=%d vm=%p", rc, nvm, vm);
    logln(b);
    if (rc != 0 || !vm) { logln("[!] no JavaVM yet"); return; }

    /* JNIInvokeInterface::GetEnv = slot 6 (offset 0x30 on 64-bit) */
    void **ivtable = *(void ***)vm;
    void *p_getenv = ivtable[6];
    logp("[i] GetEnv", p_getenv);
    void *env = NULL;
    rc = ((getenv_fn)p_getenv)(vm, &env, 0x00010006 /* JNI_VERSION_1_6 */);
    snprintf(b, sizeof(b), "[i] GetEnv rc=%d env=%p", rc, env);
    logln(b);
    if (rc != 0 || !env) { logln("[!] GetEnv failed"); return; }

    /* JNIEnv is JNINativeInterface**; *env is the function table */
    void **fns = *(void ***)env;
    logp("[i] JNINativeInterface", fns);
    /* sanity: GetVersion = slot 4 (offset 0x20) should return >= 0x00010006 */
    int32_t ver = ((int32_t (*)(void *))fns[4])(env);
    snprintf(b, sizeof(b), "[i] GetVersion=0x%x", (unsigned)ver);
    logln(b);

    /* RegisterNatives = offset 0x6b8 => slot 0x6b8/8 = 215 */
    void **slot = &fns[0x6b8 / 8];
    logp("[i] original RegisterNatives", *slot);
    g_orig_rn = *slot;
    g_rn_slot = slot;

    /* mprotect the page holding the function table RW, swap the pointer, restore RO */
    uintptr_t page = (uintptr_t)slot & ~(uintptr_t)(4096 - 1);
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    if (mprotect((void *)page, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
        logln("[!] mprotect RW failed");
        return;
    }
    *slot = (void *)my_RegisterNatives;
    if (mprotect((void *)page, (size_t)ps, PROT_READ) != 0) {
        logln("[!] mprotect RO failed (hook still installed)");
    }
    logp("[i] hooked RegisterNatives ->", *slot);
    logln("[✓] hook installed, waiting for libRiskStub RegisterNatives");
}

struct ZygiskNextModule zn_module = {
    .target_api_version = 1,
    .onModuleLoaded     = on_module_loaded,
};
