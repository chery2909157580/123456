/*
 * module.c - Zygisk Next module: neutralise libRiskStub risk-decision JNI methods.
 *
 * Research PoC. For use ONLY on devices/accounts you own. NOT compiled, NOT flashed,
 * NOT device-verified. Device state was left untouched while authoring this.
 *
 * Mechanism (see RiskStub_判据体系_静态分析.md sections 12/13):
 *   - b-class JNI methods are registered dynamically (RegisterNatives), no static symbols.
 *   - JNINativeMethod table @ libRiskStub base + 0x11c8f8, 46 entries, filled by the
 *     dynamic linker at load time (.data.rel.ro relocations) -> readable once dlopen'd,
 *     independent of whether JNI_OnLoad has executed.
 *   - We replace boolean decision methods with a constant-false stub and the String-valued
 *     hook checker with a NULL stub via ZN inlineHook (global code patch). This touches
 *     neither ArtMethod.access_flags, GOT, nor libart.so code -> evades checkMethodNative
 *     / ReadGot / CheckArtInlineHook.
 *   - The so is mapped by Zygisk itself (it IS the module), so no self dlopen occurs ->
 *     init_anti_inject's dlopen inline hook has nothing of ours to catch at load time.
 *
 * Timing / no libc hooks (important):
 *   onModuleLoaded runs before main, often before libRiskStub is loaded by the hardened
 *   shell. init_anti_inject already inline-hooks openat/read/mmap/dlopen/dlsym, and ZN's
 *   inlineHook allows only one hook per address. So we DO NOT hook dlopen/openat/read.
 *   Instead a detached thread polls /proc/self/maps (raw syscalls) until libRiskStub is
 *   mapped, then installs JNI hooks. Polling uses only openat/read via direct syscall
 *   numbers -> unaffected by any libc-level inline hook the SDK installs on other modules.
 */

#include "zygisk_next_api.h"

#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <sys/syscall.h>

#define LIB_TARGET        "libRiskStub.so"
#define JNI_TABLE_OFFSET  0x11c8f8u   /* JNINativeMethod table, relative to so base */
#define JNI_TABLE_COUNT   46          /* from JNI_OnLoad: mov w3, #0x2e */

static const struct ZygiskNextAPI *g_api;

/* Replacement stubs. SysV/ARM ABI: return value in w0/r0; incoming JNIEnv and
 * jclass args are ignored, so one stub per return kind suffices. */
static int ret_false(void)  { return 0; }
static void *ret_null(void) { return NULL; }

typedef struct {
    const char *name;
    const char *sig;
    void       *fn;
} JNINativeMethod;

/* Decision method -> return kind. 1 = String-valued (NULL == "not hooked"),
 * 0 = boolean/integer (0 == clean). Extend from b.smali as confirmed. */
struct hook_target { const char *name; int string_ret; };
static const struct hook_target TARGETS[] = {
    { "bcm",   0 },  /* mount-id / mountinfo          -> boolean */
    { "cpsnu", 0 },  /* /proc/self/net/unix features  -> boolean */
    { "no",    0 },  /* per-process detection (pid)   -> boolean */
    { "se",    0 },  /* boolean decision              -> boolean */
    { "sb",    0 },  /* boolean decision              -> boolean */
    { "i",     0 },  /* boolean decision (if present) -> boolean */
    { "iz",    1 },  /* hook_checker_check_java_ishooked -> String */
};

/* Raw syscall wrappers: bypass any libc inline hook the SDK installs. */
static long raw_openat(int dirfd, const char *path, int flags, int mode)
{
#ifdef __NR_openat
    return syscall(__NR_openat, dirfd, path, flags, mode);
#else
    return open(path, flags, mode);
#endif
}
static long raw_read(int fd, void *buf, unsigned long n)
{
#ifdef __NR_read
    return syscall(__NR_read, fd, buf, n);
#else
    return read(fd, buf, n);
#endif
}

/* Process filter: read pkg from cmdline (ZN simple callback has no args). */
static int is_target_process(void)
{
    char cmd[512] = { 0 };
    long fd = raw_openat(AT_FDCWD, "/proc/self/cmdline", O_RDONLY, 0);
    if (fd < 0) return 0;
    long n = raw_read((int)fd, cmd, sizeof(cmd) - 1);
    syscall(__NR_close, (int)fd);
    if (n <= 0) return 0;

    static const char *const PKGS[] = {
        "com.chinamworld.bocmbci",  /* Bank of China */
        "com.chinamworld.main",     /* China Construction Bank */
        /* add further target packages after pure A/B confirmation */
    };
    for (unsigned i = 0; i < sizeof(PKGS) / sizeof(PKGS[0]); ++i) {
        if (strstr(cmd, PKGS[i])) return 1;
    }
    return 0;
}

/* Single static buffer large enough for a typical /proc/self/maps (<128KB). Reading
 * the whole file in one pass avoids a path straddling a chunk boundary being missed
 * (poll boundaries repeat, so a split path would be missed forever). */
static char g_maps_buf[128 * 1024];

static uintptr_t wait_for_lib_base(const char *libname, int max_ms)
{
    for (int t = 0; t < max_ms; t += 100) {
        long fd = raw_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
        if (fd >= 0) {
            long n = 0, total = 0;
            while (total < (long)sizeof(g_maps_buf) - 1 &&
                   (n = raw_read((int)fd, g_maps_buf + total,
                                 sizeof(g_maps_buf) - 1 - total)) > 0) {
                total += n;
            }
            syscall(__NR_close, (int)fd);
            g_maps_buf[total] = '\0';

            const char *p = g_maps_buf;
            while ((p = strstr(p, libname)) != NULL) {
                const char *ls = p;
                while (ls > g_maps_buf && ls[-1] != '\n') --ls;  /* line start */
                uintptr_t base = 0;
                const char *q = ls;
                while (*q && *q != '-') {
                    char c = *q++;
                    int v;
                    if (c >= '0' && c <= '9') v = c - '0';
                    else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
                    else break;
                    base = (base << 4) | (uintptr_t)v;
                }
                if (base) return base;
                ++p;
            }
        }
        struct timespec ts = { 0, 100L * 1000L * 1000L };
        syscall(__NR_nanosleep, &ts, (void *)0);
    }
    return 0;
}

/* Given libRiskStub base, read the relocated JNINativeMethod table and hook targets. */
static int install_jni_hooks(uintptr_t base)
{
    JNINativeMethod *tbl = (JNINativeMethod *)(base + JNI_TABLE_OFFSET);
    int installed = 0;
    for (unsigned t = 0; t < sizeof(TARGETS) / sizeof(TARGETS[0]); ++t) {
        for (int j = 0; j < JNI_TABLE_COUNT; ++j) {
            const char *nm = tbl[j].name;
            void *fn = tbl[j].fn;
            if (!nm || !fn) continue;
            if (strcmp(nm, TARGETS[t].name) != 0) continue;

            void *orig = NULL;
            void *stub = TARGETS[t].string_ret ? (void *)ret_null : (void *)ret_false;
            if (g_api->inlineHook(fn, stub, &orig) == ZN_SUCCESS) ++installed;
            break;
        }
    }
    return installed;
}

static void *worker(void *arg)
{
    (void)arg;
    uintptr_t base = wait_for_lib_base(LIB_TARGET, 30000); /* up to 30s */
    if (base) install_jni_hooks(base);
    return NULL;
}

static void on_module_loaded(void *self_handle, const struct ZygiskNextAPI *api)
{
    (void)self_handle;
    g_api = api;
    if (!api) return;
    if (!is_target_process()) return;   /* only bank app processes */
    pthread_t th;
    if (pthread_create(&th, NULL, worker, NULL) == 0) pthread_detach(th);
}

/* Zygisk Next simple-module symbol.
 * target_api_version kept at 1 for forward compatibility: device runs ZN 1.5.3 which
 * predates this header's v4/HYOS additions. The only fields we rely on
 * (target_api_version + onModuleLoaded + API table slots used above) exist since v1.
 * Raise to ZYGISK_NEXT_API_VERSION only after confirming on the exact device. */
struct ZygiskNextModule zn_module = {
    .target_api_version = 1,
    .onModuleLoaded     = on_module_loaded,
};
