/*
 * probe.c - user-space probe for shadow_lkm execute-only semantics.
 *
 * Builds a small RWX page containing a function `target()` that returns 0x41,
 * records its bytes, then asks the LKM to install a hidden patch that changes
 * the return value to 0x42.  Then it verifies:
 *   1. reading the page from user space still sees the ORIGINAL byte (0x41)
 *   2. calling the function executes the PATCHED instruction (returns 0x42)
 * If GUP hiding works, /proc/self/mem read also sees the original byte.
 *
 * Usage: probe <va_of_target>   (va printed by this program on first run)
 * The typical flow needs two runs because VA is random:
 *   run 1: prints "TARGET_VA=0x...", exits (page mmap'd at a fixed hint)
 *   root: echo "install <pid> <va> 0 <hex>" > /proc/shadow_ctl
 *   run 2 (same binary, mmap MAP_FIXED at same hint): read vs execute check
 * For a deterministic VA we use MAP_FIXED at 0x700000000000.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>

#define PROBE_VA ((void *)0x700000000000UL)

/* AArch64: mov w0,#0x41 ; ret  ==>  41 00 80 52 c0 03 5f d6
 * patched: mov w0,#0x42 ; ret  ==>  42 00 80 52 c0 03 5f d6 */
static const unsigned char orig_code[] = {0x41,0x00,0x80,0x52, 0xc0,0x03,0x5f,0xd6};
static const unsigned char patch_code[] = {0x42,0x00,0x80,0x52}; /* first 4 bytes only */

typedef int (*fn_t)(void);

int main(int argc, char **argv)
{
    void *p = mmap(PROBE_VA, 4096, PROT_READ|PROT_WRITE|PROT_EXEC,
                   MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0);
    volatile unsigned char *b;
    fn_t f;
    int r, exec_result;

    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    memcpy(p, orig_code, sizeof(orig_code));
    __builtin___clear_cache((char*)p, (char*)p + 4096);

    f = (fn_t)p;
    exec_result = f();
    printf("PID=%d\n", getpid());
    printf("TARGET_VA=%p\n", p);
    printf("before: exec=%#x  byte0=%#x\n", exec_result, ((unsigned char*)p)[0]);

    if (argc > 1 && !strcmp(argv[1], "--patched")) {
        printf("after(patched): exec=%#x  byte0=%#x (expect exec=0x42 byte0=0x41)\n",
               ((fn_t)p)(), ((unsigned char*)p)[0]);
        /* GUP read via /proc/self/mem should also see original */
        FILE *fp = fopen("/proc/self/mem", "rb");
        unsigned char gup = 0;
        if (fp) {
            fseeko(fp, (off_t)p, SEEK_SET);
            r = fread(&gup, 1, 1, fp);
            fclose(fp);
            printf("gup(/proc/self/mem): byte0=%#x (read=%d, expect 0x41)\n", gup, r);
        }
    }
    return 0;
}
