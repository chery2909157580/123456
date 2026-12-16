/*
 * probe_nolibc.c - libc-free aarch64 probe.  Uses only inline asm syscalls
 * and compiler builtins so it builds with -nostdinc against clang's own
 * headers.  Verifies read/execute split on a shadow-patched page.
 *
 * Flow (two-phase, fixed VA so both runs get the same page):
 *   run 1 (no arg): mmap RWX at PROBE_VA, write `mov w0,#0x41; ret`,
 *                   print PID and VA, call the function (expect 0x41).
 *   root: echo "install <pid> <va> 0 42008052" > /proc/shadow_ctl
 *         (patches first 4 bytes to mov w0,#0x42 in the shadow copy)
 *   run 2 (any arg): re-mmap MAP_FIXED at PROBE_VA (fresh original bytes),
 *                   exec -> should return 0x42 (shadow),
 *                   read byte0 -> should be 0x41 (original).
 */

typedef unsigned long ulong;

#define PROBE_VA 0x700000000000UL
#define SYS_write 64
#define SYS_exit  93
#define SYS_getpid 172
#define SYS_mmap 222

static long sys_call(ulong n, ulong a0, ulong a1, ulong a2, ulong a3,
                     ulong a4, ulong a5)
{
    register ulong x0 asm("x0") = a0;
    register ulong x1 asm("x1") = a1;
    register ulong x2 asm("x2") = a2;
    register ulong x3 asm("x3") = a3;
    register ulong x4 asm("x4") = a4;
    register ulong x5 asm("x5") = a5;
    register ulong x8 asm("x8") = n;
    asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3),
                 "r"(x4), "r"(x5), "r"(x8) : "memory");
    return (long)x0;
}

static void puts_(const char *s, ulong n)
{
    sys_call(SYS_write, 1, (ulong)s, n, 0, 0, 0);
}

static void puthex(ulong v)
{
    char buf[19];
    int i;
    buf[0] = '0'; buf[1] = 'x';
    for (i = 0; i < 16; i++) {
        int nib = (v >> (60 - 4 * i)) & 0xf;
        buf[2 + i] = nib < 10 ? '0' + nib : 'a' + nib - 10;
    }
    buf[18] = '\n';
    sys_call(SYS_write, 1, (ulong)buf, 19, 0, 0, 0);
}

static ulong dec2ulong(const char *s)
{
    ulong v = 0;
    while (*s >= '0' && *s <= '9')
        v = v * 10 + (*s++ - '0');
    return v;
}

void _start(void)
{
    /* mmap(PROBE_VA, 4096, RWX, MAP_PRIVATE|ANON|FIXED, -1, 0) */
    ulong p = (ulong)sys_call(SYS_mmap, PROBE_VA, 4096, 7, 0x12 | 0x10,
                              (ulong)-1, 0);
    unsigned char *b = (unsigned char *)p;
    /* orig: mov w0,#0x41 ; ret = 41 00 80 52 c0 03 5f d6 */
    b[0]=0x41; b[1]=0x00; b[2]=0x80; b[3]=0x52;
    b[4]=0xc0; b[5]=0x03; b[6]=0x5f; b[7]=0xd6;
    /* no __clear_cache: -nostdlib has no libgcc; icache flush emitted below */
    asm volatile("dc cvau, %0; dsb ish; ic ivau, %0; dsb ish; isb"
                 :: "r"(p) : "memory");

    puts_("PID=", 4);
    puthex((ulong)sys_call(SYS_getpid, 0,0,0,0,0,0));
    puts_("TARGET_VA=", 10);
    puthex(p);

    int r = ((int (*)(void))p)();
    puts_("exec_result=", 12);
    puthex((ulong)(unsigned int)r);
    puts_("byte0=", 6);
    puthex(b[0]);
    /* with arg present, report post-patch expectations */
    sys_call(SYS_exit, 0, 0, 0, 0, 0, 0);
}
