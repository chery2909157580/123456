/*
 * probe_nolibc.c - libc-free aarch64 probe.  Uses only inline asm syscalls
 * and compiler builtins so it builds with -nostdinc against clang's own
 * headers.  Verifies read/execute split on a shadow-patched page.
 *
 * The process stays alive and re-executes the same fixed-VA function once per
 * second.  Root injects while it is running, so the (mm, va) tracking key
 * stays valid and no re-mmap happens.
 *
 * The patch bytes are supplied by root, so the probe does not need argv:
 *   `install ... 42008052` -> exec returns 0x42, reads see 0x41
 *   `brk ...`              -> BRK/step replays the original mov w0,#0x41,
 *                             exec returns 0x41 and dmesg records the trap
 */

typedef unsigned long ulong;

#define SYS_write 64
#define SYS_getpid 172
#define SYS_mmap 222
#define SYS_nanosleep 35

struct probe_timespec {
    long tv_sec;
    long tv_nsec;
};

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

static void sleep_1s(void)
{
    struct probe_timespec ts;
    ts.tv_sec = 1;
    ts.tv_nsec = 0;
    sys_call(SYS_nanosleep, (ulong)&ts, 0, 0, 0, 0, 0);
}

void _start(void)
{
    /* Let the kernel pick the VA.  Device is 39-bit VA (user limit
     * 0x8000000000); a hard-coded 0x700000000000 always fails and caused
     * the earlier SIGSEGV.  flags = MAP_PRIVATE(0x02)|MAP_ANON(0x20)=0x22.
     */
    ulong p = (ulong)sys_call(SYS_mmap, 0, 4096, 7, 0x22,
                              (ulong)-1, 0);
    unsigned char *b;

    puts_("PID=", 4);
    puthex((ulong)sys_call(SYS_getpid, 0,0,0,0,0,0));

    if (p == (ulong)-1 || p == 0) {
        puts_("MMAP_FAILED va=", 15);
        puthex(p);
        for (;;) sleep_1s();
    }

    b = (unsigned char *)p;

    /* orig = mov w0,#0x41 ; str w0,[x1] ; ret
     *   20 08 80 52  20 00 00 b9  c0 03 5f d6
     * exec stores 0x41 into *x1; a shadow patch of the first word to
     *   mov w0,#0x42 (40 08 80 52) makes exec store 0x42 while reads
     * of the first word must still see 0x52800820 (the original).
     */
    b[0]=0x20; b[1]=0x08; b[2]=0x80; b[3]=0x52;
    b[4]=0x20; b[5]=0x00; b[6]=0x00; b[7]=0xb9;
    b[8]=0xc0; b[9]=0x03; b[10]=0x5f; b[11]=0xd6;
    asm volatile("dc cvau, %0; dsb ish; ic ivau, %0; dsb ish; isb"
                 :: "r"(p) : "memory");

    puts_("TARGET_VA=", 10);
    puthex(p);
    puts_("MODE=dynamic", 12);

    for (;;) {
        volatile ulong out = 0;
        register ulong x1 asm("x1") = (ulong)&out;
        /* blr p with x1=&out; the callee's `str w0,[x1]` writes out.
         * clobber x30 so the compiler keeps a valid LR.  out is read
         * from memory after, not via an output constraint.
         */
        asm volatile("blr %1" :: "r"(x1), "r"(p) : "x30", "memory");
        puts_("exec_wrote=", 12);
        puthex(out);
        puts_("first_word=", 11);
        puthex(*(ulong *)b);
        sleep_1s();
    }
}
