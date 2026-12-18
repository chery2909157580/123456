/*
 * hwbp_capture.c - 无痕明文抓取：ARM64 硬件执行断点 + perf_event 寄存器采样
 *
 * 原理：硬件断点通过 debug 寄存器(DBGBVR/DBGBCR)触发，不改目标进程任何
 * 内存字节，加固的 .text 完整性检查物理上无法发现。触发后内核在 PERF_RECORD_SAMPLE
 * 里回传 x0-x30 用户寄存器。x1=SSL_write 的 buf, x2=len。用 process_vm_readv
 * 读目标进程 buf 拿明文。
 *
 * 用法（root）： hwbp_capture <pid> <va_hex> <seconds>
 *   例： hwbp_capture 31292 0x7f8f6ed8a0 15   (libc getpid 验证)
 *
 * perf_event_paranoid 需 <= 0 (设备已为 -1)。
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <linux/perf_event.h>
#include <time.h>

#ifndef PERF_TYPE_BREAKPOINT
#define PERF_TYPE_BREAKPOINT 5
#endif
/* ARM64 用户寄存器在 perf 里的编号 (asm-generic/perf_event.h + arm64) */
#ifndef PERF_REG_ARM64_X1
#define PERF_REG_ARM64_X1  1
#define PERF_REG_ARM64_X2  2
#define PERF_REG_ARM64_X8  8
#define PERF_REG_ARM64_LR  30
#define PERF_REG_ARM64_PC  32
#endif

static long perf_event_open(struct perf_event_attr *hw, pid_t pid, int cpu,
                            int group_fd, unsigned long flags)
{
    return syscall(SYS_perf_event_open, hw, pid, cpu, group_fd, flags);
}

/* sample 的寄存器数组紧跟在固定头之后，顺序按样本里 set bit 升序 */
struct sample_fixed {
    struct perf_event_header header;   /* type,u32 size,misc,u16 */
    uint64_t ip;
    uint64_t time;
    uint64_t id;
    uint64_t stream_id;
    /* abi(u64) 后跟 regs[nr] —— 见 PERF_SAMPLE_REGS_USER 布局 */
};

/* ARM64 regs 掩码: 只要 x1,x2,x8,lr,pc */
static uint64_t reg_mask(void)
{
    return (1ULL<<PERF_REG_ARM64_X1) | (1ULL<<PERF_REG_ARM64_X2) |
           (1ULL<<PERF_REG_ARM64_X8) | (1ULL<<PERF_REG_ARM64_LR) |
           (1ULL<<PERF_REG_ARM64_PC);
}
/* 掩码里 set bit 的序号 -> 数组下标映射 */
static int reg_index(int r)
{
    int idx=0, i;
    for (i=0;i<r;i++) if ((reg_mask()>>i)&1) idx++;
    return idx;
}

static void dump_buf(pid_t pid, uint64_t buf, uint32_t len)
{
    unsigned char local[512];
    size_t want = len < sizeof(local) ? len : sizeof(local);
    struct iovec l = { local, want };
    struct iovec r = { (void*)(uintptr_t)buf, want };
    ssize_t got = process_vm_readv(pid, &l, 1, &r, 1, 0);
    if (got <= 0) { printf("[hwbp] read buf 0x%llx len=%u failed errno=%d\n",
                           (unsigned long long)buf, len, errno); return; }
    printf("[hwbp] buf=0x%llx len=%u data=", (unsigned long long)buf, len);
    size_t i;
    for (i=0;i<(size_t)got;i++) {
        unsigned char c=local[i];
        if (c>=32 && c<127) putchar(c);
        else if (c=='\r') printf("\\r");
        else if (c=='\n') printf("\\n");
        else printf(".");
    }
    printf("\n");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <pid> <va_hex> <seconds>\n", argv[0]);
        return 2;
    }
    pid_t pid = atoi(argv[1]);
    uint64_t va = strtoull(argv[2], NULL, 0);
    int secs = atoi(argv[3]);

    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.config = 0;                    /* breakpoint 用 bp_* 字段 */
    attr.bp_type = HW_BREAKPOINT_X;     /* 执行断点 */
    attr.bp_addr = va;
    attr.bp_len = HW_BREAKPOINT_LEN_4;
    attr.disabled = 1;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    /* 采样: IP + 时间 + 用户寄存器; 每次断点都采样 */
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TIME | PERF_SAMPLE_REGS_USER;
    attr.sample_regs_user = reg_mask();
    attr.sample_period = 1;
    attr.wakeup_events = 1;

    int fd = perf_event_open(&attr, pid, -1, -1, 0);
    if (fd < 0) { perror("[hwbp] perf_event_open"); return 1; }
    printf("[hwbp] opened fd=%d pid=%d va=0x%llx mask=0x%llx\n",
           fd, pid, (unsigned long long)va, (unsigned long long)reg_mask());
    fflush(stdout);

    size_t page_sz = sysconf(_SC_PAGESIZE);
    /* data page + metadata page */
    void *ring = mmap(NULL, page_sz*(1+1), PROT_READ|PROT_WRITE,
                      MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) { perror("[hwbp] mmap"); close(fd); return 1; }
    struct perf_event_mmap_page *meta = ring;

    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    printf("[hwbp] ENABLED for %ds\n", secs); fflush(stdout);

    time_t end = time(NULL) + secs;
    unsigned long long total = 0;
    while (time(NULL) < end) {
        uint64_t tail = __atomic_load_n(&meta->data_tail, __ATOMIC_ACQUIRE);
        uint64_t head = __atomic_load_n(&meta->data_head, __ATOMIC_ACQUIRE);
        if (head == tail) { usleep(1000); continue; }
        unsigned char *base = (unsigned char*)ring + page_sz;
        size_t size = meta->data_size;
        while (tail < head) {
            struct perf_event_header *eh =
                (struct perf_event_header*)(base + (tail % size));
            if (eh->type == PERF_RECORD_SAMPLE) {
                unsigned char *p = (unsigned char*)eh + sizeof(*eh);
                uint64_t ip; memcpy(&ip, p, 8); p+=8;      /* IP */
                uint64_t tm; memcpy(&tm, p, 8); p+=8;      /* TIME */
                uint64_t abi; memcpy(&abi, p, 8); p+=8;    /* regs abi (CAP_USER_REGS) */
                (void)abi;
                /* 紧跟 abi 后的寄存器数组，nr = popcount(mask) */
                uint64_t regs[8];
                int nr=0, i;
                for (i=0;i<64;i++) if ((reg_mask()>>i)&1) nr++;
                for (i=0;i<nr && i<8;i++) { memcpy(&regs[i],p,8); p+=8; }
                uint64_t x1=regs[reg_index(PERF_REG_ARM64_X1)];
                uint64_t x2=regs[reg_index(PERF_REG_ARM64_X2)];
                uint64_t pc = (nr>reg_index(PERF_REG_ARM64_PC)) ?
                              regs[reg_index(PERF_REG_ARM64_PC)] : ip;
                printf("[hwbp] hit#%llu pc=0x%llx x1(buf)=0x%llx x2(len)=%llu\n",
                       ++total,(unsigned long long)pc,(unsigned long long)x1,
                       (unsigned long long)x2);
                if (x1 && x2>0 && x2<100000)
                    dump_buf(pid, x1, (uint32_t)x2);
            }
            tail += eh->size;
        }
        __atomic_store_n(&meta->data_tail, tail, __ATOMIC_RELEASE);
    }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    printf("[hwbp] DISABLED total_hits=%llu\n", total);
    munmap(ring, page_sz*2);
    close(fd);
    return 0;
}
