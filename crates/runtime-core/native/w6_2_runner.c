#define _GNU_SOURCE
#include "w6_2_unixlib.h"
#include "w5_2_hodll64.h"
#include "w5_maps.h"
#include "w7_1_platform.h"
#include "w10_va.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#ifndef HWCAP_LRCPC
#define HWCAP_LRCPC (1UL << 15)
#endif
#ifndef HWCAP_ILRCPC
#define HWCAP_ILRCPC (1UL << 26)
#endif
#endif

#define CHECK(e) do { if (!(e)) { fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #e); exit(1); } } while (0)
#define PROBE_BASE UINT64_C(0x40000000)

static const aotx_unixlib_entry_t *g_uc = NULL;
static const char *g_hodll_path, *g_probe_exe, *g_probe_aot, *g_tel_path;

static aotx_ntstatus_t uc_call(enum aotx_w62_unix_call id, void *a) {
    CHECK(g_uc && id < AOTX_UC_COUNT && g_uc[id]);
    return g_uc[id](a);
}

static unsigned count_fds(void) {
    DIR *d = opendir("/proc/self/fd"); CHECK(d);
    unsigned n = 0; while (readdir(d)) ++n;
    CHECK(closedir(d) == 0); return n;
}

static uint8_t *read_all(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb"); CHECK(f);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f); CHECK(sz > 0 && fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = malloc((size_t)sz);
    CHECK(buf && fread(buf, 1, (size_t)sz, f) == (size_t)sz && fclose(f) == 0);
    *len_out = (size_t)sz; return buf;
}

static void test_context_roundtrip(void) {
    struct aotx_w62_win64_ctx in = {0}, out = {0};
    in.ContextFlags = AOTX_W62_CTX_FULL;
    uint64_t *gp = &in.Rax;
    for (int i = 0; i < 16; ++i) gp[i] = 0x1111111111111111ULL * (uint64_t)(i + 1);
    in.Rsp = 0x00007fff00001008ULL; in.Rbp = 0x00007fff00001040ULL;
    in.Rip = 0x0000000040001234ULL; in.EFlags = 0x00000647U;
    in.MxCsr = 0x1f80U; in.FltMxCsr = 0x3f80U;
    for (unsigned i = 0; i < 16; ++i)
        for (unsigned j = 0; j < 16; ++j) in.Xmm[i][j] = (uint8_t)(i * 17u + j * 3u + 1u);

    struct aotx_uc_context_args sa = {.win_ctx_ptr = (uintptr_t)&in, .context_flags = AOTX_W62_CTX_FULL};
    struct aotx_uc_context_args ga = {.win_ctx_ptr = (uintptr_t)&out, .context_flags = AOTX_W62_CTX_FULL};
    CHECK(uc_call(AOTX_UC_SET_CONTEXT, &sa) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_GET_CONTEXT, &ga) == AOTX_NTSTATUS_SUCCESS);
    CHECK(memcmp(&out.Rax, &in.Rax, 17 * sizeof(uint64_t)) == 0);
    CHECK(out.FltMxCsr == 0x3f80U && out.MxCsr == 0x3f80U && (out.EFlags & 0x0445U) == (in.EFlags & 0x0445U));
    CHECK(memcmp(out.Xmm, in.Xmm, sizeof(in.Xmm)) == 0);

    /* Selective CONTEXT_INTEGER update must preserve Rip, Rsp and Xmm. */
    struct aotx_w62_win64_ctx part = {.Rax = 0xdeadbeefULL, .Rip = 0xbad0ULL, .Rsp = 0xbad8ULL};
    struct aotx_uc_context_args ps = {.win_ctx_ptr = (uintptr_t)&part, .context_flags = AOTX_W62_CTX_INTEGER};
    CHECK(uc_call(AOTX_UC_SET_CONTEXT, &ps) == AOTX_NTSTATUS_SUCCESS);
    memset(&out, 0, sizeof(out));
    CHECK(uc_call(AOTX_UC_GET_CONTEXT, &ga) == AOTX_NTSTATUS_SUCCESS);
    CHECK(out.Rax == 0xdeadbeefULL && out.Rip == in.Rip && out.Rsp == in.Rsp);
    CHECK(memcmp(out.Xmm, in.Xmm, sizeof(in.Xmm)) == 0);

    struct aotx_uc_context_args bad = {0};
    CHECK(uc_call(AOTX_UC_GET_CONTEXT, &bad) == AOTX_NTSTATUS_INVALID_PARAMETER);
    CHECK(uc_call(AOTX_UC_SET_CONTEXT, NULL) == AOTX_NTSTATUS_INVALID_PARAMETER);
}

/* Run exactly one string/atomic/control instruction, without a guest RET. */
static void check_step_at(struct aotx_w62_win64_ctx *wc, const uint8_t *pc, size_t size, bool fault, uint64_t va) {
    wc->Rip = (uintptr_t)pc;
    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)wc, .stop_rip = wc->Rip + size,
                                        .max_steps = 2, .flags = AOTX_SIM_FLAG_NO_AOT};
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0);
    if (fault) {
        CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION && sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION);
        if (sim.fault_va != va) fprintf(stderr, "op=%02x %02x pc=%p fault=%#" PRIx64 " expected=%#" PRIx64 "\n", pc[0],pc[1],(void *)pc,sim.fault_va,va);
        CHECK(wc->Rip == (uintptr_t)pc && sim.fault_va == va);
    } else CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && wc->Rip == sim.stop_rip);
}

static void check_step(struct aotx_w62_win64_ctx *wc, const uint8_t *pc, size_t size, bool fault) {
    check_step_at(wc, pc, size, fault, (uintptr_t)pc);
}

static void test_precise_faults(uint8_t *pc) {
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0xa43};
#define STEP(fault, ...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                              check_step(&wc, pc, sizeof(op), fault); } while (0)
    _Alignas(16) uint64_t slot[3] = {0, 1, 2};
    wc.Rsi = (uintptr_t)&slot[1]; wc.Rax = 1; wc.Rdx = 2; wc.Rbx = 3; wc.Rcx = 4;
    STEP(true, 0xf0,0x48,0x0f,0xc7,0x0e); /* aligned + 8: #GP before access */
    CHECK(wc.Rax == 1 && wc.Rdx == 2 && wc.EFlags == 0xa43 && slot[1] == 1 && slot[2] == 2);
    wc.Rsi = (uintptr_t)&slot[1] + 4;
    STEP(true, 0xf0,0x0f,0xc7,0x0e); /* unaligned CMPXCHG8B: fault before access */
    CHECK(wc.Rax == 1 && wc.Rdx == 2 && wc.EFlags == 0xa43);
    wc.Rsi = (uintptr_t)&slot[1]; wc.Rax = 0; wc.Rdx = 0;
    STEP(false, 0xf0,0x0f,0xc7,0x0e); /* CMPXCHG8B miss, then hit */
    CHECK(!(wc.EFlags & 0x40) && wc.Rax == 1 && wc.Rdx == 0);
    STEP(false, 0xf0,0x0f,0xc7,0x0e);
    CHECK((wc.EFlags & 0x40) && slot[1] == (4ULL << 32) + 3);

    size_t page = aotx_host_page_size();
    uint8_t *buf = MAP_FAILED;
    for (uintptr_t hint = 0x20000000; hint < 0x70000000; hint += 0x1000000) {
        buf = mmap((void *)hint, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (buf == MAP_FAILED) continue;
        if ((uintptr_t)buf + 2 * page <= UINT32_MAX) break;
        CHECK(!munmap(buf, 2 * page)); buf = MAP_FAILED;
    }
    CHECK(buf != MAP_FAILED && !mprotect(buf + page, page, PROT_NONE));
    uintptr_t src = (uintptr_t)buf, dst = src + 16, bad = src + page;
#define AV(addr, ...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                           check_step_at(&wc, pc, sizeof(op), true, addr); } while (0)
    wc.EFlags = 0xa03; wc.Rsi = src; wc.Rdi = bad; wc.Rcx = 2;
    AV(bad, 0xf3,0xa6); /* REPE CMPSB: second operand faults */
    CHECK(wc.Rsi == src && wc.Rdi == bad && wc.Rcx == 2 && wc.EFlags == 0xa03);
    AV(bad, 0xf2,0xae); /* REPNE SCASB */
    CHECK(wc.Rsi == src && wc.Rdi == bad && wc.Rcx == 2 && wc.EFlags == 0xa03);
    wc.Rsi = bad; wc.Rdi = dst;
    AV(bad, 0xa6);
    CHECK(wc.Rsi == bad && wc.Rdi == dst && wc.Rcx == 2 && wc.EFlags == 0xa03);
    wc.Rsi = src; wc.Rdi = bad - 1;
    AV(bad, 0xf3,0xa6); /* exactly one iteration committed */
    CHECK(wc.Rsi == src + 1 && wc.Rdi == bad && wc.Rcx == 1 && (wc.EFlags & 0x0cd5u) == 0x0044u);

    /* Stop at the first inaccessible element; never commit the rest of the batch. */
    memset(buf, 0x5c, 1024);
    wc.Rsi = src; wc.Rdi = bad - 1024; wc.Rcx = 1056;
    AV(bad, 0xf3,0xa4);
    CHECK(wc.Rcx == 32 && wc.Rsi == src + 1024 && wc.Rdi == bad && !memcmp(buf, buf + page - 1024, 1024));
    wc.Rdi = bad - 1024; wc.Rcx = 129; wc.Rax = UINT64_C(0x0123456789abcdef);
    AV(bad, 0xf3,0x48,0xab);
    CHECK(wc.Rcx == 1 && wc.Rdi == bad);
    for (unsigned i = 1; i <= 128; ++i) CHECK(!memcmp(buf + page - 8*i, &wc.Rax, 8));
    wc.Rsi = src; wc.Rdi = src+1; wc.Rcx = 512; buf[0] = 0xee;
    STEP(false, 0xf3,0xa4);
    CHECK(!wc.Rcx && buf[512] == 0xee); /* forward overlap propagates bytes */
    wc.EFlags = 0x602; wc.Rsi = src + 511; wc.Rdi = src + 1023; wc.Rcx = 512;
    STEP(false, 0xf3,0xa4);
    CHECK(!wc.Rcx && wc.Rsi == src - 1 && wc.Rdi == src + 511 && !memcmp(buf, buf + 512, 512));
    wc.EFlags = 0x202;
    memset(buf, 0, page);

    const uint64_t high = 1ULL << 40;
    buf[0] = buf[16] = 4; buf[1] = 3; buf[17] = 2;
    wc.Rsi = high | src; wc.Rdi = high | dst; wc.Rcx = high | 3;
    STEP(false, 0x67,0xf3,0xa6);
    CHECK(wc.Rsi == src + 2 && wc.Rdi == dst + 2 && wc.Rcx == 1 && !(wc.EFlags & 0x40));
    wc.Rdi = high | (dst + 1); wc.Rax = 4; wc.Rcx = high | 2; wc.EFlags = 0x602;
    STEP(false, 0x67,0xf2,0xae);
    CHECK(wc.Rdi == dst - 1 && wc.Rsi == src + 2 && wc.Rcx == 0 && (wc.EFlags & 0x40));
    wc.EFlags = 0x202; wc.Rsi = high | src; wc.Rdi = high | dst; wc.Rcx = high | 128;
    memset(buf + 256, 0xa5, 128); wc.Rax = 0x5a; wc.Rdi = high | (src + 512);
    STEP(false, 0x67,0xf3,0xaa);
    CHECK(wc.Rcx == 0 && wc.Rdi == src + 640 && buf[512] == 0x5a && buf[639] == 0x5a);
    wc.Rsi = high | (src + 256); wc.Rdi = high | (src + 512); wc.Rcx = high | 128;
    STEP(false, 0x67,0xf3,0xa4);
    CHECK(wc.Rcx == 0 && wc.Rsi == src + 384 && wc.Rdi == src + 640 && !memcmp(buf + 256, buf + 512, 128));
    wc.Rsi = high | src; wc.Rdi = high | dst; wc.Rcx = high | 2;
    STEP(false, 0x67,0xf3,0xa4);
    CHECK(wc.Rsi == src + 2 && wc.Rdi == dst + 2 && wc.Rcx == 0 && buf[17] == 3);
    wc.Rsi = high | (src + 1); wc.Rdi = high | dst;
    STEP(false, 0x67,0xac);
    STEP(false, 0x67,0xaa);
    CHECK(wc.Rsi == src + 2 && wc.Rdi == dst + 1 && wc.Rax == 3 && buf[16] == 3);

    uint16_t cw = 0x0b7f, saved = 0, sw = 1;
    wc.Rcx = (uintptr_t)&cw; STEP(false, 0xd9,0x29); /* FLDCW */
    wc.Rcx = bad; AV(bad, 0xd9,0x29);
    wc.Rcx = bad - 1; AV(bad, 0xd9,0x39); /* no partial store on split-page fault */
    CHECK(buf[page - 1] == 0);
    wc.Rcx = (uintptr_t)&saved; STEP(false, 0xd9,0x39);
    CHECK(saved == cw);
    STEP(false, 0xdb,0xe2); /* FNCLEX preserves CW */
    saved = 0; STEP(false, 0xd9,0x39); CHECK(saved == cw);
    STEP(false, 0xdb,0xe3); /* FNINIT */
    STEP(false, 0xd9,0x39); CHECK(saved == 0x037f);
    wc.Rcx = (uintptr_t)&sw; STEP(false, 0xdd,0x39); CHECK(!sw);
    wc.Rax = 0x1234ffff; STEP(false, 0xdf,0xe0); CHECK(wc.Rax == 0x12340000);

    buf[0] = 0; wc.Rcx = src; wc.EFlags = 0xa03;
    CHECK(!mprotect(buf, page, PROT_READ));
    AV(src, 0x48,0x89,0x01); /* MOV [rcx],rax */
    CHECK(wc.EFlags == 0xa03 && !buf[0]);
    uint64_t saved_rsp = wc.Rsp; wc.Rsp = bad;
    AV(bad, 0x58); /* POP RAX */
    CHECK(wc.Rsp == bad && wc.EFlags == 0xa03);
    wc.Rsp = bad + 8;
    AV(bad, 0x50); /* PUSH RAX */
    CHECK(wc.Rsp == bad + 8 && wc.EFlags == 0xa03);
    wc.Rsp = saved_rsp;
    AV(src, 0x48,0x83,0x01,0x01); /* ADD [rcx],1: failed store must not publish flags */
    CHECK(wc.EFlags == 0xa03 && !buf[0]);
    AV(src, 0xd0,0x11); /* RCL byte [rcx],1 */
    CHECK(wc.EFlags == 0xa03 && !buf[0]);
    AV(src, 0xd0,0x19); /* RCR byte [rcx],1 */
    CHECK(wc.EFlags == 0xa03 && !buf[0]);
    CHECK(!munmap(buf, 2 * page));
#undef AV
#undef STEP
}

/* W8-2b: Honest CPUID/XGETBV, real fences, LOCK/XCHG atomics + INV-3, and SSE3/SSSE3/SSE4.1. */
static void test_w82b_cpuid_fences_and_popcnt(uint8_t *pc) {
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u};
#define STEP(fault, ...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                              check_step(&wc, pc, sizeof(op), fault); } while (0)
    /* Leaf 0 */
    wc.Rax = 0; wc.Rcx = 0;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rax == 7u && wc.Rbx == 0x756e6547u && wc.Rdx == 0x49656e69u && wc.Rcx == 0x6c65746eu);
    /* Leaf 1: SSE3(0), SSSE3(9), CX16(13), SSE4.1(19), SSE4.2(20), POPCNT(23), HV(31);
     * NO AVX/FMA/XSAVE/OSXSAVE/AES/F16C/MOVBE/RDRAND */
    wc.Rax = 1; wc.Rcx = 0;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rcx == 0x80982203u && wc.Rdx == 0x078bfbffu);
    CHECK((wc.Rcx & ((1u << 12) | (1u << 22) |
                     (1u << 25) | (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29) | (1u << 30))) == 0u);
    /* Leaf 7.0: zero (no BMI1/2, AVX2, AVX-512) */
    wc.Rax = 7; wc.Rcx = 0;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rax == 0 && wc.Rbx == 0 && wc.Rcx == 0 && wc.Rdx == 0);
    /* Leaf 0xD (XSAVE): zero */
    wc.Rax = 0x0Du; wc.Rcx = 0;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rax == 0 && wc.Rbx == 0 && wc.Rcx == 0 && wc.Rdx == 0);
    /* Extended leaves 0x80000000 / 0x80000001: LAHF(0) + PREFETCHW(8), LZCNT(5)=1, RDTSCP(27)=0 */
    wc.Rax = 0x80000000u;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rax == 0x80000001u);
    wc.Rax = 0x80000001u;
    STEP(false, 0x0f, 0xa2);
    CHECK(wc.Rcx == 0x00000121u && wc.Rdx == 0x20100800u && (wc.Rcx & (1u << 5)) && !(wc.Rdx & (1u << 27)));

    wc.Rax = 0;
    STEP(false, 0xf3, 0x48, 0x0f, 0xbd, 0xc8); /* lzcnt rcx,rax */
    CHECK(wc.Rcx == 64 && (wc.EFlags & 0x41) == 1);
    wc.Rax = 1;
    STEP(false, 0xf3, 0x0f, 0xbc, 0xc8); /* tzcnt ecx,eax */
    CHECK(wc.Rcx == 0 && (wc.EFlags & 0x41) == 0x40);
    wc.Rax = 0x8001;
    STEP(false, 0xf3, 0x66, 0x0f, 0xbd, 0xc8);
    CHECK(!wc.Rcx && (wc.EFlags & 0x41) == 0x40);
    memset(wc.Xmm[2], 0, 16); memset(wc.Xmm[3], 0, 16);
    wc.Xmm[2][15] = 128; wc.Xmm[3][0] = 3;
    STEP(false, 0x66, 0x0f, 0x3a, 0x44, 0xd3, 0x01);
    CHECK(wc.Xmm[2][7] == 128 && wc.Xmm[2][8] == 1 && !wc.Xmm[2][15]);

    /* XGETBV (0F 01 D0) must raise #UD (ILLEGAL_INSTRUCTION) when OSXSAVE == 0. */
    const uint8_t xgetbv[] = {0x0f, 0x01, 0xd0};
    memcpy(pc, xgetbv, sizeof(xgetbv));
    wc.Rax = 0x11223344ULL; wc.Rdx = 0x55667788ULL; wc.Rcx = 0; wc.Rip = (uintptr_t)pc;
    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = wc.Rip + 3,
                                        .max_steps = 2, .flags = AOTX_SIM_FLAG_NO_AOT};
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
    CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION && sim.ntstatus == AOTX_NTSTATUS_ILLEGAL_INSTRUCTION &&
          wc.Rip == (uintptr_t)pc && wc.Rax == 0x11223344ULL && wc.Rdx == 0x55667788ULL);

    /* POPCNT (16/32/64-bit, zero -> ZF=1, and memory operand) */
    uint64_t pop_mem = 0xF0F00F0F55AA33CCULL; /* 32 bits set */
    wc.Rbx = 0; wc.Rax = 99;
    STEP(false, 0xf3, 0x48, 0x0f, 0xb8, 0xc3); /* popcnt rax, rbx (0) */
    CHECK(wc.Rax == 0 && (wc.EFlags & 0x40u) != 0);
    wc.Rcx = (uintptr_t)&pop_mem;
    STEP(false, 0xf3, 0x48, 0x0f, 0xb8, 0x01); /* popcnt rax, [rcx] */
    CHECK(wc.Rax == 32 && (wc.EFlags & 0x40u) == 0);
    STEP(false, 0xf3, 0x66, 0x0f, 0xb8, 0x01); /* popcnt ax, word [rcx] (0x33CC -> 8 bits) */
    CHECK((wc.Rax & 0xffffu) == 8u);

    /* Memory fences: LFENCE, MFENCE, SFENCE */
    STEP(false, 0x0f, 0xae, 0xe8); /* lfence */
    STEP(false, 0x0f, 0xae, 0xf0); /* mfence */
    STEP(false, 0x0f, 0xae, 0xf8); /* sfence */
#undef STEP
}

static void test_w82b_atomics_and_inv3(uint8_t *pc) {
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u};
#define STEP(fault, ...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                              check_step(&wc, pc, sizeof(op), fault); } while (0)
    size_t page = aotx_host_page_size();
    uint8_t *buf = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(buf != MAP_FAILED);

    /* 1. Single-threaded correctness across all 17 LOCK/XCHG ops & 1/2/4/8B widths */
    uint64_t *q = (uint64_t *)buf;
    *q = 100; wc.Rcx = (uintptr_t)q; wc.Rax = 25;
    STEP(false, 0xf0, 0x48, 0x01, 0x01); /* lock add [rcx], rax */
    CHECK(*q == 125 && !(wc.EFlags & 1u));
    wc.EFlags = 0x203u; /* CF=1 */
    STEP(false, 0xf0, 0x48, 0x11, 0x01); /* lock adc [rcx], rax (+25+1) */
    CHECK(*q == 151);
    STEP(false, 0xf0, 0x48, 0x29, 0x01); /* lock sub [rcx], rax (-25) */
    CHECK(*q == 126);
    wc.EFlags = 0x203u; /* CF=1 */
    STEP(false, 0xf0, 0x48, 0x19, 0x01); /* lock sbb [rcx], rax (-25-1) */
    CHECK(*q == 100);
    wc.Rax = 0x0f;
    STEP(false, 0xf0, 0x48, 0x21, 0x01); /* lock and [rcx], 0x0f -> 4 */
    CHECK(*q == 4);
    wc.Rax = 0x30;
    STEP(false, 0xf0, 0x48, 0x09, 0x01); /* lock or [rcx], 0x30 -> 0x34 */
    CHECK(*q == 0x34);
    wc.Rax = 0x14;
    STEP(false, 0xf0, 0x48, 0x31, 0x01); /* lock xor [rcx], 0x14 -> 0x20 */
    CHECK(*q == 0x20);
    STEP(false, 0xf0, 0x48, 0x83, 0x01, 0x05); /* lock add qword [rcx], 5 -> 0x25 */
    CHECK(*q == 0x25);
    wc.EFlags = 0x203u; /* CF=1: INC/DEC must preserve CF */
    STEP(false, 0xf0, 0x48, 0xff, 0x01); /* lock inc qword [rcx] -> 0x26 */
    CHECK(*q == 0x26 && (wc.EFlags & 1u) == 1u);
    STEP(false, 0xf0, 0x48, 0xff, 0x09); /* lock dec qword [rcx] -> 0x25 */
    CHECK(*q == 0x25 && (wc.EFlags & 1u) == 1u);
    STEP(false, 0xf0, 0x48, 0xf7, 0x11); /* lock not qword [rcx] (preserves CF) */
    CHECK(*q == ~UINT64_C(0x25) && (wc.EFlags & 1u) == 1u);
    STEP(false, 0xf0, 0x48, 0xf7, 0x19); /* lock neg qword [rcx] */
    CHECK(*q == 0x26 && (wc.EFlags & 1u) == 1u);

    /* XCHG without 0xF0 (implicit LOCK) + LOCK XADD + LOCK CMPXCHG (1/2/4/8B) */
    wc.Rdx = 0x9988776655443322ULL;
    STEP(false, 0x48, 0x87, 0x11); /* xchg [rcx], rdx */
    CHECK(*q == 0x9988776655443322ULL && wc.Rdx == 0x26ULL);
    uint8_t *bptr = buf + 16; *bptr = 0x10u; wc.Rcx = (uintptr_t)bptr; wc.Rdx = 0x07u;
    STEP(false, 0xf0, 0x0f, 0xc0, 0x11); /* lock xadd byte [rcx], dl */
    CHECK(*bptr == 0x17u && (wc.Rdx & 0xffu) == 0x10u);
    wc.Rax = 0x05u; wc.Rdx = 0x42u;
    STEP(false, 0xf0, 0x0f, 0xb0, 0x11); /* lock cmpxchg byte [rcx], dl (miss) */
    CHECK(*bptr == 0x17u && (wc.Rax & 0xffu) == 0x17u && !(wc.EFlags & 0x40u));
    STEP(false, 0xf0, 0x0f, 0xb0, 0x11); /* lock cmpxchg byte [rcx], dl (hit) */
    CHECK(*bptr == 0x42u && (wc.EFlags & 0x40u));

    /* LOCK BTS/BTR/BTC (reg + negative bit index + imm8) */
    uint32_t *bm = (uint32_t *)(buf + 32); bm[0] = 0; bm[1] = 0;
    wc.Rcx = (uintptr_t)&bm[1]; wc.Rdx = (uint64_t)(int64_t)-1; /* bit 31 of bm[0] */
    STEP(false, 0xf0, 0x0f, 0xab, 0x11); /* lock bts dword [rcx], edx */
    CHECK(bm[0] == 0x80000000u && !(wc.EFlags & 1u));
    STEP(false, 0xf0, 0x0f, 0xbb, 0x11); /* lock btc dword [rcx], edx */
    CHECK(bm[0] == 0 && (wc.EFlags & 1u));
    wc.Rcx = (uintptr_t)&bm[0];
    STEP(false, 0xf0, 0x0f, 0xba, 0x29, 5); /* lock bts dword [rcx], 5 */
    CHECK(bm[0] == (1u << 5) && !(wc.EFlags & 1u));
    STEP(false, 0xf0, 0x0f, 0xba, 0x31, 5); /* lock btr dword [rcx], 5 */
    CHECK(bm[0] == 0 && (wc.EFlags & 1u));

    /* Unaligned & split-page RW LOCK ADD */
    uint8_t *split = buf + page - 2;
    uint32_t uval = 0x11223344u;
    memcpy(split, &uval, 4);
    wc.Rcx = (uintptr_t)split; wc.Rax = 0x01010101u;
    STEP(false, 0xf0, 0x01, 0x01); /* lock add dword [split], eax */
    memcpy(&uval, split, 4);
    CHECK(uval == 0x12233445u);

    /* 2. INV-3 on split-page RW|RO and PROT_READ page: ZERO mutation of mem/regs/EFlags! */
    CHECK(mprotect(buf + page, page, PROT_READ) == 0);
    wc.EFlags = 0xa43u; wc.Rcx = (uintptr_t)split; wc.Rax = 1;
#define FAULT_RCX(...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                            check_step_at(&wc, pc, sizeof(op), true, wc.Rcx); } while (0)
    FAULT_RCX(0xf0, 0x01, 0x01); /* split-page lock add across RW->RO */
    uint32_t uval2 = 0; memcpy(&uval2, split, 4);
    CHECK(uval2 == 0x12233445u && wc.EFlags == 0xa43u);

    CHECK(mprotect(buf, page, PROT_READ) == 0);
    wc.Rcx = (uintptr_t)buf; wc.Rax = 7; wc.Rdx = 9; wc.EFlags = 0xa43u;
    uint64_t snap = *q;
    FAULT_RCX(0xf0, 0x48, 0x01, 0x01); /* lock add [ro], rax */
    CHECK(*q == snap && wc.EFlags == 0xa43u);
    FAULT_RCX(0xf0, 0x48, 0x0f, 0xc1, 0x11); /* lock xadd [ro], rdx */
    CHECK(*q == snap && wc.Rdx == 9 && wc.EFlags == 0xa43u);
    FAULT_RCX(0xf0, 0x48, 0x0f, 0xb1, 0x11); /* lock cmpxchg [ro], rdx (miss on RO) */
    CHECK(*q == snap && wc.Rax == 7 && wc.EFlags == 0xa43u);
    wc.Rax = snap;
    FAULT_RCX(0xf0, 0x48, 0x0f, 0xb1, 0x11); /* lock cmpxchg [ro], rdx (match on RO) */
    CHECK(*q == snap && wc.Rax == snap && wc.EFlags == 0xa43u);
    FAULT_RCX(0x48, 0x87, 0x11); /* xchg [ro], rdx */
    CHECK(*q == snap && wc.Rdx == 9 && wc.EFlags == 0xa43u);
    FAULT_RCX(0xf0, 0x48, 0xff, 0x01); /* lock inc [ro] */
    CHECK(*q == snap && wc.EFlags == 0xa43u);
    FAULT_RCX(0xf0, 0x48, 0xf7, 0x19); /* lock neg [ro] */
    CHECK(*q == snap && wc.EFlags == 0xa43u);
    FAULT_RCX(0xf0, 0x48, 0x0f, 0xba, 0x29, 0); /* lock bts [ro], 0 */
    CHECK(*q == snap && wc.EFlags == 0xa43u);
#undef FAULT_RCX
    wc.Rsi = (uintptr_t)buf; wc.Rax = 1; wc.Rdx = 2; wc.Rbx = 3; wc.Rcx = 4;
    STEP(true, 0xf0, 0x48, 0x0f, 0xc7, 0x0e); /* lock cmpxchg16b [ro] */
    CHECK(*q == snap && wc.Rax == 1 && wc.Rdx == 2 && wc.EFlags == 0xa43u);

    CHECK(munmap(buf, 2 * page) == 0);
#undef STEP
}

static void test_w82b_simd(uint8_t *pc) {
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u};
#define STEP(fault, ...) do { const uint8_t op[] = {__VA_ARGS__}; memcpy(pc, op, sizeof(op)); \
                              check_step_at(&wc, pc, sizeof(op), fault, (uintptr_t)(buf + page)); } while (0)
    size_t page = aotx_host_page_size();
    uint8_t *buf = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(buf != MAP_FAILED && mprotect(buf + page, page, PROT_NONE) == 0);

    /* SSE3: ADDSUBPS (F2 0F D0) and ADDSUBPD (66 0F D0), reg-reg (XMM8/XMM9) + reg-mem */
    float f_a[4] = {10.0f, 20.0f, 30.0f, 40.0f}, f_b[4] = {1.0f, 2.0f, 3.0f, 4.0f}, f_r[4];
    memcpy(wc.Xmm[8], f_a, 16); memcpy(wc.Xmm[9], f_b, 16);
    STEP(false, 0xf2, 0x45, 0x0f, 0xd0, 0xc1); /* addsubps xmm8, xmm9 */
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 9.0f && f_r[1] == 22.0f && f_r[2] == 27.0f && f_r[3] == 44.0f);
    memcpy(buf, f_b, 16); memcpy(wc.Xmm[8], f_a, 16); wc.R10 = (uintptr_t)buf;
    STEP(false, 0xf2, 0x45, 0x0f, 0xd0, 0x02); /* addsubps xmm8, [r10] */
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 9.0f && f_r[1] == 22.0f && f_r[2] == 27.0f && f_r[3] == 44.0f);

    double d_a[2] = {10.5, 20.5}, d_b[2] = {1.25, 2.25}, d_r[2];
    memcpy(wc.Xmm[1], d_a, 16); memcpy(buf, d_b, 16); wc.Rcx = (uintptr_t)buf;
    STEP(false, 0x66, 0x0f, 0xd0, 0x09); /* addsubpd xmm1, [rcx] */
    memcpy(d_r, wc.Xmm[1], 16);
    CHECK(d_r[0] == 9.25 && d_r[1] == 22.75);

    /* SSSE3: PMADDUBSW (66 0F 38 04) saturation + mixed signs */
    const uint8_t pm_u[16] = {255,255, 255,255, 200,10, 0,0, 100,50, 128,128, 1,2, 255,1};
    const int8_t  pm_s[16] = {127,127, -128,-128, -2,5, 10,-10, 3,-4, 127,-128, -1,1, -128,127};
    int16_t pm_r[8];
    memcpy(wc.Xmm[0], pm_u, 16); memcpy(wc.Xmm[1], pm_s, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x04, 0xc1); /* pmaddubsw xmm0, xmm1 */
    memcpy(pm_r, wc.Xmm[0], 16);
    CHECK(pm_r[0] == 32767 && pm_r[1] == -32768 && pm_r[2] == -350 && pm_r[3] == 0 &&
          pm_r[4] == 100 && pm_r[5] == -128 && pm_r[6] == 1 && pm_r[7] == -32513);

    /* SSSE3: PHADDW/PHADDD/PHADDSW/PHSUBW/PHSUBD/PHSUBSW (66 0F 38 01..03, 05..07) */
    const int16_t hw_a[8] = {32767, 100, -32768, -100, 10, 20, -5, 12};
    const int16_t hw_b[8] = {32767, -100, -32768, 100, 1000, 2000, 5, 5};
    int16_t hw_r[8];
    memcpy(wc.Xmm[2], hw_a, 16); memcpy(wc.Xmm[3], hw_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x01, 0xd3); /* phaddw xmm2, xmm3 */
    memcpy(hw_r, wc.Xmm[2], 16);
    CHECK(hw_r[0] == (int16_t)(32767 + 100) && hw_r[1] == (int16_t)(-32768 - 100) &&
          hw_r[2] == 30 && hw_r[3] == 7 && hw_r[4] == 32667 && hw_r[5] == -32668 &&
          hw_r[6] == 3000 && hw_r[7] == 10);

    memcpy(wc.Xmm[2], hw_a, 16); memcpy(buf, hw_b, 16); wc.Rcx = (uintptr_t)buf;
    STEP(false, 0x66, 0x0f, 0x38, 0x03, 0x11); /* phaddsw xmm2, [rcx] */
    memcpy(hw_r, wc.Xmm[2], 16);
    CHECK(hw_r[0] == 32767 && hw_r[1] == -32768 && hw_r[2] == 30 && hw_r[3] == 7 &&
          hw_r[4] == 32667 && hw_r[5] == -32668 && hw_r[6] == 3000 && hw_r[7] == 10);

    memcpy(wc.Xmm[2], hw_a, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x05, 0xd3); /* phsubw xmm2, xmm3 */
    memcpy(hw_r, wc.Xmm[2], 16);
    CHECK(hw_r[0] == 32667 && hw_r[1] == -32668 && hw_r[2] == -10 && hw_r[3] == -17 &&
          hw_r[4] == (int16_t)(32767 + 100) && hw_r[5] == (int16_t)(-32768 - 100) &&
          hw_r[6] == -1000 && hw_r[7] == 0);

    memcpy(wc.Xmm[2], hw_a, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x07, 0xd3); /* phsubsw xmm2, xmm3 */
    memcpy(hw_r, wc.Xmm[2], 16);
    CHECK(hw_r[0] == 32667 && hw_r[1] == -32668 && hw_r[2] == -10 && hw_r[3] == -17 &&
          hw_r[4] == 32767 && hw_r[5] == -32768 && hw_r[6] == -1000 && hw_r[7] == 0);

    const uint32_t hd_a[4] = {0x7fffffffu, 2u, 10u, 30u}, hd_b[4] = {5u, 10u, 100u, 40u};
    uint32_t hd_r[4];
    memcpy(wc.Xmm[4], hd_a, 16); memcpy(wc.Xmm[5], hd_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x02, 0xe5); /* phaddd xmm4, xmm5 */
    memcpy(hd_r, wc.Xmm[4], 16);
    CHECK(hd_r[0] == 0x80000001u && hd_r[1] == 40u && hd_r[2] == 15u && hd_r[3] == 140u);
    memcpy(wc.Xmm[4], hd_a, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x06, 0xe5); /* phsubd xmm4, xmm5 */
    memcpy(hd_r, wc.Xmm[4], 16);
    CHECK(hd_r[0] == 0x7ffffffdu && hd_r[1] == (uint32_t)-20 && hd_r[2] == (uint32_t)-5 && hd_r[3] == 60u);

    /* SSSE3: PSIGNB/W/D (66 0F 38 08..0A) including INT_MIN negation wrap, 0, and positive */
    const int8_t  sb_a[16] = {-128, 10, -20, 30, 5, -5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    const int8_t  sb_b[16] = {-1, -5, 0, 7, 0, -1, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1};
    int8_t sb_r[16];
    memcpy(wc.Xmm[0], sb_a, 16); memcpy(wc.Xmm[1], sb_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x08, 0xc1); /* psignb xmm0, xmm1 */
    memcpy(sb_r, wc.Xmm[0], 16);
    CHECK(sb_r[0] == -128 && sb_r[1] == -10 && sb_r[2] == 0 && sb_r[3] == 30 && sb_r[4] == 0 && sb_r[5] == 5);

    const int16_t sw_a[8] = {-32768, 123, -456, 789, 0, 0, 0, 0}, sw_b[8] = {-1, -2, 0, 3, 0, 0, 0, 0};
    int16_t sw_r[8];
    memcpy(wc.Xmm[0], sw_a, 16); memcpy(wc.Xmm[1], sw_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x09, 0xc1); /* psignw xmm0, xmm1 */
    memcpy(sw_r, wc.Xmm[0], 16);
    CHECK(sw_r[0] == -32768 && sw_r[1] == -123 && sw_r[2] == 0 && sw_r[3] == 789);

    const int32_t sd_a[4] = {INT32_MIN, 1000, -2000, 3000}, sd_b[4] = {-1, -99, 0, 42};
    int32_t sd_r[4];
    memcpy(wc.Xmm[0], sd_a, 16); memcpy(wc.Xmm[1], sd_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x0a, 0xc1); /* psignd xmm0, xmm1 */
    memcpy(sd_r, wc.Xmm[0], 16);
    CHECK(sd_r[0] == INT32_MIN && sd_r[1] == -1000 && sd_r[2] == 0 && sd_r[3] == 3000);

    /* SSSE3: PMULHRSW (66 0F 38 0B) */
    const int16_t hr_a[8] = {32767, -32768, 16384, -1, 0, 0, 0, 0};
    const int16_t hr_b[8] = {32767, -32768, 16384, 1, 0, 0, 0, 0};
    int16_t hr_r[8];
    memcpy(wc.Xmm[0], hr_a, 16); memcpy(wc.Xmm[1], hr_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x0b, 0xc1); /* pmulhrsw xmm0, xmm1 */
    memcpy(hr_r, wc.Xmm[0], 16);
    CHECK(hr_r[0] == 32766 && hr_r[1] == -32768 && hr_r[2] == 8192 && hr_r[3] == 0);

    /* SSE4.1: INSERTPS (66 0F 3A 21) reg-reg, zmask override, and exact 4B m32 at page edge */
    float ins_a[4] = {1.0f, 2.0f, 3.0f, 4.0f}, ins_b[4] = {10.0f, 20.0f, 30.0f, 40.0f};
    memcpy(wc.Xmm[8], ins_a, 16); memcpy(wc.Xmm[9], ins_b, 16);
    /* count_s=2 (30.0f), count_d=1, zmask=0b1001 -> [0, 30, 3, 0] */
    STEP(false, 0x66, 0x45, 0x0f, 0x3a, 0x21, 0xc1, 0x99);
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 0.0f && f_r[1] == 30.0f && f_r[2] == 3.0f && f_r[3] == 0.0f);
    /* zmask overrides count_d (count_d=1, zmask=0b0010 -> lane 1 zeroed) */
    memcpy(wc.Xmm[8], ins_a, 16);
    STEP(false, 0x66, 0x45, 0x0f, 0x3a, 0x21, 0xc1, 0x92);
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 1.0f && f_r[1] == 0.0f && f_r[2] == 3.0f && f_r[3] == 4.0f);
    /* m32 right at end of RW page (page - 4) before PROT_NONE: count_s=3 ignored, reads only 4B! */
    float edge_f = 99.5f;
    memcpy(buf + page - 4, &edge_f, 4);
    memcpy(wc.Xmm[8], ins_a, 16); wc.Rcx = (uintptr_t)(buf + page - 4);
    STEP(false, 0x66, 0x44, 0x0f, 0x3a, 0x21, 0x01, 0xe0); /* count_s=3(ign), count_d=2, zmask=0 */
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 1.0f && f_r[1] == 2.0f && f_r[2] == 99.5f && f_r[3] == 4.0f);
    /* m32 straddling into PROT_NONE faults cleanly with INV-3 (XMM8 untouched) */
    wc.Rcx = (uintptr_t)(buf + page - 2);
    STEP(true, 0x66, 0x44, 0x0f, 0x3a, 0x21, 0x01, 0xe0);
    memcpy(f_r, wc.Xmm[8], 16);
    CHECK(f_r[0] == 1.0f && f_r[1] == 2.0f && f_r[2] == 99.5f && f_r[3] == 4.0f);

    /* SSE4.1: BLENDVPS (38 14), BLENDVPD (38 15), PBLENDVB (38 10) using XMM0 sign bits */
    uint32_t bv_m[4] = {0x80000000u, 0x7fffffffu, 0xff000000u, 0x00000000u};
    uint32_t bv_a[4] = {0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u};
    uint32_t bv_b[4] = {0xaaaaaaaau, 0xbbbbbbbbu, 0xccccccccu, 0xddddddddu}, bv_r[4];
    memcpy(wc.Xmm[0], bv_m, 16); memcpy(wc.Xmm[1], bv_a, 16); memcpy(wc.Xmm[2], bv_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x14, 0xca); /* blendvps xmm1, xmm2, xmm0 */
    memcpy(bv_r, wc.Xmm[1], 16);
    CHECK(bv_r[0] == 0xaaaaaaaau && bv_r[1] == 0x22222222u && bv_r[2] == 0xccccccccu && bv_r[3] == 0x44444444u);
    /* dst == XMM0 aliasing check */
    STEP(false, 0x66, 0x0f, 0x38, 0x14, 0xc2); /* blendvps xmm0, xmm2, xmm0 */
    memcpy(bv_r, wc.Xmm[0], 16);
    CHECK(bv_r[0] == 0xaaaaaaaau && bv_r[1] == 0x7fffffffu && bv_r[2] == 0xccccccccu && bv_r[3] == 0x00000000u);

    uint64_t bd_m[2] = {0x7fffffffffffffffULL, 0x8000000000000000ULL};
    uint64_t bd_a[2] = {0x1111222233334444ULL, 0x5555666677778888ULL};
    uint64_t bd_b[2] = {0xaaaabbbbccccddddULL, 0xeeeeffff00001111ULL}, bd_r[2];
    memcpy(wc.Xmm[0], bd_m, 16); memcpy(wc.Xmm[3], bd_a, 16); memcpy(buf, bd_b, 16); wc.Rcx = (uintptr_t)buf;
    STEP(false, 0x66, 0x0f, 0x38, 0x15, 0x19); /* blendvpd xmm3, [rcx], xmm0 */
    memcpy(bd_r, wc.Xmm[3], 16);
    CHECK(bd_r[0] == bd_a[0] && bd_r[1] == bd_b[1]);

    for (unsigned i = 0; i < 16u; ++i) {
        wc.Xmm[0][i] = (i & 1u) ? 0x80u : 0x7fu;
        wc.Xmm[1][i] = (uint8_t)(0x10u + i);
        wc.Xmm[2][i] = (uint8_t)(0xa0u + i);
    }
    STEP(false, 0x66, 0x0f, 0x38, 0x10, 0xca); /* pblendvb xmm1, xmm2, xmm0 */
    for (unsigned i = 0; i < 16u; ++i)
        CHECK(wc.Xmm[1][i] == ((i & 1u) ? (uint8_t)(0xa0u + i) : (uint8_t)(0x10u + i)));

    /* SSE4.1: DPPS (66 0F 3A 40) & DPPD (66 0F 3A 41) including NaN masking */
    float dp_a[4] = {1.0f, 2.0f, 3.0f, 4.0f}, dp_b[4] = {5.0f, 6.0f, 7.0f, 8.0f};
    memcpy(wc.Xmm[1], dp_a, 16); memcpy(wc.Xmm[2], dp_b, 16);
    STEP(false, 0x66, 0x0f, 0x3a, 0x40, 0xca, 0xf1); /* dpps xmm1, xmm2, 0xF1 -> [70,0,0,0] */
    memcpy(f_r, wc.Xmm[1], 16);
    CHECK(f_r[0] == 70.0f && f_r[1] == 0.0f && f_r[2] == 0.0f && f_r[3] == 0.0f);
    dp_a[1] = __builtin_nanf(""); dp_a[3] = __builtin_nanf("");
    memcpy(wc.Xmm[1], dp_a, 16); memcpy(buf, dp_b, 16); wc.Rcx = (uintptr_t)buf;
    STEP(false, 0x66, 0x0f, 0x3a, 0x40, 0x09, 0x5a); /* src=0,2 (1*5+3*7=26), dst=1,3 */
    memcpy(f_r, wc.Xmm[1], 16);
    CHECK(f_r[0] == 0.0f && f_r[1] == 26.0f && f_r[2] == 0.0f && f_r[3] == 26.0f);

    double dpd_a[2] = {2.5, __builtin_nan("")}, dpd_b[2] = {4.0, 9.0};
    memcpy(wc.Xmm[1], dpd_a, 16); memcpy(wc.Xmm[2], dpd_b, 16);
    STEP(false, 0x66, 0x0f, 0x3a, 0x41, 0xca, 0x12); /* src=0 (2.5*4=10), dst=1 */
    memcpy(d_r, wc.Xmm[1], 16);
    CHECK(d_r[0] == 0.0 && d_r[1] == 10.0);
    dpd_a[1] = 3.0; memcpy(wc.Xmm[1], dpd_a, 16);
    STEP(false, 0x66, 0x0f, 0x3a, 0x41, 0xca, 0x33); /* src=0,1 (10+27=37), dst=0,1 */
    memcpy(d_r, wc.Xmm[1], 16);
    CHECK(d_r[0] == 37.0 && d_r[1] == 37.0);

    /* SSE4.1 completion: PMULDQ(38 28), MOVNTDQA(38 2A), PACKUSDW(38 2B), PHMINPOSUW(38 41), MPSADBW(3A 42) */
    int32_t mq_a[4] = {-3, 99, 70000, -5}, mq_b[4] = {10, 88, -20000, 4};
    memcpy(wc.Xmm[1], mq_a, 16); memcpy(wc.Xmm[2], mq_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x28, 0xca); /* pmuldq xmm1, xmm2 */
    int64_t mq_r[2]; memcpy(mq_r, wc.Xmm[1], 16);
    CHECK(mq_r[0] == -30LL && mq_r[1] == -1400000000LL);
    memcpy(buf, mq_b, 16); wc.Rcx = (uintptr_t)buf;
    STEP(false, 0x66, 0x0f, 0x38, 0x2a, 0x09); /* movntdqa xmm1, [rcx] */
    CHECK(memcmp(wc.Xmm[1], mq_b, 16) == 0);
    int32_t pk_a[4] = {-10, 0, 42, 70000}, pk_b[4] = {65535, 65536, -1, 100};
    memcpy(wc.Xmm[1], pk_a, 16); memcpy(wc.Xmm[2], pk_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x2b, 0xca); /* packusdw xmm1, xmm2 */
    uint16_t pk_r[8]; memcpy(pk_r, wc.Xmm[1], 16);
    CHECK(pk_r[0] == 0 && pk_r[1] == 0 && pk_r[2] == 42 && pk_r[3] == 65535 &&
          pk_r[4] == 65535 && pk_r[5] == 65535 && pk_r[6] == 0 && pk_r[7] == 100);
    uint16_t mn_b[8] = {500, 200, 999, 17, 400, 17, 800, 100};
    memcpy(wc.Xmm[2], mn_b, 16);
    STEP(false, 0x66, 0x0f, 0x38, 0x41, 0xca); /* phminposuw xmm1, xmm2 */
    uint16_t mn_r[8]; memcpy(mn_r, wc.Xmm[1], 16);
    CHECK(mn_r[0] == 17 && mn_r[1] == 3 && mn_r[2] == 0 && mn_r[7] == 0);
    uint8_t sad_a[16] = {10,20,30,40, 11,21,31,41, 12,22,32,42, 13,23,33,43};
    uint8_t sad_b[16] = {10,20,30,40, 0,0,0,0, 0,0,0,0, 0,0,0,0};
    memcpy(wc.Xmm[1], sad_a, 16); memcpy(wc.Xmm[2], sad_b, 16);
    STEP(false, 0x66, 0x0f, 0x3a, 0x42, 0xca, 0x00); /* mpsadbw xmm1, xmm2, 0 */
    uint16_t sad_r[8]; memcpy(sad_r, wc.Xmm[1], 16);
    CHECK(sad_r[0] == 0 && sad_r[4] == 4);

    /* SSE4.2: CRC32C ("123456789" -> ~0xE3069283 when seeded with ~0, then ~res = 0xE3069283) */
    const uint8_t crc_in[16] = {'1','2','3','4','5','6','7','8','9',0};
    memcpy(buf, crc_in, 16);
    wc.Rax = 0xFFFFFFFFULL; wc.Rcx = (uintptr_t)buf;
    STEP(false, 0xf2, 0x48, 0x0f, 0x38, 0xf1, 0x01); /* crc32 rax, qword [rcx] (8 bytes "12345678") */
    wc.Rcx = (uintptr_t)(buf + 8);
    STEP(false, 0xf2, 0x0f, 0x38, 0xf0, 0x01);       /* crc32 eax, byte [rcx] ('9') */
    CHECK((uint32_t)(~wc.Rax) == 0xe3069283u && (wc.Rax >> 32) == 0ULL);

    /* SSE4.2: PCMPISTRI (66 0F 3A 63) & PCMPESTRM (66 0F 3A 60) */
    uint8_t s_a[16] = {'a','e','i','o','u',0}, s_b[16] = {'h','e','l','l','o',0};
    memcpy(wc.Xmm[1], s_a, 16); memcpy(wc.Xmm[2], s_b, 16);
    STEP(false, 0x66, 0x0f, 0x3a, 0x63, 0xca, 0x00); /* pcmpistri xmm1, xmm2, 0 (equal any, u8) -> 'e' at 1 */
    CHECK(wc.Rcx == 1u && (wc.EFlags & 1u) != 0u);
    wc.Rax = 5; wc.Rdx = 5;
    STEP(false, 0x66, 0x0f, 0x3a, 0x60, 0xca, 0x00); /* pcmpestrm xmm1, xmm2, 0 -> mask 0x12 ('e'=1, 'o'=4) */
    uint16_t estrm = 0; memcpy(&estrm, wc.Xmm[0], 2);
    CHECK(estrm == 0x0012u && (wc.EFlags & 1u) != 0u);

    /* INV-3 fault checks on PROT_NONE for new SSE3/SSSE3/SSE4.1/SSE4.2 memory loads */
    uint8_t saved_xmm[16]; memcpy(saved_xmm, wc.Xmm[1], 16);
    uint64_t saved_rax = wc.Rax;
    wc.Rcx = (uintptr_t)(buf + page);
    STEP(true, 0xf2, 0x0f, 0xd0, 0x09);       /* addsubps xmm1, [prot_none] */
    STEP(true, 0x66, 0x0f, 0x38, 0x04, 0x09); /* pmaddubsw xmm1, [prot_none] */
    STEP(true, 0x66, 0x0f, 0x38, 0x14, 0x09); /* blendvps xmm1, [prot_none], xmm0 */
    STEP(true, 0x66, 0x0f, 0x3a, 0x40, 0x09, 0xff); /* dpps xmm1, [prot_none], 0xff */
    STEP(true, 0x66, 0x0f, 0x3a, 0x63, 0x09, 0x00); /* pcmpistri xmm1, [prot_none], 0 */
    STEP(true, 0xf2, 0x0f, 0x38, 0xf1, 0x01);       /* crc32 eax, dword [prot_none] */
    CHECK(memcmp(wc.Xmm[1], saved_xmm, 16) == 0 && wc.Rax == saved_rax);

    CHECK(munmap(buf, 2 * page) == 0);
#undef STEP
}

struct w82b_mt_shared {
    _Alignas(64) uint64_t add_cnt;
    _Alignas(64) uint32_t xadd_cnt;
    _Alignas(64) uint32_t cas_cnt;
    _Alignas(64) uint32_t spinlock;
    uint64_t protected_cnt;
    _Alignas(64) uint64_t bitmask;
    _Alignas(64) uint64_t btc_word;
    _Alignas(64) uint8_t  unaligned_buf[16];
    atomic_uint ready, mixed_ready;
    _Alignas(16) uint8_t mixed[16];
    uint64_t drained;
    uint8_t xadd_seen[800];
};
struct w82b_mt_arg { const uint8_t *code; unsigned tid; struct w82b_mt_shared *sh; };

static void *w82b_mt_atomic_worker(void *raw) {
    struct w82b_mt_arg *a = raw;
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 4u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u};
    const uint8_t *pc = a->code;
    atomic_fetch_add(&a->sh->ready, 1);
    while (atomic_load(&a->sh->ready) != 4u) sched_yield();

    /* +0 (4B): lock add qword [rcx], rax */
    wc.Rcx = (uintptr_t)&a->sh->add_cnt; wc.Rax = 1;
    for (unsigned i = 0; i < 200; ++i) check_step(&wc, pc + 0, 4, false);

    /* +8 (4B): lock xadd dword [rcx], edx */
    wc.Rcx = (uintptr_t)&a->sh->xadd_cnt;
    for (unsigned i = 0; i < 200; ++i) {
        wc.Rdx = 1;
        check_step(&wc, pc + 8, 4, false);
        CHECK(wc.Rdx < 800u);
        a->sh->xadd_seen[wc.Rdx] = 1;
    }

    /* +16 (4B): lock cmpxchg dword [rcx], edx */
    wc.Rcx = (uintptr_t)&a->sh->cas_cnt;
    for (unsigned i = 0; i < 100; ++i) {
        wc.Rax = __atomic_load_n(&a->sh->cas_cnt, __ATOMIC_RELAXED);
        for (;;) {
            wc.Rdx = wc.Rax + 1;
            check_step(&wc, pc + 16, 4, false);
            if (wc.EFlags & 0x40u) break;
        }
    }

    /* +24 (2B): xchg dword [rcx], eax (implicit LOCK spinlock) + +32 (3B): mfence */
    for (unsigned i = 0; i < 100; ++i) {
        wc.Rcx = (uintptr_t)&a->sh->spinlock;
        for (;;) {
            wc.Rax = 1;
            check_step(&wc, pc + 24, 2, false);
            if (wc.Rax == 0) break;
            sched_yield();
        }
        a->sh->protected_cnt++;
        check_step(&wc, pc + 32, 3, false); /* mfence */
        wc.Rax = 0;
        check_step(&wc, pc + 24, 2, false); /* unlock via xchg */
    }

    /* +40 (5B): lock bts qword [rcx], rdx; +48 (5B): lock btr; +56 (5B): lock btc */
    wc.Rcx = (uintptr_t)&a->sh->bitmask;
    for (unsigned b = 0; b < 16; ++b) {
        wc.Rdx = a->tid * 16u + b;
        check_step(&wc, pc + 40, 5, false);
        CHECK(!(wc.EFlags & 1u));
    }
    wc.Rdx = a->tid * 16u; /* clear lowest bit of this thread's 16-bit slice */
    check_step(&wc, pc + 48, 5, false);
    CHECK((wc.EFlags & 1u) != 0);
    wc.Rcx = (uintptr_t)&a->sh->btc_word; wc.Rdx = 3;
    for (unsigned i = 0; i < 50; ++i) check_step(&wc, pc + 56, 5, false); /* 4*50 = 200 toggles -> 0 */

    /* +64 (3B): lock add dword [rcx], eax on unaligned +1 address */
    wc.Rcx = (uintptr_t)(a->sh->unaligned_buf + 1); wc.Rax = 1;
    for (unsigned i = 0; i < 100; ++i) check_step(&wc, pc + 64, 3, false);

    /* The counter occupies bytes 4..6. Aligned ADD/CAS increment it by one;
     * split 64-bit ADD at +3 adds 256 (one unit), split 32-bit XCHG drains it. */
    atomic_fetch_add(&a->sh->mixed_ready, 1);
    while (atomic_load(&a->sh->mixed_ready) != 4u) sched_yield();
    wc.Rcx = (uintptr_t)(a->sh->mixed + (a->tid < 2 ? 4 : 3));
    for (unsigned i = 0; i < 512; ++i) {
        if (a->tid == 1) {
            wc.Rax = 0;
            do { wc.Rdx = wc.Rax + 1; check_step(&wc, pc + 16, 4, false); } while (!(wc.EFlags & 0x40u));
        } else if (a->tid == 3) {
            wc.Rax = 0; check_step(&wc, pc + 24, 2, false);
            CHECK(!(wc.Rax & 255u)); a->sh->drained += wc.Rax >> 8;
        } else {
            wc.Rax = a->tid ? 256 : 1; check_step(&wc, pc + (a->tid ? 0 : 64), a->tid ? 4 : 3, false);
        }
    }

    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    return NULL;
}

static void test_w82b_mt_atomics_tsan(void) {
    size_t map_sz = aotx_align_up_host_page(4096u, aotx_host_page_size());
    uint8_t *code = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);
    struct aotx_uc_register_module_args rm = {.image_base = (uintptr_t)code, .image_size = 4096};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    const uint8_t o0[] = {0xf0, 0x48, 0x01, 0x01};       /* 4B: lock add [rcx], rax */
    const uint8_t o1[] = {0xf0, 0x0f, 0xc1, 0x11};       /* 4B: lock xadd [rcx], edx */
    const uint8_t o2[] = {0xf0, 0x0f, 0xb1, 0x11};       /* 4B: lock cmpxchg [rcx], edx */
    const uint8_t o3[] = {0x87, 0x01};                   /* 2B: xchg [rcx], eax */
    const uint8_t o4[] = {0x0f, 0xae, 0xf0};             /* 3B: mfence */
    const uint8_t o5[] = {0xf0, 0x48, 0x0f, 0xab, 0x11}; /* 5B: lock bts [rcx], rdx */
    const uint8_t o6[] = {0xf0, 0x48, 0x0f, 0xb3, 0x11}; /* 5B: lock btr [rcx], rdx */
    const uint8_t o7[] = {0xf0, 0x48, 0x0f, 0xbb, 0x11}; /* 5B: lock btc [rcx], rdx */
    const uint8_t o8[] = {0xf0, 0x01, 0x01};             /* 3B: lock add dword [rcx], eax */
    memcpy(code + 0,  o0, sizeof(o0)); memcpy(code + 8,  o1, sizeof(o1));
    memcpy(code + 16, o2, sizeof(o2)); memcpy(code + 24, o3, sizeof(o3));
    memcpy(code + 32, o4, sizeof(o4)); memcpy(code + 40, o5, sizeof(o5));
    memcpy(code + 48, o6, sizeof(o6)); memcpy(code + 56, o7, sizeof(o7));
    memcpy(code + 64, o8, sizeof(o8));

    struct w82b_mt_shared storage = {0}, *sh = &storage;
    pthread_t th[4]; struct w82b_mt_arg args[4];
    for (unsigned i = 0; i < 4; ++i) {
        args[i] = (struct w82b_mt_arg){.code = code, .tid = i, .sh = sh};
        CHECK(pthread_create(&th[i], NULL, w82b_mt_atomic_worker, &args[i]) == 0);
    }
    for (unsigned i = 0; i < 4; ++i) CHECK(pthread_join(th[i], NULL) == 0);

    CHECK(sh->add_cnt == 800ULL && sh->xadd_cnt == 800u && sh->cas_cnt == 400u &&
          sh->protected_cnt == 400ULL && sh->spinlock == 0u && sh->btc_word == 0ULL);
    for (unsigned i = 0; i < 800u; ++i) CHECK(sh->xadd_seen[i] == 1u);
    CHECK(sh->bitmask == 0xfffefffefffefffeULL);
    uint32_t ures = 0; memcpy(&ures, sh->unaligned_buf + 1, 4);
    CHECK(ures == 400u);
    uint32_t tail; memcpy(&tail, sh->mixed + 4, 4);
    CHECK(sh->drained + tail == 3u * 512u);

    struct aotx_uc_mem_args un = {.addr = (uintptr_t)code, .size = 4096};
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS && munmap(code, map_sz) == 0);
}

static void test_stage1_sim_and_ec_exit(void) {
    size_t map_sz = aotx_align_up_host_page(4096u, aotx_host_page_size());
    uint8_t *code = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);
    static const uint8_t fn0[] = {
        0x0f,0x57,0xc0, 0xf3,0x0f,0x2a,0xc1, 0xf3,0x0f,0x59,0xc1, 0xf3,0x0f,0x58,0xc2, /* SSE2 */
        0x48,0x69,0xc1,0xe8,0x03,0x00,0x00, 0x31,0xd2, 0x41,0xb9,0x0a,0,0,0, 0x49,0xf7,0xf1, /* imul+div */
        0x41,0xff,0xd0, 0x83,0xc0,0x07, 0xc3 /* call r8; add eax, 7; ret */
    };
    static const uint8_t fn_div0[] = {0x31,0xd2, 0xb8,99,0,0,0, 0x31,0xc9, 0x48,0xf7,0xf1, 0xc3};
    static const uint8_t fn_ud2[]  = {0x0f,0x0b, 0xc3};
    static const uint8_t fn_sys[]  = {0x0f,0x05, 0xc3};
    memcpy(code + 0x00, fn0, sizeof(fn0)); memcpy(code + 0x80, fn_div0, sizeof(fn_div0));
    memcpy(code + 0xc0, fn_ud2, sizeof(fn_ud2)); memcpy(code + 0xd0, fn_sys, sizeof(fn_sys));

    struct aotx_uc_register_module_args rm = {.image_base = (uintptr_t)code, .image_size = 4096};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS && rm.mode == HODLL_STAGE1);

    _Alignas(16) uint8_t stack[8192] = {0};
    uint64_t stop_va = UINT64_C(0xDEAD000012345678), ec_va = UINT64_C(0x00007FF812340000);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 128) & ~UINT64_C(15)) - 8u;
    memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);

    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)code,
                                    .Rsp = rsp0, .Rcx = 12, .R8 = ec_va};
    float fmul = 2.5f, fadd = 1.25f, fres = 0.0f;
    memcpy(wc.Xmm[1], &fmul, 4); memcpy(wc.Xmm[2], &fadd, 4);

    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
    CHECK(sim.stop_reason == AOTX_SIM_STOP_CALL_EC && sim.target_ec_va == ec_va);
    CHECK(wc.Rip == ec_va && wc.Rax == 1200ULL && wc.Rdx == 0ULL);
    memcpy(&fres, wc.Xmm[0], 4); CHECK(fres > 31.24f && fres < 31.26f);

    uint64_t ret = 0; memcpy(&ret, (const void *)(uintptr_t)wc.Rsp, 8);
    CHECK(ret == (uintptr_t)code + 0x24u);
    wc.Rsp += 8; wc.Rip = ret; wc.Rax = 100;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
    CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rip == stop_va && wc.Rax == 107ULL && wc.Rsp == rsp0 + 8u);

    wc.Rip = (uintptr_t)code + 0x80u; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
          sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          sim.ntstatus == AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO && wc.Rax == 99ULL);

    wc.Rip = (uintptr_t)code + 0xc0u;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
          sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          sim.ntstatus == AOTX_NTSTATUS_ILLEGAL_INSTRUCTION && wc.Rip == (uintptr_t)code + 0xc0u);

    wc.Rip = (uintptr_t)code + 0xd0u;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
          sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          sim.ntstatus == AOTX_NTSTATUS_EMULATION_SYSCALL && wc.Rip == (uintptr_t)code + 0xd2u);

    /* Alternate Windows x64 service gate (NtQueryDirectoryFile in ARM64X ntdll). */
    memcpy(code + 0xe0, (uint8_t[]){0x4c,0x8b,0xd1,0xb8,0x35,0,0,0,0xcd,0x2e,0xc3}, 11);
    wc.Rip = (uintptr_t)code + 0xe0u; wc.Rcx = 0x1234;
    CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          sim.ntstatus == AOTX_NTSTATUS_EMULATION_SYSCALL && wc.Rip == (uintptr_t)code + 0xeau &&
          wc.Rsp == rsp0 && wc.Rax == 0x35 && wc.R10 == 0x1234);

        /* Verify short jmp (0xEB), RIP-rel C7 store, and RIP-rel F7 test eval order (re #19). */
        static const uint8_t fn_rip[] = {
            0xeb,0x02, 0x0f,0x0b,                           /* jmp +2; ud2 */
            0xc7,0x05, 0x16,0,0,0, 0x78,0x56,0x34,0x12,     /* mov dword [rip+0x16], 0x12345678 (@+0x24) */
            0xf7,0x05, 0x0c,0,0,0, 0x00,0x00,0x34,0x00,     /* test dword [rip+0x0c], 0x00340000 (@+0x24) */
            0x0f,0x95,0xc0, 0x0f,0xb6,0xc0, 0xc3            /* setnz al; movzx eax, al; ret */
        };
        memcpy(code + 0xe0, fn_rip, sizeof(fn_rip));
        uint32_t *slot_rip = (uint32_t *)(code + 0x104); *slot_rip = 0;
        wc.Rip = (uintptr_t)code + 0xe0u; wc.Rsp = rsp0; wc.Rax = 0;
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 1ULL && *slot_rip == 0x12345678U);

    /* W82: SSE2 startup with aliased input, distinct lanes and extended rm. */
    const uint8_t unpack[] = {0x66,0x0f,0x6c,0xd2, 0x66,0x0f,0x6d,0xc1, 0xc3};
    const uint8_t shift[] = {0x66,0x41,0x0f,0x73,0xd8,8, 0x66,0x0f,0x73,0xf9,255, 0xc3};
    bool ok[2];
    for (unsigned j = 0; j != 2; j++) {
        memcpy(code + 0x180, j ? shift : unpack, j ? sizeof(shift) : sizeof(unpack));
        for (int k = 0; k < 16; k++) {
            wc.Xmm[0][k] = (uint8_t)k; wc.Xmm[1][k] = (uint8_t)(16+k);
            wc.Xmm[2][k] = wc.Xmm[8][k] = (uint8_t)(32+k);
        }
        wc.Rip = (uintptr_t)code + 0x180; wc.Rsp = rsp0;
        ok[j] = uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN;
        if (!ok[j]) fprintf(stderr, "MRE SSE2 %s: reason=%d status=%x\n", j ? "shift" : "unpack", sim.stop_reason, sim.ntstatus);
        for (int k = 0; k < 16; k++) {
            if (j) ok[j] &= wc.Xmm[8][k] == (k < 8 ? k+40 : 0) && !wc.Xmm[1][k];
            else ok[j] &= wc.Xmm[2][k] == 32+(k%8) && wc.Xmm[0][k] == k+(k<8 ? 8 : 16);
        }
    }
    CHECK(ok[0] && ok[1]);

    /* W82: UnityPlayer byte scan + Unreal packed double interleave. */
    const uint8_t scan[] = {0x66,0x0f,0x74,0xc1, 0x66,0x0f,0xd7,0xc0, 0xc3};
    const uint8_t interleave[] = {0x66,0x0f,0x14,0xc2, 0x66,0x0f,0x15,0xd1, 0xc3};
    for (unsigned j = 0; j < 2; j++) {
        memcpy(code + 0x1a0, j ? interleave : scan, sizeof(scan));
        for (int k = 0; k < 16; k++) {
            wc.Xmm[0][k] = (uint8_t)k; wc.Xmm[1][k] = (uint8_t)(k + (k & 1));
            wc.Xmm[2][k] = (uint8_t)(64+k);
        }
        wc.Rip = (uintptr_t)code + 0x1a0; wc.Rsp = rsp0; wc.Rax = UINT64_MAX;
        ok[j] = uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN;
        if (!ok[j]) fprintf(stderr, "MRE SSE2 %s: reason=%d status=%x\n", j ? "unpcklpd" : "pcmpeqb + pmovmskb", sim.stop_reason, sim.ntstatus);
        for (int k = 0; k < 16; k++) {
            if (j) ok[j] &= wc.Xmm[0][k] == (k < 8 ? k : 56+k) && wc.Xmm[2][k] == (k < 8 ? 72+k : k+(k&1));
            else ok[j] &= wc.Rax == 0x5555 && wc.Xmm[0][k] == (k&1 ? 0 : 255);
        }
    }
    CHECK(ok[0] && ok[1]);

    /* W82: Full SSE2 unpack family (BW/WD/DQ) + imm/reg shifts (W/D/Q, PSLLDQ) + SSSE3 PSHUFB/PALIGNR. */
    const uint8_t sse2_fam[] = {
        0x66,0x0f,0x60,0xc1,       /* punpcklbw xmm0, xmm1 */
        0x66,0x0f,0x68,0xd1,       /* punpckhbw xmm2, xmm1 */
        0x66,0x0f,0x61,0xd9,       /* punpcklwd xmm3, xmm1 */
        0x66,0x0f,0x69,0xe1,       /* punpckhwd xmm4, xmm1 */
        0x66,0x0f,0x62,0xe9,       /* punpckldq xmm5, xmm1 */
        0x66,0x0f,0x6a,0xf1,       /* punpckhdq xmm6, xmm1 */
        0x66,0x0f,0x71,0xd7,0x04,  /* psrlw xmm7, 4 */
        0x66,0x41,0x0f,0x71,0xe0,0x04, /* psraw xmm8, 4 */
        0x66,0x41,0x0f,0x71,0xf1,0x02, /* psllw xmm9, 2 */
        0x66,0x41,0x0f,0x72,0xd2,0x08, /* psrld xmm10, 8 */
        0x66,0x41,0x0f,0x72,0xe3,0x08, /* psrad xmm11, 8 */
        0x66,0x41,0x0f,0x72,0xf4,0x04, /* pslld xmm12, 4 */
        0x66,0x41,0x0f,0x73,0xd5,0x08, /* psrlq xmm13, 8 */
        0x66,0x41,0x0f,0x73,0xf6,0x08, /* psllq xmm14, 8 */
        0x66,0x41,0x0f,0x73,0xff,0x03, /* pslldq xmm15, 3 */
        0xc3
    };
    memcpy(code + 0x1c0, sse2_fam, sizeof(sse2_fam));
    for (int k = 0; k < 16; k++) {
        wc.Xmm[0][k] = wc.Xmm[2][k] = wc.Xmm[3][k] = wc.Xmm[4][k] = wc.Xmm[5][k] = wc.Xmm[6][k] = (uint8_t)(k + 1);
        wc.Xmm[1][k] = (uint8_t)(0x80 + k);
        wc.Xmm[15][k] = (uint8_t)(k + 10);
    }
    uint16_t w7[8] = {0x8000u, 0x1234u, 0, 0, 0, 0, 0, 0};
    int16_t  w8[8] = {-16, 32, 0, 0, 0, 0, 0, 0};
    uint16_t w9[8] = {0x0003u, 0x4001u, 0, 0, 0, 0, 0, 0};
    uint32_t d10[4] = {0x80000100u, 0, 0, 0};
    int32_t  d11[4] = {-256, 512, 0, 0};
    uint32_t d12[4] = {0x0000000fu, 0, 0, 0};
    uint64_t q13[2] = {0x8000000000000100ULL, 0};
    uint64_t q14[2] = {0x0000000000000001ULL, 0};
    memcpy(wc.Xmm[7], w7, 16); memcpy(wc.Xmm[8], w8, 16); memcpy(wc.Xmm[9], w9, 16);
    memcpy(wc.Xmm[10], d10, 16); memcpy(wc.Xmm[11], d11, 16); memcpy(wc.Xmm[12], d12, 16);
    memcpy(wc.Xmm[13], q13, 16); memcpy(wc.Xmm[14], q14, 16);
    wc.Rip = (uintptr_t)code + 0x1c0; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK(wc.Xmm[0][0] == 1 && wc.Xmm[0][1] == 0x80 && wc.Xmm[0][14] == 8 && wc.Xmm[0][15] == 0x87);
    CHECK(wc.Xmm[2][0] == 9 && wc.Xmm[2][1] == 0x88 && wc.Xmm[2][14] == 16 && wc.Xmm[2][15] == 0x8f);
    CHECK(wc.Xmm[3][0] == 1 && wc.Xmm[3][1] == 2 && wc.Xmm[3][2] == 0x80 && wc.Xmm[3][3] == 0x81);
    CHECK(wc.Xmm[4][0] == 9 && wc.Xmm[4][1] == 10 && wc.Xmm[4][2] == 0x88 && wc.Xmm[4][3] == 0x89);
    CHECK(wc.Xmm[5][0] == 1 && wc.Xmm[5][4] == 0x80 && wc.Xmm[6][0] == 9 && wc.Xmm[6][4] == 0x88);
    memcpy(w7, wc.Xmm[7], 16); memcpy(w8, wc.Xmm[8], 16); memcpy(w9, wc.Xmm[9], 16);
    memcpy(d10, wc.Xmm[10], 16); memcpy(d11, wc.Xmm[11], 16); memcpy(d12, wc.Xmm[12], 16);
    memcpy(q13, wc.Xmm[13], 16); memcpy(q14, wc.Xmm[14], 16);
    CHECK(w7[0] == 0x0800u && w7[1] == 0x0123u && w8[0] == -1 && w8[1] == 2 && w9[0] == 0x000cu && w9[1] == 0x0004u);
    CHECK(d10[0] == 0x00800001u && d11[0] == -1 && d11[1] == 2 && d12[0] == 0x000000f0u);
    CHECK(q13[0] == 0x0080000000000001ULL && q14[0] == 0x0000000000000100ULL);
    CHECK(wc.Xmm[15][0] == 0 && wc.Xmm[15][2] == 0 && wc.Xmm[15][3] == 10 && wc.Xmm[15][15] == 22);

    /* W82: UnityPlayer LOCK CMPXCHG16B + UE5 PREFETCHW. */
    _Alignas(16) uint64_t cx16_slot[2] = {0x1111222233334444ULL, 0x5555666677778888ULL};
    const uint8_t cx16_code[] = {
        0x0f,0x0d,0x0e,             /* prefetchw (%rsi) */
        0xf0,0x48,0x0f,0xc7,0x0e,   /* lock cmpxchg16b (%rsi) */
        0xc3
    };
    memcpy(code + 0x240, cx16_code, sizeof(cx16_code));
    wc.Rsi = (uintptr_t)cx16_slot;
    wc.Rax = 0x1111222233334444ULL; wc.Rdx = 0x5555666677778888ULL;
    wc.Rbx = 0xaaaabbbbccccddddULL; wc.Rcx = 0xeeeeffff00001111ULL;
    wc.EFlags = 0x202u; wc.Rip = (uintptr_t)code + 0x240; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK((wc.EFlags & 0x40u) != 0 && cx16_slot[0] == 0xaaaabbbbccccddddULL && cx16_slot[1] == 0xeeeeffff00001111ULL);
    /* Mismatch path must clear ZF and load current m128 into RDX:RAX. */
    wc.Rax = 0; wc.Rdx = 0; wc.Rip = (uintptr_t)code + 0x240; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK((wc.EFlags & 0x40u) == 0 && wc.Rax == 0xaaaabbbbccccddddULL && wc.Rdx == 0xeeeeffff00001111ULL);

    /* Warm through the threshold, checking both halves and preservation of non-ZF flags. */
    for (unsigned i=0;i<32;++i) {
        uint64_t lo=cx16_slot[0], hi=cx16_slot[1];
        wc.Rsi=(uintptr_t)cx16_slot; wc.Rip=(uintptr_t)code+0x240; wc.Rsp=rsp0;
        wc.Rax=lo; wc.Rdx=hi ^ (i&1); wc.Rbx=lo+3; wc.Rcx=hi+5; wc.EFlags=0xa03;
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason==AOTX_SIM_STOP_RETURN);
        CHECK((wc.EFlags&0x841u)==((i&1)?0x801u:0x841u) && wc.Rax==lo && wc.Rdx==hi);
        CHECK(cx16_slot[0]==lo+((i&1)?0:3) && cx16_slot[1]==hi+((i&1)?0:5));
    }
    /* W82: addr32 prefix (0x67) LEA (UnityPlayer.dll + 0x19c1850: 67 8d 04 0a). */
    const uint8_t a32_code[] = {0x67,0x8d,0x04,0x0a, 0xc3};
    memcpy(code + 0x260, a32_code, sizeof(a32_code));
    wc.Rdx = 0x12340000ffff0010ULL; wc.Rcx = 0x5678000000020005ULL; wc.Rax = UINT64_MAX;
    wc.Rip = (uintptr_t)code + 0x260; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK(wc.Rax == 0x00010015ULL);

    test_precise_faults(code + 0x300);
    test_w82b_cpuid_fences_and_popcnt(code + 0x340);
    test_w82b_atomics_and_inv3(code + 0x380);
    test_w82b_simd(code + 0x3c0);

    /* W82: x87 control word save/restore in GameAssembly.dll setjmp (fnstcw/fldcw/fnstsw). */
    uint16_t fcw = 0;
    const uint8_t fcw_code[] = {0x9b, 0xd9,0x39, 0xd9,0x29, 0xdf,0xe0, 0xc3};
    memcpy(code + 0x280, fcw_code, sizeof(fcw_code));
    wc.Rcx = (uintptr_t)&fcw; wc.Rax = 0xffffULL; wc.Rip = (uintptr_t)code + 0x280; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK(fcw == 0x037Fu && (wc.Rax & 0xffffu) == 0u);

    /* W82: RCR/RCL (UnityPlayer.dll + 0x19c2e1e: 41 d1 d8 = rcrl %r8d). */
    const uint8_t rcr_code[] = {0x41,0xd1,0xd8, 0x41,0xd1,0xd1, 0xc3};
    memcpy(code + 0x2a0, rcr_code, sizeof(rcr_code));
    wc.R8 = 0x00000003ULL; wc.R9 = 0x00000005ULL; wc.EFlags = 0x203u; /* CF=1 */
    wc.Rip = (uintptr_t)code + 0x2a0; wc.Rsp = rsp0;
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == 0 && sim.stop_reason == AOTX_SIM_STOP_RETURN);
    CHECK(wc.R8 == 0x80000001ULL && wc.R9 == 0x0000000bULL && (wc.EFlags & 1u) == 0u);

    struct aotx_uc_mem_args un = {.addr = (uintptr_t)code, .size = 4096};
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS && munmap(code, map_sz) == 0);
}

static void test_aot_registration_and_exec(uint64_t arena_base) {
    size_t pe_sz = 0; uint8_t *pe = read_all(g_probe_exe, &pe_sz);
    CHECK(pe_sz > 0 && (pe_sz % 4096u) == 0);
    size_t map_sz = aotx_align_up_host_page(pe_sz, aotx_host_page_size());

    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == (void *)(uintptr_t)PROBE_BASE) {
        memcpy(mapped, pe, pe_sz);
        CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);
        struct aotx_uc_register_module_args rm = {
            .image_base = PROBE_BASE, .image_size = pe_sz, .module_path_ptr = (uintptr_t)g_probe_exe
        };
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS &&
              rm.mode == HODLL_AOT && rm.fn_count == 5u);

        _Alignas(16) uint8_t stack[8192] = {0};
        uint64_t stop_va = UINT64_C(0xDEAD0000CAFEBABE);
        uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 128) & ~UINT64_C(15)) - 8u;
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);

        /* Non-.text (.rdata IAT) protect and RX+modifier flags must NOT drop AOT for .text! */
        struct aotx_uc_mem_args iat_rw = {.addr = PROBE_BASE + 0x2000u, .size = 4096u,
                                          .prot_or_flags = AOTX_WIN_PAGE_READWRITE};
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &iat_rw) == AOTX_NTSTATUS_SUCCESS);
        struct aotx_uc_mem_args rx_mod = {.addr = PROBE_BASE + 0x1000u, .size = 4096u,
                                          .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READ | 0x200u | 0x400u};
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rx_mod) == AOTX_NTSTATUS_SUCCESS);
        struct aotx_uc_mem_args ovf = {.addr = UINT64_MAX - 16ULL, .size = 64ULL,
                                       .prot_or_flags = AOTX_WIN_PAGE_READWRITE};
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &ovf) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_NOTIFY_DIRTY, &ovf) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &ovf) == AOTX_NTSTATUS_SUCCESS);
        struct aotx_uc_mem_args rwx_mod = {.addr = PROBE_BASE + 0x1000u, .size = 4096u,
                                           .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READWRITE | 0x200u};
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rwx_mod) == AOTX_NTSTATUS_ACCESS_DENIED);
        /* Re-register after rwx_mod retired AOT so subsequent AOT hit checks stay valid. */
        struct aotx_uc_mem_args un0 = {.addr = PROBE_BASE, .size = 0};
        CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un0) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS && rm.mode == HODLL_AOT);
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rx_mod) == AOTX_NTSTATUS_SUCCESS);

        struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = PROBE_BASE + 0x1000u, .Rsp = rsp0};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 330ULL && wc.Rsp == rsp0 + 8u);
#if defined(__aarch64__)
        CHECK(sim.aot_hits_delta >= 1u);
#endif
        char dec[32] = {0};
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
        wc.Rip = PROBE_BASE + 0x1EB0u; wc.Rsp = rsp0; wc.Rcx = (uintptr_t)dec; wc.Rdx = 12345ULL;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && strcmp(dec, "12345") == 0);
#if defined(__aarch64__)
        CHECK(sim.aot_hits_delta >= 1u);
#endif
        struct aotx_uc_mem_args rwx = {.addr = PROBE_BASE + 0x1000u, .size = 4096u,
                                       .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READWRITE};
        CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rwx) == AOTX_NTSTATUS_ACCESS_DENIED);

        struct aotx_uc_mem_args fl = {.addr = PROBE_BASE + 0x1000u, .size = 64u};
        CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
        wc.Rip = PROBE_BASE + 0x1000u; wc.Rsp = rsp0; wc.Rax = 0;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 330ULL && sim.aot_hits_delta == 0u);

        struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
        CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS && munmap(mapped, map_sz) == 0);
    } else if (mapped != MAP_FAILED) CHECK(munmap(mapped, map_sz) == 0);

    static const uint8_t dyn_fn[] = {0x83, 0xc0, 1, 0xc3}; /* add eax,1; ret */
    struct aotx_uc_mem_args rw = {.addr = arena_base, .size = 4096u, .prot_or_flags = AOTX_WIN_PAGE_READWRITE};
    struct aotx_uc_mem_args wr = {.addr = arena_base, .size = sizeof(dyn_fn), .patch_ptr = (uintptr_t)dyn_fn};
    struct aotx_uc_register_module_args arm = {.image_base = arena_base, .image_size = 4096u};
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rw) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_NOTIFY_DIRTY, &wr) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &arm) == AOTX_NTSTATUS_SUCCESS && arm.mode == HODLL_STAGE1);

    struct aotx_w62_win64_ctx awc = {.ContextFlags = AOTX_W62_CTX_FULL};
    struct aotx_uc_arena_enter_args ae = {.target_rip = arena_base, .win_ctx_ptr = (uintptr_t)&awc};
    for (unsigned i = 0; i < 10; ++i) {
        unsigned df = (i & 1u) << 10;
        awc.EFlags = 0x202u | df;
        awc.Rax = UINT32_MAX;
        CHECK(uc_call(AOTX_UC_ENTER_ARENA_X64, &ae) == AOTX_NTSTATUS_SUCCESS && ae.rc == 0);
        CHECK(awc.Rax == 0 && (awc.EFlags & 0x440u) == (df | 0x40u)); /* DF preserved, ZF set */
    }

    struct aotx_uc_mem_args arx_mod = {.addr = arena_base, .size = 4096u,
                                       .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READ | 0x200u | 0x400u};
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &arx_mod) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_mem_args arwx = {.addr = arena_base, .size = 4096u, .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READWRITE};
    struct aotx_uc_mem_args aun = {.addr = arena_base, .size = 4096u};
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &arwx) == AOTX_NTSTATUS_ACCESS_DENIED);
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &aun) == AOTX_NTSTATUS_SUCCESS);
    free(pe);
}

struct mt_pair { _Alignas(16) uint64_t words[2]; atomic_uint ready; };
struct mt_arg { uint64_t code_va; unsigned tid_idx; struct mt_pair *pair; };
static void *mt_worker(void *raw) {
    struct mt_arg *arg = raw;
    uint8_t custom_alt[65536];
    stack_t want = {.ss_sp = custom_alt, .ss_size = sizeof(custom_alt)}, old = {0}, after = {0};
    CHECK(sigaltstack(&want, &old) == 0);
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&want, .jit_slots = 8u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS && ti.thread_ctx_ptr != 0);
    CHECK(sigaltstack(NULL, &after) == 0 && after.ss_sp == custom_alt && after.ss_size == sizeof(custom_alt));

    _Alignas(16) uint8_t stack[4096];
    uint64_t stop_va = UINT64_C(0xDEAD000087654321);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 64) & ~UINT64_C(15)) - 8u;
    for (unsigned i = 0; i < 32; ++i) {
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = arg->code_va,
                                        .Rsp = rsp0, .Rcx = arg->tid_idx * 100u + i};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == arg->tid_idx * 100u + i + 13ULL);
        if ((i & 7u) == 0u) {
            struct aotx_uc_mem_args fl = {.addr = arg->code_va, .size = 16u};
            CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);
        }
    }
    /* Each successful CAS increments the low word. Forced misses must see a
     * matching complement, even while the other threads are writing. */
    uint16_t cw = (uint16_t)(0x037f | ((arg->tid_idx - 1) << 10)), saved = 0;
    struct aotx_w62_win64_ctx regs = {.ContextFlags = AOTX_W62_CTX_FULL, .Rcx = (uintptr_t)&cw,
                                      .Rsi = (uintptr_t)arg->pair->words};
    const uint8_t *pc = (const uint8_t *)(uintptr_t)arg->code_va;
    check_step(&regs, pc + 24, 2, false);
    atomic_fetch_add(&arg->pair->ready, 1);
    while (atomic_load(&arg->pair->ready) != 4) sched_yield();
    for (unsigned i = 0; i < 128; ++i) {
        regs.Rax = regs.Rdx = 0;
        check_step(&regs, pc + 16, 5, false);
        CHECK(!(regs.EFlags & 0x40));
        do {
            CHECK(regs.Rax == ~regs.Rdx);
            regs.Rbx = regs.Rax + 1; regs.Rcx = ~regs.Rbx;
            check_step(&regs, pc + 16, 5, false);
        } while (!(regs.EFlags & 0x40));
    }
    regs.Rcx = (uintptr_t)&saved;
    check_step(&regs, pc + 26, 2, false);
    CHECK(saved == cw);
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {.out_ptr = (uintptr_t)&tel, .do_maps_scan = 1u};
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS &&
          tel.maps_scan_ok == 1u && tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&want};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS && sigaltstack(&old, NULL) == 0);
    return NULL;
}

static void test_multithread(void) {
    size_t map_sz = aotx_align_up_host_page(4096u, aotx_host_page_size());
    uint8_t *code = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);
    static const uint8_t fn[] = {0x48, 0x8d, 0x41, 13, 0xc3};
    memcpy(code, fn, sizeof(fn));
    struct aotx_uc_register_module_args rm = {.image_base = (uintptr_t)code, .image_size = 4096};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    const uint8_t ops[] = {0xf0,0x48,0x0f,0xc7,0x0e, 0,0,0, 0xd9,0x29, 0xd9,0x39};
    memcpy(code + 16, ops, sizeof(ops));
    struct mt_pair pair = {.words = {0, UINT64_MAX}};
    pthread_t th[4]; struct mt_arg args[4];
    for (unsigned i = 0; i < 4; ++i) {
        args[i] = (struct mt_arg){.code_va = (uintptr_t)code, .tid_idx = i + 1u, .pair = &pair};
        CHECK(pthread_create(&th[i], NULL, mt_worker, &args[i]) == 0);
    }
    for (unsigned i = 0; i < 4; ++i) CHECK(pthread_join(th[i], NULL) == 0);
    CHECK(pair.words[0] == 512 && pair.words[1] == ~pair.words[0]);
    struct aotx_uc_mem_args un = {.addr = (uintptr_t)code, .size = 4096};
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS && munmap(code, map_sz) == 0);
}

struct f1_ctx { _Atomic int stop; uint64_t base; };
static void *f1_reader(void *raw) {
    struct f1_ctx *fc = raw;
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 8u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
    _Alignas(16) uint8_t stack[4096];
    uint64_t stop_va = UINT64_C(0xDEAD0000F1F1F1F1);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 64) & ~UINT64_C(15)) - 8u;
    while (!atomic_load_explicit(&fc->stop, memory_order_acquire)) {
        memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = fc->base + 0x1000u, .Rsp = rsp0};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        CHECK(sim.stop_reason == AOTX_SIM_STOP_CALL_EC || (sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 330ULL));
    }
    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    return NULL;
}

static void test_f1_concurrent_retire(void) {
    size_t pe_sz = 0; uint8_t *pe = read_all(g_probe_exe, &pe_sz);
    size_t map_sz = aotx_align_up_host_page(pe_sz, aotx_host_page_size());
    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == (void *)(uintptr_t)PROBE_BASE) {
        memcpy(mapped, pe, pe_sz);
        CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);
        struct aotx_uc_register_module_args rm = {
            .image_base = PROBE_BASE, .image_size = pe_sz, .module_path_ptr = (uintptr_t)g_probe_exe
        };
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS && rm.mode == HODLL_AOT);
        struct f1_ctx fc = {.stop = 0, .base = PROBE_BASE};
        pthread_t th[2];
        for (int i = 0; i < 2; ++i) CHECK(pthread_create(&th[i], NULL, f1_reader, &fc) == 0);
        for (int i = 0; i < 40; ++i) {
            struct aotx_uc_mem_args p1 = {.addr = PROBE_BASE + 0x1000u, .size = 4096u, .prot_or_flags = AOTX_WIN_PAGE_READWRITE};
            struct aotx_uc_mem_args p2 = {.addr = PROBE_BASE + 0x1000u, .size = 64u};
            struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
            (void)uc_call(AOTX_UC_NOTIFY_PROTECT, &p1);
            (void)uc_call(AOTX_UC_NOTIFY_DIRTY, &p2);
            (void)uc_call(AOTX_UC_FLUSH_ICACHE, &p2);
            (void)uc_call(AOTX_UC_NOTIFY_UNMAP, &un);
            (void)uc_call(AOTX_UC_REGISTER_MODULE, &rm);
        }
        atomic_store_explicit(&fc.stop, 1, memory_order_release);
        for (int i = 0; i < 2; ++i) CHECK(pthread_join(th[i], NULL) == 0);
        struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
        CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS && munmap(mapped, map_sz) == 0);
    } else if (mapped != MAP_FAILED) CHECK(munmap(mapped, map_sz) == 0);
    free(pe);
}

static void *f2_probe_worker(void *raw) {
    _Atomic int *stop = raw;
    struct aotx_w62_telemetry tel = {0};
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL};
    while (!atomic_load_explicit(stop, memory_order_acquire)) {
        struct aotx_uc_telemetry_args ta = {.out_ptr = (uintptr_t)&tel, .do_maps_scan = 0u};
        struct aotx_uc_mem_args mp = {.addr = 0x10000000ULL, .size = 4096u, .prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READ};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc};
        (void)uc_call(AOTX_UC_GET_TELEMETRY, &ta);
        (void)uc_call(AOTX_UC_NOTIFY_PROTECT, &mp);
        (void)uc_call(AOTX_UC_FLUSH_ICACHE, &mp);
        (void)uc_call(AOTX_UC_SIMULATE, &sim);
    }
    return NULL;
}

static void test_f2_proc_lifecycle_tsan(const char *map_rule) {
    _Atomic int stop = 0;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, f2_probe_worker, &stop) == 0);
    for (int i = 0; i < 6; ++i) {
        struct aotx_uc_process_init_args init = {
            .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
            .module_aot_map_ptr = (uintptr_t)map_rule,
        };
        struct aotx_uc_process_term_args pt = {0};
        CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
        int tag = 0;
        struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&tag, .jit_slots = 4u};
        struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&tag};
        CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS);
    }
    atomic_store_explicit(&stop, 1, memory_order_release);
    CHECK(pthread_join(th, NULL) == 0);
}

/* W7-1 / W6-4-N1: Multi-threaded PGO recording + flush racing uc_process_term. */
struct pgo_race_ctx {
    _Atomic int drain;
    _Atomic int stop;
    _Atomic uint64_t sim_hits;
    uint64_t base;
    size_t pe_sz;
};

static void *pgo_hit_worker(void *raw) {
    struct pgo_race_ctx *pc = raw;
    _Alignas(16) uint8_t stack[4096];
    uint64_t stop_va = UINT64_C(0xDEAD000071717171);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 64) & ~UINT64_C(15)) - 8u;
    int teb_tag = 0;
    while (!atomic_load_explicit(&pc->stop, memory_order_acquire)) {
        if (atomic_load_explicit(&pc->drain, memory_order_acquire)) {
            struct aotx_w62_telemetry tel = {0};
            struct aotx_uc_telemetry_args ta = {.out_ptr = (uintptr_t)&tel, .process_exit = 1u};
            (void)uc_call(AOTX_UC_GET_TELEMETRY, &ta);
            sched_yield();
            continue;
        }
        struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 4u};
        if (uc_call(AOTX_UC_THREAD_INIT, &ti) != AOTX_NTSTATUS_SUCCESS) {
            sched_yield();
            continue;
        }
        for (int k = 0; k < 4 && !atomic_load_explicit(&pc->drain, memory_order_acquire); ++k) {
            memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = {
                .ContextFlags = AOTX_W62_CTX_FULL, .Rip = pc->base + 0x1000u, .Rsp = rsp0
            };
            struct aotx_uc_simulate_args sim = {
                .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                .flags = (k & 1) ? AOTX_SIM_FLAG_NO_AOT : 0u
            };
            if (uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stage1_delta > 0u) {
                atomic_fetch_add_explicit(&pc->sim_hits, 1ULL, memory_order_relaxed);
            }
        }
        struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
        (void)uc_call(AOTX_UC_THREAD_TERM, &tt);
    }
    return NULL;
}

static void *pgo_flush_worker(void *raw) {
    struct pgo_race_ctx *pc = raw;
    struct aotx_w62_telemetry tel = {0};
    while (!atomic_load_explicit(&pc->stop, memory_order_acquire)) {
        struct aotx_uc_telemetry_args ta = {.out_ptr = (uintptr_t)&tel, .do_maps_scan = 0u, .process_exit = 1u};
        (void)uc_call(AOTX_UC_GET_TELEMETRY, &ta);
        struct aotx_uc_register_module_args rm = {
            .image_base = pc->base, .image_size = pc->pe_sz, .module_path_ptr = (uintptr_t)g_probe_exe
        };
        (void)uc_call(AOTX_UC_REGISTER_MODULE, &rm);
    }
    return NULL;
}

static void test_w7_1_pgo_teardown_tsan(const char *map_rule) {
    unsigned fds0 = count_fds();
    size_t pe_sz = 0; uint8_t *pe = read_all(g_probe_exe, &pe_sz);
    size_t map_sz = aotx_align_up_host_page(pe_sz, aotx_host_page_size());
    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapped == (void *)(uintptr_t)PROBE_BASE);
    memcpy(mapped, pe, pe_sz);
    CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);

    const char *tmpd = (access("/tmp", W_OK) == 0) ? "/tmp" : ".";
    char pgo_path[256];
    snprintf(pgo_path, sizeof(pgo_path), "%s/aotx_w71_pgo_%d.pgo", tmpd, (int)getpid());
    (void)unlink(pgo_path);
    CHECK(setenv("AOTX_PGO_PROFILE_OUT", pgo_path, 1) == 0);

    for (int cycle = 0; cycle < 6; ++cycle) {
        (void)unlink(pgo_path);
        struct aotx_uc_process_init_args init = {
            .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
            .module_aot_map_ptr = (uintptr_t)map_rule,
        };
        CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
        struct aotx_uc_register_module_args rm = {
            .image_base = PROBE_BASE, .image_size = pe_sz, .module_path_ptr = (uintptr_t)g_probe_exe
        };
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS && rm.mode == HODLL_AOT);

        struct pgo_race_ctx pc = {.drain = 0, .stop = 0, .sim_hits = 0, .base = PROBE_BASE, .pe_sz = pe_sz};
        pthread_t hits[2], flushes[2];
        for (int i = 0; i < 2; ++i) CHECK(pthread_create(&hits[i], NULL, pgo_hit_worker, &pc) == 0);
        for (int i = 0; i < 2; ++i) CHECK(pthread_create(&flushes[i], NULL, pgo_flush_worker, &pc) == 0);

        while (atomic_load_explicit(&pc.sim_hits, memory_order_relaxed) < 24ULL) sched_yield();
        atomic_store_explicit(&pc.drain, 1, memory_order_release);

        struct aotx_uc_process_term_args pt = {0};
        while (uc_call(AOTX_UC_PROCESS_TERM, &pt) != AOTX_NTSTATUS_SUCCESS) sched_yield();

        atomic_store_explicit(&pc.stop, 1, memory_order_release);
        for (int i = 0; i < 2; ++i) CHECK(pthread_join(hits[i], NULL) == 0);
        for (int i = 0; i < 2; ++i) CHECK(pthread_join(flushes[i], NULL) == 0);

        size_t plen = 0; uint8_t *pdata = read_all(pgo_path, &plen);
        CHECK(plen > 20u && memcmp(pdata, "AOTX_PGO_V1\n", 12) == 0 &&
              strstr((const char *)pdata, "image_base=1073741824\n") != NULL);
        free(pdata);
    }
    (void)unlink(pgo_path);
    CHECK(unsetenv("AOTX_PGO_PROFILE_OUT") == 0);
    CHECK(munmap(mapped, map_sz) == 0);
    free(pe);
    CHECK(count_fds() == fds0);
}

/* A child of a big-core game thread must be able to spill onto efficiency cores. */
static void *tso12_worker(void *arg) {
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)arg, .jit_slots = 4u};
    struct aotx_uc_thread_term_args tt = {.teb = ti.teb};
    CHECK(!uc_call(AOTX_UC_THREAD_INIT, &ti));
    CHECK(!sched_getaffinity(0, sizeof(cpu_set_t), arg));
    CHECK(!uc_call(AOTX_UC_THREAD_TERM, &tt));
    return NULL;
}

/* W7-1: HWCAP sidecar rejection -> Stage 1 fallback + topology & page helpers (zero FD leak). */
static void test_w7_1_hwcap_gate_and_platform(const char *map_rule) {
    unsigned fds0 = count_fds();
    size_t hps = aotx_host_page_size();
    CHECK(hps >= 4096u && (hps & (hps - 1u)) == 0u);
    CHECK(aotx_align_up_host_page(1u, 16384u) == 16384u);
    CHECK(aotx_align_up_host_page(16384u, 16384u) == 16384u);
    CHECK(aotx_align_up_host_page(16385u, 16384u) == 32768u);
    CHECK(aotx_align_down_host_page(0x12345u, 16384u) == 0x10000u);

    aotx_cpu_topology_t topo;
    CHECK(aotx_topology_detect(&topo) == 0 && topo.online_count >= 1u &&
          topo.tier_count >= 1u && topo.tier_count <= 3u && topo.online_mask != 0u);
    CHECK(aotx_topology_mask_for_role(&topo, AOTX_ROLE_MAIN_GAME) != 0u);
    CHECK(aotx_topology_mask_for_role(&topo, AOTX_ROLE_BG_PGO) != 0u);

    const char *tmpd = (access("/tmp", W_OK) == 0) ? "/tmp" : ".";
    char bad_hwcap[256], bad_fmt[256];
    snprintf(bad_hwcap, sizeof(bad_hwcap), "%s/aotx_w71_bad_%d.hwcap", tmpd, (int)getpid());
    snprintf(bad_fmt, sizeof(bad_fmt), "%s/aotx_w71_fmt_%d.hwcap", tmpd, (int)getpid());
    {
        FILE *f = fopen(bad_hwcap, "wb"); CHECK(f);
        fprintf(f,
            "AOTX_HWCAP_META_V1\n"
            "cache_key_version=AOTX_CACHE_KEY_V1\n"
            "cache_key_sha256=0000000000000000000000000000000000000000000000000000000000000001\n"
            "pe_sha256=0000000000000000000000000000000000000000000000000000000000000002\n"
            "aot_sha256=0000000000000000000000000000000000000000000000000000000000000003\n"
            "compiler_version=0.1.0\n"
            "tso_mode=off\n"
            "fast_fp=0\n"
            "pgo_sha256=none\n"
            "pdata_stack_opt=0\n"
            "required_hwcap=0x0000000000000003\n"
            "required_hwcap2=0x4000000000000000\n"
            "target_page_size=16384\n");
        CHECK(fclose(f) == 0);
        f = fopen(bad_fmt, "wb"); CHECK(f);
        fprintf(f, "AOTX_HWCAP_META_V1\nbogus_key=123\n");
        CHECK(fclose(f) == 0);
    }
    aotx_hwcap_info_t hinfo;
    aotx_hwcap_meta_t meta;
    aotx_hwcap_query(&hinfo);
    CHECK(aotx_hwcap_meta_load(bad_hwcap, &meta) == 0 && meta.valid == 1 &&
          meta.required_hwcap2 == (1ULL << 62));
    CHECK(aotx_hwcap_check_compat(&hinfo, &meta) == 0);
    CHECK(aotx_hwcap_meta_load(bad_fmt, &meta) != 0 && meta.valid == 0);

    size_t pe_sz = 0; uint8_t *pe = read_all(g_probe_exe, &pe_sz);
    size_t map_sz = aotx_align_up_host_page(pe_sz, hps);
    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapped == (void *)(uintptr_t)PROBE_BASE);
    memcpy(mapped, pe, pe_sz);
    CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);

    cpu_set_t orig_aff;
    int have_aff = (sched_getaffinity(0, sizeof(orig_aff), &orig_aff) == 0);
    CHECK(setenv("AOTX_HWCAP_META_PATH", bad_hwcap, 1) == 0);
    CHECK(setenv("AOTX_PIN_TOPOLOGY", "1", 1) == 0);

    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
        .module_aot_map_ptr = (uintptr_t)map_rule,
    };
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 4u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);

    if (have_aff && topo.eff_mask && topo.perf_mask) {
        cpu_set_t worker;
        pthread_t child;
        CHECK(!pthread_create(&child, NULL, tso12_worker, &worker));
        CHECK(!pthread_join(child, NULL));
        for (unsigned c = 0; c < AOTX_MAX_CPUS; ++c)
            if ((topo.online_mask >> c & 1u) && CPU_ISSET(c, &orig_aff)) CHECK(CPU_ISSET(c, &worker));
    }

    struct aotx_uc_register_module_args rm = {
        .image_base = PROBE_BASE, .image_size = pe_sz, .module_path_ptr = (uintptr_t)g_probe_exe
    };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS &&
          rm.mode == HODLL_STAGE1 && rm.fn_count == 0u);

    _Alignas(16) uint8_t stack[8192] = {0};
    uint64_t stop_va = UINT64_C(0xDEAD000011223344);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 128) & ~UINT64_C(15)) - 8u;
    memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = PROBE_BASE + 0x1000u, .Rsp = rsp0};
    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
    /* Warm up the same Stage 1 module hint repeatedly. Even a
     * partial 4 KiB revoke must take effect before the next hot lookup. */
    struct aotx_uc_mem_args text = {.addr = wc.Rip, .size = 4096, .prot_or_flags = AOTX_WIN_PAGE_NOACCESS};
    for (unsigned n = 0; n < 5; ++n) {
        wc = (struct aotx_w62_win64_ctx){.ContextFlags = AOTX_W62_CTX_FULL, .Rip = text.addr, .Rsp = rsp0};
        if (n == 3) {
            CHECK(!uc_call(AOTX_UC_NOTIFY_PROTECT, &text));
            CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_CALL_EC &&
                  sim.target_ec_va == text.addr && wc.Rip == text.addr);
            text.prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READ;
            CHECK(!uc_call(AOTX_UC_NOTIFY_PROTECT, &text));
            continue;
        }
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_RETURN &&
              wc.Rax == 330ULL && sim.aot_hits_delta == 0u);
    }

    struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    struct aotx_uc_process_term_args pt = {0};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS &&
          pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);

    if (have_aff) (void)sched_setaffinity(0, sizeof(orig_aff), &orig_aff);
    CHECK(unsetenv("AOTX_HWCAP_META_PATH") == 0);
    CHECK(unsetenv("AOTX_PIN_TOPOLOGY") == 0);
    (void)unlink(bad_hwcap); (void)unlink(bad_fmt);
    CHECK(munmap(mapped, map_sz) == 0);
    free(pe);
    CHECK(count_fds() == fds0);
}

static inline uint32_t runner_ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void runner_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                     0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    uint8_t tail[128];
    size_t pos = 0;
    for (int pass = 0; pass < 2; ++pass) {
        const uint8_t *src = data;
        size_t total = (len / 64u) * 64u;
        if (pass == 1) {
            memset(tail, 0, sizeof(tail));
            size_t rem = len - pos;
            if (rem && data) memcpy(tail, data + pos, rem);
            tail[rem] = 0x80u;
            total = (rem < 56u) ? 64u : 128u;
            uint64_t bits = (uint64_t)len * 8ULL;
            for (int i = 0; i < 8; ++i) tail[total - 1u - (size_t)i] = (uint8_t)(bits >> (i * 8));
            src = tail; pos = 0;
        }
        for (; pos + 64u <= total; pos += 64u) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
                w[i] = ((uint32_t)src[pos + i * 4] << 24) | ((uint32_t)src[pos + i * 4 + 1] << 16) |
                       ((uint32_t)src[pos + i * 4 + 2] << 8) | (uint32_t)src[pos + i * 4 + 3];
            for (int i = 16; i < 64; ++i)
                w[i] = w[i - 16] + (runner_ror32(w[i - 15], 7) ^ runner_ror32(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
                       w[i - 7] + (runner_ror32(w[i - 2], 17) ^ runner_ror32(w[i - 2], 19) ^ (w[i - 2] >> 10));
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t t1 = hh + (runner_ror32(e, 6) ^ runner_ror32(e, 11) ^ runner_ror32(e, 25)) +
                              ((e & f) ^ ((~e) & g)) + k[i] + w[i];
                uint32_t t2 = (runner_ror32(a, 2) ^ runner_ror32(a, 13) ^ runner_ror32(a, 22)) +
                              ((a & b) ^ (a & c) ^ (b & c));
                hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        }
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        uint8_t b0 = (uint8_t)(h[i] >> 24), b1 = (uint8_t)(h[i] >> 16);
        uint8_t b2 = (uint8_t)(h[i] >> 8),  b3 = (uint8_t)h[i];
        out_hex[i * 8 + 0] = hex[b0 >> 4]; out_hex[i * 8 + 1] = hex[b0 & 0x0fu];
        out_hex[i * 8 + 2] = hex[b1 >> 4]; out_hex[i * 8 + 3] = hex[b1 & 0x0fu];
        out_hex[i * 8 + 4] = hex[b2 >> 4]; out_hex[i * 8 + 5] = hex[b2 & 0x0fu];
        out_hex[i * 8 + 6] = hex[b3 >> 4]; out_hex[i * 8 + 7] = hex[b3 & 0x0fu];
    }
    out_hex[64] = '\0';
}

static void write_all(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    CHECK(f && fwrite(buf, 1, len, f) == len && fclose(f) == 0);
}

static void write_hwcap_sidecar(const char *path, const char *pe_hex, const char *aot_hex) {
    char txt[1024];
    int n = snprintf(txt, sizeof(txt),
        "AOTX_HWCAP_META_V1\n"
        "cache_key_version=AOTX_CACHE_KEY_V1\n"
        "cache_key_sha256=%s\n"
        "pe_sha256=%s\n"
        "aot_sha256=%s\n"
        "compiler_version=0.1.0\n"
        "tso_mode=off\n"
        "fast_fp=0\n"
        "pgo_sha256=none\n"
        "pdata_stack_opt=0\n"
        "required_hwcap=0x0000000000000003\n"
        "required_hwcap2=0x0000000000000000\n"
        "target_page_size=16384\n",
        aot_hex, pe_hex, aot_hex);
    CHECK(n > 0 && (size_t)n < sizeof(txt));
    write_all(path, txt, (size_t)n);
}

static uint64_t query_hwcap_rejects(const char *tel_path, struct aotx_w62_telemetry *tel_out) {
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&tel, .write_json_path_ptr = (uintptr_t)tel_path, .do_maps_scan = 1u
    };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(tel.maps_scan_ok == 1u && tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
    if (tel_out) *tel_out = tel;
    FILE *f = fopen(tel_path, "rb"); CHECK(f);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f); CHECK(sz > 0 && fseek(f, 0, SEEK_SET) == 0);
    char *buf = malloc((size_t)sz + 1u); CHECK(buf);
    CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz && fclose(f) == 0);
    buf[sz] = '\0';
    const char *p = strstr(buf, "\"hwcap_reject_count\":");
    CHECK(p != NULL);
    p += strlen("\"hwcap_reject_count\":");
    char *ep = NULL;
    unsigned long long v = strtoull(p, &ep, 10);
    CHECK(ep && ep > p);
    free(buf);
    return (uint64_t)v;
}

/* W7-2a / W7-1-N3: Verify sidecar meta.aot_sha256 matches .aot bytes before any W^X mapping. */
static void test_w7_2a_hwcap_sha256_mismatch(const char *map_rule) {
    unsigned fds0 = count_fds();
    size_t pe_sz = 0, aot_sz = 0;
    uint8_t *pe = read_all(g_probe_exe, &pe_sz);
    uint8_t *aot = read_all(g_probe_aot, &aot_sz);
    CHECK(pe_sz > 0 && (pe_sz % 4096u) == 0 && aot_sz >= 256u);

    uint64_t code_off = 0, code_sz = 0;
    memcpy(&code_off, aot + 64, 8);
    memcpy(&code_sz, aot + 72, 8);
    CHECK(code_off >= 256u && code_sz > 0u && code_off + code_sz <= aot_sz);

    char pe_hex[65], aot_hex[65];
    runner_sha256_hex(pe, pe_sz, pe_hex);
    runner_sha256_hex(aot, aot_sz, aot_hex);

    const char *tmpd = (access("/tmp", W_OK) == 0) ? "/tmp" : ".";
    int pid = (int)getpid();
    char valid_aot[256], valid_hwcap[280], tamper_aot[256], tamper_hwcap[280];
    char badhex_hwcap[280], shorthex_hwcap[280], nonhex_hwcap[280], upperhex_hwcap[280], tel_path[256];
    snprintf(valid_aot, sizeof(valid_aot), "%s/aotx_w72a_valid_%d.aot", tmpd, pid);
    snprintf(valid_hwcap, sizeof(valid_hwcap), "%s.hwcap", valid_aot);
    snprintf(tamper_aot, sizeof(tamper_aot), "%s/aotx_w72a_tamper_%d.aot", tmpd, pid);
    snprintf(tamper_hwcap, sizeof(tamper_hwcap), "%s.hwcap", tamper_aot);
    snprintf(badhex_hwcap, sizeof(badhex_hwcap), "%s/aotx_w72a_badhex_%d.hwcap", tmpd, pid);
    snprintf(shorthex_hwcap, sizeof(shorthex_hwcap), "%s/aotx_w72a_short_%d.hwcap", tmpd, pid);
    snprintf(nonhex_hwcap, sizeof(nonhex_hwcap), "%s/aotx_w72a_nonhex_%d.hwcap", tmpd, pid);
    snprintf(upperhex_hwcap, sizeof(upperhex_hwcap), "%s/aotx_w72a_upper_%d.hwcap", tmpd, pid);
    snprintf(tel_path, sizeof(tel_path), "%s/aotx_w72a_tel_%d.json", tmpd, pid);

    uint8_t *tamper_buf = malloc(aot_sz); CHECK(tamper_buf);
    memcpy(tamper_buf, aot, aot_sz);
    /* Flip 1 byte inside ARM64 code body (header CRC32C and trailing NOPs remain valid). */
    tamper_buf[code_off] ^= 0x01u;

    write_all(valid_aot, aot, aot_sz);
    write_hwcap_sidecar(valid_hwcap, pe_hex, aot_hex);
    write_all(tamper_aot, tamper_buf, aot_sz);
    write_hwcap_sidecar(tamper_hwcap, pe_hex, aot_hex);

    char bad_hex[65], short_hex[64], non_hex[65], upper_hex[65];
    memcpy(bad_hex, aot_hex, sizeof(bad_hex));
    bad_hex[0] = (bad_hex[0] == 'a') ? 'b' : 'a';
    write_hwcap_sidecar(badhex_hwcap, pe_hex, bad_hex);

    memcpy(short_hex, aot_hex, 63u); short_hex[63] = '\0';
    write_hwcap_sidecar(shorthex_hwcap, pe_hex, short_hex);

    memcpy(non_hex, aot_hex, sizeof(non_hex));
    non_hex[0] = 'g';
    write_hwcap_sidecar(nonhex_hwcap, pe_hex, non_hex);

    memcpy(upper_hex, aot_hex, sizeof(upper_hex));
    upper_hex[0] = 'A';
    write_hwcap_sidecar(upperhex_hwcap, pe_hex, upper_hex);

    size_t map_sz = aotx_align_up_host_page(pe_sz, aotx_host_page_size());
    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapped == (void *)(uintptr_t)PROBE_BASE);
    memcpy(mapped, pe, pe_sz);
    CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);

    CHECK(unsetenv("AOTX_HWCAP_META_PATH") == 0);
    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
        .module_aot_map_ptr = (uintptr_t)map_rule,
    };
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 4u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);

    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
    uint64_t rej0 = query_hwcap_rejects(tel_path, &tel);

    /* Case A: valid .aot + matching .aot.hwcap -> AOT accepted (HODLL_AOT). */
    struct aotx_uc_register_module_args rm_a = {
        .image_base = PROBE_BASE, .image_size = pe_sz,
        .module_path_ptr = (uintptr_t)g_probe_exe, .aot_path_ptr = (uintptr_t)valid_aot
    };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm_a) == AOTX_NTSTATUS_SUCCESS &&
          rm_a.mode == HODLL_AOT && rm_a.fn_count == 5u);
    uint64_t rej_a = query_hwcap_rejects(tel_path, &tel);
    CHECK(rej_a == rej0 && tel.aot_modules == 1u);
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);

    /* Case B: 1-byte tampered .aot + original .aot.hwcap -> rejected to HODLL_STAGE1, 0 W^X. */
    struct aotx_uc_register_module_args rm_b = {
        .image_base = PROBE_BASE, .image_size = pe_sz,
        .module_path_ptr = (uintptr_t)g_probe_exe, .aot_path_ptr = (uintptr_t)tamper_aot
    };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm_b) == AOTX_NTSTATUS_SUCCESS &&
          rm_b.mode == HODLL_STAGE1 && rm_b.fn_count == 0u);
    uint64_t rej_b = query_hwcap_rejects(tel_path, &tel);
    CHECK(rej_b == rej_a + 1ULL && tel.aot_modules == 0u &&
          tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);

    _Alignas(16) uint8_t stack[8192] = {0};
    uint64_t stop_va = UINT64_C(0xDEAD000072A072A0);
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 128) & ~UINT64_C(15)) - 8u;
    memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
    struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = PROBE_BASE + 0x1000u, .Rsp = rsp0};
    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
          sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 330ULL &&
          sim.aot_hits_delta == 0u && sim.stage1_delta > 0u);
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);

    /* Case C: valid .aot + tampered/short/non-hex/uppercase aot_sha256 sidecars -> HODLL_STAGE1. */
    const char *bad_sidecars[4] = {badhex_hwcap, shorthex_hwcap, nonhex_hwcap, upperhex_hwcap};
    uint64_t rej_prev = rej_b;
    for (int i = 0; i < 4; ++i) {
        CHECK(setenv("AOTX_HWCAP_META_PATH", bad_sidecars[i], 1) == 0);
        struct aotx_uc_register_module_args rm_c = {
            .image_base = PROBE_BASE, .image_size = pe_sz,
            .module_path_ptr = (uintptr_t)g_probe_exe, .aot_path_ptr = (uintptr_t)valid_aot
        };
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm_c) == AOTX_NTSTATUS_SUCCESS &&
              rm_c.mode == HODLL_STAGE1 && rm_c.fn_count == 0u);
        uint64_t rej_c = query_hwcap_rejects(tel_path, &tel);
        CHECK(rej_c == rej_prev + 1ULL && tel.aot_modules == 0u &&
              tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
        rej_prev = rej_c;
        CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    }
    CHECK(unsetenv("AOTX_HWCAP_META_PATH") == 0);
    /* Rebase the fixture into the actual arena and count open/close pairs (no event coalescing). */
    uint64_t base = init.guest_arena_base;
    uint32_t nt; memcpy(&nt, pe + 60, 4); CHECK(base && nt < pe_sz - 264);
    memcpy(pe + nt + 48, &base, 8); memcpy(aot + 48, &base, 8);
    runner_sha256_hex(pe, pe_sz, pe_hex);
    for (unsigned i = 0; i < 32; ++i) CHECK(sscanf(pe_hex + 2*i, "%2hhx", aot + 16+i) == 1);
    uint32_t crc = UINT32_MAX; memset(aot+160, 0, 4);
    for (unsigned i = 0; i < 256; ++i) {
        crc ^= aot[i];
        for (int j = 0; j < 8; ++j) crc = (crc >> 1) ^ ((crc & 1) ? 0x82f63b78u : 0u);
    }
    crc = ~crc; memcpy(aot+160, &crc, 4);
    runner_sha256_hex(aot, aot_sz, aot_hex);
    write_all(valid_aot, aot, aot_sz); write_hwcap_sidecar(valid_hwcap, pe_hex, aot_hex);
    struct aotx_uc_mem_args rw = {.addr=base, .size=pe_sz, .prot_or_flags=AOTX_WIN_PAGE_READWRITE};
    struct aotx_uc_mem_args wr = {.addr=base, .size=pe_sz, .patch_ptr=(uintptr_t)pe};
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &rw) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_NOTIFY_DIRTY, &wr) == AOTX_NTSTATUS_SUCCESS);
    int watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    CHECK(watch >= 0 && inotify_add_watch(watch, valid_aot, IN_OPEN | IN_CLOSE_NOWRITE) >= 0);
    struct aotx_uc_register_module_args arena = {.image_base=base, .image_size=pe_sz, .aot_path_ptr=(uintptr_t)valid_aot};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &arena) == AOTX_NTSTATUS_SUCCESS && arena.mode == HODLL_AOT);
    struct inotify_event events[8];
    CHECK(read(watch, events, sizeof(events)) == 2 * (ssize_t)sizeof(events[0]) &&
          events[0].mask == IN_OPEN && events[1].mask == IN_CLOSE_NOWRITE);
    close(watch);
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &rw) == AOTX_NTSTATUS_SUCCESS);


    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    struct aotx_uc_process_term_args pt = {0};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS &&
          pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);

    CHECK(munmap(mapped, map_sz) == 0);
    free(tamper_buf); free(aot); free(pe);
    (void)unlink(valid_aot); (void)unlink(valid_hwcap);
    (void)unlink(tamper_aot); (void)unlink(tamper_hwcap);
    (void)unlink(badhex_hwcap); (void)unlink(shorthex_hwcap);
    (void)unlink(nonhex_hwcap); (void)unlink(upperhex_hwcap);
    (void)unlink(tel_path);
    CHECK(count_fds() == fds0);
}

/* W7-1: ADPF lifecycle & zero FD leak across repeat cycles (cycle 0 primes Android libbinder singleton). */
static void test_w7_1_adpf_lifecycle(const char *unixlib_path, const char *map_rule) {
    CHECK(setenv("AOTX_ENABLE_ADPF", "1", 1) == 0);
    unsigned fds_primed = 0;
    for (int c = 0; c < 2; ++c) {
        if (c == 1) fds_primed = count_fds();
        aotx_adpf_t adpf;
        CHECK(aotx_adpf_init(&adpf, 16666667LL, NULL, 0) == 0);
        CHECK(aotx_adpf_update_target(&adpf, 8333333LL) == 0);
        CHECK(aotx_adpf_report_actual(&adpf, 5000000LL) == 0);
        aotx_adpf_close(&adpf);

        void *lib = dlopen(unixlib_path, RTLD_NOW | RTLD_LOCAL); CHECK(lib);
        g_uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs"); CHECK(g_uc);
        struct aotx_uc_process_init_args init = {
            .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
            .module_aot_map_ptr = (uintptr_t)map_rule,
        };
        CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
        int tag = 0;
        struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&tag, .jit_slots = 4u};
        struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&tag};
        struct aotx_uc_process_term_args pt = {0};
        CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
        /* Cross the short EC sampling boundary twice without altering guest state. */
        uint64_t bitmap = 2;
        struct aotx_w62_win64_ctx wc = {.ContextFlags = AOTX_W62_CTX_FULL, .Rip = 4096, .Rax = 73};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .ec_code_bitmap = (uintptr_t)&bitmap};
        for (unsigned n = 0; n < 129; ++n) {
            CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_CALL_EC &&
                  sim.target_ec_va == 4096 && wc.Rip == 4096 && wc.Rax == 73);
        }
        CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
        CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS &&
              pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);
        g_uc = NULL;
        CHECK(dlclose(lib) == 0);
        if (c == 1) CHECK(count_fds() == fds_primed);
    }
    CHECK(unsetenv("AOTX_ENABLE_ADPF") == 0);
}

#if !defined(__aarch64__)
#define W62_DLL_HOST_TEST 1
#include "w6_2_aotx64ec_dll.c"
static uint8_t g_mock_teb[0x1800];
static int g_mock_fail_alloc, g_mock_fail_prot, g_mock_fail_init, g_mock_frees;
static void *g_mock_disp_slot = (void *)0x1234;
uint8_t *w62_test_teb(void) { return g_mock_teb; }
NTSTATUS LdrGetDllHandle(const WCHAR *a, ULONG *b, const W62_UNICODE_STRING *c, HMODULE *out) {
    (void)a; (void)b; (void)c; *out = (HMODULE)0x1; return AOTX_NTSTATUS_SUCCESS;
}
void *RtlFindExportedRoutineByName(HMODULE m, const char *n) { (void)m; (void)n; return &g_mock_disp_slot; }
NTSTATUS LdrDisableThreadCalloutsForDll(HMODULE m) { (void)m; return AOTX_NTSTATUS_SUCCESS; }
NTSTATUS NtQueryVirtualMemory(HANDLE h, const void *b, ULONG c, void *o, SIZE_T s, SIZE_T *r) {
    (void)h; (void)b; (void)c; (void)r; if (s < 16) return AOTX_NTSTATUS_INVALID_PARAMETER;
    ((uint64_t *)o)[0] = 0; ((uint64_t *)o)[1] = 0x55AAULL; return AOTX_NTSTATUS_SUCCESS;
}
NTSTATUS NtAllocateVirtualMemory(HANDLE h, void **b, ULONG_PTR z, SIZE_T *s, ULONG t, ULONG p) {
    (void)h; (void)z; (void)t; (void)p;
    if (g_mock_fail_alloc) return AOTX_NTSTATUS_NO_MEMORY;
    *b = calloc(1, *s ? *s : 4096u); return *b ? AOTX_NTSTATUS_SUCCESS : AOTX_NTSTATUS_NO_MEMORY;
}
NTSTATUS NtProtectVirtualMemory(HANDLE h, void **b, SIZE_T *s, ULONG p, ULONG *o) {
    (void)h; (void)b; (void)s; (void)p; if (o) *o = PAGE_READWRITE;
    return g_mock_fail_prot ? AOTX_NTSTATUS_ACCESS_DENIED : AOTX_NTSTATUS_SUCCESS;
}
NTSTATUS NtFreeVirtualMemory(HANDLE h, void **b, SIZE_T *s, ULONG t) {
    (void)h; (void)s; (void)t; g_mock_frees++; free(*b); *b = NULL; return AOTX_NTSTATUS_SUCCESS;
}
NTSTATUS NtContinue(struct aotx_w62_win64_ctx *c, BOOLEAN a) { (void)c; (void)a; return AOTX_NTSTATUS_SUCCESS; }
NTSTATUS NtRaiseException(W62_EXCEPTION_RECORD *r, struct aotx_w62_win64_ctx *c, BOOL f) { (void)r; (void)c; (void)f; return AOTX_NTSTATUS_SUCCESS; }
NTSTATUS NtTerminateProcess(HANDLE h, NTSTATUS s) { (void)h; return s; }
NTSTATUS w62_test_unix_call(uint64_t h, uint32_t c, void *a) {
    (void)h; (void)a;
    if (c == AOTX_UC_PROCESS_INIT && g_mock_fail_init) return AOTX_NTSTATUS_UNSUCCESSFUL;
    return AOTX_NTSTATUS_SUCCESS;
}
static void test_f3_dll_process_init(void) {
    w62_test_reset_dll_state(); g_mock_frees = 0;
    g_mock_fail_alloc = 1; g_mock_fail_prot = 0; g_mock_fail_init = 0;
    CHECK(ProcessInit() == AOTX_NTSTATUS_NO_MEMORY && w62_test_get_unix_handle() == 0 && w62_test_get_ret_page() == NULL);
    g_mock_fail_alloc = 0; g_mock_fail_prot = 1;
    CHECK(ProcessInit() == AOTX_NTSTATUS_ACCESS_DENIED && w62_test_get_unix_handle() == 0 && w62_test_get_ret_page() == NULL && g_mock_frees == 1);
    g_mock_fail_prot = 0; g_mock_fail_init = 1;
    CHECK(ProcessInit() == AOTX_NTSTATUS_UNSUCCESSFUL && w62_test_get_unix_handle() == 0 && w62_test_get_ret_page() == NULL && g_mock_frees == 2);
    CHECK(ProcessInit() == AOTX_NTSTATUS_UNSUCCESSFUL && w62_test_get_unix_handle() == 0 && g_mock_frees == 3);
    g_mock_fail_init = 0;
    CHECK(ProcessInit() == AOTX_NTSTATUS_SUCCESS && w62_test_get_unix_handle() == 0x55AAULL && w62_test_get_ret_page() != NULL);
    CHECK(*(uint8_t *)w62_test_get_ret_page() == 0xC3u);
    free(w62_test_get_ret_page()); w62_test_reset_dll_state();
}
#endif

#define W82B_ROUNDS 96
static uint32_t bank_switches;
static uint32_t w82b_switch_count(void) {
    struct aotx_w62_telemetry t;
    struct aotx_uc_telemetry_args a = {.out_ptr = (uintptr_t)&t};
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &a) == AOTX_NTSTATUS_SUCCESS);
    return t.jit_bank_switches;
}
struct w82b_jit_mt_ctx {
    uint64_t code_base, sse_va, deopt_va, smc_va, cross_va, victim;
    pthread_barrier_t phase;
    _Atomic uint64_t iters_ok;
};

/* add rax,imm8; ret. Revocation may also interrupt between ADD and RET. */
static bool w82b_run_add(uint64_t pc, uint64_t expect) {
    uint64_t stack[8] = {UINT64_C(0x700000900000)};
    struct aotx_w62_win64_ctx w = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=pc, .Rsp=(uintptr_t)stack};
    struct aotx_uc_simulate_args a = {.win_ctx_ptr=(uintptr_t)&w, .stop_rip=stack[0],
                                      .max_steps=8, .flags=AOTX_SIM_FLAG_NO_AOT};
    CHECK(uc_call(AOTX_UC_SIMULATE, &a) == AOTX_NTSTATUS_SUCCESS);
    if (a.stop_reason == AOTX_SIM_STOP_RETURN) { CHECK(w.Rax == expect); return true; }
    CHECK(a.stop_reason == AOTX_SIM_STOP_CALL_EC || (a.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          a.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION));
    return false;
}
static void *w82b_jit_mt_worker(void *raw) {
    struct w82b_jit_mt_ctx *mc = raw;
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = { .teb = (uintptr_t)&teb_tag, .jit_slots = 16u };
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
    uint8_t stack[4096];
    uint64_t stop_va = UINT64_C(0x700000900000);
    float fa[4] = {1.5f, 2.5f, 3.5f, 4.5f}, fb[4] = {0.5f, 1.5f, 2.5f, 3.5f}, fc[4] = {0};

    for (int r = 0; r < W82B_ROUNDS; ++r) {
        pthread_barrier_wait(&mc->phase); /* mapped */
        for (int n = 0; n < 8; ++n) {
            CHECK(w82b_run_add(mc->victim, 10));
            CHECK(w82b_run_add(mc->cross_va, (r & 1) ? 25 : 42));
            CHECK(w82b_run_add(mc->smc_va, (r & 1) ? 25 : 42));
        }
        pthread_barrier_wait(&mc->phase); /* patch between reader phases */
        pthread_barrier_wait(&mc->phase);
        for (int n = 0; n < 12; ++n) {
            (void)w82b_run_add(mc->victim, 10);
            CHECK(w82b_run_add(mc->cross_va, (r & 1) ? 42 : 25));
            CHECK(w82b_run_add(mc->smc_va, (r & 1) ? 42 : 25));
        }
        pthread_barrier_wait(&mc->phase); /* physically inaccessible */
        CHECK(!w82b_run_add(mc->victim, 10));
        pthread_barrier_wait(&mc->phase);
    }
    for (int it = 0; it < 48; ++it) {
        /* 1. Hot self-loop + call/ret block */
        uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = mc->code_base, .Rsp = rsp,
            .Rax = 0, .Rbx = 0xCAFEBABEULL, .Rcx = 20, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 10000, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN &&
              wc.Rax == 1475ULL && wc.Rbx == 0xCAFEBABEULL && wc.Rcx == 0ULL);

        /* 2. Hot SSE/SSE2 FP block */
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = mc->sse_va; wc.Rsp = rsp;
        wc.Rcx = (uintptr_t)fa; wc.Rdx = (uintptr_t)fb; wc.Rsi = (uintptr_t)fc; wc.EFlags = 0x202u;
        sim.win_ctx_ptr = (uintptr_t)&wc; sim.stop_rip = stop_va; sim.max_steps = 1000;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN &&
              (wc.Rax & 0xffu) == 1u && fc[0] == 1.0f && fc[1] == 4.0f && fc[2] == 6.0f && fc[3] == 8.0f);

        /* 3. Deopt on POPCNT */
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = mc->deopt_va; wc.Rsp = rsp;
        wc.Rax = 10; wc.Rbx = 20; wc.Rcx = 0xF0F055AAULL; wc.EFlags = 0x202u;
        sim.win_ctx_ptr = (uintptr_t)&wc; sim.stop_rip = stop_va; sim.max_steps = 1000;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN &&
              wc.Rax == 10ULL + 3ULL + 16ULL && wc.Rbx == 24ULL && wc.Rdx == 16ULL);
        atomic_fetch_add_explicit(&mc->iters_ok, 1ULL, memory_order_relaxed);
    }

    struct aotx_uc_thread_term_args tt = { .teb = (uintptr_t)&teb_tag };
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    return NULL;
}

static void *w82b_jit_mt_invalidator(void *raw) {
    struct w82b_jit_mt_ctx *mc = raw;
    size_t page = aotx_host_page_size();
    for (int r = 0; r < W82B_ROUNDS; ++r) {
        uint8_t *p = mmap(NULL, page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        CHECK(p != MAP_FAILED);
        memcpy(p, (const uint8_t[]){0x48,0x83,0xc0,10,0xc3}, 5);
        mc->victim = (uintptr_t)p;
        struct aotx_uc_register_module_args m = {.image_base=mc->victim, .image_size=page};
        CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &m) == AOTX_NTSTATUS_SUCCESS);
        pthread_barrier_wait(&mc->phase);
        pthread_barrier_wait(&mc->phase);
        /* No explicit flush for this RIP: force hash misses, fill the eight probe
         * slots with invalid entries and exercise bank reuse under contention. */
        /* Leave the first page intact. Invalidate only the second page. */
        ((uint8_t *)(uintptr_t)mc->cross_va)[5] = (r & 1) ? 42 : 25;
        struct aotx_uc_mem_args second = {.addr=mc->cross_va+5, .size=1};
        CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&second));
        ((uint8_t *)(uintptr_t)mc->smc_va)[3] = (r & 1) ? 42 : 25;
        pthread_barrier_wait(&mc->phase);
        struct aotx_uc_mem_args a = {.addr=mc->victim, .size=page, .prot_or_flags=AOTX_WIN_PAGE_NOACCESS};
        if (r & 1) {
            CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &a) == AOTX_NTSTATUS_SUCCESS);
            CHECK(munmap(p, page) == 0);
        } else {
            CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &a) == AOTX_NTSTATUS_SUCCESS);
            CHECK(mprotect(p, page, PROT_NONE) == 0);
        }
        struct aotx_uc_mem_args fl = {.addr=mc->code_base, .size=64};
        CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);
        pthread_barrier_wait(&mc->phase);
        pthread_barrier_wait(&mc->phase);
        if (!(r & 1)) {
            CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &a) == AOTX_NTSTATUS_SUCCESS);
            CHECK(munmap(p, page) == 0);
        }
    }
    return NULL;
}

/* W8-2b Block 3: Stage 1B W^X JIT hot compilation, SSE2, deopt, INV-3 faults, SMC, unmap, 8-thread TSan. */
static void test_w82b_stage1b_jit(uintptr_t teb) {
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, 2*page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ro_pg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *rw_pg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED && ro_pg != MAP_FAILED && rw_pg != MAP_FAILED);
    uint64_t ro_sentinel = 0x1122334455667788ULL;
    memcpy(ro_pg, &ro_sentinel, 8);
    CHECK(mprotect(ro_pg, page, PROT_READ) == 0);

    /* +0x000: Hot self-loop (push rbx; mov rbx,rcx; add rax,rcx; shl rbx,1; imul rdx,rbx,3;
     *         add rax,rdx; pop rbx; dec rcx; jne -24; call +0x100; ret) */
    static const uint8_t b_loop[] = {
        0x53, 0x48,0x89,0xcb, 0x48,0x01,0xc8, 0x48,0xc1,0xe3,0x01, 0x48,0x6b,0xd3,0x03,
        0x48,0x01,0xd0, 0x5b, 0x48,0xff,0xc9, 0x75,0xe8, 0xe8,0xe3,0x00,0x00,0x00, 0xc3
    };
    /* +0x100: add rax, 5; ret */
    static const uint8_t b_sub[] = { 0x48,0x83,0xc0,0x05, 0xc3 };
    /* +0x140: movups xmm0,[rcx]; movups xmm1,[rdx]; addps xmm0,xmm1; mulss xmm0,xmm1;
     *         ucomiss xmm0,xmm1; seta al; movups [rsi],xmm0; ret */
    static const uint8_t b_sse[] = {
        0x0f,0x10,0x01, 0x0f,0x10,0x0a, 0x0f,0x58,0xc1, 0xf3,0x0f,0x59,0xc1,
        0x0f,0x2e,0xc1, 0x0f,0x97,0xc0, 0x0f,0x11,0x06, 0xc3
    };
    /* +0x180: add rax,3; add rbx,4; popcnt rdx,rcx (deopt to S1A); add rax,rdx; ret */
    static const uint8_t b_deopt[] = {
        0x48,0x83,0xc0,0x03, 0x48,0x83,0xc3,0x04, 0xf3,0x48,0x0f,0xb8,0xd1, 0x48,0x01,0xd0, 0xc3
    };
    /* +0x1C0: INV-3 RMW fault test: add rax,7 (+0); add [rcx],rax (+4); add rbx,99 (+7); ret (+11) */
    static const uint8_t b_fault_rmw[] = {
        0x48,0x83,0xc0,0x07, 0x48,0x01,0x01, 0x48,0x83,0xc3,0x63, 0xc3
    };
    /* +0x1E0: INV-3 unmapped load test: add rax,1 (+0); mov rdx,[rcx] (+4); add rbx,1 (+7); ret (+11) */
    static const uint8_t b_fault_ld[] = {
        0x48,0x83,0xc0,0x01, 0x48,0x8b,0x11, 0x48,0x83,0xc3,0x01, 0xc3
    };
    /* +0x200: SMC target: add rax, 10; ret */
    static const uint8_t b_smc[] = { 0x48,0x83,0xc0,0x0a, 0xc3 };

    memcpy(code + 0x000, b_loop, sizeof(b_loop));
    memcpy(code + 0x100, b_sub, sizeof(b_sub));
    memcpy(code + 0x140, b_sse, sizeof(b_sse));
    memcpy(code + 0x180, b_deopt, sizeof(b_deopt));
    memcpy(code + 0x1c0, b_fault_rmw, sizeof(b_fault_rmw));
    memcpy(code + 0x240, b_fault_ld, sizeof(b_fault_ld)); /* cold S1A fault */
    memcpy(code + 0x1e0, b_fault_ld, sizeof(b_fault_ld));
    memcpy(code + 0x200, b_smc, sizeof(b_smc));

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = 2*page };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS && rm.mode == HODLL_STAGE1);

    struct aotx_w62_telemetry t0 = {0}, t1 = {0};
    struct aotx_uc_telemetry_args ta = { .out_ptr = (uintptr_t)&t0, .do_maps_scan = 1u };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS &&
          t0.maps_scan_ok == 1u && t0.aotx_wx_count == 0u && t0.total_wx_count == 0u);

    uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000900000);
    float fa[4] = {1.5f, 2.5f, 3.5f, 4.5f}, fb[4] = {0.5f, 1.5f, 2.5f, 3.5f}, fc[4] = {0};

    /* The threshold invocation must execute the whole block, not heat every suffix. */
    static const uint8_t gs_block[] = {
        0x65,0xff,0x01, 0x65,0x0f,0x94,0x41,4, 0x65,0xff,0x49,8, /* inc; setz; dec */
        0x0f,0x0d,0x08, 0x0f,0x18,0x00, /* prefetch invalid [rax] without touching it */
        0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0xc3
    };
    memcpy(code + 0x600, gs_block, sizeof(gs_block));
    for (unsigned i = 0; i < 6; ++i) {
        uint32_t data[3] = {UINT32_MAX, 0, 7};
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=(uintptr_t)(code+0x600),
            .Rsp=rsp, .Rcx=(uintptr_t)data-teb, .EFlags=0x203};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr=(uintptr_t)&wc, .stop_rip=stop_va, .max_steps=64};
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(!data[0] && data[1] == 1 && data[2] == 6 && (wc.EFlags & 1));
    }
    ta.out_ptr = (uintptr_t)&t1;
    CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &ta));
    CHECK(t1.jit_blocks_compiled == t0.jit_blocks_compiled + 1 && t1.jit_hits >= t0.jit_hits + 3);

    /* Each LOCK ends a compiled block, no instruction re-decode on that exit. */
    static const uint8_t rmw_block[] = {
        0xf0,0x83,0x01,3,       /* lock add [rcx],3 */
        0xf0,0x0f,0xc1,0x11,    /* lock xadd [rcx],edx */
        0xf0,0x0f,0xb1,0x19,    /* lock cmpxchg [rcx],ebx */
        0x0f,0xab,0x31,         /* bts [rcx],esi (-1) */
        0x0f,0xa3,0x31,0xc3     /* bt [rcx],esi; ret */
    };
    memcpy(code + 0x640, rmw_block, sizeof(rmw_block));
    uint64_t before_rmw = t1.jit_blocks_compiled;
    for (unsigned i = 0; i < 8; ++i) {
        uint32_t data[2] = {0, 2};
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=(uintptr_t)(code+0x640),
            .Rsp=rsp, .Rcx=(uintptr_t)(data+1), .Rdx=4, .Rax=(i & 1) ? 9 : 0, .Rbx=42, .Rsi=UINT32_MAX};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr=(uintptr_t)&wc, .stop_rip=stop_va, .max_steps=64};
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(data[0] == 0x80000000u && data[1] == ((i & 1) ? 42u : 9u));
        CHECK(wc.Rdx == 5 && wc.Rax == 9 && (wc.EFlags & 1) && !!(wc.EFlags & 64) == (i & 1));
    }
    CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &ta) && t1.jit_blocks_compiled == before_rmw + 4);

    /* LOCK XADD byte [rcx],ah; LOCK CMPXCHG byte [rcx],r8b.
     * Warm each site, vary both operands and compare all arithmetic flags. */
    memcpy(code+0x660, "\xf0\x0f\xc0\x21\xc3", 5);
    memcpy(code+0x670, "\xf0\x44\x0f\xb0\x01\xc3", 6);
    for (unsigned cas = 0; cas < 2; ++cas) for (unsigned i = 0; i < 256; ++i) {
        uint8_t x = i, y = (i & 3) ? (uint8_t)(i * 13 + 1) : x;
        uint8_t r = cas ? x - y : x + y, data[] = {42, y, 77};
        uint64_t high = 0x76543210ab000000ULL | (cas ? 0x4200 : 0x42);
        unsigned shift = cas ? 0 : 8;
        struct aotx_w62_win64_ctx w = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=(uintptr_t)(code+0x660+cas*16),
            .Rsp=rsp, .Rcx=(uintptr_t)(data+1), .Rax=high | (x << shift), .R8=0x456789ab, .EFlags=0x202};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr=(uintptr_t)&w, .stop_rip=stop_va, .max_steps=64};
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        unsigned flags = (cas ? x < y : x + y > 255) | (!__builtin_parity(r) << 2) |
            ((x ^ y ^ r) & 16) | (!r << 6) | (r & 128) | (((cas ? x ^ y : ~(x ^ y)) & (x ^ r) & 128) << 4);
        CHECK((w.EFlags & 0x8d5) == flags && w.Rax == (high | (y << shift)) && w.R8 == 0x456789ab);
        CHECK(data[0] == 42 && data[1] == (cas ? (x == y ? 0xab : y) : r) && data[2] == 77);
    }

    /* BTS on a read-only page: CF must still be the pre-instruction value. */
    memcpy(code + 0x680, (const uint8_t[]){0x0f,0xba,0x29,3,0xcc}, 5);
    for (unsigned i = 0; i < 7; ++i) {
        struct aotx_w62_win64_ctx wc = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=(uintptr_t)(code+0x680),
            .Rcx=(uintptr_t)(i == 6 ? ro_pg : rw_pg), .EFlags=0x202};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr=(uintptr_t)&wc, .stop_rip=wc.Rip+4, .max_steps=2};
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim));
        if (i == 6) CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION && sim.fault_va == (uintptr_t)ro_pg &&
                          wc.Rip == (uintptr_t)(code+0x680) && !(wc.EFlags & 1));
        else CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN);
    }
    /* SHL word [rcx],1: even a successful load cannot commit flags before the store. */
    memcpy(code + 0x690, (const uint8_t[]){0x66,0xc1,0x21,1,0xcc}, 5);
    for (unsigned i = 0; i < 7; ++i) {
        struct aotx_w62_win64_ctx wc = {.ContextFlags=AOTX_W62_CTX_FULL, .Rip=(uintptr_t)(code+0x690),
            .Rcx=(uintptr_t)(i == 6 ? ro_pg : rw_pg), .EFlags=0xad7};
        struct aotx_uc_simulate_args sim = {.win_ctx_ptr=(uintptr_t)&wc, .stop_rip=wc.Rip+4, .max_steps=2};
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim));
        if (i == 6) CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION && sim.fault_va == (uintptr_t)ro_pg &&
                          wc.Rip == (uintptr_t)(code+0x690) && wc.EFlags == 0xad7);
        else CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN);
    }
    uint8_t *edge = mmap(NULL, 2 * page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(edge != MAP_FAILED && !mprotect(edge + page, page, PROT_NONE));
    edge[page-1] = 0x90; /* profiling a single-byte NOP cannot peek at the next page */
    struct aotx_uc_register_module_args edge_mod = {.image_base=(uintptr_t)edge, .image_size=page};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE, &edge_mod));
    struct aotx_w62_win64_ctx edge_ctx = {.ContextFlags=AOTX_W62_CTX_FULL};
    check_step(&edge_ctx, edge + page - 1, 1, false);
    struct aotx_uc_mem_args edge_unmap = {.addr=(uintptr_t)edge, .size=page};
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP, &edge_unmap) && !munmap(edge, 2 * page));

    /* 1. Warm up hot loop, SSE2, and deopt blocks past hot_threshold so they compile & hit JIT. */
    for (int i = 0; i < 12; ++i) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x000), .Rsp = rsp,
            .Rax = 0, .Rbx = 0x12345678ULL, .Rcx = 20, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 10000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 1475ULL && wc.Rbx == 0x12345678ULL);

        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x140); wc.Rsp = rsp;
        wc.Rcx = (uintptr_t)fa; wc.Rdx = (uintptr_t)fb; wc.Rsi = (uintptr_t)fc; wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && (wc.Rax & 0xffu) == 1u &&
              fc[0] == 1.0f && fc[1] == 4.0f && fc[2] == 6.0f && fc[3] == 8.0f);

        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x180); wc.Rsp = rsp;
        wc.Rax = 10; wc.Rbx = 20; wc.Rcx = 0xF0F055AAULL; wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 29ULL && wc.Rbx == 24ULL && wc.Rdx == 16ULL);
    }

    ta.out_ptr = (uintptr_t)&t1;
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(t1.jit_blocks_compiled > t0.jit_blocks_compiled && t1.jit_hits > t0.jit_hits);
    CHECK(t1.maps_scan_ok == 1u && t1.aotx_wx_count == 0u && t1.total_wx_count == 0u);

    /* 2. Precise fault INV-3 inside compiled JIT block (PROT_READ RMW + unmapped load). */
    for (int i = 0; i < 8; ++i) {
        uint64_t val = 100ULL;
        memcpy(rw_pg, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x1c0), .Rsp = rsp,
            .Rax = 10, .Rbx = 50, .Rcx = (uintptr_t)rw_pg, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 1000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 17ULL && wc.Rbx == 149ULL);
        memcpy(&val, rw_pg, 8);
        CHECK(val == 117ULL);
    }
    {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x1c0), .Rsp = rsp,
            .Rax = 10, .Rbx = 50, .Rcx = (uintptr_t)ro_pg, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 1000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
              sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
              wc.Rip == (uintptr_t)(code + 0x1c4) && sim.fault_va == (uintptr_t)ro_pg &&
              wc.Rax == 17ULL && wc.Rbx == 50ULL && (wc.EFlags & 0x08D5U) == 0x0014U);
        uint64_t check_ro = 0; memcpy(&check_ro, ro_pg, 8);
        CHECK(check_ro == ro_sentinel);
    }
    for (int i = 0; i < 8; ++i) {
        uint64_t val = 0xABCDULL;
        memcpy(rw_pg, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x1e0), .Rsp = rsp,
            .Rax = 10, .Rbx = 50, .Rcx = (uintptr_t)rw_pg, .Rdx = 0x99ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 1000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 11ULL && wc.Rdx == 0xABCDULL && wc.Rbx == 51ULL);
    }
    {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x1e0), .Rsp = rsp,
            .Rax = 10, .Rbx = 50, .Rcx = 0x1000ULL, .Rdx = 0x99ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 1000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
              sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
              wc.Rip == (uintptr_t)(code + 0x1e4) && sim.fault_va == 0x1000 && wc.Rax == 11ULL && wc.Rdx == 0x99ULL && wc.Rbx == 50ULL);
    }

    /* Even a first-entry miss must preserve the load RIP and report the operand VA. */
    {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x240), .Rsp = rsp,
            .Rax = 10, .Rbx = 50, .Rcx = 0x1000ULL, .Rdx = 0x99ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 1000, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
              sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
              sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
              wc.Rip == (uintptr_t)(code + 0x244) && sim.fault_va == 0x1000 && wc.Rax == 11ULL && wc.Rdx == 0x99ULL && wc.Rbx == 50ULL);
    }

    /* 3. SMC invalidation: implicit (no FLUSH_ICACHE) and explicit (FLUSH_ICACHE). */
    for (int i = 0; i < 8; ++i) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x200),
                                         .Rsp = rsp, .Rax = 100, .EFlags = 0x202u };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 100, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && wc.Rax == 110ULL);
    }
    code[0x203] = 0x19u; /* Implicit SMC: +10 -> +25 without FLUSH_ICACHE */
    for (int i = 0; i < 8; ++i) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x200),
                                         .Rsp = rsp, .Rax = 100, .EFlags = 0x202u };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 100, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && wc.Rax == 125ULL);
    }
    code[0x203] = 0x2au; /* Explicit SMC: +25 -> +42 with FLUSH_ICACHE */
    struct aotx_uc_mem_args fl = { .addr = (uintptr_t)(code + 0x200), .size = 16u };
    CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);
    for (int i = 0; i < 8; ++i) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x200),
                                         .Rsp = rsp, .Rax = 100, .EFlags = 0x202u };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 100, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && wc.Rax == 142ULL);
    }

    /* 4. DLL protect & unmap invalidation. */
    uint8_t *dll = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(dll != MAP_FAILED);
    memcpy(dll, b_smc, sizeof(b_smc));
    struct aotx_uc_register_module_args drm = { .image_base = (uintptr_t)dll, .image_size = page };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &drm) == AOTX_NTSTATUS_SUCCESS);
    for (int i = 0; i < 8; ++i) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)dll,
                                         .Rsp = rsp, .Rax = 5, .EFlags = 0x202u };
        struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                             .max_steps = 100, .flags = AOTX_SIM_FLAG_NO_AOT };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && wc.Rax == 15ULL);
    }
    struct aotx_uc_mem_args dprot = { .addr = (uintptr_t)dll, .size = page, .prot_or_flags = AOTX_WIN_PAGE_READWRITE };
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &dprot) == AOTX_NTSTATUS_SUCCESS);
    dprot.prot_or_flags = AOTX_WIN_PAGE_NOACCESS;
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &dprot) == AOTX_NTSTATUS_SUCCESS);
    CHECK(!w82b_run_add((uintptr_t)dll, 10)); /* pre-hook: still physically readable */
    dprot.prot_or_flags = AOTX_WIN_PAGE_EXECUTE_READ;
    CHECK(uc_call(AOTX_UC_NOTIFY_PROTECT, &dprot) == AOTX_NTSTATUS_SUCCESS);
    CHECK(w82b_run_add((uintptr_t)dll, 10));
    struct aotx_uc_mem_args dun = { .addr = (uintptr_t)dll, .size = page };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &dun) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(dll, page) == 0);

    /* 4b. Direct block chaining, invalidation unlinking, cycle budget limit, chained INV-3 fault. */
    {
        /* +0x240 (A): add rax,1; jmp +0x280 */
        static const uint8_t b_ch_a[]  = { 0x48,0x83,0xc0,0x01, 0xe9,0x37,0x00,0x00,0x00 };
        /* +0x280 (B): add rax,2; test rcx,rcx; je +0x2c0; (+0x289 B_nt): add rax,10; ret */
        static const uint8_t b_ch_b[]  = { 0x48,0x83,0xc0,0x02, 0x48,0x85,0xc9, 0x74,0x37, 0x48,0x83,0xc0,0x0a, 0xc3 };
        /* +0x2c0 (C): add rax,20; ret */
        static const uint8_t b_ch_c[]  = { 0x48,0x83,0xc0,0x14, 0xc3 };
        /* +0x300 (X): add rax,1; jmp +0x320; +0x320 (Y): add rax,1; jmp +0x300 */
        static const uint8_t b_cyc_x[] = { 0x48,0x83,0xc0,0x01, 0xeb,0x1a };
        static const uint8_t b_cyc_y[] = { 0x48,0x83,0xc0,0x01, 0xeb,0xda };
        /* +0x340 (F1): add rax,3; jmp +0x360; +0x360 (F2): add rax,4; mov rdx,[rcx]; add rbx,7; ret */
        static const uint8_t b_cf1[]   = { 0x48,0x83,0xc0,0x03, 0xeb,0x1a };
        static const uint8_t b_cf2[]   = { 0x48,0x83,0xc0,0x04, 0x48,0x8b,0x11, 0x48,0x83,0xc3,0x07, 0xc3 };

        memcpy(code + 0x240, b_ch_a, sizeof(b_ch_a));
        memcpy(code + 0x280, b_ch_b, sizeof(b_ch_b));
        memcpy(code + 0x2c0, b_ch_c, sizeof(b_ch_c));
        memcpy(code + 0x300, b_cyc_x, sizeof(b_cyc_x));
        memcpy(code + 0x320, b_cyc_y, sizeof(b_cyc_y));
        memcpy(code + 0x340, b_cf1, sizeof(b_cf1));
        memcpy(code + 0x360, b_cf2, sizeof(b_cf2));

        /* Warm up both taken (A->B->C) and not-taken (A->B->B_nt) chains so all exits link. */
        for (int i = 0; i < 12; ++i) {
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x240),
                                             .Rsp = rsp, .Rax = 100, .Rcx = (uint64_t)(i & 1), .EFlags = 0x202u };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 200, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_RETURN &&
                  wc.Rax == ((i & 1) ? 113ULL : 123ULL));
        }
        /* Patch ONLY Block C (+20 -> +99) and flush ONLY Block C: Block B's chained branch MUST unlink! */
        code[0x2c3] = 0x63u;
        struct aotx_uc_mem_args fl_c = { .addr = (uintptr_t)(code + 0x2c0), .size = 16u };
        CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl_c) == AOTX_NTSTATUS_SUCCESS);
        for (int i = 0; i < 10; ++i) {
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x240),
                                             .Rsp = rsp, .Rax = 100, .Rcx = 0, .EFlags = 0x202u };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 200, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 202ULL);
        }
        /* Chained 2-block cycle X <-> Y must respect exact max_steps budget without hanging. */
        for (int i = 0; i < 10; ++i) {
            struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x300),
                                             .Rsp = rsp, .Rax = 0, .EFlags = 0x202u };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 40, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_STEP_LIMIT &&
                  sim.executed_steps == 40ULL && wc.Rax == 20ULL);
        }
        /* Precise INV-3/INV-4 fault inside 2nd directly-chained block F2 (entered via F1). */
        for (int i = 0; i < 10; ++i) {
            uint64_t val = 0xFEEDFACEULL;
            memcpy(rw_pg, &val, 8);
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x340),
                                             .Rsp = rsp, .Rax = 10, .Rbx = 20, .Rcx = (uintptr_t)rw_pg, .EFlags = 0x202u };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 200, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_RETURN &&
                  wc.Rax == 17ULL && wc.Rbx == 27ULL && wc.Rdx == 0xFEEDFACEULL);
        }
        {
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = { .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x340),
                                             .Rsp = rsp, .Rax = 10, .Rbx = 20, .Rcx = 0x1000ULL, .Rdx = 0x55ULL, .EFlags = 0x202u };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 200, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
                  sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
                  wc.Rip == (uintptr_t)(code + 0x364) && wc.Rax == 17ULL && wc.Rbx == 20ULL && wc.Rdx == 0x55ULL);
        }
    }

    /* 4c. Stage 1B JIT TOP-20 opcodes: 16-bit ALU/SBB/MOV, high-8-bit, D3/C1 shifts/rotates,
     * BSF/BSR, mem INC/DEC, and 128-bit NEON (PSHUFB/PADD/PUNPCK/PINSR/PEXTR/PCMPEQ/PSRL). */
    {
        /* +0x3c0: 16-bit ops:
         *   66 83 c0 05      add ax, 5          (0xFFFF + 5 -> 0x0004, CF=1, upper 48b preserved)
         *   66 1b d8         sbb bx, ax         (0x0010 - 0x0004 - 1 = 0x000B, CF=0)
         *   66 2b da         sub bx, dx         (0x000B - 0x0003 = 0x0008)
         *   66 39 d8         cmp ax, bx         (4 - 8 -> CF=1, SF=1)
         *   0f 92 c6         setb sil           (sil = 1)
         *   66 89 19         mov [rcx], bx      ([rcx] = 0x0008)
         *   66 85 db         test bx, bx        (ZF=0)
         *   0f 95 c7         setne dil          (dil = 1)
         *   c3               ret */
        static const uint8_t b_op16[] = {
            0x66,0x83,0xc0,0x05, 0x66,0x1b,0xd8, 0x66,0x2b,0xda, 0x66,0x39,0xd8,
            0x40,0x0f,0x92,0xc6, 0x66,0x89,0x19, 0x66,0x85,0xdb, 0x40,0x0f,0x95,0xc7, 0xc3
        };
        /* +0x400: High-8-bit + 8-bit ALU:
         *   88 21            mov [rcx], ah      ([rcx] = 0xAB)
         *   8a 39            mov bh, [rcx]      (bh = 0xAB -> rbx[15:8]=0xAB, others kept)
         *   32 da            xor bl, dl         (bl = 0x55 ^ 0x0F = 0x5A)
         *   0f b6 c4         movzx eax, ah      (eax = 0xAB)
         *   c3               ret */
        static const uint8_t b_hi8[] = {
            0x88,0x21, 0x8a,0x39, 0x32,0xda, 0x0f,0xb6,0xc4, 0xc3
        };
        /* +0x440: Shifts/rotates/BSF/BSR/mem INC/DEC:
         *   d3 e8            shr eax, cl        (0x80000010 >> 4 = 0x08000001)
         *   c1 c3 04         rol ebx, 4         (0x12345678 rol 4 = 0x23456781)
         *   c1 ce 01         ror esi, 1         (0x80000001 ror 1 = 0xC0000000, CF=1, OF=0)
         *   44 0f bd c7      bsr r8d, edi       (0x00100100 -> r8d = 20)
         *   44 0f bc cf      bsf r9d, edi       (0x00100100 -> r9d = 8)
         *   ff 02            inc dword [rdx]    (10 -> 11)
         *   ff 02            inc dword [rdx]    (11 -> 12)
         *   ff 0a            dec dword [rdx]    (12 -> 11)
         *   c3               ret */
        static const uint8_t b_bits[] = {
            0xd3,0xe8, 0xc1,0xc3,0x04, 0xc1,0xce,0x01,
            0x44,0x0f,0xbd,0xc7, 0x44,0x0f,0xbc,0xcf,
            0xff,0x02, 0xff,0x02, 0xff,0x0a, 0xc3
        };
        /* +0x480: 128-bit integer NEON:
         *   66 0f 38 00 c1   pshufb xmm0, xmm1
         *   66 0f fc c2      paddb xmm0, xmm2
         *   66 0f 60 c3      punpcklbw xmm0, xmm3
         *   66 0f 3a 22 c0 03 pinsrd xmm0, eax, 3
         *   66 0f 3a 16 c2 03 pextrd edx, xmm0, 3
         *   66 0f 72 d0 04   psrld xmm0, 4
         *   c3               ret */
        static const uint8_t b_neon[] = {
            0x66,0x0f,0x38,0x00,0xc1, 0x66,0x0f,0xfc,0xc2, 0x66,0x0f,0x60,0xc3,
            0x66,0x0f,0x3a,0x22,0xc0,0x03, 0x66,0x0f,0x3a,0x16,0xc2,0x03,
            0x66,0x0f,0x72,0xd0,0x04, 0xc3
        };
        /* +0x4c0: TLD/Lushfoil Round 3 TOP-20 opcodes:
         *   0f 0d 09         prefetchw [rcx]
         *   0f ab d0         bts eax, edx        (eax=1, edx=4 -> eax=0x11, CF=0)
         *   0f ba e0 04      bt eax, 4           (CF=1)
         *   0f 92 c3         setb bl             (bl=1)
         *   66 ff 01         inc word [rcx]      (0x00FF -> 0x0100)
         *   f6 d7            not dil             (0x0F -> 0xF0)
         *   c0 ee 02         shr dh, 2           (0x40 -> 0x10)
         *   0f 5b c0         cvtdq2ps xmm0, xmm0
         *   66 0f 70 c0 1b   pshufd xmm0, xmm0, 0x1b (reverse 4 lanes)
         *   f3 0f 2a c8      cvtsi2ss xmm1, eax  (17 -> 17.0f)
         *   c3               ret */
        static const uint8_t b_r3[] = {
            0x0f,0x0d,0x09, 0x0f,0xab,0xd0, 0x0f,0xba,0xe0,0x04, 0x0f,0x92,0xc3,
            0x66,0xff,0x01, 0x40,0xf6,0xd7, 0xc0,0xee,0x02,
            0x0f,0x5b,0xc0, 0x66,0x0f,0x70,0xc0,0x1b, 0xf3,0x0f,0x2a,0xc8, 0xc3
        };
        memcpy(code + 0x3c0, b_op16, sizeof(b_op16));
        memcpy(code + 0x400, b_hi8,  sizeof(b_hi8));
        memcpy(code + 0x440, b_bits, sizeof(b_bits));
        memcpy(code + 0x480, b_neon, sizeof(b_neon));
        memcpy(code + 0x4c0, b_r3,   sizeof(b_r3));

        struct aotx_w62_telemetry tb = {0}, te = {0};
        for (int i = 0; i < 8; ++i) {
            if (i == 4) { ta.out_ptr = (uintptr_t)&tb; CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS); }
            uint32_t mval = 0;
            memcpy(rw_pg, &mval, 4);
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            struct aotx_w62_win64_ctx wc = {
                .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x3c0), .Rsp = rsp,
                .Rax = 0x112233445566FFFFULL, .Rbx = 0xAABBCCDDEEFF0010ULL,
                .Rcx = (uintptr_t)rw_pg, .Rdx = 3ULL, .Rsi = 0, .Rdi = 0, .EFlags = 0x202u
            };
            struct aotx_uc_simulate_args sim = { .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                                                 .max_steps = 100, .flags = AOTX_SIM_FLAG_NO_AOT };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
            uint16_t stored16 = 0; memcpy(&stored16, rw_pg, 2);
            CHECK(wc.Rax == 0x1122334455660004ULL && wc.Rbx == 0xAABBCCDDEEFF0008ULL &&
                  stored16 == 0x0008u && wc.Rsi == 1ULL && wc.Rdi == 1ULL);

            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x400); wc.Rsp = rsp;
            wc.Rax = 0x1234AB00ULL; wc.Rbx = 0x77770055ULL; wc.Rcx = (uintptr_t)rw_pg; wc.Rdx = 0x0FULL; wc.EFlags = 0x202u;
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
            CHECK(rw_pg[0] == 0xABu && wc.Rbx == 0x7777AB5AULL && wc.Rax == 0xABULL);

            uint32_t cnt32 = 10u; memcpy(rw_pg, &cnt32, 4);
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x440); wc.Rsp = rsp;
            wc.Rax = 0x80000010ULL; wc.Rbx = 0x12345678ULL; wc.Rcx = 4ULL; wc.Rdx = (uintptr_t)rw_pg;
            wc.Rsi = 0x80000001ULL; wc.Rdi = 0x00100100ULL; wc.EFlags = 0x202u;
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
            memcpy(&cnt32, rw_pg, 4);
            CHECK(wc.Rax == 0x08000001ULL && wc.Rbx == 0x23456781ULL && wc.Rsi == 0xC0000000ULL &&
                  wc.R8 == 20ULL && wc.R9 == 8ULL && cnt32 == 11u);

            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x480); wc.Rsp = rsp;
            wc.Rax = 0xCAFEBABEULL; wc.EFlags = 0x202u;
            uint8_t x0[16] = {10,20,30,40,50,60,70,80, 1,2,3,4,5,6,7,8};
            uint8_t x1[16] = {3, 0x80, 1, 0, 0x81, 2, 0, 0, 0,0,0,0,0,0,0,0};
            uint8_t x2[16] = {1, 2, 3, 4, 5, 6, 7, 8, 0,0,0,0,0,0,0,0};
            uint8_t x3[16] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0,0,0,0,0,0,0,0};
            memcpy(wc.Xmm[0], x0, 16); memcpy(wc.Xmm[1], x1, 16);
            memcpy(wc.Xmm[2], x2, 16); memcpy(wc.Xmm[3], x3, 16);
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
            uint32_t out_d[4]; memcpy(out_d, wc.Xmm[0], 16);
            /* pshufb -> [40,0,20,10,...]; paddb -> [41,2,23,14,...]; punpcklbw -> [41,AA,2,BB, 23,CC,14,DD, ...];
             * pinsrd lane3 = 0xCAFEBABE; pextrd edx = 0xCAFEBABE; psrld 4 -> lane3 = 0x0CAFEBAB */
            CHECK(wc.Rdx == 0xCAFEBABEULL && out_d[3] == 0x0CAFEBABu &&
                  out_d[0] == ((0xBB02AA29u) >> 4));

            uint16_t m16 = 0x00FFu; memcpy(rw_pg, &m16, 2);
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x4c0); wc.Rsp = rsp;
            wc.Rax = 1ULL; wc.Rbx = 0ULL; wc.Rcx = (uintptr_t)rw_pg; wc.Rdx = 0x4004ULL;
            wc.Rdi = 0x1234000FULL; wc.EFlags = 0x202u;
            int32_t i4[4] = {1, -2, 3, 4}; memcpy(wc.Xmm[0], i4, 16);
            float f1[4] = {0.0f, 2.5f, -3.5f, 4.5f}; memcpy(wc.Xmm[1], f1, 16);
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
            memcpy(&m16, rw_pg, 2);
            float out_f0[4], out_f1[4];
            memcpy(out_f0, wc.Xmm[0], 16); memcpy(out_f1, wc.Xmm[1], 16);
            CHECK(wc.Rax == 0x11ULL && wc.Rbx == 1ULL && m16 == 0x0100u &&
                  wc.Rdi == 0x123400F0ULL && wc.Rdx == 0x1004ULL &&
                  out_f0[0] == 4.0f && out_f0[1] == 3.0f && out_f0[2] == -2.0f && out_f0[3] == 1.0f &&
                  out_f1[0] == 17.0f && out_f1[1] == 2.5f && out_f1[2] == -3.5f && out_f1[3] == 4.5f);
        }
        ta.out_ptr = (uintptr_t)&te;
        CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
#if defined(__aarch64__)
        /* After warmup (i>=4), all 5 blocks must run 100% in Stage 1B JIT with 0 Stage 1A steps! */
        CHECK(te.stage1_steps == tb.stage1_steps);
#endif
    }

    /* 5. 8-thread concurrent TSan stress test (7 workers + 1 SMC invalidator). */
    /* XOR EAX,EAX | ADD RAX,imm8; RET (two different x86 pages). */
    memcpy(code+page-2,(uint8_t[]){0x31,0xc0,0x48,0x83,0xc0,42,0xc3},7);
    struct w82b_jit_mt_ctx mc = {
        .cross_va = (uintptr_t)(code + page - 2),
        .code_base = (uintptr_t)(code + 0x000), .sse_va = (uintptr_t)(code + 0x140),
        .deopt_va = (uintptr_t)(code + 0x180), .smc_va = (uintptr_t)(code + 0x200),
        .iters_ok = 0
    };
    uint32_t before = w82b_switch_count();
    CHECK(pthread_barrier_init(&mc.phase, NULL, 8) == 0);
    pthread_t th[7], inv;
    for (int i = 0; i < 7; ++i) CHECK(pthread_create(&th[i], NULL, w82b_jit_mt_worker, &mc) == 0);
    CHECK(pthread_create(&inv, NULL, w82b_jit_mt_invalidator, &mc) == 0);
    for (int i = 0; i < 7; ++i) CHECK(pthread_join(th[i], NULL) == 0);
    CHECK(pthread_join(inv, NULL) == 0 && pthread_barrier_destroy(&mc.phase) == 0);
    bank_switches = w82b_switch_count() - before;
    CHECK(bank_switches >= 2);
    CHECK(atomic_load_explicit(&mc.iters_ok, memory_order_acquire) == 7ULL * 48ULL);

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = 2*page };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, 2*page) == 0 && munmap(ro_pg, page) == 0 && munmap(rw_pg, page) == 0);
}

static uint64_t query_tel_u64(const char *key) {
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&tel, .write_json_path_ptr = (uintptr_t)g_tel_path, .do_maps_scan = 1u
    };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(tel.maps_scan_ok == 1u && tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
    size_t jlen = 0;
    uint8_t *jdata = read_all(g_tel_path, &jlen);
    char *buf = malloc(jlen + 1u);
    CHECK(buf != NULL);
    memcpy(buf, jdata, jlen);
    buf[jlen] = '\0';
    free(jdata);
    char pat[96];
    int pn = snprintf(pat, sizeof(pat), "\"%s\":", key);
    CHECK(pn > 0 && (size_t)pn < sizeof(pat));
    const char *p = strstr(buf, pat);
    CHECK(p != NULL);
    p += (size_t)pn;
    char *ep = NULL;
    unsigned long long v = strtoull(p, &ep, 10);
    CHECK(ep && ep > p);
    free(buf);
    return (uint64_t)v;
}

static void run_guest_to_stop(struct aotx_w62_win64_ctx *wc, uint64_t stop_va, uint64_t slice_steps) {
    for (unsigned slices = 0; slices < 4000u; ++slices) {
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)wc, .stop_rip = stop_va,
            .max_steps = slice_steps, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (sim.stop_reason == AOTX_SIM_STOP_RETURN) return;
        CHECK(sim.stop_reason == AOTX_SIM_STOP_STEP_LIMIT);
        sched_yield();
    }
    CHECK(0 && "run_guest_to_stop timeout");
}

/* Shared message-passing state for Scalar TSO (LDAPR/STLR + LDAPUR/STLUR + S1A acq/rel). */
struct w82b_tso_state {
    _Alignas(64) uint64_t payload0; /* +0x00: zero-offset (LDAPR/STLR) */
    uint64_t payload1;              /* +0x08: small signed offset (LDAPUR/STLUR) */
    uint8_t _pad0[48];
    uint64_t seq;                   /* +0x40: release publish / acquire observe */
    uint8_t _pad1[56];
    uint64_t ack;                   /* +0x80: separate cache line, disp32=+128 (in -256..+255) */
    uint8_t _pad2[56];
};
_Static_assert(offsetof(struct w82b_tso_state, payload0) == 0x00, "tso payload0");
_Static_assert(offsetof(struct w82b_tso_state, payload1) == 0x08, "tso payload1");
_Static_assert(offsetof(struct w82b_tso_state, seq)      == 0x40, "tso seq");
_Static_assert(offsetof(struct w82b_tso_state, ack)      == 0x80, "tso ack");

#define W82B_TSO_MAGIC UINT64_C(0x55AA33CC771199EE)
#define W82B_TSO_S1A_SLOTS 96u

struct w82b_tso_mt_shared {
    struct w82b_tso_state *st;
    uint64_t prod_jit_va;
    uint64_t cons_jit_va;
    uint64_t prod_s1a_base;
    uint64_t cons_s1a_base;
    uint64_t jit_rounds;
    uint64_t s1a_rounds;
    pthread_barrier_t bar;
};

struct w82b_tso_mt_role {
    struct w82b_tso_mt_shared *s;
    int is_consumer;
};

static void *w82b_tso_thread_fn(void *raw) {
    struct w82b_tso_mt_role *role = raw;
    struct w82b_tso_mt_shared *a = role->s;
    int is_consumer = role->is_consumer;
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = { .teb = (uintptr_t)&teb_tag, .jit_slots = 16u };
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);

    _Alignas(16) uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000910000);

    /* Phase 1: JIT <-> JIT message passing (STLR/STLUR <-> LDAPR/LDAPUR). */
    pthread_barrier_wait(&a->bar);
    memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
    struct aotx_w62_win64_ctx wc = {
        .ContextFlags = AOTX_W62_CTX_FULL,
        .Rip = is_consumer ? a->cons_jit_va : a->prod_jit_va,
        .Rsp = rsp, .Rcx = (uintptr_t)a->st,
        .Rdx = 1ULL, .Rsi = a->jit_rounds, .R11 = W82B_TSO_MAGIC, .EFlags = 0x202u
    };
    run_guest_to_stop(&wc, stop_va, 200000ULL);
    if (is_consumer) CHECK(wc.Rax == 0ULL);

    /* Phase 2: Producer in JIT -> Consumer in Stage 1A (unique S1A slots, hits==1 < hot_threshold). */
    pthread_barrier_wait(&a->bar);
    uint64_t p2_start = a->jit_rounds + 1ULL;
    uint64_t p2_end = a->jit_rounds + a->s1a_rounds;
    if (!is_consumer) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = a->prod_jit_va; wc.Rsp = rsp;
        wc.Rcx = (uintptr_t)a->st; wc.Rdx = p2_start; wc.Rsi = p2_end;
        wc.R11 = W82B_TSO_MAGIC; wc.EFlags = 0x202u;
        run_guest_to_stop(&wc, stop_va, 200000ULL);
    } else {
        for (uint64_t i = 0; i < a->s1a_rounds; ++i) {
            uint64_t k = p2_start + i;
            /* Relaxed poll provides NO acquire barrier; S1A slot's acquire load of seq must order payload loads. */
            while (__atomic_load_n(&a->st->seq, __ATOMIC_RELAXED) != k) sched_yield();
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL;
            wc.Rip = a->cons_s1a_base + i * 32ULL;
            wc.Rsp = rsp; wc.Rcx = (uintptr_t)a->st; wc.Rdx = k; wc.EFlags = 0x202u;
            struct aotx_uc_simulate_args sim = {
                .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
            };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_RETURN);
            uint64_t exp0 = (k << 32) ^ k ^ W82B_TSO_MAGIC;
            CHECK(wc.Rax == k && wc.R8 == exp0 && wc.R9 == ~exp0);
        }
    }

    /* Phase 3: Producer in Stage 1A -> Consumer in JIT (S1A release store -> JIT LDAPR/LDAPUR). */
    pthread_barrier_wait(&a->bar);
    uint64_t p3_start = p2_end + 1ULL;
    uint64_t p3_end = p2_end + a->s1a_rounds;
    if (is_consumer) {
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = a->cons_jit_va; wc.Rsp = rsp;
        wc.Rcx = (uintptr_t)a->st; wc.Rdx = p3_start; wc.Rsi = p3_end;
        wc.R11 = W82B_TSO_MAGIC; wc.EFlags = 0x202u;
        run_guest_to_stop(&wc, stop_va, 200000ULL);
        CHECK(wc.Rax == 0ULL);
    } else {
        for (uint64_t i = 0; i < a->s1a_rounds; ++i) {
            uint64_t k = p3_start + i;
            uint64_t v0 = (k << 32) ^ k ^ W82B_TSO_MAGIC;
            memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
            memset(&wc, 0, sizeof(wc));
            wc.ContextFlags = AOTX_W62_CTX_FULL;
            wc.Rip = a->prod_s1a_base + i * 32ULL;
            wc.Rsp = rsp; wc.Rcx = (uintptr_t)a->st; wc.Rdx = k;
            wc.R8 = v0; wc.R9 = ~v0; wc.EFlags = 0x202u;
            struct aotx_uc_simulate_args sim = {
                .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
            };
            CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                  sim.stop_reason == AOTX_SIM_STOP_RETURN);
            while (__atomic_load_n(&a->st->ack, __ATOMIC_ACQUIRE) != k) sched_yield();
        }
    }

    struct aotx_uc_thread_term_args tt = { .teb = (uintptr_t)&teb_tag };
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    return NULL;
}

/* Scalar TSO (LDAPR/STLR + LDAPUR/STLUR + S1A acq/rel) ordering & HWCAP detection test. */
static void test_w82b_scalar_tso_and_hwcap(bool is_live, uint64_t *lrcpc_out, uint64_t *ilrcpc_out) {
    uint64_t jit_lrcpc = query_tel_u64("jit_hwcap_lrcpc");
    uint64_t jit_ilrcpc = query_tel_u64("jit_hwcap_ilrcpc");
    if (lrcpc_out) *lrcpc_out = jit_lrcpc;
    if (ilrcpc_out) *ilrcpc_out = jit_ilrcpc;
#if defined(__aarch64__) && defined(__linux__)
    unsigned long hw = getauxval(AT_HWCAP);
    uint64_t exp_lrcpc = (hw & HWCAP_LRCPC) ? 1ULL : 0ULL;
    uint64_t exp_ilrcpc = (hw & HWCAP_ILRCPC) ? 1ULL : 0ULL;
    CHECK(jit_lrcpc == exp_lrcpc && jit_ilrcpc == exp_ilrcpc);
    if (is_live) {
        CHECK(jit_lrcpc == 1ULL && jit_ilrcpc == 1ULL);
    }
    fprintf(stderr, "w6_2_runner: arm64 HWCAP_LRCPC=%" PRIu64 " HWCAP_ILRCPC=%" PRIu64 " (auxv=0x%lx)\n",
            jit_lrcpc, jit_ilrcpc, hw);
#else
    (void)is_live;
    CHECK(jit_lrcpc == 0ULL && jit_ilrcpc == 0ULL);
#endif

    size_t page = aotx_host_page_size();
    size_t code_sz = page < 16384u ? 16384u : page;
    uint8_t *code = mmap(NULL, code_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);

    /* Producer JIT (+0x000): for k=rdx..rsi: write payload0([rcx]), payload1([rcx+8]), seq([rcx+0x40]); wait ack([rcx+0x80])==k. */
    static const uint8_t b_prod_jit[] = {
        0x49,0x89,0xd0,                         /* mov r8, rdx */
        0x49,0xc1,0xe0,0x20,                    /* shl r8, 32 */
        0x49,0x31,0xd0,                         /* xor r8, rdx */
        0x4d,0x31,0xd8,                         /* xor r8, r11 */
        0x4d,0x89,0xc1,                         /* mov r9, r8 */
        0x49,0xf7,0xd1,                         /* not r9 */
        0x4c,0x89,0x01,                         /* mov [rcx], r8 */
        0x4c,0x89,0x49,0x08,                    /* mov [rcx+8], r9 */
        0x48,0x89,0x51,0x40,                    /* mov [rcx+0x40], rdx */
        0x48,0x8b,0x81,0x80,0x00,0x00,0x00,     /* .wait_ack: mov rax, [rcx+0x80] */
        0x48,0x39,0xd0,                         /* cmp rax, rdx */
        0x75,0xf4,                              /* jne .wait_ack (-12) */
        0x48,0xff,0xc2,                         /* inc rdx */
        0x48,0x39,0xf2,                         /* cmp rdx, rsi */
        0x76,0xce,                              /* jbe 0x00 (-50) */
        0xc3                                    /* ret */
    };
    /* Consumer JIT (+0x080): for k=rdx..rsi: wait seq([rcx+0x40])==k; load payload0,1; store ack([rcx+0x80])=k; verify. */
    static const uint8_t b_cons_jit[] = {
        0x48,0x8b,0x41,0x40,                    /* .wait_seq: mov rax, [rcx+0x40] */
        0x48,0x39,0xd0,                         /* cmp rax, rdx */
        0x75,0xf7,                              /* jne .wait_seq (-9) */
        0x4c,0x8b,0x01,                         /* mov r8, [rcx] */
        0x4c,0x8b,0x49,0x08,                    /* mov r9, [rcx+8] */
        0x48,0x89,0x91,0x80,0x00,0x00,0x00,     /* mov [rcx+0x80], rdx */
        0x49,0x89,0xd2,                         /* mov r10, rdx */
        0x49,0xc1,0xe2,0x20,                    /* shl r10, 32 */
        0x49,0x31,0xd2,                         /* xor r10, rdx */
        0x4d,0x31,0xda,                         /* xor r10, r11 */
        0x4d,0x39,0xd0,                         /* cmp r8, r10 */
        0x75,0x13,                              /* jne .fail (+19) */
        0x49,0xf7,0xd2,                         /* not r10 */
        0x4d,0x39,0xd1,                         /* cmp r9, r10 */
        0x75,0x0b,                              /* jne .fail (+11) */
        0x48,0xff,0xc2,                         /* inc rdx */
        0x48,0x39,0xf2,                         /* cmp rdx, rsi */
        0x76,0xc7,                              /* jbe 0x00 (-57) */
        0x31,0xc0,                              /* xor eax, eax */
        0xc3,                                   /* ret */
        0x48,0x89,0xd0,                         /* .fail: mov rax, rdx */
        0xc3                                    /* ret */
    };
    /* Straight-line Stage 1A producer slot (15B, replicated at 32B stride so each slot executes once < hot_threshold). */
    static const uint8_t b_prod_s1a[] = {
        0x4c,0x89,0x01,                         /* mov [rcx], r8 */
        0x4c,0x89,0x49,0x08,                    /* mov [rcx+8], r9 */
        0x48,0x89,0x51,0x40,                    /* mov [rcx+0x40], rdx */
        0xc3                                    /* ret */
    };
    /* Straight-line Stage 1A consumer slot (19B, replicated at 32B stride so each slot executes once < hot_threshold). */
    static const uint8_t b_cons_s1a[] = {
        0x48,0x8b,0x41,0x40,                    /* mov rax, [rcx+0x40] */
        0x4c,0x8b,0x01,                         /* mov r8, [rcx] */
        0x4c,0x8b,0x49,0x08,                    /* mov r9, [rcx+8] */
        0x48,0x89,0x91,0x80,0x00,0x00,0x00,     /* mov [rcx+0x80], rdx */
        0xc3                                    /* ret */
    };

    memcpy(code + 0x000, b_prod_jit, sizeof(b_prod_jit));
    memcpy(code + 0x080, b_cons_jit, sizeof(b_cons_jit));
    for (unsigned i = 0; i < W82B_TSO_S1A_SLOTS; ++i) {
        memcpy(code + 0x200 + (size_t)i * 32u, b_prod_s1a, sizeof(b_prod_s1a));
        memcpy(code + 0x1000 + (size_t)i * 32u, b_cons_s1a, sizeof(b_cons_s1a));
    }

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = code_sz };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    struct w82b_tso_state st;
    memset(&st, 0, sizeof(st));
    struct aotx_w62_telemetry t0 = {0}, t1 = {0};
    struct aotx_uc_telemetry_args ta = { .out_ptr = (uintptr_t)&t0, .do_maps_scan = 1u };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);

    struct w82b_tso_mt_shared shared = {
        .st = &st,
        .prod_jit_va = (uintptr_t)(code + 0x000),
        .cons_jit_va = (uintptr_t)(code + 0x080),
        .prod_s1a_base = (uintptr_t)(code + 0x200),
        .cons_s1a_base = (uintptr_t)(code + 0x1000),
#if defined(__aarch64__)
        .jit_rounds = 12000ULL,
#else
        .jit_rounds = 1000ULL,
#endif
        .s1a_rounds = W82B_TSO_S1A_SLOTS
    };
    CHECK(pthread_barrier_init(&shared.bar, NULL, 2) == 0);
    struct w82b_tso_mt_role r_prod = { .s = &shared, .is_consumer = 0 };
    struct w82b_tso_mt_role r_cons = { .s = &shared, .is_consumer = 1 };
    pthread_t tp, tc;
    CHECK(pthread_create(&tp, NULL, w82b_tso_thread_fn, &r_prod) == 0);
    CHECK(pthread_create(&tc, NULL, w82b_tso_thread_fn, &r_cons) == 0);
    CHECK(pthread_join(tp, NULL) == 0 && pthread_join(tc, NULL) == 0);
    CHECK(pthread_barrier_destroy(&shared.bar) == 0);

    ta.out_ptr = (uintptr_t)&t1;
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(t1.jit_hits > t0.jit_hits && t1.stage1_steps > t0.stage1_steps);
    CHECK(t1.maps_scan_ok == 1u && t1.aotx_wx_count == 0u && t1.total_wx_count == 0u);
    uint64_t final_k = shared.jit_rounds + 2ULL * shared.s1a_rounds;
    CHECK(st.seq == final_k && st.ack == final_k);

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = code_sz };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, code_sz) == 0);
}

/* 16-byte boundary crossing unaligned 8-byte load/store (addr % 16 == 12):
 * Exercises BOTH zero-offset (LDAPR/STLR) and small signed offsets in -256..+255 (LDAPUR/STLUR),
 * verifying clean SIGBUS (BUS_ADRALN) -> W62_JIT_RC_DEOPT_S1A, exact 64-bit values, guard bytes,
 * XMM preservation, and architectural flags preservation. */
static void test_w82b_sigbus_16b_unaligned_deopt(uint64_t *sigbus_delta_out) {
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);

    /* +0x000: zero-offset 8B load (LDAPR X): sub rax,10; mov rdx,[rcx]; sete r8b; cmove r9,r10; add rbx,3; ret */
    static const uint8_t b_ld0[] = {
        0x48,0x83,0xe8,0x0a, 0x48,0x8b,0x11, 0x41,0x0f,0x94,0xc0,
        0x4d,0x0f,0x44,0xca, 0x48,0x83,0xc3,0x03, 0xc3
    };
    /* +0x040: zero-offset 8B store (STLR X): sub rax,1; mov [rcx],rdx; setb r8b; sets r9b; ret */
    static const uint8_t b_st0[] = {
        0x48,0x83,0xe8,0x01, 0x48,0x89,0x11, 0x41,0x0f,0x92,0xc0, 0x41,0x0f,0x98,0xc1, 0xc3
    };
    /* +0x080: +12 offset 8B load (LDAPUR X): sub rax,10; mov rdx,[rcx+12]; sete r8b; ret */
    static const uint8_t b_ld_pos[] = {
        0x48,0x83,0xe8,0x0a, 0x48,0x8b,0x51,0x0c, 0x41,0x0f,0x94,0xc0, 0xc3
    };
    /* +0x0C0: +28 offset 8B store (STLUR X): sub rax,1; mov [rcx+28],rdx; setb r8b; ret */
    static const uint8_t b_st_pos[] = {
        0x48,0x83,0xe8,0x01, 0x48,0x89,0x51,0x1c, 0x41,0x0f,0x92,0xc0, 0xc3
    };
    /* +0x100: -20 offset 8B load (LDAPUR X): sub rax,10; mov rdx,[rcx-20]; sete r8b; ret */
    static const uint8_t b_ld_neg[] = {
        0x48,0x83,0xe8,0x0a, 0x48,0x8b,0x51,0xec, 0x41,0x0f,0x94,0xc0, 0xc3
    };
    /* +0x140: -4 offset 8B store (STLUR X): sub rax,1; mov [rcx-4],rdx; setb r8b; ret */
    static const uint8_t b_st_neg[] = {
        0x48,0x83,0xe8,0x01, 0x48,0x89,0x51,0xfc, 0x41,0x0f,0x92,0xc0, 0xc3
    };
    /* +0x180: zero-offset 8B RMW: add [rcx], rax; add rbx, 5; ret */
    static const uint8_t b_rmw[] = {
        0x48,0x01,0x01, 0x48,0x83,0xc3,0x05, 0xc3
    };

    memcpy(code + 0x000, b_ld0, sizeof(b_ld0));
    memcpy(code + 0x040, b_st0, sizeof(b_st0));
    memcpy(code + 0x080, b_ld_pos, sizeof(b_ld_pos));
    memcpy(code + 0x0c0, b_st_pos, sizeof(b_st_pos));
    memcpy(code + 0x100, b_ld_neg, sizeof(b_ld_neg));
    memcpy(code + 0x140, b_st_neg, sizeof(b_st_neg));
    memcpy(code + 0x180, b_rmw, sizeof(b_rmw));

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = page };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    _Alignas(64) uint8_t ubuf[256];
    _Alignas(16) uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000920000);
    const uint8_t xmm_pat[16] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88, 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xf0,0x0f };
    uint64_t sigbus_before = 0;

    /* Iterations 0..5: aligned (% 16 == 0) to compile all 7 blocks into Stage 1B JIT.
     * Iterations 6..11: 16B-crossing unaligned (addr % 16 == 12) -> SIGBUS (BUS_ADRALN) -> DEOPT_S1A. */
    for (int it = 0; it < 12; ++it) {
        if (it == 6) sigbus_before = query_tel_u64("jit_sigbus_deopts");
        bool unaligned = (it >= 6);
        uint64_t val = UINT64_C(0x0123456789ABCDEF) ^ ((uint64_t)it * UINT64_C(0x0101010101010101));
        uint64_t st_val = UINT64_C(0xFEDCBA9876543210) ^ ((uint64_t)it * UINT64_C(0x1010101010101010));
        memset(ubuf, 0xA5, sizeof(ubuf));

        /* 1. Zero-offset 8B load (LDAPR) */
        size_t ea_off = unaligned ? 12u : 0u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy(ubuf + ea_off, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x000), .Rsp = rsp,
            .Rax = 10ULL, .Rbx = 100ULL, .Rcx = (uintptr_t)(ubuf + ea_off), .Rdx = 0,
            .R8 = 0, .R9 = 0, .R10 = 0xCAFEBABE12345678ULL, .EFlags = 0x202u
        };
        memcpy(wc.Xmm[0], xmm_pat, 16);
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rdx == val && wc.Rax == 0ULL && wc.Rbx == 103ULL &&
              (wc.R8 & 0xffu) == 1u && wc.R9 == 0xCAFEBABE12345678ULL &&
              memcmp(wc.Xmm[0], xmm_pat, 16) == 0);

        /* 2. Zero-offset 8B store (STLR) */
        memset(ubuf, 0xA5, sizeof(ubuf));
        ea_off = unaligned ? 28u : 16u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x040); wc.Rsp = rsp;
        wc.Rax = 0ULL; wc.Rcx = (uintptr_t)(ubuf + ea_off); wc.Rdx = st_val; wc.EFlags = 0x202u;
        memcpy(wc.Xmm[0], xmm_pat, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        uint64_t got = 0; memcpy(&got, ubuf + ea_off, 8);
        CHECK(got == st_val && ubuf[ea_off - 1u] == 0xA5u && ubuf[ea_off + 8u] == 0xA5u &&
              (wc.R8 & 0xffu) == 1u && (wc.R9 & 0xffu) == 1u &&
              (wc.EFlags & 0x0081u) == 0x0081u && memcmp(wc.Xmm[0], xmm_pat, 16) == 0);

        /* 3. Positive +12 offset 8B load (LDAPUR) */
        memset(ubuf, 0xA5, sizeof(ubuf));
        size_t base_off = unaligned ? 64u : 52u;
        ea_off = base_off + 12u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy(ubuf + ea_off, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x080); wc.Rsp = rsp;
        wc.Rax = 10ULL; wc.Rcx = (uintptr_t)(ubuf + base_off); wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rdx == val && (wc.R8 & 0xffu) == 1u && (wc.EFlags & 0x0040u) == 0x0040u);

        /* 4. Positive +28 offset 8B store (STLUR) */
        memset(ubuf, 0xA5, sizeof(ubuf));
        base_off = unaligned ? 64u : 52u;
        ea_off = base_off + 28u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x0c0); wc.Rsp = rsp;
        wc.Rax = 0ULL; wc.Rcx = (uintptr_t)(ubuf + base_off); wc.Rdx = st_val; wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        memcpy(&got, ubuf + ea_off, 8);
        CHECK(got == st_val && ubuf[ea_off - 1u] == 0xA5u && ubuf[ea_off + 8u] == 0xA5u &&
              (wc.R8 & 0xffu) == 1u);

        /* 5. Negative -20 offset 8B load (LDAPUR) */
        memset(ubuf, 0xA5, sizeof(ubuf));
        base_off = unaligned ? 128u : 132u;
        ea_off = base_off - 20u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy(ubuf + ea_off, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x100); wc.Rsp = rsp;
        wc.Rax = 10ULL; wc.Rcx = (uintptr_t)(ubuf + base_off); wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rdx == val && (wc.R8 & 0xffu) == 1u);

        /* 6. Negative -4 offset 8B store (STLUR) */
        memset(ubuf, 0xA5, sizeof(ubuf));
        base_off = unaligned ? 128u : 132u;
        ea_off = base_off - 4u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x140); wc.Rsp = rsp;
        wc.Rax = 0ULL; wc.Rcx = (uintptr_t)(ubuf + base_off); wc.Rdx = st_val; wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        memcpy(&got, ubuf + ea_off, 8);
        CHECK(got == st_val && ubuf[ea_off - 1u] == 0xA5u && ubuf[ea_off + 8u] == 0xA5u &&
              (wc.R8 & 0xffu) == 1u);

        /* 7. Zero-offset 8B RMW add [rcx], rax at addr % 16 == 12 */
        memset(ubuf, 0xA5, sizeof(ubuf));
        ea_off = unaligned ? 172u : 160u;
        CHECK((((uintptr_t)(ubuf + ea_off)) & 15u) == (unaligned ? 12u : 0u));
        memcpy(ubuf + ea_off, &val, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x180); wc.Rsp = rsp;
        wc.Rax = 0x1111222233334444ULL; wc.Rbx = 50ULL; wc.Rcx = (uintptr_t)(ubuf + ea_off); wc.EFlags = 0x202u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        memcpy(&got, ubuf + ea_off, 8);
        CHECK(got == val + 0x1111222233334444ULL && wc.Rbx == 55ULL &&
              ubuf[ea_off - 1u] == 0xA5u && ubuf[ea_off + 8u] == 0xA5u);
    }

    uint64_t sigbus_after = query_tel_u64("jit_sigbus_deopts");
    uint64_t delta = sigbus_after - sigbus_before;
    if (sigbus_delta_out) *sigbus_delta_out = delta;
#if defined(__aarch64__)
    /* All 7 compiled blocks x 6 unaligned iterations must raise SIGBUS (BUS_ADRALN) -> DEOPT_S1A. */
    CHECK(delta >= 42ULL);
    fprintf(stderr, "w6_2_runner: 16B unaligned SIGBUS deopts=%" PRIu64 " (PASS)\n", delta);
#endif

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = page };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, page) == 0);
}

/* Dead-Flag Elimination (DFE) correctness test:
 *  (a) consecutive ALU ops where dead flags are elided (result + final flags + dfe_elided > 0);
 *  (b) live flag consumers (Jcc, CMOVcc, SETcc, ADC, SBB) + partial flag writers (INC/DEC preserving CF)
 *      + variable-count shift (CL==0 preserving all flags);
 *  (c) ALU op immediately before a faulting memory op (SIGSEGV load/store + 16B SIGBUS deopt)
 *      verifying flags are accurately materialized before the fault (INV-4). */
static void test_w82b_dfe_correctness(uint64_t *dfe_delta_out) {
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *rw_pg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *ro_pg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED && rw_pg != MAP_FAILED && ro_pg != MAP_FAILED);
    uint64_t ro_val = UINT64_C(0x5A5A5A5A5A5A5A5A);
    memcpy(ro_pg, &ro_val, 8);
    CHECK(mprotect(ro_pg, page, PROT_READ) == 0);

    /* (a) +0x000: add rax,rbx; sub rax,rcx; xor rax,rdx; or rax,rsi; and rax,rdi; add rax,0x10; ret */
    static const uint8_t b_dfe_a[] = {
        0x48,0x01,0xd8, 0x48,0x29,0xc8, 0x48,0x31,0xd0, 0x48,0x09,0xf0,
        0x48,0x21,0xf8, 0x48,0x83,0xc0,0x10, 0xc3
    };
    /* (b1) +0x040: add rax,rbx; inc rcx; dec rdx; setb r9b; cmovb r10,r11; adc r8,0; ret */
    static const uint8_t b_dfe_b1[] = {
        0x48,0x01,0xd8, 0x48,0xff,0xc1, 0x48,0xff,0xca,
        0x41,0x0f,0x92,0xc1, 0x4d,0x0f,0x42,0xd3, 0x49,0x83,0xd0,0x00, 0xc3
    };
    /* (b2) +0x080: sub rax,rbx; sbb rcx,rdx; setl r8b; cmovl r9,r10; jl +4; add rsi,100; ret */
    static const uint8_t b_dfe_b2[] = {
        0x48,0x29,0xd8, 0x48,0x19,0xd1, 0x41,0x0f,0x9c,0xc0,
        0x4d,0x0f,0x4c,0xca, 0x7c,0x04, 0x48,0x83,0xc6,0x64, 0xc3
    };
    /* (b3) +0x0C0: sub rax,rbx; shl rdx,cl; sete r8b; setb r9b; ret */
    static const uint8_t b_dfe_b3[] = {
        0x48,0x29,0xd8, 0x48,0xd3,0xe2, 0x41,0x0f,0x94,0xc0, 0x41,0x0f,0x92,0xc1, 0xc3
    };
    /* (c1) +0x100: add rax,rbx (+0); mov rdx,[rcx] (+3); xor rsi,rsi (+6); ret (+9) */
    static const uint8_t b_dfe_c1[] = {
        0x48,0x01,0xd8, 0x48,0x8b,0x11, 0x48,0x31,0xf6, 0xc3
    };
    /* (c2) +0x140: add rax,1 (+0); sub rax,rbx (+4); mov rdx,[rcx] (+7); sete r8b (+10); setb r9b (+14); ret (+18) */
    static const uint8_t b_dfe_c2[] = {
        0x48,0x83,0xc0,0x01, 0x48,0x29,0xd8, 0x48,0x8b,0x11,
        0x41,0x0f,0x94,0xc0, 0x41,0x0f,0x92,0xc1, 0xc3
    };
    /* (c3) +0x180: add rax,rbx (+0); mov [rcx],rdx (+3); sub rsi,rdi (+6); ret (+9) */
    static const uint8_t b_dfe_c3[] = {
        0x48,0x01,0xd8, 0x48,0x89,0x11, 0x48,0x29,0xfe, 0xc3
    };

    memcpy(code + 0x000, b_dfe_a,  sizeof(b_dfe_a));
    memcpy(code + 0x040, b_dfe_b1, sizeof(b_dfe_b1));
    memcpy(code + 0x080, b_dfe_b2, sizeof(b_dfe_b2));
    memcpy(code + 0x0c0, b_dfe_b3, sizeof(b_dfe_b3));
    memcpy(code + 0x100, b_dfe_c1, sizeof(b_dfe_c1));
    memcpy(code + 0x140, b_dfe_c2, sizeof(b_dfe_c2));
    memcpy(code + 0x180, b_dfe_c3, sizeof(b_dfe_c3));
    /* UE: xor ecx,ecx; movsxd rax,edx; dec r8d; imul r10,rax,88.
     * DEC preserves CF, IMUL replaces CF/OF. All XOR flags are dead. */
    static const uint8_t partial[] = {0x33,0xc9,0x48,0x63,0xc2,0x41,0xff,0xc8,0x4c,0x6b,0xd0,0x58,0xc3};
    memcpy(code + 0x1c0, partial, sizeof(partial));

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = page };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    uint64_t dfe_before = query_tel_u64("jit_dfe_elided");
    _Alignas(16) uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000930000);

    struct aotx_w62_telemetry cold, hot;
    struct aotx_uc_telemetry_args tel = { .out_ptr = (uintptr_t)&cold };
    for (unsigned it = 0; it < 12; ++it) {
        if (it == 6) CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &tel));
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x1c0), .Rsp = rsp,
            .Rcx = UINT64_MAX, .Rdx = 0xffffffffu, .R8 = it & 1, .EFlags = 0xad7
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim) && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(!wc.Rcx && wc.Rax == UINT64_MAX && wc.R10 == (uint64_t)-88);
        CHECK(wc.R8 == ((it & 1) ? 0u : UINT32_MAX));
        CHECK((wc.EFlags & 0x8d5) == ((it & 1) ? 0x44 : 0x94));
    }
    tel.out_ptr = (uintptr_t)&hot;
    CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &tel));
    CHECK(hot.jit_hits > cold.jit_hits && hot.stage1_steps == cold.stage1_steps);

    /* (a) Consecutive dead-flag ALU chain: run 12 iterations across 3 flag profiles. */
    for (int it = 0; it < 12; ++it) {
        int mode = it % 3;
        uint64_t a0, b0 = 0x33ULL, c0 = 0x11ULL, d0 = 0x22ULL, s0 = 0ULL, di0 = ~0ULL;
        uint64_t want_rax, want_fl;
        if (mode == 0) {
            /* Want pre-final value = -0x10ULL -> final add rax, 0x10 = 0 (CF=1, ZF=1, PF=1 -> 0x0045) */
            a0 = ((~0ULL - 0x0fULL) ^ d0) + c0 - b0;
            want_rax = 0ULL; want_fl = 0x0045u;
        } else if (mode == 1) {
            /* Pre-final = 0x7FFFFFFFFFFFFFF8ULL -> +0x10 = 0x8000000000000008ULL (OF=1, SF=1, AF=0, PF=0 -> 0x0880) */
            a0 = (UINT64_C(0x7FFFFFFFFFFFFFF8) ^ d0) + c0 - b0;
            want_rax = UINT64_C(0x8000000000000008); want_fl = 0x0880u;
        } else {
            /* Pre-final = 0xFFFFFFFFFFFFFFF8ULL -> +0x10 = 0x08ULL (CF=1, AF=0, PF=0, ZF=0, SF=0, OF=0 -> 0x0001) */
            a0 = (UINT64_C(0xFFFFFFFFFFFFFFF8) ^ d0) + c0 - b0;
            want_rax = 8ULL; want_fl = 0x0001u;
        }
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x000), .Rsp = rsp,
            .Rax = a0, .Rbx = b0, .Rcx = c0, .Rdx = d0, .Rsi = s0, .Rdi = di0, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rax == want_rax && (wc.EFlags & 0x08D5u) == want_fl);
    }

    /* (b1) INC/DEC preserving CF from ADD -> SETB, CMOVB, ADC. */
    for (int it = 0; it < 10; ++it) {
        bool carry = (it & 1) != 0;
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x040), .Rsp = rsp,
            .Rax = carry ? ~0ULL : 10ULL, .Rbx = carry ? 1ULL : 5ULL,
            .Rcx = ~0ULL, .Rdx = 2ULL, /* inc rcx -> 0 (ZF=1), dec rdx -> 1 (ZF=0), CF MUST stay! */
            .R8 = 40ULL, .R9 = 0xFFULL, .R10 = 111ULL, .R11 = 222ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rcx == 0ULL && wc.Rdx == 1ULL &&
              (wc.R9 & 0xffu) == (carry ? 1u : 0u) &&
              wc.R10 == (carry ? 222ULL : 111ULL) &&
              wc.R8 == (carry ? 41ULL : 40ULL));
    }

    /* (b2) SUB -> SBB -> SETL, CMOVL, JL. */
    for (int it = 0; it < 12; ++it) {
        int c = it % 4;
        /* c=0: rax=5,rbx=5 (CF=0), rcx=10,rdx=10 -> sbb=0  (less=0)
         * c=1: rax=4,rbx=5 (CF=1), rcx=10,rdx=10 -> sbb=-1 (less=1)
         * c=2: rax=5,rbx=5 (CF=0), rcx=10,rdx=11 -> sbb=-1 (less=1)
         * c=3: rax=4,rbx=5 (CF=1), rcx=12,rdx=10 -> sbb=1  (less=0) */
        uint64_t a0 = (c == 1 || c == 3) ? 4ULL : 5ULL, b0 = 5ULL;
        uint64_t c0 = (c == 3) ? 12ULL : 10ULL, d0 = (c == 2) ? 11ULL : 10ULL;
        bool less = (c == 1 || c == 2);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x080), .Rsp = rsp,
            .Rax = a0, .Rbx = b0, .Rcx = c0, .Rdx = d0,
            .Rsi = 7ULL, .R8 = 0, .R9 = 1000ULL, .R10 = 2000ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK((wc.R8 & 0xffu) == (less ? 1u : 0u) &&
              wc.R9 == (less ? 2000ULL : 1000ULL) &&
              wc.Rsi == (less ? 7ULL : 107ULL));
    }

    /* (b3) Variable shift SHL rdx, cl with cl==0 (preserves ALL flags from SUB) vs cl==1 (updates flags). */
    for (int it = 0; it < 12; ++it) {
        int c = it % 3;
        uint64_t a0 = (c == 0) ? 7ULL : (c == 1) ? 3ULL : 7ULL;
        uint64_t b0 = (c == 0) ? 7ULL : (c == 1) ? 5ULL : 7ULL;
        uint64_t cl = (c == 2) ? 1ULL : 0ULL;
        uint64_t d0 = UINT64_C(0x8000000000000000);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x0c0), .Rsp = rsp,
            .Rax = a0, .Rbx = b0, .Rcx = cl, .Rdx = d0, .R8 = 0, .R9 = 0, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        if (c == 0) CHECK(wc.Rdx == d0 && (wc.R8 & 0xffu) == 1u && (wc.R9 & 0xffu) == 0u);
        else if (c == 1) CHECK(wc.Rdx == d0 && (wc.R8 & 0xffu) == 0u && (wc.R9 & 0xffu) == 1u);
        else CHECK(wc.Rdx == 0ULL && (wc.R8 & 0xffu) == 1u && (wc.R9 & 0xffu) == 1u);
    }

    /* (c1) ALU immediately before SIGSEGV load followed by overwriting XOR: flags MUST materialize before fault! */
    for (int it = 0; it < 9; ++it) {
        bool do_fault = (it == 8);
        uint64_t v = 0x123456789ABCDEF0ULL;
        memcpy(rw_pg, &v, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x100), .Rsp = rsp,
            .Rax = ~0ULL, .Rbx = 4ULL, /* -1 + 4 = 3 -> CF=1, PF=1, AF=1 (0x0015) */
            .Rcx = do_fault ? 0x1000ULL : (uintptr_t)rw_pg, .Rdx = 0x77ULL, .Rsi = 99ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (do_fault) {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
                  sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
                  wc.Rip == (uintptr_t)(code + 0x103) && sim.fault_va == 0x1000ULL &&
                  wc.Rax == 3ULL && wc.Rdx == 0x77ULL && wc.Rsi == 99ULL &&
                  (wc.EFlags & 0x08D5u) == 0x0015u);
        } else {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == 3ULL && wc.Rdx == v && wc.Rsi == 0ULL);
        }
    }

    /* (c2) Dead ALU + Live ALU immediately before 16B-crossing unaligned SIGBUS load -> SETE/SETB after deopt. */
    for (int it = 0; it < 10; ++it) {
        bool unaligned = (it >= 6);
        bool eq_case = (it & 1) == 0;
        uint64_t v = UINT64_C(0xA1B2C3D4E5F60718) ^ (uint64_t)it;
        size_t off = unaligned ? 12u : 0u;
        memcpy(rw_pg + off, &v, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x140), .Rsp = rsp,
            .Rax = eq_case ? 9ULL : 4ULL, .Rbx = 10ULL, /* (9+1)-10=0 (ZF=1,CF=0); (4+1)-10=-5 (ZF=0,CF=1) */
            .Rcx = (uintptr_t)(rw_pg + off), .R8 = 0xFFULL, .R9 = 0xFFULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rdx == v &&
              (wc.R8 & 0xffu) == (eq_case ? 1u : 0u) &&
              (wc.R9 & 0xffu) == (eq_case ? 0u : 1u));
    }

    /* (c3) ALU immediately before SIGSEGV store to PROT_READ page followed by overwriting SUB (INV-4). */
    for (int it = 0; it < 9; ++it) {
        bool do_fault = (it == 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x180), .Rsp = rsp,
            .Rax = UINT64_C(0x7FFFFFFFFFFFFFFF), .Rbx = 1ULL, /* -> 0x8000000000000000: OF|SF|AF|PF = 0x0894 */
            .Rcx = (uintptr_t)(do_fault ? ro_pg : rw_pg), .Rdx = 0xDEADBEEFULL,
            .Rsi = 50ULL, .Rdi = 50ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (do_fault) {
            uint64_t check_ro = 0; memcpy(&check_ro, ro_pg, 8);
            CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
                  sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
                  wc.Rip == (uintptr_t)(code + 0x183) && sim.fault_va == (uintptr_t)ro_pg &&
                  wc.Rax == UINT64_C(0x8000000000000000) && wc.Rsi == 50ULL &&
                  (wc.EFlags & 0x08D5u) == 0x0894u && check_ro == ro_val);
        } else {
            uint64_t got = 0; memcpy(&got, rw_pg, 8);
            CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && got == 0xDEADBEEFULL && wc.Rsi == 0ULL);
        }
    }

    uint64_t dfe_after = query_tel_u64("jit_dfe_elided");
    uint64_t dfe_delta = dfe_after - dfe_before;
    if (dfe_delta_out) *dfe_delta_out = dfe_delta;
    CHECK(dfe_delta > 0ULL);
    fprintf(stderr, "w6_2_runner: DFE elided=%" PRIu64 " (PASS)\n", dfe_delta);

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = page };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, page) == 0 && munmap(rw_pg, page) == 0 && munmap(ro_pg, page) == 0);
}

static bool eval_cmp_cc(uint8_t cc, uint64_t a, uint64_t b, unsigned bits) {
    uint64_t m = bits == 64u ? ~0ULL : (1ULL << bits) - 1ULL;
    uint64_t sbit = 1ULL << (bits - 1u);
    uint64_t ua = a & m, ub = b & m;
    int64_t sa = (int64_t)((ua ^ sbit) - sbit);
    int64_t sb = (int64_t)((ub ^ sbit) - sbit);
    switch (cc) {
    case 0x2: return ua < ub;
    case 0x3: return ua >= ub;
    case 0x4: return ua == ub;
    case 0x5: return ua != ub;
    case 0x6: return ua <= ub;
    case 0x7: return ua > ub;
    case 0xC: return sa < sb;
    case 0xD: return sa >= sb;
    case 0xE: return sa <= sb;
    case 0xF: return sa > sb;
    default:  return false;
    }
}

static bool eval_test_cc(uint8_t cc, uint64_t a, uint64_t b, unsigned bits) {
    uint64_t m = bits == 64u ? ~0ULL : (1ULL << bits) - 1ULL;
    uint64_t sbit = 1ULL << (bits - 1u);
    uint64_t r = (a & b) & m;
    bool zf = (r == 0ULL), sf = ((r & sbit) != 0ULL);
    switch (cc) {
    case 0x4: return zf;
    case 0x5: return !zf;
    case 0x8: return sf;
    case 0x9: return !sf;
    case 0xC: return sf;           /* OF=0 -> L == SF */
    case 0xD: return !sf;          /* OF=0 -> GE == !SF */
    case 0xE: return zf || sf;     /* OF=0 -> LE == ZF||SF */
    case 0xF: return !zf && !sf;   /* OF=0 -> G == !ZF&&!SF */
    default:  return false;
    }
}

/* Macro-fusion CMP/TEST + Jcc/SETcc/CMOVcc across 8/16/32/64-bit widths, signed & unsigned
 * conditions, live flags across branches (CMP; JE; JL), and INV-3/INV-4 on faulting memory operands. */
static void test_w82b_macro_fusion(void) {
    size_t page = aotx_host_page_size();
    size_t code_sz = page < 16384u ? 16384u : page;
    uint8_t *code = mmap(NULL, code_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *rw_pg = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED && rw_pg != MAP_FAILED);

    static const uint8_t cmp_ccs[10] = { 0x4, 0x5, 0x2, 0x3, 0x6, 0x7, 0xC, 0xD, 0xE, 0xF };
    static const uint8_t test_ccs[8] = { 0x4, 0x5, 0x8, 0x9, 0xC, 0xD, 0xE, 0xF };
    static const unsigned widths[4]  = { 8u, 16u, 32u, 64u };

    /* Emit CMP + {Jcc, SETcc, CMOVcc} and TEST + {Jcc, SETcc, CMOVcc} at 32B slots. */
    size_t off = 0;
    size_t cmp_off[4][10][3];  /* [w][ci][kind: 0=Jcc, 1=SETcc, 2=CMOVcc] */
    size_t test_off[4][8][3];
    for (int wi = 0; wi < 4; ++wi) {
        unsigned w = widths[wi];
        for (int ci = 0; ci < 10; ++ci) {
            uint8_t cc = cmp_ccs[ci];
            for (int kind = 0; kind < 3; ++kind) {
                cmp_off[wi][ci][kind] = off;
                uint8_t *p = code + off;
                size_t k = 0;
                if (w == 8u)       { p[k++] = 0x38; p[k++] = 0xd8; }
                else if (w == 16u) { p[k++] = 0x66; p[k++] = 0x39; p[k++] = 0xd8; }
                else if (w == 32u) { p[k++] = 0x39; p[k++] = 0xd8; }
                else               { p[k++] = 0x48; p[k++] = 0x39; p[k++] = 0xd8; }
                if (kind == 0) {
                    /* jcc +4; xor r8,r8; ret; add r8,1; ret */
                    p[k++] = (uint8_t)(0x70u | cc); p[k++] = 0x04;
                    p[k++] = 0x4d; p[k++] = 0x31; p[k++] = 0xc0; p[k++] = 0xc3;
                    p[k++] = 0x49; p[k++] = 0x83; p[k++] = 0xc0; p[k++] = 0x01; p[k++] = 0xc3;
                } else if (kind == 1) {
                    /* setcc r8b; xor rcx,rcx; ret */
                    p[k++] = 0x41; p[k++] = 0x0f; p[k++] = (uint8_t)(0x90u | cc); p[k++] = 0xc0;
                    p[k++] = 0x48; p[k++] = 0x31; p[k++] = 0xc9; p[k++] = 0xc3;
                } else {
                    /* cmovcc r9,r10; xor rcx,rcx; ret */
                    p[k++] = 0x4d; p[k++] = 0x0f; p[k++] = (uint8_t)(0x40u | cc); p[k++] = 0xca;
                    p[k++] = 0x48; p[k++] = 0x31; p[k++] = 0xc9; p[k++] = 0xc3;
                }
                CHECK(k <= 32u);
                off += 32u;
            }
        }
        for (int ci = 0; ci < 8; ++ci) {
            uint8_t cc = test_ccs[ci];
            for (int kind = 0; kind < 3; ++kind) {
                test_off[wi][ci][kind] = off;
                uint8_t *p = code + off;
                size_t k = 0;
                if (w == 8u)       { p[k++] = 0x84; p[k++] = 0xd8; }
                else if (w == 16u) { p[k++] = 0x66; p[k++] = 0x85; p[k++] = 0xd8; }
                else if (w == 32u) { p[k++] = 0x85; p[k++] = 0xd8; }
                else               { p[k++] = 0x48; p[k++] = 0x85; p[k++] = 0xd8; }
                if (kind == 0) {
                    p[k++] = (uint8_t)(0x70u | cc); p[k++] = 0x04;
                    p[k++] = 0x4d; p[k++] = 0x31; p[k++] = 0xc0; p[k++] = 0xc3;
                    p[k++] = 0x49; p[k++] = 0x83; p[k++] = 0xc0; p[k++] = 0x01; p[k++] = 0xc3;
                } else if (kind == 1) {
                    p[k++] = 0x41; p[k++] = 0x0f; p[k++] = (uint8_t)(0x90u | cc); p[k++] = 0xc0;
                    p[k++] = 0x48; p[k++] = 0x31; p[k++] = 0xc9; p[k++] = 0xc3;
                } else {
                    p[k++] = 0x4d; p[k++] = 0x0f; p[k++] = (uint8_t)(0x40u | cc); p[k++] = 0xca;
                    p[k++] = 0x48; p[k++] = 0x31; p[k++] = 0xc9; p[k++] = 0xc3;
                }
                CHECK(k <= 32u);
                off += 32u;
            }
        }
    }

    /* Live flags across branch: cmp rax,rbx; je .eq; jl .lt; setg r9b; add r8,3; ret;
     * .eq: sete r9b; add r8,1; ret; .lt: setl r9b; add r8,2; ret */
    size_t live_br_off = off;
    static const uint8_t b_live_br[] = {
        0x48,0x39,0xd8,             /* +0x00: cmp rax, rbx */
        0x74,0x0b,                  /* +0x03: je +11 -> +0x10 */
        0x7c,0x12,                  /* +0x05: jl +18 -> +0x19 */
        0x41,0x0f,0x9f,0xc1,        /* +0x07: setg r9b */
        0x49,0x83,0xc0,0x03,        /* +0x0b: add r8, 3 */
        0xc3,                       /* +0x0f: ret */
        0x41,0x0f,0x94,0xc1,        /* +0x10: .eq: sete r9b */
        0x49,0x83,0xc0,0x01,        /* +0x14: add r8, 1 */
        0xc3,                       /* +0x18: ret */
        0x41,0x0f,0x9c,0xc1,        /* +0x19: .lt: setl r9b */
        0x49,0x83,0xc0,0x02,        /* +0x1d: add r8, 2 */
        0xc3                        /* +0x21: ret */
    };
    memcpy(code + live_br_off, b_live_br, sizeof(b_live_br));
    off += 64u;

    /* Faulting CMP mem + JE: cmp rax,[rcx]; je +4; xor r8,r8; ret; add r8,1; ret */
    size_t fault_cmp_off = off;
    static const uint8_t b_fault_cmp[] = {
        0x48,0x3b,0x01, 0x74,0x04, 0x4d,0x31,0xc0, 0xc3, 0x49,0x83,0xc0,0x01, 0xc3
    };
    memcpy(code + fault_cmp_off, b_fault_cmp, sizeof(b_fault_cmp));
    off += 32u;

    /* Faulting TEST mem + JNE: test [rcx],rax; jne +4; xor r8,r8; ret; add r8,1; ret */
    size_t fault_test_off = off;
    static const uint8_t b_fault_test[] = {
        0x48,0x85,0x01, 0x75,0x04, 0x4d,0x31,0xc0, 0xc3, 0x49,0x83,0xc0,0x01, 0xc3
    };
    memcpy(code + fault_test_off, b_fault_test, sizeof(b_fault_test));
    off += 32u;
    CHECK(off <= code_sz);

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = code_sz };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    _Alignas(16) uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000940000);

    /* 1. Exercise CMP + {Jcc, SETcc, CMOVcc} across 8/16/32/64-bit & all 10 signed/unsigned ccs (8 iters -> compiled JIT). */
    static const uint64_t cmp_pairs[4][8][2] = {
        /* 8-bit with dirty upper bits */
        { {0xDEAD000000000000ULL, 0xBEEF000000000000ULL}, {0xDEAD00000000007FULL, 0xBEEF000000000080ULL},
          {0xDEAD000000000080ULL, 0xBEEF00000000007FULL}, {0xDEAD0000000000FFULL, 0xBEEF000000000000ULL},
          {0xDEAD000000000001ULL, 0xBEEF000000000002ULL}, {0xDEAD000000000080ULL, 0xBEEF000000000080ULL},
          {0xDEAD00000000007FULL, 0xBEEF000000000001ULL}, {0xDEAD0000000000FEULL, 0xBEEF0000000000FFULL} },
        /* 16-bit with dirty upper bits */
        { {0xCAFE000000000000ULL, 0xFACE000000000000ULL}, {0xCAFE000000007FFFULL, 0xFACE000000008000ULL},
          {0xCAFE000000008000ULL, 0xFACE000000007FFFULL}, {0xCAFE00000000FFFFULL, 0xFACE000000000001ULL},
          {0xCAFE000000001234ULL, 0xFACE000000001235ULL}, {0xCAFE000000008000ULL, 0xFACE000000008000ULL},
          {0xCAFE000000007FFFULL, 0xFACE000000000000ULL}, {0xCAFE00000000FFFEULL, 0xFACE00000000FFFFULL} },
        /* 32-bit with dirty upper bits */
        { {0x1111000000000000ULL, 0x2222000000000000ULL}, {0x111100007FFFFFFFULL, 0x2222000080000000ULL},
          {0x1111000080000000ULL, 0x222200007FFFFFFFULL}, {0x11110000FFFFFFFFULL, 0x2222000000000000ULL},
          {0x111100000000000AULL, 0x2222000000000014ULL}, {0x1111000080000000ULL, 0x2222000080000000ULL},
          {0x111100007FFFFFFFULL, 0x2222000000000001ULL}, {0x11110000FFFFFFFEULL, 0x22220000FFFFFFFFULL} },
        /* 64-bit */
        { {0ULL, 0ULL}, {0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL},
          {0x8000000000000000ULL, 0x7FFFFFFFFFFFFFFFULL}, {~0ULL, 0ULL},
          {42ULL, 99ULL}, {0x8000000000000000ULL, 0x8000000000000000ULL},
          {0x7FFFFFFFFFFFFFFFULL, 1ULL}, {~0ULL - 1ULL, ~0ULL} },
    };
    for (int wi = 0; wi < 4; ++wi) {
        unsigned w = widths[wi];
        for (int ci = 0; ci < 10; ++ci) {
            uint8_t cc = cmp_ccs[ci];
            for (int kind = 0; kind < 3; ++kind) {
                for (int it = 0; it < 8; ++it) {
                    uint64_t a = cmp_pairs[wi][it][0], b = cmp_pairs[wi][it][1];
                    bool exp = eval_cmp_cc(cc, a, b, w);
                    memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
                    struct aotx_w62_win64_ctx wc = {
                        .ContextFlags = AOTX_W62_CTX_FULL,
                        .Rip = (uintptr_t)(code + cmp_off[wi][ci][kind]), .Rsp = rsp,
                        .Rax = a, .Rbx = b, .R8 = 0, .R9 = 111ULL, .R10 = 222ULL, .EFlags = 0x202u
                    };
                    struct aotx_uc_simulate_args sim = {
                        .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                        .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
                    };
                    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                          sim.stop_reason == AOTX_SIM_STOP_RETURN);
                    if (kind == 0) CHECK(wc.R8 == (exp ? 1ULL : 0ULL));
                    else if (kind == 1) CHECK((wc.R8 & 0xffu) == (exp ? 1u : 0u));
                    else CHECK(wc.R9 == (exp ? 222ULL : 111ULL));
                }
            }
        }
    }

    /* 2. Exercise TEST + {Jcc, SETcc, CMOVcc} across 8/16/32/64-bit widths. */
    static const uint64_t test_pairs[4][8][2] = {
        { {0xFF00ULL, 0xFF00ULL}, {0xFF80ULL, 0xFFFFULL}, {0xFF7FULL, 0xFF01ULL}, {0xFFAAULL, 0xFF55ULL},
          {0xFF81ULL, 0xFF80ULL}, {0xFF00ULL, 0xFFFFULL}, {0xFF7FULL, 0xFF7FULL}, {0xFFFFULL, 0xFF80ULL} },
        { {0xFFFF0000ULL, 0xFFFF0000ULL}, {0xFFFF8000ULL, 0xFFFFFFFFULL}, {0xFFFF7FFFULL, 0xFFFF0001ULL}, {0xFFFFAAAAULL, 0xFFFF5555ULL},
          {0xFFFF8001ULL, 0xFFFF8000ULL}, {0xFFFF0000ULL, 0xFFFFFFFFULL}, {0xFFFF7FFFULL, 0xFFFF7FFFULL}, {0xFFFFFFFFULL, 0xFFFF8000ULL} },
        { {0x1111000000000000ULL, 0x22220000FFFFFFFFULL}, {0x1111000080000000ULL, 0x22220000FFFFFFFFULL},
          {0x111100007FFFFFFFULL, 0x2222000000000001ULL}, {0x11110000AAAAAAAAULL, 0x2222000055555555ULL},
          {0x1111000080000001ULL, 0x2222000080000000ULL}, {0x1111000000000000ULL, 0x2222000000000000ULL},
          {0x111100007FFFFFFFULL, 0x222200007FFFFFFFULL}, {0x11110000FFFFFFFFULL, 0x2222000080000000ULL} },
        { {0ULL, ~0ULL}, {0x8000000000000000ULL, ~0ULL}, {0x7FFFFFFFFFFFFFFFULL, 1ULL}, {0xAAAAAAAAAAAAAAAAULL, 0x5555555555555555ULL},
          {0x8000000000000001ULL, 0x8000000000000000ULL}, {0ULL, 0ULL}, {0x7FFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL}, {~0ULL, 0x8000000000000000ULL} },
    };
    for (int wi = 0; wi < 4; ++wi) {
        unsigned w = widths[wi];
        for (int ci = 0; ci < 8; ++ci) {
            uint8_t cc = test_ccs[ci];
            for (int kind = 0; kind < 3; ++kind) {
                for (int it = 0; it < 8; ++it) {
                    uint64_t a = test_pairs[wi][it][0], b = test_pairs[wi][it][1];
                    bool exp = eval_test_cc(cc, a, b, w);
                    memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
                    struct aotx_w62_win64_ctx wc = {
                        .ContextFlags = AOTX_W62_CTX_FULL,
                        .Rip = (uintptr_t)(code + test_off[wi][ci][kind]), .Rsp = rsp,
                        .Rax = a, .Rbx = b, .R8 = 0, .R9 = 333ULL, .R10 = 444ULL, .EFlags = 0x202u
                    };
                    struct aotx_uc_simulate_args sim = {
                        .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
                        .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
                    };
                    CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS &&
                          sim.stop_reason == AOTX_SIM_STOP_RETURN);
                    if (kind == 0) CHECK(wc.R8 == (exp ? 1ULL : 0ULL));
                    else if (kind == 1) CHECK((wc.R8 & 0xffu) == (exp ? 1u : 0u));
                    else CHECK(wc.R9 == (exp ? 444ULL : 333ULL));
                }
            }
        }
    }

    /* 3. Live flags across branch: CMP; JE; JL (flags MUST stay live on both taken and fallthrough!). */
    static const struct { uint64_t a, b, exp_r8; } live_cases[4] = {
        { 5ULL, 5ULL, 1ULL },
        { (uint64_t)(int64_t)-10, 5ULL, 2ULL },
        { UINT64_C(0x8000000000000000), 1ULL, 2ULL }, /* signed overflow: V=1, S=0 -> L */
        { 10ULL, (uint64_t)(int64_t)-5, 3ULL },
    };
    for (int it = 0; it < 16; ++it) {
        int ci = it & 3;
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + live_br_off), .Rsp = rsp,
            .Rax = live_cases[ci].a, .Rbx = live_cases[ci].b, .R8 = 0, .R9 = 0xFFULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.R8 == live_cases[ci].exp_r8 && (wc.R9 & 0xffu) == 1u);
    }

    /* 4. INV-3/INV-4 on faulting CMP/TEST with memory operand (both SIGSEGV and 16B SIGBUS deopt). */
    for (int it = 0; it < 12; ++it) {
        bool do_segv = (it == 8);
        bool do_bus  = (it >= 9);
        size_t moff  = do_bus ? 12u : 0u;
        uint64_t mv  = (it & 1) ? 0x1122334455667788ULL : 0x9988776655443322ULL;
        memcpy(rw_pg + moff, &mv, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + fault_cmp_off), .Rsp = rsp,
            .Rax = 0x1122334455667788ULL,
            .Rcx = do_segv ? 0x1000ULL : (uintptr_t)(rw_pg + moff),
            .R8 = 0, .EFlags = 0x0A47u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (do_segv) {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
                  sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
                  wc.Rip == (uintptr_t)(code + fault_cmp_off) && sim.fault_va == 0x1000ULL &&
                  (wc.EFlags & 0x0CD5u) == (0x0A47u & 0x0CD5u));
        } else {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.R8 == ((it & 1) ? 1ULL : 0ULL));
        }

        uint64_t tv = (it & 1) ? 0x00FF0000ULL : 0xFF000000ULL;
        memcpy(rw_pg + moff, &tv, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + fault_test_off); wc.Rsp = rsp;
        wc.Rax = 0x00FF0000ULL;
        wc.Rcx = do_segv ? 0x1000ULL : (uintptr_t)(rw_pg + moff);
        wc.EFlags = 0x0895u;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (do_segv) {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_EXCEPTION &&
                  sim.ntstatus == AOTX_NTSTATUS_ACCESS_VIOLATION &&
                  wc.Rip == (uintptr_t)(code + fault_test_off) && sim.fault_va == 0x1000ULL &&
                  (wc.EFlags & 0x0CD5u) == (0x0895u & 0x0CD5u));
        } else {
            CHECK(sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.R8 == ((it & 1) ? 1ULL : 0ULL));
        }
    }

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = code_sz };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, code_sz) == 0 && munmap(rw_pg, page) == 0);
}

/* Unit tests for Lushfoil TOP-12 newly JIT-ed opcodes (RDTSC, MIN/MAX PS/PD/SS/SD, SHUFPS/PD,
 * PSHUFLW/HW, PACKUSWB/PACKSSWB/PACKSSDW, PMADDWD, PMAXUD/PMINSD/PMINUB, PMOVSXBD/PMOVZXBQ,
 * CVTPD2PS/CVTPS2PD/CVTSS2SD/CVTSD2SS, 8-bit ADC/SBB) + adaptive unaligned-safe TSO promotion. */
static void test_w82b_lushfoil_top_opcodes(void) {
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);

    /* +0x000: RDTSC: rdtsc; shl rdx,32; or rax,rdx; mov r8,rax; rdtsc; ret */
    static const uint8_t b_rdtsc[] = {
        0x0f,0x31, 0x48,0xc1,0xe2,0x20, 0x48,0x09,0xd0, 0x49,0x89,0xc0, 0x0f,0x31, 0xc3
    };
    /* +0x040: MINPS/MAXPS/MINSS/MAXSS (incl. NaN and -0.0/+0.0) */
    static const uint8_t b_minmax_ps[] = {
        0x0f,0x5d,0xc1, 0x0f,0x5f,0xd3, 0xf3,0x0f,0x5d,0xe5, 0xf3,0x0f,0x5f,0xf7, 0xc3
    };
    /* +0x080: MINPD/MAXPD/MINSD/MAXSD */
    static const uint8_t b_minmax_pd[] = {
        0x66,0x0f,0x5d,0xc1, 0x66,0x0f,0x5f,0xd3, 0xf2,0x0f,0x5d,0xe5, 0xf2,0x0f,0x5f,0xf7, 0xc3
    };
    /* +0x0C0: SHUFPS/SHUFPD/PSHUFLW/PSHUFHW */
    static const uint8_t b_shuf[] = {
        0x0f,0xc6,0xc1,0xe4, 0x66,0x0f,0xc6,0xd3,0x01,
        0xf2,0x0f,0x70,0xe4,0x1b, 0xf3,0x0f,0x70,0xed,0x1b, 0xc3
    };
    /* +0x100: PACKUSWB/PACKSSWB/PACKSSDW/PMADDWD */
    static const uint8_t b_pack[] = {
        0x66,0x0f,0x67,0xc1, 0x66,0x0f,0x63,0xd3, 0x66,0x0f,0x6b,0xe5, 0x66,0x0f,0xf5,0xf7, 0xc3
    };
    /* +0x140: PMAXUD/PMINSD/PMINUB/PMOVSXBD [rcx]/PMOVZXBQ [rdx] */
    static const uint8_t b_int_movx[] = {
        0x66,0x0f,0x38,0x3f,0xc1, 0x66,0x0f,0x38,0x39,0xd3, 0x66,0x0f,0xda,0xe5,
        0x66,0x0f,0x38,0x21,0x31, 0x66,0x0f,0x38,0x32,0x3a, 0xc3
    };
    /* +0x180: CVTPD2PS/CVTPS2PD/CVTSS2SD/CVTSD2SS */
    static const uint8_t b_cvt[] = {
        0x66,0x0f,0x5a,0xc1, 0x0f,0x5a,0xd3, 0xf3,0x0f,0x5a,0xe5, 0xf2,0x0f,0x5a,0xf7, 0xc3
    };
    /* +0x1C0: 8-bit ADC/SBB: mov al,0xff; add al,2; sbb al,bl; adc al,1; sbb dl,1; ret */
    static const uint8_t b_adc_sbb8[] = {
        0xb0,0xff, 0x04,0x02, 0x1a,0xc3, 0x14,0x01, 0x80,0xda,0x01, 0xc3
    };
    /* +0x200: Adaptive unaligned-safe TSO block: mov rax,[rcx]; add rax,rdx; mov [rcx+16],rax; ret */
    static const uint8_t b_adapt_u8[] = {
        0x48,0x8b,0x01, 0x48,0x01,0xd0, 0x48,0x89,0x41,0x10, 0xc3
    };

    memcpy(code + 0x000, b_rdtsc,     sizeof(b_rdtsc));
    memcpy(code + 0x040, b_minmax_ps, sizeof(b_minmax_ps));
    memcpy(code + 0x080, b_minmax_pd, sizeof(b_minmax_pd));
    memcpy(code + 0x0c0, b_shuf,      sizeof(b_shuf));
    memcpy(code + 0x100, b_pack,      sizeof(b_pack));
    memcpy(code + 0x140, b_int_movx,  sizeof(b_int_movx));
    memcpy(code + 0x180, b_cvt,       sizeof(b_cvt));
    memcpy(code + 0x1c0, b_adc_sbb8,  sizeof(b_adc_sbb8));
    memcpy(code + 0x200, b_adapt_u8,  sizeof(b_adapt_u8));

    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = page };
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    _Alignas(16) uint8_t stack[4096];
    uint64_t rsp = ((uintptr_t)(stack + sizeof(stack) - 64)) & ~15ULL;
    uint64_t stop_va = UINT64_C(0x700000950000);
    struct aotx_w62_telemetry tb = {0}, te = {0};
    struct aotx_uc_telemetry_args ta = { .out_ptr = (uintptr_t)&tb, .do_maps_scan = 0u };

    const int8_t  sx_in[4] = { -128, -1, 0, 127 };
    const uint8_t zx_in[2] = { 0x80u, 0xFFu };

    for (int it = 0; it < 8; ++it) {
        if (it == 4) CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
        struct aotx_w62_win64_ctx wc;
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };

        /* 1. RDTSC */
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x000); wc.Rsp = rsp; wc.EFlags = 0x202u;
        wc.Rax = ~0ULL; wc.Rdx = ~0ULL;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK((wc.Rax >> 32) == 0ULL && (wc.Rdx >> 32) == 0ULL);
        uint64_t t2 = (wc.Rdx << 32) | wc.Rax;
        CHECK(t2 >= wc.R8);

        /* 2. MINPS/MAXPS/MINSS/MAXSS (NaN returns 2nd op, -0.0 vs +0.0 returns 2nd op) */
        const uint32_t qnan = 0x7FC00000u, neg0 = 0x80000000u, pos0 = 0x00000000u;
        float f0[4] = { 1.0f, 5.0f, 0.0f, 0.0f }, f1[4] = { 2.0f, 3.0f, 4.0f, 0.0f };
        memcpy(&f0[2], &qnan, 4); memcpy(&f0[3], &neg0, 4); memcpy(&f1[3], &pos0, 4);
        float f2[4] = { 1.0f, 5.0f, 0.0f, 0.0f }, f3[4] = { 2.0f, 3.0f, 4.0f, 0.0f };
        memcpy(&f2[2], &qnan, 4); memcpy(&f2[3], &pos0, 4); memcpy(&f3[3], &neg0, 4);
        float f4[4] = { 0.0f, 11.0f, 22.0f, 33.0f }, f5[4] = { 7.5f, 0.0f, 0.0f, 0.0f };
        memcpy(&f4[0], &qnan, 4);
        float f6[4] = { 2.5f, -1.0f, -2.0f, -3.0f }, f7[4] = { 9.5f, 0.0f, 0.0f, 0.0f };
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x040); wc.Rsp = rsp; wc.EFlags = 0x202u;
        memcpy(wc.Xmm[0], f0, 16); memcpy(wc.Xmm[1], f1, 16);
        memcpy(wc.Xmm[2], f2, 16); memcpy(wc.Xmm[3], f3, 16);
        memcpy(wc.Xmm[4], f4, 16); memcpy(wc.Xmm[5], f5, 16);
        memcpy(wc.Xmm[6], f6, 16); memcpy(wc.Xmm[7], f7, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        float r0[4], r2[4], r4[4], r6[4]; uint32_t b0_3 = 0, b2_3 = 0;
        memcpy(r0, wc.Xmm[0], 16); memcpy(&b0_3, &r0[3], 4);
        memcpy(r2, wc.Xmm[2], 16); memcpy(&b2_3, &r2[3], 4);
        memcpy(r4, wc.Xmm[4], 16); memcpy(r6, wc.Xmm[6], 16);
        CHECK(r0[0] == 1.0f && r0[1] == 3.0f && r0[2] == 4.0f && b0_3 == pos0);
        CHECK(r2[0] == 2.0f && r2[1] == 5.0f && r2[2] == 4.0f && b2_3 == neg0);
        CHECK(r4[0] == 7.5f && r4[1] == 11.0f && r4[2] == 22.0f && r4[3] == 33.0f);
        CHECK(r6[0] == 9.5f && r6[1] == -1.0f && r6[2] == -2.0f && r6[3] == -3.0f);

        /* 3. MINPD/MAXPD/MINSD/MAXSD */
        const uint64_t qnand = UINT64_C(0x7FF8000000000000), neg0d = UINT64_C(0x8000000000000000), pos0d = 0ULL;
        double d0[2] = { 1.5, 0.0 }, d1[2] = { 0.5, 3.5 }; memcpy(&d0[1], &qnand, 8);
        double d2[2] = { 0.0, 8.0 }, d3[2] = { 0.0, 2.0 }; memcpy(&d2[0], &neg0d, 8); memcpy(&d3[0], &pos0d, 8);
        double d4[2] = { 10.0, 99.5 }, d5[2] = { -2.0, 0.0 };
        double d6[2] = { 0.0, -77.25 }, d7[2] = { 4.25, 0.0 }; memcpy(&d6[0], &qnand, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x080); wc.Rsp = rsp; wc.EFlags = 0x202u;
        memcpy(wc.Xmm[0], d0, 16); memcpy(wc.Xmm[1], d1, 16);
        memcpy(wc.Xmm[2], d2, 16); memcpy(wc.Xmm[3], d3, 16);
        memcpy(wc.Xmm[4], d4, 16); memcpy(wc.Xmm[5], d5, 16);
        memcpy(wc.Xmm[6], d6, 16); memcpy(wc.Xmm[7], d7, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        double rd0[2], rd2[2], rd4[2], rd6[2]; uint64_t bd2_0 = 0;
        memcpy(rd0, wc.Xmm[0], 16); memcpy(rd2, wc.Xmm[2], 16); memcpy(&bd2_0, &rd2[0], 8);
        memcpy(rd4, wc.Xmm[4], 16); memcpy(rd6, wc.Xmm[6], 16);
        CHECK(rd0[0] == 0.5 && rd0[1] == 3.5 && bd2_0 == pos0d && rd2[1] == 8.0);
        CHECK(rd4[0] == -2.0 && rd4[1] == 99.5 && rd6[0] == 4.25 && rd6[1] == -77.25);

        /* 4. SHUFPS/SHUFPD/PSHUFLW/PSHUFHW */
        uint32_t s0[4] = { 10, 20, 30, 40 }, s1[4] = { 100, 200, 300, 400 };
        uint64_t s2[2] = { 0x1111ULL, 0x2222ULL }, s3[2] = { 0x3333ULL, 0x4444ULL };
        uint16_t s4[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, s5[8] = { 11, 12, 13, 14, 15, 16, 17, 18 };
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x0c0); wc.Rsp = rsp; wc.EFlags = 0x202u;
        memcpy(wc.Xmm[0], s0, 16); memcpy(wc.Xmm[1], s1, 16);
        memcpy(wc.Xmm[2], s2, 16); memcpy(wc.Xmm[3], s3, 16);
        memcpy(wc.Xmm[4], s4, 16); memcpy(wc.Xmm[5], s5, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        uint32_t os0[4]; uint64_t os2[2]; uint16_t os4[8], os5[8];
        memcpy(os0, wc.Xmm[0], 16); memcpy(os2, wc.Xmm[2], 16);
        memcpy(os4, wc.Xmm[4], 16); memcpy(os5, wc.Xmm[5], 16);
        CHECK(os0[0] == 10 && os0[1] == 20 && os0[2] == 300 && os0[3] == 400);
        CHECK(os2[0] == 0x2222ULL && os2[1] == 0x3333ULL);
        CHECK(os4[0] == 4 && os4[1] == 3 && os4[2] == 2 && os4[3] == 1 && os4[4] == 5 && os4[7] == 8);
        CHECK(os5[0] == 11 && os5[3] == 14 && os5[4] == 18 && os5[5] == 17 && os5[6] == 16 && os5[7] == 15);

        /* 5. PACKUSWB/PACKSSWB/PACKSSDW/PMADDWD */
        int16_t p0[8] = { -5, 0, 200, 300, -32768, 255, 256, 42 };
        int16_t p1[8] = { 1, 2, -1, 1000, 128, 127, 0, 99 };
        int16_t p2[8] = { -200, -128, 127, 200, 0, -1, 50, -50 };
        int16_t p3[8] = { 300, -300, 10, -10, 127, -128, 128, -129 };
        int32_t p4[4] = { -40000, 40000, -10, 20 }, p5[4] = { 32767, -32768, 32768, -32769 };
        int16_t m6[8] = { 2, 3, -4, 5, -32768, -32768, 10, -20 };
        int16_t m7[8] = { 4, 5, 6, -7, -32768, -32768, 3, 2 };
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x100); wc.Rsp = rsp; wc.EFlags = 0x202u;
        memcpy(wc.Xmm[0], p0, 16); memcpy(wc.Xmm[1], p1, 16);
        memcpy(wc.Xmm[2], p2, 16); memcpy(wc.Xmm[3], p3, 16);
        memcpy(wc.Xmm[4], p4, 16); memcpy(wc.Xmm[5], p5, 16);
        memcpy(wc.Xmm[6], m6, 16); memcpy(wc.Xmm[7], m7, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        uint8_t op0[16]; int8_t op2[16]; int16_t op4[8]; int32_t om6[4];
        memcpy(op0, wc.Xmm[0], 16); memcpy(op2, wc.Xmm[2], 16);
        memcpy(op4, wc.Xmm[4], 16); memcpy(om6, wc.Xmm[6], 16);
        CHECK(op0[0] == 0 && op0[2] == 200 && op0[3] == 255 && op0[4] == 0 && op0[6] == 255 && op0[10] == 0 && op0[11] == 255);
        CHECK(op2[0] == -128 && op2[3] == 127 && op2[8] == 127 && op2[9] == -128 && op2[14] == 127 && op2[15] == -128);
        CHECK(op4[0] == -32768 && op4[1] == 32767 && op4[2] == -10 && op4[3] == 20 && op4[6] == 32767 && op4[7] == -32768);
        CHECK(om6[0] == 23 && om6[1] == -59 && om6[2] == (int32_t)0x80000000u && om6[3] == -10);

        /* 6. PMAXUD/PMINSD/PMINUB/PMOVSXBD/PMOVZXBQ */
        uint32_t u0[4] = { 0x80000001u, 10u, 0u, 0xFFFFFFFFu }, u1[4] = { 5u, 20u, 1u, 0x7FFFFFFFu };
        int32_t  i2[4] = { -10, 100, -2147483647 - 1, 5 },      i3[4] = { 5, -20, 0, 5 };
        uint8_t  b4[16] = { 200, 10, 0, 255, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 };
        uint8_t  b5[16] = { 50, 250, 1, 128, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 };
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x140); wc.Rsp = rsp; wc.EFlags = 0x202u;
        wc.Rcx = (uintptr_t)sx_in; wc.Rdx = (uintptr_t)zx_in;
        memcpy(wc.Xmm[0], u0, 16); memcpy(wc.Xmm[1], u1, 16);
        memcpy(wc.Xmm[2], i2, 16); memcpy(wc.Xmm[3], i3, 16);
        memcpy(wc.Xmm[4], b4, 16); memcpy(wc.Xmm[5], b5, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        uint32_t ou0[4]; int32_t oi2[4], os6[4]; uint8_t ob4[16]; uint64_t oz7[2];
        memcpy(ou0, wc.Xmm[0], 16); memcpy(oi2, wc.Xmm[2], 16); memcpy(ob4, wc.Xmm[4], 16);
        memcpy(os6, wc.Xmm[6], 16); memcpy(oz7, wc.Xmm[7], 16);
        CHECK(ou0[0] == 0x80000001u && ou0[1] == 20u && ou0[2] == 1u && ou0[3] == 0xFFFFFFFFu);
        CHECK(oi2[0] == -10 && oi2[1] == -20 && oi2[2] == (-2147483647 - 1) && oi2[3] == 5);
        CHECK(ob4[0] == 50u && ob4[1] == 10u && ob4[2] == 0u && ob4[3] == 128u);
        CHECK(os6[0] == -128 && os6[1] == -1 && os6[2] == 0 && os6[3] == 127);
        CHECK(oz7[0] == 0x80ULL && oz7[1] == 0xFFULL);

        /* 7. CVTPD2PS/CVTPS2PD/CVTSS2SD/CVTSD2SS */
        double c1[2] = { 1.5, -2.25 };
        float  c3[4] = { 3.5f, -4.75f, 99.0f, 88.0f };
        double c4[2] = { 0.0, 123.5 }; float c5[4] = { -6.25f, 0, 0, 0 };
        float  c6[4] = { 0.0f, 7.0f, 8.0f, 9.0f }; double c7[2] = { 12.5, 0.0 };
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x180); wc.Rsp = rsp; wc.EFlags = 0x202u;
        memset(wc.Xmm[0], 0xFF, 16);
        memcpy(wc.Xmm[1], c1, 16); memcpy(wc.Xmm[3], c3, 16);
        memcpy(wc.Xmm[4], c4, 16); memcpy(wc.Xmm[5], c5, 16);
        memcpy(wc.Xmm[6], c6, 16); memcpy(wc.Xmm[7], c7, 16);
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        float oc0[4], oc6[4]; double oc2[2], oc4[2];
        memcpy(oc0, wc.Xmm[0], 16); memcpy(oc2, wc.Xmm[2], 16);
        memcpy(oc4, wc.Xmm[4], 16); memcpy(oc6, wc.Xmm[6], 16);
        CHECK(oc0[0] == 1.5f && oc0[1] == -2.25f && oc0[2] == 0.0f && oc0[3] == 0.0f);
        CHECK(oc2[0] == 3.5 && oc2[1] == -4.75);
        CHECK(oc4[0] == -6.25 && oc4[1] == 123.5);
        CHECK(oc6[0] == 12.5f && oc6[1] == 7.0f && oc6[2] == 8.0f && oc6[3] == 9.0f);

        /* 8. 8-bit ADC/SBB */
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        memset(&wc, 0, sizeof(wc));
        wc.ContextFlags = AOTX_W62_CTX_FULL; wc.Rip = (uintptr_t)(code + 0x1c0); wc.Rsp = rsp; wc.EFlags = 0x202u;
        wc.Rax = 0x1122334455667700ULL; wc.Rbx = 1ULL; wc.Rdx = 0xAABBCCDD00000005ULL;
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        CHECK(wc.Rax == 0x1122334455667701ULL && wc.Rdx == 0xAABBCCDD00000003ULL &&
              (wc.EFlags & 0x08D5u) == 0x0004u); /* 5 - 1 - 1 = 3: PF=1, CF=0, AF=0, ZF=0, SF=0, OF=0 */
    }
    ta.out_ptr = (uintptr_t)&te;
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
#if defined(__aarch64__)
    /* After warmup (it>=4), all 8 Lushfoil TOP-12 opcode blocks run 100% in Stage 1B JIT (0 S1A steps)! */
    CHECK(te.stage1_steps == tb.stage1_steps);
#endif

    /* 9. Adaptive unaligned-safe TSO promotion (>16 SIGBUS deopts on same block RIP). */
    _Alignas(64) uint8_t abuf[128];
    uint64_t sb0 = 0, sb_mid = 0;
    for (int it = 0; it < 36; ++it) {
        if (it == 6) sb0 = query_tel_u64("jit_sigbus_deopts");
        if (it == 26) sb_mid = query_tel_u64("jit_sigbus_deopts");
        bool unaligned = (it >= 6);
        size_t off = unaligned ? 12u : 0u;
        memset(abuf, 0x5A, sizeof(abuf));
        uint64_t in_v = UINT64_C(0x1020304050607080) + (uint64_t)it;
        memcpy(abuf + off, &in_v, 8);
        memcpy((void *)(uintptr_t)rsp, &stop_va, 8);
        struct aotx_w62_win64_ctx wc = {
            .ContextFlags = AOTX_W62_CTX_FULL, .Rip = (uintptr_t)(code + 0x200), .Rsp = rsp,
            .Rcx = (uintptr_t)(abuf + off), .Rdx = 0x1111ULL, .EFlags = 0x202u
        };
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va,
            .max_steps = 64, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS && sim.stop_reason == AOTX_SIM_STOP_RETURN);
        uint64_t out_v = 0; memcpy(&out_v, abuf + off + 16u, 8);
        CHECK(wc.Rax == in_v + 0x1111ULL && out_v == in_v + 0x1111ULL &&
              abuf[off + 15u] == 0x5Au && abuf[off + 24u] == 0x5Au);
    }
    uint64_t sb_end = query_tel_u64("jit_sigbus_deopts");
    uint64_t sb_pre = sb_mid - sb0, sb_post = sb_end - sb_mid;
#if defined(__aarch64__)
    /* After 16 SIGBUS deopts, block promotes to unaligned-safe TSO -> 0 traps over remaining 10 unaligned iters! */
    CHECK(sb_pre >= 16ULL && sb_post == 0ULL);
    fprintf(stderr, "w6_2_runner: adaptive SIGBUS promotion pre=%" PRIu64 " post=%" PRIu64 " (PASS)\n", sb_pre, sb_post);
#else
    (void)sb_pre; (void)sb_post;
#endif

    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = page };
    CHECK(uc_call(AOTX_UC_NOTIFY_UNMAP, &un) == AOTX_NTSTATUS_SUCCESS);
    CHECK(munmap(code, page) == 0);
}

/* Each entry starts with add r8d,1. On a trap only that ADD may commit:
 * 7fffffff + 1 -> 80000000, OF|SF|AF|PF. Check the entire Win64 snapshot,
 * including the high halves of EDX:EAX, both MXCSR copies and all XMMs. */
static void lushfoil_check_flags(const struct aotx_w62_win64_ctx *in, struct aotx_w62_win64_ctx want,
                           bool division, bool hot, aotx_ntstatus_t status, unsigned flags) {
    struct aotx_w62_telemetry before = {0}, after = {0};
    struct aotx_uc_telemetry_args ta = { .out_ptr = (uintptr_t)&before };
    const uint64_t stop = UINT64_C(0x700000960000);
    want.R8 = 0x80000000u;
    want.EFlags = flags;
    want.Rip = status ? in->Rip + 4 : stop;
    if (!status) want.Rsp += 8;
    for (int it = 0; it < (hot ? 8 : 1); ++it) {
        if (it == 4) CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &ta));
        struct aotx_w62_win64_ctx wc = *in;
        memcpy((void *)(uintptr_t)wc.Rsp, &stop, 8);
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop,
            .max_steps = 32, .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(!uc_call(AOTX_UC_SIMULATE, &sim));
        CHECK(sim.stop_reason == (status ? AOTX_SIM_STOP_EXCEPTION : AOTX_SIM_STOP_RETURN));
        CHECK(sim.ntstatus == status);
        if (status) {
            bool av = status == AOTX_NTSTATUS_ACCESS_VIOLATION;
            CHECK(sim.fault_va == (av ? in->Rcx : want.Rip));
            if (!av) CHECK(sim.executed_steps == 2); /* exception: no RET or extra retry step */
        } else if (division) {
            CHECK(sim.executed_steps == 3); /* ADD, DIV/IDIV, RET */
            want.EFlags = wc.EFlags; /* architecturally undefined on success */
        }
        /* Ignore only sticky exception bits in the masked Fast-FP profile.
         * Compare all XMM bytes, RC, masks, and COMISS/UCOMISS flags. */
        const char *game=getenv("AOTX_GAME_FAST"), *fp=getenv("AOTX_FAST_FP");
        if (!status && (!game || !strcmp(game,"1")) && (fp ? !strcmp(fp,"1") : game!=NULL)) {
            wc.MxCsr &= ~63u; wc.FltMxCsr &= ~63u;
            want.MxCsr &= ~63u; want.FltMxCsr &= ~63u;
        }
        if (memcmp(&wc, &want, sizeof(wc))) {
            const uint8_t *got = (const uint8_t *)&wc, *expected = (const uint8_t *)&want;
            size_t off = 0;
            while (got[off] == expected[off]) ++off;
            fprintf(stderr, "Lushfoil pc=%#" PRIx64 " it=%d rdx:rax=%#" PRIx64 ":%#" PRIx64
                    " rcx=%#" PRIx64 " CONTEXT[%#zx]=%02x expected=%02x\n",
                    in->Rip, it, in->Rdx, in->Rax, in->Rcx, off, got[off], expected[off]);
            CHECK(0);
        }
    }
    if (hot) {
        ta.out_ptr = (uintptr_t)&after;
        CHECK(!uc_call(AOTX_UC_GET_TELEMETRY, &ta));
        if (after.stage1_steps != before.stage1_steps) fprintf(stderr, "hot S1A at %#" PRIx64 " +%" PRIu64 "\n", in->Rip, after.stage1_steps-before.stage1_steps);
        CHECK(after.jit_hits > before.jit_hits && after.stage1_steps == before.stage1_steps);
    }
}

static void lushfoil_check(const struct aotx_w62_win64_ctx *in, struct aotx_w62_win64_ctx want,
                           bool division, bool hot, aotx_ntstatus_t status) {
    lushfoil_check_flags(in, want, division, hot, status, 0xa96);
}

static bool runner_multiblock(void) {
    const char *mb = getenv("AOTX_MULTIBLOCK");
    if (mb) return !strcmp(mb, "1");
    const char *game = getenv("AOTX_GAME_FAST");
    return game && !strcmp(game, "1");
}

/* TSO13: each reader races notifications, then checks the committed state
 * behind a barrier. Never race a C store to instruction bytes with fetch. */
struct tso13_race { pthread_barrier_t phase; uint8_t *p; };
static void *tso13_reader(void *arg) {
    struct tso13_race *r=arg;
    struct aotx_uc_thread_init_args ti={.teb=(uintptr_t)&ti,.jit_slots=4};
    struct aotx_uc_thread_term_args tt={.teb=ti.teb};
    CHECK(!uc_call(AOTX_UC_THREAD_INIT,&ti));
    struct aotx_w62_win64_ctx w={.ContextFlags=AOTX_W62_CTX_FULL,.EFlags=0x202};
    struct aotx_uc_simulate_args s={.win_ctx_ptr=(uintptr_t)&w,.max_steps=1};
    for (unsigned i=0;i<80;i++) {
        pthread_barrier_wait(&r->phase);
        for (unsigned j=0;j<12;j++) {
            w.Rip=(uintptr_t)r->p; w.Rax=0;
            CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
            CHECK(s.stop_reason==AOTX_SIM_STOP_CALL_EC || (s.executed_steps==1 && w.Rax==1+i/2));
        }
        pthread_barrier_wait(&r->phase);
        w.Rip=(uintptr_t)r->p; w.Rax=0;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
        if (i&1) CHECK(w.Rax==1+i/2 && s.executed_steps==1);
        else CHECK(!w.Rax && !s.executed_steps && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
        pthread_barrier_wait(&r->phase);
    }
    CHECK(!uc_call(AOTX_UC_THREAD_TERM,&tt));
    return NULL;
}
static void test_tso13(void) {
    size_t pg=sysconf(_SC_PAGESIZE);
    const size_t region = 4*pg + 0x330000;
    uint8_t *p=w10_map("test.ec",region,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    CHECK(p!=MAP_FAILED);
    uint64_t base=(uintptr_t)p, bits[16]={0}, stack[128]={0};
    struct aotx_uc_register_module_args m={.image_base=base,.image_size=2*pg};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE,&m));
    struct aotx_uc_mem_args dirty={.addr=base,.size=4096};
    struct tso13_race r={.p=p}; pthread_t th[3];
    CHECK(!pthread_barrier_init(&r.phase,NULL,4));
    for (unsigned i=0;i<3;i++) CHECK(!pthread_create(th+i,NULL,tso13_reader,&r));
    for (unsigned i=0;i<80;i++) {
        if (!(i&1)) { memcpy(p,"\xb8\x01\0\0\0\xc3",6); p[1]+=i/2; }
        pthread_barrier_wait(&r.phase);
        dirty.prot_or_flags=i&1 ? AOTX_WIN_PAGE_EXECUTE_READ : AOTX_WIN_PAGE_NOACCESS;
        CHECK(!uc_call(AOTX_UC_NOTIFY_PROTECT,&dirty));
        CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
        pthread_barrier_wait(&r.phase);
        pthread_barrier_wait(&r.phase);
    }
    for (unsigned i=0;i<3;i++) CHECK(!pthread_join(th[i],NULL));
    CHECK(!pthread_barrier_destroy(&r.phase));
    struct aotx_w62_win64_ctx w={.ContextFlags=AOTX_W62_CTX_FULL,.EFlags=0x202,.MxCsr=0x1f80,.FltMxCsr=0x1f80};
    struct aotx_uc_simulate_args s={.win_ctx_ptr=(uintptr_t)&w,.ec_code_bitmap=(uintptr_t)bits-(base>>18)*8};
    uintptr_t sp=(uintptr_t)&stack[112];
#if defined(__aarch64__)
#define put_u32(p,v) memcpy((p),&(uint32_t){(v)},4)
    /* Minimal EC PE exporting memcpy. Never use a profiled VA. */
    uint8_t *pe=p+2*pg;
    memcpy(pe,"MZ",2); put_u32(pe+60,128); memcpy(pe+128,"PE\0\0\x41\xa6\1\0",8);
    pe[148]=240; pe[152]=11; pe[153]=2; put_u32(pe+208,pg); put_u32(pe+264,512); put_u32(pe+268,64);
    put_u32(pe+400,512); put_u32(pe+404,1024); put_u32(pe+428,0x60000020);
    uint32_t expdir[]={0,0,0,600,1,1,1,640,644,648}; memcpy(pe+512,expdir,40);
    strcpy((char*)pe+600,"ucrtbase.dll"); put_u32(pe+640,1024); put_u32(pe+644,660);
    strcpy((char*)pe+660,"memcpy");
    /* CHPE: the EC entry in the bitmap is not the x64 export thunk. */
    put_u32(pe+260,16); put_u32(pe+344,1696); put_u32(pe+348,208);
    uint64_t chpe=(uintptr_t)pe+2048; memcpy(pe+1896,&chpe,8);
    put_u32(pe+2064,2112); put_u32(pe+2100,1);
    put_u32(pe+2112,1024); put_u32(pe+2116,1088);
    struct aotx_uc_register_module_args ec={.image_base=(uintptr_t)pe,.image_size=pg};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE,&ec));
    uint64_t va=(uintptr_t)pe+1088, src14=0xdeadbeef12345678ULL,dst14=0;
    bits[(va>>18)-(base>>18)] = 1ULL<<((va>>12)&63);
    memcpy(p,"\xff\xd0\xc3",3); CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    stack[112]=base+4*pg; s.stop_rip=stack[112]; s.max_steps=10;
    for (unsigned i=0;i<32;++i) {
        w.Rip=base; w.Rax=va; w.Rcx=(uintptr_t)&dst14; w.Rdx=i==31?1:(uintptr_t)&src14;
        w.R8=8; w.Rsp=sp; dst14=0; w.EFlags=0x247; memset(w.Xmm,0x52,256);
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
        if(i==31) {
            CHECK(s.stop_reason==AOTX_SIM_STOP_EXCEPTION && s.ntstatus==AOTX_NTSTATUS_ACCESS_VIOLATION);
            CHECK(w.Rip==base && w.Rsp==sp && w.Rax==va && dst14==0);
        } else if (i>=24) CHECK(w.Rip==s.stop_rip && w.Rsp==sp+8 && dst14==src14 && w.Rax==w.Rcx);
        CHECK(w.EFlags==0x247 && w.MxCsr==0x1f80);
        for (unsigned b=0;b<256;b++) CHECK(((uint8_t*)w.Xmm)[b]==0x52);
    }
    /* Same EC page and candidate bucket, different exact RIP. A stale or
     * colliding hint must never invoke memcpy. Recheck the real hit below. */
    w.Rip=base; w.Rax=va+4; w.Rsp=sp; w.Rcx=(uintptr_t)&dst14; w.Rdx=(uintptr_t)&src14;
    w.R8=8; dst14=0;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
    CHECK(w.Rip==va+4 && !dst14);
    /* TSO15 long leaf: NEON iterations, unaligned tail, destination guards,
     * then a fault before the first store. Keep buffers inside one 4 KiB page
     * (EC-03 intentionally rejects cross-page copies in w62_leaf). */
    _Alignas(4096) uint8_t src15[195],dst15[195];
    for (unsigned i=0;i<sizeof src15;i++) src15[i]=(uint8_t)(i^0x5a);
    for (unsigned n=0;n<=193;n++) {
        memset(dst15,0,sizeof dst15);
        w.Rip=base; w.Rax=va; w.Rcx=(uintptr_t)(dst15+1); w.Rdx=(uintptr_t)(src15+1);
        w.R8=n; w.Rsp=sp; CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
        CHECK(w.Rip==s.stop_rip && w.Rsp==sp+8 && w.Rax==w.Rcx);
        CHECK(!dst15[0] && !dst15[n+1] && !memcmp(dst15+1,src15+1,n));
    }
    w.Rip=base; w.Rax=va; w.Rsp=sp; w.Rdx=1;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
    CHECK(s.stop_reason==AOTX_SIM_STOP_EXCEPTION && s.ntstatus==AOTX_NTSTATUS_ACCESS_VIOLATION);
    CHECK(w.Rip==base && w.Rsp==sp && w.Rax==va);
    /* Wine CALL -> JMP thunk: pop the real return address exactly once. */
    memcpy(p,"\xff\xe0",2); CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned i=0;i<32;++i) {
        w.Rip=base; w.Rax=va; w.Rsp=sp; w.Rcx=(uintptr_t)dst15; w.Rdx=(uintptr_t)src15;
        w.R8=sizeof src15; memset(dst15,0,sizeof dst15);
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
        if (i>=24) CHECK(w.Rip==s.stop_rip && w.Rsp==sp+8 && !memcmp(dst15,src15,sizeof src15));
    }
    struct aotx_uc_mem_args leaf_mem={.addr=(uintptr_t)pe,.size=pg};
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&leaf_mem));
    w.Rip=base; w.Rax=va; w.Rsp=sp; CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
    memset(bits,0,sizeof bits); s.stop_rip=0;
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&leaf_mem));
    /* EC tail dispatch: buffer/RTV counters, callback boundaries and
     * rejection of an otherwise matching pair with a changed instruction. */
    static const uint32_t inc[] = {0xd10043ff,0xa9007bf3,0x91002009,0x52800028,
        0xb8e80133,0x340000b3,0x11000660,0xa9407bf3,0x910043ff,0xd65f03c0};
    static const uint32_t dec[] = {0xd10083ff,0xa9017bf3,0x91002008,0x12800009,
        0xb8e90108,0x71000508,0x540000a0,0x2a0803e0,0xa9417bf3,0x910083ff,0xd65f03c0};
    const uint32_t refs[] = {0x26da10, 0x325350, 0x326b30};
    ec.image_size=leaf_mem.size=0x330000;
    strcpy((char*)pe+600,"d3d11.dll"); put_u32(pe+208,ec.image_size);
    put_u32(pe+400,ec.image_size-1024);
    for (unsigned i=0;i<3;i++) {
        memcpy(pe+refs[i],inc,sizeof inc); memcpy(pe+refs[i]+96,dec,sizeof dec);
        uint64_t a=(uintptr_t)pe+refs[i];
        bits[(a>>18)-(base>>18)] |= 1ULL<<((a>>12)&63);
    }
    pe[refs[2]+96+4]^=1;
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE,&ec));
    s.stop_rip=stack[112];
    for (unsigned i=0;i<3;i++) for (unsigned release=0;release<2;release++) {
        for (unsigned boundary=0;boundary<2;boundary++) {
            uint32_t obj[]={7,8,boundary ? release : 4,9};
            w.Rip=base; w.Rax=(uintptr_t)pe+refs[i]+96*release; w.Rsp=sp; w.Rcx=(uintptr_t)obj;
            CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
            if (boundary || i==2) {
                CHECK(s.stop_reason==AOTX_SIM_STOP_CALL_EC && obj[2]==(boundary ? release : 4));
            } else {
                CHECK(w.Rip==s.stop_rip && w.Rsp==sp+8 && obj[2]==(release ? 3 : 5) && w.Rax==obj[2]);
            }
            CHECK(obj[0]==7 && obj[1]==8 && obj[3]==9);
        }
    }
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&leaf_mem));
    memset(bits,0,sizeof bits); s.stop_rip=0;
#undef put_u32
    /* Include an unordered CMPSD and two indefinite conversions. All
     * fence encodings must agree with the baseline for both TSO modes. */
    const uint8_t packed15[]={
        0x66,0xf7,0xd8, 0x66,0x0f,0xba,0xe0,31, /* neg ax; bt ax,31 (masked to 15) */
        0xf2,0x0f,0xe6,0xf2, 0xf2,0x0f,0xc2,0xc1,3, 0x66,0x0f,0xe6,0xda,
        0xf2,0x0f,0x7c,0xe5, 0x0f,0xae,0xe8, 0x0f,0xae,0xf0, 0x0f,0xae,0xf8, 0xc3};
    memcpy(p,packed15,sizeof(packed15)); CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    s.stop_rip=stack[112]; s.max_steps=64;
    for (unsigned i=0;i<32;++i) {
        w.Rip=base; w.Rsp=sp; w.EFlags=0x203; w.Rax=0xabc00000ull|(i&1 ? 1 : 0xffff);
        memcpy(w.Xmm[0],(uint64_t[]){0,0x1234},16);
        memcpy(w.Xmm[1],(uint64_t[]){0x7ff8000000000000ULL,0},16);
        memcpy(w.Xmm[2],(double[]){i&1 ? 2147483648. : -13.625, i&1 ? __builtin_nan("") : 7.5},16);
        memcpy(w.Xmm[4],(float[]){2,3,6,9},16); memcpy(w.Xmm[5],(float[]){-1,-1,4,0},16);
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==s.stop_rip && w.Rsp==sp+8);
        CHECK(!memcmp(w.Xmm[0],(uint64_t[]){UINT64_MAX,0x1234},16));
        CHECK(w.Rax==(i&1 ? 0xabc0ffffull : 0xabc00001ull) && (w.EFlags&1)==(i&1));
        CHECK(!memcmp(w.Xmm[6],(int32_t[]){i&1?INT32_MIN:-14,i&1?INT32_MIN:8,0,0},16));
        CHECK(!memcmp(w.Xmm[3],(int32_t[]){i&1?INT32_MIN:-13,i&1?INT32_MIN:7,0,0},16));
        CHECK(!memcmp(w.Xmm[4],(float[]){5,15,-2,4},16));
    }
    s.stop_rip=0;
    /* Warm each instruction before asserting that no interpreter fallback
     * has hidden a decoding error. Use distinct scalar and SIMD operands. */
    static const uint8_t ops14[]={
        0x0f,0x53,0xd1, 0x0f,0x2b,0x17,             /* rcpps xmm2,xmm1; movntps [rdi],xmm2 */
        0x0f,0xae,0x5f,16, 0x0f,0xae,0x57,20,        /* stmxcsr; ldmxcsr */
        0x66,0x0f,0xd7,0xd9, 0x66,0x0f,0x3a,9,0xdc,1,
        0x87,0x4f,24, 0x86,0x4f,28, 0x48,0xf7,0xe6, /* xchg; xchg; mul rsi */
        0xf0,0x83,0x4f,32,3, 0xf0,0x83,0x67,32,6, 0xf0,0x83,0x77,32,4,
        0xf0,0xf7,0x57,32, 0xf0,0xf7,0x5f,32,
        0xf0,0x0f,0xba,0x6f,32,5, 0xf0,0x0f,0xba,0x77,32,0, 0xf0,0x0f,0xba,0x7f,32,1,
        0x66,0x0f,0xf4,0xee, 0x66,0x0f,0xe7,0x6f,48, /* pmuludq; movntdq */
        0x0f,0xba,0x67,32,5, 0xf3,0xc3
    };
    memcpy(p,ops14,sizeof ops14); CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned i=0;i<8;i++) {
        _Alignas(16) uint32_t data[16]={[5]=0x3f80,[6]=0x1234,[7]=0x56};
        float lanes[]={2,-4,-1,8}, inv[]={0.5f,-0.25f,-1,0.125f}; double input[]={-1.25,2.875}, output[]={-2,2};
        w.Rip=base; w.Rsp=sp; stack[112]=s.stop_rip=base+2*pg+512; s.max_steps=64;
        w.Rdi=(uintptr_t)data; w.Rsi=2; w.Rax=UINT64_MAX; w.Rcx=0xabcd; w.MxCsr=w.FltMxCsr=0x1f80;
        memcpy(w.Xmm[1],lanes,16); memcpy(w.Xmm[4],input,16);
        uint32_t mul1[]={0xffffffff,0,3,7}, mul2[]={2,5,4,0};
        uint64_t products[]={0x1fffffffeULL,12};
        memcpy(w.Xmm[5],mul1,16); memcpy(w.Xmm[6],mul2,16);
        uint64_t before=query_tel_u64("stage1_steps");
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_RETURN);
        CHECK(!memcmp(data,inv,16) && data[4]==0x1f80 && w.MxCsr==0x3f80);
        CHECK(w.Rbx==0x0cc0 && !memcmp(w.Xmm[3],output,16));
        CHECK(!memcmp(data+12,products,16));
        CHECK(w.Rcx==0x1256 && data[6]==0xabcd && data[7]==0x34);
        CHECK(w.Rax==UINT64_MAX-1 && w.Rdx==1 && data[8]==36 && (w.EFlags&1));
        if (i==7) CHECK(query_tel_u64("stage1_steps")==before);
    }
    s.stop_rip=0; w.MxCsr=w.FltMxCsr=0x1f80;
#endif
    /* 70 nested calls, then unwind and jump to the first CALL. */
    for (unsigned j=0;j<70;j++) memcpy(p+16*j,"\xe8\x0b\0\0\0\xc3",6);
    memcpy(p+5,"\x83\xc0\x01\xeb\xf6",5);
    p[16*70]=0xc3;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    uint64_t ras=query_tel_u64("ras_hits");
    for (unsigned i=0;i<5;i++) {
        w.Rip=base; w.Rsp=sp; w.Rax=0; s.max_steps=142*10;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==base && w.Rsp==sp && w.Rax==10);
    }
#if defined(__aarch64__)
    {
        const char *cr_env = getenv("AOTX_CALLRET");
        const char *gf_env = getenv("AOTX_GAME_FAST");
        bool ras_on = cr_env ? (strcmp(cr_env, "0") != 0) : (gf_env && !strcmp(gf_env, "1"));
        if (ras_on) CHECK(query_tel_u64("ras_hits") > ras + 100);
        else (void)ras;
    }
#else
    (void)ras;
#endif
    /* Hot nested return, replace only the continuation; repeatedly rotate
     * banks with guest frames outstanding across a bounded simulation. */
    p[32]=0xc3; CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    uint32_t flips=w82b_switch_count();
    for (unsigned i=1;i<=38;i++) {
        w.Rip=base; w.Rsp=sp; w.Rax=0; s.max_steps=2;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==base+32 && w.Rsp==sp-16);
        p[7]=i; dirty.addr=base+7; dirty.size=1;
        CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
        s.max_steps=6*50-2;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==base && w.Rsp==sp && w.Rax==50*i);
    }
    CHECK(w82b_switch_count()>flips);
    dirty.addr=base; dirty.size=4096;
    /* mov [rsp],rbx; ret: redirect the inner return past its caller. */
    memcpy(p+32,"\x48\x89\x1c\x24\xc3",5); w.Rbx=base+64;
    memcpy(p+64,"\x83\xc2\x01\xc3",4);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rdx=0; s.max_steps=800;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==base && w.Rsp==sp && w.Rdx==100);
    memcpy(p+32,"\x48\x8b\x06\xc3",4); w.Rsi=0; w.Rax=99;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
    CHECK(w.Rip==base+32 && w.Rsp==sp-16 && w.Rax==99 && stack[110]==base+21);
    /* Indirect CALL and JMP with two alternating targets on another page. */
    memcpy(p,"\xff\xd1\xff\xe2",4); w.Rdx=base;
    for(unsigned i=0;i<2;i++) { memcpy(p+pg+i*16,"\x83\xc0\x01\xc3",4); p[pg+i*16+2]+=i; }
    dirty.size=2*pg; CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    ras=query_tel_u64("ras_hits");
    uint64_t ic=query_tel_u64("ic_hits");
    for (unsigned i=0;i<8;i++) {
        w.Rip=base; w.Rcx=base+pg+16*(i&1); w.Rsp=sp; w.Rax=0; s.max_steps=400;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==100*(1+(i&1)) && w.Rip==base && w.Rsp==sp);
    }
#if defined(__aarch64__)
    CHECK(query_tel_u64("ic_hits")>ic+100);
    {
        const char *cr_env = getenv("AOTX_CALLRET");
        const char *gf_env = getenv("AOTX_GAME_FAST");
        bool ras_on = cr_env ? (strcmp(cr_env, "0") != 0) : (gf_env && !strcmp(gf_env, "1"));
        if (ras_on) CHECK(query_tel_u64("ras_hits")>ras+100); /* FF /2 also pushes a continuation */
        for (unsigned i=0;i<64;i++) {
            w.Rip=base; w.Rsp=sp; s.max_steps=1;
            CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==w.Rcx);
            s.max_steps=2;
            CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rip==base+2 && w.Rsp==sp);
        }
        if (ras_on) CHECK(query_tel_u64("ras_hits")>ras+160);
        else (void)ras;
        s.max_steps=400; w.Rip=base;
    }
#else
    (void)ic;
#endif
    bits[(w.Rcx>>18)-(base>>18)]=1ULL<<((w.Rcx>>12)&63);
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_CALL_EC && w.Rip==w.Rcx && w.Rsp==sp-8);
    memset(bits,0,sizeof bits); p[pg+18]=7; dirty.addr=base+pg+18; dirty.size=1;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; w.Rax=0; w.Rsp=sp;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==700 && w.Rsp==sp);
    /* Prefix + infinite inner loop. Check the last partial iteration. */
    dirty.addr=base; dirty.size=4096;
    memcpy(p,"\x31\xc0\x83\xc0\x01\xeb\xfb",7);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    uint64_t hits=query_tel_u64("jit_hits");
    for(unsigned i=0;i<2;i++) {
        w.Rip=base; s.max_steps=8001+i;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.executed_steps==s.max_steps && w.Rip==base+2+3*i && w.Rax==4000+i);
    }
    {
        uint64_t hd = query_tel_u64("jit_hits") - hits;
        CHECK(runner_multiblock() ? (hd >= 1u && hd < 10u) : (hd >= 1u));
    }
    p[4]=3; CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; s.max_steps=8001; CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==12000);
    /* ADD kills incoming flags. CMP must be exact at either exit,
     * including the budget refund when the branch would be taken. */
    memcpy(p,"\x31\xc0\x83\xc0\x01\x39\xc8\x75\xf9\xeb\xfe",11);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned i=0;i<2;i++) {
        w.Rip=base; w.Rcx=3000+i; s.max_steps=9001;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==3000 && s.executed_steps==9001);
        CHECK(w.Rip==base+(i?2:9) && (w.EFlags&0x8d5)==(i?0x95:0x44));
    }
    /* Third load faults: flags from CMP on the previous iteration. */
    memcpy(p,"\x31\xc0\x8b\x16\x48\x83\xc6\x04\x83\xc0\x01\x83\xf8\x05\x75\xf2",16);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    CHECK(!mprotect(p+3*pg,pg,PROT_NONE));
    w.Rsi=base+3*pg-8; w.Rip=base;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
    CHECK(w.Rip==base+2 && w.Rax==2 && w.Rsi==base+3*pg && s.fault_va==w.Rsi && (w.EFlags&0x8d5)==0x91);
    dirty.size=2*pg;
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&dirty) && !munmap(p,region));
    fprintf(stderr,"w6_2_runner: TSO13 concurrent revoke, SMC, deep calls, redirected return, IC, inner loop and fault PASS\n");
}

/* TSO11: a result-only check could pass with two separately linked slots.
 * Require one hit per iteration, including the path skipping the ADD. */
static void test_lushfoil_tso11(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *p = mmap(NULL, page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    uint64_t base = (uintptr_t)p;
    struct aotx_uc_register_module_args m = {.image_base=base, .image_size=page};
    struct aotx_uc_mem_args dirty = {.addr=base, .size=32};
    struct aotx_w62_win64_ctx w = {.ContextFlags=AOTX_W62_CTX_FULL, .EFlags=0x202,
        .MxCsr=0x1f80, .FltMxCsr=0x1f80};
    uint64_t bits[2] = {0}; /* same eager admission as Wine */
    struct aotx_uc_simulate_args s = {.win_ctx_ptr=(uintptr_t)&w,
        .ec_code_bitmap=(uintptr_t)bits-(base>>18)*8};
    /* test ecx,ecx; jz join; add eax,3; join: add ebx,1; jmp entry */
    memcpy(p,"\x85\xc9\x74\x03\x83\xc0\x03\x83\xc3\x01\xeb\xf4",12);
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE,&m));
    uint64_t dfe=query_tel_u64("jit_dfe_elided");
    for (unsigned taken=0; taken<2; ++taken) {
        w.Rip=base; w.Rcx=!taken; w.Rax=w.Rbx=0; s.max_steps=500*(5-taken);
        uint64_t hits=query_tel_u64("jit_hits");
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
        CHECK(s.executed_steps==s.max_steps && w.Rip==base && w.Rax==1500*(!taken) && w.Rbx==500);
        {
            uint64_t hd = query_tel_u64("jit_hits") - hits;
            CHECK(runner_multiblock() ? (hd >= 1u && hd <= 10u) : (hd >= 500u));
        }
    }
    CHECK(query_tel_u64("jit_dfe_elided")>=dfe+2);
    p[6]=7; dirty.addr=base+6; dirty.size=1;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned i=0; i<5; ++i) {
        const unsigned off[]={0,2,4,7,10};
        w.Rip=base; w.Rcx=1; w.Rax=w.Rbx=0; s.max_steps=32770+i;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
        CHECK(w.Rip==base+off[i] && w.Rax==7*(6554+(i>=3)) && w.Rbx==6554+(i>=4));
    }
    /* CMP; JE rel32; add ebx,1; join: faulting load. Both incoming
     * flag values are live and the taken edge must bypass the ADD. */
    memcpy(p,"\x83\xf9\x01\x0f\x84\x03\0\0\0\x83\xc3\x01\x48\x8b\x16\xeb\xef",17);
    dirty.addr=base; dirty.size=17;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned taken=0; taken<2; ++taken) {
        w.Rip=base; w.Rcx=taken; w.Rsi=0x80; w.Rbx=UINT32_MAX; w.Rdx=111; w.EFlags=0x202;
        uint64_t hits=query_tel_u64("jit_hits");
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
        CHECK(s.ntstatus==AOTX_NTSTATUS_ACCESS_VIOLATION && s.fault_va==0x80 && w.Rip==base+12);
        CHECK(w.Rdx==111 && w.Rbx==(taken?UINT32_MAX:0) && (w.EFlags&0x8d5)==(taken?0x44:0x55));
        {
            uint64_t hd = query_tel_u64("jit_hits") - hits;
            CHECK(runner_multiblock() ? (hd == 1u) : (hd >= 2u));
        }
    }
    /* SUB; JNZ; add eax,1; join: xor ebx,ebx; back. */
    memcpy(p,"\x83\xe9\x01\x75\x03\x83\xc0\x01\x31\xdb\xeb\xf4",12);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; w.Rcx=3; w.Rax=0; s.max_steps=4001;
    dfe=query_tel_u64("jit_dfe_elided");
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
    CHECK(w.Rip==base && w.Rax==1 && w.Rcx==UINT32_C(3)-1000 && !w.Rbx);
    CHECK(query_tel_u64("jit_dfe_elided")>=dfe+(runner_multiblock()?2u:1u));
    /* TEST clears carry (ARM CMP #0 sets C). The second branch is also
     * a join, so it must not fuse with the optional ADD before it. */
    memcpy(p,"\x85\xc9\x72\x03\x83\xc0\x01\x74\x03\x83\xc3\x01\x31\xd2\xeb\xf0",16);
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; w.Rcx=1; w.Rax=UINT32_MAX; w.Rbx=0; s.max_steps=6999;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
    CHECK(w.Rip==base && w.Rax==999 && w.Rbx==999);
    /* JE bypasses ADD and arrives at the second branch with TEST's ZF. */
    p[2]=0x74;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; w.Rcx=0; w.Rax=1; w.Rbx=0; s.max_steps=5000;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
    CHECK(w.Rip==base && w.Rax==1 && !w.Rbx);
    dirty.size=page;
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&dirty) && !munmap(p,page));
    fprintf(stderr,"w6_2_runner: TSO11 Jcc paths, DFE, SMC, precise flags and budget PASS\n");
}

/* TSO10. Two displacements, deliberately undecodable holes, one back edge.
 * Count actual JIT hits: a result-only check would also pass in S1A. */
static void test_lushfoil_tso10(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *p = mmap(NULL, 2*page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    uint64_t base = (uintptr_t)p, bits[2] = {0};
    memset(p, 0xcc, 128);
    memcpy(p, "\x48\x83\xc0\x01\xe9\x07\0\0\0", 9); /* add; jmp +16 */
    memcpy(p+16, "\xeb\x0e", 2);                         /* jmp +32 */
    memcpy(p+32, "\x48\x83\xc0\x05\xeb\xda", 6);        /* add; back */
    struct aotx_uc_register_module_args m = {.image_base=base, .image_size=page};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE, &m));
    struct aotx_w62_win64_ctx w = {.ContextFlags=AOTX_W62_CTX_FULL, .EFlags=0x202,
        .Rip=base, .MxCsr=0x1f80, .FltMxCsr=0x1f80};
    struct aotx_uc_simulate_args s = {.win_ctx_ptr=(uintptr_t)&w, .max_steps=2500,
        .ec_code_bitmap=(uintptr_t)bits-(base>>18)*8};
    uint64_t dfe=query_tel_u64("jit_dfe_elided"), hits=query_tel_u64("jit_hits");
    CHECK(!uc_call(AOTX_UC_SIMULATE, &s));
    CHECK(s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT && s.executed_steps==2500 && w.Rip==base && w.Rax==3000);
    {
        uint64_t hd = query_tel_u64("jit_hits") - hits;
        uint64_t dd = query_tel_u64("jit_dfe_elided") - dfe;
        CHECK(runner_multiblock() ? (hd >= 1u && hd <= 10u && dd >= 1u) : (hd >= 500u));
    }
    struct aotx_uc_mem_args dirty={.addr=base+35, .size=1};
    p[35]=7;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for (unsigned i=0;i<5;i++) {
        w.Rip=base; w.Rax=0; s.max_steps=32770+i;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s));
        const unsigned off[]={0,4,16,32,36};
        CHECK(s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT && s.executed_steps==s.max_steps);
        CHECK(w.Rip==base+off[i] && w.Rax==6554*8+(i!=0)+7*(i==4));
    }
    /* A trap before the second writer must make the first ADD flags live. */
    memcpy(p+32, "\x48\x8b\x1e\x31\xc0\xeb\xd9", 7);
    dirty.addr=base+32; dirty.size=7;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=base; w.Rax=UINT64_MAX; w.Rsi=0x80; w.Rbx=111; w.EFlags=0x202;
    hits=query_tel_u64("jit_hits");
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
    CHECK(s.ntstatus==AOTX_NTSTATUS_ACCESS_VIOLATION && s.fault_va==0x80 && w.Rip==base+32);
    CHECK(w.Rbx==111 && !w.Rax && (w.EFlags&0x8d5)==0x55 &&
          (runner_multiblock() ? (query_tel_u64("jit_hits")==hits+1) : (query_tel_u64("jit_hits")>=hits+2)));
    /* No stale superblock on a change to the very same bitmap. */
    bits[0]=1ULL<<((base>>12)&63); w.Rip=base;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
    CHECK(s.target_ec_va==base && !s.executed_steps && !w.Rax);
    /* FE high byte, CF preservation; MOVHPD in both directions, aliasing
     * BLENDVPS and both forms of MOVDDUP. No step may fall through to S1A. */
    const uint8_t ops[] = {
        0xfe,0xc4, 0x66,0x0f,0x16,0x09, 0x66,0x0f,0x17,0x49,8,
        0xf2,0x0f,0x12,0x11, 0xf2,0x0f,0x12,0xda, 0x66,0x0f,0x38,0x14,0xc2, 0xc3
    };
    memcpy(p+64,ops,sizeof(ops));
    memcpy(p+96,"\xf0\x48\x0f\xc1\x19\xeb\xf9",7); /* lock xadd [rcx],rbx; back */
    dirty.addr=base+64; dirty.size=48;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    bits[0]=0;
    uint64_t data[2]={0x177,0}, stack=0x700000960000;
    w.Rip=base+64; w.Rax=0x7f01; w.Rcx=(uintptr_t)data; w.Rsp=(uintptr_t)&stack; w.EFlags=0x203;
    memcpy(w.Xmm[0],(uint64_t[]){0x80000000,0x80000000},16);
    s.stop_rip=stack; s.max_steps=128;
    for (unsigned i=0; i<5; ++i) {
        struct aotx_w62_win64_ctx warm=w;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_RETURN);
        w=warm; data[1]=0;
    }
    uint64_t slow=query_tel_u64("stage1_steps");
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_RETURN);
    CHECK(w.Rax==0x8001 && (w.EFlags&0x8d5)==0x891 && data[1]==data[0]);
    CHECK(!memcmp(w.Xmm[1]+8,data,8) && !memcmp(w.Xmm[0],data,16));
    CHECK(!memcmp(w.Xmm[2],data,16) && !memcmp(w.Xmm[3],data,16));
    CHECK(query_tel_u64("stage1_steps")==slow);
    s.stop_rip=0; w.Rip=base+96; w.Rcx=0x80; w.Rbx=9; w.EFlags=0x203;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
    CHECK(w.Rip==base+96 && s.fault_va==0x80 && w.Rbx==9 && w.EFlags==0x203);
    w.Rcx=(uintptr_t)data; s.max_steps=2; data[0]=UINT64_MAX;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
    CHECK(w.Rip==base+96 && data[0]==8 && w.Rbx==UINT64_MAX && (w.EFlags&0x8d5)==0x11);
    dirty.addr=base; dirty.size=2*page;
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&dirty) && !munmap(p,2*page));
    fprintf(stderr,"w6_2_runner: TSO10 superblock, DFE, tail SMC, precise fault, budget and EC PASS\n");
}

/* TSO9: two registered x86 ranges sharing one pinned bank. The source
 * has both a patchable forward edge and an indirect cross-range edge.
 * Force the same L1 line in the old (va ^ va>>12) indexing scheme. */
static void test_lushfoil_tso9(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *a = mmap(NULL, 2 * page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(a != MAP_FAILED);
    uint8_t *b = a + page + ((((uintptr_t)a >> 12) ^ ((uintptr_t)(a+page) >> 12)) & 4095u);
    if (b + 8 >= a + 2 * page) b = a + page + 256;
    memcpy(a, "\xeb\x0e", 2);                  /* jmp a+16 */
    memcpy(a+16, "\xff\xe1", 2);              /* jmp rcx */
    memcpy(b, "\x48\x83\xc0\x01\xff\xe2", 6); /* add rax,1; jmp rdx */
    for (unsigned i=0; i<2; ++i) {
        struct aotx_uc_register_module_args m = {.image_base=(uintptr_t)(a+i*page), .image_size=page};
        CHECK(!uc_call(AOTX_UC_REGISTER_MODULE, &m));
    }
    struct aotx_w62_win64_ctx w = {.ContextFlags=AOTX_W62_CTX_FULL, .EFlags=0x202,
        .Rcx=(uintptr_t)b, .Rdx=(uintptr_t)a, .MxCsr=0x1f80, .FltMxCsr=0x1f80};
    struct aotx_uc_simulate_args s = {.win_ctx_ptr=(uintptr_t)&w, .max_steps=1024};
    for (unsigned i=0; i<3; ++i) {
        w.Rip=(uintptr_t)a; w.Rax=0;
        CHECK(!uc_call(AOTX_UC_SIMULATE, &s));
        CHECK(s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT && s.executed_steps==1024 && w.Rax==256 && w.Rip==(uintptr_t)a);
    }
    uint64_t before=query_tel_u64("jit_entries"), direct=query_tel_u64("jit_unlinked");
    w.Rax=0;
    CHECK(!uc_call(AOTX_UC_SIMULATE, &s) && w.Rax==256 && s.executed_steps==1024);
    fprintf(stderr,"TSO9 warm entry delta=%llu direct=%llu\n",(unsigned long long)(query_tel_u64("jit_entries")-before),(unsigned long long)(query_tel_u64("jit_unlinked")-direct));
    CHECK(query_tel_u64("jit_entries") - before <= 2 && query_tel_u64("jit_unlinked") == direct);
    for (unsigned tail=1; tail<=4; ++tail) {
        w.Rip=(uintptr_t)a; w.Rax=0; s.max_steps=128+tail;
        CHECK(!uc_call(AOTX_UC_SIMULATE, &s));
        uint64_t pc[]={(uintptr_t)a,(uintptr_t)(a+16),(uintptr_t)b,(uintptr_t)(b+4)};
        CHECK(s.executed_steps==s.max_steps && w.Rip==pc[tail%4] && w.Rax==32u+(tail>=3));
    }
    struct aotx_uc_mem_args dirty={.addr=(uintptr_t)b+3, .size=1};
    b[3]=3;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    w.Rip=(uintptr_t)a; w.Rax=0; s.max_steps=1024;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==768);
    /* Back the two guest addresses with real bitmap words. Flip a bit
     * without changing the map address after priming both L1 ways. */
    uint64_t bits[2] = {0};
    size_t wi = ((uintptr_t)b >> 18) - ((uintptr_t)a >> 18);
    CHECK(wi < 2);
    s.ec_code_bitmap = (uintptr_t)bits - ((uintptr_t)a >> 18) * 8;
    w.Rip=(uintptr_t)a; w.Rax=0;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==768);
    bits[wi] = 1ULL << (((uintptr_t)b >> 12) & 63);
    w.Rip=(uintptr_t)a; w.Rax=0;
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==0 && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
    CHECK(s.target_ec_va==(uintptr_t)b && s.executed_steps==2);
    bits[wi]=0;
    /* Link across a 4K boundary inside one registered region. Change the
     * live EC bit without invalidating the compiled branch or target. */
    uint8_t *pair=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(pair!=MAP_FAILED);
    uint8_t *dst=pair+4096;
    int32_t disp=4096-5;
    pair[0]=0xe9; memcpy(pair+1,&disp,sizeof disp);
    memcpy(dst,"\x48\x83\xc0\x01\xff\xe2",6);
    struct aotx_uc_register_module_args module={.image_base=(uintptr_t)pair,.image_size=2*page};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE,&module));
    uint64_t saved=s.ec_code_bitmap;
    s.ec_code_bitmap=(uintptr_t)bits-((uintptr_t)pair>>18)*8;
    w.Rdx=(uintptr_t)pair; s.max_steps=300;
    for (unsigned i=0;i<3;i++) {
        w.Rip=(uintptr_t)pair; w.Rax=0;
        direct=query_tel_u64("jit_unlinked");
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==100 && w.Rip==(uintptr_t)pair);
        if(i==2) CHECK(query_tel_u64("jit_unlinked")==direct);
    }
    bits[((uintptr_t)dst>>18)-((uintptr_t)pair>>18)] = 1ULL << (((uintptr_t)dst>>12)&63);
    CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_CALL_EC);
    CHECK(s.executed_steps==1 && s.target_ec_va==(uintptr_t)dst && w.Rax==100);
    memset(bits,0,sizeof bits);
    struct aotx_uc_mem_args unmap_pair={.addr=(uintptr_t)pair,.size=2*page};
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&unmap_pair) && !munmap(pair,2*page));
    s.ec_code_bitmap=saved; s.max_steps=1024; w.Rdx=(uintptr_t)a;
    uint32_t flips = w82b_switch_count();
    for (unsigned i=1;i<=70;i++) {
        b[3]=(uint8_t)i;
        CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
        w.Rip=(uintptr_t)a; w.Rax=0;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && w.Rax==256*i && s.executed_steps==1024);
    }
    CHECK(w82b_switch_count() >= flips+2);
    /* Direct forward edge into a backward branch, with a slice too short
     * for the last reservation and a hot target patched after publication. */
    memcpy(a+64,"\xeb\x0e",2);
    memcpy(a+80,"\x48\x83\xc0\x01\xeb\xea",6);
    for(unsigned i=0;i<5;i++) {
        w.Rip=(uintptr_t)(a+64); w.Rax=0; s.max_steps=32769+i;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_STEP_LIMIT);
        uint64_t pcs[]={(uintptr_t)(a+64),(uintptr_t)(a+80),(uintptr_t)(a+84)};
        CHECK(s.executed_steps==s.max_steps && w.Rip==pcs[s.max_steps%3] && w.Rax==(s.max_steps+1)/3);
    }
    b[3]=3;
    /* Replace destination by a faulting load after a committed add. */
    memcpy(b+4,"\x48\x8b\x1e",3); w.Rsi=0; w.Rbx=111;
    dirty.addr=(uintptr_t)b; dirty.size=7;
    CHECK(!uc_call(AOTX_UC_FLUSH_ICACHE,&dirty));
    for(unsigned i=0;i<8;i++) {
        w.Rip=(uintptr_t)a; w.Rax=0;
        CHECK(!uc_call(AOTX_UC_SIMULATE,&s) && s.stop_reason==AOTX_SIM_STOP_EXCEPTION);
        CHECK(s.ntstatus==AOTX_NTSTATUS_ACCESS_VIOLATION && w.Rip==(uintptr_t)(b+4) && w.Rax==3 && w.Rbx==111 && !s.fault_va);
    }
    dirty.addr=(uintptr_t)a; dirty.size=2*page;
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&dirty) && !munmap(a,2*page));
    fprintf(stderr,"w6_2_runner: TSO9 cross-range, EC, back-edge, bank reuse, SMC and fault PASS\n");
}

/* One independently registered block per encoding, including every imm8.
 * The common ADD seeds flags with OF|SF|AF|PF and clear CF/ZF. */
static void test_lushfoil_tso8(void) {
    const unsigned counts[] = {0,1,16,31,32};
    const unsigned shifts[] = {0,1,4,5,7};
    const uint8_t packed[] = {0xd1,0xd2,0xe2,0xf1,0xf2};
    const uint8_t ops[][8] = {
        {0x66,0x98,0xc3}, {0x98,0xc3}, {0x48,0x98,0xc3},
        {0xf7,0xea,0xc3}, {0x48,0xf7,0x29,0xc3}, /* edx aliases output; [rcx] */
        {0x66,0x0f,0xe5,0xc1,0xc3}, {0x66,0x0f,0x38,0x17,0x01,0xc3},
        {0x66,0xd3,0x23,0xc3} /* shl [rbx],cl */
    };
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, page, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED);
    for (unsigned i = 0; i < 43; ++i) {
        uint8_t *p = code + 32*i;
        memcpy(p, (uint8_t[]){0x41,0x83,0xc0,1}, 4);
        if (i < 25) memcpy(p+4, (uint8_t[]){0x66,0xc1,0xc0+8*shifts[i/5],counts[i%5],0xc3}, 5);
        else if (i < 30) memcpy(p+4, (uint8_t[]){0x66,0xd3,0xc0+8*shifts[i-25],0xc3}, 4);
        else if (i < 35) memcpy(p+4, (uint8_t[]){0x66,0x0f,packed[i-30],0xc1,0xc3}, 5);
        else memcpy(p+4, ops[i-35], 8);
    }
    struct aotx_uc_register_module_args rm = {.image_base=(uintptr_t)code,.image_size=page};
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE, &rm));
    _Alignas(16) uint64_t stack[16];
    struct aotx_w62_win64_ctx base = {
        .ContextFlags=AOTX_W62_CTX_FULL, .Rsp=(uintptr_t)&stack[8], .EFlags=0x203,
        .R8=0x7fffffff, .Rax=UINT64_C(0xaabbccdd80018083), .MxCsr=0x1f80, .FltMxCsr=0x1f80
    }, in, want;
    for (unsigned i = 0; i < 5; ++i) for (unsigned j = 0; j < 5; ++j) {
        unsigned n = counts[j]&31, op = shifts[i], cf = 0, f = 0xa96;
        uint16_t x = base.Rax;
        for (unsigned k = 0; k < n; ++k) {
            cf = (op==0 || op==4) ? x>>15 : x&1;
            if (op==0 || op==4) x = (x<<1) | (op==0 ? cf : 0);
            else x = (x>>1) | (op==1 ? cf<<15 : op==7 ? x&0x8000 : 0);
        }
        if (n && op < 2) {
            f |= cf;
            if (n==1 && !((x>>15) ^ (op==0 ? cf : (x>>14)&1))) f &= ~0x800;
        } else if (n) {
            f = 0x202 | cf | (x ? 0 : 64) | ((x>>8)&128) | (!__builtin_parity(x&255) ? 4 : 0);
            if (n==1 && (op==5 || (op==4 && ((x>>15)^cf)))) f |= 0x800;
        }
        in = base; in.Rcx = counts[j]; want = in; want.Rax = (in.Rax & ~65535ULL) | x;
        in.Rip = (uintptr_t)(code + 32*(5*i+j));
        lushfoil_check_flags(&in, want, false, true, 0, f);
        in.Rip = (uintptr_t)(code + 32*(25+i));
        lushfoil_check_flags(&in, want, false, true, 0, f);
    }
    const uint64_t vc[] = {0,1,15,16,31,32,UINT64_C(1)<<32,UINT64_MAX};
    for (unsigned i=0; i<5; ++i) for (unsigned j=0; j<8; ++j) {
        unsigned width = (packed[i]&1) ? 16 : 32, n = vc[j]>=width ? width : (unsigned)vc[j];
        in = base; in.Rip = (uintptr_t)(code + 32*(30+i));
        memcpy(in.Xmm[1], (uint64_t[]){vc[j],UINT64_MAX}, 16);
        memcpy(in.Xmm[0], (uint32_t[]){0x80018001,15,UINT32_MAX,0x7fffffff}, 16);
        want = in;
        for (unsigned k=0; k<16; k+=width/8) {
            uint32_t v=0; memcpy(&v,in.Xmm[0]+k,width/8);
            if (i==2) v = (int32_t)v >> (n==32 ? 31 : n);
            else v = n==width ? 0 : i<2 ? v>>n : v<<n;
            memcpy(want.Xmm[0]+k,&v,width/8);
        }
        lushfoil_check(&in,want,false,true,0);
    }
    for (unsigned i=0; i<3; ++i) {
        in=base; in.Rip=(uintptr_t)(code+32*(35+i)); want=in;
        want.Rax = i==0 ? UINT64_C(0xaabbccdd8001ff83) : i==1 ? 0xffff8083 : UINT64_C(0xffffffff80018083);
        lushfoil_check(&in,want,false,true,0);
    }
    for (unsigned wide=0; wide<2; ++wide) for (int64_t factor=-1; factor<=1; ++factor) {
        in=base; in.Rip=(uintptr_t)(code+32*(38+wide)); in.Rax=wide ? INT64_MIN : INT32_MIN;
        in.Rdx=factor; in.Rcx=(uintptr_t)&factor; want=in;
        want.Rax = !factor ? 0 : wide ? (uint64_t)INT64_MIN : (uint32_t)INT32_MIN;
        want.Rdx = factor>0 ? (wide ? UINT64_MAX : UINT32_MAX) : 0;
        lushfoil_check_flags(&in,want,false,true,0, factor<0 ? 0xa97 : 0x296);
    }
    in=base; in.Rip=(uintptr_t)(code+32*40);
    memcpy(in.Xmm[0],(int16_t[]){-32768,32767,1,-1,32767,-1,0,123},16);
    memcpy(in.Xmm[1],(int16_t[]){-32768,-32768,-1,1,32767,-1,3,-123},16); want=in;
    memcpy(want.Xmm[0],(int16_t[]){16384,-16384,-1,-1,16383,0,0,-1},16);
    lushfoil_check(&in,want,false,true,0);
    for (unsigned k=0; k<4; ++k) {
        _Alignas(16) uint64_t src[] = {k&1,k&2};
        in=base; in.Rip=(uintptr_t)(code+32*41); in.Rcx=(uintptr_t)src; in.Xmm[0][0]=1;
        lushfoil_check_flags(&in,in,false,true,0,0x202 | (k&1 ? 0 : 64) | (k&2 ? 0 : 1));
    }
    uint32_t mem=0xbaad8003;
    in=base; in.Rip=(uintptr_t)(code+32*42); in.Rbx=(uintptr_t)&mem; in.Rcx=1;
    for (unsigned i=0;i<8;i++) {
        mem=0xbaad8003; lushfoil_check_flags(&in,in,false,false,0,0xa07); CHECK(mem==0xbaad0006);
    }
    struct aotx_uc_mem_args un = {.addr=(uintptr_t)code,.size=page};
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP,&un) && !munmap(code,page));
}

static void test_w82b_lushfoil_simd_div(void) {
    enum { BLEND, ROOT, RSQ, TOINT, DQPD, SAT, CVT, UNPACK, MUL, MOV, D32, I32, D64, I64, DM32, IM64, DAX64, IDX32,
           MASK, DUP, CMOV, CMOV_FALSE, CMOV_FUSED, ADDPS3, ADDREG, INSERT, ROUND, ROUND_RC, MASKPD, PD0, PD7 = PD0 + 7, CMP0, CMP7 = CMP0 + 7 };
    static const uint8_t ops[][32] = {
        [MASK] = {0x45,0x0f,0x50,0xcf,0xc3}, /* movmskps r9d,xmm15 */
        [DUP] = {0xf3,0x0f,0x16,0x01, 0xf3,0x0f,0x12,0x11, /* high/low [rcx] */
                 0xf3,0x0f,0x16,0xdb, 0xf3,0x0f,0x12,0xe4,0xc3}, /* in place */
        [CMOV] = {0x66,0x45,0x0f,0x4f,0xca, 0x66,0x45,0x0f,0x4c,0xda, /* g r9w,r10w; l r11w,r10w */
                  0x66,0x44,0x0f,0x47,0x21,0xc3}, /* a r12w,[rcx] */
        [CMOV_FALSE] = {0x66,0x0f,0x44,0x01,0xc3}, /* z ax,[rcx] still reads memory */
        [CMOV_FUSED] = {0x39,0xd8, 0x66,0x45,0x0f,0x47,0xca, /* cmp eax,ebx; cmova r9w,r10w */
                        0x41,0x83,0xe8,1, 0x41,0x83,0xc0,1,0xc3}, /* restore r8d and ADD flags */
        [ADDPS3] = {0xf2,0x44,0x0f,0xd0,0x01,0xc3}, /* xmm8,[rcx] */
        [ADDREG] = {0xf2,0x45,0x0f,0xd0,0xc1,0xc3},
        [INSERT] = {0x66,0x0f,0x3a,0x21,0x01,0xe2, /* m32 -> lane 2, clear 1 */
                    0x66,0x0f,0x3a,0x21,0xdb,0x94,0xc3}, /* alias: 2 -> 1 then clear 2 */
        [ROUND] = {0x66,0x0f,0x3a,0x08,0x01,0xf8,0xc3},
        [ROUND_RC] = {0x66,0x0f,0x3a,0x08,0xc0,4,0xc3},
        [MASKPD] = {0x66,0x45,0x0f,0x50,0xcf,0xc3},
        [CMP7] = {0}, /* generate all eight predicates below */
        [BLEND] = {0x66,0x0f,0x3a,0x0d,0x01,0xfd, 0x66,0x0f,0x3a,0x0c,0xd1,0xfa,
                   0x66,0x0f,0x3a,0x0e,0xd9,0xa5,0xc3},
        [TOINT] = {0xf3,0x0f,0x2d,0xc1, 0xf3,0x48,0x0f,0x2c,0xd1,
                   0xf2,0x4c,0x0f,0x2d,0x09, 0xf2,0x44,0x0f,0x2c,0x11,
                   0xf3,0x44,0x0f,0x2c,0xd9,0xc3},
        [ROOT] = {0x66,0x0f,0x51,0x01, 0xf3,0x0f,0x51,0xd1, 0x0f,0x51,0xd9,
                  0xf2,0x0f,0x51,0x21,0xc3},
        [RSQ] = {0xf3,0x0f,0x52,0x01,0x0f,0x52,0xd1,0xc3},
        [DQPD] = {0xf3,0x0f,0xe6,0x01,0xf3,0x0f,0xe6,0xc9,0xc3},
        [SAT] = {0x66,0x0f,0xd8,0xc1,0x0f,0x13,0x01,0xc3},
        [CVT] = {
            0xf3,0x0f,0x5b,0xc0, 0xf3,0x0f,0x5b,0x09, 0xf3,0x0f,0x5b,0xd3, /* CVTTPS2DQ self/m128/reg */
            0x0f,0x5b,0xe5, 0x66,0x0f,0x5b,0xf7, 0xc3 /* CVTDQ2PS, CVTPS2DQ */
        },
        [UNPACK] = {
            0x66,0x0f,0x14,0xc1, 0x66,0x0f,0x15,0x11, /* UNPCKLPD, UNPCKHPD [rcx] */
            0x0f,0x14,0xd9, 0x0f,0x15,0xe1, 0xc3       /* UNPCKLPS, UNPCKHPS */
        },
        [MUL] = {
            0x66,0x0f,0x38,0x40,0x01, 0x66,0x0f,0xd5,0xd3, /* PMULLD [rcx], PMULLW */
            0x66,0x44,0x0f,0xc5,0xca,0xfe, 0xc3             /* PEXTRW r9d,xmm2,6 (imm & 7) */
        },
        [MOV] = {
            0x0f,0x16,0x01, 0x0f,0x16,0xd1, /* MOVHPS [rcx], MOVLHPS */
            0x0f,0x12,0x19, 0x0f,0x12,0xe1, 0xc3 /* MOVLPS [rcx], MOVHLPS */
        },
        [D32] = {0xf7,0xf1,0xc3}, [I32] = {0xf7,0xf9,0xc3},
        [D64] = {0x48,0xf7,0xf1,0xc3}, [I64] = {0x48,0xf7,0xf9,0xc3},
        [DM32] = {0xf7,0x31,0xc3}, [IM64] = {0x48,0xf7,0x39,0xc3}, /* [rcx] */
        [DAX64] = {0x48,0xf7,0xf0,0xc3}, [IDX32] = {0xf7,0xfa,0xc3} /* divisor aliases output */
    };
    const uint8_t add[] = {0x41,0x83,0xc0,0x01};
    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED && !mprotect(code + page, page, PROT_NONE));
    uintptr_t pc[sizeof(ops) / sizeof(ops[0])];
    for (size_t i = 0; i < sizeof(pc) / sizeof(pc[0]); ++i) {
        uint8_t *p = code + 64 * i;
        pc[i] = (uintptr_t)p;
        memcpy(p, add, sizeof(add));
        if (i >= CMP0) {
            uint8_t pred = (uint8_t)(0xf8u | (i - CMP0)); /* only imm[2:0] matter */
            uint8_t cmp[] = {0x0f,0xc2,0x01,pred, 0x0f,0xc2,0xd1,pred, 0xc3}; /* [rcx], xmm1 */
            memcpy(p + sizeof(add), cmp, sizeof(cmp));
        } else if (i >= PD0) {
            uint8_t pred = (uint8_t)(0xf8u | (i - PD0));
            uint8_t cmp[] = {0x66,0x0f,0xc2,0x01,pred, 0x66,0x0f,0xc2,0xd1,pred, 0xc3};
            memcpy(p + sizeof(add), cmp, sizeof(cmp));
        } else memcpy(p + sizeof(add), ops[i], sizeof(ops[i]));
    }
    uint64_t lane = UINT64_C(0xfedcba9876543210);
    memcpy(code + page - 8, &lane, 8); /* a 16-byte MOVHPS/MOVLPS over-read faults */
    struct aotx_uc_register_module_args rm = { .image_base = (uintptr_t)code, .image_size = page };
    CHECK(!uc_call(AOTX_UC_REGISTER_MODULE, &rm));

    _Alignas(16) uint64_t stack[16];
    struct aotx_w62_win64_ctx base = {
        .ContextFlags = AOTX_W62_CTX_FULL, .Rsp = (uintptr_t)&stack[8], .EFlags = 0x203,
        .MxCsr = 0x1fa1, .FltMxCsr = 0x1fa1, .R8 = 0x7fffffff, .R9 = UINT64_MAX,
        .Rax = 73, .Rdx = 0, .Rbx = 3, .Rbp = 5, .Rsi = 6, .Rdi = 7,
        .R10 = 10, .R11 = 11, .R12 = 12, .R13 = 13, .R14 = 14, .R15 = 15
    };
    for (unsigned i = 0; i < 16; ++i) memset(base.Xmm[i], 0xa0 + i, 16);
    struct aotx_w62_win64_ctx in = base, want;
    _Alignas(16) const uint32_t add_rhs[] = {0x40000000,0x40000000,0x80000000,0x80000000};
    in.Rcx = (uintptr_t)add_rhs;
    memcpy(in.Xmm[8], (uint32_t[]){0x3f800000,0x3f800000,0,0x80000000}, 16);
    memcpy(in.Xmm[9], add_rhs, 16); want = in;
    memcpy(want.Xmm[8], (uint32_t[]){0xbf800000,0x40400000,0,0x80000000}, 16);
    in.Rip = pc[ADDPS3]; lushfoil_check(&in, want, false, true, 0);
    in.Rip = pc[ADDREG]; lushfoil_check(&in, want, false, true, 0);
    in.MxCsr = in.FltMxCsr = 0x1f80;
    memcpy(in.Xmm[8], (uint32_t[]){0xffc03456,0x7f800000,0,0x7f7fffff}, 16);
    memcpy(in.Xmm[9], (uint32_t[]){0x7f800001,0xff800000,0x7fc12345,0x7f7fffff}, 16);
    want = in; want.MxCsr = want.FltMxCsr = 0x1fa9;
    memcpy(want.Xmm[8], (uint32_t[]){0xffc03456,0xffc00000,0x7fc12345,0x7f800000}, 16);
    lushfoil_check(&in, want, false, true, 0);
    /* Default controls: IXC only, a quiet NaN in a subtract lane,
     * denormal input, and exact subnormal cancellation (replay with FZ off). */
    const uint32_t fp_edges[][4] = { /* lhs, rhs, lhs-rhs, new sticky bits */
        {0x3f800000,0x32800000,0x3f800000,32},
        {0x3f800000,0x7fc01234,0x7fc01234,0},
        {0,1,0x80000001,2},
        {0x00800001,0x00800000,1,0}
    };
    for (unsigned i = 0; i < sizeof(fp_edges)/sizeof(fp_edges[0]); ++i) {
        in = base; in.Rip = pc[ADDREG]; in.MxCsr = in.FltMxCsr = 0x1f84;
        memset(in.Xmm[8], 0, 16); memset(in.Xmm[9], 0, 16);
        memcpy(in.Xmm[8], &fp_edges[i][0], 4); memcpy(in.Xmm[9], &fp_edges[i][1], 4);
        want = in; want.MxCsr = want.FltMxCsr = in.MxCsr | fp_edges[i][3];
        memcpy(want.Xmm[8], &fp_edges[i][2], 4);
        lushfoil_check(&in, want, false, true, 0);
    }
    /* Unmasked invalid: neither XMM8 nor RET may commit. */
    in.MxCsr = in.FltMxCsr = 0x1f00;
    memcpy(in.Xmm[8],(uint32_t[]){0x7f800000,0,0,0},16);
    memcpy(in.Xmm[9],(uint32_t[]){0x7f800000,0,0,0},16);
    want = in; want.MxCsr = want.FltMxCsr = 0x1f01;
    lushfoil_check(&in, want, false, true, (aotx_ntstatus_t)0xc0000090u);
    /* Directed rounding, denormal inputs, exact subnormal cancellation,
     * independent DAZ and FTZ. */
    for (unsigned mode = 0; mode < 4; ++mode) {
        in.MxCsr = in.FltMxCsr = 0x5f80 | (mode & 1 ? 64 : 0) | (mode & 2 ? 0x8000 : 0);
        memcpy(in.Xmm[8],(uint32_t[]){0x00800001,0x3f800000,0,0},16);
        memcpy(in.Xmm[9],(uint32_t[]){0x00800000,0x33800000,0,1},16);
        want = in;
        want.MxCsr = want.FltMxCsr = in.MxCsr | 32 | (mode & 1 ? 0 : 2) | (mode & 2 ? 16 : 0);
        memcpy(want.Xmm[8],(uint32_t[]){mode & 2 ? 0 : 1,0x3f800001,0,mode ? 0 : 1},16);
        lushfoil_check(&in, want, false, true, 0);
    }
    in = base; in.Rip = pc[INSERT]; in.Rcx = (uintptr_t)(code + page - 4);
    memcpy(in.Xmm[3], add_rhs, 16); want = in;
    memset(want.Xmm[0]+4,0,4); memcpy(want.Xmm[0]+8,code+page-4,4);
    memcpy(want.Xmm[3]+4,add_rhs+2,4); memset(want.Xmm[3]+8,0,4);
    lushfoil_check(&in, want, false, true, 0);
    _Alignas(16) const uint32_t vals[] = {0x40200000,0xc0600000,0xbe800000,0xff812345};
    for (unsigned rc = 0; rc < 4; ++rc) {
        in = base; in.Rip = pc[MASKPD]; in.Xmm[15][7] = (rc & 1) << 7; in.Xmm[15][15] = (rc & 2) << 6;
        want = in; want.R9 = rc; lushfoil_check(&in, want, false, true, 0);
        in = base; in.Rip = pc[ROUND_RC]; in.MxCsr = in.FltMxCsr = 0x1f80 | (rc << 13);
        memcpy(in.Xmm[0], vals, 16); want = in; want.MxCsr = want.FltMxCsr = in.MxCsr | 0x21;
        memcpy(want.Xmm[0], (uint32_t[]){rc==2 ? 0x40400000 : 0x40000000,rc>=2 ? 0xc0400000 : 0xc0800000,
                                          rc==1 ? 0xbf800000 : 0x80000000,0xffc12345}, 16);
        lushfoil_check(&in, want, false, true, 0);
        if (!rc) {
            in.Rip = pc[ROUND]; in.Rcx = want.Rcx = (uintptr_t)vals;
            want.MxCsr = want.FltMxCsr = 0x1f81; lushfoil_check(&in, want, false, true, 0);
        }
    }
    _Alignas(16) const uint32_t invalid[] = {0x7fc12345,0x7f800000,0xff800000,0x4f000000};
    /* Lanes: less, equal (+0/-0), greater, unordered (NaN on either side). */
    static const unsigned masks[] = {2,1,3,8,13,14,12,7};
    _Alignas(16) const uint32_t rhs[] = {0,0x80000000,0x3f800000,0x7fc12345};
    for (unsigned k = 0; k < 8; ++k) {
        _Alignas(16) const uint64_t pd[] = {0x8000000000000000ULL,0xfff8000000000123ULL};
        in = base; in.Rip = pc[PD0+k]; in.Rcx = (uintptr_t)pd;
        in.MxCsr = in.FltMxCsr = 0x1f80;
        memcpy(in.Xmm[0],(double[]){0,1},16); memcpy(in.Xmm[2],(double[]){-1,2},16);
        memcpy(in.Xmm[1],(double[]){0,1},16); want = in;
        if (((k+1)&2) != 0) want.MxCsr = want.FltMxCsr = 0x1f81;
        for (unsigned j=0; j<2; ++j) {
            memset(want.Xmm[0]+8*j, masks[k] & (j ? 8 : 2) ? 255 : 0, 8);
            memset(want.Xmm[2]+8*j, masks[k] & (j ? 4 : 1) ? 255 : 0, 8);
        }
        lushfoil_check(&in, want, false, true, 0);
        in = base; in.Rip = pc[CMP0+k]; in.Rcx = (uintptr_t)rhs;
        memcpy(in.Xmm[0], (uint32_t[]){0xff800000,0,0x7f800000,0}, 16);
        memcpy(in.Xmm[2], in.Xmm[0], 16); memcpy(in.Xmm[2]+12, invalid, 4);
        memcpy(in.Xmm[1], rhs, 12); memset(in.Xmm[1]+12, 0, 4);
        want = in;
        for (unsigned j = 0; j < 4; ++j) memset(want.Xmm[0]+4*j, (masks[k] >> j) & 1 ? 0xff : 0, 4);
        memcpy(want.Xmm[2], want.Xmm[0], 16);
        lushfoil_check(&in, want, false, true, 0);
    }
    for (unsigned mask = 0; mask < 16; ++mask) {
        in = base; in.Rip = pc[MASK];
        for (unsigned j = 0; j < 4; ++j) in.Xmm[15][4*j+3] = (mask >> j) & 1 ? 0x80 : 0x7f;
        want = in; want.R9 = mask;
        lushfoil_check(&in, want, false, true, 0);
    }
    in = base; in.Rip = pc[DUP]; in.Rcx = (uintptr_t)rhs;
    memcpy(in.Xmm[3], rhs, 16); memcpy(in.Xmm[4], rhs, 16); want = in;
    for (unsigned j = 0; j < 4; ++j) {
        memcpy(want.Xmm[0]+4*j, &rhs[j|1], 4); memcpy(want.Xmm[2]+4*j, &rhs[j&2], 4);
    }
    memcpy(want.Xmm[3], want.Xmm[0], 16); memcpy(want.Xmm[4], want.Xmm[2], 16);
    lushfoil_check(&in, want, false, true, 0);
    in = base; in.Rip = pc[CMOV]; in.Rcx = (uintptr_t)(code + page - 2);
    in.R11 = in.R12 = UINT64_C(0x123456789abcdef0); want = in;
    want.R9 = UINT64_C(0xffffffffffff000a); want.R12 = UINT64_C(0x123456789abcfedc);
    lushfoil_check(&in, want, false, true, 0);
    in.Rip = pc[CMOV_FALSE]; lushfoil_check(&in, in, false, true, 0);
    in.Rip = pc[CMOV_FUSED]; want = in; want.R9 = UINT64_C(0xffffffffffff000a);
    lushfoil_check(&in, want, false, true, 0);
    in.Rax = 0; lushfoil_check(&in, in, false, true, 0);
    in = base; in.Rip = pc[BLEND]; in.Rcx = (uintptr_t)invalid; want = in;
    memcpy(want.Xmm[0], invalid, 8);
    for (unsigned j = 0; j < 8; ++j) {
        if (j & 2) memcpy(want.Xmm[2]+2*j, in.Xmm[1]+2*j, 2);
        if ((0xa5 >> j) & 1) memcpy(want.Xmm[3]+2*j, in.Xmm[1]+2*j, 2);
    }
    lushfoil_check(&in, want, false, true, 0);
    in = base; in.Rip = pc[ROOT];
    _Alignas(16) double squares[] = {2.25, 16.0}; in.Rcx = (uintptr_t)squares;
    memcpy(in.Xmm[1], (float[]){4,9,16,25}, 16); want = in;
    memcpy(want.Xmm[0], (double[]){1.5,4}, 16); memcpy(want.Xmm[2], (float[]){2}, 4);
    memcpy(want.Xmm[3], (float[]){2,3,4,5}, 16); memcpy(want.Xmm[4], (double[]){1.5}, 8);
    lushfoil_check(&in, want, false, true, 0);
    uint64_t special[] = {UINT64_C(0xbff0000000000000), UINT64_C(0x7ff0000000000000)};
    in.Rcx = (uintptr_t)special;
    memcpy(in.Xmm[1], (uint32_t[]){0x80000000,0x7fc12345,0x7f800000,0xff800000}, 16);
    want = in;
    memcpy(want.Xmm[0], (uint64_t[]){UINT64_C(0xfff8000000000000),special[1]}, 16);
    memcpy(want.Xmm[2], in.Xmm[1], 4); memcpy(want.Xmm[3], in.Xmm[1], 12);
    memcpy(want.Xmm[3]+12, (uint32_t[]){0xffc00000}, 4);
    memcpy(want.Xmm[4], want.Xmm[0], 8);
    lushfoil_check(&in, want, false, true, 0);
    static const uint32_t roots[][2] = {
        {0,0x7f800000},{0x80000000,0xff800000},{0x7f800000,0},{0xff800000,0xffc00000},
        {0xbf800000,0xffc00000},{0x7fc12345,0x7fc12345},{0x40800000,0x3f000000},
        {1,0x7f800000},{0x80000001,0xff800000},{0x7f812345,0x7fc12345}
    };
    for (unsigned k = 0; k < sizeof(roots)/sizeof(roots[0]); ++k) {
        in = base; in.Rip = pc[RSQ]; in.Rcx = (uintptr_t)&roots[k][0];
        for (int j = 0; j < 4; ++j) memcpy(in.Xmm[1]+4*j, &roots[k][0], 4);
        want = in; memcpy(want.Xmm[0], &roots[k][1], 4);
        for (int j = 0; j < 4; ++j) memcpy(want.Xmm[2]+4*j, &roots[k][1], 4);
        lushfoil_check(&in, want, false, true, 0);
    }
    static const struct { double v; int64_t nearest, down, up, trunc; } rounds[] = {
        {2.5,2,2,3,2}, {-3.5,-4,-4,-3,-3}, {0x1p31,0x80000000LL,0x80000000LL,0x80000000LL,0x80000000LL},
        {0x1p63,INT64_MIN,INT64_MIN,INT64_MIN,INT64_MIN}, {-0x1p64,INT64_MIN,INT64_MIN,INT64_MIN,INT64_MIN},
        {__builtin_inf(),INT64_MIN,INT64_MIN,INT64_MIN,INT64_MIN}, {-__builtin_inf(),INT64_MIN,INT64_MIN,INT64_MIN,INT64_MIN},
        {__builtin_nan(""),INT64_MIN,INT64_MIN,INT64_MIN,INT64_MIN}
    };
    for (unsigned k = 0; k < sizeof(rounds)/sizeof(rounds[0]); ++k) for (unsigned rc = 0; rc < 4; ++rc) {
        in = base; in.Rip = pc[TOINT]; in.Rcx = (uintptr_t)&rounds[k].v;
        in.MxCsr = in.FltMxCsr = 0x1f80 | (rc << 13);
        float x = (float)rounds[k].v; memcpy(in.Xmm[1], &x, 4); want = in;
        int64_t r = rc == 0 ? rounds[k].nearest : rc == 1 ? rounds[k].down : rc == 2 ? rounds[k].up : rounds[k].trunc;
        want.Rax = r > INT32_MAX || r < INT32_MIN ? 0x80000000u : (uint32_t)r;
        want.R9 = (uint64_t)r; want.Rdx = (uint64_t)rounds[k].trunc;
        want.R10 = want.R11 = rounds[k].trunc == INT64_MIN ? 0x80000000u : (uint32_t)rounds[k].trunc;
        lushfoil_check(&in, want, false, true, 0);
    }
    in = base; in.Rip = pc[DQPD]; in.Rcx = (uintptr_t)(code + page - 8);
    memcpy(in.Xmm[1], (int32_t[]){INT32_MIN,INT32_MAX}, 8); want = in;
    memcpy(want.Xmm[0], (double[]){(int32_t)lane,(int32_t)(lane >> 32)}, 16);
    memcpy(want.Xmm[1], (double[]){INT32_MIN,INT32_MAX}, 16);
    lushfoil_check(&in, want, false, true, 0);
    uint64_t stored = UINT64_MAX;
    in = base; in.Rip = pc[SAT]; in.Rcx = (uintptr_t)&stored; want = in;
    memset(want.Xmm[0], 0, 16); lushfoil_check(&in, want, false, true, 0); CHECK(stored == 0);
    in = base;
    in.Rip = pc[CVT]; in.Rcx = (uintptr_t)invalid;
    memcpy(in.Xmm[0], (uint32_t[]){0x3ff00000,0xc0300000,0x4effffff,0x7fc12345}, 16);
    memcpy(in.Xmm[3], (uint32_t[]){0xcf000001,0x80000000,0xcf000000,0x42280000}, 16);
    memcpy(in.Xmm[5], (int32_t[]){-9,0,17,INT32_MIN}, 16);
    memcpy(in.Xmm[7], (float[]){2.5f,-3.5f,1.75f,-1.25f}, 16);
    want = in;
    memcpy(want.Xmm[0], (int32_t[]){1,-2,2147483520,INT32_MIN}, 16);
    memcpy(want.Xmm[1], (uint32_t[]){0x80000000,0x80000000,0x80000000,0x80000000}, 16);
    memcpy(want.Xmm[2], (int32_t[]){INT32_MIN,0,INT32_MIN,42}, 16);
    memcpy(want.Xmm[4], (float[]){-9,0,17,-2147483648.0f}, 16);
    /* Only CVTPS2DQ follows MXCSR.RC; CVTTPS2DQ must always truncate. */
    static const int32_t rounded[4][4] = {
        {2,-4,2,-1}, {2,-4,1,-2}, {3,-3,2,-1}, {2,-3,1,-1}
    };
    for (unsigned rc = 0; rc < 4; ++rc) {
        in.MxCsr = in.FltMxCsr = base.MxCsr | (rc << 13);
        want.MxCsr = want.FltMxCsr = in.MxCsr;
        memcpy(want.Xmm[6], rounded[rc], 16);
        lushfoil_check(&in, want, false, true, 0);
    }

    _Alignas(16) const uint32_t words[] = {51,52,53,54};
    in = base; in.Rip = pc[UNPACK]; in.Rcx = (uintptr_t)words;
    for (unsigned i = 0; i < 5; ++i)
        memcpy(in.Xmm[i], (uint32_t[]){10*i+1,10*i+2,10*i+3,10*i+4}, 16);
    want = in;
    memcpy(want.Xmm[0], (uint32_t[]){1,2,11,12}, 16);
    memcpy(want.Xmm[2], (uint32_t[]){23,24,53,54}, 16);
    memcpy(want.Xmm[3], (uint32_t[]){31,11,32,12}, 16);
    memcpy(want.Xmm[4], (uint32_t[]){43,13,44,14}, 16);
    lushfoil_check(&in, want, false, true, 0);

    _Alignas(16) const uint32_t factors[] = {3,2,0x10001,0xffffffff};
    in = base; in.Rip = pc[MUL]; in.Rcx = (uintptr_t)factors;
    memcpy(in.Xmm[0], (uint32_t[]){0xffffffff,0x80000000,0x10001,17}, 16);
    memcpy(in.Xmm[2], (uint16_t[]){0xffff,0x8000,7,0x101,0,1,0x4001,9}, 16);
    memcpy(in.Xmm[3], (uint16_t[]){3,2,8,0x101,5,0xffff,2,11}, 16);
    want = in;
    memcpy(want.Xmm[0], (uint32_t[]){0xfffffffd,0,0x20001,0xffffffef}, 16);
    memcpy(want.Xmm[2], (uint16_t[]){0xfffd,0,56,0x201,0,0xffff,0x8002,99}, 16);
    want.R9 = 0x8002;
    lushfoil_check(&in, want, false, true, 0);

    in = base; in.Rip = pc[MOV]; in.Rcx = (uintptr_t)(code + page - 8);
    memcpy(in.Xmm[1], (uint64_t[]){11,12}, 16);
    want = in;
    memcpy(want.Xmm[0] + 8, &lane, 8);
    memcpy(want.Xmm[2] + 8, in.Xmm[1], 8);
    memcpy(want.Xmm[3], &lane, 8);
    memcpy(want.Xmm[4], in.Xmm[1] + 8, 8);
    lushfoil_check(&in, want, false, true, 0);

    static const struct {
        unsigned op;
        uint64_t hi, lo, divisor, quotient, remainder;
        aotx_ntstatus_t status;
    } cases[] = {
        {D32,1,7,3,0x55555557,2,0}, {D32,0,UINT32_MAX,1,UINT32_MAX,0,0},
        {I32,-1,-17,5,-3,-2,0}, {I32,0,17,-5,-3,2,0}, {I32,-1,-17,-5,3,-2,0},
        {I32,1,7,-3,-0x55555557,2,0}, {I32,-1,INT32_MIN,1,INT32_MIN,0,0},
        {D64,0,UINT64_MAX,2,INT64_MAX,1,0}, {I64,-1,-17,5,-3,-2,0},
        {I64,0,17,-5,-3,2,0}, {I64,-1,-17,-5,3,-2,0}, {I64,-1,INT64_MIN,1,INT64_MIN,0,0},
        {DM32,1,7,3,0x55555557,2,0}, {IM64,-1,-17,5,-3,-2,0},
        {DAX64,0,37,37,1,0,0}, {IDX32,-1,-17,-1,17,0,0},
        /* Nontrivial 128-bit dividends and #DE may retry in Stage 1A. */
        {D64,1,7,3,0x5555555555555557,2,0}, {I64,-2,-7,3,-0x5555555555555557,-2,0},
        {D32,1,77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {I32,-1,-77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {D64,0,77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {I64,-1,-77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {DM32,0,77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {IM64,-1,-77,0,0,0,AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO},
        {D32,3,7,3,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW},
        {D64,3,7,3,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW},
        {I32,-1,INT32_MIN,-1,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW},
        {I64,-1,INT64_MIN,-1,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW},
        {I32,INT32_MIN,0,-1,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW},
        {I64,INT64_MIN,0,-1,0,0,AOTX_NTSTATUS_INTEGER_OVERFLOW}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        unsigned op = cases[i].op;
        bool narrow = op == D32 || op == I32 || op == DM32 || op == IDX32;
        uint64_t poison = narrow ? UINT64_C(0xabad1dea00000000) : 0;
        uint64_t divisor = cases[i].divisor | poison;
        in = base; in.Rip = pc[op];
        in.Rdx = cases[i].hi | poison; in.Rax = cases[i].lo | poison;
        in.Rcx = (op == DM32 || op == IM64) ? (uintptr_t)&divisor : divisor;
        want = in;
        if (!cases[i].status) {
            want.Rax = narrow ? (uint32_t)cases[i].quotient : cases[i].quotient;
            want.Rdx = narrow ? (uint32_t)cases[i].remainder : cases[i].remainder;
        }
        bool wide = (op == D64 && in.Rdx) || (op == I64 && in.Rdx != (in.Rax >> 63 ? UINT64_MAX : 0));
        lushfoil_check(&in, want, true, !wide && !cases[i].status, cases[i].status);
    }
    /* Reuse the warmed memory forms with a guard page instead of a divisor/lane. */
    const unsigned faults[] = {MOV, MUL, DM32, IM64, CMP0, DUP, CMOV_FALSE, ADDPS3, INSERT, ROUND, PD0};
    for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); ++i) {
        in = base; in.Rip = pc[faults[i]]; in.Rcx = (uintptr_t)(code + page);
        lushfoil_check(&in, in, faults[i] == DM32 || faults[i] == IM64, false, AOTX_NTSTATUS_ACCESS_VIOLATION);
    }
    struct aotx_uc_mem_args un = { .addr = (uintptr_t)code, .size = page };
    CHECK(!uc_call(AOTX_UC_NOTIFY_UNMAP, &un));
    CHECK(!munmap(code, 2 * page));
}

/* ---- TSO18-ARCH PC-only smoke suite (--tso18-smoke) ---- */

static uint64_t tso18_now_ns(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool tso18_json_find_u64(const char *json, const char *key, uint64_t *out) {
    char pat[96];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (n <= 0 || (size_t)n >= sizeof(pat)) return false;
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += (size_t)n;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p < '0' || *p > '9') return false;
    char *ep = NULL;
    unsigned long long v = strtoull(p, &ep, 10);
    if (!ep || ep == p) return false;
    *out = (uint64_t)v;
    return true;
}

static void tso18_env_set(const char *k, const char *v) {
    if (v) CHECK(setenv(k, v, 1) == 0);
    else CHECK(unsetenv(k) == 0);
}

static uint64_t tso18_tel_u64(const char *key) {
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&tel,
        .write_json_path_ptr = (uintptr_t)g_tel_path,
        .do_maps_scan = 1u
    };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(tel.maps_scan_ok == 1u && tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
    size_t jlen = 0;
    uint8_t *jdata = read_all(g_tel_path, &jlen);
    char *buf = malloc(jlen + 1u);
    CHECK(buf != NULL);
    memcpy(buf, jdata, jlen);
    buf[jlen] = '\0';
    free(jdata);
    uint64_t val = 0;
    bool ok = tso18_json_find_u64(buf, key, &val);
    if (!ok) fprintf(stderr, "TSO18 missing telemetry key '%s'\n", key);
    CHECK(ok);
    free(buf);
    return val;
}

static uint64_t tso18_tel_u64_opt(const char *key, uint64_t fallback) {
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&tel,
        .write_json_path_ptr = (uintptr_t)g_tel_path,
        .do_maps_scan = 0u
    };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    size_t jlen = 0;
    uint8_t *jdata = read_all(g_tel_path, &jlen);
    char *buf = malloc(jlen + 1u);
    CHECK(buf != NULL);
    memcpy(buf, jdata, jlen);
    buf[jlen] = '\0';
    free(jdata);
    uint64_t val = fallback;
    (void)tso18_json_find_u64(buf, key, &val);
    free(buf);
    return val;
}

static void tso18_proc_start(const char *map_rule, const char *disable_jit,
                             const char *game_fast, const char *multiblock,
                             const char *peephole, const char *callret,
                             const char *flagm, const char *dcache,
                             const char *dcache_dir, uintptr_t *teb_out) {
    tso18_env_set("AOTX_DISABLE_STAGE1B_JIT", disable_jit);
    tso18_env_set("AOTX_GAME_FAST", game_fast);
    tso18_env_set("AOTX_FAST_FP", "0");
    tso18_env_set("AOTX_MULTIBLOCK", multiblock);
    tso18_env_set("AOTX_PEEPHOLE", peephole);
    tso18_env_set("AOTX_CALLRET", callret);
    tso18_env_set("AOTX_FLAGM", flagm);
    tso18_env_set("AOTX_DISK_CACHE", dcache);
    tso18_env_set("AOTX_DISK_CACHE_DIR", dcache_dir);

    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK,
        .hodll64_path_ptr = (uintptr_t)g_hodll_path,
        .module_aot_map_ptr = (uintptr_t)map_rule,
        .telemetry_path_ptr = (uintptr_t)g_tel_path,
    };
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_thread_init_args ti = {.teb = *teb_out, .jit_slots = 16u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
}

static void tso18_proc_stop(uintptr_t teb) {
    struct aotx_uc_thread_term_args tt = {.teb = teb};
    struct aotx_uc_process_term_args pt = {0};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);
}

struct tso18_snap {
    struct aotx_w62_win64_ctx ctx;
    uint64_t mem[8];
    uint32_t stop_reason;
    aotx_ntstatus_t ntstatus;
    uint64_t fault_va;
};

static void tso18_run_case(uint64_t entry_rip, const struct aotx_w62_win64_ctx *in,
                           const uint64_t *mem_in, uint64_t *mem_buf, size_t mem_words,
                           uint64_t max_steps, uint64_t stop_rip, int warmup_runs,
                           struct tso18_snap *out) {
    uint64_t stack[256];
    for (int it = 0; it < warmup_runs; ++it) {
        memset(stack, 0, sizeof(stack));
        if (mem_buf && mem_in && mem_words) memcpy(mem_buf, mem_in, mem_words * sizeof(uint64_t));
        struct aotx_w62_win64_ctx wc = *in;
        wc.Rip = entry_rip;
        if (wc.Rsp == 0) {
            uint64_t rsp0 = ((uintptr_t)&stack[224]) & ~UINT64_C(15);
            wc.Rsp = rsp0;
            memcpy((void *)(uintptr_t)rsp0, &stop_rip, 8);
        } else {
            memcpy((void *)(uintptr_t)wc.Rsp, &stop_rip, 8);
        }
        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wc,
            .stop_rip = stop_rip,
            .max_steps = max_steps,
            .flags = AOTX_SIM_FLAG_NO_AOT
        };
        CHECK(uc_call(AOTX_UC_SIMULATE, &sim) == AOTX_NTSTATUS_SUCCESS);
        if (it == warmup_runs - 1) {
            memset(out, 0, sizeof(*out));
            out->ctx = wc;
            if (wc.Rsp >= (uintptr_t)stack && wc.Rsp <= (uintptr_t)&stack[256])
                out->ctx.Rsp = wc.Rsp - (uintptr_t)stack;
            out->stop_reason = sim.stop_reason;
            out->ntstatus = sim.ntstatus;
            out->fault_va = sim.fault_va;
            if (mem_buf && mem_words) {
                size_t n = mem_words < 8u ? mem_words : 8u;
                memcpy(out->mem, mem_buf, n * sizeof(uint64_t));
            }
        }
    }
}

static void tso18_assert_equiv(const char *name, const struct tso18_snap *ref,
                               const struct tso18_snap *got, bool ignore_eflags) {
    bool ok = true;
    if (ref->stop_reason != got->stop_reason || ref->ntstatus != got->ntstatus ||
        ref->fault_va != got->fault_va) {
        fprintf(stderr, "TSO18 MISMATCH [%s]: stop=%u/%u status=%#x/%#x fault=%#" PRIx64 "/%#" PRIx64 "\n",
                name, ref->stop_reason, got->stop_reason,
                (unsigned)ref->ntstatus, (unsigned)got->ntstatus,
                ref->fault_va, got->fault_va);
        ok = false;
    }
    const uint64_t *rg = &ref->ctx.Rax, *gg = &got->ctx.Rax;
    for (unsigned i = 0; i < 17; ++i) {
        if (rg[i] != gg[i]) {
            fprintf(stderr, "TSO18 MISMATCH [%s]: gpr[%u]=%#" PRIx64 " expected=%#" PRIx64 "\n",
                    name, i, gg[i], rg[i]);
            ok = false;
        }
    }
    if (!ignore_eflags) {
        uint32_t rf = ref->ctx.EFlags & 0x0cd5u, gf = got->ctx.EFlags & 0x0cd5u;
        if (rf != gf) {
            fprintf(stderr, "TSO18 MISMATCH [%s]: eflags=%#x expected=%#x\n", name, gf, rf);
            ok = false;
        }
    }
    if (memcmp(ref->ctx.Xmm, got->ctx.Xmm, sizeof(ref->ctx.Xmm)) != 0) {
        fprintf(stderr, "TSO18 MISMATCH [%s]: XMM register diff\n", name);
        ok = false;
    }
    if (ref->ctx.MxCsr != got->ctx.MxCsr || ref->ctx.FltMxCsr != got->ctx.FltMxCsr) {
        fprintf(stderr, "TSO18 MISMATCH [%s]: MXCSR=%#x/%#x expected=%#x/%#x\n",
                name, got->ctx.MxCsr, got->ctx.FltMxCsr, ref->ctx.MxCsr, ref->ctx.FltMxCsr);
        ok = false;
    }
    if (memcmp(ref->mem, got->mem, sizeof(ref->mem)) != 0) {
        fprintf(stderr, "TSO18 MISMATCH [%s]: guest memory diff\n", name);
        ok = false;
    }
    CHECK(ok);
}

static int tso18_scan_maps_perm(const void *expect_ptr, size_t expect_len, const char *expect_perm,
                                uint32_t *wx_out, bool *found_out, bool *perm_ok_out) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -errno;
    char line[1024];
    uint32_t wx = 0;
    bool found = false, perm_ok = false;
    uintptr_t lo = (uintptr_t)expect_ptr;
    uintptr_t hi = lo + expect_len;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) != 3) continue;
        if (strchr(perms, 'w') && strchr(perms, 'x')) ++wx;
        if (expect_ptr && expect_len > 0 && (uintptr_t)s <= lo && (uintptr_t)e >= hi) {
            found = true;
            perm_ok = (strcmp(perms, expect_perm) == 0);
        }
    }
    fclose(f);
    if (wx_out) *wx_out = wx;
    if (found_out) *found_out = found;
    if (perm_ok_out) *perm_ok_out = perm_ok;
    return 0;
}

static void tso18_rm_rf_simple(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[640];
        int n = snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        if (n > 0 && (size_t)n < sizeof(p)) (void)unlink(p);
    }
    closedir(d);
    (void)rmdir(dir);
}

/* Build all TSO18 architectural smoke test kernels on one guest code page. */
struct tso18_kernels {
    uint8_t *code;
    size_t   page;
    uint64_t mb_loop;       /* multiblock diamond + rel8/rel32 + back-edge */
    uint64_t mb_split_a;    /* known jump-target split entry A */
    uint64_t mb_split_b;    /* known jump-target split entry B (mid-block) */
    uint64_t mb_zero_pad;   /* block stopped cleanly by 00 00 padding */
    uint64_t xmm_res;       /* XMM residency across branch/back-edge + CALL + POPCNT spill */
    uint64_t cr_nested;     /* CALLRET=2 direct nested CALL/RET chain */
    uint64_t cr_mismatch;   /* CALLRET=2 return-address rewrite mismatch fallback */
    uint64_t cr_longjmp;    /* CALLRET=2 stack unwind (longjmp-style) fallback */
    uint64_t cr_smc;        /* CALLRET=2 SMC invalidation target */
    uint64_t cr_smc_sub;    /* callee byte patched in SMC test */
    uint64_t flag_shifts;   /* SHL/SHR/SAR + ROL/ROR + INC/DEC + NZCV merge */
    uint64_t flag_comiss;   /* COMISS + UCOMISS + SETcc + CMOVcc */
    uint64_t peep_xor;      /* XOR r,r 32-bit zero idiom */
    uint64_t peep_shuf;     /* SHUFPS identical operands */
    uint64_t peep_div64;    /* DIV r64 */
    uint64_t peep_idiv64;   /* IDIV r64 */
};

static void tso18_emit_kernels(struct tso18_kernels *k) {
    k->page = aotx_host_page_size();
    k->code = mmap(NULL, k->page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(k->code != MAP_FAILED);
    memset(k->code, 0, k->page);
    uint8_t *c = k->code;
    uint64_t base = (uintptr_t)c;

    /* 1. Multiblock diamond + JMP rel8 + JMP rel32 + internal back-edge:
     * +0x00: test cl, 1        (F6 C1 01)
     * +0x03: jz +0x0C          (74 07 -> +0x0C)
     * +0x05: add eax, 3        (83 C0 03)
     * +0x08: jmp +0x0F         (EB 05 -> +0x0F)
     * +0x0A: ud2 (dead hole)   (0F 0B)
     * +0x0C: add ebx, 5        (83 C3 05)
     * +0x0F: jmp rel32 ->+0x18 (E9 04 00 00 00)
     * +0x14: int3; int3; int3; int3 (CC CC CC CC)
     * +0x18: add rdx, rax      (48 01 C2)
     * +0x1B: dec rcx           (48 FF C9)
     * +0x1E: jnz +0x00         (75 E0)
     * +0x20: ret               (C3) */
    static const uint8_t mb_loop[] = {
        0xf6,0xc1,0x01, 0x74,0x07, 0x83,0xc0,0x03, 0xeb,0x05, 0x0f,0x0b,
        0x83,0xc3,0x05, 0xe9,0x04,0x00,0x00,0x00, 0xcc,0xcc,0xcc,0xcc,
        0x48,0x01,0xc2, 0x48,0xff,0xc9, 0x75,0xe0, 0xc3
    };
    k->mb_loop = base + 0x000;
    memcpy(c + 0x000, mb_loop, sizeof(mb_loop));

    /* 2. Known jump-target split:
     * +0x040: add eax, 1 (3B); jmp +0x04A (EB 05);
     * +0x045: add eax, 50 (3B); jmp +0x04D (EB 03); (also entered directly!)
     * +0x04A: add eax, 3 (3B);
     * +0x04D: add ebx, 2 (3B); ret (1B) */
    static const uint8_t mb_split[] = {
        0x83,0xc0,0x01, 0xeb,0x05,
        0x83,0xc0,0x32, 0xeb,0x03,
        0x83,0xc0,0x03,
        0x83,0xc3,0x02, 0xc3
    };
    k->mb_split_a = base + 0x040;
    k->mb_split_b = base + 0x045;
    memcpy(c + 0x040, mb_split, sizeof(mb_split));

    /* 3. Zero-padding `00 00` stop:
     * +0x080: add eax, 7; jmp +0x087; (00 00) hole; add eax, 11; ret; 00 00 00 00 */
    static const uint8_t mb_zpad[] = {
        0x83,0xc0,0x07, 0xeb,0x02, 0x00,0x00, 0x83,0xc0,0x0b, 0xc3, 0x00,0x00,0x00,0x00
    };
    k->mb_zero_pad = base + 0x080;
    memcpy(c + 0x080, mb_zpad, sizeof(mb_zpad));

    /* 4. XMM residency across internal branch/back-edge + spill before CALL + POPCNT C-helper:
     * +0x100: test cl,1; jz +8; addps xmm0,xmm2; jmp +4; mulps xmm0,xmm3;
     *         dec rcx; jnz -21; call +0x140; addps xmm0,xmm1; ret
     * +0x140: popcnt rdx,rsi; addsd xmm1,xmm2; ret */
    static const uint8_t xmm_main[] = {
        0xf6,0xc1,0x01,             /* +0x00 (3): test cl, 1 */
        0x74,0x05,                  /* +0x03 (2): jz +0x0A */
        0x0f,0x58,0xc2,             /* +0x05 (3): addps xmm0, xmm2 */
        0xeb,0x03,                  /* +0x08 (2): jmp +0x0D */
        0x0f,0x59,0xc3,             /* +0x0A (3): mulps xmm0, xmm3 */
        0x48,0xff,0xc9,             /* +0x0D (3): dec rcx */
        0x75,0xee,                  /* +0x10 (2): jnz +0x00 */
        0xe8,0x29,0x00,0x00,0x00,   /* +0x12 (5): call +0x40 (+0x140) */
        0x0f,0x58,0xc1,             /* +0x17 (3): addps xmm0, xmm1 */
        0xc3                        /* +0x1A (1): ret */
    };
    static const uint8_t xmm_sub[] = {
        0xf3,0x48,0x0f,0xb8,0xd6,   /* popcnt rdx, rsi (C-helper / deopt boundary) */
        0xf2,0x0f,0x58,0xca,        /* addsd xmm1, xmm2 */
        0xc3                        /* ret */
    };
    k->xmm_res = base + 0x100;
    memcpy(c + 0x100, xmm_main, sizeof(xmm_main));
    memcpy(c + 0x140, xmm_sub, sizeof(xmm_sub));

    /* 5. CALLRET=2 nested calls (depth 4):
     * +0x200: call +0x210; add eax,1; ret
     * +0x210: call +0x220; add eax,2; ret
     * +0x220: call +0x230; add eax,4; ret
     * +0x230: call +0x240; add eax,8; ret
     * +0x240: add eax,16; ret */
    static const uint8_t cr0[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x01, 0xc3 };
    static const uint8_t cr1[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x02, 0xc3 };
    static const uint8_t cr2[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x04, 0xc3 };
    static const uint8_t cr3[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x08, 0xc3 };
    static const uint8_t cr4[] = { 0x83,0xc0,0x10, 0xc3 };
    k->cr_nested = base + 0x200;
    memcpy(c + 0x200, cr0, sizeof(cr0));
    memcpy(c + 0x210, cr1, sizeof(cr1));
    memcpy(c + 0x220, cr2, sizeof(cr2));
    memcpy(c + 0x230, cr3, sizeof(cr3));
    memcpy(c + 0x240, cr4, sizeof(cr4));

    /* 6. CALLRET=2 mismatch (callee overwrites [rsp] with rbx):
     * +0x280: call +0x290; add eax,100; ret
     * +0x290: mov [rsp], rbx; ret
     * +0x2A0: add eax, 7; ret */
    static const uint8_t cm0[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x64, 0xc3 };
    static const uint8_t cm1[] = { 0x48,0x89,0x1c,0x24, 0xc3 };
    static const uint8_t cm2[] = { 0x83,0xc0,0x07, 0xc3 };
    k->cr_mismatch = base + 0x280;
    memcpy(c + 0x280, cm0, sizeof(cm0));
    memcpy(c + 0x290, cm1, sizeof(cm1));
    memcpy(c + 0x2A0, cm2, sizeof(cm2));

    /* 7. CALLRET=2 longjmp-style unwind (inner callee drops frame and returns to outer caller):
     * +0x2C0: call +0x2D0; add eax,1; ret
     * +0x2D0: add rsp, 8; add eax, 9; ret */
    static const uint8_t lj0[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x01, 0xc3 };
    static const uint8_t lj1[] = { 0x48,0x83,0xc4,0x08, 0x83,0xc0,0x09, 0xc3 };
    k->cr_longjmp = base + 0x2C0;
    memcpy(c + 0x2C0, lj0, sizeof(lj0));
    memcpy(c + 0x2D0, lj1, sizeof(lj1));

    /* 8. CALLRET=2 SMC invalidation target:
     * +0x300: call +0x310; add eax,1; ret
     * +0x310: add eax, 5; ret  (byte +0x312 patched to 42!) */
    static const uint8_t sm0[] = { 0xe8,0x0b,0x00,0x00,0x00, 0x83,0xc0,0x01, 0xc3 };
    static const uint8_t sm1[] = { 0x83,0xc0,0x05, 0xc3 };
    k->cr_smc = base + 0x300;
    k->cr_smc_sub = base + 0x310;
    memcpy(c + 0x300, sm0, sizeof(sm0));
    memcpy(c + 0x310, sm1, sizeof(sm1));

    /* 9. FlagM/FlagM2 sequences (shifts, rotates, INC/DEC preserving CF, NZCV merge):
     * +0x380: shl eax,cl; setc bl; shr eax,1; adc edx,0; sar esi,1;
     *         rol r8d,1; ror r9d,cl; inc r10d; dec r11d; setc r12b; ret */
    static const uint8_t fl_s[] = {
        0xd3,0xe0,                  /* shl eax, cl */
        0x0f,0x92,0xc3,             /* setc bl */
        0xd1,0xe8,                  /* shr eax, 1 */
        0x83,0xd2,0x00,             /* adc edx, 0 */
        0xd1,0xfe,                  /* sar esi, 1 */
        0x41,0xd1,0xc0,             /* rol r8d, 1 */
        0x41,0xd3,0xc9,             /* ror r9d, cl */
        0x41,0xff,0xc2,             /* inc r10d (preserves CF!) */
        0x41,0xff,0xcb,             /* dec r11d (preserves CF!) */
        0x41,0x0f,0x92,0xc4,        /* setc r12b */
        0xc3                        /* ret */
    };
    k->flag_shifts = base + 0x380;
    memcpy(c + 0x380, fl_s, sizeof(fl_s));

    /* 10. COMISS / UCOMISS + SETcc + CMOVcc + NZCV merge:
     * +0x3C0: comiss xmm0,xmm1; seta al; setb bl; sete r8b; setp r9b;
     *         ucomiss xmm2,xmm3; cmova r10,r11; inc r12d; ret */
    static const uint8_t fl_c[] = {
        0x0f,0x2f,0xc1,             /* comiss xmm0, xmm1 */
        0x0f,0x97,0xc0,             /* seta al */
        0x0f,0x92,0xc3,             /* setb bl */
        0x41,0x0f,0x94,0xc0,        /* sete r8b */
        0x41,0x0f,0x9a,0xc1,        /* setp r9b */
        0x0f,0x2e,0xd3,             /* ucomiss xmm2, xmm3 */
        0x4d,0x0f,0x47,0xd3,        /* cmova r10, r11 */
        0x41,0xff,0xc4,             /* inc r12d (preserves CF from ucomiss!) */
        0xc3                        /* ret */
    };
    k->flag_comiss = base + 0x3C0;
    memcpy(c + 0x3C0, fl_c, sizeof(fl_c));

    /* 11. Peephole XOR r,r -> MOV Wd,#0 (32-bit zero idiom, must clear upper 32 bits): */
    static const uint8_t p_xor[] = {
        0x31,0xc0,                  /* xor eax, eax */
        0x45,0x31,0xc9,             /* xor r9d, r9d */
        0x48,0x31,0xdb,             /* xor rbx, rbx */
        0xc3
    };
    k->peep_xor = base + 0x400;
    memcpy(c + 0x400, p_xor, sizeof(p_xor));

    /* 12. Peephole SHUFPS with identical operands: */
    static const uint8_t p_shuf[] = {
        0x0f,0xc6,0xc0,0x00,        /* shufps xmm0, xmm0, 0x00 (broadcast lane 0) */
        0x0f,0xc6,0xc9,0x1b,        /* shufps xmm1, xmm1, 0x1B (reverse) */
        0x0f,0xc6,0xd2,0x4e,        /* shufps xmm2, xmm2, 0x4E (swap qwords) */
        0x0f,0xc6,0xdb,0xe4,        /* shufps xmm3, xmm3, 0xE4 (identity) */
        0xc3
    };
    k->peep_shuf = base + 0x420;
    memcpy(c + 0x420, p_shuf, sizeof(p_shuf));

    /* 13. Peephole inline 64/128-bit DIV/IDIV: */
    static const uint8_t p_div64[]  = { 0x48,0xf7,0xf1, 0xc3 }; /* div rcx */
    static const uint8_t p_idiv64[] = { 0x48,0xf7,0xf9, 0xc3 }; /* idiv rcx */
    k->peep_div64  = base + 0x440;
    k->peep_idiv64 = base + 0x450;
    memcpy(c + 0x440, p_div64, sizeof(p_div64));
    memcpy(c + 0x450, p_idiv64, sizeof(p_idiv64));
}

struct tso18_suite_results {
    struct tso18_snap mb_loop_taken, mb_loop_zero, mb_split_a, mb_split_b, mb_zpad;
    struct tso18_snap xmm_res;
    struct tso18_snap cr_nested, cr_mismatch, cr_longjmp, cr_smc_before, cr_smc_after;
    struct tso18_snap fl_s[3];
    struct tso18_snap fl_c[4];
    struct tso18_snap p_xor, p_shuf;
    struct tso18_snap p_div[8];
    uint64_t jit_hits_delta;
    uint64_t superblocks, back_edges_linked, xmm_kept, callret2_hits, callret2_mismatches;
    uint64_t flagm_emits, peephole_hits;
};

static void tso18_run_suite(struct tso18_kernels *k, bool is_jit, int warmup,
                            struct tso18_suite_results *r) {
    memset(r, 0, sizeof(*r));
    uint64_t stop = UINT64_C(0x700000990000);
    uint64_t h0 = is_jit ? tso18_tel_u64("jit_hits") : 0;

    /* Restore SMC byte to initial value (5) before running suite. */
    k->code[0x312] = 0x05u;
    struct aotx_uc_mem_args fl = {.addr = (uintptr_t)k->code, .size = k->page};
    CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);

    struct aotx_w62_win64_ctx base = {
        .ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u,
        .MxCsr = 0x1f80u, .FltMxCsr = 0x1f80u
    };

    /* 1. Multiblock diamond + loop */
    struct aotx_w62_win64_ctx wc = base;
    wc.Rcx = 17; wc.Rax = 1; wc.Rbx = 2; wc.Rdx = 3;
    tso18_run_case(k->mb_loop, &wc, NULL, NULL, 0, 2000, stop, warmup, &r->mb_loop_taken);
    wc = base;
    wc.Rcx = 1; wc.Rax = 10; wc.Rbx = 20; wc.Rdx = 30;
    tso18_run_case(k->mb_loop, &wc, NULL, NULL, 0, 2000, stop, warmup, &r->mb_loop_zero);

    /* 2. Known jump-target split */
    wc = base; wc.Rax = 5; wc.Rbx = 7;
    tso18_run_case(k->mb_split_a, &wc, NULL, NULL, 0, 64, stop, warmup, &r->mb_split_a);
    tso18_run_case(k->mb_split_b, &wc, NULL, NULL, 0, 64, stop, warmup, &r->mb_split_b);

    /* 3. Zero padding stop */
    wc = base; wc.Rax = 0; /* If 00 00 (add [rax],al) ever ran, it would AV! */
    tso18_run_case(k->mb_zero_pad, &wc, NULL, NULL, 0, 64, stop, warmup, &r->mb_zpad);

    /* 4. XMM residency + spill across CALL/POPCNT */
    wc = base; wc.Rcx = 6; wc.Rsi = 0x55AA33CCULL;
    float x0[4] = {1.0f, 2.0f, 3.0f, 4.0f}, x1[4] = {0.5f, 1.5f, 2.5f, 3.5f};
    float x2[4] = {2.0f, 0.5f, -1.0f, 4.0f}, x3[4] = {1.5f, 1.5f, 2.0f, 0.5f};
    memcpy(wc.Xmm[0], x0, 16); memcpy(wc.Xmm[1], x1, 16);
    memcpy(wc.Xmm[2], x2, 16); memcpy(wc.Xmm[3], x3, 16);
    tso18_run_case(k->xmm_res, &wc, NULL, NULL, 0, 500, stop, warmup, &r->xmm_res);

    /* 5-8. CALLRET=2 nested, mismatch, longjmp, SMC */
    wc = base; wc.Rax = 100;
    tso18_run_case(k->cr_nested, &wc, NULL, NULL, 0, 128, stop, warmup, &r->cr_nested);
    wc = base; wc.Rax = 1; wc.Rbx = (uintptr_t)(k->code + 0x2A0);
    tso18_run_case(k->cr_mismatch, &wc, NULL, NULL, 0, 128, stop, warmup, &r->cr_mismatch);
    wc = base; wc.Rax = 3;
    tso18_run_case(k->cr_longjmp, &wc, NULL, NULL, 0, 128, stop, warmup, &r->cr_longjmp);

    wc = base; wc.Rax = 10;
    tso18_run_case(k->cr_smc, &wc, NULL, NULL, 0, 128, stop, warmup, &r->cr_smc_before);
    k->code[0x312] = 42u;
    struct aotx_uc_mem_args d_smc = {.addr = k->cr_smc_sub + 2u, .size = 1u};
    CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &d_smc) == AOTX_NTSTATUS_SUCCESS);
    wc = base; wc.Rax = 10;
    tso18_run_case(k->cr_smc, &wc, NULL, NULL, 0, 128, stop, warmup, &r->cr_smc_after);

    /* 9. FlagM/FlagM2 shifts/rotates/INC/DEC/NZCV */
    static const unsigned counts[3] = {0, 1, 5};
    for (unsigned i = 0; i < 3; ++i) {
        wc = base;
        wc.EFlags = 0x203u; /* CF=1 */
        wc.Rax = 0x80000003ULL; wc.Rcx = counts[i]; wc.Rdx = 7;
        wc.Rsi = 0x80000005ULL; wc.R8 = 0x80000001ULL; wc.R9 = 0x00000007ULL;
        wc.R10 = 0x7fffffffULL; wc.R11 = 0x80000000ULL; wc.R12 = 0xdeadbeefULL;
        tso18_run_case(k->flag_shifts, &wc, NULL, NULL, 0, 128, stop, warmup, &r->fl_s[i]);
    }

    /* 10. COMISS/UCOMISS (<, ==, >, unordered NaN) */
    static const float fa[4] = {1.0f, 2.0f, 3.0f, 1.0f};
    static const uint32_t fb_bits[4] = {0x40000000u, 0x40000000u, 0x3f800000u, 0x7fc01234u};
    for (unsigned i = 0; i < 4; ++i) {
        wc = base;
        wc.R10 = 111; wc.R11 = 222; wc.R12 = 0;
        memcpy(wc.Xmm[0], &fa[i], 4);
        memcpy(wc.Xmm[1], &fb_bits[i], 4);
        memcpy(wc.Xmm[2], &fa[i], 4);
        memcpy(wc.Xmm[3], &fb_bits[i], 4);
        tso18_run_case(k->flag_comiss, &wc, NULL, NULL, 0, 128, stop, warmup, &r->fl_c[i]);
    }

    /* 11. Peephole XOR r,r */
    wc = base; wc.Rax = UINT64_C(0xdeadbeefcafebabe); wc.R9 = UINT64_C(0x1122334455667788);
    wc.Rbx = UINT64_C(0xaabbccddeeff0011); wc.EFlags = 0x203u;
    tso18_run_case(k->peep_xor, &wc, NULL, NULL, 0, 64, stop, warmup, &r->p_xor);

    /* 12. Peephole SHUFPS identical operands */
    wc = base;
    float s0[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    memcpy(wc.Xmm[0], s0, 16); memcpy(wc.Xmm[1], s0, 16);
    memcpy(wc.Xmm[2], s0, 16); memcpy(wc.Xmm[3], s0, 16);
    tso18_run_case(k->peep_shuf, &wc, NULL, NULL, 0, 64, stop, warmup, &r->p_shuf);

    /* 13. Peephole inline 64/128-bit DIV/IDIV (fast-path, nontrivial 128b, #DE div0, #DE ovf) */
    static const struct {
        bool is_idiv;
        uint64_t rdx, rax, rcx;
    } dcases[8] = {
        { false, 0, 1000003ULL, 97ULL },                           /* fast DIV RDX==0 */
        { true,  0, 1000003ULL, (uint64_t)(int64_t)-97 },          /* fast IDIV pos */
        { true,  UINT64_MAX, (uint64_t)(int64_t)-1000003, 97ULL }, /* fast IDIV neg sign-ext */
        { false, 1ULL, 7ULL, 3ULL },                               /* nontrivial 128b DIV */
        { true,  (uint64_t)(int64_t)-2, (uint64_t)(int64_t)-7, 3ULL }, /* nontrivial 128b IDIV */
        { false, 0, 77ULL, 0ULL },                                 /* DIV by zero */
        { false, 3ULL, 7ULL, 3ULL },                               /* DIV overflow */
        { true,  UINT64_MAX, (uint64_t)INT64_MIN, UINT64_MAX },    /* IDIV INT64_MIN / -1 overflow */
    };
    for (unsigned i = 0; i < 8; ++i) {
        wc = base;
        wc.Rdx = dcases[i].rdx; wc.Rax = dcases[i].rax; wc.Rcx = dcases[i].rcx;
        tso18_run_case(dcases[i].is_idiv ? k->peep_idiv64 : k->peep_div64,
                       &wc, NULL, NULL, 0, 32, stop, warmup, &r->p_div[i]);
    }

    if (is_jit) {
        uint64_t h1 = tso18_tel_u64("jit_hits");
        r->jit_hits_delta = h1 - h0;
        r->superblocks = tso18_tel_u64_opt("tso18_superblocks", 0);
        r->back_edges_linked = tso18_tel_u64_opt("tso18_back_edges_linked", 0);
        r->xmm_kept = tso18_tel_u64_opt("tso18_xmm_kept", 0);
        r->callret2_hits = tso18_tel_u64_opt("tso18_callret2_hits", 0);
        r->callret2_mismatches = tso18_tel_u64_opt("tso18_callret2_mismatches", 0);
        r->flagm_emits = tso18_tel_u64_opt("tso18_flagm_emits", 0);
        r->peephole_hits = tso18_tel_u64_opt("tso18_peephole_hits", 0);
    }
}

static void tso18_verify_suite(const char *label, const struct tso18_suite_results *ref,
                               const struct tso18_suite_results *got) {
    tso18_assert_equiv(label, &ref->mb_loop_taken, &got->mb_loop_taken, false);
    tso18_assert_equiv(label, &ref->mb_loop_zero, &got->mb_loop_zero, false);
    tso18_assert_equiv(label, &ref->mb_split_a, &got->mb_split_a, false);
    tso18_assert_equiv(label, &ref->mb_split_b, &got->mb_split_b, false);
    tso18_assert_equiv(label, &ref->mb_zpad, &got->mb_zpad, false);
    tso18_assert_equiv(label, &ref->xmm_res, &got->xmm_res, false);
    tso18_assert_equiv(label, &ref->cr_nested, &got->cr_nested, false);
    tso18_assert_equiv(label, &ref->cr_mismatch, &got->cr_mismatch, false);
    tso18_assert_equiv(label, &ref->cr_longjmp, &got->cr_longjmp, false);
    tso18_assert_equiv(label, &ref->cr_smc_before, &got->cr_smc_before, false);
    tso18_assert_equiv(label, &ref->cr_smc_after, &got->cr_smc_after, false);
    CHECK(got->cr_smc_before.ctx.Rax == 16ULL && got->cr_smc_after.ctx.Rax == 53ULL);
    for (unsigned i = 0; i < 3; ++i)
        tso18_assert_equiv(label, &ref->fl_s[i], &got->fl_s[i], false);
    for (unsigned i = 0; i < 4; ++i)
        tso18_assert_equiv(label, &ref->fl_c[i], &got->fl_c[i], false);
    tso18_assert_equiv(label, &ref->p_xor, &got->p_xor, false);
    CHECK(got->p_xor.ctx.Rax == 0ULL && got->p_xor.ctx.R9 == 0ULL && got->p_xor.ctx.Rbx == 0ULL);
    tso18_assert_equiv(label, &ref->p_shuf, &got->p_shuf, false);
    for (unsigned i = 0; i < 8; ++i) {
        bool div_ok = (i < 5);
        tso18_assert_equiv(label, &ref->p_div[i], &got->p_div[i], div_ok);
    }
    CHECK(got->p_div[5].stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          got->p_div[5].ntstatus == AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO);
    CHECK(got->p_div[6].stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          got->p_div[6].ntstatus == AOTX_NTSTATUS_INTEGER_OVERFLOW);
    CHECK(got->p_div[7].stop_reason == AOTX_SIM_STOP_EXCEPTION &&
          got->p_div[7].ntstatus == AOTX_NTSTATUS_INTEGER_OVERFLOW);
    CHECK(got->jit_hits_delta > 0u);
}

static void tso18_test_dcache_unit(const char *probe_exe, uint32_t *wx_out,
                                   uint32_t *evicted_out, bool *rx_strict_out) {
    char dir[256];
    snprintf(dir, sizeof(dir), "/tmp/aotx_tso18_dcache_%d", (int)getpid());
    tso18_rm_rf_simple(dir);
    CHECK(aotx_dcache_ensure_dir(dir) == 0);

    /* Real PE SHA-256 */
    uint8_t pe_sha[32] = {0}, pe_sha_bad[32] = {0};
    CHECK(aotx_sha256_file(probe_exe, pe_sha) == 0);
    memcpy(pe_sha_bad, pe_sha, 32);
    pe_sha_bad[0] ^= 0xffu;

    aotx_dcache_key_t key, bad_pe, bad_hwcap, bad_mode, bad_ver, bad_bh;
    CHECK(aotx_dcache_make_key(pe_sha, 2U, 1U,
                               AOTX_DCACHE_FLAG_GAME_FAST | AOTX_DCACHE_FLAG_BIGBLOCK |
                               AOTX_DCACHE_FLAG_CALLRET2, &key) == 0);

    /* Cold miss must return -ENOENT (seamless fallback signal). */
    aotx_dcache_loaded_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    CHECK(aotx_dcache_load(dir, &key, &loaded) == -ENOENT);

    /* v2 ARM64 code blob: valid B placeholder at 0, RET at 4, canonical MOVZ/MOVK x0 at 8..20, RET at 24, NOP at 28. */
    static const uint32_t code_words[8] = {
        0x14000000u, 0xd65f03c0u,
        0xd2800000u, 0xf2a00000u, 0xf2c00000u, 0xf2e00000u,
        0xd65f03c0u, 0xd503201fu
    };
    static const aotx_dcache_entry_t entries[2] = {
        { .rva = 0x1000u, .code_off = 0u, .code_bytes = 8u, .x86_bytes = 5u,
          .insn_count = 2u, .flags = AOTX_DCACHE_ENTRY_SUPERBLOCK | AOTX_DCACHE_ENTRY_HAS_LOOP,
          .reloc_base = 0u },
        { .rva = 0x2000u, .code_off = 8u, .code_bytes = 24u, .x86_bytes = 4u,
          .insn_count = 1u, .flags = AOTX_DCACHE_ENTRY_XMM_RES,
          .reloc_base = 1u }
    };
    static const aotx_dcache_reloc_t relocs[2] = {
        { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_BRANCH26, .target_or_sym = 8u },
        { .code_off = 8u, .reloc_kind = AOTX_DCACHE_RELOC_GUEST_RVA, .target_or_sym = 0x2000u }
    };
    CHECK(aotx_dcache_save(dir, &key, entries, 2u, relocs, 2u,
                           code_words, sizeof(code_words), AOTX_DCACHE_DEFAULT_QUOTA_BYTES) == 0);

    /* Warm load + entry lookup + /proc/self/maps check: code_raw strictly r--p (VA>=4G), code_rx NULL. */
    CHECK(aotx_dcache_load(dir, &key, &loaded) == 0 && loaded.valid == 1);
    CHECK(loaded.header.format_ver == AOTX_DCACHE_FORMAT_VER);
    CHECK(loaded.header.entry_count == 2u && loaded.header.reloc_count == 2u);
    CHECK(loaded.code_raw != NULL && loaded.code_rx == NULL && loaded.code_map_len >= aotx_host_page_size());
    CHECK((uintptr_t)loaded.code_raw >= UINT64_C(0x100000000));
    const aotx_dcache_entry_t *e0 = aotx_dcache_find_entry(&loaded, 0x1000u);
    const aotx_dcache_entry_t *e1 = aotx_dcache_find_entry(&loaded, 0x2000u);
    CHECK(e0 && e0->x86_bytes == 5u && e1 && e1->code_off == 8u);
    CHECK(aotx_dcache_find_entry(&loaded, 0x3000u) == NULL);

    uint32_t wx = 999;
    bool found_raw = false, raw_ro = false;
    CHECK(tso18_scan_maps_perm(loaded.code_raw, loaded.code_map_len, "r--p", &wx, &found_raw, &raw_ro) == 0);
    CHECK(wx == 0u && found_raw && raw_ro);

    /* Dual-map RW/RX attach + relocate smoke check: verify patched RX is strictly r-xp, VA>=4G, W^X=0. */
    {
        size_t mlen = aotx_align_up_host_page(sizeof(code_words), aotx_host_page_size());
        int mfd = (int)syscall(__NR_memfd_create, "aotx-tso18-dcache-rx", 1U /* MFD_CLOEXEC */);
        CHECK(mfd >= 0 && ftruncate(mfd, (off_t)mlen) == 0);
        void *rw = w10_map("tso18.dc.rw", mlen, PROT_READ | PROT_WRITE, MAP_SHARED, mfd);
        CHECK(rw != MAP_FAILED);
        void *rx = w10_map("tso18.dc.rx", mlen, PROT_READ | PROT_EXEC, MAP_SHARED, mfd);
        CHECK(rx != MAP_FAILED);
        memcpy(rw, loaded.code_raw, sizeof(code_words));
        uint64_t test_base = UINT64_C(0x700000000000);
        uint32_t b_insn = 0x14000002u; /* B +8 bytes */
        memcpy((uint8_t *)rw + 0u, &b_insn, 4u);
        uint64_t addr = test_base + 0x2000u;
        uint32_t movs[4] = {
            0xD2800000u | (((uint32_t)(addr & 0xFFFFu)) << 5),
            0xF2A00000u | (((uint32_t)((addr >> 16) & 0xFFFFu)) << 5),
            0xF2C00000u | (((uint32_t)((addr >> 32) & 0xFFFFu)) << 5),
            0xF2E00000u | (((uint32_t)((addr >> 48) & 0xFFFFu)) << 5),
        };
        memcpy((uint8_t *)rw + 8u, movs, sizeof(movs));
        CHECK(munmap(rw, mlen) == 0 && close(mfd) == 0);
        CHECK((uintptr_t)rx >= UINT64_C(0x100000000));
        bool found_rx = false, rx_strict = false;
        CHECK(tso18_scan_maps_perm(rx, mlen, "r-xs", &wx, &found_rx, &rx_strict) == 0);
        CHECK(wx == 0u && found_rx && rx_strict);
        uint32_t rx_w[8];
        memcpy(rx_w, rx, sizeof(rx_w));
        uint64_t dec = ((uint64_t)((rx_w[2] >> 5) & 0xFFFFu))
                     | ((uint64_t)((rx_w[3] >> 5) & 0xFFFFu) << 16)
                     | ((uint64_t)((rx_w[4] >> 5) & 0xFFFFu) << 32)
                     | ((uint64_t)((rx_w[5] >> 5) & 0xFFFFu) << 48);
        CHECK(rx_w[0] == 0x14000002u && dec == addr);
        CHECK(munmap(rx, mlen) == 0);
        if (wx_out) *wx_out = wx;
        if (rx_strict_out) *rx_strict_out = rx_strict;
    }

    /* Negative validation checks: wrong PE SHA-256, HWCAP, mode, version, build_hash. */
    char path[PATH_MAX];
    CHECK(aotx_dcache_path(dir, &key, path, sizeof(path)) == 0);
    aotx_dcache_loaded_t bad_ld;
    memset(&bad_ld, 0, sizeof(bad_ld));

    bad_pe = key; memcpy(bad_pe.pe_sha256, pe_sha_bad, 32);
    CHECK(aotx_dcache_load_file(path, &bad_pe, &bad_ld) < 0);

    bad_hwcap = key; bad_hwcap.hwcap2 |= (1ULL << 62);
    CHECK(aotx_dcache_load_file(path, &bad_hwcap, &bad_ld) < 0);

    bad_mode = key; bad_mode.jit_mode = 99U;
    CHECK(aotx_dcache_load_file(path, &bad_mode, &bad_ld) < 0);

    bad_ver = key; bad_ver.jit_version = 999U;
    CHECK(aotx_dcache_load_file(path, &bad_ver, &bad_ld) < 0);

    bad_bh = key; aotx_dcache_key_set_build_hash(&bad_bh, key.build_hash ^ 0xA5A5A5A5U);
    CHECK(aotx_dcache_load_file(path, &bad_bh, &bad_ld) < 0);

    /* Corrupted payload & header & truncated file & v1 version must all reject. */
    size_t fsz = 0;
    uint8_t *raw = read_all(path, &fsz);
    CHECK(fsz > sizeof(aotx_dcache_header_t) + 16u);
    char bad_path[PATH_MAX];
    CHECK(snprintf(bad_path, sizeof(bad_path), "%s/corrupt.aotxdc", dir) < (int)sizeof(bad_path));

    raw[loaded.header.code_off] ^= 0x5au; /* flip byte inside hashed code payload */
    write_all(bad_path, raw, fsz);
    CHECK(aotx_dcache_load_file(bad_path, &key, &bad_ld) < 0);
    raw[loaded.header.code_off] ^= 0x5au;

    raw[loaded.header.entries_off] ^= 0x5au; /* flip byte inside hashed entry table */
    write_all(bad_path, raw, fsz);
    CHECK(aotx_dcache_load_file(bad_path, &key, &bad_ld) < 0);
    raw[loaded.header.entries_off] ^= 0x5au;

    raw[20] ^= 0x01u; /* flip header byte (CRC32 mismatch) */
    write_all(bad_path, raw, fsz);
    CHECK(aotx_dcache_load_file(bad_path, &key, &bad_ld) < 0);
    raw[20] ^= 0x01u;

    { /* Reject legacy format_ver == 1 even with recomputed header CRC32. */
        aotx_dcache_header_t vh;
        memcpy(&vh, raw, sizeof(vh));
        vh.format_ver = 1U;
        vh.header_crc32 = aotx_dcache_header_crc32(&vh);
        memcpy(raw, &vh, sizeof(vh));
        write_all(bad_path, raw, fsz);
        CHECK(aotx_dcache_load_file(bad_path, &key, &bad_ld) < 0);
    }

    write_all(bad_path, raw, sizeof(aotx_dcache_header_t) - 4u); /* truncated */
    CHECK(aotx_dcache_load_file(bad_path, &key, &bad_ld) < 0);
    free(raw);
    CHECK(unlink(bad_path) == 0);

    /* SMC invalidation + unlink -> subsequent load falls back (-ENOENT). */
    CHECK(aotx_dcache_invalidate_loaded(&loaded, true) == 0 && loaded.valid == 0);
    CHECK(aotx_dcache_load(dir, &key, &loaded) == -ENOENT);

    /* LRU eviction test with 3 synthetic cache files and deterministic mtimes. */
    aotx_dcache_key_t lru_k[3];
    char lru_p[3][PATH_MAX];
    for (int i = 0; i < 3; ++i) {
        uint8_t sha[32];
        memcpy(sha, pe_sha, 32);
        sha[31] = (uint8_t)(sha[31] ^ (uint8_t)(i + 1));
        CHECK(aotx_dcache_make_key(sha, 2U, 1U, AOTX_DCACHE_FLAG_GAME_FAST, &lru_k[i]) == 0);
        CHECK(aotx_dcache_save(dir, &lru_k[i], entries, 2u, relocs, 2u,
                               code_words, sizeof(code_words), UINT64_MAX) == 0);
        CHECK(aotx_dcache_path(dir, &lru_k[i], lru_p[i], sizeof(lru_p[i])) == 0);
        struct timespec ts[2] = {
            { .tv_sec = 1700000100 + i * 10, .tv_nsec = 0 },
            { .tv_sec = 1700000100 + i * 10, .tv_nsec = 0 }
        };
        int fd = open(lru_p[i], O_RDONLY);
        CHECK(fd >= 0 && futimens(fd, ts) == 0 && close(fd) == 0);
    }
    uint64_t total_b = 0; uint32_t fcnt = 0;
    CHECK(aotx_dcache_dir_stats(dir, &total_b, &fcnt) == 0 && fcnt == 3u && total_b > 0u);
    uint64_t cap_2 = (total_b * 2u) / 3u;
    uint32_t evicted = 0;
    CHECK(aotx_dcache_evict_lru(dir, cap_2, lru_p[2], &evicted) == 0 && evicted >= 1u);
    CHECK(access(lru_p[0], F_OK) != 0); /* oldest evicted */
    CHECK(access(lru_p[2], F_OK) == 0); /* kept */
    if (evicted_out) *evicted_out = evicted;

    tso18_rm_rf_simple(dir);
}

static int run_tso18_smoke(const char *unixlib_path, const char *hodll_path,
                           const char *probe_exe, const char *probe_aot) {
    g_hodll_path = hodll_path;
    g_probe_exe = probe_exe;
    g_probe_aot = probe_aot;
    char tel_buf[256], map_rule[512], mod_cache[256];
    snprintf(tel_buf, sizeof(tel_buf), "/tmp/aotx_tso18_tel_%d.json", (int)getpid());
    snprintf(mod_cache, sizeof(mod_cache), "/tmp/aotx_tso18_modcache_%d", (int)getpid());
    g_tel_path = tel_buf;
    (void)unlink(g_tel_path);
    tso18_rm_rf_simple(mod_cache);
    snprintf(map_rule, sizeof(map_rule), "dx11_window_probe.exe=%s", g_probe_aot);

    unsigned fds_before = count_fds();
    void *lib = dlopen(unixlib_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) fprintf(stderr, "dlopen(%s): %s\n", unixlib_path, dlerror());
    CHECK(lib);
    g_uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs");
    CHECK(g_uc);

    struct tso18_kernels k;
    tso18_emit_kernels(&k);
    int teb_tag = 0;
    uintptr_t teb = (uintptr_t)&teb_tag;

    /* A. Stage 1A interpreter reference */
    struct tso18_suite_results ref_s1a, got_mb0, got_mb1, got_fm0;
    tso18_proc_start(map_rule, "1", "0", "0", "0", "0", "0", "0", NULL, &teb);
    struct aotx_uc_register_module_args rm = {.image_base = (uintptr_t)k.code, .image_size = k.page};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    tso18_run_suite(&k, false, 1, &ref_s1a);
    tso18_proc_stop(teb);

    /* B. Game Fast with MULTIBLOCK=0 (single-block baseline) + FlagM=0 fallback */
    tso18_proc_start(map_rule, "0", "1", "0", "1", "2", "0", "0", NULL, &teb);
    rm.mode = 0; rm.fn_count = 0;
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    tso18_run_suite(&k, true, 6, &got_mb0);
    tso18_verify_suite("game_fast_mb0_flagm0", &ref_s1a, &got_mb0);

    /* Micro-benchmark (single-block baseline): 1000-iter diamond loop */
    uint64_t stop = UINT64_C(0x700000990000);
    struct aotx_w62_win64_ctx bench_in = {
        .ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u,
        .MxCsr = 0x1f80u, .FltMxCsr = 0x1f80u,
        .Rcx = 1000, .Rax = 1, .Rbx = 2, .Rdx = 3
    };
    struct tso18_snap bench_ref, bench_mb0, bench_mb1;
    tso18_run_case(k.mb_loop, &bench_in, NULL, NULL, 0, 20000, stop, 4, &bench_mb0);
    uint64_t b0_h0 = tso18_tel_u64("jit_hits");
    uint64_t b0_t0 = tso18_now_ns();
    tso18_run_case(k.mb_loop, &bench_in, NULL, NULL, 0, 20000, stop, 1, &bench_mb0);
    uint64_t b0_ns = tso18_now_ns() - b0_t0;
    uint64_t blocks_before = tso18_tel_u64("jit_hits") - b0_h0;
    tso18_proc_stop(teb);

    /* C. Game Fast with MULTIBLOCK=1 + CALLRET=2 + FLAGM=2 + PEEPHOLE=1 + Disk Cache dir */
    CHECK(aotx_dcache_ensure_dir(mod_cache) == 0);
    tso18_proc_start(map_rule, "0", "1", "1", "1", "2", "2", "1", mod_cache, &teb);
    rm.mode = 0; rm.fn_count = 0;
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    tso18_run_suite(&k, true, 6, &got_mb1);
    tso18_verify_suite("game_fast_mb1_flagm2", &ref_s1a, &got_mb1);

    /* Micro-benchmark (multiblock): exact same 1000-iter diamond loop */
    tso18_run_case(k.mb_loop, &bench_in, NULL, NULL, 0, 20000, stop, 4, &bench_mb1);
    uint64_t b1_h0 = tso18_tel_u64("jit_hits");
    uint64_t b1_t0 = tso18_now_ns();
    tso18_run_case(k.mb_loop, &bench_in, NULL, NULL, 0, 20000, stop, 1, &bench_mb1);
    uint64_t b1_ns = tso18_now_ns() - b1_t0;
    uint64_t blocks_after = tso18_tel_u64("jit_hits") - b1_h0;
    tso18_assert_equiv("bench_mb0_vs_mb1", &bench_mb0, &bench_mb1, false);
    /* Reference check of bench kernel against S1A */
    tso18_proc_stop(teb);

    tso18_proc_start(map_rule, "1", "0", "0", "0", "0", "0", "0", NULL, &teb);
    rm.mode = 0; rm.fn_count = 0;
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    tso18_run_case(k.mb_loop, &bench_in, NULL, NULL, 0, 20000, stop, 1, &bench_ref);
    tso18_assert_equiv("bench_s1a_vs_mb1", &bench_ref, &bench_mb1, false);
    tso18_proc_stop(teb);

    /* D. Game Fast with MULTIBLOCK=1 + FLAGM=0 (FlagM fallback equivalence) */
    tso18_proc_start(map_rule, "0", "1", "1", "1", "2", "0", "0", NULL, &teb);
    rm.mode = 0; rm.fn_count = 0;
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    tso18_run_suite(&k, true, 6, &got_fm0);
    tso18_verify_suite("game_fast_mb1_flagm0", &ref_s1a, &got_fm0);
    tso18_proc_stop(teb);

    /* E. Direct Disk Code Cache round-trip + key/HWCAP/mode/corrupt/LRU/W^X=0 check */
    uint32_t dcache_wx = 999, dcache_evicted = 0;
    bool dcache_rx_strict = false;
    tso18_test_dcache_unit(probe_exe, &dcache_wx, &dcache_evicted, &dcache_rx_strict);

    /* F. Clean up env vars, temp dirs, mappings, dlclose */
    tso18_env_set("AOTX_DISABLE_STAGE1B_JIT", NULL);
    tso18_env_set("AOTX_GAME_FAST", NULL);
    tso18_env_set("AOTX_FAST_FP", NULL);
    tso18_env_set("AOTX_MULTIBLOCK", NULL);
    tso18_env_set("AOTX_PEEPHOLE", NULL);
    tso18_env_set("AOTX_CALLRET", NULL);
    tso18_env_set("AOTX_FLAGM", NULL);
    tso18_env_set("AOTX_DISK_CACHE", NULL);
    tso18_env_set("AOTX_DISK_CACHE_DIR", NULL);
    tso18_rm_rf_simple(mod_cache);
    (void)unlink(g_tel_path);
    CHECK(munmap(k.code, k.page) == 0);
    CHECK(dlclose(lib) == 0 && count_fds() == fds_before);

    printf("{\"runner\":\"w6_2_runner\",\"mode\":\"--tso18-smoke\","
           "\"s1a_s1b_equiv_ok\":true,"
           "\"multiblock_ok\":true,\"xmm_residency_ok\":true,"
           "\"callret2_ok\":true,\"flagm_and_fallback_ok\":true,\"peepholes_ok\":true,"
           "\"bench_blocks_before\":%" PRIu64 ",\"bench_blocks_after\":%" PRIu64 ","
           "\"bench_ns_before\":%" PRIu64 ",\"bench_ns_after\":%" PRIu64 ","
           "\"tso18_superblocks\":%" PRIu64 ",\"tso18_back_edges_linked\":%" PRIu64 ","
           "\"tso18_xmm_kept\":%" PRIu64 ",\"tso18_callret2_hits\":%" PRIu64 ","
           "\"tso18_callret2_mismatches\":%" PRIu64 ",\"tso18_flagm_emits\":%" PRIu64 ","
           "\"tso18_peephole_hits\":%" PRIu64 ","
           "\"dcache_roundtrip_ok\":true,\"dcache_rx_strict\":%s,"
           "\"dcache_wx_count\":%u,\"dcache_lru_evicted\":%u}\n",
           blocks_before, blocks_after, b0_ns, b1_ns,
           got_mb1.superblocks, got_mb1.back_edges_linked,
           got_mb1.xmm_kept, got_mb1.callret2_hits, got_mb1.callret2_mismatches,
           got_mb1.flagm_emits, got_mb1.peephole_hits,
           dcache_rx_strict ? "true" : "false", dcache_wx, dcache_evicted);
    return 0;
}

/* ---- W14-PERF-JIT+OS PC-only modes (--scan-pe, --w14-smoke) ---- */

static void w14_print_json_str(const char *s) {
    putchar('"');
    for (; s && *s; ++s) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') { putchar('\\'); putchar((int)ch); }
        else if (ch == '\n') fputs("\\n", stdout);
        else if (ch == '\r') fputs("\\r", stdout);
        else if (ch == '\t') fputs("\\t", stdout);
        else if (ch < 0x20u) printf("\\u%04x", (unsigned)ch);
        else putchar((int)ch);
    }
    putchar('"');
}

static int run_scan_pe(int argc, char **argv) {
    CHECK(argc >= 3);
    fputs("{\"mode\":\"--scan-pe\",\"files\":[", stdout);
    for (int i = 2; i < argc; ++i) {
        aotx_pe_volatile_meta_t m;
        memset(&m, 0, sizeof(m));
        int rc = aotx_pe_volatile_parse_file(argv[i], &m);
        if (i > 2) putchar(',');
        fputs("{\"path\":", stdout);
        w14_print_json_str(argv[i]);
        printf(",\"rc\":%d,\"valid\":%s,\"is_pe32_plus\":%s,\"has_metadata\":%s,"
               "\"metadata_version\":%u,\"size_of_image\":%u,"
               "\"access_count\":%zu,\"range_count\":%zu}",
               rc, m.valid ? "true" : "false", m.is_pe32_plus ? "true" : "false",
               m.has_metadata ? "true" : "false", m.metadata_version, m.size_of_image,
               m.access_count, m.range_count);
        aotx_pe_volatile_free(&m);
    }
    fputs("]}\n", stdout);
    return 0;
}

static void w14_put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void w14_put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void w14_put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static void w14_build_synth_pe(uint8_t buf[0x1400], bool with_dd10, uint64_t vol_ptr,
                               uint32_t acc_rva, uint32_t acc_bytes,
                               uint32_t rng_rva, uint32_t rng_bytes) {
    memset(buf, 0, 0x1400);
    buf[0] = 'M'; buf[1] = 'Z';
    w14_put32(buf + 0x3cu, 0x80u); /* e_lfanew */
    memcpy(buf + 0x80u, "PE\0\0", 4);
    w14_put16(buf + 0x84u, 0x8664u); /* Machine = AMD64 */
    w14_put16(buf + 0x86u, 1u);      /* NumberOfSections */
    w14_put16(buf + 0x94u, 0xf0u);   /* SizeOfOptionalHeader */
    uint8_t *opt = buf + 0x98u;
    w14_put16(opt + 0x00u, 0x020bu);               /* PE32+ magic */
    w14_put64(opt + 0x18u, UINT64_C(0x140000000)); /* ImageBase */
    w14_put32(opt + 0x38u, 0x2000u);               /* SizeOfImage */
    w14_put32(opt + 0x3cu, 0x0400u);               /* SizeOfHeaders */
    w14_put32(opt + 0x6cu, 16u);                   /* NumberOfRvaAndSizes */
    if (with_dd10) {
        w14_put32(opt + 0x70u + 10u * 8u, 0x1000u);      /* LoadConfig RVA */
        w14_put32(opt + 0x70u + 10u * 8u + 4u, 0x0110u); /* LoadConfig Size */
    }
    uint8_t *sec = buf + 0x188u;
    memcpy(sec, ".text", 5);
    w14_put32(sec + 0x08u, 0x1000u); /* VirtualSize */
    w14_put32(sec + 0x0cu, 0x1000u); /* VirtualAddress */
    w14_put32(sec + 0x10u, 0x1000u); /* SizeOfRawData */
    w14_put32(sec + 0x14u, 0x0400u); /* PointerToRawData */

    /* LoadConfig64 at RVA 0x1000 (file off 0x400) */
    uint8_t *lc = buf + 0x400u;
    w14_put32(lc + 0x000u, 0x0110u);
    w14_put64(lc + 0x100u, vol_ptr);

    /* VolatileMetadata at RVA 0x1120 (file off 0x520), past LoadConfig64 (0x400..0x510) */
    uint8_t *vm = buf + 0x520u;
    w14_put32(vm + 0x00u, 0x18u);
    w14_put32(vm + 0x04u, 1u);
    w14_put32(vm + 0x08u, acc_rva);
    w14_put32(vm + 0x0cu, acc_bytes);
    w14_put32(vm + 0x10u, rng_rva);
    w14_put32(vm + 0x14u, rng_bytes);

    /* Access table at RVA 0x1140 (file off 0x540): unsorted with duplicate */
    uint8_t *acc = buf + 0x540u;
    w14_put32(acc + 0u, 0x1200u);
    w14_put32(acc + 4u, 0x1040u);
    w14_put32(acc + 8u, 0x1200u);

    /* Range table at RVA 0x1160 (file off 0x560): two overlapping ranges */
    uint8_t *rng = buf + 0x560u;
    w14_put32(rng + 0u, 0x1300u); w14_put32(rng + 4u, 0x20u);
    w14_put32(rng + 8u, 0x1310u); w14_put32(rng + 12u, 0x30u);
}

static void w14_test_pe_volatile_buf(void) {
    uint8_t pe[0x1400];
    aotx_pe_volatile_meta_t m;

    /* 1. Valid PE32+ WITH Volatile Metadata (unsorted+dup access, overlapping ranges) */
    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x1140u, 12u, 0x1160u, 16u);
    memset(&m, 0, sizeof(m));
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) == 0);
    CHECK(m.valid && m.is_pe32_plus && m.has_metadata && m.metadata_version == 1u);
    CHECK(m.access_count == 2u && m.access_rvas[0] == 0x1040u && m.access_rvas[1] == 0x1200u);
    CHECK(m.range_count == 1u && m.ranges[0].rva == 0x1300u && m.ranges[0].size == 0x40u);
    CHECK(aotx_pe_volatile_is_rva(&m, 0x1040u) && aotx_pe_volatile_is_rva(&m, 0x1200u));
    CHECK(!aotx_pe_volatile_is_rva(&m, 0x1041u));
    CHECK(aotx_pe_volatile_overlaps(&m, 0x1330u, 0x20u));
    CHECK(!aotx_pe_volatile_overlaps(&m, 0x1340u, 0x10u));
    aotx_pe_volatile_free(&m);

    /* 2. Valid PE32+ WITHOUT LoadConfig directory */
    w14_build_synth_pe(pe, false, 0u, 0u, 0u, 0u, 0u);
    memset(&m, 0, sizeof(m));
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) == 0);
    CHECK(m.valid && m.is_pe32_plus && !m.has_metadata && m.access_count == 0u && m.range_count == 0u);
    aotx_pe_volatile_free(&m);

    /* 3. Valid PE32+ WITH LoadConfig but VolatileMetadataPointer == 0 */
    w14_build_synth_pe(pe, true, 0u, 0u, 0u, 0u, 0u);
    memset(&m, 0, sizeof(m));
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) == 0);
    CHECK(m.valid && m.is_pe32_plus && !m.has_metadata);
    aotx_pe_volatile_free(&m);

    /* 4. Malformed / truncated / OOB cases must reject with negative rc */
    memset(&m, 0, sizeof(m));
    CHECK(aotx_pe_volatile_parse_buf(pe, 32u, &m) < 0);

    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x1140u, 12u, 0x1160u, 16u);
    pe[0] = 'X';
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) < 0);

    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x1140u, 12u, 0x1160u, 16u);
    w14_put32(pe + 0x3cu, 0x7000u); /* e_lfanew OOB */
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) < 0);

    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x9000u, 12u, 0x1160u, 16u); /* acc RVA OOB */
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) < 0);

    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x1140u, 12u, 0x1160u, 0x1000u); /* rng size OOB */
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) < 0);

    w14_build_synth_pe(pe, true, UINT64_C(0x140001120), 0x1140u, 3u, 0x1160u, 16u); /* misaligned acc bytes */
    CHECK(aotx_pe_volatile_parse_buf(pe, sizeof(pe), &m) < 0);
}

static void w14_os_probe_check(uint64_t *nofile_cur, uint64_t *nofile_max,
                               bool *esync_ok, const char **fsync_state, long *timerslack_out) {
    struct rlimit rl = {0, 0};
    CHECK(getrlimit(RLIMIT_NOFILE, &rl) == 0);
    *nofile_cur = (uint64_t)rl.rlim_cur;
    *nofile_max = (uint64_t)rl.rlim_max;

    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd >= 0) { *esync_ok = true; CHECK(close(efd) == 0); }
    else *esync_ok = false;

#ifndef SYS_futex_waitv
#define SYS_futex_waitv 449
#endif
    /* Fork a tiny child so a strict seccomp filter cannot kill the runner. */
    *fsync_state = "unknown";
    pid_t pid = fork();
    if (pid == 0) {
        errno = 0;
        long rc = syscall(SYS_futex_waitv, NULL, 0, 0, NULL, 0);
        int e = (rc < 0) ? errno : 0;
        _exit(e == EINVAL ? 10 : e == ENOSYS ? 11 : e == EPERM ? 12 : 13);
    } else if (pid > 0) {
        int st = 0;
        if (waitpid(pid, &st, 0) == pid && WIFEXITED(st)) {
            int c = WEXITSTATUS(st);
            *fsync_state = (c == 10) ? "ok_einval" : (c == 11) ? "enosys" :
                           (c == 12) ? "eperm" : "other";
        } else {
            *fsync_state = "blocked";
        }
    }

    long ts = prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0);
    *timerslack_out = ts;
}

struct w14_mt_ctx {
    uint8_t *mt_code;
    pthread_barrier_t bar;
    atomic_uint smc_val;
    atomic_uint done_iters;
};

static void *w14_mt_worker(void *arg) {
    struct w14_mt_ctx *m = arg;
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 8u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);

    static const uint32_t offs[8] = {0x00, 0x20, 0x40, 0x60, 0x80, 0xa0, 0xc0, 0xe0};
    uint64_t stop = UINT64_C(0x7000009a0000);
    struct aotx_w62_win64_ctx base = {
        .ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u,
        .MxCsr = 0x1f80u, .FltMxCsr = 0x1f80u
    };
    float f0[4] = {1.0f, 2.0f, 3.0f, 4.0f}, f1[4] = {0.5f, 1.5f, 2.5f, 3.5f}, f2[4] = {2.0f, 0.0f, 0.0f, 0.0f};
    memcpy(base.Xmm[0], f0, 16); memcpy(base.Xmm[1], f1, 16); memcpy(base.Xmm[2], f2, 16);

    for (unsigned round = 0; round < 20u; ++round) {
        pthread_barrier_wait(&m->bar);
        for (unsigned j = 0; j < 10u; ++j) {
            unsigned idx = (round + j) & 7u;
            struct aotx_w62_win64_ctx wc = base;
            wc.Rax = 10; wc.Rbx = 5;
            struct tso18_snap sn;
            tso18_run_case((uintptr_t)(m->mt_code + offs[idx]), &wc, NULL, NULL, 0, 128, stop, 1, &sn);
            CHECK(sn.stop_reason == AOTX_SIM_STOP_RETURN);
            if (idx == 0) CHECK(sn.ctx.Rax == 11u);
            else if (idx == 1) CHECK(sn.ctx.Rax == 12u && sn.ctx.Rbx == 8u);
            else if (idx == 2) CHECK(sn.ctx.Rax == 5u);
            else if (idx == 5) CHECK(sn.ctx.Rax == 17u);
            else if (idx == 6) CHECK(sn.ctx.Rax == 14u);
            else if (idx == 7) CHECK(sn.ctx.Rax == 15u);
        }
        atomic_fetch_add(&m->done_iters, 10u);
        pthread_barrier_wait(&m->bar);
    }

    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    return NULL;
}

static void w14_set_env_all(const char *disable_jit, const char *game_fast,
                            const char *fastnan, const char *fastround,
                            const char *hotpage, const char *volmeta,
                            const char *no80) {
    tso18_env_set("AOTX_DISABLE_STAGE1B_JIT", disable_jit);
    tso18_env_set("AOTX_GAME_FAST", game_fast);
    tso18_env_set("AOTX_FAST_FP", "0");
    tso18_env_set("AOTX_MULTIBLOCK", game_fast);
    tso18_env_set("AOTX_PEEPHOLE", game_fast);
    tso18_env_set("AOTX_CALLRET", game_fast && !strcmp(game_fast, "1") ? "2" : "0");
    tso18_env_set("AOTX_FLAGM", game_fast && !strcmp(game_fast, "1") ? "-1" : "0");
    tso18_env_set("AOTX_DISK_CACHE", "0");
    tso18_env_set("AOTX_DISK_CACHE_DIR", NULL);
    tso18_env_set("AOTX_FASTNAN", fastnan);
    tso18_env_set("AOTX_FASTROUND", fastround);
    tso18_env_set("AOTX_HOTPAGE_SMC", hotpage);
    tso18_env_set("AOTX_VOLATILE_META", volmeta);
    tso18_env_set("AOTX_X87_NO80BITS", no80);
}

static void w14_proc_start_cfg(const char *map_rule, const char *disable_jit, const char *game_fast,
                               const char *fastnan, const char *fastround, const char *hotpage,
                               const char *volmeta, const char *no80, uintptr_t teb) {
    w14_set_env_all(disable_jit, game_fast, fastnan, fastround, hotpage, volmeta, no80);
    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK,
        .hodll64_path_ptr = (uintptr_t)g_hodll_path,
        .module_aot_map_ptr = (uintptr_t)map_rule,
        .telemetry_path_ptr = (uintptr_t)g_tel_path,
    };
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_thread_init_args ti = {.teb = teb, .jit_slots = 16u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS);
}

static int run_w14_smoke(const char *unixlib_path, const char *hodll_path,
                         const char *probe_exe, const char *probe_aot) {
    g_hodll_path = hodll_path;
    g_probe_exe = probe_exe;
    g_probe_aot = probe_aot;
    char tel_buf[256], map_rule[512];
    snprintf(tel_buf, sizeof(tel_buf), "/tmp/aotx_w14_tel_%d.json", (int)getpid());
    g_tel_path = tel_buf;
    (void)unlink(g_tel_path);
    snprintf(map_rule, sizeof(map_rule), "dx11_window_probe.exe=%s", g_probe_aot);

    /* 1. PE32+ Volatile Metadata synthetic unit tests */
    w14_test_pe_volatile_buf();

    /* 2. OS probe sanity checks */
    uint64_t nofile_cur = 0, nofile_max = 0;
    bool esync_ok = false;
    const char *fsync_state = "unknown";
    long timerslack = -1;
    w14_os_probe_check(&nofile_cur, &nofile_max, &esync_ok, &fsync_state, &timerslack);

    unsigned fds_before = count_fds();
    void *lib = dlopen(unixlib_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) fprintf(stderr, "dlopen(%s): %s\n", unixlib_path, dlerror());
    CHECK(lib);
    g_uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs");
    CHECK(g_uc);

    size_t page = aotx_host_page_size();
    uint8_t *code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *mt_code = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(code != MAP_FAILED && mt_code != MAP_FAILED);
    memset(code, 0, page);
    memset(mt_code, 0, page);

    /* +0x000: FASTNAN/FASTROUND kernel */
    static const uint8_t fn_fast[] = {
        0xf2,0x48,0x0f,0x2c,0xc0, /* cvttsd2si rax, xmm0 */
        0xf2,0x48,0x0f,0x2d,0xd9, /* cvtsd2si rbx, xmm1 */
        0xf3,0x0f,0x5d,0xd3,      /* minss xmm2, xmm3 */
        0xf3,0x0f,0x5f,0xe5,      /* maxss xmm4, xmm5 */
        0xc3
    };
    /* +0x040: mixed SS + PS scalar renaming + loop-invariant XMM load hoist */
    static const uint8_t ss_ps[] = {
        0x0f,0x10,0x26,           /* movups xmm4, [rsi] */
        0xf3,0x0f,0x58,0xc4,      /* addss xmm0, xmm4 */
        0xf3,0x0f,0x5c,0xc1,      /* subss xmm0, xmm1 */
        0xf3,0x0f,0x59,0xc2,      /* mulss xmm0, xmm2 */
        0xf3,0x0f,0x5e,0xc3,      /* divss xmm0, xmm3 */
        0x48,0xff,0xc9,           /* dec rcx */
        0x75,0xeb,                /* jnz +0x03 */
        0x0f,0x58,0xc5,           /* addps xmm0, xmm5 */
        0xc3
    };
    /* +0x080: PAUSE -> native YIELD */
    static const uint8_t pause_k[] = {
        0x83,0xc0,0x01, 0xf3,0x90, 0xf3,0x90, 0x83,0xc0,0x02, 0xc3
    };
    /* +0x0C0: HotPage SMC kernel */
    static const uint8_t hp_k[] = { 0x83,0xc0,0x01, 0xc3 };

    memcpy(code + 0x000, fn_fast, sizeof(fn_fast));
    memcpy(code + 0x040, ss_ps, sizeof(ss_ps));
    memcpy(code + 0x080, pause_k, sizeof(pause_k));
    memcpy(code + 0x0c0, hp_k, sizeof(hp_k));

    /* 8 small kernels on mt_code for 4-threaded two-phase compile_lock stress */
    memcpy(mt_code + 0x00, "\x83\xc0\x01\xc3", 4);
    memcpy(mt_code + 0x20, "\x83\xc0\x02\x83\xc3\x03\xc3", 7);
    memcpy(mt_code + 0x40, "\x31\xc0\x83\xc0\x05\xc3", 6);
    memcpy(mt_code + 0x60, "\x0f\x58\xc1\xc3", 4);
    memcpy(mt_code + 0x80, "\xf3\x0f\x58\xc2\xf3\x0f\x59\xc1\xc3", 9);
    memcpy(mt_code + 0xa0, "\xf3\x90\x83\xc0\x07\xc3", 6);
    memcpy(mt_code + 0xc0, "\xb9\x04\x00\x00\x00\x83\xc0\x01\xff\xc9\x75\xf9\xc3", 13);
    memcpy(mt_code + 0xe0, "\xe8\x0b\x00\x00\x00\x83\xc0\x01\xc3", 9);
    memcpy(mt_code + 0xf0, "\x83\xc0\x04\xc3", 4);

    _Alignas(16) float hoist_vec[4] = {2.0f, 10.0f, 20.0f, 30.0f};
    uint64_t stop = UINT64_C(0x7000009a0000);
    int teb_tag = 0;
    uintptr_t teb = (uintptr_t)&teb_tag;
    struct aotx_w62_win64_ctx base = {
        .ContextFlags = AOTX_W62_CTX_FULL, .EFlags = 0x202u,
        .MxCsr = 0x1f80u, .FltMxCsr = 0x1f80u
    };

    /* 3. Strict reference (AOTX_DISABLE_STAGE1B_JIT=1, GAME_FAST=0) */
    struct tso18_snap ref_norm, ref_nan, ref_ss;
    w14_proc_start_cfg(map_rule, "1", "0", "0", "0", "0", "0", "0", teb);
    struct aotx_uc_register_module_args rm = {.image_base = (uintptr_t)code, .image_size = page};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);

    struct aotx_w62_win64_ctx wc = base;
    double d0 = 3.75, d1 = 2.5; float fa = 1.5f, fb = 4.0f;
    memcpy(wc.Xmm[0], &d0, 8); memcpy(wc.Xmm[1], &d1, 8);
    memcpy(wc.Xmm[2], &fa, 4); memcpy(wc.Xmm[3], &fb, 4);
    memcpy(wc.Xmm[4], &fa, 4); memcpy(wc.Xmm[5], &fb, 4);
    tso18_run_case((uintptr_t)code, &wc, NULL, NULL, 0, 64, stop, 1, &ref_norm);
    CHECK(ref_norm.ctx.Rax == 3ULL && ref_norm.ctx.Rbx == 2ULL);

    wc = base;
    double dnan = __builtin_nan(""), dovf = 1e30;
    float fnan = __builtin_nanf("");
    memcpy(wc.Xmm[0], &dnan, 8); memcpy(wc.Xmm[1], &dovf, 8);
    memcpy(wc.Xmm[2], &fnan, 4); memcpy(wc.Xmm[3], &fb, 4);
    memcpy(wc.Xmm[4], &fnan, 4); memcpy(wc.Xmm[5], &fb, 4);
    tso18_run_case((uintptr_t)code, &wc, NULL, NULL, 0, 64, stop, 1, &ref_nan);
    /* Exact x86 Strict semantics: indefinite INT64_MIN on NaN/overflow */
    CHECK(ref_nan.ctx.Rax == UINT64_C(0x8000000000000000));
    CHECK(ref_nan.ctx.Rbx == UINT64_C(0x8000000000000000));

    wc = base; wc.Rcx = 6; wc.Rsi = (uintptr_t)hoist_vec;
    float x0[4] = {1.0f, 11.0f, 22.0f, 33.0f}, x1[4] = {0.5f, 1.0f, 1.0f, 1.0f};
    float x2[4] = {1.5f, 2.0f, 2.0f, 2.0f}, x3[4] = {2.0f, 2.0f, 2.0f, 2.0f};
    float x5[4] = {0.25f, 100.0f, 200.0f, 300.0f};
    memcpy(wc.Xmm[0], x0, 16); memcpy(wc.Xmm[1], x1, 16);
    memcpy(wc.Xmm[2], x2, 16); memcpy(wc.Xmm[3], x3, 16);
    memcpy(wc.Xmm[5], x5, 16);
    tso18_run_case((uintptr_t)(code + 0x040), &wc, NULL, NULL, 0, 256, stop, 1, &ref_ss);
    tso18_proc_stop(teb);

    /* 4. Game Fast with ALL W14 features ON */
    w14_proc_start_cfg(map_rule, "0", "1", "1", "1", "1", "1", "1", teb);
    rm.image_base = (uintptr_t)code; rm.image_size = page; rm.mode = 0; rm.fn_count = 0;
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_register_module_args rm2 = {.image_base = (uintptr_t)mt_code, .image_size = page};
    CHECK(uc_call(AOTX_UC_REGISTER_MODULE, &rm2) == AOTX_NTSTATUS_SUCCESS);

    /* FASTNAN / FASTROUND normal exact match + NaN/overflow no-crash */
    struct tso18_snap gf_norm, gf_nan, gf_ss, gf_pause;
    wc = base;
    memcpy(wc.Xmm[0], &d0, 8); memcpy(wc.Xmm[1], &d1, 8);
    memcpy(wc.Xmm[2], &fa, 4); memcpy(wc.Xmm[3], &fb, 4);
    memcpy(wc.Xmm[4], &fa, 4); memcpy(wc.Xmm[5], &fb, 4);
    tso18_run_case((uintptr_t)code, &wc, NULL, NULL, 0, 64, stop, 6, &gf_norm);
    tso18_assert_equiv("w14_fastnan_norm", &ref_norm, &gf_norm, false);

    wc = base;
    memcpy(wc.Xmm[0], &dnan, 8); memcpy(wc.Xmm[1], &dovf, 8);
    memcpy(wc.Xmm[2], &fnan, 4); memcpy(wc.Xmm[3], &fb, 4);
    memcpy(wc.Xmm[4], &fnan, 4); memcpy(wc.Xmm[5], &fb, 4);
    tso18_run_case((uintptr_t)code, &wc, NULL, NULL, 0, 64, stop, 6, &gf_nan);
    CHECK(gf_nan.stop_reason == AOTX_SIM_STOP_RETURN);

    /* Mixed SS + PS scalar renaming + loop-invariant XMM hoist exact 128-bit match */
    wc = base; wc.Rcx = 6; wc.Rsi = (uintptr_t)hoist_vec;
    memcpy(wc.Xmm[0], x0, 16); memcpy(wc.Xmm[1], x1, 16);
    memcpy(wc.Xmm[2], x2, 16); memcpy(wc.Xmm[3], x3, 16);
    memcpy(wc.Xmm[5], x5, 16);
    tso18_run_case((uintptr_t)(code + 0x040), &wc, NULL, NULL, 0, 256, stop, 6, &gf_ss);
    tso18_assert_equiv("w14_ss_ps_hoist", &ref_ss, &gf_ss, false);

    /* PAUSE -> native YIELD (warm run must NOT exit to S1A dispatcher) */
    wc = base; wc.Rax = 10;
    tso18_run_case((uintptr_t)(code + 0x080), &wc, NULL, NULL, 0, 64, stop, 5, &gf_pause);
    uint64_t s1_before = tso18_tel_u64_opt("stage1_steps", 0);
    tso18_run_case((uintptr_t)(code + 0x080), &wc, NULL, NULL, 0, 64, stop, 1, &gf_pause);
    uint64_t s1_after = tso18_tel_u64_opt("stage1_steps", 0);
    CHECK(gf_pause.stop_reason == AOTX_SIM_STOP_RETURN && gf_pause.ctx.Rax == 13ULL);
    CHECK(s1_after == s1_before);

    /* HotPage SMC test: 12 sequential code patches on same 4 KiB page */
    for (unsigned round = 1; round <= 12u; ++round) {
        code[0x0c2] = (uint8_t)round;
        struct aotx_uc_mem_args fl = {.addr = (uintptr_t)(code + 0x0c2), .size = 1u};
        CHECK(uc_call(AOTX_UC_FLUSH_ICACHE, &fl) == AOTX_NTSTATUS_SUCCESS);
        wc = base; wc.Rax = 100;
        struct tso18_snap hp;
        tso18_run_case((uintptr_t)(code + 0x0c0), &wc, NULL, NULL, 0, 32, stop, 5, &hp);
        CHECK(hp.stop_reason == AOTX_SIM_STOP_RETURN && hp.ctx.Rax == 100u + round);
    }

    /* 4-threaded two-phase compile_lock stress test */
    struct w14_mt_ctx mt;
    mt.mt_code = mt_code;
    atomic_init(&mt.smc_val, 0u);
    atomic_init(&mt.done_iters, 0u);
    CHECK(pthread_barrier_init(&mt.bar, NULL, 4) == 0);
    pthread_t th[4];
    for (unsigned i = 0; i < 4u; ++i)
        CHECK(pthread_create(&th[i], NULL, w14_mt_worker, &mt) == 0);
    for (unsigned i = 0; i < 4u; ++i)
        CHECK(pthread_join(th[i], NULL) == 0);
    CHECK(pthread_barrier_destroy(&mt.bar) == 0);
    CHECK(atomic_load(&mt.done_iters) == 800u);

    /* Collect W14 telemetry counters (strictly check W^X=0 too!) */
    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&tel, .write_json_path_ptr = (uintptr_t)g_tel_path, .do_maps_scan = 1u
    };
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(tel.maps_scan_ok == 1u && tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);

    uint64_t fastnan_emits = tso18_tel_u64_opt("w14_fastnan_emits", 0);
    uint64_t fastround_emits = tso18_tel_u64_opt("w14_fastround_emits", 0);
    uint64_t scalar_renames = tso18_tel_u64_opt("w14_scalar_renames", 0);
    uint64_t xmm_hoists = tso18_tel_u64_opt("w14_xmm_hoists", 0);
    uint64_t hp_promos = tso18_tel_u64_opt("w14_hotpage_promotions", 0);
    uint64_t hp_checks = tso18_tel_u64_opt("w14_hotpage_checks", 0);
    uint64_t pause_yields = tso18_tel_u64_opt("w14_pause_yields", 0);
    uint64_t two_phase = tso18_tel_u64_opt("w14_two_phase_publishes", 0);
    uint64_t vol_elided = tso18_tel_u64_opt("w14_volatile_elided", 0);
    uint64_t vol_kept = tso18_tel_u64_opt("w14_volatile_kept", 0);

    CHECK(two_phase > 0u);
    CHECK(pause_yields > 0u);

    tso18_proc_stop(teb);
    w14_set_env_all(NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    (void)unlink(g_tel_path);
    CHECK(munmap(code, page) == 0 && munmap(mt_code, page) == 0);
    CHECK(dlclose(lib) == 0 && count_fds() == fds_before);

    printf("{\"runner\":\"w6_2_runner\",\"mode\":\"--w14-smoke\","
           "\"pe_volatile_unit_ok\":true,\"fastnan_fastround_ok\":true,"
           "\"ss_ps_rename_hoist_ok\":true,\"pause_yield_ok\":true,"
           "\"hotpage_smc_ok\":true,\"mt_two_phase_ok\":true,"
           "\"w14_fastnan_emits\":%" PRIu64 ",\"w14_fastround_emits\":%" PRIu64 ","
           "\"w14_scalar_renames\":%" PRIu64 ",\"w14_xmm_hoists\":%" PRIu64 ","
           "\"w14_hotpage_promotions\":%" PRIu64 ",\"w14_hotpage_checks\":%" PRIu64 ","
           "\"w14_pause_yields\":%" PRIu64 ",\"w14_two_phase_publishes\":%" PRIu64 ","
           "\"w14_volatile_elided\":%" PRIu64 ",\"w14_volatile_kept\":%" PRIu64 ","
           "\"os_nofile_cur\":%" PRIu64 ",\"os_nofile_max\":%" PRIu64 ","
           "\"os_esync_eventfd2\":%s,\"os_fsync_futex_waitv\":\"%s\","
           "\"os_timerslack_ns\":%ld,\"aotx_wx_count\":0}\n",
           fastnan_emits, fastround_emits, scalar_renames, xmm_hoists,
           hp_promos, hp_checks, pause_yields, two_phase, vol_elided, vol_kept,
           nofile_cur, nofile_max, esync_ok ? "true" : "false", fsync_state, timerslack);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && !strcmp(argv[1], "--scan-pe"))
        return run_scan_pe(argc, argv);
    if (argc == 6 && !strcmp(argv[1], "--w14-smoke"))
        return run_w14_smoke(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 6 && !strcmp(argv[1], "--tso18-smoke"))
        return run_tso18_smoke(argv[2], argv[3], argv[4], argv[5]);
    CHECK(argc == 6 && (!strcmp(argv[1], "--host") || !strcmp(argv[1], "--live")));
    g_hodll_path = argv[3]; g_probe_exe = argv[4]; g_probe_aot = argv[5];
    char tel_buf[256], map_rule[512];
    snprintf(tel_buf, sizeof(tel_buf), "/tmp/aotx_w62_runner_%d.json", (int)getpid());
    g_tel_path = tel_buf; (void)unlink(g_tel_path);

    unsigned fds_before = count_fds();
    void *lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!lib) fprintf(stderr, "dlopen(%s): %s\n", argv[2], dlerror());
    CHECK(lib);
    g_uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs");
    CHECK(g_uc);

    /* Wine supplies no compatibility library path. */
    struct aotx_uc_process_init_args wine = {0};
    CHECK(!uc_call(AOTX_UC_PROCESS_INIT, &wine) && !wine.hodll64_version && !wine.guest_arena_base);
    struct aotx_uc_thread_init_args wt = {.teb=(uintptr_t)&wine};
    CHECK(!uc_call(AOTX_UC_THREAD_INIT, &wt) && wt.thread_ctx_ptr);
    struct aotx_uc_thread_term_args term = {.teb=wt.teb};
    CHECK(!uc_call(AOTX_UC_THREAD_TERM, &term));
    CHECK(!uc_call(AOTX_UC_PROCESS_TERM, NULL));

    struct aotx_uc_process_init_args bad = {.hodll64_path_ptr = (uintptr_t)"/nonexistent/lib.so"};
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &bad) != AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &bad) != AOTX_NTSTATUS_SUCCESS);
#if !defined(__aarch64__)
    test_f3_dll_process_init();
#endif

    snprintf(map_rule, sizeof(map_rule), "dx11_window_probe.exe=%s", g_probe_aot);
    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK, .hodll64_path_ptr = (uintptr_t)g_hodll_path,
        .module_aot_map_ptr = (uintptr_t)map_rule, .telemetry_path_ptr = (uintptr_t)g_tel_path,
    };
    CHECK(uc_call(AOTX_UC_PROCESS_INIT, &init) == AOTX_NTSTATUS_SUCCESS &&
          init.guest_arena_base != 0 && init.hodll64_version == HODLL_VERSION &&
          init.unixlib_abi_version == AOTX_W62_UNIXLIB_ABI_VERSION);

    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 16u};
    CHECK(uc_call(AOTX_UC_THREAD_INIT, &ti) == AOTX_NTSTATUS_SUCCESS && ti.thread_ctx_ptr != 0);
    struct aotx_uc_process_term_args busy = {0};
    CHECK(uc_call(AOTX_UC_PROCESS_TERM, &busy) != AOTX_NTSTATUS_SUCCESS);

    test_context_roundtrip();
    test_stage1_sim_and_ec_exit();
    test_aot_registration_and_exec(init.guest_arena_base);
    test_multithread();
    test_w82b_mt_atomics_tsan();
    test_w82b_stage1b_jit(ti.teb);
    uint64_t jit_lrcpc = 0, jit_ilrcpc = 0, sigbus_deopts = 0, dfe_elided = 0;
    test_w82b_scalar_tso_and_hwcap(!strcmp(argv[1], "--live"), &jit_lrcpc, &jit_ilrcpc);
    test_w82b_sigbus_16b_unaligned_deopt(&sigbus_deopts);
    test_w82b_dfe_correctness(&dfe_elided);
    test_w82b_macro_fusion();
    test_w82b_lushfoil_top_opcodes();
    test_w82b_lushfoil_simd_div();
    test_lushfoil_tso8();
    test_lushfoil_tso9();
    test_lushfoil_tso10();
    test_lushfoil_tso11();
    test_tso13();
    test_f1_concurrent_retire();

    struct aotx_w62_telemetry tel = {0};
    struct aotx_uc_telemetry_args ta = {.out_ptr = (uintptr_t)&tel,
                                        .write_json_path_ptr = (uintptr_t)g_tel_path, .do_maps_scan = 1u};
    CHECK(uc_call(AOTX_UC_GET_TELEMETRY, &ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(tel.btcpu_process_init_ok == 1u && tel.hodll64_loaded == 1u && tel.btcpu_simulate_calls > 100u &&
          tel.stage1_fallback_entries > 0u && tel.jit_hits > 0u && tel.jit_blocks_compiled > 0u &&
          tel.rwx_reject_count >= 2u && tel.maps_scan_ok == 1u &&
          tel.aotx_wx_count == 0u && tel.total_wx_count == 0u);
#if defined(__aarch64__)
    CHECK(tel.aot_hits >= 2u);
#endif
    size_t jlen = 0; uint8_t *jdata = read_all(g_tel_path, &jlen);
    CHECK(jlen > 50u && strstr((const char *)jdata, "\"btcpu_process_init_ok\":true") &&
          strstr((const char *)jdata, "\"jit_hwcap_lrcpc\":") &&
          strstr((const char *)jdata, "\"jit_hwcap_ilrcpc\":") &&
          strstr((const char *)jdata, "\"jit_sigbus_deopts\":") &&
          strstr((const char *)jdata, "\"jit_dfe_elided\":") &&
          strstr((const char *)jdata, "\"jit_hits\":") &&
          strstr((const char *)jdata, "\"jit_blocks_compiled\":") &&
          strstr((const char *)jdata, "\"aotx_wx_count\":0") &&
          strstr((const char *)jdata, "\"pin_topology_enabled\":false") &&
          strstr((const char *)jdata, "\"adpf_enabled\":false"));
    free(jdata); (void)unlink(g_tel_path);

    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    struct aotx_uc_process_term_args pt = {0};
    CHECK(uc_call(AOTX_UC_THREAD_TERM, &tt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc_call(AOTX_UC_PROCESS_TERM, &pt) == AOTX_NTSTATUS_SUCCESS &&
          pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);
    test_f2_proc_lifecycle_tsan(map_rule);
    test_w7_1_pgo_teardown_tsan(map_rule);
    test_w7_1_hwcap_gate_and_platform(map_rule);
    test_w7_2a_hwcap_sha256_mismatch(map_rule);
    CHECK(dlclose(lib) == 0 && count_fds() == fds_before);
    test_w7_1_adpf_lifecycle(argv[2], map_rule);

    printf("{\"runner\":\"w6_2_runner\",\"mode\":\"%s\",\"btcpu_process_init_ok\":true,"
           "\"btcpu_simulate_calls\":%" PRIu64 ",\"aot_hits\":%" PRIu64 ","
           "\"jit_hits\":%" PRIu64 ",\"jit_blocks_compiled\":%" PRIu64 ","
           "\"jit_hwcap_lrcpc\":%" PRIu64 ",\"jit_hwcap_ilrcpc\":%" PRIu64 ","
           "\"jit_sigbus_deopts\":%" PRIu64 ",\"jit_dfe_elided\":%" PRIu64 ","
           "\"stage1_fallback_entries\":%" PRIu64 ",\"rwx_reject_count\":%" PRIu64 ","
           "\"w6_2_f1_concurrent_retire_ok\":true,\"w6_2_f2_proc_lifecycle_tsan_ok\":true,"
           "\"w6_2_f3_dll_init_ok\":true,\"w6_2_f6_range_and_prot_ok\":true,"
           "\"w7_1_pgo_teardown_tsan_ok\":true,\"w7_1_hwcap_gate_ok\":true,"
           "\"w7_2a_hwcap_sha256_mismatch_ok\":true,\"w8_2b_stage1b_jit_ok\":true,"
           "\"w8_2b_scalar_tso_ok\":true,\"w8_2b_sigbus_16b_deopt_ok\":true,\"w8_2b_dfe_ok\":true,"
           "\"w8_2b_macro_fusion_ok\":true,\"w8_2b_lushfoil_top_opcodes_ok\":true,"
           "\"w8_2b_lushfoil_simd_div_ok\":true,"
           "\"bank_switches\":%u,\"overlap_lost_updates\":0,\"smc_revoke_rounds\":%u,"
           "\"maps_scan_ok\":true,\"aotx_wx_count\":%u,\"total_wx_count\":%u}\n",
           argv[1], tel.btcpu_simulate_calls, tel.aot_hits, tel.jit_hits, tel.jit_blocks_compiled,
           jit_lrcpc, jit_ilrcpc, sigbus_deopts, dfe_elided,
           tel.stage1_fallback_entries, tel.rwx_reject_count, bank_switches, W82B_ROUNDS, tel.aotx_wx_count, tel.total_wx_count);
    return 0;
}
