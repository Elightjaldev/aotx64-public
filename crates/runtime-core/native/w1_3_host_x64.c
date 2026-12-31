/* Trusted, generated, terminating snippets only. The common packet, arenas and
 * hash code are compiled for both probes; only this file emits x86 assembly. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <ucontext.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define CODE 0x10000000ul
#define EXIT_PC (CODE + 0x8000)
#define DATA 0x20000000ul
#define STACK 0x30000000ul
#define ROOT_SP (STACK + 0xf000)
#define RO_PAGE (DATA + 0x8000)
#define SIZE (64u * 1024u)
#define MAX_CODE (256u * 1024u)
#define MAX_SITES 4096

enum reason {
    NONE,
    SEGV_READ,
    SEGV_WRITE,
    DIV_ZERO,
    DIV_OVERFLOW,
    BAD_TARGET,
    ALIGN_FAULT,
    INVALID_MXCSR
};
struct site {
    uint32_t word, offset, kind;
};
struct frame {
    uint64_t gpr[16];
    uint32_t flags, mask, trap, offset;
    uint8_t digest[32];
    uint8_t xmm[16][16];
    uint32_t mxcsr, reserved;
};
_Static_assert(sizeof(struct frame) == 440, "output packet");
static size_t page;
static unsigned char pattern[SIZE];
static struct site sites[MAX_SITES];
static uint32_t site_count;
static volatile sig_atomic_t caught, fault_offset;
static struct frame output;
static _Alignas(16) unsigned char sig_stack[128 * 1024];
extern void w13_resume(void);
static void fault(int, siginfo_t *, void *);
static int init_runner(void);
static int execute(const unsigned char *, uint32_t);
static void finish(void);

/* No MAP_FIXED fallback. Old kernels can ignore the new flag, so check the
 * returned pointer as well. This also keeps raw guest pointers comparable. */
static int fixed_region(uintptr_t start, size_t size, int prot) {
    void *p =
        mmap((void *)start, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) {
        perror("MAP_FIXED_NOREPLACE");
        return -1;
    }
    if ((uintptr_t)p != start) {
        munmap(p, size);
        return -1;
    }
    return 0;
}
static int arena(uintptr_t base) {
    if (fixed_region(base - page, SIZE + 2 * page, PROT_NONE))
        return -1;
    return mprotect((void *)base, SIZE, PROT_READ | PROT_WRITE);
}

/* SHA-256 over DATA || STACK, both exactly 64 KiB. No hashing of signal stack,
 * guard pages, host state or unused padding in the output structure. */
static inline uint32_t rotate(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
static void block(uint32_t h[8], const unsigned char *p) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    };
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i) {
        uint32_t x;
        memcpy(&x, p + 4 * i, 4);
        w[i] = __builtin_bswap32(x);
    }
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t x = w[i - 15], y = w[i - 2];
        w[i] = w[i - 16] + w[i - 7] + (rotate(x, 7) ^ rotate(x, 18) ^ (x >> 3)) +
               (rotate(y, 17) ^ rotate(y, 19) ^ (y >> 10));
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], z = h[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t t =
            z + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
        uint32_t u = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        z = g;
        g = f;
        f = e;
        e = d + t;
        d = c;
        c = b;
        b = a;
        a = t + u;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += z;
}
static void digest(uint8_t dst[32]) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    for (size_t i = 0; i < SIZE; i += 64)
        block(h, (const unsigned char *)(DATA + i));
    for (size_t i = 0; i < SIZE; i += 64)
        block(h, (const unsigned char *)(STACK + i));
    static const unsigned char tail[64] = {[0] = 0x80, [61] = 0x10}; /* 2^20 bits */
    block(h, tail);
    for (unsigned i = 0; i < 8; i++) {
        uint32_t x = __builtin_bswap32(h[i]);
        memcpy(dst + 4 * i, &x, 4);
    }
}

int main(int argc, char **argv) {
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core))
        return 1;
    alarm(150);
    FILE *input = argc == 2 ? fopen(argv[1], "rb") : stdin;
    if (!input)
        return 2;
    long sys_page = sysconf(_SC_PAGESIZE);
    if (sys_page <= 0 || sys_page > 32768 || SIZE % sys_page)
        return 3;
    page = (size_t)sys_page;
    if (arena(DATA) || arena(STACK) || init_runner())
        return 4;
    stack_t stack = {.ss_sp = sig_stack, .ss_size = sizeof(sig_stack)};
    struct sigaction action = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    if (sigaltstack(&stack, NULL) || sigaction(SIGSEGV, &action, NULL) ||
        sigaction(SIGBUS, &action, NULL) || sigaction(SIGFPE, &action, NULL) ||
        sigaction(SIGTRAP, &action, NULL))
        return 5;
    for (size_t i = 0; i < SIZE; i++)
        pattern[i] = (unsigned char)(i * 37 + 11);
    uint32_t count;
    if (fread(&count, 4, 1, input) != 1 || count > 100000)
        return 6;
    static unsigned char code[MAX_CODE];
    for (uint32_t i = 0; i < count; ++i) {
        /* LE header: code bytes, site count, read-only bit, initial flags, x86 mirror size, GPRs.
         */
        uint32_t hdr[5];
        if (fread(hdr, sizeof(hdr), 1, input) != 1 || !hdr[0] || hdr[0] > MAX_CODE ||
            hdr[1] > MAX_SITES)
            return 7;
        site_count = hdr[1];
        if (fread(output.gpr, sizeof(output.gpr), 1, input) != 1 ||
            fread(output.xmm, sizeof(output.xmm), 1, input) != 1 ||
            fread(&output.mxcsr, 4, 1, input) != 1 || (output.mxcsr & 0xffff0000u))
            return 8;
#ifdef __aarch64__
        /* Data references to guest .text see the x86 bytes, not ARM code.
         * Never execute this mirror. It is read-only throughout the call. */
        if (!hdr[4] || hdr[4] >= EXIT_PC - CODE ||
            mprotect((void *)CODE, SIZE, PROT_READ | PROT_WRITE))
            return 8;
        memset((void *)CODE, 0, SIZE);
        if (fread((void *)CODE, hdr[4], 1, input) != 1 || mprotect((void *)CODE, SIZE, PROT_READ))
            return 8;
#else
        if (hdr[4])
            return 8;
#endif
        if (fread(code, hdr[0], 1, input) != 1 ||
            fread(sites, sizeof(*sites), site_count, input) != site_count)
            return 8;
        memcpy((void *)DATA, pattern, SIZE);
        memcpy((void *)STACK, pattern, SIZE);
        *(uint64_t *)ROOT_SP = EXIT_PC;
        if (hdr[2] && mprotect((void *)RO_PAGE, page, PROT_READ))
            return 9;
        output.flags = (hdr[3] & 0x8d5u) | 2;
        output.mask = 0;
        caught = NONE;
        fault_offset = 0;
        if (execute(code, hdr[0]))
            return 10;
        output.trap = (uint32_t)caught;
        output.offset = caught ? (uint32_t)(CODE + fault_offset) : 0;
        if (hdr[2] && mprotect((void *)RO_PAGE, page, PROT_READ | PROT_WRITE))
            return 11;
        digest(output.digest);
        if (fwrite(&output, sizeof(output), 1, stdout) != 1)
            return 12;
    }
    finish();
    fprintf(stderr, "PASS %u cases: MAP_FIXED_NOREPLACE code=%#lx data=%#lx stack=%#lx page=%zu\n",
            count, CODE, DATA, STACK, page);
    return fflush(stdout) != 0;
}

#ifdef __x86_64__
uint64_t registers[16], native_sp, guest_flags;
uint32_t native_mxcsr, guest_mxcsr;
uint8_t vectors[16][16];
void *entry_pc = (void *)CODE;
extern void enter_guest(void);
#define LOAD(reg, off) "movq registers+" #off "(%rip),%" #reg "\n"
#define SAVE(reg, off) "movq %" #reg ",registers+" #off "(%rip)\n"
#define GPRS(M)                                                                                    \
    M(rax, 0)                                                                                      \
    M(rcx, 8)                                                                                      \
    M(rdx, 16) M(rbx, 24) M(rbp, 40) M(rsi, 48) M(rdi, 56) M(r8, 64) M(r9, 72) M(r10, 80)          \
        M(r11, 88) M(r12, 96) M(r13, 104) M(r14, 112) M(r15, 120)
__asm__(
    ".text\n.globl enter_guest\nenter_guest:\n"
    "pushfq\npush %rbx\npush %rbp\npush %r12\npush %r13\npush %r14\npush %r15\n"
    "stmxcsr native_mxcsr(%rip)\nldmxcsr guest_mxcsr(%rip)\n"
    "movdqu vectors+0(%rip),%xmm0\n"
    "movdqu vectors+16(%rip),%xmm1\n"
    "movdqu vectors+32(%rip),%xmm2\n"
    "movdqu vectors+48(%rip),%xmm3\n"
    "movdqu vectors+64(%rip),%xmm4\n"
    "movdqu vectors+80(%rip),%xmm5\n"
    "movdqu vectors+96(%rip),%xmm6\n"
    "movdqu vectors+112(%rip),%xmm7\n"
    "movdqu vectors+128(%rip),%xmm8\n"
    "movdqu vectors+144(%rip),%xmm9\n"
    "movdqu vectors+160(%rip),%xmm10\n"
    "movdqu vectors+176(%rip),%xmm11\n"
    "movdqu vectors+192(%rip),%xmm12\n"
    "movdqu vectors+208(%rip),%xmm13\n"
    "movdqu vectors+224(%rip),%xmm14\n"
    "movdqu vectors+240(%rip),%xmm15\n"
    "mov %rsp,native_sp(%rip)\npushq guest_flags(%rip)\npopfq\n" GPRS(LOAD)
        LOAD(rsp, 32) "jmp *entry_pc(%rip)\n.globl w13_resume\nw13_resume:\n" SAVE(
            rsp,
            32) "mov native_sp(%rip),%rsp\n" GPRS(SAVE) "stmxcsr guest_mxcsr(%rip)\nldmxcsr "
                                                        "native_mxcsr(%rip)\n"
                                                        "movdqu %xmm0,vectors+0(%rip)\n"
                                                        "movdqu %xmm1,vectors+16(%rip)\n"
                                                        "movdqu %xmm2,vectors+32(%rip)\n"
                                                        "movdqu %xmm3,vectors+48(%rip)\n"
                                                        "movdqu %xmm4,vectors+64(%rip)\n"
                                                        "movdqu %xmm5,vectors+80(%rip)\n"
                                                        "movdqu %xmm6,vectors+96(%rip)\n"
                                                        "movdqu %xmm7,vectors+112(%rip)\n"
                                                        "movdqu %xmm8,vectors+128(%rip)\n"
                                                        "movdqu %xmm9,vectors+144(%rip)\n"
                                                        "movdqu %xmm10,vectors+160(%rip)\n"
                                                        "movdqu %xmm11,vectors+176(%rip)\n"
                                                        "movdqu %xmm12,vectors+192(%rip)\n"
                                                        "movdqu %xmm13,vectors+208(%rip)\n"
                                                        "movdqu %xmm14,vectors+224(%rip)\n"
                                                        "movdqu %xmm15,vectors+240(%rip)\n"
                                                        "pushfq\npopq guest_flags(%rip)\npop "
                                                        "%r15\npop %r14\npop %r13\npop %r12\npop "
                                                        "%rbp\npop %rbx\npopfq\nret\n");

static void fault(int signo, siginfo_t *info, void *raw) {
    ucontext_t *uc = raw;
    greg_t *r = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)r[REG_RIP];
    if (info->si_code <= 0 || pc < CODE || pc >= EXIT_PC || caught || signo == SIGTRAP)
        _exit(128 + signo);
    fault_offset = (sig_atomic_t)(pc - CODE);
    caught = signo == SIGFPE ? DIV_ZERO : ((r[REG_ERR] & 2) ? SEGV_WRITE : SEGV_READ);
    // #GP(0), as opposed to a page fault. Only aligned vector operations
    // and LDMXCSR can raise #GP in these trusted canonical-address probes.
    if (r[REG_TRAPNO] == 13) {
        const unsigned char *p = (const unsigned char *)pc;
        caught = (p[0] == 0x0f && p[1] == 0xae) ? INVALID_MXCSR : ALIGN_FAULT;
    }
    r[REG_RIP] = (greg_t)w13_resume;
}

/* Linux reports both #DE causes as SIGFPE. Inspect the faulting operand
 * after returning on the native stack, using the pre-fault register image. */
static int classify_de(const unsigned char *p) {
    unsigned rex = 0;
    if ((*p & 0xf0) == 0x40)
        rex = *p++;
    if (*p++ != 0xf7)
        return -1;
    unsigned m = *p++, rm = m & 7, mode = m >> 6;
    uint64_t divisor = 0;
    if (mode == 3)
        divisor = registers[rm + 8 * (rex & 1)];
    else {
        uint64_t addr = 0;
        int sib = rm == 4;
        if (sib) {
            unsigned s = *p++, index = ((s >> 3) & 7) + 4 * (rex & 2);
            if (index != 4)
                addr += registers[index] << (s >> 6);
            rm = s & 7;
        }
        if (mode || rm != 5)
            addr += registers[rm + 8 * (rex & 1)];
        if (mode == 1)
            addr += (int8_t)*p++;
        if (mode == 2 || (!mode && rm == 5)) {
            int32_t d;
            memcpy(&d, p, 4);
            p += 4;
            addr += d;
            if (!mode && !sib)
                addr += (uintptr_t)p;
        }
        memcpy(&divisor, (void *)addr, (rex & 8) ? 8 : 4);
    }
    if (!(rex & 8))
        divisor = (uint32_t)divisor;
    return divisor ? DIV_OVERFLOW : DIV_ZERO;
}
static int init_runner(void) { return fixed_region(CODE, SIZE, PROT_NONE); }
static int execute(const unsigned char *bytes, uint32_t len) {
    if (len >= EXIT_PC - CODE || mprotect((void *)CODE, SIZE, PROT_READ | PROT_WRITE))
        return -1;
    memset((void *)CODE, 0, SIZE);
    memcpy((void *)CODE, bytes, len);
    /* Indirect JMP through an adjacent pointer: no GPR or flags clobbered. */
    static const unsigned char jump[] = {0xff, 0x25, 0, 0, 0, 0};
    uintptr_t resume = (uintptr_t)w13_resume;
    memcpy((void *)EXIT_PC, jump, sizeof(jump));
    memcpy((void *)(EXIT_PC + 6), &resume, 8);
    if (mprotect((void *)CODE, SIZE, PROT_READ | PROT_EXEC))
        return -1;
    memcpy(registers, output.gpr, sizeof(registers));
    guest_flags = output.flags;
    guest_mxcsr = output.mxcsr;
    memcpy(vectors, output.xmm, sizeof(vectors));
    enter_guest();
    memcpy(output.xmm, vectors, sizeof(vectors));
    output.mxcsr = guest_mxcsr;
    memcpy(output.gpr, registers, sizeof(registers));
    output.flags = (uint32_t)guest_flags;
    if (caught == DIV_ZERO)
        caught = classify_de((const unsigned char *)CODE + fault_offset);
    return caught < 0;
}
static void finish(void) { munmap((void *)CODE, SIZE); }
#endif
