#include "rt_sig.h"
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

extern void aotx_rt_probe_null(void);
extern const unsigned char aotx_fault_pc[], aotx_recover_pc[];

/* No allocation, logging, locks or longjmp from signal context. */
_Static_assert(ATOMIC_LONG_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2,
               "signal probe requires lock-free native words");
static struct {
    atomic_int caught, signo, on_alt, fpsimd, neon_ok, has_esr;
    atomic_ulong stack_low, stack_size, fault_addr, pc, pstate, sp, esr;
} probe;

static void read_extensions(const unsigned char *p, size_t remaining) {
    while (remaining >= sizeof(struct _aarch64_ctx)) {
        struct _aarch64_ctx header;
        __builtin_memcpy(&header, p, sizeof(header));
        size_t size = header.size;
        if (!header.magic || size < sizeof(header) || size > remaining || (size & 15))
            break;
        if (header.magic == FPSIMD_MAGIC && size >= sizeof(struct fpsimd_context)) {
            probe.fpsimd = 1;
            /* v0 is caller-saved; the probe seeds all 16 bytes just before LDR. */
            uint64_t lanes[2];
            __builtin_memcpy(lanes, p + offsetof(struct fpsimd_context, vregs), sizeof(lanes));
            probe.neon_ok = lanes[0] == 0x5a5a5a5a5a5a5a5aULL && lanes[1] == lanes[0];
        } else if (header.magic == ESR_MAGIC && size >= sizeof(struct esr_context)) {
            uint64_t value;
            __builtin_memcpy(&value, p + offsetof(struct esr_context, esr), sizeof(value));
            probe.esr = value;
            probe.has_esr = 1;
        }
        p += size;
        remaining -= size;
    }
}

static void handle_fault(int signo, siginfo_t *info, void *raw) {
    ucontext_t *uc = raw;
    mcontext_t *mc = &uc->uc_mcontext;
    if (mc->pc != (uintptr_t)aotx_fault_pc || info->si_code <= 0 ||
        info->si_addr != NULL || probe.caught) {
        _exit(128 + signo); /* Never advance an unrelated fault. */
    }
    uintptr_t current_sp;
    __asm__ volatile("mov %0, sp" : "=r"(current_sp));
    uintptr_t base = probe.stack_low;
    probe.on_alt = current_sp >= base && current_sp - base < probe.stack_size;
    probe.fault_addr = (uintptr_t)info->si_addr;
    probe.signo = signo;
    probe.pc = mc->pc;
    probe.pstate = mc->pstate;
    probe.sp = mc->sp;
    read_extensions(mc->__reserved, sizeof(mc->__reserved));
    probe.caught = 1;
    mc->pc = (uintptr_t)aotx_recover_pc;
}

int aotx_signal_probe(struct aotx_signal_result *out) {
    if (!out) return -EINVAL;
    *out = (struct aotx_signal_result){0};
    size_t size = 64 * 1024;
    if ((size_t)SIGSTKSZ > size) size = SIGSTKSZ;
    size = (size + 15) & ~(size_t)15;
    void *base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return -errno;
    stack_t stack = {.ss_sp = base, .ss_size = size, .ss_flags = 0}, old_stack;
    struct sigaction action = {.sa_sigaction = handle_fault, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    struct sigaction old_segv, old_bus;
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGSEGV);
    sigaddset(&action.sa_mask, SIGBUS);
    probe.stack_low = (uintptr_t)base;
    probe.stack_size = size;
    probe.caught = 0;
    probe.fpsimd = 0;
    probe.neon_ok = 0;
    probe.has_esr = 0;
    probe.esr = 0;
    int rc = 0;
    if (sigaltstack(&stack, &old_stack)) { rc = -errno; goto release; }
    if (sigaction(SIGSEGV, &action, &old_segv)) { rc = -errno; goto restore_stack; }
    if (sigaction(SIGBUS, &action, &old_bus)) { rc = -errno; goto restore_segv; }
    aotx_rt_probe_null();
    *out = (struct aotx_signal_result){
        .caught = probe.caught, .signo = probe.signo, .ran_on_altstack = probe.on_alt,
        .fault_addr = probe.fault_addr, .pc = probe.pc, .pstate = probe.pstate, .sp = probe.sp,
        .has_fpsimd = probe.fpsimd, .neon_ok = probe.neon_ok,
        .has_esr = probe.has_esr, .esr = probe.esr,
    };
    if (sigaction(SIGBUS, &old_bus, NULL)) rc = -errno;
restore_segv:
    if (sigaction(SIGSEGV, &old_segv, NULL) && !rc) rc = -errno;
restore_stack:
    /* Do not unmap a stack the kernel could still use. */
    if (sigaltstack(&old_stack, NULL)) return -errno;
release:
    if (munmap(base, size) && !rc) rc = -errno;
    return rc;
}
