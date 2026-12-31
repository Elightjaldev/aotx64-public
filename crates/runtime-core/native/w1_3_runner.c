/* Share the packet protocol, deterministic arena reset and digest implementation.
 * The host assembly and Linux x86 signal code are guarded by __x86_64__. */
#include "w1_3_host_x64.c"
#include "rt_memfd.h"
#include "rt_abi.h"
#include <stdatomic.h>

static struct aotx_wx_arena wx;
static struct aotx_thread_context ctx;
static atomic_ulong rx;
static atomic_uint fault_word;
_Static_assert(ATOMIC_LONG_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2, "signal-safe PC capture");
extern unsigned enter_arm(struct aotx_thread_context *, const void *);
#define PAIR(op, n, m, off) #op " x" #n ",x" #m ",[x28,#0xc0+" #off "]\n"
#define GPRS(op)                                                                                   \
    PAIR(op, 0, 1, 0)                                                                              \
    PAIR(op, 2, 3, 16)                                                                             \
    PAIR(op, 4, 5, 32) PAIR(op, 6, 7, 48) PAIR(op, 8, 9, 64) PAIR(op, 10, 11, 80)                  \
        PAIR(op, 12, 13, 96) PAIR(op, 14, 15, 112)
__asm__(".text\n"
        ".globl enter_arm\n"
        "enter_arm:\n"
        "stp x29,x30,[sp,#-240]!\n"
        "mov x29,sp\n"
        "stp x19,x20,[sp,#16]\n"
        "stp x21,x22,[sp,#32]\n"
        "stp x23,x24,[sp,#48]\n"
        "stp x25,x26,[sp,#64]\n"
        "stp x27,x28,[sp,#80]\n"
        "stp q8,q9,[sp,#96]\n"
        "stp q10,q11,[sp,#128]\n"
        "stp q12,q13,[sp,#160]\n"
        "stp q14,q15,[sp,#192]\n"
        "mrs x16,fpcr\n"
        "mrs x17,fpsr\n"
        "stp x16,x17,[sp,#224]\n"
        "mov x28,x0\n"
        "mov x16,x1\n"
        "ldp q0,q1,[x28,#320]\n"
        "ldp q2,q3,[x28,#352]\n"
        "ldp q4,q5,[x28,#384]\n"
        "ldp q6,q7,[x28,#416]\n"
        "ldp q8,q9,[x28,#448]\n"
        "ldp q10,q11,[x28,#480]\n"
        "ldp q12,q13,[x28,#512]\n"
        "ldp q14,q15,[x28,#544]\n"
        GPRS(ldp)
        "blr x16\n"
        ".globl w13_resume\n"
        "w13_resume:\n"
        "stp q0,q1,[x28,#320]\n"
        "stp q2,q3,[x28,#352]\n"
        "stp q4,q5,[x28,#384]\n"
        "stp q6,q7,[x28,#416]\n"
        "stp q8,q9,[x28,#448]\n"
        "stp q10,q11,[x28,#480]\n"
        "stp q12,q13,[x28,#512]\n"
        "stp q14,q15,[x28,#544]\n"
        GPRS(stp)
        "str w19,[x28,#0x68]\n"
        "mov w0,w20\n"
        "ldp x16,x17,[sp,#224]\n"
        "msr fpcr,x16\n"
        "msr fpsr,x17\n"
        "ldp q8,q9,[sp,#96]\n"
        "ldp q10,q11,[sp,#128]\n"
        "ldp q12,q13,[sp,#160]\n"
        "ldp q14,q15,[sp,#192]\n"
        "ldp x19,x20,[sp,#16]\n"
        "ldp x21,x22,[sp,#32]\n"
        "ldp x23,x24,[sp,#48]\n"
        "ldp x25,x26,[sp,#64]\n"
        "ldp x27,x28,[sp,#80]\n"
        "ldp x29,x30,[sp],#240\n"
        "ret\n");

static void fault(int signo, siginfo_t *info, void *raw) {
    ucontext_t *uc = raw;
    uintptr_t delta = uc->uc_mcontext.pc - rx;
    if (info->si_code <= 0 || delta >= MAX_CODE || (delta & 3) || caught)
        _exit(128 + signo);
    fault_word = (unsigned)(delta / 4);
    caught = signo;
    uc->uc_mcontext.pc = (uintptr_t)w13_resume;
}
static int init_runner(void) {
    if (fixed_region(CODE, SIZE, PROT_READ | PROT_WRITE))
        return -1;
    if (aotx_wx_arena_create(&wx, MAX_CODE))
        return -1;
    rx = (uintptr_t)wx.rx_base;
    return aotx_check_no_rwx_maps() != 0;
}
static int execute(const unsigned char *bytes, uint32_t len) {
    if (len % 4 || aotx_wx_write(&wx, 0, bytes, len))
        return -1;
    aotx_icache_flush(wx.rx_base, len);
    ctx = (struct aotx_thread_context){.magic = AOTX_CTX_MAGIC,
                                       .abi_version = AOTX_ABI_VERSION,
                                       .cf_style = AOTX_CF_DIRTY,
                                       .eflags_mat = output.flags};
    memcpy(ctx.spill_gpr, output.gpr, sizeof(output.gpr));
    memcpy(ctx.spill_xmm, output.xmm, sizeof(output.xmm));
    ctx.mxcsr = output.mxcsr;
    uint64_t before[2], after[2];
    __asm__ volatile("mrs %0,fpcr\nmrs %1,fpsr" : "=r"(before[0]), "=r"(before[1]));
    output.mask = enter_arm(&ctx, wx.rx_base);
    __asm__ volatile("mrs %0,fpcr\nmrs %1,fpsr" : "=r"(after[0]), "=r"(after[1]));
    if (before[0] != after[0] || before[1] != after[1])
        return -1;
    memcpy(output.xmm, ctx.spill_xmm, sizeof(output.xmm));
    output.mxcsr = ctx.mxcsr;
    memcpy(output.gpr, ctx.spill_gpr, sizeof(output.gpr));
    output.flags = ctx.eflags_mat;
    if (!caught)
        return 0;
    for (unsigned i = 0; i < site_count; i++) {
        struct site s = sites[i];
        if (s.word != fault_word)
            continue;
        if ((caught == SIGTRAP) != (s.kind >= DIV_ZERO))
            return -1;
        fault_offset = (int)s.offset;
        caught = (int)s.kind;
        return 0;
    }
    fprintf(stderr, "unmapped trap: signal=%d word=%u\n", caught, fault_word);
    return -1;
}
static void finish(void) {
    if (aotx_check_no_rwx_maps() != 0)
        exit(13);
    aotx_wx_arena_destroy(&wx);
}
