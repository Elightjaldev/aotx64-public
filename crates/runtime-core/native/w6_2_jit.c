/* Stage 1B W^X Baseline JIT for w6_2_unixlib.c
 * INV-1: 0 x18/w18; INV-2: 16B native sp, x4=guest RSP; INV-3/4: precise fault/deopt;
 * INV-5: dual-map memfd RW+RX (W^X=0); INV-6: dc cvau->dsb ish->ic ivau->dsb ish->isb.
 * 64 MiB ping-pong banks + ARMv8 CMODX direct block chaining (B stub <-> B rel26)
 * + in-ASM L1 indirect/RET dispatch with full SMC/unmap/protect unlinking. */
#define _GNU_SOURCE
#include "w6_2_jit.h"
#include "w7_1_platform.h"
#include <dlfcn.h>
#include <errno.h>
#include <linux/memfd.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <ucontext.h>
#include <unistd.h>
#if defined(__aarch64__) && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#ifndef HWCAP_LRCPC
#define HWCAP_LRCPC (1UL << 15)
#endif
#ifndef HWCAP_ILRCPC
#define HWCAP_ILRCPC (1UL << 26)
#endif
#endif

#define W62_JIT_EXIT_BUDGET      6 /* distinct from signal return 1 */
#define W62_JIT_EXIT_RMW         4 /* also used by the ARM64 entry stub */
#define W62_JIT_BANKS            2U
/* UE menu: ~236 code bytes per entry. Keep the 64 MiB RX limit
 * independent of the hash load factor; slots are never reused while pinned. */
#define W62_JIT_SLOTS            524288U
/* Monotone allocation, no tombstone reuse until quiescent reset. Leave
 * 1/8 headroom and bound the triangular probe even on adversarial keys. */
#define W62_JIT_MAX_ENTRIES      (W62_JIT_SLOTS * 7U / 8U)
#define W62_JIT_BITMAP_WORDS     (W62_JIT_SLOTS / 64U)
#define W62_JIT_PAGE_BUCKETS     65536U
#define W62_JIT_SLOT_MASK        (W62_JIT_SLOTS - 1U)
#define W62_JIT_NO_SLOT          UINT32_MAX
#define W62_JIT_PROBE_LEN        192U
#define W62_JIT_SAME_RIP_INV_MAX 32U
#define W62_JIT_MAX_INSNS        64U
#define W62_JIT_MAX_WORDS        1280U
#define W62_JIT_MAX_GUEST_BYTES  320U
#define W62_JIT_CHAIN_BUDGET       16384ULL
#define W62_JIT_HIT_BATCH          256U
#define W62_JIT_NOP_INSN           0xD503201FU
#define W62_JIT_SIGBUS_TRACK_SLOTS 4096U
#define W62_JIT_SIGBUS_ADAPT_THRESH 16U
#if defined(__aarch64__)
#define W62_JIT_DEFAULT_BANK_BYTES (64U << 20)
#else
#define W62_JIT_DEFAULT_BANK_BYTES (4U << 20)
#endif

enum { W62_JIT_SLOT_EMPTY = 0U, W62_JIT_SLOT_READY = 1U, W62_JIT_SLOT_INVALID = 2U };
/* ARM64 register map (spec/abi_v1.md; x18 STRICTLY FORBIDDEN).
 * JR_TMP2 aliases JR_NEXT (x20), which is strictly dead during ALU/IMUL/INC/DEC/NEG
 * and only written immediately prior to block exit (or overwritten on fault).
 * x25 = remaining x86 instruction budget. x26 packs three 16-bit counters:
 * stack accesses, other scalar accesses, hits (low to high). Each guest
 * instruction emits at most two scalar accesses. No per-block metadata. */
_Static_assert(2 * W62_JIT_CHAIN_BUDGET <= UINT16_MAX, "packed JIT counters");
enum {
    JR_T0 = 16, JR_T1 = 17, JR_FLAGS = 19, JR_NEXT = 20, JR_TMP2 = 20,
    JR_L0 = 21, JR_CUR_RIP = 22, JR_BASE = 23, JR_ADDR = 24,
    JR_BUDGET = 25, JR_BLOCKS = 26, JR_L1 = 27, JR_CTX = 28, JR_ZR = 31
};

struct w62_jit_exec_io {
    uint64_t next_rip;                /* 0x00 out */
    uint64_t fault_va;                /* 0x08 out */
    uint64_t budget;                  /* 0x10 in/out */
    uint64_t blocks;                  /* 0x18 out */
    uint64_t last_rip;                /* 0x20 out */
    const struct w62_jit_asm_l1 *l1;  /* 0x28 in */
    uint64_t dispatch;                /* 0x30 out: RET/indirect/unlinked */
    uint64_t ec_bitmap;               /* 0x38 in: current Wine map */
    uint64_t generation;              /* 0x40 all frames share one bank pin */
    const _Atomic uint64_t *epoch;    /* 0x48 */
    void *ic;                         /* 0x50 */
    uint64_t ic_hits;                 /* 0x58 */
};

_Static_assert(offsetof(struct w62_jit_exec_io, ic_hits) == 88, "io.ic_hits");
_Static_assert(offsetof(struct w62_jit_exec_io, next_rip) == 0x00, "io.next_rip");
_Static_assert(offsetof(struct w62_jit_exec_io, fault_va) == 0x08, "io.fault_va");
_Static_assert(offsetof(struct w62_jit_exec_io, budget)   == 0x10, "io.budget");
_Static_assert(offsetof(struct w62_jit_exec_io, blocks)   == 0x18, "io.blocks");
_Static_assert(offsetof(struct w62_jit_exec_io, last_rip) == 0x20, "io.last_rip");
_Static_assert(offsetof(struct w62_jit_exec_io, l1)       == 0x28, "io.l1");
_Static_assert(offsetof(struct w62_jit_exec_io, dispatch) == 0x30, "io.dispatch");
_Static_assert(sizeof(struct w62_jit_asm_l1) == 16, "asm_l1 size");
_Static_assert(offsetof(struct w62_jit_exec_io, ec_bitmap) == 0x38, "io.ec_bitmap");
_Static_assert(W62_JIT_ASM_L1_SLOTS == 4096U, "1024 four-way ASM sets");

#if !defined(__aarch64__)
struct w62_jit_host_memop {
    uint64_t insn_rip, next_rip;
    uint8_t bytes[15], bit_reg, skip_taken, loop_head;
    struct w62_jit_rmw rmw;
    int32_t  disp;
    uint8_t  kind, width, base_reg, idx_reg, scale, rip_rel, seg, _pad;
};
#endif

struct w62_jit_exit {
    uint64_t target_rip;
    _Atomic uint32_t linked_slot;
    uint32_t next_incoming;
};

struct w62_jit_sigbus_track {
    _Atomic uint64_t rip;
    _Atomic uint32_t count;
    _Atomic uint32_t promoted;
};

struct w62_jit_slot {
    uint64_t guest_rip, code_hash, exec_lo, exec_hi;
    struct w62_jit_exit exits[2];
    _Atomic uint32_t state;
    uint32_t rx_off, incoming, page_next[3], ec_entry_off;
    uint16_t guest_len, code_bytes, patch_word[2];
    uint8_t peek_len[2], insn_count, exit_count, has_self_loop, guard, page_only, call;
#if !defined(__aarch64__)
    struct w62_jit_host_memop *host_ops;
#endif
};

#if defined(__aarch64__)
_Static_assert(sizeof(struct w62_jit_slot) == 112, "bank slot footprint");
#endif
_Static_assert(W62_JIT_MAX_WORDS*4 <= UINT16_MAX && W62_JIT_MAX_INSNS <= UINT8_MAX &&
               W62_JIT_MAX_GUEST_BYTES <= UINT16_MAX, "packed slot fields");
struct w62_jit_bank {
    int fd;
    size_t size, write_cursor;
    void *rw_base;
    const void *rx_base;
    uint32_t live_count;
    _Atomic uint64_t epoch;
    uint64_t min_rip, max_rip;
    size_t stub_off; /* One nearby pair of cold exits per <1 MiB RX span. */
    struct w62_jit_slot *slots;
    uint64_t *occupied; /* compile_lock only; includes invalidated slots */
    uint32_t *page_heads;
};

static inline const void *slot_rx(const struct w62_jit_bank *b, const struct w62_jit_slot *s) {
    return (const uint8_t *)b->rx_base + s->rx_off;
}
static inline uint32_t patch_offset(const struct w62_jit_slot *s, unsigned e) {
    return s->rx_off + 4u * s->patch_word[e];
}

struct w62_jit_pin_pad { _Atomic uint32_t bank_plus1; uint8_t _pad[60]; };

/* Independent of hotness. An in-flight burst cannot rebase its generation. */
static _Atomic uint64_t ras_epoch;
void w62_jit_epoch_change(void) { atomic_fetch_add(&ras_epoch,1); }

static struct {
    _Atomic uint32_t ready, active_bank;
    _Atomic uint64_t inval_epoch, jit_hits, jit_blocks_compiled, jit_evictions;
    _Atomic uint64_t sigbus_deopts, dfe_elided;
    _Atomic uint64_t profile[JPF_COUNT];
    _Atomic int has_lrcpc, has_ilrcpc;
    _Atomic uintptr_t rx_lo[W62_JIT_BANKS], rx_hi[W62_JIT_BANKS];
    uint32_t hot_threshold;
    pthread_mutex_t compile_lock;
    struct w62_jit_bank banks[W62_JIT_BANKS];
    struct w62_jit_pin_pad pins[W62_JIT_MAX_THREADS];
    struct w62_jit_sigbus_track sigbus_track[W62_JIT_SIGBUS_TRACK_SLOTS];
#if defined(__aarch64__)
    struct sigaction prev_segv, prev_bus;
    int sig_installed;
    _Atomic int has_prev_segv;
#endif
} g_jit = { .compile_lock = PTHREAD_MUTEX_INITIALIZER };

#if defined(__aarch64__)
__attribute__((visibility("hidden")))
extern int w62_jit_enter_arm64(struct aotx_thread_context *ctx, const void *rx_pc,
                               struct w62_jit_exec_io *io);
__attribute__((visibility("hidden"))) extern void w62_jit_fault_epilogue(void);
__asm__(
    ".text\n.p2align 2\n"
    ".macro W62J_GUEST op\n"
    "  \\op x0,x1,[x28,#0xc0]\n  \\op x2,x3,[x28,#0xd0]\n  \\op x4,x5,[x28,#0xe0]\n  \\op x6,x7,[x28,#0xf0]\n"
    "  \\op x8,x9,[x28,#0x100]\n \\op x10,x11,[x28,#0x110]\n \\op x12,x13,[x28,#0x120]\n \\op x14,x15,[x28,#0x130]\n"
    "  \\op q0,q1,[x28,#0x140]\n \\op q2,q3,[x28,#0x160]\n \\op q4,q5,[x28,#0x180]\n \\op q6,q7,[x28,#0x1a0]\n"
    "  \\op q8,q9,[x28,#0x1c0]\n \\op q10,q11,[x28,#0x1e0]\n \\op q12,q13,[x28,#0x200]\n \\op q14,q15,[x28,#0x220]\n"
    ".endm\n"
    ".macro W62J_NAT op\n"
    "  \\op x29,x30,[sp,#32]\n  \\op x19,x20,[sp,#48]\n  \\op x21,x22,[sp,#64]\n  \\op x23,x24,[sp,#80]\n"
    "  \\op x25,x26,[sp,#96]\n  \\op x27,x28,[sp,#112]\n  \\op q8,q9,[sp,#128]\n  \\op q10,q11,[sp,#160]\n"
    "  \\op q12,q13,[sp,#192]\n \\op q14,q15,[sp,#224]\n"
    ".endm\n"
    ".globl w62_jit_enter_arm64\n.hidden w62_jit_enter_arm64\n.type w62_jit_enter_arm64,%function\n"
    "w62_jit_enter_arm64:\n"
    "  sub sp,sp,#1344\n  W62J_NAT stp\n  mrs x16,fpcr\n  mrs x17,fpsr\n  stp x16,x17,[sp,#256]\n"
    "  mov x29,sp\n  ldr x17,[x2,#0x28]\n  stp x2,x17,[x29,#0]\n"
    "  str xzr,[x29,#16]\n" /* accumulated dispatcher entries in unused frame space */
    /* Frame-local shadow stack: [320,1344), never live after C exit,
     * fault or unpin. x30 belongs to BL/RET, not to the dispatcher. */
    "  adr x16,.Ldispatch\n"
    "  adr x17,.Lguest_ret\n"
    "  stp x16,x17,[x29,#272]\n"
    "  str xzr,[x29,#288]\n"
    "  ldp x16,x17,[x2,#64]\n"
    "  stp x16,x17,[x29,#296]\n"
    "  ldr x16,[x2,#80]\n"
    "  str x16,[x29,#312]\n"
    "  mov x28,x0\n  mov x16,x1\n  ldr x25,[x2,#0x10]\n  mov x26,xzr\n"
    "  ldr x27,[x2,#0x38]\n  str x27,[x29,#24]\n"
    "  ldr x20,[x2]\n  mov x22,xzr\n"
    "  ldr w19,[x28,#0x68]\n  ldr w17,[x28,#0x64]\n  bic w19,w19,#0x400\n  orr w19,w19,w17,lsl #10\n"
    "  W62J_GUEST ldp\n"
    "10:\n  mov x23,x20\n"
    "  br x16\n"
    ".Lguest_ret:\n"
    "  ldr x16,[x29,#288]\n"
    "  cbz x16,.Lret_miss\n"
    "  sub x16,x16,#1\n"
    "  add x17,x29,#320\n"
    "  add x17,x17,x16,lsl #4\n"
    "  ldp x21,x30,[x17]\n"
    "  cmp x20,x21\n"
    "  b.ne .Lret_reset\n"
    "  ldr x27,[x29,#24]\n"
    "  cbz x27,.Lret_epoch\n"
    "  lsr x21,x20,#47\n"
    "  cbnz x21,.Lret_reset\n"
    "  lsr x21,x20,#18\n"
    "  ldr x17,[x27,x21,lsl #3]\n"
    "  lsr x21,x20,#12\n"
    "  lsr x17,x17,x21\n"
    "  tbnz x17,#0,.Lret_reset\n"
    ".Lret_epoch:\n"
    "  ldp x17,x21,[x29,#296]\n"
    "  ldar x21,[x21]\n"
    "  cmp x17,x21\n"
    "  b.ne .Lret_reset\n"
    "  str x16,[x29,#288]\n"
    "  ldr x16,[x29,#16]\n"
    "  add x16,x16,#1\n"
    "  str x16,[x29,#16]\n"
    "  mov x23,x20\n"
    "  ret\n"
    ".Lret_reset:\n"
    "  str xzr,[x29,#288]\n"
    ".Lret_miss:\n"
    "  mov x17,#0x10000\n"
    ".Ldispatch:\n"
    /* Normal exit tags are single MOVZ instructions, replacing MOV w17,wzr.
     * Only an unpatched direct exit reaches here. L1 hits never return to C. */
    "  tst w17,#0xffff\n  b.ne w62_jit_fault_epilogue\n"
    "  ldr x16,[x29,#16]\n  add x16,x16,x17\n  str x16,[x29,#16]\n"
    "  mov x22,x17\n"
    "  cbz x25,11f\n"
    "  ldr x16,[x29,#8]\n"
    "  cbz x16,11f\n"
    /* Source-indexed two-way IC, populated only by hash-validated C
     * entries. Like L1, no bitmap dereference until a full RIP match. */
    "  tbz x22,#32,.Ll1\n"
    "  ldr x27,[x29,#312]\n"
    "  and x17,x23,#255\n"
    "  add x27,x27,x17,lsl #5\n"
    "  ldp x17,x21,[x27]\n"
    "  cmp x17,x20\n"
    "  b.eq .Lic\n"
    "  ldp x17,x21,[x27,#16]\n"
    "  cmp x17,x20\n"
    "  b.ne .Ll1\n"
    ".Lic:\n"
    "  cbz x21,11f\n"
    "  ldr x16,[x29]\n"
    "  ldr x17,[x16,#88]\n"
    "  add x17,x17,#1\n"
    "  str x17,[x16,#88]\n"
    "  b 12f\n"
    ".Ll1:\n"
    "  eor x17,x20,x20,lsr #12\n"
    "  ubfx x17,x17,#0,#10\n"
    "  add x16,x16,x17,lsl #6\n"
    "  ldp x17,x21,[x16]\n  cmp x17,x20\n  b.eq 12f\n"
    "  ldp x17,x21,[x16,#16]\n  cmp x17,x20\n  b.eq 12f\n"
    "  ldp x17,x21,[x16,#32]\n  cmp x17,x20\n  b.eq 12f\n"
    "  ldp x17,x21,[x16,#48]\n  cmp x17,x20\n  b.ne 11f\n"
    /* Only valid, previously admitted RIPs get a bitmap access. Reload
     * the map (x27 is JIT scratch); no bitmap load for a miss or the standalone runner. */
    "12:\n  cbz x21,11f\n  ldr x27,[x29,#24]\n  cbz x27,13f\n"
    "  lsr x16,x20,#18\n  ldr x17,[x27,x16,lsl #3]\n"
    "  lsr x16,x20,#12\n  lsr x17,x17,x16\n  tbnz x17,#0,11f\n"
    "13:\n"
    "  ldp x16,x17,[x29,#296]\n"
    "  ldar x17,[x17]\n"
    "  cmp x16,x17\n"
    "  b.ne 11f\n"
    "  mov x16,x21\n"
    "  b 10b\n"
    "11:\n"
    "  mov w17,wzr\n  mov x21,x22\n" /* on success only: unused fault_va = last tag */
    ".globl w62_jit_fault_epilogue\n.hidden w62_jit_fault_epilogue\n.type w62_jit_fault_epilogue,%function\n"
    "w62_jit_fault_epilogue:\n"
    "  W62J_GUEST stp\n  ubfx w16,w19,#10,#1\n  str w16,[x28,#0x64]\n  str w19,[x28,#0x68]\n"
    "  mov w16,#3\n  str w16,[x28,#0x0c]\n  str xzr,[x28,#0x70]\n"
    "  ldr x16,[x29,#0]\n"
    "  stp x20,x21,[x16,#0x00]\n"
    "  stp x25,x26,[x16,#0x10]\n"
    "  ldr x21,[x29,#16]\n  str x23,[x16,#0x20]\n  str x21,[x16,#0x30]\n"
    "  mov w0,w17\n  mov sp,x29\n  ldp x16,x17,[sp,#256]\n  msr fpcr,x16\n  msr fpsr,x17\n"
    "  W62J_NAT ldp\n  add sp,sp,#1344\n  ret\n"
    ".size w62_jit_fault_epilogue,.-w62_jit_fault_epilogue\n"
    ".size w62_jit_enter_arm64,.-w62_jit_enter_arm64\n.previous\n"
);

/* Only the guest-side LDAR/STLR or Q access is recoverable. The local
 * buffer and all other native faults stay under the previous handler.
 * No process-global jump target, TLS, or signal-handler replacement. */
bool w62_jit_access_ready(void) { return atomic_load_explicit(&g_jit.ready, memory_order_acquire); }
extern const char w62_s1_fault[], w62_s1_sites[];
__asm__(
    ".text\n.p2align 2\n.hidden w62_s1_transfer, w62_s1_fault, w62_s1_sites\n"
    ".global w62_s1_transfer, w62_s1_fault, w62_s1_sites\n.type w62_s1_transfer,%function\n"
    "w62_s1_transfer:\n"
    "  rbit w2,w2\n  clz w2,w2\n  add w2,w2,w3,lsl #3\n"
    "  adr x5,w62_s1_sites\n  add x5,x5,x2,lsl #4\n  br x5\n"
    "w62_s1_sites:\n"
    ".macro transfer first,second,reg,src,dst\n"
    "  \\first \\reg,[\\src]\n  \\second \\reg,[\\dst]\n  mov w0,#1\n  ret\n.endm\n"
    "  transfer ldarb,strb,w4,x0,x1\n  transfer ldarh,strh,w4,x0,x1\n"
    "  transfer ldar,str,w4,x0,x1\n  transfer ldar,str,x4,x0,x1\n  transfer ldr,str,q0,x0,x1\n"
    "  .space 48\n"
    "  transfer ldrb,stlrb,w4,x1,x0\n  transfer ldrh,stlrh,w4,x1,x0\n"
    "  transfer ldr,stlr,w4,x1,x0\n  transfer ldr,stlr,x4,x1,x0\n  transfer ldr,str,q0,x1,x0\n"
    "w62_s1_fault:\n  mov w0,#0\n  ret\n.size w62_s1_transfer,.-w62_s1_transfer\n.previous\n");

/* Validation probes are not guest loads: even with Wine installed an
 * inaccessible page must give a miss, not dispatch a guest exception.
 * Only recover the two source loads; a bad local buffer is a native bug.
 * LDR may be unaligned. Never extend a tail past the requested range. */
extern bool w62_jit_probe_read(uint64_t addr, void *out, size_t len);
extern const char w62_probe_word[], w62_probe_byte[];
__asm__(
    ".text\n.p2align 2\n.hidden w62_jit_probe_read, w62_probe_word, w62_probe_byte\n"
    ".global w62_jit_probe_read, w62_probe_word, w62_probe_byte\n"
    ".type w62_jit_probe_read,%function\nw62_jit_probe_read:\n"
    "  cmp x2,#8\n  b.lo 1f\n"
    "w62_probe_word:\n  ldr x3,[x0],#8\n  str x3,[x1],#8\n"
    "  sub x2,x2,#8\n  cmp x2,#8\n  b.hs w62_probe_word\n"
    "1: cbz x2,2f\n"
    "w62_probe_byte:\n  ldrb w3,[x0],#1\n  strb w3,[x1],#1\n"
    "  subs x2,x2,#1\n  b.ne w62_probe_byte\n"
    "2: mov w0,#1\n  ret\n.size w62_jit_probe_read,.-w62_jit_probe_read\n.previous\n");

/* STXRB of the exclusive load's own value, never a racy load/store pair.
 * Intercept only guest PCs, including the store side of the byte tail. */
extern const char probe_ld[], probe_st[], store_word[], store_byte[];
__asm__(
    ".text\n.p2align 2\n.hidden w62_probe_write,w62_probe_store\n"
    ".global probe_ld,probe_st,store_word,store_byte\n.hidden probe_ld,probe_st,store_word,store_byte\n"
    ".globl w62_probe_write,w62_probe_store\n"
    "w62_probe_write:\nprobe_ld: ldxrb w1,[x0]\nprobe_st: stxrb w2,w1,[x0]\n"
    " cbnz w2,probe_ld\n mov w0,#1\n ret\n"
    "w62_probe_store:\n cmp x2,#8\n b.lo 2f\n"
    "1: ldr x3,[x1],#8\nstore_word: str x3,[x0],#8\n"
    " sub x2,x2,#8\n cmp x2,#8\n b.hs 1b\n"
    "2: cbz x2,4f\n3: ldrb w3,[x1],#1\nstore_byte: strb w3,[x0],#1\n"
    " subs x2,x2,#1\n b.ne 3b\n4: mov w0,#1\n ret\n.previous\n");

static void w62_jit_sig_handler(int sig, siginfo_t *si, void *uctx) {
    if (uctx) {
        ucontext_t *uc = (ucontext_t *)uctx;
        uintptr_t pc = (uintptr_t)uc->uc_mcontext.pc;
        if (si && si->si_code > 0 && (pc == (uintptr_t)w62_probe_word || pc == (uintptr_t)w62_probe_byte ||
            pc == (uintptr_t)probe_ld || pc == (uintptr_t)probe_st ||
            pc == (uintptr_t)store_word || pc == (uintptr_t)store_byte)) {
            uc->uc_mcontext.pc = (uintptr_t)w62_s1_fault; /* return false */
            return;
        }
        uintptr_t off = pc - (uintptr_t)w62_s1_sites;
        if (si && si->si_code > 0 && ((off < 80 && !(off & 15)) ||
            (off >= 128 && off < 208 && (off & 15) == 4)) &&
            !(sig == SIGSEGV && si->si_code == SEGV_ACCERR &&
              atomic_load_explicit(&g_jit.has_prev_segv, memory_order_acquire))) {
            uc->uc_mcontext.pc = (uintptr_t)w62_s1_fault;
            return;
        }
        for (unsigned b = 0; b < W62_JIT_BANKS; ++b) {
            uintptr_t lo = atomic_load_explicit(&g_jit.rx_lo[b], memory_order_acquire);
            uintptr_t hi = atomic_load_explicit(&g_jit.rx_hi[b], memory_order_acquire);
            if (lo && pc >= lo && pc < hi) {
                uc->uc_mcontext.regs[20] = uc->uc_mcontext.regs[22];
                uc->uc_mcontext.regs[21] = si ? (uint64_t)(uintptr_t)si->si_addr : 0ULL;
                int sig_rc = 1;
                if (sig == SIGBUS && si && si->si_code == BUS_ADRALN) {
                    atomic_fetch_add_explicit(&g_jit.sigbus_deopts, 1ULL, memory_order_relaxed);
                    sig_rc = 3;
                } else if (sig == SIGSEGV && si && si->si_code == SEGV_ACCERR &&
                           atomic_load_explicit(&g_jit.has_prev_segv, memory_order_acquire)) {
                    sig_rc = 2;
                }
                uc->uc_mcontext.regs[17] = (uint64_t)sig_rc;
                uc->uc_mcontext.pc = (uint64_t)(uintptr_t)&w62_jit_fault_epilogue;
                return;
            }
        }
    }
    const struct sigaction *prev = (sig == SIGSEGV) ? &g_jit.prev_segv : &g_jit.prev_bus;
    if ((prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) { prev->sa_sigaction(sig, si, uctx); return; }
    if (prev->sa_handler && prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) { prev->sa_handler(sig); return; }
    struct sigaction dfl; memset(&dfl, 0, sizeof(dfl)); dfl.sa_handler = SIG_DFL;
    sigaction(sig, &dfl, NULL); raise(sig);
}
#endif

static void w62_jit_icache_sync(const void *rw_addr, const void *rx_addr, size_t len) {
#if defined(__aarch64__)
    if (!len) return;
    uint64_t ctr = 0; __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    if (!(ctr & (1ULL << 28))) {
        size_t dl = 4UL << ((ctr >> 16) & 15U);
        uintptr_t s = (uintptr_t)rw_addr, last = (s + len - 1U) & ~(dl - 1U);
        for (uintptr_t p = s & ~(dl - 1U);; p += dl) { __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory"); if (p == last) break; }
    }
    __asm__ volatile("dsb ish" ::: "memory");
    if (!(ctr & (1ULL << 29))) {
        size_t il = 4UL << (ctr & 15U);
        uintptr_t s = (uintptr_t)rx_addr, last = (s + len - 1U) & ~(il - 1U);
        for (uintptr_t p = s & ~(il - 1U);; p += il) { __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory"); if (p == last) break; }
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
#else
    (void)rw_addr; (void)rx_addr; (void)len;
#endif
}

/* Dedicated anonymous mappings, never advise allocator-owned pages.
 * Reset only an unpinned bank. Zero state means EMPTY, zero list head = end. */
#define META_SIZE(field,count) ((count)*sizeof(*b->field))
static void *meta_alloc(size_t bytes) {
    void *p=mmap(NULL,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    return p == MAP_FAILED ? NULL : p;
}
static void meta_reset(void *p, size_t bytes) {
    if (p && madvise(p,bytes,MADV_DONTNEED)) memset(p,0,bytes);
}
/* Broad invalidations and host shutdown share this sparse iterator. */
#define FOR_OCCUPIED(b, idx) \
    for (uint32_t word=0; word<W62_JIT_BITMAP_WORDS; ++word) \
        for (uint64_t mask=(b)->occupied[word]; mask; mask &= mask-1) \
            for (uint32_t idx=word*64u+(uint32_t)__builtin_ctzll(mask); idx<W62_JIT_SLOTS; idx=W62_JIT_SLOTS)
static void w62_jit_bank_reset_slots(struct w62_jit_bank *b) {
    if (!b || !b->slots || !b->occupied) return;
#if !defined(__aarch64__)
    FOR_OCCUPIED(b, idx) free(b->slots[idx].host_ops);
#endif
    meta_reset(b->slots,META_SIZE(slots,W62_JIT_SLOTS));
    meta_reset(b->page_heads,META_SIZE(page_heads,W62_JIT_PAGE_BUCKETS));
    meta_reset(b->occupied,META_SIZE(occupied,W62_JIT_BITMAP_WORDS));
    b->write_cursor = 0;
    b->live_count = 0;
    b->min_rip = UINT64_MAX;
    b->max_rip = 0;
}

static void w62_jit_bank_destroy(struct w62_jit_bank *b) {
    if (!b) return;
    w62_jit_bank_reset_slots(b);
    if (b->page_heads) munmap(b->page_heads,META_SIZE(page_heads,W62_JIT_PAGE_BUCKETS));
    if (b->occupied) munmap(b->occupied,META_SIZE(occupied,W62_JIT_BITMAP_WORDS));
    if (b->slots) munmap(b->slots,META_SIZE(slots,W62_JIT_SLOTS));
    if (b->size) {
        if (b->rx_base && b->rx_base != MAP_FAILED) munmap((void *)b->rx_base, b->size);
        if (b->rw_base && b->rw_base != MAP_FAILED) munmap(b->rw_base, b->size);
        if (b->fd >= 0) close(b->fd);
    }
    *b = (struct w62_jit_bank){ .fd = -1 };
}

static int w62_jit_bank_create(struct w62_jit_bank *b, size_t min_bytes) {
    *b = (struct w62_jit_bank){ .fd = -1 };
    size_t page = aotx_host_page_size(), size = page && min_bytes ? aotx_align_up_host_page(min_bytes, page) : 0;
    if (!size) return -EINVAL;
    int fd = (int)syscall(__NR_memfd_create, "aotx-w62-jit", MFD_CLOEXEC);
    if (fd < 0) return -errno;
    b->fd = fd; b->size = size; b->rw_base = MAP_FAILED; b->rx_base = MAP_FAILED;
    if (ftruncate(fd, (off_t)size) < 0) goto fail;
    b->rw_base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (b->rw_base == MAP_FAILED) goto fail;
    b->rx_base = mmap(NULL, size, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    if (b->rx_base == MAP_FAILED) goto fail;
    b->slots = meta_alloc(META_SIZE(slots,W62_JIT_SLOTS));
    b->page_heads = meta_alloc(META_SIZE(page_heads,W62_JIT_PAGE_BUCKETS));
    b->occupied = meta_alloc(META_SIZE(occupied,W62_JIT_BITMAP_WORDS));
    if (!b->slots || !b->occupied || !b->page_heads) goto fail;
    b->min_rip = UINT64_MAX;
    b->max_rip = 0;
    atomic_store_explicit(&b->epoch, 1ULL, memory_order_relaxed);
    return 0;
fail: { int e = errno ? -errno : -ENOMEM; w62_jit_bank_destroy(b); return e; }
}

static inline uint64_t w62_jit_hash_bytes(const uint8_t *p, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) { h ^= (uint64_t)p[i]; h *= 1099511628211ULL; }
    return h;
}
static inline uint32_t w62_jit_slot_hash(uint64_t rip) {
    uint64_t x = (rip ^ (rip >> 16)) * 0x9e3779b97f4a7c15ULL;
    return (uint32_t)((x >> 32) ^ x);
}
static inline uint32_t w62_jit_asm_l1_idx(uint64_t rip) {
    return (uint32_t)((rip ^ (rip >> 12)) & (W62_JIT_ASM_L1_SLOTS / 4U - 1U)) * 4U;
}
static bool w62_jit_read(uint64_t addr, void *out, size_t len) {
#if defined(__aarch64__)
    if (w62_jit_access_ready()) return w62_jit_probe_read(addr, out, len);
#endif
    struct iovec loc = {out, len}, rem = {(void *)(uintptr_t)addr, len};
    ssize_t n;
    do { n = process_vm_readv(getpid(), &loc, 1, &rem, 1, 0); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)len;
}
static size_t w62_jit_fetch_snapshot(uint64_t start_rip, uint8_t out[W62_JIT_MAX_GUEST_BYTES]) {
    size_t rem_pg = (size_t)(4096ULL - (start_rip & 4095ULL));
    size_t want = rem_pg < W62_JIT_MAX_GUEST_BYTES ? rem_pg : W62_JIT_MAX_GUEST_BYTES;
    if (!want) return 0;
    struct iovec loc = { out, want }, rem = { (void *)(uintptr_t)start_rip, want };
    ssize_t n;
    do { n = process_vm_readv(getpid(), &loc, 1, &rem, 1, 0); } while (n < 0 && errno == EINTR);
    if (n <= 0) return 0;
    size_t got = (size_t)n;
    /* If start_rip is within 15 bytes of a 4K page boundary, safely peek the next page so
     * a single page-straddling instruction can compile instead of always falling back to S1A. */
    if (got == rem_pg && got < 15u && start_rip <= UINT64_MAX - got) {
        size_t extra = 15u - got;
        struct iovec loc2 = { out + got, extra }, rem2 = { (void *)(uintptr_t)(start_rip + got), extra };
        ssize_t n2;
        do { n2 = process_vm_readv(getpid(), &loc2, 1, &rem2, 1, 0); } while (n2 < 0 && errno == EINTR);
        if (n2 > 0) got += (size_t)n2;
    }
    return got;
}

static inline bool w62_jit_encode_b(const void *from_rx, const void *to_rx, uint32_t *insn_out) {
    intptr_t diff = (intptr_t)to_rx - (intptr_t)from_rx;
    if ((diff & 3) != 0) return false;
    intptr_t rel = diff >> 2;
    if (rel < -(1 << 25) || rel >= (1 << 25)) return false;
    *insn_out = 0x14000000U | ((uint32_t)rel & 0x03FFFFFFU);
    return true;
}

/* The first island in a bank is always at offset zero. All exits can
 * reach its direct stub with rel26. CMODX replaces one B by another. */
static uint32_t direct_stub_branch(uint32_t patch_off) {
    return 0x14000000u | ((4u - patch_off / 4u) & 0x03ffffffu);
}

/* ---- ARM64 Basic-Block Emitter (INV-1 zero x18/w18, exact EFLAGS, INV-3) ---- */

struct jexit_rec { uint64_t target_rip; uint32_t patch_word; uint32_t peek_len; };
struct jbuf {
    bool call; int reject; uint32_t budget_word, loop_exit; uint64_t base_rip; uint32_t words[W62_JIT_MAX_WORDS]; uint32_t len; int err; int has_lrcpc; int has_ilrcpc; int unaligned_tso; };
struct jmem { uint8_t rn; int16_t off; bool stack; };
struct jfuse { int active; int is_test; int need_em_flags; uint8_t res_reg; };

static inline void jb_chk(struct jbuf *b, uint8_t r) { if (r == 18u || r > 31u) b->err = 1; }
static inline void jb_emit(struct jbuf *b, uint32_t w) {
    if (b->err || b->len >= W62_JIT_MAX_WORDS) { b->err = 1; return; }
    b->words[b->len++] = w;
}
static void em_dispatch(struct jbuf *b, bool guest_ret) {
    jb_emit(b, guest_ret ? 0xf9408fbeu : 0xf9408bbeu); /* ldr x30,[x29,#280/272] */
    jb_emit(b, 0xd61f03c0u); /* br x30 */
}
static inline void jb_patch19(struct jbuf *b, uint32_t idx, int32_t rel) {
    if (!b->err && idx < b->len && rel >= -262144 && rel <= 262143) b->words[idx] |= ((uint32_t)rel & 0x7FFFFU) << 5;
    else b->err = 1;
}
static void em_imm64(struct jbuf *b, uint8_t rd, uint64_t val) {
    jb_chk(b, rd);
    jb_emit(b, 0xD2800000U | (((uint32_t)(val & 0xFFFFU)) << 5) | rd);
    for (uint32_t hw = 1u; hw < 4u; ++hw) {
        uint32_t part = (uint32_t)((val >> (hw * 16u)) & 0xFFFFU);
        if (part) jb_emit(b, 0xF2800000U | (hw << 21) | (part << 5) | rd);
    }
}
static void em_movr(struct jbuf *b, int is64, uint8_t rd, uint8_t rm) {
    jb_chk(b, rd); jb_chk(b, rm);
    jb_emit(b, (is64 ? 0xAA0003E0U : 0x2A0003E0U) | ((uint32_t)rm << 16) | rd);
}
static void em_alu(struct jbuf *b, int is64, uint32_t op, uint8_t rd, uint8_t rn, uint8_t rm) {
    jb_chk(b, rd); jb_chk(b, rn); jb_chk(b, rm);
    jb_emit(b, (is64 ? 0x80000000U : 0U) | op | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | rd);
}
static void em_ubfx64(struct jbuf *b, uint8_t rd, uint8_t rn, uint32_t lsb, uint32_t w) {
    jb_chk(b, rd); jb_chk(b, rn);
    jb_emit(b, 0xD3400000U | (lsb << 16) | ((lsb + w - 1u) << 10) | ((uint32_t)rn << 5) | rd);
}
static void em_cur_rip(struct jbuf *b, uint64_t off) {
    if (off == 0) em_movr(b, 1, JR_CUR_RIP, JR_BASE);
    else if (off < 4096ULL) jb_emit(b, 0x91000000U | ((uint32_t)off << 10) | ((uint32_t)JR_BASE << 5) | JR_CUR_RIP);
    else b->err = 1;
}
static void em_exit_chain(struct jbuf *b, uint64_t next_rip, struct jexit_rec exits[2], uint8_t *n_exits) {
    if (!exits || !n_exits || *n_exits >= 2u) { b->err = 1; return; }
    struct jexit_rec *x = &exits[(*n_exits)++];
    x->target_rip = next_rip;
    uint64_t d = next_rip - b->base_rip;
    if (d < 4096 || -d < 4096) {
        jb_emit(b, (d < 4096 ? 0x91000000u : 0xd1000000u) |
                ((uint32_t)(d < 4096 ? d : -d) << 10) | (JR_BASE << 5) | JR_BASE);
    } else em_imm64(b, JR_BASE, next_rip);
    if (b->call && *n_exits == 1) {
        /* Overflow discards older hints. ADR is relative to RX, never RW. */
        jb_emit(b, 0xf94093b0u); /* ldr x16,[x29,#288] */
        jb_emit(b, 0xf101021fu); /* cmp x16,#64 */
        jb_emit(b, 0x9a9f3210u); /* csel x16,x16,xzr,lo */
        jb_emit(b, 0x910503b1u); /* add x17,x29,#320 */
        jb_emit(b, 0x8b101231u); /* add x17,x17,x16,lsl #4 */
        jb_emit(b, 0x91000610u); /* add x16,x16,#1 */
        jb_emit(b, 0xf90093b0u); /* str x16,[x29,#288] */
        jb_emit(b, 0x10000070u); /* adr x16,#12 */
        jb_emit(b, 0xa9004235u); /* stp x21,x16,[x17] */
    }
    x->patch_word = b->len;
    jb_emit(b, W62_JIT_NOP_INSN); /* relocated to B .Ldirect or B target */
}

static void em_flags(struct jbuf *b, int mode, uint8_t res_reg, int has_af) {
    if (mode == 3) em_ubfx64(b, JR_L1, JR_FLAGS, 0, 1);
    jb_emit(b, 0xD53B4200U | JR_T0);
    jb_emit(b, 0x52800040U | JR_FLAGS);
    em_ubfx64(b, JR_T1, JR_T0, 31, 1); jb_emit(b, 0x2A001C00U | ((uint32_t)JR_T1 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
    em_ubfx64(b, JR_T1, JR_T0, 30, 1); jb_emit(b, 0x2A001800U | ((uint32_t)JR_T1 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
    if (mode != 2) { em_ubfx64(b, JR_T1, JR_T0, 28, 1); jb_emit(b, 0x2A002C00U | ((uint32_t)JR_T1 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS); }
    if (mode == 0 || mode == 1) {
        em_ubfx64(b, JR_T1, JR_T0, 29, 1);
        if (mode == 1) { jb_emit(b, 0x52800020U | JR_T0); em_alu(b, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0); }
        em_alu(b, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T1);
    } else if (mode == 3) em_alu(b, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_L1);
    if (has_af) {
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_TMP2, res_reg);
        em_ubfx64(b, JR_T0, JR_T0, 4, 1);
        jb_emit(b, 0x2A001000U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
    }
    jb_chk(b, res_reg);
    jb_emit(b, 0x4A401000U | ((uint32_t)res_reg << 16) | ((uint32_t)res_reg << 5) | JR_T0);
    jb_emit(b, 0x4A400800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
    jb_emit(b, 0x4A400400U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
    em_alu(b, 0, 0x2A200000U, JR_T0, JR_ZR, JR_T0);
    em_ubfx64(b, JR_T0, JR_T0, 0, 1);
    jb_emit(b, 0x2A000800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
    jb_emit(b, 0xB9406790U); /* ldr w16, [x28, #0x64] (df_flag) */
    jb_emit(b, 0x2A102A73U); /* orr w19, w19, w16, lsl #10 */
}

/* TSO10. Aligned hardware atomics can run alongside s1_atomic_locked, but
 * never alongside a split copy/eval/store. Owner is the current io pointer,
 * so a synchronous fault can release just this thread's reservation. */
_Atomic uintptr_t w62_jit_rmw_owner;
static bool has_lse;


static void em_lock_fast(struct jbuf *b, struct w62_jit_rmw d, uint64_t off,
                         uint64_t next, struct jexit_rec exits[2], uint8_t *n_exits) {
    bool wide = d.bits == 64, cas = d.op == S1_RMW_CMPXCHG;
    bool incdec = d.op == S1_RMW_INC || d.op == S1_RMW_DEC;
    bool sub = d.op == S1_RMW_DEC || d.op == S1_RMW_SUB;
    if (!has_lse || d.bits < 32 || !(incdec || cas || sub || d.op == S1_RMW_ADD || d.op == S1_RMW_XADD))
        return;
    em_cur_rip(b, off);
    jb_emit(b, wide ? 0xf2400b1f : 0xf240071f); /* tst x24,#7 or #3 */
    uint32_t misaligned = b->len;
    jb_emit(b, 0x54000001);                    /* b.ne slow */
    em_imm64(b, JR_T0, (uintptr_t)&w62_jit_rmw_owner);
    jb_emit(b, 0xf94003b1);                    /* ldr x17,[x29] (io) */
    em_movr(b, 1, JR_L0, JR_ZR);
    jb_emit(b, 0xc8f5fe11);                    /* casal x21,x17,[x16] */
    uint32_t busy = b->len;
    jb_emit(b, 0xb5000015);                    /* cbnz x21,slow */
    if (incdec) em_imm64(b, JR_L1, 1);
    else if (d.src == UINT8_MAX) em_imm64(b, JR_L1, (uint64_t)(int64_t)d.imm);
    else em_movr(b, wide, JR_L1, d.src & 15u);
    if (cas) {
        em_movr(b, wide, JR_L0, 0);
        jb_emit(b, wide ? 0xc8f5ff1b : 0x88f5ff1b); /* casal x21,x27,[x24] */
    } else {
        if (sub) em_alu(b, wide, 0x4b000000, JR_T1, JR_ZR, JR_L1);
        else em_movr(b, wide, JR_T1, JR_L1);
        jb_emit(b, wide ? 0xf8f10315 : 0xb8f10315); /* ldaddal x17,x21,[x24] */
    }
    jb_emit(b, 0xc89ffe1f);                    /* stlr xzr,[x16] */
    /* No guest register or EFLAGS change before the faultable LSE. */
    if (cas) {
        em_alu(b, wide, 0x4a000000, JR_TMP2, 0, JR_L0);
        em_alu(b, wide, 0x6b000000, JR_L1, 0, JR_L0);
        jb_emit(b, 0x9a950000);                /* csel x0,x0,x21,eq (keep high bits on success) */
        em_flags(b, 1, JR_L1, 1);
    } else {
        if (d.op == S1_RMW_XADD) em_movr(b, wide, d.src & 15u, JR_L0);
        em_alu(b, wide, 0x4a000000, JR_TMP2, JR_L0, JR_L1);
        em_alu(b, wide, sub ? 0x6b000000 : 0x2b000000, JR_L0, JR_L0, JR_L1);
        em_flags(b, incdec ? 3 : sub, JR_L0, 1);
    }
    em_exit_chain(b, next, exits, n_exits);
    if (!b->err) {
        b->words[misaligned] |= (b->len - misaligned) << 5;
        b->words[busy] |= (b->len - busy) << 5;
    }
}

static void em_cc(struct jbuf *b, uint8_t cc) {
    switch (cc >> 1) {
    case 0: em_ubfx64(b, JR_T0, JR_FLAGS, 11, 1); break;
    case 1: em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);  break;
    case 2: em_ubfx64(b, JR_T0, JR_FLAGS, 6, 1);  break;
    case 3: em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1); em_ubfx64(b, JR_T1, JR_FLAGS, 6, 1); em_alu(b, 0, 0x2A000000U, JR_T0, JR_T0, JR_T1); break;
    case 4: em_ubfx64(b, JR_T0, JR_FLAGS, 7, 1);  break;
    case 5: em_ubfx64(b, JR_T0, JR_FLAGS, 2, 1);  break;
    case 6: em_ubfx64(b, JR_T0, JR_FLAGS, 7, 1); em_ubfx64(b, JR_T1, JR_FLAGS, 11, 1); em_alu(b, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1); break;
    case 7:
        em_ubfx64(b, JR_T0, JR_FLAGS, 7, 1); em_ubfx64(b, JR_T1, JR_FLAGS, 11, 1); em_alu(b, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1);
        em_ubfx64(b, JR_T1, JR_FLAGS, 6, 1); em_alu(b, 0, 0x2A000000U, JR_T0, JR_T0, JR_T1);
        break;
    }
    if (cc & 1u) { jb_emit(b, 0x52800020U | JR_T1); em_alu(b, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1); }
}

static void em_jcc(struct jbuf *jb, uint8_t cc, uint64_t tgt, uint64_t start_rip,
                   uint64_t fallthrough, uint8_t *self_loop_out,
                   struct jexit_rec exits[2], uint8_t *n_exits) {
    em_cc(jb, cc);
    uint32_t br_nt = jb->len;
    jb_emit(jb, 0x34000000U | JR_T0); /* cbz w16, not_taken */
    if (tgt == start_rip) {
        int32_t back = 0 - (int32_t)jb->len;
        jb_emit(jb, 0x14000000U | ((uint32_t)back & 0x03FFFFFFU)); /* b entry_prologue */
        *self_loop_out = 1;
    } else {
        em_exit_chain(jb, tgt, exits, n_exits);
    }
    jb_patch19(jb, br_nt, (int32_t)jb->len - (int32_t)br_nt);
    em_exit_chain(jb, fallthrough, exits, n_exits);
}

static inline int x86_cc_to_arm64(uint8_t cc) {
    static const int8_t map[16] = {
        6, 7, 3, 2, 0, 1, 9, 8, 4, 5, -1, -1, 11, 10, 13, 12
    };
    return map[cc & 15u];
}

static void em_jcc_fused(struct jbuf *jb, uint8_t cc, uint64_t tgt, uint64_t start_rip,
                         uint64_t fallthrough, uint8_t *self_loop_out,
                         struct jexit_rec exits[2], uint8_t *n_exits,
                         const struct jfuse *f, uint32_t taken_peek, uint32_t fall_peek,
                         int taken_kills, int fall_kills) {
    int arm_cc = x86_cc_to_arm64(cc);
    if (arm_cc < 0) {
        em_flags(jb, f->is_test ? 2 : 1, f->res_reg, f->is_test ? 0 : 1);
        em_jcc(jb, cc, tgt, start_rip, fallthrough, self_loop_out, exits, n_exits);
        return;
    }
    if (!taken_kills && !fall_kills) {
        /* Both exits may observe EFLAGS: materialize once (em_flags preserves NZCV), then B.!cc. */
        em_flags(jb, f->is_test ? 2 : 1, f->res_reg, f->is_test ? 0 : 1);
    }
    uint32_t br_nt = jb->len;
    jb_emit(jb, 0x54000000U | (uint32_t)(arm_cc ^ 1)); /* b.!cc .not_taken */
    if (!taken_kills && fall_kills)
        em_flags(jb, f->is_test ? 2 : 1, f->res_reg, f->is_test ? 0 : 1);
    if (tgt == start_rip) {
        int32_t back = 0 - (int32_t)jb->len;
        jb_emit(jb, 0x14000000U | ((uint32_t)back & 0x03FFFFFFU)); /* b entry_prologue */
        *self_loop_out = 1;
    } else {
        uint8_t prev_ne = *n_exits;
        em_exit_chain(jb, tgt, exits, n_exits);
        if (*n_exits > prev_ne && taken_kills) exits[prev_ne].peek_len = taken_peek;
    }
    jb_patch19(jb, br_nt, (int32_t)jb->len - (int32_t)br_nt);
    if (taken_kills && !fall_kills)
        em_flags(jb, f->is_test ? 2 : 1, f->res_reg, f->is_test ? 0 : 1);
    {
        uint8_t prev_ne = *n_exits;
        em_exit_chain(jb, fallthrough, exits, n_exits);
        if (*n_exits > prev_ne && fall_kills) exits[prev_ne].peek_len = fall_peek;
    }
}

static void em_imul(struct jbuf *jb, int is64, uint8_t dst, uint8_t lhs, uint8_t rhs, int skip_flags, bool full) {
    if (skip_flags && !full) {
        em_alu(jb, is64, 0x1B007C00U, dst, lhs, rhs); /* mul dst, lhs, rhs */
        return;
    }
    if (is64) {
        em_alu(jb, 1, 0x1B007C00U, JR_L1, lhs, rhs);
        jb_emit(jb, 0x9B407C00U | ((uint32_t)rhs << 16) | ((uint32_t)lhs << 5) | JR_T0);
        jb_emit(jb, 0x937FFC00U | ((uint32_t)JR_L1 << 5) | JR_T1);
        em_alu(jb, 1, 0x6B000000U, JR_ZR, JR_T0, JR_T1);
    } else {
        jb_emit(jb, 0x9B207C00U | ((uint32_t)rhs << 16) | ((uint32_t)lhs << 5) | JR_L1);
        jb_emit(jb, 0x93407C00U | ((uint32_t)JR_L1 << 5) | JR_T1);
        em_alu(jb, 1, 0x6B000000U, JR_ZR, JR_L1, JR_T1);
    }
    /* F7 /5: both products are complete before committing either output;
     * the source can itself be RDX or RAX. */
    if (full) {
        if (is64) em_movr(jb, 1, 2, JR_T0);
        else em_ubfx64(jb, 2, JR_L1, 32, 32);
    }
    em_movr(jb, is64, dst, JR_L1);
    jb_emit(jb, 0x1A9F07E0U | JR_T0); /* cset w16, ne */
    em_imm64(jb, JR_T1, 0x801ULL);
    em_alu(jb, 0, 0x0A200000U, JR_FLAGS, JR_FLAGS, JR_T1);
    em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
    jb_emit(jb, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
}

struct xcur { const uint8_t *buf; size_t len, pos; uint64_t start_rip; uint8_t n; };
static inline uint64_t xc_rip(const struct xcur *c) { return c->start_rip + c->pos; }
static int xc_u8(struct xcur *c, uint8_t *out) { if (c->n >= 15u || c->pos >= c->len) return -1; *out = c->buf[c->pos++]; c->n++; return 0; }
static int xc_u16(struct xcur *c, uint16_t *out) { uint8_t b0, b1; if (xc_u8(c, &b0) || xc_u8(c, &b1)) return -1; *out = (uint16_t)((uint16_t)b0 | ((uint16_t)b1 << 8)); return 0; }
static int xc_u32(struct xcur *c, uint32_t *out) { uint8_t b[4]; for (int i = 0; i < 4; ++i) if (xc_u8(c, &b[i])) return -1; *out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); return 0; }
static int xc_u64(struct xcur *c, uint64_t *out) { uint32_t lo, hi; if (xc_u32(c, &lo) || xc_u32(c, &hi)) return -1; *out = (uint64_t)lo | ((uint64_t)hi << 32); return 0; }

struct xrm { uint8_t mod, reg, rm, is_mem, rip_rel, has_base, has_idx, base_reg, idx_reg, scale, seg; int32_t disp; };

static int xdec_rm(struct xcur *c, uint8_t rex, uint8_t seg, struct xrm *m) {
    memset(m, 0, sizeof(*m)); m->seg = seg;
    uint8_t b = 0; if (xc_u8(c, &b)) return -1;
    m->mod = b >> 6; m->reg = ((b >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
    uint8_t rml = b & 7u; m->rm = rml | ((rex & 1u) ? 8u : 0u);
    if (m->mod == 3u) return 0;
    m->is_mem = 1; int db = 0;
    if (rml == 4u) {
        uint8_t sib = 0; if (xc_u8(c, &sib)) return -1;
        m->scale = sib >> 6; uint8_t idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u), bl = sib & 7u;
        if (idx != 4u) { m->has_idx = 1; m->idx_reg = idx; }
        if (m->mod == 0u && bl == 5u) db = 4; else { m->has_base = 1; m->base_reg = bl | ((rex & 1u) ? 8u : 0u); }
    } else if (m->mod == 0u && rml == 5u) { m->rip_rel = 1; db = 4; }
    else { m->has_base = 1; m->base_reg = m->rm; }
    if (m->mod == 1u) db = 1; else if (m->mod == 2u) db = 4;
    if (db == 1) { uint8_t d8 = 0; if (xc_u8(c, &d8)) return -1; m->disp = (int8_t)d8; }
    else if (db == 4) { uint32_t d32 = 0; if (xc_u32(c, &d32)) return -1; m->disp = (int32_t)d32; }
    return 0;
}

/* JR_T0 may still contain SETcc or the unit operand of INC/DEC. */
/* Decode only legal memory destinations. No LOCK prefix can fall through
 * into the ordinary load/ALU/store emitter. */
static bool xdec_lock(struct xcur *c, uint8_t op, uint8_t rex, uint8_t seg, int op16,
                      struct xrm *m, struct w62_jit_rmw *d) {
    bool ext = op == 0x0f;
    if ((ext && xc_u8(c, &op)) || xdec_rm(c, rex, seg, m) || !m->is_mem) return false;
    uint8_t sub = m->reg & 7u;
    d->bits = (rex & 8u) ? 64 : op16 ? 16 : 32;
    d->src = m->reg | (rex ? 16u : 0u);
    if (ext && (op == 0xab || op == 0xb3 || op == 0xbb || op == 0xba)) {
        if (op == 0xba) {
            uint8_t imm;
            if (sub < 5 || xc_u8(c, &imm)) return false;
            d->src = UINT8_MAX; d->imm = imm;
            d->op = S1_RMW_BTS + sub - 5;
        } else d->op = S1_RMW_BTS + ((op - 0xab) >> 3);
    } else {
        if (!(op & 1u)) d->bits = 8;
        if (ext) {
            if ((op & ~1u) == 0xb0) d->op = S1_RMW_CMPXCHG;
            else if ((op & ~1u) == 0xc0) d->op = S1_RMW_XADD;
            else return false;
        } else if (op < 0x38 && (op & 7u) <= 1) d->op = op >> 3;
        else if ((op == 0x80 || op == 0x81 || op == 0x83) && sub < 7) {
            d->src = UINT8_MAX; d->op = sub;
            if (op != 0x81) {
                uint8_t imm; if (xc_u8(c, &imm)) return false;
                d->imm = op == 0x83 ? (int8_t)imm : imm;
            } else if (d->bits == 16) {
                uint16_t imm; if (xc_u16(c, &imm)) return false;
                d->imm = imm;
            } else {
                uint32_t imm; if (xc_u32(c, &imm)) return false;
                d->imm = (int32_t)imm;
            }
        } else if ((op & ~1u) == 0xfe && sub <= 1) d->op = S1_RMW_INC + sub;
        else if ((op & ~1u) == 0xf6 && (sub == 2 || sub == 3)) d->op = S1_RMW_NOT + sub - 2;
        else return false;
    }
    d->len = c->n;
    return true;
}

static void em_addr(struct jbuf *b, const struct xrm *m, uint64_t next_rip) {
    uint64_t imm = (uint64_t)(int64_t)m->disp + (m->rip_rel ? next_rip : 0ULL);
    if (imm == 0 && m->has_base) em_movr(b, 1, JR_ADDR, m->base_reg);
    else { em_imm64(b, JR_ADDR, imm); if (m->has_base) em_alu(b, 1, 0x0B000000U, JR_ADDR, JR_ADDR, m->base_reg); }
    if (m->has_idx) { jb_chk(b, m->idx_reg); jb_emit(b, 0x8B000000U | ((uint32_t)m->idx_reg << 16) | ((uint32_t)m->scale << 10) | ((uint32_t)JR_ADDR << 5) | JR_ADDR); }
    if (m->seg == 0x65u || m->seg == 0x64u) {
        uint32_t off = (m->seg == 0x65u) ? 0x10U : 0x18U;
        jb_emit(b, 0xF9400000U | ((off / 8u) << 10) | ((uint32_t)JR_CTX << 5) | JR_T1);
        em_alu(b, 1, 0x0B000000U, JR_ADDR, JR_ADDR, JR_T1);
    }
}
static void em_addr_tso(struct jbuf *b, const struct xrm *m, uint64_t next_rip, struct jmem *jm) {
    jm->stack = !m->seg && m->has_base && (m->base_reg == 4 || m->base_reg == 5);
    if (!m->rip_rel && m->disp >= -256 && m->disp <= 255) {
        if (m->disp == 0 && m->has_base && !m->has_idx && m->seg == 0) {
            jb_chk(b, m->base_reg);
            jm->rn = m->base_reg; jm->off = 0;
            return;
        }
        if (b->has_ilrcpc || b->unaligned_tso) {
            if (m->has_base && !m->has_idx && m->seg == 0) {
                jb_chk(b, m->base_reg);
                jm->rn = m->base_reg; jm->off = (int16_t)m->disp;
                return;
            }
            if (m->has_base && m->has_idx && m->seg == 0) {
                jb_chk(b, m->base_reg); jb_chk(b, m->idx_reg);
                jb_emit(b, 0x8B000000U | ((uint32_t)m->idx_reg << 16) | ((uint32_t)m->scale << 10) | ((uint32_t)m->base_reg << 5) | JR_ADDR);
                jm->rn = JR_ADDR; jm->off = (int16_t)m->disp;
                return;
            }
            if (!m->has_base && !m->has_idx && (m->seg == 0x65u || m->seg == 0x64u)) {
                uint32_t off = (m->seg == 0x65u) ? 0x10U : 0x18U;
                jb_emit(b, 0xF9400000U | ((off / 8u) << 10) | ((uint32_t)JR_CTX << 5) | JR_ADDR);
                jm->rn = JR_ADDR; jm->off = (int16_t)m->disp;
                return;
            }
        }
    }
    em_addr(b, m, next_rip);
    jm->rn = JR_ADDR; jm->off = 0;
}
static inline uint32_t tso_sz_bits(unsigned bytes) {
    return (bytes == 8u) ? 3u : (bytes == 4u) ? 2u : (bytes == 2u) ? 1u : 0u;
}
static void em_load_m(struct jbuf *b, uint8_t rd, unsigned bytes, struct jmem jm) {
    jb_chk(b, rd); jb_chk(b, jm.rn);
    if (jm.rn == 31u || (bytes != 1u && bytes != 2u && bytes != 4u && bytes != 8u)) { b->err = 1; return; }

    uint32_t sz = tso_sz_bits(bytes);
    if (b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* Unaligned-safe scalar TSO acquire: LDUR + DMB ISHLD (never raises SIGBUS on 16B cross). */
        jb_emit(b, 0x38400000U | (sz << 30) | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
        jb_emit(b, 0xD50339BFU); /* dmb ishld */
    } else if (jm.off != 0) {
        if (!b->has_ilrcpc || jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* LDAPUR{B,H,W,X} rd, [rn, #simm9] (FEAT_LRCPC2 / HWCAP_ILRCPC) */
        jb_emit(b, 0x19400000U | (sz << 30) | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
    } else if (b->has_lrcpc) {
        /* LDAPR{B,H,W,X} rd, [rn] (FEAT_LRCPC / HWCAP_LRCPC) */
        jb_emit(b, 0x38BFC000U | (sz << 30) | ((uint32_t)jm.rn << 5) | rd);
    } else {
        /* Fallback: LDAR{B,H,W,X} rd, [rn] */
        jb_emit(b, 0x08DFFC00U | (sz << 30) | ((uint32_t)jm.rn << 5) | rd);
    }
}
static void em_load_sm(struct jbuf *b, uint8_t rd, unsigned bytes, int is64, struct jmem jm) {
    jb_chk(b, rd); jb_chk(b, jm.rn);
    if (jm.rn == 31u || (bytes != 1u && bytes != 2u && bytes != 4u)) { b->err = 1; return; }
    if (bytes == 4u && !is64) { em_load_m(b, rd, 4u, jm); return; }
    if (b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        uint32_t op = (bytes == 1u) ? (is64 ? 0x38800000U : 0x38C00000U)
                    : (bytes == 2u) ? (is64 ? 0x78800000U : 0x78C00000U)
                                    : 0xB8800000U; /* ldursw x_rd, [rn, #simm9] */
        jb_emit(b, op | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
        jb_emit(b, 0xD50339BFU); /* dmb ishld */
    } else if (b->has_ilrcpc) {

        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        uint32_t op = (bytes == 1u) ? (is64 ? 0x19800000U : 0x19C00000U)
                    : (bytes == 2u) ? (is64 ? 0x59800000U : 0x59C00000U)
                                    : 0x99800000U; /* ldapursw x_rd, [rn, #simm9] */
        jb_emit(b, op | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
    } else {
        em_load_m(b, rd, bytes, jm);
        uint32_t sxt = (bytes == 1u) ? (is64 ? 0x93401C00U : 0x13001C00U)
                     : (bytes == 2u) ? (is64 ? 0x93403C00U : 0x13003C00U)
                                     : 0x93407C00U; /* sxtw x_rd, w_rd */
        jb_emit(b, sxt | ((uint32_t)rd << 5) | rd);
    }
}
static void em_store_m(struct jbuf *b, uint8_t rs, unsigned bytes, struct jmem jm) {
    jb_chk(b, rs); jb_chk(b, jm.rn);
    if (jm.rn == 31u || (bytes != 1u && bytes != 2u && bytes != 4u && bytes != 8u)) { b->err = 1; return; }

    uint32_t sz = tso_sz_bits(bytes);
    if (b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* Unaligned-safe scalar TSO release: DMB ISH + STUR (never raises SIGBUS on 16B cross). */
        jb_emit(b, 0xD5033BBFU); /* dmb ish */
        jb_emit(b, 0x38000000U | (sz << 30) | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rs);
    } else if (jm.off != 0) {
        if (!b->has_ilrcpc || jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* STLUR{B,H,W,X} rs, [rn, #simm9] (FEAT_LRCPC2 / HWCAP_ILRCPC) */
        jb_emit(b, 0x19000000U | (sz << 30) | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rs);
    } else {
        /* STLR{B,H,W,X} rs, [rn] */
        jb_emit(b, 0x089FFC00U | (sz << 30) | ((uint32_t)jm.rn << 5) | rs);
    }
}
static void em_stack_store_m8(struct jbuf *b, uint8_t rs) {
    /* Store 8 bytes to [x4 - 8] with release ordering before modifying x4 (INV-3). */
    if (b->has_ilrcpc || b->unaligned_tso) {
        struct jmem jm = { 4u, -8, true };
        em_store_m(b, rs, 8u, jm); /* stlur / (dmb ish + stur) x_rs, [x4, #-8] */
    } else {
        jb_emit(b, 0xD1002080U | JR_ADDR); /* sub x24, x4, #8 */
        struct jmem jm = { JR_ADDR, 0, true };
        em_store_m(b, rs, 8u, jm); /* stlr x_rs, [x24] */
    }
}
static void em_fp_load_scalar(struct jbuf *b, uint8_t vd, unsigned bytes, struct jmem jm) {
    /* Scalar 4/8-byte FP/SSE load via TSO GPR load + FMOV S/D, W/X (zeroes upper lanes). */
    em_load_m(b, JR_L0, bytes, jm);
    jb_emit(b, (bytes == 8u ? 0x9E670000U : 0x1E270000U) | ((uint32_t)JR_L0 << 5) | vd);
}
static void em_fp_store_scalar(struct jbuf *b, uint8_t vs, unsigned bytes, struct jmem jm) {
    /* Scalar 4/8-byte FP/SSE store via FMOV W/X, S/D + release store. */
    jb_emit(b, (bytes == 8u ? 0x9E660000U : 0x1E260000U) | ((uint32_t)vs << 5) | JR_L0);
    em_store_m(b, JR_L0, bytes, jm);
}
static inline int is_high8(uint8_t r, int has_rex) { return !has_rex && r >= 4u && r <= 7u; }

#if !defined(__aarch64__)
static void rec_memop(struct w62_jit_host_memop *ops, uint32_t idx, uint64_t irip,
                      uint64_t nrip, uint8_t kind, uint8_t width, const struct xrm *m) {
    struct w62_jit_host_memop *o = &ops[idx];
    memset(o, 0, sizeof(*o));
    o->insn_rip = irip; o->next_rip = nrip; o->kind = kind; o->width = width;
    o->base_reg = (m && m->is_mem && m->has_base) ? m->base_reg : 0xFFu;
    o->idx_reg  = (m && m->is_mem && m->has_idx)  ? m->idx_reg  : 0xFFu;
    if (m && m->is_mem) { o->disp = m->disp; o->scale = m->scale; o->rip_rel = m->rip_rel; o->seg = m->seg; }
}
#define REC_MEM(k, w, mp) rec_memop(host_ops, insns, insn_rip, xc_rip(&xc), (k), (w), (mp))
#else
#define REC_MEM(k, w, mp) ((void)0)
#endif

static void em_rd8(struct jbuf *b, uint8_t dst, uint8_t r, int has_rex) {
    jb_chk(b, dst);
    if (is_high8(r, has_rex)) {
        uint8_t br = r - 4u; jb_chk(b, br);
        jb_emit(b, 0x53083C00U | ((uint32_t)br << 5) | dst); /* ubfx w_dst, w_br, #8, #8 */
    } else {
        jb_chk(b, r);
        jb_emit(b, 0x53001C00U | ((uint32_t)r << 5) | dst); /* uxtb w_dst, w_r */
    }
}
static void em_wr8(struct jbuf *b, uint8_t dst, uint8_t src, int has_rex) {
    jb_chk(b, src);
    if (is_high8(dst, has_rex)) {
        uint8_t br = dst - 4u; jb_chk(b, br);
        jb_emit(b, 0xB3781C00U | ((uint32_t)src << 5) | br); /* bfi x_br, x_src, #8, #8 */
    } else {
        jb_chk(b, dst);
        jb_emit(b, 0xB3401C00U | ((uint32_t)src << 5) | dst); /* bfi x_dst, x_src, #0, #8 */
    }
}
static void em_rd16(struct jbuf *b, uint8_t dst, uint8_t r) {
    jb_chk(b, dst); jb_chk(b, r);
    jb_emit(b, 0x53003C00U | ((uint32_t)r << 5) | dst); /* uxth w_dst, w_r */
}
static void em_wr16(struct jbuf *b, uint8_t dst, uint8_t src) {
    jb_chk(b, dst); jb_chk(b, src);
    jb_emit(b, 0xB3403C00U | ((uint32_t)src << 5) | dst); /* bfi x_dst, x_src, #0, #16 */
}
static bool xshift16(struct xcur *xc, uint8_t op, uint8_t rex, uint8_t seg, struct xrm *m, uint8_t *raw) {
    if (xdec_rm(xc, rex, seg, m)) return false;
    unsigned sub = m->reg & 7;
    *raw = 1;
    return (sub <= 1 || sub == 4 || sub == 5 || sub == 7) && (op != 0xc1 || !xc_u8(xc, raw));
}

/* L1 = zero-extended input, L0 = count, TMP2 = result. Keep the masked
 * count (not count % 16) for flag decisions, including a full rotation. */
static void em_shift16(struct jbuf *b, const struct xrm *m, struct jmem jm, bool cl, unsigned count) {
    unsigned sub = m->reg & 7;
    if (cl) em_ubfx64(b, JR_L0, 1, 0, 5);
    else em_imm64(b, JR_L0, count & 31);
    if (sub <= 1) {
        jb_emit(b, 0x2A1B437BU); /* orr w27,w27,w27,lsl #16: duplicate word */
        if (!sub) em_alu(b, 0, 0x4B000000U, JR_T0, JR_ZR, JR_L0);
        em_alu(b, 0, 0x1AC02C00U, JR_TMP2, JR_L1, sub ? JR_L0 : JR_T0);
    } else {
        if (sub == 7) jb_emit(b, 0x13003F7BU); /* sxth w27,w27 */
        uint32_t shift = sub == 4 ? 0x1AC02000U : sub == 5 ? 0x1AC02400U : 0x1AC02800U;
        em_alu(b, 0, shift, JR_TMP2, JR_L1, JR_L0);
    }
    /* Even a zero count performs the memory RMW. No flag changes before the store. */
    if (m->is_mem) em_store_m(b, JR_TMP2, 2, jm);
    else em_wr16(b, m->rm, JR_TMP2);
    uint32_t zero = b->len;
    jb_emit(b, 0x34000000U | JR_L0);
    if (sub <= 1) {
        em_ubfx64(b, JR_T0, JR_TMP2, sub ? 15 : 0, 1);
    } else {
        jb_emit(b, 0x53103E90U); /* lsl w16,w20,#16: N/Z from the low word */
        jb_emit(b, 0x7100021FU); /* cmp w16,#0 */
        em_flags(b, 2, JR_TMP2, 0);
        if (sub == 4) em_ubfx64(b, JR_T0, JR_TMP2, 16, 1);
        else {
            jb_emit(b, 0x510006B0U); /* sub w16,w21,#1 */
            em_alu(b, 0, 0x1AC02400U, JR_T0, JR_L1, JR_T0);
        }
    }
    jb_emit(b, 0x33000213U); /* bfi w19,w16,#0,#1 */
    if (sub != 7) {
        jb_emit(b, 0x7100041FU | (JR_L0 << 5)); /* cmp count,#1 */
        uint32_t many = b->len;
        jb_emit(b, 0x54000001U); /* b.ne */
        em_ubfx64(b, JR_T1, sub == 5 ? JR_L1 : JR_TMP2, sub == 1 ? 14 : 15, 1);
        if (sub != 5) em_alu(b, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0);
        jb_emit(b, 0x33150233U); /* bfi w19,w17,#11,#1 */
        jb_patch19(b, many, b->len - many);
    }
    jb_patch19(b, zero, b->len - zero);
}

static bool xpacked_shift(uint8_t op) {
    return op == 0xd1 || op == 0xd2 || op == 0xe2 || op == 0xf1 || op == 0xf2;
}

static void em_packed_shift(struct jbuf *b, uint8_t op, uint8_t dst, uint8_t src) {
    /* SSHL/USHL take signed bytes. Clamp the entire low qword before
     * narrowing so e.g. 0x100 doesn't become a zero count. */
    bool word = op & 1;
    jb_emit(b, 0x9E660010U | ((uint32_t)src << 5)); /* fmov x16,d_src */
    em_imm64(b, JR_T1, word ? 16 : 32);
    jb_emit(b, 0xEB11021FU); /* cmp x16,x17 */
    jb_emit(b, 0x9A913210U); /* csel x16,x16,x17,lo */
    if (op < 0xf0) jb_emit(b, 0x4B1003F0U); /* neg w16,w16 */
    jb_emit(b, word ? 0x4E020E11U : 0x4E040E11U); /* dup v17.8h/.4s,w16 */
    uint32_t shift = op == 0xe2 ? 0x4EB14400U : word ? 0x6E714400U : 0x6EB14400U;
    jb_emit(b, shift | ((uint32_t)dst << 5) | dst);
}

static void em_ptest(struct jbuf *b, unsigned dst, unsigned src) {
    jb_emit(b, 0x4E201C11U | (src << 16) | (dst << 5)); /* and v17,dst,src */
    jb_emit(b, 0x4E601C13U | (dst << 16) | (src << 5)); /* bic v19,src,dst */
    jb_emit(b, 0x6E30AA31U); jb_emit(b, 0x6E30AA73U); /* umaxv .16b */
    jb_emit(b, 0x0E013E30U); jb_emit(b, 0x0E013E71U); /* umov w16/w17 */
    jb_emit(b, 0x7100021FU); jb_emit(b, 0x1A9F17F0U); /* ZF */
    jb_emit(b, 0x7100023FU); jb_emit(b, 0x1A9F17F1U); /* CF */
    em_imm64(b, JR_L0, 0x8d5);
    em_alu(b, 0, 0x0A200000U, JR_FLAGS, JR_FLAGS, JR_L0);
    em_alu(b, 0, 0x2A001800U, JR_FLAGS, JR_FLAGS, JR_T0);
    em_alu(b, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T1);
}

static void em_alu8_core(struct jbuf *b, uint8_t alu, uint8_t dst, int has_rex, int mem_st, struct jmem jm, int skip_flags, int fuse_mode, struct jfuse *fuse) {
    /* Expects lhs in JR_L0 (zero-ext u8) and rhs in JR_L1 (zero-ext u8); jm intact if mem_st. */
    if (alu == 7u && fuse_mode) {
        if (fuse_mode != 2) em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_L1 << 5) | JR_L1);
        em_alu(b, 0, 0x6B000000U, JR_L0, JR_L0, JR_L1);
        if (fuse_mode != 2) jb_emit(b, 0x53187C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        if (fuse_mode == 3) em_flags(b, 1, JR_L0, 1);
        fuse->active = 1; fuse->is_test = 0; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = JR_L0;
        return;
    }
    if (skip_flags) {
        if (alu == 7u) return;
        if (alu == 2u || alu == 3u) {
            int is_sub = (alu == 3u);
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_L0, JR_L1);
            em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_T1, JR_T0);
            if (mem_st) em_store_m(b, JR_T1, 1u, jm);
            else em_wr8(b, dst, JR_T1, has_rex);
            return;
        }
        uint32_t op = (alu == 0u) ? 0x0B000000U : (alu == 5u) ? 0x4B000000U
                    : (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U;
        em_alu(b, 0, op, JR_L0, JR_L0, JR_L1);
        if (mem_st) em_store_m(b, JR_L0, 1u, jm);
        else em_wr8(b, dst, JR_L0, has_rex);
        return;
    }
    if (alu == 0u || alu == 5u || alu == 7u) {
        em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_L1 << 5) | JR_L1);
        em_alu(b, 0, (alu == 0u) ? 0x2B000000U : 0x6B000000U, JR_L0, JR_L0, JR_L1);
        jb_emit(b, 0x53187C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        if (alu != 7u) {
            if (mem_st) em_store_m(b, JR_L0, 1u, jm);
            else em_wr8(b, dst, JR_L0, has_rex);
        }
        em_flags(b, (alu == 0u) ? 0 : 1, JR_L0, 1);
    } else if (alu == 2u || alu == 3u) {
        /* Exact 8-bit ADC(2) / SBB(3) via 32-bit arithmetic (handles rhs=0xFF, CF=1 cleanly). */
        int is_sub = (alu == 3u);
        em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
        em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);
        em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_L0, JR_L1);
        em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_T1, JR_T0);
        jb_emit(b, 0x53001C00U | ((uint32_t)JR_T1 << 5) | JR_L1); /* res8 = w17 & 0xFF */
        if (mem_st) em_store_m(b, JR_L1, 1u, jm);
        else em_wr8(b, dst, JR_L1, has_rex);
        jb_emit(b, 0x52800040U | JR_FLAGS);
        em_ubfx64(b, JR_T0, JR_T1, 8, 1);
        em_alu(b, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
        em_ubfx64(b, JR_T0, JR_L1, 7, 1);
        jb_emit(b, 0x2A001C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        em_alu(b, 0, 0x6A000000U, JR_ZR, JR_L1, JR_L1);
        jb_emit(b, 0x1A9F17E0U | JR_T0);
        jb_emit(b, 0x2A001800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_L0, JR_L1);
        em_alu(b, 0, is_sub ? 0x0A000000U : 0x0A200000U, JR_T0, JR_T0, JR_TMP2);
        em_ubfx64(b, JR_T0, JR_T0, 7, 1);
        jb_emit(b, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_TMP2, JR_L1);
        em_ubfx64(b, JR_T0, JR_T0, 4, 1);
        jb_emit(b, 0x2A001000U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        jb_emit(b, 0x4A401000U | ((uint32_t)JR_L1 << 16) | ((uint32_t)JR_L1 << 5) | JR_T0);
        jb_emit(b, 0x4A400800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
        jb_emit(b, 0x4A400400U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
        em_alu(b, 0, 0x2A200000U, JR_T0, JR_ZR, JR_T0);
        em_ubfx64(b, JR_T0, JR_T0, 0, 1);
        jb_emit(b, 0x2A000800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        jb_emit(b, 0xB9406790U); jb_emit(b, 0x2A102A73U);
    } else {
        uint32_t lop = (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U;
        em_alu(b, 0, lop, JR_L0, JR_L0, JR_L1);
        if (mem_st) em_store_m(b, JR_L0, 1u, jm);
        else em_wr8(b, dst, JR_L0, has_rex);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_L0 << 5) | JR_T0);
        em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
        em_flags(b, 2, JR_L0, 0);
    }
}
static void em_alu16_core(struct jbuf *b, uint8_t alu, uint8_t dst, int mem_st, struct jmem jm, int skip_flags, int fuse_mode, struct jfuse *fuse) {
    /* Expects lhs in JR_L0 (zero-ext u16) and rhs in JR_L1 (zero-ext u16); jm intact if mem_st. */
    if (alu == 7u && fuse_mode) {
        if (fuse_mode != 2) em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L1 << 5) | JR_L1);
        em_alu(b, 0, 0x6B000000U, JR_L0, JR_L0, JR_L1);
        if (fuse_mode != 2) jb_emit(b, 0x53107C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
        if (fuse_mode == 3) em_flags(b, 1, JR_L0, 1);
        fuse->active = 1; fuse->is_test = 0; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = JR_L0;
        return;
    }
    if (skip_flags) {
        if (alu == 7u) return;
        if (alu == 2u || alu == 3u) {
            int is_sub = (alu == 3u);
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_L0, JR_L1);
            em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_T1, JR_T0);
            if (mem_st) em_store_m(b, JR_T1, 2u, jm);
            else em_wr16(b, dst, JR_T1);
            return;
        }
        uint32_t op = (alu == 0u) ? 0x0B000000U : (alu == 5u) ? 0x4B000000U
                    : (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U;
        em_alu(b, 0, op, JR_L0, JR_L0, JR_L1);
        if (mem_st) em_store_m(b, JR_L0, 2u, jm);
        else em_wr16(b, dst, JR_L0);
        return;
    }
    if (alu == 0u || alu == 5u || alu == 7u) {
        em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_L0); /* lsl w11, w11, #16 */
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L1 << 5) | JR_L1); /* lsl w12, w12, #16 */
        em_alu(b, 0, (alu == 0u) ? 0x2B000000U : 0x6B000000U, JR_L0, JR_L0, JR_L1);
        jb_emit(b, 0x53107C00U | ((uint32_t)JR_L0 << 5) | JR_L0); /* lsr w11, w11, #16 */
        if (alu != 7u) {
            if (mem_st) em_store_m(b, JR_L0, 2u, jm);
            else em_wr16(b, dst, JR_L0);
        }
        em_flags(b, (alu == 0u) ? 0 : 1, JR_L0, 1);
    } else if (alu == 2u || alu == 3u) {
        /* Exact 16-bit ADC(2) / SBB(3) via 32-bit arithmetic (handles rhs=0xFFFF, CF=1 cleanly). */
        int is_sub = (alu == 3u);
        em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);                     /* w16 = x86 CF */
        em_alu(b, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_L1);        /* w20 = lhs ^ rhs */
        em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_L0, JR_L1);
        em_alu(b, 0, is_sub ? 0x4B000000U : 0x0B000000U, JR_T1, JR_T1, JR_T0); /* w17 = raw 32-bit sum/diff */
        jb_emit(b, 0x53003C00U | ((uint32_t)JR_T1 << 5) | JR_L1); /* w12 = res16 = w17 & 0xFFFF */
        if (mem_st) em_store_m(b, JR_L1, 2u, jm);
        else em_wr16(b, dst, JR_L1);
        /* Build exact EFLAGS in JR_FLAGS: start with fixed bit 1 (0x02) + CF from bit 16 of w17. */
        jb_emit(b, 0x52800040U | JR_FLAGS);
        em_ubfx64(b, JR_T0, JR_T1, 16, 1);
        em_alu(b, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
        /* SF (bit 7) from bit 15 of res16 */
        em_ubfx64(b, JR_T0, JR_L1, 15, 1);
        jb_emit(b, 0x2A001C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        /* ZF (bit 6): res16 == 0 */
        em_alu(b, 0, 0x6A000000U, JR_ZR, JR_L1, JR_L1);
        jb_emit(b, 0x1A9F17E0U | JR_T0); /* cset w16, eq */
        jb_emit(b, 0x2A001800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        /* OF (bit 11): sub -> ((lhs^rhs) & (lhs^res16))>>15; adc -> (~(lhs^rhs) & (lhs^res16))>>15 */
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_L0, JR_L1); /* w16 = lhs ^ res16 */
        em_alu(b, 0, is_sub ? 0x0A000000U : 0x0A200000U, JR_T0, JR_T0, JR_TMP2); /* and / bic */
        em_ubfx64(b, JR_T0, JR_T0, 15, 1);
        jb_emit(b, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        /* AF (bit 4): ((lhs ^ rhs ^ res16) >> 4) & 1 */
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_TMP2, JR_L1);
        em_ubfx64(b, JR_T0, JR_T0, 4, 1);
        jb_emit(b, 0x2A001000U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        /* PF (bit 2) from res16[7:0] + preserve DF (bit 10) */
        jb_emit(b, 0x4A401000U | ((uint32_t)JR_L1 << 16) | ((uint32_t)JR_L1 << 5) | JR_T0);
        jb_emit(b, 0x4A400800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
        jb_emit(b, 0x4A400400U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
        em_alu(b, 0, 0x2A200000U, JR_T0, JR_ZR, JR_T0);
        em_ubfx64(b, JR_T0, JR_T0, 0, 1);
        jb_emit(b, 0x2A000800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
        jb_emit(b, 0xB9406790U); jb_emit(b, 0x2A102A73U);
    } else {
        uint32_t lop = (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U;
        em_alu(b, 0, lop, JR_L0, JR_L0, JR_L1);
        if (mem_st) em_store_m(b, JR_L0, 2u, jm);
        else em_wr16(b, dst, JR_L0);
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_T0);
        em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
        em_flags(b, 2, JR_L0, 0);
    }
}

static void em_alu_core(struct jbuf *b, int is64, uint8_t alu, uint8_t dst, uint8_t lhs, uint8_t rhs, int mem_st, struct jmem jm, int skip_flags, int fuse_mode, struct jfuse *fuse) {
    uint8_t res = (alu == 7u) ? JR_ADDR : (mem_st ? JR_L0 : dst);
    if ((alu == 0u || alu == 5u) && fuse_mode == 2) {
        /* ADD/SUB + internal Jcc, both successors kill all flags. The
         * scanner excludes carry conditions (ADD and SUB differ there). */
        em_alu(b, is64, alu == 0 ? 0x2B000000U : 0x6B000000U, res, lhs, rhs);
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        fuse->active = 1;
        return;
    }
    if (alu == 7u && fuse_mode) {
        if (fuse_mode != 2) em_alu(b, 0, 0x4A000000U, JR_TMP2, lhs, rhs);
        em_alu(b, is64, 0x6B000000U, (fuse_mode == 2) ? JR_ZR : JR_ADDR, lhs, rhs);
        if (fuse_mode == 3) em_flags(b, 1, JR_ADDR, 1);
        fuse->active = 1; fuse->is_test = 0; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = JR_ADDR;
        return;
    }
    if (skip_flags) {
        if (alu == 7u) return;
        if (alu == 0u) {
            em_alu(b, is64, 0x0B000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        } else if (alu == 2u) {
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            jb_emit(b, 0x12800011U);
            jb_emit(b, 0x2B11021FU);
            em_alu(b, is64, 0x3A000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        } else if (alu == 3u) {
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            jb_emit(b, 0x6B1003FFU);
            em_alu(b, is64, 0x7A000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        } else if (alu == 5u) {
            em_alu(b, is64, 0x4B000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        } else {
            em_alu(b, is64, (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        }
        return;
    }
    if (alu == 0u || alu == 2u || alu == 3u || alu == 5u || alu == 7u) em_alu(b, 0, 0x4A000000U, JR_TMP2, lhs, rhs);
    if (alu == 0u) {
        em_alu(b, is64, 0x2B000000U, res, lhs, rhs);
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_flags(b, 0, res, 1);
    } else if (alu == 2u) {
        em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
        jb_emit(b, 0x12800011U); /* movn w17, #0 (0xFFFFFFFF) */
        jb_emit(b, 0x2B11021FU); /* adds wzr, w16, w17 -> C = x86_CF */
        em_alu(b, is64, 0x3A000000U, res, lhs, rhs); /* adcs */
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_flags(b, 0, res, 1);
    } else if (alu == 3u) {
        em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
        jb_emit(b, 0x6B1003FFU); /* subs wzr, wzr, w16 -> C = !x86_CF */
        em_alu(b, is64, 0x7A000000U, res, lhs, rhs); /* sbcs */
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_flags(b, 1, res, 1);
    } else if (alu == 5u || alu == 7u) {
        em_alu(b, is64, 0x6B000000U, res, lhs, rhs);
        if (mem_st && alu == 5u) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_flags(b, 1, res, 1);
    } else {
        em_alu(b, is64, (alu == 1u) ? 0x2A000000U : (alu == 4u) ? 0x0A000000U : 0x4A000000U, res, lhs, rhs);
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_alu(b, is64, 0x6A000000U, JR_ZR, res, res);
        em_flags(b, 2, res, 0);
    }
}

/* ---- Dead-Flag Elimination (DFE) Basic-Block Pre-Scanner ----
 * Sound backward liveness over the 6 standard arithmetic flags (CF,PF,AF,ZF,SF,OF).
 * Conservative invariants:
 *  - Every block exit and every potentially faulting instruction (any memory read/write,
 *    stack op, LOCK) marks ALL 6 flags live BEFORE it (INV-3/INV-4).
 *  - Partial writers (INC/DEC preserve CF, BT* only writes CF, BSF/BSR only writes ZF,
 *    IMUL only writes CF/OF, ROL/ROR only write CF/OF) only kill the exact flags they write.
 *  - Variable-count shifts/rotates (D3) and zero-count shifts write 0 guaranteed flags. */
enum {
    DF_CF  = 1u << 0, DF_PF  = 1u << 1, DF_AF  = 1u << 2,
    DF_ZF  = 1u << 3, DF_SF  = 1u << 4, DF_OF  = 1u << 5,
    DF_ALL = 0x3Fu
};
static void em_test_core(struct jbuf *b, unsigned width_bits, uint8_t lhs, uint8_t rhs,
                         int skip_flags, int fuse_mode, struct jfuse *fuse) {
    if (skip_flags && !fuse_mode) return;
    if (width_bits == 8u) {
        em_alu(b, 0, 0x0A000000U, JR_ADDR, lhs, rhs);
        jb_emit(b, 0x53081C00U | ((uint32_t)JR_ADDR << 5) | JR_T0);
        if (fuse_mode) {
            jb_emit(b, 0x7100001FU | ((uint32_t)JR_T0 << 5)); /* cmp w16, #0 -> N=SF,Z=ZF,C=1(!CF),V=0(OF) */
            if (fuse_mode == 3) em_flags(b, 2, JR_ADDR, 0);
            fuse->active = 1; fuse->is_test = 1; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = JR_ADDR;
        } else {
            em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
            em_flags(b, 2, JR_ADDR, 0);
        }
    } else if (width_bits == 16u) {
        em_alu(b, 0, 0x0A000000U, JR_L0, lhs, rhs);
        jb_emit(b, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_T0);
        if (fuse_mode) {
            jb_emit(b, 0x7100001FU | ((uint32_t)JR_T0 << 5));
            if (fuse_mode == 3) em_flags(b, 2, JR_L0, 0);
            fuse->active = 1; fuse->is_test = 1; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = JR_L0;
        } else {
            em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
            em_flags(b, 2, JR_L0, 0);
        }
    } else {
        int is64 = (width_bits == 64u);
        uint8_t rr = (lhs == rhs) ? lhs : JR_ADDR;
        if (lhs != rhs) em_alu(b, is64, 0x0A000000U, JR_ADDR, lhs, rhs);
        if (fuse_mode) {
            jb_chk(b, rr);
            jb_emit(b, (is64 ? 0xF100001FU : 0x7100001FU) | ((uint32_t)rr << 5)); /* cmp rr, #0 */
            if (fuse_mode == 3) em_flags(b, 2, rr, 0);
            fuse->active = 1; fuse->is_test = 1; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = rr;
        } else {
            em_alu(b, is64, 0x6A000000U, JR_ZR, rr, rr);
            em_flags(b, 2, rr, 0);
        }
    }
}

struct dfe_insn {
    uint16_t back, end_pos, forward; /* encoded end, then optional forward JMP skip */
    uint8_t  reads, writes, may_fault, terminates, can_skip;
    uint8_t  is_cmp_test; /* 1=CMP, 2=TEST */
    uint8_t  fuse_kind;   /* 1=Jcc, 2=SETcc(reg), 3=CMOVcc(reg) */
    uint8_t  fuse_cc;     /* x86 cc 0..15 */
    uint8_t  live_in, live_out;
    uint8_t  target, merge, alu_nzcv; /* local Jcc instruction index, label, ALU candidate */
};

/* Packed FP shared by cold decode and compiled blocks. All 16 source bytes
 * have already been fetched. Do not feed NaNs to sign-XOR + FADD: the x86
 * payload preference, indefinite sign and sNaN quieting differ from ARM. */
static uint32_t packed_addsub(uint32_t r[4], const void *dst, const void *src, unsigned mx) {
    uint32_t a[4], b[4], special[4] = {0}, flags = 0;
    memcpy(a, dst, 16); memcpy(b, src, 16);
    for (unsigned i = 0; i < 4; ++i) {
        uint32_t x = a[i] & 0x7fffffff, y = b[i] & 0x7fffffff;
        if (x > 0x7f800000 || y > 0x7f800000) {
            if ((x > 0x7f800000 && x < 0x7fc00000) || (y > 0x7f800000 && y < 0x7fc00000)) flags |= 1;
            special[i] = (x > 0x7f800000 ? a[i] : b[i]) | 0x400000;
            a[i] = b[i] = 0;
            continue;
        }
        if (x && x < 0x800000) { if (mx & 64) a[i] &= 0x80000000u; else flags |= 2; }
        if (y && y < 0x800000) { if (mx & 64) b[i] &= 0x80000000u; else flags |= 2; }
        if (!(i & 1)) b[i] ^= 0x80000000u;
        if (x == 0x7f800000 && y == x && ((a[i] ^ b[i]) >> 31)) {
            special[i] = 0xffc00000; flags |= 1; a[i] = b[i] = 0;
        }
    }
    typedef uint32_t vec4 __attribute__((vector_size(16)));
    vec4 lhs, rhs, sum;
    memcpy(&lhs, a, 16); memcpy(&rhs, b, 16);
#if defined(__aarch64__)
    uint64_t old, status, raised, rc = ((mx & 0x2000u) << 10) | ((mx & 0x4000u) << 8);
    __asm__ volatile("mrs %0,fpcr\n mrs %1,fpsr\n msr fpcr,%4\n msr fpsr,xzr\n"
                     "fadd %3.4s,%5.4s,%6.4s\n mrs %2,fpsr\n msr fpsr,%1\n msr fpcr,%0"
                     : "=&r"(old), "=&r"(status), "=&r"(raised), "=w"(sum) : "r"(rc), "w"(lhs), "w"(rhs));
    flags |= (raised & 0x1c) << 1; /* OFC, UFC, IXC */
#elif defined(__x86_64__)
    unsigned old, raised, rc = 0x1f80 | (mx & 0x6000);
    sum = lhs;
    __asm__ volatile("stmxcsr %0\n ldmxcsr %3\n addps %4,%2\n stmxcsr %1\n ldmxcsr %0"
                     : "=&m"(old), "=m"(raised), "+x"(sum) : "m"(rc), "x"(rhs));
    flags |= raised & 0x38;
#endif
    memcpy(r, &sum, 16);
    for (unsigned i = 0; i < 4; ++i) {
        if (special[i]) r[i] = special[i];
        /* Subnormal binary32 sums are exact unless flushed. */
        unsigned mag = r[i] & 0x7fffffff;
        if (mag && mag < 0x800000) {
            if (!(mx & 0x800)) flags |= 16;
            else if (mx & 0x8000) { flags |= 48; r[i] &= 0x80000000; }
        }
    }
    return flags;
}

static uint32_t packed_round(uint32_t x, unsigned mode, unsigned *flags) {
    unsigned mag = x & 0x7fffffff, sign = x & 0x80000000;
    if (mag >= 0x4b000000) { /* already integral, infinity or NaN */
        if (mag > 0x7f800000 && mag < 0x7fc00000) { *flags |= 1; x |= 0x400000; }
        return x;
    }
    if (!mag) return x;
    bool away = mode == (sign ? 1u : 2u);
    if (mag < 0x3f800000) {
        *flags |= 32;
        return sign | ((away || (!mode && mag > 0x3f000000)) ? 0x3f800000 : 0);
    }
    unsigned step = 1u << (150 - (mag >> 23)), tail = mag & (step - 1);
    if (!tail) return x;
    *flags |= 32;
    bool inc = away || (!mode && (tail > step/2 || (tail == step/2 && (mag & step))));
    return (x - tail) + (inc ? step : 0);
}

static uint64_t packed_cmp(uint64_t a, uint64_t b, unsigned pred, unsigned mx, unsigned *flags) {
    const uint64_t sign = 1ULL << 63, inf = 0x7ff0000000000000ULL, quiet = 1ULL << 51;
    uint64_t x = a & ~sign, y = b & ~sign;
    bool un = x > inf || y > inf;
    if (un) {
        if (((pred + 1) & 2) || (x > inf && !(x & quiet)) || (y > inf && !(y & quiet))) *flags |= 1;
    } else {
        if (x && x < (1ULL << 52)) { if (mx & 64) x = 0; else *flags |= 2; }
        if (y && y < (1ULL << 52)) { if (mx & 64) y = 0; else *flags |= 2; }
    }
    bool eq = x == y && (!x || !((a ^ b) & sign));
    bool lt = !eq && (((a ^ b) & sign) ? !!(a & sign) : (a & sign) ? x > y : x < y);
    unsigned p = pred & 3;
    bool hit = un ? p == 3 : p == 0 ? eq : p == 1 ? lt : p == 2 && (lt || eq);
    return hit != !!(pred & 4) ? UINT64_MAX : 0;
}

aotx_ntstatus_t w62_packed_fp(struct aotx_thread_context *ctx, unsigned key, const void *src) {
    unsigned op = key >> 16, imm = (key >> 8) & 255, mx = ctx->mxcsr, flags = 0;
    void *dst = ctx->spill_xmm[key & 15];
    uint32_t r[4];
    if (op == 0xd0) flags = packed_addsub(r, dst, src, mx);
    else if (op == 8) {
        memcpy(r, src, 16);
        for (unsigned i = 0; i < 4; ++i) {
            if ((mx & 64) && !(r[i] & 0x7f800000)) r[i] &= 0x80000000;
            r[i] = packed_round(r[i], ((imm & 4) ? mx >> 13 : imm) & 3, &flags);
        }
        if (imm & 8) flags &= ~32u;
    } else {
        uint64_t a[2], b[2]; memcpy(a, dst, 16); memcpy(b, src, 16);
        for (unsigned i = 0; i < 2; ++i) a[i] = packed_cmp(a[i], b[i], imm, mx, &flags);
        memcpy(r, a, 16);
    }
    unsigned traps = flags & ~(mx >> 7);
    if (traps & 3) flags &= 3; /* pre-computation exceptions take priority */
    if (traps & 24) flags &= ~32u;
    ctx->mxcsr |= flags;
    if (traps) return (aotx_ntstatus_t)((traps & 1) ? 0xc0000090u : (traps & 2) ? 0xc000008du :
                         (traps & 8) ? 0xc0000091u : (traps & 16) ? 0xc0000093u : 0xc000008fu);
    memcpy(dst, r, 16);
    return 0;
}

#if defined(__aarch64__)
__attribute__((visibility("hidden"))) extern void w62_fp_bridge(void);
/* Native call from a block. x24 holds the block LR, v16 the already-loaded
 * source, w17 the operation. Faults must not commit XMMd. */
__asm__(".text\n.p2align 2\n.global w62_fp_bridge\n.hidden w62_fp_bridge\n.type w62_fp_bridge,%function\n"
        "w62_fp_bridge:\n stp x29,x30,[sp,#-32]!\n str q16,[sp,#16]\n"
        " W62J_GUEST stp\n mov x0,x28\n mov w1,w17\n add x2,sp,#16\n bl w62_packed_fp\n"
        " mov w21,w0\n W62J_GUEST ldp\n ldp x29,x30,[sp],#32\n ret\n"
        ".size w62_fp_bridge,.-w62_fp_bridge\n.previous\n");
#endif

static void em_packed_fp(struct jbuf *b, unsigned key, unsigned src, uint64_t off, uint32_t *refund) {
    if (src != 16) jb_emit(b, 0x4EA01C10U | (src << 16) | (src << 5)); /* mov v16,vS */
    /* Speculate into v17, retaining v16 (including a possibly faulting
     * memory source) and the original destination for the precise bridge.
     * Only default MXCSR controls; sticky flags may already be set. FZ is
     * a detector, not guest policy: IDC/UFC force replay on subnormals. */
    unsigned dst = key & 15, imm = (key >> 8) & 255, op = key >> 16;
    const uint32_t mx = (JR_CTX << 5) | (offsetof(struct aotx_thread_context, mxcsr) / 4u << 10);
    jb_emit(b, 0xB9400015U | mx);  /* ldr w21,MXCSR */
    jb_emit(b, 0x53067EB0U);       /* lsr w16,w21,#6 */
    jb_emit(b, 0x7101FA1FU);       /* cmp w16,#(0x1f80 >> 6) */
    uint32_t special = b->len;
    jb_emit(b, 0x54000001U);       /* b.ne slow */
    jb_emit(b, 0xD53B4414U);       /* mrs x20,fpcr */
    jb_emit(b, 0xD53B4431U);       /* mrs x17,fpsr */
    unsigned rc = op == 8 && !(imm & 4) ? imm & 3 : 0;
    jb_emit(b, 0x52A02010U | ((rc & 1) << 12) | ((rc & 2) << 10)); /* FZ + reversed RC */
    jb_emit(b, 0xD51B4410U);       /* msr fpcr,x16 */
    jb_emit(b, 0xD51B443FU);       /* msr fpsr,xzr */
    if (op == 0xd0) {
        jb_emit(b, 0x4F046411U);   /* sign mask on lanes 0,2 */
        jb_emit(b, 0x6F600631U);
        jb_emit(b, 0x6E301E31U);   /* eor v17,v17,v16 */
        jb_emit(b, 0x4E31D411U | (dst << 5)); /* fadd */
        jb_emit(b, 0x6E31E633U);   /* signaling FCMGE: replay even quiet NaNs */
    } else if (op == 8) {
        jb_emit(b, imm & 8 ? 0x6EA19A11U : 0x6E219A11U); /* FRINTI vs FRINTX */
    } else {
        /* CMPPD. Signaling predicates use FCMGT/GE, quiet ones FCMEQ. */
        switch (imm & 3) {
        case 0: jb_emit(b, 0x4E70E411U | (dst << 5)); break;
        case 1: jb_emit(b, 0x6EE0E611U | (dst << 16)); break;
        case 2: jb_emit(b, 0x6E60E611U | (dst << 16)); break;
        case 3:
            jb_emit(b, 0x4E70E613U);
            jb_emit(b, 0x4E60E411U | (dst << 5) | (dst << 16));
            jb_emit(b, 0x4E331E31U); /* ordered */
            imm ^= 4;
            break;
        }
        if (imm & 4) jb_emit(b, 0x6E205A31U); /* not */
    }
    jb_emit(b, 0xD53B4430U);       /* mrs x16,fpsr */
    jb_emit(b, 0xD51B4431U);       /* msr fpsr,x17 */
    jb_emit(b, 0xD51B4414U);       /* msr fpcr,x20 */
    jb_emit(b, 0x121B7A14U);       /* bic w20,w16,#IXC */
    uint32_t raised = b->len;
    jb_emit(b, 0x35000014U);       /* cbnz w20,slow */
    if (op == 0xd0 || (op == 8 && !(imm & 8))) {
        jb_emit(b, 0x2A1006B5U);   /* MXCSR.PE |= FPSR.IXC */
        jb_emit(b, 0xB9000015U | mx);
    }
    jb_emit(b, 0x4EB11E20U | dst); /* commit XMMd */
    uint32_t done = b->len;
    jb_emit(b, 0x14000000U);
    jb_patch19(b, special, (int32_t)(b->len - special));
    jb_patch19(b, raised, (int32_t)(b->len - raised));
    em_cur_rip(b, off);
    em_movr(b, 1, JR_ADDR, 30);
    em_imm64(b, JR_T1, key);
#if defined(__aarch64__)
    em_imm64(b, JR_T0, (uintptr_t)w62_fp_bridge);
#endif
    jb_emit(b, 0xD63F0200U); /* blr x16 */
    em_movr(b, 1, 30, JR_ADDR);
    uint32_t ok = b->len; jb_emit(b, 0x34000015U); /* cbz w21,success */
    *refund = b->len; jb_emit(b, 0x91000339U); /* add x25,x25,#remaining */
    em_movr(b, 1, JR_NEXT, JR_CUR_RIP);
    em_imm64(b, JR_T1, W62_JIT_RC_FP);
    em_dispatch(b, false);
    jb_patch19(b, ok, (int32_t)(b->len - ok));
    if (!b->err) b->words[done] |= b->len - done;
}

static bool xpacked_ps(unsigned op, int p66, int f2, int f3) {
    if (!!p66 + !!f2 + !!f3 > 1) return false;
    if (f2) return op == 0xd0;
    return f3 ? (op == 0x12 || op == 0x16) : (op == 0xc2 || op == 0x50);
}

static bool xdec_ps(struct xcur *xc, unsigned op, uint8_t rex, uint8_t seg, struct xrm *m, uint8_t *pred) {
    if (xdec_rm(xc, rex, seg, m) || (op == 0x50 && m->is_mem)) return false;
    return op != 0xc2 || !xc_u8(xc, pred);
}

static void em_packed_ps(struct jbuf *b, unsigned op, uint8_t dst, uint8_t src, uint8_t pred) {
    uint32_t rn = (uint32_t)src << 5, rm = (uint32_t)src << 16;
    if (op == 0x50) { /* MOVMSKPS: pack adjacent sign bits, then combine the pairs. */
        jb_chk(b, dst);
        jb_emit(b, 0x6F210410U | rn);  /* ushr v16.4s,vS.4s,#31 */
        jb_emit(b, 0x6F611610U);       /* usra v16.2d,v16.2d,#31 */
        jb_emit(b, 0x6E104211U);       /* ext  v17.16b,v16.16b,v16.16b,#8 */
        jb_emit(b, 0x6F225630U);       /* sli  v16.4s,v17.4s,#2 */
        jb_emit(b, 0x1E260200U | dst); /* fmov wD,s16 (zero extend) */
    } else if (op != 0xc2) { /* TRN1/2 with identical operands: [0,0,2,2] / [1,1,3,3]. */
        jb_emit(b, (op == 0x12 ? 0x4E802800U : 0x4E806800U) | rm | rn | dst);
    } else {
        /* CMPPS: bit 2 complements the entire predicate, including unordered lanes. */
        uint32_t dn = (uint32_t)dst << 5, dm = (uint32_t)dst << 16;
        switch (pred & 3u) {
        case 0: jb_emit(b, 0x4E20E400U | rm | dn | dst); break; /* D == S */
        case 1: jb_emit(b, 0x6EA0E400U | dm | rn | dst); break; /* S > D */
        case 2: jb_emit(b, 0x6E20E400U | dm | rn | dst); break; /* S >= D */
        case 3: /* Ordered iff both operands equal themselves; read S before clobbering D. */
            jb_emit(b, 0x4E20E411U | rm | rn);
            jb_emit(b, 0x4E20E400U | dm | dn | dst);
            jb_emit(b, 0x4E311C00U | dn | dst);
            pred ^= 4u;
            break;
        }
        if (pred & 4u) jb_emit(b, 0x6E205800U | dn | dst); /* not */
    }
}

static bool xfp_unary(unsigned op, int p66, int f2, int f3) {
    if (!!p66 + !!f2 + !!f3 > 1) return false;
    return op == 0x51 || (op == 0x52 && !p66 && !f2) || (op == 0xe6 && f3) ||
           ((op == 0x2c || op == 0x2d) && (f2 || f3));
}

/* The memory operand has already been fetched: no fault exits while host
 * FP state is borrowed. RC bits [14:13] are reversed in FPCR[23:22]. */
static void em_fp_unary(struct jbuf *b, unsigned op, bool dp, bool scalar,
                        bool wide, uint8_t dst, uint8_t src) {
    uint32_t rn = (uint32_t)src << 5;
    if (op == 0xe6) {
        jb_emit(b, 0x0F20A411U | rn);  /* sshll v17.2d,vS.2s,#0 */
        jb_emit(b, 0x4E61DA20U | dst); /* scvtf vD.2d,v17.2d */
        return;
    }
    jb_emit(b, 0xD53B4414U); /* mrs x20,fpcr */
    jb_emit(b, 0xD53B4431U); /* mrs x17,fpsr */
    if (op == 0x52) {
        /* RSQRT ignores RC, and treats subnormals as signed zero. */
        jb_emit(b, 0x52A02010U); /* mov w16,#FZ */
    } else {
        jb_emit(b, 0xB9400010U | (JR_CTX << 5) | (offsetof(struct aotx_thread_context, mxcsr) / 4u << 10));
        jb_emit(b, 0x5AC00210U); /* rbit w16,w16 */
        jb_emit(b, 0x53114A10U); /* ubfx w16,w16,#17,#2 */
        jb_emit(b, 0x530A2610U); /* lsl w16,w16,#22 */
    }
    jb_emit(b, 0xD51B4410U); /* msr fpcr,x16 */
    if (op == 0x2c || op == 0x2d) {
        if (op == 0x2d) {
            jb_emit(b, (dp ? 0x1E67C011U : 0x1E27C011U) | rn); /* frinti */
            rn = 17u << 5;
        }
        /* FCVTZS saturates. IOC distinguishes invalid operands (including
         * NaN) from valid conversions at either integer boundary. */
        jb_emit(b, 0xD51B443FU); /* msr fpsr,xzr */
        jb_emit(b, (wide ? 0x9E380000U : 0x1E380000U) | (dp ? 0x400000u : 0) | rn | dst);
        jb_emit(b, 0xD53B4430U); /* mrs x16,fpsr */
        jb_emit(b, 0x36000050U); /* tbz w16,#0,+8 */
        jb_emit(b, (wide ? 0xD2F00000U : 0x52B00000U) | dst);
    } else {
        jb_emit(b, (scalar ? 0x1E21C011U : 0x6EA1F811U) | (dp ? 0x400000u : 0) | rn);
        if (op == 0x52) {
            jb_emit(b, scalar ? 0x1E2E1014U : 0x4F03F614U); /* fmov #1 */
            jb_emit(b, scalar ? 0x1E311A91U : 0x6E31FE91U); /* fdiv */
        }
        /* ARM's default invalid sqrt is +qNaN, x86 indefinite is -qNaN.
         * Ordered compare leaves NaN payload/sign and -0 untouched. */
        jb_emit(b, (dp ? 0x4EE0E813U : 0x4EA0E813U) | rn);
        jb_emit(b, dp ? 0x4F7F5673U : 0x4F3F5673U);
        jb_emit(b, 0x4EB31E31U);
        jb_emit(b, (scalar ? (dp ? 0x6E080620U : 0x6E040620U) : 0x4EB11E20U) | dst);
    }
    jb_emit(b, 0xD51B4431U); /* msr fpsr,x17 */
    jb_emit(b, 0xD51B4414U); /* msr fpcr,x20 */
}

static int xdec_scan_one(uint64_t start_rip, const uint8_t *snap, size_t snap_len,
                         size_t pos, struct dfe_insn *out) {
    memset(out, 0, sizeof(*out));
    struct xcur xc = { snap, snap_len, pos, start_rip, 0 };
    uint8_t op = 0, rex = 0, seg = 0;
    int lock = 0, op16 = 0, f2 = 0, f3 = 0, bad = 0;
    for (;;) {
        if (xc_u8(&xc, &op)) { bad = 1; break; }
        if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
        else if (op == 0x64u || op == 0x65u) seg = op;
        else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) {}
        else if (op == 0xF0u) lock = 1;
        else if (op == 0x67u) { bad = 1; break; }
        else if ((op & 0xF0u) == 0x40u) { rex = op; if (xc_u8(&xc, &op)) bad = 1; break; }
        else break;
    }
    if (bad) return 0;
    int is64 = (rex & 8u) != 0, ok = 0;
    struct xrm m;
    if (lock) {
        struct w62_jit_rmw d = {0};
        if (!f2 && !f3 && xdec_lock(&xc, op, rex, seg, op16, &m, &d)) {
            out->reads = DF_ALL; out->may_fault = 1; out->terminates = 1; ok = 1;
        }
    } else if (op == 0x0Fu) {
        uint8_t op2 = 0;
        if (!xc_u8(&xc, &op2)) {
            if ((op2 == 0x1Fu || op2 == 0x0Du || op2 == 0x18u) && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) ok = 1;
            } else if (op2 == 0x31u && !f2 && !f3) {
                ok = 1; /* RDTSC */
            } else if (op2 == 0xBAu && !op16 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t sub = m.reg & 7u, imm = 0;
                if (sub >= 4u && !xc_u8(&xc, &imm)) { out->writes = DF_CF; out->may_fault = m.is_mem; ok = 1; }
            } else if ((op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu) && !op16 && !f2 && !f3 &&
                       !xdec_rm(&xc, rex, seg, &m)) {
                out->writes = DF_CF; out->may_fault = m.is_mem; ok = 1;
            } else if (op2 >= 0x80u && op2 <= 0x8Fu && !op16 && !f2 && !f3) {
                uint32_t rel = 0;
                if (!xc_u32(&xc, &rel)) {
                    out->reads = DF_ALL; out->terminates = 1; out->fuse_kind = 1u;
                    out->fuse_cc = op2 & 0x0fu; ok = 1;
                    if ((int32_t)rel < 0 && (int64_t)xc.pos + (int32_t)rel > 0)
                        out->back = (uint16_t)(xc.pos + (int32_t)rel);
                    if ((int32_t)rel > 0 && (size_t)(int32_t)rel < snap_len - xc.pos)
                        out->forward = (uint16_t)(xc.pos + (int32_t)rel);
                }
            } else if (op2 >= 0xC8u && op2 <= 0xCFu && !op16 && !f2 && !f3) {
                ok = 1;
            } else if ((op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) && !op16 && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) { out->may_fault = m.is_mem; ok = 1; }
            } else if ((op2 == 0xBCu || op2 == 0xBDu) && !op16 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                out->writes = DF_ZF; out->may_fault = m.is_mem; ok = 1;
            } else if ((op2 >= 0x40u && op2 <= 0x4Fu) && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    out->reads = DF_ALL; out->may_fault = m.is_mem;
                    if (!m.is_mem) { out->fuse_kind = 3u; out->fuse_cc = op2 & 0x0fu; }
                    ok = 1;
                }
            } else if ((op2 >= 0x90u && op2 <= 0x9Fu) && !op16 && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    out->reads = DF_ALL; out->may_fault = m.is_mem;
                    if (!m.is_mem) { out->fuse_kind = 2u; out->fuse_cc = op2 & 0x0fu; }
                    ok = 1;
                }
            } else if (op2 == 0xAFu && !op16 && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) { out->writes = DF_CF | DF_OF; out->may_fault = m.is_mem; out->can_skip = 1; ok = 1; }
            } else if ((op2 == 0x10u || op2 == 0x11u || op2 == 0x28u || op2 == 0x29u ||
                        ((op2 == 0x6Fu || op2 == 0x7Fu) && (op16 || f3))) && !(f2 && f3)) {
                int is_ss = (op2 == 0x10u || op2 == 0x11u) && f3, is_sd = (op2 == 0x10u || op2 == 0x11u) && f2;
                if ((is_ss || is_sd || op2 == 0x6Fu || op2 == 0x7Fu || (!f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                    out->may_fault = m.is_mem; ok = 1;
                }
            } else if (xpacked_ps(op2, op16, f2, f3)) {
                uint8_t pred;
                if (xdec_ps(&xc, op2, rex, seg, &m, &pred)) { out->may_fault = m.is_mem || f2 || (op16 && op2 == 0xc2); ok = 1; }
            } else if (!f3 && ((!f2 && (op2 == 0x12u || op2 == 0x16u || op2 == 0x17u)) ||
                                (f2 && !op16 && op2 == 0x12u)) && !xdec_rm(&xc, rex, seg, &m) &&
                       (m.is_mem || (!op16 && op2 != 0x17u))) {
                out->may_fault = m.is_mem; ok = 1;
            } else if ((((op2 == 0x14u || op2 == 0x15u || (op2 >= 0x54u && op2 <= 0x57u)) && !f2 && !f3) ||
                        ((op2 == 0xDBu || op2 == 0xDFu || op2 == 0xEBu || op2 == 0xEFu) && op16 && !f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op2 == 0x5Au && !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if ((xfp_unary(op2, op16, f2, f3) || (op2 == 0x13 && !f2 && !f3)) &&
                       !xdec_rm(&xc, rex, seg, &m) && (op2 != 0x13 || m.is_mem)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op2 == 0x5Bu && !f2 && !(op16 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op2 == 0x2Au && (f2 || f3) && !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op2 == 0x70u && ((op16 && !f2 && !f3) || (!op16 && (f2 != f3))) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t imm = 0; if (!xc_u8(&xc, &imm)) { out->may_fault = m.is_mem; ok = 1; }
            } else if (op2 == 0xC6u && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t imm = 0; if (!xc_u8(&xc, &imm)) { out->may_fault = m.is_mem; ok = 1; }
            } else if ((op2 == 0x58u || op2 == 0x59u || op2 == 0x5Cu || op2 == 0x5Du || op2 == 0x5Eu || op2 == 0x5Fu) &&
                       !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if ((op2 == 0x2Eu || op2 == 0x2Fu) && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                out->writes = DF_ALL; out->may_fault = m.is_mem; ok = 1;
            } else if (((op2 == 0x6Eu && op16 && !f2 && !f3) || (op2 == 0x7Eu && (op16 || f3) && !f2) ||
                        (op2 == 0xD6u && op16 && !f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op16 && !f2 && !f3 &&
                       (op2 == 0xFCu || op2 == 0xFDu || op2 == 0xFEu || op2 == 0xD4u ||
                        op2 == 0xF8u || op2 == 0xF9u || op2 == 0xFAu || op2 == 0xFBu ||
                        op2 == 0x60u || op2 == 0x61u || op2 == 0x62u || op2 == 0x6Cu ||
                        op2 == 0x68u || op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Du ||
                        op2 == 0x74u || op2 == 0x75u || op2 == 0x76u ||
                        op2 == 0x64u || op2 == 0x65u || op2 == 0x66u ||
                        op2 == 0x63u || op2 == 0x67u || op2 == 0x6Bu || op2 == 0xF5u || op2 == 0xD5u ||
                        op2 == 0xE5u || xpacked_shift(op2) ||
                        op2 == 0xD8u || op2 == 0xDAu || op2 == 0xDEu || op2 == 0xEAu || op2 == 0xEEu) && !xdec_rm(&xc, rex, seg, &m)) {
                out->may_fault = m.is_mem; ok = 1;
            } else if (op16 && !f2 && !f3 && (op2 == 0x71u || op2 == 0x72u || op2 == 0x73u) &&
                       !xdec_rm(&xc, rex, seg, &m) && !m.is_mem) {
                uint8_t sub = m.reg & 7u, imm = 0;
                if (!xc_u8(&xc, &imm) && ((op2 == 0x73u && (sub == 3u || sub == 7u)) ||
                    sub == 2u || sub == 6u || (sub == 4u && op2 != 0x73u))) ok = 1;
            } else if (op16 && !f2 && !f3 && (op2 == 0xC4u || op2 == 0xC5u) &&
                       !xdec_rm(&xc, rex, seg, &m) && (op2 == 0xC4u || !m.is_mem)) {
                uint8_t imm = 0; if (!xc_u8(&xc, &imm)) { out->may_fault = m.is_mem; ok = 1; }
            } else if (op16 && !f2 && !f3 && op2 == 0x38u) {
                uint8_t op3 = 0;
                if (!xc_u8(&xc, &op3) &&
                    (op3 == 0x00u || op3 == 0x14u || op3 == 0x17u || op3 == 0x29u || op3 == 0x37u ||
                     (op3 >= 0x20u && op3 <= 0x25u) || (op3 >= 0x30u && op3 <= 0x35u) ||
                     (op3 >= 0x38u && op3 <= 0x40u)) && !xdec_rm(&xc, rex, seg, &m)) {
                    if (op3 == 0x17u) out->writes = DF_ALL;
                    out->may_fault = m.is_mem; ok = 1;
                }
            } else if (op16 && !f2 && !f3 && op2 == 0x3Au) {
                uint8_t op3 = 0, imm = 0;
                if (!xc_u8(&xc, &op3) && (op3 == 8 || (op3 >= 0x0c && op3 <= 0x0e) || (op3 >= 0x20 && op3 <= 0x22) || (op3 >= 0x14u && op3 <= 0x16u)) &&
                    !xdec_rm(&xc, rex, seg, &m) && !xc_u8(&xc, &imm)) {
                    out->may_fault = m.is_mem || op3 == 8; ok = 1;
                }
            }
        }
    } else if (op == 0x90u && !(rex & 1u) && !f2 && (op16 || f3)) {
        ok = 1;
    } else if (op == 0x98 && !f2 && !f3) {
        ok = 1;
    } else if (op16 && !is64 && !f2 && !f3) {
        if (op == 0xc1 || op == 0xd1 || op == 0xd3) {
            uint8_t raw;
            if (xshift16(&xc, op, rex, seg, &m, &raw)) {
                unsigned n = raw & 31;
                if (op != 0xd3 && n) out->writes = (m.reg & 7) <= 1 ? DF_CF | (n == 1 ? DF_OF : 0) : DF_ALL;
                out->may_fault = m.is_mem; ok = 1;
            }
        } else if (op >= 0xB8u && op <= 0xBFu) {
            uint16_t v = 0; if (!xc_u16(&xc, &v)) ok = 1;
        } else if (op == 0xC7u && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) == 0u) {
            uint16_t v = 0; if (!xc_u16(&xc, &v)) { out->may_fault = m.is_mem; ok = 1; }
        } else if ((op == 0x89u || op == 0x8Bu) && !xdec_rm(&xc, rex, seg, &m)) {
            out->may_fault = m.is_mem; ok = 1;
        } else if ((op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu || op == 0x11u || op == 0x13u ||
                    op == 0x19u || op == 0x1Bu || op == 0x21u || op == 0x23u || op == 0x29u || op == 0x2Bu ||
                    op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = op >> 3;
            out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
            out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
            if (alu == 7u) out->is_cmp_test = 1u;
            ok = 1;
        } else if (op == 0x05u || op == 0x0Du || op == 0x15u || op == 0x1Du ||
                   op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du) {
            uint16_t v = 0;
            if (!xc_u16(&xc, &v)) {
                uint8_t alu = op >> 3;
                out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
                out->writes = DF_ALL; out->can_skip = 1;
                if (alu == 7u) out->is_cmp_test = 1u;
                ok = 1;
            }
        } else if ((op == 0x81u || op == 0x83u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = m.reg & 7u, v8 = 0; uint16_t v16 = 0;
            if (op == 0x83u ? !xc_u8(&xc, &v8) : !xc_u16(&xc, &v16)) {
                out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
                out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
                if (alu == 7u) out->is_cmp_test = 1u;
                ok = 1;
            }
        } else if (op == 0x85u && !xdec_rm(&xc, rex, seg, &m)) {
            out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1;
        } else if (op == 0xA9u) {
            uint16_t v = 0; if (!xc_u16(&xc, &v)) { out->writes = DF_ALL; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1; }
        } else if (op == 0xFFu && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u;
            if (sub == 0u || sub == 1u) { out->writes = DF_ALL & ~DF_CF; out->may_fault = m.is_mem; out->can_skip = 1; ok = 1; }
        } else if (op == 0xF7u && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u; uint16_t v = 0;
            if (sub <= 1u && !xc_u16(&xc, &v)) { out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1; }
        }
    } else if (!op16 && !f2 && !f3) {
        if (op == 0x90u && !(rex & 1u)) { ok = 1; }
        else if (op == 0xFEu && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) <= 1u) {
            out->writes = DF_ALL & ~DF_CF; out->may_fault = m.is_mem; out->can_skip = 1; ok = 1;
        }
        else if (op >= 0xB0u && op <= 0xB7u) { uint8_t v = 0; if (!xc_u8(&xc, &v)) ok = 1; }
        else if (op == 0x04u || op == 0x0Cu || op == 0x14u || op == 0x1Cu ||
                 op == 0x24u || op == 0x2Cu || op == 0x34u || op == 0x3Cu || op == 0xA8u) {
            uint8_t v = 0;
            if (!xc_u8(&xc, &v)) {
                uint8_t alu = op >> 3;
                out->reads = (op != 0xA8u && (alu == 2u || alu == 3u)) ? DF_CF : 0u;
                out->writes = DF_ALL; out->can_skip = 1;
                if (op == 0x3Cu) out->is_cmp_test = 1u;
                else if (op == 0xA8u) out->is_cmp_test = 2u;
                ok = 1;
            }
        } else if ((op == 0x00u || op == 0x02u || op == 0x08u || op == 0x0Au || op == 0x10u || op == 0x12u ||
                    op == 0x18u || op == 0x1Au || op == 0x20u || op == 0x22u ||
                    op == 0x28u || op == 0x2Au || op == 0x30u || op == 0x32u || op == 0x38u || op == 0x3Au) &&
                   !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = op >> 3;
            out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
            out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
            if (alu == 7u) out->is_cmp_test = 1u;
            ok = 1;
        } else if ((op >= 0x50u && op <= 0x5Fu) || op == 0xC9u) {
            out->may_fault = 1; ok = 1;
        } else if (op == 0x6Au || op == 0x68u) {
            uint8_t v8 = 0; uint32_t v32 = 0;
            if (op == 0x6Au ? !xc_u8(&xc, &v8) : !xc_u32(&xc, &v32)) { out->may_fault = 1; ok = 1; }
        } else if (op == 0x99u) { ok = 1; }
        else if (op >= 0xB8u && op <= 0xBFu) {
            uint32_t v32 = 0; uint64_t v64 = 0;
            if (is64 ? !xc_u64(&xc, &v64) : !xc_u32(&xc, &v32)) ok = 1;
        } else if ((op == 0xC6u || op == 0xC7u) && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) == 0u) {
            uint8_t v8 = 0; uint32_t v32 = 0;
            if (op == 0xC6u ? !xc_u8(&xc, &v8) : !xc_u32(&xc, &v32)) { out->may_fault = m.is_mem; ok = 1; }
        } else if ((op == 0x88u || op == 0x8Au) && !xdec_rm(&xc, rex, seg, &m)) {
            out->may_fault = m.is_mem; ok = 1;
        } else if ((op == 0x89u || op == 0x8Bu || op == 0x8Du || op == 0x63u) && !xdec_rm(&xc, rex, seg, &m)) {
            if (op == 0x8Du) { if (m.is_mem) ok = 1; }
            else { out->may_fault = m.is_mem; ok = 1; }
        } else if ((op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu || op == 0x11u || op == 0x13u ||
                    op == 0x19u || op == 0x1Bu || op == 0x21u || op == 0x23u ||
                    op == 0x29u || op == 0x2Bu || op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) &&
                   !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = op >> 3;
            out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
            out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
            if (alu == 7u) out->is_cmp_test = 1u;
            else if (alu == 0u || alu == 5u) out->alu_nzcv = 1u;
            ok = 1;
        } else if (op == 0x05u || op == 0x0Du || op == 0x15u || op == 0x1Du ||
                   op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du) {
            uint32_t v = 0;
            if (!xc_u32(&xc, &v)) {
                uint8_t alu = op >> 3;
                out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
                out->writes = DF_ALL; out->can_skip = 1;
                if (alu == 7u) out->is_cmp_test = 1u;
                else if (alu == 0u || alu == 5u) out->alu_nzcv = 1u;
                ok = 1;
            }
        } else if ((op == 0x81u || op == 0x83u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = m.reg & 7u, v8 = 0; uint32_t v32 = 0;
            if (op == 0x83u ? !xc_u8(&xc, &v8) : !xc_u32(&xc, &v32)) {
                out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
                out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
                if (alu == 7u) out->is_cmp_test = 1u;
                else if (alu == 0u || alu == 5u) out->alu_nzcv = 1u;
                ok = 1;
            }
        } else if (op == 0x80u && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t alu = m.reg & 7u, v8 = 0;
            if (!xc_u8(&xc, &v8)) {
                out->reads = (alu == 2u || alu == 3u) ? DF_CF : 0u;
                out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1;
                if (alu == 7u) out->is_cmp_test = 1u;
                ok = 1;
            }
        } else if (op == 0xA9u) {
            uint32_t v = 0; if (!xc_u32(&xc, &v)) { out->writes = DF_ALL; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1; }
        } else if ((op == 0x84u || op == 0x85u) && !xdec_rm(&xc, rex, seg, &m)) {
            out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1;
        } else if ((op == 0xF6u || op == 0xF7u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u;
            if (op == 0xF6u && sub <= 1u) {
                uint8_t v8 = 0; if (!xc_u8(&xc, &v8)) { out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1; }
            } else if (op == 0xF6u && (sub == 2u || sub == 3u)) {
                out->writes = (sub == 3u) ? DF_ALL : 0u; out->may_fault = m.is_mem; out->can_skip = (sub == 3u) ? 1u : 0u; ok = 1;
            } else if (op == 0xF7u && sub <= 1u) {
                uint32_t v32 = 0; if (!xc_u32(&xc, &v32)) { out->writes = DF_ALL; out->may_fault = m.is_mem; out->can_skip = 1; out->is_cmp_test = 2u; ok = 1; }
            } else if (op == 0xF7u && !m.is_mem && (sub == 2u || sub == 3u)) {
                out->writes = (sub == 3u) ? DF_ALL : 0u; out->can_skip = (sub == 3u) ? 1u : 0u; ok = 1;
            } else if (op == 0xF7u && sub == 5u) {
                out->writes = DF_CF | DF_OF; out->may_fault = m.is_mem; ok = 1;
            } else if (op == 0xF7u && sub >= 6u) {
                out->may_fault = out->terminates = 1; ok = 1; /* #DE even for registers */
            }
        } else if ((op == 0x6Bu || op == 0x69u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t v8 = 0; uint32_t v32 = 0;
            if (op == 0x6Bu ? !xc_u8(&xc, &v8) : !xc_u32(&xc, &v32)) {
                out->writes = DF_CF | DF_OF; out->may_fault = m.is_mem; out->can_skip = 1; ok = 1;
            }
        } else if ((op == 0xC0u || op == 0xD0u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u, raw = 1u;
            if ((op == 0xD0u || !xc_u8(&xc, &raw)) && (sub == 4u || sub == 5u || sub == 7u)) {
                unsigned cnt = raw & 31u;
                out->writes = cnt ? DF_ALL : 0u; out->can_skip = cnt ? 1u : 0u; out->may_fault = m.is_mem; ok = 1;
            }
        } else if ((op == 0xC1u || op == 0xD1u || op == 0xD3u) && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u, raw = 1u;
            if ((op != 0xC1u || !xc_u8(&xc, &raw)) && (sub == 0u || sub == 1u || sub == 4u || sub == 5u || sub == 7u)) {
                unsigned bits = is64 ? 64u : 32u;
                out->may_fault = m.is_mem;
                if (op == 0xD3u) {
                    /* Variable shift/rotate: CL & (bits-1) may be 0 -> 0 guaranteed writes. */
                    out->writes = 0u; out->can_skip = (sub >= 4u) ? 1u : 0u;
                } else {
                    unsigned cnt = raw & (bits - 1u);
                    if (cnt == 0u) { out->writes = 0u; out->can_skip = 0u; }
                    else if (sub == 0u || sub == 1u) { out->writes = (cnt == 1u) ? (DF_CF | DF_OF) : DF_CF; out->can_skip = 0u; }
                    else { out->writes = DF_ALL; out->can_skip = 1u; }
                }
                ok = 1;
            }
        } else if (op == 0xFFu && !xdec_rm(&xc, rex, seg, &m)) {
            uint8_t sub = m.reg & 7u;
            if (sub == 0u || sub == 1u) { out->writes = DF_ALL & ~DF_CF; out->may_fault = m.is_mem; out->can_skip = 1; ok = 1; }
            else if (sub == 2u || sub == 4u) { out->may_fault = (m.is_mem || sub == 2u) ? 1u : 0u; out->terminates = 1; ok = 1; }
        } else if (op >= 0x70u && op <= 0x7Fu) {
            uint8_t r8 = 0;
            if (!xc_u8(&xc, &r8)) {
                out->reads = DF_ALL; out->terminates = 1; out->fuse_kind = 1u;
                out->fuse_cc = op & 0x0fu; ok = 1;
                if ((int8_t)r8 < 0 && (int)xc.pos + (int8_t)r8 > 0)
                    out->back = (uint16_t)(xc.pos + (int8_t)r8);
                if ((int8_t)r8 > 0 && (size_t)(int8_t)r8 < snap_len - xc.pos)
                    out->forward = (uint16_t)(xc.pos + (int8_t)r8);
            }
        } else if (op == 0xEBu || op == 0xE9u) {
            uint8_t r8 = 0; uint32_t r32 = 0;
            if (op == 0xEBu ? !xc_u8(&xc, &r8) : !xc_u32(&xc, &r32)) {
                int32_t rel = op == 0xEBu ? (int8_t)r8 : (int32_t)r32;
                if (rel < 0 && (int64_t)xc.pos + rel > 0) out->back = (uint16_t)(xc.pos + rel);
                if (rel >= 0 && (size_t)rel < snap_len - xc.pos) out->forward = (uint16_t)(xc.pos + rel);
                out->terminates = 1; ok = 1;
            }
        } else if (op == 0xE8u) {
            uint32_t r32 = 0; if (!xc_u32(&xc, &r32)) { out->may_fault = 1; out->terminates = 1; ok = 1; }
        } else if (op == 0xC3u || op == 0xC2u) {
            uint16_t adj = 0; if (op == 0xC3u || !xc_u16(&xc, &adj)) { out->may_fault = 1; out->terminates = 1; ok = 1; }
        }
    }
    if (!ok) return 0;
    out->end_pos = (uint16_t)xc.pos;
    return 1;
}

/* A diamond has a straight-line optional arm and a decoded join. No
 * instruction can straddle the label; no side exits or nested arms. */
static unsigned local_jcc_target(uint64_t rip, const uint8_t *snap, size_t len,
                                 unsigned i, const struct dfe_insn *branch) {
    size_t pos = branch->end_pos;
    struct dfe_insn d;
    for (unsigned j = i + 1; j < W62_JIT_MAX_INSNS && j <= i + 25; ++j) {
        if (pos > branch->forward || !xdec_scan_one(rip, snap, len, pos, &d)) break;
        if (pos == branch->forward) return j;
        if (d.terminates) break;
        pos = d.end_pos;
    }
    return 0;
}

static uint32_t w62_jit_dfe_analyze(uint64_t start_rip, const uint8_t *snap, size_t snap_len,
                                    struct dfe_insn info[W62_JIT_MAX_INSNS],
                                    uint8_t skip_flags[W62_JIT_MAX_INSNS],
                                    uint8_t fuse_emit[W62_JIT_MAX_INSNS],
                                    int *entry_kills_out, bool allow_join, bool allow_jcc,
                                    uint32_t *last_merge) {
    uint32_t n = 0, joins = 0;
    *last_merge = 0;
    size_t pos = 0;
    while (n < W62_JIT_MAX_INSNS && pos < snap_len) {
        if (!xdec_scan_one(start_rip, snap, snap_len, pos, &info[n])) break;
        pos = info[n].end_pos;
        /* Only strict forward progress in a bounded, single-page snapshot.
         * Holes are part of the slot's contiguous hash and SMC interval.
         * The JMP still consumes one step, but is transparent to flag liveness. */
        info[n].merge = n && n == *last_merge;
        /* A single straight-line inner loop. No skipped bytes, ambiguous
         * decode, optional arm or budget refund crosses the back edge. */
        if (allow_join && allow_jcc && !joins && info[n].back) {
            for (unsigned k=1; k<n; ++k) if (info[k-1].end_pos == info[n].back) {
                info[n].target = (uint8_t)k;
                info[k].merge = 1;
                *last_merge = k;
                break;
            }
        }
        if (info[n].fuse_kind == 1) {
            if (allow_join && allow_jcc && joins < 6 && info[n].forward) {
                unsigned target = local_jcc_target(start_rip, snap, snap_len, n, &info[n]);
                if (target) {
                    static const uint8_t cc_reads[] = {
                        DF_OF, DF_CF, DF_ZF, DF_CF | DF_ZF, DF_SF, DF_PF,
                        DF_SF | DF_OF, DF_ZF | DF_SF | DF_OF
                    };
                    info[n].reads = cc_reads[info[n].fuse_cc >> 1];
                    info[n].target = (uint8_t)target;
                    *last_merge = target;
                    info[n].terminates = 0;
                    ++joins;
                }
            }
        } else if (allow_join && info[n].forward && joins < 6 && n+1 < W62_JIT_MAX_INSNS) {
            pos = info[n].forward;
            info[n].terminates = 0;
            ++joins;
        }
        uint8_t term = info[n].terminates;
        n++;
        if (term) break;
    }
    int ek = 0;
    for (uint32_t k = 0; k < n; ++k) {
        if (info[k].may_fault || info[k].reads || info[k].terminates) break;
        if (info[k].writes == DF_ALL) { ek = 1; break; }
    }
    if (entry_kills_out) *entry_kills_out = ek;
    /* Least fixed point over the six bits. Both failure to reserve another
     * iteration and any trap are observable exits. Iterate before choosing
     * fusions so a late predecessor can never consume a stale decision. */
    bool changed;
    do {
        changed = false;
        for (unsigned i=n; i--;) {
            struct dfe_insn *d = info+i;
            uint8_t out = i+1<n ? info[i+1].live_in : DF_ALL;
            if (d->target) out |= info[d->target].live_in;
            uint8_t in = d->may_fault ? DF_ALL : (out & ~d->writes) | d->reads;
            changed |= in != d->live_in;
            d->live_in = in;
            d->live_out = out;
        }
    } while (changed);
    for (uint32_t idx = n; idx-- > 0u;) {
        uint8_t live_out = info[idx].live_out;
        fuse_emit[idx] = 0u;
        const struct dfe_insn *next = idx + 1 < n ? &info[idx+1] : NULL;
        /* Never enter a fused pair at its consumer from a second edge. */
        if (next && !next->merge && (next->target || next->fuse_kind >= 2) && !next->live_out &&
            info[idx].alu_nzcv && (next->fuse_cc >> 1) != 1 && (next->fuse_cc >> 1) != 3 &&
            x86_cc_to_arm64(next->fuse_cc) >= 0) {
            skip_flags[idx] = 0;
            fuse_emit[idx] = 2;
        } else if (next && !next->merge && info[idx].is_cmp_test && next->fuse_kind &&
                   x86_cc_to_arm64(next->fuse_cc) >= 0) {
            skip_flags[idx] = 0u;
            if (next->fuse_kind == 1 && (!next->target || next->back)) fuse_emit[idx] = 1; /* external Jcc */
            else fuse_emit[idx] = next->live_out ? 3 : 2; /* keep NZCV, materialize only if live */
        } else if (info[idx].can_skip && live_out == 0u) {
            skip_flags[idx] = 1u;
        } else {
            skip_flags[idx] = 0u;
        }
    }
    return n;
}

static uint32_t w62_jit_target_kills_flags(uint64_t target_rip, uint64_t start_rip,
                                           uint64_t exec_lo, uint64_t exec_hi,
                                           const uint8_t *snap, size_t snap_len,
                                           int entry_kills_flags, int *kills_out) {
    *kills_out = 0;
    if (target_rip == start_rip) { *kills_out = entry_kills_flags; return 0u; }
    if (exec_hi <= exec_lo + 1ULL || target_rip < exec_lo || target_rip >= exec_hi) return 0u;
    uint8_t local[32];
    const uint8_t *buf = local;
    size_t len = 0;
    if (target_rip >= start_rip && target_rip < start_rip + snap_len) {
        size_t off = (size_t)(target_rip - start_rip);
        buf = snap + off;
        len = snap_len - off;
        if (len > sizeof(local)) len = sizeof(local);
    } else {
        size_t rem_pg = (size_t)(4096ULL - (target_rip & 4095ULL));
        size_t want = rem_pg < sizeof(local) ? rem_pg : sizeof(local);
        if (!want || !w62_jit_read(target_rip, local, want)) return 0u;
        len = want;
    }
    size_t p = 0;
    for (int step = 0; step < 4 && p < len; ++step) {
        struct dfe_insn di;
        if (!xdec_scan_one(target_rip, buf, len, p, &di)) return 0u;
        if (di.may_fault || di.reads || di.terminates) return 0u;
        p = di.end_pos;
        if (di.writes == DF_ALL) { *kills_out = 1; return (uint32_t)p; }
    }
    return 0u;
}

/* F7 /6,/7 ends the block: retry exactly one uncharged instruction in S1A
 * on #DE or a wide 128-bit dividend. Keep guest flags and both inputs intact. */
static void em_div(struct jbuf *b, int is64, int sign, const struct xrm *m, uint64_t off,
                   uint64_t next, struct jexit_rec exits[2], uint8_t *n_exits) {
    uint8_t d = m->rm, num = 0;
    uint32_t slow[3], n = 0;
    if (m->is_mem) {
        em_cur_rip(b, off);
        jb_emit(b, 0x91000739U); /* add x25,x25,#1: also refund on load deopt */
    }
    /* Leave the operand load to S1A for wide dividends. */
    if (is64 && sign) {
        jb_emit(b, 0xEB80FC5FU); /* cmp x2,x0,asr #63 */
        slow[n++] = b->len; jb_emit(b, 0x54000001U); /* b.ne */
    } else if (is64) {
        slow[n++] = b->len; jb_emit(b, 0xB5000002U); /* cbnz x2 */
    }
    if (m->is_mem) {
        struct jmem jm = { .rn = JR_ADDR };
        em_addr_tso(b, m, next, &jm); em_load_m(b, JR_L0, is64 ? 8u : 4u, jm); d = JR_L0;
    }
    slow[n++] = b->len; jb_emit(b, (is64 ? 0xB4000000U : 0x34000000U) | d); /* cbz */
    if (!is64) {
        em_movr(b, 0, JR_L1, 0);
        em_alu(b, 1, 0x2A008000U, JR_L1, JR_L1, 2); /* orr x27,x27,x2,lsl #32 */
        num = JR_L1;
        if (sign) jb_emit(b, 0x93407C00U | ((uint32_t)d << 5) | JR_T1); /* sxtw */
        else em_movr(b, 0, JR_T1, d);
        d = JR_T1;
    } else if (sign) {
        jb_emit(b, 0xB100041FU | ((uint32_t)d << 5)); /* cmn divisor,#1 */
        jb_emit(b, 0xFA410800U); /* ccmp x0,#1,#0,eq: V iff INT64_MIN / -1 */
        slow[n++] = b->len; jb_emit(b, 0x54000006U); /* b.vs */
    }
    em_alu(b, 1, sign ? 0x1AC00C00U : 0x1AC00800U, JR_T0, num, d); /* sdiv/udiv */
    if (!is64) {
        jb_emit(b, sign ? 0xEB30C21FU : 0xEB30421FU); /* cmp x16,w16,sxtw/uxtw */
        slow[n++] = b->len; jb_emit(b, 0x54000001U); /* b.ne */
    }
    /* MSUB reads the original accumulator and divisor even if d aliases RAX/RDX. */
    em_alu(b, is64, 0x1B008000U, 2, JR_T0, d);
    em_movr(b, is64, 0, JR_T0);
    if (m->is_mem) jb_emit(b, 0xD1000739U); /* sub x25,x25,#1 */
    em_exit_chain(b, next, exits, n_exits);
    for (uint32_t i = 0; i < n; ++i) jb_patch19(b, slow[i], (int32_t)(b->len - slow[i]));
    if (!m->is_mem) { jb_emit(b, 0x91000739U); em_cur_rip(b, off); }
    em_movr(b, 1, JR_NEXT, JR_CUR_RIP); em_movr(b, 1, JR_L0, JR_ZR);
    em_imm64(b, JR_T1, 2u); em_dispatch(b, false); /* ret: retry in S1A */
}

static uint32_t w62_jit_compile_ir(uint64_t start_rip, uint64_t exec_lo, uint64_t exec_hi,
                                   const uint8_t *snap, size_t snap_len, int unaligned_tso,
                                   struct jbuf *jb, uint32_t *guest_len_out, uint8_t *self_loop_out,
                                   struct jexit_rec exits[2], uint8_t *n_exits_out,
                                   uint32_t *dfe_elided_out
#if !defined(__aarch64__)
                                   , struct w62_jit_host_memop host_ops[W62_JIT_MAX_INSNS]
#endif
) {
    bool allow_jcc = true;
retry_linear:
    memset(exits, 0, 2 * sizeof(*exits));
    memset(jb, 0, sizeof(*jb)); *guest_len_out = 0; *self_loop_out = 0; *n_exits_out = 0;
    if (dfe_elided_out) *dfe_elided_out = 0;
    jb->has_lrcpc = atomic_load_explicit(&g_jit.has_lrcpc, memory_order_relaxed);
    jb->has_ilrcpc = atomic_load_explicit(&g_jit.has_ilrcpc, memory_order_relaxed);
    jb->unaligned_tso = unaligned_tso;

    struct dfe_insn dfe_info[W62_JIT_MAX_INSNS];
    uint8_t dfe_skip[W62_JIT_MAX_INSNS], dfe_fuse[W62_JIT_MAX_INSNS];
    int entry_kills = 0;
    /* Exclude bitmap-only, AOT and the special page-straddling fetch path. */
    bool allow_join = start_rip >= exec_lo && exec_hi > start_rip + 1 &&
                      snap_len <= 4096 - (start_rip & 4095);
    if (allow_join && snap_len > exec_hi - start_rip) snap_len = exec_hi - start_rip;
    uint32_t last_merge, branch_word = 0, loop_word = 0;
    uint32_t dfe_n = w62_jit_dfe_analyze(start_rip, snap, snap_len, dfe_info, dfe_skip,
                                         dfe_fuse, &entry_kills, allow_join, allow_jcc, &last_merge);

    bool loop = dfe_n && dfe_info[dfe_n-1].target && dfe_info[dfe_n-1].back;
    /* x23 also supplies the precise resume PC to the shared budget exit. */
    jb->base_rip = start_rip;
    /* C and ASM L1 seed x23. Direct edges advance it before their B. */
    uint32_t check = jb->len;
    jb_emit(jb, W62_JIT_NOP_INSN); /* cmp x25,#cost */
    jb_emit(jb, W62_JIT_NOP_INSN); /* b.lo shared budget exit */
    jb_emit(jb, W62_JIT_NOP_INSN); /* sub x25,x25,#cost */
    jb_emit(jb, 0x9100075aU);     /* add x26,x26,#1 */

    uint32_t insns = 0, elided_cnt = 0, safe_len = jb->len, safe_insns = 0, safe_elided = 0;
    size_t pos = 0, safe_pos = 0; int terminated = 0, flags_dirty = 0;
    uint8_t n_exits = 0, safe_exits = 0;
    struct jfuse fuse = {0};
    uint32_t fp_refund[W62_JIT_MAX_INSNS] = {0};

    while (insns < W62_JIT_MAX_INSNS && pos < snap_len && !jb->err) {
        if (!flags_dirty && !fuse.active) {
            safe_len = jb->len; safe_pos = pos; safe_insns = insns; safe_exits = n_exits; safe_elided = elided_cnt;
        }
        if (jb->len > W62_JIT_MAX_WORDS - 80u) break;
        if (loop && insns == last_merge) loop_word = jb->len;
        else if (insns < dfe_n && dfe_info[insns].merge) {
            if (!branch_word || fuse.active) break;
            jb_patch19(jb, branch_word, (int32_t)(jb->len - branch_word));
            branch_word = 0;
        }
        if (flags_dirty && !fuse.active &&
            (insns >= dfe_n || dfe_info[insns].may_fault || dfe_info[insns].reads || dfe_info[insns].terminates))
            break;
        int was_fused = fuse.active;
        int fuse_mode = (!was_fused && insns < dfe_n && dfe_fuse[insns] && jb->len <= W62_JIT_MAX_WORDS - 256u)
                        ? (int)dfe_fuse[insns] : 0;
        int skip_flags = (!was_fused && !fuse_mode && insns < dfe_n && dfe_skip[insns] && jb->len <= W62_JIT_MAX_WORDS - 256u) ? 1 : 0;
        struct xcur xc = { snap, snap_len, pos, start_rip, 0 };
        uint64_t insn_rip = start_rip + pos, insn_off = pos; (void)insn_rip;
        size_t joined = 0;
        uint32_t saved_len = jb->len;
        uint8_t saved_exits = n_exits;
        uint8_t op = 0, rex = 0, seg = 0;
        int lock = 0, op16 = 0, f2 = 0, f3 = 0, has_rex = 0, bad = 0;
        for (;;) {
            if (xc_u8(&xc, &op)) { bad = 1; break; }
            if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
            else if (op == 0x64u || op == 0x65u) seg = op;
            else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) {}
            else if (op == 0xF0u) lock = 1;
            else if (op == 0x67u) { bad = 1; break; }
            else if ((op & 0xF0u) == 0x40u) { has_rex = 1; rex = op; if (xc_u8(&xc, &op)) bad = 1; break; }
            else break;
        }
        jb->reject = lock ? M_LOCK : f3 ? M_F3 : f2 ? M_F2 : op16 ? M_66 : M_DECODE;
        if (bad) { if (op == 0x67u) jb->reject = M_ADDR67; break; }
        int is64 = (rex & 8u) != 0, handled = 0;
        struct xrm m;
        struct jmem jm = { .rn = JR_ADDR };

        if (loop && insns+1 == dfe_n) {
            const struct dfe_insn *d = &dfe_info[insns];
            uint32_t nt = 0, cost = dfe_n - d->target;
            xc.pos = d->end_pos;
            /* On a hot edge into a complete flag kill, defer CMP/TEST
             * materialization to the two cold exits. x22 is dead between
             * traps; the next may_fault reseeds it. */
            bool lazy = was_fused && !dfe_info[d->target].live_in;
            if (was_fused) {
                if (!lazy) em_flags(jb, fuse.is_test ? 2 : 1, fuse.res_reg, !fuse.is_test);
                nt = jb->len;
                jb_emit(jb, 0x54000000u | (x86_cc_to_arm64(d->fuse_cc)^1));
                if (lazy) { jb_emit(jb,0xd53b4216u); ++elided_cnt; } /* mrs x22,nzcv */
                fuse.active = flags_dirty = 0;
            } else if (d->fuse_kind) {
                em_cc(jb,d->fuse_cc);
                nt = jb->len;
                jb_emit(jb,0x34000010u); /* cbz w16,fall */
            }
            jb_emit(jb,0xf1000339u | (cost << 10)); /* subs x25,x25,#cost */
            jb_emit(jb,0x5400004du); /* b.le refund */
            jb_emit(jb,0x14000000u | ((loop_word-jb->len)&0x03ffffffu));
            if (lazy) {
                jb_emit(jb,0xd51b4216u); /* msr nzcv,x22 */
                em_flags(jb,fuse.is_test ? 2 : 1, fuse.res_reg,!fuse.is_test);
            }
            jb_emit(jb,0x91000339u | (cost << 10));
            jb_emit(jb,0x910002f7u | ((uint32_t)d->back << 10)); /* resume at head */
            jb->loop_exit = jb->len;
            jb_emit(jb,0x14000000u); /* shared budget island */
            if (nt) {
                jb_patch19(jb,nt,(int32_t)(jb->len-nt));
                if (lazy) em_flags(jb,fuse.is_test ? 2 : 1, fuse.res_reg,!fuse.is_test);
                em_exit_chain(jb,xc_rip(&xc),exits,&n_exits);
            }
            REC_MEM(0,0,NULL);
#if !defined(__aarch64__)
            host_ops[insns].loop_head = d->target;
#endif
            handled = terminated = 1;
        } else if (insns < dfe_n && dfe_info[insns].target) {
            const struct dfe_insn *d = &dfe_info[insns];
            unsigned skip = d->target - insns - 1;
            xc.pos = d->end_pos;
            if (was_fused) {
                branch_word = jb->len;
                jb_emit(jb, 0x54000000U | (uint32_t)x86_cc_to_arm64(d->fuse_cc));
                if (!d->live_out) ++elided_cnt;
                fuse.active = 0;
                flags_dirty = 0; /* full graph validated below, or recompile linearly */
            } else {
                em_cc(jb, d->fuse_cc);
                branch_word = jb->len;
                jb_emit(jb, 0x35000000U | JR_T0); /* cbnz w16,join */
            }
            /* Check the longest path once. Charge optional instructions
             * only on fallthrough; no guard or block tag at the label. */
            jb_emit(jb, 0xD1000339U | (skip << 10));
            REC_MEM(0, 0, NULL);
#if !defined(__aarch64__)
            host_ops[insns].skip_taken = (uint8_t)skip;
#endif
            handled = 1;
        } else if (lock) {
            struct w62_jit_rmw d = {0};
            if (f2 || f3 || !xdec_lock(&xc, op, rex, seg, op16, &m, &d)) break;
            /* Return the instruction RIP, EA and predecoded operands in the
             * existing epilogue's next_rip, fault_va and last_rip fields. */
            uint64_t packed;
            _Static_assert(sizeof(d) == sizeof(packed), "LOCK exit");
            memcpy(&packed, &d, sizeof(d));
            em_addr(jb, &m, xc_rip(&xc));
            em_lock_fast(jb, d, insn_off, xc_rip(&xc), exits, &n_exits);
            em_movr(jb, 1, JR_L0, JR_ADDR);
            em_imm64(jb, JR_NEXT, insn_rip);
            em_imm64(jb, JR_BASE, packed);
            em_imm64(jb, JR_T1, W62_JIT_EXIT_RMW);
            em_dispatch(jb, false); /* ret */
            REC_MEM(9, d.bits / 8u, &m);
#if !defined(__aarch64__)
            host_ops[insns].rmw = d;
#endif
            handled = terminated = 1;
        } else if (op == 0x0Fu) {
            uint8_t op2 = 0; if (xc_u8(&xc, &op2)) break;
            if ((op2 == 0x1Fu || op2 == 0x0Du || op2 == 0x18u) && !f2 && !f3) {
                /* Multi-byte NOP (0F 1F), PREFETCHW (0F 0D), PREFETCH0/1/2/NTA (0F 18) */
                if (!xdec_rm(&xc, rex, seg, &m)) { REC_MEM(0, 0, NULL); handled = 1; }
            } else if (op2 == 0x31u && !f2 && !f3) {
                /* RDTSC (0F 31): read CNTVCT_EL0 -> EAX=lo32, EDX=hi32 (zero-extended) */
                jb_emit(jb, 0xD53BE040U); /* mrs x0, cntvct_el0 */
                jb_emit(jb, 0xD360FC02U); /* lsr x2, x0, #32 */
                em_movr(jb, 0, 0u, 0u);   /* mov w0, w0 (zero-extend RAX) */
                REC_MEM(0, 0, NULL); handled = 1;
            } else if (op2 == 0xBAu && !op16 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                /* BT/BTS/BTR/BTC r/m32/64, imm8 (0F BA /4../7) */
                uint8_t sub = m.reg & 7u, imm = 0;
                if (sub >= 4u && !xc_u8(&xc, &imm)) {
                    unsigned bits = is64 ? 64u : 32u, bit = imm & (bits - 1u);
                    int wr = (sub != 4u);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); REC_MEM(wr ? 3 : 1, is64 ? 8u : 4u, &m); }
                    else { em_movr(jb, is64, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                    em_ubfx64(jb, JR_T0, JR_L0, bit, 1u);
                    if (wr) {
                        em_imm64(jb, JR_L1, 1ULL << bit);
                        uint32_t bop = (sub == 5u) ? 0x2A000000U : (sub == 6u) ? 0x0A200000U : 0x4A000000U;
                        em_alu(jb, is64, bop, JR_L0, JR_L0, JR_L1);
                        if (m.is_mem) em_store_m(jb, JR_L0, is64 ? 8u : 4u, jm);
                        else em_movr(jb, is64, m.rm, JR_L0);
                    }
                    jb_emit(jb, 0x33000000U | ((uint32_t)JR_T0 << 5) | JR_FLAGS); /* CF = old bit */
                    handled = 1;
                }
            } else if ((op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu) && !op16 && !f2 && !f3 &&
                       !xdec_rm(&xc, rex, seg, &m)) {
                /* Signed register index selects a word in a memory bit string.
                 * Variable shifts already mask the index modulo operand width. */
                unsigned sub = (op2 - 0xa3u) >> 3;
                uint8_t dst = m.rm;
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc));
                    unsigned shift = is64 ? 6 : 5;
                    jb_emit(jb, 0x93400000U | (shift << 16) | ((is64 ? 63u : 31u) << 10) |
                                ((uint32_t)m.reg << 5) | JR_T1); /* sbfx x17, index, shift, bits-shift */
                    jb_emit(jb, 0x8B000000U | (JR_T1 << 16) | ((shift - 3) << 10) | (JR_ADDR << 5) | JR_ADDR);
                    dst = JR_L0;
                    em_load_m(jb, dst, is64 ? 8u : 4u, jm);
                    REC_MEM(sub ? 3 : 1, is64 ? 8u : 4u, &m);
#if !defined(__aarch64__)
                    host_ops[insns].bit_reg = m.reg + 1;
#endif
                } else REC_MEM(0, 0, NULL);
                em_alu(jb, is64, 0x1AC02400U, JR_T0, dst, m.reg); /* lsrv */
                if (sub) {
                    em_imm64(jb, JR_L1, 1ULL);
                    em_alu(jb, is64, 0x1AC02000U, JR_L1, JR_L1, m.reg);
                    uint32_t bop = sub == 1 ? 0x2A000000U : sub == 2 ? 0x0A200000U : 0x4A000000U;
                    em_alu(jb, is64, bop, dst, dst, JR_L1);
                    if (m.is_mem) em_store_m(jb, dst, is64 ? 8u : 4u, jm);
                }
                jb_emit(jb, 0x33000000U | ((uint32_t)JR_T0 << 5) | JR_FLAGS);
                handled = 1;
            } else if (op2 >= 0x80u && op2 <= 0x8Fu && !op16 && !f2 && !f3) {
                uint32_t rel = 0;
                if (!xc_u32(&xc, &rel)) {
                    uint64_t tgt = xc_rip(&xc) + (uint64_t)(int64_t)(int32_t)rel, fall = xc_rip(&xc);
                    if (was_fused) {
                        int tk = 0, fk = 0;
                        uint32_t tp = w62_jit_target_kills_flags(tgt, start_rip, exec_lo, exec_hi, snap, snap_len, entry_kills, &tk);
                        uint32_t fp = w62_jit_target_kills_flags(fall, start_rip, exec_lo, exec_hi, snap, snap_len, entry_kills, &fk);
                        em_jcc_fused(jb, op2 & 0x0fu, tgt, start_rip, fall, self_loop_out, exits, &n_exits, &fuse, tp, fp, tk, fk);
                        if (tk || fk) elided_cnt++;
                        fuse.active = 0; flags_dirty = 0;
                    } else {
                        em_jcc(jb, op2 & 0x0fu, tgt, start_rip, fall, self_loop_out, exits, &n_exits);
                    }
                    REC_MEM(0, 0, NULL); handled = 1; terminated = 1;
                }
            } else if (op2 >= 0xC8u && op2 <= 0xCFu && !op16 && !f2 && !f3) {
                uint8_t r = (op2 - 0xC8u) | ((rex & 1u) ? 8u : 0u); jb_chk(jb, r);
                jb_emit(jb, (is64 ? 0xDAC00C00U : 0x5AC00800U) | ((uint32_t)r << 5) | r);
                REC_MEM(0, 0, NULL); handled = 1;
            } else if ((op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) && !op16 && !f2 && !f3) {
                int is_s = (op2 == 0xBEu || op2 == 0xBFu); unsigned w = (op2 == 0xB6u || op2 == 0xBEu) ? 1u : 2u;
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); jb_chk(jb, m.reg);
                        if (is_s) em_load_sm(jb, m.reg, w, is64, jm);
                        else em_load_m(jb, m.reg, w, jm);
                        REC_MEM(1, (uint8_t)w, &m);
                    } else if (w == 1u && is_high8(m.rm, has_rex)) {
                        em_rd8(jb, JR_L0, m.rm, has_rex); jb_chk(jb, m.reg);
                        if (is_s) jb_emit(jb, (is64 ? 0x93401C00U : 0x13001C00U) | ((uint32_t)JR_L0 << 5) | m.reg);
                        else em_movr(jb, 0, m.reg, JR_L0);
                        REC_MEM(0, 0, NULL);
                    } else {
                        jb_chk(jb, m.reg); jb_chk(jb, m.rm);
                        uint32_t eop = is_s ? ((w == 1u) ? (is64 ? 0x93401C00U : 0x13001C00U) : (is64 ? 0x93403C00U : 0x13003C00U))
                                            : ((w == 1u) ? 0x53001C00U : 0x53003C00U);
                        jb_emit(jb, eop | ((uint32_t)m.rm << 5) | m.reg); REC_MEM(0, 0, NULL);
                    }
                    handled = 1;
                }
            } else if ((op2 == 0xBCu || op2 == 0xBDu) && !op16 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                /* BSF (0F BC) / BSR (0F BD) 32/64-bit */
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); REC_MEM(1, is64 ? 8u : 4u, &m); }
                else { em_movr(jb, is64, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                uint32_t br_nz = jb->len;
                jb_emit(jb, (is64 ? 0xB5000000U : 0x35000000U) | JR_L0); /* cbnz src, .nz */
                jb_emit(jb, 0x321A0273U); /* orr w19, w19, #0x40 (ZF=1) */
                uint32_t br_done = jb->len;
                jb_emit(jb, 0x14000000U); /* b .done */
                jb_patch19(jb, br_nz, (int32_t)jb->len - (int32_t)br_nz);
                em_imm64(jb, JR_T0, 0x40ULL);
                em_alu(jb, 0, 0x0A200000U, JR_FLAGS, JR_FLAGS, JR_T0); /* ZF=0 */
                jb_chk(jb, m.reg);
                if (op2 == 0xBCu) {
                    jb_emit(jb, (is64 ? 0xDAC00000U : 0x5AC00000U) | ((uint32_t)JR_L0 << 5) | JR_T0); /* rbit */
                    jb_emit(jb, (is64 ? 0xDAC01000U : 0x5AC01000U) | ((uint32_t)JR_T0 << 5) | m.reg); /* clz */
                } else {
                    jb_emit(jb, (is64 ? 0xDAC01000U : 0x5AC01000U) | ((uint32_t)JR_L0 << 5) | JR_T0); /* clz */
                    em_imm64(jb, JR_T1, is64 ? 63ULL : 31ULL);
                    em_alu(jb, is64, 0x4B000000U, m.reg, JR_T1, JR_T0);
                }
                jb->words[br_done] |= ((uint32_t)((int32_t)jb->len - (int32_t)br_done) & 0x03FFFFFFU);
                handled = 1;
            } else if (op2 >= 0x40u && op2 <= 0x4Fu && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    unsigned bytes = is64 ? 8u : op16 ? 2u : 4u;
                    uint8_t src = m.rm, dst = bytes == 2 ? JR_T0 : m.reg;
                    if (m.is_mem) { /* Even a false CMOV reads its source. */
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_load_m(jb, JR_L0, bytes, jm); src = JR_L0; REC_MEM(1, bytes, &m);
                    } else REC_MEM(0, 0, NULL);
                    int cc = x86_cc_to_arm64(op2 & 0x0fu);
                    if (was_fused && !m.is_mem && cc >= 0) {
                        if (flags_dirty) elided_cnt++;
                        fuse.active = 0;
                    } else {
                        em_cc(jb, op2 & 0x0fu); jb_emit(jb, 0x6B1F021FU); /* cmp w16,wzr */
                        cc = 1; /* NE */
                    }
                    jb_chk(jb, m.reg); jb_chk(jb, src);
                    jb_emit(jb, (is64 ? 0x9A800000U : 0x1A800000U) | ((uint32_t)m.reg << 16) |
                                ((uint32_t)cc << 12) | ((uint32_t)src << 5) | dst);
                    if (bytes == 2) em_wr16(jb, m.reg, dst);
                    handled = 1;
                }
            } else if (op2 >= 0x90u && op2 <= 0x9Fu && !op16 && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    if (was_fused && !m.is_mem && x86_cc_to_arm64(op2 & 0x0fu) >= 0) {
                        uint32_t arm_cc = (uint32_t)x86_cc_to_arm64(op2 & 0x0fu);
                        jb_emit(jb, 0x1A9F07E0U | ((arm_cc ^ 1u) << 12) | JR_T0); /* cset w16, arm_cc */
                        em_wr8(jb, m.rm, JR_T0, has_rex); REC_MEM(0, 0, NULL);
                        if (flags_dirty) elided_cnt++;
                        fuse.active = 0;
                    } else {
                        em_cc(jb, op2 & 0x0fu);
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_store_m(jb, JR_T0, 1u, jm); REC_MEM(2, 1u, &m); }
                        else { em_wr8(jb, m.rm, JR_T0, has_rex); REC_MEM(0, 0, NULL); }
                    }
                    handled = 1;
                }
            } else if (op2 == 0xAFu && !op16 && !f2 && !f3) {
                if (!xdec_rm(&xc, rex, seg, &m)) {
                    uint8_t rhs = m.rm;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); rhs = JR_L0; REC_MEM(1, is64 ? 8u : 4u, &m); }
                    else REC_MEM(0, 0, NULL);
                    em_imul(jb, is64, m.reg, m.reg, rhs, skip_flags, false); handled = 1;
                }
            } else if ((op2 == 0x10u || op2 == 0x11u || op2 == 0x28u || op2 == 0x29u ||
                        ((op2 == 0x6Fu || op2 == 0x7Fu) && (op16 || f3))) && !(f2 && f3)) {
                int is_st = (op2 == 0x11u || op2 == 0x29u || op2 == 0x7Fu);
                int is_ss = (op2 == 0x10u || op2 == 0x11u) && f3, is_sd = (op2 == 0x10u || op2 == 0x11u) && f2;
                if ((is_ss || is_sd || op2 == 0x6Fu || op2 == 0x7Fu || (!f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                    uint8_t xr = m.reg & 15u, xm = m.rm & 15u;
                    if (m.is_mem) {
                        uint8_t mw = is_ss ? 4u : is_sd ? 8u : 16u;
                        em_cur_rip(jb, insn_off);
                        if (is_ss || is_sd) {
                            em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                            if (is_st) em_fp_store_scalar(jb, xr, mw, jm);
                            else em_fp_load_scalar(jb, xr, mw, jm);
                        } else {
                            /* 128-bit XMM: keep regular LDR Q / STR Q (no Vector TSO). */
                            em_addr(jb, &m, xc_rip(&xc));
                            jb_emit(jb, (is_st ? 0x3D800000U : 0x3DC00000U) | ((uint32_t)JR_ADDR << 5) | xr);
                        }
                        REC_MEM(is_st ? 2 : 1, mw, &m);
                    } else {
                        uint8_t d = is_st ? xm : xr, s = is_st ? xr : xm;
                        if (is_ss) jb_emit(jb, 0x6E040400U | ((uint32_t)s << 5) | d);
                        else if (is_sd) jb_emit(jb, 0x6E080400U | ((uint32_t)s << 5) | d);
                        else jb_emit(jb, 0x4EA01C00U | ((uint32_t)s << 16) | ((uint32_t)s << 5) | d);
                        REC_MEM(0, 0, NULL);
                    }
                    handled = 1;
                }
            } else if (xpacked_ps(op2, op16, f2, f3)) {
                uint8_t pred = 0;
                if (xdec_ps(&xc, op2, rex, seg, &m, &pred)) {
                    uint8_t src = m.rm;
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc));
                        jb_emit(jb, 0x3DC00010U | (JR_ADDR << 5)); /* ldr q16,[addr] */
                        src = 16; REC_MEM(1, 16, &m);
                    } else REC_MEM(0, 0, NULL);
                    if (op2 == 0xd0 || (op16 && op2 == 0xc2)) {
                        em_packed_fp(jb, ((unsigned)op2 << 16) | ((unsigned)pred << 8) | m.reg,
                                     src, insn_off, &fp_refund[insns]);
                    } else if (op16) { /* MOVMSKPD: sign bits -> adjacent words -> bits 0,1. */
                        jb_emit(jb, 0x6F410410U | (src << 5)); /* ushr .2d,#63 */
                        jb_emit(jb, 0x0EA12A10U); /* xtn v16.2s,v16.2d */
                        jb_emit(jb, 0x6F611610U); /* usra .2d,#31 */
                        jb_emit(jb, 0x1E260200U | m.reg); /* fmov wD,s16 */
                    } else em_packed_ps(jb, op2, m.reg, src, pred);
                    handled = 1;
                }
            } else if (!f3 && ((!f2 && (op2 == 0x12u || op2 == 0x16u || op2 == 0x17u)) ||
                                (f2 && !op16 && op2 == 0x12u)) && !xdec_rm(&xc, rex, seg, &m) &&
                       (m.is_mem || (!op16 && op2 != 0x17u))) {
                if (op2 == 0x17u) { /* MOVHPD/MOVHPS */
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    jb_emit(jb, 0x4E183C15U | ((uint32_t)m.reg << 5)); /* umov x21,vD.d[1] */
                    em_store_m(jb, JR_L0, 8, jm); REC_MEM(2,8,&m);
                } else {
                    uint8_t src = m.rm & 15u;
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_fp_load_scalar(jb, 16u, 8u, jm); src = 16u; REC_MEM(1, 8u, &m);
                    } else REC_MEM(0, 0, NULL);
                    uint32_t ins = f2 ? 0x4E080400U : /* MOVDDUP */
                                       op2 == 0x16u ? 0x6E180400U : m.is_mem ? 0x6E080400U : 0x6E084400U;
                    jb_emit(jb, ins | ((uint32_t)src << 5) | m.reg);
                }
                handled = 1;
            } else if ((((op2 == 0x14u || op2 == 0x15u || (op2 >= 0x54u && op2 <= 0x57u)) && !f2 && !f3) ||
                        ((op2 == 0xDBu || op2 == 0xDFu || op2 == 0xEBu || op2 == 0xEFu) && op16 && !f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                else REC_MEM(0, 0, NULL);
                if (op2 == 0x14u || op2 == 0x15u) {
                    /* UNPCKL/HPS, UNPCKL/HPD -> ZIP1/2 .4s or .2d */
                    uint32_t zip = (op2 == 0x14u ? 0x4E803800U : 0x4E807800U) | ((uint32_t)op16 << 22);
                    jb_emit(jb, zip | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                } else if (op2 == 0x55u || op2 == 0xDFu) {
                    /* ANDNPS / PANDN: dst = (~dst) & src == ARM64 BIC dst, src, dst */
                    jb_emit(jb, 0x4E601C00U | ((uint32_t)xr << 16) | ((uint32_t)src << 5) | xr);
                } else {
                    uint32_t vop = (op2 == 0x57u || op2 == 0xEFu) ? 0x6E201C00U : (op2 == 0x54u || op2 == 0xDBu) ? 0x4E201C00U : 0x4EA01C00U;
                    jb_emit(jb, vop | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                }
                handled = 1;
            } else if (op2 == 0x5Au && !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                /* CVTSS2SD(F3), CVTSD2SS(F2), CVTPD2PS(66), CVTPS2PD(none) */
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off);
                    if (f3) { em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, 4u, jm); REC_MEM(1, 4u, &m); }
                    else if (f2 || !op16) { em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, 8u, jm); REC_MEM(1, 8u, &m); }
                    else { em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); REC_MEM(1, 16u, &m); }
                    src = 16u;
                } else REC_MEM(0, 0, NULL);
                if (f3) {
                    jb_emit(jb, 0x1E22C000U | ((uint32_t)src << 5) | 17u); /* fcvt d17, s_src */
                    jb_emit(jb, 0x6E080400U | (17u << 5) | xr);            /* ins v_xr.d[0], v17.d[0] */
                } else if (f2) {
                    jb_emit(jb, 0x1E624000U | ((uint32_t)src << 5) | 17u); /* fcvt s17, d_src */
                    jb_emit(jb, 0x6E040400U | (17u << 5) | xr);            /* ins v_xr.s[0], v17.s[0] */
                } else if (op16) {
                    jb_emit(jb, 0x0E616800U | ((uint32_t)src << 5) | xr);  /* fcvtn v_xr.2s, v_src.2d (zeroes hi64) */
                } else {
                    jb_emit(jb, 0x0E617800U | ((uint32_t)src << 5) | xr);  /* fcvtl v_xr.2d, v_src.2s */
                }
                handled = 1;
            } else if (op2 == 0x13 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m) && m.is_mem) {
                em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                em_fp_store_scalar(jb, m.reg, 8, jm); REC_MEM(2, 8, &m); handled = 1;
            } else if (xfp_unary(op2, op16, f2, f3) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t src = m.rm;
                if (m.is_mem) {
                    unsigned bytes = op2 == 0xe6 || f2 ? 8 : f3 ? 4 : 16;
                    em_cur_rip(jb, insn_off);
                    if (bytes == 16) {
                        em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00010U | (JR_ADDR << 5));
                    } else {
                        em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16, bytes, jm);
                    }
                    src = 16; REC_MEM(1, bytes, &m);
                } else REC_MEM(0, 0, NULL);
                em_fp_unary(jb, op2, op16 || f2, f2 || f3, is64, m.reg, src);
                handled = 1;
            } else if (op2 == 0x5Bu && !f2 && !(op16 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                else REC_MEM(0, 0, NULL);
                uint32_t regs = ((uint32_t)src << 5) | xr;
                if (!op16 && !f3) jb_emit(jb, 0x4E21D800U | regs); /* CVTDQ2PS: scvtf */
                else {
                    /* Mask before overwriting an aliased source. |x| < 2^31 excludes NaNs,
                     * infinities and overflow; exact -2^31 has the same bits as indefinite. */
                    jb_emit(jb, 0x4F0265F1U); /* movi v17.4s, #0x4f, lsl #24 */
                    jb_emit(jb, 0x6EA0EE31U | ((uint32_t)src << 16)); /* facgt v17.4s, v17.4s, src */
                    if (op16) {
                        /* CVTPS2DQ: select by MXCSR.RC without changing FPCR or NZCV. */
                        jb_emit(jb, 0xB9406390U); /* ldr w16, [x28, #0x60] */
                        jb_emit(jb, 0x377000D0U); /* tbnz w16, #14, +6 words */
                        jb_emit(jb, 0x37680070U); /* tbnz w16, #13, +3 words */
                        jb_emit(jb, 0x4E21A800U | regs); /* fcvtns */
                        jb_emit(jb, 0x14000007U);
                        jb_emit(jb, 0x4E21B800U | regs); /* fcvtms */
                        jb_emit(jb, 0x14000005U);
                        jb_emit(jb, 0x37680070U); /* tbnz w16, #13, +3 words */
                        jb_emit(jb, 0x4EA1A800U | regs); /* fcvtps */
                        jb_emit(jb, 0x14000002U);
                    }
                    jb_emit(jb, 0x4EA1B800U | regs); /* fcvtzs: CVTTPS2DQ or RC=3 */
                    jb_emit(jb, 0x4F046410U); /* movi v16.4s, #0x80, lsl #24 */
                    jb_emit(jb, 0x6EF11E00U | xr); /* bif dst.16b, v16.16b, v17.16b */
                }
                handled = 1;
            } else if (op2 == 0x2Au && (f2 || f3) && !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                /* CVTSI2SS (F3 0F 2A) / CVTSI2SD (F2 0F 2A) */
                uint8_t xr = m.reg & 15u, src = m.rm;
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); src = JR_L0; REC_MEM(1, is64 ? 8u : 4u, &m); }
                else REC_MEM(0, 0, NULL);
                jb_chk(jb, src);
                uint32_t sop = f2 ? (is64 ? 0x9E620000U : 0x1E620000U) : (is64 ? 0x9E220000U : 0x1E220000U);
                jb_emit(jb, sop | ((uint32_t)src << 5) | 16u);
                jb_emit(jb, (f2 ? 0x6E080400U : 0x6E040400U) | (16u << 5) | xr);
                handled = 1;
            } else if (op2 == 0x70u && ((op16 && !f2 && !f3) || (!op16 && (f2 != f3))) && !xdec_rm(&xc, rex, seg, &m)) {
                /* PSHUFD (66 0F 70), PSHUFLW (F2 0F 70), PSHUFHW (F3 0F 70) */
                uint8_t imm = 0;
                if (!xc_u8(&xc, &imm)) {
                    uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                    else REC_MEM(0, 0, NULL);
                    if (op16) {
                        for (uint32_t i = 0; i < 4u; ++i) {
                            uint32_t sl = (imm >> (2u * i)) & 3u;
                            uint32_t imm5 = (i << 3) | 4u, imm4 = sl << 2;
                            jb_emit(jb, 0x6E000400U | (imm5 << 16) | (imm4 << 11) | ((uint32_t)src << 5) | 17u);
                        }
                    } else {
                        jb_emit(jb, 0x4EA01C00U | ((uint32_t)src << 16) | ((uint32_t)src << 5) | 17u); /* mov v17, src */
                        uint32_t base = f3 ? 4u : 0u;
                        for (uint32_t i = 0; i < 4u; ++i) {
                            uint32_t sl = base + ((imm >> (2u * i)) & 3u);
                            uint32_t imm5 = ((base + i) << 2) | 2u, imm4 = sl << 1;
                            jb_emit(jb, 0x6E000400U | (imm5 << 16) | (imm4 << 11) | ((uint32_t)src << 5) | 17u);
                        }
                    }
                    jb_emit(jb, 0x4EA01C00U | (17u << 16) | (17u << 5) | xr);
                    handled = 1;
                }
            } else if (op2 == 0xC6u && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                /* SHUFPS (0F C6) / SHUFPD (66 0F C6) */
                uint8_t imm = 0;
                if (!xc_u8(&xc, &imm)) {
                    uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                    else REC_MEM(0, 0, NULL);
                    if (!op16) {
                        for (uint32_t i = 0; i < 4u; ++i) {
                            uint32_t sl = (imm >> (2u * i)) & 3u;
                            uint32_t imm5 = (i << 3) | 4u, imm4 = sl << 2;
                            uint8_t sreg = (i < 2u) ? xr : src;
                            jb_emit(jb, 0x6E000400U | (imm5 << 16) | (imm4 << 11) | ((uint32_t)sreg << 5) | 17u);
                        }
                    } else {
                        uint32_t sl0 = imm & 1u, sl1 = (imm >> 1) & 1u;
                        jb_emit(jb, 0x6E080400U | ((sl0 << 3) << 11) | ((uint32_t)xr << 5) | 17u);
                        jb_emit(jb, 0x6E180400U | ((sl1 << 3) << 11) | ((uint32_t)src << 5) | 17u);
                    }
                    jb_emit(jb, 0x4EA01C00U | (17u << 16) | (17u << 5) | xr);
                    handled = 1;
                }
            } else if ((op2 == 0x58u || op2 == 0x59u || op2 == 0x5Cu || op2 == 0x5Du || op2 == 0x5Eu || op2 == 0x5Fu) &&
                       !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                int sc = f2 || f3, dp = f2 || (!f3 && op16);
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off);
                    if (sc) { em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, dp ? 8u : 4u, jm); }
                    else { em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); }
                    src = 16u; REC_MEM(1, sc ? (dp ? 8u : 4u) : 16u, &m);
                } else REC_MEM(0, 0, NULL);
                uint32_t dpb = dp ? (1u << 22) : 0u;
                if (op2 == 0x5Du || op2 == 0x5Fu) {
                    /* Exact x86 MIN/MAX: (a < b ? a : b) / (a > b ? a : b), returning src on NaN or +/-0 eq. */
                    int is_max = (op2 == 0x5Fu);
                    if (sc) {
                        jb_emit(jb, (dp ? 0x1E602000U : 0x1E202000U) | ((uint32_t)src << 16) | ((uint32_t)xr << 5));
                        jb_emit(jb, (dp ? 0x1E600C00U : 0x1E200C00U) | ((uint32_t)src << 16) |
                                    ((is_max ? 12u : 4u) << 12) | ((uint32_t)xr << 5) | 17u);
                        jb_emit(jb, (dp ? 0x6E080400U : 0x6E040400U) | (17u << 5) | xr);
                    } else {
                        uint8_t lhs_v = is_max ? xr : src, rhs_v = is_max ? src : xr;
                        jb_emit(jb, (dp ? 0x6EE0E400U : 0x6EA0E400U) | ((uint32_t)rhs_v << 16) | ((uint32_t)lhs_v << 5) | 17u);
                        jb_emit(jb, 0x6E601C00U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 17u); /* bsl v17, xr, src */
                        jb_emit(jb, 0x4EA01C00U | (17u << 16) | (17u << 5) | xr);
                    }
                } else if (sc) {
                    uint32_t fop = (op2 == 0x58u) ? 0x1E202800U : (op2 == 0x5Cu) ? 0x1E203800U : (op2 == 0x59u) ? 0x1E200800U : 0x1E201800U;
                    jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 16u);
                    jb_emit(jb, (dp ? 0x6E080400U : 0x6E040400U) | (16u << 5) | xr);
                } else {
                    uint32_t fop = (op2 == 0x58u) ? 0x4E20D400U : (op2 == 0x5Cu) ? 0x4EA0D400U : (op2 == 0x59u) ? 0x6E20DC00U : 0x6E20FC00U;
                    jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                }
                handled = 1;
            } else if ((op2 == 0x2Eu || op2 == 0x2Fu) && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u; int dp = op16;
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, dp ? 8u : 4u, jm); src = 16u; REC_MEM(1, dp ? 8u : 4u, &m); }
                else REC_MEM(0, 0, NULL);
                jb_emit(jb, (dp ? 0x1E602000U : 0x1E202000U) | ((uint32_t)src << 16) | ((uint32_t)xr << 5));
                jb_emit(jb, 0xD53B4200U | JR_T0); jb_emit(jb, 0x52800040U | JR_FLAGS);
                em_ubfx64(jb, JR_L0, JR_T0, 28, 1); em_ubfx64(jb, JR_T1, JR_T0, 30, 1);
                em_alu(jb, 0, 0x2A000000U, JR_T1, JR_T1, JR_L0);
                jb_emit(jb, 0x2A001800U | ((uint32_t)JR_T1 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                jb_emit(jb, 0x2A000800U | ((uint32_t)JR_L0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                em_ubfx64(jb, JR_T1, JR_T0, 29, 1); jb_emit(jb, 0x52800020U | JR_T0);
                em_alu(jb, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0); em_alu(jb, 0, 0x2A000000U, JR_T1, JR_T1, JR_L0);
                em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T1);
                jb_emit(jb, 0xB9406790U); jb_emit(jb, 0x2A102A73U);
                handled = 1;
            } else if (((op2 == 0x6Eu && op16 && !f2 && !f3) || (op2 == 0x7Eu && (op16 || f3) && !f2) ||
                        (op2 == 0xD6u && op16 && !f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u;
                if (op2 == 0x6Eu) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, xr, is64 ? 8u : 4u, jm); REC_MEM(1, is64 ? 8u : 4u, &m); }
                    else { jb_chk(jb, m.rm); jb_emit(jb, (is64 ? 0x9E670000U : 0x1E270000U) | ((uint32_t)m.rm << 5) | xr); REC_MEM(0, 0, NULL); }
                    handled = 1;
                } else if (op2 == 0x7Eu && f3) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, xr, 8u, jm); REC_MEM(1, 8u, &m); }
                    else { jb_emit(jb, 0x9E660000U | ((uint32_t)(m.rm & 15u) << 5) | JR_T0); jb_emit(jb, 0x9E670000U | ((uint32_t)JR_T0 << 5) | xr); REC_MEM(0, 0, NULL); }
                    handled = 1;
                } else if (op2 == 0x7Eu && op16) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_store_scalar(jb, xr, is64 ? 8u : 4u, jm); REC_MEM(2, is64 ? 8u : 4u, &m); }
                    else { jb_chk(jb, m.rm); jb_emit(jb, (is64 ? 0x9E660000U : 0x1E260000U) | ((uint32_t)xr << 5) | m.rm); REC_MEM(0, 0, NULL); }
                    handled = 1;
                } else {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_store_scalar(jb, xr, 8u, jm); REC_MEM(2, 8u, &m); }
                    else { jb_emit(jb, 0x9E660000U | ((uint32_t)xr << 5) | JR_T0); jb_emit(jb, 0x9E670000U | ((uint32_t)JR_T0 << 5) | (m.rm & 15u)); REC_MEM(0, 0, NULL); }
                    handled = 1;
                }
            } else if (op16 && !f2 && !f3 &&
                       (op2 == 0xFCu || op2 == 0xFDu || op2 == 0xFEu || op2 == 0xD4u ||
                        op2 == 0xF8u || op2 == 0xF9u || op2 == 0xFAu || op2 == 0xFBu ||
                        op2 == 0x60u || op2 == 0x61u || op2 == 0x62u || op2 == 0x6Cu ||
                        op2 == 0x68u || op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Du ||
                        op2 == 0x74u || op2 == 0x75u || op2 == 0x76u ||
                        op2 == 0x64u || op2 == 0x65u || op2 == 0x66u ||
                        op2 == 0x63u || op2 == 0x67u || op2 == 0x6Bu || op2 == 0xF5u || op2 == 0xD5u ||
                        op2 == 0xE5u || xpacked_shift(op2) ||
                        op2 == 0xD8u || op2 == 0xDAu || op2 == 0xDEu || op2 == 0xEAu || op2 == 0xEEu) && !xdec_rm(&xc, rex, seg, &m)) {
                /* 128-bit integer NEON: PADD/PSUB, PUNPCKL/H, PCMPEQ/PCMPGT, PACK*, PMADDWD, PMIN/PMAX */
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                else REC_MEM(0, 0, NULL);
                if (op2 == 0x67u || op2 == 0x63u || op2 == 0x6Bu) {
                    /* PACKUSWB(67), PACKSSWB(63), PACKSSDW(6B) */
                    uint32_t op_lo = (op2 == 0x67u) ? 0x2E212800U : (op2 == 0x63u) ? 0x0E214800U : 0x0E614800U;
                    uint32_t op_hi = op_lo | 0x40000000U;
                    jb_emit(jb, op_lo | ((uint32_t)xr << 5) | 17u);
                    jb_emit(jb, op_hi | ((uint32_t)src << 5) | 17u);
                    jb_emit(jb, 0x4EA01C00U | (17u << 16) | (17u << 5) | xr);
                } else if (op2 == 0xD5u) {
                    jb_emit(jb, 0x4E609C00U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr); /* PMULLW: mul .8h */
                } else if (xpacked_shift(op2)) {
                    em_packed_shift(jb, op2, xr, src);
                } else if (op2 == 0xF5u || op2 == 0xE5u) {
                    /* PMADDWD: smull v17.4s + smull2 v19.4s + addp v_xr.4s, v17.4s, v19.4s */
                    jb_emit(jb, 0x0E60C000U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 17u);
                    jb_emit(jb, 0x4E60C000U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 19u);
                    if (op2 == 0xE5u) jb_emit(jb, 0x4E535A20U | xr); /* PMULHW: uzp2 .8h */
                    else jb_emit(jb, 0x4EA0BC00U | (19u << 16) | (17u << 5) | xr);
                } else if (op2 == 0xD8u || op2 == 0xDAu || op2 == 0xDEu || op2 == 0xEAu || op2 == 0xEEu) {
                    uint32_t mop = (op2 == 0xD8u) ? 0x6E202C00U : (op2 == 0xDAu) ? 0x6E206C00U : (op2 == 0xDEu) ? 0x6E206400U
                                 : (op2 == 0xEAu) ? 0x4E606C00U : 0x4E606400U;
                    jb_emit(jb, mop | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                } else {
                    uint32_t base_op = 0, sz = 0;
                    if (op2 == 0xFCu || op2 == 0xFDu || op2 == 0xFEu || op2 == 0xD4u) {
                        base_op = 0x4E208400U; sz = (op2 == 0xD4u) ? 3u : (op2 - 0xFCu);
                    } else if (op2 >= 0xF8u && op2 <= 0xFBu) {
                        base_op = 0x6E208400U; sz = op2 - 0xF8u;
                    } else if (op2 == 0x60u || op2 == 0x61u || op2 == 0x62u || op2 == 0x6Cu) {
                        base_op = 0x4E003800U; sz = (op2 == 0x6Cu) ? 3u : (op2 - 0x60u);
                    } else if (op2 == 0x68u || op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Du) {
                        base_op = 0x4E007800U; sz = (op2 == 0x6Du) ? 3u : (op2 - 0x68u);
                    } else if (op2 >= 0x74u && op2 <= 0x76u) {
                        base_op = 0x6E208C00U; sz = op2 - 0x74u;
                    } else {
                        base_op = 0x4E203400U; sz = op2 - 0x64u;
                    }
                    jb_emit(jb, base_op | (sz << 22) | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                }
                handled = 1;
            } else if (op16 && !f2 && !f3 && (op2 == 0x71u || op2 == 0x72u || op2 == 0x73u) &&
                       !xdec_rm(&xc, rex, seg, &m) && !m.is_mem) {
                /* PSLL/PSRL/PSRA imm8 (W/D/Q) and PSRLDQ/PSLLDQ */
                uint8_t sub = m.reg & 7u, xr = m.rm & 15u, imm = 0;
                if (!xc_u8(&xc, &imm)) {
                    if (op2 == 0x73u && (sub == 3u || sub == 7u)) {
                        jb_emit(jb, 0x6E201C00U | (16u << 16) | (16u << 5) | 16u); /* eor v16, v16, v16 */
                        if (imm >= 16u) jb_emit(jb, 0x6E201C00U | ((uint32_t)xr << 16) | ((uint32_t)xr << 5) | xr);
                        else if (imm > 0u) {
                            if (sub == 3u) jb_emit(jb, 0x6E000000U | (16u << 16) | ((uint32_t)imm << 11) | ((uint32_t)xr << 5) | xr);
                            else jb_emit(jb, 0x6E000000U | ((uint32_t)xr << 16) | ((uint32_t)(16u - imm) << 11) | (16u << 5) | xr);
                        }
                        REC_MEM(0, 0, NULL); handled = 1;
                    } else if (sub == 2u || sub == 6u || (sub == 4u && op2 != 0x73u)) {
                        unsigned ebits = (op2 == 0x71u) ? 16u : (op2 == 0x72u) ? 32u : 64u;
                        if (imm == 0u) { /* no-op */ }
                        else if (sub == 6u) {
                            if (imm >= ebits) jb_emit(jb, 0x6E201C00U | ((uint32_t)xr << 16) | ((uint32_t)xr << 5) | xr);
                            else jb_emit(jb, 0x4F005400U | ((uint32_t)(ebits + imm) << 16) | ((uint32_t)xr << 5) | xr);
                        } else if (sub == 2u) {
                            if (imm >= ebits) jb_emit(jb, 0x6E201C00U | ((uint32_t)xr << 16) | ((uint32_t)xr << 5) | xr);
                            else jb_emit(jb, 0x6F000400U | ((uint32_t)(2u * ebits - imm) << 16) | ((uint32_t)xr << 5) | xr);
                        } else {
                            unsigned cl = (imm >= ebits) ? (ebits - 1u) : imm;
                            jb_emit(jb, 0x4F000400U | ((uint32_t)(2u * ebits - cl) << 16) | ((uint32_t)xr << 5) | xr);
                        }
                        REC_MEM(0, 0, NULL); handled = 1;
                    }
                }
            } else if (op16 && !f2 && !f3 && op2 == 0xC5u && !xdec_rm(&xc, rex, seg, &m) && !m.is_mem) {
                /* PEXTRW r32, xmm, imm8: UMOV zero-extends the selected halfword. */
                uint8_t imm = 0;
                if (!xc_u8(&xc, &imm)) {
                    jb_chk(jb, m.reg);
                    jb_emit(jb, 0x0E023C00U | ((imm & 7u) << 18) | ((uint32_t)m.rm << 5) | m.reg);
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if (op16 && !f2 && !f3 && op2 == 0xC4u && !xdec_rm(&xc, rex, seg, &m)) {
                /* PINSRW xmm, r32/m16, imm8 */
                uint8_t imm = 0;
                if (!xc_u8(&xc, &imm)) {
                    uint8_t xr = m.reg & 15u, src = m.rm;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 2u, jm); src = JR_L0; REC_MEM(1, 2u, &m); }
                    else REC_MEM(0, 0, NULL);
                    jb_chk(jb, src);
                    uint32_t imm5 = (((uint32_t)imm & 7u) << 2) | 2u;
                    jb_emit(jb, 0x4E001C00U | (imm5 << 16) | ((uint32_t)src << 5) | xr);
                    handled = 1;
                }
            } else if (op16 && !f2 && !f3 && op2 == 0x38u) {
                /* SSSE3/SSE4.1/4.2 hot ops: PSHUFB(00), PCMPEQQ(29), PCMPGTQ(37), PMOVSX(20..25), PMOVZX(30..35), PMIN/PMAX(38..3F) */
                uint8_t op3 = 0;
                if (!xc_u8(&xc, &op3) &&
                    (op3 == 0x00u || op3 == 0x14u || op3 == 0x17u || op3 == 0x29u || op3 == 0x37u ||
                     (op3 >= 0x20u && op3 <= 0x25u) || (op3 >= 0x30u && op3 <= 0x35u) ||
                     (op3 >= 0x38u && op3 <= 0x40u)) && !xdec_rm(&xc, rex, seg, &m)) {
                    uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                    if ((op3 >= 0x20u && op3 <= 0x25u) || (op3 >= 0x30u && op3 <= 0x35u)) {
                        static const uint8_t mbytes[6] = { 8u, 4u, 2u, 8u, 4u, 8u };
                        unsigned k = op3 & 7u;
                        if (m.is_mem) {
                            em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                            if (mbytes[k] == 2u) {
                                em_load_m(jb, JR_L0, 2u, jm);
                                jb_emit(jb, 0x1E270000U | ((uint32_t)JR_L0 << 5) | 16u);
                            } else {
                                em_fp_load_scalar(jb, 16u, mbytes[k], jm);
                            }
                            src = 16u; REC_MEM(1, mbytes[k], &m);
                        } else REC_MEM(0, 0, NULL);
                        uint32_t ub = (op3 >= 0x30u) ? 0x20000000U : 0U;
                        if (k == 0u) {
                            jb_emit(jb, 0x0F08A400U | ub | ((uint32_t)src << 5) | xr);
                        } else if (k == 1u) {
                            jb_emit(jb, 0x0F08A400U | ub | ((uint32_t)src << 5) | 17u);
                            jb_emit(jb, 0x0F10A400U | ub | (17u << 5) | xr);
                        } else if (k == 2u) {
                            jb_emit(jb, 0x0F08A400U | ub | ((uint32_t)src << 5) | 17u);
                            jb_emit(jb, 0x0F10A400U | ub | (17u << 5) | 17u);
                            jb_emit(jb, 0x0F20A400U | ub | (17u << 5) | xr);
                        } else if (k == 3u) {
                            jb_emit(jb, 0x0F10A400U | ub | ((uint32_t)src << 5) | xr);
                        } else if (k == 4u) {
                            jb_emit(jb, 0x0F10A400U | ub | ((uint32_t)src << 5) | 17u);
                            jb_emit(jb, 0x0F20A400U | ub | (17u << 5) | xr);
                        } else {
                            jb_emit(jb, 0x0F20A400U | ub | ((uint32_t)src << 5) | xr);
                        }
                    } else {
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                        else REC_MEM(0, 0, NULL);
                        if (op3 == 0x14u) { /* BLENDVPS: capture XMM0 before writing even if d==0 */
                            jb_emit(jb, 0x4F210411U); /* sshr v17.4s,v0.4s,#31 */
                            jb_emit(jb, 0x6EB11C00U | ((uint32_t)src << 5) | xr); /* bit */
                        } else if (op3 == 0x00u) {
                            jb_emit(jb, 0x4F04E5F1U); /* movi v17.16b, #0x8f */
                            jb_emit(jb, 0x4E201C00U | (17u << 16) | ((uint32_t)src << 5) | 17u); /* and v17, src, #0x8f */
                            jb_emit(jb, 0x4E000000U | (17u << 16) | ((uint32_t)xr << 5) | xr);  /* tbl v_xr.16b, {v_xr.16b}, v17.16b */
                        } else if (op3 == 0x17u) {
                            em_ptest(jb, xr, src);
                        } else if (op3 == 0x29u) {
                            jb_emit(jb, 0x6EE08C00U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr); /* cmeq .2d */
                        } else if (op3 == 0x40u) {
                            jb_emit(jb, 0x4EA09C00U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr); /* PMULLD: mul .4s */
                        } else if (op3 == 0x37u) {
                            jb_emit(jb, 0x4EE03400U | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr); /* cmgt .2d */
                        } else {
                            /* PMINSB/SD/UW/UD (38..3B), PMAXSB/SD/UW/UD (3C..3F) */
                            unsigned k = op3 & 3u;
                            uint32_t sz = (k == 0u) ? 0u : (k == 2u) ? 1u : 2u;
                            uint32_t ub = (k >= 2u) ? (1u << 29) : 0u;
                            uint32_t ob = (op3 >= 0x3Cu) ? 0x6400U : 0x6C00U;
                            jb_emit(jb, 0x4E200000U | ub | (sz << 22) | ob | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                        }
                    }
                    handled = 1;
                }
            } else if (op16 && !f2 && !f3 && op2 == 0x3Au) {
                /* SSE4.1 hot ops: BLEND(0c-0e), PINSRB(20), PINSRD/Q(22), PEXTRB(14), PEXTRW(15), PEXTRD/Q(16) */
                uint8_t op3 = 0, imm = 0;
                if (!xc_u8(&xc, &op3) && (op3 == 8 || (op3 >= 0x0c && op3 <= 0x0e) || (op3 >= 0x20 && op3 <= 0x22) || (op3 >= 0x14u && op3 <= 0x16u)) &&
                    !xdec_rm(&xc, rex, seg, &m) && !xc_u8(&xc, &imm)) {
                    uint8_t xr = m.reg & 15u;
                    if (op3 == 0x21) { /* INSERTPS: m32 ignores imm[7:6], even when masked out. */
                        unsigned src = m.rm, lane = imm >> 6;
                        if (m.is_mem) {
                            em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                            em_fp_load_scalar(jb, 16, 4, jm); src = 16; lane = 0; REC_MEM(1, 4, &m);
                        } else REC_MEM(0, 0, NULL);
                        jb_emit(jb, 0x6E040400U | (((imm >> 4) & 3u) << 19) | (lane << 13) | (src << 5) | xr);
                        for (unsigned i = 0; i < 4; ++i) if (imm & (1u << i))
                            jb_emit(jb, 0x4E041FE0U | (i << 19) | xr); /* ins vD.s[i],wzr */
                        handled = 1;
                    } else if (op3 <= 0x0e) {
                        /* BLENDPS/PD, PBLENDW: copy selected lanes in place.
                         * Even mask zero must fetch the full memory operand. */
                        unsigned unit = op3 == 0x0d ? 8 : op3 == 0x0c ? 4 : 2;
                        uint8_t src = m.rm;
                        if (m.is_mem) {
                            em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc));
                            jb_emit(jb, 0x3DC00010U | (JR_ADDR << 5)); src = 16; REC_MEM(1, 16, &m);
                        } else REC_MEM(0, 0, NULL);
                        if (op3 == 8) { /* ROUNDPS */
                            em_packed_fp(jb, 0x080000u | ((unsigned)imm << 8) | xr, src, insn_off, &fp_refund[insns]);
                        } else for (unsigned k = 0; k < 16 / unit; ++k) if (imm & (1u << k)) {
                            jb_emit(jb, 0x6E000400U | (((2*k+1)*unit) << 16) | ((k*unit) << 11) | (src << 5) | xr);
                        }
                        handled = 1;
                    } else if (op3 == 0x20u || op3 == 0x22u) {
                        unsigned u = (op3 == 0x20u) ? 1u : (is64 ? 8u : 4u);
                        uint8_t src = m.rm;
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, u, jm); src = JR_L0; REC_MEM(1, (uint8_t)u, &m); }
                        else REC_MEM(0, 0, NULL);
                        jb_chk(jb, src);
                        uint32_t imm5 = (u == 1u) ? ((((uint32_t)imm & 15u) << 1) | 1u)
                                      : (u == 4u) ? ((((uint32_t)imm & 3u) << 3) | 4u)
                                                  : ((((uint32_t)imm & 1u) << 4) | 8u);
                        jb_emit(jb, 0x4E001C00U | (imm5 << 16) | ((uint32_t)src << 5) | xr);
                        handled = 1;
                    } else {
                        unsigned u = (op3 == 0x14u) ? 1u : (op3 == 0x15u) ? 2u : (is64 ? 8u : 4u);
                        uint32_t imm5 = (u == 1u) ? ((((uint32_t)imm & 15u) << 1) | 1u)
                                      : (u == 2u) ? ((((uint32_t)imm & 7u) << 2) | 2u)
                                      : (u == 4u) ? ((((uint32_t)imm & 3u) << 3) | 4u)
                                                  : ((((uint32_t)imm & 1u) << 4) | 8u);
                        uint32_t uop = (u == 8u) ? 0x4E003C00U : 0x0E003C00U;
                        if (m.is_mem) {
                            em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                            jb_emit(jb, uop | (imm5 << 16) | ((uint32_t)xr << 5) | JR_L0);
                            em_store_m(jb, JR_L0, u, jm); REC_MEM(2, (uint8_t)u, &m);
                        } else {
                            jb_chk(jb, m.rm);
                            jb_emit(jb, uop | (imm5 << 16) | ((uint32_t)xr << 5) | m.rm);
                            REC_MEM(0, 0, NULL);
                        }
                        handled = 1;
                    }
                }
            }
        } else if (op == 0x90u && !(rex & 1u) && !f2 && (op16 || f3)) {
            if (f3) jb_emit(jb, 0xD503203FU); /* PAUSE -> ARM64 YIELD */
            REC_MEM(0, 0, NULL); handled = 1;
        } else if (op == 0x98 && !f2 && !f3) {
            if (is64) jb_emit(jb, 0x93407C00U); /* sxtw x0,w0 */
            else if (!op16) jb_emit(jb, 0x13003C00U); /* sxth w0,w0 */
            else { jb_emit(jb, 0x13001C10U); em_wr16(jb, 0, JR_T0); }
            REC_MEM(0, 0, NULL); handled = 1;
        } else if (op16 && !is64 && !f2 && !f3) {
            if (op == 0xc1 || op == 0xd1 || op == 0xd3) {
                uint8_t raw;
                if (xshift16(&xc, op, rex, seg, &m, &raw)) {
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_load_m(jb, JR_L1, 2, jm); REC_MEM(3, 2, &m);
                    } else { em_rd16(jb, JR_L1, m.rm); REC_MEM(0, 0, NULL); }
                    em_shift16(jb, &m, jm, op == 0xd3, raw); handled = 1;
                }
            } else if (op >= 0xB8u && op <= 0xBFu) {
                uint8_t r = (op - 0xB8u) | ((rex & 1u) ? 8u : 0u); uint16_t v = 0;
                if (!xc_u16(&xc, &v)) { em_imm64(jb, JR_L0, v); em_wr16(jb, r, JR_L0); REC_MEM(0, 0, NULL); handled = 1; }
            } else if (op == 0xC7u && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) == 0u) {
                uint16_t v = 0;
                if (!xc_u16(&xc, &v)) {
                    em_imm64(jb, JR_L0, v);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_store_m(jb, JR_L0, 2u, jm); REC_MEM(2, 2u, &m); }
                    else { em_wr16(jb, m.rm, JR_L0); REC_MEM(0, 0, NULL); }
                    handled = 1;
                }
            } else if ((op == 0x89u || op == 0x8Bu) && !xdec_rm(&xc, rex, seg, &m)) {
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    if (op == 0x89u) { em_store_m(jb, m.reg, 2u, jm); REC_MEM(2, 2u, &m); }
                    else { em_load_m(jb, JR_L0, 2u, jm); em_wr16(jb, m.reg, JR_L0); REC_MEM(1, 2u, &m); }
                } else {
                    uint8_t d = (op == 0x89u) ? m.rm : m.reg, s = (op == 0x89u) ? m.reg : m.rm;
                    em_wr16(jb, d, s); REC_MEM(0, 0, NULL);
                }
                handled = 1;
            } else if ((op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu || op == 0x11u || op == 0x13u ||
                        op == 0x19u || op == 0x1Bu || op == 0x21u || op == 0x23u || op == 0x29u || op == 0x2Bu ||
                        op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = op >> 3; int rd = (op & 2u) != 0, ms = (m.is_mem && !rd && alu != 7u);
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, rd ? JR_L1 : JR_L0, 2u, jm);
                    em_rd16(jb, rd ? JR_L0 : JR_L1, m.reg); REC_MEM(ms ? 3 : 1, 2u, &m);
                } else {
                    em_rd16(jb, JR_L0, rd ? m.reg : m.rm); em_rd16(jb, JR_L1, rd ? m.rm : m.reg); REC_MEM(0, 0, NULL);
                }
                em_alu16_core(jb, alu, rd ? m.reg : m.rm, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
            } else if (op == 0x05u || op == 0x0Du || op == 0x15u || op == 0x1Du ||
                       op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du) {
                uint16_t v = 0;
                if (!xc_u16(&xc, &v)) {
                    em_rd16(jb, JR_L0, 0u); em_imm64(jb, JR_L1, v);
                    em_alu16_core(jb, op >> 3, 0u, 0, jm, skip_flags, fuse_mode, &fuse); REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if ((op == 0x81u || op == 0x83u) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = m.reg & 7u; uint16_t imm = 0; int ok = 0;
                if (op == 0x83u) { uint8_t v = 0; ok = !xc_u8(&xc, &v); imm = (uint16_t)(int16_t)(int8_t)v; }
                else { ok = !xc_u16(&xc, &imm); }
                if (ok) {
                    int ms = (m.is_mem && alu != 7u);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 2u, jm); REC_MEM(ms ? 3 : 1, 2u, &m); }
                    else { em_rd16(jb, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                    em_imm64(jb, JR_L1, imm); em_alu16_core(jb, alu, m.rm, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
                }
            } else if (op == 0x85u && !xdec_rm(&xc, rex, seg, &m)) {
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 2u, jm); REC_MEM(1, 2u, &m); }
                else { em_rd16(jb, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                if (!skip_flags || fuse_mode) { em_rd16(jb, JR_L1, m.reg); em_test_core(jb, 16u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                handled = 1;
            } else if (op == 0xA9u) {
                uint16_t v = 0;
                if (!xc_u16(&xc, &v)) {
                    if (!skip_flags || fuse_mode) { em_rd16(jb, JR_L0, 0u); em_imm64(jb, JR_L1, v); em_test_core(jb, 16u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if (op == 0xFFu && !xdec_rm(&xc, rex, seg, &m)) {
                /* 16-bit INC/DEC r/m16 (66 FF /0, /1) */
                uint8_t sub = m.reg & 7u;
                if (sub == 0u || sub == 1u) {
                    int ms = m.is_mem;
                    if (ms) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 2u, jm); REC_MEM(3, 2u, &m); }
                    else { em_rd16(jb, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                    em_imm64(jb, JR_T0, 1ULL);
                    if (skip_flags) {
                        em_alu(jb, 0, (sub == 0u) ? 0x0B000000U : 0x4B000000U, JR_L0, JR_L0, JR_T0);
                        if (ms) em_store_m(jb, JR_L0, 2u, jm);
                        else em_wr16(jb, m.rm, JR_L0);
                    } else {
                        em_alu(jb, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_T0);
                        jb_emit(jb, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
                        jb_emit(jb, 0x53103C00U | ((uint32_t)JR_T0 << 5) | JR_T0);
                        em_alu(jb, 0, (sub == 0u) ? 0x2B000000U : 0x6B000000U, JR_L0, JR_L0, JR_T0);
                        jb_emit(jb, 0x53107C00U | ((uint32_t)JR_L0 << 5) | JR_L0);
                        if (ms) em_store_m(jb, JR_L0, 2u, jm);
                        else em_wr16(jb, m.rm, JR_L0);
                        em_flags(jb, 3, JR_L0, 1);
                    }
                    handled = 1;
                }
            } else if (op == 0xF7u && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t sub = m.reg & 7u;
                if (sub <= 1u) {
                    uint16_t v = 0;
                    if (!xc_u16(&xc, &v)) {
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 2u, jm); REC_MEM(1, 2u, &m); }
                        else { em_rd16(jb, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                        if (!skip_flags || fuse_mode) { em_imm64(jb, JR_L1, v); em_test_core(jb, 16u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                        handled = 1;
                    }
                }
            }
        } else if (!op16 && !f2 && !f3) {
            if (op == 0x90u && !(rex & 1u)) { REC_MEM(0, 0, NULL); handled = 1; }
            else if (op == 0xFEu && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) <= 1u) {
                /* INC/DEC r/m8. NZV from a left-justified byte, CF unchanged. */
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    em_load_m(jb, JR_L0, 1, jm); REC_MEM(3,1,&m);
                } else { em_rd8(jb, JR_L0, m.rm, has_rex); REC_MEM(0,0,NULL); }
                if (!skip_flags) em_movr(jb, 0, JR_TMP2, JR_L0); /* 1 has AF bit clear */
                jb_emit(jb, 0x53081EB5U); /* lsl w21,w21,#24 */
                em_imm64(jb, JR_L1, 1u << 24);
                em_alu(jb, 0, (m.reg & 1) ? 0x6B000000 : 0x2B000000, JR_L0, JR_L0, JR_L1);
                jb_emit(jb, 0x53187EB5U); /* lsr w21,w21,#24 */
                if (m.is_mem) em_store_m(jb, JR_L0, 1, jm);
                else em_wr8(jb, m.rm, JR_L0, has_rex);
                if (!skip_flags) em_flags(jb, 3, JR_L0, 1);
                handled = 1;
            }
            else if (op >= 0xB0u && op <= 0xB7u) {
                uint8_t r = (op - 0xB0u) | ((rex & 1u) ? 8u : 0u), v = 0;
                if (!xc_u8(&xc, &v)) {
                    em_imm64(jb, JR_L0, v); em_wr8(jb, r, JR_L0, has_rex);
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if (op == 0x04u || op == 0x0Cu || op == 0x14u || op == 0x1Cu ||
                       op == 0x24u || op == 0x2Cu || op == 0x34u || op == 0x3Cu) {
                uint8_t imm8 = 0;
                if (!xc_u8(&xc, &imm8)) {
                    em_rd8(jb, JR_L0, 0u, has_rex); em_imm64(jb, JR_L1, imm8);
                    em_alu8_core(jb, op >> 3, 0u, has_rex, 0, jm, skip_flags, fuse_mode, &fuse);
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if (op == 0xA8u) {
                uint8_t imm8 = 0;
                if (!xc_u8(&xc, &imm8)) {
                    if (!skip_flags || fuse_mode) { em_rd8(jb, JR_L0, 0u, has_rex); em_imm64(jb, JR_L1, imm8); em_test_core(jb, 8u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if ((op == 0x00u || op == 0x02u || op == 0x08u || op == 0x0Au || op == 0x10u || op == 0x12u ||
                        op == 0x18u || op == 0x1Au || op == 0x20u || op == 0x22u ||
                        op == 0x28u || op == 0x2Au || op == 0x30u || op == 0x32u || op == 0x38u || op == 0x3Au) &&
                       !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = op >> 3; int rd = (op & 2u) != 0, ms = (m.is_mem && !rd && alu != 7u);
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, rd ? JR_L1 : JR_L0, 1u, jm);
                    em_rd8(jb, rd ? JR_L0 : JR_L1, m.reg, has_rex); REC_MEM(ms ? 3 : 1, 1u, &m);
                } else {
                    em_rd8(jb, JR_L0, rd ? m.reg : m.rm, has_rex); em_rd8(jb, JR_L1, rd ? m.rm : m.reg, has_rex); REC_MEM(0, 0, NULL);
                }
                em_alu8_core(jb, alu, rd ? m.reg : m.rm, has_rex, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
            } else if (op >= 0x50u && op <= 0x57u) {
                uint8_t r = (op - 0x50u) | ((rex & 1u) ? 8u : 0u);
                em_cur_rip(jb, insn_off); jb_chk(jb, r); em_stack_store_m8(jb, r); jb_emit(jb, 0xD1002084U);
                REC_MEM(4, 8u, NULL); handled = 1;
            } else if (op >= 0x58u && op <= 0x5Fu) {
                uint8_t r = (op - 0x58u) | ((rex & 1u) ? 8u : 0u);
                struct jmem spm = { 4u, 0, true };
                em_cur_rip(jb, insn_off); em_load_m(jb, JR_L0, 8u, spm);
                if (r != 4u) jb_emit(jb, 0x91002084U);
                em_movr(jb, 1, r, JR_L0); REC_MEM(5, 8u, NULL); handled = 1;
            } else if (op == 0x6Au || op == 0x68u) {
                uint64_t imm = 0; int ok = 0;
                if (op == 0x6Au) { uint8_t v = 0; ok = !xc_u8(&xc, &v); imm = (uint64_t)(int64_t)(int8_t)v; }
                else { uint32_t v = 0; ok = !xc_u32(&xc, &v); imm = (uint64_t)(int64_t)(int32_t)v; }
                if (ok) { em_cur_rip(jb, insn_off); em_imm64(jb, JR_L0, imm); em_stack_store_m8(jb, JR_L0); jb_emit(jb, 0xD1002084U); REC_MEM(4, 8u, NULL); handled = 1; }
            } else if (op == 0xC9u) {
                struct jmem bpm = { 5u, 0, true };
                em_cur_rip(jb, insn_off); em_load_m(jb, JR_L0, 8u, bpm); jb_emit(jb, 0x910020A4U); em_movr(jb, 1, 5u, JR_L0);
                REC_MEM(6, 8u, NULL); handled = 1;
            }
            else if (op == 0x99u) { jb_emit(jb, (is64 ? 0x937FFC00U : 0x131F7C00U) | 2u); REC_MEM(0, 0, NULL); handled = 1; }
            else if (op >= 0xB8u && op <= 0xBFu) {
                uint8_t r = (op - 0xB8u) | ((rex & 1u) ? 8u : 0u); uint64_t imm = 0; int ok = 0;
                if (is64) ok = !xc_u64(&xc, &imm); else { uint32_t v = 0; ok = !xc_u32(&xc, &v); imm = v; }
                if (ok) { em_imm64(jb, r, imm); REC_MEM(0, 0, NULL); handled = 1; }
            } else if ((op == 0xC6u || op == 0xC7u) && !xdec_rm(&xc, rex, seg, &m) && (m.reg & 7u) == 0u) {
                if (op == 0xC6u) {
                    uint8_t v = 0;
                    if (!xc_u8(&xc, &v)) {
                        em_imm64(jb, JR_L0, v);
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_store_m(jb, JR_L0, 1u, jm); REC_MEM(2, 1u, &m); }
                        else { em_wr8(jb, m.rm, JR_L0, has_rex); REC_MEM(0, 0, NULL); }
                        handled = 1;
                    }
                } else {
                    uint32_t v = 0;
                    if (!xc_u32(&xc, &v)) {
                        uint64_t imm = is64 ? (uint64_t)(int64_t)(int32_t)v : (uint64_t)v;
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_imm64(jb, JR_L0, imm); em_store_m(jb, JR_L0, is64 ? 8u : 4u, jm); REC_MEM(2, is64 ? 8u : 4u, &m); }
                        else { em_imm64(jb, m.rm, imm); REC_MEM(0, 0, NULL); }
                        handled = 1;
                    }
                }
            } else if ((op == 0x88u || op == 0x8Au) && !xdec_rm(&xc, rex, seg, &m)) {
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    if (op == 0x88u) {
                        if (is_high8(m.reg, has_rex)) { em_rd8(jb, JR_L0, m.reg, has_rex); em_store_m(jb, JR_L0, 1u, jm); }
                        else em_store_m(jb, m.reg, 1u, jm);
                        REC_MEM(2, 1u, &m);
                    } else {
                        em_load_m(jb, JR_L0, 1u, jm); em_wr8(jb, m.reg, JR_L0, has_rex); REC_MEM(1, 1u, &m);
                    }
                } else {
                    uint8_t d = (op == 0x88u) ? m.rm : m.reg, s = (op == 0x88u) ? m.reg : m.rm;
                    em_rd8(jb, JR_L0, s, has_rex); em_wr8(jb, d, JR_L0, has_rex); REC_MEM(0, 0, NULL);
                }
                handled = 1;
            } else if ((op == 0x89u || op == 0x8Bu || op == 0x8Du || op == 0x63u) && !xdec_rm(&xc, rex, seg, &m)) {
                if (op == 0x8Du) { if (m.is_mem) { em_addr(jb, &m, xc_rip(&xc)); em_movr(jb, is64, m.reg, JR_ADDR); REC_MEM(0, 0, NULL); handled = 1; } }
                else if (op == 0x63u) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_sm(jb, m.reg, 4u, is64, jm); REC_MEM(1, 4u, &m); }
                    else { jb_chk(jb, m.reg); jb_chk(jb, m.rm); if (is64) jb_emit(jb, 0x93407C00U | ((uint32_t)m.rm << 5) | m.reg); else em_movr(jb, 0, m.reg, m.rm); REC_MEM(0, 0, NULL); }
                    handled = 1;
                } else if (!m.is_mem) { em_movr(jb, is64, op == 0x89u ? m.rm : m.reg, op == 0x89u ? m.reg : m.rm); REC_MEM(0, 0, NULL); handled = 1; }
                else {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    if (op == 0x89u) { em_store_m(jb, m.reg, is64 ? 8u : 4u, jm); REC_MEM(2, is64 ? 8u : 4u, &m); }
                    else { em_load_m(jb, m.reg, is64 ? 8u : 4u, jm); REC_MEM(1, is64 ? 8u : 4u, &m); }
                    handled = 1;
                }
            } else if ((op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu || op == 0x11u || op == 0x13u ||
                        op == 0x19u || op == 0x1Bu || op == 0x21u || op == 0x23u ||
                        op == 0x29u || op == 0x2Bu || op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) &&
                       !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = op >> 3; int rd = (op & 2u) != 0, ms = (m.is_mem && !rd && alu != 7u);
                uint8_t lhs = rd ? m.reg : m.rm, rhs = rd ? m.rm : m.reg;
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm);
                    if (rd) rhs = JR_L0; else lhs = JR_L0;
                    REC_MEM(ms ? 3 : 1, is64 ? 8u : 4u, &m);
                } else REC_MEM(0, 0, NULL);
                em_alu_core(jb, is64, alu, lhs, lhs, rhs, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
            } else if (op == 0x05u || op == 0x0Du || op == 0x15u || op == 0x1Du ||
                       op == 0x25u || op == 0x2Du || op == 0x35u || op == 0x3Du) {
                uint32_t v = 0;
                if (!xc_u32(&xc, &v)) { em_imm64(jb, JR_L0, (uint64_t)(int64_t)(int32_t)v); em_alu_core(jb, is64, op >> 3, 0u, 0u, JR_L0, 0, jm, skip_flags, fuse_mode, &fuse); REC_MEM(0, 0, NULL); handled = 1; }
            } else if ((op == 0x81u || op == 0x83u) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = m.reg & 7u; uint64_t imm = 0; int ok = 0;
                if (op == 0x83u) { uint8_t v = 0; ok = !xc_u8(&xc, &v); imm = (uint64_t)(int64_t)(int8_t)v; }
                else { uint32_t v = 0; ok = !xc_u32(&xc, &v); imm = (uint64_t)(int64_t)(int32_t)v; }
                if (ok) {
                    em_imm64(jb, JR_L1, imm); uint8_t lhs = m.rm; int ms = (m.is_mem && alu != 7u);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); lhs = JR_L0; REC_MEM(ms ? 3 : 1, is64 ? 8u : 4u, &m); }
                    else REC_MEM(0, 0, NULL);
                    em_alu_core(jb, is64, alu, lhs, lhs, JR_L1, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
                }
            } else if (op == 0x80u && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t alu = m.reg & 7u, imm8 = 0;
                if (!xc_u8(&xc, &imm8)) {
                    int ms = (m.is_mem && alu != 7u);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 1u, jm); REC_MEM(ms ? 3 : 1, 1u, &m); }
                    else { em_rd8(jb, JR_L0, m.rm, has_rex); REC_MEM(0, 0, NULL); }
                    em_imm64(jb, JR_L1, imm8); em_alu8_core(jb, alu, m.rm, has_rex, ms, jm, skip_flags, fuse_mode, &fuse); handled = 1;
                }
            } else if (op == 0xA9u) {
                uint32_t v = 0;
                if (!xc_u32(&xc, &v)) {
                    if (!skip_flags || fuse_mode) { em_imm64(jb, JR_L0, (uint64_t)(int64_t)(int32_t)v); em_test_core(jb, is64 ? 64u : 32u, 0u, JR_L0, skip_flags, fuse_mode, &fuse); }
                    REC_MEM(0, 0, NULL); handled = 1;
                }
            } else if ((op == 0x84u || op == 0x85u) && !xdec_rm(&xc, rex, seg, &m)) {
                if (op == 0x85u) {
                    uint8_t lhs = m.rm;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); lhs = JR_L0; REC_MEM(1, is64 ? 8u : 4u, &m); }
                    else REC_MEM(0, 0, NULL);
                    em_test_core(jb, is64 ? 64u : 32u, lhs, m.reg, skip_flags, fuse_mode, &fuse);
                    handled = 1;
                } else {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 1u, jm); REC_MEM(1, 1u, &m); }
                    else { em_rd8(jb, JR_L0, m.rm, has_rex); REC_MEM(0, 0, NULL); }
                    if (!skip_flags || fuse_mode) { em_rd8(jb, JR_L1, m.reg, has_rex); em_test_core(jb, 8u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                    handled = 1;
                }
            } else if ((op == 0xF6u || op == 0xF7u) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t sub = m.reg & 7u;
                if (op == 0xF6u && sub <= 1u) {
                    uint8_t imm8 = 0;
                    if (!xc_u8(&xc, &imm8)) {
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 1u, jm); REC_MEM(1, 1u, &m); }
                        else { em_rd8(jb, JR_L0, m.rm, has_rex); REC_MEM(0, 0, NULL); }
                        if (!skip_flags || fuse_mode) { em_imm64(jb, JR_L1, imm8); em_test_core(jb, 8u, JR_L0, JR_L1, skip_flags, fuse_mode, &fuse); }
                        handled = 1;
                    }
                } else if (op == 0xF6u && (sub == 2u || sub == 3u)) {
                    /* NOT r/m8 (F6 /2) & NEG r/m8 (F6 /3) */
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, 1u, jm); REC_MEM(3, 1u, &m); }
                    else { em_rd8(jb, JR_L0, m.rm, has_rex); REC_MEM(0, 0, NULL); }
                    if (sub == 2u) {
                        em_alu(jb, 0, 0x2A200000U, JR_L0, JR_ZR, JR_L0);
                        if (m.is_mem) em_store_m(jb, JR_L0, 1u, jm);
                        else em_wr8(jb, m.rm, JR_L0, has_rex);
                    } else {
                        em_movr(jb, 0, JR_L1, JR_L0); em_imm64(jb, JR_L0, 0ULL);
                        em_alu8_core(jb, 5u, m.rm, has_rex, m.is_mem, jm, skip_flags, 0, &fuse);
                    }
                    handled = 1;
                } else if (op == 0xF7u && sub <= 1u) {
                    uint32_t v = 0;
                    if (!xc_u32(&xc, &v)) {
                        uint8_t lhs = m.rm;
                        if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); lhs = JR_L0; REC_MEM(1, is64 ? 8u : 4u, &m); }
                        else REC_MEM(0, 0, NULL);
                        if (!skip_flags || fuse_mode) { em_imm64(jb, JR_L1, (uint64_t)(int64_t)(int32_t)v); em_test_core(jb, is64 ? 64u : 32u, lhs, JR_L1, skip_flags, fuse_mode, &fuse); }
                        handled = 1;
                    }
                } else if (op == 0xF7u && !m.is_mem && (sub == 2u || sub == 3u)) {
                    if (sub == 2u) em_alu(jb, is64, 0x2A200000U, m.rm, JR_ZR, m.rm);
                    else if (skip_flags) em_alu(jb, is64, 0x4B000000U, m.rm, JR_ZR, m.rm);
                    else { em_movr(jb, 0, JR_TMP2, m.rm); em_alu(jb, is64, 0x6B000000U, m.rm, JR_ZR, m.rm); em_flags(jb, 1, m.rm, 1); }
                    REC_MEM(0, 0, NULL); handled = 1;
                } else if (op == 0xF7u && sub == 5u) {
                    uint8_t rhs = m.rm;
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_load_m(jb, JR_L0, is64 ? 8 : 4, jm); rhs = JR_L0;
                        REC_MEM(1, is64 ? 8 : 4, &m);
                    } else REC_MEM(0, 0, NULL);
                    em_imul(jb, is64, 0, 0, rhs, 0, true); handled = 1;
                } else if (op == 0xF7u && sub >= 6u) {
                    em_div(jb, is64, sub == 7u, &m, insn_off, xc_rip(&xc), exits, &n_exits);
                    REC_MEM(m.is_mem, is64 ? 8u : 4u, &m); handled = terminated = 1;
                }
            } else if ((op == 0x6Bu || op == 0x69u) && !xdec_rm(&xc, rex, seg, &m)) {
                uint64_t imm = 0; int ok = 0;
                if (op == 0x6Bu) { uint8_t v = 0; ok = !xc_u8(&xc, &v); imm = (uint64_t)(int64_t)(int8_t)v; }
                else { uint32_t v = 0; ok = !xc_u32(&xc, &v); imm = (uint64_t)(int64_t)(int32_t)v; }
                if (ok) {
                    uint8_t lhs = m.rm;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm); lhs = JR_L0; REC_MEM(1, is64 ? 8u : 4u, &m); }
                    else REC_MEM(0, 0, NULL);
                    em_imm64(jb, JR_TMP2, imm); em_imul(jb, is64, m.reg, lhs, JR_TMP2, skip_flags, false); handled = 1;
                }
            } else if ((op == 0xC0u || op == 0xD0u) && !xdec_rm(&xc, rex, seg, &m)) {
                /* 8-bit shifts SHL/SHR/SAR r/m8, imm8 (C0 /4,/5,/7) and 1 (D0) */
                uint8_t sub = m.reg & 7u, raw = 1u;
                if ((op == 0xD0u || !xc_u8(&xc, &raw)) && (sub == 4u || sub == 5u || sub == 7u)) {
                    unsigned cnt = raw & 31u;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L1, 1u, jm); REC_MEM(cnt ? 3 : 1, 1u, &m); }
                    else { em_rd8(jb, JR_L1, m.rm, has_rex); REC_MEM(0, 0, NULL); }
                    if (cnt > 0u) {
                        if (sub == 7u) jb_emit(jb, 0x13001C00U | ((uint32_t)JR_L1 << 5) | JR_L1); /* sxtb */
                        em_imm64(jb, JR_L0, cnt);
                        uint32_t sop = (sub == 4u) ? 0x1AC02000U : (sub == 5u) ? 0x1AC02400U : 0x1AC02800U;
                        em_alu(jb, 0, sop, JR_TMP2, JR_L1, JR_L0);
                        jb_emit(jb, 0x53001C00U | ((uint32_t)JR_TMP2 << 5) | JR_TMP2); /* uxtb res */
                        if (m.is_mem) em_store_m(jb, JR_TMP2, 1u, jm);
                        else em_wr8(jb, m.rm, JR_TMP2, has_rex);
                        if (!skip_flags) {
                            jb_emit(jb, 0x53081C00U | ((uint32_t)JR_TMP2 << 5) | JR_T0); /* lsl #24 for SF/ZF */
                            em_alu(jb, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
                            em_flags(jb, 2, JR_TMP2, 0);
                            if (cnt <= 8u) {
                                em_ubfx64(jb, JR_T0, JR_L1, (sub == 4u) ? (8u - cnt) : (cnt - 1u), 1u);
                                em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
                                if (cnt == 1u && sub != 7u) {
                                    if (sub == 4u) { em_ubfx64(jb, JR_T1, JR_TMP2, 7u, 1u); em_alu(jb, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1); }
                                    else em_ubfx64(jb, JR_T0, JR_L1, 7u, 1u);
                                    jb_emit(jb, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                                }
                            } else if (sub == 7u) {
                                em_ubfx64(jb, JR_T0, JR_L1, 7u, 1u);
                                em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
                            }
                        }
                    }
                    handled = 1;
                }
            } else if ((op == 0xC1u || op == 0xD1u || op == 0xD3u) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t sub = m.reg & 7u, raw = 1u;
                if ((op != 0xC1u || !xc_u8(&xc, &raw)) && (sub == 0u || sub == 1u || sub == 4u || sub == 5u || sub == 7u)) {
                    unsigned bits = is64 ? 64u : 32u;
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L1, is64 ? 8u : 4u, jm); REC_MEM(3, is64 ? 8u : 4u, &m); }
                    else { em_movr(jb, is64, JR_L1, m.rm); REC_MEM(0, 0, NULL); }
                    if (op == 0xD3u) {
                        jb_emit(jb, (is64 ? 0x12001420U : 0x12001020U) | JR_L0); /* and w11, w1(RCX), #(bits-1) */
                        uint32_t br_zero = jb->len;
                        jb_emit(jb, 0x34000000U | JR_L0); /* cbz w11, .skip (no flags modified) */
                        if (sub == 0u || sub == 1u) {
                            if (sub == 0u) {
                                em_imm64(jb, JR_T0, bits);
                                em_alu(jb, 0, 0x4B000000U, JR_T0, JR_T0, JR_L0);
                                em_alu(jb, is64, 0x1AC02C00U, JR_TMP2, JR_L1, JR_T0); /* rorv(orig, bits-cnt) = rol */
                            } else {
                                em_alu(jb, is64, 0x1AC02C00U, JR_TMP2, JR_L1, JR_L0); /* rorv */
                            }
                            if (m.is_mem) em_store_m(jb, JR_TMP2, is64 ? 8u : 4u, jm);
                            else em_movr(jb, is64, m.rm, JR_TMP2);
                            em_ubfx64(jb, JR_T0, JR_TMP2, (sub == 0u) ? 0u : (bits - 1u), 1u); /* CF */
                            jb_emit(jb, 0x33000000U | ((uint32_t)JR_T0 << 5) | JR_FLAGS); /* bfi w19, w16, #0, #1 */
                            jb_emit(jb, 0x7100041FU | ((uint32_t)JR_L0 << 5)); /* cmp w11, #1 */
                            uint32_t br_noof = jb->len;
                            jb_emit(jb, 0x54000001U); /* b.ne .done */
                            em_ubfx64(jb, JR_T1, JR_TMP2, (sub == 0u) ? (bits - 1u) : (bits - 2u), 1u);
                            em_alu(jb, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0); /* OF = MSB(res)^CF or MSB^MSB-1 */
                            jb_emit(jb, 0x33150000U | ((uint32_t)JR_T1 << 5) | JR_FLAGS); /* bfi w19, w17, #11, #1 */
                            jb_patch19(jb, br_noof, (int32_t)jb->len - (int32_t)br_noof);
                        } else {
                            uint32_t sop = (sub == 4u) ? 0x1AC02000U : (sub == 5u) ? 0x1AC02400U : 0x1AC02800U;
                            em_alu(jb, is64, sop, JR_TMP2, JR_L1, JR_L0);
                            if (m.is_mem) em_store_m(jb, JR_TMP2, is64 ? 8u : 4u, jm);
                            else em_movr(jb, is64, m.rm, JR_TMP2);
                            if (!skip_flags) {
                                em_alu(jb, is64, 0x6A000000U, JR_ZR, JR_TMP2, JR_TMP2);
                                em_flags(jb, 2, JR_TMP2, 0);
                                if (sub == 4u) {
                                    em_imm64(jb, JR_T0, bits); em_alu(jb, 0, 0x4B000000U, JR_T0, JR_T0, JR_L0);
                                } else {
                                    jb_emit(jb, 0x51000400U | ((uint32_t)JR_L0 << 5) | JR_T0); /* sub w16, w11, #1 */
                                }
                                em_alu(jb, is64, 0x1AC02400U, JR_T0, JR_L1, JR_T0); /* lsrv */
                                em_ubfx64(jb, JR_T0, JR_T0, 0u, 1u);
                                em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0); /* CF */
                                if (sub != 7u) {
                                    jb_emit(jb, 0x7100041FU | ((uint32_t)JR_L0 << 5)); /* cmp w11, #1 */
                                    uint32_t br_noof = jb->len;
                                    jb_emit(jb, 0x54000001U); /* b.ne .done */
                                    if (sub == 4u) { em_ubfx64(jb, JR_T1, JR_TMP2, bits - 1u, 1u); em_alu(jb, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1); }
                                    else em_ubfx64(jb, JR_T0, JR_L1, bits - 1u, 1u);
                                    jb_emit(jb, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                                    jb_patch19(jb, br_noof, (int32_t)jb->len - (int32_t)br_noof);
                                }
                            }
                        }
                        uint32_t br_end = jb->len;
                        if (!m.is_mem && !is64) jb_emit(jb, 0x14000000U); /* b .done */
                        jb_patch19(jb, br_zero, (int32_t)jb->len - (int32_t)br_zero);
                        if (!m.is_mem && !is64) {
                            em_movr(jb, 0, m.rm, m.rm); /* 32-bit zero-extend even when CL&31 == 0 */
                            jb->words[br_end] |= ((uint32_t)((int32_t)jb->len - (int32_t)br_end) & 0x03FFFFFFU);
                        }
                    } else {
                        unsigned cnt = raw & (bits - 1u);
                        if (!cnt) {
                            if (!m.is_mem && !is64) em_movr(jb, 0, m.rm, m.rm);
                        } else if (sub == 0u || sub == 1u) {
                            em_imm64(jb, JR_L0, (sub == 0u) ? (bits - cnt) : cnt);
                            em_alu(jb, is64, 0x1AC02C00U, JR_TMP2, JR_L1, JR_L0); /* rorv */
                            if (m.is_mem) em_store_m(jb, JR_TMP2, is64 ? 8u : 4u, jm);
                            else em_movr(jb, is64, m.rm, JR_TMP2);
                            em_ubfx64(jb, JR_T0, JR_TMP2, (sub == 0u) ? 0u : (bits - 1u), 1u);
                            jb_emit(jb, 0x33000000U | ((uint32_t)JR_T0 << 5) | JR_FLAGS);
                            if (cnt == 1u) {
                                em_ubfx64(jb, JR_T1, JR_TMP2, (sub == 0u) ? (bits - 1u) : (bits - 2u), 1u);
                                em_alu(jb, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0);
                                jb_emit(jb, 0x33150000U | ((uint32_t)JR_T1 << 5) | JR_FLAGS);
                            }
                        } else {
                            em_imm64(jb, JR_L0, cnt);
                            uint32_t sop = (sub == 4u) ? 0x1AC02000U : (sub == 5u) ? 0x1AC02400U : 0x1AC02800U;
                            em_alu(jb, is64, sop, JR_TMP2, JR_L1, JR_L0);
                            if (m.is_mem) em_store_m(jb, JR_TMP2, is64 ? 8u : 4u, jm);
                            else em_movr(jb, is64, m.rm, JR_TMP2);
                            if (!skip_flags) {
                                em_alu(jb, is64, 0x6A000000U, JR_ZR, JR_TMP2, JR_TMP2); em_flags(jb, 2, JR_TMP2, 0);
                                em_ubfx64(jb, JR_T0, JR_L1, (sub == 4u) ? (bits - cnt) : (cnt - 1u), 1u);
                                em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T0);
                                if (cnt == 1u && sub != 7u) {
                                    if (sub == 4u) { em_ubfx64(jb, JR_T1, JR_TMP2, bits - 1u, 1u); em_alu(jb, 0, 0x4A000000U, JR_T0, JR_T0, JR_T1); }
                                    else em_ubfx64(jb, JR_T0, JR_L1, bits - 1u, 1u);
                                    jb_emit(jb, 0x2A002C00U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                                }
                            }
                        }
                    }
                    handled = 1;
                }
            } else if (op == 0xFFu && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t sub = m.reg & 7u;
                if (sub == 0u || sub == 1u) {
                    em_imm64(jb, JR_T0, 1ULL);
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_L0, is64 ? 8u : 4u, jm);
                        if (skip_flags) {
                            em_alu(jb, is64, sub == 0u ? 0x0B000000U : 0x4B000000U, JR_L0, JR_L0, JR_T0);
                            em_store_m(jb, JR_L0, is64 ? 8u : 4u, jm);
                        } else {
                            em_alu(jb, 0, 0x4A000000U, JR_TMP2, JR_L0, JR_T0);
                            em_alu(jb, is64, sub == 0u ? 0x2B000000U : 0x6B000000U, JR_L0, JR_L0, JR_T0);
                            em_store_m(jb, JR_L0, is64 ? 8u : 4u, jm);
                            em_flags(jb, 3, JR_L0, 1);
                        }
                        REC_MEM(3, is64 ? 8u : 4u, &m);
                    } else {
                        if (skip_flags) {
                            em_alu(jb, is64, sub == 0u ? 0x0B000000U : 0x4B000000U, m.rm, m.rm, JR_T0);
                        } else {
                            em_alu(jb, 0, 0x4A000000U, JR_TMP2, m.rm, JR_T0);
                            em_alu(jb, is64, sub == 0u ? 0x2B000000U : 0x6B000000U, m.rm, m.rm, JR_T0);
                            em_flags(jb, 3, m.rm, 1);
                        }
                        REC_MEM(0, 0, NULL);
                    }
                    handled = 1;
                } else if (sub == 2u || sub == 4u) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_NEXT, 8u, jm); }
                    else em_movr(jb, 1, JR_NEXT, m.rm);
                    if (sub == 2u) { em_cur_rip(jb, insn_off); em_imm64(jb, JR_L0, xc_rip(&xc)); em_stack_store_m8(jb, JR_L0); jb_emit(jb, 0xD1002084U); }
                    jb_emit(jb, 0xD2C00031U); /* movz x17,#1,lsl #32: indirect */
                    em_dispatch(jb, false);
                    uint8_t mk = (m.is_mem && sub == 2u) ? 8u : m.is_mem ? 1u : (sub == 2u ? 4u : 0u); (void)mk;
                    REC_MEM(mk, m.is_mem || sub == 2u ? 8u : 0u, m.is_mem ? &m : NULL); handled = 1; terminated = 1;
                }
            } else if (op >= 0x70u && op <= 0x7Fu) {
                uint8_t r8 = 0;
                if (!xc_u8(&xc, &r8)) {
                    uint64_t tgt = xc_rip(&xc) + (uint64_t)(int64_t)(int8_t)r8, fall = xc_rip(&xc);
                    if (was_fused) {
                        int tk = 0, fk = 0;
                        uint32_t tp = w62_jit_target_kills_flags(tgt, start_rip, exec_lo, exec_hi, snap, snap_len, entry_kills, &tk);
                        uint32_t fp = w62_jit_target_kills_flags(fall, start_rip, exec_lo, exec_hi, snap, snap_len, entry_kills, &fk);
                        em_jcc_fused(jb, op & 0x0fu, tgt, start_rip, fall, self_loop_out, exits, &n_exits, &fuse, tp, fp, tk, fk);
                        if (tk || fk) elided_cnt++;
                        fuse.active = 0; flags_dirty = 0;
                    } else {
                        em_jcc(jb, op & 0x0fu, tgt, start_rip, fall, self_loop_out, exits, &n_exits);
                    }
                    REC_MEM(0, 0, NULL); handled = 1; terminated = 1;
                }
            } else if (op == 0xEBu || op == 0xE9u) {
                int64_t rel = 0; int ok = 0;
                if (op == 0xEBu) { uint8_t r8 = 0; ok = !xc_u8(&xc, &r8); rel = (int8_t)r8; }
                else { uint32_t r32 = 0; ok = !xc_u32(&xc, &r32); rel = (int32_t)r32; }
                if (ok) {
                    uint64_t tgt = xc_rip(&xc) + (uint64_t)rel;
                    if (insns < dfe_n && !dfe_info[insns].terminates && dfe_info[insns].forward &&
                        xc.pos == dfe_info[insns].end_pos && tgt - start_rip == dfe_info[insns].forward) {
                        joined = dfe_info[insns].forward;
                    } else if (tgt == start_rip) {
                        int32_t back = 0 - (int32_t)jb->len;
                        jb_emit(jb, 0x14000000U | ((uint32_t)back & 0x03FFFFFFU));
                        *self_loop_out = 1;
                    } else {
                        em_exit_chain(jb, tgt, exits, &n_exits);
                    }
                    REC_MEM(0, 0, NULL); handled = 1; terminated = !joined;
                }
            } else if (op == 0xE8u) {
                uint32_t r32 = 0;
                if (!xc_u32(&xc, &r32)) {
                    em_cur_rip(jb, insn_off); em_imm64(jb, JR_L0, xc_rip(&xc));
                    em_stack_store_m8(jb, JR_L0); jb_emit(jb, 0xD1002084U);
                    jb->call = true;
                    em_exit_chain(jb, xc_rip(&xc) + (uint64_t)(int64_t)(int32_t)r32, exits, &n_exits);
                    /* x23 restored by the checked RET. This edge has its own
                     * incoming SMC link and must never spend prepaid budget. */
                    exits[1] = (struct jexit_rec){xc_rip(&xc),jb->len,0};
                    jb_emit(jb, W62_JIT_NOP_INSN);
                    n_exits = 2;
                    REC_MEM(4, 8u, NULL); handled = 1; terminated = 1;
                }
            } else if (op == 0xC3u || op == 0xC2u) {
                uint16_t adj = 0;
                if (op == 0xC3u || !xc_u16(&xc, &adj)) {
                    struct jmem spm = { 4u, 0, true };
                    em_cur_rip(jb, insn_off); em_load_m(jb, JR_NEXT, 8u, spm);
                    uint32_t sp_add = 8u + (uint32_t)adj;
                    if (sp_add < 4096u) jb_emit(jb, 0x91000084U | (sp_add << 10));
                    else { em_imm64(jb, JR_L0, sp_add); em_alu(jb, 1, 0x0B000000U, 4u, 4u, JR_L0); }
                    em_dispatch(jb, true); REC_MEM(7, 8u, NULL); handled = 1; terminated = 1;
                }
            }
        }

        if (!handled || jb->err) { jb->len = saved_len; n_exits = saved_exits; jb->err = 0; break; }
        if (was_fused && fuse.active) { jb->len = saved_len; n_exits = saved_exits; break; }
        if (((last_merge && insns < dfe_n) || flags_dirty || fuse.active) && (insns >= dfe_n || xc.pos != dfe_info[insns].end_pos)) {
            jb->len = saved_len; n_exits = saved_exits; break;
        }
        /* Track outstanding bits: DEC preserves CF, IMUL replaces CF/OF.
         * Together they kill a preceding XOR, even without a full writer. */
        if (fuse_mode == 1 || fuse_mode == 2) flags_dirty = DF_ALL;
        else if (skip_flags) {
            /* Variable shifts may change any flag but guarantee no writes. */
            flags_dirty |= dfe_info[insns].writes ? dfe_info[insns].writes : DF_ALL;
            elided_cnt++;
        }
        else if (!was_fused && insns < dfe_n) flags_dirty &= ~dfe_info[insns].writes;
#if !defined(__aarch64__)
        memcpy(host_ops[insns].bytes, snap + pos, xc.pos - pos);
#endif
        pos = joined ? joined : xc.pos; insns++;
        if (!flags_dirty && !fuse.active) {
            safe_len = jb->len; safe_pos = pos; safe_insns = insns; safe_exits = n_exits; safe_elided = elided_cnt;
        }
        if (terminated) break;
    }

    if (flags_dirty || fuse.active) {
        jb->reject = M_DFE;
        jb->len = safe_len; pos = safe_pos; insns = safe_insns; n_exits = safe_exits; elided_cnt = safe_elided;
        terminated = 0;
    }
    /* A shortened path could expose elided flags or an unbound label.
     * Do not publish even a prefix in that case. */
    if (last_merge && (insns < dfe_n || branch_word || jb->err)) {
        allow_jcc = false;
        goto retry_linear;
    }
    if (!insns || jb->err) return 0;
    if (!terminated) em_exit_chain(jb, start_rip + pos, exits, &n_exits);

    if (jb->err) return 0;
    uint32_t optional = 0;
    for (uint32_t i = insns; i-- > 0;) {
        if (i < dfe_n && dfe_info[i].target > i) optional += dfe_info[i].target - i - 1;
        if (fp_refund[i]) jb->words[fp_refund[i]] |= (insns - i - 1 - optional) << 10;
    }
    jb->words[check] = 0xF100033FU | (insns << 10);
    jb->words[check+1] = 0x54000003U;
    jb->words[check+2] = 0xD1000339U | ((insns - optional) << 10);
    jb->budget_word = check+1;

    *guest_len_out = (uint32_t)pos;
    *n_exits_out = n_exits;
    if (dfe_elided_out) *dfe_elided_out = elided_cnt;
    return insns;
}

#if !defined(__aarch64__)
static bool w62_jit_host_probe(uint64_t addr, size_t size, bool write_probe) {
    if (!size || size > 16u || addr > UINT64_MAX - (size - 1u)) return false;
    uint8_t tmp[16];
    struct iovec loc = { tmp, size }, rem = { (void *)(uintptr_t)addr, size };
    ssize_t n;
    do { n = process_vm_readv(getpid(), &loc, 1, &rem, 1, 0); } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)size) return false;
    if (write_probe) {
        do { n = process_vm_writev(getpid(), &loc, 1, &rem, 1, 0); } while (n < 0 && errno == EINTR);
        if (n != (ssize_t)size) return false;
    }
    return true;
}

static bool w62_jit_host_check_op(const struct aotx_thread_context *ctx,
                                  const struct w62_jit_host_memop *o, uint64_t *fault_va_out) {
    if (!o->kind) return true;
    uint64_t ea = 0; bool wr = false;
    if (o->kind <= 3u || o->kind == 8u || o->kind == 9u) {
        ea = (uint64_t)(int64_t)o->disp + (o->rip_rel ? o->next_rip : 0ULL);
        if (o->base_reg < 16u) ea += ctx->spill_gpr[o->base_reg];
        if (o->idx_reg < 16u) ea += ctx->spill_gpr[o->idx_reg] << o->scale;
        if (o->seg == 0x65u) ea += ctx->gs_base; else if (o->seg == 0x64u) ea += ctx->fs_base;
        if (o->kind == 9u) { *fault_va_out = ea; return true; } /* atomic helper probes without writeback */
        if (o->bit_reg) {
            uint64_t v = ctx->spill_gpr[o->bit_reg - 1];
            ea += (uint64_t)(o->width == 8 ? (int64_t)v >> 6 : (int32_t)v >> 5) * o->width;
        }
        if (o->kind == 8u) {
            if (!w62_jit_host_probe(ea, 8u, false)) { if (fault_va_out) *fault_va_out = ea; return false; }
            ea = ctx->spill_gpr[4] - 8ULL; wr = true;
        } else wr = (o->kind == 2u || o->kind == 3u);
    } else if (o->kind == 4u) { ea = ctx->spill_gpr[4] - 8ULL; wr = true; }
    else if (o->kind == 5u || o->kind == 7u) ea = ctx->spill_gpr[4];
    else if (o->kind == 6u) ea = ctx->spill_gpr[5];
    if (!w62_jit_host_probe(ea, o->width, wr)) { if (fault_va_out) *fault_va_out = ea; return false; }
    return true;
}

static inline bool w62_jit_is_ec(uint64_t bm, uint64_t rip);
static uint32_t w62_jit_bank_find(const struct w62_jit_bank *b, uint64_t rip, uint32_t *idx_out);
static int w62_jit_exec_host(struct aotx_thread_context *ctx, const struct w62_jit_bank *b,
                             const struct w62_jit_slot *slot, struct w62_jit_exec_io *io,
                             w62_jit_host_step_fn step_fn, void *opaque, uint32_t bi, uint64_t bep, int32_t tls_slot) {
    io->blocks = 0;
    io->fault_va = 0;
    io->last_rip = 0;
    const struct w62_jit_slot *cur_slot = slot;
    uint64_t cur = cur_slot->guest_rip;
    for (;;) {
        if (io->budget < cur_slot->guard) { io->next_rip = cur; return W62_JIT_RC_OK; }
        uint32_t w0 = atomic_load_explicit((const _Atomic uint32_t *)slot_rx(b,cur_slot), memory_order_acquire);
        (void)w0;
        io->budget -= cur_slot->insn_count;
        io->blocks++;
        io->last_rip = cur_slot->guest_rip;
        /* A host callback can touch arbitrary data. Detach both the decode and
         * the bytes from the bank before allowing a fault or concurrent flip. */
        struct w62_jit_host_memop ops[W62_JIT_MAX_INSNS];
        uint32_t count = cur_slot->insn_count;
        memcpy(ops, cur_slot->host_ops, count * sizeof(*ops));
        atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
        for (uint32_t i = 0; i < count; ++i) {
            if (!w62_jit_host_check_op(ctx, &ops[i], &io->fault_va)) {
                io->next_rip = cur; return W62_JIT_RC_FAULT;
            }
            if (ops[i].kind == 9u) {
                io->next_rip = cur;
                memcpy(&io->last_rip, &ops[i].rmw, sizeof(io->last_rip));
                return W62_JIT_EXIT_RMW;
            }
            aotx_ntstatus_t exc = AOTX_NTSTATUS_SUCCESS;
            if (step_fn(opaque, &cur, &exc, ops[i].bytes) != 0) {
                io->next_rip = cur;
                if ((uint32_t)exc >= 0xc000008du && (uint32_t)exc <= 0xc0000093u) {
                    io->budget += count - i - 1; io->fault_va = (uint32_t)exc; return W62_JIT_RC_FP;
                }
                if (exc == AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO || exc == AOTX_NTSTATUS_INTEGER_OVERFLOW) {
                    io->budget += count - i; return W62_JIT_RC_DEOPT_S1A; /* #DE, not an access violation */
                }
                return W62_JIT_RC_FAULT;
            }
            if (ops[i].loop_head && cur == ops[ops[i].loop_head].insn_rip) {
                unsigned cost = i+1-ops[i].loop_head;
                if (io->budget > cost) { io->budget -= cost; i = ops[i].loop_head-1; continue; }
            }
            if (ops[i].skip_taken && cur != ops[i].next_rip) {
                io->budget += ops[i].skip_taken;
                i += ops[i].skip_taken;
            }
        }
        atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, bi + 1u, memory_order_seq_cst);
        if (atomic_load_explicit(&g_jit.active_bank, memory_order_seq_cst) != bi ||
            atomic_load_explicit(&b->epoch, memory_order_acquire) != bep) {
            io->next_rip = cur;
            return W62_JIT_RC_OK; /* caller must not look up another block in this bank */
        }
        if (io->budget == 0) { io->next_rip = cur; return W62_JIT_RC_OK; }
        if (cur == cur_slot->guest_rip && cur_slot->has_self_loop) continue;
        if (io->ec_bitmap && w62_jit_is_ec(io->ec_bitmap,cur)) {
            io->next_rip = cur;
            return W62_JIT_RC_OK;
        }
        /* Follow direct block chain if linked (mirrors ARM64 patched B target_rx). */
        const struct w62_jit_slot *next_slot = NULL;
        for (uint8_t e = 0; e < cur_slot->exit_count; ++e) {
            if (cur_slot->exits[e].target_rip != cur) continue;
            uint32_t lidx = atomic_load_explicit(&cur_slot->exits[e].linked_slot, memory_order_acquire);
            if (lidx < W62_JIT_SLOTS) {
                const struct w62_jit_slot *cand = &b->slots[lidx];
                if (atomic_load_explicit(&cand->state, memory_order_acquire) == W62_JIT_SLOT_READY &&
                    cand->guest_rip == cur) {
                    /* Verify the RX patch points away from the dispatcher stub. */
                    const _Atomic uint32_t *rxw = (const _Atomic uint32_t *)((const uint8_t *)b->rx_base + patch_offset(cur_slot,e));
                    if (atomic_load_explicit(rxw, memory_order_acquire) != direct_stub_branch(patch_offset(cur_slot,e)))
                        next_slot = cand;
                }
            }
            break;
        }
        /* Host oracle: follow only one of the same four admitted, pinned RXs. */
        if (!next_slot && io->l1) {
            const struct w62_jit_asm_l1 *set = io->l1 + w62_jit_asm_l1_idx(cur);
            uint32_t idx;
            if (w62_jit_bank_find(b,cur,&idx)) {
                const struct w62_jit_slot *dst = b->slots + idx;
                for (unsigned way=0; way<4; ++way)
                    if (set[way].guest_rip == cur && set[way].rx_pc == slot_rx(b,dst)) next_slot = dst;
            }
        }
        if (!next_slot) { io->next_rip = cur; return W62_JIT_RC_OK; }
        cur_slot = next_slot;
    }
}
#endif

/* Triangular offsets visit each slot in a power-of-two table once. Avoid
 * rotating a whole bank on the first dense linear cluster. */
static inline uint32_t w62_jit_probe(uint32_t base, uint32_t p) {
    return (base + p * (p + 1u) / 2u) & W62_JIT_SLOT_MASK;
}
static uint32_t w62_jit_bank_find(const struct w62_jit_bank *b, uint64_t rip, uint32_t *idx_out) {
    uint32_t base = w62_jit_slot_hash(rip) & W62_JIT_SLOT_MASK;
    for (uint32_t p = 0; p < W62_JIT_PROBE_LEN; ++p) {
        uint32_t idx = w62_jit_probe(base, p);
        uint32_t st = atomic_load_explicit(&b->slots[idx].state, memory_order_acquire);
        if (st == W62_JIT_SLOT_EMPTY) return 0u;
        if (st == W62_JIT_SLOT_READY && b->slots[idx].guest_rip == rip) { *idx_out = idx; return 1u; }
    }
    return 0u;
}

static inline bool w62_jit_is_ec(uint64_t bm, uint64_t va) {
    if (!bm || va >= (1ULL << 47)) return false;
    uint64_t word;
    return !w62_jit_read(bm + (va >> 18) * 8, &word, sizeof(word)) ||
           ((word >> ((va >> 12) & 63u)) & 1ULL) != 0;
}

static void w62_jit_quiesce_bank(uint32_t bank_idx) {
    uint32_t target = bank_idx + 1u;
    for (;;) {
        bool busy = false;
        for (uint32_t i = 0; i < W62_JIT_MAX_THREADS; ++i)
            if (atomic_load_explicit(&g_jit.pins[i].bank_plus1, memory_order_seq_cst) == target) { busy = true; break; }
        if (!busy) return;
        sched_yield();
    }
}

/* Index only under compile_lock. The lists are one-based (zero = end).
 * A slot is immutable until bank reset; an exit can be linked again only
 * after its old target has drained the incoming list. */
static void record_link(struct w62_jit_bank *b, uint32_t src, unsigned e, uint32_t dst) {
    b->slots[src].exits[e].next_incoming = b->slots[dst].incoming;
    b->slots[dst].incoming = 2 * src + e + 1;
}

/* The checked entry reserves guard, but charges only the actual cost.
 * Passing the remaining guarantee forward is transitive. Never bypass
 * the check on a cycle, an indirect transfer or an entry from C. */
static const void *direct_entry(const struct w62_jit_bank *b, uint64_t rip, unsigned cost, unsigned guard,
                                const struct w62_jit_slot *dst) {
    bool prepaid = dst->guest_rip > rip && guard >= cost + dst->guard;
    return (const uint32_t *)slot_rx(b,dst) + (prepaid ? 2 : 0);
}

/* One optional landing pad per cross-page target, not per incoming edge.
 * x23 already holds the exact target; a live EC bit must return through
 * the ordinary dispatcher. Even a prepaid edge rechecks the budget here.
 * Only reachable from links to this slot, removed by its SMC incoming list. */
static const void *cross_page_entry(struct w62_jit_bank *b, struct w62_jit_slot *dst) {
    if (dst->guest_rip >= (1ULL << 47)) return NULL;
    if (!dst->ec_entry_off) {
        uint32_t bit = (uint32_t)(dst->guest_rip >> 12) & 63u;
        uint32_t pad[8] = {
            0xf9400fb0u, /* ldr x16,[x29,#24] */
            0xb4000090u, /* cbz x16, .Lguest */
            0xd352fef1u, /* lsr x17,x23,#18 */
            0xf8717a10u, /* ldr x16,[x16,x17,lsl #3] */
            0x37000050u | ((bit & 31u) << 19) | ((bit >> 5) << 31), /* tbnz x16,#bit,.Ldispatch */
            0, 0, W62_JIT_NOP_INSN
        };
        size_t off = b->write_cursor;
        if (off + sizeof pad > b->size) return NULL;
        const uint32_t *rx = (const uint32_t *)((const uint8_t *)b->rx_base + off);
        if (!w62_jit_encode_b(rx + 5, slot_rx(b,dst), &pad[5])) return NULL;
        pad[6] = direct_stub_branch((uint32_t)off + 24);
        void *rw = (uint8_t *)b->rw_base + off;
        memcpy(rw, pad, sizeof pad);
        w62_jit_icache_sync(rw, rx, sizeof pad);
        dst->ec_entry_off = (uint32_t)off;
        b->write_cursor += sizeof pad;
    }
    return (const uint8_t *)b->rx_base + dst->ec_entry_off;
}

/* Caller holds compile_lock. Patch an unlinked exit in bank b to directly branch to target_idx. */
static void w62_jit_link_exit_locked(struct w62_jit_bank *b, uint32_t src_idx, uint8_t e, uint32_t tgt_idx) {
    struct w62_jit_slot *src = &b->slots[src_idx], *tgt = &b->slots[tgt_idx];
    if (e >= src->exit_count) return;
    if (atomic_load_explicit(&src->state, memory_order_relaxed) != W62_JIT_SLOT_READY ||
        atomic_load_explicit(&tgt->state, memory_order_relaxed) != W62_JIT_SLOT_READY) return;
    if (atomic_load_explicit(&src->exits[e].linked_slot, memory_order_relaxed) != W62_JIT_NO_SLOT) return;
    if (src->exits[e].target_rip != tgt->guest_rip) return;
    if (src->exec_hi <= src->exec_lo + 1ULL || tgt->exec_hi <= tgt->exec_lo + 1ULL) return;
    if (src->page_only != tgt->page_only || (!src->page_only &&
        (src->exec_lo != tgt->exec_lo || src->exec_hi != tgt->exec_hi))) return;
    const void *entry = (src->guest_rip >> 12) != (tgt->guest_rip >> 12)
        ? cross_page_entry(b, tgt) : direct_entry(b, src->guest_rip, src->insn_count, src->call && e ? 0 : src->guard, tgt);
    if (!entry) return;
    uint32_t off = patch_offset(src,e);
    if ((size_t)off + 4u > b->size) return;
    void *rw_p = (uint8_t *)b->rw_base + off;
    const void *rx_p = (const uint8_t *)b->rx_base + off;
    uint32_t br_insn = 0;
    if (!w62_jit_encode_b(rx_p, entry, &br_insn)) return;
    if (src->call && !e) br_insn |= 0x80000000u; /* BL */
    atomic_store_explicit((_Atomic uint32_t *)rw_p, br_insn, memory_order_release);
    w62_jit_icache_sync(rw_p, rx_p, 4u);
    record_link(b, src_idx, e, tgt_idx);
    atomic_store_explicit(&src->exits[e].linked_slot, tgt_idx, memory_order_release);
}

static inline int w62_jit_is_unaligned_tso_rip(uint64_t rip) {
    uint32_t idx = w62_jit_slot_hash(rip) & (W62_JIT_SIGBUS_TRACK_SLOTS - 1u);
    return atomic_load_explicit(&g_jit.sigbus_track[idx].promoted, memory_order_acquire) &&
           atomic_load_explicit(&g_jit.sigbus_track[idx].rip, memory_order_relaxed) == rip;
}

#if defined(__aarch64__)
static void w62_jit_note_sigbus(uint64_t blk_rip) {
    if (!blk_rip) return;
    uint32_t idx = w62_jit_slot_hash(blk_rip) & (W62_JIT_SIGBUS_TRACK_SLOTS - 1u);
    struct w62_jit_sigbus_track *tr = &g_jit.sigbus_track[idx];
    uint64_t prev = atomic_load_explicit(&tr->rip, memory_order_relaxed);
    if (prev != blk_rip) {
        atomic_store_explicit(&tr->promoted, 0u, memory_order_relaxed);
        atomic_store_explicit(&tr->count, 1u, memory_order_relaxed);
        atomic_store_explicit(&tr->rip, blk_rip, memory_order_release);
        return;
    }
    if (!atomic_load_explicit(&tr->promoted, memory_order_acquire)) {
        uint32_t c = atomic_fetch_add_explicit(&tr->count, 1u, memory_order_relaxed) + 1u;
        if (c >= W62_JIT_SIGBUS_ADAPT_THRESH &&
            atomic_exchange_explicit(&tr->promoted, 1u, memory_order_acq_rel) == 0u) {
            w62_jit_invalidate_range(blk_rip, 1u);
        }
    }
}
#endif

/* compile_lock held; a hash replacement needs the same unlink and L1 fence as SMC. */
/* Bank flips and invalidated slots are events, not additional S1A steps. */
enum { FLIP_BYTES, FLIP_SLOTS, FLIP_PROBE, FLIP_REPEAT, INVALIDATED, EVENTS };
static _Atomic unsigned jit_events[EVENTS];
void w62_jit_format_events(char *out, size_t cap) {
    snprintf(out, cap, "flipMB=%u,slots=%u,probe=%u,repeat=%u,inv=%u",
             jit_events[FLIP_BYTES], jit_events[FLIP_SLOTS], jit_events[FLIP_PROBE],
             jit_events[FLIP_REPEAT], jit_events[INVALIDATED]);
}
/* Index the block and both direct destinations (including DFE lookaheads).
 * Bucket collisions are harmless: always recheck exact byte intervals. */
static void index_range(struct w62_jit_bank *b, uint32_t idx, unsigned part, uint64_t rip) {
    uint32_t *head = &b->page_heads[(rip >> 12) % W62_JIT_PAGE_BUCKETS];
    b->slots[idx].page_next[part] = *head;
    *head = 3 * idx + part + 1;
}

static bool invalidate_slot(struct w62_jit_bank *b, uint32_t idx, uint64_t addr, uint64_t end, bool *fenced) {
    struct w62_jit_slot *s = &b->slots[idx];
    if (atomic_load_explicit(&s->state, memory_order_relaxed) != W62_JIT_SLOT_READY) return false;
    bool hit = s->guest_rip < end && addr < s->guest_rip + s->guest_len;
    for (unsigned e = 0; !hit && e < s->exit_count; ++e) {
        const struct w62_jit_exit *x = &s->exits[e];
        hit = s->peek_len[e] && x->target_rip < end && addr < x->target_rip + s->peek_len[e];
    }
    if (!hit) return false;
    if (!*fenced) { w62_jit_epoch_change(); *fenced = true; }
    atomic_store_explicit(&s->state, W62_JIT_SLOT_INVALID, memory_order_release);
    ++jit_events[INVALIDATED];
    while (s->incoming) {
        uint32_t edge = s->incoming - 1;
        struct w62_jit_exit *x = &b->slots[edge / 2].exits[edge % 2];
        s->incoming = x->next_incoming;
        uint32_t off = patch_offset(&b->slots[edge/2],edge%2);
        void *rw = (uint8_t *)b->rw_base + off;
        const void *rx = (const uint8_t *)b->rx_base + off;
        uint32_t stub = direct_stub_branch(off);
        if (b->slots[edge/2].call && !(edge%2)) stub |= 0x80000000u;
        atomic_store_explicit((_Atomic uint32_t *)rw, stub, memory_order_release);
        w62_jit_icache_sync(rw, rx, 4u);
        atomic_store_explicit(&x->linked_slot, W62_JIT_NO_SLOT, memory_order_release);
    }
    return true;
}

static void w62_jit_invalidate_locked(uint64_t addr, uint64_t end) {
    bool invalidated = false, fenced = false;
    for (unsigned bi = 0; bi < W62_JIT_BANKS; ++bi) {
        struct w62_jit_bank *b = &g_jit.banks[bi];
        if (!b->live_count || end <= b->min_rip || addr >= b->max_rip) continue;
        /* Include starts just before addr (cross-page reads). Large ranges
         * still use the occupancy map, bounding work even for a whole-VA flush. */
        uint64_t first = addr > W62_JIT_MAX_GUEST_BYTES ? (addr - W62_JIT_MAX_GUEST_BYTES) >> 12 : 0;
        uint64_t last = (end - 1) >> 12;
        if (last - first >= W62_JIT_PAGE_BUCKETS || last - first >= b->live_count) {
            FOR_OCCUPIED(b, idx)
                invalidated |= invalidate_slot(b, idx, addr, end, &fenced);
        } else {
            for (uint64_t page = first; page <= last; ++page) {
                uint32_t node = b->page_heads[page % W62_JIT_PAGE_BUCKETS];
                while (node) {
                    uint32_t idx = (node - 1) / 3, part = (node - 1) % 3;
                    node = b->slots[idx].page_next[part];
                    invalidated |= invalidate_slot(b, idx, addr, end, &fenced);
                }
            }
        }
    }
    if (invalidated) {
        atomic_fetch_add_explicit(&g_jit.inval_epoch, 1ULL, memory_order_seq_cst);
        w62_jit_epoch_change();
    }
}

static int w62_jit_compile_and_insert(uint64_t start_rip, uint64_t exec_lo, uint64_t exec_hi, uint64_t ec_bm, bool page_only) {
    uint8_t snap[W62_JIT_MAX_GUEST_BYTES];
    size_t snap_len = w62_jit_fetch_snapshot(start_rip, snap);
    if (!snap_len) return -M_FETCH;
    struct jbuf jb; uint32_t guest_len = 0, dfe_elided = 0; uint8_t self_loop = 0, n_exits = 0;
    struct jexit_rec exits[2];
    memset(exits, 0, sizeof(exits));
    int unaligned_tso = w62_jit_is_unaligned_tso_rip(start_rip);
#if !defined(__aarch64__)
    struct w62_jit_host_memop host_ops[W62_JIT_MAX_INSNS];
    uint32_t insns = w62_jit_compile_ir(start_rip, exec_lo, page_only ? exec_lo : exec_hi, snap, snap_len, unaligned_tso, &jb, &guest_len, &self_loop, exits, &n_exits, &dfe_elided, host_ops);
#else
    uint32_t insns = w62_jit_compile_ir(start_rip, exec_lo, page_only ? exec_lo : exec_hi, snap, snap_len, unaligned_tso, &jb, &guest_len, &self_loop, exits, &n_exits, &dfe_elided);
#endif
    if (!insns || !guest_len) return jb.reject ? -jb.reject : -M_DECODE;

    /* Wine: reserve up to the end of a 32-byte guest window. A short
     * final slice can still finish in Stage1A without executing past it. */
    unsigned guard = insns;
    if (!jb.loop_exit && ec_bm && !page_only && exec_hi > exec_lo + 1) {
        unsigned room = 32u - (start_rip & 31u);
        for (unsigned e = 0; e < n_exits; ++e) {
            uint64_t delta = exits[e].target_rip - start_rip;
            if (delta && delta < room && room > insns) guard = room;
        }
        jb.words[0] = 0xF100033FU | (guard << 10); /* cmp x25,#guard */
    }
    uint64_t hash = w62_jit_hash_bytes(snap, guest_len);
    size_t code_bytes = (size_t)jb.len * 4u, aligned = (code_bytes + 15u) & ~15u;
    pthread_mutex_lock(&g_jit.compile_lock);
    if (!atomic_load_explicit(&g_jit.ready, memory_order_acquire)) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
    uint32_t cur = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire), existing = 0;
    struct w62_jit_bank *b = &g_jit.banks[cur];
    if (w62_jit_bank_find(b, start_rip, &existing)) {
        if (b->slots[existing].guest_len == guest_len && b->slots[existing].code_hash == hash) {
            pthread_mutex_unlock(&g_jit.compile_lock);
            return 1;
        }
        w62_jit_invalidate_locked(start_rip, start_rip + 1);
    }

    int flip = b->write_cursor + aligned + 32 > b->size ? FLIP_BYTES : FLIP_SLOTS;
    bool need_flip = (b->write_cursor + aligned + 32 > b->size) ||
                     (b->live_count >= W62_JIT_MAX_ENTRIES);
    uint32_t dst_slot = W62_JIT_SLOTS;
    if (!need_flip) {
        uint32_t base = w62_jit_slot_hash(start_rip) & W62_JIT_SLOT_MASK;
        uint32_t same_rip_inv = 0;
        for (uint32_t p = 0; p < W62_JIT_PROBE_LEN; ++p) {
            uint32_t idx = w62_jit_probe(base, p);
            uint32_t st = atomic_load_explicit(&b->slots[idx].state, memory_order_relaxed);
            if (st == W62_JIT_SLOT_EMPTY) { dst_slot = idx; break; }
            if (st == W62_JIT_SLOT_INVALID && b->slots[idx].guest_rip == start_rip) same_rip_inv++;
        }
        flip = same_rip_inv >= W62_JIT_SAME_RIP_INV_MAX ? FLIP_REPEAT : FLIP_PROBE;
        if (dst_slot == W62_JIT_SLOTS || same_rip_inv >= W62_JIT_SAME_RIP_INV_MAX) need_flip = true;
    }
    if (need_flip) {
        uint32_t next = cur ^ 1u; struct w62_jit_bank *nb = &g_jit.banks[next];
        if (aligned + 32 > nb->size) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
        w62_jit_epoch_change();
        ++jit_events[flip];
        w62_jit_quiesce_bank(next);
        w62_jit_bank_reset_slots(nb);
        atomic_fetch_add_explicit(&nb->epoch, 1ULL, memory_order_release);
        atomic_store_explicit(&g_jit.active_bank, next, memory_order_seq_cst);
        w62_jit_epoch_change(); /* also fence bursts admitted during drain */
        atomic_fetch_add_explicit(&g_jit.jit_evictions, 1ULL, memory_order_relaxed);
        b = nb; dst_slot = w62_jit_slot_hash(start_rip) & W62_JIT_SLOT_MASK;
    }

#if !defined(__aarch64__)
    struct w62_jit_host_memop *hops_copy = malloc(insns * sizeof(host_ops[0]));
    if (!hops_copy) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
    memcpy(hops_copy, host_ops, insns * sizeof(host_ops[0]));
#endif

    size_t off = b->write_cursor;
    bool new_stub = !off || off - b->stub_off >= 960 * 1024;
    const uint32_t stubs[8] = {
        0xAA1703F4U, 0x52800011U | (W62_JIT_EXIT_BUDGET << 5), 0xf9408bbeu, 0xd61f03c0u,
        0xAA1703F4U, 0xD2E00031U, 0xf9408bbeu, 0xd61f03c0u
    };
    if (new_stub) {
        b->stub_off = off;
        off += sizeof stubs;
        void *wr = (uint8_t *)b->rw_base + b->stub_off;
        memcpy(wr, stubs, sizeof stubs);
        w62_jit_icache_sync(wr, (const uint8_t *)b->rx_base + b->stub_off, sizeof stubs);
    }
    int32_t rel = -(int32_t)((off - b->stub_off) / 4);
    if (jb.loop_exit) jb.words[jb.loop_exit] |= ((uint32_t)rel-jb.loop_exit)&0x03ffffffu;
    jb_patch19(&jb, jb.budget_word, rel - (int32_t)jb.budget_word);
    if (jb.err) {
#if !defined(__aarch64__)
        free(hops_copy);
#endif
        pthread_mutex_unlock(&g_jit.compile_lock);
        return 0;
    }
    for (uint8_t e=0; e<n_exits; ++e) {
        uint32_t w = exits[e].patch_word;
        jb.words[w] = direct_stub_branch((uint32_t)off + w * 4);
    }
    void *rw_dst = (uint8_t *)b->rw_base + off;
    const void *rx_dst = (const uint8_t *)b->rx_base + off;

    /* Forward-link exits into already-compiled READY targets in the same bank before publishing. */
    uint32_t init_links[2] = { W62_JIT_NO_SLOT, W62_JIT_NO_SLOT };
    bool can_chain = (exec_hi > exec_lo + 1ULL) && (start_rip >= exec_lo && start_rip < exec_hi);
    for (uint8_t e = 0; e < n_exits; ++e) {
        uint64_t trip = exits[e].target_rip;
        uint32_t tidx = 0;
        if (can_chain && (trip >> 12) == (start_rip >> 12) && trip >= exec_lo && trip < exec_hi && !(ec_bm && w62_jit_is_ec(ec_bm, trip)) &&
            w62_jit_bank_find(b, trip, &tidx) &&
            b->slots[tidx].page_only == page_only && b->slots[tidx].exec_lo == exec_lo && b->slots[tidx].exec_hi == exec_hi) {
            const void *patch_rx = (const uint8_t *)rx_dst + (size_t)exits[e].patch_word * 4u;
            uint32_t br = 0;
            if (w62_jit_encode_b(patch_rx, direct_entry(b, start_rip, insns, jb.call && e ? 0 : guard, &b->slots[tidx]), &br)) {
                jb.words[exits[e].patch_word] = br;
                init_links[e] = tidx;
            }
        }
    }

    if (jb.call) jb.words[exits[0].patch_word] |= 0x80000000u;
    memcpy(rw_dst, jb.words, code_bytes);
    w62_jit_icache_sync(rw_dst, rx_dst, code_bytes);
    b->write_cursor = off + aligned;

    struct w62_jit_slot *s = &b->slots[dst_slot];
    s->incoming = 0; s->ec_entry_off = 0; s->page_only = page_only;
    index_range(b, dst_slot, 0, start_rip);
    s->guest_rip = start_rip; s->guest_len = guest_len; s->code_hash = hash;
    s->exec_lo = exec_lo; s->exec_hi = exec_hi;
    s->rx_off = (uint32_t)off; s->code_bytes = (uint32_t)code_bytes; s->insn_count = insns; s->guard = (uint8_t)guard;
    s->call = jb.call; s->has_self_loop = self_loop; s->exit_count = n_exits;
    for (uint8_t e = 0; e < 2u; ++e) {
        if (e < n_exits) {
            s->exits[e].target_rip = exits[e].target_rip;
            s->patch_word[e] = (uint16_t)exits[e].patch_word;
            s->peek_len[e] = exits[e].peek_len;
            atomic_store_explicit(&s->exits[e].linked_slot, init_links[e], memory_order_relaxed);
            if (init_links[e] != W62_JIT_NO_SLOT) record_link(b, dst_slot, e, init_links[e]);
            index_range(b, dst_slot, e + 1, exits[e].target_rip);
            if (exits[e].peek_len) {
                uint64_t plo = exits[e].target_rip, phi = plo + exits[e].peek_len;
                if (plo < b->min_rip) b->min_rip = plo;
                if (phi > b->max_rip) b->max_rip = phi;
            }
        } else {
            s->exits[e].target_rip = 0;
            s->patch_word[e] = 0;
            s->peek_len[e] = 0;
            atomic_store_explicit(&s->exits[e].linked_slot, W62_JIT_NO_SLOT, memory_order_relaxed);
        }
    }
#if !defined(__aarch64__)
    s->host_ops = hops_copy;
#endif
    b->occupied[dst_slot/64] |= UINT64_C(1) << (dst_slot%64);
    ++b->live_count;
    if (start_rip < b->min_rip) b->min_rip = start_rip;
    uint64_t shi = start_rip + guest_len;
    if (shi > b->max_rip) b->max_rip = shi;

    atomic_store_explicit(&s->state, W62_JIT_SLOT_READY, memory_order_release);
    /* Link late arrivals even when all later transfers hit ASM L1. The
     * existing SMC page lists carry both edges, at no extra slot cost. */
    if (can_chain && !(ec_bm && w62_jit_is_ec(ec_bm, start_rip))) {
        for (uint8_t e = 0; e < n_exits; ++e) {
            uint32_t target;
            uint64_t trip = exits[e].target_rip;
            if ((trip >> 12) != (start_rip >> 12) && w62_jit_bank_find(b, trip, &target))
                w62_jit_link_exit_locked(b, dst_slot, e, target);
        }
        uint32_t node = b->page_heads[(start_rip >> 12) % W62_JIT_PAGE_BUCKETS];
        while (node) {
            uint32_t idx = (node - 1) / 3, part = (node - 1) % 3;
            const struct w62_jit_slot *src = &b->slots[idx];
            node = src->page_next[part];
            if (part && src->exits[part-1].target_rip == start_rip)
                w62_jit_link_exit_locked(b, idx, part-1, dst_slot);
        }
    }
    atomic_fetch_add_explicit(&g_jit.jit_blocks_compiled, 1ULL, memory_order_relaxed);
    if (dfe_elided) atomic_fetch_add_explicit(&g_jit.dfe_elided, (uint64_t)dfe_elided, memory_order_relaxed);
    pthread_mutex_unlock(&g_jit.compile_lock);
    return 1;
}

int w62_jit_init(size_t bank_bytes, uint32_t hot_threshold) {
    pthread_mutex_lock(&g_jit.compile_lock);
    if (atomic_load_explicit(&g_jit.ready, memory_order_acquire)) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
    size_t candidates[4] = {
        bank_bytes ? bank_bytes : W62_JIT_DEFAULT_BANK_BYTES,
        bank_bytes ? 0u : (32U << 20),
        bank_bytes ? 0u : (16U << 20),
        bank_bytes ? 0u : (4U << 20),
    };
    int rc = -ENOMEM;
    for (unsigned c = 0; c < 4u; ++c) {
        size_t bsz = candidates[c];
        if (!bsz) continue;
        rc = 0;
        for (unsigned i = 0; i < W62_JIT_BANKS; ++i) {
            rc = w62_jit_bank_create(&g_jit.banks[i], bsz);
            if (rc != 0) {
                for (unsigned j = 0; j < i; ++j) w62_jit_bank_destroy(&g_jit.banks[j]);
                break;
            }
        }
        if (rc == 0) break;
    }
    if (rc != 0) { pthread_mutex_unlock(&g_jit.compile_lock); return rc; }
    for (unsigned i = 0; i < W62_JIT_BANKS; ++i) {
        atomic_store_explicit(&g_jit.rx_lo[i], (uintptr_t)g_jit.banks[i].rx_base, memory_order_release);
        atomic_store_explicit(&g_jit.rx_hi[i], (uintptr_t)g_jit.banks[i].rx_base + g_jit.banks[i].size, memory_order_release);
    }
    for (uint32_t i = 0; i < W62_JIT_MAX_THREADS; ++i) atomic_store_explicit(&g_jit.pins[i].bank_plus1, 0u, memory_order_relaxed);
    for (uint32_t i = 0; i < W62_JIT_SIGBUS_TRACK_SLOTS; ++i) {
        atomic_store_explicit(&g_jit.sigbus_track[i].rip, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&g_jit.sigbus_track[i].count, 0u, memory_order_relaxed);
        atomic_store_explicit(&g_jit.sigbus_track[i].promoted, 0u, memory_order_relaxed);
    }
    for (unsigned i = 0; i < EVENTS; ++i) jit_events[i] = 0;
    for (unsigned i = 0; i < JPF_COUNT; ++i) g_jit.profile[i] = 0;
    g_jit.hot_threshold = hot_threshold ? hot_threshold : W62_JIT_DEFAULT_HOT;
    atomic_store_explicit(&g_jit.active_bank, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_jit.inval_epoch, 1ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.jit_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.jit_blocks_compiled, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.jit_evictions, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.sigbus_deopts, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.dfe_elided, 0ULL, memory_order_relaxed);
#if defined(__aarch64__) && defined(__linux__)
    {
        unsigned long hwcap = getauxval(AT_HWCAP);
        has_lse = !!(hwcap & HWCAP_ATOMICS);
        int lrcpc = (hwcap & HWCAP_LRCPC) != 0UL;
        int ilrcpc = lrcpc && ((hwcap & HWCAP_ILRCPC) != 0UL);
        atomic_store_explicit(&g_jit.has_lrcpc, lrcpc, memory_order_release);
        atomic_store_explicit(&g_jit.has_ilrcpc, ilrcpc, memory_order_release);
        fprintf(stderr, "aotx_jit: tso=scalar hwcap_lrcpc=%d hwcap_ilrcpc=%d\n", lrcpc, ilrcpc);
    }
#else
    atomic_store_explicit(&g_jit.has_lrcpc, 0, memory_order_release);
    atomic_store_explicit(&g_jit.has_ilrcpc, 0, memory_order_release);
#endif
#if defined(__aarch64__)
    if (!g_jit.sig_installed) {
        struct sigaction sa; memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = w62_jit_sig_handler; sa.sa_flags = SA_SIGINFO | SA_ONSTACK; sigemptyset(&sa.sa_mask);
        if (sigaction(SIGSEGV, &sa, &g_jit.prev_segv) != 0) rc = -errno;
        else if (sigaction(SIGBUS, &sa, &g_jit.prev_bus) != 0) {
            rc = -errno;
            (void)sigaction(SIGSEGV, &g_jit.prev_segv, NULL);
        }
        if (rc) {
            for (unsigned i = 0; i < W62_JIT_BANKS; ++i) w62_jit_bank_destroy(&g_jit.banks[i]);
            pthread_mutex_unlock(&g_jit.compile_lock);
            return rc;
        } else {
            g_jit.sig_installed = 1;
            void *fn = (g_jit.prev_segv.sa_flags & SA_SIGINFO) ? (void *)(uintptr_t)g_jit.prev_segv.sa_sigaction
                                                               : (void *)(uintptr_t)g_jit.prev_segv.sa_handler;
            int is_wine = 0;
            if (fn && fn != (void *)(uintptr_t)SIG_DFL && fn != (void *)(uintptr_t)SIG_IGN) {
                Dl_info dli;
                if (dladdr(fn, &dli) && dli.dli_fname && strstr(dli.dli_fname, "ntdll")) is_wine = 1;
            }
            atomic_store_explicit(&g_jit.has_prev_segv, is_wine, memory_order_release);
        }
    }
#endif
    atomic_store_explicit(&g_jit.ready, 1u, memory_order_release);
    pthread_mutex_unlock(&g_jit.compile_lock);
    return 0;
}

int w62_jit_has_prev_segv(void) {
#if defined(__aarch64__)
    return atomic_load_explicit(&g_jit.has_prev_segv, memory_order_acquire);
#else
    return 0;
#endif
}

int w62_jit_has_lrcpc(void) {
    return atomic_load_explicit(&g_jit.has_lrcpc, memory_order_acquire);
}

int w62_jit_has_ilrcpc(void) {
    return atomic_load_explicit(&g_jit.has_ilrcpc, memory_order_acquire);
}

uint64_t w62_jit_sigbus_deopts(void) {
    return atomic_load_explicit(&g_jit.sigbus_deopts, memory_order_relaxed);
}

uint64_t w62_jit_dfe_elided(void) {
    return atomic_load_explicit(&g_jit.dfe_elided, memory_order_relaxed);
}

void w62_jit_shutdown(void) {
    pthread_mutex_lock(&g_jit.compile_lock);
    if (!atomic_load_explicit(&g_jit.ready, memory_order_acquire)) { pthread_mutex_unlock(&g_jit.compile_lock); return; }
    atomic_store_explicit(&g_jit.ready, 0u, memory_order_seq_cst);
    for (unsigned i = 0; i < W62_JIT_BANKS; ++i) w62_jit_quiesce_bank(i);
#if defined(__aarch64__)
    if (g_jit.sig_installed) {
        struct sigaction cur;
        if (sigaction(SIGSEGV, NULL, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == w62_jit_sig_handler)
            (void)sigaction(SIGSEGV, &g_jit.prev_segv, NULL);
        if (sigaction(SIGBUS, NULL, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == w62_jit_sig_handler)
            (void)sigaction(SIGBUS, &g_jit.prev_bus, NULL);
        g_jit.sig_installed = 0; atomic_store_explicit(&g_jit.has_prev_segv, 0, memory_order_release);
    }
#endif
    for (unsigned i = 0; i < W62_JIT_BANKS; ++i) {
        atomic_store_explicit(&g_jit.rx_lo[i], 0u, memory_order_release);
        atomic_store_explicit(&g_jit.rx_hi[i], 0u, memory_order_release);
        w62_jit_bank_destroy(&g_jit.banks[i]);
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
}

void w62_jit_thread_init(struct w62_jit_thread_state *ts) { if (ts) memset(ts, 0, sizeof(*ts)); }

void w62_jit_invalidate_range(uint64_t addr, uint64_t len) {
    if (!len || !atomic_load_explicit(&g_jit.ready, memory_order_acquire)) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : (addr + len);
    pthread_mutex_lock(&g_jit.compile_lock);
    if (atomic_load_explicit(&g_jit.ready, memory_order_acquire)) {
        w62_jit_invalidate_locked(addr, end);
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
}

void w62_jit_flush_thread_hits(struct w62_jit_thread_state *ts) {
    if (!ts || !ts->pending_hits) return;
    atomic_fetch_add_explicit(&g_jit.jit_hits, (uint64_t)ts->pending_hits, memory_order_relaxed);
    ts->pending_hits = 0;
    for (unsigned i = 0; i < JPF_COUNT; ++i) {
        if (ts->profile[i]) atomic_fetch_add_explicit(&g_jit.profile[i], ts->profile[i], memory_order_relaxed);
        ts->profile[i] = 0;
    }
}

void w62_jit_get_profile(uint64_t out[JPF_COUNT]) {
    for (unsigned i = 0; i < JPF_COUNT; ++i)
        out[i] = atomic_load_explicit(&g_jit.profile[i], memory_order_relaxed);
}

void w62_jit_get_stats(uint64_t *jit_hits_out, uint64_t *jit_blocks_compiled_out, uint32_t *switches) {
    if (switches) *switches = (uint32_t)atomic_load_explicit(&g_jit.jit_evictions, memory_order_relaxed);
    if (jit_hits_out) *jit_hits_out = atomic_load_explicit(&g_jit.jit_hits, memory_order_relaxed);
    if (jit_blocks_compiled_out) *jit_blocks_compiled_out = atomic_load_explicit(&g_jit.jit_blocks_compiled, memory_order_relaxed);
}

static uint32_t w62_jit_lookup_pinned(struct w62_jit_thread_state *ts, const struct w62_jit_bank *b,
                                      uint32_t bi, uint64_t bep, uint64_t iep, uint64_t rip) {
    struct w62_jit_l1_entry *l1 = &ts->l1[w62_jit_slot_hash(rip) & (W62_JIT_L1_SLOTS - 1u)];
    if (l1->guest_rip == rip && l1->bank_idx == bi && l1->bank_epoch == bep &&
        l1->inval_epoch == iep && l1->slot_idx < W62_JIT_SLOTS) {
        const struct w62_jit_slot *cand = &b->slots[l1->slot_idx];
        if (atomic_load_explicit(&cand->state, memory_order_acquire) == W62_JIT_SLOT_READY && cand->guest_rip == rip)
            return l1->slot_idx;
    }
    uint32_t found = 0;
    if (w62_jit_bank_find(b, rip, &found)) {
        l1->guest_rip = rip; l1->bank_idx = bi; l1->slot_idx = found;
        l1->bank_epoch = bep; l1->inval_epoch = iep;
        return found;
    }
    return W62_JIT_SLOTS;
}

int w62_jit_try_exec(struct aotx_thread_context *ctx, struct w62_jit_thread_state *ts,
                     int32_t tls_slot, uint64_t *rip_io, uint64_t exec_lo, uint64_t exec_hi,
                     uint64_t stop_rip, uint64_t ec_code_bitmap, uint64_t rem_steps,
                     uint64_t *steps_out, uint64_t *fault_va_out,
                     w62_jit_host_step_fn host_step_fn, void *host_thread_opaque) {
    (void)host_step_fn; (void)host_thread_opaque;
    if (ts) ts->miss = M_OTHER;
    if (!ctx || !ts || !rip_io || tls_slot < 0 || (uint32_t)tls_slot >= W62_JIT_MAX_THREADS ||
        rem_steps < 1ULL || !atomic_load_explicit(&g_jit.ready, memory_order_acquire))
        return W62_JIT_RC_MISS;

    /* Wine may authorize guest execution via EC bitmap alone. Use the
     * validated 4K page for local chaining only, never for eager compilation
     * or DFE lookahead. AOT's singleton range is deliberately excluded. */
    bool page_only = ec_code_bitmap && !exec_lo && !exec_hi && *rip_io < (1ULL << 47);
    if (page_only) {
        exec_lo = *rip_io & ~4095ULL;
        exec_hi = exec_lo + 4096;
    }
    bool retried = false;
    uint64_t rip = *rip_io, iep;
retry_lookup:;
    uint64_t generation = atomic_load(&ras_epoch);
    iep = atomic_load_explicit(&g_jit.inval_epoch, memory_order_acquire);
    if (ts->l1_inval_epoch != iep) {
        memset(ts->l1, 0, sizeof(ts->l1));
        memset(ts->hot, 0, sizeof(ts->hot));
        memset(ts->asm_l1, 0, sizeof(ts->asm_l1));
        memset(ts->ic, 0, sizeof(ts->ic));
        ts->pending_indirect = 0;
        ts->l1_inval_epoch = iep;
        ts->asm_l1_bank_epoch = 0;
    }

    uint32_t bi = 0;
    for (;;) {
        bi = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire);
        atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, bi + 1u, memory_order_seq_cst);
        if (atomic_load_explicit(&g_jit.active_bank, memory_order_seq_cst) == bi) break;
    }
    struct w62_jit_bank *b = &g_jit.banks[bi];
    uint64_t bep = atomic_load_explicit(&b->epoch, memory_order_acquire);
    bool range_chain_ok = (exec_hi > exec_lo + 1ULL) &&
                          !(stop_rip && stop_rip >= exec_lo && stop_rip < exec_hi);
    if (range_chain_ok &&
        (ts->asm_l1_bank_idx != bi || ts->asm_l1_bank_epoch != bep ||
         ts->asm_l1_ec_bitmap != ec_code_bitmap || ts->asm_l1_stop != stop_rip ||
         !ts->asm_l1_module_epoch)) {
        memset(ts->asm_l1, 0, sizeof(ts->asm_l1));
        memset(ts->ic, 0, sizeof(ts->ic));
        ts->pending_indirect = 0;
        ts->asm_l1_bank_idx = bi;
        ts->asm_l1_bank_epoch = bep;
        ts->asm_l1_ec_bitmap = ec_code_bitmap;
        ts->asm_l1_stop = stop_rip;
        ts->asm_l1_module_epoch = 1;
    }
    uint64_t total_steps = 0, blocks_ran = 0;

    for (uint32_t burst = 0; burst < 64u; ++burst) {
        if (burst > 0u) {
            if (total_steps >= rem_steps || (stop_rip && rip == stop_rip) ||
                (ec_code_bitmap && w62_jit_is_ec(ec_code_bitmap, rip)) ||
                (exec_hi > exec_lo && (rip < exec_lo || rip >= exec_hi)) ||
                atomic_load_explicit(&g_jit.inval_epoch, memory_order_acquire) != iep ||
                atomic_load_explicit(&g_jit.active_bank, memory_order_acquire) != bi) break;
        }
        uint32_t sidx = w62_jit_lookup_pinned(ts, b, bi, bep, iep, rip);
        if (sidx == W62_JIT_SLOTS) break;

        const struct w62_jit_slot *slot = &b->slots[sidx];
        retried = true; /* A budget/stop rejection is not a cache miss. */
        if (stop_rip && stop_rip > slot->guest_rip && stop_rip < slot->guest_rip + slot->guest_len) break;
        if (slot->guard > rem_steps - total_steps) break;
        /* An existing chain cannot be entered under a different policy:
         * its direct entry may rely on a prepaid budget. */
        if (slot->exec_hi > slot->exec_lo + 1 && (!range_chain_ok ||
            (slot->page_only && stop_rip) || slot->page_only != page_only ||
            slot->exec_lo != exec_lo || slot->exec_hi != exec_hi)) break;

        /* A host SIGSEGV must never escape a C hash loop with a bank pinned. */
        uint8_t snap[W62_JIT_MAX_GUEST_BYTES];
        const uint32_t guest_len = slot->guest_len;
        if (!w62_jit_read(rip, snap, guest_len) || w62_jit_hash_bytes(snap, guest_len) != slot->code_hash) {
            atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
            ts->miss = M_SMC;
            w62_jit_invalidate_range(rip, guest_len);
            if (blocks_ran > 0u) { *rip_io = rip; if (steps_out) *steps_out = total_steps; return W62_JIT_RC_OK; }
            return W62_JIT_RC_MISS;
        }

        /* The bank pin protects every way. Admission still requires a
         * range-checked, hash-validated C entry, and excludes stop/AOT ranges. */
        bool admitted = range_chain_ok && slot->exec_lo == exec_lo && slot->exec_hi == exec_hi &&
                        rip >= exec_lo && rip < exec_hi && (!ec_code_bitmap || rip < (1ULL << 47));
        if (admitted) {
            struct w62_jit_asm_l1 *set = &ts->asm_l1[w62_jit_asm_l1_idx(rip)];
            unsigned way = 0;
            while (way < 3 && set[way].guest_rip != rip) ++way;
            for (; way; --way) set[way] = set[way-1];
            set[0] = (struct w62_jit_asm_l1){ rip, slot_rx(b,slot) };
            if (rip && rip == ts->pending_indirect) {
                struct w62_jit_asm_l1 *pair = ts->ic[ts->pending_source & 255];
                if (pair[0].guest_rip != rip) pair[1] = pair[0];
                pair[0] = set[0];
            }
            ts->pending_indirect = 0;
        }

        ts->profile[JPF_ENTRY]++;
        ts->profile[JPF_WORDS] += slot->code_bytes / 4;
        ts->profile[JPF_SAMPLE]++;
        uint64_t avail = rem_steps - total_steps;
        uint64_t budget = admitted ? (avail < W62_JIT_CHAIN_BUDGET ? avail : W62_JIT_CHAIN_BUDGET)
                                         : (uint64_t)slot->insn_count;
        struct w62_jit_exec_io io = {
            .generation = generation, .epoch = &ras_epoch, .ic = ts->ic,
            .next_rip = rip, .fault_va = 0, .budget = budget,
            .blocks = 0, .last_rip = 0, .l1 = admitted ? ts->asm_l1 : NULL, .ec_bitmap = ec_code_bitmap
        };

#if defined(__aarch64__)
        int raw_rc = w62_jit_enter_arm64(ctx, slot_rx(b,slot), &io);
        if (raw_rc == 1 || raw_rc == 2 || raw_rc == 3) {
            uintptr_t owner = (uintptr_t)&io;
            atomic_compare_exchange_strong_explicit(&w62_jit_rmw_owner, &owner, 0,
                                                    memory_order_release, memory_order_relaxed);
        }

        ts->profile[JPF_RAS] += (uint16_t)io.dispatch;
        ts->profile[JPF_IC] += io.ic_hits;
        ts->profile[JPF_RET] += (uint16_t)(io.dispatch >> 16) + (uint16_t)io.dispatch;
        ts->profile[JPF_IND] += (uint16_t)(io.dispatch >> 32);
        ts->profile[JPF_UNLINKED] += io.dispatch >> 48;
        if (raw_rc == W62_JIT_EXIT_BUDGET) {
            /* Rejected entry has not incremented hits; its incoming edge
             * was already counted. Do not charge a second block exit. */
            ts->profile[JPF_BUDGET]++;
            raw_rc = 0;
        } else if (raw_rc) {
            ts->profile[JPF_SPECIAL]++;
            ts->profile[raw_rc == W62_JIT_EXIT_RMW ? JPF_RMW : raw_rc == 2 ? JPF_DEOPT :
                        raw_rc == 3 ? JPF_BUS : raw_rc == W62_JIT_RC_FP ? JPF_FP : JPF_FAULT]++;
        }
        else if (io.fault_va == (1ULL << 16)) ts->profile[JPF_RET_C]++;
        else if (io.fault_va == (1ULL << 32)) {
            ts->profile[JPF_IND_C]++;
            ts->pending_indirect = io.next_rip;
            ts->pending_source = io.last_rip;
        }
        else if (io.fault_va == (1ULL << 48)) {
            ts->profile[JPF_DIRECT_C]++;
            uint32_t target;
            uint64_t dest = io.next_rip;
            unsigned why;
            if (dest == stop_rip || dest >= (1ULL << 47)) why = JPF_OTHER;
            else if (w62_jit_is_ec(ec_code_bitmap, dest)) why = JPF_EC;
            else if (!w62_jit_bank_find(b, dest, &target)) why = JPF_COLD;
            else if (b->slots[target].page_only) why = JPF_PAGE;
            else if (dest < exec_lo || dest >= exec_hi) why = JPF_RANGE;
            else why = JPF_LOCAL;
            ts->profile[why]++;
        }
        int is_sigbus_deopt = (raw_rc == 3);
        int rc = (raw_rc == W62_JIT_RC_FP) ? W62_JIT_RC_FP
               : (raw_rc == W62_JIT_EXIT_RMW) ? W62_JIT_EXIT_RMW
               : !raw_rc ? W62_JIT_RC_OK
               : (raw_rc == 2 || raw_rc == 3) ? W62_JIT_RC_DEOPT_S1A
               : W62_JIT_RC_FAULT;
#else
        int rc = w62_jit_exec_host(ctx, b, slot, &io, host_step_fn, host_thread_opaque, bi, bep, tls_slot);
#endif
        total_steps += io.budget <= budget ? budget - io.budget : budget;
        blocks_ran += io.blocks;
        ts->pending_hits += (uint32_t)io.blocks;
        if (ts->pending_hits >= W62_JIT_HIT_BATCH) w62_jit_flush_thread_hits(ts);
        rip = io.next_rip;
        if (rc != W62_JIT_RC_OK) {
            atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
#if defined(__aarch64__)
            if (is_sigbus_deopt) w62_jit_note_sigbus(io.last_rip ? io.last_rip : rip);
#endif
            if (rc == W62_JIT_EXIT_RMW) {
                struct w62_jit_rmw d;
                memcpy(&d, &io.last_rip, sizeof(d));
                if (w62_jit_rmw_exec(ctx, d, &io.fault_va)) {
                    rip += d.len;
                    rc = W62_JIT_RC_OK;
                } else rc = W62_JIT_RC_FAULT;
            }
            *rip_io = rip;
            if (fault_va_out) *fault_va_out = io.fault_va;
            if (steps_out) *steps_out = total_steps;
            return rc;
        }
#if !defined(__aarch64__)
        if (atomic_load_explicit(&g_jit.active_bank, memory_order_seq_cst) != bi ||
            atomic_load_explicit(&b->epoch, memory_order_acquire) != bep) break;
#endif
        if (!range_chain_ok || io.blocks == 0) break;
    }

    atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
    if (blocks_ran > 0u) { *rip_io = rip; if (steps_out) *steps_out = total_steps; return W62_JIT_RC_OK; }

    if (retried) { ts->miss = M_BUDGET; return W62_JIT_RC_MISS; }
    /* Two MRU ways: a pair colliding across pages must warm up even
     * for bounded calls without an EC map. Keep the table size fixed. */
    struct w62_jit_hot_entry *he = &ts->hot[((rip ^ (rip >> 12)) & (W62_JIT_HOT_SLOTS/2 - 1u)) * 2];
    if (he[0].rip != rip) {
        struct w62_jit_hot_entry other = he[1];
        he[1] = he[0];
        he[0] = other;
    }
    ts->miss = he->rip == rip ? M_WARM : he->rip ? M_CONFLICT : M_COLD;
    if (he->rip != rip) *he = (struct w62_jit_hot_entry){ .rip = rip };
    /* Open-ended Wine simulation: compile at block entry, not after warming
     * every interior PC individually in the direct-mapped hot table. Retain
     * the normal threshold for bounded calls and isolated unknown pages. */
    bool eager = !page_only && ec_code_bitmap && !stop_rip && exec_hi > exec_lo + 1u;
    if (!he->uncompilable && (eager || ++he->hits >= g_jit.hot_threshold)) {
        if (!w62_jit_begin_compile(host_thread_opaque, rip)) { ts->miss = M_LEASE; return W62_JIT_RC_MISS; }
        int ok = w62_jit_compile_and_insert(rip, exec_lo, exec_hi, ec_code_bitmap, page_only);
        w62_jit_end_compile();
        if (ok > 0) {
            he->hits = 0;
            retried = true; /* Compilation can flip banks. Re-pin once, never recurse. */
            goto retry_lookup;
        }
        he->uncompilable = ok < 0 ? (uint16_t)-ok : M_OTHER;
    }
    if (he->uncompilable) ts->miss = (enum w62_miss)he->uncompilable;
    return W62_JIT_RC_MISS;
}
