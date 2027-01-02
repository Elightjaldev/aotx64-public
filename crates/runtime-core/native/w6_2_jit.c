/* Stage 1B W^X Baseline JIT for w6_2_unixlib.c
 * INV-1: 0 x18/w18; INV-2: 16B native sp, x4=guest RSP; INV-3/4: precise fault/deopt;
 * INV-5: dual-map memfd RW+RX (W^X=0); INV-6: dc cvau->dsb ish->ic ivau->dsb ish->isb.
 * 64 MiB ping-pong banks + ARMv8 CMODX direct block chaining (B stub <-> B rel26)
 * + in-ASM L1 indirect/RET dispatch with full SMC/unmap/protect unlinking. */
#define _GNU_SOURCE
#include "w10_va.h"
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
#define W62_JIT_MAX_INSNS        112U
#define W62_JIT_MAX_WORDS        2240U
#define W62_JIT_MAX_GUEST_BYTES  896U
/* Two contiguous code pages and up to two DFE lookahead destinations. */
#define W62_PAGE_LINKS 4U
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
#define W62_JIT_BIGBLOCK_FWD_LIMIT 512U
#define W62_JIT_MAX_DCACHE_ATTACHED 32U
#define W62_JIT_MAX_SLOT_RELOCS     32U
#define W62_JIT_EMITTER_REV         0x20260103U
#define W62_JIT_MAX_VOLATILE_MODS  32U
#define W62_JIT_HOTPAGE_SLOTS      4096U
#define W62_JIT_HOTPAGE_THRESH     4U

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

_Atomic uint64_t w62_leaves[W62_LEAF_COUNT];
/* Monotone candidate sets, never a source of executable addresses. Stale
 * bits after unmap cost one comparison, not a way around epoch validation.
 * Bits [11:4] give the probe a small footprint even for unrelated CALLs. */
static _Atomic uint32_t w62_leaf_candidates[256] __attribute__((used));
void w62_jit_publish_leaf(unsigned index, uint64_t va) {
    if (index >= W62_LEAF_COUNT || !va) return;
    atomic_store(&w62_leaves[index], va);
    atomic_fetch_or_explicit(&w62_leaf_candidates[(va >> 4) & 255],
                             1u << index, memory_order_release);
}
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
    struct w62_ras *ras;             /* 0x60 */
    uint64_t teb, counts[W62_LEAF_KINDS];
    uint64_t reserve;
    const uint32_t *const *doorbell;
    uint64_t dispatch_high[4];
    uint32_t interrupted;

};

_Static_assert(offsetof(struct w62_jit_exec_io, counts) == 112 && W62_LEAF_COUNT <= 32 &&
               W62_LEAF_KINDS == 17 && JPF_ADDREF - JPF_TLS == 14, "ASM leaf dispatch and counts");
_Static_assert(offsetof(struct w62_jit_exec_io, reserve) == 248 && offsetof(struct w62_jit_exec_io, interrupted) == 296 &&
               JPF_REFILL-JPF_TLS == 16, "refill offsets");
_Static_assert(offsetof(struct w62_jit_exec_io, ras) == 96, "io.ras");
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
    uint32_t rx_off, incoming, page_next[W62_PAGE_LINKS], ec_entry_off;
    uint16_t guest_len, code_bytes, patch_word[2];
    uint8_t peek_len[2], insn_count, exit_count, has_self_loop, guard;
    uint8_t page_only:1, i386:1, is_superblock:1, xmm_res:1, callret2:1, has_flagm:1, _pad_flags:2;
    uint8_t call;
#if !defined(__aarch64__)
    struct w62_jit_host_memop *host_ops;
#endif
};

#if defined(__aarch64__)
_Static_assert(sizeof(struct w62_jit_slot) == 112, "bank slot footprint");
#endif
_Static_assert(W62_JIT_MAX_WORDS*4 <= UINT16_MAX && W62_JIT_MAX_INSNS <= UINT8_MAX &&
               W62_JIT_MAX_GUEST_BYTES <= UINT16_MAX, "packed slot fields");
struct w62_jit_slot_reloc {
    uint16_t word_idx;
    uint16_t kind;
    uint64_t val; /* helper sym ID for HELPER_SYM, or guest VA for GUEST_RVA */
};

struct w62_jit_slot_dcache {
    uint32_t reloc_base;
    uint16_t reloc_count;
    uint16_t budget_word;
    uint16_t loop_exit;
    uint8_t  dcache_ok;
    uint8_t  refill;
};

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
    struct w62_jit_slot_dcache *dcache_meta;
    struct w62_jit_slot_reloc *reloc_pool;
    uint32_t reloc_pool_len;
    uint32_t reloc_pool_cap;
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

enum {
    W62_DCACHE_SLOT_FREE     = 0,
    W62_DCACHE_SLOT_ACTIVE   = 1,
    W62_DCACHE_SLOT_RETIRING = 2,
};

struct w62_jit_dcache_mod {
    int state;
    uint32_t gen;
    uint32_t refcnt;
    uint64_t module_base;
    uint64_t module_size;
    aotx_dcache_loaded_t loaded;
    const uint8_t *code_rx;
    size_t code_map_len;
};

struct w62_jit_vol_mod {
    int active;
    uint64_t module_base;
    uint64_t module_size;
    uint32_t *access_rvas;
    size_t n_access;
    struct w62_volatile_range *ranges;
    size_t n_ranges;
};

struct w62_jit_hotpage_entry {
    _Atomic uint64_t page_state; /* (page_num << 1) | promoted */
    _Atomic uint32_t count;
};

static struct {
    _Atomic uint32_t ready, active_bank;
    _Atomic uint64_t inval_epoch, jit_hits, jit_blocks_compiled, jit_evictions;
    _Atomic uint64_t sigbus_deopts, dfe_elided;
    _Atomic uint64_t profile[JPF_COUNT];
    _Atomic uint64_t tso18_superblocks, tso18_back_edges_linked, tso18_xmm_kept;
    _Atomic uint64_t tso18_callret2_hits, tso18_callret2_mismatches;
    _Atomic uint64_t tso18_flagm_emits, tso18_peephole_hits;
    _Atomic uint64_t tso18_dcache_hits, tso18_dcache_saves, tso18_dcache_misses;
    _Atomic uint64_t w14_volatile_elided, w14_volatile_kept;
    _Atomic uint64_t w14_fastnan_emits, w14_fastround_emits;
    _Atomic uint64_t w14_scalar_renames, w14_xmm_hoists;
    _Atomic uint64_t w14_hotpage_promotions, w14_hotpage_checks;
    _Atomic uint64_t w14_pause_yields, w14_two_phase_publishes;
    _Atomic int has_lrcpc, has_ilrcpc, has_flagm, has_flagm2;
    _Atomic uint32_t dcache_attached_count;
    _Atomic uintptr_t rx_lo[W62_JIT_BANKS], rx_hi[W62_JIT_BANKS];
    _Atomic uint64_t dcache_rx_seq[W62_JIT_MAX_DCACHE_ATTACHED];
    _Atomic uintptr_t dcache_rx_lo[W62_JIT_MAX_DCACHE_ATTACHED], dcache_rx_hi[W62_JIT_MAX_DCACHE_ATTACHED];
    uint32_t hot_threshold;
    pthread_mutex_t compile_lock;
    pthread_cond_t dcache_cv;
    pthread_rwlock_t vol_lock;
    struct w62_jit_bank banks[W62_JIT_BANKS];
    struct w62_jit_pin_pad pins[W62_JIT_MAX_THREADS];
    struct w62_jit_sigbus_track sigbus_track[W62_JIT_SIGBUS_TRACK_SLOTS];
    struct w62_jit_dcache_mod dcache_mods[W62_JIT_MAX_DCACHE_ATTACHED];
    struct w62_jit_vol_mod vol_mods[W62_JIT_MAX_VOLATILE_MODS];
    struct w62_jit_hotpage_entry hotpages[W62_JIT_HOTPAGE_SLOTS];
#if defined(__aarch64__)
    struct sigaction prev_segv, prev_bus, prev_ill;
    bool catch_ill;
    int sig_installed;
    _Atomic int has_prev_segv;
#endif
} g_jit = {
    .compile_lock = PTHREAD_MUTEX_INITIALIZER,
    .dcache_cv = PTHREAD_COND_INITIALIZER,
    .vol_lock = PTHREAD_RWLOCK_INITIALIZER
};

/* Lock-free seqlock protocol for dcache RX range publication/inspection.
 * Writers hold g_jit.compile_lock; readers (incl. SIGSEGV handler) are wait-free/bounded. */
static inline void w62_dcache_rx_publish_locked(unsigned slot, uintptr_t lo, uintptr_t hi) {
    if (slot >= W62_JIT_MAX_DCACHE_ATTACHED) return;
    uint64_t seq = atomic_load_explicit(&g_jit.dcache_rx_seq[slot], memory_order_relaxed);
    atomic_store_explicit(&g_jit.dcache_rx_seq[slot], seq + 1u, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&g_jit.dcache_rx_lo[slot], lo, memory_order_release);
    atomic_store_explicit(&g_jit.dcache_rx_hi[slot], hi, memory_order_release);
    atomic_store_explicit(&g_jit.dcache_rx_seq[slot], seq + 2u, memory_order_release);
}

__attribute__((unused))
static inline bool w62_dcache_rx_read_range(unsigned slot, uintptr_t *lo_out, uintptr_t *hi_out) {
    if (slot >= W62_JIT_MAX_DCACHE_ATTACHED) return false;
    for (unsigned tries = 0u; tries < 8u; ++tries) {
        uint64_t s1 = atomic_load_explicit(&g_jit.dcache_rx_seq[slot], memory_order_acquire);
        if (s1 & 1u) continue;
        uintptr_t lo = atomic_load_explicit(&g_jit.dcache_rx_lo[slot], memory_order_acquire);
        uintptr_t hi = atomic_load_explicit(&g_jit.dcache_rx_hi[slot], memory_order_acquire);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&g_jit.dcache_rx_seq[slot], memory_order_acquire);
        if (s1 == s2) {
            *lo_out = lo;
            *hi_out = hi;
            return true;
        }
    }
    return false;
}

__attribute__((unused))
static inline void w62_dcache_init_exec_io(struct w62_jit_exec_io *io,
                                           struct w62_ras *dc_ras,
                                           const struct aotx_thread_context *ctx,
                                           uint64_t rip, uint32_t guard, uint32_t insns,
                                           uint64_t generation, uint64_t ec_code_bitmap,
                                           void *ic) {
    memset(dc_ras, 0, sizeof(*dc_ras));
    uint32_t budget = (guard > insns) ? guard : insns;
    *io = (struct w62_jit_exec_io){
        .doorbell = NULL, .reserve = 0,
        .teb = ctx->gs_base, .ras = dc_ras,
        .generation = generation, .epoch = &ras_epoch, .ic = ic,
        .next_rip = rip, .fault_va = 0, .budget = budget,
        .blocks = 0, .last_rip = 0, .l1 = NULL, .ec_bitmap = ec_code_bitmap
    };
}

#if defined(__aarch64__)
__attribute__((visibility("hidden")))
extern int w62_jit_enter_arm64(struct aotx_thread_context *ctx, const void *rx_pc,
                               struct w62_jit_exec_io *io);
__attribute__((visibility("hidden"))) extern void w62_jit_fault_epilogue(void);
extern char w62_leaf_start[], w62_leaf_end[], w62_leaf_stack[];
extern void w62_leaf(void);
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
    "  sub sp,sp,#336\n  W62J_NAT stp\n  mrs x16,fpcr\n  mrs x17,fpsr\n  stp x16,x17,[sp,#256]\n"
    "  mov x29,sp\n  ldr x17,[x2,#0x28]\n  stp x2,x17,[x29,#0]\n"
    "  str xzr,[x29,#16]\n" /* accumulated dispatcher entries in unused frame space */
    /* The per-thread ring is only consumed after re-pinning its generation. */
    "  adr x16,.Ldispatch\n"
    "  adr x17,.Lguest_ret\n"
    "  stp x16,x17,[x29,#272]\n"
    "  ldr x16,[x2,#96]\n  str x16,[x29,#288]\n"
    "  ldp x16,x17,[x2,#64]\n"
    "  stp x16,x17,[x29,#296]\n"
    "  ldr x16,[x2,#80]\n"
    "  str x16,[x29,#312]\n"
    "  adr x16,.Lrefill\n  str x16,[x29,#320]\n"
    "  mov x28,x0\n  mov x16,x1\n  ldr x25,[x2,#0x10]\n  mov x26,xzr\n"
    "  ldr x27,[x2,#0x38]\n  str x27,[x29,#24]\n"
    "  ldr x20,[x2]\n  mov x22,xzr\n"
    "  ldr w19,[x28,#0x68]\n  ldr w17,[x28,#0x64]\n  bic w19,w19,#0x400\n  orr w19,w19,w17,lsl #10\n"
    "  W62J_GUEST ldp\n"
    "10:\n  mov x23,x20\n"
    "  br x16\n"
    ".hidden w62_leaf,w62_leaf_start,w62_leaf_end,w62_leaf_stack\n"
    ".globl w62_leaf,w62_leaf_start,w62_leaf_end,w62_leaf_stack\n"
    "w62_leaf:\n"
    "  cbz x20, .Lmiss\n"
    "  ldr x16,[x29,#24]\n"
    "  cbz x16,.Lmiss\n"
    /* x24 is scratch on both the uncommitted CALL and tail-dispatch paths.
     * Do not touch the EC bitmap or guest memory before the full RIP match. */
    "  adrp x16,w62_leaf_candidates\n"
    "  add x16,x16,:lo12:w62_leaf_candidates\n"
    "  ubfx x17,x20,#4,#8\n"
    "  add x16,x16,x17,lsl #2\n"
    "  ldar w24,[x16]\n"
    "  cbz w24,.Lmiss\n"
    ".Lfind:\n"
    "  rbit w27,w24\n"
    "  clz w27,w27\n"
    "  adrp x16,w62_leaves\n"
    "  add x16,x16,:lo12:w62_leaves\n"
    "  add x16,x16,x27,lsl #3\n"
    "  ldar x17,[x16]\n"
    "  cmp x20,x17\n"
    "  b.eq .Lverify\n"
    "  sub w16,w24,#1\n"
    "  ands w24,w24,w16\n"
    "  b.ne .Lfind\n"
    ".Lmiss:\n"
    "  cbz x30,.Ltail_miss\n"
    "  ret\n"
    ".Lverify:\n"
    "  ldp x16,x17,[x29,#296]\n"
    "  ldar x17,[x17]\n"
    "  cmp x16,x17\n"
    "  b.ne .Lmiss\n"
    "  ldr x16,[x29,#24]\n"
    "  lsr x17,x20,#18\n"
    "  ldr x16,[x16,x17,lsl #3]\n"
    "  lsr x17,x20,#12\n"
    "  lsr x16,x16,x17\n"
    "  tbz x16,#0,.Lmiss\n"
    /* A direct thunk or tail JMP has already committed the guest CALL.
     * Validate the exact EC destination and pin before reading its stack.
     * A nonzero LR distinguishes the uncommitted CALL from this path. */
    "  cbnz x30,.Largs\n"
    "  mov x22,x20\n"
    "w62_leaf_stack:\n"
    "  ldr x21,[x4]\n"
    ".Largs:\n"
    "  cmp w27,#6\n"
    "  b.hs .Lextra\n"
    "  cbnz x27,.Lcrt\n"
    "  cmp w1,#64\n"
    "  b.hs .Lmiss\n"
    "  ldr x16,[x29]\n"
    "  ldr x16,[x16,#104]\n"
    "  cbz x16,.Lmiss\n"
    "  add x24,x16,#1,lsl #12\n  add x24,x24,#0x480\n"
    "  add x24,x24,w1,uxtw #3\n"
    "  add x16,x16,#0x68\n"
    "  b .Ltls\n"
    ".Lcrt:\n"
    "  cmp w27,#1\n"
    "  b.ne .Ldata\n"
    "  fmov x16,d0\n"
    "  ubfx x16,x16,#52,#11\n"
    "  cmp x16,#2047\n"
    "  cset w0,ne\n"
    "  b .Ldone\n"
    ".Ldata:\n"
    "  cmp w27,#5\n"
    "  b.eq .Lwcs\n"
    /* The guest GPRs stay live until the last store. Bound the work per
     * doorbell check. Copy backwards only when source overlaps from below. */
    "  cbz x8,.Lcopyret\n"
    "  cmp x8,#16,lsl #12\n"
    "  b.hi .Lmiss\n"
    /* INV-3/INV-7: require [dst,dst+n) and (for copy/move) [src,src+n) to stay
     * inside a single 4 KiB page so a mid-copy fault can never leave partial writes. */
    "  and x16,x1,#0xfff\n"
    "  add x16,x16,x8\n"
    "  cmp x16,#0x1000\n"
    "  b.hi .Lmiss\n"
    "  cmp w27,#4\n"
    "  b.eq 1f\n"
    "  and x16,x2,#0xfff\n"
    "  add x16,x16,x8\n"
    "  cmp x16,#0x1000\n"
    "  b.hi .Lmiss\n"
    "1:\n"
    "  mov x24,x1\n"
    "  mov x17,x8\n"
    "  dmb ish\n"
    "  cmp w27,#4\n"
    "  b.eq .Lfill\n"
    "  mov x16,x2\n"
    "  sub x24,x1,x2\n"
    "  cmp x24,x8\n"
    "  mov x24,x1\n"
    "  b.hs .Lforward\n"
    "  add x24,x24,x8\n"
    "  add x16,x16,x8\n"
    "  b .Lreverse\n"
    "w62_leaf_start:\n"
    ".Ltls:\n"
    "  ldar x17,[x24]\n"
    "  stlr wzr,[x16]\n"
    "  mov x0,x17\n"
    "  b .Ldone\n"
    ".Lreverse:\n"
    "  cmp x17,#16\n"
    "  b.lo 2f\n"
    "1: ldr q16,[x16,#-16]!\n"
    "  str q16,[x24,#-16]!\n"
    "  sub x17,x17,#16\n"
    "  cmp x17,#16\n"
    "  b.hs 1b\n"
    "2: cbz x17,.Ldrain\n"
    "3: ldr b16,[x16,#-1]!\n"
    "  str b16,[x24,#-1]!\n"
    "  subs x17,x17,#1\n"
    "  b.ne 3b\n"
    "  b .Ldrain\n"
    ".Lforward:\n"
    "  cmp x17,#16\n"
    "  b.lo 2f\n"
    "1: ldr q16,[x16],#16\n"
    "  str q16,[x24],#16\n"
    "  sub x17,x17,#16\n"
    "  cmp x17,#16\n"
    "  b.hs 1b\n"
    "2: cbz x17,.Ldrain\n"
    "3: ldr b16,[x16],#1\n"
    "  str b16,[x24],#1\n"
    "  subs x17,x17,#1\n"
    "  b.ne 3b\n"
    "  b .Ldrain\n"
    ".Lfill:\n"
    "  dup v16.16b,w2\n"
    "  cmp x17,#16\n"
    "  b.lo 2f\n"
    "1: str q16,[x24],#16\n"
    "  sub x17,x17,#16\n"
    "  cmp x17,#16\n"
    "  b.hs 1b\n"
    "2: cbz x17,.Ldrain\n"
    "3: str b16,[x24],#1\n"
    "  subs x17,x17,#1\n"
    "  b.ne 3b\n"
    ".Ldrain:\n"
    "  dmb ish\n"
    ".Lcopyret:\n"
    "  mov x0,x1\n"
    "  b .Ldone\n"
    ".Lwcs:\n"
    "  cmp x8,#4096\n"
    "  b.hi .Lmiss\n"
    "  mov x24,xzr\n"
    "  cbz x8,2f\n"
    "1: ldrh w16,[x1,x24,lsl #1]\n"
    "  dmb ishld\n"
    "  ldrh w17,[x2,x24,lsl #1]\n"
    "  dmb ishld\n"
    "  cmp w16,w17\n"
    "  b.ne 3f\n"
    "  cbz w16,2f\n"
    "  add x24,x24,#1\n"
    "  cmp x24,x8\n"
    "  b.lo 1b\n"
    "2: mov w0,wzr\n"
    "  b .Ldone\n"
    "3: sub w0,w16,w17\n"
    /* Wine ntdll/sync.c: low half holds exclusive owner/waiters; high
     * half counts readers. One failed conditional store goes to Wine.
     * Fast math uses Horner evaluation for |x|<=1.5; for acos reduce
     * asin to |z|<=1/2. NaNs, domain errors and large arguments miss. */
    "  b .Ldone\n"
    ".Lextra:\n"
    "  cmp w27,#8\n"
    "  b.hs .Lmath\n"
    "  tst x1,#3\n"
    "  b.ne .Lmiss\n"
    "  dmb ish\n"
    "  ldaxr w16,[x1]\n"
    "  tst w16,#0xffff\n"
    "  b.ne .Labort_lock\n"
    "  cmp w27,#6\n"
    "  b.ne .Lrelease\n"
    "  adds w17,w16,#16,lsl #12\n"
    "  b.cs .Labort_lock\n"
    "  b .Lcas\n"
    ".Lrelease:\n"
    "  cbz w16,.Labort_lock\n"
    "  sub w17,w16,#16,lsl #12\n"
    ".Lcas:\n"
    "  stlxr w24,w17,[x1]\n"
    "  cbnz w24,.Lmiss\n"
    "  dmb ish\n"
    "  b .Ldone\n"
    ".Labort_lock:\n"
    "  clrex\n"
    "  b .Lmiss\n"
    /* Refcount transitions 0->1 and 1->0 run device/resource callbacks.
     * Never update first and try to undo; fall back before the store. */
    ".Laux:\n"
    "  cmp w27,#13\n"
    "  b.eq .Lthread_id\n"
    "  b.hi .Ldxvk_ref\n"
    "  fmov x16,d0\n"
    "  and x16,x16,#0x7fffffffffffffff\n"
    "  mov x17,#0x7ff0000000000000\n"
    "  cmp x16,x17\n"
    "  cset w0,hi\n"
    "  b .Ldone\n"
    ".Lthread_id:\n"
    "  ldr x16,[x29]\n"
    "  ldr x16,[x16,#104]\n"
    "  cbz x16,.Lmiss\n"
    "  ldr w0,[x16,#0x48]\n"
    "  b .Ldone\n"
    ".Ldxvk_ref:\n"
    "  tst x1,#3\n"
    "  b.ne .Lmiss\n"
    "  add x24,x1,#8\n"
    "  ldaxr w16,[x24]\n"
    "  cbz w16,.Labort_lock\n"
    /* Same validated implementation for textures, buffers and RTVs. */
    "  and w27,w27,#1\n"
    "  add w27,w27,#14\n"
    "  tbnz w27,#0,.Ldxvk_dec\n"
    "  adds w17,w16,#1\n"
    "  b.cs .Labort_lock\n"
    "  b .Ldxvk_store\n"
    ".Ldxvk_dec:\n"
    "  subs w17,w16,#1\n"
    "  b.eq .Labort_lock\n"
    ".Ldxvk_store:\n"
    "  stlxr w16,w17,[x24]\n"
    "  cbnz w16,.Lmiss\n"
    "  mov w0,w17\n"
    "  b .Ldone\n"
    ".Lmath:\n"
    "  cmp w27,#12\n"
    "  b.hs .Laux\n"
    "  adrp x16,fast_fp\n"
    "  ldrb w16,[x16,:lo12:fast_fp]\n"
    "  cbz w16,.Lmiss\n"
    "  ldr w16,[x28,#0x60]\n" /* ctx->mxcsr (rt_abi.h) */
    "  mov w17,#0x1f80\n"
    "  cmp w16,w17\n"
    "  b.ne .Lmiss\n"
    "  cmp w27,#11\n"
    "  b.ne .Ltrig\n"
    "  fcmp s0,#0.0\n"
    "  b.lt .Lmiss\n"
    "  fsqrt s16,s0\n"
    "  mov v0.s[0],v16.s[0]\n"
    "  b .Ldone\n"
    ".Ltrig:\n"
    "  fabs d19,d0\n"
    "  cmp w27,#10\n"
    "  b.eq .Lacos\n"
    "  fmov d16,#1.5\n"
    "  fcmp d19,d16\n"
    "  b.hi .Lmiss\n"
    "  fmov d19,d0\n"
    "  adr x16,.Lsin_coefs\n"
    "  mov w17,#9\n"
    "  cmp w27,#8\n"
    "  b.eq .Lpoly\n"
    "  adr x16,.Lcos_coefs\n"
    "  mov w17,#10\n"
    "  b .Lpoly\n"
    ".Lacos:\n"
    "  fmov d16,#1.0\n"
    "  fcmp d19,d16\n"
    "  b.hi .Lmiss\n"
    "  fmov d20,#0.5\n"
    "  fcmp d19,d20\n"
    "  b.hi .Lhalf\n"
    "  fmov d19,d0\n"
    "  b .Lasin\n"
    ".Lhalf:\n"
    "  fsub d19,d16,d19\n"
    "  fmul d19,d19,d20\n"
    "  fsqrt d19,d19\n"
    ".Lasin:\n"
    "  adr x16,.Lasin_coefs\n"
    "  mov w17,#22\n"
    ".Lpoly:\n"
    "  fmul d20,d19,d19\n"
    "  ldr d16,[x16],#8\n"
    "1: ldr d17,[x16],#8\n"
    "  fmadd d16,d16,d20,d17\n"
    "  subs w17,w17,#1\n"
    "  b.ne 1b\n"
    "  cmp w27,#9\n"
    "  b.eq .Ltrig_done\n"
    "  fmul d16,d16,d19\n"
    "  b.lo .Ltrig_done\n"
    "  fabs d19,d0\n"
    "  fmov d20,#0.5\n"
    "  fcmp d19,d20\n"
    "  b.hi .Ldouble\n"
    "  ldr d17,.Lhalfpi\n"
    "  fsub d16,d17,d16\n"
    "  b .Ltrig_done\n"
    ".Ldouble:\n"
    "  fadd d16,d16,d16\n"
    "  fcmp d0,#0.0\n"
    "  b.ge .Ltrig_done\n"
    "  ldr d17,.Lpi\n"
    "  fsub d16,d17,d16\n"
    ".Ltrig_done:\n"
    "  mov v0.d[0],v16.d[0]\n"
    "  b .Ldone\n"
    ".pushsection .rodata\n"
    ".balign 8\n"
    ".Lpi: .double 3.141592653589793\n"
    ".Lhalfpi: .double 1.5707963267948966\n"
    ".Lsin_coefs:\n"
    "  .double -8.220635246624329496e-18\n"
    "  .double 2.811457254345520598e-15\n"
    "  .double -7.647163731819816406e-13\n"
    "  .double 1.605904383682161334e-10\n"
    "  .double -2.505210838544172022e-08\n"
    "  .double 2.755731922398589251e-06\n"
    "  .double -1.984126984126984125e-04\n"
    "  .double 8.333333333333333218e-03\n"
    "  .double -1.666666666666666574e-01\n"
    "  .double 1.000000000000000000e+00\n"
    ".Lcos_coefs:\n"
    "  .double 4.110317623312164844e-19\n"
    "  .double -1.561920696858622527e-16\n"
    "  .double 4.779477332387385253e-14\n"
    "  .double -1.147074559772972451e-11\n"
    "  .double 2.087675698786810019e-09\n"
    "  .double -2.755731922398588828e-07\n"
    "  .double 2.480158730158730157e-05\n"
    "  .double -1.388888888888888942e-03\n"
    "  .double 4.166666666666666435e-02\n"
    "  .double -5.000000000000000000e-01\n"
    "  .double 1.000000000000000000e+00\n"
    ".Lasin_coefs:\n"
    "  .double 2.657870638207290078e-03\n"
    "  .double 2.846178401108942057e-03\n"
    "  .double 3.057821649258030648e-03\n"
    "  .double 3.297059503473484879e-03\n"
    "  .double 3.569205393825934745e-03\n"
    "  .double 3.880964558837669050e-03\n"
    "  .double 4.240907093679363235e-03\n"
    "  .double 4.660143486915096188e-03\n"
    "  .double 5.153309682319904585e-03\n"
    "  .double 5.740037670841923595e-03\n"
    "  .double 6.447210311889648750e-03\n"
    "  .double 7.312525873598845448e-03\n"
    "  .double 8.390335809616815063e-03\n"
    "  .double 9.761609529194078400e-03\n"
    "  .double 1.155180089613970507e-02\n"
    "  .double 1.396484375000000069e-02\n"
    "  .double 1.735276442307692388e-02\n"
    "  .double 2.237215909090909186e-02\n"
    "  .double 3.038194444444444406e-02\n"
    "  .double 4.464285714285714385e-02\n"
    "  .double 7.499999999999999722e-02\n"
    "  .double 1.666666666666666574e-01\n"
    "  .double 1.000000000000000000e+00\n"
    ".popsection\n"
    "w62_leaf_end:\n"
    ".Ldone:\n"
    "  ldr x16,[x29]\n"
    "  add x16,x16,x27,lsl #3\n"
    "  ldr x17,[x16,#112]\n"
    "  add x17,x17,#1\n"
    "  str x17,[x16,#112]\n"
    "  mov x20,x21\n"
    "  cbnz x30,.Linline_ret\n"
    "  add x4,x4,#8\n"
    "  b .Lguest_ret\n"
    ".Linline_ret:\n"
    "  mov x17,xzr\n"
    "  b .Ldispatch\n"
    /* Slice exhausted. Check the actual suspend word and module epoch,
     * then replenish from the caller's bounded allowance. Drain the four
     * packed counters before any lane could overflow. */
    ".Lrefill:\n"
    "  ldr x16,[x29]\n"
    "  ldr x17,[x16,#256]\n"
    "  cbz x17,.Lbudget_out\n"
    "  ldar x17,[x17]\n"
    "  cbz x17,.Lbudget_out\n"
    "  ldar w17,[x17]\n"
    "  cbnz w17,.Linterrupt\n"
    "  ldp x17,x21,[x29,#296]\n"
    "  ldar x21,[x21]\n"
    "  cmp x17,x21\n"
    "  b.ne .Lbudget_out\n"
    "  ldr x17,[x16,#248]\n"
    "  cbz x17,.Lbudget_out\n"
    "  mov x21,#16384\n"
    "  cmp x17,x21\n"
    "  csel x21,x17,x21,lo\n"
    "  sub x17,x17,x21\n"
    "  str x17,[x16,#248]\n"
    "  add x25,x25,x21\n"
    "  ldr x17,[x16,#240]\n"
    "  add x17,x17,#1\n"
    "  str x17,[x16,#240]\n"
    "  ldr x17,[x29,#16]\n"
    "  str xzr,[x29,#16]\n"
    "  ubfx x21,x17,#0,#16\n"
    "  ldr x24,[x16,#264]\n"
    "  add x24,x24,x21\n"
    "  str x24,[x16,#264]\n"
    "  ubfx x21,x17,#16,#16\n"
    "  ldr x24,[x16,#272]\n"
    "  add x24,x24,x21\n"
    "  str x24,[x16,#272]\n"
    "  ubfx x21,x17,#32,#16\n"
    "  ldr x24,[x16,#280]\n"
    "  add x24,x24,x21\n"
    "  str x24,[x16,#280]\n"
    "  ubfx x21,x17,#48,#16\n"
    "  ldr x24,[x16,#288]\n"
    "  add x24,x24,x21\n"
    "  str x24,[x16,#288]\n"
    "  cbnz x30,2f\n"
    "  mov x20,x23\n"
    "  mov x17,xzr\n"
    "  b .Ldispatch\n"
    "2: br x30\n"
    ".Linterrupt:\n"
    "  mov w17,#1\n"
    "  str w17,[x16,#296]\n"
    ".Lbudget_out:\n"
    "  mov x20,x23\n"
    "  mov w17,#6\n"
    "  b w62_jit_fault_epilogue\n"
    ".Lguest_ret:\n"
    "  ldr x16,[x29,#288]\n"
    "  ldr x17,[x16]\n"
    "  cbz x17,.Lret_miss\n"
    "  sub x17,x17,#1\n"
    "  str x17,[x16]\n" /* pop even on mismatch; keep older hints */
    "  and x17,x17,#63\n"
    "  add x17,x16,x17,lsl #4\n"
    "  ldp x21,x30,[x17,#8]\n"
    "  str xzr,[x17,#16]\n" /* never reuse a wrapped, popped continuation */
    "  cbz x30,.Lret_miss\n"
    "  cmp x20,x21\n"
    "  b.ne .Lret_miss\n"
    "  ldr x27,[x29,#24]\n"
    "  cbz x27,.Lret_epoch\n"
    "  lsr x21,x20,#47\n"
    "  cbnz x21,.Lret_miss\n"
    "  lsr x21,x20,#18\n"
    "  ldr x17,[x27,x21,lsl #3]\n"
    "  lsr x21,x20,#12\n"
    "  lsr x17,x17,x21\n"
    "  tbnz x17,#0,.Lret_miss\n"
    ".Lret_epoch:\n"
    "  ldp x17,x21,[x29,#296]\n"
    "  ldar x21,[x21]\n"
    "  cmp x17,x21\n"
    "  b.ne .Lret_miss\n"
    "  ldr x16,[x29,#16]\n"
    "  add x16,x16,#1\n"
    "  str x16,[x29,#16]\n"
    "  mov x23,x20\n"
    "  ret\n"
    ".Lret_miss:\n"
    "  mov x17,#0x10000\n"
    ".Ldispatch:\n"
    /* Normal exit tags are single MOVZ instructions, replacing MOV w17,wzr.
     * Only an unpatched direct exit reaches here. L1 hits never return to C. */
    "  tst w17,#0xffff\n  b.ne w62_jit_fault_epilogue\n"
    "  ldr x16,[x29,#16]\n  add x16,x16,x17\n  str x16,[x29,#16]\n"
    "  mov x22,x17\n"
    "  cbz x25,.Lexhausted\n"
    "  ldr x16,[x29,#8]\n"
    "  cbz x16,11f\n"
    /* Source-indexed two-way IC, populated only by hash-validated C
     * entries. Like L1, no bitmap dereference until a full RIP match. */
    "  tbz x22,#32,.Ll1\n"
    "  ldr x27,[x29,#312]\n"
    "  lsr x17,x23,#4\n  eor x17,x17,x23,lsr #12\n  and x17,x17,#255\n"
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
    /* EC bitmap lookups cannot precede a validated RIP match. Preserve
     * the exit tag in the unused fault field until the tail check commits. */
    "  cbz x25,.Lexit\n"
    "  lsr x17,x22,#32\n"
    "  cbz x17,.Lexit\n"
    "  ldr x16,[x29]\n"
    "  str x22,[x16,#8]\n"
    "  mov x30,xzr\n"
    "  b w62_leaf\n"
    ".Lexhausted:\n"
    "  mov x23,x20\n  mov x30,xzr\n  b .Lrefill\n"
    ".Ltail_miss:\n"
    "  ldr x16,[x29]\n"
    "  ldr x22,[x16,#8]\n"
    ".Lexit:\n"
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
    "  W62J_NAT ldp\n  add sp,sp,#336\n  ret\n"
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
        bool in_jit_rx = (pc == (uintptr_t)w62_leaf_stack ||
                          (pc >= (uintptr_t)w62_leaf_start && pc < (uintptr_t)w62_leaf_end));
        for (unsigned b = 0; !in_jit_rx && b < W62_JIT_BANKS; ++b) {
            uintptr_t lo = atomic_load_explicit(&g_jit.rx_lo[b], memory_order_acquire);
            uintptr_t hi = atomic_load_explicit(&g_jit.rx_hi[b], memory_order_acquire);
            if (lo && pc >= lo && pc < hi) in_jit_rx = true;
        }
        for (unsigned d = 0; !in_jit_rx && d < W62_JIT_MAX_DCACHE_ATTACHED; ++d) {
            uintptr_t lo = 0u, hi = 0u;
            if (w62_dcache_rx_read_range(d, &lo, &hi) && lo && hi > lo && pc >= lo && pc < hi)
                in_jit_rx = true;
        }
        if (in_jit_rx) {
            uc->uc_mcontext.regs[20] = uc->uc_mcontext.regs[22];
            uc->uc_mcontext.regs[21] = si ? (uint64_t)(uintptr_t)si->si_addr : 0ULL;
            /* Unsupported host instruction: retry the exact guest
             * instruction in the checked decoder, not in this slot. */
            int sig_rc = sig == SIGILL ? 2 : 1;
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
    const struct sigaction *prev = sig == SIGILL ? &g_jit.prev_ill : (sig == SIGSEGV) ? &g_jit.prev_segv : &g_jit.prev_bus;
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
static void meta_reset(void *p, size_t bytes) {
    if (p && madvise(p,bytes,MADV_DONTNEED)) memset(p,0,bytes);
}
/* Broad invalidations and host shutdown share this sparse iterator. */
#define FOR_OCCUPIED(b, idx) \
    for (uint32_t word=0; word<W62_JIT_BITMAP_WORDS; ++word) \
        for (uint64_t mask=(b)->occupied[word]; mask; mask &= mask-1) \
            for (uint32_t idx=word*64u+(uint32_t)__builtin_ctzll(mask); idx<W62_JIT_SLOTS; idx=W62_JIT_SLOTS)
static void w62_jit_bank_reset_slots(struct w62_jit_bank *b) {
    if (!b) return;
    free(b->reloc_pool);
    b->reloc_pool = NULL;
    b->reloc_pool_len = 0u;
    b->reloc_pool_cap = 0u;
    if (!b->slots || !b->occupied) return;
#if !defined(__aarch64__)
    FOR_OCCUPIED(b, idx) free(b->slots[idx].host_ops);
#endif
    meta_reset(b->slots,META_SIZE(slots,W62_JIT_SLOTS));
    if (b->dcache_meta) meta_reset(b->dcache_meta,META_SIZE(dcache_meta,W62_JIT_SLOTS));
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
    if (b->dcache_meta) munmap(b->dcache_meta,META_SIZE(dcache_meta,W62_JIT_SLOTS));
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
    b->rw_base = w10_map("jit.rw", size, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
    if (b->rw_base == MAP_FAILED) goto fail;
    b->rx_base = w10_map("jit.rx", size, PROT_READ | PROT_EXEC, MAP_SHARED, fd);
    if (b->rx_base == MAP_FAILED) goto fail;
    b->slots = w10_buffer("jit.slots", META_SIZE(slots,W62_JIT_SLOTS));
    b->dcache_meta = w10_buffer("jit.dcache_meta", META_SIZE(dcache_meta,W62_JIT_SLOTS));
    b->page_heads = w10_buffer("jit.page_heads", META_SIZE(page_heads,W62_JIT_PAGE_BUCKETS));
    b->occupied = w10_buffer("jit.occupied", META_SIZE(occupied,W62_JIT_BITMAP_WORDS));
    if (!b->slots || !b->dcache_meta || !b->occupied || !b->page_heads) goto fail;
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
/* Mode is part of the shared slot key. All fast dispatch arrays (including
 * return continuations) live in a single-mode thread state. */
static inline uint64_t slot_key(uint64_t rip,bool i386) {
    return i386 ? rip ^ UINT64_C(0x9e3779b97f4a7c15) : rip;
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
static size_t w62_jit_fetch_snapshot(uint64_t start_rip, uint64_t rx_end, uint8_t out[W62_JIT_MAX_GUEST_BYTES]) {
    size_t rem_pg = (size_t)(4096ULL - (start_rip & 4095ULL));
    size_t want = rem_pg < W62_JIT_MAX_GUEST_BYTES ? rem_pg : W62_JIT_MAX_GUEST_BYTES;
    if (rx_end > start_rip + rem_pg) {
        want = rx_end - start_rip;
        if (want > W62_JIT_MAX_GUEST_BYTES) want = W62_JIT_MAX_GUEST_BYTES;
    }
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
/* Set once before publishing the code cache, strict in the standalone runner. */
_Static_assert(offsetof(struct aotx_thread_context,gs_base)==16, "leaf gs_base");
_Static_assert(offsetof(struct aotx_thread_context,mxcsr)==96, "SQRT MXCSR");
static _Atomic bool i386_mode;
static _Atomic bool dcache_exec_en;
static _Atomic bool game_fast;
static _Atomic bool multiblock_en;
static _Atomic int callret_mode = 1;
static _Atomic int flagm_override = -1;
static _Atomic bool peephole_en;
static _Atomic bool fastnan_en;
static _Atomic bool fastround_en;
static _Atomic bool hotpage_smc_en;
static _Atomic bool volatile_meta_en;
static _Atomic uint64_t callret_gen = 1;
static _Atomic bool relaxed_tso;
static _Atomic bool stack_tso_off;
static _Atomic bool fast_fp __attribute__((used));
static inline void w62_jit_sync_x87_no80bits(bool enable);
static inline bool w10_fp_jit_get_no80bits(void);
void w62_jit_dcache_enable(bool enable) {
    atomic_store_explicit(&dcache_exec_en, enable, memory_order_release);
}
void w62_jit_dcache_exec(bool enable) {
    w62_jit_dcache_enable(enable);
}
bool w62_jit_dcache_exec_enabled(void) {
    return atomic_load_explicit(&dcache_exec_en, memory_order_acquire);
}
void w62_jit_game(bool enable) {
    atomic_store(&game_fast, enable);
    atomic_store(&multiblock_en, enable);
    atomic_store(&peephole_en, enable);
    atomic_store(&callret_mode, enable ? 2 : 1);
    atomic_store(&fastnan_en, enable);
    atomic_store(&fastround_en, enable);
    atomic_store(&hotpage_smc_en, enable);
    atomic_store(&volatile_meta_en, enable);
    {
        const char *stso = getenv("AOTX_STACK_TSO_OFF");
        bool is_i386 = atomic_load_explicit(&i386_mode, memory_order_relaxed);
        atomic_store(&stack_tso_off, !is_i386 && enable && !(stso && stso[0] == '0' && stso[1] == '\0'));
    }
    w62_jit_dcache_enable(enable);
    w62_jit_sync_x87_no80bits(enable);
}
void w62_jit_fastnan(bool enable) { atomic_store(&fastnan_en, enable); }
void w62_jit_fastround(bool enable) { atomic_store(&fastround_en, enable); }
void w62_jit_hotpage_smc(bool enable) { atomic_store(&hotpage_smc_en, enable); }
void w62_jit_volatile_meta(bool enable) { atomic_store(&volatile_meta_en, enable); }
void w62_jit_x87_no80bits(bool enable) { w62_jit_sync_x87_no80bits(enable); }
void w62_jit_multiblock(bool enable) { atomic_store(&multiblock_en, enable); }
void w62_jit_callret(int mode) {
    if (mode < 0) mode = 0;
    if (mode > 2) mode = 2;
    atomic_store(&callret_mode, mode);
}
void w62_jit_flagm(int mode) {
    if (mode < -1) mode = -1;
    if (mode > 2) mode = 2;
    atomic_store(&flagm_override, mode);
}
void w62_jit_peephole(bool enable) { atomic_store(&peephole_en, enable); }
void w62_jit_reset_callret(void) {
    atomic_fetch_add_explicit(&callret_gen, 1ULL, memory_order_seq_cst);
    w62_jit_epoch_change();
}
int w62_jit_has_flagm(void) { return atomic_load_explicit(&g_jit.has_flagm, memory_order_acquire); }
int w62_jit_has_flagm2(void) { return atomic_load_explicit(&g_jit.has_flagm2, memory_order_acquire); }
static inline uint32_t w62_jit_cur_mode(void) {
    if (atomic_load_explicit(&i386_mode, memory_order_relaxed)) return W62_JIT_MODE_I386;
    return atomic_load_explicit(&game_fast, memory_order_relaxed) ? W62_JIT_MODE_GAME_FAST : W62_JIT_MODE_STRICT;
}
uint32_t w62_jit_build_hash(void) {
    uint32_t vals[7] = {
        aotx_dcache_default_build_hash(),
        (uint32_t)W62_JIT_VERSION,
        (uint32_t)sizeof(struct aotx_thread_context),
        (uint32_t)sizeof(struct w62_jit_exec_io),
        (uint32_t)W62_JIT_MAX_WORDS,
        (uint32_t)W62_JIT_MAX_INSNS,
        W62_JIT_EMITTER_REV,
    };
    aotx_sha256_ctx_t ctx;
    aotx_sha256_init(&ctx);
    aotx_sha256_update(&ctx, vals, sizeof(vals));
    uint8_t digest[32];
    aotx_sha256_final(&ctx, digest);
    uint32_t h = (uint32_t)digest[0] | ((uint32_t)digest[1] << 8) |
                 ((uint32_t)digest[2] << 16) | ((uint32_t)digest[3] << 24);
    return h ? h : 1U;
}
uint32_t w62_jit_mode_flags(void) {
    uint32_t f = AOTX_DCACHE_FLAG_NONE; /* Clear PIC_CODE: code requires relocations. */
    if (atomic_load_explicit(&i386_mode, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_I386;
    if (atomic_load_explicit(&game_fast, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_GAME_FAST;
    if (atomic_load_explicit(&multiblock_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_BIGBLOCK;
    int cr = atomic_load_explicit(&callret_mode, memory_order_relaxed);
    if (cr == 1) f |= AOTX_DCACHE_FLAG_CALLRET1;
    else if (cr == 2) f |= AOTX_DCACHE_FLAG_CALLRET2;
    int ov = atomic_load_explicit(&flagm_override, memory_order_relaxed);
    int hw_fm = w62_jit_has_flagm();
    int hw_fm2 = w62_jit_has_flagm2();
#if defined(__aarch64__)
    bool use_fm = (ov == 0) ? false : (hw_fm != 0);
    bool use_fm2 = (ov == 0 || ov == 1) ? false : (hw_fm2 != 0);
#else
    bool use_fm = (ov == 0) ? false : (ov >= 1) ? true : (hw_fm != 0);
    bool use_fm2 = (ov == 0 || ov == 1) ? false : (ov >= 2) ? true : (hw_fm2 != 0);
#endif
    if (use_fm) f |= AOTX_DCACHE_FLAG_FLAGM;
    if (use_fm2) f |= AOTX_DCACHE_FLAG_FLAGM2;
    if (atomic_load_explicit(&relaxed_tso, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_RELAXED_TSO;
    if (atomic_load_explicit(&fast_fp, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_FAST_FP;
    if (atomic_load_explicit(&fastnan_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_FASTNAN;
    if (atomic_load_explicit(&fastround_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_FASTROUND;
    if (atomic_load_explicit(&volatile_meta_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_VOLATILE_META;
    if (atomic_load_explicit(&peephole_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_PEEPHOLE;
    if (atomic_load_explicit(&stack_tso_off, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_STACK_TSO_OFF;
    if (atomic_load_explicit(&hotpage_smc_en, memory_order_relaxed)) f |= AOTX_DCACHE_FLAG_HOTPAGE_SMC;
    if (w10_fp_jit_get_no80bits()) f |= AOTX_DCACHE_FLAG_X87_NO80BITS;
    return f;
}
void w62_jit_relax(bool enable) { atomic_store(&relaxed_tso, enable); }
void w62_jit_fast_fp(bool enable) { atomic_store(&fast_fp, enable); }
struct jreloc { uint16_t word_idx, kind; uint64_t val; };
struct jbuf {
    bool call, relaxed, i386, game, multiblock, peephole;
    bool fastnan, fastround, vol_meta_en, has_vol_table, cur_insn_nonvol;
    int reject, callret;
    uint32_t budget_word, loop_exit;
    uint64_t base_rip;
    uint32_t words[W62_JIT_MAX_WORDS];
    uint32_t len;
    int err, has_lrcpc, has_ilrcpc, has_flagm, has_flagm2, unaligned_tso;
    uint16_t xmm_used_mask, xmm_scalar_mask, xmm_scalar_dp_mask;
    uint8_t is_superblock, dcache_ok, n_relocs;
    struct jreloc relocs[W62_JIT_MAX_SLOT_RELOCS];
    uint32_t back_edges_linked, xmm_kept, flagm_emits, peephole_hits;
    uint32_t volatile_elided, volatile_kept;
    uint32_t fastnan_emits, fastround_emits;
    uint32_t scalar_renames, xmm_hoists, pause_yields;
};
struct jmem { uint8_t rn; int16_t off; bool stack; };
struct jfuse { int active; int is_test; int need_em_flags; uint8_t res_reg; };

static inline void jb_chk(struct jbuf *b, uint8_t r) { if (r == 18u || r > 31u) b->err = 1; }
static inline void jb_emit(struct jbuf *b, uint32_t w) {
    if (b->err || b->len >= W62_JIT_MAX_WORDS) { b->err = 1; return; }
    b->words[b->len++] = w;
}
/* Scalar renaming helpers: map xmm0..xmm7 active SS/SD chains onto caller-saved V24..V31,
 * leaving upper 96/64 bits of V0..V7 intact until flushed before packed reads/exits/calls. */
static inline void em_scalar_flush_reg(struct jbuf *b, uint8_t xr) {
    if (xr >= 8u || !(b->xmm_scalar_mask & (1u << xr))) return;
    bool dp = (b->xmm_scalar_dp_mask & (1u << xr)) != 0;
    uint32_t sh = 24u + xr;
    /* ins v{xr}.d[0]/s[0], v{sh}.d[0]/s[0] */
    jb_emit(b, (dp ? 0x6E080400U : 0x6E040400U) | (sh << 5) | xr);
    b->xmm_scalar_mask &= (uint16_t)~(1u << xr);
    b->xmm_scalar_dp_mask &= (uint16_t)~(1u << xr);
}
static inline void em_scalar_flush_all(struct jbuf *b) {
    uint16_t m = b->xmm_scalar_mask;
    while (m) {
        uint8_t xr = (uint8_t)__builtin_ctz((unsigned)m);
        em_scalar_flush_reg(b, xr);
        m &= (uint16_t)(m - 1u);
    }
}
static void em_dispatch(struct jbuf *b, bool guest_ret) {
    em_scalar_flush_all(b);
    jb_emit(b, guest_ret ? 0xf9408fbeu : 0xf9408bbeu); /* ldr x30,[x29,#280/272] */
    jb_emit(b, 0xd61f03c0u); /* br x30 */
}
/* FEAT_FlagM / FlagM2 helpers (encodings verified with NDK llvm-objdump). */
static inline void em_cfinv(struct jbuf *b) {
    jb_emit(b, 0xD500401FU); /* cfinv */
    b->flagm_emits++;
}
static inline void em_axflag(struct jbuf *b) {
    jb_emit(b, 0xD500405FU); /* axflag */
    b->flagm_emits++;
}
static inline void em_setf8(struct jbuf *b, uint8_t rn) {
    jb_chk(b, rn);
    jb_emit(b, 0x3A00080DU | ((uint32_t)rn << 5)); /* setf8 Wn */
    b->flagm_emits++;
}
static inline void em_setf16(struct jbuf *b, uint8_t rn) {
    jb_chk(b, rn);
    jb_emit(b, 0x3A00480DU | ((uint32_t)rn << 5)); /* setf16 Wn */
    b->flagm_emits++;
}
static inline void em_rmif(struct jbuf *b, uint8_t rn, uint32_t shift, uint32_t mask) {
    jb_chk(b, rn);
    jb_emit(b, 0xBA000400U | ((shift & 63u) << 15) | ((uint32_t)rn << 5) | (mask & 15u)); /* rmif Xn, #shift, #mask */
    b->flagm_emits++;
}
static inline void em_mark_xmm(struct jbuf *b, uint8_t xr) {
    b->xmm_used_mask |= (uint16_t)(1u << (xr & 15u));
}
static inline void jb_patch14(struct jbuf *b, uint32_t idx, int32_t rel) {
    if (!b->err && idx < b->len && rel >= -8192 && rel <= 8191) b->words[idx] |= ((uint32_t)rel & 0x3FFFU) << 5;
    else b->err = 1;
}
static inline void jb_patch19(struct jbuf *b, uint32_t idx, int32_t rel) {
    if (!b->err && idx < b->len && rel >= -262144 && rel <= 262143) b->words[idx] |= ((uint32_t)rel & 0x7FFFFU) << 5;
    else b->err = 1;
}
static inline void jb_patch26(struct jbuf *b, uint32_t idx, int32_t rel) {
    if (!b->err && idx < b->len && rel >= -33554432 && rel <= 33554431) b->words[idx] |= (uint32_t)rel & 0x03FFFFFFU;
    else b->err = 1;
}
/* Inline CALLRET=2 fast RET: RIP match + generation/epoch check + native ARM64 RET.
 * Falls back to normal dispatch table (.Ldispatch, tag 0x10000) on empty RAS,
 * zero continuation, RIP mismatch, EC page, or SMC/bank invalidation.
 * Every opcode word verified against NDK llvm-objdump. */
static void em_ret_callret2(struct jbuf *b) {
    em_scalar_flush_all(b);
    uint32_t miss[5], n = 0;
    jb_emit(b, 0xF94093B0U); /* ldr x16, [x29, #288] (io.ras) */
    jb_emit(b, 0xF9400211U); /* ldr x17, [x16] (ras.head) */
    miss[n++] = b->len; jb_emit(b, 0xB4000011U); /* cbz x17, .miss */
    jb_emit(b, 0xD1000631U); /* sub x17, x17, #1 */
    jb_emit(b, 0xF9000211U); /* str x17, [x16] (pop even on mismatch) */
    jb_emit(b, 0x92401631U); /* and x17, x17, #63 */
    jb_emit(b, 0x8B111211U); /* add x17, x16, x17, lsl #4 */
    jb_emit(b, 0xA940FA35U); /* ldp x21, x30, [x17, #8] */
    jb_emit(b, 0xF9000A3FU); /* str xzr, [x17, #16] (prevent stale wrap reuse) */
    miss[n++] = b->len; jb_emit(b, 0xB400001EU); /* cbz x30, .miss */
    jb_emit(b, 0xEB15029FU); /* cmp x20, x21 (guest return RIP match) */
    miss[n++] = b->len; jb_emit(b, 0x54000001U); /* b.ne .miss */
    jb_emit(b, 0xF9400FBBU); /* ldr x27, [x29, #24] (ec_bitmap) */
    uint32_t no_ec = b->len;
    jb_emit(b, 0xB400001BU); /* cbz x27, .epoch */
    jb_emit(b, 0xD36FFE95U); /* lsr x21, x20, #47 */
    miss[n++] = b->len; jb_emit(b, 0xB5000015U); /* cbnz x21, .miss */
    jb_emit(b, 0xD352FE95U); /* lsr x21, x20, #18 */
    jb_emit(b, 0xF8757B71U); /* ldr x17, [x27, x21, lsl #3] */
    jb_emit(b, 0xD34CFE95U); /* lsr x21, x20, #12 */
    jb_emit(b, 0x9AD52631U); /* lsr x17, x17, x21 */
    uint32_t ec_miss = b->len;
    jb_emit(b, 0x37000011U); /* tbnz w17, #0, .miss */
    jb_patch19(b, no_ec, (int32_t)(b->len - no_ec));
    jb_emit(b, 0xA952D7B1U); /* ldp x17, x21, [x29, #296] (gen, &ras_epoch) */
    jb_emit(b, 0xC8DFFEB5U); /* ldar x21, [x21] */
    jb_emit(b, 0xEB15023FU); /* cmp x17, x21 */
    miss[n++] = b->len; jb_emit(b, 0x54000001U); /* b.ne .miss */
    jb_emit(b, 0xF9400BB0U); /* ldr x16, [x29, #16] */
    jb_emit(b, 0x91000610U); /* add x16, x16, #1 */
    jb_emit(b, 0xF9000BB0U); /* str x16, [x29, #16] */
    jb_emit(b, 0xAA1403F7U); /* mov x23, x20 */
    jb_emit(b, 0xD65F03C0U); /* ret (native ARM64 RET to caller continuation) */
    for (uint32_t i = 0; i < n; ++i) jb_patch19(b, miss[i], (int32_t)(b->len - miss[i]));
    jb_patch14(b, ec_miss, (int32_t)(b->len - ec_miss));
    jb_emit(b, 0xD2A00031U); /* movz x17, #1, lsl #16 (RET mismatch -> dispatch) */
    em_dispatch(b, false);
}
static void em_imm64(struct jbuf *b, uint8_t rd, uint64_t val) {
    jb_chk(b, rd);
    jb_emit(b, 0xD2800000U | (((uint32_t)(val & 0xFFFFU)) << 5) | rd);
    for (uint32_t hw = 1u; hw < 4u; ++hw) {
        uint32_t part = (uint32_t)((val >> (hw * 16u)) & 0xFFFFU);
        if (part) jb_emit(b, 0xF2800000U | (hw << 21) | (part << 5) | rd);
    }
}
static void em_imm64_reloc(struct jbuf *b, uint8_t rd, uint64_t val, uint16_t kind, uint64_t reloc_val) {
    jb_chk(b, rd);
    if (b->err) return;
    if (b->n_relocs >= W62_JIT_MAX_SLOT_RELOCS) {
        b->dcache_ok = 0u;
        em_imm64(b, rd, val);
        return;
    }
    if (b->len + 4u > W62_JIT_MAX_WORDS) { b->err = 1; return; }
    uint32_t widx = b->len;
    jb_emit(b, 0xD2800000U | (((uint32_t)(val & 0xFFFFU)) << 5) | rd);
    for (uint32_t hw = 1u; hw < 4u; ++hw) {
        uint32_t part = (uint32_t)((val >> (hw * 16u)) & 0xFFFFU);
        jb_emit(b, 0xF2800000U | (hw << 21) | (part << 5) | rd);
    }
    b->relocs[b->n_relocs++] = (struct jreloc){
        .word_idx = (uint16_t)widx,
        .kind = kind,
        .val = reloc_val,
    };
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
/* x21 is the guest return address. ADR is RX-relative, never RW.
 * x20 (indirect target) and all architectural registers survive. */
static void em_ras_push(struct jbuf *b, unsigned skip) {
    if (!b->callret) return; /* callret==0: plain dispatch mode */
    jb_emit(b, 0xf94093b0); /* ldr x16,[x29,#288] */
    jb_emit(b, 0xf9400211); /* ldr x17,[x16] */
    jb_emit(b, 0x9100063b); /* add x27,x17,#1 */
    jb_emit(b, 0xf900021b); /* str x27,[x16] */
    em_ubfx64(b, JR_T1, JR_T1, 0, 6);
    jb_emit(b, 0x8b111211); /* add x17,x16,x17,lsl #4 */
    jb_emit(b, 0x10000010 | ((2 + skip) << 5));
    jb_emit(b, 0xa900c235); /* stp x21,x16,[x17,#8] */
}
static void em_exit_chain(struct jbuf *b, uint64_t next_rip, struct jexit_rec exits[2], uint8_t *n_exits) {
    em_scalar_flush_all(b);
    if (!exits || !n_exits || *n_exits >= 2u) { b->err = 1; return; }
    struct jexit_rec *x = &exits[(*n_exits)++];
    if (b->i386) next_rip=(uint32_t)next_rip;
    x->target_rip = next_rip;
    uint64_t d = next_rip - b->base_rip;
    if (d < 4096 || -d < 4096) {
        jb_emit(b, (d < 4096 ? 0x91000000u : 0xd1000000u) |
                ((uint32_t)(d < 4096 ? d : -d) << 10) | (JR_BASE << 5) | JR_BASE);
    } else em_imm64_reloc(b, JR_BASE, next_rip, AOTX_DCACHE_RELOC_GUEST_RVA, next_rip);
    if (b->call && *n_exits == 1) {
        em_ras_push(b, 1);
    }
    x->patch_word = b->len;
    jb_emit(b, W62_JIT_NOP_INSN); /* relocated to B .Ldirect or B target */
}

static void em_flags(struct jbuf *b, int mode, uint8_t res_reg, int has_af) {
    /* The fused B.cond still needs the original NZCV. Read C directly
     * (inverted for SUB), preserve CF on INC/DEC, and move N:Z as a pair
     * into SF:ZF. None of these instructions write the hardware flags. */
    jb_emit(b, 0xd53b4210u); /* mrs x16,nzcv */
    if (mode == 2) jb_emit(b, 0x52800053u); /* mov w19,#2: logical */
    else {
        if (mode == 3) jb_emit(b, 0x12000273u); /* and w19,w19,#1 */
        else jb_emit(b, mode == 1 ? 0x1a9f27f3u : 0x1a9f37f3u); /* cset w19,cc/cs */
        jb_emit(b, 0x321f0273u); /* orr w19,w19,#2 */
    }
    jb_emit(b, 0x531e7e11u); /* lsr w17,w16,#30 */
    jb_emit(b, 0x2a111a73u); /* orr w19,w19,w17,lsl #6 */
    if (mode != 2) {
        jb_emit(b, 0x1a9f77f1u); /* cset w17,vs */
        jb_emit(b, 0x2a112e73u); /* orr w19,w19,w17,lsl #11 */
    }
    if (has_af) {
        em_alu(b, 0, 0x4A000000U, JR_T0, JR_TMP2, res_reg);
        em_ubfx64(b, JR_T0, JR_T0, 4, 1);
        jb_emit(b, 0x2A001000U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
    }
    jb_chk(b, res_reg);
    jb_emit(b, 0x4A401000U | ((uint32_t)res_reg << 16) | ((uint32_t)res_reg << 5) | JR_T0);
    jb_emit(b, 0x4A400800U | ((uint32_t)JR_T0 << 16) | ((uint32_t)JR_T0 << 5) | JR_T0);
    jb_emit(b, 0x4a700610u); /* eon w16,w16,w16,lsr #1: even parity */
    jb_emit(b, 0x331e0213u); /* bfi w19,w16,#2,#1 */
    jb_emit(b, 0xB9406790U); /* ldr w16, [x28, #0x64] (df_flag) */
    jb_emit(b, 0x2A102A73U); /* orr w19, w19, w16, lsl #10 */
}

/* TSO10. Aligned hardware atomics can run alongside s1_atomic_locked, but
 * never alongside a split copy/eval/store. Owner is the current io pointer,
 * so a synchronous fault can release just this thread's reservation. */
_Atomic uintptr_t w62_jit_rmw_owner;
static bool has_lse;


static void em_rd8(struct jbuf *, uint8_t, uint8_t, int);
static void em_wr8(struct jbuf *, uint8_t, uint8_t, int);
static void em_wr16(struct jbuf *, uint8_t, uint8_t);
static void em_lock_fast(struct jbuf *b, struct w62_jit_rmw d, uint64_t off,
                         uint64_t next, struct jexit_rec exits[2], uint8_t *n_exits) {
    bool pair = d.op == S1_RMW_CX16;
    bool wide = d.bits == 64, cas = d.op == S1_RMW_CMPXCHG;
    bool incdec = d.op == S1_RMW_INC || d.op == S1_RMW_DEC;
    bool sub = d.op == S1_RMW_DEC || d.op == S1_RMW_SUB;
    bool swap = d.op == S1_RMW_XCHG, bit = d.op >= S1_RMW_BTS && d.op <= S1_RMW_BTC;
    bool logic = d.op == S1_RMW_OR || d.op == S1_RMW_AND || d.op == S1_RMW_XOR;
    bool neg = d.op == S1_RMW_NEG, inv = d.op == S1_RMW_NOT;
    bool byte_arith = d.bits == 8 && (cas || d.op == S1_RMW_XADD);
    if (!has_lse || (d.bits < 32 && !swap && !byte_arith) || !(pair || incdec || cas || sub || logic || swap || neg || inv || bit ||
            d.op == S1_RMW_ADD || d.op == S1_RMW_XADD))
        return;
    em_cur_rip(b, off);
    if (d.bits != 8) jb_emit(b, pair ? 0xf2400f1f : wide ? 0xf2400b1f : d.bits == 32 ? 0xf240071f : 0xf240031f);
    uint32_t misaligned = b->len;
    if (d.bits != 8) jb_emit(b, 0x54000001); /* b.ne slow */
    em_imm64_reloc(b, JR_T0, (uintptr_t)&w62_jit_rmw_owner,
                   AOTX_DCACHE_RELOC_HELPER_SYM, AOTX_DCACHE_SYM_W62_RMW_OWNER);
    jb_emit(b, 0xf94003b1);                    /* ldr x17,[x29] (io) */
    em_movr(b, 1, JR_L0, JR_ZR);
    jb_emit(b, 0xc8f5fe11);                    /* casal x21,x17,[x16] */
    uint32_t busy = b->len;
    jb_emit(b, 0xb5000015);                    /* cbnz x21,slow */
    if (pair) {
        /* CMPXCHG16B: x16:17 and x20:21 are consecutive scratch pairs.
         * x22 and guest GPRs stay live up to and including CASPAL. */
        em_movr(b,1,JR_L1,JR_T0);
        em_movr(b,1,JR_T0,0); em_movr(b,1,JR_T1,2);
        em_movr(b,1,JR_TMP2,3); em_movr(b,1,JR_L0,1);
        jb_emit(b,0x4870ff14); /* caspal x16,x17,x20,x21,[x24] */
        jb_emit(b,0xc89fff7f); /* stlr xzr,[x27] */
        jb_emit(b,0xeb00021f); /* cmp x16,x0 */
        jb_emit(b,0xfa420220); /* ccmp x17,x2,#0,eq */
        jb_emit(b,0x1a9f17f4); /* cset w20,eq */
        jb_emit(b,0x331a0293); /* bfi w19,w20,#6,#1 */
        em_movr(b,1,0,JR_T0); em_movr(b,1,2,JR_T1);
        goto commit;
    }
    if (d.bits == 8) em_rd8(b, JR_L1, d.src & 15, d.src & 16);
    else if (incdec) em_imm64(b, JR_L1, 1);
    else if (d.src == UINT8_MAX) em_imm64(b, JR_L1, (uint64_t)(int64_t)d.imm);
    else em_movr(b, wide, JR_L1, d.src & 15u);
    if (bit || logic || inv || swap) {
        if (bit) {
            if (d.src != UINT8_MAX) { /* signed bit-string displacement */
                jb_emit(b, wide ? 0x9346ff71 : 0x93457f71); /* asr x17,x27,#6 / sbfx x17,x27,#5,#27 */
                jb_emit(b, wide ? 0x8b110f18 : 0x8b110b18);
            }
            em_imm64(b, JR_T1, 1);
            em_alu(b, wide, 0x1ac02000, JR_T1, JR_T1, JR_L1);
        } else if (inv) em_imm64(b, JR_T1, UINT64_MAX);
        else em_alu(b, wide, d.op == S1_RMW_AND ? 0x2a200000 : 0x2a000000, JR_T1, JR_ZR, JR_L1);
        unsigned kind = swap ? 8 : d.op == S1_RMW_OR || d.op == S1_RMW_BTS ? 3 :
                        d.op == S1_RMW_AND || d.op == S1_RMW_BTR ? 1 : 2;
        unsigned size = wide ? 3 : d.bits == 32 ? 2 : d.bits == 16;
        jb_emit(b, 0x38f10315u | (size << 30) | (kind << 12)); /* SWPAL / LDSETAL / LDCLRAL / LDEORAL */
    } else if (neg) {
        /* Retry with CASAL's observed value; do not expose a speculative NEG. */
        em_movr(b, wide, JR_L0, JR_ZR);
        em_movr(b, wide, JR_L1, JR_L0);
        em_alu(b, wide, 0x4b000000, JR_T1, JR_ZR, JR_L1);
        jb_emit(b, wide ? 0xc8f5ff11 : 0x88f5ff11);
        em_alu(b, wide, 0x6b000000, JR_ZR, JR_L1, JR_L0);
        jb_emit(b, 0x54ffff81);
    } else if (cas) {
        em_movr(b, wide, JR_L0, 0);
        jb_emit(b, byte_arith ? 0x08f5ff1b : wide ? 0xc8f5ff1b : 0x88f5ff1b); /* casal[b] x21,x27,[x24] */
    } else {
        if (sub) em_alu(b, wide, 0x4b000000, JR_T1, JR_ZR, JR_L1);
        else em_movr(b, wide, JR_T1, JR_L1);
        jb_emit(b, byte_arith ? 0x38f10315 : wide ? 0xf8f10315 : 0xb8f10315); /* ldaddal[b] x17,x21,[x24] */
    }
    jb_emit(b, 0xc89ffe1f);                    /* stlr xzr,[x16] */
    /* No guest register or EFLAGS change before the faultable LSE. */
    if (byte_arith) {
        /* L0 holds the observed byte. On successful CAS this is already
         * AL; on failure x86 replaces just AL. Capture both inputs first,
         * including AH and REX aliases, then compute NZCV at bit 31. */
        if (cas) em_rd8(b, JR_L1, 0, 0);
        em_wr8(b, cas ? 0 : d.src & 15, JR_L0, d.src & 16);
        em_alu(b, 0, 0x4a000000, JR_TMP2, JR_L0, JR_L1); /* AF input */
        jb_emit(b, 0x53081c00u | (JR_L0 << 5) | JR_L0); /* lsl w21, w21, #24 */
        jb_emit(b, 0x53081c00u | (JR_L1 << 5) | JR_L1);
        em_alu(b, 0, cas ? 0x6b000000 : 0x2b000000, JR_L0, JR_L1, JR_L0);
        jb_emit(b, 0x53187c00u | (JR_L0 << 5) | JR_L0); /* lsr w21, w21, #24 */
        em_flags(b, cas, JR_L0, 1);
    } else if (swap) {
        if (d.bits == 8) em_wr8(b, d.src & 15, JR_L0, d.src & 16);
        else if (d.bits == 16) em_wr16(b, d.src & 15, JR_L0);
        else em_movr(b, wide, d.src & 15, JR_L0);
    } else if (bit) {
        em_alu(b, wide, 0x1ac02400, JR_T0, JR_L0, JR_L1);
        jb_emit(b, 0x33000200 | JR_FLAGS);
    } else if (logic) {
        em_alu(b, wide, d.op == S1_RMW_AND ? 0x0a000000 : d.op == S1_RMW_XOR ? 0x4a000000 : 0x2a000000,
               JR_L0, JR_L0, JR_L1);
        em_alu(b, wide, 0x6a000000, JR_ZR, JR_L0, JR_L0);
        em_flags(b, 2, JR_L0, 0);
    } else if (neg) {
        em_movr(b, wide, JR_TMP2, JR_L0);
        em_alu(b, wide, 0x6b000000, JR_L0, JR_ZR, JR_L0);
        em_flags(b, 1, JR_L0, 1);
    } else if (inv) { /* NOT does not write flags. */
    } else if (cas) {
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
commit:
    em_exit_chain(b, next, exits, n_exits);
    if (!b->err) {
        if (d.bits != 8) b->words[misaligned] |= (b->len - misaligned) << 5;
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
        jb->back_edges_linked++;
        jb->is_superblock = 1u;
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
        jb->back_edges_linked++;
        jb->is_superblock = 1u;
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

static void em_imul(struct jbuf *jb, int is64, uint8_t dst, uint8_t lhs, uint8_t rhs, int skip_flags, unsigned full) {
    if (skip_flags && !full) {
        em_alu(jb, is64, 0x1B007C00U, dst, lhs, rhs); /* mul dst, lhs, rhs */
        return;
    }
    if (full == 2) { /* unsigned F7 /4: CF=OF iff high half != 0 */
        if (is64) {
            em_alu(jb, 1, 0x1b007c00, JR_L1, lhs, rhs);
            em_alu(jb, 1, 0x1bc07c00, JR_T0, lhs, rhs);
        } else {
            jb_emit(jb, 0x9ba07c00 | (rhs << 16) | (lhs << 5) | JR_L1);
            em_ubfx64(jb, JR_T0, JR_L1, 32, 32);
        }
        em_alu(jb, 1, 0x6b000000, JR_ZR, JR_T0, JR_ZR);
    } else if (is64) {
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

struct xcur { const uint8_t *buf; size_t len, pos; uint64_t start_rip; uint8_t n; bool i386; };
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
    } else if (m->mod == 0u && rml == 5u) { m->rip_rel = !c->i386; db = 4; }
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
    if (ext && op==0xc7 && sub==1 && !op16 && (rex & 8)) {
        d->bits=128; d->op=S1_RMW_CX16;
    } else if (ext && (op == 0xab || op == 0xb3 || op == 0xbb || op == 0xba)) {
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
        } else if ((op & ~1u) == 0x86) d->op = S1_RMW_XCHG;
        else if (op < 0x38 && (op & 7u) <= 1) d->op = op >> 3;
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
    if (b->i386) {
        /* Form the complete linear address in W registers, including the
         * segment add. A signed addressing offset here would escape at 4G. */
        if (m->has_base) em_movr(b,0,JR_ADDR,m->base_reg);
        else em_imm64(b,JR_ADDR,(uint32_t)m->disp);
        if (m->has_idx) jb_emit(b,0x0b000000u|(m->idx_reg<<16)|(m->scale<<10)|(JR_ADDR<<5)|JR_ADDR);
        if (m->has_base && m->disp) {
            em_imm64(b,JR_T1,(uint32_t)m->disp);
            em_alu(b,0,0x0b000000u,JR_ADDR,JR_ADDR,JR_T1);
        }
        if (m->seg) {
            uint32_t off=m->seg==0x64?offsetof(struct aotx_thread_context,fs_base):offsetof(struct aotx_thread_context,gs_base);
            jb_emit(b,0xb9400000u|((off/4)<<10)|(JR_CTX<<5)|JR_T1);
            em_alu(b,0,0x0b000000u,JR_ADDR,JR_ADDR,JR_T1);
        }
        return;
    }
    uint64_t imm = (uint64_t)(int64_t)m->disp + (m->rip_rel ? next_rip : 0ULL);
    if (imm == 0 && m->has_base) em_movr(b, 1, JR_ADDR, m->base_reg);
    else if (m->rip_rel) {
        em_imm64_reloc(b, JR_ADDR, imm, AOTX_DCACHE_RELOC_GUEST_RVA, imm);
        if (m->has_base) em_alu(b, 1, 0x0B000000U, JR_ADDR, JR_ADDR, m->base_reg);
    } else {
        em_imm64(b, JR_ADDR, imm);
        if (m->has_base) em_alu(b, 1, 0x0B000000U, JR_ADDR, JR_ADDR, m->base_reg);
    }
    if (m->has_idx) { jb_chk(b, m->idx_reg); jb_emit(b, 0x8B000000U | ((uint32_t)m->idx_reg << 16) | ((uint32_t)m->scale << 10) | ((uint32_t)JR_ADDR << 5) | JR_ADDR); }
    if (m->seg == 0x65u || m->seg == 0x64u) {
        uint32_t off = (m->seg == 0x65u) ? 0x10U : 0x18U;
        jb_emit(b, 0xF9400000U | ((off / 8u) << 10) | ((uint32_t)JR_CTX << 5) | JR_T1);
        em_alu(b, 1, 0x0B000000U, JR_ADDR, JR_ADDR, JR_T1);
    }
}
static void em_addr_tso(struct jbuf *b, const struct xrm *m, uint64_t next_rip, struct jmem *jm) {
    bool stso_off = b->game && atomic_load_explicit(&stack_tso_off, memory_order_relaxed);
    jm->stack = stso_off && !m->seg && m->has_base && !m->has_idx && !m->rip_rel && m->base_reg == 4;
    if (b->i386) { em_addr(b,m,next_rip); jm->rn=JR_ADDR; jm->off=0; return; }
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
    bool nonvol = b->game && !jm.stack && b->cur_insn_nonvol;
    bool local = b->game && (jm.stack || nonvol);
    if (nonvol) b->volatile_elided++;
    else if (b->game && b->has_vol_table && !jm.stack) b->volatile_kept++;
    if (local || b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* Unaligned-safe scalar TSO acquire: LDUR + DMB ISHLD (never raises SIGBUS on 16B cross). */
        jb_emit(b, 0x38400000U | (sz << 30) | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
        if (!local && !b->relaxed) jb_emit(b, 0xD50339BFU); /* dmb ishld */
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
    bool nonvol = b->game && !jm.stack && b->cur_insn_nonvol;
    bool local = b->game && (jm.stack || nonvol);
    if (nonvol) b->volatile_elided++;
    else if (b->game && b->has_vol_table && !jm.stack) b->volatile_kept++;
    if (local || b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        uint32_t op = (bytes == 1u) ? (is64 ? 0x38800000U : 0x38C00000U)
                    : (bytes == 2u) ? (is64 ? 0x78800000U : 0x78C00000U)
                                    : 0xB8800000U; /* ldursw x_rd, [rn, #simm9] */
        jb_emit(b, op | (((uint32_t)jm.off & 0x1FFU) << 12) | ((uint32_t)jm.rn << 5) | rd);
        if (!local && !b->relaxed) jb_emit(b, 0xD50339BFU); /* dmb ishld */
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
    bool nonvol = b->game && !jm.stack && b->cur_insn_nonvol;
    bool local = b->game && (jm.stack || nonvol);
    if (nonvol) b->volatile_elided++;
    else if (b->game && b->has_vol_table && !jm.stack) b->volatile_kept++;
    if (local || b->unaligned_tso) {
        if (jm.off < -256 || jm.off > 255) { b->err = 1; return; }
        /* Unaligned-safe scalar TSO release: DMB ISH + STUR (never raises SIGBUS on 16B cross). */
        if (!local && !b->relaxed) jb_emit(b, 0xD5033BBFU); /* dmb ish */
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
/* x21 is still the guest return PC. The regular CALL is committed only
 * on a miss. x22 and x4 remain precise throughout all leaf fault sites. */
static void em_leaf_check(struct jbuf *b) {
    if (b->i386) return;
#if defined(__aarch64__)
    em_imm64_reloc(b, JR_T0, (uintptr_t)w62_leaf,
                   AOTX_DCACHE_RELOC_HELPER_SYM, AOTX_DCACHE_SYM_W62_LEAF);
    jb_emit(b,0xD63F0200U); /* blr x16 */
#else
    (void)b;
#endif
}

static void em_stack_store(struct jbuf *b, uint8_t rs) {
    if (b->i386) {
        jb_emit(b,0x51001080u|JR_ADDR); /* sub w24,w4,#4 */
        em_store_m(b,rs,4,(struct jmem){JR_ADDR,0,true});
        return;
    }
    /* Store 8 bytes to [x4 - 8] with release ordering before modifying x4 (INV-3). */
    bool stso_off = b->game && atomic_load_explicit(&stack_tso_off, memory_order_relaxed);
    if (b->has_ilrcpc || b->unaligned_tso) {
        struct jmem jm = { 4u, -8, stso_off };
        em_store_m(b, rs, 8u, jm); /* stlur / (dmb ish + stur) x_rs, [x4, #-8] */
    } else {
        jb_emit(b, 0xD1002080U | JR_ADDR); /* sub x24, x4, #8 */
        struct jmem jm = { JR_ADDR, 0, stso_off };
        em_store_m(b, rs, 8u, jm); /* stlr x_rs, [x24] */
    }
}
#if defined(__aarch64__)
/* Do not fuse across a 4K boundary: the first operation could succeed
 * and the second fault. The slow arm has two independent RIPs and commits.
 * No writeback alias, duplicate LDP destination, or middle branch target. */
static bool em_stack_pair(struct jbuf *b, struct xcur *xc, size_t pos, uint8_t op, uint8_t rex) {
    bool stso_off = b->game && atomic_load_explicit(&stack_tso_off, memory_order_relaxed);
    bool push = stso_off && (op & 0xf8) == 0x50;
    bool pop  = stso_off && (op & 0xf8) == 0x58;
    bool mov  = stso_off && (op == 0x89 || op == 0x8b);
    if (!push && !pop && !mov) return false;
    struct xcur cur=*xc;
    struct xrm a,c;
    if (mov && (!(rex&8) || xdec_rm(&cur,rex,0,&a) || !a.is_mem || !a.has_base ||
                a.base_reg!=4 || a.has_idx || a.disp<0 || a.disp>240 || (a.disp&7))) return false;
    size_t second=cur.pos;
    cur.n=0;
    uint8_t r=0, next;
    if (xc_u8(&cur,&next)) return false;
    if ((next&0xf0)==0x40) { r=next; if (xc_u8(&cur,&next)) return false; }
    uint8_t first=(op&7)|((rex&1)<<3), last=(next&7)|((r&1)<<3);
    if (mov) {
        if (next!=op || !(r&8) || xdec_rm(&cur,r,0,&c) || !c.is_mem || !c.has_base ||
            c.base_reg!=4 || c.has_idx || c.disp!=a.disp+8) return false;
        first=a.reg; last=c.reg;
    } else if ((next&0xf8)!=(op&0xf8)) return false;
    if (first==4 || last==4 || first==last) return false;
    em_cur_rip(b,pos);
    unsigned off=mov ? (unsigned)a.disp : 0;
    em_ubfx64(b,JR_T0,4,0,12);
    /* push: offset zero is also safe, but take the rare scalar path. */
    jb_emit(b,0xf100021fu | ((push ? 16u : 4080u-off)<<10)); /* cmp x16, #limit */
    uint32_t branch=b->len;
    jb_emit(b,push ? 0x54000003u : 0x54000008u); /* b.lo/b.hi */
    if (push) jb_emit(b,0xa9bf0080u | (first<<10) | last); /* stp last,first,[x4,#-16]! */
    else if (pop) jb_emit(b,0xa8c10080u | (last<<10) | first); /* ldp first,last,[x4],#16 */
    else jb_emit(b,(op==0x89 ? 0xa9000080u : 0xa9400080u) | (off<<12) | (last<<10) | first);
    uint32_t done=b->len;
    jb_emit(b,0x14000000u);
    jb_patch19(b,branch,b->len-branch);
    for (unsigned i=0;i<2;++i) {
        uint8_t reg=i ? last : first;
        if (i) em_cur_rip(b,second);
        if (push) { em_stack_store(b,reg); jb_emit(b,0xd1002084u); }
        else if (pop) { em_load_m(b,reg,8,(struct jmem){4,0,true}); jb_emit(b,0x91002084u); }
        else {
            struct jmem m={4,(int16_t)(off+i*8),true};
            if (op==0x89) em_store_m(b,reg,8,m); else em_load_m(b,reg,8,m);
        }
    }
    jb_patch26(b, done, (int32_t)(b->len - done));
    *xc=cur;
    return true;
}
#endif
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
        if (b->has_flagm) {
            jb_emit(b, 0x72003E9FU); /* tst w20, #0xffff (sets Z) */
            em_setf16(b, JR_TMP2);   /* sets N=bit15, V=bit16^bit15, preserves Z */
        } else {
            jb_emit(b, 0x53103E90U); /* lsl w16,w20,#16: N/Z from the low word */
            jb_emit(b, 0x7100021FU); /* cmp w16,#0 */
        }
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
        if (b->has_flagm) {
            jb_emit(b, 0x72001EA0U | JR_ZR); /* tst w21, #0xff */
            em_setf8(b, JR_L0);
        } else {
            jb_emit(b, 0x53081C00U | ((uint32_t)JR_L0 << 5) | JR_T0);
            em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
        }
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
        if (b->has_flagm) {
            jb_emit(b, 0x72003EA0U | JR_ZR); /* tst w21, #0xffff */
            em_setf16(b, JR_L0);
        } else {
            jb_emit(b, 0x53103C00U | ((uint32_t)JR_L0 << 5) | JR_T0);
            em_alu(b, 0, 0x6A000000U, JR_ZR, JR_T0, JR_T0);
        }
        em_flags(b, 2, JR_L0, 0);
    }
}

static void em_alu_core(struct jbuf *b, int is64, uint8_t alu, uint8_t dst, uint8_t lhs, uint8_t rhs, int mem_st, struct jmem jm, int skip_flags, int fuse_mode, struct jfuse *fuse) {
    uint8_t res = (alu == 7u) ? JR_ADDR : (mem_st ? JR_L0 : dst);
    /* Peephole: XOR r, r -> MOV Wd, #0 (32-bit zero idiom, zero-latency renaming). */
    if (b->peephole && alu == 6u && !mem_st && lhs == rhs) {
        jb_chk(b, dst);
        jb_emit(b, 0x52800000U | (dst & 31u)); /* mov wd, #0 (zeroes full 64-bit Xd) */
        if (fuse_mode) {
            jb_emit(b, 0x6B1F03FFU); /* cmp wzr, wzr -> N=0,Z=1,C=1,V=0 */
            if (fuse_mode == 3) {
                jb_emit(b, 0x528008D3U); /* mov w19, #0x46 (ZF|PF|bit1) */
                jb_emit(b, 0xB9406790U); /* ldr w16, [x28, #0x64] (df_flag) */
                jb_emit(b, 0x2A102A73U); /* orr w19, w19, w16, lsl #10 */
            }
            fuse->active = 1; fuse->is_test = 1; fuse->need_em_flags = (fuse_mode == 1); fuse->res_reg = dst;
        } else if (!skip_flags) {
            jb_emit(b, 0x528008D3U); /* mov w19, #0x46 (ZF|PF|bit1) */
            jb_emit(b, 0xB9406790U); /* ldr w16, [x28, #0x64] (df_flag) */
            jb_emit(b, 0x2A102A73U); /* orr w19, w19, w16, lsl #10 */
        }
        b->peephole_hits++;
        return;
    }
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
            if (b->has_flagm) em_rmif(b, JR_FLAGS, 63u, 2u);
            else {
                em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
                jb_emit(b, 0x12800011U);
                jb_emit(b, 0x2B11021FU);
            }
            em_alu(b, is64, 0x3A000000U, res, lhs, rhs);
            if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        } else if (alu == 3u) {
            if (b->has_flagm) { em_rmif(b, JR_FLAGS, 63u, 2u); em_cfinv(b); }
            else {
                em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
                jb_emit(b, 0x6B1003FFU);
            }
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
        if (b->has_flagm) em_rmif(b, JR_FLAGS, 63u, 2u);
        else {
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            jb_emit(b, 0x12800011U); /* movn w17, #0 (0xFFFFFFFF) */
            jb_emit(b, 0x2B11021FU); /* adds wzr, w16, w17 -> C = x86_CF */
        }
        em_alu(b, is64, 0x3A000000U, res, lhs, rhs); /* adcs */
        if (mem_st) em_store_m(b, res, is64 ? 8u : 4u, jm);
        em_flags(b, 0, res, 1);
    } else if (alu == 3u) {
        if (b->has_flagm) { em_rmif(b, JR_FLAGS, 63u, 2u); em_cfinv(b); }
        else {
            em_ubfx64(b, JR_T0, JR_FLAGS, 0, 1);
            jb_emit(b, 0x6B1003FFU); /* subs wzr, wzr, w16 -> C = !x86_CF */
        }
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
    uint16_t start_pos, back, end_pos, forward; /* encoded span, then optional forward JMP skip */
    uint8_t  reads, writes, may_fault, terminates, can_skip;
    uint8_t  is_cmp_test; /* 1=CMP, 2=TEST */
    uint8_t  fuse_kind;   /* 1=Jcc, 2=SETcc(reg), 3=CMOVcc(reg) */
    uint8_t  fuse_cc;     /* x86 cc 0..15 */
    uint8_t  live_in, live_out;
    uint8_t  target, merge, alu_nzcv; /* local Jcc instruction index, label, ALU candidate */
    uint8_t  has_back, has_target, is_else_jmp;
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

static void em_round_vec(struct jbuf *b, bool dp, unsigned imm, unsigned dst, unsigned src) {
    static const uint32_t op[] = {0x4e218800,0x4e219800,0x4ea18800,0x4ea19800};
    uint32_t regs = (dp ? 0x400000 : 0) | (src << 5) | dst;
    if (!(imm & 4)) { jb_emit(b,op[imm & 3] | regs); return; }
    jb_emit(b,0xb9406390); /* MXCSR.RC, no host FPCR changes */
    jb_emit(b,0x377000d0); jb_emit(b,0x37680070);
    jb_emit(b,op[0]|regs); jb_emit(b,0x14000007);
    jb_emit(b,op[1]|regs); jb_emit(b,0x14000005);
    jb_emit(b,0x37680070); jb_emit(b,op[2]|regs); jb_emit(b,0x14000002);
    jb_emit(b,op[3]|regs);
}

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
    /* The default masked environment needs no per-op FPCR/FPSR traffic
     * in Game Fast. Keep the existing precise fallback for non-default
     * controls (including unmasked exceptions and DAZ). */
    bool fast = fast_fp;
    if (!fast) {
        jb_emit(b, 0xD53B4414U);       /* mrs x20,fpcr */
        jb_emit(b, 0xD53B4431U);       /* mrs x17,fpsr */
        unsigned rc = op == 8 && !(imm & 4) ? imm & 3 : 0;
        jb_emit(b, 0x52A02010U | ((rc & 1) << 12) | ((rc & 2) << 10)); /* FZ + reversed RC */
        jb_emit(b, 0xD51B4410U);       /* msr fpcr,x16 */
        jb_emit(b, 0xD51B443FU);       /* msr fpsr,xzr */
    }
    if (op == 0xd0) {
        jb_emit(b, 0x4F046411U);   /* sign mask on lanes 0,2 */
        jb_emit(b, 0x6F600631U);
        jb_emit(b, 0x6E301E31U);   /* eor v17,v17,v16 */
        jb_emit(b, 0x4E31D411U | (dst << 5)); /* fadd */
        if (!fast) jb_emit(b, 0x6E31E633U);   /* signaling FCMGE: replay even quiet NaNs */
    } else if (op == 8) {
        if (fast) em_round_vec(b,false,imm & 4 ? 0 : imm,17,16);
        else jb_emit(b, imm & 8 ? 0x6EA19A11U : 0x6E219A11U); /* FRINTI vs FRINTX */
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
    uint32_t raised = 0;
    if (fast && op == 0xd0) {
        /* For NaN lanes use the x86 payload and invalid-result rules. */
        jb_emit(b,0x4E31E633U); /* fcmeq v19.4s,v17.4s,v17.4s */
        jb_emit(b,0x6EB1AA73U); /* uminv s19,v19.4s */
        jb_emit(b,0x1E260270U); /* fmov w16,s19 */
        raised=b->len; jb_emit(b,0x34000010U);
    } else if (!fast) {
        jb_emit(b, 0xD53B4430U);       /* mrs x16,fpsr */
        jb_emit(b, 0xD51B4431U);       /* msr fpsr,x17 */
        jb_emit(b, 0xD51B4414U);       /* msr fpcr,x20 */
        jb_emit(b, 0x121B7A14U);       /* bic w20,w16,#IXC */
        raised = b->len;
        jb_emit(b, 0x35000014U);       /* cbnz w20,slow */
        if (op == 0xd0 || (op == 8 && !(imm & 8))) {
            jb_emit(b, 0x2A1006B5U);   /* MXCSR.PE |= FPSR.IXC */
            jb_emit(b, 0xB9000015U | mx);
        }
    }
    jb_emit(b, 0x4EB11E20U | dst); /* commit XMMd */
    uint32_t done = b->len;
    jb_emit(b, 0x14000000U);
    jb_patch19(b, special, (int32_t)(b->len - special));
    if (raised) jb_patch19(b, raised, (int32_t)(b->len - raised));
    em_cur_rip(b, off);
    em_movr(b, 1, JR_ADDR, 30);
    em_imm64(b, JR_T1, key);
#if defined(__aarch64__)
    em_imm64_reloc(b, JR_T0, (uintptr_t)w62_fp_bridge,
                   AOTX_DCACHE_RELOC_HELPER_SYM, AOTX_DCACHE_SYM_W62_FP_BRIDGE);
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
    /* Only bypass the environment for nearest SQRT. Keep the x86
     * indefinite sign correction, including when src == dst. */
    uint32_t slow = 0, done = 0;
    if (b->game && b->fastround && (op == 0x2c || op == 0x2d)) {
        /* W14 FASTROUND: direct FCVTZS (trunc) / FCVTNS (nearest), no FPCR/0x80000000 checks. */
        uint32_t prec = dp ? 0x400000u : 0u;
        uint32_t base = (op == 0x2c) ? (wide ? 0x9E380000U : 0x1E380000U)
                                     : (wide ? 0x9E200000U : 0x1E200000U);
        jb_emit(b, base | prec | rn | dst);
        b->fastround_emits++;
        return;
    }
    if (b->game && b->fastnan && (op == 0x51 || op == 0x52)) {
        /* W14 FASTNAN: direct FSQRT without -qNaN indefinite canonicalization. */
        uint32_t prec = dp ? 0x400000u : 0u;
        if (op == 0x52) {
            jb_emit(b, (scalar ? 0x1E21C011U : 0x6EA1F811U) | prec | rn);
            jb_emit(b, scalar ? 0x1E2E1015U : 0x4F03F615U);
            jb_emit(b, scalar ? 0x1E311AB1U : 0x6E31FEB1U);
            jb_emit(b, (scalar ? (dp ? 0x6E080620U : 0x6E040620U) : 0x4EA01C00U | (17u << 16) | (17u << 5)) | dst);
        } else {
            jb_emit(b, (scalar ? 0x1E21C011U : 0x6EA1F811U) | prec | rn);
            jb_emit(b, (scalar ? (dp ? 0x6E080620U : 0x6E040620U) : 0x4EA01C00U | (17u << 16) | (17u << 5)) | dst);
        }
        b->fastnan_emits++;
        return;
    }
    if (fast_fp && (op == 0x2c || op == 0x2d)) {
        /* FCVTZS saturates. An unordered or out-of-range magnitude
         * produces the x86 indefinite, including exact INT_MIN. */
        uint32_t prec=dp ? 0x400000u : 0;
        if (op==0x2d) {
            jb_emit(b,0xB9406390U);
            jb_emit(b,0x530D3A10U);
            slow=b->len; jb_emit(b,0x35000010U);
            jb_emit(b,0x1e244011U | prec | rn); /* frintn */
            rn=17u<<5;
        }
        em_imm64(b,JR_T0,dp ? (wide ? 0x43e0000000000000ULL : 0x41e0000000000000ULL)
                           : (wide ? 0x5f000000ULL : 0x4f000000ULL));
        jb_emit(b,dp ? 0x9e670214U : 0x1e270214U); /* fmov d20,x16 / s20,w16 */
        jb_emit(b,0x1e20c013U | prec | rn); /* fabs */
        jb_emit(b,0x1e342260U | prec); /* fcmp s19,s20 */
        jb_emit(b,(wide ? 0x9E380000U : 0x1E380000U) | prec | rn | dst);
        jb_emit(b,0x54000044U); /* b.mi valid */
        jb_emit(b,(wide ? 0xD2F00000U : 0x52B00000U) | dst);
        if (op==0x2c) return;
        rn=(uint32_t)src<<5;
        done=b->len; jb_emit(b,0x14000000U);
        jb_patch19(b, slow, (int32_t)(b->len-slow));
    }
    if (fast_fp && (op == 0x51 || op == 0x52)) {
        jb_emit(b, 0xB9406390U); /* MXCSR */
        jb_emit(b, 0x530D3A10U); /* ubfx w16,w16,#13,#2 */
        slow = b->len; jb_emit(b,0x35000010U);
        if (op==0x52) {
            /* RSQRT treats every denormal as signed zero, independent of DAZ. */
            jb_emit(b,0x4F215414U | rn); /* shl v20.4s,src,#1 */
            jb_emit(b,0x6F280694U);      /* ushr #24: exponent */
            jb_emit(b,0x4EA09A94U);      /* cmeq #0 */
            jb_emit(b,0x6F3F0694U);      /* ushr #1: keep sign */
            jb_emit(b,0x4E741C14U | rn); /* bic */
            rn=20u<<5;
        }
        jb_emit(b, (scalar ? 0x1E21C011U : 0x6EA1F811U) | (dp ? 0x400000u : 0) | rn);
        if (op == 0x52) {
            jb_emit(b,scalar ? 0x1E2E1015U : 0x4F03F615U);
            jb_emit(b,scalar ? 0x1E311AB1U : 0x6E31FEB1U);
        }
        /* ARM's default invalid sqrt is +qNaN, x86 indefinite is -qNaN.
         * Ordered compare leaves NaN payload/sign and -0 untouched. */
        jb_emit(b, (dp ? 0x4EE0E813U : 0x4EA0E813U) | rn);
        jb_emit(b, dp ? 0x4F7F5673U : 0x4F3F5673U);
        jb_emit(b, 0x4EB31E31U);
        jb_emit(b, (scalar ? (dp ? 0x6E080620U : 0x6E040620U) : 0x4EB11E20U) | dst);
        rn=(uint32_t)src<<5;
        done = b->len; jb_emit(b,0x14000000U);
        jb_patch19(b, slow, (int32_t)(b->len-slow));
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
            jb_emit(b, scalar ? 0x1E2E1015U : 0x4F03F615U); /* fmov #1 */
            jb_emit(b, scalar ? 0x1E311AB1U : 0x6E31FEB1U); /* fdiv */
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
    if (done && !b->err) b->words[done] |= b->len-done;
}

static int xdec_scan_one(uint64_t start_rip, const uint8_t *snap, size_t snap_len,
                         size_t pos, struct dfe_insn *out) {
    memset(out, 0, sizeof(*out));
    /* Immediately stop decoding on zero padding (00 00). */
    if (pos + 1u < snap_len && snap[pos] == 0x00u && snap[pos + 1u] == 0x00u) return 0;
    struct xcur xc = { snap, snap_len, pos, start_rip, 0, false };
    uint8_t op = 0, rex = 0, seg = 0;
    int lock = 0, op16 = 0, f2 = 0, f3 = 0, addr32 = 0, bad = 0;
    for (;;) {
        if (xc_u8(&xc, &op)) { bad = 1; break; }
        if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
        else if (op == 0x64u || op == 0x65u) seg = op;
        else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) {}
        else if (op == 0xF0u) lock = 1;
        else if (op == 0x67u) addr32 = 1;
        else if ((op & 0xF0u) == 0x40u) { rex = op; if (xc_u8(&xc, &op)) bad = 1; break; }
        else break;
    }
    if (addr32 && (op != 0x8d || op16 || lock || f2 || f3 || seg)) return 0;
    if (bad) return 0;
    if (op == 0xc3) f3 = 0; /* REPZ RET */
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
                    if ((int32_t)rel < 0 && (int64_t)xc.pos + (int32_t)rel >= 0) {
                        out->back = (uint16_t)(xc.pos + (int32_t)rel);
                        out->has_back = 1u;
                    }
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
                if (!xc_u8(&xc, &op3) && (op3 == 8 || op3 == 9 || (op3 >= 0x0c && op3 <= 0x0e) || (op3 >= 0x20 && op3 <= 0x22) || (op3 >= 0x14u && op3 <= 0x16u)) &&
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
            } else if (op == 0xF7u && (sub == 4u || sub == 5u)) {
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
                if ((int8_t)r8 < 0 && (int)xc.pos + (int8_t)r8 >= 0) {
                    out->back = (uint16_t)(xc.pos + (int8_t)r8);
                    out->has_back = 1u;
                }
                if ((int8_t)r8 > 0 && (size_t)(int8_t)r8 < snap_len - xc.pos)
                    out->forward = (uint16_t)(xc.pos + (int8_t)r8);
            }
        } else if (op == 0xEBu || op == 0xE9u) {
            uint8_t r8 = 0; uint32_t r32 = 0;
            if (op == 0xEBu ? !xc_u8(&xc, &r8) : !xc_u32(&xc, &r32)) {
                int32_t rel = op == 0xEBu ? (int8_t)r8 : (int32_t)r32;
                if (rel < 0 && (int64_t)xc.pos + rel >= 0) {
                    out->back = (uint16_t)(xc.pos + rel);
                    out->has_back = 1u;
                }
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
    out->start_pos = (uint16_t)pos;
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

static bool local_ifelse_check(uint64_t rip, const uint8_t *snap, size_t len,
                               const struct dfe_insn *branch, uint64_t start_page,
                               uint16_t *join_pos_out) {
    /* Recognize: Jcc .else; <straight-line then>; JMP .join; [dead hole]; .else: <straight-line else>; .join: */
    size_t pos = branch->end_pos;
    struct dfe_insn d;
    uint16_t join_pos = 0;
    bool found_jmp = false;
    for (unsigned step = 0; step < 16u && pos < branch->forward; ++step) {
        if (pos + 1u < len && snap[pos] == 0x00u && snap[pos + 1u] == 0x00u) return false;
        if (!xdec_scan_one(rip, snap, len, pos, &d)) return false;
        if (d.terminates) {
            if (!d.fuse_kind && d.forward && d.forward >= branch->forward &&
                d.forward <= len && ((rip + d.forward) >> 12) == start_page &&
                (size_t)(d.forward - d.end_pos) <= W62_JIT_BIGBLOCK_FWD_LIMIT) {
                join_pos = d.forward;
                found_jmp = true;
                break;
            }
            return false;
        }
        pos = d.end_pos;
    }
    if (!found_jmp) return false;
    /* Verify the .else arm reaches join_pos cleanly without side exits. */
    pos = branch->forward;
    for (unsigned step = 0; step < 16u && pos < join_pos; ++step) {
        if (pos + 1u < len && snap[pos] == 0x00u && snap[pos + 1u] == 0x00u) return false;
        if (!xdec_scan_one(rip, snap, len, pos, &d)) return false;
        if (d.terminates) return false;
        pos = d.end_pos;
    }
    if (pos != join_pos) return false;
    *join_pos_out = join_pos;
    return true;
}

static bool rip_in_known_targets(uint64_t rip, const uint64_t *targets, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) if (targets[i] == rip) return true;
    return false;
}

static uint32_t w62_jit_dfe_analyze(uint64_t start_rip, const uint8_t *snap, size_t snap_len,
                                    struct dfe_insn info[W62_JIT_MAX_INSNS],
                                    uint8_t skip_flags[W62_JIT_MAX_INSNS],
                                    uint8_t fuse_emit[W62_JIT_MAX_INSNS],
                                    int *entry_kills_out, bool allow_join, bool allow_jcc,
                                    bool multiblock,
                                    const uint64_t *known_targets, uint32_t n_known_targets,
                                    uint32_t *last_merge, uint32_t *joins_out) {
    uint32_t n = 0, joins = 0;
    const uint32_t max_joins = multiblock ? 16u : 10u;
    const uint64_t start_page = start_rip >> 12;
    int pending_branch_from = -1;
    int pending_join_from = -1;
    uint16_t pending_else_pos = 0, pending_join_pos = 0;
    *last_merge = 0;
    if (joins_out) *joins_out = 0;
    size_t pos = 0;
    while (n < W62_JIT_MAX_INSNS && pos < snap_len) {
        /* Immediately stop decoding on zero padding (00 00). */
        if (pos + 1u < snap_len && snap[pos] == 0x00u && snap[pos + 1u] == 0x00u) break;
        /* Stop/split at known jump-target boundaries to avoid duplicating blocks. */
        if (n > 0u && pending_branch_from < 0 && pending_join_from < 0 &&
            n_known_targets && rip_in_known_targets(start_rip + pos, known_targets, n_known_targets)) break;
        if (!xdec_scan_one(start_rip, snap, snap_len, pos, &info[n])) break;
        if (pending_join_from >= 0 && pos == pending_join_pos) {
            info[pending_join_from].target = (uint8_t)n;
            info[pending_join_from].has_target = 1u;
            info[n].merge = 1u;
            *last_merge = n;
            pending_join_from = -1;
        }
        pos = info[n].end_pos;
        /* Only strict forward progress in a bounded RX snapshot.
         * Enforce same 4 KiB page and BIGBLOCK forward limit for multiblock. */
        if (info[n].forward) {
            uint64_t fwd_rip = start_rip + info[n].forward;
            size_t fwd_dist = (size_t)info[n].forward > (size_t)info[n].end_pos
                              ? (size_t)(info[n].forward - info[n].end_pos) : 0u;
            if ((fwd_rip >> 12) != start_page || (multiblock && fwd_dist > W62_JIT_BIGBLOCK_FWD_LIMIT))
                info[n].forward = 0;
        }
        if (n && n == *last_merge) info[n].merge = 1u;
        /* Straight-line inner loop or multiblock loop (including back-edge to offset 0!). */
        if (allow_join && allow_jcc && (multiblock || !joins) && pending_branch_from < 0 &&
            pending_join_from < 0 && info[n].has_back) {
            for (unsigned k = 0; k < n; ++k) {
                uint16_t kstart = info[k].start_pos;
                if (kstart == info[n].back) {
                    info[n].target = (uint8_t)k;
                    info[n].has_target = 1u;
                    info[k].merge = 1u;
                    if (!multiblock || !*last_merge) *last_merge = k;
                    break;
                }
            }
        }
        if (info[n].fuse_kind == 1) {
            if (allow_join && allow_jcc && pending_branch_from < 0 && pending_join_from < 0 &&
                joins < max_joins && info[n].forward) {
                static const uint8_t cc_reads[] = {
                    DF_OF, DF_CF, DF_ZF, DF_CF | DF_ZF, DF_SF, DF_PF,
                    DF_SF | DF_OF, DF_ZF | DF_SF | DF_OF
                };
                unsigned target = local_jcc_target(start_rip, snap, snap_len, n, &info[n]);
                uint16_t join_pos = 0;
                if (target) {
                    info[n].reads = cc_reads[info[n].fuse_cc >> 1];
                    info[n].target = (uint8_t)target;
                    info[n].has_target = 1u;
                    *last_merge = target;
                    info[n].terminates = 0;
                    ++joins;
                } else if (multiblock && local_ifelse_check(start_rip, snap, snap_len, &info[n], start_page, &join_pos)) {
                    info[n].reads = cc_reads[info[n].fuse_cc >> 1];
                    pending_branch_from = (int)n;
                    pending_else_pos = info[n].forward;
                    pending_join_pos = join_pos;
                    info[n].terminates = 0;
                    ++joins;
                }
            }
        } else if (pending_branch_from >= 0 && info[n].terminates && !info[n].fuse_kind &&
                   info[n].forward == pending_join_pos) {
            info[pending_branch_from].target = (uint8_t)(n + 1u);
            info[pending_branch_from].has_target = 1u;
            info[n].is_else_jmp = 1u;
            info[n].terminates = 0;
            pending_join_from = (int)n;
            pending_branch_from = -1;
            pos = pending_else_pos;
        } else if (allow_join && info[n].forward && joins < max_joins && n + 1 < W62_JIT_MAX_INSNS &&
                   pending_branch_from < 0 && pending_join_from < 0 &&
                   !(n_known_targets && rip_in_known_targets(start_rip + info[n].forward, known_targets, n_known_targets))) {
            pos = info[n].forward;
            info[n].terminates = 0;
            ++joins;
        }
        uint8_t term = info[n].terminates;
        n++;
        if (term) break;
    }
    if (pending_branch_from >= 0 || pending_join_from >= 0) {
        /* Incomplete diamond; abort analysis cleanly to linear fallback. */
        return 0u;
    }
    if (joins_out) *joins_out = joins;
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
            uint8_t out = d->is_else_jmp ? 0u : (i+1<n ? info[i+1].live_in : DF_ALL);
            if (d->has_target) out |= info[d->target].live_in;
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
        if (next && !next->merge && !next->is_else_jmp && (next->has_target || next->fuse_kind >= 2) && !next->live_out &&
            info[idx].alu_nzcv && (next->fuse_cc >> 1) != 1 && (next->fuse_cc >> 1) != 3 &&
            x86_cc_to_arm64(next->fuse_cc) >= 0) {
            skip_flags[idx] = 0;
            fuse_emit[idx] = 2;
        } else if (next && !next->merge && info[idx].is_cmp_test && next->fuse_kind &&
                   x86_cc_to_arm64(next->fuse_cc) >= 0) {
            skip_flags[idx] = 0u;
            if (next->fuse_kind == 1 && (!next->has_target || next->has_back)) fuse_emit[idx] = 1; /* external Jcc */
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
    if (b->peephole) b->peephole_hits++;
    if (m->is_mem) jb_emit(b, 0xD1000739U); /* sub x25,x25,#1 */
    em_exit_chain(b, next, exits, n_exits);
    for (uint32_t i = 0; i < n; ++i) jb_patch19(b, slow[i], (int32_t)(b->len - slow[i]));
    if (!m->is_mem) { jb_emit(b, 0x91000739U); em_cur_rip(b, off); }
    em_movr(b, 1, JR_NEXT, JR_CUR_RIP); em_movr(b, 1, JR_L0, JR_ZR);
    em_imm64(b, JR_T1, 2u); em_dispatch(b, false); /* ret: retry in S1A */
}

#include "w10_fp.h"
#include "w10_fp_jit.h"
static inline void w62_jit_sync_x87_no80bits(bool enable) { w10_fp_jit_no80bits(enable); }
static inline bool w62_jit_vol_rva_in_mod(const struct w62_jit_vol_mod *m, uint32_t rva) {
    /* Binary search exact access_rvas[] */
    size_t lo = 0u, hi = m->n_access;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint32_t v = m->access_rvas[mid];
        if (v == rva) return true;
        if (v < rva) lo = mid + 1u;
        else hi = mid;
    }
    /* Check sorted info ranges[] */
    lo = 0u; hi = m->n_ranges;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint32_t base = m->ranges[mid].rva;
        uint32_t end = base + m->ranges[mid].size;
        if (end < base) end = UINT32_MAX;
        if (rva >= base && rva < end) return true;
        if (rva < base) hi = mid;
        else lo = mid + 1u;
    }
    return false;
}

static bool w62_jit_vol_find_mod_rdlocked(uint64_t start_rip, const struct w62_jit_vol_mod **out) {
    for (unsigned i = 0; i < W62_JIT_MAX_VOLATILE_MODS; ++i) {
        const struct w62_jit_vol_mod *m = &g_jit.vol_mods[i];
        if (!m->active || !m->module_size) continue;
        uint64_t end = (m->module_size <= UINT64_MAX - m->module_base)
                     ? (m->module_base + m->module_size) : UINT64_MAX;
        if (start_rip >= m->module_base && start_rip < end) {
            *out = m;
            return true;
        }
    }
    *out = NULL;
    return false;
}

/* Forward helper for XMM loop-invariant load hoisting. */
static bool w62_jit_is_loop_inv_xmm_load(uint64_t start_rip, const uint8_t *snap, size_t snap_len,
                                         const struct dfe_insn *dfe_info, uint32_t loop_head_idx,
                                         uint32_t dfe_n, uint32_t cand_idx,
                                         uint8_t *dst_xr_out, struct xrm *m_out,
                                         size_t *end_pos_out) {
    /* INV-3/INV-4: only hoist an unconditional RIP-relative load at the exact
     * loop header with no preceding branch or non-hoisted GPR/memory write. */
    if (cand_idx != loop_head_idx || cand_idx + 1u >= dfe_n) return false;
    size_t head_pos = dfe_info[loop_head_idx].start_pos;
    size_t hoist_end_pos = dfe_info[cand_idx].end_pos;
    for (uint32_t k = 0u; k < loop_head_idx; ++k) {
        if (dfe_info[k].has_target &&
            dfe_info[k].target >= loop_head_idx &&
            dfe_info[k].target <= cand_idx + 1u)
            return false;
        if (dfe_info[k].forward != 0u &&
            (size_t)dfe_info[k].forward >= head_pos &&
            (size_t)dfe_info[k].forward <= hoist_end_pos)
            return false;
    }
    size_t pos = dfe_info[cand_idx].start_pos;
    if (pos >= snap_len || dfe_info[cand_idx].end_pos > snap_len) return false;
    struct xcur xc = { snap, snap_len, pos, start_rip, 0, false };
    uint8_t op = 0, rex = 0, seg = 0;
    int op16 = 0, f2 = 0, f3 = 0, lock = 0, addr32 = 0;
    for (;;) {
        if (xc_u8(&xc, &op)) return false;
        if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
        else if (op == 0x64u || op == 0x65u) seg = op;
        else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) return false;
        else if (op == 0xF0u) lock = 1;
        else if (op == 0x67u) addr32 = 1;
        else if ((op & 0xF0u) == 0x40u) { rex = op; if (xc_u8(&xc, &op)) return false; break; }
        else break;
    }
    if (lock || f2 || f3 || addr32 || seg || op != 0x0Fu) return false;
    uint8_t op2 = 0;
    if (xc_u8(&xc, &op2)) return false;
    if (!(op2 == 0x10u || op2 == 0x28u || (op2 == 0x6Fu && op16))) return false;
    struct xrm m;
    if (xdec_rm(&xc, rex, seg, &m) || !m.is_mem) return false;
    if (m.has_base || m.has_idx || !m.rip_rel) return false;
    uint8_t dst_xr = m.reg & 15u;
    /* Ensure loop body has no memory/call/lock/fault/unknown op and never writes dst_xr. */
    for (uint32_t j = loop_head_idx + 1u; j < dfe_n; ++j) {
        if (dfe_info[j].may_fault || dfe_info[j].end_pos > snap_len) return false;
        if (j + 1u < dfe_n && dfe_info[j].terminates) return false;
        size_t p = dfe_info[j].start_pos;
        if (p >= snap_len || p >= dfe_info[j].end_pos) return false;
        struct xcur jxc = { snap, dfe_info[j].end_pos, p, start_rip, 0, false };
        uint8_t rx = 0, b0 = 0, jseg = 0;
        int j66 = 0, jf2 = 0, jf3 = 0, jlock = 0, jaddr32 = 0;
        for (;;) {
            if (xc_u8(&jxc, &b0)) return false;
            if (b0 == 0x66u) j66 = 1;
            else if (b0 == 0xF2u) jf2 = 1;
            else if (b0 == 0xF3u) jf3 = 1;
            else if (b0 == 0x64u || b0 == 0x65u) jseg = b0;
            else if (b0 == 0x2Eu || b0 == 0x3Eu || b0 == 0x26u || b0 == 0x36u) {}
            else if (b0 == 0xF0u) jlock = 1;
            else if (b0 == 0x67u) jaddr32 = 1;
            else if ((b0 & 0xF0u) == 0x40u) { rx = b0; if (xc_u8(&jxc, &b0)) return false; break; }
            else break;
        }
        (void)j66; (void)jf2;
        if (jlock || jaddr32 || jseg) return false;
        if (b0 == 0x0Fu) {
            uint8_t jop2 = 0;
            if (xc_u8(&jxc, &jop2)) return false;
            if (jop2 >= 0x80u && jop2 <= 0x8Fu) continue;
            if (jop2 == 0x1Fu || jop2 == 0x0Du || jop2 == 0x18u || jop2 == 0x31u ||
                (jop2 >= 0xC8u && jop2 <= 0xCFu)) continue;
            if (jop2 == 0x38u) {
                uint8_t op3 = 0; struct xrm jm;
                if (xc_u8(&jxc, &op3) || xdec_rm(&jxc, rx, 0, &jm) || jm.is_mem) return false;
                if (op3 == 0x17u) continue;
                if (op3 == 0x00u || op3 == 0x14u || op3 == 0x29u || op3 == 0x37u ||
                    (op3 >= 0x20u && op3 <= 0x25u) || (op3 >= 0x30u && op3 <= 0x35u) ||
                    (op3 >= 0x38u && op3 <= 0x40u)) {
                    if ((jm.reg & 15u) == dst_xr) return false;
                    continue;
                }
                return false;
            }
            if (jop2 == 0x3Au) {
                uint8_t op3 = 0, imm = 0; struct xrm jm;
                if (xc_u8(&jxc, &op3) || xdec_rm(&jxc, rx, 0, &jm) || jm.is_mem || xc_u8(&jxc, &imm)) return false;
                if (op3 >= 0x14u && op3 <= 0x17u) continue;
                if (op3 == 0x08u || op3 == 0x09u || (op3 >= 0x0Cu && op3 <= 0x0Eu) ||
                    (op3 >= 0x20u && op3 <= 0x22u)) {
                    if ((jm.reg & 15u) == dst_xr) return false;
                    continue;
                }
                return false;
            }
            struct xrm jm;
            if (xdec_rm(&jxc, rx, 0, &jm) || jm.is_mem) return false;
            if ((jop2 >= 0x40u && jop2 <= 0x4Fu) || (jop2 >= 0x90u && jop2 <= 0x9Fu) ||
                jop2 == 0xB6u || jop2 == 0xB7u || jop2 == 0xBEu || jop2 == 0xBFu ||
                jop2 == 0xBCu || jop2 == 0xBDu || jop2 == 0xAFu ||
                jop2 == 0xA3u || jop2 == 0xABu || jop2 == 0xB3u || jop2 == 0xBBu || jop2 == 0xBAu ||
                jop2 == 0x2Eu || jop2 == 0x2Fu || jop2 == 0x50u || jop2 == 0xD7u || jop2 == 0xC5u)
                continue;
            if (jop2 == 0x71u || jop2 == 0x72u || jop2 == 0x73u ||
                jop2 == 0x11u || jop2 == 0x29u || jop2 == 0x7Fu ||
                jop2 == 0x13u || jop2 == 0x17u || jop2 == 0xD6u) {
                if ((jm.rm & 15u) == dst_xr) return false;
                continue;
            }
            if (jop2 == 0x7Eu) {
                if (jf3 && (jm.reg & 15u) == dst_xr) return false;
                continue;
            }
            if (jop2 == 0x10u || jop2 == 0x12u || jop2 == 0x14u || jop2 == 0x15u || jop2 == 0x16u ||
                jop2 == 0x28u || jop2 == 0x2Au || (jop2 >= 0x51u && jop2 <= 0x5Fu) ||
                (jop2 >= 0x60u && jop2 <= 0x6Fu) || jop2 == 0x70u ||
                (jop2 >= 0x74u && jop2 <= 0x76u) || jop2 == 0xC2u || jop2 == 0xC4u || jop2 == 0xC6u ||
                (jop2 >= 0xD1u && jop2 <= 0xD5u) || (jop2 >= 0xD8u && jop2 <= 0xDFu) ||
                (jop2 >= 0xE1u && jop2 <= 0xEFu) || (jop2 >= 0xF1u && jop2 <= 0xFEu)) {
                if ((jm.reg & 15u) == dst_xr) return false;
                continue;
            }
            return false;
        }
        /* Non-0F opcodes: whitelist only GPR/control-flow ops that cannot modify XMM. */
        if (b0 == 0x90u || b0 == 0x98u || b0 == 0x99u ||
            (b0 >= 0x70u && b0 <= 0x7Fu) || b0 == 0xEBu || b0 == 0xE9u ||
            (b0 >= 0xB0u && b0 <= 0xBFu) || b0 == 0x04u || b0 == 0x0Cu || b0 == 0x14u ||
            b0 == 0x1Cu || b0 == 0x24u || b0 == 0x2Cu || b0 == 0x34u || b0 == 0x3Cu ||
            b0 == 0x05u || b0 == 0x0Du || b0 == 0x15u || b0 == 0x1Du ||
            b0 == 0x25u || b0 == 0x2Du || b0 == 0x35u || b0 == 0x3Du ||
            b0 == 0xA8u || b0 == 0xA9u)
            continue;
        if (b0 == 0xFFu) {
            struct xrm jm;
            if (xdec_rm(&jxc, rx, 0, &jm) || jm.is_mem || (jm.reg & 7u) > 1u) return false;
            continue;
        }
        if (b0 == 0xFEu || b0 == 0x80u || b0 == 0x81u || b0 == 0x83u || b0 == 0x84u || b0 == 0x85u ||
            b0 == 0x88u || b0 == 0x89u || b0 == 0x8Au || b0 == 0x8Bu || b0 == 0x8Du ||
            b0 == 0x63u || b0 == 0x69u || b0 == 0x6Bu || b0 == 0xC0u || b0 == 0xC1u ||
            b0 == 0xC6u || b0 == 0xC7u || b0 == 0xD0u || b0 == 0xD1u || b0 == 0xD2u || b0 == 0xD3u ||
            b0 == 0xF6u || b0 == 0xF7u ||
            b0 == 0x00u || b0 == 0x01u || b0 == 0x02u || b0 == 0x03u ||
            b0 == 0x08u || b0 == 0x09u || b0 == 0x0Au || b0 == 0x0Bu ||
            b0 == 0x10u || b0 == 0x11u || b0 == 0x12u || b0 == 0x13u ||
            b0 == 0x18u || b0 == 0x19u || b0 == 0x1Au || b0 == 0x1Bu ||
            b0 == 0x20u || b0 == 0x21u || b0 == 0x22u || b0 == 0x23u ||
            b0 == 0x28u || b0 == 0x29u || b0 == 0x2Au || b0 == 0x2Bu ||
            b0 == 0x30u || b0 == 0x31u || b0 == 0x32u || b0 == 0x33u ||
            b0 == 0x38u || b0 == 0x39u || b0 == 0x3Au || b0 == 0x3Bu) {
            struct xrm jm;
            if (xdec_rm(&jxc, rx, 0, &jm) || (jm.is_mem && b0 != 0x8Du)) return false;
            continue;
        }
        return false;
    }
    *dst_xr_out = dst_xr;
    *m_out = m;
    *end_pos_out = xc.pos;
    return true;
}

static uint32_t w62_jit_compile_ir(uint64_t start_rip, uint64_t exec_lo, uint64_t exec_hi,
                                   const uint8_t *snap, size_t snap_len, int unaligned_tso, bool i386,
                                   const uint64_t *known_targets, uint32_t n_known_targets,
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
    jb->dcache_ok = 1u;
    if (dfe_elided_out) *dfe_elided_out = 0;
    jb->has_lrcpc = atomic_load_explicit(&g_jit.has_lrcpc, memory_order_relaxed);
    jb->has_ilrcpc = atomic_load_explicit(&g_jit.has_ilrcpc, memory_order_relaxed);
    jb->i386=i386;
    const unsigned stack_bytes=i386?4u:8u;
    jb->game = !i386 && atomic_load_explicit(&game_fast,memory_order_relaxed);
    jb->multiblock = !i386 && atomic_load_explicit(&multiblock_en, memory_order_relaxed);
    jb->peephole = !i386 && atomic_load_explicit(&peephole_en, memory_order_relaxed);
    jb->fastnan = jb->game && atomic_load_explicit(&fastnan_en, memory_order_relaxed);
    jb->fastround = jb->game && atomic_load_explicit(&fastround_en, memory_order_relaxed);
    jb->vol_meta_en = jb->game && atomic_load_explicit(&volatile_meta_en, memory_order_relaxed);
    jb->callret = i386 ? 1 : atomic_load_explicit(&callret_mode, memory_order_relaxed);
    const struct w62_jit_vol_mod *vol_mod = NULL;
    bool vol_rdlocked = false;
    if (jb->vol_meta_en) {
        pthread_rwlock_rdlock(&g_jit.vol_lock);
        vol_rdlocked = true;
        if (w62_jit_vol_find_mod_rdlocked(start_rip, &vol_mod)) jb->has_vol_table = true;
    }
    {
        int hw_fm = atomic_load_explicit(&g_jit.has_flagm, memory_order_relaxed);
        int hw_fm2 = atomic_load_explicit(&g_jit.has_flagm2, memory_order_relaxed);
        int ov = atomic_load_explicit(&flagm_override, memory_order_relaxed);
#if defined(__aarch64__)
        /* Never emit FlagM/FlagM2 instructions on ARM64 without actual HWCAP support. */
        jb->has_flagm = (ov == 0) ? 0 : hw_fm;
        jb->has_flagm2 = (ov == 0 || ov == 1) ? 0 : hw_fm2;
#else
        jb->has_flagm = (ov == 0) ? 0 : (ov >= 1) ? 1 : hw_fm;
        jb->has_flagm2 = (ov == 0 || ov == 1) ? 0 : (ov >= 2) ? 1 : hw_fm2;
#endif
    }
    jb->relaxed = !i386 && atomic_load_explicit(&relaxed_tso,memory_order_relaxed);
    jb->unaligned_tso = unaligned_tso || jb->relaxed;

    struct dfe_insn dfe_info[W62_JIT_MAX_INSNS];
    uint8_t dfe_skip[W62_JIT_MAX_INSNS], dfe_fuse[W62_JIT_MAX_INSNS];
    int entry_kills = 0;
    /* Exclude bitmap-only, AOT and the special page-straddling fetch path. */
    bool allow_join = jb->multiblock && start_rip >= exec_lo && exec_hi > start_rip + 1 &&
                      (snap_len > 15 || snap_len <= 4096 - (start_rip & 4095));
    if (allow_join && snap_len > exec_hi - start_rip) snap_len = exec_hi - start_rip;
    if (jb->multiblock) {
        size_t page_rem = (size_t)(4096ULL - (start_rip & 4095ULL));
        if (snap_len > page_rem) snap_len = page_rem;
    }
    uint32_t last_merge = 0, branch_word = 0, branch_target = 0, else_jmp_word = 0, else_jmp_target = 0;
    uint32_t loop_word = 0, dfe_joins = 0;
    /* The x64 DFE predecoder treats 40..4f as REX. Keep flags precise here. */
    uint32_t dfe_n = i386 ? 0 : w62_jit_dfe_analyze(start_rip, snap, snap_len, dfe_info, dfe_skip,
                                         dfe_fuse, &entry_kills, allow_join, allow_jcc,
                                         jb->multiblock, known_targets, n_known_targets,
                                         &last_merge, &dfe_joins);

    bool loop = dfe_n && dfe_info[dfe_n-1].has_back && dfe_info[dfe_n-1].has_target;
    uint32_t loop_head_idx = loop ? dfe_info[dfe_n-1].target : 0u;
    if (jb->multiblock && (dfe_joins > 0u || loop)) jb->is_superblock = 1u;
    /* x23 also supplies the precise resume PC to the shared budget exit. */
    jb->base_rip = start_rip;
    /* C and ASM L1 seed x23. Direct edges advance it before their B. */
    uint32_t check = jb->len;
    jb_emit(jb, W62_JIT_NOP_INSN); /* cmp x25,#cost */
    jb_emit(jb, W62_JIT_NOP_INSN); /* b.lo shared budget exit */
    jb_emit(jb, W62_JIT_NOP_INSN); /* sub x25,x25,#cost */
    jb_emit(jb, 0x9100075aU);     /* add x26,x26,#1 */

    uint32_t insns = 0, elided_cnt = 0, safe_len = jb->len, safe_insns = 0, safe_elided = 0;
    uint32_t safe_loop_exit = 0;
    size_t pos = 0, safe_pos = 0; int terminated = 0, flags_dirty = 0;
    uint8_t n_exits = 0, safe_exits = 0, safe_n_relocs = 0, safe_dcache_ok = 1u;
    uint16_t safe_xmm_scalar_mask = 0, safe_xmm_scalar_dp_mask = 0;
    struct jfuse fuse = {0};
    uint32_t fp_refund[W62_JIT_MAX_INSNS] = {0};
    int hoisted_idx = -1;
    bool hoisted_emitted = false;
    uint8_t hoisted_xr = 0;
    struct xrm hoisted_m;
    size_t hoisted_end = 0;
    memset(&hoisted_m, 0, sizeof(hoisted_m));
    if (loop && jb->multiblock) {
        for (uint32_t c = loop_head_idx; c + 1u < dfe_n; ++c) {
            if (w62_jit_is_loop_inv_xmm_load(start_rip, snap, snap_len, dfe_info, loop_head_idx, dfe_n, c,
                                             &hoisted_xr, &hoisted_m, &hoisted_end)) {
                hoisted_idx = (int)c;
                break;
            }
        }
    }

    while (insns < W62_JIT_MAX_INSNS && pos < snap_len && !jb->err) {
        /* Immediately stop decoding on zero padding (00 00). */
        if (pos + 1u < snap_len && snap[pos] == 0x00u && snap[pos + 1u] == 0x00u) break;
        /* Stop/split at known jump-target boundaries (avoid duplicating blocks). */
        if (insns > 0u && n_known_targets && rip_in_known_targets(start_rip + pos, known_targets, n_known_targets)) break;
        if (!flags_dirty && !fuse.active) {
            safe_len = jb->len; safe_pos = pos; safe_insns = insns; safe_exits = n_exits; safe_elided = elided_cnt;
            safe_xmm_scalar_mask = jb->xmm_scalar_mask; safe_xmm_scalar_dp_mask = jb->xmm_scalar_dp_mask;
            safe_n_relocs = jb->n_relocs; safe_dcache_ok = jb->dcache_ok; safe_loop_exit = jb->loop_exit;
        }
        if (jb->len > W62_JIT_MAX_WORDS - 80u) break;
        if (loop && insns == loop_head_idx) {
            em_scalar_flush_all(jb);
            if (hoisted_idx >= 0 && !flags_dirty) {
                size_t hpos = dfe_info[hoisted_idx].start_pos;
                em_cur_rip(jb, hpos);
                em_addr(jb, &hoisted_m, start_rip + hoisted_end);
                jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | hoisted_xr); /* ldr qN, [addr] */
                em_mark_xmm(jb, hoisted_xr);
                jb->xmm_hoists++;
                hoisted_emitted = true;
            }
            loop_word = jb->len;
        }
        if (branch_word && insns == branch_target) {
            em_scalar_flush_all(jb);
            if (fuse.active) break;
            jb_patch19(jb, branch_word, (int32_t)(jb->len - branch_word));
            branch_word = 0;
            branch_target = 0;
        }
        if (else_jmp_word && insns == else_jmp_target) {
            em_scalar_flush_all(jb);
            if (fuse.active) break;
            jb_patch26(jb, else_jmp_word, (int32_t)(jb->len - else_jmp_word));
            else_jmp_word = 0;
            else_jmp_target = 0;
        }
        if (insns < dfe_n && dfe_info[insns].merge && insns != loop_head_idx && branch_word) {
            em_scalar_flush_all(jb);
            if (fuse.active) break;
            jb_patch19(jb, branch_word, (int32_t)(jb->len - branch_word));
            branch_word = 0;
            branch_target = 0;
        }
        if (hoisted_emitted && (int)insns == hoisted_idx) {
            /* Already hoisted before loop_word: keep nop placeholder for exact host/ARM64 PC step count. */
#if !defined(__aarch64__)
            rec_memop(host_ops, insns, start_rip + pos, start_rip + hoisted_end, 0, 0, NULL);
            memcpy(host_ops[insns].bytes, snap + pos, hoisted_end - pos);
#endif
            pos = hoisted_end;
            insns++;
            continue;
        }
        if (flags_dirty && !fuse.active &&
            (insns >= dfe_n || dfe_info[insns].may_fault || dfe_info[insns].reads || dfe_info[insns].terminates))
            break;
        int was_fused = fuse.active;
        int fuse_mode = (!was_fused && insns < dfe_n && dfe_fuse[insns] && jb->len <= W62_JIT_MAX_WORDS - 256u)
                        ? (int)dfe_fuse[insns] : 0;
        int skip_flags = (!was_fused && !fuse_mode && insns < dfe_n && dfe_skip[insns] && jb->len <= W62_JIT_MAX_WORDS - 256u) ? 1 : 0;
        struct xcur xc = { snap, snap_len, pos, start_rip, 0, i386 };
        uint64_t insn_rip = start_rip + pos, insn_off = pos; (void)insn_rip;
        size_t joined = 0;
        uint32_t saved_len = jb->len;
        uint32_t saved_loop_exit = jb->loop_exit;
        uint8_t saved_exits = n_exits, saved_n_relocs = jb->n_relocs, saved_dcache_ok = jb->dcache_ok;
        uint16_t saved_xmm_scalar_mask = jb->xmm_scalar_mask;
        uint16_t saved_xmm_scalar_dp_mask = jb->xmm_scalar_dp_mask;
        uint8_t op = 0, rex = 0, seg = 0;
        int lock = 0, op16 = 0, f2 = 0, f3 = 0, addr32 = 0, has_rex = 0, bad = 0;
        for (;;) {
            if (xc_u8(&xc, &op)) { bad = 1; break; }
            if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
            else if (op == 0x64u || op == 0x65u) seg = op;
            else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) {}
            else if (op == 0xF0u) lock = 1;
            else if (op == 0x67u) addr32 = 1;
            else if (!i386 && (op & 0xF0u) == 0x40u) { has_rex = 1; rex = op; if (xc_u8(&xc, &op)) bad = 1; break; }
            else break;
        }
        if (op == 0xc3) f3 = 0; /* REPZ RET */
        jb->reject = lock ? M_LOCK : f3 ? M_F3 : f2 ? M_F2 : op16 ? M_66 : M_DECODE;
        if (addr32 && (op != 0x8d || op16 || lock || f2 || f3 || seg)) bad = 1;
        if (i386 && (addr32 || op==0x63 || (op==0x8d && seg) ||
            (op16 && ((op>=0x40 && op<=0x5f) || op==0xff || op==0xe8 || op==0xe9 ||
                      (op==15 && xc.pos<snap_len && (snap[xc.pos]&0xf0)==0x80))))) bad=1;
        if (bad) { if (addr32) jb->reject = M_ADDR67; break; }
        int is64 = (rex & 8u) != 0, handled = 0;
        /* W14 Volatile Metadata: mark non-volatile heap accesses outside table (never LOCK). */
        if (vol_mod && !lock) {
            uint64_t rva64 = insn_rip - vol_mod->module_base;
            jb->cur_insn_nonvol = (rva64 < vol_mod->module_size && rva64 <= UINT32_MAX)
                                ? !w62_jit_vol_rva_in_mod(vol_mod, (uint32_t)rva64) : false;
        } else {
            jb->cur_insn_nonvol = false;
        }
        /* Keep INV-4 exact: flush renamed shadow S/D registers before any non-scalar-arith op
         * or any memory-operand SS/SD arith that could fault before the ALU executes. */
        if (jb->xmm_scalar_mask) {
            bool is_sc_arith = (op == 0x0Fu && (f2 || f3) && !(f2 && f3) && xc.pos + 1u < snap_len &&
                                (snap[xc.pos] == 0x58u || snap[xc.pos] == 0x59u ||
                                 snap[xc.pos] == 0x5Cu || snap[xc.pos] == 0x5Eu) &&
                                (snap[xc.pos + 1u] >> 6) == 3u);
            if (!is_sc_arith) em_scalar_flush_all(jb);
        }
        struct xrm m;
        struct jmem jm = { .rn = JR_ADDR };

#if defined(__aarch64__)
        if (jb->game && !lock && !op16 && !f2 && !f3 && !seg && !addr32 && !loop && !last_merge &&
            !flags_dirty && !was_fused && insns+1 < W62_JIT_MAX_INSNS &&
            em_stack_pair(jb,&xc,pos,op,rex)) {
            insns+=2; pos=xc.pos; continue;
        }
#endif
        if (loop && insns+1 == dfe_n) {
            const struct dfe_insn *d = &dfe_info[insns];
            uint32_t nt = 0, loop_opt = 0;
            for (uint32_t j = d->target; j < insns; ++j) {
                if (!dfe_info[j].is_else_jmp && dfe_info[j].has_target && dfe_info[j].target > j)
                    loop_opt += dfe_info[j].target - j - 1u;
            }
            uint32_t cost = (dfe_n - d->target) > loop_opt ? (dfe_n - d->target - loop_opt) : 1u;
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
            jb->back_edges_linked++;
            jb->is_superblock = 1u;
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
            host_ops[insns].loop_head = (uint8_t)(d->target + 1u);
#endif
            handled = terminated = 1;
        } else if (insns < dfe_n && dfe_info[insns].is_else_jmp && dfe_info[insns].has_target) {
            const struct dfe_insn *d = &dfe_info[insns];
            unsigned skip = d->target - insns - 1u;
            xc.pos = d->end_pos;
            jb_emit(jb, 0x91000339U | (skip << 10)); /* add x25, x25, #else_skip (refund skipped .else arm) */
            else_jmp_word = jb->len;
            else_jmp_target = d->target;
            jb_emit(jb, 0x14000000U); /* b .join */
            REC_MEM(0, 0, NULL);
#if !defined(__aarch64__)
            host_ops[insns].skip_taken = (uint8_t)skip;
#endif
            joined = 0;
            for (int j = (int)insns - 1; j >= 0; --j) {
                if (dfe_info[j].fuse_kind == 1 && dfe_info[j].has_target && dfe_info[j].target == insns + 1u) {
                    joined = dfe_info[j].forward;
                    break;
                }
            }
            if (!joined) break;
            handled = 1;
        } else if (insns < dfe_n && dfe_info[insns].has_target) {
            const struct dfe_insn *d = &dfe_info[insns];
            unsigned skip = d->target - insns - 1;
            xc.pos = d->end_pos;
            if (was_fused) {
                branch_word = jb->len;
                branch_target = d->target;
                jb_emit(jb, 0x54000000U | (uint32_t)x86_cc_to_arm64(d->fuse_cc));
                if (!d->live_out) ++elided_cnt;
                fuse.active = 0;
                flags_dirty = 0; /* full graph validated below, or recompile linearly */
            } else {
                em_cc(jb, d->fuse_cc);
                branch_word = jb->len;
                branch_target = d->target;
                jb_emit(jb, 0x35000000U | JR_T0); /* cbnz w16,join */
            }
            /* Check the longest path once. Refund skipped instructions on
             * taken branch for if/else diamonds (else_jmp refunds .else arm). */
            bool is_ifelse = (d->target > insns + 1u && dfe_info[d->target - 1u].is_else_jmp);
            if (is_ifelse) {
                /* On taken branch, jump past the `add x25, #skip`? No: for simple diamonds
                 * subtract skip on fallthrough; for if/else diamonds emit refund at .else entry
                 * right after branch_word is patched (or handle via `sub x25` on .then). */
                jb_emit(jb, 0xD1000339U | (skip << 10)); /* balanced with .else refund */
            } else {
                jb_emit(jb, 0xD1000339U | (skip << 10));
            }
            REC_MEM(0, 0, NULL);
#if !defined(__aarch64__)
            host_ops[insns].skip_taken = (uint8_t)skip;
#endif
            handled = 1;
        } else if (i386 && !lock && !op16 && !f2 && !f3 && (op==0xa1 || op==0xa3)) {
            uint32_t offset;
            if (xc_u32(&xc,&offset)) break;
            /* moffs32 has no ModR/M. Use the same wrapping segment add and
             * fault boundary as MOV r32,r/m32, including FS:[0]. */
            m=(struct xrm){.is_mem=1,.seg=seg,.disp=(int32_t)offset};
            em_cur_rip(jb,insn_off);
            em_addr_tso(jb,&m,xc_rip(&xc),&jm);
            if (op==0xa1) em_load_m(jb,0,4,jm);
            else em_store_m(jb,0,4,jm);
            REC_MEM(op==0xa1?1:2,4,&m);
            handled=1;
        } else if (i386 && !lock && !op16 && !f2 && !f3 &&
                   ((op>=0xd8 && op<=0xdf) || (op==15 && xc.pos<snap_len &&
                   ((snap[xc.pos]>=0x6e && snap[xc.pos]<=0x6f) || snap[xc.pos]==0x77 ||
                    snap[xc.pos]==0x7e || snap[xc.pos]==0x7f || snap[xc.pos]==0xd4 ||
                    snap[xc.pos]==0xdb || snap[xc.pos]==0xeb || snap[xc.pos]==0xef ||
                    (snap[xc.pos]>=0xf8 && snap[xc.pos]<=0xfe))))) {
            int fp=op==15?em_mm32(jb,&xc,seg,insn_off):em_x8732(jb,&xc,op,seg,insn_off,exits,&n_exits);
            if (fp) { REC_MEM(0,0,NULL); handled=1; terminated=fp==2; }
        } else if (!lock && (op & ~1u) == 0x86 && !f2 && !f3 && xc.pos < snap_len && snap[xc.pos] >= 0xc0) {
            if (xdec_rm(&xc, rex, seg, &m)) break;
            if (op == 0x86) {
                em_rd8(jb, JR_L0, m.reg, has_rex); em_rd8(jb, JR_L1, m.rm, has_rex);
                em_wr8(jb, m.rm, JR_L0, has_rex); em_wr8(jb, m.reg, JR_L1, has_rex);
            } else if (op16 && !is64) {
                em_rd16(jb, JR_L0, m.reg); em_wr16(jb, m.reg, m.rm); em_wr16(jb, m.rm, JR_L0);
            } else {
                em_movr(jb, is64, JR_L0, m.reg); em_movr(jb, is64, m.reg, m.rm); em_movr(jb, is64, m.rm, JR_L0);
            }
            REC_MEM(0,0,NULL); handled = 1;
        } else if (lock || (op & ~1u) == 0x86) { /* implicit LOCK on memory XCHG */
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
            em_imm64_reloc(jb, JR_NEXT, insn_rip, AOTX_DCACHE_RELOC_GUEST_RVA, insn_rip);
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
            } else if (op2 == 0xBAu && op16 && !is64 && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                /* BT r/m16, imm8: no optimistic flag liveness across this
                 * boundary. Preserve the entire operand and all non-CF flags. */
                uint8_t imm;
                if ((m.reg & 7) == 4 && !xc_u8(&xc, &imm)) {
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_load_m(jb, JR_L0, 2, jm); REC_MEM(1, 2, &m);
                    } else { em_rd16(jb, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                    em_ubfx64(jb, JR_T0, JR_L0, imm & 15, 1);
                    jb_emit(jb, 0x33000000U | ((uint32_t)JR_T0 << 5) | JR_FLAGS);
                    handled = 1;
                }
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
            } else if (i386 && op2 == 0xBCu && f3 && !f2 && !op16 && !xdec_rm(&xc, rex, seg, &m)) {
                /* TZCNT r32,r/m32. Unlike BSF, zero produces 32 and sets CF.
                 * Snapshot the source even when it aliases the destination. */
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                    em_load_m(jb, JR_L0, 4, jm); REC_MEM(1, 4, &m);
                } else { em_movr(jb, 0, JR_L0, m.rm); REC_MEM(0, 0, NULL); }
                jb_chk(jb, m.reg);
                jb_emit(jb, 0x5AC00000U | (JR_L0 << 5) | JR_T0); /* rbit */
                jb_emit(jb, 0x5AC01000U | (JR_T0 << 5) | m.reg); /* clz */
                jb_emit(jb, 0x331A0000U | (JR_L0 << 5) | JR_FLAGS); /* ZF = src[0] */
                em_ubfx64(jb, JR_T0, m.reg, 5, 1);
                jb_emit(jb, 0x33000000U | (JR_T0 << 5) | JR_FLAGS); /* CF = count[5] */
                handled = 1;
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
                jb_patch26(jb, br_done, (int32_t)jb->len - (int32_t)br_done);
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
            } else if (op2==0xae && !op16 && !f2 && !f3 && xc.n<15 && xc.pos<xc.len &&
                       (snap[xc.pos]==0xe8 || snap[xc.pos]==0xf0 || snap[xc.pos]==0xf8)) {
                /* LFENCE, MFENCE, SFENCE remain full barriers in both TSO profiles. */
                ++xc.pos; ++xc.n; jb_emit(jb,0xd5033bbf); REC_MEM(0,0,NULL); handled=1;
            } else if (op2==0xc2 && f2 && !op16 && !f3 && !xdec_rm(&xc,rex,seg,&m)) {
                uint8_t imm;
                if (!xc_u8(&xc,&imm)) {
                    unsigned dst=m.reg, src=m.rm;
                    if (m.is_mem) {
                        em_cur_rip(jb,insn_off); em_addr_tso(jb,&m,xc_rip(&xc),&jm);
                        em_fp_load_scalar(jb,16,8,jm); src=16; REC_MEM(1,8,&m);
                    } else REC_MEM(0,0,NULL);
                    /* CMPSD: use the low lane only, preserving the high 64 bits. */
                    switch (imm&3) {
                    case 0: jb_emit(jb,0x5e60e411|(src<<16)|(dst<<5)); break; /* EQ */
                    case 1: jb_emit(jb,0x7ee0e411|(dst<<16)|(src<<5)); break; /* LT */
                    case 2: jb_emit(jb,0x7e60e411|(dst<<16)|(src<<5)); break; /* LE */
                    default:
                        jb_emit(jb,0x5e60e413|(src<<16)|(src<<5));
                        jb_emit(jb,0x5e60e411|(dst<<16)|(dst<<5));
                        jb_emit(jb,0x4e331e31); imm^=4; break; /* unordered */
                    }
                    if (imm&4) jb_emit(jb,0x6e205a31);
                    jb_emit(jb,0x6e080620|dst); handled=1;
                }
            } else if (((op2==0xe6 && op16 && !f2) || (op2==0x7c && f2 && !op16)) &&
                       !f3 && !xdec_rm(&xc,rex,seg,&m)) {
                unsigned src=m.rm;
                if (m.is_mem) {
                    em_cur_rip(jb,insn_off); em_addr(jb,&m,xc_rip(&xc));
                    jb_emit(jb,0x3dc00010|(JR_ADDR<<5)); src=16; REC_MEM(1,16,&m);
                } else REC_MEM(0,0,NULL);
                if (op2==0x7c) jb_emit(jb,0x6e20d400|(src<<16)|(m.reg<<5)|m.reg); /* HADDPS */
                else if (jb->game && jb->fastnan) {
                    /* W14 FASTNAN: direct CVTTPD2DQ without 0x80000000 indefinite mask. */
                    jb_emit(jb, 0x4EE1B800U | (src << 5) | 17u); /* fcvtzs v17.2d, src.2d */
                    jb_emit(jb, 0x0EA12A20U | m.reg);            /* xtn vD.2s, v17.2d */
                    jb->fastnan_emits++;
                } else {
                    /* CVTTPD2DQ: after truncation any unordered/out-of-range lane
                     * must produce x86 indefinite, not ARM's saturation or zero. */
                    jb_emit(jb,0x4ee19811|(src<<5)); /* frintz */
                    em_imm64(jb,JR_T0,0x41e00000);
                    jb_emit(jb,0x4e040e13); jb_emit(jb,0x4f605673); /* 2^31 */
                    jb_emit(jb,0x4ee0fa34); jb_emit(jb,0x6ef4e674); /* abs < 2^31 */
                    jb_emit(jb,0x4ee1ba31); /* fcvtzs */
                    jb_emit(jb,0x52b00010); jb_emit(jb,0x4e040e13);
                    jb_emit(jb,0x6ef41e71); /* bif */
                    jb_emit(jb,0x0ea12a20|m.reg); /* xtn, clear high half */
                }
                handled=1;
            } else if (op2 == 0xae && !op16 && !f2 && !f3 && !xdec_rm(&xc,rex,seg,&m) && m.is_mem &&
                       ((m.reg & 7) == 2 || (m.reg & 7) == 3)) {
                bool store = m.reg & 1;
                uint32_t mx = (JR_CTX << 5) | (offsetof(struct aotx_thread_context, mxcsr) / 4u << 10) | JR_L0;
                em_cur_rip(jb,insn_off); em_addr_tso(jb,&m,xc_rip(&xc),&jm);
                if (store) { jb_emit(jb,0xb9400000 | mx); em_store_m(jb,JR_L0,4,jm); }
                else { em_load_m(jb,JR_L0,4,jm); jb_emit(jb,0xb9000000 | mx); }
                REC_MEM(store ? 2 : 1,4,&m); handled = 1;
            } else if (op2 == 0xd7 && op16 && !f2 && !f3 && !xdec_rm(&xc,rex,seg,&m) && !m.is_mem) {
                /* PMOVMSKB: compact pairs of sign bits in progressively wider lanes. */
                jb_emit(jb,0x6f090410 | (m.rm << 5)); jb_emit(jb,0x6f191610);
                jb_emit(jb,0x6f321610); jb_emit(jb,0x6f641610);
                jb_emit(jb,0x4e101a10); jb_emit(jb,0x4e101a10); jb_emit(jb,0x4e101a10);
                jb_emit(jb,0x0e023e00 | m.reg); REC_MEM(0,0,NULL); handled = 1;
            } else if ((op2==0xe4 || op2==0xdc) && op16 && !f2 && !f3 && !xdec_rm(&xc,rex,seg,&m)) {
                unsigned src=m.rm;
                if (m.is_mem) {
                    em_cur_rip(jb,insn_off); em_addr(jb,&m,xc_rip(&xc));
                    jb_emit(jb,0x3dc00010 | (JR_ADDR<<5)); src=16; REC_MEM(1,16,&m);
                } else REC_MEM(0,0,NULL);
                uint32_t regs=(src<<16)|(m.reg<<5);
                if (op2==0xdc) jb_emit(jb,0x6e200c00 | regs | m.reg); /* PADDUSB */
                else { /* PMULHUW: odd halfwords of the two widened products */
                    jb_emit(jb,0x2e60c011 | regs);
                    jb_emit(jb,0x6e60c013 | regs);
                    jb_emit(jb,0x4e535a20 | m.reg);
                }
                handled=1;
            } else if (op2==0xf4 && op16 && !f2 && !f3 && !xdec_rm(&xc,rex,seg,&m)) {
                /* PMULUDQ multiplies lanes 0 and 2, producing two unsigned qwords. */
                unsigned src=m.rm;
                if (m.is_mem) {
                    em_cur_rip(jb,insn_off); em_addr(jb,&m,xc_rip(&xc));
                    jb_emit(jb,0x3dc00010 | (JR_ADDR<<5)); src=16; REC_MEM(1,16,&m);
                } else REC_MEM(0,0,NULL);
                jb_emit(jb,0x4e801810 | (src<<16) | (m.reg<<5)); /* uzp1 v16.4s,vD.4s,vS.4s */
                jb_emit(jb,0x6e104211); /* ext v17.16b,v16.16b,v16.16b,#8 */
                jb_emit(jb,0x2eb1c200 | m.reg); /* umull vD.2d,v16.2s,v17.2s */
                handled=1;
            } else if (((op2 == 0x53 && !op16) || op2 == 0x2b || (op16 && op2 == 0xe7)) &&
                       !f2 && !f3 && !xdec_rm(&xc,rex,seg,&m) &&
                       (op2 == 0x53 || m.is_mem)) {
                unsigned src = m.rm;
                if (m.is_mem) {
                    em_cur_rip(jb,insn_off); em_addr(jb,&m,xc_rip(&xc));
                    jb_emit(jb,(op2 == 0x53 ? 0x3dc00010 : 0x3d800000 | m.reg) | (JR_ADDR << 5));
                    src = 16; REC_MEM(op2 == 0x53 ? 1 : 2,16,&m);
                } else REC_MEM(0,0,NULL);
                if (op2 == 0x53) { /* RCPPS: match S1A division, not a coarse estimate. */
                    jb_emit(jb,0x4f03f611); jb_emit(jb,0x6e20fe20 | (src << 16) | m.reg);
                }
                handled = 1;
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
                else if (jb->game && jb->fastnan) {
                    /* W14 FASTNAN: direct FCVTZS/FCVTNS without indefinite canonicalization. */
                    jb_emit(jb, (op16 ? 0x4E21A800U : 0x4EA1B800U) | regs);
                    jb->fastnan_emits++;
                } else {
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
                    em_mark_xmm(jb, xr);
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); src = 16u; REC_MEM(1, 16u, &m); }
                    else { em_mark_xmm(jb, src); REC_MEM(0, 0, NULL); }
                    if (jb->peephole && !m.is_mem && xr == src) {
                        /* Peephole: SHUFPS/SHUFPD with identical operands -> direct EXT/REV/DUP without extra copy. */
                        uint32_t xrd = (uint32_t)xr;
                        if (!op16) {
                            if (imm == 0xE4u) { jb->peephole_hits++; handled = 1; }
                            else if (imm == 0x4Eu) { jb_emit(jb, 0x6E004000U | (xrd << 16) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (imm == 0x39u) { jb_emit(jb, 0x6E002000U | (xrd << 16) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (imm == 0x93u) { jb_emit(jb, 0x6E006000U | (xrd << 16) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (imm == 0xB1u) { jb_emit(jb, 0x4EA00800U | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (imm == 0x1Bu) { jb_emit(jb, 0x4EA00800U | (xrd << 5) | xrd); jb_emit(jb, 0x6E004000U | (xrd << 16) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (imm == 0x00u || imm == 0x55u || imm == 0xAAu || imm == 0xFFu) {
                                uint32_t lane = imm & 3u;
                                jb_emit(jb, 0x4E040400U | (lane << 19) | (xrd << 5) | xrd);
                                jb->peephole_hits++; handled = 1;
                            }
                        } else {
                            uint32_t p = imm & 3u;
                            if (p == 2u) { jb->peephole_hits++; handled = 1; }
                            else if (p == 1u) { jb_emit(jb, 0x6E004000U | (xrd << 16) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                            else if (p == 0u || p == 3u) { jb_emit(jb, 0x4E080400U | ((p ? 1u : 0u) << 20) | (xrd << 5) | xrd); jb->peephole_hits++; handled = 1; }
                        }
                    }
                    if (!handled) {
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
                }
            } else if ((op2 == 0x58u || op2 == 0x59u || op2 == 0x5Cu || op2 == 0x5Du || op2 == 0x5Eu || op2 == 0x5Fu) &&
                       !(f2 && f3) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u;
                em_mark_xmm(jb, xr); if (!m.is_mem) em_mark_xmm(jb, src);
                int sc = f2 || f3, dp = f2 || (!f3 && op16);
                if (m.is_mem) {
                    em_cur_rip(jb, insn_off);
                    if (sc) { em_scalar_flush_all(jb); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, dp ? 8u : 4u, jm); }
                    else { em_addr(jb, &m, xc_rip(&xc)); jb_emit(jb, 0x3DC00000U | ((uint32_t)JR_ADDR << 5) | 16u); }
                    src = 16u; REC_MEM(1, sc ? (dp ? 8u : 4u) : 16u, &m);
                } else REC_MEM(0, 0, NULL);
                uint32_t dpb = dp ? (1u << 22) : 0u;
                if (op2 == 0x5Du || op2 == 0x5Fu) {
                    em_scalar_flush_reg(jb, xr);
                    if (!m.is_mem) em_scalar_flush_reg(jb, src);
                    /* Exact x86 MIN/MAX: (a < b ? a : b) / (a > b ? a : b), returning src on NaN or +/-0 eq. */
                    int is_max = (op2 == 0x5Fu);
                    if (jb->game && jb->fastnan) {
                        /* W14 FASTNAN: direct ARM64 FMINNM / FMAXNM. */
                        if (sc) {
                            uint32_t fop = is_max ? 0x1E206800U : 0x1E207800U;
                            jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 16u);
                            jb_emit(jb, (dp ? 0x6E080400U : 0x6E040400U) | (16u << 5) | xr);
                        } else {
                            uint32_t fop = is_max ? 0x4E20C400U : 0x4EA0C400U;
                            jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                        }
                        jb->fastnan_emits++;
                    } else if (sc) {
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
                    if (jb->game && jb->multiblock && xr < 8u && !m.is_mem) {
                        /* W14 scalar renaming: operate directly on shadow S/D{24+xr}, no INS per op. */
                        uint8_t src_v = src;
                        if (src < 8u && (jb->xmm_scalar_mask & (1u << src))) {
                            bool src_dp = (jb->xmm_scalar_dp_mask & (1u << src)) != 0;
                            if (src_dp == (dp != 0)) src_v = (uint8_t)(24u + src);
                            else em_scalar_flush_reg(jb, src);
                        }
                        if ((jb->xmm_scalar_mask & (1u << xr)) && (((jb->xmm_scalar_dp_mask & (1u << xr)) != 0) != (dp != 0)))
                            em_scalar_flush_reg(jb, xr);
                        uint8_t sh = (uint8_t)(24u + xr);
                        if (!(jb->xmm_scalar_mask & (1u << xr))) {
                            jb_emit(jb, (dp ? 0x5E080400U : 0x5E040400U) | ((uint32_t)xr << 5) | sh); /* mov s/d{sh}, v{xr}.s/d[0] */
                            jb->xmm_scalar_mask |= (uint16_t)(1u << xr);
                            if (dp) jb->xmm_scalar_dp_mask |= (uint16_t)(1u << xr);
                        } else {
                            jb->scalar_renames++;
                        }
                        jb_emit(jb, fop | dpb | ((uint32_t)src_v << 16) | ((uint32_t)sh << 5) | sh);
                    } else if (jb->game && jb->multiblock && xr < 8u && m.is_mem) {
                        if ((jb->xmm_scalar_mask & (1u << xr)) && (((jb->xmm_scalar_dp_mask & (1u << xr)) != 0) != (dp != 0)))
                            em_scalar_flush_reg(jb, xr);
                        uint8_t sh = (uint8_t)(24u + xr);
                        if (!(jb->xmm_scalar_mask & (1u << xr))) {
                            jb_emit(jb, (dp ? 0x5E080400U : 0x5E040400U) | ((uint32_t)xr << 5) | sh);
                            jb->xmm_scalar_mask |= (uint16_t)(1u << xr);
                            if (dp) jb->xmm_scalar_dp_mask |= (uint16_t)(1u << xr);
                        } else {
                            jb->scalar_renames++;
                        }
                        jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)sh << 5) | sh);
                    } else {
                        em_scalar_flush_reg(jb, xr);
                        if (!m.is_mem) em_scalar_flush_reg(jb, src);
                        jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | 16u);
                        jb_emit(jb, (dp ? 0x6E080400U : 0x6E040400U) | (16u << 5) | xr);
                    }
                } else {
                    em_scalar_flush_reg(jb, xr);
                    if (!m.is_mem) em_scalar_flush_reg(jb, src);
                    uint32_t fop = (op2 == 0x58u) ? 0x4E20D400U : (op2 == 0x5Cu) ? 0x4EA0D400U : (op2 == 0x59u) ? 0x6E20DC00U : 0x6E20FC00U;
                    jb_emit(jb, fop | dpb | ((uint32_t)src << 16) | ((uint32_t)xr << 5) | xr);
                }
                handled = 1;
            } else if ((op2 == 0x2Eu || op2 == 0x2Fu) && !f2 && !f3 && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u, src = m.rm & 15u; int dp = op16;
                em_mark_xmm(jb, xr); if (!m.is_mem) em_mark_xmm(jb, src);
                if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_fp_load_scalar(jb, 16u, dp ? 8u : 4u, jm); src = 16u; REC_MEM(1, dp ? 8u : 4u, &m); }
                else REC_MEM(0, 0, NULL);
                jb_emit(jb, (dp ? 0x1E602000U : 0x1E202000U) | ((uint32_t)src << 16) | ((uint32_t)xr << 5));
                if (jb->has_flagm2) {
                    /* FEAT_FlagM2 AXFLAG: Z'=Z|V, C'=C&~V, N'=V'=0 -> exact x86 ZF=Z', CF=!C', PF=Z'&!C'. */
                    em_axflag(jb);
                    jb_emit(jb, 0x52800053U); /* mov w19, #2 */
                    jb_emit(jb, 0x1A9F17F0U); /* cset w16, eq (Z') */
                    jb_emit(jb, 0x2A101A73U); /* orr w19, w19, w16, lsl #6 (ZF) */
                    jb_emit(jb, 0x1A9F27F1U); /* cset w17, lo (!C') */
                    jb_emit(jb, 0x2A110273U); /* orr w19, w19, w17 (CF) */
                    jb_emit(jb, 0x0A110210U); /* and w16, w16, w17 (Z' & !C' = PF) */
                    jb_emit(jb, 0x2A100A73U); /* orr w19, w19, w16, lsl #2 (PF) */
                    jb_emit(jb, 0xB9406790U); jb_emit(jb, 0x2A102A73U); /* preserve DF */
                } else {
                    jb_emit(jb, 0xD53B4200U | JR_T0); jb_emit(jb, 0x52800040U | JR_FLAGS);
                    em_ubfx64(jb, JR_L0, JR_T0, 28, 1); em_ubfx64(jb, JR_T1, JR_T0, 30, 1);
                    em_alu(jb, 0, 0x2A000000U, JR_T1, JR_T1, JR_L0);
                    jb_emit(jb, 0x2A001800U | ((uint32_t)JR_T1 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                    jb_emit(jb, 0x2A000800U | ((uint32_t)JR_L0 << 16) | ((uint32_t)JR_FLAGS << 5) | JR_FLAGS);
                    em_ubfx64(jb, JR_T1, JR_T0, 29, 1); jb_emit(jb, 0x52800020U | JR_T0);
                    em_alu(jb, 0, 0x4A000000U, JR_T1, JR_T1, JR_T0); em_alu(jb, 0, 0x2A000000U, JR_T1, JR_T1, JR_L0);
                    em_alu(jb, 0, 0x2A000000U, JR_FLAGS, JR_FLAGS, JR_T1);
                    jb_emit(jb, 0xB9406790U); jb_emit(jb, 0x2A102A73U);
                }
                handled = 1;
            } else if (((op2 == 0x6Eu && op16 && !f2 && !f3) || (op2 == 0x7Eu && (op16 || f3) && !f2) ||
                        (op2 == 0xD6u && op16 && !f2 && !f3)) && !xdec_rm(&xc, rex, seg, &m)) {
                uint8_t xr = m.reg & 15u;
                em_mark_xmm(jb, xr); if (!m.is_mem) em_mark_xmm(jb, m.rm & 15u);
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
                if (!xc_u8(&xc, &op3) && (op3 == 8 || op3 == 9 || (op3 >= 0x0c && op3 <= 0x0e) || (op3 >= 0x20 && op3 <= 0x22) || (op3 >= 0x14u && op3 <= 0x16u)) &&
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
                        if (op3 == 9) { /* ROUNDPD */
                            em_round_vec(jb, true, imm, xr, src);
                        } else if (op3 == 8) { /* ROUNDPS */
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
            if (f3) { jb_emit(jb, 0xD503203FU); jb->pause_yields++; } /* PAUSE -> ARM64 YIELD */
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
                if (!skip_flags && jb->has_flagm) {
                    /* Sign-extended byte arithmetic: SETF8 sees exact bit8^bit7 overflow for all 256 inputs. */
                    jb_emit(jb, 0x13001C00U | ((uint32_t)JR_L0 << 5) | JR_L0); /* sxtb w21, w21 */
                    jb_emit(jb, ((m.reg & 1) ? 0x51000400U : 0x11000400U) | ((uint32_t)JR_L0 << 5) | JR_L0); /* sub/add w21, w21, #1 */
                    jb_emit(jb, 0x72001EBFU); /* tst w21, #0xff (sets Z) */
                    em_setf8(jb, JR_L0);      /* sets N=bit7, V=bit8^bit7, preserves Z */
                    jb_emit(jb, 0x53001C00U | ((uint32_t)JR_L0 << 5) | JR_L0); /* uxtb w21, w21 */
                    if (m.is_mem) em_store_m(jb, JR_L0, 1, jm);
                    else em_wr8(jb, m.rm, JR_L0, has_rex);
                    em_flags(jb, 3, JR_L0, 1);
                } else {
                    jb_emit(jb, 0x53081EB5U); /* lsl w21,w21,#24 */
                    em_imm64(jb, JR_L1, 1u << 24);
                    em_alu(jb, 0, (m.reg & 1) ? 0x6B000000 : 0x2B000000, JR_L0, JR_L0, JR_L1);
                    jb_emit(jb, 0x53187EB5U); /* lsr w21,w21,#24 */
                    if (m.is_mem) em_store_m(jb, JR_L0, 1, jm);
                    else em_wr8(jb, m.rm, JR_L0, has_rex);
                    if (!skip_flags) em_flags(jb, 3, JR_L0, 1);
                }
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
            } else if (i386 && op>=0x40 && op<=0x4f) {
                uint8_t r=op&7;
                em_imm64(jb,JR_T0,1);
                em_alu(jb,0,0x4a000000u,JR_TMP2,r,JR_T0);
                em_alu(jb,0,op<0x48?0x2b000000u:0x6b000000u,r,r,JR_T0);
                em_flags(jb,3,r,1);
                REC_MEM(0,0,NULL); handled=1;
            } else if (op >= 0x50u && op <= 0x57u) {
                uint8_t r = (op - 0x50u) | ((rex & 1u) ? 8u : 0u);
                em_cur_rip(jb, insn_off); jb_chk(jb, r); em_stack_store(jb, r); jb_emit(jb, i386?0x51001084U:0xD1002084U);
                REC_MEM(4, stack_bytes, NULL); handled = 1;
            } else if (op >= 0x58u && op <= 0x5Fu) {
                uint8_t r = (op - 0x58u) | ((rex & 1u) ? 8u : 0u);
                bool stso_off = !i386 && jb->game && atomic_load_explicit(&stack_tso_off, memory_order_relaxed);
                struct jmem spm = { 4u, 0, stso_off };
                em_cur_rip(jb, insn_off); em_load_m(jb, JR_L0, stack_bytes, spm);
                if (r != 4u) jb_emit(jb, i386?0x11001084U:0x91002084U);
                em_movr(jb, 1, r, JR_L0); REC_MEM(5, stack_bytes, NULL); handled = 1;
            } else if (op == 0x6Au || op == 0x68u) {
                uint64_t imm = 0; int ok = 0;
                if (op == 0x6Au) { uint8_t v = 0; ok = !xc_u8(&xc, &v); imm = (uint64_t)(int64_t)(int8_t)v; }
                else { uint32_t v = 0; ok = !xc_u32(&xc, &v); imm = (uint64_t)(int64_t)(int32_t)v; }
                if (ok) { em_cur_rip(jb, insn_off); em_imm64(jb, JR_L0, imm); em_stack_store(jb, JR_L0); jb_emit(jb, i386?0x51001084U:0xD1002084U); REC_MEM(4, stack_bytes, NULL); handled = 1; }
            } else if (op == 0xC9u) {
                struct jmem bpm = { 5u, 0, false };
                em_cur_rip(jb, insn_off); em_load_m(jb, JR_L0, stack_bytes, bpm); jb_emit(jb, i386?0x110010a4U:0x910020A4U); em_movr(jb, 1, 5u, JR_L0);
                REC_MEM(6, stack_bytes, NULL); handled = 1;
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
                if (op == 0x8Du) { if (m.is_mem) { em_addr(jb, &m, xc_rip(&xc)); em_movr(jb, is64 && !addr32, m.reg, JR_ADDR); REC_MEM(0, 0, NULL); handled = 1; } }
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
                } else if (op == 0xF7u && (sub == 4u || sub == 5u)) {
                    uint8_t rhs = m.rm;
                    if (m.is_mem) {
                        em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm);
                        em_load_m(jb, JR_L0, is64 ? 8 : 4, jm); rhs = JR_L0;
                        REC_MEM(1, is64 ? 8 : 4, &m);
                    } else REC_MEM(0, 0, NULL);
                    em_imul(jb, is64, 0, 0, rhs, 0, sub == 4 ? 2 : 1); handled = 1;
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
                            jb_patch26(jb, br_end, (int32_t)jb->len - (int32_t)br_end);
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
                } else if (i386 && sub==6u) {
                    /* PUSH [esp+...] reads the source before the stack write.
                     * Commit ESP only after both memory accesses succeed. */
                    em_cur_rip(jb,insn_off);
                    if (m.is_mem) {
                        em_addr_tso(jb,&m,xc_rip(&xc),&jm);
                        em_load_m(jb,JR_L0,4,jm);
                    }
                    em_stack_store(jb,m.is_mem?JR_L0:m.rm);
                    jb_emit(jb,0x51001084U);
                    REC_MEM(m.is_mem?8:4,4,m.is_mem?&m:NULL);
                    handled=1;
                } else if (sub == 2u || sub == 4u) {
                    if (m.is_mem) { em_cur_rip(jb, insn_off); em_addr_tso(jb, &m, xc_rip(&xc), &jm); em_load_m(jb, JR_NEXT, stack_bytes, jm); }
                    else em_movr(jb, 1, JR_NEXT, m.rm);
                    if (sub == 2u) { em_cur_rip(jb, insn_off); em_imm64_reloc(jb, JR_L0, xc_rip(&xc), AOTX_DCACHE_RELOC_GUEST_RVA, xc_rip(&xc)); em_stack_store(jb, JR_L0); em_leaf_check(jb); jb_emit(jb, i386?0x51001084U:0xD1002084U); }
                    if (sub == 2u && jb->callret) em_ras_push(jb, 3);
                    jb_emit(jb, 0xD2C00031U); /* movz x17,#1,lsl #32: indirect */
                    em_dispatch(jb, false);
                    if (sub == 2u && jb->callret) {
                        /* Checked RET already restored x20 and x23. Use L1
                         * rather than reusing the CALL edge's prepaid cost. */
                        em_movr(jb, 0, JR_T1, JR_ZR);
                        em_dispatch(jb, false);
                    }
                    uint8_t mk = (m.is_mem && sub == 2u) ? 8u : m.is_mem ? 1u : (sub == 2u ? 4u : 0u); (void)mk;
                    REC_MEM(mk, m.is_mem || sub == 2u ? stack_bytes : 0u, m.is_mem ? &m : NULL); handled = 1; terminated = 1;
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
                        jb->back_edges_linked++;
                        jb->is_superblock = 1u;
                    } else {
                        em_exit_chain(jb, tgt, exits, &n_exits);
                    }
                    REC_MEM(0, 0, NULL); handled = 1; terminated = !joined;
                }
            } else if (op == 0xE8u) {
                uint32_t r32 = 0;
                if (!xc_u32(&xc, &r32)) {
                    em_cur_rip(jb, insn_off); em_imm64_reloc(jb, JR_L0, xc_rip(&xc), AOTX_DCACHE_RELOC_GUEST_RVA, xc_rip(&xc));
                    em_stack_store(jb, JR_L0);
                    em_imm64_reloc(jb, JR_NEXT, xc_rip(&xc) + (int32_t)r32,
                                   AOTX_DCACHE_RELOC_GUEST_RVA, xc_rip(&xc) + (int32_t)r32);
                    em_leaf_check(jb);
                    jb_emit(jb, i386?0x51001084U:0xD1002084U);
                    jb->call = true;
                    em_exit_chain(jb, xc_rip(&xc) + (uint64_t)(int64_t)(int32_t)r32, exits, &n_exits);
                    /* x23 restored by the checked RET. This edge has its own
                     * incoming SMC link and must never spend prepaid budget. */
                    exits[1] = (struct jexit_rec){xc_rip(&xc),jb->len,0};
                    jb_emit(jb, W62_JIT_NOP_INSN);
                    n_exits = 2;
                    REC_MEM(4, stack_bytes, NULL); handled = 1; terminated = 1;
                }
            } else if (op == 0xC3u || op == 0xC2u) {
                uint16_t adj = 0;
                if (op == 0xC3u || !xc_u16(&xc, &adj)) {
                    bool stso_off = !i386 && jb->game && atomic_load_explicit(&stack_tso_off, memory_order_relaxed);
                    struct jmem spm = { 4u, 0, stso_off };
                    em_cur_rip(jb, insn_off); em_load_m(jb, JR_NEXT, stack_bytes, spm);
                    uint32_t sp_add = stack_bytes + (uint32_t)adj;
                    if (sp_add < 4096u) jb_emit(jb, (i386?0x11000084U:0x91000084U) | (sp_add << 10));
                    else { em_imm64(jb, JR_L0, sp_add); em_alu(jb, !i386, 0x0B000000U, 4u, 4u, JR_L0); }
                    if (jb->game && jb->callret == 2) em_ret_callret2(jb);
                    else if (jb->callret == 0) { jb_emit(jb, 0xD2A00031U); /* movz x17,#1,lsl #16 */ em_dispatch(jb, false); }
                    else em_dispatch(jb, true);
                    REC_MEM(7, stack_bytes, NULL); handled = 1; terminated = 1;
                }
            }
        }

        if (!handled || jb->err) {
            jb->len = saved_len; n_exits = saved_exits; jb->err = 0;
            jb->n_relocs = saved_n_relocs; jb->dcache_ok = saved_dcache_ok; jb->loop_exit = saved_loop_exit;
            jb->xmm_scalar_mask = saved_xmm_scalar_mask; jb->xmm_scalar_dp_mask = saved_xmm_scalar_dp_mask;
            break;
        }
        if (was_fused && fuse.active) {
            jb->len = saved_len; n_exits = saved_exits;
            jb->n_relocs = saved_n_relocs; jb->dcache_ok = saved_dcache_ok; jb->loop_exit = saved_loop_exit;
            jb->xmm_scalar_mask = saved_xmm_scalar_mask; jb->xmm_scalar_dp_mask = saved_xmm_scalar_dp_mask;
            break;
        }
        if (((last_merge && insns < dfe_n) || flags_dirty || fuse.active) && (insns >= dfe_n || xc.pos != dfe_info[insns].end_pos)) {
            jb->len = saved_len; n_exits = saved_exits;
            jb->n_relocs = saved_n_relocs; jb->dcache_ok = saved_dcache_ok; jb->loop_exit = saved_loop_exit;
            jb->xmm_scalar_mask = saved_xmm_scalar_mask; jb->xmm_scalar_dp_mask = saved_xmm_scalar_dp_mask;
            break;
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
            safe_xmm_scalar_mask = jb->xmm_scalar_mask; safe_xmm_scalar_dp_mask = jb->xmm_scalar_dp_mask;
            safe_n_relocs = jb->n_relocs; safe_dcache_ok = jb->dcache_ok; safe_loop_exit = jb->loop_exit;
        }
        if (terminated) break;
    }

    if (flags_dirty || fuse.active) {
        jb->reject = M_DFE;
        jb->len = safe_len; pos = safe_pos; insns = safe_insns; n_exits = safe_exits; elided_cnt = safe_elided;
        jb->n_relocs = safe_n_relocs; jb->dcache_ok = safe_dcache_ok; jb->loop_exit = safe_loop_exit;
        jb->xmm_scalar_mask = safe_xmm_scalar_mask; jb->xmm_scalar_dp_mask = safe_xmm_scalar_dp_mask;
        terminated = 0;
    }
    /* A shortened path could expose elided flags or an unbound label.
     * Do not publish even a prefix in that case. */
    if (last_merge && (insns < dfe_n || branch_word || else_jmp_word || jb->err)) {
        if (vol_rdlocked) pthread_rwlock_unlock(&g_jit.vol_lock);
        allow_jcc = false;
        goto retry_linear;
    }
    if (vol_rdlocked) { pthread_rwlock_unlock(&g_jit.vol_lock); vol_rdlocked = false; }
    em_scalar_flush_all(jb);
    if (!insns || jb->err) return 0;
    if (!terminated) em_exit_chain(jb, start_rip + pos, exits, &n_exits);

    if (jb->err) return 0;
    uint32_t optional = 0;
    for (uint32_t i = insns; i-- > 0;) {
        if (i < dfe_n && !dfe_info[i].is_else_jmp && dfe_info[i].has_target && dfe_info[i].target > i)
            optional += dfe_info[i].target - i - 1;
        if (fp_refund[i]) jb->words[fp_refund[i]] |= (insns - i - 1 - optional) << 10;
    }
    jb->words[check] = 0xF100033FU | (insns << 10);
    jb->words[check+1] = 0x54000003U;
    jb->words[check+2] = 0xD1000339U | ((insns - optional) << 10);
    jb->budget_word = check+1;
    if (jb->multiblock && (jb->is_superblock || jb->back_edges_linked) && jb->xmm_used_mask) {
        jb->xmm_kept = (uint32_t)__builtin_popcount((unsigned)jb->xmm_used_mask);
    }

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
                                  const struct w62_jit_host_memop *o, uint64_t *fault_va_out, bool i386) {
    if (!o->kind) return true;
    uint64_t ea = 0; bool wr = false;
    if (o->kind <= 3u || o->kind == 8u || o->kind == 9u) {
        ea = (uint64_t)(int64_t)o->disp + (o->rip_rel ? o->next_rip : 0ULL);
        if (o->base_reg < 16u) ea += ctx->spill_gpr[o->base_reg];
        if (o->idx_reg < 16u) ea += ctx->spill_gpr[o->idx_reg] << o->scale;
        if (o->seg == 0x65u) ea += ctx->gs_base; else if (o->seg == 0x64u) ea += ctx->fs_base;
        if (i386) ea=(uint32_t)ea;
        if (o->kind == 9u) { *fault_va_out = ea; return true; } /* atomic helper probes without writeback */
        if (o->bit_reg) {
            uint64_t v = ctx->spill_gpr[o->bit_reg - 1];
            ea += (uint64_t)(o->width == 8 ? (int64_t)v >> 6 : (int32_t)v >> 5) * o->width;
        }
        if (o->kind == 8u) {
            if (!w62_jit_host_probe(ea, o->width, false)) { if (fault_va_out) *fault_va_out = ea; return false; }
            ea = ctx->spill_gpr[4] - o->width; wr = true;
        } else wr = (o->kind == 2u || o->kind == 3u);
    } else if (o->kind == 4u) { ea = ctx->spill_gpr[4] - o->width; wr = true; }
    else if (o->kind == 5u || o->kind == 7u) ea = ctx->spill_gpr[4];
    else if (o->kind == 6u) ea = ctx->spill_gpr[5];
    if (i386) ea=(uint32_t)ea;
    if (!w62_jit_host_probe(ea, o->width, wr)) { if (fault_va_out) *fault_va_out = ea; return false; }
    return true;
}

static inline bool w62_jit_is_ec(uint64_t bm, uint64_t rip);
static uint32_t w62_jit_bank_find(const struct w62_jit_bank *b, uint64_t rip, uint32_t *idx_out, bool i386);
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
        uint32_t count = cur_slot->insn_count;
        uint32_t optional = 0u;
        for (uint32_t j = 0; j < count; ++j)
            if (cur_slot->host_ops[j].skip_taken &&
                cur_slot->host_ops[j].bytes[0] != 0xEBu &&
                cur_slot->host_ops[j].bytes[0] != 0xE9u)
                optional += cur_slot->host_ops[j].skip_taken;
        io->budget -= (count > optional ? count - optional : 0u);
        io->blocks++;
        io->last_rip = cur_slot->guest_rip;
        /* A host callback can touch arbitrary data. Detach both the decode and
         * the bytes from the bank before allowing a fault or concurrent flip. */
        struct w62_jit_host_memop ops[W62_JIT_MAX_INSNS];
        memcpy(ops, cur_slot->host_ops, count * sizeof(*ops));
        atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
        for (uint32_t i = 0; i < count; ++i) {
            if (!w62_jit_host_check_op(ctx, &ops[i], &io->fault_va, cur_slot->i386)) {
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
            if (ops[i].loop_head) {
                uint32_t lh = (uint32_t)ops[i].loop_head - 1u;
                if (cur == ops[lh].insn_rip) {
                    unsigned lopt = 0;
                    for (uint32_t j = lh; j < i; ++j)
                        if (ops[j].skip_taken && ops[j].bytes[0] != 0xEBu && ops[j].bytes[0] != 0xE9u)
                            lopt += ops[j].skip_taken;
                    unsigned raw = i + 1u - lh;
                    unsigned cost = raw > lopt ? raw - lopt : 1u;
                    if (io->budget > cost) { io->budget -= cost; i = lh - 1u; continue; }
                }
            }
            if (ops[i].skip_taken) {
                bool is_else = (ops[i].bytes[0] == 0xEBu || ops[i].bytes[0] == 0xE9u);
                if (cur != ops[i].next_rip) {
                    if (is_else) io->budget += ops[i].skip_taken;
                    i += ops[i].skip_taken;
                } else if (!is_else) {
                    io->budget -= ops[i].skip_taken;
                }
            }
            /* Mirror CALLRET=2 shadow RAS hit/mismatch accounting on host oracle. */
            if (cur_slot->callret2 && io->ras && ops[i].bytes[0] == 0xE8u && i + 1u == count) {
                uint64_t head = io->ras->head;
                io->ras->head = head + 1u;
                io->ras->slots[head & 63u][0] = ops[i].next_rip;
                io->ras->slots[head & 63u][1] = 1u; /* non-zero host marker */
            } else if (cur_slot->callret2 && io->ras &&
                       (ops[i].bytes[0] == 0xC3u || ops[i].bytes[0] == 0xC2u)) {
                bool epoch_ok = io->epoch && (atomic_load_explicit(io->epoch, memory_order_acquire) == io->generation);
                if (io->ras->head && epoch_ok) {
                    uint64_t h = io->ras->head - 1u;
                    io->ras->head = h;
                    uint64_t exp_rip = io->ras->slots[h & 63u][0];
                    uint64_t marker = io->ras->slots[h & 63u][1];
                    io->ras->slots[h & 63u][1] = 0u;
                    if (marker && exp_rip == cur)
                        atomic_fetch_add_explicit(&g_jit.tso18_callret2_hits, 1ULL, memory_order_relaxed);
                    else
                        atomic_fetch_add_explicit(&g_jit.tso18_callret2_mismatches, 1ULL, memory_order_relaxed);
                } else {
                    if (io->ras->head) io->ras->head--;
                    atomic_fetch_add_explicit(&g_jit.tso18_callret2_mismatches, 1ULL, memory_order_relaxed);
                }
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
            if (w62_jit_bank_find(b,cur,&idx,cur_slot->i386)) {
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
static uint32_t w62_jit_bank_find(const struct w62_jit_bank *b, uint64_t rip, uint32_t *idx_out, bool i386) {
    uint32_t base = w62_jit_slot_hash(slot_key(rip,i386)) & W62_JIT_SLOT_MASK;
    for (uint32_t p = 0; p < W62_JIT_PROBE_LEN; ++p) {
        uint32_t idx = w62_jit_probe(base, p);
        uint32_t st = atomic_load_explicit(&b->slots[idx].state, memory_order_acquire);
        if (st == W62_JIT_SLOT_EMPTY) return 0u;
        if (st == W62_JIT_SLOT_READY && b->slots[idx].guest_rip == rip && b->slots[idx].i386==i386) { *idx_out = idx; return 1u; }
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
    if (src->i386 != tgt->i386 || src->page_only != tgt->page_only || (!src->page_only &&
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
    *head = W62_PAGE_LINKS * idx + part + 1;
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

static void w62_jit_note_hotpage_locked(uint64_t addr, uint64_t end) {
    if (!atomic_load_explicit(&hotpage_smc_en, memory_order_relaxed)) return;
    uint64_t first = addr >> 12, last = (end > addr ? end - 1u : addr) >> 12;
    if (last - first > 16u) last = first + 16u;
    for (uint64_t pg = first; pg <= last; ++pg) {
        uint32_t idx = (uint32_t)((pg ^ (pg >> 12) ^ (pg >> 24)) & (W62_JIT_HOTPAGE_SLOTS - 1u));
        struct w62_jit_hotpage_entry *hp = &g_jit.hotpages[idx];
        uint64_t st = atomic_load_explicit(&hp->page_state, memory_order_relaxed);
        if ((st >> 1) != pg) {
            atomic_store_explicit(&hp->count, 1u, memory_order_relaxed);
            atomic_store_explicit(&hp->page_state, pg << 1, memory_order_release);
            continue;
        }
        uint32_t c = atomic_fetch_add_explicit(&hp->count, 1u, memory_order_relaxed) + 1u;
        if (c >= W62_JIT_HOTPAGE_THRESH && !(st & 1ULL)) {
            atomic_store_explicit(&hp->page_state, (pg << 1) | 1ULL, memory_order_release);
            atomic_fetch_add_explicit(&g_jit.w14_hotpage_promotions, 1ULL, memory_order_relaxed);
        }
    }
}

void w62_jit_clear_hotpages(uint64_t addr, uint64_t len) {
    if (!len) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : (addr + len);
    uint64_t first = addr >> 12, last = (end > addr ? end - 1u : addr) >> 12;
    if (last - first >= W62_JIT_HOTPAGE_SLOTS) {
        for (uint32_t i = 0; i < W62_JIT_HOTPAGE_SLOTS; ++i) {
            struct w62_jit_hotpage_entry *hp = &g_jit.hotpages[i];
            uint64_t st = atomic_load_explicit(&hp->page_state, memory_order_acquire);
            uint64_t pg = st >> 1;
            if (st && pg >= first && pg <= last) {
                atomic_store_explicit(&hp->count, 0u, memory_order_relaxed);
                atomic_store_explicit(&hp->page_state, 0ULL, memory_order_release);
            }
        }
        return;
    }
    for (uint64_t pg = first; pg <= last; ++pg) {
        uint32_t idx = (uint32_t)((pg ^ (pg >> 12) ^ (pg >> 24)) & (W62_JIT_HOTPAGE_SLOTS - 1u));
        struct w62_jit_hotpage_entry *hp = &g_jit.hotpages[idx];
        uint64_t st = atomic_load_explicit(&hp->page_state, memory_order_acquire);
        if ((st >> 1) == pg) {
            atomic_store_explicit(&hp->count, 0u, memory_order_relaxed);
            atomic_store_explicit(&hp->page_state, 0ULL, memory_order_release);
        }
    }
}

bool w62_jit_is_hotpage(uint64_t guest_rip) {
    if (!atomic_load_explicit(&hotpage_smc_en, memory_order_relaxed)) return false;
    uint64_t pg = guest_rip >> 12;
    uint32_t idx = (uint32_t)((pg ^ (pg >> 12) ^ (pg >> 24)) & (W62_JIT_HOTPAGE_SLOTS - 1u));
    const struct w62_jit_hotpage_entry *hp = &g_jit.hotpages[idx];
    uint64_t st = atomic_load_explicit(&hp->page_state, memory_order_acquire);
    return (st & 1ULL) != 0ULL && (st >> 1) == pg;
}

static inline bool w62_jit_range_is_hotpage(uint64_t rip, uint32_t guest_len) {
    if (w62_jit_is_hotpage(rip)) return true;
    if (guest_len > 1u && (rip & 4095ULL) + guest_len > 4096ULL) {
        uint64_t end_rip = rip + (guest_len - 1u);
        if (end_rip >= rip && w62_jit_is_hotpage(end_rip)) return true;
    }
    return false;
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
                    uint32_t idx = (node - 1) / W62_PAGE_LINKS, part = (node - 1) % W62_PAGE_LINKS;
                    node = b->slots[idx].page_next[part];
                    invalidated |= invalidate_slot(b, idx, addr, end, &fenced);
                }
            }
        }
    }
    if (invalidated) {
        w62_jit_note_hotpage_locked(addr, end);
        atomic_fetch_add_explicit(&g_jit.inval_epoch, 1ULL, memory_order_seq_cst);
        w62_jit_reset_callret();
    }
}

static uint32_t w62_jit_collect_page_targets(uint64_t start_rip, bool i386,
                                             uint64_t out[64]) {
    uint32_t n = 0;
    uint64_t page = start_rip >> 12;
    /* Two-phase compile_lock: never block Phase 1 codegen on another writer. */
    if (pthread_mutex_trylock(&g_jit.compile_lock) != 0) return 0u;
    if (atomic_load_explicit(&g_jit.ready, memory_order_acquire)) {
        uint32_t cur = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire);
        const struct w62_jit_bank *b = &g_jit.banks[cur];
        uint32_t node = b->page_heads[page % W62_JIT_PAGE_BUCKETS];
        while (node && n < 64u) {
            uint32_t idx = (node - 1u) / W62_PAGE_LINKS;
            uint32_t part = (node - 1u) % W62_PAGE_LINKS;
            const struct w62_jit_slot *s = &b->slots[idx];
            node = s->page_next[part];
            if (part == 0u && s->i386 == i386 &&
                atomic_load_explicit(&s->state, memory_order_relaxed) == W62_JIT_SLOT_READY &&
                (s->guest_rip >> 12) == page && s->guest_rip > start_rip) {
                out[n++] = s->guest_rip;
            }
        }
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
    return n;
}

static int w62_jit_compile_and_insert(uint64_t start_rip, uint64_t exec_lo, uint64_t exec_hi, uint64_t ec_bm, bool page_only, uint64_t rx_end, bool i386) {
    uint8_t snap[W62_JIT_MAX_GUEST_BYTES];
    /* Permission came from an actual private RX mapping, never a PE
     * section. Do not speculatively decode the beginning of an EC page. */
    uint64_t next_page = (start_rip | 4095ULL) + 1;
    if (rx_end > exec_hi) rx_end = exec_hi;
    if (page_only || (rx_end > next_page && ec_bm && w62_jit_is_ec(ec_bm, next_page))) rx_end = 0;
    size_t snap_len = w62_jit_fetch_snapshot(start_rip, rx_end, snap);
    if (!snap_len) return -M_FETCH;
    uint64_t known_targets[64];
    uint32_t n_known = (!i386 && atomic_load_explicit(&multiblock_en, memory_order_relaxed))
                       ? w62_jit_collect_page_targets(start_rip, i386, known_targets) : 0u;
    struct jbuf jb; uint32_t guest_len = 0, dfe_elided = 0; uint8_t self_loop = 0, n_exits = 0;
    struct jexit_rec exits[2];
    memset(exits, 0, sizeof(exits));
    int unaligned_tso = w62_jit_is_unaligned_tso_rip(start_rip);
#if !defined(__aarch64__)
    struct w62_jit_host_memop host_ops[W62_JIT_MAX_INSNS];
    uint32_t insns = w62_jit_compile_ir(start_rip, exec_lo, page_only ? exec_lo : exec_hi, snap, snap_len, unaligned_tso, i386, known_targets, n_known, &jb, &guest_len, &self_loop, exits, &n_exits, &dfe_elided, host_ops);
#else
    uint32_t insns = w62_jit_compile_ir(start_rip, exec_lo, page_only ? exec_lo : exec_hi, snap, snap_len, unaligned_tso, i386, known_targets, n_known, &jb, &guest_len, &self_loop, exits, &n_exits, &dfe_elided);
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
#if defined(__aarch64__)
    bool refill = jb.game && ec_bm;
    if (refill) {
        /* Out of line; no additional instruction on the hot edge. x30
         * points to this block's checked entry, not its prepaid entry. */
        jb_patch19(&jb, jb.budget_word, jb.len-jb.budget_word);
        jb_emit(&jb,0x1000001eu | ((-jb.len & 0x7ffffu)<<5)); /* adr x30,start */
        if (jb.loop_exit) {
            jb_emit(&jb,0x14000002u);
            jb_patch26(&jb, jb.loop_exit, (int32_t)(jb.len - jb.loop_exit));
            jb_emit(&jb,0xaa1f03feu); /* mid-block loop: redispatch x23 */
        }
        jb_emit(&jb,0xf940a3b0u); /* ldr x16,[x29,#320] */
        jb_emit(&jb,0xd61f0200u);
        if (jb.err) return 0;
    }
#else
    bool refill = false;
#endif
    uint64_t hash = w62_jit_hash_bytes(snap, guest_len);
    size_t code_bytes = (size_t)jb.len * 4u, aligned = (code_bytes + 15u) & ~15u;
    pthread_mutex_lock(&g_jit.compile_lock);
    if (!atomic_load_explicit(&g_jit.ready, memory_order_acquire)) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
    uint32_t cur = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire), existing = 0;
    struct w62_jit_bank *b = &g_jit.banks[cur];
    if (w62_jit_bank_find(b, start_rip, &existing, i386)) {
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
        uint32_t base = w62_jit_slot_hash(slot_key(start_rip,i386)) & W62_JIT_SLOT_MASK;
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
        w62_jit_reset_callret();
        ++jit_events[flip];
        w62_jit_quiesce_bank(next);
        w62_jit_bank_reset_slots(nb);
        atomic_fetch_add_explicit(&nb->epoch, 1ULL, memory_order_release);
        atomic_store_explicit(&g_jit.active_bank, next, memory_order_seq_cst);
        w62_jit_reset_callret(); /* also fence bursts admitted during drain */
        atomic_fetch_add_explicit(&g_jit.jit_evictions, 1ULL, memory_order_relaxed);
        b = nb; dst_slot = w62_jit_slot_hash(slot_key(start_rip,i386)) & W62_JIT_SLOT_MASK;
    }

#if !defined(__aarch64__)
    struct w62_jit_host_memop *hops_copy = w10_heap(insns * sizeof(host_ops[0]));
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
    if (!refill && jb.loop_exit) jb_patch26(&jb, jb.loop_exit, rel - (int32_t)jb.loop_exit);
    if (!refill) jb_patch19(&jb, jb.budget_word, rel - (int32_t)jb.budget_word);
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
    bool can_chain = (exec_hi > exec_lo + 1ULL) && (start_rip >= exec_lo && start_rip < exec_hi) &&
                     !w62_jit_range_is_hotpage(start_rip, guest_len);
    for (uint8_t e = 0; e < n_exits; ++e) {
        uint64_t trip = exits[e].target_rip;
        uint32_t tidx = 0;
        if (can_chain && (trip >> 12) == (start_rip >> 12) && trip >= exec_lo && trip < exec_hi && !(ec_bm && w62_jit_is_ec(ec_bm, trip)) &&
            w62_jit_bank_find(b, trip, &tidx, i386) &&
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
    s->incoming = 0; s->ec_entry_off = 0; s->page_only = page_only; s->i386=i386;
    s->is_superblock = jb.is_superblock ? 1u : 0u;
    s->xmm_res = jb.xmm_kept ? 1u : 0u;
    s->callret2 = (jb.game && jb.callret == 2) ? 1u : 0u;
    s->has_flagm = jb.flagm_emits ? 1u : 0u;
    s->_pad_flags = 0u;
    index_range(b, dst_slot, 0, start_rip);
    if ((start_rip & 4095) + guest_len > 4096)
        index_range(b, dst_slot, 3, start_rip + guest_len - 1);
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
    {
        struct w62_jit_slot_dcache dm = {
            .reloc_base = 0u,
            .reloc_count = 0u,
            .budget_word = (jb.budget_word <= UINT16_MAX) ? (uint16_t)jb.budget_word : 0u,
            .loop_exit = (jb.loop_exit <= UINT16_MAX) ? (uint16_t)jb.loop_exit : 0u,
            .dcache_ok = (jb.dcache_ok && jb.budget_word <= UINT16_MAX && jb.loop_exit <= UINT16_MAX) ? 1u : 0u,
            .refill = refill ? 1u : 0u,
        };
        if (dm.dcache_ok && jb.n_relocs > 0u) {
            if (b->reloc_pool_len > UINT32_MAX - jb.n_relocs) {
                dm.dcache_ok = 0u;
            } else {
                uint32_t need = b->reloc_pool_len + jb.n_relocs;
                if (need > b->reloc_pool_cap) {
                    uint32_t ncap = b->reloc_pool_cap ? b->reloc_pool_cap : 1024u;
                    while (ncap < need && ncap <= (UINT32_MAX >> 1)) ncap <<= 1;
                    if (ncap < need) ncap = need;
                    if ((size_t)ncap <= SIZE_MAX / sizeof(b->reloc_pool[0])) {
                        struct w62_jit_slot_reloc *np = (struct w62_jit_slot_reloc *)realloc(
                            b->reloc_pool, (size_t)ncap * sizeof(b->reloc_pool[0]));
                        if (np) {
                            b->reloc_pool = np;
                            b->reloc_pool_cap = ncap;
                        }
                    }
                }
                if (need <= b->reloc_pool_cap && b->reloc_pool) {
                    dm.reloc_base = b->reloc_pool_len;
                    dm.reloc_count = jb.n_relocs;
                    for (uint8_t ri = 0u; ri < jb.n_relocs; ++ri) {
                        b->reloc_pool[b->reloc_pool_len + ri] = (struct w62_jit_slot_reloc){
                            .word_idx = jb.relocs[ri].word_idx,
                            .kind = jb.relocs[ri].kind,
                            .val = jb.relocs[ri].val,
                        };
                    }
                    b->reloc_pool_len = need;
                } else {
                    dm.dcache_ok = 0u;
                }
            }
        }
        b->dcache_meta[dst_slot] = dm;
    }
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
            if ((trip >> 12) != (start_rip >> 12) && w62_jit_bank_find(b, trip, &target, i386))
                w62_jit_link_exit_locked(b, dst_slot, e, target);
        }
        uint32_t node = b->page_heads[(start_rip >> 12) % W62_JIT_PAGE_BUCKETS];
        while (node) {
            uint32_t idx = (node - 1) / W62_PAGE_LINKS, part = (node - 1) % W62_PAGE_LINKS;
            const struct w62_jit_slot *src = &b->slots[idx];
            node = src->page_next[part];
            if (part && part <= 2 && src->exits[part-1].target_rip == start_rip)
                w62_jit_link_exit_locked(b, idx, part-1, dst_slot);
        }
    }
    atomic_fetch_add_explicit(&g_jit.jit_blocks_compiled, 1ULL, memory_order_relaxed);
    if (dfe_elided) atomic_fetch_add_explicit(&g_jit.dfe_elided, (uint64_t)dfe_elided, memory_order_relaxed);
    if (jb.is_superblock) atomic_fetch_add_explicit(&g_jit.tso18_superblocks, 1ULL, memory_order_relaxed);
    if (jb.back_edges_linked) atomic_fetch_add_explicit(&g_jit.tso18_back_edges_linked, (uint64_t)jb.back_edges_linked, memory_order_relaxed);
    if (jb.xmm_kept) atomic_fetch_add_explicit(&g_jit.tso18_xmm_kept, (uint64_t)jb.xmm_kept, memory_order_relaxed);
    if (jb.flagm_emits) atomic_fetch_add_explicit(&g_jit.tso18_flagm_emits, (uint64_t)jb.flagm_emits, memory_order_relaxed);
    if (jb.peephole_hits) atomic_fetch_add_explicit(&g_jit.tso18_peephole_hits, (uint64_t)jb.peephole_hits, memory_order_relaxed);
    if (jb.volatile_elided) atomic_fetch_add_explicit(&g_jit.w14_volatile_elided, (uint64_t)jb.volatile_elided, memory_order_relaxed);
    if (jb.volatile_kept) atomic_fetch_add_explicit(&g_jit.w14_volatile_kept, (uint64_t)jb.volatile_kept, memory_order_relaxed);
    if (jb.fastnan_emits) atomic_fetch_add_explicit(&g_jit.w14_fastnan_emits, (uint64_t)jb.fastnan_emits, memory_order_relaxed);
    if (jb.fastround_emits) atomic_fetch_add_explicit(&g_jit.w14_fastround_emits, (uint64_t)jb.fastround_emits, memory_order_relaxed);
    if (jb.scalar_renames) atomic_fetch_add_explicit(&g_jit.w14_scalar_renames, (uint64_t)jb.scalar_renames, memory_order_relaxed);
    if (jb.xmm_hoists) atomic_fetch_add_explicit(&g_jit.w14_xmm_hoists, (uint64_t)jb.xmm_hoists, memory_order_relaxed);
    if (jb.pause_yields) atomic_fetch_add_explicit(&g_jit.w14_pause_yields, (uint64_t)jb.pause_yields, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_jit.w14_two_phase_publishes, 1ULL, memory_order_relaxed);
    pthread_mutex_unlock(&g_jit.compile_lock);
    return 1;
}

static int init_banks(size_t bank_bytes, uint32_t hot_threshold, bool i386) {
    pthread_mutex_lock(&g_jit.compile_lock);
    if (atomic_load_explicit(&g_jit.ready, memory_order_acquire)) { pthread_mutex_unlock(&g_jit.compile_lock); return 0; }
    atomic_store_explicit(&i386_mode, i386, memory_order_release);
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
    atomic_store_explicit(&g_jit.tso18_superblocks, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_back_edges_linked, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_xmm_kept, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_callret2_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_callret2_mismatches, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_flagm_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_peephole_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_saves, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_misses, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_volatile_elided, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_volatile_kept, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastnan_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastround_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_scalar_renames, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_xmm_hoists, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_promotions, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_checks, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_pause_yields, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_two_phase_publishes, 0ULL, memory_order_relaxed);
    for (uint32_t i = 0; i < W62_JIT_HOTPAGE_SLOTS; ++i) {
        atomic_store_explicit(&g_jit.hotpages[i].page_state, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&g_jit.hotpages[i].count, 0u, memory_order_relaxed);
    }
    {
        const char *stso = getenv("AOTX_STACK_TSO_OFF");
        bool gf = atomic_load_explicit(&game_fast, memory_order_relaxed);
        atomic_store_explicit(&stack_tso_off,
                              !i386 && gf && !(stso && stso[0] == '0' && stso[1] == '\0'),
                              memory_order_relaxed);
        aotx_hwcap_info_t hc;
        aotx_hwcap_query(&hc);
        int flagm = (hc.hwcap & AOTX_HWCAP_FLAGM) != 0ULL;
        int flagm2 = flagm && ((hc.hwcap2 & AOTX_HWCAP2_FLAGM2) != 0ULL);
        atomic_store_explicit(&g_jit.has_flagm, flagm, memory_order_release);
        atomic_store_explicit(&g_jit.has_flagm2, flagm2, memory_order_release);
#if defined(__aarch64__) && defined(__linux__)
        unsigned long hwcap = (unsigned long)hc.hwcap;
        has_lse = !!(hc.hwcap & AOTX_HWCAP_ATOMICS);
        int lrcpc = (hwcap & HWCAP_LRCPC) != 0UL;
        int ilrcpc = lrcpc && ((hwcap & HWCAP_ILRCPC) != 0UL);
        atomic_store_explicit(&g_jit.has_lrcpc, lrcpc, memory_order_release);
        atomic_store_explicit(&g_jit.has_ilrcpc, ilrcpc, memory_order_release);
        fprintf(stderr, "aotx_jit: tso=%s hwcap_lrcpc=%d hwcap_ilrcpc=%d flagm=%d flagm2=%d\n",
                relaxed_tso ? "relaxed" : "scalar", lrcpc, ilrcpc, flagm, flagm2);
#else
        atomic_store_explicit(&g_jit.has_lrcpc, 0, memory_order_release);
        atomic_store_explicit(&g_jit.has_ilrcpc, 0, memory_order_release);
#endif
    }
#if defined(__aarch64__)
    if (!g_jit.sig_installed) {
        struct sigaction sa; memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = w62_jit_sig_handler; sa.sa_flags = SA_SIGINFO | SA_ONSTACK; sigemptyset(&sa.sa_mask);
        if (sigaction(SIGSEGV, &sa, &g_jit.prev_segv) != 0) rc = -errno;
        else if (sigaction(SIGBUS, &sa, &g_jit.prev_bus) != 0) {
            rc = -errno;
            (void)sigaction(SIGSEGV, &g_jit.prev_segv, NULL);
        }
        if (!rc && i386 && sigaction(SIGILL, &sa, &g_jit.prev_ill) != 0) {
            rc = -errno;
            (void)sigaction(SIGBUS, &g_jit.prev_bus, NULL);
            (void)sigaction(SIGSEGV, &g_jit.prev_segv, NULL);
        }
        if (rc) {
            for (unsigned i = 0; i < W62_JIT_BANKS; ++i) w62_jit_bank_destroy(&g_jit.banks[i]);
            pthread_mutex_unlock(&g_jit.compile_lock);
            return rc;
        } else {
            g_jit.catch_ill = i386;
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

int w62_jit_init(size_t bank_bytes, uint32_t hot_threshold) {
    return init_banks(bank_bytes, hot_threshold, false);
}
int w62_jit_init_i386(void) { return init_banks(0, 2, true); }
uint32_t w62_jit_slot_flips(void) { return atomic_load(&jit_events[FLIP_SLOTS]); }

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
    for (unsigned i=0;i<256;i++) atomic_store(&w62_leaf_candidates[i],0);
    for (unsigned i=0;i<W62_LEAF_COUNT;i++) atomic_store(&w62_leaves[i],0);
    pthread_mutex_lock(&g_jit.compile_lock);
    if (atomic_load_explicit(&g_jit.ready, memory_order_acquire)) {
        atomic_store_explicit(&g_jit.ready, 0u, memory_order_seq_cst);
        for (unsigned i = 0; i < W62_JIT_BANKS; ++i) w62_jit_quiesce_bank(i);
#if defined(__aarch64__)
        if (g_jit.sig_installed) {
            struct sigaction cur;
            if (sigaction(SIGSEGV, NULL, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == w62_jit_sig_handler)
                (void)sigaction(SIGSEGV, &g_jit.prev_segv, NULL);
            if (sigaction(SIGBUS, NULL, &cur) == 0 && (cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == w62_jit_sig_handler)
                (void)sigaction(SIGBUS, &g_jit.prev_bus, NULL);
            if (g_jit.catch_ill && !sigaction(SIGILL, NULL, &cur) && (cur.sa_flags & SA_SIGINFO) &&
                cur.sa_sigaction == w62_jit_sig_handler) (void)sigaction(SIGILL, &g_jit.prev_ill, NULL);
            g_jit.sig_installed = 0; atomic_store_explicit(&g_jit.has_prev_segv, 0, memory_order_release);
        }
#endif
        for (unsigned i = 0; i < W62_JIT_BANKS; ++i) {
            atomic_store_explicit(&g_jit.rx_lo[i], 0u, memory_order_release);
            atomic_store_explicit(&g_jit.rx_hi[i], 0u, memory_order_release);
            w62_jit_bank_destroy(&g_jit.banks[i]);
        }
    }
    w62_jit_clear_volatile_meta(0ULL);
    pthread_mutex_unlock(&g_jit.compile_lock);
    w62_jit_dcache_detach_all();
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

void w62_jit_get_tso18_stats(struct w62_jit_tso18_stats *out) {
    if (!out) return;
    out->superblocks = atomic_load_explicit(&g_jit.tso18_superblocks, memory_order_relaxed);
    out->back_edges_linked = atomic_load_explicit(&g_jit.tso18_back_edges_linked, memory_order_relaxed);
    out->xmm_kept = atomic_load_explicit(&g_jit.tso18_xmm_kept, memory_order_relaxed);
    out->callret2_hits = atomic_load_explicit(&g_jit.tso18_callret2_hits, memory_order_relaxed);
    out->callret2_mismatches = atomic_load_explicit(&g_jit.tso18_callret2_mismatches, memory_order_relaxed);
    out->flagm_emits = atomic_load_explicit(&g_jit.tso18_flagm_emits, memory_order_relaxed);
    out->peephole_hits = atomic_load_explicit(&g_jit.tso18_peephole_hits, memory_order_relaxed);
    out->dcache_hits = atomic_load_explicit(&g_jit.tso18_dcache_hits, memory_order_relaxed);
    out->dcache_saves = atomic_load_explicit(&g_jit.tso18_dcache_saves, memory_order_relaxed);
    out->dcache_misses = atomic_load_explicit(&g_jit.tso18_dcache_misses, memory_order_relaxed);
}

void w62_jit_reset_tso18_stats(void) {
    atomic_store_explicit(&g_jit.tso18_superblocks, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_back_edges_linked, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_xmm_kept, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_callret2_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_callret2_mismatches, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_flagm_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_peephole_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_saves, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.tso18_dcache_misses, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_volatile_elided, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_volatile_kept, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastnan_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastround_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_scalar_renames, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_xmm_hoists, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_promotions, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_checks, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_pause_yields, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_two_phase_publishes, 0ULL, memory_order_relaxed);
    for (uint32_t i = 0; i < W62_JIT_HOTPAGE_SLOTS; ++i) {
        atomic_store_explicit(&g_jit.hotpages[i].page_state, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&g_jit.hotpages[i].count, 0u, memory_order_relaxed);
    }
}

#if !defined(__aarch64__)
__attribute__((visibility("hidden"))) void w62_leaf(void);
__attribute__((visibility("hidden"))) void w62_fp_bridge(void);
__attribute__((visibility("hidden"))) void w62_leaf(void) {}
__attribute__((visibility("hidden"))) void w62_fp_bridge(void) {}
#endif

static uintptr_t w62_dcache_resolve_helper(uint64_t sym_id) {
    switch (sym_id) {
    case AOTX_DCACHE_SYM_W62_LEAF:      return (uintptr_t)w62_leaf;
    case AOTX_DCACHE_SYM_W62_RMW_OWNER: return (uintptr_t)&w62_jit_rmw_owner;
    case AOTX_DCACHE_SYM_W62_FP_BRIDGE: return (uintptr_t)w62_fp_bridge;
    default:                            return 0u;
    }
}

struct w62_dcache_seen_ent {
    uint64_t rva;
    uint8_t  used;
};

static bool w62_dcache_seen_insert(struct w62_dcache_seen_ent *tbl, size_t cap, uint64_t rva) {
    size_t mask = cap - 1u;
    uint64_t h = (rva ^ (rva >> 16)) * 0x9e3779b97f4a7c15ULL;
    size_t idx = (size_t)((h >> 32) ^ h) & mask;
    for (;;) {
        if (!tbl[idx].used) {
            tbl[idx].rva = rva;
            tbl[idx].used = 1u;
            return true;
        }
        if (tbl[idx].rva == rva) return false;
        idx = (idx + 1u) & mask;
    }
}

static int cmp_dcache_entry_rva(const void *a, const void *b) {
    const aotx_dcache_entry_t *ea = (const aotx_dcache_entry_t *)a;
    const aotx_dcache_entry_t *eb = (const aotx_dcache_entry_t *)b;
    if (ea->rva < eb->rva) return -1;
    if (ea->rva > eb->rva) return 1;
    return 0;
}

static bool w62_dcache_validate_movzk(const uint8_t *code, size_t code_len, size_t off, uint32_t *rd_out) {
    if (off > code_len || code_len - off < 16u) return false;
    uint32_t w0;
    memcpy(&w0, code + off, 4u);
    uint32_t rd = w0 & 0x1FU;
    if (rd > 30u || rd == 18u || (w0 & 0xFFE00000U) != 0xD2800000U) return false;
    for (uint32_t hw = 1u; hw < 4u; ++hw) {
        uint32_t wh;
        memcpy(&wh, code + off + (size_t)hw * 4u, 4u);
        if ((wh & 0xFFE00000U) != (0xF2800000U | (hw << 21)) || (wh & 0x1FU) != rd)
            return false;
    }
    if (rd_out) *rd_out = rd;
    return true;
}

int w62_jit_dcache_export(uint64_t module_base, uint64_t module_size,
                          struct aotx_dcache_entry *entries_out, uint32_t max_entries,
                          uint32_t *entry_count_out,
                          struct aotx_dcache_reloc *relocs_out, uint32_t max_relocs,
                          uint32_t *reloc_count_out,
                          uint8_t *code_out, size_t code_cap, size_t *code_size_out) {
    if (!entry_count_out || !reloc_count_out || !code_size_out || !module_base) return -EINVAL;
    *entry_count_out = 0u;
    *reloc_count_out = 0u;
    *code_size_out = 0u;
    if (module_size && module_base > UINT64_MAX - module_size) return -EINVAL;
    uint64_t mod_end = module_size ? (module_base + module_size) : UINT64_MAX;
    bool sizing_only = (!entries_out && !relocs_out && !code_out);
    if (!sizing_only && (!entries_out || !code_out)) return -EINVAL;
    uint32_t nent = 0u, nrel = 0u;
    size_t code_pos = 0u;
    bool cur_i386 = atomic_load_explicit(&i386_mode, memory_order_relaxed);

    pthread_mutex_lock(&g_jit.compile_lock);
    if (!atomic_load_explicit(&g_jit.ready, memory_order_acquire)) {
        pthread_mutex_unlock(&g_jit.compile_lock);
        return -ENODEV;
    }
    size_t est_live = 0u;
    for (unsigned bi = 0; bi < W62_JIT_BANKS; ++bi) est_live += g_jit.banks[bi].live_count;
    size_t seen_cap = 64u;
    while (seen_cap < est_live * 2u + 16u && seen_cap <= (SIZE_MAX >> 1)) seen_cap <<= 1;
    struct w62_dcache_seen_ent *seen = NULL;
    if (est_live > 0u) {
        seen = (struct w62_dcache_seen_ent *)calloc(seen_cap, sizeof(*seen));
        if (!seen) {
            pthread_mutex_unlock(&g_jit.compile_lock);
            return -ENOMEM;
        }
    }

    static const uint32_t budget_stub[4] = {
        0xAA1703F4U,
        0x52800011U | (W62_JIT_EXIT_BUDGET << 5),
        0xF9408BBEU,
        0xD61F03C0U,
    };
    uint32_t cur = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire);
    for (unsigned bi_ord = 0u; bi_ord < W62_JIT_BANKS; ++bi_ord) {
        uint32_t bi = (cur + bi_ord) % W62_JIT_BANKS;
        const struct w62_jit_bank *b = &g_jit.banks[bi];
        if (!b->slots || !b->occupied || !b->dcache_meta || !b->live_count) continue;
        FOR_OCCUPIED(b, idx) {
            const struct w62_jit_slot *s = &b->slots[idx];
            const struct w62_jit_slot_dcache *meta = &b->dcache_meta[idx];
            if (atomic_load_explicit(&s->state, memory_order_relaxed) != W62_JIT_SLOT_READY) continue;
            if ((s->i386 != 0u) != cur_i386) continue;
            if (!meta->dcache_ok || s->guest_len == 0u || s->code_bytes == 0u || s->insn_count == 0u) continue;
            if (s->guest_rip < module_base || (module_size && s->guest_rip >= mod_end)) continue;
            if (meta->reloc_count > 0u &&
                (!b->reloc_pool || meta->reloc_base > b->reloc_pool_len ||
                 meta->reloc_count > b->reloc_pool_len - meta->reloc_base)) continue;

            size_t cbytes = (size_t)s->code_bytes;
            size_t aligned_c = (cbytes + 3u) & ~3u;
            bool need_budget_stub = (!meta->refill && (meta->budget_word || meta->loop_exit));
            size_t emit_c = aligned_c + (need_budget_stub ? sizeof(budget_stub) : 0u);
            const uint8_t *src_code = (const uint8_t *)b->rw_base + s->rx_off;

            /* Pre-validate slot relocs, exits, and local budget_stub patch offsets before committing. */
            bool slot_ok = true;
            for (uint8_t e = 0u; e < s->exit_count; ++e) {
                uint32_t pw_off = (uint32_t)s->patch_word[e] * 4u;
                if (pw_off + 4u > aligned_c) { slot_ok = false; break; }
            }
            if (!slot_ok) continue;
            for (uint16_t ri = 0u; ri < meta->reloc_count; ++ri) {
                const struct w62_jit_slot_reloc *sr = &b->reloc_pool[meta->reloc_base + ri];
                size_t roff = (size_t)sr->word_idx * 4u;
                if (sr->kind == AOTX_DCACHE_RELOC_GUEST_RVA) {
                    if (sr->val < module_base || (module_size && sr->val >= mod_end)) {
                        slot_ok = false; break;
                    }
                } else if (sr->kind == AOTX_DCACHE_RELOC_HELPER_SYM) {
                    if (!w62_dcache_resolve_helper(sr->val)) { slot_ok = false; break; }
                } else {
                    slot_ok = false; break;
                }
                if (!w62_dcache_validate_movzk(src_code, cbytes, roff, NULL)) {
                    slot_ok = false; break;
                }
            }
            if (!slot_ok) continue;
            int32_t bw_rel19 = 0, le_rel26 = 0;
            if (need_budget_stub) {
                size_t tail_off = aligned_c;
                if (meta->budget_word) {
                    size_t bw_off = (size_t)meta->budget_word * 4u;
                    if (bw_off + 4u > cbytes) continue;
                    uint32_t bw;
                    memcpy(&bw, src_code + bw_off, 4u);
                    if ((bw & 0xFF000010U) != 0x54000000U) continue;
                    int64_t rel = ((int64_t)tail_off - (int64_t)bw_off) >> 2;
                    if (rel < -262144 || rel > 262143) continue;
                    bw_rel19 = (int32_t)rel;
                }
                if (meta->loop_exit) {
                    size_t le_off = (size_t)meta->loop_exit * 4u;
                    if (le_off + 4u > cbytes) continue;
                    uint32_t lw;
                    memcpy(&lw, src_code + le_off, 4u);
                    if ((lw & 0x7C000000U) != 0x14000000U) continue;
                    int64_t rel = ((int64_t)tail_off - (int64_t)le_off) >> 2;
                    if (rel < -33554432 || rel > 33554431) continue;
                    le_rel26 = (int32_t)rel;
                }
            }

            uint64_t rva = s->guest_rip - module_base;
            if (seen && !w62_dcache_seen_insert(seen, seen_cap, rva)) continue; /* active_bank wins */

            uint32_t slot_nrels = (uint32_t)meta->reloc_count + (uint32_t)s->exit_count;
            if (!sizing_only) {
                if (nent >= max_entries || (slot_nrels > 0u && !relocs_out) ||
                    slot_nrels > max_relocs - (nrel <= max_relocs ? nrel : max_relocs) ||
                    nrel > max_relocs ||
                    code_pos > code_cap || emit_c > code_cap - code_pos) {
                    free(seen);
                    pthread_mutex_unlock(&g_jit.compile_lock);
                    return -ENOSPC;
                }
                uint32_t eflags = 0u;
                if (s->is_superblock) eflags |= AOTX_DCACHE_ENTRY_SUPERBLOCK;
                if (s->has_self_loop) eflags |= AOTX_DCACHE_ENTRY_HAS_LOOP;
                if (s->xmm_res) eflags |= AOTX_DCACHE_ENTRY_XMM_RES;
                if (s->callret2) eflags |= AOTX_DCACHE_ENTRY_CALLRET2;
                if (s->has_flagm) eflags |= AOTX_DCACHE_ENTRY_FLAGM;
                entries_out[nent] = (aotx_dcache_entry_t){
                    .rva = rva,
                    .code_off = (uint32_t)code_pos,
                    .code_bytes = (uint32_t)emit_c,
                    .x86_bytes = (uint32_t)s->guest_len,
                    .insn_count = (uint32_t)s->insn_count,
                    .flags = eflags,
                    .reloc_base = nrel,
                    .guard = (uint32_t)(s->guard ? s->guard : s->insn_count),
                    .reserved = 0u,
                };
                memcpy(code_out + code_pos, src_code, cbytes);
                if (aligned_c > cbytes) memset(code_out + code_pos + cbytes, 0, aligned_c - cbytes);
                if (need_budget_stub) {
                    memcpy(code_out + code_pos + aligned_c, budget_stub, sizeof(budget_stub));
                    if (meta->budget_word) {
                        size_t bw_off = (size_t)meta->budget_word * 4u;
                        uint32_t bw;
                        memcpy(&bw, code_out + code_pos + bw_off, 4u);
                        bw = (bw & ~0x00FFFFE0U) | (((uint32_t)bw_rel19 & 0x7FFFFU) << 5);
                        memcpy(code_out + code_pos + bw_off, &bw, 4u);
                    }
                    if (meta->loop_exit) {
                        size_t le_off = (size_t)meta->loop_exit * 4u;
                        uint32_t lw;
                        memcpy(&lw, code_out + code_pos + le_off, 4u);
                        lw = (lw & ~0x03FFFFFFU) | ((uint32_t)le_rel26 & 0x03FFFFFFU);
                        memcpy(code_out + code_pos + le_off, &lw, 4u);
                    }
                }
                /* Canonicalize MOVZ/MOVK immediates to 0 so ZERO raw host/guest VAs hit disk. */
                for (uint16_t ri = 0u; ri < meta->reloc_count; ++ri) {
                    const struct w62_jit_slot_reloc *sr = &b->reloc_pool[meta->reloc_base + ri];
                    size_t roff = (size_t)sr->word_idx * 4u;
                    for (uint32_t hw = 0u; hw < 4u; ++hw) {
                        uint32_t w;
                        memcpy(&w, code_out + code_pos + roff + (size_t)hw * 4u, 4u);
                        w &= ~0x001FFFE0U;
                        memcpy(code_out + code_pos + roff + (size_t)hw * 4u, &w, 4u);
                    }
                    uint64_t tgt = (sr->kind == AOTX_DCACHE_RELOC_GUEST_RVA)
                                 ? (sr->val - module_base) : sr->val;
                    relocs_out[nrel++] = (aotx_dcache_reloc_t){
                        .code_off = (uint32_t)code_pos + (uint32_t)roff,
                        .reloc_kind = (uint32_t)sr->kind,
                        .target_or_sym = tgt,
                    };
                }
                /* Replace bank-relative exit branches with NOP + DISPATCH reloc. */
                for (uint8_t e = 0u; e < s->exit_count; ++e) {
                    uint32_t pw_off = (uint32_t)s->patch_word[e] * 4u;
                    uint32_t nop = W62_JIT_NOP_INSN;
                    memcpy(code_out + code_pos + pw_off, &nop, 4u);
                    relocs_out[nrel++] = (aotx_dcache_reloc_t){
                        .code_off = (uint32_t)code_pos + pw_off,
                        .reloc_kind = AOTX_DCACHE_RELOC_DISPATCH,
                        .target_or_sym = (uint64_t)((s->call && !e) ? 1u : 0u),
                    };
                }
            } else {
                nrel += slot_nrels;
            }
            code_pos += emit_c;
            nent++;
        }
    }
    free(seen);
    pthread_mutex_unlock(&g_jit.compile_lock);

    if (!sizing_only && nent > 1u) {
        qsort(entries_out, nent, sizeof(entries_out[0]), cmp_dcache_entry_rva);
    }
    *entry_count_out = nent;
    *reloc_count_out = nrel;
    *code_size_out = code_pos;
    return (int)nent;
}

int w62_jit_dcache_save_module(const char *cache_dir, const uint8_t pe_sha256[32],
                               uint64_t module_base, uint64_t module_size,
                               uint64_t quota_bytes, uint32_t *saved_entries_out) {
    if (saved_entries_out) *saved_entries_out = 0u;
    if (!cache_dir || !pe_sha256 || !module_base) return -EINVAL;
    if (module_size && module_base > UINT64_MAX - module_size) return -EINVAL;
    int rc = -ENOSPC;
    for (int attempt = 0; attempt < 3; ++attempt) {
        uint32_t nent = 0u, nrel = 0u;
        size_t code_sz = 0u;
        rc = w62_jit_dcache_export(module_base, module_size, NULL, 0u, &nent,
                                   NULL, 0u, &nrel, NULL, 0u, &code_sz);
        if (rc < 0) return rc;
        if (!nent || !code_sz) return -ENOENT;
        uint32_t bump = 1u << (unsigned)attempt;
        uint32_t add_e = 64u * bump, add_r = 128u * bump;
        size_t add_c = (size_t)65536u * bump;
        if (nent > UINT32_MAX - add_e || nrel > UINT32_MAX - add_r || code_sz > SIZE_MAX - add_c)
            return -ENOMEM;
        uint32_t max_e = nent + add_e;
        uint32_t max_r = nrel + add_r;
        size_t max_c = code_sz + add_c;
        aotx_dcache_entry_t *entries = (aotx_dcache_entry_t *)calloc(max_e, sizeof(*entries));
        aotx_dcache_reloc_t *relocs = (aotx_dcache_reloc_t *)calloc(max_r ? max_r : 1u, sizeof(*relocs));
        uint8_t *code = (uint8_t *)malloc(max_c);
        if (!entries || !relocs || !code) {
            free(entries); free(relocs); free(code);
            return -ENOMEM;
        }
        rc = w62_jit_dcache_export(module_base, module_size, entries, max_e, &nent,
                                   relocs, max_r, &nrel, code, max_c, &code_sz);
        if (rc == -ENOSPC) {
            free(entries); free(relocs); free(code);
            continue;
        }
        if (rc >= 0 && nent > 0u) {
            aotx_dcache_key_t key;
            rc = aotx_dcache_make_key(pe_sha256, W62_JIT_VERSION, w62_jit_cur_mode(),
                                      w62_jit_mode_flags(), &key);
            if (rc == 0) {
                aotx_dcache_key_set_build_hash(&key, w62_jit_build_hash());
                rc = aotx_dcache_save(cache_dir, &key, entries, nent, relocs, nrel,
                                      code, code_sz, quota_bytes);
                if (rc == 0) {
                    atomic_fetch_add_explicit(&g_jit.tso18_dcache_saves, (uint64_t)nent, memory_order_relaxed);
                    if (saved_entries_out) *saved_entries_out = nent;
                }
            }
        } else if (rc >= 0) {
            rc = -ENOENT;
        }
        free(entries); free(relocs); free(code);
        return rc;
    }
    return rc;
}

static void w62_dcache_drain_slots_locked(const unsigned *idxs, size_t count) {
    if (!count) return;
    w62_jit_epoch_change();
    struct w62_dcache_retired {
        aotx_dcache_entry_t *entries;
        aotx_dcache_reloc_t *relocs;
        const uint8_t *code_raw;
        size_t raw_map_len;
        const uint8_t *code_rx;
        size_t code_map_len;
    } dead[W62_JIT_MAX_DCACHE_ATTACHED];
    for (size_t k = 0u; k < count; ++k) {
        struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[idxs[k]];
        while (m->refcnt > 0u) {
            pthread_cond_wait(&g_jit.dcache_cv, &g_jit.compile_lock);
        }
        dead[k].entries = m->loaded.entries;
        dead[k].relocs = m->loaded.relocs;
        dead[k].code_raw = m->loaded.code_raw;
        dead[k].raw_map_len = m->loaded.code_map_len;
        dead[k].code_rx = m->code_rx;
        dead[k].code_map_len = m->code_map_len;
        memset(&m->loaded, 0, sizeof(m->loaded));
        m->code_rx = NULL;
        m->code_map_len = 0u;
        m->module_base = 0u;
        m->module_size = 0u;
        w62_dcache_rx_publish_locked(idxs[k], 0u, 0u);
        m->state = W62_DCACHE_SLOT_FREE;
    }
    pthread_cond_broadcast(&g_jit.dcache_cv);
    pthread_mutex_unlock(&g_jit.compile_lock);
    for (size_t k = 0u; k < count; ++k) {
        free(dead[k].entries);
        free(dead[k].relocs);
        if (dead[k].code_raw && dead[k].code_raw != MAP_FAILED && dead[k].raw_map_len)
            munmap((void *)dead[k].code_raw, dead[k].raw_map_len);
        if (dead[k].code_rx && dead[k].code_rx != MAP_FAILED && dead[k].code_map_len)
            munmap((void *)dead[k].code_rx, dead[k].code_map_len);
    }
    pthread_mutex_lock(&g_jit.compile_lock);
}

int w62_jit_dcache_attach(const struct aotx_dcache_loaded *loaded, uint64_t module_base,
                          uint64_t module_size) {
    if (!loaded || !loaded->valid || !loaded->code_raw) return -EINVAL;
    if (!module_base || (module_size && module_base > UINT64_MAX - module_size)) return -EINVAL;
    uint64_t csz64 = loaded->header.code_size;
    if (!csz64 || csz64 > loaded->code_map_len || csz64 > AOTX_DCACHE_MAX_CODE_BYTES) return -EINVAL;
    uint32_t ecount = loaded->header.entry_count;
    uint32_t rcount = loaded->header.reloc_count;
    if ((ecount && !loaded->entries) || (rcount && !loaded->relocs)) return -EINVAL;
    if (ecount > AOTX_DCACHE_MAX_ENTRIES || rcount > AOTX_DCACHE_MAX_RELOCS) return -EINVAL;

    if (csz64 > SIZE_MAX - 31u) return -ERANGE;
    size_t code_size = (size_t)csz64;
    size_t stub_off = (code_size + 15u) & ~15u;
    size_t pg = aotx_host_page_size();
    if (!pg || stub_off > SIZE_MAX - 16u - pg) return -ERANGE;
    size_t map_len = aotx_align_up_host_page(stub_off + 16u, pg);

    /* Validate all relocations before allocating memfd or touching active slots. */
    for (uint32_t i = 0u; i < rcount; ++i) {
        const aotx_dcache_reloc_t *r = &loaded->relocs[i];
        if ((r->code_off & 3u) != 0u || r->code_off >= code_size) return -EINVAL;
        switch (r->reloc_kind) {
        case AOTX_DCACHE_RELOC_BRANCH26: {
            if (code_size - r->code_off < 4u) return -EINVAL;
            if ((r->target_or_sym & 3ULL) != 0ULL || r->target_or_sym >= csz64) return -EINVAL;
            int64_t diff = (int64_t)r->target_or_sym - (int64_t)r->code_off;
            if (diff < -(1LL << 27) || diff > ((1LL << 27) - 4LL)) return -ERANGE;
            break;
        }
        case AOTX_DCACHE_RELOC_DISPATCH: {
            if (csz64 > (120ULL << 20)) return -ERANGE;
            if (code_size - r->code_off < 4u) return -EINVAL;
            if ((r->target_or_sym & ~1ULL) != 0ULL) return -EINVAL;
            int64_t diff = (int64_t)stub_off - (int64_t)r->code_off;
            if (diff < -(1LL << 27) || diff > ((1LL << 27) - 4LL)) return -ERANGE;
            break;
        }
        case AOTX_DCACHE_RELOC_HELPER_SYM:
            if (code_size - r->code_off < 16u) return -EINVAL;
            if (!w62_dcache_resolve_helper(r->target_or_sym)) return -ENOTSUP;
            break;
        case AOTX_DCACHE_RELOC_GUEST_RVA:
            if (code_size - r->code_off < 16u) return -EINVAL;
            if ((module_size && r->target_or_sym >= module_size) ||
                r->target_or_sym > UINT64_MAX - module_base) return -EINVAL;
            break;
        default:
            return -ENOTSUP;
        }
    }

    aotx_dcache_entry_t *ecopy = NULL;
    if (ecount > 0u) {
        if ((size_t)ecount > SIZE_MAX / sizeof(*ecopy)) return -ENOMEM;
        ecopy = (aotx_dcache_entry_t *)malloc((size_t)ecount * sizeof(*ecopy));
        if (!ecopy) return -ENOMEM;
        memcpy(ecopy, loaded->entries, (size_t)ecount * sizeof(*ecopy));
    }

    int rc = 0;
    int fd = (int)syscall(__NR_memfd_create, "aotx-w62-dcache", MFD_CLOEXEC);
    if (fd < 0) { rc = -errno; free(ecopy); return rc; }
    if (ftruncate(fd, (off_t)map_len) < 0) { rc = -errno; close(fd); free(ecopy); return rc; }
    void *rw = w10_map("dcache.rw", map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
    if (rw == MAP_FAILED) { rc = errno ? -errno : -ENOMEM; close(fd); free(ecopy); return rc; }
    void *rx = w10_map("dcache.rx", map_len, PROT_READ | PROT_EXEC, MAP_SHARED, fd);
    if (rx == MAP_FAILED) {
        rc = errno ? -errno : -ENOMEM;
        munmap(rw, map_len);
        close(fd);
        free(ecopy);
        return rc;
    }

    uint8_t *rw_bytes = (uint8_t *)rw;
    memcpy(rw_bytes, loaded->code_raw, code_size);
    if (stub_off > code_size) memset(rw_bytes + code_size, 0, stub_off - code_size);
    static const uint32_t direct_stub[4] = {
        0xAA1703F4U, 0xD2E00031U, 0xF9408BBEU, 0xD61F03C0U
    };
    memcpy(rw_bytes + stub_off, direct_stub, sizeof(direct_stub));

    for (uint32_t i = 0u; i < rcount; ++i) {
        const aotx_dcache_reloc_t *r = &loaded->relocs[i];
        switch (r->reloc_kind) {
        case AOTX_DCACHE_RELOC_BRANCH26: {
            uint32_t w;
            memcpy(&w, rw_bytes + r->code_off, 4u);
            if ((w & 0x7C000000U) != 0x14000000U) { rc = -EINVAL; goto fail_map; }
            int64_t diff = (int64_t)r->target_or_sym - (int64_t)r->code_off;
            int32_t rel = (int32_t)(diff >> 2);
            w = (w & 0x80000000U) | 0x14000000U | ((uint32_t)rel & 0x03FFFFFFU);
            memcpy(rw_bytes + r->code_off, &w, 4u);
            break;
        }
        case AOTX_DCACHE_RELOC_DISPATCH: {
            int64_t diff = (int64_t)stub_off - (int64_t)r->code_off;
            int32_t rel = (int32_t)(diff >> 2);
            uint32_t w = ((r->target_or_sym == 1ULL) ? 0x94000000U : 0x14000000U) |
                         ((uint32_t)rel & 0x03FFFFFFU);
            memcpy(rw_bytes + r->code_off, &w, 4u);
            break;
        }
        case AOTX_DCACHE_RELOC_HELPER_SYM:
        case AOTX_DCACHE_RELOC_GUEST_RVA: {
            uint32_t rd = 0u;
            if (!w62_dcache_validate_movzk(rw_bytes, code_size, r->code_off, &rd)) {
                rc = -EINVAL; goto fail_map;
            }
            uint64_t addr = (r->reloc_kind == AOTX_DCACHE_RELOC_HELPER_SYM)
                          ? (uint64_t)w62_dcache_resolve_helper(r->target_or_sym)
                          : (module_base + r->target_or_sym);
            uint32_t patched[4];
            patched[0] = 0xD2800000U | (((uint32_t)(addr & 0xFFFFU)) << 5) | rd;
            for (uint32_t hw = 1u; hw < 4u; ++hw) {
                uint32_t part = (uint32_t)((addr >> (hw * 16u)) & 0xFFFFU);
                patched[hw] = 0xF2800000U | (hw << 21) | (part << 5) | rd;
            }
            memcpy(rw_bytes + r->code_off, patched, sizeof(patched));
            break;
        }
        default:
            rc = -ENOTSUP;
            goto fail_map;
        }
    }

    w62_jit_icache_sync(rw, rx, map_len);
    munmap(rw, map_len);
    close(fd);
    rw = MAP_FAILED;
    fd = -1;

    pthread_mutex_lock(&g_jit.compile_lock);
    /* Deduplicate by module_base: retire any existing active slot(s) and drain refs first. */
    for (;;) {
        unsigned dup_idxs[W62_JIT_MAX_DCACHE_ATTACHED];
        size_t dup_cnt = 0u;
        for (unsigned i = 0u; i < W62_JIT_MAX_DCACHE_ATTACHED; ++i) {
            struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[i];
            if (m->state == W62_DCACHE_SLOT_ACTIVE && m->module_base == module_base) {
                m->state = W62_DCACHE_SLOT_RETIRING;
                atomic_fetch_sub_explicit(&g_jit.dcache_attached_count, 1u, memory_order_release);
                dup_idxs[dup_cnt++] = i;
            }
        }
        if (!dup_cnt) break;
        w62_dcache_drain_slots_locked(dup_idxs, dup_cnt);
    }
    int slot = -1;
    for (unsigned i = 0u; i < W62_JIT_MAX_DCACHE_ATTACHED; ++i) {
        if (g_jit.dcache_mods[i].state == W62_DCACHE_SLOT_FREE) { slot = (int)i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&g_jit.compile_lock);
        munmap(rx, map_len);
        free(ecopy);
        return -ENOSPC;
    }
    struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[slot];
    m->gen = (m->gen + 1u) & 0x03FFFFFFU;
    if (!m->gen) m->gen = 1u;
    m->refcnt = 0u;
    m->module_base = module_base;
    m->module_size = module_size;
    memset(&m->loaded, 0, sizeof(m->loaded));
    m->loaded.header = loaded->header;
    m->loaded.entries = ecopy;
    m->loaded.relocs = NULL;
    m->loaded.code_raw = NULL;
    m->loaded.code_rx = (const uint8_t *)rx;
    m->loaded.code_map_len = 0u;
    m->loaded.module_base = module_base;
    m->loaded.entries_sorted = loaded->entries_sorted;
    m->loaded.valid = 1;
    memcpy(m->loaded.path, loaded->path, sizeof(m->loaded.path));
    m->code_rx = (const uint8_t *)rx;
    m->code_map_len = map_len;
    w62_dcache_rx_publish_locked((unsigned)slot, (uintptr_t)rx, (uintptr_t)rx + map_len);
    m->state = W62_DCACHE_SLOT_ACTIVE;
    atomic_fetch_add_explicit(&g_jit.dcache_attached_count, 1u, memory_order_release);
    pthread_mutex_unlock(&g_jit.compile_lock);
    return 0;

fail_map:
    if (rw != MAP_FAILED) munmap(rw, map_len);
    if (rx != MAP_FAILED) munmap(rx, map_len);
    if (fd >= 0) close(fd);
    free(ecopy);
    return rc;
}

int w62_jit_dcache_load_module(const char *cache_dir, const uint8_t pe_sha256[32],
                               uint64_t module_base, uint64_t module_size,
                               uint32_t *loaded_entries_out) {
    if (loaded_entries_out) *loaded_entries_out = 0u;
    if (!cache_dir || !pe_sha256 || !module_base) return -EINVAL;
    if (module_size && module_base > UINT64_MAX - module_size) return -EINVAL;
    aotx_dcache_key_t key;
    int rc = aotx_dcache_make_key(pe_sha256, W62_JIT_VERSION, w62_jit_cur_mode(),
                                  w62_jit_mode_flags(), &key);
    if (rc != 0) return rc;
    aotx_dcache_key_set_build_hash(&key, w62_jit_build_hash());
    aotx_dcache_loaded_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    rc = aotx_dcache_load(cache_dir, &key, &loaded);
    if (rc != 0) {
        atomic_fetch_add_explicit(&g_jit.tso18_dcache_misses, 1ULL, memory_order_relaxed);
        return rc;
    }
    uint32_t ecount = loaded.header.entry_count;
    rc = w62_jit_dcache_attach(&loaded, module_base, module_size);
    aotx_dcache_unload(&loaded);
    if (rc != 0) return rc;
    if (loaded_entries_out) *loaded_entries_out = ecount;
    return 0;
}

void w62_jit_dcache_invalidate_range(uint64_t addr, uint64_t len) {
    if (!len) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : (addr + len);
    w62_jit_reset_callret();
    pthread_mutex_lock(&g_jit.compile_lock);
    unsigned idxs[W62_JIT_MAX_DCACHE_ATTACHED];
    size_t cnt = 0u;
    for (unsigned i = 0u; i < W62_JIT_MAX_DCACHE_ATTACHED; ++i) {
        struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[i];
        if (m->state != W62_DCACHE_SLOT_ACTIVE) continue;
        uint64_t mlo = m->module_base;
        uint64_t mhi = (m->module_size && m->module_size <= UINT64_MAX - mlo)
                     ? (mlo + m->module_size) : UINT64_MAX;
        if (mlo < end && addr < mhi) {
            m->state = W62_DCACHE_SLOT_RETIRING;
            atomic_fetch_sub_explicit(&g_jit.dcache_attached_count, 1u, memory_order_release);
            idxs[cnt++] = i;
        }
    }
    w62_dcache_drain_slots_locked(idxs, cnt);
    pthread_mutex_unlock(&g_jit.compile_lock);
}

void w62_jit_dcache_detach_all(void) {
    pthread_mutex_lock(&g_jit.compile_lock);
    for (;;) {
        unsigned idxs[W62_JIT_MAX_DCACHE_ATTACHED];
        size_t cnt = 0u;
        bool any_retiring = false;
        for (unsigned i = 0u; i < W62_JIT_MAX_DCACHE_ATTACHED; ++i) {
            struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[i];
            if (m->state == W62_DCACHE_SLOT_ACTIVE) {
                m->state = W62_DCACHE_SLOT_RETIRING;
                atomic_fetch_sub_explicit(&g_jit.dcache_attached_count, 1u, memory_order_release);
                idxs[cnt++] = i;
            } else if (m->state == W62_DCACHE_SLOT_RETIRING) {
                any_retiring = true;
            }
        }
        if (cnt > 0u) {
            w62_dcache_drain_slots_locked(idxs, cnt);
            continue;
        }
        if (!any_retiring) break;
        pthread_cond_wait(&g_jit.dcache_cv, &g_jit.compile_lock);
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
}

static int cmp_u32_asc(const void *a, const void *b) {
    uint32_t ua = *(const uint32_t *)a, ub = *(const uint32_t *)b;
    return (ua > ub) - (ua < ub);
}
static int cmp_vol_range(const void *a, const void *b) {
    const struct w62_volatile_range *ra = (const struct w62_volatile_range *)a;
    const struct w62_volatile_range *rb = (const struct w62_volatile_range *)b;
    if (ra->rva != rb->rva) return (ra->rva > rb->rva) - (ra->rva < rb->rva);
    return (ra->size > rb->size) - (ra->size < rb->size);
}

#define W62_JIT_MAX_VOL_ITEMS (1U << 22)
int w62_jit_set_volatile_meta(uint64_t module_base, uint64_t module_size,
                              const uint32_t *access_rvas, size_t n_access,
                              const struct w62_volatile_range *ranges, size_t n_ranges) {
    if (!module_base || !module_size) return -EINVAL;
    if (n_access && !access_rvas) return -EINVAL;
    if (n_ranges && !ranges) return -EINVAL;
    if (module_size && module_base > UINT64_MAX - module_size) return -EINVAL;
    if (n_access > W62_JIT_MAX_VOL_ITEMS || n_access > SIZE_MAX / sizeof(uint32_t)) return -EINVAL;
    if (n_ranges > W62_JIT_MAX_VOL_ITEMS || n_ranges > SIZE_MAX / sizeof(struct w62_volatile_range)) return -EINVAL;
    for (size_t i = 0u; i < n_ranges; ++i) {
        if (ranges[i].rva > UINT32_MAX - ranges[i].size) return -EINVAL;
    }
    uint32_t *acopy = NULL;
    size_t acnt = 0u;
    if (n_access) {
        acopy = (uint32_t *)malloc(n_access * sizeof(uint32_t));
        if (!acopy) return -ENOMEM;
        memcpy(acopy, access_rvas, n_access * sizeof(uint32_t));
        if (n_access > 1u) qsort(acopy, n_access, sizeof(uint32_t), cmp_u32_asc);
        acnt = 1u;
        for (size_t i = 1u; i < n_access; ++i) {
            if (acopy[i] != acopy[acnt - 1u]) acopy[acnt++] = acopy[i];
        }
    }
    struct w62_volatile_range *rcopy = NULL;
    size_t rcnt = 0u;
    if (n_ranges) {
        rcopy = (struct w62_volatile_range *)malloc(n_ranges * sizeof(*rcopy));
        if (!rcopy) { free(acopy); return -ENOMEM; }
        memcpy(rcopy, ranges, n_ranges * sizeof(*rcopy));
        if (n_ranges > 1u) qsort(rcopy, n_ranges, sizeof(*rcopy), cmp_vol_range);
        /* Merge overlapping/adjacent sorted ranges so binary search is exact. */
        for (size_t i = 0u; i < n_ranges; ++i) {
            if (!rcopy[i].size) continue;
            uint32_t rbase = rcopy[i].rva;
            uint32_t rend = rbase + rcopy[i].size;
            if (rcnt) {
                uint32_t pbase = rcopy[rcnt - 1u].rva;
                uint32_t pend = pbase + rcopy[rcnt - 1u].size;
                if (rbase <= pend) {
                    if (rend > pend) rcopy[rcnt - 1u].size = rend - pbase;
                    continue;
                }
            }
            rcopy[rcnt++] = rcopy[i];
        }
        if (!rcnt) { free(rcopy); rcopy = NULL; }
    }

    pthread_rwlock_wrlock(&g_jit.vol_lock);
    int slot = -1;
    for (unsigned i = 0; i < W62_JIT_MAX_VOLATILE_MODS; ++i) {
        if (g_jit.vol_mods[i].active && g_jit.vol_mods[i].module_base == module_base) {
            slot = (int)i;
            break;
        }
        if (slot < 0 && !g_jit.vol_mods[i].active) slot = (int)i;
    }
    if (slot < 0) {
        pthread_rwlock_unlock(&g_jit.vol_lock);
        free(acopy); free(rcopy);
        return -ENOSPC;
    }
    free(g_jit.vol_mods[slot].access_rvas);
    free(g_jit.vol_mods[slot].ranges);
    g_jit.vol_mods[slot] = (struct w62_jit_vol_mod){
        .active = 1,
        .module_base = module_base,
        .module_size = module_size,
        .access_rvas = acopy,
        .n_access = acnt,
        .ranges = rcopy,
        .n_ranges = rcnt,
    };
    pthread_rwlock_unlock(&g_jit.vol_lock);
    return 0;
}

void w62_jit_clear_volatile_meta(uint64_t module_base) {
    pthread_rwlock_wrlock(&g_jit.vol_lock);
    for (unsigned i = 0; i < W62_JIT_MAX_VOLATILE_MODS; ++i) {
        if (!g_jit.vol_mods[i].active) continue;
        if (!module_base || g_jit.vol_mods[i].module_base == module_base) {
            free(g_jit.vol_mods[i].access_rvas);
            free(g_jit.vol_mods[i].ranges);
            memset(&g_jit.vol_mods[i], 0, sizeof(g_jit.vol_mods[i]));
        }
    }
    pthread_rwlock_unlock(&g_jit.vol_lock);
}

bool w62_jit_has_volatile_meta(uint64_t module_base) {
    bool found = false;
    pthread_rwlock_rdlock(&g_jit.vol_lock);
    for (unsigned i = 0; i < W62_JIT_MAX_VOLATILE_MODS; ++i) {
        if (!g_jit.vol_mods[i].active) continue;
        if (!module_base || g_jit.vol_mods[i].module_base == module_base) { found = true; break; }
    }
    pthread_rwlock_unlock(&g_jit.vol_lock);
    return found;
}

void w62_jit_get_w14_stats(struct w62_jit_w14_stats *out) {
    if (!out) return;
    out->volatile_elided = atomic_load_explicit(&g_jit.w14_volatile_elided, memory_order_relaxed);
    out->volatile_kept = atomic_load_explicit(&g_jit.w14_volatile_kept, memory_order_relaxed);
    out->fastnan_emits = atomic_load_explicit(&g_jit.w14_fastnan_emits, memory_order_relaxed);
    out->fastround_emits = atomic_load_explicit(&g_jit.w14_fastround_emits, memory_order_relaxed);
    out->scalar_renames = atomic_load_explicit(&g_jit.w14_scalar_renames, memory_order_relaxed);
    out->xmm_hoists = atomic_load_explicit(&g_jit.w14_xmm_hoists, memory_order_relaxed);
    out->hotpage_promotions = atomic_load_explicit(&g_jit.w14_hotpage_promotions, memory_order_relaxed);
    out->hotpage_checks = atomic_load_explicit(&g_jit.w14_hotpage_checks, memory_order_relaxed);
    out->pause_yields = atomic_load_explicit(&g_jit.w14_pause_yields, memory_order_relaxed);
    out->two_phase_publishes = atomic_load_explicit(&g_jit.w14_two_phase_publishes, memory_order_relaxed);
}

void w62_jit_reset_w14_stats(void) {
    atomic_store_explicit(&g_jit.w14_volatile_elided, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_volatile_kept, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastnan_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_fastround_emits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_scalar_renames, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_xmm_hoists, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_promotions, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_hotpage_checks, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_pause_yields, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_jit.w14_two_phase_publishes, 0ULL, memory_order_relaxed);
}

bool w62_jit_dcache_acquire_ex(uint64_t guest_rip, const void **rx_pc_out,
                               uint32_t *x86_bytes_out, uint32_t *insn_count_out,
                               uint32_t *guard_out, uint32_t *handle_out) {
    if (!handle_out) return false;
    *handle_out = 0u;
    bool found = false;
    pthread_mutex_lock(&g_jit.compile_lock);
    for (unsigned i = 0u; i < W62_JIT_MAX_DCACHE_ATTACHED; ++i) {
        struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[i];
        if (m->state != W62_DCACHE_SLOT_ACTIVE || !m->loaded.valid || !m->code_rx) continue;
        uint64_t mlo = m->module_base;
        uint64_t mhi = (m->module_size && m->module_size <= UINT64_MAX - mlo)
                     ? (mlo + m->module_size) : UINT64_MAX;
        if (guest_rip < mlo || guest_rip >= mhi) continue;
        const aotx_dcache_entry_t *e = aotx_dcache_find_entry(&m->loaded, guest_rip - mlo);
        if (e && e->x86_bytes > 0u &&
            (size_t)e->code_off + e->code_bytes <= m->loaded.header.code_size) {
            if (m->refcnt == UINT32_MAX) break;
            m->refcnt++;
            if (rx_pc_out) *rx_pc_out = m->code_rx + e->code_off;
            if (x86_bytes_out) *x86_bytes_out = e->x86_bytes;
            if (insn_count_out) *insn_count_out = e->insn_count;
            if (guard_out) *guard_out = e->guard ? e->guard : e->insn_count;
            *handle_out = ((m->gen & 0x03FFFFFFU) << 6) | (i & 0x3FU);
            found = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
    if (!found) atomic_fetch_add_explicit(&g_jit.tso18_dcache_misses, 1ULL, memory_order_relaxed);
    return found;
}

bool w62_jit_dcache_acquire(uint64_t guest_rip, const void **rx_pc_out,
                            uint32_t *x86_bytes_out, uint32_t *insn_count_out,
                            uint32_t *handle_out) {
    return w62_jit_dcache_acquire_ex(guest_rip, rx_pc_out, x86_bytes_out,
                                     insn_count_out, NULL, handle_out);
}

void w62_jit_dcache_release(uint32_t handle) {
    if (!handle) return;
    uint32_t slot = handle & 0x3FU;
    uint32_t gen = handle >> 6;
    if (slot >= W62_JIT_MAX_DCACHE_ATTACHED) return;
    pthread_mutex_lock(&g_jit.compile_lock);
    struct w62_jit_dcache_mod *m = &g_jit.dcache_mods[slot];
    if (m->state != W62_DCACHE_SLOT_FREE && m->gen == gen && m->refcnt > 0u) {
        m->refcnt--;
        if (m->refcnt == 0u && m->state == W62_DCACHE_SLOT_RETIRING)
            pthread_cond_broadcast(&g_jit.dcache_cv);
    }
    pthread_mutex_unlock(&g_jit.compile_lock);
}

bool w62_jit_dcache_lookup(uint64_t guest_rip, const void **rx_pc_out, uint32_t *x86_bytes_out) {
    uint32_t handle = 0u;
    if (!w62_jit_dcache_acquire(guest_rip, rx_pc_out, x86_bytes_out, NULL, &handle)) return false;
    w62_jit_dcache_release(handle);
    return true;
}

static uint32_t w62_jit_lookup_pinned(struct w62_jit_thread_state *ts, const struct w62_jit_bank *b,
                                      uint32_t bi, uint64_t bep, uint64_t iep, uint64_t rip) {
    struct w62_jit_l1_entry *l1 = &ts->l1[w62_jit_slot_hash(rip) & (W62_JIT_L1_SLOTS - 1u)];
    if (l1->guest_rip == rip && l1->bank_idx == bi && l1->bank_epoch == bep &&
        l1->inval_epoch == iep && l1->slot_idx < W62_JIT_SLOTS) {
        const struct w62_jit_slot *cand = &b->slots[l1->slot_idx];
        if (atomic_load_explicit(&cand->state, memory_order_acquire) == W62_JIT_SLOT_READY && cand->guest_rip == rip && cand->i386==ts->i386)
            return l1->slot_idx;
    }
    uint32_t found = 0;
    if (w62_jit_bank_find(b, rip, &found, ts->i386)) {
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
#if defined(__aarch64__)
    (void)host_step_fn;
#endif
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
    /* Mode-tag the private table as a unit, outside generated code. */
    if (ts->l1_inval_epoch != iep || ts->cache_i386 != ts->i386) {
        ts->cache_i386 = ts->i386;
        ts->ras.head = 0;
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
    if (!range_chain_ok || ts->ras_generation != generation ||
        ts->asm_l1_bank_idx != bi || ts->asm_l1_bank_epoch != bep ||
        ts->asm_l1_ec_bitmap != ec_code_bitmap || ts->asm_l1_stop != stop_rip ||
        !ts->asm_l1_module_epoch) {
        ts->ras.head = 0;
        ts->ras_generation = range_chain_ok ? generation : ~generation;
    }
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
        if (sidx == W62_JIT_SLOTS) {
            if (atomic_load_explicit(&dcache_exec_en, memory_order_acquire) &&
                atomic_load_explicit(&g_jit.dcache_attached_count, memory_order_acquire) > 0u) {
                const void *dc_rx = NULL;
                uint32_t dc_x86_bytes = 0u, dc_insns = 0u, dc_guard = 0u, dc_handle = 0u;
                if (w62_jit_dcache_acquire_ex(rip, &dc_rx, &dc_x86_bytes, &dc_insns, &dc_guard, &dc_handle)) {
                    uint64_t avail = rem_steps - total_steps;
                    uint32_t dc_budget = (dc_guard > dc_insns) ? dc_guard : dc_insns;
                    bool span_ok = (dc_rx != NULL) && (dc_x86_bytes > 0u) &&
                                   (dc_x86_bytes <= W62_JIT_MAX_GUEST_BYTES) &&
                                   (dc_insns > 0u) && (dc_budget <= avail) &&
                                   !(stop_rip && stop_rip > rip && (stop_rip - rip) < dc_x86_bytes);
                    uint8_t snap[W62_JIT_MAX_GUEST_BYTES + 16u];
                    if (span_ok && w62_jit_read(rip, snap, dc_x86_bytes)) {
                        memset(snap + dc_x86_bytes, 0, 16u);
                        atomic_store_explicit(&g_jit.pins[tls_slot].bank_plus1, 0u, memory_order_seq_cst);
                        uint64_t dc_steps = 0u, dc_blocks = 0u, dc_fault_va = 0u;
                        int dc_rc = W62_JIT_RC_OK;
#if defined(__aarch64__)
                        struct w62_ras dc_ras;
                        struct w62_jit_exec_io io;
                        w62_dcache_init_exec_io(&io, &dc_ras, ctx, rip, dc_guard, dc_insns,
                                                generation, ec_code_bitmap, ts->ic);
                        int raw_rc = w62_jit_enter_arm64(ctx, dc_rx, &io);
                        if (raw_rc == 1 || raw_rc == 2 || raw_rc == 3) {
                            uintptr_t owner = (uintptr_t)&io;
                            atomic_compare_exchange_strong_explicit(&w62_jit_rmw_owner, &owner, 0,
                                                                    memory_order_release, memory_order_relaxed);
                        }
                        w62_jit_dcache_release(dc_handle);
                        if (raw_rc == W62_JIT_EXIT_BUDGET) {
                            ts->profile[JPF_BUDGET]++;
                            raw_rc = 0;
                        }
                        dc_steps = (io.budget <= dc_budget) ? (dc_budget - io.budget) : dc_budget;
                        dc_blocks = io.blocks;
                        dc_fault_va = io.fault_va;
                        if (raw_rc == W62_JIT_EXIT_RMW) {
                            struct w62_jit_rmw d;
                            memcpy(&d, &io.last_rip, sizeof(d));
                            if (w62_jit_rmw_exec(ctx, d, &dc_fault_va)) {
                                rip = (ts->i386 ? (uint32_t)io.next_rip : io.next_rip) + d.len;
                                dc_rc = W62_JIT_RC_OK;
                            } else {
                                rip = ts->i386 ? (uint32_t)io.next_rip : io.next_rip;
                                dc_rc = W62_JIT_RC_FAULT;
                            }
                        } else {
                            rip = ts->i386 ? (uint32_t)io.next_rip : io.next_rip;
                            dc_rc = (raw_rc == W62_JIT_RC_FP) ? W62_JIT_RC_FP
                                  : !raw_rc ? W62_JIT_RC_OK
                                  : (raw_rc == 2 || raw_rc == 3) ? W62_JIT_RC_DEOPT_S1A
                                  : W62_JIT_RC_FAULT;
                        }
#else
                        uint64_t cur = rip;
                        if (host_step_fn) {
                            for (uint32_t st = 0u; st < dc_insns; ++st) {
                                if (st > 0u && ((stop_rip && cur == stop_rip) ||
                                    cur < rip || (cur - rip) >= dc_x86_bytes)) break;
                                aotx_ntstatus_t exc = AOTX_NTSTATUS_SUCCESS;
                                const uint8_t *pc = snap + (cur - rip);
                                if (host_step_fn(host_thread_opaque, &cur, &exc, pc) != 0) {
                                    if ((uint32_t)exc >= 0xc000008du && (uint32_t)exc <= 0xc0000093u) {
                                        dc_fault_va = (uint32_t)exc;
                                        dc_rc = W62_JIT_RC_FP;
                                    } else if (exc == AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO ||
                                               exc == AOTX_NTSTATUS_INTEGER_OVERFLOW) {
                                        dc_rc = W62_JIT_RC_DEOPT_S1A;
                                    } else {
                                        dc_rc = W62_JIT_RC_FAULT;
                                    }
                                    break;
                                }
                                dc_steps++;
                            }
                            dc_blocks = (dc_steps > 0u) ? 1u : 0u;
                            rip = ts->i386 ? (uint32_t)cur : cur;
                        }
                        w62_jit_dcache_release(dc_handle);
#endif
                        if (dc_blocks > 0u || dc_rc != W62_JIT_RC_OK) {
                            if (dc_blocks > 0u)
                                atomic_fetch_add_explicit(&g_jit.tso18_dcache_hits, 1ULL, memory_order_relaxed);
                            total_steps += dc_steps;
                            blocks_ran += dc_blocks;
                            if (ts->i386) ts->blocks32 += dc_blocks;
                            ts->pending_hits += (uint32_t)dc_blocks;
                            if (ts->pending_hits >= W62_JIT_HIT_BATCH) w62_jit_flush_thread_hits(ts);
                            *rip_io = rip;
                            if (fault_va_out) *fault_va_out = dc_fault_va;
                            if (steps_out) *steps_out = total_steps;
                            return dc_rc;
                        }
                        break;
                    }
                    w62_jit_dcache_release(dc_handle);
                }
            }
            break;
        }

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
        bool is_hot = w62_jit_range_is_hotpage(rip, guest_len);
        if (is_hot) atomic_fetch_add_explicit(&g_jit.w14_hotpage_checks, 1ULL, memory_order_relaxed);
        if (!is_hot && !page_only && range_chain_ok && ts->rx_lo <= rip && rip < ts->rx_hi &&
            guest_len <= ts->rx_hi-rip && atomic_load(&ras_epoch) == generation) {
            ts->profile[JPF_RX_SKIP]++;
        } else if (!w62_jit_read(rip, snap, guest_len) || w62_jit_hash_bytes(snap, guest_len) != slot->code_hash) {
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
                struct w62_jit_asm_l1 *pair = ts->ic[((ts->pending_source >> 4) ^ (ts->pending_source >> 12)) & 255];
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
            .doorbell = admitted && !stop_rip && !ts->i386 ? ts->doorbell : NULL,
            .reserve = admitted && !stop_rip && ts->doorbell && !ts->i386 ? avail-budget : 0,
            .teb = ctx->gs_base, .ras = &ts->ras, .generation = generation, .epoch = &ras_epoch, .ic = ts->ic,
            .next_rip = rip, .fault_va = 0, .budget = budget,
            .blocks = 0, .last_rip = 0, .l1 = admitted ? ts->asm_l1 : NULL, .ec_bitmap = ec_code_bitmap
        };

#if defined(__aarch64__)
        uint64_t initial_reserve = io.reserve;
        int raw_rc = w62_jit_enter_arm64(ctx, slot_rx(b,slot), &io);
        budget += initial_reserve - io.reserve;
        ts->profile[JPF_RAS] += io.dispatch_high[0];
        ts->profile[JPF_RET] += io.dispatch_high[0]+io.dispatch_high[1];
        ts->profile[JPF_IND] += io.dispatch_high[2];
        ts->profile[JPF_UNLINKED] += io.dispatch_high[3];
        if (raw_rc == 1 || raw_rc == 2 || raw_rc == 3) {
            uintptr_t owner = (uintptr_t)&io;
            atomic_compare_exchange_strong_explicit(&w62_jit_rmw_owner, &owner, 0,
                                                    memory_order_release, memory_order_relaxed);
        }

        ts->profile[JPF_RAS] += (uint16_t)io.dispatch;
        ts->profile[JPF_IC] += io.ic_hits;
        for (unsigned i=0;i<W62_LEAF_KINDS;i++) ts->profile[JPF_TLS+i] += io.counts[i];
        ts->profile[JPF_RET] += (uint16_t)(io.dispatch >> 16) + (uint16_t)io.dispatch;
        if (atomic_load_explicit(&callret_mode, memory_order_relaxed) == 2) {
            uint64_t cr_hits = (uint64_t)io.dispatch_high[0] + (uint16_t)io.dispatch;
            uint64_t cr_miss = (uint64_t)io.dispatch_high[1] + (uint16_t)(io.dispatch >> 16);
            if (cr_hits) atomic_fetch_add_explicit(&g_jit.tso18_callret2_hits, cr_hits, memory_order_relaxed);
            if (cr_miss) atomic_fetch_add_explicit(&g_jit.tso18_callret2_mismatches, cr_miss, memory_order_relaxed);
        }
        ts->profile[JPF_IND] += (uint16_t)(io.dispatch >> 32);
        ts->profile[JPF_UNLINKED] += io.dispatch >> 48;
        if (raw_rc == W62_JIT_EXIT_BUDGET) {
            /* Rejected entry has not incremented hits; its incoming edge
             * was already counted. Do not charge a second block exit. */
            ts->profile[JPF_BUDGET]++;
            ts->interrupted = io.interrupted != 0;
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
            else if (!w62_jit_bank_find(b, dest, &target, ts->i386)) why = JPF_COLD;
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
        if (ts->i386) ts->blocks32+=io.blocks;
        ts->pending_hits += (uint32_t)io.blocks;
        if (ts->pending_hits >= W62_JIT_HIT_BATCH) w62_jit_flush_thread_hits(ts);
        rip = ts->i386 ? (uint32_t)io.next_rip : io.next_rip;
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
        if (ts->interrupted || !range_chain_ok || io.blocks == 0) break;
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
    /* WoW64 has no EC bitmap. Warming every instruction separately
     * fragments even ordinary MOV/PUSH/CALL prologues into tiny blocks. */
    bool eager = !page_only && (ec_code_bitmap || ts->i386) && !stop_rip && exec_hi > exec_lo + 1u;
    if (!he->uncompilable && (eager || ++he->hits >= g_jit.hot_threshold)) {
        if (!w62_jit_begin_compile(host_thread_opaque, rip)) { ts->miss = M_LEASE; return W62_JIT_RC_MISS; }
        int ok = w62_jit_compile_and_insert(rip, exec_lo, exec_hi, ec_code_bitmap, page_only,
                                           ts->rx_lo <= rip ? ts->rx_hi : 0, ts->i386);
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
