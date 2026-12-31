#ifndef AOTX_W6_2_JIT_H
#define AOTX_W6_2_JIT_H

#include "rt_abi.h"
#include "w6_2_unixlib.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Stage 1B W^X Baseline JIT for w6_2_unixlib.c:
 *  - Strict INV-1 (zero x18/w18 in C, ASM, and emitted ARM64 words)
 *  - Strict INV-2 (native 16-byte sp, x4 = guest RSP)
 *  - Strict INV-3/INV-4 (precise fault/deopt RIP, GPR, XMM, MXCSR, EFLAGS)
 *  - Strict INV-5 (dual-mapped memfd RW + RX, W^X = 0, never PROT_WRITE|PROT_EXEC)
 *  - Strict INV-6 (dc cvau on RW -> dsb ish -> ic ivau on RX -> dsb ish -> isb)
 *  - Direct block chaining (ARMv8 CMODX B stub <-> B rel26 inside active 64 MiB bank)
 *    plus in-ASM L1 indirect/RET dispatch, with full SMC/unmap/protect unlinking. */

#define W62_JIT_MAX_THREADS   128U
#define W62_JIT_L1_SLOTS      4096U
#define W62_JIT_ASM_L1_SLOTS  4096U
#define W62_JIT_HOT_SLOTS     4096U
#define W62_JIT_DEFAULT_HOT   4U

#if defined(__aarch64__)
bool w62_jit_access_ready(void);
bool w62_probe_write(uint64_t addr);
bool w62_probe_store(uint64_t addr, const void *src, size_t len);
bool w62_jit_probe_read(uint64_t addr, void *out, size_t len);
bool w62_s1_transfer(uint64_t guest, void *local, size_t size, bool store);
#endif

/* key = opcode:imm8:destination. Source is a local, complete 16-byte copy. */
aotx_ntstatus_t w62_packed_fp(struct aotx_thread_context *ctx, unsigned key, const void *src);

enum w62_jit_exec_rc {
    W62_JIT_RC_FP          = 5, /* unmasked SIMD exception; fault_va_out carries NTSTATUS */
    W62_JIT_RC_MISS        = 0, /* Block not compiled / invalidated / uncompilable -> Stage 1A */
    W62_JIT_RC_OK          = 1, /* Executed JIT block(s); *rip_io updated to next_rip */
    W62_JIT_RC_FAULT       = 2, /* Precise guest memory fault at exact *rip_io (INV-3/INV-4) */
    W62_JIT_RC_DEOPT_S1A   = 3, /* Guard/write-watch ACCERR under Wine handler -> retry 1 step in S1A */
};

struct w62_jit_l1_entry {
    uint64_t guest_rip;
    uint32_t bank_idx;
    uint32_t slot_idx;
    uint64_t bank_epoch;
    uint64_t inval_epoch;
};

struct w62_jit_asm_l1 {
    uint64_t guest_rip;
    const void *rx_pc;
};

struct w62_jit_hot_entry {
    uint64_t rip;
    uint16_t hits;
    uint16_t uncompilable;
};

enum w62_miss { M_OTHER, M_COLD, M_WARM, M_CONFLICT, M_DECODE, M_66, M_F2, M_F3, M_LOCK, M_ADDR67, M_DFE,
                M_FETCH, M_LEASE, M_BUDGET, M_SMC, M_COUNT };
void w62_jit_epoch_change(void);
void w62_jit_format_events(char *out, size_t cap);
enum w62_jit_profile { JPF_RET, JPF_IND, JPF_UNLINKED, JPF_SPECIAL, JPF_BUDGET,
                       JPF_RET_C, JPF_IND_C, JPF_ENTRY, JPF_DIRECT_C, JPF_WORDS, JPF_SAMPLE,
                       JPF_EC, JPF_COLD, JPF_PAGE, JPF_RANGE, JPF_LOCAL, JPF_OTHER,
                       JPF_RMW, JPF_DEOPT, JPF_BUS, JPF_FP, JPF_FAULT, JPF_RAS, JPF_IC, JPF_COUNT };
void w62_jit_get_profile(uint64_t out[JPF_COUNT]);
struct w62_jit_thread_state {
    enum w62_miss miss;
    struct w62_jit_asm_l1 ic[256][2];
    uint64_t pending_indirect, pending_source;
    struct w62_jit_l1_entry  l1[W62_JIT_L1_SLOTS];
    struct w62_jit_asm_l1    asm_l1[W62_JIT_ASM_L1_SLOTS];
    struct w62_jit_hot_entry hot[W62_JIT_HOT_SLOTS];
    uint64_t l1_inval_epoch;
    uint64_t asm_l1_bank_epoch;
    uint64_t asm_l1_ec_bitmap, asm_l1_stop;
    /* Invalidate cross-module entries on registration/revocation too. */
    uint64_t asm_l1_module_epoch;
    uint32_t asm_l1_bank_idx;
    uint32_t pending_hits, profile[JPF_COUNT];
};

extern _Atomic uintptr_t w62_jit_rmw_owner;

enum s1_rmw_op {
    S1_RMW_ADD = 0, S1_RMW_OR = 1, S1_RMW_ADC = 2, S1_RMW_SBB = 3,
    S1_RMW_AND = 4, S1_RMW_SUB = 5, S1_RMW_XOR = 6,
    S1_RMW_INC = 8, S1_RMW_DEC = 9, S1_RMW_NOT = 10, S1_RMW_NEG = 11,
    S1_RMW_XCHG = 12, S1_RMW_XADD = 13, S1_RMW_CMPXCHG = 14,
    S1_RMW_BTS = 15, S1_RMW_BTR = 16, S1_RMW_BTC = 17
};

/* Internal predecoded LOCK exit. src = register | REX-present bit, or 0xff. */
struct w62_jit_rmw { uint8_t op, bits, src, len; int32_t imm; };
bool w62_jit_rmw_exec(struct aotx_thread_context *ctx, struct w62_jit_rmw d, uint64_t *ea);

/* Host-side single-instruction callback used only on !__aarch64__ builds so ASan/TSan
 * exercise the exact JIT cache, memfd W^X, ARM64 emitter, direct chaining, SMC, and invalidation paths. */
typedef int (*w62_jit_host_step_fn)(void *thread_opaque, uint64_t *rip_io,
                                    aotx_ntstatus_t *nt_out, const uint8_t *pc);

/* Process lifecycle (called under g_life_lock in uc_process_init / uc_process_term). */
int  w62_jit_init(size_t bank_bytes, uint32_t hot_threshold);
void w62_jit_shutdown(void);
int w62_jit_has_prev_segv(void);
int w62_jit_has_lrcpc(void);
int w62_jit_has_ilrcpc(void);
uint64_t w62_jit_sigbus_deopts(void);
uint64_t w62_jit_dfe_elided(void);
void w62_jit_thread_init(struct w62_jit_thread_state *ts);

/* Invalidate all JIT blocks overlapping [addr, addr + len) and unlink incoming branches. */
void w62_jit_invalidate_range(uint64_t addr, uint64_t len);

/* Short read lease for snapshot + publication only, never for execution. */
bool w62_jit_begin_compile(void *thread_opaque, uint64_t rip);
void w62_jit_end_compile(void);

/* Caller holds no module lock.
 * Executes directly-chained + L1-dispatched JIT blocks starting at *rip_io inside
 * [exec_lo, exec_hi) while respecting rem_steps, stop_rip, and ec_code_bitmap.
 * Returns enum w62_jit_exec_rc. On W62_JIT_RC_OK, *steps_out receives executed x86 insns. */
int  w62_jit_try_exec(struct aotx_thread_context *ctx,
                      struct w62_jit_thread_state *ts,
                      int32_t tls_slot,
                      uint64_t *rip_io,
                      uint64_t exec_lo,
                      uint64_t exec_hi,
                      uint64_t stop_rip,
                      uint64_t ec_code_bitmap,
                      uint64_t rem_steps,
                      uint64_t *steps_out,
                      uint64_t *fault_va_out,
                      w62_jit_host_step_fn host_step_fn,
                      void *host_thread_opaque);

/* Flush per-thread batched jit_hits counter into process telemetry. */
void w62_jit_flush_thread_hits(struct w62_jit_thread_state *ts);

/* Read global telemetry counters (lock-free atomic loads). */
void w62_jit_get_stats(uint64_t *jit_hits_out, uint64_t *jit_blocks_compiled_out, uint32_t *switches);

#ifdef __cplusplus
}
#endif
#endif /* AOTX_W6_2_JIT_H */
