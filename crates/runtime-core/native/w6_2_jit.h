#ifndef AOTX_W6_2_JIT_H
#define AOTX_W6_2_JIT_H
#define W62_FP32_OFFSET sizeof(struct aotx_thread_context)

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
                       JPF_RMW, JPF_DEOPT, JPF_BUS, JPF_FP, JPF_FAULT, JPF_RAS, JPF_IC, JPF_RX_SKIP, JPF_TLS, JPF_FINITE, JPF_COPY, JPF_MOVE, JPF_SET, JPF_CMP, JPF_SRW_ACQ, JPF_SRW_REL, JPF_SIN, JPF_COS, JPF_ACOS, JPF_SQRT, JPF_ISNAN, JPF_TID, JPF_ADDREF, JPF_RELEASE, JPF_REFILL, JPF_COUNT };
void w62_jit_get_profile(uint64_t out[JPF_COUNT]);
struct w62_ras {
    uint64_t head, slots[64][2]; /* return RIP and RX continuation */
};
struct w62_jit_thread_state {
    bool i386, cache_i386; /* mode tag for the whole private L1, RAS and IC */
    uint64_t blocks32;
    const uint32_t *const *doorbell; /* CHPE CPU area slot, live throughout Simulate */
    bool interrupted;
    uint64_t rx_lo, rx_hi; /* private r-xp subrange of current module */
    struct w62_ras ras;
    uint64_t ras_generation;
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
    S1_RMW_BTS = 15, S1_RMW_BTR = 16, S1_RMW_BTC = 17, S1_RMW_CX16 = 18
};

/* Internal predecoded LOCK exit. src = register | REX-present bit, or 0xff. */
struct w62_jit_rmw { uint8_t op, bits, src, len; int32_t imm; };
bool w62_jit_rmw_exec(struct aotx_thread_context *ctx, struct w62_jit_rmw d, uint64_t *ea);

/* Host-side single-instruction callback used only on !__aarch64__ builds so ASan/TSan
 * exercise the exact JIT cache, memfd W^X, ARM64 emitter, direct chaining, SMC, and invalidation paths. */
typedef int (*w62_jit_host_step_fn)(void *thread_opaque, uint64_t *rip_io,
                                    aotx_ntstatus_t *nt_out, const uint8_t *pc);

/* Process lifecycle (called under g_life_lock in uc_process_init / uc_process_term). */
/* Multiple DXVK entry pairs share the AddRef/Release telemetry slots. */
enum { W62_LEAF_KINDS = JPF_COUNT - JPF_TLS, W62_DXVK_PAIRS = 3,
       W62_LEAF_COUNT = W62_LEAF_KINDS + 2 * (W62_DXVK_PAIRS - 1) };
extern _Atomic uint64_t w62_leaves[W62_LEAF_COUNT];
void w62_jit_publish_leaf(unsigned index, uint64_t va);
void w62_jit_game(bool enable);
void w62_jit_relax(bool enable);
void w62_jit_fast_fp(bool enable);
int  w62_jit_init_i386(void);
uint32_t w62_jit_slot_flips(void);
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
void w62_jit_clear_hotpages(uint64_t addr, uint64_t len);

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

/* ---- TSO18-ARCH: Architectural Upgrade Controls, Telemetry & Disk Cache Hooks ---- */
#define W62_JIT_VERSION         2U
#define W62_JIT_MODE_STRICT     0U
#define W62_JIT_MODE_GAME_FAST  1U
#define W62_JIT_MODE_I386       2U

/* Independent feature knobs (all disabled in Strict mode; enabled by w62_jit_game(true)).
 * Each knob can be overridden independently after w62_jit_game(). */
void     w62_jit_multiblock(bool enable);
void     w62_jit_callret(int mode);    /* 0=dispatch, 1=legacy RAS, 2=direct BL/RET w/ tag+epoch */
void     w62_jit_flagm(int mode);      /* -1=auto(HWCAP), 0=fallback, 1=FlagM, 2=FlagM2 */
void     w62_jit_peephole(bool enable);
void     w62_jit_reset_callret(void);  /* Safe CALLRET=2 generation/stack flush on SMC/bank inval */
int      w62_jit_has_flagm(void);      /* 1 if AT_HWCAP HWCAP_FLAGM present */
int      w62_jit_has_flagm2(void);     /* 1 if AT_HWCAP2 HWCAP2_FLAGM2 present */
uint32_t w62_jit_mode_flags(void);     /* Returns AOTX_DCACHE_FLAG_* matching active knobs */
uint32_t w62_jit_build_hash(void);     /* Deterministic emitter/ABI build fingerprint */
void     w62_jit_dcache_enable(bool enable); /* Gate live dcache execution in w62_jit_try_exec */
void     w62_jit_dcache_exec(bool enable);   /* Alias for w62_jit_dcache_enable */
bool     w62_jit_dcache_exec_enabled(void);  /* Query live dcache execution gate */

struct w62_jit_tso18_stats {
    uint64_t superblocks;
    uint64_t back_edges_linked;
    uint64_t xmm_kept;
    uint64_t callret2_hits;
    uint64_t callret2_mismatches;
    uint64_t flagm_emits;
    uint64_t peephole_hits;
    uint64_t dcache_hits;
    uint64_t dcache_saves;
    uint64_t dcache_misses;
};
void w62_jit_get_tso18_stats(struct w62_jit_tso18_stats *out);
void w62_jit_reset_tso18_stats(void);

/* Disk Code Cache JIT hooks (strictly relative relocations + RVA entry table, W^X=0). */
struct aotx_dcache_entry;
struct aotx_dcache_reloc;
struct aotx_dcache_loaded;

int  w62_jit_dcache_export(uint64_t module_base, uint64_t module_size,
                           struct aotx_dcache_entry *entries_out, uint32_t max_entries,
                           uint32_t *entry_count_out,
                           struct aotx_dcache_reloc *relocs_out, uint32_t max_relocs,
                           uint32_t *reloc_count_out,
                           uint8_t *code_out, size_t code_cap, size_t *code_size_out);
int  w62_jit_dcache_save_module(const char *cache_dir, const uint8_t pe_sha256[32],
                                uint64_t module_base, uint64_t module_size,
                                uint64_t quota_bytes, uint32_t *saved_entries_out);
int  w62_jit_dcache_load_module(const char *cache_dir, const uint8_t pe_sha256[32],
                                uint64_t module_base, uint64_t module_size,
                                uint32_t *loaded_entries_out);
int  w62_jit_dcache_attach(const struct aotx_dcache_loaded *loaded, uint64_t module_base,
                           uint64_t module_size);
void w62_jit_dcache_invalidate_range(uint64_t addr, uint64_t len);
void w62_jit_dcache_detach_all(void);
/* Acquires a refcount-pinned reference to an attached dcache entry.
 * Executing callers MUST pair every true return with w62_jit_dcache_release(handle). */
bool w62_jit_dcache_acquire_ex(uint64_t guest_rip, const void **rx_pc_out,
                               uint32_t *x86_bytes_out, uint32_t *insn_count_out,
                               uint32_t *guard_out, uint32_t *handle_out);
bool w62_jit_dcache_acquire(uint64_t guest_rip, const void **rx_pc_out,
                            uint32_t *x86_bytes_out, uint32_t *insn_count_out,
                            uint32_t *handle_out);
void w62_jit_dcache_release(uint32_t handle);
/* Inspection helper only (releases ref before return); executing callers MUST use acquire/release. */
bool w62_jit_dcache_lookup(uint64_t guest_rip, const void **rx_pc_out, uint32_t *x86_bytes_out);

/* ---- W14-PERF-JIT+OS: Volatile Metadata, FASTNAN/FASTROUND, Scalar Rename, HotPage SMC ---- */
struct w62_volatile_range {
    uint32_t rva;
    uint32_t size;
};

/* Independent feature knobs (all disabled in Strict mode; enabled by w62_jit_game(true)). */
void w62_jit_fastnan(bool enable);
void w62_jit_fastround(bool enable);
void w62_jit_hotpage_smc(bool enable);
void w62_jit_volatile_meta(bool enable);
void w62_jit_x87_no80bits(bool enable);

/* Module PE32+ Volatile Metadata attach/clear (copies sorted RVAs/ranges internally). */
int  w62_jit_set_volatile_meta(uint64_t module_base, uint64_t module_size,
                               const uint32_t *access_rvas, size_t n_access,
                               const struct w62_volatile_range *ranges, size_t n_ranges);
void w62_jit_clear_volatile_meta(uint64_t module_base);
bool w62_jit_has_volatile_meta(uint64_t module_base);
bool w62_jit_is_hotpage(uint64_t guest_rip);

struct w62_jit_w14_stats {
    uint64_t volatile_elided;
    uint64_t volatile_kept;
    uint64_t fastnan_emits;
    uint64_t fastround_emits;
    uint64_t scalar_renames;
    uint64_t xmm_hoists;
    uint64_t hotpage_promotions;
    uint64_t hotpage_checks;
    uint64_t pause_yields;
    uint64_t two_phase_publishes;
};
void w62_jit_get_w14_stats(struct w62_jit_w14_stats *out);
void w62_jit_reset_w14_stats(void);

#ifdef __cplusplus
}
#endif
#endif /* AOTX_W6_2_JIT_H */
