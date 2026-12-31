#ifndef AOTX_W4_1_STAGE1_H
#define AOTX_W4_1_STAGE1_H

#ifndef __ASSEMBLER__
#include "rt_abi.h"
#include "w6_3a_ymm.h"
#include "rt_memfd.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AOTX_S1_MAX_REGIONS      16U
#define AOTX_S1_MAX_JIT_SLOTS    64U
#define AOTX_S1_DEFAULT_HOT      4U
#define AOTX_S1_DEFAULT_STEPS    100000U
#define AOTX_S1_MEM_READ         (1U << 0)
#define AOTX_S1_MEM_WRITE        (1U << 1)
#define AOTX_S1_MEM_EXEC         (1U << 2)

/* Stage 1 execution exit reasons. */
enum aotx_s1_status {
    AOTX_S1_OK              = 0,  /* Clean return to root_ret_va / sentinel */
    AOTX_S1_ERR_UD2         = 1,  /* UD2 -> STATUS_ILLEGAL_INSTRUCTION */
    AOTX_S1_ERR_UNSUPPORTED = 2,  /* Unhandled x86-64 opcode */
    AOTX_S1_ERR_BOUNDS      = 3,  /* Truncated fetch or out-of-bounds memory */
    AOTX_S1_ERR_STEP_LIMIT  = 4,  /* Exceeded max_steps guard */
    AOTX_S1_ERR_DIV_ZERO    = 5,  /* Division by zero */
    AOTX_S1_ERR_INTERNAL    = 6,  /* Internal invariant / bad argument */
};

struct aotx_s1_region {
    uint64_t base;
    uint64_t size;
    uint32_t perms;
    uint32_t _pad;
};

/* Callback to resolve a guest VA to a lifted .aot ARM64 function entry (or NULL). */
typedef const void *(*aotx_s1_aot_lookup_fn)(uint64_t guest_va, void *user);

/* Callback to invoke a lifted .aot function from Stage 1. */
typedef int (*aotx_s1_aot_call_fn)(struct aotx_thread_context *ctx,
                                   const void *arm64_pc,
                                   uint64_t expected_ret_va,
                                   int64_t *out_sp_delta, void *user);

struct aotx_s1_hot_entry {
    uint64_t rip;
    uint32_t hits;
    uint32_t uncompilable;
};

struct aotx_s1_jit_slot {
    uint64_t guest_rip;
    size_t arena_off;
    size_t code_bytes;
    uint64_t epoch;
};

/* Stage 1B Baseline JIT cache backed by rt_memfd dual-map RW+RX (INV-5/INV-6). */
struct aotx_s1_jit_cache {
    struct aotx_wx_arena arena;
    struct aotx_s1_jit_slot slots[AOTX_S1_MAX_JIT_SLOTS];
    size_t write_cursor;
    uint32_t slot_count;
    uint32_t max_slots;
    uint64_t cache_epoch;
    uint32_t compiles;
    uint32_t hits;
    uint32_t evictions;
    /* Optional deterministic mirror of all emitted ARM64 words for SHA-256 & G2 dump. */
    uint8_t *dump_buf;
    size_t dump_len;
    size_t dump_cap;
    int enabled;
};

struct aotx_s1_engine {
    struct aotx_s1_region regions[AOTX_S1_MAX_REGIONS];
    uint32_t region_count;
    uint32_t hot_threshold;
    uint64_t max_steps;
    uint64_t root_ret_va;
    uint64_t rdtsc_counter;
    aotx_s1_aot_lookup_fn aot_lookup;
    aotx_s1_aot_call_fn aot_call;
    void *aot_user;
    struct aotx_s1_jit_cache *jit;

    /* Per-RIP hotness tracker (linear fixed table, deterministic INV-8). */
    struct aotx_s1_hot_entry hot[64];
    uint32_t hot_count;

    /* Run telemetry. */
    uint64_t steps_executed;
    uint64_t interp_blocks;
    uint64_t jit_hits;
    uint64_t returned_to_aot_calls;
    uint64_t last_rip;
    uint32_t last_ntstatus;
    enum aotx_s1_status last_status;
    int64_t accum_sp_delta;
    /* Optional alias for instruction bytes only. All guest addresses stay logical. */
    uint64_t fetch_bias;
    uint64_t fetch_fault_rip;
    /* Optional Stage 1B data-bounds enforcement (W5-F1, off by default for W4-1/W4-2). */
    uint8_t jit_enforce_data_bounds;
    uint64_t jit_data_base;
    uint64_t jit_data_size;
    uint64_t jit_alias_base;
    uint64_t jit_alias_size;
    uint64_t jit_guest_base;
    aotx_ymm_ext_t *ymm_ext; /* opt-in, per execution thread */
};

/* Stage 1A interpreter & engine lifecycle (pure C, host ASan/UBSan testable). */
void aotx_s1_engine_init(struct aotx_s1_engine *eng, uint32_t hot_threshold,
                         uint64_t max_steps);
int aotx_s1_add_region(struct aotx_s1_engine *eng, uint64_t base, uint64_t size,
                       uint32_t perms);
void aotx_s1_reset_run_stats(struct aotx_s1_engine *eng);

/* Execute a single x86-64 instruction in Stage 1A interpreter (INV-3 bounds-checked). */
enum aotx_s1_status aotx_s1_step_interp(struct aotx_s1_engine *eng,
                                        struct aotx_thread_context *ctx,
                                        uint64_t *rip_io);

/* Execute from start_rip using Stage 1A interpreter + optional Stage 1B JIT + .aot handoff. */
enum aotx_s1_status aotx_s1_run(struct aotx_s1_engine *eng,
                                struct aotx_thread_context *ctx,
                                uint64_t start_rip);

/* Stage 1B Baseline JIT API (w4_1_jit.c, ARM64 runtime). */
int aotx_s1_jit_init(struct aotx_s1_jit_cache *cache, size_t arena_bytes,
                     uint32_t max_slots, uint8_t *dump_buf, size_t dump_cap);
void aotx_s1_jit_destroy(struct aotx_s1_jit_cache *cache);
void aotx_s1_jit_reset_stats(struct aotx_s1_jit_cache *cache);
const void *aotx_s1_jit_lookup(const struct aotx_s1_jit_cache *cache,
                               uint64_t guest_rip);
const void *aotx_s1_jit_compile_block(struct aotx_s1_jit_cache *cache,
                                      const struct aotx_s1_engine *eng,
                                      struct aotx_thread_context *ctx,
                                      uint64_t start_rip);

/* SHA-256 helper for INV-8 JIT determinism checks. */
void aotx_s1_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void aotx_s1_sha256_hex(const uint8_t digest[32], char out_hex[65]);

/* Assembly bridges in w4_1_trampoline.S (ARM64 only). */
#if defined(__aarch64__)
extern int aotx_w4_1_enter_aot(struct aotx_thread_context *ctx, const void *pc,
                               uint64_t expected_ret_va,
                               int64_t *out_sp_delta);
extern uint64_t aotx_w4_1_run_jit_block(struct aotx_thread_context *ctx,
                                        const void *rx_pc,
                                        int64_t *out_sp_delta);
extern void aotx_w4_1_deopt_trampoline(void);
#endif

#endif
#endif
