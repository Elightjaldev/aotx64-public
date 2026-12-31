#ifndef AOTX_W3_1_FAULT_RECON_H
#define AOTX_W3_1_FAULT_RECON_H

/* Shared offsets between w3_1_trampoline.S and w3_1_fault_recon.c. */
#define AOTX_SNAP_OFF_GPR    0x40
#define AOTX_SNAP_OFF_XMM    0xC0
#define AOTX_SNAP_OFF_EFLAGS 0x1C0
#define AOTX_SNAP_OFF_MXCSR  0x1C4
#define AOTX_SNAP_OFF_RESUME 0x200

#ifndef __ASSEMBLER__
#include "rt_abi.h"
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <ucontext.h>

/* Windows NTSTATUS codes frozen in spec/seh_v1.md. */
#define AOTX_STATUS_ACCESS_VIOLATION         0xC0000005U
#define AOTX_STATUS_DATATYPE_MISALIGNMENT    0x80000002U
#define AOTX_STATUS_INTEGER_DIVIDE_BY_ZERO   0xC0000094U
#define AOTX_STATUS_INTEGER_OVERFLOW         0xC0000095U
#define AOTX_STATUS_ILLEGAL_INSTRUCTION      0xC000001DU

/* Feature flags and pool tags frozen in spec/aotmap_v1.md. */
#define AOTX_FEATURE_PRESERVE_FLAGS  (1U << 0)
#define AOTX_FEATURE_FLAGM           (1U << 1)
#define AOTX_FEATURE_LRCPC           (1U << 2)
#define AOTX_FEATURE_PAGE16K_SAFE    (1U << 3)
#define AOTX_FEATURE_COMPACT_V1_1    (1U << 4)

#define AOTX_FLAG_TAG_MATERIALIZED     0U
#define AOTX_FLAG_TAG_NZCV_ONLY        1U
#define AOTX_FLAG_TAG_LAZY_TUPLE       2U
#define AOTX_FLAG_TAG_MATERIALIZED_REG 3U
#define AOTX_FLAG_TAG_NZCV_WITH_MASK   4U

/* Lazy op codes for LAZY_TUPLE EFLAGS reconstruction. */
#define AOTX_LAZY_OP_ADD64   1ULL
#define AOTX_LAZY_OP_SUB64   2ULL
#define AOTX_LAZY_OP_LOGIC64 3ULL
#define AOTX_LAZY_OP_ADD32   4ULL
#define AOTX_LAZY_OP_SUB32   5ULL
#define AOTX_LAZY_OP_INC32   6ULL
#define AOTX_LAZY_OP_DEC32   7ULL

/* Pre-parsed, verified read-only view over an mmap'd .aot container. */
struct aotx_aot_view {
    const uint8_t *file_base;
    size_t file_size;
    const uint8_t *rx_base;
    uint64_t code_off;
    uint64_t code_size;
    uint64_t guest_image_base;
    uint64_t guest_image_size;
    const uint8_t *fn_dir;
    uint32_t fn_dir_count;
    uint32_t feature_flags;
    uint32_t is_v1_1;
    const uint8_t *safepoint_pool;
    uint64_t safepoint_pool_size;
    const uint8_t *loc_pool;
    uint64_t loc_pool_size;
    const uint8_t *flags_pool;
    uint64_t flags_pool_size;
    const uint8_t *unwind_pool;
    uint64_t unwind_pool_size;
};

/* Saved faulting native ARM64 resume frame (W3-0-F1 / W3-0-N1). */
struct aotx_native_resume_frame {
    uint64_t fault_arm64_pc;   /* +0x00 */
    uint64_t fault_native_sp;  /* +0x08 */
    uint64_t saved_x19;        /* +0x10 */
    uint64_t saved_x20;        /* +0x18 */
    uint64_t saved_x21;        /* +0x20 */
    uint64_t saved_x22;        /* +0x28 */
    uint64_t saved_x23;        /* +0x30 */
    uint64_t saved_x24;        /* +0x38 */
    uint64_t saved_x25;        /* +0x40 */
    uint64_t saved_x26;        /* +0x48 */
    uint64_t saved_x27;        /* +0x50 */
    uint64_t saved_x28;        /* +0x58 */
    uint64_t saved_x29;        /* +0x60 */
    uint64_t saved_x30;        /* +0x68 */
    uint64_t saved_fpcr;       /* +0x70 */
    uint64_t saved_fpsr;       /* +0x78 */
    uint64_t saved_pstate;     /* +0x80 */
};

/* Pre-allocated per-thread fault snapshot (zero allocations inside signal). */
struct aotx_fault_snapshot {
    /* Header & NTSTATUS classification: 0x00..0x3F */
    uint32_t valid;
    uint32_t soft_trap;
    uint32_t found_safepoint;
    uint32_t ran_on_altstack;
    uint32_t map_version;
    uint32_t used_fpsr;
    uint32_t ntstatus;
    uint32_t num_params;
    uint64_t exception_info[2];
    uint64_t guest_rip;
    uint64_t esr;
    /* Guest GPRs: 0x40..0xBF */
    uint64_t gpr[16];
    /* Guest XMMs (full 128-bit): 0xC0..0x1BF */
    _Alignas(16) uint8_t xmm[16][16];
    /* Guest EFLAGS / MXCSR & metadata: 0x1C0..0x1FF */
    uint32_t eflags;
    uint32_t mxcsr;
    uint32_t context_eflags;
    uint32_t undefined_flags_mask;
    uint32_t cf_style;
    uint32_t flags_tag;
    uint32_t safepoint_kind;
    uint32_t entry_flags;
    uint32_t has_esr;
    uint32_t has_fpsimd;
    uint32_t pad_1e8[6];
    /* Native resume frame: 0x200..0x287 */
    struct aotx_native_resume_frame resume;
};

int aotx_w3_1_init_view(struct aotx_aot_view *view, const uint8_t *file_base,
                        size_t file_size, const uint8_t *rx_base);

/* Bidirectional RD/RU rounding-mode bit swap (W3-0-F2, sse.rs:241-244). */
uint32_t aotx_w3_1_mxcsr_rc_to_fpcr_rmode(uint32_t mxcsr);
uint32_t aotx_w3_1_fpcr_rmode_to_mxcsr_rc(uint32_t fpcr);
uint32_t aotx_w3_1_reconstruct_mxcsr(uint32_t base_mxcsr, uint32_t fpcr,
                                     uint32_t fpsr, int in_active_fp_region,
                                     int sync_rmode_from_fpcr,
                                     uint32_t *used_fpsr_out);

/* EFLAGS reconstruction helpers (NZCV_ONLY, NZCV_WITH_MASK, LAZY_TUPLE). */
uint32_t aotx_w3_1_reconstruct_eflags_nzcv(uint64_t pstate, uint32_t cf_style);
uint32_t aotx_w3_1_reconstruct_eflags_lazy(uint64_t op, uint64_t lhs,
                                           uint64_t rhs, uint64_t res,
                                           uint64_t prev_cf,
                                           uint32_t cf_style);
uint32_t aotx_w3_1_finalize_eflags(uint32_t raw_flags, uint32_t df_flag,
                                   int for_windows_context);

/* Async-signal-safe fault reconstruction from SIGSEGV/SIGBUS ucontext_t. */
int aotx_w3_1_reconstruct_from_sig(const struct aotx_aot_view *view,
                                   const struct aotx_thread_context *ctx,
                                   int signo, const siginfo_t *info,
                                   const ucontext_t *uc, int on_altstack,
                                   struct aotx_fault_snapshot *out);

/* Unified soft-trap reconstruction (DIV_ZERO/DIV_OVERFLOW/ALIGN/UD2/GS_NULL). */
int aotx_w3_1_reconstruct_soft_trap(const struct aotx_aot_view *view,
                                    const struct aotx_thread_context *ctx,
                                    uint64_t guest_rip, uint32_t reason,
                                    uint64_t x24_addr,
                                    struct aotx_fault_snapshot *out);

/* Install/uninstall SIGSEGV/SIGBUS SA_SIGINFO|SA_ONSTACK handlers. */
int aotx_w3_1_install_sig_handlers(const struct aotx_aot_view *view,
                                   struct aotx_thread_context *ctx,
                                   struct aotx_fault_snapshot *snap,
                                   void *altstack_base, size_t altstack_size);
void aotx_w3_1_uninstall_sig_handlers(void);

/* Assembly bridges implemented in w3_1_trampoline.S. */
extern void aotx_w3_1_enter_aot(struct aotx_thread_context *ctx,
                                const void *pc, uint64_t dirty_fpsr_val);
extern void aotx_w3_1_safe_trap_trampoline(void);
extern void aotx_w3_1_resume_fault_pc(const struct aotx_fault_snapshot *snap);
extern uint32_t aotx_w3_1_hw_fpcr_roundtrip(uint32_t fpcr_in);

/* Host C callbacks invoked outside signal context on host_tramp_sp. */
int aotx_w3_1_safe_trap_handler(struct aotx_thread_context *ctx);
void aotx_w3_1_soft_trap_handler(struct aotx_thread_context *ctx,
                                 uint64_t guest_rip, uint32_t reason,
                                 uint64_t x24_addr);
#endif
#endif
