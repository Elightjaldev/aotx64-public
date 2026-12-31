#ifndef AOTX_RT_ABI_H
#define AOTX_RT_ABI_H

/* Shared by the assembler and the C layout checks. */
#define AOTX_SPILL_GPR 0xc0
#define AOTX_SPILL_XMM 0x140

#ifndef __ASSEMBLER__
#include <stddef.h>
#include <stdint.h>

#define AOTX_ABI_VERSION 1
#define AOTX_CTX_MAGIC 0x414F545843545831ULL

enum aotx_cf_style {
    AOTX_CF_ADD = 0, AOTX_CF_SUB = 1, AOTX_CF_ZERO = 2, AOTX_CF_DIRTY = 3
};

struct aotx_thread_context {
    _Alignas(64) uint64_t magic;
    uint32_t abi_version, cf_style;
    uint64_t gs_base, fs_base, l1_icache_ptr;
    uint64_t dispatch_slow_fn, deopt_stage1_fn, smc_epoch;
    uint64_t host_tramp_sp, alt_stack_top, rev_thunk_frames_ptr, arena_base;
    uint32_t mxcsr, df_flag, eflags_mat, reserved0;
    uint64_t lazy_op, lazy_lhs, lazy_rhs, lazy_res, lazy_prev_cf;
    uint64_t pending_exc_ptr, pending_ctx_ptr;
    uint8_t padding0[24];
    uint64_t spill_gpr[16];
    uint8_t spill_xmm[16][16];
    uint8_t spill_ymm_hi[16][16];
};

_Static_assert(sizeof(enum aotx_cf_style) == 4, "CfStyle width");
_Static_assert(sizeof(struct aotx_thread_context) == 0x340, "ThreadContext size");
_Static_assert(_Alignof(struct aotx_thread_context) == 64, "ThreadContext alignment");
#define CHECK_OFFSET(member, offset) \
    _Static_assert(offsetof(struct aotx_thread_context, member) == (offset), #member)
CHECK_OFFSET(magic, 0x00);
CHECK_OFFSET(abi_version, 0x08);
CHECK_OFFSET(cf_style, 0x0c);
CHECK_OFFSET(gs_base, 0x10);
CHECK_OFFSET(fs_base, 0x18);
CHECK_OFFSET(l1_icache_ptr, 0x20);
CHECK_OFFSET(dispatch_slow_fn, 0x28);
CHECK_OFFSET(deopt_stage1_fn, 0x30);
CHECK_OFFSET(smc_epoch, 0x38);
CHECK_OFFSET(host_tramp_sp, 0x40);
CHECK_OFFSET(alt_stack_top, 0x48);
CHECK_OFFSET(rev_thunk_frames_ptr, 0x50);
CHECK_OFFSET(arena_base, 0x58);
CHECK_OFFSET(mxcsr, 0x60);
CHECK_OFFSET(df_flag, 0x64);
CHECK_OFFSET(eflags_mat, 0x68);
CHECK_OFFSET(reserved0, 0x6c);
CHECK_OFFSET(lazy_op, 0x70);
CHECK_OFFSET(lazy_lhs, 0x78);
CHECK_OFFSET(lazy_rhs, 0x80);
CHECK_OFFSET(lazy_res, 0x88);
CHECK_OFFSET(lazy_prev_cf, 0x90);
CHECK_OFFSET(pending_exc_ptr, 0x98);
CHECK_OFFSET(pending_ctx_ptr, 0xa0);
CHECK_OFFSET(padding0, 0xa8);
CHECK_OFFSET(spill_gpr, AOTX_SPILL_GPR);
CHECK_OFFSET(spill_xmm, AOTX_SPILL_XMM);
CHECK_OFFSET(spill_ymm_hi, 0x240);
#undef CHECK_OFFSET

void aotx_rt_save_ctx(struct aotx_thread_context *ctx);
void aotx_rt_probe_save(struct aotx_thread_context *ctx);
uint32_t aotx_rt_probe_call_rx(uint32_t (*fn)(void));
#endif
#endif
