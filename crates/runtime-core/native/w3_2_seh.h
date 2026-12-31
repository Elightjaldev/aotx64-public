#ifndef AOTX_W3_2_SEH_H
#define AOTX_W3_2_SEH_H

/* Shared offsets between w3_2_trampoline.S and w3_2_seh.c. */
#define AOTX_W3_2_TR_PC        0x00
#define AOTX_W3_2_TR_SP        0x08
#define AOTX_W3_2_TR_X23       0x10
#define AOTX_W3_2_TR_LR        0x18
#define AOTX_W3_2_TR_CTX       0x20
#define AOTX_W3_2_TR_L1        0x28
#define AOTX_W3_2_TR_ARENA     0x30
#define AOTX_W3_2_TR_EFLAGS    0x38
#define AOTX_W3_2_TR_FPCR      0x40
#define AOTX_W3_2_TR_FPSR      0x48
#define AOTX_W3_2_TR_NZCV      0x50
#define AOTX_W3_2_TR_X29       0x58
#define AOTX_W3_2_TR_GPR       0x60
#define AOTX_W3_2_TR_XMM       0xE0

/* Reverse thunk return status from aotx_w3_2_enter_rev_cb. */
#define AOTX_W3_2_REV_NORMAL             0
#define AOTX_W3_2_REV_UNWOUND            1

/* Abort status codes returned by aotx_w3_2_enter_aot. */
#define AOTX_W3_2_EXIT_OK                0
#define AOTX_W3_2_EXIT_UNHANDLED         1
#define AOTX_W3_2_EXIT_STAGE1_FALLBACK   2
#define AOTX_W3_2_EXIT_EXC_OVERFLOW      3
#define AOTX_W3_2_EXIT_GUEST_EXIT        4

#ifndef __ASSEMBLER__
#include "rt_abi.h"
#include "w3_1_fault_recon.h"
#include <stddef.h>
#include <stdint.h>

/* Windows x64 exception constants (spec/seh_v1.md). */
#define AOTX_STATUS_UNWIND_CONSOLIDATE       0x80000029U
#define AOTX_STATUS_NONCONTINUABLE_EXCEPTION 0xC0000025U
#define AOTX_EXCEPTION_NONCONTINUABLE        0x00000001U
#define AOTX_EXCEPTION_UNWINDING         0x00000002U
#define AOTX_EXCEPTION_EXIT_UNWIND       0x00000004U
#define AOTX_EXCEPTION_TARGET_UNWIND     0x00000020U
#define AOTX_EXCEPTION_COLLIDED_UNWIND   0x00000040U
#define AOTX_EXCEPTION_UNWIND_MASK       0x00000066U

/* VEH return values. */
#define AOTX_VEH_CONTINUE_EXECUTION      ((int32_t)-1)
#define AOTX_VEH_CONTINUE_SEARCH         ((int32_t)0)

/* SEH LanguageHandler EXCEPTION_DISPOSITION values. */
#define AOTX_DISP_CONTINUE_EXECUTION   0U
#define AOTX_DISP_CONTINUE_SEARCH      1U
#define AOTX_DISP_NESTED_EXCEPTION     2U
#define AOTX_DISP_COLLIDED_UNWIND      3U

/* UNWIND_INFO flags (crates/pe-parser/src/pdata.rs). */
#define AOTX_UNW_FLAG_NHANDLER           0U
#define AOTX_UNW_FLAG_EHANDLER           1U
#define AOTX_UNW_FLAG_UHANDLER           2U
#define AOTX_UNW_FLAG_CHAININFO          4U
#define AOTX_MAX_UNWIND_CHAIN_DEPTH      16U

/* Unwind validation error codes. */
#define AOTX_UNWIND_OK                   0
#define AOTX_UNWIND_ERR_INVALID          (-1)
#define AOTX_UNWIND_ERR_LOOP             (-2)
#define AOTX_UNWIND_ERR_TOO_DEEP         (-3)
#define AOTX_UNWIND_ERR_STACK            (-4)

/* Windows x64 CONTEXT flags. */
#define AOTX_CONTEXT_AMD64               0x00100000U
#define AOTX_CONTEXT_CONTROL             (AOTX_CONTEXT_AMD64 | 0x00000001U)
#define AOTX_CONTEXT_INTEGER             (AOTX_CONTEXT_AMD64 | 0x00000002U)
#define AOTX_CONTEXT_FLOATING_POINT      (AOTX_CONTEXT_AMD64 | 0x00000008U)
#define AOTX_CONTEXT_FULL                (AOTX_CONTEXT_CONTROL | AOTX_CONTEXT_INTEGER | AOTX_CONTEXT_FLOATING_POINT)

/* Reverse thunk and nested exception limits. */
#define AOTX_W3_2_MAX_REV_DEPTH          16U
#define AOTX_W3_2_MAX_EXC_DEPTH          8U
#define AOTX_W3_2_MAX_VEH_HANDLERS       16U
#define AOTX_W3_2_ROOT_RET_VA            0xDEAD000000000F00ULL
#define AOTX_W3_2_REV_SENTINEL_BASE      0xDEAD000000001000ULL
#define AOTX_W3_2_THUNK_VA_BASE          0x7FFFF0000000ULL
#define AOTX_W3_2_THUNK_VA_STRIDE        16ULL

/* Synthetic thunk IDs (compatible with W2-2 IDs 1..21 + W3-2 SEH IDs 101..107). */
enum {
    AOTX_THUNK_EXIT_PROCESS            = 1,
    AOTX_THUNK_GET_MODULE_HANDLE_A     = 17,
    AOTX_THUNK_GET_PROC_ADDRESS        = 18,
    AOTX_THUNK_RUN_CALLBACK_DEMO       = 20,
    AOTX_THUNK_ADD_VEH                 = 101,
    AOTX_THUNK_REMOVE_VEH              = 102,
    AOTX_THUNK_RAISE_EXCEPTION         = 103,
    AOTX_THUNK_RTL_UNWIND_EX           = 104,
    AOTX_THUNK_NT_CONTINUE             = 105,
    AOTX_THUNK_VIRTUAL_PROTECT         = 106,
    AOTX_THUNK_CAPTURE_CONTEXT         = 107,
};

/* Windows x64 RUNTIME_FUNCTION (12 bytes). */
struct aotx_runtime_function {
    uint32_t BeginAddress;
    uint32_t EndAddress;
    uint32_t UnwindData;
};
_Static_assert(sizeof(struct aotx_runtime_function) == 12, "RUNTIME_FUNCTION size");

/* Windows x64 EXCEPTION_RECORD (152 bytes). */
struct aotx_exception_record {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
    uint64_t ExceptionRecord;
    uint64_t ExceptionAddress;
    uint32_t NumberParameters;
    uint32_t _pad1c;
    uint64_t ExceptionInformation[15];
};
_Static_assert(sizeof(struct aotx_exception_record) == 152, "EXCEPTION_RECORD size");
_Static_assert(offsetof(struct aotx_exception_record, ExceptionAddress) == 0x10, "ExceptionAddress");
_Static_assert(offsetof(struct aotx_exception_record, NumberParameters) == 0x18, "NumberParameters");
_Static_assert(offsetof(struct aotx_exception_record, ExceptionInformation) == 0x20, "ExceptionInformation");

/* Windows x64 EXCEPTION_POINTERS (16 bytes). */
struct aotx_exception_pointers {
    uint64_t ExceptionRecord;
    uint64_t ContextRecord;
};
_Static_assert(sizeof(struct aotx_exception_pointers) == 16, "EXCEPTION_POINTERS size");

/* Windows x64 CONTEXT (exact Microsoft SDK x64 layout: 1232 bytes, align 16). */
struct aotx_win64_context {
    uint64_t P1Home;               /* 0x000 */
    uint64_t P2Home;               /* 0x008 */
    uint64_t P3Home;               /* 0x010 */
    uint64_t P4Home;               /* 0x018 */
    uint64_t P5Home;               /* 0x020 */
    uint64_t P6Home;               /* 0x028 */
    uint32_t ContextFlags;         /* 0x030 */
    uint32_t MxCsr;                /* 0x034 */
    uint16_t SegCs;                /* 0x038 */
    uint16_t SegDs;                /* 0x03A */
    uint16_t SegEs;                /* 0x03C */
    uint16_t SegFs;                /* 0x03E */
    uint16_t SegGs;                /* 0x040 */
    uint16_t SegSs;                /* 0x042 */
    uint32_t EFlags;               /* 0x044 */
    uint64_t Dr0;                  /* 0x048 */
    uint64_t Dr1;                  /* 0x050 */
    uint64_t Dr2;                  /* 0x058 */
    uint64_t Dr3;                  /* 0x060 */
    uint64_t Dr6;                  /* 0x068 */
    uint64_t Dr7;                  /* 0x070 */
    uint64_t Rax;                  /* 0x078 */
    uint64_t Rcx;                  /* 0x080 */
    uint64_t Rdx;                  /* 0x088 */
    uint64_t Rbx;                  /* 0x090 */
    uint64_t Rsp;                  /* 0x098 */
    uint64_t Rbp;                  /* 0x0A0 */
    uint64_t Rsi;                  /* 0x0A8 */
    uint64_t Rdi;                  /* 0x0B0 */
    uint64_t R8;                   /* 0x0B8 */
    uint64_t R9;                   /* 0x0C0 */
    uint64_t R10;                  /* 0x0C8 */
    uint64_t R11;                  /* 0x0D0 */
    uint64_t R12;                  /* 0x0D8 */
    uint64_t R13;                  /* 0x0E0 */
    uint64_t R14;                  /* 0x0E8 */
    uint64_t R15;                  /* 0x0F0 */
    uint64_t Rip;                  /* 0x0F8 */
    /* XSAVE_FORMAT (0x100..0x2FF, 512 bytes) */
    uint8_t  FltHeader[32];        /* 0x100..0x11F (MxCsr copy at 0x118) */
    uint8_t  FltLegacy[128];       /* 0x120..0x19F */
    _Alignas(16) uint8_t Xmm[16][16]; /* 0x1A0..0x29F */
    uint8_t  FltReserved[96];      /* 0x2A0..0x2FF */
    _Alignas(16) uint8_t VectorRegister[26][16]; /* 0x300..0x49F */
    uint64_t VectorControl;        /* 0x4A0 */
    uint64_t DebugControl;         /* 0x4A8 */
    uint64_t LastBranchToRip;      /* 0x4B0 */
    uint64_t LastBranchFromRip;    /* 0x4B8 */
    uint64_t LastExceptionToRip;   /* 0x4C0 */
    uint64_t LastExceptionFromRip; /* 0x4C8 */
};
_Static_assert(sizeof(struct aotx_win64_context) == 1232, "Windows x64 CONTEXT must be 1232 bytes");
_Static_assert(_Alignof(struct aotx_win64_context) == 16, "Windows x64 CONTEXT align 16");
_Static_assert(offsetof(struct aotx_win64_context, P1Home) == 0x000, "P1Home");
_Static_assert(offsetof(struct aotx_win64_context, P6Home) == 0x028, "P6Home");
_Static_assert(offsetof(struct aotx_win64_context, ContextFlags) == 0x030, "ContextFlags");
_Static_assert(offsetof(struct aotx_win64_context, MxCsr) == 0x034, "MxCsr");
_Static_assert(offsetof(struct aotx_win64_context, EFlags) == 0x044, "EFlags");
_Static_assert(offsetof(struct aotx_win64_context, Rax) == 0x078, "Rax");
_Static_assert(offsetof(struct aotx_win64_context, Rsp) == 0x098, "Rsp");
_Static_assert(offsetof(struct aotx_win64_context, R15) == 0x0F0, "R15");
_Static_assert(offsetof(struct aotx_win64_context, Rip) == 0x0F8, "Rip");
_Static_assert(offsetof(struct aotx_win64_context, Xmm) == 0x1A0, "Xmm0");
_Static_assert(offsetof(struct aotx_win64_context, Xmm[15]) == 0x290, "Xmm15");

/* Windows x64 DISPATCHER_CONTEXT (80 bytes). */
struct aotx_dispatcher_context {
    uint64_t ControlPc;
    uint64_t ImageBase;
    uint64_t FunctionEntry;
    uint64_t EstablisherFrame;
    uint64_t TargetIp;
    uint64_t ContextRecord;
    uint64_t LanguageHandler;
    uint64_t HandlerData;
    uint64_t HistoryTable;
    uint32_t ScopeIndex;
    uint32_t Fill0;
};
_Static_assert(sizeof(struct aotx_dispatcher_context) == 80, "DISPATCHER_CONTEXT size");
_Static_assert(offsetof(struct aotx_dispatcher_context, EstablisherFrame) == 0x18, "EstablisherFrame");
_Static_assert(offsetof(struct aotx_dispatcher_context, HandlerData) == 0x38, "HandlerData");

/* Reverse thunk frame stack (spec/seh_v1.md Section 4, 16B header + 32B frames). */
struct aotx_w3_2_rev_frame {
    uint64_t sentinel_ret_va;   /* +0x00 */
    uint64_t saved_guest_rsp;   /* +0x08 */
    uint64_t callback_guest_va; /* +0x10 */
    uint64_t native_return_sp;  /* +0x18 */
};
_Static_assert(sizeof(struct aotx_w3_2_rev_frame) == 32, "rev frame size");
_Static_assert(offsetof(struct aotx_w3_2_rev_frame, native_return_sp) == 24, "native_return_sp");

struct aotx_w3_2_rev_stack {
    uint32_t depth;
    uint32_t max_depth;
    uint32_t peak_depth;
    uint32_t total_calls;
    struct aotx_w3_2_rev_frame frames[AOTX_W3_2_MAX_REV_DEPTH];
};
_Static_assert(offsetof(struct aotx_w3_2_rev_stack, frames) == 16, "rev frames off");

/* Saved guest call frame on native stack in aotx_w3_2_call_thunk. */
struct aotx_w3_2_thunk_frame {
    uint64_t gpr[16];
    _Alignas(16) uint8_t xmm[16][16];
    uint64_t caller_native_sp;
    uint64_t caller_x23;
    uint64_t caller_x29;
    uint64_t caller_lr;
    uint64_t fpcr;
    uint64_t fpsr;
    uint32_t eflags_x19;
    uint32_t _pad;
};
_Static_assert(offsetof(struct aotx_w3_2_thunk_frame, gpr) == 0, "thunk gpr");
_Static_assert(offsetof(struct aotx_w3_2_thunk_frame, xmm) == 128, "thunk xmm");

/* Reverse callback argument/return marshalling block. */
struct aotx_w3_2_rev_args {
    uint64_t gpr_args[4]; /* +0x00: RCX, RDX, R8, R9 */
    uint64_t arg5;        /* +0x20 */
    uint64_t arg6;        /* +0x28 */
    uint64_t ret_rax;     /* +0x30 */
    uint64_t _pad38;
};
_Static_assert(offsetof(struct aotx_w3_2_rev_args, ret_rax) == 0x30, "rev ret_rax");

/* Transfer descriptor for jumping to a target AOT entry after unwind/redirect. */
struct aotx_w3_2_transfer {
    uint64_t target_arm64_pc;
    uint64_t target_native_sp;
    uint64_t target_x23;
    uint64_t target_lr;
    uint64_t ctx_ptr;
    uint64_t l1_ptr;
    uint64_t arena_base;
    uint64_t eflags_x19;
    uint64_t fpcr_val;
    uint64_t fpsr_val;
    uint64_t pstate_nzcv;
    uint64_t target_x29;
    uint64_t gpr[16];
    _Alignas(16) uint8_t xmm[16][16];
};
_Static_assert(offsetof(struct aotx_w3_2_transfer, target_arm64_pc) == AOTX_W3_2_TR_PC, "TR_PC");
_Static_assert(offsetof(struct aotx_w3_2_transfer, target_native_sp) == AOTX_W3_2_TR_SP, "TR_SP");
_Static_assert(offsetof(struct aotx_w3_2_transfer, target_x23) == AOTX_W3_2_TR_X23, "TR_X23");
_Static_assert(offsetof(struct aotx_w3_2_transfer, target_lr) == AOTX_W3_2_TR_LR, "TR_LR");
_Static_assert(offsetof(struct aotx_w3_2_transfer, ctx_ptr) == AOTX_W3_2_TR_CTX, "TR_CTX");
_Static_assert(offsetof(struct aotx_w3_2_transfer, target_x29) == AOTX_W3_2_TR_X29, "TR_X29");
_Static_assert(offsetof(struct aotx_w3_2_transfer, gpr) == AOTX_W3_2_TR_GPR, "TR_GPR");
_Static_assert(offsetof(struct aotx_w3_2_transfer, xmm) == AOTX_W3_2_TR_XMM, "TR_XMM");

/* L1 cache slot. */
struct aotx_w3_2_l1_slot {
    uint64_t va;
    const void *pc;
};

/* Per-run SEH/VEH telemetry and diagnostics. */
struct aotx_w3_2_stats {
    uint32_t veh_calls;
    uint32_t seh_ehandler_calls;
    uint32_t seh_uhandler_calls;
    uint32_t rtl_unwind_ex_calls;
    uint32_t nt_continue_calls;
    uint32_t raise_exception_calls;
    uint32_t direct_resume_count;
    uint32_t w3_0_n1_x24_recomputed;
    uint32_t w3_0_n1_blocked_fallback;
    uint32_t rip_redirect_count;
    uint32_t stage1_midfunc_fallback;
    uint64_t stage1_target_rip;
    uint32_t rev_boundary_stops;
    uint32_t rev_boundary_exc_code;
    uint32_t peak_exc_depth;
    uint32_t exc_depth_overflow;
    uint32_t unhandled;
    uint32_t unhandled_code;
    uint64_t unhandled_rip;
    uint32_t guest_exited;
    uint32_t guest_exit_code;
    uint32_t native_frames_unwound;
    uint32_t collided_unwinds;
    uint32_t ceiling_rejects;
};

/* Runtime environment initialized once per loaded PE + .aot (single-threaded W3-2). */
struct aotx_w3_2_runtime {
    const struct aotx_aot_view *view;
    struct aotx_thread_context *ctx;
    struct aotx_w3_2_rev_stack *rev_stack;
    struct aotx_w3_2_l1_slot *l1_table;
    const struct aotx_w3_2_l1_slot *fn_by_va;
    size_t fn_count;
    uint8_t *pe_image;
    uint64_t image_base;
    uint64_t image_size;
    uint64_t guest_stack_lo;
    uint64_t guest_stack_hi;
    uint8_t *tramp_stacks_base; /* 8 * 32768 bytes = 262144 bytes */
    size_t tramp_slice_size;
    size_t page_size;
    struct aotx_w3_2_stats stats;
};

/* Public SEH/VEH API (w3_2_seh.c). */
int aotx_w3_2_init(struct aotx_w3_2_runtime *rt, void *altstack_base,
                   size_t altstack_size);
void aotx_w3_2_shutdown(void);
void aotx_w3_2_reset_stats(struct aotx_w3_2_runtime *rt);
void aotx_w3_2_clear_veh(void);
const void *aotx_w3_2_lookup_code(uint64_t va);
uint64_t aotx_w3_2_find_pe_export(const uint8_t *pe_image, uint64_t image_base,
                                  uint64_t image_size, const char *name);

/* Pure .pdata/.xdata validation helper (supports negative cycle/depth>16 tests). */
int aotx_w3_2_validate_unwind_chain(const uint8_t *image, uint64_t image_size,
                                    uint32_t unwind_rva,
                                    uint32_t *chain_depth_out);

/* Virtual unwind one frame according to PE .pdata/.xdata. */
int aotx_w3_2_virtual_unwind(const uint8_t *image, uint64_t image_base,
                             uint64_t image_size, uint64_t stack_lo,
                             uint64_t stack_hi,
                             struct aotx_win64_context *ctx,
                             uint64_t *establisher_out,
                             uint64_t *handler_va_out,
                             uint64_t *handler_data_out,
                             uint32_t *handler_flags_out,
                             const struct aotx_runtime_function **rf_out,
                             int *is_mach_frame_out);

/* Mini-decoder unit test hook (W3-2-F6). */
int aotx_w3_2_decode_mem_for_test(const uint8_t *code, size_t len,
                                  uint8_t *inst_len_out, int *align16_out);

/* Host invoke of guest callback via reverse thunk (returns REV_NORMAL or REV_UNWOUND). */
int aotx_w3_2_invoke_guest_cb(uint64_t cb_guest_va, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              uint64_t *ret_out);

/* VEH registration callable from both host C and WinAPI thunk. */
uint64_t aotx_w3_2_add_veh(uint32_t first, uint64_t handler_va);
uint32_t aotx_w3_2_remove_veh(uint64_t handle);

/* Assembly bridges in w3_2_trampoline.S. */
extern int aotx_w3_2_enter_aot(struct aotx_thread_context *ctx, const void *pc,
                               int64_t *out_sp_delta);
extern void aotx_w3_2_dispatch_slow_trampoline(void);
extern void aotx_w3_2_call_thunk(void);
extern int aotx_w3_2_enter_rev_cb(struct aotx_thread_context *ctx,
                                  const void *cb_pc, uint64_t cb_rsp,
                                  uint64_t sentinel_ret_va,
                                  struct aotx_w3_2_rev_args *io,
                                  uint64_t *native_sp_slot);
extern void aotx_w3_2_rev_sentinel_return(void);
extern void aotx_w3_2_safe_trap_trampoline(void);
extern void aotx_w3_2_resume_fault_pc(const struct aotx_fault_snapshot *snap,
                                      uint64_t saved_x16);
extern void aotx_w3_2_transfer_to_entry(const struct aotx_w3_2_transfer *tr);
extern void aotx_w3_2_abort_to_root(int exit_code);
extern void aotx_w3_2_rev_abort_return(uint64_t native_return_sp);

/* C entrypoints called from w3_2_trampoline.S. */
const void *aotx_w3_2_l1_lookup(struct aotx_thread_context *ctx, uint64_t va);
int aotx_w3_2_thunk_dispatch(struct aotx_thread_context *ctx, uint64_t thunk_va,
                             struct aotx_w3_2_thunk_frame *frame);
void aotx_w3_2_safe_trap_entry(struct aotx_thread_context *ctx, uint32_t depth);
void aotx_w3_2_soft_trap_entry(struct aotx_thread_context *ctx,
                               uint64_t guest_rip, uint32_t reason,
                               uint64_t x24_addr, uint64_t caller_sp,
                               uint64_t caller_x23, uint64_t caller_x29,
                               uint64_t caller_lr);
#endif
#endif
