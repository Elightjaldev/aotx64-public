#ifndef AOTX_W6_2_UNIXLIB_H
#define AOTX_W6_2_UNIXLIB_H

#include <stddef.h>
#include <stdint.h>

#define AOTX_W62_UNIXLIB_ABI_VERSION 1U

typedef int32_t aotx_ntstatus_t;
typedef aotx_ntstatus_t (*aotx_unixlib_entry_t)(void *args);

#define AOTX_NTSTATUS_SUCCESS                ((aotx_ntstatus_t)0x00000000U)
#define AOTX_NTSTATUS_EMULATION_SYSCALL      ((aotx_ntstatus_t)0x40000039U)
#define AOTX_NTSTATUS_UNSUCCESSFUL           ((aotx_ntstatus_t)0xC0000001U)
#define AOTX_NTSTATUS_NOT_IMPLEMENTED        ((aotx_ntstatus_t)0xC0000002U)
#define AOTX_NTSTATUS_ACCESS_VIOLATION       ((aotx_ntstatus_t)0xC0000005U)
#define AOTX_NTSTATUS_INVALID_HANDLE         ((aotx_ntstatus_t)0xC0000008U)
#define AOTX_NTSTATUS_INVALID_PARAMETER      ((aotx_ntstatus_t)0xC000000DU)
#define AOTX_NTSTATUS_NO_MEMORY              ((aotx_ntstatus_t)0xC0000017U)
#define AOTX_NTSTATUS_ILLEGAL_INSTRUCTION    ((aotx_ntstatus_t)0xC000001DU)
#define AOTX_NTSTATUS_ACCESS_DENIED          ((aotx_ntstatus_t)0xC0000022U)
#define AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO ((aotx_ntstatus_t)0xC0000094U)
#define AOTX_NTSTATUS_INTEGER_OVERFLOW       ((aotx_ntstatus_t)0xC0000095U)
#define AOTX_NTSTATUS_BREAKPOINT             ((aotx_ntstatus_t)0x80000003U)

#define AOTX_W62_CTX_AMD64          0x00100000U
#define AOTX_W62_CTX_CONTROL        0x00000001U
#define AOTX_W62_CTX_INTEGER        0x00000002U
#define AOTX_W62_CTX_SEGMENTS       0x00000004U
#define AOTX_W62_CTX_FLOATING_POINT 0x00000008U
#define AOTX_W62_CTX_FULL           (AOTX_W62_CTX_AMD64 | 0x0000000BU)

/* Exact 1232-byte Windows x64 / ARM64EC_NT_CONTEXT overlay. */
struct aotx_w62_win64_ctx {
    uint64_t P1Home, P2Home, P3Home, P4Home, P5Home, P6Home; /* 0x000..0x02F */
    uint32_t ContextFlags, MxCsr;                            /* 0x030..0x037 */
    uint16_t SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;       /* 0x038..0x043 */
    uint32_t EFlags;                                         /* 0x044 */
    uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;                   /* 0x048..0x077 */
    uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;         /* 0x078..0x0B7 */
    uint64_t R8, R9, R10, R11, R12, R13, R14, R15, Rip;      /* 0x0B8..0x0FF */
    uint8_t  FltHeader[24];                                  /* 0x100..0x117 */
    uint32_t FltMxCsr, FltMxCsrMask;                         /* 0x118..0x11F */
    uint8_t  FltLegacy[128];                                 /* 0x120..0x19F */
    _Alignas(16) uint8_t Xmm[16][16];                        /* 0x1A0..0x29F */
    uint8_t  FltReserved[96];                                /* 0x2A0..0x2FF */
    _Alignas(16) uint8_t VectorRegister[26][16];             /* 0x300..0x49F */
    uint64_t VectorControl, DebugControl;                    /* 0x4A0..0x4AF */
    uint64_t LastBranchToRip, LastBranchFromRip;             /* 0x4B0..0x4BF */
    uint64_t LastExceptionToRip, LastExceptionFromRip;       /* 0x4C0..0x4CF */
};

_Static_assert(sizeof(struct aotx_w62_win64_ctx) == 1232, "Win64 CONTEXT == 1232");
_Static_assert(_Alignof(struct aotx_w62_win64_ctx) == 16, "Win64 CONTEXT align 16");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, ContextFlags) == 0x030, "ContextFlags");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, MxCsr) == 0x034, "MxCsr");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, EFlags) == 0x044, "EFlags");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, Rax) == 0x078, "Rax");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, Rsp) == 0x098, "Rsp");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, R15) == 0x0F0, "R15");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, Rip) == 0x0F8, "Rip");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, FltMxCsr) == 0x118, "FltMxCsr");
_Static_assert(offsetof(struct aotx_w62_win64_ctx, Xmm) == 0x1A0, "Xmm");

enum aotx_w62_unix_call {
    AOTX_UC_PROCESS_INIT = 0, AOTX_UC_PROCESS_TERM = 1,
    AOTX_UC_THREAD_INIT  = 2, AOTX_UC_THREAD_TERM  = 3,
    AOTX_UC_REGISTER_MODULE = 4, AOTX_UC_SIMULATE = 5,
    AOTX_UC_FLUSH_ICACHE = 6, AOTX_UC_NOTIFY_DIRTY = 7,
    AOTX_UC_NOTIFY_PROTECT = 8, AOTX_UC_NOTIFY_UNMAP = 9,
    AOTX_UC_NOTIFY_MAP = 10, AOTX_UC_GET_CONTEXT = 11,
    AOTX_UC_SET_CONTEXT = 12, AOTX_UC_RESET_CONSISTENT = 13,
    AOTX_UC_GET_TELEMETRY = 14, AOTX_UC_ENTER_ARENA_X64 = 15,
    AOTX_UC_WOW64 = 16, AOTX_UC_COUNT = 17
};

#define AOTX_W62_INIT_ALLOW_ARENA_FALLBACK (1ULL << 0)
#define AOTX_SIM_FLAG_NO_AOT               (1U << 0)

enum aotx_w62_sim_stop {
    AOTX_SIM_STOP_RETURN = 0, AOTX_SIM_STOP_CALL_EC = 1,
    AOTX_SIM_STOP_EXCEPTION = 2, AOTX_SIM_STOP_STEP_LIMIT = 3,
    AOTX_SIM_STOP_UNSUPPORTED = 4, AOTX_SIM_STOP_ERROR = 5
};

struct aotx_uc_process_init_args {
    uint64_t reserve_at, flags;
    uint64_t hodll64_path_ptr, module_aot_map_ptr, telemetry_path_ptr;
    uint64_t guest_arena_base;
    uint32_t hodll64_version, unixlib_abi_version;
};

struct aotx_uc_process_term_args {
    uint32_t flush_telemetry, maps_scan_ok, aotx_wx_count, total_wx_count;
};

struct aotx_uc_thread_init_args {
    uint64_t teb, cpu_area;
    uint32_t jit_slots, _pad;
    uint64_t thread_ctx_ptr;
};

struct aotx_uc_thread_term_args {
    uint64_t teb;
    uint32_t exit_code, flush_telemetry;
};

struct aotx_uc_register_module_args {
    uint64_t image_base, image_size, module_path_ptr, aot_path_ptr;
    int32_t  mode;
    uint32_t fn_count;
};

struct aotx_uc_simulate_args {
    uint64_t win_ctx_ptr, stop_rip, max_steps, ec_code_bitmap;
    uint32_t flags, stop_reason;
    aotx_ntstatus_t ntstatus;
    uint32_t aot_hits_delta;
    uint64_t fault_va, target_ec_va, executed_steps, stage1_delta;
};

struct aotx_uc_mem_args {
    uint64_t addr, size;
    uint32_t prot_or_flags, old_prot;
    uint64_t patch_ptr;
};

struct aotx_uc_map_args {
    uint64_t base, size, image_path_ptr;
    uint32_t alloc_type, protect;
    int32_t  mode;
    uint32_t _pad;
};

struct aotx_uc_context_args {
    uint64_t win_ctx_ptr, teb;
    uint32_t context_flags, _pad;
};

struct aotx_uc_reset_args {
    uint64_t exception_record_ptr, win_ctx_ptr;
    uint32_t handled, _pad;
};

struct aotx_w62_telemetry {
    uint32_t btcpu_process_init_ok, hodll64_loaded, hodll64_version, maps_scan_ok;
    uint32_t aotx_wx_count, aotx_rwxp_count, total_wx_count, total_rwxp_count;
    uint32_t total_rwxs_count, registered_modules, aot_modules, jit_bank_switches; /* former padding */
    uint64_t btcpu_thread_init_calls, btcpu_thread_term_calls, btcpu_simulate_calls;
    uint64_t aot_hits, stage1_fallback_entries, stage1_steps, ec_exit_calls;
    uint64_t flush_icache_calls, notify_dirty_calls, notify_protect_calls;
    uint64_t notify_unmap_calls, rwx_reject_count, l1_hits, l1_misses;
    uint64_t jit_hits, jit_blocks_compiled;
    char     rwxp_maps_diag[768];
};

struct aotx_uc_telemetry_args {
    uint64_t out_ptr, write_json_path_ptr;
    uint32_t do_maps_scan, process_exit;
};

struct aotx_uc_arena_enter_args {
    uint64_t target_rip, win_ctx_ptr;
    int32_t  rc;
    uint32_t _pad;
};

#endif
