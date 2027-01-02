/* Wine 11.x ARM64EC HODLL64 PE bridge (aotx64ec.dll -> aotx64ec.so).
 * Linked with -nostdlib -lmingwex -lntdll so its ONLY PE import is ntdll.dll
 * (required because Wine ntdll loads HODLL64 BEFORE kernel32.dll). */
#include "w6_2_unixlib.h"
#include <stddef.h>
#include <stdint.h>

#ifdef W62_DLL_HOST_TEST
#define WINAPI
#else
#define WINAPI __stdcall
#endif
#define DLL_PROCESS_ATTACH 1U
#define DLL_PROCESS_DETACH 0U
#define MEM_COMMIT         0x00001000U
#define MEM_RESERVE        0x00002000U
#define MEM_RELEASE        0x00008000U
#define PAGE_NOACCESS      0x00000001U
#define PAGE_READWRITE     0x00000004U
#define PAGE_EXECUTE_READ  0x00000020U
#define PAGE_GUARD         0x00000100U
#define MEMORY_WINE_LOAD_UNIX_LIB_BY_NAME 1002U
#define NT_CURRENT_PROCESS ((void *)(intptr_t)-1)

typedef int32_t   NTSTATUS;
typedef uint32_t  ULONG, DWORD;
typedef uint16_t  USHORT, WCHAR;
typedef uint8_t   BOOLEAN;
typedef int32_t   BOOL;
typedef void     *HANDLE, *HINSTANCE, *HMODULE;
typedef size_t    SIZE_T;
typedef uintptr_t ULONG_PTR;

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } W62_UNICODE_STRING;
typedef struct {
    uint32_t ExceptionCode, ExceptionFlags;
    void    *ExceptionRecord, *ExceptionAddress;
    uint32_t NumberParameters, _pad;
    uint64_t ExceptionInformation[15];
} W62_EXCEPTION_RECORD;
typedef struct {
    uint16_t ProcessorArchitecture, ProcessorLevel, ProcessorRevision, MaximumProcessors;
    uint32_t ProcessorFeatureBits;
} W62_SYSTEM_CPU_INFO;

typedef struct {
    void  *BaseAddress;
    void  *AllocationBase;
    DWORD  AllocationProtect;
    USHORT PartitionId, _pad0;
    SIZE_T RegionSize;
    DWORD  State, Protect, Type, _pad1;
} W62_MEMORY_BASIC_INFORMATION;
_Static_assert(sizeof(W62_MEMORY_BASIC_INFORMATION) == 48, "Win64 MEMORY_BASIC_INFORMATION");

/* Exact Wine CHPE_V2_CPU_AREA_INFO (include/winternl.h, TEB+0x1788). */
typedef struct {
    uint8_t  InSimulation, InSyscallCallback, _pad02[6];
    uint64_t EmulatorStackBase, EmulatorStackLimit;
    struct aotx_w62_win64_ctx *ContextAmd64;
    uint32_t *SuspendDoorbell;
    uint64_t LoadingModuleModflag;
    void    *EmulatorData[4];
    uint64_t EmulatorDataInline;
} W62_CHPE_CPU_AREA;

_Static_assert(offsetof(W62_CHPE_CPU_AREA, EmulatorStackBase) == 0x08, "EmulatorStackBase");
_Static_assert(offsetof(W62_CHPE_CPU_AREA, ContextAmd64) == 0x18, "ContextAmd64");
_Static_assert(offsetof(W62_CHPE_CPU_AREA, SuspendDoorbell) == 0x20, "SuspendDoorbell");

extern NTSTATUS WINAPI LdrGetDllHandle(const WCHAR *, ULONG *, const W62_UNICODE_STRING *, HMODULE *);
extern void    *WINAPI RtlFindExportedRoutineByName(HMODULE, const char *);
extern NTSTATUS WINAPI LdrDisableThreadCalloutsForDll(HMODULE);
extern NTSTATUS WINAPI NtQueryVirtualMemory(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
extern NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
extern NTSTATUS WINAPI NtProtectVirtualMemory(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
extern NTSTATUS WINAPI NtFreeVirtualMemory(HANDLE, void **, SIZE_T *, ULONG);
extern NTSTATUS WINAPI NtContinue(struct aotx_w62_win64_ctx *, BOOLEAN);
extern NTSTATUS WINAPI NtRaiseException(W62_EXCEPTION_RECORD *, struct aotx_w62_win64_ctx *, BOOL);
extern NTSTATUS WINAPI NtTerminateProcess(HANDLE, NTSTATUS);

__attribute__((used)) void *w62_unix_disp __asm__("w62_unix_disp") = NULL;
static uint64_t g_unix_handle = 0;
static uint8_t *g_x64_ret_page = NULL;

#ifdef W62_DLL_HOST_TEST
extern uint8_t *w62_test_teb(void);
extern NTSTATUS w62_test_unix_call(uint64_t h, uint32_t c, void *a);
static inline uint8_t *w62_teb(void) { return w62_test_teb(); }
static inline NTSTATUS w62_unix_call_raw(uint64_t h, uint32_t c, void *a) { return w62_test_unix_call(h, c, a); }
uint64_t w62_test_get_unix_handle(void) { return g_unix_handle; }
void *w62_test_get_ret_page(void) { return g_x64_ret_page; }
void w62_test_reset_dll_state(void) { g_unix_handle = 0; g_x64_ret_page = NULL; w62_unix_disp = NULL; }
static inline uint8_t *w62_peb(void) { return *(uint8_t *const *)(w62_teb() + 0x60u); }
#else
extern uint8_t *WINAPI RtlGetCurrentPeb(void);
extern NTSTATUS WINAPI NtQueryInformationThread(HANDLE, ULONG, void *, ULONG, ULONG *);
static inline uint8_t *w62_peb(void) { return RtlGetCurrentPeb(); }

/* Wine/Bionic: use the native TLS identity only as a key, never as a TEB.
 * Populate once at ThreadInit. The raw entry stubs cannot call ntdll or use
 * the guest stack before saving the mapped registers. */
struct w62_teb_slot { uintptr_t key; uint8_t *teb; };
static struct w62_teb_slot w62_tebs[256] __asm__("w62_tebs") __attribute__((used));
_Static_assert(sizeof(struct w62_teb_slot) == 16, "W62_AREA stride");
/* Direct-mapped hints contain only stable addresses in w62_tebs. An
 * acquire tag check covers both thread termination and slot reuse. Hash
 * collisions must never silently select another thread's CPU area. */
static struct w62_teb_slot *w62_teb_hint[4096] __asm__("w62_teb_hint") __attribute__((used));
static inline unsigned w62_tid_hash(uintptr_t key) {
    return ((key >> 12) ^ (key >> 24)) & 4095;
}
static struct w62_teb_slot *w62_teb_slot(int create) {
    uintptr_t key;
    __asm__("mrs %0, tpidr_el0" : "=r"(key));
    if (!key) return NULL;
    struct w62_teb_slot **hint = &w62_teb_hint[w62_tid_hash(key)];
    struct w62_teb_slot *cached = __atomic_load_n(hint, __ATOMIC_ACQUIRE);
    if (cached && __atomic_load_n(&cached->key, __ATOMIC_ACQUIRE) == key) return cached;
    struct w62_teb_slot *empty = NULL;
    for (unsigned i = 0; i < 256; ++i) {
        struct w62_teb_slot *slot = &w62_tebs[((key >> 12) + i) & 255];
        uintptr_t tag = __atomic_load_n(&slot->key, __ATOMIC_ACQUIRE);
        if (tag == key) { __atomic_store_n(hint,slot,__ATOMIC_RELEASE); return slot; }
        if (!tag && !empty) empty = slot;
    }
    if (!create || !empty) return NULL;
    struct { NTSTATUS status; void *teb; uintptr_t pid, tid, affinity; int priority, base; } info;
    if (NtQueryInformationThread((HANDLE)(intptr_t)-2, 0, &info, sizeof(info), NULL) || !info.teb) return NULL;
    for (unsigned i = 0; i < 256; ++i) {
        struct w62_teb_slot *slot = &w62_tebs[((key >> 12) + i) & 255];
        uintptr_t zero = 0;
        if (__atomic_compare_exchange_n(&slot->key, &zero, UINTPTR_MAX, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            slot->teb = info.teb;
            __atomic_store_n(&slot->key, key, __ATOMIC_RELEASE);
            __atomic_store_n(hint,slot,__ATOMIC_RELEASE);
            return slot;
        }
    }
    return NULL;
}
static inline uint8_t *w62_teb(void) {
    struct w62_teb_slot *slot = w62_teb_slot(0);
    return slot ? slot->teb : NULL;
}
#endif
static inline W62_CHPE_CPU_AREA *w62_cpu_area(void) {
    uint8_t *teb = w62_teb();
    return teb ? *(W62_CHPE_CPU_AREA *const *)(teb + 0x1788u) : NULL;
}
#ifndef W62_DLL_HOST_TEST
static inline uint64_t w62_ec_bitmap(void) { uint8_t *p = w62_peb(); return p ? *(const uint64_t *)(p + 0x368u) : 0ULL; }
#endif
static void w62_zero(void *dst, size_t n) { uint8_t *p = dst; while (n--) *p++ = 0; }

#ifndef W62_DLL_HOST_TEST
/* Direct native ARM64 unixcall trampoline (bypasses ARM64EC icall check). */
static NTSTATUS __attribute__((naked)) w62_unix_call_raw(uint64_t h __attribute__((unused)),
                                                         uint32_t c __attribute__((unused)),
                                                         void *a __attribute__((unused))) {
    __asm__(
        ".seh_proc \"#w62_unix_call_raw\"\n\t.seh_endprologue\n\t"
        "adrp x16, w62_unix_disp\n\tldr x16, [x16, :lo12:w62_unix_disp]\n\t"
        "cbz x16, 1f\n\tbr x16\n1:\n\t"
        "mov w0, #0x0002\n\tmovk w0, #0xc000, lsl #16\n\tret\n\t.seh_endproc\n\t"
    );
}
#endif

static NTSTATUS w62_uc(uint32_t code, void *args) {
    return (g_unix_handle && w62_unix_disp) ? w62_unix_call_raw(g_unix_handle, code, args)
                                            : AOTX_NTSTATUS_NOT_IMPLEMENTED;
}

static void w62_dos_to_unix_path(const W62_UNICODE_STRING *us, char *out, size_t cap) {
    if (!cap) return;
    out[0] = '\0';
    if (!us || !us->Buffer || !us->Length) return;
    size_t wlen = us->Length / 2u, i = 0, o = 0;
    const WCHAR *w = us->Buffer;
    if (wlen >= 4u && w[0] == '\\' && w[1] == '?' && w[2] == '?' && w[3] == '\\') i = 4u;
    if (i + 2u < wlen && (w[i] == 'Z' || w[i] == 'z') && w[i + 1u] == ':' &&
        (w[i + 2u] == '\\' || w[i + 2u] == '/')) i += 2u;
    for (; i < wlen && o + 1u < cap; ++i) {
        if (w[i] == '\\') out[o++] = '/';
        else if (w[i] < 128u) out[o++] = (char)w[i];
        else { out[0] = '\0'; return; }
    }
    out[o] = '\0';
}

/* ARM64 FPCR/FPSR <-> x64 MXCSR translation across ARM64EC boundaries.
 * FPCR: RMode[23:22] (00=RN,01=RP,10=RM,11=RZ), FZ[24], DN[25],
 *       trap enables IOE[8],DZE[9],OFE[10],UFE[11],IXE[12],IDE[15].
 * FPSR: IOC[0],DZC[1],OFC[2],UFC[3],IXC[4],IDC[7], QC[27].
 * MXCSR: IE[0],DE[1],ZE[2],OE[3],UE[4],PE[5], DAZ[6],
 *        IM[7],DM[8],ZM[9],OM[10],UM[11],PM[12],
 *        RC[14:13] (00=RN,01=RM,10=RP,11=RZ), FTZ[15]. */
static inline __attribute__((unused)) uint32_t w62_fpcr_fpsr_to_mxcsr(uint64_t fpcr, uint64_t fpsr) {
    uint32_t mx = 0u;
    mx |= (uint32_t)(fpsr & 1u);
    mx |= (uint32_t)(((fpsr >> 7) & 1u) << 1);
    mx |= (uint32_t)(((fpsr >> 1) & 0xfu) << 2);
    if (fpcr & (1ULL << 24)) mx |= (1u << 6) | (1u << 15);
    if (!(fpcr & (1ULL << 8)))  mx |= (1u << 7);
    if (!(fpcr & (1ULL << 15))) mx |= (1u << 8);
    if (!(fpcr & (1ULL << 9)))  mx |= (1u << 9);
    if (!(fpcr & (1ULL << 10))) mx |= (1u << 10);
    if (!(fpcr & (1ULL << 11))) mx |= (1u << 11);
    if (!(fpcr & (1ULL << 12))) mx |= (1u << 12);
    uint32_t rm0 = (uint32_t)((fpcr >> 22) & 1u);
    uint32_t rm1 = (uint32_t)((fpcr >> 23) & 1u);
    mx |= (((rm0 << 1) | rm1) << 13);
    return mx;
}
static inline __attribute__((unused)) uint64_t w62_mxcsr_to_fpcr(uint32_t mxcsr, uint64_t cur_fpcr) {
    uint64_t fpcr = cur_fpcr & ~((3ULL << 22) | (1ULL << 24));
    uint32_t rc0 = (mxcsr >> 13) & 1u;
    uint32_t rc1 = (mxcsr >> 14) & 1u;
    fpcr |= ((uint64_t)((rc0 << 1) | rc1) << 22);
    if (mxcsr & ((1u << 15) | (1u << 6))) fpcr |= (1ULL << 24);
    return fpcr;
}
static inline __attribute__((unused)) uint64_t w62_mxcsr_to_fpsr(uint32_t mxcsr, uint64_t cur_fpsr) {
    uint64_t fpsr = cur_fpsr & ~0x9fULL;
    fpsr |= (uint64_t)(mxcsr & 1u);
    fpsr |= (uint64_t)(((mxcsr >> 2) & 0xfu) << 1);
    fpsr |= (uint64_t)(((mxcsr >> 1) & 1u) << 7);
    return fpsr;
}
static inline __attribute__((unused)) uint32_t w62_ec_read_doorbell(const uint32_t *doorbell) {
    return doorbell ? __atomic_load_n(doorbell, __ATOMIC_ACQUIRE) : 0u;
}
static inline __attribute__((unused)) int w62_ec_target_safe(uint64_t target) {
    return target >= 0x10000ULL && target <= 0x00007fffffffffffULL && (target & 3ULL) == 0ULL;
}
static inline __attribute__((unused)) void w62_ec_calc_entry_frame(uint64_t guest_rsp, uint64_t ret_page,
                                           uint64_t *call_sp_out, uint64_t *call_x4_out,
                                           uint64_t *call_lr_out) {
    uint64_t call_sp, call_lr;
    if (guest_rsp & 8ULL) {
        call_lr = *(const uint64_t *)(uintptr_t)guest_rsp;
        call_sp = guest_rsp + 8ULL;
    } else {
        call_lr = ret_page;
        call_sp = guest_rsp;
    }
    *call_sp_out = call_sp;
    *call_x4_out = call_sp;
    *call_lr_out = call_lr;
}

#ifndef W62_DLL_HOST_TEST
/* Shared asm macros + raw DATA transition stubs exported without x64 redirection. */
__asm__(
    ".text\n\t.p2align 2\n\t"
    /* x10-x12, x15 and x17 are not guest registers. Return CPU area in x15. */
    ".macro W62_AREA\n\t"
    "  mrs x10, tpidr_el0\n\teor x11, x10, x10, lsr #12\n\tubfx x11, x11, #12, #12\n\t"
    "  adrp x15, w62_teb_hint\n\tadd x15, x15, :lo12:w62_teb_hint\n\t"
    "  add x15, x15, x11, lsl #3\n\tldar x15, [x15]\n\tcbz x15, 3f\n\t"
    "  ldar x17, [x15]\n\tcmp x17, x10\n\tb.eq 4f\n"
    /* Cold collision recovery only, no calls or stack spill. */
    "3: ubfx x11, x10, #12, #8\n\tadd x12, x11, #256\n\t"
    "  adrp x15, w62_tebs\n\tadd x15, x15, :lo12:w62_tebs\n"
    "1: and x17, x11, #255\n\tadd x17, x15, x17, lsl #4\n\tldar x17, [x17]\n\t"
    "  cmp x17, x10\n\tb.eq 2f\n\tadd x11, x11, #1\n\tcmp x11, x12\n\tb.lo 1b\n\t"
    "  brk #0\n" /* no successful ThreadInit */
    "2: and x11, x11, #255\n\tadd x15, x15, x11, lsl #4\n4: ldr x15, [x15, #8]\n\t"
    "  ldr x15, [x15, #0x1788]\n\t.endm\n\t"
    ".macro W62_XMM op\n\t"
    "  \\op q0,  q1,  [x17, #0x1a0]\n\t\\op q2,  q3,  [x17, #0x1c0]\n\t"
    "  \\op q4,  q5,  [x17, #0x1e0]\n\t\\op q6,  q7,  [x17, #0x200]\n\t"
    "  \\op q8,  q9,  [x17, #0x220]\n\t\\op q10, q11, [x17, #0x240]\n\t"
    "  \\op q12, q13, [x17, #0x260]\n\t\\op q14, q15, [x17, #0x280]\n\t"
    ".endm\n\t"
    /* Translate ARM64 FPCR/FPSR -> x64 MXCSR using x10-x12, x16 (preserves x15, x17, x18). */
    ".macro W62_SAVE_MXCSR\n\t"
    "  mrs x10, fpcr\n\tmrs x11, fpsr\n\t"
    "  and w16, w11, #1\n\t"
    "  ubfx w12, w11, #7, #1\n\torr w16, w16, w12, lsl #1\n\t"
    "  ubfx w12, w11, #1, #4\n\torr w16, w16, w12, lsl #2\n\t"
    "  tst x10, #(1 << 24)\n\tmov w12, #0x8040\n\tcsel w12, w12, wzr, ne\n\torr w16, w16, w12\n\t"
    "  mov w12, #0x1f80\n\t"
    "  ubfx w11, w10, #8, #1\n\tbic w12, w12, w11, lsl #7\n\t"
    "  ubfx w11, w10, #15, #1\n\tbic w12, w12, w11, lsl #8\n\t"
    "  ubfx w11, w10, #9, #4\n\tbic w12, w12, w11, lsl #9\n\t"
    "  orr w16, w16, w12\n\t"
    "  ubfx w11, w10, #22, #1\n\tubfx w12, w10, #23, #1\n\t"
    "  orr w16, w16, w11, lsl #14\n\torr w16, w16, w12, lsl #13\n\t"
    "  str w16, [x17, #0x34]\n\tstr w16, [x17, #0x118]\n\t"
    ".endm\n\t"
    /* Restore FPCR (RMode/FZ only, never enabling traps) & FPSR sticky bits using x10, x11, x15. */
    ".macro W62_RESTORE_FP\n\t"
    "  ldr w10, [x17, #0x118]\n\tcbnz w10, 9f\n\tldr w10, [x17, #0x34]\n"
    "9: mrs x11, fpcr\n\tbic x11, x11, #0x01c00000\n\t"
    "  ubfx w15, w10, #13, #1\n\torr x11, x11, x15, lsl #23\n\t"
    "  ubfx w15, w10, #14, #1\n\torr x11, x11, x15, lsl #22\n\t"
    "  mov w15, #0x8040\n\ttst w10, w15\n\t"
    "  mov x15, #0x01000000\n\tcsel x15, x15, xzr, ne\n\torr x11, x11, x15\n\t"
    "  msr fpcr, x11\n\t"
    "  mrs x11, fpsr\n\tmov x15, #0x9f\n\tbic x11, x11, x15\n\t"
    "  and w15, w10, #1\n\torr x11, x11, x15\n\t"
    "  ubfx w15, w10, #2, #4\n\torr x11, x11, x15, lsl #1\n\t"
    "  ubfx w15, w10, #1, #1\n\torr x11, x11, x15, lsl #7\n\t"
    "  msr fpsr, x11\n\t"
    ".endm\n\t"

    ".globl ExitToX64\nExitToX64:\n\t"
    "  mov x16, sp\n\tsub x16, x16, #8\n\tstr x30, [x16]\n\tb .Lw62_save_enter\n\t"

    ".globl RetToEntryThunk\nRetToEntryThunk:\n\t"
    "  mov x9, x30\n\tmov x16, sp\n\tb .Lw62_save_enter\n\t"

    ".globl DispatchJump\nDispatchJump:\n\t"
    "  mov x16, sp\n"
    ".Lw62_save_enter:\n\t"
    "  W62_AREA\n\tldr x17, [x15, #0x18]\n\t"
    "  stp x8,  x0,  [x17, #0x78]\n\tstp x1,  x27, [x17, #0x88]\n\t"
    "  stp x16, x29, [x17, #0x98]\n\tstp x25, x26, [x17, #0xa8]\n\t"
    "  stp x2,  x3,  [x17, #0xb8]\n\tstp x4,  x5,  [x17, #0xc8]\n\t"
    "  stp x19, x20, [x17, #0xd8]\n\tstp x21, x22, [x17, #0xe8]\n\t"
    "  str x9,       [x17, #0xf8]\n\tW62_XMM stp\n\t"
    "  mov w16, #0x0202\n\tstr w16, [x17, #0x44]\n\t"
    "  W62_SAVE_MXCSR\n\tb .Lw62_have_area\n"

    ".globl BeginSimulation\nBeginSimulation:\n\t"
    "  W62_AREA\n.Lw62_have_area:\n\tmov x0, x15\n\tmov w1, #1\n\tstrb w1, [x0, #0]\n\t"
    "  ldr x1, [x0, #0x08]\n\tand x1, x1, #-16\n\tmov sp, x1\n\t"
    "  mov x29, xzr\n\tmov x30, xzr\n\tb \"#w62_sim_driver\"\n\t"
);

static void __attribute__((naked, noreturn))
w62_leave_to_exit_thunk(W62_CHPE_CPU_AREA *a __attribute__((unused)),
                        uint64_t target __attribute__((unused))) {
    __asm__(
        ".seh_proc \"#w62_leave_to_exit_thunk\"\n\t.seh_endprologue\n\t"
        "strb wzr, [x0, #0]\n\tldr x17, [x0, #0x18]\n\tmov x16, x1\n\t"
        "W62_RESTORE_FP\n\t"
        "W62_XMM ldp\n\tldr x12, [x17, #0x98]\n\tmov sp, x12\n\t"
        "ldp x8,  x0,  [x17, #0x78]\n\tldp x1,  x27, [x17, #0x88]\n\t"
        "ldr x29,      [x17, #0xa0]\n\tldp x25, x26, [x17, #0xa8]\n\t"
        "ldp x2,  x3,  [x17, #0xb8]\n\tldp x4,  x5,  [x17, #0xc8]\n\t"
        "ldp x19, x20, [x17, #0xd8]\n\tldp x21, x22, [x17, #0xe8]\n\t"
        "br x16\n\t.seh_endproc\n\t"
    );
}

static void __attribute__((naked, noreturn))
w62_leave_to_entry_thunk(W62_CHPE_CPU_AREA *a __attribute__((unused)),
                         uint64_t target __attribute__((unused)),
                         uint64_t entry_thunk __attribute__((unused)),
                         uint64_t call_sp __attribute__((unused)),
                         uint64_t call_x4 __attribute__((unused)),
                         uint64_t call_lr __attribute__((unused))) {
    __asm__(
        ".seh_proc \"#w62_leave_to_entry_thunk\"\n\t.seh_endprologue\n\t"
        "strb wzr, [x0, #0]\n\tldr x17, [x0, #0x18]\n\t"
        "mov x9, x1\n\tmov x16, x2\n\tmov sp, x3\n\tmov x12, x4\n\tmov x30, x5\n\t"
        "W62_RESTORE_FP\n\t"
        "W62_XMM ldp\n\t"
        "ldp x8,  x0,  [x17, #0x78]\n\tldp x1,  x27, [x17, #0x88]\n\t"
        "ldr x29,      [x17, #0xa0]\n\tldp x25, x26, [x17, #0xa8]\n\t"
        "ldp x2,  x3,  [x17, #0xb8]\n\tldr x5,       [x17, #0xd0]\n\t"
        "ldp x19, x20, [x17, #0xd8]\n\tldp x21, x22, [x17, #0xe8]\n\t"
        "mov x4, x12\n\tbr x16\n\t.seh_endproc\n\t"
    );
}

static void __attribute__((used, noreturn)) w62_sim_driver(W62_CHPE_CPU_AREA *area) {
    struct aotx_w62_win64_ctx *ctx = area->ContextAmd64;
    uint64_t ec_bm = w62_ec_bitmap();
    ctx->ContextFlags = AOTX_W62_CTX_FULL;

    for (;;) {
        if (w62_ec_read_doorbell(area->SuspendDoorbell)) {
            area->InSimulation = 0;
            NtContinue(ctx, 0);
        }
        struct aotx_uc_simulate_args args;
        w62_zero(&args, sizeof(args));
        args.win_ctx_ptr = (uint64_t)(uintptr_t)ctx;
        args.max_steps = 10000000ULL;
        args.ec_code_bitmap = ec_bm;

        NTSTATUS st = w62_uc(AOTX_UC_SIMULATE, &args);
        if (st == AOTX_NTSTATUS_SUCCESS && args.stop_reason == AOTX_SIM_STOP_STEP_LIMIT)
            continue;
        if (st == AOTX_NTSTATUS_SUCCESS && args.stop_reason == AOTX_SIM_STOP_CALL_EC) {
            uint64_t target = args.target_ec_va;
            if (!w62_ec_target_safe(target)) {
                args.ntstatus = AOTX_NTSTATUS_ACCESS_VIOLATION;
                args.fault_va = target;
            } else {
                int can_read_prev = 1;
                if ((target & 0xfffULL) == 0ULL) {
                    W62_MEMORY_BASIC_INFORMATION mbi;
                    w62_zero(&mbi, sizeof(mbi));
                    if (NtQueryVirtualMemory(NT_CURRENT_PROCESS, (const void *)(uintptr_t)(target - 4ULL),
                                             0u, &mbi, sizeof(mbi), NULL) != AOTX_NTSTATUS_SUCCESS ||
                        mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
                        can_read_prev = 0;
                    }
                }
                if (!can_read_prev)
                    w62_leave_to_exit_thunk(area, target);
                int32_t prev = *(const int32_t *)(uintptr_t)(target - 4ULL);
                if ((uint32_t)prev == 0xd63f0200U || (prev & 3) != 1)
                    w62_leave_to_exit_thunk(area, target);
                uint64_t entry_thunk = target + (uint64_t)(int64_t)(prev & ~3);
                uint64_t call_sp, call_x4, call_lr;
                w62_ec_calc_entry_frame(ctx->Rsp, (uint64_t)(uintptr_t)g_x64_ret_page,
                                        &call_sp, &call_x4, &call_lr);
                w62_leave_to_entry_thunk(area, target, entry_thunk, call_sp, call_x4, call_lr);
            }
        }
        area->InSimulation = 0;
        W62_EXCEPTION_RECORD rec;
        w62_zero(&rec, sizeof(rec));
        rec.ExceptionCode = (uint32_t)(args.ntstatus ? args.ntstatus
                                                     : (st ? st : AOTX_NTSTATUS_ILLEGAL_INSTRUCTION));
        rec.ExceptionAddress = (void *)(uintptr_t)ctx->Rip;
        if (rec.ExceptionCode == (uint32_t)AOTX_NTSTATUS_ACCESS_VIOLATION) {
            rec.NumberParameters = 2;
            rec.ExceptionInformation[1] = args.fault_va;
        }
        NtRaiseException(&rec, ctx, 1);
        NtTerminateProcess(NT_CURRENT_PROCESS, (NTSTATUS)rec.ExceptionCode);
    }
}
#endif

static void w62_register_main_exe(void) {
    uint8_t *peb = w62_peb();
    if (!peb) return;
    uint64_t base = *(const uint64_t *)(peb + 0x10u);
    if (!base) return;
    const uint8_t *hdr = (const uint8_t *)(uintptr_t)base;
    if (hdr[0] != 'M' || hdr[1] != 'Z') return;
    uint32_t nt = *(const uint32_t *)(hdr + 60);
    if (nt > 0x1000u || hdr[nt] != 'P' || hdr[nt + 1] != 'E') return;
    uint32_t imgsz = *(const uint32_t *)(hdr + nt + 24 + 56);
    if (!imgsz) return;
    char unix_path[512];
    unix_path[0] = '\0';
    uint8_t *params = *(uint8_t *const *)(peb + 0x20u);
    if (params) w62_dos_to_unix_path((const W62_UNICODE_STRING *)(params + 0x60u), unix_path, sizeof(unix_path));
    struct aotx_uc_register_module_args reg;
    w62_zero(&reg, sizeof(reg));
    reg.image_base = base;
    reg.image_size = imgsz;
    reg.module_path_ptr = unix_path[0] ? (uint64_t)(uintptr_t)unix_path : 0ULL;
    (void)w62_uc(AOTX_UC_REGISTER_MODULE, &reg);
}

/* ---- Wine 11.x ARM64EC xtajit64 exports ---- */

NTSTATUS WINAPI ProcessInit(void) {
    if (g_unix_handle) return AOTX_NTSTATUS_SUCCESS;
    static WCHAR ntdll_buf[] = {'n','t','d','l','l','.','d','l','l',0};
    W62_UNICODE_STRING ntdll_us = { sizeof(ntdll_buf) - 2u, sizeof(ntdll_buf), ntdll_buf };
    HMODULE ntdll = NULL;
    NTSTATUS st = LdrGetDllHandle(NULL, NULL, &ntdll_us, &ntdll);
    if (st != AOTX_NTSTATUS_SUCCESS || !ntdll) return st ? st : AOTX_NTSTATUS_UNSUCCESSFUL;

    /* Prefer raw ARM64 unix dispatcher (__wine_unix_call_dispatcher_arm64ec on Wine ARM64EC). */
    void **p_disp = (void **)RtlFindExportedRoutineByName(ntdll, "__wine_unix_call_dispatcher_arm64ec");
    if (!p_disp || !*p_disp)
        p_disp = (void **)RtlFindExportedRoutineByName(ntdll, "__wine_unix_call_dispatcher");
    if (!p_disp || !*p_disp) return AOTX_NTSTATUS_NOT_IMPLEMENTED;
    w62_unix_disp = *p_disp;

    static WCHAR mod_buf[] = {'a','o','t','x','6','4','e','c','.','s','o',0};
    W62_UNICODE_STRING mod_us = { sizeof(mod_buf) - 2u, sizeof(mod_buf), mod_buf };
    uint64_t res[2] = {0, 0};
    st = NtQueryVirtualMemory(NT_CURRENT_PROCESS, &mod_us,
                              MEMORY_WINE_LOAD_UNIX_LIB_BY_NAME, res, sizeof(res), NULL);
    if (st != AOTX_NTSTATUS_SUCCESS || !res[1]) return st ? st : AOTX_NTSTATUS_UNSUCCESSFUL;
    uint64_t handle = res[1];

    void *stub = NULL;
    SIZE_T stub_sz = 0x1000u;
    st = NtAllocateVirtualMemory(NT_CURRENT_PROCESS, &stub, 0, &stub_sz,
                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (st != AOTX_NTSTATUS_SUCCESS || !stub) return st ? st : AOTX_NTSTATUS_NO_MEMORY;
    *(uint8_t *)stub = 0xC3u;
    ULONG old_p = 0;
    st = NtProtectVirtualMemory(NT_CURRENT_PROCESS, &stub, &stub_sz, PAGE_EXECUTE_READ, &old_p);
    if (st != AOTX_NTSTATUS_SUCCESS) {
        SIZE_T free_sz = 0;
        NtFreeVirtualMemory(NT_CURRENT_PROCESS, &stub, &free_sz, MEM_RELEASE);
        return st;
    }

    struct aotx_uc_process_init_args init;
    w62_zero(&init, sizeof(init));
    init.flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK;
    st = w62_unix_call_raw(handle, AOTX_UC_PROCESS_INIT, &init);
    if (st != AOTX_NTSTATUS_SUCCESS) {
        SIZE_T free_sz = 0;
        NtFreeVirtualMemory(NT_CURRENT_PROCESS, &stub, &free_sz, MEM_RELEASE);
        return st;
    }

    g_x64_ret_page = (uint8_t *)stub;
    g_unix_handle = handle;
    struct aotx_uc_register_module_args rs;
    w62_zero(&rs, sizeof(rs));
    rs.image_base = (uint64_t)(uintptr_t)g_x64_ret_page;
    rs.image_size = 0x1000u;
    (void)w62_uc(AOTX_UC_REGISTER_MODULE, &rs);
    w62_register_main_exe();
    return AOTX_NTSTATUS_SUCCESS;
}

static void w62_flush_telemetry(void) {
    if (!g_unix_handle) return;
    struct aotx_uc_telemetry_args tel;
    w62_zero(&tel, sizeof(tel));
    tel.do_maps_scan = 1;
    tel.process_exit = 1;
    (void)w62_uc(AOTX_UC_GET_TELEMETRY, &tel);
}

static NTSTATUS w62_mem_uc(uint32_t code, const void *addr, SIZE_T size, ULONG prot) {
    struct aotx_uc_mem_args a;
    w62_zero(&a, sizeof(a));
    a.addr = (uint64_t)(uintptr_t)addr;
    a.size = (uint64_t)size;
    a.prot_or_flags = prot;
    return w62_uc(code, &a);
}

void WINAPI ProcessTerm(HANDLE h, BOOL is_post, NTSTATUS st) { (void)h; (void)st; if (!is_post) w62_flush_telemetry(); }

NTSTATUS WINAPI ThreadInit(void) {
#ifndef W62_DLL_HOST_TEST
    struct w62_teb_slot *slot = w62_teb_slot(1);
    if (!slot) return AOTX_NTSTATUS_UNSUCCESSFUL;
#endif
    struct aotx_uc_thread_init_args a;
    w62_zero(&a, sizeof(a));
    a.teb = (uint64_t)(uintptr_t)w62_teb();
    a.cpu_area = (uint64_t)(uintptr_t)w62_cpu_area();
    a.jit_slots = 16u;
    NTSTATUS st = w62_uc(AOTX_UC_THREAD_INIT, &a);
#ifndef W62_DLL_HOST_TEST
    if (st) __atomic_store_n(&slot->key, 0, __ATOMIC_RELEASE);
#endif
    return st;
}

void WINAPI ThreadTerm(HANDLE h, int32_t code) {
    (void)h;
    struct aotx_uc_thread_term_args a;
    w62_zero(&a, sizeof(a));
    a.teb = (uint64_t)(uintptr_t)w62_teb();
    a.exit_code = (uint32_t)code;
    a.flush_telemetry = 1u;
    (void)w62_uc(AOTX_UC_THREAD_TERM, &a);
#ifndef W62_DLL_HOST_TEST
    struct w62_teb_slot *slot = w62_teb_slot(0);
    if (slot) __atomic_store_n(&slot->key, 0, __ATOMIC_RELEASE);
#endif
}

void WINAPI BTCpu64FlushInstructionCache(const void *addr, SIZE_T size) { (void)w62_mem_uc(AOTX_UC_FLUSH_ICACHE, addr, size, 0); }
void WINAPI FlushInstructionCacheHeavy(const void *addr, SIZE_T size)   { BTCpu64FlushInstructionCache(addr, size); }
void WINAPI BTCpu64NotifyMemoryDirty(void *addr, SIZE_T size)           { (void)w62_mem_uc(AOTX_UC_NOTIFY_DIRTY, addr, size, 0); }
void WINAPI BTCpu64NotifyReadFile(HANDLE h, void *addr, SIZE_T sz, BOOL post, NTSTATUS st) {
    (void)h; (void)st; if (post && addr && sz) BTCpu64NotifyMemoryDirty(addr, sz);
}

BOOLEAN WINAPI BTCpu64IsProcessorFeaturePresent(uint32_t feature) {
    static const uint64_t mask = (1ULL<<2)|(1ULL<<3)|(1ULL<<6)|(1ULL<<8)|(1ULL<<10)|(1ULL<<12)|
        (1ULL<<13)|(1ULL<<14)|(1ULL<<23)|(1ULL<<32)|(1ULL<<36)|(1ULL<<37)|(1ULL<<38);
    return (feature < 64u && ((mask >> feature) & 1ULL)) ? 1u : 0u;
}

NTSTATUS WINAPI NotifyMapViewOfSection(void *u1, void *addr, void *u2, SIZE_T sz, ULONG type, ULONG prot) {
    (void)u1; (void)u2;
    struct aotx_uc_map_args a;
    w62_zero(&a, sizeof(a));
    a.base = (uint64_t)(uintptr_t)addr; a.size = (uint64_t)sz;
    a.alloc_type = type; a.protect = prot;
    (void)w62_uc(AOTX_UC_NOTIFY_MAP, &a);
    return AOTX_NTSTATUS_SUCCESS;
}

void WINAPI NotifyMemoryAlloc(void *a, SIZE_T s, ULONG t, ULONG p, BOOL post, NTSTATUS st) {
    (void)a; (void)s; (void)t; (void)p; (void)post; (void)st;
}
void WINAPI NotifyMemoryFree(void *addr, SIZE_T sz, ULONG t, BOOL post, NTSTATUS st) {
    (void)t; (void)st; if (!post && addr && sz) (void)w62_mem_uc(AOTX_UC_NOTIFY_UNMAP, addr, sz, 0);
}
void WINAPI NotifyMemoryProtect(void *addr, SIZE_T sz, ULONG prot, BOOL post, NTSTATUS st) {
    (void)st; if (!post && addr && sz) (void)w62_mem_uc(AOTX_UC_NOTIFY_PROTECT, addr, sz, prot);
}
void WINAPI NotifyUnmapViewOfSection(void *addr, BOOL post, NTSTATUS st) {
    (void)st; if (!post && addr) (void)w62_mem_uc(AOTX_UC_NOTIFY_UNMAP, addr, 0, 0);
}

void WINAPI ResetToConsistentState(W62_EXCEPTION_RECORD *rec, struct aotx_w62_win64_ctx *ctx, void *arm_ctx) {
    (void)arm_ctx;
    struct aotx_uc_reset_args a;
    w62_zero(&a, sizeof(a));
    a.exception_record_ptr = (uint64_t)(uintptr_t)rec;
    a.win_ctx_ptr = (uint64_t)(uintptr_t)ctx;
    (void)w62_uc(AOTX_UC_RESET_CONSISTENT, &a);
}

void WINAPI UpdateProcessorInformation(W62_SYSTEM_CPU_INFO *info) {
    if (!info) return;
    info->ProcessorArchitecture = 9u; info->ProcessorLevel = 21u; info->ProcessorRevision = 1u;
}

/* ---- WOW64 / BTCpu* compatibility aliases ---- */

NTSTATUS WINAPI BTCpuProcessInit(void) { return ProcessInit(); }
NTSTATUS WINAPI BTCpuThreadInit(void)  { return ThreadInit(); }
void     WINAPI BTCpuThreadTerm(HANDLE h, int32_t c) { ThreadTerm(h, c); }
#ifndef W62_DLL_HOST_TEST
void     WINAPI BTCpuSimulate(void) { W62_CHPE_CPU_AREA *a = w62_cpu_area(); if (a && a->ContextAmd64) w62_sim_driver(a); }
#endif
void     WINAPI BTCpuFlushInstructionCache2(const void *a, SIZE_T s) { BTCpu64FlushInstructionCache(a, s); }
void     WINAPI BTCpuNotifyMemoryDirty(void *a, SIZE_T s)            { BTCpu64NotifyMemoryDirty(a, s); }
NTSTATUS WINAPI BTCpuNotifyMemoryProtect(void *a, SIZE_T s, ULONG p, BOOL post, NTSTATUS st) {
    (void)post; (void)st; return w62_mem_uc(AOTX_UC_NOTIFY_PROTECT, a, s, p);
}
NTSTATUS WINAPI BTCpuNotifyUnmapViewOfSection(void *a, BOOL post, NTSTATUS st) {
    (void)post; (void)st; return w62_mem_uc(AOTX_UC_NOTIFY_UNMAP, a, 0, 0);
}
static NTSTATUS w62_ctx_uc(uint32_t code, const struct aotx_w62_win64_ctx *ctx) {
    struct aotx_uc_context_args a;
    w62_zero(&a, sizeof(a));
    a.win_ctx_ptr = (uint64_t)(uintptr_t)ctx;
    a.teb = (uint64_t)(uintptr_t)w62_teb();
    a.context_flags = ctx ? ctx->ContextFlags : AOTX_W62_CTX_FULL;
    return w62_uc(code, &a);
}
NTSTATUS WINAPI BTCpuGetContext(HANDLE t, HANDLE p, void *u, struct aotx_w62_win64_ctx *ctx) {
    (void)t; (void)p; (void)u; return w62_ctx_uc(AOTX_UC_GET_CONTEXT, ctx);
}
NTSTATUS WINAPI BTCpuSetContext(HANDLE t, HANDLE p, void *u, const struct aotx_w62_win64_ctx *ctx) {
    (void)t; (void)p; (void)u; return w62_ctx_uc(AOTX_UC_SET_CONTEXT, ctx);
}
NTSTATUS WINAPI BTCpuResetToConsistentState(W62_EXCEPTION_RECORD *rec, struct aotx_w62_win64_ctx *ctx) {
    struct aotx_uc_reset_args a;
    w62_zero(&a, sizeof(a));
    a.exception_record_ptr = (uint64_t)(uintptr_t)rec;
    a.win_ctx_ptr = (uint64_t)(uintptr_t)ctx;
    return w62_uc(AOTX_UC_RESET_CONSISTENT, &a);
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) LdrDisableThreadCalloutsForDll(inst);
    else if (reason == DLL_PROCESS_DETACH) w62_flush_telemetry();
    return 1;
}
