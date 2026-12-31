#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w22
mkdir -p "$work" "$arm"

find_ndk_cc() {
    local revision=26.3.11579264 ndk
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
        "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
        [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
        grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
        echo "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
        return 0
    done
    echo "Android NDK $revision required" >&2
    return 1
}

# Build real Windows x86-64 CLI PE32+ executable (cli_probe.exe) using Clang + lld-link.
build_cli_probe_pe() {
    cat > "$work/kernel32.def" <<'DEF'
LIBRARY KERNEL32.dll
EXPORTS
ExitProcess
GetStdHandle
WriteFile
GetProcessHeap
HeapAlloc
HeapFree
VirtualAlloc
VirtualFree
TlsAlloc
TlsGetValue
TlsSetValue
TlsFree
GetLastError
SetLastError
GetTickCount64
QueryPerformanceCounter
QueryPerformanceFrequency
GetModuleHandleA
GetProcAddress
DEF

    cat > "$work/ucrtbase.def" <<'DEF'
LIBRARY ucrtbase.dll
EXPORTS
RunCallbackDemo
SumMixedDemo
DEF

    lld-link /lib /machine:x64 /def:"$work/kernel32.def" /out:"$work/kernel32.lib"
    lld-link /lib /machine:x64 /def:"$work/ucrtbase.def" /out:"$work/ucrtbase.lib"

    cat > "$work/cli_probe_asm.s" <<'ASM'
.intel_syntax noprefix
.text

/* uint64_t read_gs_u64(uint32_t off) */
.globl read_gs_u64
.seh_proc read_gs_u64
read_gs_u64:
.seh_endprologue
    mov ecx, ecx
    mov rax, qword ptr gs:[rcx]
    ret
.seh_endproc

/* uint32_t read_gs_u32(uint32_t off) */
.globl read_gs_u32
.seh_proc read_gs_u32
read_gs_u32:
.seh_endprologue
    mov ecx, ecx
    mov eax, dword ptr gs:[rcx]
    ret
.seh_endproc

/* void write_gs_u32(uint32_t off, uint32_t val) */
.globl write_gs_u32
.seh_proc write_gs_u32
write_gs_u32:
.seh_endprologue
    mov ecx, ecx
    mov dword ptr gs:[rcx], edx
    ret
.seh_endproc

/* uint64_t read_gs_tls_slot(uint32_t idx) -> gs:[idx*8 + 0x1480] */
.globl read_gs_tls_slot
.seh_proc read_gs_tls_slot
read_gs_tls_slot:
.seh_endprologue
    mov ecx, ecx
    mov rax, qword ptr gs:[rcx*8 + 0x1480]
    ret
.seh_endproc

/* Exported INV-3 probe: loads sentinel into RAX then reads gs:[0x30].
 * With gs_base == 0, trap must fire BEFORE RAX is modified. */
.globl gs_null_probe
.seh_proc gs_null_probe
gs_null_probe:
.seh_endprologue
    movabs rax, 0x1122334455667788
    mov rax, qword ptr gs:[0x30]
    ret
.seh_endproc

/* Exported L1 NZCV probe: sets known flags then tail-jumps via indirect jmp r10
 * through the 6-word L1 hot-path to nzcv_l1_target. */
.globl nzcv_l1_probe
.seh_proc nzcv_l1_probe
nzcv_l1_probe:
.seh_endprologue
    lea r10, [rip + nzcv_l1_target]
    cmp ecx, 0
    jnz .Lsub_mode
    mov eax, 0x7fffffff
    mov edx, 1
    add eax, edx   /* OF=1, SF=1, ZF=0, CF=0 -> ARM ADDS NZCV=0x90000000 */
    jmp r10
.Lsub_mode:
    xor eax, eax
    mov edx, 1
    sub eax, edx   /* CF=1, SF=1, ZF=0, OF=0 -> ARM SUBS NZCV=0x80000000 */
    jmp r10
.seh_endproc

.globl nzcv_l1_target
.seh_proc nzcv_l1_target
nzcv_l1_target:
.seh_endprologue
    /* Read guest EFLAGS into eax (bit3=OF, bit2=SF, bit1=ZF, bit0=CF)
     * using only non-flag-setting instructions (setcc/movzx/lea/ret) so
     * ARM64 hardware NZCV survives all the way back to the host probe! */
    seto r8b
    sets r9b
    setz cl
    setc dl
    movzx eax, r8b
    movzx r9d, r9b
    movzx ecx, cl
    movzx edx, dl
    lea eax, [rax*2 + r9]
    lea eax, [rax*2 + rcx]
    lea eax, [rax*2 + rdx]
    ret
.seh_endproc

/* Verifies Win64 callee-saved preservation across a native thunk call that
 * deliberately clobbers AAPCS64 volatile GPRs, v0..v7, and upper 64b of v8..v15.
 * Returns 1 if ALL of RDI, RSI, RBX, RBP, R12..R15 and full 128-bit XMM6..XMM15
 * survived bit-for-bit AND SumMixedDemo returned the exact expected double. */
.globl check_callee_saved_and_mixed
.seh_proc check_callee_saved_and_mixed
check_callee_saved_and_mixed:
    push rbx
    .seh_pushreg rbx
    push rbp
    .seh_pushreg rbp
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, 248 /* 8*8 pushes + 8 ret = 72 (mod16=8); 248 -> mod16=0! */
    .seh_stackalloc 248
    movaps [rsp + 64],  xmm6
    movaps [rsp + 80],  xmm7
    movaps [rsp + 96],  xmm8
    movaps [rsp + 112], xmm9
    movaps [rsp + 128], xmm10
    movaps [rsp + 144], xmm11
    movaps [rsp + 160], xmm12
    movaps [rsp + 176], xmm13
    movaps [rsp + 192], xmm14
    movaps [rsp + 208], xmm15
.seh_endprologue

    /* Seed distinctive values in Win64 callee-saved GPRs. */
    movabs rbx, 0x1111222233334444
    movabs rbp, 0x2222333344445555
    movabs rsi, 0x6666777788889999
    movabs rdi, 0x777788889999aaaa
    movabs r12, 0xcccccccc11112222
    movabs r13, 0xdddddddd33334444
    movabs r14, 0xeeeeeeee55556666
    movabs r15, 0xffffffff77778888

    /* Seed full 128-bit patterns into XMM6..XMM15 (both low & high 64-bit lanes!). */
    lea r10, [rip + xmm_patterns]
    movaps xmm6,  [r10 + 0]
    movaps xmm7,  [r10 + 16]
    movaps xmm8,  [r10 + 32]
    movaps xmm9,  [r10 + 48]
    movaps xmm10, [r10 + 64]
    movaps xmm11, [r10 + 80]
    movaps xmm12, [r10 + 96]
    movaps xmm13, [r10 + 112]
    movaps xmm14, [r10 + 128]
    movaps xmm15, [r10 + 144]

    /* Call SumMixedDemo(3, 1.5, 5, 2.25, 7, 4.5) using Win64 positional slots:
     * RCX=3, XMM1=1.5, R8=5, XMM3=2.25, [RSP+0x20]=7, [RSP+0x28]=4.5
     * (after call pushes ret addr, callee sees [RSP+0x28]=7, [RSP+0x30]=4.5). */
    mov ecx, 3
    movsd xmm1, [rip + dbl_1_5]
    mov r8d, 5
    movsd xmm3, [rip + dbl_2_25]
    mov qword ptr [rsp + 0x20], 7
    mov rax, [rip + dbl_4_5]
    mov [rsp + 0x28], rax
    call qword ptr [rip + __imp_SumMixedDemo]

    /* Verify exact weighted double result: 522768.0 */
    ucomisd xmm0, [rip + dbl_expected]
    jne .Lfail_callee

    /* Verify all Win64 callee-saved GPRs survived untouched. */
    movabs rax, 0x1111222233334444
    cmp rbx, rax
    jne .Lfail_callee
    movabs rax, 0x2222333344445555
    cmp rbp, rax
    jne .Lfail_callee
    movabs rax, 0x6666777788889999
    cmp rsi, rax
    jne .Lfail_callee
    movabs rax, 0x777788889999aaaa
    cmp rdi, rax
    jne .Lfail_callee
    movabs rax, 0xcccccccc11112222
    cmp r12, rax
    jne .Lfail_callee
    movabs rax, 0xdddddddd33334444
    cmp r13, rax
    jne .Lfail_callee
    movabs rax, 0xeeeeeeee55556666
    cmp r14, rax
    jne .Lfail_callee
    movabs rax, 0xffffffff77778888
    cmp r15, rax
    jne .Lfail_callee

    /* Verify ALL 128 bits of XMM6..XMM15 survived untouched via pxor + pmovmskb! */
    lea r10, [rip + xmm_patterns]
    movaps xmm0, xmm6
    pxor xmm0, [r10 + 0]
    movaps xmm1, xmm7
    pxor xmm1, [r10 + 16]
    por xmm0, xmm1
    movaps xmm1, xmm8
    pxor xmm1, [r10 + 32]
    por xmm0, xmm1
    movaps xmm1, xmm9
    pxor xmm1, [r10 + 48]
    por xmm0, xmm1
    movaps xmm1, xmm10
    pxor xmm1, [r10 + 64]
    por xmm0, xmm1
    movaps xmm1, xmm11
    pxor xmm1, [r10 + 80]
    por xmm0, xmm1
    movaps xmm1, xmm12
    pxor xmm1, [r10 + 96]
    por xmm0, xmm1
    movaps xmm1, xmm13
    pxor xmm1, [r10 + 112]
    por xmm0, xmm1
    movaps xmm1, xmm14
    pxor xmm1, [r10 + 128]
    por xmm0, xmm1
    movaps xmm1, xmm15
    pxor xmm1, [r10 + 144]
    por xmm0, xmm1

    /* All 16 bytes of xmm0 must be zero -> pcmpeqb with zero gives 0xFFFF. */
    pxor xmm2, xmm2
    pcmpeqb xmm0, xmm2
    pmovmskb eax, xmm0
    cmp eax, 0xffff
    jne .Lfail_callee
    mov eax, 1
    jmp .Ldone_callee

.Lfail_callee:
    xor eax, eax

.Ldone_callee:
    movaps xmm6,  [rsp + 64]
    movaps xmm7,  [rsp + 80]
    movaps xmm8,  [rsp + 96]
    movaps xmm9,  [rsp + 112]
    movaps xmm10, [rsp + 128]
    movaps xmm11, [rsp + 144]
    movaps xmm12, [rsp + 160]
    movaps xmm13, [rsp + 176]
    movaps xmm14, [rsp + 192]
    movaps xmm15, [rsp + 208]
    add rsp, 248
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 4
xmm_patterns:
    .quad 0x0606060606060601, 0xa6a6a6a6a6a6a601
    .quad 0x0707070707070702, 0xa7a7a7a7a7a7a702
    .quad 0x0808080808080803, 0xa8a8a8a8a8a8a803
    .quad 0x0909090909090904, 0xa9a9a9a9a9a9a904
    .quad 0x0a0a0a0a0a0a0a05, 0xaaaaaaaaaaaaaaaa
    .quad 0x0b0b0b0b0b0b0b06, 0xababababababab06
    .quad 0x0c0c0c0c0c0c0c07, 0xacacacacacacac07
    .quad 0x0d0d0d0d0d0d0d08, 0xadadadadadadad08
    .quad 0x0e0e0e0e0e0e0e09, 0xaeaeaeaeaeaeae09
    .quad 0x0f0f0f0f0f0f0f0a, 0xafafafafafafaf0a
.p2align 3
dbl_1_5:      .double 1.5
dbl_2_25:     .double 2.25
dbl_4_5:      .double 4.5
dbl_expected: .double 522768.0
ASM

    cat > "$work/cli_probe.c" <<'C'
#include <stdint.h>

int _fltused = 0;

typedef void *HANDLE;
typedef void *HMODULE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef const char *LPCSTR;
typedef uint32_t DWORD;
typedef uint64_t SIZE_T;

#define DLLIMPORT __declspec(dllimport)
#define DLLEXPORT __declspec(dllexport)

DLLIMPORT void ExitProcess(DWORD code);
DLLIMPORT HANDLE GetStdHandle(DWORD nStdHandle);
DLLIMPORT int WriteFile(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, LPVOID ovl);
DLLIMPORT HANDLE GetProcessHeap(void);
DLLIMPORT LPVOID HeapAlloc(HANDLE h, DWORD flags, SIZE_T bytes);
DLLIMPORT int HeapFree(HANDLE h, DWORD flags, LPVOID mem);
DLLIMPORT LPVOID VirtualAlloc(LPVOID addr, SIZE_T sz, DWORD type, DWORD prot);
DLLIMPORT int VirtualFree(LPVOID addr, SIZE_T sz, DWORD type);
DLLIMPORT DWORD TlsAlloc(void);
DLLIMPORT LPVOID TlsGetValue(DWORD idx);
DLLIMPORT int TlsSetValue(DWORD idx, LPVOID val);
DLLIMPORT int TlsFree(DWORD idx);
DLLIMPORT DWORD GetLastError(void);
DLLIMPORT void SetLastError(DWORD err);
DLLIMPORT uint64_t GetTickCount64(void);
DLLIMPORT int QueryPerformanceCounter(int64_t *out);
DLLIMPORT int QueryPerformanceFrequency(int64_t *out);
DLLIMPORT HMODULE GetModuleHandleA(LPCSTR name);
DLLIMPORT LPVOID GetProcAddress(HMODULE h, LPCSTR sym);

typedef int64_t (*GuestCb)(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5);
DLLIMPORT int64_t RunCallbackDemo(GuestCb cb, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5);
DLLIMPORT double SumMixedDemo(int a, double b, int c, double d, int e, double f);

extern uint64_t read_gs_u64(uint32_t off);
extern uint32_t read_gs_u32(uint32_t off);
extern void write_gs_u32(uint32_t off, uint32_t val);
extern uint64_t read_gs_tls_slot(uint32_t idx);
extern int check_callee_saved_and_mixed(void);

static HANDLE g_stdout;

static void write_str(const char *s) {
    DWORD len = 0;
    while (s[len] != '\0') {
        len++;
    }
    DWORD written = 0;
    WriteFile(g_stdout, s, len, &written, (LPVOID)0);
}

DLLEXPORT int64_t guest_exported_mul(int64_t a, int64_t b) {
    return a * b;
}

static int64_t inner_cb(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    write_str("[cli_probe.exe] reverse callback depth=2 OK\n");
    if (a5 != 55) {
        return -1;
    }
    return a1 + a2 + a3 + a4 + a5;
}

static int64_t outer_cb(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5) {
    write_str("[cli_probe.exe] reverse callback depth=1 OK\n");
    if (a5 != 50) {
        return -1;
    }
    int64_t inner = RunCallbackDemo(inner_cb, a1 + 1, a2 + 2, a3 + 3, a4 + 4, a5 + 5);
    return a1 + a2 + a3 + a4 + a5 + inner;
}

void mainCRTStartup(void) {
    uint32_t fail = 0;
    g_stdout = GetStdHandle((DWORD)-11);
    write_str("[cli_probe.exe] Hello from Windows x86-64 PE32+ on RMX5051!\n");

    /* 1. TEB (gs:) checks: Self, PEB, StackBase/Limit, LastErrorValue. */
    uint64_t teb_self = read_gs_u64(0x30);
    uint64_t stack_base = read_gs_u64(0x08);
    uint64_t stack_limit = read_gs_u64(0x10);
    uint64_t peb = read_gs_u64(0x60);
    if (teb_self != 0 && *(uint64_t *)(teb_self + 0x30) == teb_self &&
        stack_base > stack_limit) {
        write_str("[OK] teb_self\n");
    } else {
        fail |= (1u << 0);
    }

    HMODULE h_self = GetModuleHandleA((LPCSTR)0);
    if (peb != 0 && h_self != (HMODULE)0 &&
        *(uint64_t *)(peb + 0x10) == (uint64_t)h_self) {
        write_str("[OK] peb\n");
    } else {
        fail |= (1u << 1);
    }

    SetLastError(0x1337);
    uint32_t err_via_api = GetLastError();
    uint32_t err_via_gs = read_gs_u32(0x68);
    write_gs_u32(0x68, 0x4242);
    uint32_t err_after_gs_wr = GetLastError();
    if (err_via_api == 0x1337 && err_via_gs == 0x1337 && err_after_gs_wr == 0x4242) {
        write_str("[OK] last_error\n");
    } else {
        fail |= (1u << 2);
    }

    /* 2. TLS synchronized with TEB.TlsSlots at gs:[0x1480 + idx*8]. */
    DWORD tls_idx = TlsAlloc();
    uint64_t tls_magic = 0xCAFEBABE12345678ULL;
    if (tls_idx < 64 && TlsSetValue(tls_idx, (LPVOID)tls_magic) != 0 &&
        (uint64_t)TlsGetValue(tls_idx) == tls_magic &&
        read_gs_tls_slot(tls_idx) == tls_magic &&
        TlsFree(tls_idx) != 0) {
        write_str("[OK] tls\n");
    } else {
        fail |= (1u << 3);
    }

    /* 3. HeapAlloc (HEAP_ZERO_MEMORY) + HeapFree. */
    HANDLE heap = GetProcessHeap();
    uint8_t *buf = (uint8_t *)HeapAlloc(heap, 0x8u, 256);
    int heap_zero = (buf != (uint8_t *)0);
    if (heap_zero) {
        for (int i = 0; i < 256; i++) {
            if (buf[i] != 0) {
                heap_zero = 0;
            }
        }
        buf[0] = 0x5Au;
        buf[255] = 0xA5u;
        if (buf[0] != 0x5Au || buf[255] != 0xA5u) {
            heap_zero = 0;
        }
    }
    if (heap_zero && HeapFree(heap, 0, buf) != 0) {
        write_str("[OK] heap\n");
    } else {
        fail |= (1u << 4);
    }

    /* 4. VirtualAlloc RW + strict INV-5 rejection of PAGE_EXECUTE_READWRITE. */
    uint64_t *vp = (uint64_t *)VirtualAlloc((LPVOID)0, 4096, 0x3000u, 0x04u);
    LPVOID bad_rwx = VirtualAlloc((LPVOID)0, 4096, 0x3000u, 0x40u);
    DWORD bad_rwx_err = GetLastError();
    int va_ok = (vp != (uint64_t *)0 && bad_rwx == (LPVOID)0 && bad_rwx_err == 5u);
    if (va_ok) {
        vp[0] = 0x0123456789ABCDEFULL;
        if (vp[0] != 0x0123456789ABCDEFULL) {
            va_ok = 0;
        }
        if (VirtualFree(vp, 0, 0x8000u) == 0) {
            va_ok = 0;
        }
    }
    if (va_ok) {
        write_str("[OK] virtual_alloc\n");
    } else {
        fail |= (1u << 5);
    }

    /* 5. Monotonic timers. */
    int64_t freq = 0, q1 = 0, q2 = 0;
    uint64_t t1 = GetTickCount64();
    int qok1 = QueryPerformanceFrequency(&freq);
    int qok2 = QueryPerformanceCounter(&q1);
    int qok3 = QueryPerformanceCounter(&q2);
    uint64_t t2 = GetTickCount64();
    if (qok1 && qok2 && qok3 && freq > 0 && q2 >= q1 && t2 >= t1) {
        write_str("[OK] time\n");
    } else {
        fail |= (1u << 6);
    }

    /* 6. GetProcAddress: native thunk, direct guest export, and missing (127). */
    HMODULE h_k32 = GetModuleHandleA("KERNEL32.dll");
    typedef int (*WriteFileFn)(HANDLE, LPCVOID, DWORD, DWORD *, LPVOID);
    WriteFileFn dyn_wf = (WriteFileFn)GetProcAddress(h_k32, "WriteFile");
    if (dyn_wf != (WriteFileFn)0 && (uint64_t)dyn_wf >= 0x7FFFF0000010ULL) {
        const char msg[] = "[OK] gpa_native\n";
        DWORD w = 0;
        if (dyn_wf(g_stdout, msg, (DWORD)(sizeof(msg) - 1), &w, (LPVOID)0) == 0 ||
            w != (DWORD)(sizeof(msg) - 1)) {
            fail |= (1u << 7);
        }
    } else {
        fail |= (1u << 7);
    }

    typedef int64_t (*MulFn)(int64_t, int64_t);
    MulFn dyn_mul = (MulFn)GetProcAddress(h_self, "guest_exported_mul");
    if (dyn_mul != (MulFn)0 && (uint64_t)dyn_mul >= (uint64_t)h_self &&
        (uint64_t)dyn_mul < 0x7FFFF0000000ULL && dyn_mul(6, 7) == 42) {
        write_str("[OK] gpa_guest\n");
    } else {
        fail |= (1u << 8);
    }

    SetLastError(0);
    LPVOID dyn_missing = GetProcAddress(h_k32, "DefinitelyMissingSymbol_W2_2");
    if (dyn_missing == (LPVOID)0 && GetLastError() == 127u && read_gs_u32(0x68) == 127u) {
        write_str("[OK] gpa_missing\n");
    } else {
        fail |= (1u << 9);
    }

    /* 7. Win64 mixed int/double positional slots + RDI/RSI/XMM6..15 128-bit check. */
    double mixed = SumMixedDemo(3, 1.5, 5, 2.25, 7, 4.5);
    if (mixed == 522768.0) {
        write_str("[OK] win64_mixed_args\n");
    } else {
        fail |= (1u << 10);
    }

    if (check_callee_saved_and_mixed() == 1) {
        write_str("[OK] callee_saved_rdi_rsi_xmm6_15\n");
    } else {
        fail |= (1u << 11);
    }

    /* 8. Nested reverse callback: guest -> native -> guest -> native WriteFile ->
     * native RunCallbackDemo -> guest -> native WriteFile -> return -> return. */
    int64_t cb_sum = RunCallbackDemo(outer_cb, 10, 20, 30, 40, 50);
    if (cb_sum == 315) {
        write_str("[OK] nested_reverse_cb\n");
    } else {
        fail |= (1u << 12);
    }

    ExitProcess(fail);
}
C

    clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -mno-sse3 -mno-avx \
        -c "$work/cli_probe.c" -o "$work/cli_probe.obj"
    clang --target=x86_64-pc-windows-msvc -c "$work/cli_probe_asm.s" -o "$work/cli_probe_asm.obj"
    lld-link /entry:mainCRTStartup /nodefaultlib /subsystem:console /machine:x64 \
        /timestamp:0 /base:0x140000000 /fixed /incremental:no \
        /export:guest_exported_mul /export:nzcv_l1_probe /export:gs_null_probe \
        /out:"$work/cli_probe.exe" \
        "$work/cli_probe.obj" "$work/cli_probe_asm.obj" \
        "$work/kernel32.lib" "$work/ucrtbase.lib"
}

if [[ ${1:-} == --pe ]]; then
    build_cli_probe_pe
    echo "BUILT $work/cli_probe.exe ($(wc -c < "$work/cli_probe.exe") bytes)"
    if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        printf '#include <stdio.h>\nint main(void){puts("hello_mingw");return 0;}\n' > "$work/hello_mingw.c"
        x86_64-w64-mingw32-gcc -O1 "$work/hello_mingw.c" -o "$work/hello_mingw.exe"
        echo "BUILT $work/hello_mingw.exe"
    else
        echo "SKIP mingw_crt_hello: x86_64-w64-mingw32-gcc not installed"
    fi
    exit 0
fi

if [[ ${1:-} == --emitted ]]; then
    [[ $# == 2 ]] || exit 2
    cc=$(find_ndk_cc)
    target/debug/recomp-cli verify-map "$2"
    python3 - "$2" > "$arm/w2_2_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
off, size = struct.unpack_from('<QQ', data, 0x40)
print('.text')
for word, in struct.iter_unpack('<I', data[off:off+size]):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w2_2_emitted_check.S" -o "$arm/w2_2_emitted_check.o"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    [[ $# == 3 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    python3 - "$2" "$3" <<'PY'
import hashlib, pathlib, sys
with open(sys.argv[1], 'rb') as f:
    header = f.read(256)
if hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).digest() != header[16:48]:
    sys.exit('guest_image_sha256 mismatch')
PY
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx22.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx22\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w2_2_winapi_runner" "$dir/runner" >&2
    "${dev[@]}" push "$2" "$dir/cli_probe.aot" >&2
    "${dev[@]}" push "$3" "$dir/cli_probe.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner cli_probe.aot cli_probe.exe"
    exit 0
fi

# Default: build native ARM64 runner binary.
cc=$(find_ndk_cc)
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
bash "$native/build_native.sh"
for src in w2_2_winapi_host.c w2_2_winapi_trampoline.S; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w2_2_winapi_host.o,w2_2_winapi_trampoline.o,libaotx_rt.a} \
    -o "$arm/w2_2_winapi_runner"
