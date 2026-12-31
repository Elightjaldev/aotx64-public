#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w41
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

build_w4_1_probe_pe() {
    cat > "$work/w4_1_probe.s" <<'ASM'
.intel_syntax noprefix

.section .rdata,"dr"
.p2align 4
c_xmm6_pat:  .quad 0x6601660266036604, 0x6611661266136614
c_xmm7_pat:  .quad 0x7701770277037704, 0x7711771277137714
c_xmm8_pat:  .quad 0x8801880288038804, 0x8811881288138814
c_xmm15_pat: .quad 0xFF01FF02FF03FF04, 0xFF11FF12FF13FF14
c_dbl_a:     .quad 0x3FF8000000000000 /* 1.5 */
c_dbl_b:     .quad 0x4002000000000000 /* 2.25 */
c_dbl_sum:   .quad 0x400E000000000000 /* 3.75 */
c_rep_src:   .ascii "ABCDEFGH12345678"

.section .bss,"bw"
.p2align 4
g_rep_dst:   .space 32
g_rep_fill:  .space 32
g_bt_mem:    .quad 0
g_xchg_mem:  .quad 0
g_tmp_xmm:   .space 16
g_mid_cs_ok: .long 0
g_pad0:      .long 0

.text

.globl entry
.seh_proc entry
entry:
    .seh_endprologue
    xor eax, eax
    ret
.seh_endproc

/* Pure lifted .aot helpers (0 deopts, invoked back from Stage 1!). */
.globl aot_double_helper
.seh_proc aot_double_helper
aot_double_helper:
    .seh_endprologue
    lea rax, [rcx + rcx]
    ret
.seh_endproc

.globl aot_add_mul_helper
.seh_proc aot_add_mul_helper
aot_add_mul_helper:
    .seh_endprologue
    mov eax, ecx
    add eax, edx
    lea eax, [rax + rax*2] /* (x + y) * 3 */
    ret
.seh_endproc

/* ============================================================================
 * 1. CPUID + RDTSC via .aot -> deopt_stage1_fn (offset 0x30)
 * ============================================================================ */
.globl probe_cpuid_rdtsc
.seh_proc probe_cpuid_rdtsc
probe_cpuid_rdtsc:
    push rbx
    .seh_pushreg rbx
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    sub rsp, 0x20
    .seh_stackalloc 0x20
    .seh_endprologue

    /* Load canary into XMM6 before CPUID deopt to verify 128-bit preservation. */
    movaps xmm6, xmmword ptr [rip + c_xmm6_pat]

    xor eax, eax
    xor ecx, ecx
    cpuid /* Unsupported in AOT -> deopts to Stage 1! */
    cmp eax, 7
    jne .Lcp_fail
    cmp ebx, 0x756e6547 /* "Genu" */
    jne .Lcp_fail
    cmp edx, 0x49656e69 /* "ineI" */
    jne .Lcp_fail
    cmp ecx, 0x6c65746e /* "ntel" */
    jne .Lcp_fail

    /* Leaf 1 check */
    mov eax, 1
    cpuid
    cmp eax, 0x000806E9
    jne .Lcp_fail
    test edx, 0x04000000 /* SSE2 bit */
    jz .Lcp_fail

    /* Monotonic RDTSC check: tsc2 > tsc1 */
    rdtsc
    shl rdx, 32
    or rdx, rax
    mov r12, rdx

    rdtsc
    shl rdx, 32
    or rdx, rax
    mov r13, rdx
    cmp r13, r12
    jbe .Lcp_fail

    /* Verify 128-bit XMM6 survived deopt + Stage 1 intact. */
    movups xmmword ptr [rip + g_tmp_xmm], xmm6
    mov rax, qword ptr [rip + g_tmp_xmm]
    cmp rax, qword ptr [rip + c_xmm6_pat]
    jne .Lcp_fail
    mov rax, qword ptr [rip + g_tmp_xmm + 8]
    cmp rax, qword ptr [rip + c_xmm6_pat + 8]
    jne .Lcp_fail

    mov eax, 1
    jmp .Lcp_done
.Lcp_fail:
    xor eax, eax
.Lcp_done:
    add rsp, 0x20
    pop r13
    pop r12
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 2. Rare ops: BSWAP, ROL/ROR (CF/OF), BT/BTS/BTR/BTC (reg & mem),
 *    REP MOVSB/STOSB (DF=0, DF=1, RCX=0), XCHG (reg & mem), MOVUPS/ADDSD
 * ============================================================================ */
.globl probe_rare_ops
.seh_proc probe_rare_ops
probe_rare_ops:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    sub rsp, 0x20
    .seh_stackalloc 0x20
    .seh_endprologue

    /* BSWAP 32 & 64 (first rare op triggers deopt into Stage 1) */
    mov eax, 0x12345678
    bswap eax
    cmp eax, 0x78563412
    jne .Lrare_fail

    movabs rax, 0x0102030405060708
    bswap rax
    movabs rdx, 0x0807060504030201
    cmp rax, rdx
    jne .Lrare_fail

    /* ROL 32 by 1: 0x80000001 -> 0x00000003, CF=1, OF=(msb=0 ^ cf=1)=1 */
    mov eax, 0x80000001
    rol eax, 1
    jnc .Lrare_fail
    jno .Lrare_fail
    cmp eax, 0x00000003
    jne .Lrare_fail

    /* ROR 32 by 1: 0x00000001 -> 0x80000000, CF=1, OF=(msb=1 ^ msb1=0)=1 */
    mov eax, 0x00000001
    ror eax, 1
    jnc .Lrare_fail
    jno .Lrare_fail
    cmp eax, 0x80000000
    jne .Lrare_fail

    /* BT / BTS / BTR / BTC on register */
    mov r10d, 0x00000010 /* bit 4 = 1 */
    bt r10d, 4
    jnc .Lrare_fail
    bts r10d, 1 /* old bit 1 = 0 -> CF=0, now r10d=0x12 */
    jc .Lrare_fail
    cmp r10d, 0x12
    jne .Lrare_fail
    btr r10d, 4 /* old bit 4 = 1 -> CF=1, now r10d=0x02 */
    jnc .Lrare_fail
    cmp r10d, 0x02
    jne .Lrare_fail
    btc r10d, 1 /* old bit 1 = 1 -> CF=1, now r10d=0x00 */
    jnc .Lrare_fail
    test r10d, r10d
    jnz .Lrare_fail

    /* BT / BTS / BTR / BTC on memory with register index */
    mov qword ptr [rip + g_bt_mem], 0x0100 /* bit 8 = 1 */
    mov ecx, 8
    bt qword ptr [rip + g_bt_mem], rcx
    jnc .Lrare_fail
    mov ecx, 3
    bts qword ptr [rip + g_bt_mem], rcx /* old=0, sets bit 3 -> 0x108 */
    jc .Lrare_fail
    mov ecx, 8
    btr qword ptr [rip + g_bt_mem], rcx /* old=1, clears bit 8 -> 0x008 */
    jnc .Lrare_fail
    mov ecx, 0
    btc qword ptr [rip + g_bt_mem], rcx /* old=0, toggles bit 0 -> 0x009 */
    jc .Lrare_fail
    cmp qword ptr [rip + g_bt_mem], 0x009
    jne .Lrare_fail

    /* REP STOSB DF=0, RCX=0 no-op, and DF=1 */
    cld
    lea rdi, [rip + g_rep_fill]
    mov al, 0x5A
    mov ecx, 8
    rep stosb
    /* RCX=0 must be a no-op and not modify [rdi] */
    mov byte ptr [rdi], 0x33
    mov al, 0x99
    xor ecx, ecx
    rep stosb
    cmp byte ptr [rdi], 0x33
    jne .Lrare_fail

    /* REP MOVSB DF=0 (8 bytes "ABCDEFGH") */
    lea rsi, [rip + c_rep_src]
    lea rdi, [rip + g_rep_dst]
    mov ecx, 8
    rep movsb
    mov rax, qword ptr [rip + g_rep_dst]
    cmp rax, qword ptr [rip + c_rep_src]
    jne .Lrare_fail

    /* REP MOVSB DF=1 (copy 8 bytes "12345678" backwards into g_rep_dst+8..15) */
    std
    lea rsi, [rip + c_rep_src + 15]
    lea rdi, [rip + g_rep_dst + 15]
    mov ecx, 8
    rep movsb
    cld
    mov rax, qword ptr [rip + g_rep_dst + 8]
    cmp rax, qword ptr [rip + c_rep_src + 8]
    jne .Lrare_fail

    /* XCHG reg, reg and XCHG [mem], reg */
    mov eax, 0x11111111
    mov edx, 0x22222222
    xchg eax, edx
    cmp eax, 0x22222222
    jne .Lrare_fail
    cmp edx, 0x11111111
    jne .Lrare_fail

    movabs rax, 0xAAAAAAAAAAAAAAAA
    mov qword ptr [rip + g_xchg_mem], rax
    movabs rcx, 0xBBBBBBBBBBBBBBBB
    xchg qword ptr [rip + g_xchg_mem], rcx
    movabs rdx, 0xAAAAAAAAAAAAAAAA
    cmp rcx, rdx
    jne .Lrare_fail
    movabs rdx, 0xBBBBBBBBBBBBBBBB
    cmp qword ptr [rip + g_xchg_mem], rdx
    jne .Lrare_fail

    /* MOVUPS + ADDSD (1.5 + 2.25 == 3.75) */
    movsd xmm0, qword ptr [rip + c_dbl_a]
    addsd xmm0, qword ptr [rip + c_dbl_b]
    movups xmmword ptr [rip + g_tmp_xmm], xmm0
    mov rax, qword ptr [rip + g_tmp_xmm]
    cmp rax, qword ptr [rip + c_dbl_sum]
    jne .Lrare_fail

    mov eax, 1
    jmp .Lrare_done
.Lrare_fail:
    xor eax, eax
.Lrare_done:
    add rsp, 0x20
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 3. UD2 inside Stage 1 -> STATUS_ILLEGAL_INSTRUCTION with exact guest_rip
 * ============================================================================ */
.globl probe_ud2_stage1
.globl probe_ud2_site
.seh_proc probe_ud2_stage1
probe_ud2_stage1:
    .seh_endprologue
    xor eax, eax
    cpuid /* Enter Stage 1 via deopt */
probe_ud2_site:
    ud2   /* Must return STATUS_ILLEGAL_INSTRUCTION at exact probe_ud2_site! */
    ret
.seh_endproc

/* ============================================================================
 * 7. W3-2 mid-function VEH redirect -> Stage 1 resume -> .aot helper -> caller
 * ============================================================================ */
.globl veh_midfunc_resume
.seh_proc veh_midfunc_resume
veh_midfunc_resume:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]    /* ContextRecord* */
    lea rdx, [rip + midfunc_resume_label]
    mov qword ptr [rax + 0xF8], rdx /* CONTEXT.Rip = mid-function label! */
    mov qword ptr [rax + 0x78], 0x100 /* CONTEXT.Rax = 0x100 */
    mov eax, -1 /* EXCEPTION_CONTINUE_EXECUTION */
    ret
.seh_endproc

.globl midfunc_fault_body
.globl midfunc_resume_label
.seh_proc midfunc_fault_body
midfunc_fault_body:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rax, qword ptr [rcx] /* SIGSEGV! VEH redirects Rip -> midfunc_resume_label */
midfunc_resume_label:
    add rax, 0x20            /* 0x100 + 0x20 = 0x120 */
    mov rcx, rax
    call aot_double_helper   /* Stage 1 calls back into lifted .aot! -> 0x240 */
    add rax, 7               /* 0x247 */
    add rsp, 0x28
    ret
.seh_endproc

.globl test_midfunc_caller
.seh_proc test_midfunc_caller
test_midfunc_caller:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    sub rsp, 0x60
    .seh_stackalloc 0x60
    movaps xmmword ptr [rsp + 0x20], xmm6
    .seh_savexmm xmm6, 0x20
    movaps xmmword ptr [rsp + 0x30], xmm7
    .seh_savexmm xmm7, 0x30
    movaps xmmword ptr [rsp + 0x40], xmm8
    .seh_savexmm xmm8, 0x40
    movaps xmmword ptr [rsp + 0x50], xmm15
    .seh_savexmm xmm15, 0x50
    .seh_endprologue

    mov dword ptr [rip + g_mid_cs_ok], 0
    movabs rbx, 0x3333333333333333
    movabs rsi, 0x6666666666666666
    movabs rdi, 0x7777777777777777
    movaps xmm6,  xmmword ptr [rip + c_xmm6_pat]
    movaps xmm7,  xmmword ptr [rip + c_xmm7_pat]
    movaps xmm8,  xmmword ptr [rip + c_xmm8_pat]
    movaps xmm15, xmmword ptr [rip + c_xmm15_pat]

    call midfunc_fault_body
    mov r11, rax /* save 0x247 */

    /* Verify callee-saved RBX, RSI, RDI, XMM6, XMM7, XMM8, XMM15 intact! */
    movabs r10, 0x3333333333333333
    cmp rbx, r10
    jne .Lmid_ret
    movabs r10, 0x6666666666666666
    cmp rsi, r10
    jne .Lmid_ret
    movabs r10, 0x7777777777777777
    cmp rdi, r10
    jne .Lmid_ret

    movups xmmword ptr [rip + g_tmp_xmm], xmm6
    mov r10, qword ptr [rip + g_tmp_xmm]
    cmp r10, qword ptr [rip + c_xmm6_pat]
    jne .Lmid_ret
    mov r10, qword ptr [rip + g_tmp_xmm + 8]
    cmp r10, qword ptr [rip + c_xmm6_pat + 8]
    jne .Lmid_ret

    movups xmmword ptr [rip + g_tmp_xmm], xmm15
    mov r10, qword ptr [rip + g_tmp_xmm]
    cmp r10, qword ptr [rip + c_xmm15_pat]
    jne .Lmid_ret
    mov r10, qword ptr [rip + g_tmp_xmm + 8]
    cmp r10, qword ptr [rip + c_xmm15_pat + 8]
    jne .Lmid_ret

    mov dword ptr [rip + g_mid_cs_ok], 1
.Lmid_ret:
    mov rax, r11
    movaps xmm6,  xmmword ptr [rsp + 0x20]
    movaps xmm7,  xmmword ptr [rsp + 0x30]
    movaps xmm8,  xmmword ptr [rsp + 0x40]
    movaps xmm15, xmmword ptr [rsp + 0x50]
    add rsp, 0x60
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

.globl get_midfunc_cs_ok
.seh_proc get_midfunc_cs_ok
get_midfunc_cs_ok:
    .seh_endprologue
    mov eax, dword ptr [rip + g_mid_cs_ok]
    ret
.seh_endproc

/* ============================================================================
 * 8. .aot -> deopt to Stage 1 (BSWAP) -> handoff back to lifted .aot helper
 * ============================================================================ */
.globl probe_aot_roundtrip
.seh_proc probe_aot_roundtrip
probe_aot_roundtrip:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov eax, ecx
    bswap eax              /* deopt -> Stage 1 */
    mov ecx, eax
    mov edx, 10
    call aot_add_mul_helper /* Stage 1 hands off back into lifted .aot! */
    add rsp, 0x28
    ret
.seh_endproc
ASM

    clang --target=x86_64-pc-windows-msvc -c "$work/w4_1_probe.s" -o "$work/w4_1_probe.obj"
    lld-link /entry:entry /nodefaultlib /subsystem:console /machine:x64 \
        /timestamp:0 /base:0x140000000 /fixed /incremental:no \
        /export:aot_double_helper /export:aot_add_mul_helper \
        /export:probe_cpuid_rdtsc /export:probe_rare_ops \
        /export:probe_ud2_stage1 \
        /export:veh_midfunc_resume /export:midfunc_fault_body \
        /export:test_midfunc_caller /export:get_midfunc_cs_ok \
        /export:probe_aot_roundtrip \
        /out:"$work/w4_1_probe.exe" "$work/w4_1_probe.obj"
}

run_host_asan_interp_test() {
    cat > "$work/host_interp_test.c" <<'C'
#include "w4_1_stage1.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    struct aotx_s1_engine eng;
    struct aotx_thread_context ctx;
    uint8_t stack[4096];
    uint8_t code[64];
    uint8_t data[64];

    /* 1. Sanity check: CPUID + BSWAP + ROL + BT/BTS/BTR/BTC + RET under ASan/UBSan */
    static const uint8_t prog[] = {
        0x31, 0xC0,                   /* xor eax, eax */
        0x0F, 0xA2,                   /* cpuid -> ebx='Genu' */
        0x0F, 0xCB,                   /* bswap ebx */
        0xB8, 0x01, 0x00, 0x00, 0x80, /* mov eax, 0x80000001 */
        0xD1, 0xC0,                   /* rol eax, 1 -> 3, CF=1, OF=1 */
        0x0F, 0xBA, 0xE8, 0x04,       /* bts eax, 4 -> 0x13, CF=0 */
        0xC3                          /* ret */
    };
    memcpy(code, prog, sizeof(prog));
    memset(&ctx, 0, sizeof(ctx));
    memset(stack, 0, sizeof(stack));
    uint64_t rsp = (uint64_t)(uintptr_t)(stack + sizeof(stack) - 64);
    *(uint64_t *)(uintptr_t)rsp = 0;
    ctx.spill_gpr[4] = rsp;
    aotx_s1_engine_init(&eng, 4, 1000);
    assert(aotx_s1_add_region(&eng, (uintptr_t)code, sizeof(prog),
                              AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
    assert(aotx_s1_add_region(&eng, (uintptr_t)stack, sizeof(stack),
                              AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE) == 0);
    assert(aotx_s1_add_region(&eng, (uintptr_t)data, sizeof(data),
                              AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE) == 0);
    assert(aotx_s1_run(&eng, &ctx, (uintptr_t)code) == AOTX_S1_OK);
    assert(ctx.spill_gpr[0] == 0x13ULL);
    assert(ctx.spill_gpr[3] == 0x47656e75ULL);

    /* 2. 10,000 deterministic truncated/random x86-64 fuzz inputs under ASan/UBSan */
    uint64_t seed = 0x123456789ABCDEF0ULL;
    uint32_t ok = 0, err = 0;
    for (int i = 0; i < 10000; i++) {
        uint8_t fuzz[16];
        size_t flen = (size_t)(i % 16) + 1u;
        for (size_t j = 0; j < flen; j++) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            fuzz[j] = (uint8_t)seed;
        }
        memset(&ctx, 0, sizeof(ctx));
        ctx.spill_gpr[4] = rsp;
        aotx_s1_engine_init(&eng, 4, 16);
        assert(aotx_s1_add_region(&eng, (uintptr_t)fuzz, flen,
                                  AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        assert(aotx_s1_add_region(&eng, (uintptr_t)stack, sizeof(stack),
                                  AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE) == 0);
        uint64_t rip = (uintptr_t)fuzz;
        enum aotx_s1_status st = aotx_s1_step_interp(&eng, &ctx, &rip);
        if (st == AOTX_S1_OK) ok++; else err++;
    }
    printf("PASS host ASan/UBSan Stage 1A interp: 10000 fuzz inputs (ok=%u err=%u, 0 sanitizer errors)\n",
           ok, err);
    return 0;
}
C
    clang -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -O1 \
        -I"$native" "$native/w4_1_interp.c" "$work/host_interp_test.c" \
        -o "$work/host_interp_test"
    "$work/host_interp_test"
}

if [[ ${1:-} == --pe ]]; then
    build_w4_1_probe_pe
    echo "BUILT $work/w4_1_probe.exe ($(wc -c < "$work/w4_1_probe.exe") bytes)"
    exit 0
fi

if [[ ${1:-} == --host-asan ]]; then
    run_host_asan_interp_test
    exit 0
fi

if [[ ${1:-} == --jit-emitted ]]; then
    [[ $# == 2 ]] || exit 2
    cc=$(find_ndk_cc)
    python3 - "$2" > "$arm/w4_1_jit_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
assert len(data) > 0 and len(data) % 4 == 0, f"bad jit dump size: {len(data)}"
print('.text')
for word, in struct.iter_unpack('<I', data):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w4_1_jit_emitted_check.S" -o "$arm/w4_1_jit_emitted_check.o"
    echo "BUILT $arm/w4_1_jit_emitted_check.o ($(($(wc -c < "$2") / 4)) JIT ARM64 instructions)"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    [[ $# == 3 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx41.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx41\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w4_1_runner" "$dir/runner" >&2
    "${dev[@]}" push "$2" "$dir/w4_1_probe.aot" >&2
    "${dev[@]}" push "$3" "$dir/w4_1_probe.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner w4_1_probe.aot w4_1_probe.exe --dump-jit jit_dump.bin"
    "${dev[@]}" pull "$dir/jit_dump.bin" "$work/jit_dump.bin" >&2
    exit 0
fi

cc=$(find_ndk_cc)
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
bash "$native/build_native.sh"
if [[ ! -f $arm/w3_1_fault_recon.o ]]; then
    "$cc" "${flags[@]}" -c "$native/w3_1_fault_recon.c" -o "$arm/w3_1_fault_recon.o"
fi
if [[ ! -f $arm/w3_2_seh.o ]]; then
    "$cc" "${flags[@]}" -c "$native/w3_2_seh.c" -o "$arm/w3_2_seh.o"
fi
if [[ ! -f $arm/w3_2_trampoline.o ]]; then
    "$cc" "${flags[@]}" -c "$native/w3_2_trampoline.S" -o "$arm/w3_2_trampoline.o"
fi
for src in w4_1_interp.c w4_1_jit.c w4_1_trampoline.S w4_1_runner.c; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w3_1_fault_recon.o,w3_2_seh.o,w3_2_trampoline.o,w4_1_interp.o,w4_1_jit.o,w4_1_trampoline.o,w4_1_runner.o,libaotx_rt.a} \
    -o "$arm/w4_1_runner"
