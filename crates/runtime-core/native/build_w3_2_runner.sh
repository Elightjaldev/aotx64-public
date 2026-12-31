#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w32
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

build_seh_probe_pe() {
    cat > "$work/kernel32.def" <<'DEF'
LIBRARY KERNEL32.dll
EXPORTS
ExitProcess
GetModuleHandleA
GetProcAddress
DEF

    cat > "$work/ucrtbase.def" <<'DEF'
LIBRARY ucrtbase.dll
EXPORTS
RunCallbackDemo
DEF

    lld-link /lib /machine:x64 /def:"$work/kernel32.def" /out:"$work/kernel32.lib"
    lld-link /lib /machine:x64 /def:"$work/ucrtbase.def" /out:"$work/ucrtbase.lib"

    cat > "$work/seh_probe.s" <<'ASM'
.intel_syntax noprefix

.section .rdata,"dr"
s_kernel32: .asciz "kernel32.dll"
s_add_veh:  .asciz "AddVectoredExceptionHandler"
s_rem_veh:  .asciz "RemoveVectoredExceptionHandler"
s_raise:    .asciz "RaiseException"
s_unwind:   .asciz "RtlUnwindEx"
s_ntcont:   .asciz "NtContinue"
s_vprot:    .asciz "VirtualProtect"
s_capture:  .asciz "RtlCaptureContext"

.p2align 4
c_xmm6_pat:  .quad 0x6601660266036604, 0x6611661266136614
c_xmm7_pat:  .quad 0x7701770277037704, 0x7711771277137714
c_xmm8_pat:  .quad 0x8801880288038804, 0x8811881288138814
c_xmm9_pat:  .quad 0x9901990299039904, 0x9911991299139914
c_xmm10_pat: .quad 0xAA01AA02AA03AA04, 0xAA11AA12AA13AA14
c_xmm11_pat: .quad 0xBB01BB02BB03BB04, 0xBB11BB12BB13BB14
c_xmm12_pat: .quad 0xCC01CC02CC03CC04, 0xCC11CC12CC13CC14
c_xmm13_pat: .quad 0xDD01DD02DD03DD04, 0xDD11DD12DD13DD14
c_xmm14_pat: .quad 0xEE01EE02EE03EE04, 0xEE11EE12EE13EE14
c_xmm15_pat: .quad 0xFF01FF02FF03FF04, 0xFF11FF12FF13FF14
c_xmm_junk:  .quad 0xDEADBEEFBAADF00D, 0xBAD0C0DEFEEDFACE

.section .data,"dw"
.p2align 3
g_good_val_buf: .quad 0x00000000CAFEBABE
g_raise_params: .quad 0x1111222233334444, 0x5555666677778888

.section .bss,"bw"
.p2align 4
g_p_add_veh:    .quad 0
g_p_rem_veh:    .quad 0
g_p_raise:      .quad 0
g_p_unwind:     .quad 0
g_p_ntcont:     .quad 0
g_p_vprot:      .quad 0
g_p_capture:    .quad 0
g_old_prot:     .long 0
g_veh_log_len:  .long 0
.p2align 4
g_veh_log:      .space 64
g_fin_log_len:  .long 0
g_fin_pad:      .long 0
.p2align 4
g_fin_log:      .space 64
g_caught_code:  .long 0
g_callee_ok:    .long 0
g_caught_p0:    .quad 0
g_caught_p1:    .quad 0
g_nested_val:   .quad 0
g_nt_saved_rsp: .quad 0
.p2align 4
g_nt_ctx_buf:   .space 1280
.p2align 4
g_tmp_xmm:      .space 16

.text

/* Entry stub (runner calls exported test functions directly). */
.globl entry
.seh_proc entry
entry:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    xor ecx, ecx
    call qword ptr [rip + __imp_ExitProcess]
    add rsp, 0x28
    ret
.seh_endproc

/* Resolve SEH/VEH Win32 APIs via GetModuleHandleA + GetProcAddress. */
.globl init_apis
.seh_proc init_apis
init_apis:
    push rbx
    .seh_pushreg rbx
    sub rsp, 0x20
    .seh_stackalloc 0x20
    .seh_endprologue
    lea rcx, [rip + s_kernel32]
    call qword ptr [rip + __imp_GetModuleHandleA]
    mov rbx, rax
    test rbx, rbx
    jz .Linit_fail

    mov rcx, rbx
    lea rdx, [rip + s_add_veh]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_add_veh], rax

    mov rcx, rbx
    lea rdx, [rip + s_rem_veh]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_rem_veh], rax

    mov rcx, rbx
    lea rdx, [rip + s_raise]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_raise], rax

    mov rcx, rbx
    lea rdx, [rip + s_unwind]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_unwind], rax

    mov rcx, rbx
    lea rdx, [rip + s_ntcont]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_ntcont], rax

    mov rcx, rbx
    lea rdx, [rip + s_vprot]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_vprot], rax

    mov rcx, rbx
    lea rdx, [rip + s_capture]
    call qword ptr [rip + __imp_GetProcAddress]
    mov qword ptr [rip + g_p_capture], rax

    mov eax, 1
    jmp .Linit_ret
.Linit_fail:
    xor eax, eax
.Linit_ret:
    add rsp, 0x20
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 1. VEH First/Last ordering + RemoveVectoredExceptionHandler
 * ============================================================================ */
.globl veh_log_first
.seh_proc veh_log_first
veh_log_first:
    .seh_endprologue
    mov eax, dword ptr [rip + g_veh_log_len]
    lea rdx, [rip + g_veh_log]
    mov dword ptr [rdx + rax*4], 1
    add eax, 1
    mov dword ptr [rip + g_veh_log_len], eax
    xor eax, eax /* EXCEPTION_CONTINUE_SEARCH */
    ret
.seh_endproc

.globl veh_log_last1
.seh_proc veh_log_last1
veh_log_last1:
    .seh_endprologue
    mov eax, dword ptr [rip + g_veh_log_len]
    lea rdx, [rip + g_veh_log]
    mov dword ptr [rdx + rax*4], 2
    add eax, 1
    mov dword ptr [rip + g_veh_log_len], eax
    xor eax, eax /* EXCEPTION_CONTINUE_SEARCH */
    ret
.seh_endproc

.globl veh_log_last2_cont
.seh_proc veh_log_last2_cont
veh_log_last2_cont:
    .seh_endprologue
    mov eax, dword ptr [rip + g_veh_log_len]
    lea rdx, [rip + g_veh_log]
    mov dword ptr [rdx + rax*4], 3
    add eax, 1
    mov dword ptr [rip + g_veh_log_len], eax
    mov eax, -1 /* EXCEPTION_CONTINUE_EXECUTION */
    ret
.seh_endproc

.globl test_veh_order_and_remove
.seh_proc test_veh_order_and_remove
test_veh_order_and_remove:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    sub rsp, 0x20
    .seh_stackalloc 0x20
    .seh_endprologue

    mov dword ptr [rip + g_veh_log_len], 0

    xor ecx, ecx /* First=0 -> last1 */
    lea rdx, [rip + veh_log_last1]
    call qword ptr [rip + g_p_add_veh]
    mov rbx, rax

    mov ecx, 1 /* First=1 -> first (must run before last1!) */
    lea rdx, [rip + veh_log_first]
    call qword ptr [rip + g_p_add_veh]
    mov rsi, rax

    xor ecx, ecx /* First=0 -> last2 (runs after last1, returns -1) */
    lea rdx, [rip + veh_log_last2_cont]
    call qword ptr [rip + g_p_add_veh]
    mov rdi, rax

    /* First raise: expected log [1, 2, 3] */
    mov ecx, 0xE0001001
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + g_p_raise]

    /* Remove veh_log_first */
    mov rcx, rsi
    call qword ptr [rip + g_p_rem_veh]

    /* Second raise: expected log [1, 2, 3, 2, 3] */
    mov ecx, 0xE0001001
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + g_p_raise]

    mov rcx, rbx
    call qword ptr [rip + g_p_rem_veh]
    mov rcx, rdi
    call qword ptr [rip + g_p_rem_veh]

    /* Verify exact log sequence [1, 2, 3, 2, 3] */
    mov eax, dword ptr [rip + g_veh_log_len]
    cmp eax, 5
    jne .Lveh_bad
    lea rdx, [rip + g_veh_log]
    cmp dword ptr [rdx + 0], 1
    jne .Lveh_bad
    cmp dword ptr [rdx + 4], 2
    jne .Lveh_bad
    cmp dword ptr [rdx + 8], 3
    jne .Lveh_bad
    cmp dword ptr [rdx + 12], 2
    jne .Lveh_bad
    cmp dword ptr [rdx + 16], 3
    jne .Lveh_bad
    mov eax, 1
    jmp .Lveh_ret
.Lveh_bad:
    xor eax, eax
.Lveh_ret:
    add rsp, 0x20
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 2. VEH PAGE_GUARD style direct resume (W3-0-F1: Rip unchanged, x24-GPR unchanged)
 * ============================================================================ */
.globl veh_page_guard
.seh_proc veh_page_guard
veh_page_guard:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rax, qword ptr [rcx + 0]     /* ExceptionRecord* */
    mov rdx, qword ptr [rax + 0x28]  /* ExceptionInformation[1] = fault_va */
    mov rcx, rdx
    mov edx, 4096
    mov r8d, 0x04                    /* PAGE_READWRITE */
    lea r9, [rip + g_old_prot]
    call qword ptr [rip + g_p_vprot]
    mov eax, -1 /* EXCEPTION_CONTINUE_EXECUTION */
    add rsp, 0x28
    ret
.seh_endproc

.globl test_veh_page_guard
.seh_proc test_veh_page_guard
test_veh_page_guard:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rbx, rcx /* guard_page (PROT_READ) */

    mov ecx, 1
    lea rdx, [rip + veh_page_guard]
    call qword ptr [rip + g_p_add_veh]
    mov rsi, rax

    movabs r10, 0xCAFE123456789ABC
    mov qword ptr [rbx], r10 /* SIGSEGV write -> VEH unprotects -> resumes here! */

    mov rcx, rsi
    call qword ptr [rip + g_p_rem_veh]

    mov rax, qword ptr [rbx]
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 3. W3-0-N1 stale-x24 protection (Rip unchanged, VEH fixes RBX -> reads 0xCAFEBABE!)
 * ============================================================================ */
.globl veh_fix_rbx
.seh_proc veh_fix_rbx
veh_fix_rbx:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]    /* ContextRecord* */
    lea rdx, [rip + g_good_val_buf]
    mov qword ptr [rax + 0x90], rdx /* CONTEXT.Rbx = &g_good_val_buf */
    mov eax, -1 /* EXCEPTION_CONTINUE_EXECUTION */
    ret
.seh_endproc

.globl fault_read_rbx
.seh_proc fault_read_rbx
fault_read_rbx:
    push rbx
    .seh_pushreg rbx
    .seh_endprologue
    mov rbx, rcx
    mov rax, qword ptr [rbx] /* Faults on unmapped RBX; VEH updates CONTEXT.Rbx! */
    pop rbx
    ret
.seh_endproc

.globl test_w3_0_n1_stale_x24
.seh_proc test_w3_0_n1_stale_x24
test_w3_0_n1_stale_x24:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rbx, rcx /* unmapped_va */

    mov ecx, 1
    lea rdx, [rip + veh_fix_rbx]
    call qword ptr [rip + g_p_add_veh]
    mov rsi, rax

    mov rcx, rbx
    call fault_read_rbx
    mov rbx, rax

    mov rcx, rsi
    call qword ptr [rip + g_p_rem_veh]

    mov rax, rbx
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 4. VEH Rip != fault_guest_rip redirect loop (sp_delta == 0) + mid-function check
 * ============================================================================ */
.globl redirect_recovery_fn
.seh_proc redirect_recovery_fn
redirect_recovery_fn:
    .seh_endprologue
    add rax, 1
    ret
.seh_endproc

.globl fault_leaf_for_redirect
.seh_proc fault_leaf_for_redirect
fault_leaf_for_redirect:
    .seh_endprologue
    mov rax, qword ptr [rcx]
    ret
.seh_endproc

.globl veh_redirect_entry
.seh_proc veh_redirect_entry
veh_redirect_entry:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]    /* ContextRecord* */
    lea rdx, [rip + redirect_recovery_fn]
    mov qword ptr [rax + 0xF8], rdx /* CONTEXT.Rip = redirect_recovery_fn */
    mov qword ptr [rax + 0x78], 0x100 /* CONTEXT.Rax = 0x100 */
    mov eax, -1 /* EXCEPTION_CONTINUE_EXECUTION */
    ret
.seh_endproc

.globl test_veh_rip_redirect_loop
.seh_proc test_veh_rip_redirect_loop
test_veh_rip_redirect_loop:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r12
    .seh_pushreg r12
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rbx, rcx /* unmapped_va */

    mov ecx, 1
    lea rdx, [rip + veh_redirect_entry]
    call qword ptr [rip + g_p_add_veh]
    mov rsi, rax

    xor rdi, rdi /* accumulator */
    mov r12d, 5  /* 5 iterations */
.Lredir_loop:
    mov rcx, rbx
    call fault_leaf_for_redirect
    add rdi, rax
    sub r12d, 1
    jnz .Lredir_loop

    mov rcx, rsi
    call qword ptr [rip + g_p_rem_veh]

    mov rax, rdi
    add rsp, 0x28
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

.globl veh_redirect_midfunc
.seh_proc veh_redirect_midfunc
veh_redirect_midfunc:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]    /* ContextRecord* */
    lea rdx, [rip + redirect_recovery_fn + 4] /* mid-function RVA, NOT in fn_dir! */
    mov qword ptr [rax + 0xF8], rdx
    mov eax, -1
    ret
.seh_endproc

.globl test_veh_midfunc_redirect
.seh_proc test_veh_midfunc_redirect
test_veh_midfunc_redirect:
    push rbx
    .seh_pushreg rbx
    sub rsp, 0x20
    .seh_stackalloc 0x20
    .seh_endprologue
    mov rbx, rcx
    mov ecx, 1
    lea rdx, [rip + veh_redirect_midfunc]
    call qword ptr [rip + g_p_add_veh]
    mov rcx, rbx
    call fault_leaf_for_redirect
    add rsp, 0x20
    pop rbx
    ret
.seh_endproc

/* ============================================================================
 * 5 & 6. Table-based SEH (.pdata/.xdata) + Multi-frame RtlUnwindEx (__finally)
 *        outer_try -> middle_finally -> inner_finally -> fault_leaf
 * ============================================================================ */

/* Guest __C_specific_handler-compatible LanguageHandler (called via reverse thunk!).
 * RCX = ExceptionRecord*, RDX = EstablisherFrame, R8 = ContextRecord*, R9 = DispatcherContext* */
.globl guest_c_specific_handler
.seh_proc guest_c_specific_handler
guest_c_specific_handler:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r12
    .seh_pushreg r12
    sub rsp, 0x48
    .seh_stackalloc 0x48
    .seh_endprologue

    /* Ignore unwind pass if called during unwinding (ExceptionFlags & 0x66). */
    mov eax, dword ptr [rcx + 4]
    test eax, 0x66
    jnz .Lcsh_search

    /* Record ExceptionCode and ExceptionInformation[0..1]. */
    mov eax, dword ptr [rcx + 0]
    mov dword ptr [rip + g_caught_code], eax
    mov r10, qword ptr [rcx + 0x20]
    mov qword ptr [rip + g_caught_p0], r10
    mov r10, qword ptr [rcx + 0x28]
    mov qword ptr [rip + g_caught_p1], r10

    /* Read SCOPE_TABLE from DispatcherContext->HandlerData (+0x38):
     *   +0x00: Count (u32)
     *   +0x04: BeginRva (u32)
     *   +0x08: EndRva (u32)
     *   +0x0C: HandlerRva (u32)
     *   +0x10: JumpTargetRva (u32) */
    mov rbx, qword ptr [r9 + 0x08] /* ImageBase */
    mov rsi, qword ptr [r9 + 0x38] /* HandlerData -> SCOPE_TABLE */
    mov r10, qword ptr [r9 + 0x00] /* ControlPc */
    sub r10, rbx                   /* rel_pc = ControlPc - ImageBase */

    mov r11d, dword ptr [rsi + 4]  /* BeginRva */
    cmp r10d, r11d
    jb .Lcsh_search
    mov r11d, dword ptr [rsi + 8]  /* EndRva */
    cmp r10d, r11d
    jae .Lcsh_search

    /* In scope! Compute TargetIp = ImageBase + JumpTargetRva and call RtlUnwindEx! */
    mov edi, dword ptr [rsi + 16]
    add rdi, rbx /* TargetIp */

    mov r12, rcx /* ExceptionRecord* */
    mov r10d, dword ptr [r12 + 0] /* ReturnValue = ExceptionCode */

    /* RtlUnwindEx(TargetFrame=Est, TargetIp, ExcRec, ReturnVal, OrigCtx, 0) */
    mov rcx, rdx /* TargetFrame = EstablisherFrame */
    mov rdx, rdi /* TargetIp */
    mov qword ptr [rsp + 0x20], r8 /* 5th arg: OriginalContext */
    mov qword ptr [rsp + 0x28], 0  /* 6th arg: HistoryTable */
    mov r8, r12  /* 3rd arg: ExceptionRecord */
    mov r9, r10  /* 4th arg: ReturnValue */
    call qword ptr [rip + g_p_unwind]

.Lcsh_search:
    mov eax, 1 /* ExceptionContinueSearch */
    add rsp, 0x48
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

/* Guest termination handlers (UNW_FLAG_UHANDLER) for inner_finally (10) & middle_finally (20). */
.globl inner_uhandler
.seh_proc inner_uhandler
inner_uhandler:
    .seh_endprologue
    mov eax, dword ptr [rcx + 4] /* ExceptionFlags */
    test eax, 0x02               /* EXCEPTION_UNWINDING */
    jz .Linner_u_done
    mov eax, dword ptr [rip + g_fin_log_len]
    lea rdx, [rip + g_fin_log]
    mov dword ptr [rdx + rax*4], 10
    add eax, 1
    mov dword ptr [rip + g_fin_log_len], eax
.Linner_u_done:
    mov eax, 1 /* ExceptionContinueSearch */
    ret
.seh_endproc

.globl middle_uhandler
.seh_proc middle_uhandler
middle_uhandler:
    .seh_endprologue
    mov eax, dword ptr [rcx + 4]
    test eax, 0x02 /* EXCEPTION_UNWINDING */
    jz .Lmid_u_done
    mov eax, dword ptr [rip + g_fin_log_len]
    lea rdx, [rip + g_fin_log]
    mov dword ptr [rdx + rax*4], 20
    add eax, 1
    mov dword ptr [rip + g_fin_log_len], eax
.Lmid_u_done:
    mov eax, 1
    ret
.seh_endproc

/* fault_leaf(mode=rcx, fault_va=rdx):
 * mode 0 = SIGSEGV read, mode 1 = DIV_ZERO, mode 2 = RaiseException(0xE000BEEF, 0, 2, params) */
.globl seh_fault_leaf
.seh_proc seh_fault_leaf
seh_fault_leaf:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    cmp ecx, 0
    je .Lleaf_segv
    cmp ecx, 1
    je .Lleaf_div0
    /* mode 2: RaiseException(0xE000BEEF, 0, 2, &g_raise_params) */
    mov ecx, 0xE000BEEF
    xor edx, edx
    mov r8d, 2
    lea r9, [rip + g_raise_params]
    call qword ptr [rip + g_p_raise]
    xor eax, eax
    add rsp, 0x28
    ret
.Lleaf_segv:
    mov rax, qword ptr [rdx]
    add rsp, 0x28
    ret
.Lleaf_div0:
    xor edx, edx
    mov eax, 100
    xor ecx, ecx
    div ecx
    add rsp, 0x28
    ret
.seh_endproc

/* inner_finally: exercises UWOP_ALLOC_SMALL + UWOP_SAVE_NONVOL + UNW_FLAG_UHANDLER. */
.globl seh_inner_finally
.seh_proc seh_inner_finally
seh_inner_finally:
    sub rsp, 0x48
    .seh_stackalloc 0x48
    mov qword ptr [rsp + 0x20], rbx
    .seh_savereg rbx, 0x20
    mov qword ptr [rsp + 0x28], r12
    .seh_savereg r12, 0x28
    .seh_endprologue
    /* Clobber RBX and R12 with junk before calling leaf! */
    movabs rbx, 0x1111111111111111
    movabs r12, 0x2222222222222222
    call seh_fault_leaf
    mov rbx, qword ptr [rsp + 0x20]
    mov r12, qword ptr [rsp + 0x28]
    add rsp, 0x48
    ret
.seh_handler inner_uhandler, @unwind
.seh_endproc

/* middle_finally: exercises UWOP_PUSH_NONVOL + UWOP_ALLOC_LARGE + UWOP_SAVE_XMM128
 *                 + UWOP_SET_FPREG + UNW_FLAG_UHANDLER! */
.globl seh_middle_finally
.seh_proc seh_middle_finally
seh_middle_finally:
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
    sub rsp, 0x128
    .seh_stackalloc 0x128
    movaps xmmword ptr [rsp + 0x20], xmm6
    .seh_savexmm xmm6, 0x20
    movaps xmmword ptr [rsp + 0x30], xmm7
    .seh_savexmm xmm7, 0x30
    movaps xmmword ptr [rsp + 0x40], xmm8
    .seh_savexmm xmm8, 0x40
    movaps xmmword ptr [rsp + 0x50], xmm9
    .seh_savexmm xmm9, 0x50
    movaps xmmword ptr [rsp + 0x60], xmm10
    .seh_savexmm xmm10, 0x60
    movaps xmmword ptr [rsp + 0x70], xmm11
    .seh_savexmm xmm11, 0x70
    movaps xmmword ptr [rsp + 0x80], xmm12
    .seh_savexmm xmm12, 0x80
    movaps xmmword ptr [rsp + 0x90], xmm13
    .seh_savexmm xmm13, 0x90
    movaps xmmword ptr [rsp + 0xA0], xmm14
    .seh_savexmm xmm14, 0xA0
    movaps xmmword ptr [rsp + 0xB0], xmm15
    .seh_savexmm xmm15, 0xB0
    lea rbp, [rsp + 0x20]
    .seh_setframe rbp, 0x20
    .seh_endprologue

    /* Deliberately clobber ALL outer callee-saved GPRs (except active FP RBP)
     * and ALL 128 bits of XMM6..XMM15 so restoration is proven via .pdata/.xdata! */
    movabs rbx, 0xBAD0000000000003
    movabs rsi, 0xBAD0000000000006
    movabs rdi, 0xBAD0000000000007
    movabs r12, 0xBAD0000000000012
    movabs r13, 0xBAD0000000000013
    movabs r14, 0xBAD0000000000014
    movabs r15, 0xBAD0000000000015
    movaps xmm6,  xmmword ptr [rip + c_xmm_junk]
    movaps xmm7,  xmmword ptr [rip + c_xmm_junk]
    movaps xmm8,  xmmword ptr [rip + c_xmm_junk]
    movaps xmm9,  xmmword ptr [rip + c_xmm_junk]
    movaps xmm10, xmmword ptr [rip + c_xmm_junk]
    movaps xmm11, xmmword ptr [rip + c_xmm_junk]
    movaps xmm12, xmmword ptr [rip + c_xmm_junk]
    movaps xmm13, xmmword ptr [rip + c_xmm_junk]
    movaps xmm14, xmmword ptr [rip + c_xmm_junk]
    movaps xmm15, xmmword ptr [rip + c_xmm_junk]

    call seh_inner_finally

    movaps xmm6,  xmmword ptr [rsp + 0x20]
    movaps xmm7,  xmmword ptr [rsp + 0x30]
    movaps xmm8,  xmmword ptr [rsp + 0x40]
    movaps xmm9,  xmmword ptr [rsp + 0x50]
    movaps xmm10, xmmword ptr [rsp + 0x60]
    movaps xmm11, xmmword ptr [rsp + 0x70]
    movaps xmm12, xmmword ptr [rsp + 0x80]
    movaps xmm13, xmmword ptr [rsp + 0x90]
    movaps xmm14, xmmword ptr [rsp + 0xA0]
    movaps xmm15, xmmword ptr [rsp + 0xB0]
    add rsp, 0x128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
.seh_handler middle_uhandler, @unwind
.seh_endproc

/* outer_try_except_landing: receives TargetFrame RSP and restored callee-saved
 * GPRs/XMMs from RtlUnwindEx, verifies EVERY single one, and runs outer_try's epilogue! */
.globl outer_try_except_landing
.seh_proc outer_try_except_landing
outer_try_except_landing:
    .seh_endprologue
    mov r11, rax /* preserve ReturnValue (ExceptionCode) */
    mov dword ptr [rip + g_callee_ok], 0

    /* Verify all 8 Win64 callee-saved GPRs restored to outer_try's exact canaries. */
    movabs r10, 0x0B0B0B0B0B0B0B0B
    cmp rbx, r10
    jne .Lcs_done
    movabs r10, 0x0505050505050505
    cmp rbp, r10
    jne .Lcs_done
    movabs r10, 0x0606060606060606
    cmp rsi, r10
    jne .Lcs_done
    movabs r10, 0x0707070707070707
    cmp rdi, r10
    jne .Lcs_done
    movabs r10, 0x1212121212121212
    cmp r12, r10
    jne .Lcs_done
    movabs r10, 0x1313131313131313
    cmp r13, r10
    jne .Lcs_done
    movabs r10, 0x1414141414141414
    cmp r14, r10
    jne .Lcs_done
    movabs r10, 0x1515151515151515
    cmp r15, r10
    jne .Lcs_done

    /* Verify ALL 128 bits of XMM6..XMM15 restored! */
.macro check_xmm reg, pat
    movaps xmmword ptr [rip + g_tmp_xmm], \reg
    mov r10, qword ptr [rip + g_tmp_xmm]
    cmp r10, qword ptr [rip + \pat]
    jne .Lcs_done
    mov r10, qword ptr [rip + g_tmp_xmm + 8]
    cmp r10, qword ptr [rip + \pat + 8]
    jne .Lcs_done
.endm
    check_xmm xmm6,  c_xmm6_pat
    check_xmm xmm7,  c_xmm7_pat
    check_xmm xmm8,  c_xmm8_pat
    check_xmm xmm9,  c_xmm9_pat
    check_xmm xmm10, c_xmm10_pat
    check_xmm xmm11, c_xmm11_pat
    check_xmm xmm12, c_xmm12_pat
    check_xmm xmm13, c_xmm13_pat
    check_xmm xmm14, c_xmm14_pat
    check_xmm xmm15, c_xmm15_pat

    mov dword ptr [rip + g_callee_ok], 1
.Lcs_done:
    mov rax, r11 /* return ExceptionCode to outer_try's caller */
    movaps xmm6,  xmmword ptr [rsp + 0x20]
    movaps xmm7,  xmmword ptr [rsp + 0x30]
    movaps xmm8,  xmmword ptr [rsp + 0x40]
    movaps xmm9,  xmmword ptr [rsp + 0x50]
    movaps xmm10, xmmword ptr [rsp + 0x60]
    movaps xmm11, xmmword ptr [rsp + 0x70]
    movaps xmm12, xmmword ptr [rsp + 0x80]
    movaps xmm13, xmmword ptr [rsp + 0x90]
    movaps xmm14, xmmword ptr [rsp + 0xA0]
    movaps xmm15, xmmword ptr [rsp + 0xB0]
    add rsp, 0x128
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

/* outer_try(mode=rcx, fault_va=rdx): has real .pdata/.xdata SCOPE_TABLE & EHANDLER! */
.globl seh_outer_try
.seh_proc seh_outer_try
seh_outer_try:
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
    sub rsp, 0x128
    .seh_stackalloc 0x128
    movaps xmmword ptr [rsp + 0x20], xmm6
    .seh_savexmm xmm6, 0x20
    movaps xmmword ptr [rsp + 0x30], xmm7
    .seh_savexmm xmm7, 0x30
    movaps xmmword ptr [rsp + 0x40], xmm8
    .seh_savexmm xmm8, 0x40
    movaps xmmword ptr [rsp + 0x50], xmm9
    .seh_savexmm xmm9, 0x50
    movaps xmmword ptr [rsp + 0x60], xmm10
    .seh_savexmm xmm10, 0x60
    movaps xmmword ptr [rsp + 0x70], xmm11
    .seh_savexmm xmm11, 0x70
    movaps xmmword ptr [rsp + 0x80], xmm12
    .seh_savexmm xmm12, 0x80
    movaps xmmword ptr [rsp + 0x90], xmm13
    .seh_savexmm xmm13, 0x90
    movaps xmmword ptr [rsp + 0xA0], xmm14
    .seh_savexmm xmm14, 0xA0
    movaps xmmword ptr [rsp + 0xB0], xmm15
    .seh_savexmm xmm15, 0xB0
    .seh_endprologue

    mov dword ptr [rip + g_fin_log_len], 0
    mov dword ptr [rip + g_caught_code], 0
    mov dword ptr [rip + g_callee_ok], 0

    /* Load known canary values into ALL callee-saved GPRs and 128-bit XMM6..XMM15. */
    movabs rbx, 0x0B0B0B0B0B0B0B0B
    movabs rbp, 0x0505050505050505
    movabs rsi, 0x0606060606060606
    movabs rdi, 0x0707070707070707
    movabs r12, 0x1212121212121212
    movabs r13, 0x1313131313131313
    movabs r14, 0x1414141414141414
    movabs r15, 0x1515151515151515
    movaps xmm6,  xmmword ptr [rip + c_xmm6_pat]
    movaps xmm7,  xmmword ptr [rip + c_xmm7_pat]
    movaps xmm8,  xmmword ptr [rip + c_xmm8_pat]
    movaps xmm9,  xmmword ptr [rip + c_xmm9_pat]
    movaps xmm10, xmmword ptr [rip + c_xmm10_pat]
    movaps xmm11, xmmword ptr [rip + c_xmm11_pat]
    movaps xmm12, xmmword ptr [rip + c_xmm12_pat]
    movaps xmm13, xmmword ptr [rip + c_xmm13_pat]
    movaps xmm14, xmmword ptr [rip + c_xmm14_pat]
    movaps xmm15, xmmword ptr [rip + c_xmm15_pat]

.Louter_try_begin:
    call seh_middle_finally
.Louter_try_end:

    movaps xmm6,  xmmword ptr [rsp + 0x20]
    movaps xmm7,  xmmword ptr [rsp + 0x30]
    movaps xmm8,  xmmword ptr [rsp + 0x40]
    movaps xmm9,  xmmword ptr [rsp + 0x50]
    movaps xmm10, xmmword ptr [rsp + 0x60]
    movaps xmm11, xmmword ptr [rsp + 0x70]
    movaps xmm12, xmmword ptr [rsp + 0x80]
    movaps xmm13, xmmword ptr [rsp + 0x90]
    movaps xmm14, xmmword ptr [rsp + 0xA0]
    movaps xmm15, xmmword ptr [rsp + 0xB0]
    add rsp, 0x128
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
.seh_handler guest_c_specific_handler, @except
.seh_handlerdata
    .long 1
    .rva .Louter_try_begin
    .rva .Louter_try_end
    .long 1
    .rva outer_try_except_landing
.text
.seh_endproc

/* Exported query helpers so runner can verify guest-side SEH logs directly. */
.globl get_seh_telemetry
.seh_proc get_seh_telemetry
get_seh_telemetry:
    .seh_endprologue
    /* Writes {fin_len, fin0, fin1, callee_ok, caught_code, p0, p1} to [rcx]. */
    mov eax, dword ptr [rip + g_fin_log_len]
    mov dword ptr [rcx + 0], eax
    mov eax, dword ptr [rip + g_fin_log + 0]
    mov dword ptr [rcx + 4], eax
    mov eax, dword ptr [rip + g_fin_log + 4]
    mov dword ptr [rcx + 8], eax
    mov eax, dword ptr [rip + g_callee_ok]
    mov dword ptr [rcx + 12], eax
    mov eax, dword ptr [rip + g_caught_code]
    mov dword ptr [rcx + 16], eax
    mov rdx, qword ptr [rip + g_caught_p0]
    mov qword ptr [rcx + 24], rdx
    mov rdx, qword ptr [rip + g_caught_p1]
    mov qword ptr [rcx + 32], rdx
    ret
.seh_endproc

/* ============================================================================
 * 6b. Direct NtContinue test
 * ============================================================================ */
.globl nt_continue_landing
.seh_proc nt_continue_landing
nt_continue_landing:
    .seh_endprologue
    mov edx, 0x1337C0DE
    cmp eax, edx
    jne .Lnt_bad
    mov edx, 0x42424242
    cmp ebx, edx
    jne .Lnt_bad
    mov eax, 0x9001
    ret
.Lnt_bad:
    xor eax, eax
    ret
.seh_endproc

.globl test_nt_continue
.seh_proc test_nt_continue
test_nt_continue:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    lea rax, [rsp + 0x28]
    mov qword ptr [rip + g_nt_saved_rsp], rax
    lea rcx, [rip + g_nt_ctx_buf]
    call qword ptr [rip + g_p_capture]

    lea rax, [rip + g_nt_ctx_buf]
    lea rdx, [rip + nt_continue_landing]
    mov qword ptr [rax + 0xF8], rdx /* Rip */
    mov rdx, qword ptr [rip + g_nt_saved_rsp]
    mov qword ptr [rax + 0x98], rdx /* Rsp = test_nt_continue entry RSP ([Rsp] = caller ret) */
    mov qword ptr [rax + 0x78], 0x1337C0DE /* Rax */
    mov qword ptr [rax + 0x90], 0x42424242 /* Rbx */
    mov dword ptr [rax + 0x34], 0x3F80     /* MxCsr */

    mov rcx, rax
    xor edx, edx
    call qword ptr [rip + g_p_ntcont]
    xor eax, eax
    add rsp, 0x28
    ret
.seh_endproc

/* ============================================================================
 * 7. Reverse-thunk boundary unwinding (7a caught inside cb, 7b uncaught stop)
 * ============================================================================ */
.globl cb_inner_uhandler
.seh_proc cb_inner_uhandler
cb_inner_uhandler:
    .seh_endprologue
    mov eax, dword ptr [rcx + 4]
    test eax, 0x02 /* EXCEPTION_UNWINDING */
    jz .Lcb_u_done
    mov eax, dword ptr [rip + g_fin_log_len]
    lea rdx, [rip + g_fin_log]
    mov dword ptr [rdx + rax*4], 33
    add eax, 1
    mov dword ptr [rip + g_fin_log_len], eax
.Lcb_u_done:
    mov eax, 1
    ret
.seh_endproc

.globl cb_inner_finally
.seh_proc cb_inner_finally
cb_inner_finally:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov rdx, rcx /* fault_va */
    xor ecx, ecx /* mode 0 = SIGSEGV */
    call seh_fault_leaf
    add rsp, 0x28
    ret
.seh_handler cb_inner_uhandler, @unwind
.seh_endproc

.globl rev_cb_caught_landing
.seh_proc rev_cb_caught_landing
rev_cb_caught_landing:
    .seh_endprologue
    mov eax, 0x7777
    add rsp, 0x28
    ret
.seh_endproc

.globl rev_cb_caught
.seh_proc rev_cb_caught
rev_cb_caught:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
.Lrev_c_begin:
    call cb_inner_finally
.Lrev_c_end:
    xor eax, eax
    add rsp, 0x28
    ret
.seh_handler guest_c_specific_handler, @except
.seh_handlerdata
    .long 1
    .rva .Lrev_c_begin
    .rva .Lrev_c_end
    .long 1
    .rva rev_cb_caught_landing
.text
.seh_endproc

.globl rev_cb_uncaught
.seh_proc rev_cb_uncaught
rev_cb_uncaught:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    call cb_inner_finally
    xor eax, eax
    add rsp, 0x28
    ret
.seh_endproc

.globl test_rev_thunk_caught
.seh_proc test_rev_thunk_caught
test_rev_thunk_caught:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov dword ptr [rip + g_fin_log_len], 0
    mov rdx, rcx /* a1 = fault_va */
    lea rcx, [rip + rev_cb_caught]
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + __imp_RunCallbackDemo]
    add rsp, 0x28
    ret
.seh_endproc

.globl test_rev_thunk_boundary
.seh_proc test_rev_thunk_boundary
test_rev_thunk_boundary:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov dword ptr [rip + g_fin_log_len], 0
    mov rdx, rcx /* a1 = fault_va */
    lea rcx, [rip + rev_cb_uncaught]
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + __imp_RunCallbackDemo]
    /* Native RunCallbackDemo cleanly returns STATUS_UNWIND_CONSOLIDATE (0x80000029)
     * after cb_inner_finally ran and reverse-thunk boundary restored native sp! */
    add rsp, 0x28
    ret
.seh_endproc

/* ============================================================================
 * 8. Nested exceptions (depth == 2) + Recursion overflow cap (depth > 8)
 * ============================================================================ */
.globl nested_inner_landing
.seh_proc nested_inner_landing
nested_inner_landing:
    .seh_endprologue
    mov eax, 0x777
    add rsp, 0x28
    ret
.seh_endproc

.globl nested_inner_try
.seh_proc nested_inner_try
nested_inner_try:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
.Lni_begin:
    mov ecx, 1 /* mode 1 = DIV_ZERO */
    xor edx, edx
    call seh_fault_leaf
.Lni_end:
    xor eax, eax
    add rsp, 0x28
    ret
.seh_handler guest_c_specific_handler, @except
.seh_handlerdata
    .long 1
    .rva .Lni_begin
    .rva .Lni_end
    .long 1
    .rva nested_inner_landing
.text
.seh_endproc

/* Outer handler triggers nested_inner_try (depth 1!) inside depth 0 handler! */
.globl nested_outer_handler
.seh_proc nested_outer_handler
nested_outer_handler:
    push rbx
    .seh_pushreg rbx
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r12
    .seh_pushreg r12
    sub rsp, 0x48
    .seh_stackalloc 0x48
    .seh_endprologue

    mov eax, dword ptr [rcx + 4]
    test eax, 0x66
    jnz .Lno_search

    mov rbx, rcx /* ExceptionRecord* */
    mov rsi, rdx /* EstablisherFrame */
    mov rdi, r8  /* ContextRecord* */
    mov r12, r9  /* DispatcherContext* */

    /* Nested exception #2 inside depth-0 handler! */
    call nested_inner_try
    add rax, 1 /* 0x777 + 1 = 0x778 */
    mov qword ptr [rip + g_nested_val], rax

    /* Unwind outer depth-0 frame to nested_outer_landing with ReturnValue=0x778! */
    mov rcx, rsi /* TargetFrame */
    lea rdx, [rip + nested_outer_landing]
    mov r8, rbx  /* ExceptionRecord */
    mov r9, rax  /* ReturnValue = 0x778 */
    mov qword ptr [rsp + 0x20], rdi
    mov qword ptr [rsp + 0x28], 0
    call qword ptr [rip + g_p_unwind]
.Lno_search:
    mov eax, 1
    add rsp, 0x48
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
.seh_endproc

.globl nested_outer_landing
.seh_proc nested_outer_landing
nested_outer_landing:
    .seh_endprologue
    add rsp, 0x28
    ret
.seh_endproc

.globl test_nested_exception
.seh_proc test_nested_exception
test_nested_exception:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
.Lno_begin:
    mov rdx, rcx /* fault_va */
    xor ecx, ecx /* mode 0 = SIGSEGV */
    call seh_fault_leaf
.Lno_end:
    xor eax, eax
    add rsp, 0x28
    ret
.seh_handler nested_outer_handler, @except
.seh_endproc

.globl veh_infinite_recurse
.seh_proc veh_infinite_recurse
veh_infinite_recurse:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov ecx, 0xE0009999
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + g_p_raise]
    xor eax, eax
    add rsp, 0x28
    ret
.seh_endproc

.globl test_recursion_cap
.seh_proc test_recursion_cap
test_recursion_cap:
    sub rsp, 0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov ecx, 1
    lea rdx, [rip + veh_infinite_recurse]
    call qword ptr [rip + g_p_add_veh]
    mov ecx, 0xE0009999
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rip + g_p_raise]
    add rsp, 0x28
    ret
.seh_endproc

/* ============================================================================
 * 9. Unhandled exception (no VEH / no SEH)
 * ============================================================================ */
.globl test_unhandled_segv
.seh_proc test_unhandled_segv
test_unhandled_segv:
    .seh_endprologue
    mov rax, qword ptr [rcx]
    ret
.seh_endproc

/* 10. W3-2 audit regression tests (F1, F2, F4a, F5, F6a, F7) */
.globl test_f1_ntcont_zero_ret
.seh_proc test_f1_ntcont_zero_ret
test_f1_ntcont_zero_ret:
    sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov qword ptr [rsp], 0; lea rcx, [rip + g_nt_ctx_buf]; call qword ptr [rip + g_p_capture]
    lea rax, [rip + g_nt_ctx_buf]; lea rdx, [rip + nt_continue_landing]
    mov qword ptr [rax + 0xF8], rdx; mov qword ptr [rax + 0x98], rsp
    mov rcx, rax; xor edx, edx; call qword ptr [rip + g_p_ntcont]
    xor eax, eax; add rsp, 0x28; ret
.seh_endproc
.globl rev_cb_f1_ntcont_outer
.seh_proc rev_cb_f1_ntcont_outer
rev_cb_f1_ntcont_outer:
    push rbx; .seh_pushreg rbx; sub rsp, 0x20; .seh_stackalloc 0x20; .seh_endprologue
    mov rbx, rcx; lea rcx, [rip + g_nt_ctx_buf]; call qword ptr [rip + g_p_capture]
    lea rax, [rip + g_nt_ctx_buf]; lea rdx, [rip + nt_continue_landing]
    mov qword ptr [rax + 0xF8], rdx; mov qword ptr [rax + 0x98], rbx
    mov rcx, rax; xor edx, edx; call qword ptr [rip + g_p_ntcont]
    xor eax, eax; add rsp, 0x20; pop rbx; ret
.seh_endproc
.globl test_f1_rev_ntcont_outer
.seh_proc test_f1_rev_ntcont_outer
test_f1_rev_ntcont_outer:
    sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    lea rdx, [rsp + 0x28]; lea rcx, [rip + rev_cb_f1_ntcont_outer]; xor r8d, r8d; xor r9d, r9d
    call qword ptr [rip + __imp_RunCallbackDemo]; add rsp, 0x28; ret
.seh_endproc
.globl veh_f2_rmw_mod
.seh_proc veh_f2_rmw_mod
veh_f2_rmw_mod:
    push rbx; .seh_pushreg rbx; sub rsp, 0x20; .seh_stackalloc 0x20; .seh_endprologue
    mov rbx, rcx; mov rax, qword ptr [rbx + 0]; mov rcx, qword ptr [rax + 0x28]
    mov edx, 4096; mov r8d, 0x04; lea r9, [rip + g_old_prot]; call qword ptr [rip + g_p_vprot]
    mov rax, qword ptr [rbx + 8]; mov qword ptr [rax + 0x88], 50; mov eax, -1
    add rsp, 0x20; pop rbx; ret
.seh_endproc
.globl test_f2_rmw
.seh_proc test_f2_rmw
test_f2_rmw:
    push rbx; .seh_pushreg rbx; sub rsp, 0x20; .seh_stackalloc 0x20; .seh_endprologue
    mov rbx, rcx; mov ecx, 1; lea rdx, [rip + veh_f2_rmw_mod]; call qword ptr [rip + g_p_add_veh]
    mov edx, 1; add qword ptr [rbx], rdx; mov rax, qword ptr [rbx]; add rsp, 0x20; pop rbx; ret
.seh_endproc
.globl veh_f2_add_reg_mem
.seh_proc veh_f2_add_reg_mem
veh_f2_add_reg_mem:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]; lea rdx, [rip + g_good_val_buf]
    mov qword ptr [rax + 0x90], rdx; mov qword ptr [rax + 0x78], 0x100; mov eax, -1; ret
.seh_endproc
.globl test_f2_add_reg_mem
.seh_proc test_f2_add_reg_mem
test_f2_add_reg_mem:
    push rbx; .seh_pushreg rbx; push rsi; .seh_pushreg rsi; sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov rbx, rcx; mov ecx, 1; lea rdx, [rip + veh_f2_add_reg_mem]; call qword ptr [rip + g_p_add_veh]; mov rsi, rax
    mov eax, 0x10; add rax, qword ptr [rbx]; mov rbx, rax
    mov rcx, rsi; call qword ptr [rip + g_p_rem_veh]; mov rax, rbx; add rsp, 0x28; pop rsi; pop rbx; ret
.seh_endproc
.globl veh_f2_mov_ah
.seh_proc veh_f2_mov_ah
veh_f2_mov_ah:
    push rbx; .seh_pushreg rbx; sub rsp, 0x20; .seh_stackalloc 0x20; .seh_endprologue
    mov rbx, rcx; mov rax, qword ptr [rbx + 0]; mov rcx, qword ptr [rax + 0x28]
    mov edx, 4096; mov r8d, 0x04; lea r9, [rip + g_old_prot]; call qword ptr [rip + g_p_vprot]
    mov rax, qword ptr [rbx + 8]; mov qword ptr [rax + 0x78], 0xA500; mov eax, -1
    add rsp, 0x20; pop rbx; ret
.seh_endproc
.globl test_f2_mov_ah
.seh_proc test_f2_mov_ah
test_f2_mov_ah:
    push rbx; .seh_pushreg rbx; push rsi; .seh_pushreg rsi; sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov rbx, rcx; mov ecx, 1; lea rdx, [rip + veh_f2_mov_ah]; call qword ptr [rip + g_p_add_veh]; mov rsi, rax
    mov eax, 0x5A00; mov byte ptr [rbx], ah
    mov rcx, rsi; call qword ptr [rip + g_p_rem_veh]; movzx eax, byte ptr [rbx]; add rsp, 0x28; pop rsi; pop rbx; ret
.seh_endproc
.globl f4_raise_landing
.seh_proc f4_raise_landing
f4_raise_landing:
    .seh_endprologue
    mov eax, 0xF401; add rsp, 0x28; ret
.seh_endproc
.globl test_f4_raise_at_end
.seh_proc test_f4_raise_at_end
test_f4_raise_at_end:
    sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
.Lf4_begin:
    mov ecx, 0xE000F401; xor edx, edx; xor r8d, r8d; xor r9d, r9d; call qword ptr [rip + g_p_raise]
.Lf4_end:
    xor eax, eax; add rsp, 0x28; ret
.seh_handler guest_c_specific_handler, @except
.seh_handlerdata
    .long 1; .rva .Lf4_begin; .rva .Lf4_end; .long 1; .rva f4_raise_landing
.text
.seh_endproc
.globl test_f5_setcc_stmxcsr
.seh_proc test_f5_setcc_stmxcsr
test_f5_setcc_stmxcsr:
    push rbx; .seh_pushreg rbx; push rsi; .seh_pushreg rsi; sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov rbx, rcx; mov ecx, 1; lea rdx, [rip + veh_page_guard]; call qword ptr [rip + g_p_add_veh]; mov rsi, rax
    xor eax, eax; sete byte ptr [rbx]
    mov rcx, rbx; mov edx, 4096; mov r8d, 0x02; lea r9, [rip + g_old_prot]; call qword ptr [rip + g_p_vprot]
    stmxcsr dword ptr [rbx + 4]
    mov rcx, rsi; call qword ptr [rip + g_p_rem_veh]
    movzx eax, byte ptr [rbx]; mov ecx, dword ptr [rbx + 4]; shl rcx, 8; or rax, rcx
    add rsp, 0x28; pop rsi; pop rbx; ret
.seh_endproc
.globl veh_f6_unaligned_rbx
.seh_proc veh_f6_unaligned_rbx
veh_f6_unaligned_rbx:
    .seh_endprologue
    mov rax, qword ptr [rcx + 8]; lea rdx, [rip + g_good_val_buf + 1]; mov qword ptr [rax + 0x90], rdx; mov eax, -1; ret
.seh_endproc
.globl test_f6_movaps_unaligned
.seh_proc test_f6_movaps_unaligned
test_f6_movaps_unaligned:
    push rbx; .seh_pushreg rbx; sub rsp, 0x20; .seh_stackalloc 0x20; .seh_endprologue
    mov rbx, rcx; mov ecx, 1; lea rdx, [rip + veh_f6_unaligned_rbx]; call qword ptr [rip + g_p_add_veh]
    movaps xmm0, xmmword ptr [rbx]; xor eax, eax; add rsp, 0x20; pop rbx; ret
.seh_endproc
.globl test_f7_noncontinuable
.seh_proc test_f7_noncontinuable
test_f7_noncontinuable:
    sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov ecx, 1; lea rdx, [rip + veh_log_last2_cont]; call qword ptr [rip + g_p_add_veh]
    mov ecx, 0xE000F700; mov edx, 1; xor r8d, r8d; xor r9d, r9d; call qword ptr [rip + g_p_raise]
    xor eax, eax; add rsp, 0x28; ret
.seh_endproc
.globl f7_second_handler
.seh_proc f7_second_handler
f7_second_handler:
    .seh_endprologue
    mov dword ptr [rip + g_caught_code], 0xF702; xor eax, eax; ret
.seh_endproc
.globl f7_target_scope_fn
.seh_proc f7_target_scope_fn
f7_target_scope_fn:
    .seh_endprologue
    xor eax, eax; ret
.seh_handler f7_second_handler, @except
.seh_endproc
.globl f7_collided_handler
.seh_proc f7_collided_handler
f7_collided_handler:
    .seh_endprologue
    lea rax, [rip + f7_target_scope_fn]; mov qword ptr [r9 + 0], rax; mov eax, 3; ret
.seh_endproc
.globl test_f7_collided
.seh_proc test_f7_collided
test_f7_collided:
    sub rsp, 0x28; .seh_stackalloc 0x28; .seh_endprologue
    mov dword ptr [rip + g_caught_code], 0; mov ecx, 0xE000F701; xor edx, edx; xor r8d, r8d; xor r9d, r9d
    call qword ptr [rip + g_p_raise]; mov eax, dword ptr [rip + g_caught_code]; add rsp, 0x28; ret
.seh_handler f7_collided_handler, @except
.seh_endproc
ASM

    clang --target=x86_64-pc-windows-msvc -c "$work/seh_probe.s" -o "$work/seh_probe.obj"
    lld-link /entry:entry /nodefaultlib /subsystem:console /machine:x64 \
        /timestamp:0 /base:0x140000000 /fixed /incremental:no \
        /export:init_apis /export:test_veh_order_and_remove \
        /export:test_veh_page_guard /export:test_w3_0_n1_stale_x24 \
        /export:test_veh_rip_redirect_loop /export:test_veh_midfunc_redirect \
        /export:redirect_recovery_fn /export:seh_outer_try /export:get_seh_telemetry \
        /export:test_nt_continue /export:test_rev_thunk_caught \
        /export:test_rev_thunk_boundary /export:test_nested_exception \
        /export:test_recursion_cap /export:test_unhandled_segv \
        /export:outer_try_except_landing /export:nt_continue_landing \
        /export:rev_cb_caught_landing /export:nested_inner_landing \
        /export:nested_outer_landing /export:veh_log_first /export:veh_log_last1 \
        /export:veh_log_last2_cont /export:veh_page_guard /export:veh_fix_rbx \
        /export:veh_redirect_entry /export:veh_redirect_midfunc \
        /export:veh_infinite_recurse /export:rev_cb_caught /export:rev_cb_uncaught \
        /export:test_f1_ntcont_zero_ret /export:rev_cb_f1_ntcont_outer /export:test_f1_rev_ntcont_outer \
        /export:veh_f2_rmw_mod /export:test_f2_rmw /export:veh_f2_add_reg_mem /export:test_f2_add_reg_mem \
        /export:veh_f2_mov_ah /export:test_f2_mov_ah /export:f4_raise_landing /export:test_f4_raise_at_end \
        /export:test_f5_setcc_stmxcsr /export:veh_f6_unaligned_rbx /export:test_f6_movaps_unaligned \
        /export:test_f7_noncontinuable /export:f7_target_scope_fn /export:test_f7_collided \
        /out:"$work/seh_probe.exe" "$work/seh_probe.obj" "$work/kernel32.lib" "$work/ucrtbase.lib"
}

if [[ ${1:-} == --pe ]]; then
    build_seh_probe_pe
    echo "BUILT $work/seh_probe.exe ($(wc -c < "$work/seh_probe.exe") bytes)"
    exit 0
fi

if [[ ${1:-} == --emitted ]]; then
    [[ $# == 2 ]] || exit 2
    cc=$(find_ndk_cc)
    target/debug/recomp-cli verify-map "$2"
    python3 - "$2" > "$arm/w3_2_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
off, size = struct.unpack_from('<QQ', data, 0x40)
print('.text')
for word, in struct.iter_unpack('<I', data[off:off+size]):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w3_2_emitted_check.S" -o "$arm/w3_2_emitted_check.o"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    [[ $# == 3 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx32.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx32\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w3_2_runner" "$dir/runner" >&2
    "${dev[@]}" push "$2" "$dir/seh_probe.aot" >&2
    "${dev[@]}" push "$3" "$dir/seh_probe.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner seh_probe.aot seh_probe.exe"
    exit 0
fi

cc=$(find_ndk_cc)
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2)
bash "$native/build_native.sh"
if [[ ! -f $arm/w3_1_fault_recon.o ]]; then
    "$cc" "${flags[@]}" -c "$native/w3_1_fault_recon.c" -o "$arm/w3_1_fault_recon.o"
fi
for src in w3_2_seh.c w3_2_trampoline.S w3_2_runner.c; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w3_1_fault_recon.o,w3_2_seh.o,w3_2_trampoline.o,w3_2_runner.o,libaotx_rt.a} \
    -o "$arm/w3_2_runner"
