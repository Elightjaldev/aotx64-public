#include "rt_abi.h"
#include "w3_1_fault_recon.h"
#include "w3_2_seh.h"

.bss
.p2align 3
.Lroot_fp:
    .quad 0

.text
.p2align 2

.macro guest_ctx op
    \op x0,  x1,  [x28, #AOTX_SPILL_GPR]
    \op x2,  x3,  [x28, #AOTX_SPILL_GPR+16]
    \op x4,  x5,  [x28, #AOTX_SPILL_GPR+32]
    \op x6,  x7,  [x28, #AOTX_SPILL_GPR+48]
    \op x8,  x9,  [x28, #AOTX_SPILL_GPR+64]
    \op x10, x11, [x28, #AOTX_SPILL_GPR+80]
    \op x12, x13, [x28, #AOTX_SPILL_GPR+96]
    \op x14, x15, [x28, #AOTX_SPILL_GPR+112]
    \op q0,  q1,  [x28, #AOTX_SPILL_XMM]
    \op q2,  q3,  [x28, #AOTX_SPILL_XMM+32]
    \op q4,  q5,  [x28, #AOTX_SPILL_XMM+64]
    \op q6,  q7,  [x28, #AOTX_SPILL_XMM+96]
    \op q8,  q9,  [x28, #AOTX_SPILL_XMM+128]
    \op q10, q11, [x28, #AOTX_SPILL_XMM+160]
    \op q12, q13, [x28, #AOTX_SPILL_XMM+192]
    \op q14, q15, [x28, #AOTX_SPILL_XMM+224]
.endm

/* Re-entrant save/restore of guest GPRs + 128-bit XMMs at [sp, #64..#447]. */
.macro guest_frame op
    \op x0,  x1,  [sp, #64]
    \op x2,  x3,  [sp, #80]
    \op x4,  x5,  [sp, #96]
    \op x6,  x7,  [sp, #112]
    \op x8,  x9,  [sp, #128]
    \op x10, x11, [sp, #144]
    \op x12, x13, [sp, #160]
    \op x14, x15, [sp, #176]
    \op q0,  q1,  [sp, #192]
    \op q2,  q3,  [sp, #224]
    \op q4,  q5,  [sp, #256]
    \op q6,  q7,  [sp, #288]
    \op q8,  q9,  [sp, #320]
    \op q10, q11, [sp, #352]
    \op q12, q13, [sp, #384]
    \op q14, q15, [sp, #416]
.endm

.macro materialize_flags
    str w19, [x28, #0x68]
    mov w21, #3
    str w21, [x28, #0x0c]
    str xzr, [x28, #0x70]
.endm

/* int aotx_w3_2_enter_aot(Context *ctx, const void *pc, int64_t *out_sp_delta)
 * Returns 0 on normal guest return, or non-zero AOTX_W3_2_EXIT_* on abort. */
.globl aotx_w3_2_enter_aot
.type aotx_w3_2_enter_aot, %function
aotx_w3_2_enter_aot:
    sub sp, sp, #208
    stp x29, x30, [sp, #16]
    stp x19, x20, [sp, #32]
    stp x21, x22, [sp, #48]
    stp x23, x24, [sp, #64]
    stp x25, x26, [sp, #80]
    stp x27, x28, [sp, #96]
    stp d8,  d9,  [sp, #112]
    stp d10, d11, [sp, #128]
    stp d12, d13, [sp, #144]
    stp d14, d15, [sp, #160]
    mrs x16, fpcr
    mrs x17, fpsr
    stp x16, x17, [sp, #176]
    mov x29, sp
    adr x16, aotx_w3_2_deopt_trampoline
    stp x16, x2, [x29, #0]
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x16, [x17]
    str x16, [x29, #192]
    str x29, [x17]

    mov x28, x0
    mov x16, x1
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]
    ldr w19, [x28, #0x68]
    mov w20, wzr
    /* Root return VA sentinel (non-zero so expected_ret_va==0 is rejected, W3-2-F1). */
    movz x23, #0x0F00
    movk x23, #0xDEAD, lsl #48
    guest_ctx ldp
    blr x16

    /* Compute sp_delta = sp_after - expected_sp(x29) before resetting sp! */
    mov x16, sp
    sub x17, x16, x29
    ldr x16, [x29, #8]
    cbz x16, .Lskip_sp_delta
    str x17, [x16]
.Lskip_sp_delta:
    guest_ctx stp
    materialize_flags
    mov w0, #0
.Lrestore:
    mov sp, x29
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x16, [sp, #192]
    str x16, [x17]
    ldp x16, x17, [sp, #176]
    msr fpcr, x16
    msr fpsr, x17
    ldp d14, d15, [sp, #160]
    ldp d12, d13, [sp, #144]
    ldp d10, d11, [sp, #128]
    ldp d8,  d9,  [sp, #112]
    ldp x27, x28, [sp, #96]
    ldp x25, x26, [sp, #80]
    ldp x23, x24, [sp, #64]
    ldp x21, x22, [sp, #48]
    ldp x19, x20, [sp, #32]
    ldp x29, x30, [sp, #16]
    add sp, sp, #208
    ret
.size aotx_w3_2_enter_aot, .-aotx_w3_2_enter_aot

/* void aotx_w3_2_abort_to_root(int exit_code) */
.globl aotx_w3_2_abort_to_root
.type aotx_w3_2_abort_to_root, %function
aotx_w3_2_abort_to_root:
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    b .Lrestore
.size aotx_w3_2_abort_to_root, .-aotx_w3_2_abort_to_root

/* Soft-trap trampoline: receives guest_rip in x16, reason in w17, AddressReg in x24.
 * Preserves caller native sp/x23/x29/x30 so SEH can unwind from DIV_ZERO/ALIGN/UD2! */
.globl aotx_w3_2_deopt_trampoline
.hidden aotx_w3_2_deopt_trampoline
.type aotx_w3_2_deopt_trampoline, %function
aotx_w3_2_deopt_trampoline:
    guest_ctx stp
    materialize_flags
    mov x4, sp
    mov x5, x23
    mov x6, x29
    mov x7, x30
    ldr x21, [x28, #0x40] /* current depth host_tramp_sp */
    mov sp, x21
    mov x0, x28
    mov x1, x16
    mov w2, w17
    mov x3, x24
    bl aotx_w3_2_soft_trap_entry
    mov w0, #AOTX_W3_2_EXIT_UNHANDLED
    b aotx_w3_2_abort_to_root
.size aotx_w3_2_deopt_trampoline, .-aotx_w3_2_deopt_trampoline

/* Safe-mode trampoline entered via rt_sigreturn on per-depth host_tramp_sp
 * with x0 = ctx, w1 = exc_depth. Also satisfies w3_1_fault_recon.o reference. */
.globl aotx_w3_1_safe_trap_trampoline
.globl aotx_w3_2_safe_trap_trampoline
.type aotx_w3_2_safe_trap_trampoline, %function
aotx_w3_1_safe_trap_trampoline:
aotx_w3_2_safe_trap_trampoline:
    mov x28, x0
    bl aotx_w3_2_safe_trap_entry
    mov w0, #AOTX_W3_2_EXIT_UNHANDLED
    b aotx_w3_2_abort_to_root
.size aotx_w3_2_safe_trap_trampoline, .-aotx_w3_2_safe_trap_trampoline

/* Slow path on L1 miss: preserves all guest GPRs, full 128-bit XMMs, and NZCV. */
.globl aotx_w3_2_dispatch_slow_trampoline
.type aotx_w3_2_dispatch_slow_trampoline, %function
aotx_w3_2_dispatch_slow_trampoline:
    sub sp, sp, #448
    stp x16, x30, [sp, #0]
    mrs x17, fpcr
    mrs x21, fpsr
    stp x17, x21, [sp, #16]
    mrs x17, nzcv
    stp x17, x23, [sp, #32]
    stp x19, x20, [sp, #48]
    guest_frame stp
    str w19, [x28, #0x68]
    mov x0, x28
    mov x1, x16
    bl aotx_w3_2_l1_lookup
    mov x22, x0
    guest_frame ldp
    ldp x19, x20, [sp, #48]
    ldp x17, x23, [sp, #32]
    msr nzcv, x17
    ldp x17, x21, [sp, #16]
    msr fpcr, x17
    msr fpsr, x21
    ldp x16, x30, [sp, #0]
    add sp, sp, #448
    cbz x22, .Lmiss
    br x22
.Lmiss:
    mov w17, #2 /* INDIRECT_MISS */
    b aotx_w3_2_deopt_trampoline
.size aotx_w3_2_dispatch_slow_trampoline, .-aotx_w3_2_dispatch_slow_trampoline

/* Forward thunk bridge (Win64 guest -> AAPCS64 C host).
 * Saves full guest GPRs + 128-bit XMMs + caller native frame metadata (for RaiseException).
 * Frame size = 512 bytes (16B aligned):
 *   [sp + 0..63]    = saved native bridge metadata
 *   [sp + 64..447]  = aotx_w3_2_thunk_frame.{gpr, xmm} (384 bytes)
 *   [sp + 448..503] = aotx_w3_2_thunk_frame.{caller_sp, x23, x29, lr, fpcr, fpsr, eflags} */
.globl aotx_w3_2_call_thunk
.type aotx_w3_2_call_thunk, %function
aotx_w3_2_call_thunk:
    mov x17, sp /* caller native sp before bridge frame */
    sub sp, sp, #512
    stp x29, x30, [sp, #0]
    stp x23, x19, [sp, #16]
    stp x20, x16, [sp, #32]
    mrs x21, fpcr
    mrs x22, fpsr
    stp x21, x22, [sp, #48]
    guest_frame stp
    stp x17, x23, [sp, #448] /* caller_native_sp, caller_x23 */
    stp x29, x30, [sp, #464] /* caller_x29, caller_lr */
    stp x21, x22, [sp, #480] /* fpcr, fpsr */
    str w19, [sp, #496]      /* eflags_x19 */
    str wzr, [sp, #500]
    str w19, [x28, #0x68]

    mov x0, x28
    mov x1, x16
    add x2, sp, #64
    bl aotx_w3_2_thunk_dispatch

    cmp w0, #1
    b.eq .Lthunk_clean_exit
    cbnz w0, .Lthunk_error

    guest_frame ldp
    ldp x21, x22, [sp, #480]
    msr fpcr, x21
    msr fpsr, x22
    ldr w19, [sp, #496]
    ldp x20, x16, [sp, #32]
    ldr x23, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #512
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]

    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lthunk_ret_miss
    ret

.Lthunk_ret_miss:
    mov w17, #2 /* INDIRECT_MISS */
    b aotx_w3_2_deopt_trampoline

.Lthunk_error:
    guest_frame ldp
    ldp x20, x16, [sp, #32]
    ldp x23, x19, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #512
    mov w17, #3 /* IAT_STUB */
    b aotx_w3_2_deopt_trampoline

.Lthunk_clean_exit:
    guest_frame ldp
    ldp x23, x19, [sp, #16]
    guest_ctx stp
    materialize_flags
    mov w0, #AOTX_W3_2_EXIT_GUEST_EXIT
    b aotx_w3_2_abort_to_root
.size aotx_w3_2_call_thunk, .-aotx_w3_2_call_thunk

/* Reverse thunk bridge (AAPCS64 C host -> Win64 guest callback).
 * int aotx_w3_2_enter_rev_cb(
 *     Context *ctx, const void *cb_pc, uint64_t cb_rsp,
 *     uint64_t sentinel_ret_va, struct aotx_w3_2_rev_args *io,
 *     uint64_t *native_sp_slot)
 * Returns AOTX_W3_2_REV_NORMAL (0) on normal return, AOTX_W3_2_REV_UNWOUND (1)
 * if an uncaught guest exception stopped cleanly at sentinel_ret_va. */
.globl aotx_w3_2_enter_rev_cb
.type aotx_w3_2_enter_rev_cb, %function
aotx_w3_2_enter_rev_cb:
    sub sp, sp, #208
    stp x29, x30, [sp, #16]
    stp x19, x20, [sp, #32]
    stp x21, x22, [sp, #48]
    stp x23, x24, [sp, #64]
    stp x25, x26, [sp, #80]
    stp x27, x28, [sp, #96]
    stp d8,  d9,  [sp, #112]
    stp d10, d11, [sp, #128]
    stp d12, d13, [sp, #144]
    stp d14, d15, [sp, #160]
    mrs x16, fpcr
    mrs x17, fpsr
    stp x16, x17, [sp, #176]
    mov x29, sp
    adr x16, aotx_w3_2_deopt_trampoline
    stp x16, x4, [x29, #0]
    str x29, [x5] /* frames[depth-1].native_return_sp */

    mov x28, x0
    mov x16, x1
    mov x23, x3
    mov x17, x4 /* io */
    mov x4,  x2 /* aligned guest cb_rsp (cb_rsp % 16 == 8) */
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]
    ldr w19, [x28, #0x68]
    mov w20, wzr

    /* Load Win64 positional args: RCX(x1), RDX(x2), R8(x8), R9(x9). */
    ldr x1, [x17, #0]
    ldr x2, [x17, #8]
    ldr x8, [x17, #16]
    ldr x9, [x17, #24]

    /* Deterministic zeroing of remaining guest registers on callback entry. */
    mov x0,  xzr
    mov x3,  xzr
    mov x5,  xzr
    mov x6,  xzr
    mov x7,  xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    movi v0.2d,  #0
    movi v1.2d,  #0
    movi v2.2d,  #0
    movi v3.2d,  #0
    movi v4.2d,  #0
    movi v5.2d,  #0
    movi v6.2d,  #0
    movi v7.2d,  #0
    movi v8.2d,  #0
    movi v9.2d,  #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0

    blr x16

.Lrev_done:
    mov sp, x29
    ldr x17, [x29, #8] /* io */
    str x0, [x17, #0x30] /* io->ret_rax */
    str w19, [x28, #0x68]
    mov w0, #AOTX_W3_2_REV_NORMAL
.Lrev_restore:
    mov sp, x29
    ldp x16, x17, [sp, #176]
    msr fpcr, x16
    msr fpsr, x17
    ldp d14, d15, [sp, #160]
    ldp d12, d13, [sp, #144]
    ldp d10, d11, [sp, #128]
    ldp d8,  d9,  [sp, #112]
    ldp x27, x28, [sp, #96]
    ldp x25, x26, [sp, #80]
    ldp x23, x24, [sp, #64]
    ldp x21, x22, [sp, #48]
    ldp x19, x20, [sp, #32]
    ldp x29, x30, [sp, #16]
    add sp, sp, #208
    ret
.size aotx_w3_2_enter_rev_cb, .-aotx_w3_2_enter_rev_cb

/* void aotx_w3_2_rev_abort_return(uint64_t native_return_sp)
 * Clean boundary unwind stop at sentinel_ret_va: restores saved native frame
 * and returns AOTX_W3_2_REV_UNWOUND (1) to aotx_w3_2_invoke_guest_cb. */
.globl aotx_w3_2_rev_abort_return
.type aotx_w3_2_rev_abort_return, %function
aotx_w3_2_rev_abort_return:
    mov x29, x0
    mov w0, #AOTX_W3_2_REV_UNWOUND
    b .Lrev_restore
.size aotx_w3_2_rev_abort_return, .-aotx_w3_2_rev_abort_return

/* Sentinel landing pad when a guest callback returns via indirect JMP to sentinel. */
.globl aotx_w3_2_rev_sentinel_return
.type aotx_w3_2_rev_sentinel_return, %function
aotx_w3_2_rev_sentinel_return:
    ldr x17, [x28, #0x50] /* ctx->rev_thunk_frames_ptr */
    ldr w21, [x17, #0]    /* depth */
    sub w21, w21, #1
    add x17, x17, #16     /* &frames[0] */
    add x17, x17, x21, lsl #5
    ldr x29, [x17, #24]   /* frames[depth-1].native_return_sp */
    b .Lrev_done
.size aotx_w3_2_rev_sentinel_return, .-aotx_w3_2_rev_sentinel_return

/* void aotx_w3_2_resume_fault_pc(const struct aotx_fault_snapshot *snap,
 *                                uint64_t saved_x16)
 * Direct resume to fault_arm64_pc with saved native frame (W3-0-F1 / W3-0-N1 / W3-2-F5).
 * Preserves live x16 (Tmp) used by SETcc [mem] and STMXCSR [mem] by branching via x17
 * (Aux), which is never live at any hardware may_trap instruction. */
.globl aotx_w3_2_resume_fault_pc
.type aotx_w3_2_resume_fault_pc, %function
aotx_w3_2_resume_fault_pc:
    mov x17, x0
    mov x16, x1
    ldp q0,  q1,  [x17, #AOTX_SNAP_OFF_XMM]
    ldp q2,  q3,  [x17, #AOTX_SNAP_OFF_XMM+32]
    ldp q4,  q5,  [x17, #AOTX_SNAP_OFF_XMM+64]
    ldp q6,  q7,  [x17, #AOTX_SNAP_OFF_XMM+96]
    ldp q8,  q9,  [x17, #AOTX_SNAP_OFF_XMM+128]
    ldp q10, q11, [x17, #AOTX_SNAP_OFF_XMM+160]
    ldp q12, q13, [x17, #AOTX_SNAP_OFF_XMM+192]
    ldp q14, q15, [x17, #AOTX_SNAP_OFF_XMM+224]

    add x15, x17, #AOTX_SNAP_OFF_RESUME
    ldp x19, x20, [x15, #0x70]
    msr fpcr, x19
    msr fpsr, x20
    ldr x19, [x15, #0x80]
    msr nzcv, x19

    ldp x19, x20, [x15, #0x10]
    ldp x21, x22, [x15, #0x20]
    ldp x23, x24, [x15, #0x30]
    ldp x25, x26, [x15, #0x40]
    ldp x27, x28, [x15, #0x50]
    ldp x29, x30, [x15, #0x60]

    ldr x14, [x15, #0x08]
    mov sp, x14

    ldp x0,  x1,  [x17, #AOTX_SNAP_OFF_GPR]
    ldp x2,  x3,  [x17, #AOTX_SNAP_OFF_GPR+16]
    ldp x4,  x5,  [x17, #AOTX_SNAP_OFF_GPR+32]
    ldp x6,  x7,  [x17, #AOTX_SNAP_OFF_GPR+48]
    ldp x8,  x9,  [x17, #AOTX_SNAP_OFF_GPR+64]
    ldp x10, x11, [x17, #AOTX_SNAP_OFF_GPR+80]
    ldp x12, x13, [x17, #AOTX_SNAP_OFF_GPR+96]
    ldp x14, x15, [x17, #AOTX_SNAP_OFF_GPR+112]

    ldr x17, [x17, #AOTX_SNAP_OFF_RESUME]
    br x17
.size aotx_w3_2_resume_fault_pc, .-aotx_w3_2_resume_fault_pc

/* void aotx_w3_2_transfer_to_entry(const struct aotx_w3_2_transfer *tr)
 * Tail-transfers to a known AOT function entry (which begins with ENTER)
 * using the unwound caller native sp and (target_x23, target_lr). */
.globl aotx_w3_2_transfer_to_entry
.type aotx_w3_2_transfer_to_entry, %function
aotx_w3_2_transfer_to_entry:
    mov x17, x0
    ldp q0,  q1,  [x17, #AOTX_W3_2_TR_XMM]
    ldp q2,  q3,  [x17, #AOTX_W3_2_TR_XMM+32]
    ldp q4,  q5,  [x17, #AOTX_W3_2_TR_XMM+64]
    ldp q6,  q7,  [x17, #AOTX_W3_2_TR_XMM+96]
    ldp q8,  q9,  [x17, #AOTX_W3_2_TR_XMM+128]
    ldp q10, q11, [x17, #AOTX_W3_2_TR_XMM+160]
    ldp q12, q13, [x17, #AOTX_W3_2_TR_XMM+192]
    ldp q14, q15, [x17, #AOTX_W3_2_TR_XMM+224]

    ldp x19, x20, [x17, #AOTX_W3_2_TR_FPCR]
    msr fpcr, x19
    msr fpsr, x20
    ldr x19, [x17, #AOTX_W3_2_TR_NZCV]
    msr nzcv, x19

    ldr x28, [x17, #AOTX_W3_2_TR_CTX]
    ldr x26, [x17, #AOTX_W3_2_TR_L1]
    ldr x27, [x17, #AOTX_W3_2_TR_ARENA]
    ldr w19, [x17, #AOTX_W3_2_TR_EFLAGS]
    mov w20, wzr
    ldr x29, [x17, #AOTX_W3_2_TR_X29]
    ldp x23, x30, [x17, #AOTX_W3_2_TR_X23]
    ldr x16, [x17, #AOTX_W3_2_TR_SP]
    mov sp, x16
    ldr x16, [x17, #AOTX_W3_2_TR_PC]

    ldp x0,  x1,  [x17, #AOTX_W3_2_TR_GPR]
    ldp x2,  x3,  [x17, #AOTX_W3_2_TR_GPR+16]
    ldp x4,  x5,  [x17, #AOTX_W3_2_TR_GPR+32]
    ldp x6,  x7,  [x17, #AOTX_W3_2_TR_GPR+48]
    ldp x8,  x9,  [x17, #AOTX_W3_2_TR_GPR+64]
    ldp x10, x11, [x17, #AOTX_W3_2_TR_GPR+80]
    ldp x12, x13, [x17, #AOTX_W3_2_TR_GPR+96]
    ldp x14, x15, [x17, #AOTX_W3_2_TR_GPR+112]

    br x16
.size aotx_w3_2_transfer_to_entry, .-aotx_w3_2_transfer_to_entry

.section .note.GNU-stack,"",%progbits
