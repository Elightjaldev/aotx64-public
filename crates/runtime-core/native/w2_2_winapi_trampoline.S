#include "rt_abi.h"

.bss
.p2align 3
.Lroot_fp:
    .quad 0

.text
.p2align 2

/* Save/restore guest GPRs and full 128-bit XMM0..XMM15 to/from base register. */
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

/* Re-entrant save/restore of all guest GPRs + 128-bit XMMs to native stack. */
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
    mov w21, #3 /* AOTX_CF_DIRTY: flags materialized, no raw NZCV spill */
    str w21, [x28, #0x0c]
    str xzr, [x28, #0x70]
.endm

/* void aotx_w2_2_enter_aot(Context *ctx, const void *pc, uint64_t *out_nzcv) */
.globl aotx_w2_2_enter_aot
.type aotx_w2_2_enter_aot, %function
aotx_w2_2_enter_aot:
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
    adr x16, aotx_w2_2_deopt_trampoline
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
    mov x23, xzr
    guest_ctx ldp
    blr x16

    /* Capture hardware NZCV immediately after return before touching flags. */
    mrs x17, nzcv
    ldr x16, [x29, #8]
    cbz x16, .Lskip_nzcv_store
    str x17, [x16]
.Lskip_nzcv_store:
    guest_ctx stp
    materialize_flags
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
.size aotx_w2_2_enter_aot, .-aotx_w2_2_enter_aot

.globl aotx_w2_2_deopt_trampoline
.hidden aotx_w2_2_deopt_trampoline
.type aotx_w2_2_deopt_trampoline, %function
aotx_w2_2_deopt_trampoline:
    guest_ctx stp
    materialize_flags
    ldr x21, [x28, #0x40] /* host_tramp_sp */
    mov sp, x21
    mov x0, x28
    mov x1, x16
    mov w2, w17
    ldr x21, [x28, #0x30] /* deopt_stage1_fn */
    blr x21
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    b .Lrestore
.size aotx_w2_2_deopt_trampoline, .-aotx_w2_2_deopt_trampoline

/* Slow path on L1 miss: preserves all guest GPRs, full 128-bit XMMs, and NZCV. */
.globl aotx_w2_2_dispatch_slow_trampoline
.type aotx_w2_2_dispatch_slow_trampoline, %function
aotx_w2_2_dispatch_slow_trampoline:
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
    bl aotx_w2_2_lookup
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
    b aotx_w2_2_deopt_trampoline
.size aotx_w2_2_dispatch_slow_trampoline, .-aotx_w2_2_dispatch_slow_trampoline

/* Forward thunk bridge (Win64 guest -> AAPCS64 C host).
 * Entered via blr/br x22 with x16 = synthetic thunk VA, x4 = guest RSP.
 * Preserves RDI/RSI/RBX/RBP/R12..R15 and full 128-bit XMM6..XMM15 re-entrantly. */
.globl aotx_w2_2_call_thunk
.type aotx_w2_2_call_thunk, %function
aotx_w2_2_call_thunk:
    sub sp, sp, #464
    stp x29, x30, [sp, #0]
    stp x23, x19, [sp, #16]
    stp x20, x16, [sp, #32]
    mrs x17, fpcr
    mrs x21, fpsr
    stp x17, x21, [sp, #48]
    guest_frame stp
    str w19, [x28, #0x68]

    mov x0, x28
    mov x1, x16
    add x2, sp, #64
    bl aotx_w2_2_thunk_dispatch

    cmp w0, #1
    b.eq .Lthunk_clean_exit
    cbnz w0, .Lthunk_error

    guest_frame ldp
    ldp x17, x21, [sp, #48]
    msr fpcr, x17
    msr fpsr, x21
    ldp x20, x16, [sp, #32]
    ldp x23, x19, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #464
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]

    /* Win64 RET semantics: pop 8-byte return VA only, keep caller shadow space. */
    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lthunk_ret_miss
    ret

.Lthunk_ret_miss:
    mov w17, #2 /* INDIRECT_MISS */
    b aotx_w2_2_deopt_trampoline

.Lthunk_error:
    guest_frame ldp
    ldp x20, x16, [sp, #32]
    ldp x23, x19, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #464
    mov w17, #3 /* IAT_STUB */
    b aotx_w2_2_deopt_trampoline

.Lthunk_clean_exit:
    guest_frame ldp
    ldp x23, x19, [sp, #16]
    guest_ctx stp
    materialize_flags
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    b .Lrestore
.size aotx_w2_2_call_thunk, .-aotx_w2_2_call_thunk

/* Reverse thunk bridge (AAPCS64 C host -> Win64 guest callback).
 * void aotx_w2_2_enter_rev_cb(
 *     Context *ctx, const void *cb_pc, uint64_t cb_rsp,
 *     uint64_t sentinel_ret_va, struct aotx_rev_cb_args *io,
 *     uint64_t *native_sp_slot) */
.globl aotx_w2_2_enter_rev_cb
.type aotx_w2_2_enter_rev_cb, %function
aotx_w2_2_enter_rev_cb:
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
    adr x16, aotx_w2_2_deopt_trampoline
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

    /* Load Win64 positional args: RCX(x1), RDX(x2), R8(x8), R9(x9) and XMM0..3. */
    ldr x1, [x17, #0]
    ldr x2, [x17, #8]
    ldr x8, [x17, #16]
    ldr x9, [x17, #24]
    ldr d0, [x17, #32]
    ldr d1, [x17, #40]
    ldr d2, [x17, #48]
    ldr d3, [x17, #56]

    /* Zero remaining guest registers for clean deterministic callback entry. */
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
    str x0, [x17, #88] /* io->ret_rax */
    str d0, [x17, #96] /* io->ret_xmm0 */
    str w19, [x28, #0x68]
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
.size aotx_w2_2_enter_rev_cb, .-aotx_w2_2_enter_rev_cb

/* Sentinel landing pad when a guest callback returns via indirect JMP to sentinel. */
.globl aotx_w2_2_rev_sentinel_return
.type aotx_w2_2_rev_sentinel_return, %function
aotx_w2_2_rev_sentinel_return:
    ldr x17, [x28, #0x50] /* ctx->rev_thunk_frames_ptr */
    ldr w21, [x17, #0]    /* depth */
    sub w21, w21, #1
    add x17, x17, #16     /* &frames[0] */
    add x17, x17, x21, lsl #5
    ldr x29, [x17, #24]   /* frames[depth-1].native_return_sp */
    b .Lrev_done
.size aotx_w2_2_rev_sentinel_return, .-aotx_w2_2_rev_sentinel_return

/* Deliberately clobbers AAPCS64-volatile state: x0..x15, full v0..v7, v16..v31,
 * and UPPER 64-bit lanes of v8..v15 (which AAPCS64 does NOT preserve, while
 * Windows x64 requires full 128-bit preservation of XMM6..XMM15). */
.globl aotx_w2_2_clobber_aapcs64_volatile
.type aotx_w2_2_clobber_aapcs64_volatile, %function
aotx_w2_2_clobber_aapcs64_volatile:
    movz x16, #0xbad0
    movk x16, #0xdead, lsl #16
    movk x16, #0xbeef, lsl #32
    movk x16, #0xcafe, lsl #48
    mov x0,  x16
    mov x1,  x16
    mov x2,  x16
    mov x3,  x16
    mov x4,  x16
    mov x5,  x16
    mov x6,  x16
    mov x7,  x16
    mov x8,  x16
    mov x9,  x16
    mov x10, x16
    mov x11, x16
    mov x12, x16
    mov x13, x16
    mov x14, x16
    mov x15, x16
    dup v0.2d,  x16
    dup v1.2d,  x16
    dup v2.2d,  x16
    dup v3.2d,  x16
    dup v4.2d,  x16
    dup v5.2d,  x16
    dup v6.2d,  x16
    dup v7.2d,  x16
    ins v8.d[1],  x16
    ins v9.d[1],  x16
    ins v10.d[1], x16
    ins v11.d[1], x16
    ins v12.d[1], x16
    ins v13.d[1], x16
    ins v14.d[1], x16
    ins v15.d[1], x16
    ret
.size aotx_w2_2_clobber_aapcs64_volatile, .-aotx_w2_2_clobber_aapcs64_volatile

.section .note.GNU-stack,"",%progbits
