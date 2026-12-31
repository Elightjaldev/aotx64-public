#include "rt_abi.h"
#include "w5_1_dxgi_d3d11.h"

/* x0 points at a w5_1_thread_entry. Native slots follow (and are not
 * part of) ThreadContext. x28 keeps this thread's argument through deopt. */
.equ W51_ROOT_SLOT, 0x340
.equ W51_RT_SLOT,   0x348

.text
.p2align 2

/* Save/restore guest GPRs x0..x15 and full 128-bit XMM0..XMM15 (INV-1: zero x18). */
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

/* Re-entrant save/restore of all guest GPRs + 128-bit XMMs to 16B-aligned native stack. */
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
    mov w21, #3 /* AOTX_CF_DIRTY */
    str w21, [x28, #0x0c]
    str xzr, [x28, #0x70]
.endm

/* void aotx_w5_1_enter_aot(struct w5_1_thread_entry *thread, const void *pc) */
.globl aotx_w5_1_enter_aot
.type aotx_w5_1_enter_aot, %function
aotx_w5_1_enter_aot:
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
    adr x16, aotx_w5_1_deopt_trampoline
    stp x16, xzr, [x29, #0]
    ldr x16, [x0, #W51_ROOT_SLOT]
    str x16, [x29, #192]  /* nested entry */
    str x29, [x0, #W51_ROOT_SLOT]

    mov x28, x0
    mov x16, x1
    ldr x26, [x28, #0x20] /* l1_icache_ptr */
    ldr x27, [x28, #0x58] /* arena_base */
    ldr w19, [x28, #0x68] /* eflags_mat */
    mov w20, wzr
    mov x23, xzr
    guest_ctx ldp
    blr x16

    guest_ctx stp
    materialize_flags
.Lrestore:
    mov sp, x29
    ldr x16, [sp, #192]
    str x16, [x28, #W51_ROOT_SLOT]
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
.size aotx_w5_1_enter_aot, .-aotx_w5_1_enter_aot

.globl aotx_w5_1_deopt_trampoline
.hidden aotx_w5_1_deopt_trampoline
.type aotx_w5_1_deopt_trampoline, %function
aotx_w5_1_deopt_trampoline:
    guest_ctx stp
    materialize_flags
    ldr x21, [x28, #0x40] /* host_tramp_sp */
    mov sp, x21
    mov x0, x28
    mov x1, x16
    mov w2, w17
    ldr x21, [x28, #0x30] /* deopt_stage1_fn */
    blr x21
    ldr x29, [x28, #W51_ROOT_SLOT]
    b .Lrestore
.size aotx_w5_1_deopt_trampoline, .-aotx_w5_1_deopt_trampoline

/* L1 miss slow path: preserves all guest GPRs, full 128-bit XMMs, and NZCV. */
.globl aotx_w5_1_dispatch_slow_trampoline
.type aotx_w5_1_dispatch_slow_trampoline, %function
aotx_w5_1_dispatch_slow_trampoline:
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
    bl aotx_w5_1_lookup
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
    b aotx_w5_1_deopt_trampoline
.size aotx_w5_1_dispatch_slow_trampoline, .-aotx_w5_1_dispatch_slow_trampoline

/* Leaf fast paths for COM IUnknown::AddRef (slot 1) & Release (slot 2, refcount>1).
 * Uses only intra-instruction scratch registers (x17, x21, x22, x24, x25) so all
 * Win64 callee-saved GPRs, all 128-bit XMM0..XMM15, FPCR/FPSR, x19/x20/x23/x26..x30,
 * and sp remain untouched (0 x18/w18). Performs full identity/slot/generation/iface
 * validation + UINT32_MAX overflow guard + com_total_calls telemetry; any error,
 * saturation, or final Release (refcount<=1) falls back to aotx_w5_1_call_thunk. */
.globl aotx_w5_1_call_thunk_addref
.type aotx_w5_1_call_thunk_addref, %function
aotx_w5_1_call_thunk_addref:
    ldr x22, [x28, #W51_RT_SLOT]
    cbz x22, .Lcall_thunk_slow
    sub x17, x1, x22
    sub x17, x17, #0x1, lsl #12                /* rt->identities (+0x1000) */
    tst x17, #0xffffffffffff000f
    b.ne .Lcall_thunk_slow
    ldp w17, w21, [x1, #AOTX_W5_1_ID_OFF_SLOT]
    cmp w17, #(W5_1_MAX_LIVE - 1)
    b.hi .Lcall_thunk_slow
    add x17, x22, x17, lsl #AOTX_W5_1_SLOT_SHIFT /* rt->slots (+0x0000) */
    ldp x25, x24, [x17, #AOTX_W5_1_SLOT_OFF_ACTIVE]
    cbz x25, .Lcall_thunk_slow
    cmp x24, x1
    b.ne .Lcall_thunk_slow
    ldp w25, w24, [x17, #AOTX_W5_1_SLOT_OFF_GEN]
    cmp w25, w21
    b.ne .Lcall_thunk_slow
    ubfx w21, w16, #12, #4                     /* expect_iface from thunk VA */
    cmp w21, #1
    b.ls .Laddref_iface_ok
    ldrb w25, [x17, #AOTX_W5_1_SLOT_OFF_IFACE]
    cmp w25, w21
    b.ne .Lcall_thunk_slow
.Laddref_iface_ok:
    cmn w24, #1                                /* UINT32_MAX overflow -> slow path */
    b.eq .Lcall_thunk_slow
    add w0, w24, #1
    str w0, [x17, #AOTX_W5_1_SLOT_OFF_REFCOUNT]
    add x24, x22, #0x11, lsl #12               /* rt->com_total_calls (+0x11000) */
    ldr x25, [x24]
    add x25, x25, #1
    str x25, [x24]
    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lthunk_ret_miss
    ret
.size aotx_w5_1_call_thunk_addref, .-aotx_w5_1_call_thunk_addref

.globl aotx_w5_1_call_thunk_release
.type aotx_w5_1_call_thunk_release, %function
aotx_w5_1_call_thunk_release:
    ldr x22, [x28, #W51_RT_SLOT]
    cbz x22, .Lcall_thunk_slow
    sub x17, x1, x22
    sub x17, x17, #0x1, lsl #12                /* rt->identities (+0x1000) */
    tst x17, #0xffffffffffff000f
    b.ne .Lcall_thunk_slow
    ldp w17, w21, [x1, #AOTX_W5_1_ID_OFF_SLOT]
    cmp w17, #(W5_1_MAX_LIVE - 1)
    b.hi .Lcall_thunk_slow
    add x17, x22, x17, lsl #AOTX_W5_1_SLOT_SHIFT /* rt->slots (+0x0000) */
    ldp x25, x24, [x17, #AOTX_W5_1_SLOT_OFF_ACTIVE]
    cbz x25, .Lcall_thunk_slow
    cmp x24, x1
    b.ne .Lcall_thunk_slow
    ldp w25, w24, [x17, #AOTX_W5_1_SLOT_OFF_GEN]
    cmp w25, w21
    b.ne .Lcall_thunk_slow
    ubfx w21, w16, #12, #4                     /* expect_iface from thunk VA */
    cmp w21, #1
    b.ls .Lrelease_iface_ok
    ldrb w25, [x17, #AOTX_W5_1_SLOT_OFF_IFACE]
    cmp w25, w21
    b.ne .Lcall_thunk_slow
.Lrelease_iface_ok:
    cmp w24, #1                                /* refcount <= 1 -> full destroy path */
    b.ls .Lcall_thunk_slow
    sub w0, w24, #1
    str w0, [x17, #AOTX_W5_1_SLOT_OFF_REFCOUNT]
    add x24, x22, #0x11, lsl #12               /* rt->com_total_calls (+0x11000) */
    ldr x25, [x24]
    add x25, x25, #1
    str x25, [x24]
    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lthunk_ret_miss
    ret
.size aotx_w5_1_call_thunk_release, .-aotx_w5_1_call_thunk_release

/* Forward WinAPI + COM vtable thunk bridge (Win64 guest -> AAPCS64 C host).
 * Entered via blr/br x22 with x16 = synthetic thunk VA, x4 = guest RSP.
 * Preserves RDI, RSI, RBX, RBP, R12..R15, full 128-bit XMM6..XMM15, and FPCR/FPSR.
 * Note: x19, x20, x23, x26, x27, x28 are AAPCS64 callee-saved by C host code. */
.globl aotx_w5_1_call_thunk
.type aotx_w5_1_call_thunk, %function
aotx_w5_1_call_thunk:
.Lcall_thunk_slow:
    sub sp, sp, #448
    stp x29, x30, [sp, #0]
    str x16, [sp, #32]
    mrs x17, fpcr
    mrs x21, fpsr
    stp x17, x21, [sp, #48]
    guest_frame stp
    str w19, [x28, #0x68]

    mov x0, x28
    mov x1, x16
    add x2, sp, #64
    bl aotx_w5_1_host_dispatch

    cmp w0, #1
    b.eq .Lthunk_clean_exit
    cbnz w0, .Lthunk_error

    guest_frame ldp
    ldp x17, x21, [sp, #48]
    mrs x16, fpcr
    cmp x16, x17
    b.eq .Lthunk_fpcr_ok
    msr fpcr, x17
.Lthunk_fpcr_ok:
    mrs x16, fpsr
    cmp x16, x21
    b.eq .Lthunk_fpsr_ok
    msr fpsr, x21
.Lthunk_fpsr_ok:
    ldp x29, x30, [sp, #0]
    add sp, sp, #448

    /* Win64 RET semantics: pop 8-byte return VA from guest stack x4. */
    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lthunk_ret_miss
    ret

.Lthunk_ret_miss:
    mov w17, #2 /* INDIRECT_MISS */
    b aotx_w5_1_deopt_trampoline

.Lthunk_error:
    guest_frame ldp
    ldp x17, x21, [sp, #48]
    mrs x16, fpcr
    cmp x16, x17
    b.eq .Lthunk_err_fpcr_ok
    msr fpcr, x17
.Lthunk_err_fpcr_ok:
    mrs x16, fpsr
    cmp x16, x21
    b.eq .Lthunk_err_fpsr_ok
    msr fpsr, x21
.Lthunk_err_fpsr_ok:
    ldr x16, [sp, #32]
    ldp x29, x30, [sp, #0]
    add sp, sp, #448
    mov w17, #3 /* IAT_STUB */
    b aotx_w5_1_deopt_trampoline

.Lthunk_clean_exit:
    guest_frame ldp
    guest_ctx stp
    materialize_flags
    ldr x29, [x28, #W51_ROOT_SLOT]
    b .Lrestore
.size aotx_w5_1_call_thunk, .-aotx_w5_1_call_thunk

/* Adversarial AAPCS64 volatile + upper-64-bit v8..v15 clobber (zero x18). */
.globl aotx_w5_1_clobber_aapcs64_volatile
.type aotx_w5_1_clobber_aapcs64_volatile, %function
aotx_w5_1_clobber_aapcs64_volatile:
    movz x16, #0x5151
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
.size aotx_w5_1_clobber_aapcs64_volatile, .-aotx_w5_1_clobber_aapcs64_volatile

.section .note.GNU-stack,"",%progbits
