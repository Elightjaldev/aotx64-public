#include "rt_abi.h"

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

.macro materialize_flags
    str w19, [x28, #0x68]
    mov w21, #3
    str w21, [x28, #0x0c]
    str xzr, [x28, #0x70]
.endm

/* int aotx_w4_1_enter_aot(Context *ctx, const void *pc,
 *                         uint64_t expected_ret_va, int64_t *out_sp_delta)
 * Enters a lifted .aot function with deopt stub wired to ctx->deopt_stage1_fn (0x30).
 * Supports re-entrant .aot -> Stage 1 -> .aot nesting via chained .Lroot_fp. */
.globl aotx_w4_1_enter_aot
.type aotx_w4_1_enter_aot, %function
aotx_w4_1_enter_aot:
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
    adr x16, aotx_w4_1_deopt_trampoline
    stp x16, x3, [x29, #0] /* [x29+0] = deopt stub, [x29+8] = out_sp_delta */
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x16, [x17]
    str x16, [x29, #192]
    str x29, [x17]

    mov x28, x0
    mov x16, x1
    mov x23, x2 /* expected_ret_va checked by guest RET */
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]
    ldr w19, [x28, #0x68]
    mov w20, wzr
    guest_ctx ldp
    blr x16

    mov x16, sp
    sub x17, x16, x29
    ldr x16, [x29, #8]
    cbz x16, .Lskip_aot_sd
    str x17, [x16]
.Lskip_aot_sd:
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
.size aotx_w4_1_enter_aot, .-aotx_w4_1_enter_aot

/* ABI v1 deopt trampoline (spec/abi_v1.md):
 * Saves x0..x15 -> spill_gpr, v0..v15 -> spill_xmm, EFLAGS -> eflags_mat,
 * switches sp to host_tramp_sp (0x40), and calls ctx->deopt_stage1_fn(ctx, rip, reason). */
.globl aotx_w4_1_deopt_trampoline
.type aotx_w4_1_deopt_trampoline, %function
aotx_w4_1_deopt_trampoline:
    guest_ctx stp
    materialize_flags
    ldr x21, [x28, #0x40] /* host_tramp_sp */
    mov sp, x21
    mov x0, x28
    mov x1, x16           /* guest_rip */
    mov w2, w17           /* reason */
    ldr x22, [x28, #0x30] /* deopt_stage1_fn */
    blr x22
    /* Preserve return status w0 from deopt_stage1_fn and restore enter_aot frame cleanly. */
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    ldr x16, [x29, #8]
    cbz x16, .Lrestore
    str xzr, [x16] /* sp_delta == 0 after clean unwind to root_fp */
    b .Lrestore
.size aotx_w4_1_deopt_trampoline, .-aotx_w4_1_deopt_trampoline

/* uint64_t aotx_w4_1_run_jit_block(Context *ctx, const void *rx_pc,
 *                                  int64_t *out_sp_delta)
 * Enters a Stage 1B Baseline JIT basic block in RX memfd:
 *   - Loads x0..x15 (x4 = guest RSP), q0..q15, w19 = eflags_mat, x28 = ctx
 *   - Calls blr rx_pc (leaf ARM64 block, zero x18, returns next_guest_rip in x20)
 *   - Spills updated guest state back to ctx and records native sp_delta. */
.globl aotx_w4_1_run_jit_block
.type aotx_w4_1_run_jit_block, %function
aotx_w4_1_run_jit_block:
    sub sp, sp, #192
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
    mov x29, sp
    str x2, [x29, #0] /* out_sp_delta */

    mov x28, x0
    mov x16, x1
    ldr w19, [x28, #0x68]
    mov x20, xzr
    guest_ctx ldp
    blr x16

    mov x16, sp
    sub x17, x16, x29
    ldr x16, [x29, #0]
    cbz x16, .Lskip_jit_sd
    str x17, [x16]
.Lskip_jit_sd:
    guest_ctx stp
    materialize_flags
    mov x0, x20 /* next_guest_rip returned by JIT block */

    mov sp, x29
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
    add sp, sp, #192
    ret
.size aotx_w4_1_run_jit_block, .-aotx_w4_1_run_jit_block

.section .note.GNU-stack,"",%progbits
