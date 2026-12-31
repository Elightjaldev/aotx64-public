#include "rt_abi.h"
#include "w3_1_fault_recon.h"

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

/* void aotx_w3_1_enter_aot(Context *ctx, const void *pc, uint64_t dirty_fpsr) */
.globl aotx_w3_1_enter_aot
.type aotx_w3_1_enter_aot, %function
aotx_w3_1_enter_aot:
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
    adr x16, aotx_w3_1_deopt_trampoline
    stp x16, x2, [x29, #0]
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x16, [x17]
    str x16, [x29, #192]
    str x29, [x17]

    mov x28, x0
    mov x16, x1
    mov x17, x2 /* optional dirty FPSR value for W3-0-F2 test */
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]
    ldr w19, [x28, #0x68]
    mov w20, wzr
    mov x23, xzr
    guest_ctx ldp
    cbz x17, .Lno_dirty_fpsr
    msr fpsr, x17
.Lno_dirty_fpsr:
    blr x16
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
.size aotx_w3_1_enter_aot, .-aotx_w3_1_enter_aot

/* Soft-trap trampoline: receives guest_rip in x16, reason in w17, AddressReg in x24. */
.globl aotx_w3_1_deopt_trampoline
.hidden aotx_w3_1_deopt_trampoline
.type aotx_w3_1_deopt_trampoline, %function
aotx_w3_1_deopt_trampoline:
    guest_ctx stp
    materialize_flags
    ldr x21, [x28, #0x40] /* host_tramp_sp */
    mov sp, x21
    mov x0, x28
    mov x1, x16
    mov w2, w17
    mov x3, x24 /* effective GS offset for W3-0-F5 GsBaseNull */
    bl aotx_w3_1_soft_trap_handler
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    b .Lrestore
.size aotx_w3_1_deopt_trampoline, .-aotx_w3_1_deopt_trampoline

/* Safe-mode trampoline entered via rt_sigreturn on host_tramp_sp with x0 = ctx.
 * Outside signal context: calls C handler; if it returns 1, resumes directly
 * at fault_arm64_pc with saved native frame (W3-0-F1 PAGE_GUARD recovery). */
.globl aotx_w3_1_safe_trap_trampoline
.type aotx_w3_1_safe_trap_trampoline, %function
aotx_w3_1_safe_trap_trampoline:
    mov x28, x0
    bl aotx_w3_1_safe_trap_handler
    cmp w0, #1
    b.eq .Ldo_resume_fault
    adrp x17, .Lroot_fp
    add x17, x17, :lo12:.Lroot_fp
    ldr x29, [x17]
    b .Lrestore
.Ldo_resume_fault:
    ldr x0, [x28, #0x98] /* ctx->pending_exc_ptr -> struct aotx_fault_snapshot* */
    b aotx_w3_1_resume_fault_pc
.size aotx_w3_1_safe_trap_trampoline, .-aotx_w3_1_safe_trap_trampoline

/* void aotx_w3_1_resume_fault_pc(const struct aotx_fault_snapshot *snap)
 * Restores full guest GPR/XMM state + saved faulting native frame
 * (sp, x19..x30, fpcr, fpsr, pstate.NZCV) and jumps directly to fault_arm64_pc. */
.globl aotx_w3_1_resume_fault_pc
.type aotx_w3_1_resume_fault_pc, %function
aotx_w3_1_resume_fault_pc:
    mov x17, x0
    ldp q0,  q1,  [x17, #AOTX_SNAP_OFF_XMM]
    ldp q2,  q3,  [x17, #AOTX_SNAP_OFF_XMM+32]
    ldp q4,  q5,  [x17, #AOTX_SNAP_OFF_XMM+64]
    ldp q6,  q7,  [x17, #AOTX_SNAP_OFF_XMM+96]
    ldp q8,  q9,  [x17, #AOTX_SNAP_OFF_XMM+128]
    ldp q10, q11, [x17, #AOTX_SNAP_OFF_XMM+160]
    ldp q12, q13, [x17, #AOTX_SNAP_OFF_XMM+192]
    ldp q14, q15, [x17, #AOTX_SNAP_OFF_XMM+224]

    add x16, x17, #AOTX_SNAP_OFF_RESUME
    ldp x19, x20, [x16, #0x70]
    msr fpcr, x19
    msr fpsr, x20
    ldr x19, [x16, #0x80]
    msr nzcv, x19

    ldp x19, x20, [x16, #0x10]
    ldp x21, x22, [x16, #0x20]
    ldp x23, x24, [x16, #0x30]
    ldp x25, x26, [x16, #0x40]
    ldp x27, x28, [x16, #0x50]
    ldp x29, x30, [x16, #0x60]

    ldr x15, [x16, #0x08]
    mov sp, x15
    ldr x16, [x16, #0x00]

    ldp x0,  x1,  [x17, #AOTX_SNAP_OFF_GPR]
    ldp x2,  x3,  [x17, #AOTX_SNAP_OFF_GPR+16]
    ldp x4,  x5,  [x17, #AOTX_SNAP_OFF_GPR+32]
    ldp x6,  x7,  [x17, #AOTX_SNAP_OFF_GPR+48]
    ldp x8,  x9,  [x17, #AOTX_SNAP_OFF_GPR+64]
    ldp x10, x11, [x17, #AOTX_SNAP_OFF_GPR+80]
    ldp x12, x13, [x17, #AOTX_SNAP_OFF_GPR+96]
    ldp x14, x15, [x17, #AOTX_SNAP_OFF_GPR+112]

    br x16
.size aotx_w3_1_resume_fault_pc, .-aotx_w3_1_resume_fault_pc

/* uint32_t aotx_w3_1_hw_fpcr_roundtrip(uint32_t fpcr_in)
 * Hardware check of FPCR.RMode[23:22] preservation on RMX5051. */
.globl aotx_w3_1_hw_fpcr_roundtrip
.type aotx_w3_1_hw_fpcr_roundtrip, %function
aotx_w3_1_hw_fpcr_roundtrip:
    mrs x16, fpcr
    msr fpcr, x0
    mrs x0, fpcr
    msr fpcr, x16
    ret
.size aotx_w3_1_hw_fpcr_roundtrip, .-aotx_w3_1_hw_fpcr_roundtrip

.section .note.GNU-stack,"",%progbits
