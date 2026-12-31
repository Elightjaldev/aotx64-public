#include "rt_abi.h"
#include "w5_2_hodll64.h"
.text
.p2align 2
/* Frozen homes at x28. x4 is never a native stack pointer. */
.macro guest op
    \op x0, x1, [x28, #AOTX_SPILL_GPR]
    \op x2, x3, [x28, #AOTX_SPILL_GPR+16]
    \op x4, x5, [x28, #AOTX_SPILL_GPR+32]
    \op x6, x7, [x28, #AOTX_SPILL_GPR+48]
    \op x8, x9, [x28, #AOTX_SPILL_GPR+64]
    \op x10, x11, [x28, #AOTX_SPILL_GPR+80]
    \op x12, x13, [x28, #AOTX_SPILL_GPR+96]
    \op x14, x15, [x28, #AOTX_SPILL_GPR+112]
    \op q0, q1, [x28, #AOTX_SPILL_XMM]
    \op q2, q3, [x28, #AOTX_SPILL_XMM+32]
    \op q4, q5, [x28, #AOTX_SPILL_XMM+64]
    \op q6, q7, [x28, #AOTX_SPILL_XMM+96]
    \op q8, q9, [x28, #AOTX_SPILL_XMM+128]
    \op q10, q11, [x28, #AOTX_SPILL_XMM+160]
    \op q12, q13, [x28, #AOTX_SPILL_XMM+192]
    \op q14, q15, [x28, #AOTX_SPILL_XMM+224]
.endm
.macro spill
    guest stp
    str w19, [x28, #0x68]
    mov w21, #3
    str w21, [x28, #0x0c]
    str xzr, [x28, #0x70]
.endm
.macro native op
    \op x29, x30, [sp, #16]
    \op x19, x20, [sp, #32]
    \op x21, x22, [sp, #48]
    \op x23, x24, [sp, #64]
    \op x25, x26, [sp, #80]
    \op x27, x28, [sp, #96]
    \op q6, q7, [sp, #112]
    \op q8, q9, [sp, #144]
    \op q10, q11, [sp, #176]
    \op q12, q13, [sp, #208]
    \op q14, q15, [sp, #240]
.endm
.macro start
    sub sp, sp, #288
    native stp
    mrs x16, fpcr
    mrs x17, fpsr
    stp x16, x17, [sp, #272]
    mov x29, sp
    mov x28, x0
    ldr w19, [x28, #0x68]
    mov x20, xzr
.endm
.macro func sym
    .globl \sym
    .hidden \sym
    .type \sym, %function
\sym:
.endm

/* x2 points to the owning TLS reverse frame. x29+0 is the ABI deopt slot. */
func hd_enter
    start
    adr x16, .Ldeopt
    stp x16, x2, [x29]
    str x29, [x2, #24]
    ldr x23, [x2]
    ldr x26, [x28, #0x20]
    ldr x27, [x28, #0x58]
    mov x16, x1
    guest ldp
    blr x16
    spill
    mov w0, wzr
.Lrestore:
    mov sp, x29
    ldp x16, x17, [sp, #272]
    msr fpcr, x16
    msr fpsr, x17
    native ldp
    add sp, sp, #288
    ret
.Ldeopt:
    spill
    ldr x21, [x28, #0x40]
    mov sp, x21
    mov x0, x28
    mov x1, x16
    mov w2, w17
    ldr x21, [x28, #0x30]
    blr x21                  /* record only; Stage 1 runs on the normal C stack */
    mov w0, #-1
    b .Lrestore
.size hd_enter, .-hd_enter

/* sigreturn restored x29 and sp from this entry, not the outer callback. */
func hd_fault_return
    mov w0, #-1
    b .Lrestore
.size hd_fault_return, .-hd_fault_return

/* L1 miss: x16 = synthetic exit VA, x23 = expected guest return address.
 * Do not give the host a raw pointer to a saved native frame. */
func hd_exit_gate
    sub sp, sp, #64
    stp x23, x30, [sp]
    stp x19, x20, [sp, #16]
    mrs x21, fpcr
    mrs x22, fpsr
    stp x21, x22, [sp, #32]
    mrs x21, nzcv
    stp x21, x16, [sp, #48]
    spill
    mov x17, #HODLL_THUNK_BASE
    sub x1, x16, x17
    cmp x1, #HODLL_THUNK_COUNT
    b.hs .Lmiss
    mov x0, x28
    bl aotx_hodll64_exit_thunk
    cbnz w0, .Lrestore
    guest ldp
    ldp x21, x22, [sp, #32]
    msr fpcr, x21
    msr fpsr, x22
    ldp x21, x16, [sp, #48]
    msr nzcv, x21
    ldp x19, x20, [sp, #16]
    ldp x23, x30, [sp]
    add sp, sp, #64
    ldr x16, [x4]
    add x4, x4, #8
    sub x17, x16, x23
    cbnz x17, .Lmiss
    ret
.Lmiss:
    mov w17, #2
    b .Ldeopt
.size hd_exit_gate, .-hd_exit_gate

/* Leaf Stage 1B blocks return the next guest VA in x20. Link only this
 * bridge, not the W4-1 AOT entry with a process-global root. */
func aotx_w4_1_run_jit_block
    start
    str x2, [x29, #8]
    mov x16, x1
    guest ldp
    blr x16
    spill
    ldr x16, [x29, #8]
    cbz x16, 1f
    mov x17, sp
    sub x17, x17, x29
    str x17, [x16]
1:  mov x0, x20
    b .Lrestore
.size aotx_w4_1_run_jit_block, .-aotx_w4_1_run_jit_block
.section .note.GNU-stack,"",%progbits
