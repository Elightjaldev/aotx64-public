#include "rt_abi.h"
.text
.p2align 2
// ctx is pinned in x28. W1 lowering keeps the complete guest projection of
// NZCV/AF/PF in w19 at every boundary, even when native NZCV has already
// been overwritten by L1 tag checks. Never write raw NZCV to the context.
.macro guest op
    \op x0, x1, [x28,#AOTX_SPILL_GPR]
    \op x2, x3, [x28,#AOTX_SPILL_GPR+16]
    \op x4, x5, [x28,#AOTX_SPILL_GPR+32]
    \op x6, x7, [x28,#AOTX_SPILL_GPR+48]
    \op x8, x9, [x28,#AOTX_SPILL_GPR+64]
    \op x10,x11,[x28,#AOTX_SPILL_GPR+80]
    \op x12,x13,[x28,#AOTX_SPILL_GPR+96]
    \op x14,x15,[x28,#AOTX_SPILL_GPR+112]
    \op q0, q1, [x28,#AOTX_SPILL_XMM]
    \op q2, q3, [x28,#AOTX_SPILL_XMM+32]
    \op q4, q5, [x28,#AOTX_SPILL_XMM+64]
    \op q6, q7, [x28,#AOTX_SPILL_XMM+96]
    \op q8, q9, [x28,#AOTX_SPILL_XMM+128]
    \op q10,q11,[x28,#AOTX_SPILL_XMM+160]
    \op q12,q13,[x28,#AOTX_SPILL_XMM+192]
    \op q14,q15,[x28,#AOTX_SPILL_XMM+224]
.endm
.macro materialize
    str w19,[x28,#0x68]
    mov w21,#3 // Dirty: architectural flags materialized, no native CF cache
    str w21,[x28,#0x0c]
    str xzr,[x28,#0x70]
.endm

.globl aotx_w2_enter_aot
.type aotx_w2_enter_aot,%function
aotx_w2_enter_aot:
    sub sp,sp,#192
    stp x29,x30,[sp,#16]
    stp x19,x20,[sp,#32]
    stp x21,x22,[sp,#48]
    stp x23,x24,[sp,#64]
    stp x25,x26,[sp,#80]
    stp x27,x28,[sp,#96]
    stp d8,d9,[sp,#112]
    stp d10,d11,[sp,#128]
    stp d12,d13,[sp,#144]
    stp d14,d15,[sp,#160]
    mrs x16,fpcr
    mrs x17,fpsr
    stp x16,x17,[sp,#176]
    mov x29,sp
    adr x16,aotx_w2_deopt_trampoline
    str x16,[x29]
    mov x28,x0
    mov x16,x1
    ldr x26,[x28,#0x20]
    ldr x27,[x28,#0x58]
    ldr w19,[x28,#0x68]
    mov w20,wzr
    mov x23,xzr // expected top-level guest RET sentinel
    guest ldp
    blr x16
    guest stp
    materialize
.Lrestore:
    mov sp,x29
    ldp x16,x17,[sp,#176]
    msr fpcr,x16
    msr fpsr,x17
    ldp d14,d15,[sp,#160]
    ldp d12,d13,[sp,#144]
    ldp d10,d11,[sp,#128]
    ldp d8,d9,[sp,#112]
    ldp x27,x28,[sp,#96]
    ldp x25,x26,[sp,#80]
    ldp x23,x24,[sp,#64]
    ldp x21,x22,[sp,#48]
    ldp x19,x20,[sp,#32]
    ldp x29,x30,[sp,#16]
    add sp,sp,#192
    ret
.size aotx_w2_enter_aot,.-aotx_w2_enter_aot

.globl aotx_w2_deopt_trampoline
.hidden aotx_w2_deopt_trampoline
.type aotx_w2_deopt_trampoline,%function
aotx_w2_deopt_trampoline:
    guest stp
    materialize
    ldr x21,[x28,#0x40]
    mov sp,x21
    mov x0,x28
    mov x1,x16
    mov w2,w17
    ldr x21,[x28,#0x30]
    blr x21
    // Probe stage 1 returns to the host, never to the faulting instruction.
    b .Lrestore
.size aotx_w2_deopt_trampoline,.-aotx_w2_deopt_trampoline

.globl aotx_w2_dispatch_slow_trampoline
.type aotx_w2_dispatch_slow_trampoline,%function
aotx_w2_dispatch_slow_trampoline:
    stp x16,x30,[sp,#-32]!
    mrs x17,fpcr
    mrs x21,fpsr
    stp x17,x21,[sp,#16]
    guest stp
    materialize
    mov x0,x16
    bl aotx_w2_lookup
    mov x17,x0
    guest ldp
    ldp x21,x22,[sp,#16]
    msr fpcr,x21
    msr fpsr,x22
    ldp x16,x30,[sp],#32
    cbz x17,.Lmiss
    br x17
.Lmiss:
    mov w17,#2 // INDIRECT_MISS, target remains in x16
    b aotx_w2_deopt_trampoline
.size aotx_w2_dispatch_slow_trampoline,.-aotx_w2_dispatch_slow_trampoline
.section .note.GNU-stack,"",%progbits
