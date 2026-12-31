#include "rt_abi.h"
.text
.p2align 2
.global aotx_rt_save_ctx
.type aotx_rt_save_ctx, %function
aotx_rt_save_ctx:
    // C probe ABI: the incoming x0 is the context pointer itself.
    stp x0,  x1,  [x0, #AOTX_SPILL_GPR + 0]
    stp x2,  x3,  [x0, #AOTX_SPILL_GPR + 16]
    stp x4,  x5,  [x0, #AOTX_SPILL_GPR + 32]
    stp x6,  x7,  [x0, #AOTX_SPILL_GPR + 48]
    stp x8,  x9,  [x0, #AOTX_SPILL_GPR + 64]
    stp x10, x11, [x0, #AOTX_SPILL_GPR + 80]
    stp x12, x13, [x0, #AOTX_SPILL_GPR + 96]
    stp x14, x15, [x0, #AOTX_SPILL_GPR + 112]
    stp q0,  q1,  [x0, #AOTX_SPILL_XMM + 0]
    stp q2,  q3,  [x0, #AOTX_SPILL_XMM + 32]
    stp q4,  q5,  [x0, #AOTX_SPILL_XMM + 64]
    stp q6,  q7,  [x0, #AOTX_SPILL_XMM + 96]
    stp q8,  q9,  [x0, #AOTX_SPILL_XMM + 128]
    stp q10, q11, [x0, #AOTX_SPILL_XMM + 160]
    stp q12, q13, [x0, #AOTX_SPILL_XMM + 192]
    stp q14, q15, [x0, #AOTX_SPILL_XMM + 224]
    ret
.size aotx_rt_save_ctx, .-aotx_rt_save_ctx

.global aotx_rt_probe_save
.type aotx_rt_probe_save, %function
aotx_rt_probe_save:
    stp x29, x30, [sp, #-144]!
    mov x29, sp
    stp q8, q9, [sp, #16]
    stp q10, q11, [sp, #48]
    stp q12, q13, [sp, #80]
    stp q14, q15, [sp, #112]
    movi v0.16b, #0xa0
    .irp n,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        mov x\n, #\n
        movk x\n, #0xbeef, lsl #48
        movi v\n\().16b, #(0xa0+\n)
    .endr
    bl aotx_rt_save_ctx
    ldp q8, q9, [sp, #16]
    ldp q10, q11, [sp, #48]
    ldp q12, q13, [sp, #80]
    ldp q14, q15, [sp, #112]
    ldp x29, x30, [sp], #144
    ret
.size aotx_rt_probe_save, .-aotx_rt_probe_save

.global aotx_rt_probe_call_rx
.type aotx_rt_probe_call_rx, %function
aotx_rt_probe_call_rx:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    blr x0
    ldp x29, x30, [sp], #16
    ret
.size aotx_rt_probe_call_rx, .-aotx_rt_probe_call_rx

.global aotx_rt_probe_null
.type aotx_rt_probe_null, %function
aotx_rt_probe_null:
    // Register 31 as a load base encodes SP, not XZR.
    movi v0.16b, #0x5a
    mov x9, xzr
.global aotx_fault_pc
.hidden aotx_fault_pc
aotx_fault_pc:
    ldr x0, [x9]
.global aotx_recover_pc
.hidden aotx_recover_pc
aotx_recover_pc:
    ret
.size aotx_rt_probe_null, .-aotx_rt_probe_null
.section .note.GNU-stack,"",%progbits
