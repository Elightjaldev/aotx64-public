/* Test-only Unix library, so the exact same TLS slot, virtual address and
 * thread-local lookup tables can be driven in both decode modes. */
#include "w6_2_unixlib.c"
#include <assert.h>
__attribute__((visibility("default"))) void w10_test_modes(uint8_t *image) {
    struct w62_thread *t=i386_attach();
    const uint64_t base=(uintptr_t)image;
    /* 40 89 c1 = INC EAX; MOV ECX,EAX or REX MOV ECX,EAX. */
    const uint8_t bytes[]={0x40,0x89,0xc1,0xeb,0x03,0,0,0,0x0f,0x0b};
    memcpy(image,bytes,sizeof bytes);
    w62_jit_invalidate_range(base,sizeof bytes);
    for (unsigned i=0;i<8;i++) {
        t->jit.i386=!(i&1);
        uint64_t pc=base,done,va;
        int rc=0;
        for (int attempt=0;attempt<5 && !rc;attempt++) {
            t->ctx.spill_gpr[0]=23; t->ctx.spill_gpr[1]=0;
            rc=w62_jit_try_exec(&t->ctx,&t->jit,t->tls_slot,&pc,base,base+4096,0,0,100,&done,&va,w62_jit_s1_step_cb,t);
        }
        assert(rc==W62_JIT_RC_OK && done && pc==base+8 && t->ctx.spill_gpr[1]==23u+t->jit.i386);
    }
    t->jit.i386=true;
    w62_jit_invalidate_range(base,sizeof bytes);
    puts("W10.2 same-VA x64/i386 alternating JIT PASS");
}
