/* One independently callable function per encoding. Exactly the same instruction
 * bytes are assembled into the PE and into an offline native x86-64 oracle. */
#ifdef _WIN32
#define CASE(id,group,kind,op,u,len,mem,hot,text) \
    __asm__(".text\n.globl " #id "\n.seh_proc " #id "\n" #id ":\n.seh_endprologue\n" text "\nret\n.seh_endproc\n");
#else
#define CASE(id,group,kind,op,u,len,mem,hot,text) \
    __asm__(".text\n.globl " #id "\n" #id ":\n" text "\nret\n");
#endif
#include "cases.inc"

#ifndef _WIN32
/* SysV: rdi=state, rsi=function, rdx=guest data pointer. The corpus uses
 * R8/R9/R10 and implicit RDX; R11 addresses the bounded data window. */
#define ALL(M) M(0,96) M(1,128) M(2,160) M(3,192) M(4,224) M(5,256) M(6,288) M(7,320) \
    M(8,352) M(9,384) M(10,416) M(11,448) M(12,480) M(13,512) M(14,544) M(15,576)
#define LOAD(r,off) "vmovdqu " #off "(%rdi), %ymm" #r "\n"
#define SAVE(r,off) "vmovdqu %ymm" #r ", " #off "(%rdi)\n"
__asm__(".text\n.globl native_reference\nnative_reference:\n"
        "push %rbx\nmov %rdx,%r11\nmov 16(%rdi),%rdx\n"
        "mov 64(%rdi),%r8\nmov 72(%rdi),%r9\nmov 80(%rdi),%r10\n"
        ALL(LOAD)
        "pushq 88(%rdi)\npopfq\ncall *%rsi\npushfq\npopq 88(%rdi)\n"
        ALL(SAVE)
        "mov %r8,64(%rdi)\nmov %r9,72(%rdi)\nmov %r10,80(%rdi)\n"
        "mov %rdx,16(%rdi)\nvzeroupper\npop %rbx\nret\n");
#endif
