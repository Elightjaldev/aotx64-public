/* No CRT. Install an EXCEPTION_REGISTRATION_RECORD on the real TEB32 list.
 * Only the expected AV at the exact MOV can make this test exit successfully. */
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
extern char fault_site[], resume_site[];
__attribute__((used)) int handler(unsigned *rec, void *frame, unsigned *ctx, void *dispatcher) {
    (void)dispatcher;
    if (rec[0]!=0xc0000005 || rec[3]!=(unsigned)fault_site || rec[4]<2 || rec[5] || rec[6] ||
        ctx[184/4]!=(unsigned)fault_site || ctx[196/4]!=(unsigned)frame || ctx[176/4]!=0x12345678 ||
        (ctx[192/4]&0x8d5)!=0x44 || ctx[(204+160)/4]!=0x12345678)
        return 1;
    ctx[184/4]=(unsigned)resume_site;
    /* Require the logical ST0=1 in both i387 and extended images. */
    const unsigned char *fs=(const unsigned char *)ctx+28+28;
    const unsigned char *fx=(const unsigned char *)ctx+204+32;
    ctx[176/4]=(fs[7]!=0x80 || fs[8]!=0xff || fs[9]!=0x3f) ? 6 : 0;
    for (unsigned i=0;i<10;i++) if (fx[i]!=fs[i]) ctx[176/4]=7;
    __asm__ volatile("fninit; fldz" ::: "memory");
    return 0;
}
__attribute__((naked)) void __stdcall entry(void) {
    /* Warm this exact load with a valid address, then re-enter the hot
     * block with EDX=0. An S1-only test would not cover the JIT epilogue. */
    __asm__("pushl $_handler; pushl %fs:0; movl %esp,%fs:0;"
            "movl %esp,%edx; movl $8,%ecx; fninit; fld1;"
            "1: movl $0x12345678,%eax; movd %eax,%xmm0; cmpl %edi,%edi;"
            ".globl _fault_site; _fault_site: movl (%edx),%eax;"
            "decl %ecx; jnz 1b; xorl %edx,%edx; jmp 1b;"
            ".globl _resume_site; _resume_site: popl %fs:0; addl $4,%esp;"
            "pushl $0; fistpl (%esp); popl %edx; testl %eax,%eax; jnz 2f;"
            "cmpl $1,%edx; je 2f; movl $8,%eax; 2: pushl %eax; calll _ExitProcess@4");
}
