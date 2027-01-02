/* No CRT or floating-point compiler optimizations. Each failure has a distinct exit. */
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) unsigned __stdcall XInputGetState(unsigned,void *);
__declspec(dllimport) void *__stdcall Direct3DCreate9(unsigned);
void __stdcall entry(void) {
    unsigned result, state[4];
    __asm__ volatile("fninit; fld1; fld1; faddp; fistpl %0; movd %0,%%mm0;"
                     "paddd %%mm0,%%mm0; movd %%mm0,%0; emms" : "=m"(result) :: "memory", "mm0", "st");
    if(result!=4) ExitProcess(81);
    if(XInputGetState(0,state)) ExitProcess(82);
    if(!Direct3DCreate9(32)) ExitProcess(83);
    ExitProcess(0);
}
