#include <cpuid.h>
static int isa(void){
    unsigned a,b,c,d,crc=0,bits=0xff,x=7;
    __cpuid(1,a,b,c,d);
    if ((c&0x80982003u)!=0x80982003u || (c&0x10000000u)) return 0;
    __cpuid_count(7,0,a,b,c,d); if (b&32) return 0;
    __asm__ volatile("popcnt %0,%0; crc32l %3,%1; movd %2,%%xmm0; pmulld %%xmm0,%%xmm0; movd %%xmm0,%2"
        : "+&r"(bits), "+&r"(crc), "+m"(x) : "r"(1) : "xmm0","memory","cc");
    return bits==8 && crc==0xdd45aab8 && x==49;
}
#include "w11_compat_probe_x86.c"
