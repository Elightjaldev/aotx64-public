/* Shared little-endian wire records. No addresses, timestamps or C padding. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s (%d)\n", __FILE__, __LINE__, #x,errno); exit(2); } } while (0)
#define SEED 0x63b02026ULL
#define ALL_FLAGS 0x8d5
typedef union { uint32_t d[8]; uint64_t q[4]; float s[8]; double f[4]; uint8_t bytes[32]; } Vector;
typedef struct { uint64_t g[16],flags; Vector v[16]; uint8_t mem[64]; } State;
typedef struct { uint64_t seed; uint32_t cases,functions; } Header;
typedef struct { uint32_t function; uint16_t flags; uint8_t unit,len; State input,output; } Golden;
_Static_assert(sizeof(State)==712 && sizeof(Golden)==1432,"golden wire layout");
#ifndef W63B_READER
/* Only these locally defined instructions (never FEX input) are callable.
 * LLVM assembles once. Each record has a byte count and defined-flag mask.
 * CL counts are masked at runtime. 0x1000/0x2000 mark variable 32/64 shifts. */
#define OP(asm_,flags,fp) ".short 2f-1f," #flags "\n.byte " #fp "\n1: " asm_ "\nret\n2:\n"
#define SAME(a) OP(a,0x8d5,0)
#define WIDTH(s,t,u,cl) \
 SAME("add " s "," t) SAME("sub " s "," t) SAME("adc " s "," t) SAME("sbb " s "," t) \
 SAME("neg " s) SAME("inc " s) SAME("dec " s) SAME("cmp " s "," t) \
 OP("xor " s "," t,0x8c5,0) OP("and " s "," t,0x8c5,0) OP("or " s "," t,0x8c5,0) \
 OP("sar " s ",cl",cl,0) OP("shl " s ",cl",cl,0) OP("shr " s ",cl",cl,0) \
 OP("imul " s "," t,0x801,0) OP("imul " t,0x801,0) OP("mul " t,0x801,0) \
 OP("andn " s "," u "," t,0x8c1,0) OP("bextr " s "," t "," u,0x841,0) \
 OP("blsi " s "," t,0x8c1,0) OP("blsr " s "," t,0x8c1,0) OP("blsmsk " s "," t,0x8c1,0) \
 OP("tzcnt " s "," t,0x41,0) OP("bzhi " s "," t "," u,0x8c1,0) \
 SAME("mulx " s "," u "," t) SAME("pext " s "," u "," t) SAME("pdep " s "," u "," t) \
 SAME("sarx " s "," t "," u) SAME("shrx " s "," t "," u) SAME("shlx " s "," t "," u) SAME("rorx " s "," t ",31")
#define FMA(order) OP("vfmadd" order "ps ymm8,ymm9,ymm10",0x8d5,4) OP("vfmadd" order "pd ymm8,ymm9,ymm10",0x8d5,8) \
 OP("vfmadd" order "ss xmm8,xmm9,xmm10",0x8d5,4) OP("vfmadd" order "sd xmm8,xmm9,xmm10",0x8d5,8)
extern const uint8_t patterns[],end_patterns[];
__asm__(".pushsection .rodata\n.intel_syntax noprefix\npatterns:\n"
    WIDTH("r8d","r10d","r9d",0x1000) WIDTH("r8","r10","r9",0x2000)
    SAME("add r8,r10\nadc r9,r8") SAME("sub r8,r10\nsbb r10,r9")
    SAME("mov [r11+8],r8\nadd r10,[r11+8]") SAME("movdqu xmm8,[r11]\nmovdqu [r11+16],xmm8")
    SAME("movups xmm8,xmm10") SAME("movss xmm8,xmm10") SAME("movsd xmm8,[r11]")
    SAME("xorps xmm8,xmm9") SAME("paddd xmm8,xmm10") SAME("haddps xmm8,xmm9")
    SAME("pshufb xmm8,xmm10") SAME("pmulld xmm8,xmm10") SAME("pcmpgtq xmm8,xmm10")
    SAME("vmovups xmm8,xmm10") SAME("vpaddq xmm8,xmm8,xmm10") SAME("vpaddq ymm8,ymm8,ymm10")
    SAME("vpxor ymm8,ymm9,ymm10") SAME("vpshufb ymm8,ymm9,ymm10")
    SAME("vperm2i128 ymm8,ymm9,ymm10,0x21") SAME("vpermq ymm8,ymm10,0x4e")
    SAME("vpermd ymm8,ymm9,ymm10") SAME("vpmulld ymm8,ymm9,ymm10")
    SAME("vmovdqu [r11],ymm10\nvmovdqu ymm8,[r11]") SAME("vzeroupper") SAME("vzeroall")
    SAME("vpmaskmovd [r11],ymm9,ymm10") SAME("vpmaskmovq ymm8,ymm9,[r11]")
    FMA("132") FMA("213") FMA("231")
    "end_patterns:\n.att_syntax prefix\n.popsection\n");
/* SysV. Keep caller state, State*, stack origin and RX entry on the native stack.
 * No guest GPR is stolen. R11 and RSP are recorded relative to their windows. */
#define GPRS(M) M(rax,0) M(rcx,8) M(rdx,16) M(rbx,24) M(rbp,40) M(rsi,48) M(r8,64) M(r9,72) M(r10,80) M(r12,96) M(r13,104) M(r14,112) M(r15,120)
#define YMM(M) M(0,136) M(1,168) M(2,200) M(3,232) M(4,264) M(5,296) M(6,328) M(7,360) M(8,392) M(9,424) M(10,456) M(11,488) M(12,520) M(13,552) M(14,584) M(15,616)
#define LOAD(r,o) "mov " #o "(%rdi),%" #r "\n"
#define STORE(r,o) "mov %" #r "," #o "(%rdi)\n"
#define YLOAD(r,o) "vmovdqu " #o "(%rdi),%ymm" #r "\n"
#define YSTORE(r,o) "vmovdqu %ymm" #r "," #o "(%rdi)\n"
extern void execute_rx(State *, const uint8_t *);
__asm__(".text\nexecute_rx:\n"
    "push %rbp\npush %rbx\npush %r12\npush %r13\npush %r14\npush %r15\npush %rdi\npush %rsi\n"
    "mov %rsp,32(%rdi)\nlea 648(%rdi),%r11\n" GPRS(LOAD) YMM(YLOAD)
    "pushq 128(%rdi)\npopfq\nmov 56(%rdi),%rdi\ncall *(%rsp)\npushfq\npush %rdi\nmov 24(%rsp),%rdi\n"
    GPRS(STORE) YMM(YSTORE)
    "popq 56(%rdi)\npopq 128(%rdi)\nmov %rsp,%rax\nsub 32(%rdi),%rax\nmov %rax,32(%rdi)\n"
    "lea 648(%rdi),%rax\nsub %rax,%r11\nmov %r11,88(%rdi)\nvzeroupper\nadd $16,%rsp\n"
    "pop %r15\npop %r14\npop %r13\npop %r12\npop %rbx\npop %rbp\nret\n");
static uint64_t rng=SEED;
static uint64_t next(void){rng^=rng<<13; rng^=rng>>7; rng^=rng<<17; return rng;}
static void fill(State *s,unsigned p,unsigned u,const uint8_t *op) {
    static const uint64_t edge[]={0,1,UINT64_MAX,1ULL<<63,0x80000000,0xffffffff,0x7fffffff,INT64_MAX,31,32,63,64,255,0x403f,0x201f,0xff20};
    for(size_t i=0;i<sizeof(*s);i+=8){uint64_t w=next();memcpy((uint8_t*)s+i,&w,8);}
    s->flags=2|(next()&ALL_FLAGS);s->g[4]=s->g[11]=0;
    if(p<16){s->g[10]=s->g[1]=edge[p];s->g[8]=s->g[0]=edge[p^3];s->g[2]=edge[p^1];s->g[9]=edge[15-p];}
    if (!u) {
        /* HADDPS uses finite lanes. Other integer and move cases keep all bits random. */
        if(op[0]==0xf2 && op[3]==0x7c) for(unsigned r=8;r<=9;r++) for(unsigned i=0;i<4;i++) s->v[r].s[i]=(int32_t)next()*0x1p-12f;
        return;
    }
    unsigned order=(op[3]>>4)-9; REQUIRE(order<3);
    for(unsigned i=0;i<32/u;i++){
        double a=1+(u==4?0x1p-12:0x1p-26),b=1-(u==4?0x1p-13:0x1p-28),c=-0.75;
        double tiny=u==4?0x1p-149:0x1p-1074, inf=__builtin_inf();
        switch ((p+i)%32){
        case 0: break;
        case 1: a=-0.0;b=1;c=-0.0;break;
        case 2: a=tiny;b=1;c=tiny;break;
        case 3: a=inf;break;
        case 4: a=-inf;break;
        case 5: a=0;b=inf;break;
        case 6: a=__builtin_nan("0x1234");break;
        case 7: b=inf;c=-inf;break;
        default:a=(int32_t)next()*0x1p-21;b=(int32_t)next()*0x1p-23;c=(int32_t)next()*0x1p-19;
        }
        double args[]={order==0?a:order==1?b:c,order==0?c:a,order==1?c:b};
        for(unsigned j=0;j<3;j++) if(u==4)s->v[8+j].s[i]=args[j];else s->v[8+j].f[i]=args[j];
    }
}
int main(int argc,char **argv){
    REQUIRE(argc==3 && __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma") && __builtin_cpu_supports("bmi") && __builtin_cpu_supports("bmi2"));
    FILE *bin=fopen(argv[1],"wb"), *pe=fopen(argv[2],"w"); REQUIRE(bin && pe);
    Header h={.seed=SEED}; REQUIRE(fwrite(&h,sizeof h,1,bin)==1);
    size_t page=sysconf(_SC_PAGESIZE); REQUIRE(page>=4096);
    fprintf(pe,".text\n.globl probe\nprobe:\n");
    const uint8_t *q=patterns;
    while((uintptr_t)q<(uintptr_t)end_patterns){
        unsigned len=q[0]+256*q[1],mask=q[2]+256*q[3],u=q[4];q+=5;
        REQUIRE(len>1 && len<=32 && q[len-1]==0xc3);
        uint8_t *rx=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);REQUIRE(rx!=MAP_FAILED);
        memcpy(rx,q,len);REQUIRE(!mprotect(rx,page,PROT_READ|PROT_EXEC));
        fprintf(pe,".seh_proc fuzz%u\nfuzz%u:\n.seh_endprologue\n",h.functions,h.functions);
        for(unsigned i=0;i<len;i++) fprintf(pe,".byte %u\n",q[i]);
        fprintf(pe,".seh_endproc\n");
        for(unsigned p=0;p<32;p++){
            Golden g={.function=h.functions,.unit=u,.flags=mask,.len=u?(q[3]&1?u:32):0};
            fill(&g.input,p,u,q);
            if(mask>=0x1000){unsigned cnt=g.input.g[1]&(mask==0x1000?31:63);g.flags=cnt==0?ALL_FLAGS:cnt==1?0x8c5:0xc5;}
            g.output=g.input;execute_rx(&g.output,rx);
            REQUIRE(!g.output.g[4]&&!g.output.g[11]);g.output.flags&=g.flags;
            if(u && p==0){volatile double x=(1+0x1p-26)*(1-0x1p-28);volatile float y=(1+0x1p-12f)*(1-0x1p-13f);
                REQUIRE(u==4?g.output.v[8].s[0]==y-0.75f-0x1p-25f:g.output.v[8].f[0]==x-0.75-0x1p-54);}
            REQUIRE(fwrite(&g,sizeof g,1,bin)==1); h.cases++;
        }
        REQUIRE(!munmap(rx,page));q+=len;h.functions++;
    }
    REQUIRE(h.cases>=2000 && !fseek(bin,0,SEEK_SET) && fwrite(&h,sizeof h,1,bin)==1 && !fclose(bin) && !fclose(pe));
    printf("seed=0x%llx functions=%u cases=%u\n",SEED,h.functions,h.cases);
}
#endif
