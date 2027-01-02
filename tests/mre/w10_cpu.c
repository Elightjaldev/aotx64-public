/* Exercise the PE code with NT boundary doubles, and the actual Unix table. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "w10_prefix.h"
#include "w10_wow64.h"
#include "w7_2a_launcher_jni.h"

static unsigned low, releases;
static uintptr_t low_address=0x400000;
static void *inject(void *hint,size_t size,int prot,int flags,int fd,off_t off) {
    assert(!(flags&MAP_FIXED));
    if (low) { --low; return (void *)low_address; }
    return mmap(hint,size,prot,flags,fd,off);
}
static int unmap(void *p,size_t size) {
    if (p==(void *)low_address) { releases++; return 0; }
    return munmap(p,size);
}
#define mmap inject
#define munmap unmap
#include "w10_va.h"
#undef mmap
#undef munmap
#define W10_TEST
#define WINAPI
#define SELF ((void *)-1)
#define THREAD ((void *)-2)
#define WOW64_CONTEXT_FULL 0x10007
/* Same offsets as the verified MinGW CONTEXT. NT stores it, not unixlib. */
typedef struct {
    uint32_t ContextFlags,dr[6]; struct { uint32_t ControlWord,StatusWord; unsigned char rest[104]; } FloatSave;
    uint32_t SegGs,SegFs,SegEs,SegDs,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,SegCs,EFlags,Esp,SegSs;
    unsigned char ExtendedRegisters[512];
} WOW64_CONTEXT;
typedef void *HANDLE;
typedef void EXCEPTION_POINTERS;
typedef unsigned UINT,ULONG,DWORD,BOOLEAN;
typedef int32_t NTSTATUS,BOOL;
typedef size_t SIZE_T;
static WOW64_CONTEXT nt;
static NTSTATUS RtlWow64GetThreadContext(HANDLE t,WOW64_CONTEXT *p) { assert(t==THREAD); *p=nt; return 0; }
static NTSTATUS RtlWow64SetThreadContext(HANDLE t,const WOW64_CONTEXT *p) { assert(t==THREAD); nt=*p; return 0; }
static uint32_t teb32(void) { return 0x7ff02000; }
static void *load_gate(void) { return (void *)0x76000000; }
static NTSTATUS read_ret(uint32_t esp,DWORD *ret) {
    if (esp!=0x102000) return AOTX_NTSTATUS_ACCESS_VIOLATION;
    *ret=0x401000; return 0;
}
static unsigned service_calls;
static NTSTATUS service(UINT id,UINT *args) {
    if (id==W10_NT_CONTINUE) {
        nt.Eax=0x5678; nt.EFlags=0x246; nt.ExtendedRegisters[160]=0xf1;
        return 17; /* do not publish this stale status over a restored context */
    }
    assert(id==0x35 && (uintptr_t)args==0x102008 && nt.Esp==0x102004 && nt.Eip==0x401000);
    if (++service_calls==2) { /* NtContinue: new control state owns Eax too. */
        nt.Eip=0x456789; nt.Esp=0x120000; nt.Eax=0xabcdef;
    }
    return 17;
}
static NTSTATUS exit_code;
static void RtlExitUserProcess(NTSTATUS st) { exit_code=st; }
static struct w10_call last;
static const aotx_unixlib_entry_t *table;
static NTSTATUS bridge(struct w10_call *a) {
    NTSTATUS st=table[AOTX_UC_WOW64](a); last=*a; return st;
}
#include "w10_wow64cpu_dll.c"
static void (*test_modes)(uint8_t *);
#include "w10_i386_matrix.h"
static void fp_images(void) {
    uint8_t m[10];
    const uint64_t cases[]={0,1,(1ULL<<52)-1,1ULL<<52,0x3ff0000000000000ULL,
        0x7fefffffffffffffULL,0x7ff0000000000000ULL,0x7ff8000033333333ULL};
    for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) for(unsigned sign=0;sign<2;sign++) {
        union w10_slot x={.u=cases[i]|((uint64_t)sign<<63)};
        fp_ext(m,x,0); assert(fp_double(m).u==x.u);
#if __LDBL_MANT_DIG__ == 64
        long double ext=(long double)x.d;
        assert(!memcmp(m,&ext,10));
#endif
    }
    fp_ext(m,(union w10_slot){.d=1},0);
    m[1]=4;assert(fp_double(m).u==cases[4]); /* exactly half an ulp */
    m[0]=1;assert(fp_double(m).u==cases[4]+1);
    WOW64_CONTEXT c={.ContextFlags=0x10008},dst;
    struct w10_fp f;fp_reset(&f);fp_settop(&f,7);fp_tagset(&f,7,0);f.st[7].d=3.25;
    fp_image(&f,(uint8_t *)&c.FloatSave,0,0,0);
    assert(!BTCpuSetContext(THREAD,SELF,NULL,&c));
    assert(!BTCpuGetContext(THREAD,SELF,NULL,&dst));
    assert(!memcmp(&c.FloatSave,&dst.FloatSave,108));
    assert(dst.ExtendedRegisters[4]==128 && fp_double(dst.ExtendedRegisters+32).d==3.25);
    f.raw=255;f.tw=0;fp_settop(&f,0);f.st[0].u=0xfedcba9876543210ULL;
    c.ContextFlags=0x10020;fp_image(&f,c.ExtendedRegisters,0,1,0);
    assert(!BTCpuSetContext(THREAD,SELF,NULL,&c));
    assert(!BTCpuGetContext(THREAD,SELF,NULL,&dst));
    fp_image(&f,(uint8_t *)&dst.FloatSave,1,0,0);
    assert(f.raw==255 && f.st[0].u==0xfedcba9876543210ULL);
}
static void cpu(void) {
    assert(sizeof nt==716 && offsetof(WOW64_CONTEXT,SegFs)==144);
    BTCpuProcessInit(); BTCpuProcessInit(); BTCpuThreadInit();
    assert(last.wow64_init==1 && last.fs_base==teb32() && last.op==W10_THREAD);
    assert(BTCpuGetBopCode()==load_gate() && __wine_get_unix_opcode()!=load_gate());
    assert(!BTCpuTurboThunkControl(0) && BTCpuTurboThunkControl(1)<0);
    WOW64_CONTEXT src,dst;
    fp_images();
    memset(&src,0xa5,sizeof src); src.ContextFlags=WOW64_CONTEXT_FULL;
    src.Eax=0x35; src.SegFs=0x53; src.Eip=0x76000000; src.Esp=0x102000;
    assert(!BTCpuSetContext(THREAD,SELF,NULL,&src));
    BTCpuFlushInstructionCache2(NULL,0); assert(last.op==W10_FLUSH);
    assert(!BTCpuResetToConsistentState(NULL) && last.op==W10_RECOVER);
    assert(!BTCpuGetContext(THREAD,SELF,NULL,&dst) && !memcmp(&src,&dst,sizeof dst));
    BTCpuSimulate(); assert(nt.Eax==17 && nt.SegFs==0x53 && last.wow64_syscall_exit==1);
    BTCpuSimulate();
    assert(exit_code==AOTX_NTSTATUS_ACCESS_VIOLATION && last.wow64_sim_enter==2 && last.op==W10_RUN);
    nt.Eip=src.Eip; nt.Esp=UINT32_MAX-7;
    assert(simulate_step()==AOTX_NTSTATUS_ACCESS_VIOLATION && last.wow64_syscall_exit==1);
    /* A recognized BOP is not yet a syscall: the return PC can fault. */
    nt.Esp=0x203000; dst=nt;
    assert(simulate_step()==AOTX_NTSTATUS_ACCESS_VIOLATION && !memcmp(&nt,&dst,sizeof nt));
    assert(last.wow64_syscall_exit==1 && last.wow64_sim_enter==4);
    nt.Esp=1; assert(simulate_step()==AOTX_NTSTATUS_ACCESS_VIOLATION && nt.Esp==1);
    assert(service_calls==1);
    nt=src;
    BTCpuSimulate();
    assert(nt.Eip==0x456789 && nt.Esp==0x120000 && nt.Eax==0xabcdef);
    assert(service_calls==2 && last.wow64_syscall_exit==2);
    assert(BTCpuGetContext(THREAD,SELF,NULL,NULL)==AOTX_NTSTATUS_INVALID_PARAMETER);
    assert(BTCpuSetContext(THREAD,SELF,NULL,NULL)==AOTX_NTSTATUS_INVALID_PARAMETER);
    nt.Eip=UINT32_MAX-1;
    assert(simulate_step()==AOTX_NTSTATUS_ACCESS_VIOLATION && last.op==W10_RUN);
    nt=src; nt.Eax=W10_NT_CONTINUE; BTCpuSimulate();
    assert(nt.Eip==0x401000 && nt.Esp==0x102004 && nt.Eax==0x5678 && nt.EFlags==0x246 && nt.ExtendedRegisters[160]==0xf1);
    matrix32();
    BTCpuProcessTerm(NULL,0,0); assert(!control(W10_RESET,0)); BTCpuProcessTerm(SELF,0,0);
    assert(last.op==W10_TERM && control(W10_RESET,0)==AOTX_NTSTATUS_INVALID_HANDLE);
}
static void va(void) {
    uint32_t *zero=w10_calloc(4096,sizeof(*zero));
    assert(zero && w10_high_va(zero) && !zero[4095]); free(zero);
    /* Force all four low replies without actually mapping over a guest. */
    low=4; assert(!w10_buffer(NULL,16384) && releases==4 && errno==ENOMEM);
    /* Android 15/arm64 may tag heap pointers. A top-byte tag is not VA. */
    low_address=UINT64_C(0xb400000000400000);
    assert(!w10_high_va((void *)UINT64_C(0xb4000000ffffffff)));
    assert(w10_high_va((void *)UINT64_C(0xb400000100000000)));
    low=1; void *p=w10_buffer(NULL,16384); assert((uintptr_t)p>=W10_VA_MIN && releases==5);
    memset(p,1,16384); w10_release(p,16384);
    assert(w10_map(NULL,1,PROT_WRITE|PROT_EXEC,MAP_PRIVATE,-1)==MAP_FAILED);
    assert(w10_map(NULL,1,PROT_READ,MAP_PRIVATE|MAP_FIXED,-1)==MAP_FAILED);
    const size_t n=AOTX_SURF_HDR_BYTES+2*960*540*4;
    int fd=open("shared",O_RDWR|O_CREAT|O_EXCL,0600); assert(fd>=0 && !ftruncate(fd,n));
    aotx_surface_channels_t *a=w10_map("surface.launcher",n,3,MAP_SHARED,fd);
    aotx_surface_channels_t *b=w10_map("surface.wine",n,3,MAP_SHARED,fd);
    assert(a!=MAP_FAILED && b!=MAP_FAILED && (uintptr_t)a>=W10_VA_MIN && (uintptr_t)b>=W10_VA_MIN);
    printf("SHM input_bytes=%zu pcm_bytes=%zu\n",sizeof(a->input),sizeof(a->pcm));
    a->delivered=19; assert(b->delivered==19);
    printf("SHM input=%p/%p pcm=%p/%p\n",&a->input,&b->input,&a->pcm,&b->pcm);
    w10_release(a,n); w10_release(b,n); close(fd); unlink("shared");
}
int main(int argc,char **argv) {
    assert(argc==3 && w10_i386(argv[2]));
    void *lib=dlopen(argv[1],RTLD_NOW); if (!lib) { fprintf(stderr,"%s\n",dlerror()); return 1; }
    table=dlsym(lib,"__wine_unix_call_funcs"); assert(table);
    test_modes=dlsym(lib,"w10_test_modes"); assert(test_modes);
    cpu(); va();
    assert(!w10_seed_x86("."));
    FILE *f=fopen("system.reg","r"); char data[256]={0}; assert(f && fread(data,1,255,f)>0); fclose(f);
    assert(strstr(data,"[Software\\\\Microsoft\\\\Wow64\\\\x86]\n@=\"aotx_wow64cpu.dll\""));
    struct stat s,t; assert(!stat("system.reg",&s) && !w10_seed_x86(".") && !stat("system.reg",&t) && s.st_ino==t.st_ino);
    unlink("system.reg"); assert(!symlink(argv[2],"system.reg") && w10_seed_x86(".")==-EINVAL); unlink("system.reg");
    dlclose(lib); puts("W10 CPU32: context, syscall, exit, VA, HKLM seed PASS"); return 0;
}
