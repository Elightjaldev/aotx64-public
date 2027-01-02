/* Native ARM64 PE, not ARM64EC. Wine 11 dlls/wow64/syscall.c supplies the
 * simulation loop. Returning without advancing Eip would spin indefinitely. */
#include "w10_wow64.h"
#ifndef W10_TEST
#include <windows.h>
#include <winternl.h>
extern NTSTATUS NTAPI LdrGetDllHandle(const WCHAR *,ULONG,const UNICODE_STRING *,HMODULE *);
extern NTSTATUS NTAPI RtlWow64GetThreadContext(HANDLE,WOW64_CONTEXT *);
extern NTSTATUS NTAPI RtlWow64SetThreadContext(HANDLE,const WOW64_CONTEXT *);
extern NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE,const void *,ULONG,void *,SIZE_T,SIZE_T *);
extern NTSTATUS NTAPI NtReadVirtualMemory(HANDLE,const void *,void *,SIZE_T,SIZE_T *);
extern NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE,void **,ULONG_PTR,SIZE_T *,ULONG,ULONG);
extern void *NTAPI RtlFindExportedRoutineByName(HMODULE,const char *);
extern void NTAPI RtlExitUserProcess(NTSTATUS) __attribute__((noreturn));
#define SELF ((HANDLE)(intptr_t)-1)
#define THREAD ((HANDLE)(intptr_t)-2)
BOOL WINAPI DllMain(HINSTANCE dll,DWORD reason,void *arg) {
    (void)dll; (void)reason; (void)arg; return TRUE;
}
static NTSTATUS (WINAPI *dispatch)(uint64_t,UINT,void *);
static NTSTATUS (WINAPI *service)(UINT,UINT *);
static void (WINAPI *pass_exception)(EXCEPTION_POINTERS *);
static uint64_t unix_handle;
static void *load_gate(void) {
    HMODULE nt=NULL, wow=NULL;
    UNICODE_STRING name;
    uint64_t lib[2]={0};
    void *page=NULL;
    SIZE_T size=4096;
    RtlInitUnicodeString(&name,L"ntdll.dll");
    if (LdrGetDllHandle(NULL,0,&name,&nt)) return NULL;
    RtlInitUnicodeString(&name,L"wow64.dll");
    if (LdrGetDllHandle(NULL,0,&name,&wow)) return NULL;
    /* In EC mode ntdll/unix/loader.c swaps the raw and EC dispatchers. */
    void **slot=RtlFindExportedRoutineByName(nt,"__wine_unix_call_dispatcher_arm64ec");
    if (!slot || !*slot) slot=RtlFindExportedRoutineByName(nt,"__wine_unix_call_dispatcher");
    service=RtlFindExportedRoutineByName(wow,"Wow64SystemServiceEx");
    pass_exception=RtlFindExportedRoutineByName(wow,"Wow64PassExceptionToGuest");
    if (!slot || !(dispatch=*slot) || !service || !pass_exception) return NULL;
    RtlInitUnicodeString(&name,L"aotx64ec.so");
    /* MemoryWineLoadUnixLibByName (native table, not Wow64 thunk table). */
    if (NtQueryVirtualMemory(SELF,&name,1002,lib,sizeof lib,NULL) || !lib[1]) return NULL;
    unix_handle=lib[1];
    /* Guest-only, non-executable BOP identifiers, not native code or metadata.
     * ZeroBits is a mask here. Let the Windows VM choose the guest address. */
    if (NtAllocateVirtualMemory(SELF,&page,0x7fffffff,&size,MEM_COMMIT|MEM_RESERVE,PAGE_READONLY)) return NULL;
    return page;
}
static NTSTATUS bridge(struct w10_call *a) { return dispatch(unix_handle,AOTX_UC_WOW64,a); }
static uint32_t teb32(void) {
    struct { NTSTATUS status; void *teb; CLIENT_ID id; ULONG_PTR affinity; LONG priority,base; } t;
    LONG offset=0;
    if (NtQueryInformationThread(THREAD,ThreadBasicInformation,&t,sizeof t,NULL) || !t.teb ||
        NtReadVirtualMemory(SELF,(BYTE *)t.teb+0x180c,&offset,sizeof offset,NULL) || !offset) return 0;
    /* Wine winternl.h: TEB64.WowTebOffset, a signed displacement. */
    uintptr_t base=(uintptr_t)t.teb+offset;
    return base<=UINT32_MAX ? (uint32_t)base : 0;
}
static NTSTATUS read_ret(uint32_t esp,DWORD *ret) {
    return NtReadVirtualMemory(SELF,(void *)(uintptr_t)esp,ret,sizeof *ret,NULL);
}
_Static_assert(sizeof(WOW64_CONTEXT)==716 && offsetof(WOW64_CONTEXT,Eip)==184 &&
               offsetof(WOW64_CONTEXT,Esp)==196 && offsetof(WOW64_CONTEXT,SegFs)==144,"Wine i386 ABI");
#endif

/* RtlWow64* owns per-thread storage (including FP/SIMD and segment state).
 * Always re-read it after a callback, never cache a stale thread context. */

static uint32_t bop;
static NTSTATUS control(unsigned op,uint32_t fs) {
    if (!bop) return AOTX_NTSTATUS_INVALID_HANDLE;
    struct w10_call a={.mode=W62_MODE_X86_32,.op=op,.fs_base=fs,.bop=bop};
    return bridge(&a);
}
void WINAPI BTCpuProcessInit(void) {
    if (bop) return;
    uintptr_t p=(uintptr_t)load_gate();
    if (!p || p>UINT32_MAX-4) RtlExitUserProcess(AOTX_NTSTATUS_UNSUCCESSFUL);
    bop=(uint32_t)p;
    NTSTATUS st=control(W10_PROCESS,0);
    if (st) RtlExitUserProcess(st);
}
void WINAPI BTCpuThreadInit(void) {
    NTSTATUS st=control(W10_THREAD,teb32());
    if (st) RtlExitUserProcess(st);
}
void *WINAPI BTCpuGetBopCode(void) { return (void *)(uintptr_t)bop; }
void *WINAPI __wine_get_unix_opcode(void) { return bop ? (void *)(uintptr_t)(bop+4) : NULL; }
BOOLEAN WINAPI BTCpuIsProcessorFeaturePresent(UINT feature) { (void)feature; return 0; }
NTSTATUS WINAPI BTCpuTurboThunkControl(ULONG enable) { return enable ? (NTSTATUS)0xc00000bb : 0; }
NTSTATUS WINAPI BTCpuGetContext(HANDLE t,HANDLE p,void *u,WOW64_CONTEXT *ctx) {
    (void)p; (void)u;
    if (!ctx) return AOTX_NTSTATUS_INVALID_PARAMETER;
    NTSTATUS st=RtlWow64GetThreadContext(t,ctx);
    if (!st && (ctx->ContextFlags&0x28)==0x28) {
        struct w10_fp fp;
        fp_image(&fp,ctx->ExtendedRegisters,1,1,0);
        fp_image(&fp,(uint8_t *)&ctx->FloatSave,0,0,0);
    }
    return st;
}
NTSTATUS WINAPI BTCpuSetContext(HANDLE t,HANDLE p,void *u,WOW64_CONTEXT *ctx) {
    (void)p; (void)u;
    if (!ctx) return AOTX_NTSTATUS_INVALID_PARAMETER;
    if (!(ctx->ContextFlags&0x28)) return RtlWow64SetThreadContext(t,ctx);
    WOW64_CONTEXT tmp; __builtin_memcpy_inline(&tmp,ctx,sizeof tmp);
    struct w10_fp fp;
    if (ctx->ContextFlags&0x20) {
        fp_image(&fp,ctx->ExtendedRegisters,1,1,0);
        fp_image(&fp,(uint8_t *)&tmp.FloatSave,0,0,0);
    } else {
        WOW64_CONTEXT old;
        old.ContextFlags=0x10020;
        NTSTATUS st=RtlWow64GetThreadContext(t,&old);
        if (st) return st;
        __builtin_memcpy_inline(tmp.ExtendedRegisters,old.ExtendedRegisters,512);
        fp_image(&fp,(uint8_t *)&ctx->FloatSave,1,0,0);
        fp_image(&fp,tmp.ExtendedRegisters,0,1,0);
    }
    tmp.ContextFlags|=0x28;
    return RtlWow64SetThreadContext(t,&tmp);
}
static void pack32(WOW64_CONTEXT *,const struct w10_run *);
NTSTATUS WINAPI BTCpuResetToConsistentState(EXCEPTION_POINTERS *ex) {
    (void)ex;
    /* The signal epilogue recovered x22 (guest PC) and spilled the guest
     * registers before returning to Unix. Consume once, on this thread.
     * A native exception outside a translation has no pending snapshot. */
    struct w10_run r;
    r.call.mode=W62_MODE_X86_32; r.call.op=W10_RECOVER; r.call.bop=bop;
    NTSTATUS st=bridge(&r.call);
    if (st || r.call.op!=W10_RUN) return st;
    WOW64_CONTEXT c;
    c.ContextFlags=WOW64_CONTEXT_FULL|0x28;
    if ((st=BTCpuGetContext(THREAD,SELF,NULL,&c))) return st;
    pack32(&c,&r);
    return BTCpuSetContext(THREAD,SELF,NULL,&c);
}
void WINAPI BTCpuFlushInstructionCache2(const void *start,SIZE_T len) {
    if ((uintptr_t)start>UINT32_MAX) return;
    struct w10_call a={.mode=W62_MODE_X86_32,.op=W10_FLUSH,.bop=bop,
                       .eip=(uint32_t)(uintptr_t)start,.esp=len>UINT32_MAX?0:(uint32_t)len};
    if (bop) (void)bridge(&a);
}
void WINAPI BTCpuFlushInstructionCacheHeavy(const void *start,SIZE_T len) {
    BTCpuFlushInstructionCache2(start,len);
}
void WINAPI BTCpuProcessTerm(HANDLE process,BOOL after,NTSTATUS status) {
    (void)status;
    /* NtTerminateProcess(NULL,0) is phase one of RtlExitUserProcess, not
     * the final syscall. Wine still runs DLL detach and loader code. */
    if (!after && process==SELF) (void)control(W10_TERM,0);
}
static void unpack32(struct w10_run *r,const WOW64_CONTEXT *c) {
    r->g[0]=c->Eax; r->g[1]=c->Ecx; r->g[2]=c->Edx; r->g[3]=c->Ebx;
    r->g[4]=c->Esp; r->g[5]=c->Ebp; r->g[6]=c->Esi; r->g[7]=c->Edi;
    r->seg[0]=c->SegEs; r->seg[1]=c->SegCs; r->seg[2]=c->SegSs;
    r->seg[3]=c->SegDs; r->seg[4]=c->SegFs; r->seg[5]=c->SegGs;
    r->flags=c->EFlags;
    fp_image(&r->fp,(uint8_t *)c->ExtendedRegisters,1,1,0);
    __builtin_memcpy(&r->mxcsr,c->ExtendedRegisters+24,4);
    __builtin_memcpy(r->xmm,c->ExtendedRegisters+160,sizeof r->xmm);
}
static void pack32(WOW64_CONTEXT *c,const struct w10_run *r) {
    c->Eip=r->call.eip; c->EFlags=r->flags;
    c->Eax=r->g[0]; c->Ecx=r->g[1]; c->Edx=r->g[2]; c->Ebx=r->g[3];
    c->Esp=r->g[4]; c->Ebp=r->g[5]; c->Esi=r->g[6]; c->Edi=r->g[7];
    c->SegEs=r->seg[0]; c->SegCs=r->seg[1]; c->SegSs=r->seg[2];
    c->SegDs=r->seg[3]; c->SegFs=r->seg[4]; c->SegGs=r->seg[5];
    struct w10_fp fp=r->fp;
    fp_image(&fp,c->ExtendedRegisters,0,1,0);
    __builtin_memcpy(c->ExtendedRegisters+24,&r->mxcsr,4);
    __builtin_memcpy(c->ExtendedRegisters+160,r->xmm,sizeof r->xmm);
    fp_image(&fp,(uint8_t *)&c->FloatSave,0,0,0);
}
static NTSTATUS simulate_step(void) {
    WOW64_CONTEXT ctx;
    ctx.ContextFlags=WOW64_CONTEXT_FULL|0x28;
    NTSTATUS st=BTCpuGetContext(THREAD,SELF,NULL,&ctx);
    if (st) return st;
    struct w10_run r;
    struct w10_call *a=&r.call;
    a->mode=W62_MODE_X86_32; a->op=W10_RUN; a->eip=ctx.Eip; a->esp=ctx.Esp;
    a->eax=ctx.Eax; a->fs_base=teb32(); a->bop=bop;
    r.interpreter=0; r.access=0;
    unpack32(&r,&ctx);
    st=bridge(a);
    if (st==AOTX_NTSTATUS_NO_MEMORY || st==AOTX_NTSTATUS_INVALID_HANDLE || st==AOTX_NTSTATUS_INVALID_PARAMETER) return st;
    pack32(&ctx,&r);
    NTSTATUS err;
    if (st!=AOTX_NTSTATUS_EMULATION_SYSCALL) {
        if (!st || st==AOTX_NTSTATUS_NOT_IMPLEMENTED) {
            err=BTCpuSetContext(THREAD,SELF,NULL,&ctx);
            return err?err:st;
        }
#ifndef W10_TEST
        EXCEPTION_RECORD rec={0};
        rec.ExceptionCode=st; rec.ExceptionAddress=(void *)(uintptr_t)ctx.Eip;
        if (st==AOTX_NTSTATUS_ACCESS_VIOLATION) {
            rec.NumberParameters=2; rec.ExceptionInformation[0]=r.access; rec.ExceptionInformation[1]=r.fault;
        }
        /* ARM64 Wine takes the i386 frame from RtlWow64GetThreadContext.
         * The native frame is only consulted on AMD64. */
        EXCEPTION_POINTERS ex={&rec,NULL};
        if ((err=BTCpuResetToConsistentState(&ex))) return err;
        pass_exception(&ex);
        return 0;
#else
        if ((err=BTCpuResetToConsistentState(NULL))) return err;
        return st;
#endif
    }
    int unix_call=ctx.Eip==bop+4;
    if (!ctx.Esp || ctx.Esp>UINT32_MAX-(unix_call?20:8)) return AOTX_NTSTATUS_ACCESS_VIOLATION;
    DWORD ret;
    if ((err=read_ret(ctx.Esp,&ret))) return err;
    ctx.Eip=ret; ctx.Esp+=unix_call?20:4;
    if ((err=BTCpuSetContext(THREAD,SELF,NULL,&ctx))) return err;
    NTSTATUS result;
    if (unix_call) {
#ifndef W10_TEST
        struct { uint64_t handle; UINT id,ptr; } args;
        if ((err=NtReadVirtualMemory(SELF,(void *)(uintptr_t)(a->esp+4),&args,sizeof args,NULL))) return err;
        result=dispatch(args.handle,args.id,(void *)(uintptr_t)args.ptr);
#else
        return AOTX_NTSTATUS_NOT_IMPLEMENTED;
#endif
    } else {
        a->op=W10_SYSCALL;
        if ((err=bridge(a))) return err;
        result=service(a->eax,(UINT *)(uintptr_t)a->args);
    }
    /* NtContinue and callbacks own the *new* context, even when resuming
     * at the original stack/PC. Never publish pre-service SIMD or flags. */
    ctx.ContextFlags=WOW64_CONTEXT_FULL;
    if ((err=BTCpuGetContext(THREAD,SELF,NULL,&ctx))) return err;
    if ((!unix_call && (a->eax==W10_NT_CONTINUE || a->eax==W10_NT_CONTINUE_EX)) ||
        ctx.Eip!=ret || ctx.Esp!=a->esp+(unix_call?20:4)) return 0;
    ctx.Eax=(DWORD)result;
    return BTCpuSetContext(THREAD,SELF,NULL,&ctx);
}
void WINAPI BTCpuSimulate(void) {
    NTSTATUS st=simulate_step();
    if (st) RtlExitUserProcess(st);
    /* wow64!cpu_simulate owns the loop, including nested callbacks. */
}
