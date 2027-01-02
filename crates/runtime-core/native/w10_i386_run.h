/* No PE frame survives a service call. Nested dispatchers may enter again on
 * this thread, but only after its complete register file was published. */
static _Atomic uint64_t wow64_init, wow64_sim_enter, wow64_syscall_exit;
/* Sample only verified direct CALL return addresses in the main image.
 * Do not log guest stack contents, filenames or argument data. */
static void i386_returns(const struct w62_thread *t, uint32_t service) {
    uint32_t fs=t->ctx.fs_base,sp=t->ctx.spill_gpr[4],end,peb,base,nt,size;
    if (!fs || fs>UINT32_MAX-52 || !s1_copy_raw(fs+4,&end,4,false) || sp>=end ||
        !s1_copy_raw(fs+48,&peb,4,false) || peb>UINT32_MAX-12 || !s1_copy_raw(peb+8,&base,4,false) ||
        !base || base>UINT32_MAX-64 || !s1_copy_raw(base+60,&nt,4,false) ||
        (uint64_t)base+nt+84>UINT32_MAX || !s1_copy_raw(base+nt+80,&size,4,false)) return;
    char buf[300]; unsigned n=0;
    uint32_t data[256];
    if(end-sp>65536) sp=end-65536;
    while(end-sp>=4 && n<sizeof(buf)-20) {
        unsigned len=end-sp>sizeof(data)?sizeof(data):end-sp;
        if(!s1_copy_raw(end-len,data,len,false)) break;
        for (int i=(int)(len/4)-1;i>=0 && n<sizeof(buf)-20;i--) {
            uint32_t addr=data[i]; uint8_t call[5];
            if (addr<base || addr-base<5 || addr-base>=size || !s1_copy_raw(addr-5,call,5,false) || call[0]!=0xe8) continue;
            uint32_t rel; memcpy(&rel,call+1,4);
            n+=snprintf(buf+n,sizeof(buf)-n," %08x>%08x",addr,addr+rel);
        }
        end-=len;
    }
    if (n) fprintf(stderr,"aotx_wow64: tid=%d service=%04x returns%s\n",(int)syscall(SYS_gettid),service,buf);
}
static pthread_key_t i386_key;
static pthread_once_t i386_once=PTHREAD_ONCE_INIT;
static int i386_error;
static void i386_release(void *p) {
    struct w62_thread *t=p;
    if (!t) return;
    w62_jit_flush_thread_hits(&t->jit);
    w62_tls_unregister(t);
    w10_release(t,sizeof(*t));
}
static void i386_once_init(void) { i386_error=pthread_key_create(&i386_key,i386_release); }
static struct w62_thread *i386_attach(void) {
    pthread_once(&i386_once,i386_once_init);
    if (i386_error) return NULL;
    struct w62_thread *t=pthread_getspecific(i386_key);
    if (t) return t;
    t=w10_buffer("wow64.thread",sizeof(*t));
    if (!t) return NULL;
    t->tls_slot=-1;
    t->jit.i386=true;
    t->rdtsc_counter=UINT64_C(1)<<32;
    t->ctx.magic=AOTX_CTX_MAGIC; t->ctx.abi_version=AOTX_ABI_VERSION;
    if (w62_tls_register(t) || pthread_setspecific(i386_key,t)) { i386_release(t); return NULL; }
    return t;
}
static void i386_detach(void) {
    pthread_once(&i386_once,i386_once_init);
    if (!i386_error) {
        void *t=pthread_getspecific(i386_key);
        pthread_setspecific(i386_key,NULL);
        i386_release(t);
    }
}
static void i386_hot(const struct w62_thread *t, uint32_t pc) {
    unsigned top[20]={0}, hits[20]={0};
    for (unsigned k=0;k<576;k++) {
        unsigned n=t->hot32[k];
        if (n<=hits[19]) continue;
        unsigned i=19;
        while (i && hits[i-1]<n) { top[i]=top[i-1]; hits[i]=hits[i-1]; i--; }
        top[i]=k; hits[i]=n;
    }
    char buf[512]; size_t len=0;
    for (unsigned i=0;i<20 && hits[i];i++) {
        unsigned k=top[i];
        len+=snprintf(buf+len,sizeof(buf)-len,k>=512?" %02x/%u:%u":k>=256?" 0f%02x:%u":" %02x:%u",
                      k>=512?0xd8+(k-512)/8:k&255,k>=512?k&7:hits[i],hits[i]);
    }
    if (len) fprintf(stderr,"aotx_wow64: pid=%d tid=%d eip=%08x S1A%s\n",getpid(),(int)syscall(SYS_gettid),pc,buf);
}

static void i386_stats(struct w62_thread *t,const char *event,uint32_t id) {
    uint64_t profile[JPF_COUNT]; uint32_t switches=w62_jit_slot_flips();
    w62_jit_get_profile(profile);
    struct aotx_wx_scan scan;
    int wx=aotx_scan_maps_path("/proc/self/maps",NULL,NULL,NULL,&scan)?(int)scan.total_wx_count:-1;
    fprintf(stderr,"aotx_wow64: pid=%d %s id=%04x wow64_sim_enter=%llu wow64_syscall_exit=%llu "
            "jit_blocks=%llu s1a_steps=%llu ras=%llu/%llu slot_flips=%u wx=%d tid=%d\n",getpid(),event,id,
            (unsigned long long)wow64_sim_enter,(unsigned long long)wow64_syscall_exit,
            (unsigned long long)t->jit.blocks32,(unsigned long long)t->s1a32,
            (unsigned long long)(profile[JPF_RAS]+t->jit.profile[JPF_RAS]),
            (unsigned long long)(profile[JPF_RET]+t->jit.profile[JPF_RET]),switches,wx,(int)syscall(SYS_gettid));
}
static void i386_trace(const struct w10_call *a, aotx_ntstatus_t rc, uint32_t va) {
    uint8_t bytes[16]; char hex[33]="unreadable";
    if (a->eip<=UINT32_MAX-15 && s1_copy_raw(a->eip,bytes,16,false))
        for (unsigned i=0;i<16;i++) snprintf(hex+2*i,3,"%02x",bytes[i]);
    fprintf(stderr,"aotx_wow64: pid=%d %s wow64_init=%llu wow64_sim_enter=%llu eip=%08x esp=%08x "
            "teb32=%08x code=%s rc=%08x fault=%08x\n",getpid(),rc?"stop":"BTCpuSimulate",
            (unsigned long long)wow64_init,(unsigned long long)wow64_sim_enter,a->eip,a->esp,a->fs_base,hex,(unsigned)rc,va);
}
/* Resolve the actual main module entry once, from TEB32 -> PEB32 ->
 * ImageBaseAddress -> PE32.AddressOfEntryPoint (not a guessed low PC). */
static uint32_t i386_entry(uint32_t fs) {
    uint32_t peb,base,nt,rva;
    if (fs>UINT32_MAX-0x34 || !s1_copy_raw(fs+0x30,&peb,4,false) || !peb || peb>UINT32_MAX-12 ||
        !s1_copy_raw(peb+8,&base,4,false) || !base || base>UINT32_MAX-0x40 ||
        !s1_copy_raw(base+0x3c,&nt,4,false) || (uint64_t)base+nt+44>UINT32_MAX ||
        !s1_copy_raw(base+nt+40,&rva,4,false) || !rva || base>UINT32_MAX-rva) return 0;
    return base+rva;
}
static aotx_ntstatus_t i386_run(struct w10_run *r) {
    struct w10_call *a=&r->call;
    if (!a->fs_base || !a->bop) return AOTX_NTSTATUS_INVALID_PARAMETER;
    struct w62_thread *t=i386_attach();
    if (!t) return AOTX_NTSTATUS_NO_MEMORY;
    struct aotx_thread_context *c=&t->ctx;
    for (unsigned i=0;i<8;i++) c->spill_gpr[i]=r->g[i];
    c->fs_base=a->fs_base; c->gs_base=0;
    s1_sf(c,r->flags);
    memcpy(t->seg32,r->seg,sizeof r->seg);
    t->fp32=r->fp; c->mxcsr=r->mxcsr;
    memcpy(c->spill_xmm,r->xmm,sizeof r->xmm);
    uint64_t pc=a->eip, budget=10000000;
    uint64_t blocks=t->jit.blocks32, steps=t->s1a32;
    aotx_ntstatus_t rc=0;
    if (++wow64_sim_enter==1) i386_trace(a,0,0);
    t->fault_va=0; t->write32=false;
    t->pending32=false; r->access=0;
    bool jit_fault=false;
    if (!t->entry32) t->entry32=i386_entry(a->fs_base);
    for (;;) {
        pc=(uint32_t)pc;
        if (pc==a->bop || pc==a->bop+4) { rc=AOTX_NTSTATUS_EMULATION_SYSCALL; break; }
        if (!budget) break; /* yield a complete context to Wine */
        if (pc && pc==t->entry32) {
            fprintf(stderr,"aotx_wow64: pid=%d entry=%08x\n",getpid(),t->entry32);
            t->entry32=UINT32_MAX;
        }
        jit_fault=false;
        if (!r->interpreter) {
            uint64_t done=0, va=0;
            int j=w62_jit_try_exec(c,&t->jit,t->tls_slot,&pc,0x10000,UINT64_C(1)<<32,0,0,
                                   budget,&done,&va,w62_jit_s1_step_cb,t);
            budget=done>=budget ? 0 : budget-done; pc=(uint32_t)pc;
            if (j==W62_JIT_RC_OK && done) continue;
            if (j==W62_JIT_RC_FP) { rc=(aotx_ntstatus_t)va; break; }
            jit_fault=(j==W62_JIT_RC_FAULT || j==W62_JIT_RC_DEOPT_S1A);
            /* Faults return the precise pre-instruction state. Only retry
             * through checked S1 operands (write direction, split pages). */
        }
        uint8_t bytes[32]={0};
        size_t first=4096-(pc&4095); if (first>15) first=15;
        if (!s1_copy_raw(pc,bytes,first,false)) {
            t->fault_va=pc; r->access=8; rc=AOTX_NTSTATUS_ACCESS_VIOLATION; break;
        }
        bool partial=first<15 && (pc+first>UINT32_MAX || !s1_copy_raw(pc+first,bytes+first,15-first,false));
        t->fault_va=pc; t->write32=false;
        uint64_t start=pc, sp=c->spill_gpr[4];
        t->fetch32=bytes+(partial ? first : 15);
        int st=w62_s1_step(t,&pc,&rc,bytes);
        t->fetch32=NULL;
        if (st==S1_SHORT_FETCH) {
            pc=start;
            c->spill_gpr[4]=sp; /* POP r/m decodes with post-increment ESP */
            t->fault_va=(uint32_t)(pc+first);
            r->access=8;
            rc=partial?AOTX_NTSTATUS_ACCESS_VIOLATION:AOTX_NTSTATUS_ILLEGAL_INSTRUCTION;
            break;
        }
        ++t->s1a32;
        if (st<0) { rc=AOTX_NTSTATUS_NOT_IMPLEMENTED; break; }
        if (st) { r->access=t->write32; break; }
        if (budget) --budget;
    }
    for (unsigned i=0;i<8;i++) r->g[i]=(uint32_t)c->spill_gpr[i];
    a->eip=(uint32_t)pc; a->esp=r->g[4]; a->eax=r->g[0]; a->args=a->esp+8;
    r->flags=(r->flags&~0xcd7u)|s1_gf(c);
    memcpy(r->seg,t->seg32,sizeof r->seg);
    r->fp=t->fp32; r->mxcsr=c->mxcsr;
    memcpy(r->xmm,c->spill_xmm,sizeof r->xmm);
    r->fault=rc==AOTX_NTSTATUS_ACCESS_VIOLATION?(uint32_t)t->fault_va:0; r->steps=t->s1a32-steps; r->blocks=t->jit.blocks32-blocks;
    if (rc && rc!=AOTX_NTSTATUS_EMULATION_SYSCALL) {
        if (rc!=AOTX_NTSTATUS_NOT_IMPLEMENTED) {
            t->fault32=*r;
            t->pending32=true;
        }
        if (jit_fault) {
            uint32_t caller=0;
            if (r->g[5]<=UINT32_MAX-8) s1_copy_raw(r->g[5]+4,&caller,4,false);
            fprintf(stderr,"aotx_wow64: pid=%d jit_fault=%08x esp=%08x flags=%08x va=%08x access=%u caller=%08x edx=%08x eax=%08x\n",
                    getpid(),a->eip,a->esp,r->flags,r->fault,r->access,caller,r->g[2],r->g[0]);
        }
        i386_trace(a,rc,r->fault);
        i386_stats(t,"exception",a->eax);
    }
    if ((rc && rc!=AOTX_NTSTATUS_EMULATION_SYSCALL) ||
        a->eax==W10_NT_TERMINATE_PROCESS || !(wow64_sim_enter%4096)) i386_hot(t,a->eip);
    return rc;
}
