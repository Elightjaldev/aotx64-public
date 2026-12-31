/* Native reference reader and independent guest executions. FEX bytes are data,
 * never host-callable. Only ARM translations enter an RX arena. */
#define W63B_READER
#include "w6_3b_difffuzz_host.c"
#include "w4_1_stage1.h"
#include "w5_maps.h"
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <fcntl.h>
#define ROOT 0x1122334455667788ULL
#define BASE 0x40000000ULL
#ifdef __aarch64__
#define TIERS 3
static struct aotx_s1_jit_cache jit;
static uint8_t dump[4<<20];
static _Alignas(16) uint8_t tramp[1<<16];
static uint64_t l1[2048];
/* LOOKUP preserves the guest target in x16. Route a cold L1 miss to the
 * existing spill/deopt bridge, with the compiler's INDIRECT_MISS reason. */
extern void cold_miss(void);
__asm__(".text\n.p2align 2\ncold_miss:\nmov w17,#2\nb aotx_w4_1_deopt_trampoline\n");
#else
#define TIERS 1
#endif
typedef struct { uint8_t *pe,*aot,*dir; size_t pn,an; uint32_t functions;
#ifdef __aarch64__
 struct aotx_wx_arena arena;
#endif
} Image;
typedef struct { aotx_exec_frame_t frame; struct aotx_s1_engine eng; const uint8_t *code; size_t size; uint64_t va; unsigned stop,fallback; } Run;
static uint32_t word(const uint8_t *p){uint32_t w; memcpy(&w,p,4); return w;}
static void *blob(const char *file,size_t *len,void *addr){
    struct stat s;int fd=open(file,O_RDONLY); REQUIRE(fd>=0 && !fstat(fd,&s) && s.st_size>0 && s.st_size<=128<<20);
    *len=s.st_size;void *p=mmap(addr,*len,PROT_READ,MAP_PRIVATE,fd,0); REQUIRE(!close(fd) && p!=MAP_FAILED && (!addr || p==addr));return p;
}
static void check_hash(const uint8_t *data,size_t n,const uint8_t *expected){uint8_t digest[32];aotx_s1_sha256(data,n,digest);REQUIRE(!memcmp(digest,expected,32));}
static void load(Image *im,const char *pe,const char *aot,int fixed){
    im->pe=blob(pe,&im->pn,fixed?(void*)BASE:NULL);uint8_t *a=im->aot=blob(aot,&im->an,NULL);
    REQUIRE(im->an>=256 && !memcmp(a,"AOTX64\0\1",8) && (a[12]&0x19)==0x19 && word(a+48)==BASE);
    check_hash(im->pe,im->pn,a+16);
    uint64_t d=word(a+80),off=word(a+64),size=word(a+72);im->functions=word(a+88);
    REQUIRE(d+32ull*im->functions<=im->an && off+size<=im->an);im->dir=a+d;
    for(unsigned i=0;i<im->functions;i++){
        uint8_t *f=im->dir+32*i; REQUIRE((uint64_t)word(f)+word(f+4)<=size && (uint64_t)word(f+8)+word(f+12)<=im->pn);
    }
#ifdef __aarch64__
    REQUIRE(!aotx_wx_arena_create(&im->arena,size) && !aotx_wx_write(&im->arena,0,a+off,size));
    aotx_icache_flush(im->arena.rx_base,size);
#endif
}
static void unload(Image *im){
#ifdef __aarch64__
    aotx_wx_arena_destroy(&im->arena);
#endif
    REQUIRE(!munmap(im->pe,im->pn) && !munmap(im->aot,im->an));
}
static void begin(Run *r,const Image *im,unsigned fn,unsigned bytes,unsigned tier){
    memset(r,0,sizeof(*r));REQUIRE(fn<im->functions);const uint8_t *f=im->dir+32*fn;
    unsigned rva=word(f+8); r->size=bytes?bytes:word(f+12);REQUIRE(r->size && rva+r->size<=im->pn);
    /* FEX places each test binary in a 4K zero-padded page; allow tail data reads within that slot. */
    size_t slot=bytes?((r->size+4095u)&~(size_t)4095u):r->size;
    if(rva+slot>im->pn)slot=im->pn-rva;
    r->code=im->pe+rva;r->va=BASE+rva;
    aotx_thread_ctx_t *c=&r->frame.ctx;c->magic=AOTX_CTX_MAGIC;c->abi_version=1;c->mxcsr=0x1f80;c->eflags_mat=2;
    r->frame.ext=aotx_ymm_init();struct aotx_s1_engine *e=&r->eng;aotx_s1_engine_init(e,1,100000);
    e->ymm_ext=&r->frame.ext;e->root_ret_va=ROOT;
    REQUIRE(!aotx_s1_add_region(e,(uintptr_t)r->code,slot,AOTX_S1_MEM_READ|AOTX_S1_MEM_EXEC));
#ifdef __aarch64__
    if(tier==2)e->jit=&jit;
#else
    (void)tier;
#endif
}
static int stopped(Run *r,uint64_t rip){
    return rip>=r->va && rip-r->va<r->size && r->code[rip-r->va]==0xf4;
}
static int interpret(Run *r,uint64_t pc){
    int rc=aotx_s1_run(&r->eng,&r->frame.ctx,pc);
    if(!r->stop) return rc;
    if(rc==AOTX_S1_ERR_UNSUPPORTED && stopped(r,r->eng.last_rip))return 0;
    return rc?rc:8;
}
#ifdef __aarch64__
static int resume(aotx_thread_ctx_t *ctx,uint64_t rip,uint32_t why){
    Run *r=(Run*)ctx;
    if((why!=1 && why!=2) || rip<r->va || rip-r->va>=r->size)return 16+why;
    r->eng.last_rip=rip;
    if(r->stop && stopped(r,rip)) return 0;
    r->fallback=1;
    aotx_ymm_suspend(ctx,&r->frame.ext);
    return interpret(r,(uintptr_t)r->code+(rip-r->va));
}
#endif
static int execute(Run *r,const Image *im,unsigned fn,unsigned tier){
#ifdef __aarch64__
    if(tier==1){
        aotx_thread_ctx_t *c=&r->frame.ctx;c->host_tramp_sp=(uintptr_t)(tramp+sizeof tramp);
        c->dispatch_slow_fn=(uintptr_t)cold_miss;c->l1_icache_ptr=(uintptr_t)l1;c->deopt_stage1_fn=(uintptr_t)resume;
        aotx_ymm_resume(c,&r->frame.ext);int64_t delta=0;
        const uint8_t *entry=(const uint8_t*)im->arena.rx_base+word(im->dir+32*fn);
        int rc=aotx_w4_1_enter_aot(c,entry,ROOT,&delta);
        aotx_ymm_suspend(c,&r->frame.ext);
        if(delta || (r->stop && !rc && !stopped(r,r->eng.last_rip)))return 9;
        return rc;
    }
#else
    (void)im;(void)fn;(void)tier;
#endif
    int rc=interpret(r,(uintptr_t)r->code); return r->eng.accum_sp_delta?9:rc;
}
static void capture(State *s,const Run *r){
    const aotx_thread_ctx_t *c=&r->frame.ctx;memcpy(s->g,c->spill_gpr,sizeof s->g);s->flags=c->eflags_mat;
    for(unsigned i=0;i<16;i++){
        memcpy(s->v[i].bytes,c->spill_xmm[i],16);memcpy(s->v[i].bytes+16,r->frame.ext.ymm_hi[i],16);
    }
}
/* Intel indefinite for invalid FMA (0 * infinity or opposite infinities)
 * versus Arm Default NaN. Only the canonical sign pair is equivalent, never
 * general payload changes, untouched lanes or non-FMA state. */
static int canonical(State *got,const Golden *g){
    int changes=0;
    if(!g->unit)return 0;
    for(unsigned i=0;i<g->len/g->unit;i++){
        if(g->unit==4 && got->v[8].d[i]==0x7fc00000 && g->output.v[8].d[i]==0xffc00000){
            got->v[8].d[i]=0xffc00000;changes++;
        }
        if(g->unit==8 && got->v[8].q[i]==0x7ff8000000000000ULL && g->output.v[8].q[i]==0xfff8000000000000ULL){
            got->v[8].q[i]=0xfff8000000000000ULL;changes++;
        }
    }
    return changes;
}
typedef struct {unsigned exact,nan,failed,hits,fallback,parity_errors;} Score;
static Score score;
static void fuzz_case(const Image *im,const Golden *g,unsigned id){
    int bad=0,nan=0;State first={0};
    REQUIRE((g->unit==0 && !g->len) || ((g->unit==4||g->unit==8) && (g->len==32||g->len==g->unit)));
    for(unsigned tier=0;tier<TIERS;tier++){
        Run r;begin(&r,im,g->function,0,tier);aotx_thread_ctx_t *c=&r.frame.ctx;
        _Alignas(64) uint8_t buf[128]={0};uint8_t *mem=buf+64;
        memcpy(mem,g->input.mem,64);memcpy(mem-8,&(uint64_t){ROOT},8);
        c->eflags_mat=g->input.flags;memcpy(c->spill_gpr,g->input.g,sizeof c->spill_gpr);
        c->spill_gpr[4]=(uintptr_t)(mem-8);c->spill_gpr[11]=(uintptr_t)mem;
        for(unsigned j=0;j<16;j++){
            memcpy(c->spill_xmm[j],g->input.v[j].bytes,16);memcpy(r.frame.ext.ymm_hi[j],g->input.v[j].bytes+16,16);
        }
        r.eng.jit_enforce_data_bounds=1;r.eng.jit_data_base=(uintptr_t)(mem-8);r.eng.jit_data_size=72;
        REQUIRE(!aotx_s1_add_region(&r.eng,(uintptr_t)(mem-8),72,AOTX_S1_MEM_READ|AOTX_S1_MEM_WRITE));
        int rc=execute(&r,im,g->function,tier);
        score.hits+=!!r.eng.jit_hits;score.fallback+=r.fallback;
        State out;capture(&out,&r);out.g[4]-=(uintptr_t)mem;out.g[11]-=(uintptr_t)mem;
        memcpy(out.mem,mem,64);out.flags&=g->flags;
        nan+=canonical(&out,g);
        if(!tier) first=out;
        else if(rc || memcmp(&first,&out,sizeof out))score.parity_errors++;
        if(rc || memcmp(&out,&g->output,sizeof out)){
            bad=1;unsigned off=0;const uint8_t *a=(const uint8_t*)&out,*b=(const uint8_t*)&g->output;
            while(off<sizeof out && a[off]==b[off])off++;
            fprintf(stderr,"D id=%u fn=%u tier=%u rc=%d off=%u got=%02x want=%02x flags=%llx/%llx\n",id,g->function,tier,rc,off,off<sizeof out?a[off]:0,off<sizeof out?b[off]:0,(unsigned long long)out.flags,(unsigned long long)g->output.flags);
        }
    }
    if(bad)score.failed++;else if(nan)score.nan++;else score.exact++;
}
static void fuzz(const char *file,const Image *im){
    size_t n;Header *h=blob(file,&n,NULL);REQUIRE(n>=sizeof(*h) && h->seed==SEED && h->functions==im->functions && h->cases>=2000 && n==sizeof(*h)+sizeof(Golden)*h->cases);
    const Golden *table=(const Golden*)(h+1);
    for(unsigned i=0;i<h->cases;i++) fuzz_case(im,&table[i],i);
    REQUIRE(!munmap(h,n));
}
static bool owned(uint64_t a,uint64_t b,const char p[5],const char *line,void *user){(void)a;(void)b;(void)p;(void)user;return strstr(line,"aotx") || strstr(line,"w6_3b");}
static unsigned total,in_scope,passed,failed,parity,fex_fallback,jit_tests;
/* FXI1 is an index, not a local copy of any external program. Ordinals in
 * classification.json and PE function-directory indices are distinct. */
typedef struct { uint64_t base,size; } Region;
typedef struct { uint64_t addr,size,data; } Init;
typedef struct {
    uint32_t gpr,xmm,hi,unknown;
    uint64_t g[16]; Vector v[16];
    Region extra[4]; Init init[4];
} Ref;
_Static_assert(sizeof(Ref)==816,"FEX metadata record");
typedef struct {
    State out;
    uint8_t hashes[7][32];
    int rc;
    unsigned offset, fallback, hits, mismatch, dump_size;
} Trial;
static unsigned reasons[15], errors[6], scan_errors;
static int mismatch(const Ref *ref,const State *s){
    if(ref->unknown)return 1;
    for(int i=0;i<16;i++){
        if((ref->gpr>>i&1) && ref->g[i]!=s->g[i])return 2+i;
        if((ref->xmm>>i&1) && memcmp(ref->v[i].bytes,s->v[i].bytes,16))return 18+i;
        if((ref->hi>>i&1) && memcmp(ref->v[i].bytes+16,s->v[i].bytes+16,16))return 34+i;
    }
    return 0;
}
static void died(int sig){_exit(128+sig);}
/* Snapshot each tier in a separate process. No MAP_FIXED clobbering and no
 * reuse of another test's arena contents, stack, registers or guest data. */
static void trial(Trial *t,const Image *im,const Ref *ref,unsigned fn,unsigned bytes,unsigned tier,uint8_t *mirror){
    signal(SIGSEGV,died);signal(SIGBUS,died);signal(SIGILL,died);signal(SIGFPE,died);signal(SIGALRM,died);
    alarm(2);
    Run r;begin(&r,im,fn,bytes,tier);r.stop=1;
    /* The guest image may contain writable data interleaved with code.
     * MAP_PRIVATE, never executable on the host. Compare writes across tiers. */
    REQUIRE(!mprotect(im->pe, im->pn, PROT_READ|PROT_WRITE));
    r.eng.regions[0].perms|=AOTX_S1_MEM_WRITE;
    Region regs[6]={{0xe0000000,0x10000},{0xe7fff000,8192}};
    memcpy(regs+2,ref->extra,sizeof ref->extra);
    for(unsigned j=0;j<6 && regs[j].size;j++){
        Region m=regs[j];void *want=(void*)(uintptr_t)m.base;
        if(m.size>UINT64_C(0x100000000) || mmap(want,m.size,PROT_READ|PROT_WRITE,
            MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0)!=want)_exit(50);
        if(aotx_s1_add_region(&r.eng,m.base,m.size,AOTX_S1_MEM_READ|AOTX_S1_MEM_WRITE))_exit(51);
    }
    for(int i=0;i<4 && ref->init[i].size;i++){
        Init v=ref->init[i];int ok=0;
        for(int j=0;j<6;j++)if(v.size<=8 && v.size<=regs[j].size && v.addr-regs[j].base<=regs[j].size-v.size)ok=1;
        if(!ok)_exit(52);
        memcpy((void*)(uintptr_t)v.addr,&v.data,v.size);
    }
    r.frame.ctx.spill_gpr[4]=0xe0001000;
#ifdef __aarch64__
    if(tier==2){
        jit.slot_count=0;jit.write_cursor=0;jit.dump_buf=mirror;jit.dump_len=0;jit.dump_cap=sizeof dump;
        uint64_t lo=r.va,hi=r.va+r.eng.regions[0].size;
        for(unsigned j=0;j<6 && regs[j].size;j++){
            if(regs[j].base<lo)lo=regs[j].base;
            if(regs[j].base+regs[j].size>hi)hi=regs[j].base+regs[j].size;
        }
        r.eng.jit_enforce_data_bounds=1;r.eng.jit_data_base=lo;r.eng.jit_data_size=hi-lo;
    }
#else
    (void)mirror;
#endif
    t->rc=execute(&r,im,fn,tier);
    t->offset=r.eng.last_rip-r.va;t->fallback=r.fallback;t->hits=!!r.eng.jit_hits;
#ifdef __aarch64__
    if(tier==2)t->dump_size=jit.dump_len;
#endif
    if(!t->rc){
        capture(&t->out,&r); t->out.flags&=ALL_FLAGS|0x400;
        t->mismatch=mismatch(ref,&t->out);
        aotx_s1_sha256(r.code,r.size,t->hashes[6]);
        for(int j=0;j<6 && regs[j].size;j++){
            if(regs[j].size>16u<<20){t->rc=53;break;} /* fail closed on oversized comparison */
            aotx_s1_sha256((void*)(uintptr_t)regs[j].base,regs[j].size,t->hashes[j]);
        }
    }
    _exit(0);
}
static void corpus(char **paths,int run){
    size_t n,m;uint8_t *idx=blob(paths[0],&n,NULL); Ref *refs=blob(paths[1],&m,NULL);
    REQUIRE(n>=80 && !memcmp(idx,"FXI1",4));total=word(idx+4);in_scope=word(idx+8);
    REQUIRE(total && in_scope && (uint64_t)in_scope+word(idx+12)==total && n==80+8ull*(total+(uint64_t)in_scope) && m==sizeof(Ref)*in_scope);
    check_hash((uint8_t*)refs,m,idx+16);
    Image im={0};load(&im,paths[2],paths[3],run);check_hash(im.aot,im.an,idx+48);
    size_t shared=sizeof(Trial)*TIERS+(4<<20);
    Trial *tr=mmap(NULL,shared,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);REQUIRE(tr!=MAP_FAILED);
    uint8_t *mirror=(uint8_t*)(tr+TIERS);
    FILE *jitlog=run && TIERS>1?fopen("fex.jit","wb"):NULL;
    REQUIRE(!run || TIERS==1 || jitlog);
    for(unsigned i=0;i<total;i++){
        unsigned reason=word(idx+80+8*i),id=word(idx+84+8*i);
        REQUIRE(reason<15 && (reason?id==UINT32_MAX:id==reasons[0] && id<in_scope));reasons[reason]++;
        if(reason)continue;
        const uint8_t *e=idx+80+8*(total+id);unsigned fn=word(e),bytes=word(e+4);
        REQUIRE(fn<im.functions && bytes && (uint64_t)word(im.dir+32*fn+8)+bytes<=im.pn);
        if(!run)continue;
        memset(tr,0,sizeof(Trial)*TIERS);unsigned err=0;
        for(unsigned tier=0;tier<TIERS;tier++){
            Trial *t=tr+tier; pid_t pid=fork();REQUIRE(pid>=0);
            if(!pid)trial(t,&im,&refs[id],fn,bytes,tier,mirror);
            int st;REQUIRE(waitpid(pid,&st,0)==pid);
            if(st)t->rc=WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
            fex_fallback+=t->fallback;jit_tests+=t->hits;
            if(t->dump_size){REQUIRE(jitlog && t->dump_size<(4u<<20) && fwrite(mirror,t->dump_size,1,jitlog)==1);}
            if(!err && t->rc)err=(t->rc==1||t->rc==2)?1:t->rc==3?2:3;
            if(!err && t->mismatch)err=4;
            if(tier && !t->rc && !tr->rc && (memcmp(&t->out,&tr->out,sizeof(State))||memcmp(t->hashes,tr->hashes,sizeof t->hashes))){
                parity++;if(!err)err=5;
                size_t k=0;uint8_t *a=(uint8_t*)tr,*b=(uint8_t*)t;
                while(k<offsetof(Trial,rc)&&a[k]==b[k])k++;
                fprintf(stderr,"P id=%u tier=%u offset=%zu %02x/%02x flags=%llx/%llx\n",id,tier,k,a[k],b[k],
                        (unsigned long long)tr->out.flags,(unsigned long long)t->out.flags);
            }
        }
        if(!err)passed++;
        else{
            failed++;errors[err]++;fprintf(stderr,"F id=%u reason=%u",id,err);
            for(int j=0;j<TIERS;j++)fprintf(stderr," %d:%u:%u",tr[j].rc,tr[j].offset,tr[j].mismatch);
            fprintf(stderr,"\n");
        }
    }
    REQUIRE(reasons[0]==in_scope && (!run || passed+failed==in_scope));
    if(jitlog)REQUIRE(!fclose(jitlog));
    struct aotx_wx_scan scan;
    if(!aotx_scan_maps_path("/proc/self/maps",owned,NULL,NULL,&scan)||scan.total_wx_count||scan.aotx_wx_count)scan_errors++;
    if(!run)fprintf(stderr,"FEX index verified: %u records; fixed-address guest execution requires unsanitized process\n",in_scope);
    REQUIRE(!munmap(tr,shared) && !munmap(idx,n) && !munmap(refs,m));unload(&im);
}
int main(int argc,char **argv){
    REQUIRE(argc==9); Image im={0};
#ifdef __aarch64__
    REQUIRE(!strcmp(argv[1],"--live") && !aotx_s1_jit_init(&jit,262144,64,dump,sizeof dump));
#else
    REQUIRE(!strcmp(argv[1],"--host") || !strcmp(argv[1],"--host-fex"));
#endif
    load(&im,argv[2],argv[3],0);fuzz(argv[4],&im);
    struct aotx_wx_scan scan;REQUIRE(aotx_scan_maps_path("/proc/self/maps",owned,NULL,NULL,&scan));unload(&im);
    int run=strcmp(argv[1],"--host")!=0;corpus(argv+5,run);
#ifdef __aarch64__
    REQUIRE(jit.dump_len && jit.dump_len<sizeof dump && score.hits);
    FILE *d=fopen("jit.bin","wb");REQUIRE(d && fwrite(dump,jit.dump_len,1,d)==1 && !fclose(d));
    aotx_s1_jit_destroy(&jit);
#endif
    printf("{\"fex_executed\":%u,\"fex_unsupported\":%u,\"fex_bounds\":%u,\"fex_other_rc\":%u,\"fex_reference\":%u,\"fex_parity_only\":%u,\"tier_diffs\":%u,",passed+failed,errors[1],errors[2],errors[3],errors[4],errors[5],parity+score.parity_errors);
    printf("\"mode\":\"%s\",\"total_fex_asm_files\":%u,\"fex_in_scope_passed\":%u,\"fex_in_scope_failed\":%u,\"out_of_scope_skip\":%u,\"fex_aot_fallback\":%u,\"fex_jit_hits\":%u,\"cases\":%u,\"exact_bit_matches\":%u,\"nan_canonical_only_diffs\":%u,\"difffuzz_failed\":%u,\"difffuzz_jit_hits\":%u,\"difffuzz_aot_fallback\":%u,\"aot_vs_stage1a_vs_stage1b_parity_ok\":%s,\"maps_scan_ok\":%s,\"aotx_wx_count\":%u,\"total_wx_count\":%u}\n",argv[1],total,passed,failed,total-in_scope,fex_fallback,jit_tests,score.exact+score.nan+score.failed,score.exact,score.nan,score.failed,score.hits,score.fallback,TIERS==1?"null":score.parity_errors||parity||failed||score.failed?"false":"true",scan.maps_read_ok&&!scan_errors?"true":"false",scan.aotx_wx_count,scan.total_wx_count);
    return !!(score.failed||failed||scan_errors||parity||score.parity_errors||!scan.maps_read_ok||scan.total_wx_count||scan.aotx_wx_count);
}
