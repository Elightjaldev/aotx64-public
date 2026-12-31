#define _GNU_SOURCE
#include "w5_2_hodll64.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* The host has no link dependency on the adapter or other AOTX objects. */
#define API_LIST(X) X(version) X(process_init) X(process_shutdown) X(thread_attach) \
    X(thread_detach) X(register_module) X(enter_x64) X(exit_thunk) X(notify_memory_protect) \
    X(notify_memory_unmap) X(notify_code_write) X(register_veh) X(unregister_veh) \
    X(dispatch_fault) X(get_stats)
#define DECLARE(name) __typeof__(&aotx_hodll64_##name) name;
static struct { API_LIST(DECLARE) } api;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %s:%d: %s\n",__func__,__LINE__,#x); exit(1); } } while (0)
#define OK(x) do { int rc_ = (x); if (rc_) { fprintf(stderr,"FAIL %s:%d: %s = %d\n", \
                        __func__,__LINE__,#x,rc_); exit(1); } } while (0)
#define BASE UINT64_C(0x40000000)
#define IMAGE 16384u
#define PROBE (BASE+0x1000)
#define NEST (BASE+0x1010)
#define FAULT (BASE+0x1020)
#define LEAF (BASE+0x1030)
#define BAD_VA (BASE+HODLL_ARENA_SIZE-4096)
#define DYNAMIC (BASE+IMAGE)
#define RACE (BASE+2*IMAGE)
#define RX AOTX_WIN_PAGE_EXECUTE_READ
#define RW AOTX_WIN_PAGE_READWRITE
#define NONE AOTX_WIN_PAGE_NOACCESS
#define RWX AOTX_WIN_PAGE_EXECUTE_READWRITE
#define AOT "hodll64_probe.aot"
#define TRIALS 64u
static const uint8_t dynamic_code[] = {0xb8, 41,0,0,0,0xc3}; /* mov eax,41; ret */
static uint8_t pe[IMAGE];
typedef struct aotx_thread_context Context;
typedef struct hodll_stats Stats;

static Stats stats(void) {
    Stats st;
    OK(api.get_stats(&st));
    return st;
}
static unsigned count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    CHECK(d);
    unsigned n = 0;
    while (readdir(d)) ++n;
    OK(closedir(d));
    return n;
}
static unsigned rwx_count(void) {
    FILE *fd = fopen("/proc/self/maps","r");
    CHECK(fd);
    unsigned count = 0;
    char line[1024], prot[5];
    while (fgets(line,sizeof(line),fd)) {
        if (sscanf(line,"%*s %4s",prot)==1 && prot[1]=='w' && prot[2]=='x') ++count;
    }
    CHECK(!ferror(fd));
    OK(fclose(fd));
    return count;
}
static void check_alt(stack_t expected) {
    stack_t actual;
    OK(sigaltstack(NULL,&actual));
    CHECK(actual.ss_flags == expected.ss_flags);
    if (!(expected.ss_flags & SS_DISABLE))
        CHECK(actual.ss_sp == expected.ss_sp && actual.ss_size == expected.ss_size);
}
static Context *attach(void *teb) {
    Context *ctx = NULL;
    OK(api.thread_attach(teb,16,&ctx));
    CHECK(ctx && !((uintptr_t)ctx%64) && ctx->gs_base == (uintptr_t)teb);
    CHECK(ctx->abi_version == AOTX_ABI_VERSION && ctx->magic == AOTX_CTX_MAGIC);
    CHECK(ctx->spill_gpr[4]%16 == 8 && ctx->host_tramp_sp%16 == 0);
    CHECK(ctx->spill_gpr[4] != ctx->host_tramp_sp && ctx->rev_thunk_frames_ptr);
    stack_t actual;
    OK(sigaltstack(NULL,&actual));
    CHECK(!(actual.ss_flags & SS_DISABLE) && (uintptr_t)actual.ss_sp+actual.ss_size == ctx->alt_stack_top);
    return ctx;
}
/* W5-F1: Compare cold (visit 1), first compile (visit 4), and cache hit (visits 5-8)
 * across explicit memory ops (MOV load/store, ALU load, MOVZX, direct-mem entry) and
 * implicit stack ops (PUSH, POP, CALL, RET). A mapped host canary observes any bypass. */
static void data_bounds(void) {
    static const uint8_t code[][16] = {
        {0x90,0x48,0x8b,0x01,0xc3},                         /* mov rax,[rcx] */
        {0x90,0x48,0x89,0x01,0xc3},                         /* mov [rcx],rax */
        {0x48,0x89,0xe2,0x48,0x89,0xcc,0x50,0x48,0x89,0xd4,0xc3}, /* push */
        {0x48,0x89,0xe2,0x48,0x89,0xcc,0x58,0x48,0x89,0xd4,0xc3}, /* pop */
        {0x48,0x89,0xe2,0x48,0x89,0xcc,0xe8,4,0,0,0,0x48,0x89,0xd4,0xc3,0xc3}, /* call */
        {0x48,0x89,0xcc,0xc3},                              /* ret */
        {0x48,0x8b,0x01,0xc3},                              /* direct-entry mov rax,[rcx] */
        {0x90,0x48,0x03,0x01,0xc3},                         /* add rax,[rcx] */
        {0x90,0x0f,0xb6,0x01,0xc3},                         /* movzx eax,byte [rcx] */
    };
    const uint64_t base = BASE + 3*IMAGE;
    int failures = 0;
    Context *ctx = attach(&failures);
    OK(api.notify_code_write(base,sizeof(code),code));
    CHECK(api.register_module(base,IMAGE,NULL)==HODLL_STAGE1);
    uint64_t rsp = ctx->spill_gpr[4];
    for (unsigned i=0; i<sizeof(code)/sizeof(code[0]); ++i) {
        uint64_t rip = base + i*sizeof(code[0]);
        for (unsigned visit=1; visit<=8; ++visit) {
            int invalid = visit==1 || visit==4 || visit==5 || visit==7;
            uint64_t canary[2] = {123,HODLL_ARENA_SIZE};
            if (i==5) canary[1] = AOTX_W3_2_REV_SENTINEL_BASE;
            uint64_t original = canary[1];
            ctx->spill_gpr[0] = 77;
            ctx->spill_gpr[1] = invalid ? (uintptr_t)&canary[1] : (i<2 || i>=6) ? rsp-8 : rsp;
            Stats before = stats();
            int rc = api.enter_x64(ctx,rip,NULL);
            Stats after = stats();
            unsigned hits = after.jit_hits-before.jit_hits, builds = after.jit_compiles-before.jit_compiles;
            int ok = rc==(invalid ? -EFAULT : 0) && ctx->spill_gpr[4]==rsp &&
                     canary[0]==123 && canary[1]==original && (!invalid || ctx->spill_gpr[0]==77);
#if defined(__aarch64__)
            if (visit==1) ok &= !hits && !builds;
            if (visit==4) ok &= hits && builds;
            if (visit==5 || visit==7) ok &= hits && !builds;
#endif
            if (!ok) {
                fprintf(stderr,"F1 case=%u visit=%u rc=%d hits=%u compiles=%u canary=%" PRIu64 "/%" PRIu64 "\n",
                        i,visit,rc,hits,builds,canary[0],canary[1]);
                ++failures;
            }
        }
    }
    /* Upper stack boundary straddle (8-byte read crossing stack top by 4 bytes). */
    uint64_t top_edge = ((rsp + 4095u) & ~UINT64_C(4095)) - 4u;
    ctx->spill_gpr[0] = 77;
    ctx->spill_gpr[1] = top_edge;
    CHECK(api.enter_x64(ctx,base,NULL)==-EFAULT && ctx->spill_gpr[0]==77);
    OK(api.notify_memory_unmap(base,IMAGE));
    OK(api.thread_detach(ctx));
    CHECK(!failures);
}

/* CPUID checks the attached profile even on interpreter-only hosts. */
static void stage1_df(void) {
    const uint64_t base = BASE + 5*IMAGE;
    const uint8_t code[] = {0x0f,0xa2,0xc3, 0x83,0xc0,1,0xc3}; /* cpuid; ret / add eax,1; ret */
    int tag = 0;
    Context *ctx = attach(&tag);
    OK(api.notify_code_write(base,sizeof(code),code));
    CHECK(api.register_module(base,4096,NULL)==HODLL_STAGE1);
    ctx->spill_gpr[0] = 1;
    OK(api.enter_x64(ctx,base,NULL));
    CHECK(ctx->spill_gpr[1]==0x9c981201u);
    for (unsigned i = 0; i < 10; ++i) {
        unsigned df = i & 1;
        ctx->df_flag = df;
        ctx->eflags_mat = 2 | (df << 10);
        ctx->spill_gpr[0] = 41;
        uint64_t hits = stats().jit_hits;
        OK(api.enter_x64(ctx,base+3,NULL));
        CHECK(ctx->spill_gpr[0]==42 && ctx->df_flag==df && ((ctx->eflags_mat>>10)&1)==df);
#if defined(__aarch64__)
        if (i >= 8) CHECK(stats().jit_hits > hits);
#else
        (void)hits;
#endif
    }
    OK(api.notify_memory_unmap(base,4096));
    OK(api.thread_detach(ctx));
}

/* W5-F3: Non-crossing RET at page0+4095 preserves GUARD on page1 (W4-2-F9),
 * while a crossing MOV starting at page0+4095 fires one-shot GUARD once and
 * succeeds on re-entry both without JIT (cold) and with warmed JIT. */
static void cross_guard_oneshot(void) {
    const uint64_t base = BASE + 4*IMAGE;
    const uint32_t RXG = RX | AOTX_WIN_PAGE_GUARD;
    int tag = 0;
    Context *ctx = attach(&tag);
    uint8_t page_code[8192];
    memset(page_code, 0x90, sizeof(page_code));
    /* Place 1-byte RET at page0+4095 and mov eax,55; ret at page1+0. */
    page_code[4095] = 0xc3;
    const uint8_t p1_fn[] = {0xb8, 55,0,0,0, 0xc3};
    memcpy(page_code + 4096, p1_fn, sizeof(p1_fn));
    OK(api.notify_code_write(base, sizeof(page_code), page_code));
    CHECK(api.register_module(base, sizeof(page_code), NULL) == HODLL_STAGE1);
    OK(api.notify_memory_protect(base + 4096, 4096, RXG));
    /* Non-crossing RET must succeed and NOT clear GUARD on page1. */
    OK(api.enter_x64(ctx, base + 4095, NULL));
    CHECK(api.enter_x64(ctx, base + 4096, NULL) == -EFAULT);
    CHECK(stats().last_status == AOTX_STATUS_GUARD_PAGE_VIOLATION);
    ctx->spill_gpr[0] = 0;
    OK(api.enter_x64(ctx, base + 4096, NULL));
    CHECK(ctx->spill_gpr[0] == 55);

    /* Now place a 5-byte MOV EAX,41 + RET crossing page0+4095 -> page1+0..4. */
    OK(api.notify_memory_protect(base, sizeof(page_code), RW));
    memcpy(page_code + 4095, dynamic_code, sizeof(dynamic_code));
    OK(api.notify_code_write(base + 4095, sizeof(dynamic_code), dynamic_code));
    OK(api.notify_memory_protect(base, 4096, RX));
    OK(api.notify_memory_protect(base + 4096, 4096, RXG));
    /* Phase A (cold / no JIT): first crossing triggers one-shot GUARD; second succeeds. */
    CHECK(api.enter_x64(ctx, base + 4095, NULL) == -EFAULT);
    CHECK(stats().last_status == AOTX_STATUS_GUARD_PAGE_VIOLATION);
    ctx->spill_gpr[0] = 0;
    OK(api.enter_x64(ctx, base + 4095, NULL));
    CHECK(ctx->spill_gpr[0] == 41);

    /* Phase B (warmed JIT on AArch64): warm up, re-arm GUARD on page1, re-enter. */
    for (unsigned k = 0; k < 6; ++k) {
        ctx->spill_gpr[0] = 0;
        OK(api.enter_x64(ctx, base + 4095, NULL));
        CHECK(ctx->spill_gpr[0] == 41);
    }
    Stats warmed = stats();
    (void)warmed;
#if defined(__aarch64__)
    CHECK(warmed.jit_hits > 0 && warmed.jit_compiles > 0);
#endif
    OK(api.notify_memory_protect(base + 4096, 4096, RXG));
    CHECK(api.enter_x64(ctx, base + 4095, NULL) == -EFAULT);
    CHECK(stats().last_status == AOTX_STATUS_GUARD_PAGE_VIOLATION);
    ctx->spill_gpr[0] = 0;
    OK(api.enter_x64(ctx, base + 4095, NULL));
    CHECK(ctx->spill_gpr[0] == 41);
#if defined(__aarch64__)
    CHECK(stats().jit_hits > warmed.jit_hits);
#endif
    OK(api.notify_memory_unmap(base, sizeof(page_code)));
    OK(api.thread_detach(ctx));
}

static void lifecycle(void) {
    unsigned before = count_fds();
    stack_t old;
    OK(sigaltstack(NULL,&old));
    for (unsigned i = 0; i < TRIALS; ++i) {
        Context *out = NULL;
        CHECK(api.thread_attach(&i,AOTX_S1_MAX_JIT_SLOTS+1,&out) == -EINVAL && !out);
        check_alt(old);
        Stats st;
        CHECK(api.get_stats(&st) == -EINVAL);
        Context *ctx = attach(&i);
        CHECK(api.thread_attach(&i,0,&out) == -EALREADY && !out);
        CHECK(api.process_shutdown() == -EBUSY);
        CHECK(api.dispatch_fault(ctx) == -EINVAL && api.exit_thunk(ctx,0) == -ENOSYS);
        CHECK(api.thread_detach(NULL) == -EINVAL);
        OK(api.thread_detach(ctx));
        CHECK(api.get_stats(&st) == -EINVAL);
        check_alt(old);
    }
    CHECK(count_fds()==before);
}
static void load_probe(const char *path, int expected) {
    OK(api.notify_memory_protect(BASE,IMAGE,RW));
    OK(api.notify_code_write(BASE,IMAGE,pe));
    int kind = api.register_module(BASE,IMAGE,path);
    if (kind != expected) fprintf(stderr,"registration %s: %d != %d\n",path ? path : "NULL",kind,expected);
    CHECK(kind==expected);
    CHECK(api.register_module(BASE,4096,NULL)==-EEXIST);
    CHECK(api.notify_code_write(PROBE,1,pe)!=0);
}
static void call(Context *ctx, uint64_t rip, unsigned n, uint64_t expect) {
    uint64_t rsp = ctx->spill_gpr[4];
    for (unsigned i = 0; i < n; ++i) {
        ctx->spill_gpr[0] = ~expect;
        OK(api.enter_x64(ctx,rip,NULL));
        CHECK(ctx->spill_gpr[0]==expect && ctx->spill_gpr[4]==rsp);
    }
}
static void fallback(Context *ctx) {
    const char *paths[] = {NULL,"not-present.aot","version.aot","hash.aot","map.aot","tail.aot"};
    for (unsigned i = 0; i < sizeof(paths)/sizeof(paths[0]); ++i) {
        load_probe(paths[i],HODLL_STAGE1);
        Stats st = stats();
        call(ctx,PROBE,1,42);
        CHECK(stats().stage1_deopts==st.stage1_deopts+1 && stats().aot_hits==st.aot_hits);
        OK(api.notify_memory_unmap(BASE,IMAGE));
        CHECK(api.enter_x64(ctx,PROBE,NULL)==-ENOENT);
    }
    CHECK(api.register_module(BASE+1,IMAGE,NULL)==-EINVAL);
    CHECK(api.notify_code_write(UINT64_MAX,2,NULL)==-EINVAL);
    CHECK(api.notify_memory_unmap(BASE,IMAGE)==-ENOENT);
    OK(api.notify_code_write(DYNAMIC,sizeof(dynamic_code),dynamic_code));
    CHECK(api.register_module(DYNAMIC,3*4096,NULL)==HODLL_STAGE1);
    OK(api.notify_memory_unmap(DYNAMIC+4096,4096));
    CHECK(api.enter_x64(ctx,DYNAMIC+4096,NULL)==-ENOENT);
    call(ctx,DYNAMIC,8,41); /* RX sibling in a PROT_NONE host granule */
    CHECK(stats().interp_steps>0);
    OK(api.notify_memory_unmap(DYNAMIC+8192,4096));
    OK(api.notify_memory_protect(DYNAMIC,4096,NONE));
    CHECK(api.enter_x64(ctx,DYNAMIC,NULL)==-EFAULT);
    OK(api.notify_memory_protect(DYNAMIC,4096,RX));
    call(ctx,DYNAMIC,1,41);
#if defined(__aarch64__)
    CHECK(stats().jit_hits>0 && stats().jit_compiles>0);
#endif
}

/* Barrier phases: reader really warms its own JIT before the other pthread
 * changes the shared module. Never spin while holding a runtime lock. */
struct exchange {
    atomic_int phase;
    Stats before, after;
    Context *foreign;
};
static void wait_phase(atomic_int *state, int phase) {
    while (atomic_load_explicit(state,memory_order_acquire)<phase) sched_yield();
}
static void *consumer(void *arg) {
    struct exchange *ex = arg;
    Context *ctx = attach(&arg);
    CHECK(api.enter_x64(ex->foreign,DYNAMIC,NULL)==-EINVAL);
    CHECK(api.thread_detach(ex->foreign)==-EINVAL);
    call(ctx,DYNAMIC,8,41);
    ex->before = stats();
    atomic_store_explicit(&ex->phase,1,memory_order_release);
    wait_phase(&ex->phase,2);
    call(ctx,DYNAMIC,8,99);
    ex->after = stats();
    OK(api.thread_detach(ctx));
    return NULL;
}
static void *producer(void *arg) {
    struct exchange *ex = arg;
    Context *ctx = attach(&arg);
    wait_phase(&ex->phase,1);
    CHECK(api.notify_memory_protect(DYNAMIC,4096,RWX)==-EACCES);
    CHECK(api.notify_memory_protect(DYNAMIC,4096,AOTX_WIN_PAGE_EXECUTE_WRITECOPY)==-EACCES);
    OK(api.notify_memory_protect(DYNAMIC+1,1,RW));
    uint8_t imm = 99;
    OK(api.notify_code_write(DYNAMIC+1,1,&imm));
#if defined(__aarch64__)
    CHECK(stats().domain_epoch > ex->before.domain_epoch); /* patch itself published */
#endif
    OK(api.notify_memory_protect(DYNAMIC,4096,RX));
    /* Exercise the separate FlushInstructionCache notification too. On a
     * non-ARM sanitizer host there is no JIT slot during the RW phase. */
    OK(api.notify_code_write(DYNAMIC,sizeof(dynamic_code),NULL));
    atomic_store_explicit(&ex->phase,2,memory_order_release);
    OK(api.thread_detach(ctx));
    return NULL;
}
static Stats shootdown(Context *ctx) {
    struct exchange ex = {.foreign=ctx};
    pthread_t a,b;
    OK(pthread_create(&a,NULL,consumer,&ex));
    OK(pthread_create(&b,NULL,producer,&ex));
    OK(pthread_join(a,NULL));
    OK(pthread_join(b,NULL));
    CHECK(ex.after.local_epoch==ex.after.domain_epoch && ex.after.local_epoch>ex.before.local_epoch);
#if defined(__aarch64__)
    CHECK(ex.before.jit_hits>0 && ex.after.jit_hits>ex.before.jit_hits);
    CHECK(ex.after.invalidations>ex.before.invalidations && ex.after.jit_compiles>ex.before.jit_compiles);
#endif
    call(ctx,DYNAMIC,1,99);
    OK(api.notify_memory_unmap(DYNAMIC,4096));
    return ex.after;
}

/* Race L1 fast-path lookup/pin against tearing down, reprotecting, and reusing
 * the exact same VA across two concurrent reader threads. */
struct race {
    atomic_int ready, stop, hits;
    atomic_uint_least64_t l1_hits;
};
static void *lookup(void *arg) {
    struct race *s = arg;
    Context *ctx = attach(&arg);
    unsigned burst = 0;
    int announced = 0;
    do {
        ctx->spill_gpr[0] = 0;
        int rc = api.enter_x64(ctx,RACE,NULL);
        if (!rc) {
            CHECK(ctx->spill_gpr[0]==41 || ctx->spill_gpr[0]==73);
            atomic_fetch_add_explicit(&s->hits,1,memory_order_release);
            if ((++burst & 7u) == 0) sched_yield();
        } else {
            CHECK(rc == -ENOENT || rc == -EFAULT);
            if (!announced) {
                announced = 1;
                atomic_fetch_add_explicit(&s->ready,1,memory_order_release);
            }
            sched_yield();
        }
    } while (!atomic_load_explicit(&s->stop,memory_order_acquire));
    Stats st = stats();
    atomic_fetch_add_explicit(&s->l1_hits,st.l1_hits,memory_order_relaxed);
    OK(api.thread_detach(ctx));
    return NULL;
}
static void register_race(void) {
    struct race s = {0};
    pthread_t th[2];
    OK(pthread_create(&th[0],NULL,lookup,&s));
    OK(pthread_create(&th[1],NULL,lookup,&s));
    wait_phase(&s.ready,2);
    for (int i = 0; i < (int)TRIALS; ++i) {
        uint8_t code[6] = {0xb8, (uint8_t)((i & 1) ? 73u : 41u), 0, 0, 0, 0xc3};
        int before = atomic_load_explicit(&s.hits,memory_order_acquire);
        OK(api.notify_memory_protect(RACE,4096,RW));
        OK(api.notify_code_write(RACE,sizeof(code),code));
        CHECK(api.register_module(RACE,4096,NULL)==HODLL_STAGE1);
        wait_phase(&s.hits,before+8);
        if ((i & 3) == 2) {
            int prc;
            while ((prc=api.notify_memory_protect(RACE,4096,NONE))==-EBUSY) sched_yield();
            OK(prc);
        }
        int rc;
        while ((rc=api.notify_memory_unmap(RACE,4096))==-EBUSY) sched_yield();
        OK(rc);
    }
    atomic_store_explicit(&s.stop,1,memory_order_release);
    OK(pthread_join(th[0],NULL));
    OK(pthread_join(th[1],NULL));
    CHECK(atomic_load(&s.hits)>=(int)TRIALS*8 && atomic_load(&s.l1_hits)>0);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    OK(clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

struct l1_bench_result {
    double hit_ns_per_call;
    double miss_ns_per_call;
    double hit_rate;
    uint64_t l1_hits;
    uint64_t l1_misses;
};

/* W6-1: Verify deterministic L1 invalidation on unmap, same-VA re-registration
 * with a different payload, protect->NONE, and code_write; then benchmark
 * warmed L1 hits vs epoch-invalidated L1 misses into PROBE. */
static void l1_invalidation_and_bench(struct l1_bench_result *out) {
    static const uint8_t alt_code[] = {0xb8, 77, 0, 0, 0, 0xc3}; /* mov eax,77; ret */
#if defined(__aarch64__)
    const unsigned hit_iters = 8192u;
    const unsigned miss_iters = 512u;
    const unsigned warmup_iters = 1024u;
#else
    const unsigned hit_iters = 512u;
    const unsigned miss_iters = 128u;
    const unsigned warmup_iters = 128u;
#endif
    int tag = 0;
    Context *ctx = attach(&tag);

    /* 1. Warm L1 on AOT probe module and verify L1 hit counter increments. */
    load_probe(AOT, HODLL_AOT);
    Stats s0 = stats();
    call(ctx, PROBE, 1, 42);
    Stats s1 = stats();
    CHECK(s1.l1_misses == s0.l1_misses + 1 && s1.l1_hits == s0.l1_hits);
    call(ctx, PROBE, 4, 42);
    Stats s2 = stats();
    CHECK(s2.l1_hits == s1.l1_hits + 4 && s2.l1_misses == s1.l1_misses);
#if defined(__aarch64__)
    CHECK(s2.aot_hits == s0.aot_hits + 5 && s2.stage1_deopts == s0.stage1_deopts);
#endif

    /* 2. notify_memory_unmap must invalidate L1 immediately (-ENOENT, no stale hit). */
    OK(api.notify_memory_unmap(BASE, IMAGE));
    CHECK(api.enter_x64(ctx, PROBE, NULL) == -ENOENT);
    Stats s3 = stats();
    CHECK(s3.l1_hits == s2.l1_hits && s3.l1_misses == s2.l1_misses + 1);

    /* 3. Re-register a different payload at the exact same VA (PROBE): must return 77. */
    OK(api.notify_memory_protect(BASE, IMAGE, RW));
    OK(api.notify_code_write(PROBE, sizeof(alt_code), alt_code));
    CHECK(api.register_module(BASE, IMAGE, NULL) == HODLL_STAGE1);
    call(ctx, PROBE, 1, 77);
    Stats s4 = stats();
    CHECK(s4.l1_misses == s3.l1_misses + 1 && s4.l1_hits == s3.l1_hits);
    call(ctx, PROBE, 2, 77);
    Stats s5 = stats();
    CHECK(s5.l1_hits == s4.l1_hits + 2 && s5.l1_misses == s4.l1_misses);

    /* 4. notify_memory_protect -> NONE on warmed Stage 1 slot must fault, never stale hit. */
    OK(api.notify_memory_protect(PROBE, 4096, NONE));
    int prc = api.enter_x64(ctx, PROBE, NULL);
    CHECK(prc == -EFAULT || prc == -EACCES);
    Stats s6 = stats();
    CHECK(s6.l1_hits == s5.l1_hits && s6.l1_misses == s5.l1_misses + 1);
    OK(api.notify_memory_unmap(BASE, IMAGE));

    /* 5. notify_memory_protect -> NONE on warmed AOT slot must fault, never stale AOT hit. */
    load_probe(AOT, HODLL_AOT);
    call(ctx, PROBE, 2, 42);
    Stats s7 = stats();
    CHECK(s7.l1_hits == s6.l1_hits + 1 && s7.l1_misses == s6.l1_misses + 1);
    OK(api.notify_memory_protect(PROBE, 4096, NONE));
    prc = api.enter_x64(ctx, PROBE, NULL);
    CHECK(prc == -EFAULT || prc == -EACCES);
    Stats s8 = stats();
    CHECK(s8.l1_hits == s7.l1_hits && s8.l1_misses == s7.l1_misses + 1);
    OK(api.notify_memory_unmap(BASE, IMAGE));

    /* 6. notify_code_write invalidates warmed AOT slot and demotes to Stage 1. */
    load_probe(AOT, HODLL_AOT);
    call(ctx, PROBE, 2, 42);
    Stats s9 = stats();
    CHECK(s9.l1_hits == s8.l1_hits + 1 && s9.l1_misses == s8.l1_misses + 1);
    OK(api.notify_code_write(PROBE, 6, NULL));
    call(ctx, PROBE, 1, 42);
    Stats s10 = stats();
    CHECK(s10.l1_hits == s9.l1_hits && s10.l1_misses == s9.l1_misses + 1 &&
          s10.stage1_deopts == s9.stage1_deopts + 1);
    OK(api.notify_memory_unmap(BASE, IMAGE));

    /* 7. Micro-benchmark: warmed L1 hits vs epoch-invalidated L1 misses on PROBE AOT. */
    load_probe(AOT, HODLL_AOT);
    call(ctx, PROBE, warmup_iters, 42);
    Stats h0 = stats();
    uint64_t t0 = now_ns();
    for (unsigned i = 0; i < hit_iters; ++i) {
        ctx->spill_gpr[0] = 0;
        OK(api.enter_x64(ctx, PROBE, NULL));
        CHECK(ctx->spill_gpr[0] == 42);
    }
    uint64_t t1 = now_ns();
    Stats h1 = stats();
    CHECK(h1.l1_hits - h0.l1_hits == hit_iters && h1.l1_misses == h0.l1_misses);
#if defined(__aarch64__)
    CHECK(h1.aot_hits - h0.aot_hits == hit_iters && h1.stage1_deopts == h0.stage1_deopts);
#endif
    out->hit_ns_per_call = (double)(t1 - t0) / (double)hit_iters;

    /* Bump module_epoch on an unrelated unmapped arena page (no mprotect syscall,
     * PROBE AOT stays valid) and time only the enter_x64 L1 miss path. */
    const uint64_t scratch = BASE + 4 * IMAGE;
    uint64_t timer_sum = 0;
    for (unsigned i = 0; i < miss_iters; ++i) {
        uint64_t a = now_ns();
        __asm__ volatile("" ::: "memory");
        uint64_t b = now_ns();
        if (b >= a) timer_sum += (b - a);
    }
    double timer_overhead = (double)timer_sum / (double)miss_iters;

    for (unsigned i = 0; i < 32u; ++i) {
        OK(api.notify_code_write(scratch, 1, NULL));
        call(ctx, PROBE, 1, 42);
    }
    Stats m0 = stats();
    uint64_t miss_sum = 0;
    for (unsigned i = 0; i < miss_iters; ++i) {
        OK(api.notify_code_write(scratch, 1, NULL));
        ctx->spill_gpr[0] = 0;
        uint64_t a = now_ns();
        int rc = api.enter_x64(ctx, PROBE, NULL);
        uint64_t b = now_ns();
        OK(rc);
        CHECK(ctx->spill_gpr[0] == 42);
        if (b >= a) miss_sum += (b - a);
    }
    Stats m1 = stats();
    CHECK(m1.l1_misses - m0.l1_misses == miss_iters && m1.l1_hits == m0.l1_hits);
#if defined(__aarch64__)
    CHECK(m1.aot_hits - m0.aot_hits == miss_iters && m1.stage1_deopts == m0.stage1_deopts);
#endif
    double raw_miss = (double)miss_sum / (double)miss_iters;
    out->miss_ns_per_call = raw_miss > timer_overhead ? raw_miss - timer_overhead : raw_miss;
    out->l1_hits = m1.l1_hits;
    out->l1_misses = m1.l1_misses;
    out->hit_rate = (m1.l1_hits + m1.l1_misses)
                        ? (double)m1.l1_hits / (double)(m1.l1_hits + m1.l1_misses)
                        : 0.0;

    OK(api.notify_memory_unmap(BASE, IMAGE));
    OK(api.thread_detach(ctx));
}

#if defined(__aarch64__)
static uint64_t fpcr(void) { uint64_t v; __asm__ volatile("mrs %0, fpcr":"=r"(v)); return v; }
static uint64_t fpsr(void) { uint64_t v; __asm__ volatile("mrs %0, fpsr":"=r"(v)); return v; }
static void set_fp(uint64_t c, uint64_t s) {
    __asm__ volatile("msr fpcr,%0\nmsr fpsr,%1"::"r"(c),"r"(s):"memory");
}
static void stamp(Context *ctx, unsigned key) {
    for (unsigned i = 0; i < 16; ++i) {
        if (i != 4) ctx->spill_gpr[i] = UINT64_C(0xbaddcafe00000000) + 256*key+i;
        for (unsigned j = 0; j < 16; ++j) ctx->spill_xmm[i][j] = (uint8_t)(key*17+i*13+j);
    }
    ctx->spill_gpr[2] = HODLL_THUNK_BASE+5;
}
static void check_stamp(Context *ctx, unsigned key) {
    const int nonvolatile[] = {3,5,6,7,12,13,14,15};
    for (unsigned k = 0; k < sizeof(nonvolatile)/sizeof(nonvolatile[0]); ++k) {
        unsigned i = nonvolatile[k];
        CHECK(ctx->spill_gpr[i]==UINT64_C(0xbaddcafe00000000)+256*key+i);
    }
    for (unsigned i = 6; i <= 15; ++i)
        for (unsigned j = 0; j < 16; ++j) CHECK(ctx->spill_xmm[i][j]==(uint8_t)(key*17+i*13+j));
}
struct chain {
    struct hodll_exits table;
    unsigned limit, calls;
    int overflow;
};
static int reenter(Context *ctx, uint32_t id, void *arg, uint64_t *result) {
    struct chain *c = arg;
    unsigned d = stats().depth;
    CHECK(id==5 && d && d<=c->limit);
    ++c->calls;
    check_stamp(ctx,d);
    CHECK(api.thread_detach(ctx)==-EBUSY);
    CHECK(api.notify_memory_unmap(BASE,IMAGE)==-EBUSY);
    CHECK(api.notify_memory_protect(PROBE,4,RW)==-EBUSY);
    CHECK(api.exit_thunk(ctx,id)==-ENOSYS);
    CHECK(*(uint64_t *)(uintptr_t)ctx->spill_gpr[4]==NEST+6);
    uint64_t saved_rsp = ctx->spill_gpr[4];
    stamp(ctx,d+1);
    uint64_t ctrl = (uint64_t)((d+1)%4)<<22, status = (d+1)&31;
    set_fp(ctrl,status);
    int rc = api.enter_x64(ctx,d+1==c->limit && !c->overflow ? LEAF : NEST,&c->table);
    CHECK(ctrl==fpcr() && status==fpsr() && ctx->spill_gpr[4]==saved_rsp);
    CHECK(stats().depth==d);
    if (c->overflow && d==c->limit) {
        CHECK(rc==-EOVERFLOW);
        *result=7;
    } else {
        OK(rc);
        check_stamp(ctx,d+1);
        *result=ctx->spill_gpr[0];
    }
    /* Corrupt both the home slots and host caller-saves (including high
     * halves of the partially callee-saved SIMD registers). */
    stamp(ctx,100+d);
    set_fp(0,0);
    __asm__ volatile(
        "mov x0,-1\nmov x1,-1\nmov x2,-1\nmov x3,-1\nmov x4,-1\nmov x5,-1\n"
        "mov x6,-1\nmov x7,-1\nmov x8,-1\nmov x9,-1\nmov x10,-1\nmov x11,-1\n"
        "mov x12,-1\nmov x13,-1\nmov x14,-1\nmov x15,-1\nmov x16,-1\nmov x17,-1\n"
        "movi v0.16b,255\nmovi v1.16b,255\nmovi v2.16b,255\nmovi v3.16b,255\n"
        "movi v4.16b,255\nmovi v5.16b,255\nmovi v6.16b,255\nmovi v7.16b,255\n"
        "movi v8.16b,255\nmovi v9.16b,255\nmovi v10.16b,255\nmovi v11.16b,255\n"
        "movi v12.16b,255\nmovi v13.16b,255\nmovi v14.16b,255\nmovi v15.16b,255"
        :::"x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14",
           "x15","x16","x17","v0","v1","v2","v3","v4","v5","v6","v7","v8","v9","v10","v11",
           "v12","v13","v14","v15","memory","cc");
    return 0;
}
static void nested(Context *ctx, int overflow) {
    struct chain c = {.limit=overflow ? AOTX_W3_2_MAX_REV_DEPTH : 3,.overflow=overflow};
    c.table = (struct hodll_exits){HODLL_VERSION,6,reenter,&c};
    stamp(ctx,1);
    uint64_t rsp = ctx->spill_gpr[4], ctrl=fpcr(), status=fpsr();
    set_fp(1<<22,17);
    OK(api.enter_x64(ctx,NEST,&c.table));
    CHECK(fpcr()==(1<<22) && fpsr()==17);
    set_fp(ctrl,status);
    check_stamp(ctx,1);
    CHECK(ctx->spill_gpr[4]==rsp && ctx->spill_gpr[0]==7+c.calls);
    CHECK(c.calls==(overflow ? c.limit : 2));
    Stats st = stats();
    CHECK(!st.depth && st.peak_depth==c.limit && st.overflows==(unsigned)overflow);
    CHECK(st.stage1_deopts==0);
}
struct trap { Context *ctx; unsigned calls; };
static int32_t veh(struct aotx_mt_tls_state *tls, uint32_t code, uint64_t addr, int write, void *user) {
    struct trap *t = user;
    stack_t alt;
    OK(sigaltstack(NULL,&alt));
    CHECK(!(alt.ss_flags & SS_ONSTACK));
    CHECK(&tls->ctx==t->ctx && addr==BAD_VA && !write && code==AOTX_STATUS_ACCESS_VIOLATION);
    CHECK(tls->fault_snap.guest_rip==FAULT+4 && tls->fault_snap.gpr[1]==addr);
    t->calls++;
    return 0; /* EXCEPTION_CONTINUE_SEARCH: force .pdata + sentinel */
}
static int nested_fault(Context *ctx, uint32_t id, void *arg, uint64_t *result) {
    (void)result;
    CHECK(id == 5 && arg == ctx && stats().depth == 1);
    ctx->spill_gpr[1] = BAD_VA;
    int rc = api.enter_x64(ctx,FAULT,NULL);
    CHECK(rc==HODLL_BOUNDARY && stats().depth==1);
    CHECK(stats().last_sentinel==AOTX_W3_2_REV_SENTINEL_BASE+16);
    CHECK(api.notify_memory_unmap(BASE,IMAGE)==-EBUSY);
    return rc; /* explicit propagation, never unwind through this C frame */
}
static void exception(Context *ctx) {
    struct trap trap = {ctx,0};
    uint64_t handle = api.register_veh(1,veh,&trap);
    CHECK(handle);
    OK(api.notify_memory_protect(BAD_VA,4096,NONE));
    ctx->spill_gpr[1] = BAD_VA;
    uint64_t old = ctx->spill_gpr[4];
    int rc = api.enter_x64(ctx,FAULT,NULL);
    Stats st = stats();
    if (rc!=HODLL_BOUNDARY) fprintf(stderr,"fault rc=%d sig=%u rip=%" PRIx64 " frames=%u\n",
                                    rc,st.last_signo,st.last_fault_rip,st.seh_frames);
    CHECK(rc==HODLL_BOUNDARY && ctx->spill_gpr[4]==old && !st.depth);
    CHECK(st.signals==1 && st.altstack_signals==1 && st.last_signo==SIGSEGV && st.last_map_version==11);
    CHECK(st.veh_dispatches==1 && trap.calls==1 && st.seh_frames==1 && st.pdata_frames==1);
    CHECK(st.last_fault_rip==FAULT+4 && st.last_fault_va==BAD_VA && st.last_status==AOTX_STATUS_ACCESS_VIOLATION);
    CHECK(st.boundary_stops==1 && st.last_sentinel==AOTX_W3_2_REV_SENTINEL_BASE);
    stamp(ctx,1);
    struct hodll_exits table = {HODLL_VERSION,6,nested_fault,ctx};
    CHECK(api.enter_x64(ctx,NEST,&table)==HODLL_BOUNDARY);
    check_stamp(ctx,1);
    st = stats();
    CHECK(!st.depth && st.signals==2 && st.altstack_signals==2 && st.veh_dispatches==2);
    CHECK(trap.calls==2 && st.seh_frames==2 && st.pdata_frames==2 && st.boundary_stops==2);
    CHECK(ctx->spill_gpr[4]==old && st.last_sentinel==AOTX_W3_2_REV_SENTINEL_BASE+16);
    CHECK(api.unregister_veh(handle)==1 && !api.unregister_veh(handle));
    call(ctx,PROBE,1,42);
}
#endif

int main(int argc, char **argv) {
#if defined(__aarch64__)
    CHECK(argc==2 && !strcmp(argv[1],"--live"));
    const char *path="./libaotx_hodll64.so";
#else
    CHECK(argc==3 && !strcmp(argv[1],"--host"));
    const char *path=argv[2];
#endif
    FILE *f = fopen("hodll64_probe.exe","rb");
    CHECK(f && fread(pe,1,sizeof(pe),f)==sizeof(pe) && fgetc(f)==EOF);
    OK(fclose(f));
    void *lib = dlopen(path,RTLD_NOW|RTLD_LOCAL);
    if (!lib) fprintf(stderr,"dlopen: %s\n",dlerror());
    CHECK(lib);
#define RESOLVE(name) api.name=dlsym(lib,"aotx_hodll64_" #name); CHECK(api.name);
    API_LIST(RESOLVE)
    CHECK(api.version()==HODLL_VERSION && !dlsym(lib,"aotx_mt_current_tls"));
    unsigned fds = count_fds();
    uint8_t *base=NULL;
    CHECK(api.process_init(BASE+1,&base)==-EINVAL && !base);
    CHECK(count_fds()==fds);
    OK(api.process_init(BASE,&base));
    uint8_t *duplicate;
    CHECK((uintptr_t)base==BASE && api.process_init(BASE,&duplicate)==-EALREADY && !duplicate);
    data_bounds();
    stage1_df();
    cross_guard_oneshot();
    lifecycle();
    Context *ctx = attach(&base);
    load_probe(AOT,HODLL_AOT);
#if defined(__aarch64__)
    call(ctx,PROBE,1,42);
    Stats hit = stats();
    CHECK(hit.aot_hits==1 && !hit.stage1_deopts && !hit.interp_steps);
    nested(ctx,0);
    nested(ctx,1);
    exception(ctx);
    Stats aot = stats();
    CHECK(aot.stage1_deopts==0);
#endif
    unsigned rwx = rwx_count();
    /* A real AOT image becomes Stage 1 on a write notification. */
    OK(api.notify_code_write(PROBE,6,NULL));
    call(ctx,PROBE,1,42);
    CHECK(stats().stage1_deopts==1);
    OK(api.notify_memory_unmap(BASE,IMAGE));
    fallback(ctx);
    Stats smc = shootdown(ctx);
    register_race();
    Stats end = stats();
    CHECK(!end.depth && end.interp_steps>0 && smc.interp_steps>0);
    rwx += rwx_count();
    OK(api.thread_detach(ctx));
    struct l1_bench_result l1_bench = {0};
    l1_invalidation_and_bench(&l1_bench);
    rwx += rwx_count();
    OK(api.process_shutdown());
    OK(api.process_init(0,&base));
    CHECK(base && !((uintptr_t)base%16384));
    OK(api.process_shutdown());
    CHECK(count_fds()==fds);
    OK(dlclose(lib));
    CHECK(rwx==0 && !rwx_count());
#if defined(__aarch64__)
    printf("{\"w5_f1_jit_data_bounds_ok\":true,\"w5_f3_cross_guard_oneshot_ok\":true,"
           "\"w6_1_l1_invalidation_ok\":true,"
           "\"hodll64_aot_hit_ok\":true,\"hodll64_stage1_fallback_ok\":true,"
           "\"hodll64_nested_reentrancy_ok\":true,\"hodll64_mt_vprotect_smc_ok\":true,"
           "\"hodll64_exception_boundary_ok\":true,\"hodll64_thread_lifecycle_ok\":true,"
           "\"hodll64_so_dlopen_ok\":true,\"stage1_deopts\":%" PRIu64 ",\"aot_hits\":%" PRIu64 ","
           "\"fallback_entries\":%" PRIu64 ",\"interp_steps\":%" PRIu64 ",\"jit_hits\":%" PRIu64 ","
           "\"nested_depth\":3,\"peak_depth\":%u,\"overflow_rejections\":%u,\"thunk_exits\":%u,"
           "\"shootdown_invalidations\":%" PRIu64 ",\"peer_epoch\":%" PRIu64 ",\"peer_jit_compiles\":%" PRIu64 ","
           "\"signal\":%u,\"altstack_signals\":%u,\"fault_rip\":\"0x%" PRIx64 "\",\"veh_calls\":%u,"
           "\"pdata_frames\":%u,\"boundary_stops\":%u,\"lifecycle_cycles\":%u,\"rwxp_count\":%u,"
           "\"l1_hit_ns_per_call\":%.2f,\"l1_miss_ns_per_call\":%.2f,\"l1_hit_rate\":%.4f,"
           "\"l1_hits\":%" PRIu64 ",\"l1_misses\":%" PRIu64 "}\n",
           aot.stage1_deopts,aot.aot_hits,end.stage1_deopts,end.interp_steps,end.jit_hits,
           aot.peak_depth,aot.overflows,aot.exits,smc.invalidations,smc.local_epoch,smc.jit_compiles,
           aot.last_signo,aot.altstack_signals,aot.last_fault_rip,aot.veh_dispatches,aot.pdata_frames,
           aot.boundary_stops,TRIALS,rwx,
           l1_bench.hit_ns_per_call,l1_bench.miss_ns_per_call,l1_bench.hit_rate,
           l1_bench.l1_hits,l1_bench.l1_misses);
#else
    printf("PASS host HODLL64 dlopen lifecycle=%u bad/missing=6 Stage1A=%" PRIu64
           " mt_patch=41->99 concurrent_unmaps=%u l1_invalidation=ok"
           " l1_hits=%" PRIu64 " l1_misses=%" PRIu64 " l1_hit_rate=%.4f"
           " l1_hit_ns=%.2f l1_miss_ns=%.2f rwxp=%u (AArch64 execution: device only)\n",
           TRIALS,end.interp_steps,TRIALS,l1_bench.l1_hits,l1_bench.l1_misses,
           l1_bench.hit_rate,l1_bench.hit_ns_per_call,l1_bench.miss_ns_per_call,rwx);
#endif
    return 0;
}
