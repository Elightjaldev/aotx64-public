/* Regression MRE for FIX-PRE-DEVICE-ALL Block 2:
 *   DC-NEW-01: dcache exec uses isolated local RAS (never leaks dc_rx into ts->ras
 *              and never pops unpinned RAM continuations from dc_rx)
 *   DC-NEW-02: dcache_rx_lo/hi published & read via lock-free seqlock (0 torn pairs)
 *   DC-NEW-03: aotx_dcache_entry_t carries guard (+ zero reserved), validator checks
 *              guard/reserved, try_exec enforces max(guard, insns) <= avail & sets
 *              io.budget = max(guard, insns), and tso18_dcache_hits increments only
 *              when dc_blocks > 0 (never on acquire/lookup/budget exit)
 *   JIT-02-HOIST-BYPASS: forbid hoisting MOVAPS/MOVUPS/MOVDQA when any Jcc/JMP
 *              at k < loop_head_idx targets [loop_head_idx, hoist_idx+1]
 *   EC-05:     gate RSP stack TSO elision (em_addr_tso, em_stack_store, POP/RET)
 *              and push/pop STP/LDP fusion under shared stack_tso_off (Strict=0;
 *              Game Fast default=1, override AOTX_STACK_TSO_OFF=0)
 *   OS-04-VOL-MODSIZE-ZERO: reject module_size==0 in w62_jit_set_volatile_meta and
 *              never expand module_size==0 to UINT64_MAX in vol_find_mod
 *   EC-14:     deduplicate TIDs in aotx_adpf_init / aotx_adpf_set_threads */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Mock libandroid.so ADPF hooks (compiled with -Ddlopen/dlsym/dlclose on w7_1_platform.c). */
static int g_mock_set_calls = 0;
static int32_t g_mock_create_tids[128];
static size_t g_mock_create_cnt = 0;
static int32_t g_mock_set_tids[128];
static size_t g_mock_set_cnt = 0;
static int g_fake_mgr = 1;
static int g_fake_sess = 2;
static int g_fake_lib = 3;

static struct APerformanceHintManager *mock_get_mgr(void) {
    return (struct APerformanceHintManager *)&g_fake_mgr;
}
static struct APerformanceHintSession *mock_create_sess(
    struct APerformanceHintManager *m, const int32_t *tids, size_t cnt, int64_t tgt) {
    (void)m; (void)tgt;
    g_mock_create_cnt = cnt < 128 ? cnt : 128;
    for (size_t i = 0; i < g_mock_create_cnt; ++i) g_mock_create_tids[i] = tids[i];
    return (struct APerformanceHintSession *)&g_fake_sess;
}
static int mock_update_tgt(struct APerformanceHintSession *s, int64_t ns) { (void)s; (void)ns; return 0; }
static int mock_report(struct APerformanceHintSession *s, int64_t ns) { (void)s; (void)ns; return 0; }
static void mock_close(struct APerformanceHintSession *s) { (void)s; }
static int mock_set_threads(struct APerformanceHintSession *s, const int32_t *tids, size_t cnt) {
    (void)s;
    g_mock_set_calls++;
    g_mock_set_cnt = cnt < 128 ? cnt : 128;
    for (size_t i = 0; i < g_mock_set_cnt; ++i) g_mock_set_tids[i] = tids[i];
    return 0;
}

void *aotx_mre_dlopen(const char *name, int flags);
void *aotx_mre_dlsym(void *h, const char *sym);
int   aotx_mre_dlclose(void *h);

void *aotx_mre_dlopen(const char *name, int flags) {
    (void)flags;
    if (name && strcmp(name, "libandroid.so") == 0) return &g_fake_lib;
    return NULL;
}
void *aotx_mre_dlsym(void *h, const char *sym) {
    if (h != &g_fake_lib || !sym) return NULL;
    if (!strcmp(sym, "APerformanceHint_getManager")) return (void *)(uintptr_t)mock_get_mgr;
    if (!strcmp(sym, "APerformanceHint_createSession")) return (void *)(uintptr_t)mock_create_sess;
    if (!strcmp(sym, "APerformanceHint_updateTargetWorkDuration")) return (void *)(uintptr_t)mock_update_tgt;
    if (!strcmp(sym, "APerformanceHint_reportActualWorkDuration")) return (void *)(uintptr_t)mock_report;
    if (!strcmp(sym, "APerformanceHint_closeSession")) return (void *)(uintptr_t)mock_close;
    if (!strcmp(sym, "APerformanceHint_setThreads")) return (void *)(uintptr_t)mock_set_threads;
    return NULL;
}
int aotx_mre_dlclose(void *h) { (void)h; return 0; }

#include "w6_2_jit.c"

bool w62_jit_rmw_exec(struct aotx_thread_context *c, struct w62_jit_rmw d, uint64_t *e) {
    (void)c; (void)d; (void)e;
    return false;
}
bool w62_jit_begin_compile(void *t, uint64_t r) { (void)t; (void)r; return false; }
void w62_jit_end_compile(void) {}

static int g_fails = 0;
#define MRE_CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

static int noop_step_cb(void *opaque, uint64_t *rip_io, aotx_ntstatus_t *nt_out, const uint8_t *pc) {
    (void)opaque; (void)pc;
    *nt_out = AOTX_NTSTATUS_SUCCESS;
    *rip_io += 1u;
    return 0;
}

static void rm_dir_basic(const char *dir) {
    char cmd[PATH_MAX + 32];
    int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (n > 0 && (size_t)n < sizeof(cmd)) (void)system(cmd);
}

/* ---- DC-NEW-02: concurrent seqlock / torn (lo, hi) check ---- */
struct dc02_arg {
    _Atomic int stop;
    _Atomic uint64_t torn;
    _Atomic uint64_t samples;
};

static void *dc02_writer(void *raw) {
    struct dc02_arg *a = raw;
    for (uint64_t i = 0; i < 400000u && !atomic_load_explicit(&a->stop, memory_order_relaxed); ++i) {
        uintptr_t lo = (i & 1u) ? (uintptr_t)0x90000000ULL : (uintptr_t)0x10000000ULL;
        uintptr_t hi = lo + 0x10000ULL;
#ifdef PRE_FIX_TEST
        atomic_store_explicit(&g_jit.dcache_rx_lo[0], lo, memory_order_release);
        atomic_store_explicit(&g_jit.dcache_rx_hi[0], hi, memory_order_release);
#else
        pthread_mutex_lock(&g_jit.compile_lock);
        w62_dcache_rx_publish_locked(0u, lo, hi);
        pthread_mutex_unlock(&g_jit.compile_lock);
#endif
    }
    atomic_store_explicit(&a->stop, 1, memory_order_release);
    return NULL;
}

static void *dc02_reader(void *raw) {
    struct dc02_arg *a = raw;
    uint64_t torn = 0u, samples = 0u;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        uintptr_t lo = 0u, hi = 0u;
#ifdef PRE_FIX_TEST
        lo = atomic_load_explicit(&g_jit.dcache_rx_lo[0], memory_order_acquire);
        hi = atomic_load_explicit(&g_jit.dcache_rx_hi[0], memory_order_acquire);
        if (lo && hi != lo + 0x10000ULL) torn++;
        samples++;
#else
        if (w62_dcache_rx_read_range(0u, &lo, &hi)) {
            if (lo && hi != lo + 0x10000ULL) torn++;
            samples++;
        }
#endif
    }
    atomic_fetch_add_explicit(&a->torn, torn, memory_order_relaxed);
    atomic_fetch_add_explicit(&a->samples, samples, memory_order_relaxed);
    return NULL;
}

static void test_dc_new_02_seqlock(void) {
    struct dc02_arg a;
    memset(&a, 0, sizeof(a));
#ifdef PRE_FIX_TEST
    atomic_store_explicit(&g_jit.dcache_rx_lo[0], 0x10000000ULL, memory_order_release);
    atomic_store_explicit(&g_jit.dcache_rx_hi[0], 0x10010000ULL, memory_order_release);
#else
    pthread_mutex_lock(&g_jit.compile_lock);
    w62_dcache_rx_publish_locked(0u, 0x10000000ULL, 0x10010000ULL);
    pthread_mutex_unlock(&g_jit.compile_lock);
#endif
    pthread_t tw, tr1, tr2;
    MRE_CHECK(pthread_create(&tw, NULL, dc02_writer, &a) == 0, "DC-NEW-02: create writer");
    MRE_CHECK(pthread_create(&tr1, NULL, dc02_reader, &a) == 0, "DC-NEW-02: create reader1");
    MRE_CHECK(pthread_create(&tr2, NULL, dc02_reader, &a) == 0, "DC-NEW-02: create reader2");
    pthread_join(tw, NULL);
    pthread_join(tr1, NULL);
    pthread_join(tr2, NULL);
    uint64_t torn = atomic_load(&a.torn), samples = atomic_load(&a.samples);
    fprintf(stderr, "INFO DC-NEW-02: samples=%" PRIu64 " torn=%" PRIu64 "\n", samples, torn);
    MRE_CHECK(samples > 0u && torn == 0u, "DC-NEW-02: observed torn (dcache_rx_lo, dcache_rx_hi) pair");
#ifndef PRE_FIX_TEST
    pthread_mutex_lock(&g_jit.compile_lock);
    w62_dcache_rx_publish_locked(0u, 0u, 0u);
    pthread_mutex_unlock(&g_jit.compile_lock);
#endif
}

/* ---- DC-NEW-01 & DC-NEW-03: isolated RAS, entry guard, hit accounting ---- */
static void test_dc_new_01_and_03(const char *dir) {
    MRE_CHECK(w62_jit_init(4U << 20, 1U) == 0, "DC: w62_jit_init");
    w62_jit_game(true);
    w62_jit_dcache_enable(true);

    uint8_t pe_sha[32];
    memset(pe_sha, 0xA5, sizeof(pe_sha));
    aotx_dcache_key_t key;
    MRE_CHECK(aotx_dcache_make_key(pe_sha, W62_JIT_VERSION, W62_JIT_MODE_GAME_FAST,
                                   w62_jit_mode_flags(), &key) == 0, "DC: make_key");
    aotx_dcache_key_set_build_hash(&key, w62_jit_build_hash());

    uint8_t *mod = mmap(NULL, 0x4000u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MRE_CHECK(mod != MAP_FAILED, "DC: mmap guest mod");
    if (mod == MAP_FAILED) return;
    memset(mod, 0x90, 0x4000u);
    uint64_t mbase = (uint64_t)(uintptr_t)mod;

    uint32_t code[4] = { 0xD503201FU, 0xD503201FU, 0xD503201FU, 0xD65F03C0U };
    aotx_dcache_entry_t ent;
    memset(&ent, 0, sizeof(ent));
    ent.rva = 0x100u;
    ent.code_off = 0u;
    ent.code_bytes = sizeof(code);
    ent.x86_bytes = 4u;
    ent.insn_count = 4u;
#ifndef PRE_FIX_TEST
    MRE_CHECK(AOTX_DCACHE_FORMAT_VER == 3U, "DC-NEW-03: format_ver must be 3");
    MRE_CHECK(sizeof(aotx_dcache_entry_t) == 40u, "DC-NEW-03: entry size must be 40");
    ent.guard = 16u;
    ent.reserved = 0u;

    /* Validator rejects non-zero reserved and 0 < guard < insn_count. */
    char bad_path[PATH_MAX];
    MRE_CHECK(snprintf(bad_path, sizeof(bad_path), "%s/bad_guard.aotxdc", dir) < (int)sizeof(bad_path), "bad_path");
    aotx_dcache_entry_t bad_r = ent; bad_r.reserved = 1u;
    MRE_CHECK(aotx_dcache_save_file(bad_path, &key, &bad_r, 1u, NULL, 0u, code, sizeof(code)) == -EINVAL,
              "DC-NEW-03: reserved != 0 must fail -EINVAL");
    aotx_dcache_entry_t bad_g = ent; bad_g.guard = 2u;
    MRE_CHECK(aotx_dcache_save_file(bad_path, &key, &bad_g, 1u, NULL, 0u, code, sizeof(code)) == -EINVAL,
              "DC-NEW-03: 0 < guard < insn_count must fail -EINVAL");
#endif

    MRE_CHECK(aotx_dcache_save(dir, &key, &ent, 1u, NULL, 0u, code, sizeof(code),
                               AOTX_DCACHE_DEFAULT_QUOTA_BYTES) == 0, "DC: save");
    uint32_t loaded_cnt = 0u;
    MRE_CHECK(w62_jit_dcache_load_module(dir, pe_sha, mbase, 0x4000u, &loaded_cnt) == 0 && loaded_cnt == 1u,
              "DC: load_module");

    /* Lookup and acquire MUST NOT increment dcache_hits. */
    w62_jit_reset_tso18_stats();
    const void *rx = NULL;
    uint32_t xb = 0u, ic = 0u, h = 0u;
    MRE_CHECK(w62_jit_dcache_lookup(mbase + 0x100u, &rx, &xb), "DC: lookup");
    struct w62_jit_tso18_stats st;
    w62_jit_get_tso18_stats(&st);
    MRE_CHECK(st.dcache_hits == 0u, "DC-NEW-03: dcache_lookup must NOT increment dcache_hits");

#ifndef PRE_FIX_TEST
    uint32_t gd = 0u;
    MRE_CHECK(w62_jit_dcache_acquire_ex(mbase + 0x100u, &rx, &xb, &ic, &gd, &h) && gd == 16u && ic == 4u,
              "DC-NEW-03: acquire_ex returns exact guard=16, insns=4");
#else
    MRE_CHECK(w62_jit_dcache_acquire(mbase + 0x100u, &rx, &xb, &ic, &h), "DC: acquire");
#endif
    w62_jit_dcache_release(h);
    w62_jit_get_tso18_stats(&st);
    MRE_CHECK(st.dcache_hits == 0u, "DC-NEW-03: dcache_acquire without exec must NOT increment dcache_hits");

    /* DC-NEW-03: rem_steps < guard (8 < 16) must miss without hitting dcache! */
    struct aotx_thread_context ctx;
    struct w62_jit_thread_state ts;
    memset(&ctx, 0, sizeof(ctx));
    w62_jit_thread_init(&ts);
    {
        uint32_t bi = atomic_load_explicit(&g_jit.active_bank, memory_order_acquire);
        ts.l1_inval_epoch = atomic_load_explicit(&g_jit.inval_epoch, memory_order_acquire);
        ts.ras_generation = atomic_load_explicit(&ras_epoch, memory_order_acquire);
        ts.asm_l1_bank_idx = bi;
        ts.asm_l1_bank_epoch = atomic_load_explicit(&g_jit.banks[bi].epoch, memory_order_acquire);
        ts.asm_l1_ec_bitmap = 0u;
        ts.asm_l1_stop = 0u;
        ts.asm_l1_module_epoch = 1u;
    }
    ts.ras.head = 1u;
    ts.ras.slots[0][0] = 0x11223344ULL;
    ts.ras.slots[0][1] = 0xCAFEBABEULL;
    uint64_t rip = mbase + 0x100u, steps = 0u, fva = 0u;
    w62_jit_reset_tso18_stats();
    int rc_short = w62_jit_try_exec(&ctx, &ts, 0, &rip, mbase, mbase + 0x4000u, 0, 0,
                                    8u, &steps, &fva, noop_step_cb, NULL);
    w62_jit_get_tso18_stats(&st);
    MRE_CHECK(rc_short == W62_JIT_RC_MISS && st.dcache_hits == 0u,
              "DC-NEW-03: rem_steps < guard must NOT hit dcache");

    /* DC-NEW-01: direct check of dcache exec_io helper & ts->ras preservation. */
#ifndef PRE_FIX_TEST
    struct w62_ras dc_ras;
    struct w62_jit_exec_io io;
    w62_dcache_init_exec_io(&io, &dc_ras, &ctx, mbase + 0x100u, 16u, 4u, 7u, 0u, ts.ic);
    MRE_CHECK(io.ras == &dc_ras && io.ras != &ts.ras && io.ras->head == 0u,
              "DC-NEW-01: dcache exec_io must use isolated zeroed RAS");
    MRE_CHECK(io.budget == 16u && io.l1 == NULL,
              "DC-NEW-03: dcache exec_io budget must be max(guard, insns)");
#endif

    /* Successful execution (rem_steps >= guard) hits once and leaves ts->ras untouched. */
    w62_jit_reset_tso18_stats();
    rip = mbase + 0x100u;
    steps = 0u;
    int rc_ok = w62_jit_try_exec(&ctx, &ts, 0, &rip, mbase, mbase + 0x4000u, 0, 0,
                                 32u, &steps, &fva, noop_step_cb, NULL);
    w62_jit_get_tso18_stats(&st);
    MRE_CHECK(rc_ok == W62_JIT_RC_OK && st.dcache_hits == 1u,
              "DC-NEW-03: successful dcache exec increments dcache_hits once");
    MRE_CHECK(ts.ras.head == 1u && ts.ras.slots[0][0] == 0x11223344ULL &&
              ts.ras.slots[0][1] == 0xCAFEBABEULL,
              "DC-NEW-01: dcache exec must preserve persistent ts->ras");

    /* Also test dcache_exec_io guard fallback when guard==0 and loop budget exit => 0 hits. */
#ifndef PRE_FIX_TEST
    w62_dcache_init_exec_io(&io, &dc_ras, &ctx, mbase + 0x100u, 0u, 4u, 7u, 0u, ts.ic);
    MRE_CHECK(io.budget == 4u, "DC-NEW-03: guard==0 falls back to insns");
#endif

    w62_jit_dcache_detach_all();
    munmap(mod, 0x4000u);
    w62_jit_shutdown();
}

/* ---- JIT-02-HOIST-BYPASS ---- */
static void test_jit02_hoist_bypass(void) {
    struct jbuf jb;
    uint32_t gl = 0, de = 0;
    uint8_t sl = 0, ne = 0;
    struct jexit_rec ex[2];
    struct w62_jit_host_memop ho[W62_JIT_MAX_INSNS];
    w62_jit_game(true);
    w62_jit_multiblock(true);

    /* (a) forward JZ from k < loop_head_idx targeting loop_head_idx (movaps xmm1, [rip+0x40]) */
    const uint8_t c_to_head[] = {
        0x48, 0x85, 0xD2,                         /* 0: test rdx, rdx */
        0x74, 0x04,                               /* 3: jz +4 -> 9 (loop_head_idx=3) */
        0x48, 0x83, 0xC0, 0x01,                   /* 5: add rax, 1 */
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00, /* 9: movaps xmm1, [rip+0x40] */
        0x48, 0xFF, 0xC9,                         /* 16: dec rcx */
        0x75, 0xF4                                /* 19: jnz -12 -> 9 */
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_to_head, sizeof(c_to_head),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02-HOIST-BYPASS(a): forward JZ to loop_head must forbid hoist");

    /* (b) forward JZ from k < loop_head_idx targeting loop_head_idx+1 (dec rcx at offset 16) */
    const uint8_t c_to_next[] = {
        0x48, 0x85, 0xD2,                         /* 0: test rdx, rdx */
        0x74, 0x0B,                               /* 3: jz +11 -> 16 (loop_head_idx+1=4) */
        0x48, 0x83, 0xC0, 0x01,                   /* 5: add rax, 1 */
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00, /* 9: movaps xmm1, [rip+0x40] */
        0x48, 0xFF, 0xC9,                         /* 16: dec rcx */
        0x75, 0xF4                                /* 19: jnz -12 -> 9 */
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_to_next, sizeof(c_to_next),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02-HOIST-BYPASS(b): forward JZ to loop_head+1 must forbid hoist");

    /* (c) positive control: clean unconditional loop still hoists */
    const uint8_t c_clean[] = {
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00, /* 0: movaps xmm1, [rip+0x40] */
        0x48, 0xFF, 0xC9,                         /* 7: dec rcx */
        0x75, 0xF4                                /* 10: jnz -12 -> 0 */
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_clean, sizeof(c_clean),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 1u, "JIT-02(c): clean loop should still hoist");
}

/* ---- EC-05: stack_tso_off gating ---- */
static void test_ec05_stack_tso_off(void) {
    struct xrm m_rsp = { .is_mem = 1, .has_base = 1, .base_reg = 4, .disp = -8 };
    struct jmem jm;
    struct jbuf jb;

    /* Strict mode with AOTX_STACK_TSO_OFF=1 must STILL keep stack_tso_off=false & full TSO! */
    setenv("AOTX_STACK_TSO_OFF", "1", 1);
    w62_jit_game(false);
    MRE_CHECK(w62_jit_init(4U << 20, 1U) == 0, "EC-05: init strict");
    MRE_CHECK(!atomic_load(&stack_tso_off), "EC-05: Strict mode must force stack_tso_off=0");
    memset(&jb, 0, sizeof(jb));
    jb.game = false; jb.has_lrcpc = 1; jb.has_ilrcpc = 1;
    em_addr_tso(&jb, &m_rsp, 0x10004, &jm);
    MRE_CHECK(!jm.stack, "EC-05: Strict [rsp-8] must NOT elide TSO");
    em_load_m(&jb, 0, 8, jm);
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xD95F8080U, "EC-05: Strict [rsp-8] must emit LDAPUR");
    memset(&jb, 0, sizeof(jb));
    jb.game = false; jb.has_lrcpc = 1; jb.has_ilrcpc = 1;
    em_stack_store(&jb, 0);
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xD91F8080U, "EC-05: Strict em_stack_store must emit STLUR");
    w62_jit_shutdown();
    unsetenv("AOTX_STACK_TSO_OFF");

    /* Game Fast default (env unset): stack_tso_off=1 => elided RSP barriers. */
    w62_jit_game(true);
    MRE_CHECK(w62_jit_init(4U << 20, 1U) == 0, "EC-05: init fast default");
    MRE_CHECK(atomic_load(&stack_tso_off), "EC-05: Game Fast default must enable stack_tso_off=1");
    memset(&jb, 0, sizeof(jb));
    jb.game = true; jb.has_lrcpc = 1; jb.has_ilrcpc = 1;
    em_addr_tso(&jb, &m_rsp, 0x10004, &jm);
    MRE_CHECK(jm.stack, "EC-05: Game Fast default [rsp-8] elides TSO");
    em_load_m(&jb, 0, 8, jm);
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xF85F8080U, "EC-05: Game Fast default [rsp-8] emits LDUR");
    w62_jit_shutdown();

    /* Game Fast with manual override AOTX_STACK_TSO_OFF=0 => full TSO barriers on RSP. */
    setenv("AOTX_STACK_TSO_OFF", "0", 1);
    w62_jit_game(true);
    MRE_CHECK(w62_jit_init(4U << 20, 1U) == 0, "EC-05: init fast override 0");
    MRE_CHECK(!atomic_load(&stack_tso_off), "EC-05: AOTX_STACK_TSO_OFF=0 must disable stack_tso_off");
    memset(&jb, 0, sizeof(jb));
    jb.game = true; jb.has_lrcpc = 1; jb.has_ilrcpc = 1;
    em_addr_tso(&jb, &m_rsp, 0x10004, &jm);
    MRE_CHECK(!jm.stack, "EC-05: Game Fast override=0 [rsp-8] must NOT elide TSO");
    em_load_m(&jb, 0, 8, jm);
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xD95F8080U, "EC-05: Game Fast override=0 [rsp-8] emits LDAPUR");
    memset(&jb, 0, sizeof(jb));
    jb.game = true; jb.has_lrcpc = 1; jb.has_ilrcpc = 1;
    em_stack_store(&jb, 0);
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xD91F8080U, "EC-05: Game Fast override=0 em_stack_store emits STLUR");
    w62_jit_shutdown();
    unsetenv("AOTX_STACK_TSO_OFF");
}

/* ---- OS-04-VOL-MODSIZE-ZERO ---- */
static void test_os04_vol_modsize_zero(void) {
    MRE_CHECK(w62_jit_set_volatile_meta(0x400000ULL, 0ULL, NULL, 0u, NULL, 0u) == -EINVAL,
              "OS-04: module_size==0 must return -EINVAL");
    pthread_rwlock_wrlock(&g_jit.vol_lock);
    memset(&g_jit.vol_mods[0], 0, sizeof(g_jit.vol_mods[0]));
    g_jit.vol_mods[0].active = 1;
    g_jit.vol_mods[0].module_base = 0x400000ULL;
    g_jit.vol_mods[0].module_size = 0ULL;
    pthread_rwlock_unlock(&g_jit.vol_lock);

    const struct w62_jit_vol_mod *found = NULL;
    pthread_rwlock_rdlock(&g_jit.vol_lock);
    bool hit = w62_jit_vol_find_mod_rdlocked(0x900000ULL, &found);
    pthread_rwlock_unlock(&g_jit.vol_lock);
    MRE_CHECK(!hit && found == NULL, "OS-04: vol_find_mod must ignore module_size==0");
    w62_jit_clear_volatile_meta(0ULL);
}

/* ---- EC-14: ADPF TID deduplication ---- */
static void test_ec14_adpf_dedup(void) {
    aotx_adpf_t adpf;
    int32_t dup_tids[] = { 42, -5, 7, 42, 0, 99, 7, 42 };
    g_mock_create_cnt = 0;
    MRE_CHECK(aotx_adpf_init(&adpf, 16666667LL, dup_tids, 8u) == 0, "EC-14: adpf_init");
    MRE_CHECK(g_mock_create_cnt == 3u && g_mock_create_tids[0] == 7 &&
              g_mock_create_tids[1] == 42 && g_mock_create_tids[2] == 99,
              "EC-14: adpf_init must deduplicate TIDs");
    g_mock_set_calls = 0;
    g_mock_set_cnt = 0;
    MRE_CHECK(aotx_adpf_set_threads(&adpf, dup_tids, 8u) == 0, "EC-14: set_threads");
    MRE_CHECK(g_mock_set_calls == 1 && g_mock_set_cnt == 3u && g_mock_set_tids[0] == 7 &&
              g_mock_set_tids[1] == 42 && g_mock_set_tids[2] == 99,
              "EC-14: set_threads must deduplicate TIDs");
    aotx_adpf_close(&adpf);
}

int main(void) {
    char dir[PATH_MAX];
    MRE_CHECK(snprintf(dir, sizeof(dir), "/tmp/aotx_fix_pre_device_jit_%d", (int)getpid()) < (int)sizeof(dir), "dir");
    rm_dir_basic(dir);
    MRE_CHECK(aotx_dcache_ensure_dir(dir) == 0, "ensure_dir");

    test_dc_new_02_seqlock();
    test_dc_new_01_and_03(dir);
    test_jit02_hoist_bypass();
    test_ec05_stack_tso_off();
    test_os04_vol_modsize_zero();
    test_ec14_adpf_dedup();

    rm_dir_basic(dir);
    if (g_fails) {
        fprintf(stderr, "FAIL fix_pre_device_jit: %d failures\n", g_fails);
        return 1;
    }
    printf("PASS fix_pre_device_jit: all checks ok\n");
    return 0;
}
