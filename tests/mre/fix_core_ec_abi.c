/* Regression MRE for FIX-CORE-ABI (fix-ec-plat):
 *   EC-06: ARM64 FPCR/FPSR <-> x64 MXCSR translation helpers
 *   EC-07: ARM64EC entry call_x4 == call_sp for both 8B- and 16B-aligned guest_rsp
 *   EC-11: Acquire-load on SuspendDoorbell (race-free under TSan)
 *   EC-12: Bounds/alignment guard on target_ec_va before reading target - 4
 *   EC-14: ADPF TID filtering, aotx_adpf_set_threads, atomic target_ns
 *   OS-03: em_x8732 keeps FCW.RC guard whenever !b->game (i386 / Strict)
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../../crates/runtime-core/native/w7_1_platform.h"

/* ---- Mock libandroid.so via --wrap=dlopen/dlsym/dlclose ---- */
static void *g_fake_lib = (void *)(uintptr_t)0xdead0001u;
static void *g_fake_mgr = (void *)(uintptr_t)0xdead0002u;
static void *g_fake_ses = (void *)(uintptr_t)0xdead0003u;
static int g_mock_has_set_threads = 1;
static int g_mock_set_threads_rc = 0;
static int32_t g_cap_create_tids[128];
static size_t g_cap_create_cnt = 0;
static int64_t g_cap_create_target = 0;
static int32_t g_cap_set_tids[128];
static size_t g_cap_set_cnt = 0;
static int g_cap_set_calls = 0;
static int g_cap_update_calls = 0;

static struct APerformanceHintManager *mock_get_manager(void) {
    return (struct APerformanceHintManager *)g_fake_mgr;
}
static struct APerformanceHintSession *mock_create_session(
    struct APerformanceHintManager *m, const int32_t *tids, size_t cnt, int64_t tgt) {
    (void)m;
    g_cap_create_cnt = cnt;
    g_cap_create_target = tgt;
    for (size_t i = 0; i < cnt && i < 128; ++i) g_cap_create_tids[i] = tids[i];
    return (struct APerformanceHintSession *)g_fake_ses;
}
static int mock_update_target(struct APerformanceHintSession *s, int64_t tgt) {
    (void)s; (void)tgt;
    g_cap_update_calls++;
    return 0;
}
static int mock_report_actual(struct APerformanceHintSession *s, int64_t act) {
    (void)s; (void)act;
    return 0;
}
static void mock_close_session(struct APerformanceHintSession *s) { (void)s; }
static int mock_set_threads(struct APerformanceHintSession *s, const int32_t *tids, size_t cnt) {
    (void)s;
    g_cap_set_calls++;
    g_cap_set_cnt = cnt;
    for (size_t i = 0; i < cnt && i < 128; ++i) g_cap_set_tids[i] = tids[i];
    return g_mock_set_threads_rc;
}

void *aotx_mre_dlopen(const char *name, int flags) {
    if (name && strcmp(name, "libandroid.so") == 0) return g_fake_lib;
    return dlopen(name, flags);
}
void *aotx_mre_dlsym(void *h, const char *sym) {
    if (h == g_fake_lib && sym) {
        if (strcmp(sym, "APerformanceHint_getManager") == 0) return (void *)mock_get_manager;
        if (strcmp(sym, "APerformanceHint_createSession") == 0) return (void *)mock_create_session;
        if (strcmp(sym, "APerformanceHint_updateTargetWorkDuration") == 0) return (void *)mock_update_target;
        if (strcmp(sym, "APerformanceHint_reportActualWorkDuration") == 0) return (void *)mock_report_actual;
        if (strcmp(sym, "APerformanceHint_closeSession") == 0) return (void *)mock_close_session;
        if (strcmp(sym, "APerformanceHint_setThreads") == 0)
            return g_mock_has_set_threads ? (void *)mock_set_threads : NULL;
        if (strcmp(sym, "APerformanceHint_reportActualWorkDuration2") == 0) return NULL;
    }
    return dlsym(h, sym);
}
int aotx_mre_dlclose(void *h) {
    if (h == g_fake_lib) return 0;
    return dlclose(h);
}

/* ---- Minimal stub harness for real w10_fp_jit.h (OS-03) ---- */
#include "../../crates/runtime-core/native/w10_fp.h"
#define W62_FP32_OFFSET 832u
#define JR_CTX 28
#define JR_CUR_RIP 22
#define JR_NEXT 23
#define JR_L0 0
#define JR_ZR 31
#define JR_T1 17
struct jbuf {
    bool game, i386;
    uint32_t words[256];
    uint32_t len;
    int err;
};
struct xcur { const uint8_t *p; size_t pos, len; uint64_t rip; };
struct xrm { unsigned is_mem, reg, rm; };
struct jmem { int dummy; };
struct jexit_rec { uint64_t target; };
static inline void jb_emit(struct jbuf *b, uint32_t w) { if (b->len < 256) b->words[b->len++] = w; }
static inline void jb_patch19(struct jbuf *b, unsigned idx, unsigned delta) { (void)b; (void)idx; (void)delta; }
static inline int xc_u8(struct xcur *c, uint8_t *out) {
    if (c->pos >= c->len) return -1;
    *out = c->p[c->pos++];
    return 0;
}
static inline uint64_t xc_rip(const struct xcur *c) { return c->rip + c->pos; }
static inline int xdec_rm(struct xcur *c, unsigned bits, unsigned seg, struct xrm *m) {
    (void)bits; (void)seg;
    uint8_t modrm = 0;
    if (xc_u8(c, &modrm)) return -1;
    m->is_mem = ((modrm >> 6) & 3u) != 3u;
    m->reg = (modrm >> 3) & 7u;
    m->rm = modrm & 7u;
    return 0;
}
static inline void em_imm64(struct jbuf *b, unsigned r, uint64_t v) { (void)b; (void)r; (void)v; }
static inline void em_movr(struct jbuf *b, int is64, unsigned d, unsigned s) { (void)b; (void)is64; (void)d; (void)s; }
static inline void em_wr16(struct jbuf *b, unsigned d, unsigned s) { (void)b; (void)d; (void)s; }
static inline void em_cur_rip(struct jbuf *b, uint64_t off) { (void)b; (void)off; }
static inline void em_addr_tso(struct jbuf *b, const struct xrm *m, uint64_t rip, struct jmem *jm) {
    (void)b; (void)m; (void)rip; (void)jm;
}
static inline void em_load_m(struct jbuf *b, unsigned r, unsigned bytes, struct jmem jm) {
    (void)b; (void)r; (void)bytes; (void)jm;
}
static inline void em_store_m(struct jbuf *b, unsigned r, unsigned bytes, struct jmem jm) {
    (void)b; (void)r; (void)bytes; (void)jm;
}
static inline void em_exit_chain(struct jbuf *b, uint64_t rip, struct jexit_rec exits[2], uint8_t *nx) {
    (void)b; (void)rip; (void)exits; (void)nx;
}
static inline void em_dispatch(struct jbuf *b, bool ret) { (void)b; (void)ret; }
#include "../../crates/runtime-core/native/w10_fp_jit.h"

/* ---- Host test inclusion of real w6_2_aotx64ec_dll.c ---- */
#ifndef PREFIX_NO_EC_HELPERS
#define W62_DLL_HOST_TEST 1
#include "../../crates/runtime-core/native/w6_2_aotx64ec_dll.c"
static uint8_t g_mock_teb[0x1800];
uint8_t *w62_test_teb(void) { return g_mock_teb; }
NTSTATUS LdrGetDllHandle(const WCHAR *a, ULONG *b, const W62_UNICODE_STRING *c, HMODULE *out) {
    (void)a; (void)b; (void)c; *out = (HMODULE)0x1; return AOTX_NTSTATUS_SUCCESS;
}
void *RtlFindExportedRoutineByName(HMODULE m, const char *n) { (void)m; (void)n; return NULL; }
NTSTATUS LdrDisableThreadCalloutsForDll(HMODULE m) { (void)m; return AOTX_NTSTATUS_SUCCESS; }
NTSTATUS NtQueryVirtualMemory(HANDLE h, const void *b, ULONG c, void *o, SIZE_T s, SIZE_T *r) {
    (void)h; (void)b; (void)c; (void)o; (void)s; (void)r; return AOTX_NTSTATUS_UNSUCCESSFUL;
}
NTSTATUS NtAllocateVirtualMemory(HANDLE h, void **b, ULONG_PTR z, SIZE_T *s, ULONG t, ULONG p) {
    (void)h; (void)b; (void)z; (void)s; (void)t; (void)p; return AOTX_NTSTATUS_NO_MEMORY;
}
NTSTATUS NtProtectVirtualMemory(HANDLE h, void **b, SIZE_T *s, ULONG p, ULONG *o) {
    (void)h; (void)b; (void)s; (void)p; (void)o; return AOTX_NTSTATUS_ACCESS_DENIED;
}
NTSTATUS NtFreeVirtualMemory(HANDLE h, void **b, SIZE_T *s, ULONG t) {
    (void)h; (void)b; (void)s; (void)t; return AOTX_NTSTATUS_SUCCESS;
}
NTSTATUS NtContinue(struct aotx_w62_win64_ctx *c, BOOLEAN a) { (void)c; (void)a; return AOTX_NTSTATUS_SUCCESS; }
NTSTATUS NtRaiseException(W62_EXCEPTION_RECORD *r, struct aotx_w62_win64_ctx *c, BOOL f) {
    (void)r; (void)c; (void)f; return AOTX_NTSTATUS_SUCCESS;
}
NTSTATUS NtTerminateProcess(HANDLE h, NTSTATUS s) { (void)h; return s; }
NTSTATUS w62_test_unix_call(uint64_t h, uint32_t c, void *a) {
    (void)h; (void)c; (void)a; return AOTX_NTSTATUS_SUCCESS;
}
#endif

static int g_fails = 0;
#define EXPECT(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); g_fails++; } \
} while (0)

/* ---- EC-14 TSan concurrent target_ns reader/writer ---- */
struct adpf_race_ctx {
    aotx_adpf_t adpf;
    _Atomic int stop;
    int64_t bad;
};
static void *adpf_reader_thread(void *arg) {
    struct adpf_race_ctx *rc = (struct adpf_race_ctx *)arg;
    while (!atomic_load_explicit(&rc->stop, memory_order_acquire)) {
        int64_t v = __atomic_load_n(&rc->adpf.target_ns, __ATOMIC_RELAXED);
        if (v != 16666667LL && v != 8333333LL) rc->bad++;
    }
    return NULL;
}

static void test_ec14_adpf(void) {
    int32_t self_tid = (int32_t)syscall(SYS_gettid);
    aotx_adpf_t adpf;

    /* Mixed invalid + valid TIDs */
    g_mock_has_set_threads = 1;
    g_mock_set_threads_rc = 0;
    g_cap_create_cnt = 0;
    int32_t mixed[] = {0, -7, 42, -1, 99};
    EXPECT(aotx_adpf_init(&adpf, 16666667LL, mixed, 5) == 0, "adpf_init mixed rc");
    EXPECT(adpf.session_active, "adpf_init mixed active");
    EXPECT(g_cap_create_cnt == 2 && g_cap_create_tids[0] == 42 && g_cap_create_tids[1] == 99,
           "EC-14: adpf_init must filter tids[i] <= 0");
    EXPECT(g_cap_create_target == 16666667LL, "EC-14: adpf_init passes target_ns");
    aotx_adpf_close(&adpf);

    /* All invalid TIDs -> fall back to self_tid */
    g_cap_create_cnt = 0;
    int32_t bad[] = {0, -1, INT32_MIN};
    EXPECT(aotx_adpf_init(&adpf, 16666667LL, bad, 3) == 0, "adpf_init all-bad rc");
    EXPECT(g_cap_create_cnt == 1 && g_cap_create_tids[0] == self_tid,
           "EC-14: adpf_init must fall back to self_tid when all tids <= 0");
    aotx_adpf_close(&adpf);

#ifndef PREFIX_NO_SET_THREADS
    /* aotx_adpf_set_threads filtering & error handling */
    int32_t good[] = {11, -3, 22, 0};
    EXPECT(aotx_adpf_init(&adpf, 16666667LL, NULL, 0) == 0, "adpf_init default");
    EXPECT(aotx_adpf_set_threads(NULL, good, 4) == -EINVAL, "set_threads NULL adpf");
    EXPECT(aotx_adpf_set_threads(&adpf, NULL, 4) == -EINVAL, "set_threads NULL tids");
    EXPECT(aotx_adpf_set_threads(&adpf, good, 0) == -EINVAL, "set_threads empty");
    EXPECT(aotx_adpf_set_threads(&adpf, bad, 3) == -EINVAL, "set_threads all invalid");
    g_cap_set_calls = 0;
    EXPECT(aotx_adpf_set_threads(&adpf, good, 4) == 0, "set_threads filtered ok");
    EXPECT(g_cap_set_calls == 1 && g_cap_set_cnt == 2 &&
           g_cap_set_tids[0] == 11 && g_cap_set_tids[1] == 22,
           "EC-14: set_threads must filter tids[i] <= 0");
    g_mock_set_threads_rc = EPIPE;
    EXPECT(aotx_adpf_set_threads(&adpf, good, 4) == -EPIPE, "set_threads negates positive errno");
    g_mock_set_threads_rc = 0;
    aotx_adpf_close(&adpf);

    /* Missing API 35 symbol -> -ENOSYS when session is active */
    g_mock_has_set_threads = 0;
    EXPECT(aotx_adpf_init(&adpf, 16666667LL, NULL, 0) == 0, "adpf_init no api35");
    EXPECT(aotx_adpf_set_threads(&adpf, good, 4) == -ENOSYS, "set_threads -ENOSYS when symbol missing");
    aotx_adpf_close(&adpf);
    g_mock_has_set_threads = 1;

    /* Large tid_count (>64) heap path, leak-free under LSan */
    int32_t big[80];
    for (int i = 0; i < 80; ++i) big[i] = (i & 1) ? (100 + i) : -i;
    EXPECT(aotx_adpf_init(&adpf, 16666667LL, big, 80) == 0, "adpf_init big");
    EXPECT(g_cap_create_cnt == 40 && g_cap_create_tids[0] == 101 && g_cap_create_tids[39] == 179,
           "adpf_init big filtered");
    g_cap_set_calls = 0;
    EXPECT(aotx_adpf_set_threads(&adpf, big, 80) == 0, "set_threads big");
    EXPECT(g_cap_set_calls == 1 && g_cap_set_cnt == 40, "set_threads big filtered");
    aotx_adpf_close(&adpf);
#endif

    /* TSan race check on target_ns */
    struct adpf_race_ctx rc;
    memset(&rc, 0, sizeof(rc));
    atomic_init(&rc.stop, 0);
    EXPECT(aotx_adpf_init(&rc.adpf, 16666667LL, &self_tid, 1) == 0, "adpf_init race");
    pthread_t th;
    EXPECT(pthread_create(&th, NULL, adpf_reader_thread, &rc) == 0, "pthread_create race");
    for (int i = 0; i < 50000; ++i) {
        (void)aotx_adpf_update_target(&rc.adpf, (i & 1) ? 8333333LL : 16666667LL);
    }
    atomic_store_explicit(&rc.stop, 1, memory_order_release);
    pthread_join(th, NULL);
    EXPECT(rc.bad == 0, "adpf target_ns torn read");
    EXPECT(g_cap_update_calls == 50000, "adpf_update_target invoked");
    aotx_adpf_close(&rc.adpf);
}

static void test_os03_x87_guard(void) {
    (void)em_mm32;
    /* Encode FISTP DWORD PTR [eax] (DB 18) with no80bits=true and game=false (i386/Strict). */
    const uint8_t modrm[] = {0x18u};
    struct xcur xc = {.p = modrm, .pos = 0, .len = sizeof(modrm), .rip = 0x401000u};
    struct jbuf jb;
    memset(&jb, 0, sizeof(jb));
    jb.game = false;
    jb.i386 = true;
    struct jexit_rec exits[2];
    memset(exits, 0, sizeof(exits));
    uint8_t nx = 0;

    w10_fp_jit_no80bits(true);
    atomic_store_explicit(&g_w10_fp_no80bits_elided, 0u, memory_order_relaxed);
    int rc = em_x8732(&jb, &xc, 0xdbu, 0u, 0x401000u, exits, &nx);
    EXPECT(rc == 2, "em_x8732 FISTP emitted");
    int found_guard = 0;
    for (uint32_t i = 0; i < jb.len; ++i) {
        if (jb.words[i] == 0x7216061fu) found_guard = 1;
    }
    EXPECT(found_guard, "OS-03: em_x8732 must emit FCW.RC guard (tst w16,#0xc00) when !b->game");
    EXPECT(w10_fp_jit_no80bits_elided() == 0u, "OS-03: elided counter must remain 0 when !b->game");
}

#ifndef PREFIX_NO_EC_HELPERS
struct db_race_ctx {
    uint32_t doorbell;
    _Atomic int stop;
    uint32_t saw_one;
};
static void *db_writer_thread(void *arg) {
    struct db_race_ctx *dc = (struct db_race_ctx *)arg;
    for (uint32_t i = 0; i < 100000u; ++i) {
        __atomic_store_n(&dc->doorbell, i & 1u, __ATOMIC_RELEASE);
    }
    atomic_store_explicit(&dc->stop, 1, memory_order_release);
    return NULL;
}

static void test_ec_dll_helpers(void) {
    /* EC-06: default FPCR=0, FPSR=0 -> MXCSR=0x1f80 */
    EXPECT(w62_fpcr_fpsr_to_mxcsr(0ULL, 0ULL) == 0x1f80u, "EC-06: default 0x1f80");

    /* EC-06: all 4 rounding modes bidirectional */
    static const struct { uint64_t rmode; uint32_t rc; } rmap[4] = {
        {0ULL, 0u}, /* RN */
        {1ULL, 2u}, /* RP (+inf) */
        {2ULL, 1u}, /* RM (-inf) */
        {3ULL, 3u}, /* RZ (zero) */
    };
    for (int i = 0; i < 4; ++i) {
        uint64_t fpcr_in = rmap[i].rmode << 22;
        uint32_t mx = w62_fpcr_fpsr_to_mxcsr(fpcr_in, 0ULL);
        EXPECT(mx == (0x1f80u | (rmap[i].rc << 13)), "EC-06: FPCR RMode -> MXCSR RC");
        uint64_t fpcr_out = w62_mxcsr_to_fpcr(mx, 1ULL << 25 /* DN preserved */);
        EXPECT(fpcr_out == (fpcr_in | (1ULL << 25)), "EC-06: MXCSR RC -> FPCR RMode preserving DN");
    }

    /* EC-06: FZ[24] <-> FTZ[15]|DAZ[6] */
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL << 24, 0ULL) == (0x1f80u | 0x8040u), "EC-06: FZ -> FTZ|DAZ");
    EXPECT(w62_mxcsr_to_fpcr(0x1f80u | (1u << 15), 0ULL) == (1ULL << 24), "EC-06: FTZ -> FZ");
    EXPECT(w62_mxcsr_to_fpcr(0x1f80u | (1u << 6), 0ULL) == (1ULL << 24), "EC-06: DAZ -> FZ");
    EXPECT(w62_mxcsr_to_fpcr(0x1f80u, 1ULL << 24) == 0ULL, "EC-06: clear FZ when FTZ=DAZ=0");

    /* EC-06: trap enables never set by MXCSR->FPCR; FPCR traps map to MXCSR masks */
    uint64_t all_traps = (1ULL<<8)|(1ULL<<9)|(1ULL<<10)|(1ULL<<11)|(1ULL<<12)|(1ULL<<15);
    EXPECT(w62_fpcr_fpsr_to_mxcsr(all_traps, 0ULL) == 0x0000u, "EC-06: all traps enabled -> all masks 0");
    EXPECT(w62_mxcsr_to_fpcr(0x0000u, 0ULL) == 0ULL, "EC-06: MXCSR unmasked must NOT enable FPCR traps");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<8, 0ULL) == (0x1f80u & ~(1u<<7)), "EC-06: IOE->!IM");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<15, 0ULL) == (0x1f80u & ~(1u<<8)), "EC-06: IDE->!DM");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<9, 0ULL) == (0x1f80u & ~(1u<<9)), "EC-06: DZE->!ZM");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<10, 0ULL) == (0x1f80u & ~(1u<<10)), "EC-06: OFE->!OM");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<11, 0ULL) == (0x1f80u & ~(1u<<11)), "EC-06: UFE->!UM");
    EXPECT(w62_fpcr_fpsr_to_mxcsr(1ULL<<12, 0ULL) == (0x1f80u & ~(1u<<12)), "EC-06: IXE->!PM");

    /* EC-06: FPSR sticky bits <-> MXCSR sticky bits, preserving QC[27] */
    uint64_t fpsr_all = 0x9fULL;
    uint32_t mx_all = w62_fpcr_fpsr_to_mxcsr(0ULL, fpsr_all | (1ULL << 27));
    EXPECT(mx_all == (0x1f80u | 0x3fu), "EC-06: FPSR all sticky -> MXCSR 0x3f");
    EXPECT(w62_mxcsr_to_fpsr(0x3fu, 1ULL << 27) == (fpsr_all | (1ULL << 27)), "EC-06: MXCSR sticky -> FPSR preserving QC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<0, 0ULL) == (1ULL<<0), "EC-06: IE->IOC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<1, 0ULL) == (1ULL<<7), "EC-06: DE->IDC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<2, 0ULL) == (1ULL<<1), "EC-06: ZE->DZC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<3, 0ULL) == (1ULL<<2), "EC-06: OE->OFC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<4, 0ULL) == (1ULL<<3), "EC-06: UE->UFC");
    EXPECT(w62_mxcsr_to_fpsr(1u<<5, 0ULL) == (1ULL<<4), "EC-06: PE->IXC");

    /* EC-07: call_x4 == call_sp for both 8B- and 16B-aligned guest_rsp */
    uint64_t ret_slot = 0x140001234ULL;
    uint64_t fake_stack[4] = {0, ret_slot, 0xaaaa, 0xbbbb};
    uint64_t rsp_8 = (uint64_t)(uintptr_t)&fake_stack[1];
    uint64_t rsp_16 = (uint64_t)(uintptr_t)&fake_stack[0];
    if (rsp_16 & 8ULL) { rsp_8 = (uint64_t)(uintptr_t)&fake_stack[2]; rsp_16 = (uint64_t)(uintptr_t)&fake_stack[1]; }
    EXPECT((rsp_8 & 8ULL) == 8ULL && (rsp_16 & 8ULL) == 0ULL, "test stack alignment setup");
    uint64_t sp = 0, x4 = 0, lr = 0;
    *(uint64_t *)(uintptr_t)rsp_8 = ret_slot;
    w62_ec_calc_entry_frame(rsp_8, 0x77770000ULL, &sp, &x4, &lr);
    EXPECT(sp == rsp_8 + 8ULL && x4 == sp && lr == ret_slot, "EC-07: 8B-aligned rsp frame");
    w62_ec_calc_entry_frame(rsp_16, 0x77770000ULL, &sp, &x4, &lr);
    EXPECT(sp == rsp_16 && x4 == rsp_16 && lr == 0x77770000ULL, "EC-07: 16B-aligned rsp frame (no +8 shift)");

    /* EC-11: acquire load race test under TSan */
    struct db_race_ctx dc = {.doorbell = 0, .saw_one = 0};
    atomic_init(&dc.stop, 0);
    pthread_t wt;
    EXPECT(pthread_create(&wt, NULL, db_writer_thread, &dc) == 0, "db writer create");
    while (!atomic_load_explicit(&dc.stop, memory_order_acquire)) {
        if (w62_ec_read_doorbell(&dc.doorbell)) dc.saw_one++;
    }
    pthread_join(wt, NULL);
    EXPECT(w62_ec_read_doorbell(NULL) == 0u, "EC-11: NULL doorbell returns 0");

    /* EC-12: target_ec_va bounds and 4B alignment guard */
    EXPECT(!w62_ec_target_safe(0ULL), "EC-12: reject NULL");
    EXPECT(!w62_ec_target_safe(3ULL), "EC-12: reject < 4");
    EXPECT(!w62_ec_target_safe(0x1000ULL), "EC-12: reject low page");
    EXPECT(!w62_ec_target_safe(0xfffcULL), "EC-12: reject 0xfffc");
    EXPECT(!w62_ec_target_safe(0x10002ULL), "EC-12: reject misaligned");
    EXPECT(!w62_ec_target_safe(0x0000800000000000ULL), "EC-12: reject >= 2^47");
    EXPECT(!w62_ec_target_safe(0xfffffffffffff000ULL), "EC-12: reject kernel VA");
    EXPECT(w62_ec_target_safe(0x10000ULL), "EC-12: accept 0x10000");
    EXPECT(w62_ec_target_safe(0x10004ULL), "EC-12: accept 0x10004");
    EXPECT(w62_ec_target_safe(0x00007ffffffffffcULL), "EC-12: accept max aligned user VA");
}
#endif

int main(void) {
    test_ec14_adpf();
    test_os03_x87_guard();
#ifndef PREFIX_NO_EC_HELPERS
    test_ec_dll_helpers();
#endif
    if (g_fails) {
        fprintf(stderr, "fix_core_ec_abi: %d failure(s)\n", g_fails);
        return 1;
    }
    printf("PASS fix_core_ec_abi\n");
    return 0;
}
