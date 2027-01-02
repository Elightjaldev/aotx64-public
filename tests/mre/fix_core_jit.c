/* Regression MRE for FIX-CORE-ABI JIT fixes:
 *   JIT-02: loop-invariant XMM load hoist clobbers/conditional/GPR-prefix
 *   OS-01:  xmm_scalar_mask / xmm_scalar_dp_mask rewind on saved_len & safe_len
 *   OS-02:  flush dirty renamed v24..v31 before faulting SS/SD memory operand
 *   OS-04:  volatile metadata overlap/adjacent merge & overflow validation
 *   OS-05:  HotPage packed atomic (page<<1)|promoted & cross-page check
 *   EC-04:  em_addr_tso must not treat [RBP - disp] as thread-local stack
 *   SG-01:  jb_patch26 bounds/err guard
 *   SAN-01: w62_jit_exec_host loop-diamond budget accounting
 * ARM64-only paths (EC-03, EC-05, EC-13, EC-15) are guarded with __aarch64__.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void test_jit02_hoist(void) {
    struct jbuf jb;
    uint32_t gl = 0, de = 0;
    uint8_t sl = 0, ne = 0;
    struct jexit_rec ex[2];
    struct w62_jit_host_memop ho[W62_JIT_MAX_INSNS];

    w62_jit_game(true);
    w62_jit_multiblock(true);

    /* (a) PSLLD xmm1, 1 clobbers xmm1 via modrm.rm */
    const uint8_t c_pslld[] = {
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00,
        0x66, 0x0F, 0x72, 0xF1, 0x01,
        0x48, 0xFF, 0xC9,
        0x75, 0xEF
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_pslld, sizeof(c_pslld),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02a: PSLLD rm clobber must not hoist");

    /* (b) PSHUFB xmm1, xmm2 (0F 38 00) clobbers xmm1 (ModR/M at p+3) */
    const uint8_t c_pshufb[] = {
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00,
        0x66, 0x0F, 0x38, 0x00, 0xCA,
        0x48, 0xFF, 0xC9,
        0x75, 0xEF
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_pshufb, sizeof(c_pshufb),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02b: PSHUFB 0F 38 clobber must not hoist");

    /* (c) Conditional MOVAPS skipped by JZ */
    const uint8_t c_cond[] = {
        0x48, 0x85, 0xD2,
        0x74, 0x07,
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xFF, 0xC9,
        0x75, 0xEF
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_cond, sizeof(c_cond),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02c: conditional MOVAPS must not hoist");

    /* (d) ADD rax, 1 precedes faulting MOVAPS */
    const uint8_t c_gpr[] = {
        0x48, 0x83, 0xC0, 0x01,
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xFF, 0xC9,
        0x75, 0xF0
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_gpr, sizeof(c_gpr),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02d: MOVAPS after ADD rax,1 must not hoist");

    /* (e) MOVAPS xmm1, xmm2 (0F 29 D1) clobbers xmm1 via rm */
    const uint8_t c_movaps_rm[] = {
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00,
        0x0F, 0x29, 0xD1,
        0x48, 0xFF, 0xC9,
        0x75, 0xF1
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_movaps_rm, sizeof(c_movaps_rm),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(jb.xmm_hoists == 0u, "JIT-02e: MOVAPS rm,reg clobber must not hoist");

    /* (f) Positive control: unconditional loop-head load never clobbered */
    const uint8_t c_ok[] = {
        0x0F, 0x28, 0x0D, 0x40, 0x00, 0x00, 0x00, /* movaps xmm1, [rip+0x40] */
        0x0F, 0x58, 0xC1,                         /* addps xmm0, xmm1 */
        0x48, 0xFF, 0xC9,                         /* dec rcx */
        0x75, 0xF1                                /* jnz -15 (to 0) */
    };
    uint32_t nok = w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_ok, sizeof(c_ok),
                                      0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    MRE_CHECK(nok == 4u && jb.xmm_hoists == 1u, "JIT-02f: valid loop-head invariant load should hoist");
}

static void test_os01_rewind_mask(void) {
    struct jbuf jb;
    uint32_t gl = 0, de = 0;
    uint8_t sl = 0, ne = 0;
    struct jexit_rec ex[2];
    struct w62_jit_host_memop ho[W62_JIT_MAX_INSNS];

    w62_jit_game(true);
    w62_jit_multiblock(true);

    /* Case A: CMP sets fuse.active; ADDSS sets xmm_scalar_mask then rolls back at saved_len */
    const uint8_t c_fuse[] = {
        0xB8, 0x01, 0x00, 0x00, 0x00, /* mov eax, 1 */
        0x48, 0x39, 0xD8,             /* cmp rax, rbx */
        0xF3, 0x0F, 0x58, 0xC1        /* addss xmm0, xmm1 */
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_fuse, sizeof(c_fuse),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    int live0 = 0, bad_ins = 0;
    for (uint32_t i = 0; i < jb.len; ++i) {
        if (jb.words[i] == 0x5E040418U || jb.words[i] == 0x5E080418U) live0 = 1;
        if (jb.words[i] == 0x6E040700U || jb.words[i] == 0x6E080700U) {
            if (!live0) bad_ins = 1;
            live0 = 0;
        }
    }
    MRE_CHECK(!bad_ins && jb.xmm_scalar_mask == 0u && jb.xmm_scalar_dp_mask == 0u,
              "OS-01a: saved_len rewind leaked xmm_scalar_mask / emitted uninit flush");

    /* Case B: M_DFE safe_len rewind after scalar renaming */
    uint8_t b[900];
    int saw_uninit_flush = 0;
    int saw_dfe = 0;
    for (int n = 50; n <= 75; ++n) {
        size_t q = 0;
        for (int i = 0; i < n; ++i) { b[q++] = 0x10; b[q++] = 0xD8; } /* adc al, bl */
        b[q++] = 0x48; b[q++] = 0x01; b[q++] = 0xD8; /* add rax, rbx */
        int rem = 110 - n;
        for (int k = 0; k < rem; ++k) {
            int p = k & 3;
            b[q++] = (p >= 2) ? 0xF2 : 0xF3;
            b[q++] = 0x0F; b[q++] = 0x58;
            b[q++] = (p & 1) ? 0xC8 : 0xC1;
        }
        b[q++] = 0x48; b[q++] = 0x29; b[q++] = 0xD8; /* sub rax, rbx */
        (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, b, q,
                                 0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
        if (jb.reject == M_DFE) saw_dfe = 1;
        int live0 = 0, live1 = 0;
        for (uint32_t i = 0; i < jb.len; ++i) {
            uint32_t w = jb.words[i];
            if (w == 0x5E040418U || w == 0x5E080418U) live0 = 1;
            if (w == 0x5E040439U || w == 0x5E080439U) live1 = 1;
            if (w == 0x6E040700U || w == 0x6E080700U) {
                if (!live0) saw_uninit_flush = 1;
                live0 = 0;
            }
            if (w == 0x6E040721U || w == 0x6E080721U) {
                if (!live1) saw_uninit_flush = 1;
                live1 = 0;
            }
        }
        MRE_CHECK(jb.xmm_scalar_mask == 0u && jb.xmm_scalar_dp_mask == 0u,
                  "OS-01b: residual xmm_scalar_mask after compile_ir");
    }
    (void)saw_dfe;
    MRE_CHECK(!saw_uninit_flush, "OS-01b: safe_len M_DFE rewind flushed uninitialized v24/v25");
}

static void test_os02_mem_arith_flush(void) {
    struct jbuf jb;
    uint32_t gl = 0, de = 0;
    uint8_t sl = 0, ne = 0;
    struct jexit_rec ex[2];
    struct w62_jit_host_memop ho[W62_JIT_MAX_INSNS];

    w62_jit_game(true);
    w62_jit_multiblock(true);

    /* ADDSS xmm0, xmm1; ADDSS xmm0, [rax]; RET */
    const uint8_t c_ss[] = {
        0xF3, 0x0F, 0x58, 0xC1,
        0xF3, 0x0F, 0x58, 0x00,
        0xC3
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_ss, sizeof(c_ss),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    int flush_idx = -1, load_idx = -1;
    for (uint32_t i = 0; i < jb.len; ++i) {
        if (jb.words[i] == 0x6E040700U && flush_idx < 0) flush_idx = (int)i;
        if (jb.words[i] == 0x1E2702B0U && load_idx < 0) load_idx = (int)i; /* fmov s16, w21 */
    }
    MRE_CHECK(flush_idx >= 0 && load_idx > flush_idx,
              "OS-02a: SS mem arith must flush dirty v24 before load");

    /* ADDSD xmm0, xmm1; ADDSD xmm0, [rax]; RET */
    const uint8_t c_sd[] = {
        0xF2, 0x0F, 0x58, 0xC1,
        0xF2, 0x0F, 0x58, 0x00,
        0xC3
    };
    (void)w62_jit_compile_ir(0x10000, 0x10000, 0x11000, c_sd, sizeof(c_sd),
                             0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
    flush_idx = -1; load_idx = -1;
    for (uint32_t i = 0; i < jb.len; ++i) {
        if (jb.words[i] == 0x6E080700U && flush_idx < 0) flush_idx = (int)i;
        if (jb.words[i] == 0x9E6702B0U && load_idx < 0) load_idx = (int)i; /* fmov d16, x21 */
    }
    MRE_CHECK(flush_idx >= 0 && load_idx > flush_idx,
              "OS-02b: SD mem arith must flush dirty v24 before load");
}

static void test_os04_volatile_meta(void) {
    const uint64_t mod_base = 0x140000000ULL;
    const uint64_t mod_size = 0x100000ULL;
    const struct w62_volatile_range ov[] = {
        { 0x1000u, 0x1000u },
        { 0x1100u, 0x0100u },
        { 0x3000u, 0x0100u },
        { 0x3100u, 0x0100u },
    };
    int rc = w62_jit_set_volatile_meta(mod_base, mod_size, NULL, 0, ov, 4);
    MRE_CHECK(rc == 0, "OS-04: set_volatile_meta valid ranges failed");
    pthread_rwlock_rdlock(&g_jit.vol_lock);
    const struct w62_jit_vol_mod *m = NULL;
    bool found = w62_jit_vol_find_mod_rdlocked(mod_base + 0x1500u, &m);
    MRE_CHECK(found && w62_jit_vol_rva_in_mod(m, 0x1500u) && !w62_jit_vol_rva_in_mod(m, 0x2000u),
              "OS-04: overlapping range lookup missed 0x1500 or leaked 0x2000");
    MRE_CHECK(found && w62_jit_vol_rva_in_mod(m, 0x30FFu) && w62_jit_vol_rva_in_mod(m, 0x3100u) &&
              !w62_jit_vol_rva_in_mod(m, 0x3200u),
              "OS-04: adjacent range merge wrong");
    MRE_CHECK(found && m->n_ranges == 2u, "OS-04: expected 2 merged disjoint ranges");
    pthread_rwlock_unlock(&g_jit.vol_lock);

    const struct w62_volatile_range bad_r = { UINT32_MAX - 0x10u, 0x20u };
    MRE_CHECK(w62_jit_set_volatile_meta(mod_base, mod_size, NULL, 0, &bad_r, 1) == -EINVAL,
              "OS-04: rva+size overflow must return -EINVAL");
    uint32_t dummy = 0;
    MRE_CHECK(w62_jit_set_volatile_meta(mod_base, mod_size, &dummy, SIZE_MAX / sizeof(uint32_t) + 1u, NULL, 0) == -EINVAL,
              "OS-04: n_access overflow must return -EINVAL");
    MRE_CHECK(w62_jit_set_volatile_meta(mod_base, mod_size, NULL, 0, &bad_r, SIZE_MAX / sizeof(bad_r) + 1u) == -EINVAL,
              "OS-04: n_ranges overflow must return -EINVAL");
    w62_jit_clear_volatile_meta(mod_base);
}

struct hp_race_arg {
    _Atomic int stop;
    uint64_t p0, p1;
};
static void *hp_reader(void *raw) {
    struct hp_race_arg *a = raw;
    for (int i = 0; i < 20000 && !atomic_load_explicit(&a->stop, memory_order_relaxed); ++i) {
        (void)w62_jit_is_hotpage(a->p0);
        (void)w62_jit_is_hotpage(a->p1);
    }
    return NULL;
}
static void test_os05_hotpage(void) {
    w62_jit_hotpage_smc(true);
    uint64_t cold_va = 0x10000FF8ULL;
    uint64_t hot_va  = 0x10001000ULL;
    /* Collide on same slot using page + W62_JIT_HOTPAGE_SLOTS*4096 in race below */
    pthread_mutex_lock(&g_jit.compile_lock);
    for (unsigned i = 0; i < W62_JIT_HOTPAGE_THRESH; ++i)
        w62_jit_note_hotpage_locked(hot_va, hot_va + 16);
    pthread_mutex_unlock(&g_jit.compile_lock);
    MRE_CHECK(!w62_jit_is_hotpage(cold_va), "OS-05: cold page should not be hot");
    MRE_CHECK(w62_jit_is_hotpage(hot_va), "OS-05: hot page should be promoted");
    MRE_CHECK(w62_jit_range_is_hotpage(cold_va, 16u), "OS-05: cross-page block into hot page must be hot");
    MRE_CHECK(!w62_jit_range_is_hotpage(cold_va, 8u), "OS-05: single-page cold block must remain cold");
    struct hp_race_arg arg = { .stop = 0, .p0 = hot_va, .p1 = hot_va + ((uint64_t)W62_JIT_HOTPAGE_SLOTS << 12) };
    pthread_t th;
    MRE_CHECK(pthread_create(&th, NULL, hp_reader, &arg) == 0, "OS-05: pthread_create");
    for (int i = 0; i < 2000; ++i) {
        uint64_t p = (i & 1) ? arg.p1 : arg.p0;
        pthread_mutex_lock(&g_jit.compile_lock);
        for (unsigned k = 0; k < W62_JIT_HOTPAGE_THRESH; ++k)
            w62_jit_note_hotpage_locked(p, p + 4);
        pthread_mutex_unlock(&g_jit.compile_lock);
    }
    atomic_store_explicit(&arg.stop, 1, memory_order_relaxed);
    pthread_join(th, NULL);
}

static void test_ec04_rbp_not_stack(void) {
    struct jbuf jb;
    memset(&jb, 0, sizeof(jb));
    jb.game = true;
    jb.has_lrcpc = 1;
    jb.has_ilrcpc = 1;
    /* [rbp - 8] */
    struct xrm m_rbp = { .is_mem = 1, .has_base = 1, .base_reg = 5, .disp = -8 };
    struct jmem jm = {0};
    em_addr_tso(&jb, &m_rbp, 0x10004, &jm);
    MRE_CHECK(!jm.stack, "EC-04: [rbp-8] must NOT be classified as thread-local stack");
    em_load_m(&jb, 0, 8, jm);
    /* Expect LDAPUR x0, [x5, #-8] (0xD95F80A0), NOT plain LDUR (0xF85F80A0) */
    MRE_CHECK(jb.len == 1u && jb.words[0] == 0xD95F80A0U,
              "EC-04: [rbp-8] load must emit LDAPUR acquire, not plain LDUR");

    /* [rsp - 8] remains stack */
    memset(&jb, 0, sizeof(jb));
    jb.game = true;
    jb.has_lrcpc = 1;
    jb.has_ilrcpc = 1;
    struct xrm m_rsp = { .is_mem = 1, .has_base = 1, .base_reg = 4, .disp = -8 };
    em_addr_tso(&jb, &m_rsp, 0x10004, &jm);
    MRE_CHECK(jm.stack, "EC-04: [rsp-8] should still be classified as stack");
}

static void test_sg01_patch26_guard(void) {
    struct jbuf jb;
    memset(&jb, 0, sizeof(jb));
    jb.len = 4;
    jb.err = 1;
    jb_patch26(&jb, W62_JIT_MAX_WORDS + 10u, 8);
    MRE_CHECK(jb.err == 1, "SG-01: jb_patch26 must ignore OOB index when err=1");
    jb.err = 0;
    jb_patch26(&jb, 10u, 8);
    MRE_CHECK(jb.err == 1, "SG-01: jb_patch26 must set err=1 on idx >= len");
    jb.err = 0;
    jb.words[2] = 0x14000000U;
    jb_patch26(&jb, 2u, 5);
    MRE_CHECK(!jb.err && jb.words[2] == 0x14000005U, "SG-01: jb_patch26 valid patch mismatch");
}

/* Minimal x86 step callback for SAN-01 budget test on host. */
struct san01_state {
    uint64_t eax, ebx, ecx, eflags;
    uint64_t base;
};
static int san01_step(void *opaque, uint64_t *rip_io, aotx_ntstatus_t *nt_out, const uint8_t *pc) {
    struct san01_state *st = opaque;
    *nt_out = AOTX_NTSTATUS_SUCCESS;
    if (pc[0] == 0x85 && pc[1] == 0xC9) { /* test ecx, ecx */
        st->eflags = (st->ecx == 0) ? 0x40u : 0u;
        *rip_io += 2;
    } else if (pc[0] == 0x74) { /* jz rel8 */
        *rip_io += 2;
        if (st->eflags & 0x40u) *rip_io += (int64_t)(int8_t)pc[1];
    } else if (pc[0] == 0x83 && pc[1] == 0xC0) { /* add eax, imm8 */
        st->eax += pc[2];
        *rip_io += 3;
    } else if (pc[0] == 0x83 && pc[1] == 0xC3) { /* add ebx, imm8 */
        st->ebx += pc[2];
        *rip_io += 3;
    } else if (pc[0] == 0xEB) { /* jmp rel8 */
        *rip_io += 2 + (int64_t)(int8_t)pc[1];
    } else {
        return -1;
    }
    return 0;
}

static void test_san01_host_budget(void) {
    w62_jit_game(true);
    w62_jit_multiblock(true);
    MRE_CHECK(w62_jit_init(0, 1) == 0, "SAN-01: w62_jit_init");

    /* test ecx,ecx; jz +3; add eax,3; add ebx,1; jmp entry (5 insns, skip=1 on taken) */
    const uint8_t code_loop[] = {
        0x85, 0xC9, 0x74, 0x03, 0x83, 0xC0, 0x03, 0x83, 0xC3, 0x01, 0xEB, 0xF4
    };
    /* if/else diamond loop:
     * 0: test ecx,ecx (2)
     * 2: jz +5 -> 9 (2)
     * 4: add eax,3 (3)
     * 7: jmp +3 -> 12 (2)
     * 9: add eax,5 (3)
     * 12: add ebx,1 (3)
     * 15: jmp -17 -> 0 (2)
     */
    const uint8_t code_ifelse[] = {
        0x85, 0xC9, 0x74, 0x05, 0x83, 0xC0, 0x03, 0xEB, 0x03,
        0x83, 0xC0, 0x05, 0x83, 0xC3, 0x01, 0xEB, 0xEF
    };
    const uint64_t base = 0x20000ULL;
    struct jbuf jb;
    uint32_t gl = 0, de = 0;
    uint8_t sl = 0, ne = 0;
    struct jexit_rec ex[2];
    struct w62_jit_host_memop ho[W62_JIT_MAX_INSNS];
    struct w62_jit_bank *b = &g_jit.banks[atomic_load(&g_jit.active_bank)];
    struct aotx_thread_context ctx;
    memset(&ctx, 0, sizeof(ctx));

    for (int mode = 0; mode < 2; ++mode) {
        const uint8_t *code = mode ? code_ifelse : code_loop;
        size_t clen = mode ? sizeof(code_ifelse) : sizeof(code_loop);
        uint32_t insns = w62_jit_compile_ir(base, base, base + 0x1000, code, clen,
                                            0, false, NULL, 0, &jb, &gl, &sl, ex, &ne, &de, ho);
        MRE_CHECK(insns > 0u, "SAN-01: compile loop");
        struct w62_jit_slot slot;
        memset(&slot, 0, sizeof(slot));
        slot.guest_rip = base;
        slot.insn_count = (uint8_t)insns;
        slot.guard = (uint8_t)insns;
        slot.host_ops = ho;
        slot.exec_lo = base;
        slot.exec_hi = base + 0x1000;
        slot.rx_off = 0;
        for (uint32_t taken = 0; taken < 2; ++taken) {
            uint64_t per_iter = mode ? (taken ? 5u : 6u) : (taken ? 4u : 5u);
            /* Strict `>` back-edge guard (matching ARM64 `b.le refund`): budget=10*per_iter+1 runs all 10 iters leaving 1. */
            struct san01_state st = { .ecx = taken ? 0u : 1u, .base = base };
            struct w62_jit_exec_io io = { .budget = 10u * per_iter + 1u, .next_rip = base };
            int rc = w62_jit_exec_host(&ctx, b, &slot, &io, san01_step, &st, 0, 0, 0);
            atomic_store_explicit(&g_jit.pins[0].bank_plus1, 0u, memory_order_seq_cst);
            uint64_t exp_eax = mode ? (taken ? 50u : 30u) : (taken ? 0u : 30u);
            MRE_CHECK(rc == W62_JIT_RC_OK && st.ebx == 10u && st.eax == exp_eax && io.budget == 1u,
                      mode ? (taken ? "SAN-01: ifelse taken budget/iters wrong" : "SAN-01: ifelse fall budget/iters wrong")
                           : (taken ? "SAN-01: loop taken budget/iters wrong" : "SAN-01: loop fall budget/iters wrong"));
        }
    }
    w62_jit_shutdown();
}

int main(void) {
    test_jit02_hoist();
    test_os01_rewind_mask();
    test_os02_mem_arith_flush();
    test_os04_volatile_meta();
    test_os05_hotpage();
    test_ec04_rbp_not_stack();
    test_sg01_patch26_guard();
    test_san01_host_budget();
    if (g_fails) {
        fprintf(stderr, "fix_core_jit: %d FAILURE(S)\n", g_fails);
        return 1;
    }
    fprintf(stderr, "fix_core_jit: ALL PASS\n");
    return 0;
}
