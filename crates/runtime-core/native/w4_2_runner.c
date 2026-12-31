/* W4-2 live test runner for RMX5051 (Android ARM64):
 *  1. smc_self_patch_ok            (guest MOV & REP STOSB hw SIGSEGV write-tracking + recompile)
 *  2. smc_cross_page_ok            (block spanning 4 KiB boundary invalidated by 2nd-page write)
 *  3. smc_deferred_reset_ok        (pending_epoch_reset deferred at active_jit_depth > 0)
 *  4. smc_thrash_interpret_only_ok (>= 4 SMC rewrites -> CODE_THRASH interpret_only)
 *  5. vmem16k_mixed_subpages_ok    (16 KiB granule: RX + RW + GUARD + NOACCESS, zero RWX)
 *  6. vmem16k_vprotect_wx_ok       (RW->RX->RW->RX cycle + PAGE_EXECUTE_READWRITE rejected)
 *  7. mt_tls_isolation_ok          (4 concurrent pthreads: isolated TLS/sigaltstack/JIT/SMC/VEH)
 *  8. mt_veh_concurrent_add_remove_ok (concurrent VEH Add/Remove + real SIGSEGV dispatch)
 *  9. rwxp_count == 0              (strict INV-5 check via /proc/self/maps)
 * 10. jit_smc_deterministic_ok     (INV-8: two identical SMC-recompile runs -> identical SHA-256) */
#define _GNU_SOURCE
#include "rt_memfd.h"
#include "w4_2_mt.h"
#include "w4_2_vmem.h"
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* ---- Compact SHA-256 for INV-8 determinism verification ---- */
static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
        0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
        0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
        0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
        0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
        0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
        0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
        0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
        0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf)
        return;
    if (len)
        memcpy(buf, data, len);
    buf[len] = 0x80u;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++)
        buf[total - 1u - (size_t)i] = (uint8_t)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64u) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + (size_t)i * 4u;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^
                          (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^
                          (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5],
                 g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    free(buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

static void hex64(const uint8_t d[32], char out[65]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hx[d[i] >> 4];
        out[i * 2 + 1] = hx[d[i] & 0xF];
    }
    out[64] = '\0';
}

/* Portable barrier (Android NDK API 21 has no pthread_barrier_t). */
struct simple_barrier {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    uint32_t count;
    uint32_t target;
    uint32_t phase;
    _Atomic int cancelled;
};

static void barrier_init(struct simple_barrier *b, uint32_t target) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->count = 0;
    b->target = target;
    b->phase = 0;
    atomic_init(&b->cancelled, 0);
}

static void barrier_destroy(struct simple_barrier *b) {
    pthread_mutex_destroy(&b->mu);
    pthread_cond_destroy(&b->cv);
}

static void barrier_cancel(struct simple_barrier *b) {
    pthread_mutex_lock(&b->mu);
    atomic_store_explicit(&b->cancelled, 1, memory_order_release);
    pthread_cond_broadcast(&b->cv);
    pthread_mutex_unlock(&b->mu);
}

static int barrier_wait(struct simple_barrier *b) {
    pthread_mutex_lock(&b->mu);
    uint32_t p = b->phase;
    b->count++;
    if (b->count >= b->target) {
        b->count = 0;
        b->phase++;
        pthread_cond_broadcast(&b->cv);
    } else {
        while (b->phase == p && !atomic_load_explicit(&b->cancelled, memory_order_acquire))
            pthread_cond_wait(&b->cv, &b->mu);
    }
    pthread_mutex_unlock(&b->mu);
    return !atomic_load_explicit(&b->cancelled, memory_order_acquire);
}

/* Reset guest stack with root_ret_va = 0 so `ret` terminates aotx_smc_run cleanly. */
static void prep_call(struct aotx_mt_tls_state *tls) {
    uint64_t rsp =
        ((uintptr_t)(tls->guest_stack + sizeof(tls->guest_stack) - 64) & ~15ULL) -
        8ULL;
    *(uint64_t *)(uintptr_t)rsp = 0;
    tls->ctx.spill_gpr[4] = rsp;
    tls->ctx.spill_gpr[0] = 0;
    tls->ctx.eflags_mat = 0x2u;
    tls->ctx.df_flag = 0;
    tls->s1_eng.steps_executed = 0;
    tls->s1_eng.root_ret_va = 0;
}

static void write_mov_eax_ret(uint8_t *dst, uint32_t imm) {
    dst[0] = 0xB8u; /* mov eax, imm32 */
    memcpy(dst + 1, &imm, 4);
    dst[5] = 0xC3u; /* ret */
}

/* ---- Summary telemetry struct ---- */
struct smc_bench_point {
    uint32_t threads, readers, writers;
    uint64_t ops, jit_hits, patches, invalidations, recompiles;
    uint64_t ns_per_op_p50, ns_per_op_p99, lock_acquires;
    double elapsed_ms, ops_per_sec, per_thread_ops_per_sec, lock_wait_ns_avg, scaling_vs_1t;
    int ok;
};

struct smc_bench_summary {
    int ok;
    struct smc_bench_point read_only[3], mixed_write[3]; /* N = 1, 2, 4 */
};

struct w4_2_summary {
    int smc_self_patch_ok;
    int smc_cross_page_ok;
    int smc_deferred_reset_ok;
    int smc_thrash_interpret_only_ok;
    int vmem16k_mixed_subpages_ok;
    int vmem16k_vprotect_wx_ok;
    int mt_tls_isolation_ok;
    int mt_veh_concurrent_add_remove_ok;
    int jit_smc_deterministic_ok;
    int all_threads_exit_ok;
    int per_thread_jit_ok;
    int f1_no_emutls_signal_ok;
    int f2_mixed_prot_none_compile_ok;
    int f3_init_rollback_ok;
    int f4_cross_subpage_bounds_ok;
    int f5_veh_drain_ok;
    int f6_depth_eviction_ok;
    int f7_ah_bh_store_ok;
    int mt_shared_smc_shootdown_ok;
    int f8_full_span_compile_ok, f8_cache_hit_page2_guard_ok;
    int f9_no_speculative_guard_clear_ok;
    int f10_alias_rip_rel_ok;
    int f11_arena_tail_safe_ok;
    int w6_1_jit_patch_bounds_ok;
    struct smc_bench_summary smc_bench;
    size_t host_granule;
    size_t os_page_size;
    uint64_t smc_epoch;
    uint32_t smc_hw_write_traps;
    uint32_t recompiles;
    uint32_t invalidations;
    uint32_t cross_page_invalidations;
    uint32_t deferred_resets;
    uint32_t thrash_pages;
    uint32_t thrash_interp_runs;
    uint32_t evictions;
    uint32_t rwx_requests_rejected;
    uint32_t guard_traps;
    uint32_t mixed_rw_emulated_ops;
    uint32_t threads;
    uint32_t thread_cookie_mismatches;
    uint64_t veh_total_adds;
    uint64_t veh_total_removes;
    uint64_t veh_total_dispatches;
    int rwxp_count;
    size_t jit_dump_bytes;
    char jit_sha256_run1[65];
    char jit_sha256_run2[65];
};

/* Helper for deterministic SHA-256 check: runs identical SMC-patch + recompile flow. */
static int run_smc_determinism_probe(uint8_t sha_out[32], size_t *bytes_out,
                                     uint8_t *copy_out, size_t copy_cap) {
    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    uint8_t *dump = (uint8_t *)calloc(1, 32768);
    if (!tls || !dump) {
        free(tls);
        free(dump);
        return 0;
    }
    if (aotx_vmem_create(&vm, 32768, 16384) != 0) {
        free(tls);
        free(dump);
        return 0;
    }
    if (aotx_mt_thread_init(tls, 99, 0xD00D0099ULL, &vm, 16384, 32, dump,
                            32768) != 0) {
        aotx_vmem_destroy(&vm);
        free(tls);
        free(dump);
        return 0;
    }
    uint64_t code_va = (uint64_t)(uintptr_t)vm.guest_base;
    write_mov_eax_ret(vm.rw_alias, 0x11111111u);
    int ok = (aotx_vmem_protect(&vm, code_va, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                NULL) == 0);
    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, code_va) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x11111111ULL);
    }
    uint32_t v2 = 0x22222222u;
    ok = ok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, code_va + 1,
                                          &v2, 4) == 0);
    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, code_va) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x22222222ULL);
    }
    size_t dlen = tls->jit_cache.dump_len;
    ok = ok && (dlen > 0 && (dlen % 4u) == 0);
    if (ok) {
        sha256_bytes(dump, dlen, sha_out);
        if (bytes_out)
            *bytes_out = dlen;
        if (copy_out && dlen <= copy_cap)
            memcpy(copy_out, dump, dlen);
    }
    aotx_mt_thread_destroy(tls);
    aotx_vmem_destroy(&vm);
    free(tls);
    free(dump);
    return ok;
}

/* ---- Test 1..4: SMC Self-Patch (MOV + REP STOSB), Cross-Page, Deferred Reset, Thrash ---- */
static void run_smc_suite(struct w4_2_summary *sum, uint8_t *jit_dump,
                          size_t jit_cap, size_t *jit_len_io) {
    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_vmem_create(&vm, 32768, 16384) != 0) {
        free(tls);
        return;
    }
    sum->host_granule = vm.host_granule;
    sum->os_page_size = vm.os_page_size;

    if (aotx_mt_thread_init(tls, 0, 0xC0000000ULL, &vm, 32768, 64,
                            jit_dump + *jit_len_io,
                            jit_cap - *jit_len_io) != 0) {
        aotx_vmem_destroy(&vm);
        free(tls);
        return;
    }

    uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL;
    uint64_t sp1 = (uint64_t)(uintptr_t)vm.guest_base + 0x1000ULL;
    uint64_t sp2 = (uint64_t)(uintptr_t)vm.guest_base + 0x2000ULL;
    uint64_t sp4 = (uint64_t)(uintptr_t)vm.guest_base + 0x4000ULL; /* granule 1: guest patchers */

    /* Put two guest x86-64 self-patchers on subpage 4 (granule 1, RX):
     *  patcher_mov  (+0x00): mov dword ptr [rcx], edx; ret  (89 11 C3)
     *  patcher_stos (+0x10): rep stosb; ret                 (F3 AA C3) */
    const uint8_t patcher_mov[] = {0x89u, 0x11u, 0xC3u};
    const uint8_t patcher_stos[] = {0xF3u, 0xAAu, 0xC3u};
    memcpy(vm.rw_alias + 0x4000, patcher_mov, sizeof(patcher_mov));
    memcpy(vm.rw_alias + 0x4010, patcher_stos, sizeof(patcher_stos));
    int ok = (aotx_vmem_protect(&vm, sp4, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                NULL) == 0);

    /* === Test 1: smc_self_patch_ok (guest MOV & REP STOSB hw SIGSEGV write-tracking) === */
    write_mov_eax_ret(vm.rw_alias + 0x0000, 0x11111111u);
    ok = ok && (aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                  NULL) == 0);
    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x11111111ULL);
    }
    ok = ok && (tls->jit_cache.compiles >= 1u && tls->jit_cache.hits >= 2u);
    uint64_t ep0 = tls->smc.smc_epoch;

    /* Switch subpage 0 RX -> RW (HAS_JIT_CODE keeps OS granule 0 at PROT_READ!). */
    ok = ok && (aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_READWRITE,
                                  NULL) == 0);
    ok = ok && (aotx_vmem_granule_posix_prot(&vm, sp0) == PROT_READ);

    /* Run guest MOV [rcx], edx to self-patch sp0+1 -> 0x22222222 (real hw SIGSEGV!). */
    prep_call(tls);
    tls->ctx.spill_gpr[1] = sp0 + 1ULL;      /* RCX = &imm32 */
    tls->ctx.spill_gpr[2] = 0x22222222ULL;   /* EDX = new imm32 */
    ok = ok && (aotx_smc_run(&tls->smc, &tls->ctx, sp4) == AOTX_S1_OK);
    ok = ok && (tls->smc_hw_write_traps >= 1u && tls->altstack_trap_count >= 1u);
    ok = ok && (tls->smc.smc_epoch > ep0 && tls->ctx.smc_epoch == tls->smc.smc_epoch);

    /* Back to RX and run 5 times: must see 0x22222222 immediately AND recompile! */
    ok = ok && (aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                  NULL) == 0);
    uint32_t recomp_before = tls->smc.recompiles;
    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x22222222ULL);
    }
    ok = ok && (tls->smc.recompiles > recomp_before);

    /* Second self-patch via guest REP STOSB -> 0x33333333! */
    uint64_t ep1 = tls->smc.smc_epoch;
    ok = ok && (aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_READWRITE,
                                  NULL) == 0);
    prep_call(tls);
    tls->ctx.spill_gpr[7] = sp0 + 1ULL; /* RDI */
    tls->ctx.spill_gpr[1] = 4ULL;       /* RCX = 4 bytes */
    tls->ctx.spill_gpr[0] = 0x33ULL;    /* AL = 0x33 */
    ok = ok && (aotx_smc_run(&tls->smc, &tls->ctx, sp4 + 0x10ULL) == AOTX_S1_OK);
    ok = ok && (tls->smc_hw_write_traps >= 2u && tls->altstack_trap_count >= 2u &&
                tls->smc.smc_epoch > ep1);
    ok = ok && (aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                  NULL) == 0);
    uint32_t recomp_before2 = tls->smc.recompiles;
    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x33333333ULL);
    }
    ok = ok && (tls->smc.recompiles > recomp_before2);
    sum->smc_self_patch_ok = ok;
    sum->smc_hw_write_traps = tls->smc_hw_write_traps;

    /* === Test 2: smc_cross_page_ok (block at 0x0FF8..0x1005 spanning sp0 & sp1) === */
    uint64_t cross_va = sp0 + 0x0FF8ULL;
    memset(vm.rw_alias + 0x0FF8, 0x90, 8); /* 8 NOPs on subpage 0 */
    write_mov_eax_ret(vm.rw_alias + 0x1000, 0xAAAA0001u); /* on subpage 1! */
    int cok = (aotx_vmem_protect(&vm, sp0, 8192, AOTX_WIN_PAGE_EXECUTE_READ,
                                 NULL) == 0);
    for (int i = 0; i < 5 && cok; i++) {
        prep_call(tls);
        cok = (aotx_smc_run(&tls->smc, &tls->ctx, cross_va) == AOTX_S1_OK &&
               tls->ctx.spill_gpr[0] == 0xAAAA0001ULL);
    }
    uint64_t ep_c = tls->smc.smc_epoch;
    uint32_t c_inv_before = tls->smc.cross_page_invalidations;
    uint32_t c_recomp_before = tls->smc.recompiles;
    /* Patch ONLY on subpage 1 (+0x1001) — must invalidate block starting on subpage 0! */
    uint32_t c_new = 0xBBBB0002u;
    cok = cok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, sp1 + 1ULL,
                                            &c_new, 4) == 0);
    cok = cok && (tls->smc.cross_page_invalidations > c_inv_before &&
                  tls->smc.smc_epoch > ep_c);
    for (int i = 0; i < 5 && cok; i++) {
        prep_call(tls);
        cok = (aotx_smc_run(&tls->smc, &tls->ctx, cross_va) == AOTX_S1_OK &&
               tls->ctx.spill_gpr[0] == 0xBBBB0002ULL);
    }
    cok = cok && (tls->smc.recompiles > c_recomp_before);
    sum->smc_cross_page_ok = cok;

    /* === Test 3: smc_deferred_reset_ok (defer epoch reset while active_jit_depth > 0) === */
    int dok = (tls->jit_cache.slot_count > 0);
    uint64_t ep_d = tls->jit_cache.cache_epoch;
    tls->smc.force_reset_on_smc = 1;
    aotx_smc_enter_jit(&tls->smc); /* simulate active JIT frame on call stack */
    uint32_t d_val = 0xCCCC0003u;
    dok = dok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, sp0 + 1ULL,
                                            &d_val, 4) == 0);
    /* Must NOT wipe arena while active_jit_depth == 1! */
    dok = dok && (tls->smc.pending_epoch_reset == 1u &&
                  tls->smc.deferred_reset_count >= 1u &&
                  tls->jit_cache.slot_count > 0 &&
                  tls->jit_cache.cache_epoch == ep_d);
    /* Leaving JIT scope (depth -> 0) executes the deferred reset safely! */
    aotx_smc_leave_jit(&tls->smc, &tls->ctx);
    dok = dok && (tls->smc.pending_epoch_reset == 0u &&
                  tls->smc.executed_deferred_resets >= 1u &&
                  tls->jit_cache.slot_count == 0u &&
                  tls->jit_cache.write_cursor == 0u &&
                  tls->jit_cache.cache_epoch == ep_d + 1ULL &&
                  tls->ctx.smc_epoch == tls->smc.smc_epoch);
    tls->smc.force_reset_on_smc = 0;
    sum->smc_deferred_reset_ok = dok;

    /* === Test 4: smc_thrash_interpret_only_ok (>= 4 SMC rewrites -> CODE_THRASH) === */
    write_mov_eax_ret(vm.rw_alias + 0x2000, 0x3000u);
    int tok = (aotx_vmem_protect(&vm, sp2, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                 NULL) == 0);
    uint32_t compiles_at_thrash = 0;
    for (uint32_t cycle = 0; cycle < 6 && tok; cycle++) {
        if (cycle > 0) {
            uint32_t v = 0x3000u + cycle;
            tok = tok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx,
                                                    sp2 + 1ULL, &v, 4) == 0);
        }
        if (cycle == 4)
            compiles_at_thrash = tls->jit_cache.compiles;
        for (int r = 0; r < 5 && tok; r++) {
            prep_call(tls);
            tok = (aotx_smc_run(&tls->smc, &tls->ctx, sp2) == AOTX_S1_OK &&
                   tls->ctx.spill_gpr[0] == (uint64_t)(0x3000u + cycle));
        }
    }
    tok = tok && (tls->smc.thrash_pages >= 1u &&
                  tls->smc.thrash_interp_runs >= 10u &&
                  tls->jit_cache.compiles == compiles_at_thrash);
    sum->smc_thrash_interpret_only_ok = tok;

    sum->smc_epoch = tls->smc.smc_epoch;
    sum->recompiles = tls->smc.recompiles;
    sum->invalidations = tls->smc.invalidations;
    sum->cross_page_invalidations = tls->smc.cross_page_invalidations;
    sum->deferred_resets = tls->smc.executed_deferred_resets;
    sum->thrash_pages = tls->smc.thrash_pages;
    sum->thrash_interp_runs = tls->smc.thrash_interp_runs;
    sum->evictions = tls->jit_cache.evictions;
    *jit_len_io += tls->jit_cache.dump_len;

    aotx_mt_thread_destroy(tls);
    aotx_vmem_destroy(&vm);
    free(tls);
}

/* ---- Test 5 & 6: 4 KiB-over-16 KiB mixed granule & VirtualProtect W^X ---- */
static void run_vmem16k_suite(struct w4_2_summary *sum, uint8_t *jit_dump,
                              size_t jit_cap, size_t *jit_len_io) {
    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_vmem_create(&vm, 32768, 16384) != 0) {
        free(tls);
        return;
    }
    if (aotx_mt_thread_init(tls, 1, 0xC0000001ULL, &vm, 16384, 32,
                            jit_dump + *jit_len_io,
                            jit_cap - *jit_len_io) != 0) {
        aotx_vmem_destroy(&vm);
        free(tls);
        return;
    }

    /* Granule 0 (16 KiB): 4 distinct 4 KiB subpages! */
    uint64_t g0_sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL; /* RX (JIT) */
    uint64_t g0_sp1 = (uint64_t)(uintptr_t)vm.guest_base + 0x1000ULL; /* RW (data) */
    uint64_t g0_sp2 = (uint64_t)(uintptr_t)vm.guest_base + 0x2000ULL; /* RW | GUARD */
    uint64_t g0_sp3 = (uint64_t)(uintptr_t)vm.guest_base + 0x3000ULL; /* NOACCESS */

    write_mov_eax_ret(vm.rw_alias + 0x0000, 0x55667788u);
    /* Guest read/write probes on sp0 (+0x40: mov eax,[rcx];ret, +0x50: mov [rcx],edx;ret). */
    const uint8_t rd_probe[] = {0x8Bu, 0x01u, 0xC3u};
    const uint8_t wr_probe[] = {0x89u, 0x11u, 0xC3u};
    memcpy(vm.rw_alias + 0x0040, rd_probe, sizeof(rd_probe));
    memcpy(vm.rw_alias + 0x0050, wr_probe, sizeof(wr_probe));
    uint64_t init_d1 = 0x1122334455667788ULL;
    uint64_t init_d2 = 0x2233445566778899ULL;
    memcpy(vm.rw_alias + 0x1008, &init_d1, 8);
    memcpy(vm.rw_alias + 0x2008, &init_d2, 8);

    /* F2: Configure mixed 16 KiB granule IMMEDIATELY with GUARD (sp2) & NOACCESS (sp3)
     * so OS granule 0 is PROT_NONE BEFORE any interpretation or JIT compilation of sp0! */
    int mok = (vm.host_granule >= 16384u &&
               ((uintptr_t)vm.guest_base % vm.host_granule) == 0);
    mok = mok && (aotx_vmem_protect(&vm, g0_sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                    NULL) == 0);
    mok = mok && (aotx_vmem_granule_posix_prot(&vm, g0_sp0) == PROT_READ);
    mok = mok && (aotx_vmem_protect(&vm, g0_sp2, 4096,
                                    AOTX_WIN_PAGE_READWRITE | AOTX_WIN_PAGE_GUARD,
                                    NULL) == 0);
    mok = mok && (aotx_vmem_protect(&vm, g0_sp3, 4096, AOTX_WIN_PAGE_NOACCESS,
                                    NULL) == 0);
    mok = mok && (aotx_vmem_granule_posix_prot(&vm, g0_sp0) == PROT_NONE);
    mok = mok && (aotx_check_no_rwx_maps() == 0);

    /* F2: Primary interpretation (iters 0..2), primary JIT compile (iter 3), and JIT hit
     * (iter 4) on sp0 (RX) WHILE sp2=GUARD & sp3=NOACCESS keep granule 0 at PROT_NONE! */
    int f2ok = mok;
    for (int i = 0; i < 5 && f2ok; i++) {
        prep_call(tls);
        f2ok = (aotx_smc_run(&tls->smc, &tls->ctx, g0_sp0) == AOTX_S1_OK &&
                tls->ctx.spill_gpr[0] == 0x55667788ULL);
    }
    f2ok = f2ok && (tls->jit_cache.compiles >= 1u && tls->jit_cache.hits >= 1u &&
                    aotx_vmem_granule_posix_prot(&vm, g0_sp0) == PROT_NONE);

    /* F2: SMC patch + re-interpretation + re-compilation of sp0 STILL under PROT_NONE! */
    uint32_t patched_v = 0x66778899u;
    uint32_t recomp_before = tls->smc.recompiles;
    f2ok = f2ok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, g0_sp0 + 1ULL,
                                              &patched_v, 4) == 0);
    for (int i = 0; i < 5 && f2ok; i++) {
        prep_call(tls);
        f2ok = (aotx_smc_run(&tls->smc, &tls->ctx, g0_sp0) == AOTX_S1_OK &&
                tls->ctx.spill_gpr[0] == 0x66778899ULL);
    }
    f2ok = f2ok && (tls->smc.recompiles > recomp_before &&
                    aotx_vmem_granule_posix_prot(&vm, g0_sp0) == PROT_NONE);

    /* F2: Verify read-fault vs write-fault (last_fault_is_write) from PROT_NONE RX code! */
    prep_call(tls);
    tls->ctx.spill_gpr[1] = g0_sp1 + 8ULL; /* RCX -> sp1 (RW inside PROT_NONE granule) */
    f2ok = f2ok && (aotx_smc_run(&tls->smc, &tls->ctx, g0_sp0 + 0x40ULL) == AOTX_S1_OK &&
                    tls->hw_read_traps >= 1u &&
                    tls->last_fault_is_write == 0 &&
                    tls->ctx.spill_gpr[0] == (uint64_t)(uint32_t)init_d1);
    prep_call(tls);
    tls->ctx.spill_gpr[1] = g0_sp3 + 0x18ULL; /* RCX -> sp3 (NOACCESS read must fault) */
    f2ok = f2ok && (aotx_smc_run(&tls->smc, &tls->ctx, g0_sp0 + 0x40ULL) == AOTX_S1_ERR_BOUNDS &&
                    tls->last_fault_is_write == 0 &&
                    tls->s1_eng.last_ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42);
    prep_call(tls);
    tls->ctx.spill_gpr[1] = g0_sp1 + 8ULL;
    tls->ctx.spill_gpr[2] = 0x13572468ULL;
    f2ok = f2ok && (aotx_smc_run(&tls->smc, &tls->ctx, g0_sp0 + 0x50ULL) == AOTX_S1_OK &&
                    tls->smc_hw_write_traps >= 1u &&
                    tls->last_fault_is_write == 1);
    uint32_t check_d1 = 0;
    memcpy(&check_d1, vm.rw_alias + 0x1008, 4);
    f2ok = f2ok && (check_d1 == 0x13572468u);
    sum->f2_mixed_prot_none_compile_ok = f2ok;
    mok = f2ok;

    /* 1. RW subpage direct hardware read & write succeed transparently via alias! */
    uint64_t wval2 = 0xDEADBEEF87654321ULL, rval2 = 0;
    mok = mok && (aotx_mt_guarded_access(tls, &vm, NULL, g0_sp1 + 8, 1, &wval2) == 0);
    mok = mok && (tls->last_ran_on_altstack == 1 && vm.mixed_rw_emulated_ops >= 1u);
    mok = mok && (aotx_mt_guarded_access(tls, &vm, NULL, g0_sp1 + 8, 0, &rval2) == 0 &&
                  rval2 == wval2);
    /* 2. GUARD subpage: 1st access = STATUS_GUARD_PAGE_VIOLATION, 2nd access = 0! */
    uint64_t gval = 0;
    uint32_t g_rc1 = aotx_mt_guarded_access(tls, &vm, NULL, g0_sp2 + 8, 0, &gval);
    uint32_t g_rc2 = aotx_mt_guarded_access(tls, &vm, NULL, g0_sp2 + 8, 0, &gval);
    mok = mok && (g_rc1 == AOTX_STATUS_GUARD_PAGE_VIOLATION &&
                  g_rc2 == 0 && gval == init_d2 && vm.guard_traps >= 1u);
    /* 3. NOACCESS subpage: read & write both -> STATUS_ACCESS_VIOLATION at exact VA! */
    uint64_t nval = 0x99ULL;
    uint32_t n_rc_r = aotx_mt_guarded_access(tls, &vm, NULL, g0_sp3 + 0x18, 0, &nval);
    uint64_t n_va_r = tls->last_fault_va;
    uint32_t n_rc_w = aotx_mt_guarded_access(tls, &vm, NULL, g0_sp3 + 0x18, 1, &nval);
    mok = mok && (n_rc_r == AOTX_STATUS_ACCESS_VIOLATION_42 &&
                  n_va_r == g0_sp3 + 0x18 &&
                  n_rc_w == AOTX_STATUS_ACCESS_VIOLATION_42 &&
                  aotx_check_no_rwx_maps() == 0);
    sum->vmem16k_mixed_subpages_ok = mok;

    /* === Test 6: vmem16k_vprotect_wx_ok (RW->RX->RW->RX + RWX rejected) === */
    uint64_t g1_sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x4000ULL;
    int vok = 1;
    uint32_t oldp = 0;
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096,
                                    AOTX_WIN_PAGE_EXECUTE_READWRITE, &oldp) == -EACCES);
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096,
                                    AOTX_WIN_PAGE_EXECUTE_WRITECOPY, &oldp) == -EACCES);
    vok = vok && (vm.rwx_requests_rejected >= 2u);

    /* RW -> write code A -> RX -> JIT -> RW -> patch to B -> RX -> recompile B! */
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096, AOTX_WIN_PAGE_READWRITE,
                                    &oldp) == 0);
    write_mov_eax_ret(vm.rw_alias + 0x4000, 0x77770001u);
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                    &oldp) == 0 &&
                  oldp == AOTX_WIN_PAGE_READWRITE);
    for (int i = 0; i < 5 && vok; i++) {
        prep_call(tls);
        vok = (aotx_smc_run(&tls->smc, &tls->ctx, g1_sp0) == AOTX_S1_OK &&
               tls->ctx.spill_gpr[0] == 0x77770001ULL);
    }
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096, AOTX_WIN_PAGE_READWRITE,
                                    &oldp) == 0 &&
                  oldp == AOTX_WIN_PAGE_EXECUTE_READ);
    uint32_t vp_b = 0x77770002u;
    struct aotx_vmem_fault_result wr_res;
    vok = vok && (aotx_vmem_checked_write(&vm, g1_sp0 + 1ULL, &vp_b, 4, &tls->smc,
                                          &tls->ctx, &wr_res) == 0);
    vok = vok && (aotx_vmem_protect(&vm, g1_sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                    &oldp) == 0);
    for (int i = 0; i < 5 && vok; i++) {
        prep_call(tls);
        vok = (aotx_smc_run(&tls->smc, &tls->ctx, g1_sp0) == AOTX_S1_OK &&
               tls->ctx.spill_gpr[0] == 0x77770002ULL);
    }
    vok = vok && (aotx_check_no_rwx_maps() == 0);
    sum->vmem16k_vprotect_wx_ok = vok;

    sum->rwx_requests_rejected = vm.rwx_requests_rejected;
    sum->guard_traps = vm.guard_traps;
    sum->mixed_rw_emulated_ops = vm.mixed_rw_emulated_ops;
    *jit_len_io += tls->jit_cache.dump_len;

    aotx_mt_thread_destroy(tls);
    aotx_vmem_destroy(&vm);
    free(tls);
}

/* ---- Test 7: 4 concurrent pthreads TLS/sigaltstack/JIT/SMC/VEH isolation ---- */
struct mt_iso_worker_arg {
    uint32_t tid;
    uint64_t cookie;
    struct aotx_mt_veh_registry *veh;
    struct simple_barrier *bar;
    int exit_ok;
    int jit_ok;
    uint32_t cookie_mismatches;
    uint32_t faults_handled;
};

static int32_t mt_iso_veh_cb(struct aotx_mt_tls_state *tls, uint32_t exc_code,
                             uint64_t fault_va, int is_write, void *user) {
    (void)fault_va;
    (void)is_write;
    (void)user;
    struct aotx_mt_tls_state *cur = aotx_mt_current_tls();
    uint64_t expect = 0xC0000000ULL | ((uint64_t)(tls->thread_id + 1u) << 16);
    if (cur != tls || tls->thread_cookie != expect || !tls->last_ran_on_altstack) {
        tls->cookie_mismatches++;
        return 0;
    }
    if (exc_code == AOTX_STATUS_ACCESS_VIOLATION_42)
        return -1; /* CONTINUE_EXECUTION */
    return 0;
}

static void *mt_iso_worker(void *raw) {
    struct mt_iso_worker_arg *arg = (struct mt_iso_worker_arg *)raw;
    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_vmem_create(&vm, 32768, 16384) != 0) {
        free(tls);
        arg->exit_ok = 0;
        return NULL;
    }
    if (aotx_mt_thread_init(tls, arg->tid, arg->cookie, &vm, 16384, 32, NULL,
                            0) != 0) {
        aotx_vmem_destroy(&vm);
        free(tls);
        arg->exit_ok = 0;
        return NULL;
    }

    uint64_t sp_code = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL;  /* granule 0 */
    uint64_t sp_noacc = (uint64_t)(uintptr_t)vm.guest_base + 0x4000ULL; /* granule 1 */
    write_mov_eax_ret(vm.rw_alias, (arg->tid + 1u) * 1000u);
    int ok = (aotx_vmem_protect(&vm, sp_code, 4096, AOTX_WIN_PAGE_EXECUTE_READ,
                                NULL) == 0);
    ok = ok && (aotx_vmem_protect(&vm, sp_noacc, 4096, AOTX_WIN_PAGE_NOACCESS,
                                  NULL) == 0);

    for (int i = 0; i < 5 && ok; i++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp_code) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == (uint64_t)((arg->tid + 1u) * 1000u));
    }

    barrier_wait(arg->bar);

    for (uint32_t iter = 1; iter <= 20 && ok; iter++) {
        /* 1. Trigger real SIGSEGV on private NOACCESS subpage -> shared VEH! */
        uint64_t dummy = 0;
        uint32_t rc = aotx_mt_guarded_access(tls, &vm, arg->veh,
                                             sp_noacc + 0x20ULL, 0, &dummy);
        if (rc != 0 || tls->last_fault_va != sp_noacc + 0x20ULL ||
            !tls->last_ran_on_altstack) {
            ok = 0;
            break;
        }
        /* 2. Periodically SMC self-patch private code & recompile in private JIT! */
        if ((iter % 4u) == 0) {
            uint32_t nv = (arg->tid + 1u) * 1000u + iter;
            ok = ok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx,
                                                  sp_code + 1ULL, &nv, 4) == 0);
            for (int r = 0; r < 5 && ok; r++) {
                prep_call(tls);
                ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp_code) == AOTX_S1_OK &&
                      tls->ctx.spill_gpr[0] == (uint64_t)nv);
            }
        } else {
            uint32_t cur_v = (arg->tid + 1u) * 1000u + (iter - (iter % 4u));
            prep_call(tls);
            ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp_code) == AOTX_S1_OK &&
                  tls->ctx.spill_gpr[0] == (uint64_t)cur_v);
        }
    }

    arg->jit_ok = (tls->jit_cache.compiles >= 2u && tls->jit_cache.hits >= 10u);
    arg->cookie_mismatches = tls->cookie_mismatches;
    arg->faults_handled = tls->handled_faults;
    arg->exit_ok = ok && (tls->cookie_mismatches == 0);

    aotx_mt_thread_destroy(tls);
    aotx_vmem_destroy(&vm);
    free(tls);
    return NULL;
}

/* ---- Test 8: Concurrent VEH Add/Remove + real SIGSEGV dispatch ---- */
struct mt_veh_stress_arg {
    uint32_t tid;
    struct aotx_mt_veh_registry *veh;
    struct simple_barrier *bar;
    int is_mutator;
    int ok;
    uint32_t mismatches;
};

static int32_t stress_noop_veh(struct aotx_mt_tls_state *tls, uint32_t exc_code,
                               uint64_t fault_va, int is_write, void *user) {
    (void)tls;
    (void)exc_code;
    (void)fault_va;
    (void)is_write;
    (void)user;
    return 0; /* CONTINUE_SEARCH */
}

static int32_t stress_base_veh(struct aotx_mt_tls_state *tls, uint32_t exc_code,
                               uint64_t fault_va, int is_write, void *user) {
    (void)fault_va;
    (void)is_write;
    (void)user;
    if (aotx_mt_current_tls() != tls) {
        tls->cookie_mismatches++;
        return 0;
    }
    return (exc_code == AOTX_STATUS_ACCESS_VIOLATION_42) ? -1 : 0;
}

static void *mt_veh_stress_worker(void *raw) {
    struct mt_veh_stress_arg *arg = (struct mt_veh_stress_arg *)raw;
    if (arg->is_mutator) {
        barrier_wait(arg->bar);
        int ok = 1;
        for (int i = 0; i < 200; i++) {
            uint64_t h = aotx_mt_veh_add(arg->veh, (i & 1), stress_noop_veh, NULL);
            if (!h) {
                ok = 0;
                break;
            }
            if (!aotx_mt_veh_remove(arg->veh, h)) {
                ok = 0;
                break;
            }
        }
        arg->ok = ok;
        return NULL;
    }

    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_vmem_create(&vm, 16384, 16384) != 0) {
        free(tls);
        arg->ok = 0;
        return NULL;
    }
    if (aotx_mt_thread_init(tls, arg->tid, 0xE0000000ULL | arg->tid, &vm, 0, 0,
                            NULL, 0) != 0) {
        aotx_vmem_destroy(&vm);
        free(tls);
        arg->ok = 0;
        return NULL;
    }
    uint64_t noacc = (uint64_t)(uintptr_t)vm.guest_base;
    int ok = (aotx_vmem_protect(&vm, noacc, 4096, AOTX_WIN_PAGE_NOACCESS,
                                NULL) == 0);
    barrier_wait(arg->bar);
    for (int i = 0; i < 200 && ok; i++) {
        uint64_t v = 0;
        if (aotx_mt_guarded_access(tls, &vm, arg->veh, noacc + 0x40ULL, 0, &v) != 0)
            ok = 0;
    }
    arg->mismatches = tls->cookie_mismatches;
    arg->ok = ok && (tls->cookie_mismatches == 0);
    aotx_mt_thread_destroy(tls);
    aotx_vmem_destroy(&vm);
    free(tls);
    return NULL;
}

static void run_mt_suite(struct w4_2_summary *sum) {
    /* Test 7: 4 concurrent pthreads TLS isolation */
    struct aotx_mt_veh_registry veh7;
    struct simple_barrier bar7;
    if (aotx_mt_veh_init(&veh7) != 0)
        return;
    uint64_t h7 = aotx_mt_veh_add(&veh7, 1, mt_iso_veh_cb, NULL);
    barrier_init(&bar7, 4);

    pthread_t th7[4];
    struct mt_iso_worker_arg args7[4];
    memset(args7, 0, sizeof(args7));
    for (uint32_t i = 0; i < 4; i++) {
        args7[i].tid = i;
        args7[i].cookie = 0xC0000000ULL | ((uint64_t)(i + 1u) << 16);
        args7[i].veh = &veh7;
        args7[i].bar = &bar7;
        pthread_create(&th7[i], NULL, mt_iso_worker, &args7[i]);
    }
    int all_ok = (h7 != 0), all_jit = 1;
    uint32_t mismatches = 0;
    for (uint32_t i = 0; i < 4; i++) {
        pthread_join(th7[i], NULL);
        all_ok = all_ok && args7[i].exit_ok;
        all_jit = all_jit && args7[i].jit_ok;
        mismatches += args7[i].cookie_mismatches;
    }
    sum->threads = 4;
    sum->all_threads_exit_ok = all_ok;
    sum->per_thread_jit_ok = all_jit;
    sum->thread_cookie_mismatches = mismatches;
    sum->mt_tls_isolation_ok = all_ok && all_jit && (mismatches == 0);
    barrier_destroy(&bar7);
    aotx_mt_veh_destroy(&veh7);

    /* Test 8: Concurrent VEH Add/Remove + real SIGSEGV dispatch */
    struct aotx_mt_veh_registry veh8;
    struct simple_barrier bar8;
    if (aotx_mt_veh_init(&veh8) != 0)
        return;
    uint64_t hb = aotx_mt_veh_add(&veh8, 0, stress_base_veh, NULL);
    barrier_init(&bar8, 4);

    pthread_t th8[4];
    struct mt_veh_stress_arg args8[4];
    memset(args8, 0, sizeof(args8));
    for (uint32_t i = 0; i < 4; i++) {
        args8[i].tid = 10u + i;
        args8[i].veh = &veh8;
        args8[i].bar = &bar8;
        args8[i].is_mutator = (i < 2u) ? 1 : 0;
        pthread_create(&th8[i], NULL, mt_veh_stress_worker, &args8[i]);
    }
    int s_ok = (hb != 0);
    for (uint32_t i = 0; i < 4; i++) {
        pthread_join(th8[i], NULL);
        s_ok = s_ok && args8[i].ok;
        sum->thread_cookie_mismatches += args8[i].mismatches;
    }
    sum->veh_total_adds = atomic_load(&veh8.total_adds);
    sum->veh_total_removes = atomic_load(&veh8.total_removes);
    sum->veh_total_dispatches = atomic_load(&veh8.total_dispatches);
    sum->mt_veh_concurrent_add_remove_ok =
        s_ok && (sum->veh_total_adds >= 400ULL) &&
        (sum->veh_total_removes >= 400ULL) &&
        (sum->veh_total_dispatches >= 400ULL);
    barrier_destroy(&bar8);
    aotx_mt_veh_destroy(&veh8);
}

/* ---- Audit regression suite: F1, F3, F4, F5, F6, F7 ---- */

static _Atomic uint32_t g_f1_unreg_bus_hits;

static void f1_sigbus_chain_handler(int signo) {
    if (signo == SIGBUS)
        atomic_fetch_add_explicit(&g_f1_unreg_bus_hits, 1u, memory_order_relaxed);
}

static void *f1_unreg_thread(void *arg) {
    int *ok = (int *)arg;
    /* Unregistered thread: NOT in g_tls_slots. Delivering SIGBUS enters
     * w4_2_mt_sig_handler without emutls/malloc/locks and chains cleanly! */
    int before = (aotx_mt_current_tls() == NULL);
    int krc = pthread_kill(pthread_self(), SIGBUS);
    *ok = (before && krc == 0 && aotx_mt_current_tls() == NULL);
    return NULL;
}

static void *f3_rollback_thread(void *arg) {
    int *ok_out = (int *)arg;
    struct aotx_vmem_arena vm;
    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_vmem_create(&vm, 16384, 16384) != 0) {
        free(tls);
        *ok_out = 0;
        return NULL;
    }
    stack_t before, after;
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));
    int ok = (sigaltstack(NULL, &before) == 0);
    /* Force error path AFTER sigaltstack install: jit_max_slots > AOTX_S1_MAX_JIT_SLOTS. */
    int rc = aotx_mt_thread_init(tls, 77, 0xF3000077ULL, &vm, 16384,
                                 AOTX_S1_MAX_JIT_SLOTS + 1u, NULL, 0);
    ok = ok && (rc == -EINVAL) && (tls->altstack_installed == 0) &&
         (tls->tls_slot_idx == -1) && (aotx_mt_current_tls() == NULL);
    ok = ok && (sigaltstack(NULL, &after) == 0) &&
         (after.ss_flags == before.ss_flags) && (after.ss_sp == before.ss_sp);
    aotx_vmem_destroy(&vm);
    free(tls);
    *ok_out = ok;
    return NULL;
}

struct f5_user_box {
    uint64_t magic;
};

struct f5_worker_arg {
    struct aotx_mt_veh_registry *veh;
    struct simple_barrier *bar;
    uint32_t tid;
    int is_mutator;
    int ok;
    uint64_t user_reads;
    uint32_t bad_magic;
};

static int32_t f5_user_cb(struct aotx_mt_tls_state *tls, uint32_t exc_code,
                          uint64_t fault_va, int is_write, void *user) {
    (void)exc_code;
    (void)fault_va;
    (void)is_write;
    struct f5_user_box *box = (struct f5_user_box *)user;
    if (!box || box->magic != 0x55AA123498765432ULL) {
        tls->cookie_mismatches++;
        return 0;
    }
    sched_yield();
    if (box->magic != 0x55AA123498765432ULL) {
        tls->cookie_mismatches++;
        return 0;
    }
    return 0; /* CONTINUE_SEARCH */
}

struct f5_self_rem_ctx {
    struct aotx_mt_veh_registry *veh;
    uint64_t handle;
    int removed;
};

static int32_t f5_self_remove_cb(struct aotx_mt_tls_state *tls, uint32_t exc_code,
                                 uint64_t fault_va, int is_write, void *user) {
    (void)tls;
    (void)exc_code;
    (void)fault_va;
    (void)is_write;
    struct f5_self_rem_ctx *sc = (struct f5_self_rem_ctx *)user;
    sc->removed = aotx_mt_veh_remove(sc->veh, sc->handle);
    return -1;
}

static void *f5_worker(void *raw) {
    struct f5_worker_arg *a = (struct f5_worker_arg *)raw;
    if (a->is_mutator) {
        barrier_wait(a->bar);
        int ok = 1;
        for (int i = 0; i < 80; i++) {
            struct f5_user_box *box =
                (struct f5_user_box *)malloc(sizeof(*box));
            if (!box) {
                ok = 0;
                break;
            }
            box->magic = 0x55AA123498765432ULL;
            uint64_t h = aotx_mt_veh_add(a->veh, 1, f5_user_cb, box);
            if (!h) {
                free(box);
                ok = 0;
                break;
            }
            sched_yield();
            if (!aotx_mt_veh_remove(a->veh, h)) {
                free(box);
                ok = 0;
                break;
            }
            /* Poison & free immediately after remove: drain guarantees 0 UAF/races! */
            box->magic = 0xDEADDEADDEADDEADULL;
            free(box);
        }
        a->ok = ok;
        return NULL;
    }

    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    if (!tls || aotx_mt_thread_init(tls, a->tid, 0xF5000000ULL | a->tid, NULL,
                                    0, 0, NULL, 0) != 0) {
        free(tls);
        a->ok = 0;
        return NULL;
    }
    barrier_wait(a->bar);
    int ok = 1;
    for (int i = 0; i < 200; i++) {
        if (aotx_mt_veh_dispatch(a->veh, tls, AOTX_STATUS_ACCESS_VIOLATION_42,
                                 0x2000ULL + (uint64_t)i, 0) != -1) {
            ok = 0;
            break;
        }
    }
    a->bad_magic = tls->cookie_mismatches;
    a->ok = ok && (tls->cookie_mismatches == 0);
    aotx_mt_thread_destroy(tls);
    free(tls);
    return NULL;
}

static void run_audit_fixes_suite(struct w4_2_summary *sum) {
    /* F1: Unregistered thread signal path (zero emutls / zero locks). */
    aotx_mt_uninstall_sig_handlers();
    struct sigaction sa, prev_bus;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = f1_sigbus_chain_handler;
    sigemptyset(&sa.sa_mask);
    atomic_store(&g_f1_unreg_bus_hits, 0u);
    int f1_ok = (sigaction(SIGBUS, &sa, &prev_bus) == 0);
    f1_ok = f1_ok && (aotx_mt_install_sig_handlers() == 0);
    pthread_t th1;
    int th1_ok = 0;
    if (f1_ok && pthread_create(&th1, NULL, f1_unreg_thread, &th1_ok) == 0) {
        pthread_join(th1, NULL);
    }
    aotx_mt_uninstall_sig_handlers();
    sigaction(SIGBUS, &prev_bus, NULL);
    f1_ok = f1_ok && th1_ok && (atomic_load(&g_f1_unreg_bus_hits) == 1u) &&
            (aotx_mt_install_sig_handlers() == 0);
    sum->f1_no_emutls_signal_ok = f1_ok;

    /* F3: Error-path rollback of sigaltstack & TLS slot without dangling pointers. */
    pthread_t th3;
    int f3_ok = 0;
    if (pthread_create(&th3, NULL, f3_rollback_thread, &f3_ok) == 0)
        pthread_join(th3, NULL);
    sum->f3_init_rollback_ok = f3_ok;

    /* F4: Cross-subpage 8-byte bounds checks (RW|NOACCESS, RW|GUARD, end, overflow). */
    {
        struct aotx_vmem_arena vm;
        struct aotx_mt_tls_state *tls =
            (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
        int f4_ok = (tls != NULL && aotx_vmem_create(&vm, 16384, 16384) == 0);
        if (f4_ok && aotx_mt_thread_init(tls, 44, 0xF4000044ULL, &vm, 0, 0,
                                         NULL, 0) != 0) {
            aotx_vmem_destroy(&vm);
            free(tls);
            f4_ok = 0;
            tls = NULL;
        }
        if (f4_ok) {
            uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL;
            uint64_t sp1 = (uint64_t)(uintptr_t)vm.guest_base + 0x1000ULL;
            uint64_t sp2 = (uint64_t)(uintptr_t)vm.guest_base + 0x2000ULL;
            uint64_t sp3 = (uint64_t)(uintptr_t)vm.guest_base + 0x3000ULL;
            uint32_t orig0 = 0xA1B2C3D4u, orig2 = 0x11223344u;
            memcpy(vm.rw_alias + 0x0FFC, &orig0, 4);
            memcpy(vm.rw_alias + 0x2FFC, &orig2, 4);
            f4_ok = f4_ok && (aotx_vmem_protect(&vm, sp1, 4096,
                                                AOTX_WIN_PAGE_NOACCESS, NULL) == 0);
            f4_ok = f4_ok && (aotx_vmem_protect(&vm, sp3, 4096,
                                                AOTX_WIN_PAGE_READWRITE |
                                                    AOTX_WIN_PAGE_GUARD,
                                                NULL) == 0);
            uint64_t v = 0x5566778899AABBCCULL;
            /* Straddle sp0 (RW) | sp1 (NOACCESS): must reject without modifying sp0! */
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL, sp0 + 0xFFCULL, 1,
                                            &v) == AOTX_STATUS_ACCESS_VIOLATION_42);
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL, sp0 + 0xFFCULL, 0,
                                            &v) == AOTX_STATUS_ACCESS_VIOLATION_42);
            uint32_t after0 = 0;
            memcpy(&after0, vm.rw_alias + 0x0FFC, 4);
            f4_ok = f4_ok && (after0 == orig0);
            /* Straddle sp2 (RW) | sp3 (GUARD): 1st fails GUARD without modifying sp2, 2nd succeeds! */
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL, sp2 + 0xFFCULL, 1,
                                            &v) == AOTX_STATUS_GUARD_PAGE_VIOLATION);
            uint32_t after2 = 0;
            memcpy(&after2, vm.rw_alias + 0x2FFC, 4);
            f4_ok = f4_ok && (after2 == orig2);
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL, sp2 + 0xFFCULL, 1,
                                            &v) == 0);
            /* End-of-arena straddle and u64 wrap-around overflow must be rejected! */
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL,
                                            sp0 + vm.total_bytes - 4ULL, 1,
                                            &v) == AOTX_STATUS_ACCESS_VIOLATION_42);
            f4_ok = f4_ok &&
                    (aotx_mt_guarded_access(tls, &vm, NULL, UINT64_MAX - 2ULL,
                                            0, &v) == AOTX_STATUS_ACCESS_VIOLATION_42);
            aotx_mt_thread_destroy(tls);
            aotx_vmem_destroy(&vm);
            free(tls);
        }
        sum->f4_cross_subpage_bounds_ok = f4_ok;
    }

    /* F5: Concurrent VEH Remove + immediate free(user) + self-remove no-deadlock. */
    {
        struct aotx_mt_veh_registry veh;
        struct simple_barrier bar;
        int f5_ok = (aotx_mt_veh_init(&veh) == 0);
        if (f5_ok) {
            uint64_t hbase = aotx_mt_veh_add(&veh, 0, stress_base_veh, NULL);
            f5_ok = (hbase != 0);
            barrier_init(&bar, 4);
            pthread_t th[4];
            struct f5_worker_arg args[4];
            memset(args, 0, sizeof(args));
            for (uint32_t i = 0; i < 4; i++) {
                args[i].veh = &veh;
                args[i].bar = &bar;
                args[i].tid = 50u + i;
                args[i].is_mutator = (i < 2u);
                pthread_create(&th[i], NULL, f5_worker, &args[i]);
            }
            for (uint32_t i = 0; i < 4; i++) {
                pthread_join(th[i], NULL);
                f5_ok = f5_ok && args[i].ok && (args[i].bad_magic == 0);
            }
            /* Self-remove inside callback must not deadlock! */
            struct aotx_mt_tls_state *stls =
                (struct aotx_mt_tls_state *)calloc(1, sizeof(*stls));
            if (stls &&
                aotx_mt_thread_init(stls, 59, 0xF5000059ULL, NULL, 0, 0, NULL,
                                    0) == 0) {
                struct f5_self_rem_ctx sc = {&veh, 0, 0};
                sc.handle = aotx_mt_veh_add(&veh, 1, f5_self_remove_cb, &sc);
                int32_t sr = aotx_mt_veh_dispatch(&veh, stls,
                                                  AOTX_STATUS_ACCESS_VIOLATION_42,
                                                  0x3000ULL, 0);
                f5_ok = f5_ok && (sc.handle != 0 && sr == -1 && sc.removed == 1);
                aotx_mt_thread_destroy(stls);
            } else {
                f5_ok = 0;
            }
            free(stls);
            barrier_destroy(&bar);
            aotx_mt_veh_destroy(&veh);
        }
        sum->f5_veh_drain_ok = f5_ok;
    }

    /* F6: Defer eviction when active_jit_depth > 0 even with force_reset_on_smc == 0,
     * plus verify immediate-reset clears slot_ranges. */
    {
        struct aotx_vmem_arena vm;
        struct aotx_mt_tls_state *tls =
            (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
        int f6_ok = (tls != NULL && aotx_vmem_create(&vm, 16384, 16384) == 0);
        if (f6_ok && aotx_mt_thread_init(tls, 66, 0xF6000066ULL, &vm, 16384, 4,
                                         NULL, 0) != 0) {
            aotx_vmem_destroy(&vm);
            free(tls);
            f6_ok = 0;
            tls = NULL;
        }
        if (f6_ok) {
            uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base;
            for (uint32_t k = 0; k < 5; k++)
                write_mov_eax_ret(vm.rw_alias + (size_t)k * 16u, 0x6000u + k);
            f6_ok = f6_ok && (aotx_vmem_protect(&vm, sp0, 4096,
                                                AOTX_WIN_PAGE_EXECUTE_READ,
                                                NULL) == 0);
            /* Fill all 4 JIT slots. */
            for (uint32_t k = 0; k < 4 && f6_ok; k++) {
                for (int r = 0; r < 5 && f6_ok; r++) {
                    prep_call(tls);
                    f6_ok = (aotx_smc_run(&tls->smc, &tls->ctx,
                                          sp0 + (uint64_t)k * 16ULL) ==
                                 AOTX_S1_OK &&
                             tls->ctx.spill_gpr[0] == (uint64_t)(0x6000u + k));
                }
            }
            f6_ok = f6_ok && (tls->jit_cache.slot_count == 4u &&
                              tls->jit_cache.evictions == 0u &&
                              tls->smc.force_reset_on_smc == 0);
            /* Enter active JIT depth > 0 and run 5th block -> MUST defer eviction! */
            aotx_smc_enter_jit(&tls->smc);
            for (int r = 0; r < 5 && f6_ok; r++) {
                prep_call(tls);
                f6_ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0 + 64ULL) ==
                             AOTX_S1_OK &&
                         tls->ctx.spill_gpr[0] == 0x6004ULL);
            }
            f6_ok = f6_ok && (tls->jit_cache.evictions == 0u &&
                              tls->jit_cache.slot_count == 4u &&
                              tls->smc.pending_epoch_reset == 1u);
            aotx_smc_leave_jit(&tls->smc, &tls->ctx);
            f6_ok = f6_ok && (tls->smc.pending_epoch_reset == 0u &&
                              tls->jit_cache.slot_count == 0u &&
                              tls->jit_cache.evictions == 1u &&
                              tls->smc.slot_ranges[0].valid == 0);
            /* Immediate reset at active_jit_depth == 0 also clears slot_ranges! */
            for (int r = 0; r < 5 && f6_ok; r++) {
                prep_call(tls);
                f6_ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0) == AOTX_S1_OK);
            }
            f6_ok = f6_ok && (tls->smc.slot_ranges[0].valid == 1);
            tls->smc.force_reset_on_smc = 1;
            uint32_t nv = 0x6099u;
            f6_ok = f6_ok && (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx,
                                                        sp0 + 1ULL, &nv, 4) == 0);
            f6_ok = f6_ok && (tls->jit_cache.slot_count == 0u &&
                              tls->smc.slot_ranges[0].valid == 0);
            aotx_mt_thread_destroy(tls);
            aotx_vmem_destroy(&vm);
            free(tls);
        }
        sum->f6_depth_eviction_ok = f6_ok;
    }

    /* F7: 0x88 AH/CH/DH/BH high-byte store + accurate aotx_smc_measure_block_bytes. */
    {
        struct aotx_vmem_arena vm;
        struct aotx_mt_tls_state *tls =
            (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
        int f7_ok = (tls != NULL && aotx_vmem_create(&vm, 32768, 16384) == 0);
        if (f7_ok && aotx_mt_thread_init(tls, 77, 0xF7000077ULL, &vm, 16384, 16,
                                         NULL, 0) != 0) {
            aotx_vmem_destroy(&vm);
            free(tls);
            f7_ok = 0;
            tls = NULL;
        }
        if (f7_ok) {
            uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL;
            uint64_t sp4 = (uint64_t)(uintptr_t)vm.guest_base + 0x4000ULL;
            /* Compile dummy block on sp0 so sp0 has HAS_JIT_CODE (PROT_READ write-track). */
            write_mov_eax_ret(vm.rw_alias, 0x70000001u);
            /* 88 21 C3 = mov [rcx], ah; ret | 88 39 C3 = mov [rcx], bh; ret */
            const uint8_t st_ah[] = {0x88u, 0x21u, 0xC3u};
            const uint8_t st_bh[] = {0x88u, 0x39u, 0xC3u};
            memcpy(vm.rw_alias + 0x4000, st_ah, sizeof(st_ah));
            memcpy(vm.rw_alias + 0x4010, st_bh, sizeof(st_bh));
            /* Measurement probes on sp4 (+0x40: 41 90 C3, +0x50: 90 FF D0 C3, +0x60: 90 01 01 C3). */
            const uint8_t m_xchg[] = {0x41u, 0x90u, 0xC3u};
            const uint8_t m_callr[] = {0x90u, 0xFFu, 0xD0u, 0xC3u};
            const uint8_t m_rmw[] = {0x90u, 0x01u, 0x01u, 0xC3u};
            memcpy(vm.rw_alias + 0x4040, m_xchg, sizeof(m_xchg));
            memcpy(vm.rw_alias + 0x4050, m_callr, sizeof(m_callr));
            memcpy(vm.rw_alias + 0x4060, m_rmw, sizeof(m_rmw));
            f7_ok = f7_ok && (aotx_vmem_protect(&vm, sp0, 4096,
                                                AOTX_WIN_PAGE_EXECUTE_READ,
                                                NULL) == 0);
            f7_ok = f7_ok && (aotx_vmem_protect(&vm, sp4, 4096,
                                                AOTX_WIN_PAGE_EXECUTE_READ,
                                                NULL) == 0);
            for (int r = 0; r < 5 && f7_ok; r++) {
                prep_call(tls);
                f7_ok = (aotx_smc_run(&tls->smc, &tls->ctx, sp0) == AOTX_S1_OK);
            }
            /* Switch sp0 to RW (HAS_JIT_CODE keeps OS granule 0 at PROT_READ). */
            f7_ok = f7_ok && (aotx_vmem_protect(&vm, sp0, 4096,
                                                AOTX_WIN_PAGE_READWRITE,
                                                NULL) == 0);
            /* Execute mov [rcx], ah -> traps SIGSEGV -> must store 0xAA (not SPL!). */
            prep_call(tls);
            tls->ctx.spill_gpr[0] = 0x112233445566AA77ULL; /* AH = 0xAA */
            tls->ctx.spill_gpr[1] = sp0 + 0x100ULL;
            f7_ok = f7_ok && (aotx_smc_run(&tls->smc, &tls->ctx, sp4) == AOTX_S1_OK &&
                              vm.rw_alias[0x100] == 0xAAu);
            /* Execute mov [rcx], bh -> traps SIGSEGV -> must store 0xBB (not DIL!). */
            prep_call(tls);
            tls->ctx.spill_gpr[3] = 0x000000000000BB99ULL; /* BH = 0xBB */
            tls->ctx.spill_gpr[7] = 0x0000000000000022ULL; /* DIL = 0x22 != 0xBB */
            tls->ctx.spill_gpr[1] = sp0 + 0x101ULL;
            f7_ok = f7_ok &&
                    (aotx_smc_run(&tls->smc, &tls->ctx, sp4 + 0x10ULL) ==
                         AOTX_S1_OK &&
                     vm.rw_alias[0x101] == 0xBBu);
            /* Verify block measurement stops accurately on 41 90, FF /2, and mem-RMW. */
            f7_ok = f7_ok &&
                    (aotx_smc_measure_block_bytes(&tls->s1_eng, sp4 + 0x40ULL) == 1u) &&
                    (aotx_smc_measure_block_bytes(&tls->s1_eng, sp4 + 0x50ULL) == 1u) &&
                    (aotx_smc_measure_block_bytes(&tls->s1_eng, sp4 + 0x60ULL) == 1u);
            aotx_mt_thread_destroy(tls);
            aotx_vmem_destroy(&vm);
            free(tls);
        }
        sum->f7_ah_bh_store_ok = f7_ok;
    }
}

/* A owns no slots in B's cache. Joining A orders the test, not the shootdown. */
struct patch_target { struct aotx_vmem_arena *vm; uint64_t addr; };
static void *patch_shared(void *arg) {
    struct patch_target *target = arg;
    struct aotx_vmem_arena *vm = target->vm;
    struct aotx_smc_tracker writer;
    aotx_smc_init(&writer, vm, NULL, NULL);
    uint32_t value = 42;
    return aotx_smc_patch_guest_code(&writer, NULL, target->addr, &value, sizeof(value)) == 0
        ? vm : NULL;
}

static void *run_shared(void *arg) {
    struct aotx_vmem_arena *vm = arg;
    struct aotx_mt_tls_state *tls = calloc(1, sizeof(*tls));
    if (!tls || aotx_mt_thread_init(tls, 81, 81, vm, 16384, 16, NULL, 0)) {
        free(tls);
        return NULL;
    }
    uint64_t base = (uintptr_t)vm->guest_base;
    int ok = 1;
    for (int i = 0; i < 6; ++i) {
        prep_call(tls);
        ok &= aotx_smc_run(&tls->smc, &tls->ctx, base) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 17;
    }
    pthread_t writer;
    void *result = NULL;
    struct patch_target target = {vm, base + 1};
    ok = ok && tls->jit_cache.hits && !pthread_create(&writer, NULL, patch_shared, &target)
         && !pthread_join(writer, &result) && result == vm;
    tls->smc.force_reset_on_smc = 1;
    aotx_smc_enter_jit(&tls->smc);
    prep_call(tls);
    ok = ok && aotx_smc_run(&tls->smc, &tls->ctx, base) == AOTX_S1_OK &&
         tls->ctx.spill_gpr[0] == 42 && tls->smc.invalidations == 1 &&
         tls->smc.pending_epoch_reset && tls->jit_cache.slot_count > 0;
    aotx_smc_leave_jit(&tls->smc, &tls->ctx);
    ok = ok && !tls->smc.pending_epoch_reset && !tls->jit_cache.slot_count;
    for (int i = 0; i < 6 && ok; ++i) {
        prep_call(tls);
        ok = aotx_smc_run(&tls->smc, &tls->ctx, base) == AOTX_S1_OK &&
             tls->ctx.spill_gpr[0] == 42;
    }
    ok = ok && tls->smc.recompiles > 0;
    aotx_mt_thread_destroy(tls);
    free(tls);
    return ok ? arg : NULL;
}

/* B8 at the last RX byte; imm32 and RET live entirely on page two. */
static int f8_fault(struct aotx_mt_tls_state *tls, uint64_t rip, uint32_t prot, uint32_t nt) {
    if (aotx_vmem_protect(tls->smc.vmem, rip + 1, 4096, prot, NULL)) return 0;
    uint32_t hits = tls->jit_cache.hits;
    prep_call(tls);
    return aotx_smc_run(&tls->smc, &tls->ctx, rip) == AOTX_S1_ERR_BOUNDS &&
        tls->s1_eng.last_ntstatus == nt && tls->s1_eng.last_rip == rip &&
        !tls->ctx.spill_gpr[0] && tls->jit_cache.hits == hits;
}

static void run_f8_span(struct w4_2_summary *sum, int alias) {
    struct aotx_vmem_arena vm;
    int span = 0, perms = 0;
    if (aotx_vmem_create(&vm, 16384, 16384)) goto done;
    struct aotx_mt_tls_state *tls = calloc(1, sizeof(*tls));
    if (!tls || aotx_mt_thread_init(tls, 83, 83, &vm, 16384, 16, NULL, 0)) goto out;
    uint64_t base = (uintptr_t)vm.guest_base, rip = base + 4095;
    uint32_t rx = AOTX_WIN_PAGE_EXECUTE_READ, av = AOTX_STATUS_ACCESS_VIOLATION_42;
    write_mov_eax_ret(vm.rw_alias + 4095, 17);
    tls->s1_eng.hot_threshold = 1;
    prep_call(tls);
    if (aotx_vmem_protect(&vm, base, 8192, rx, NULL) ||
        (alias && aotx_vmem_protect(&vm, base + 8192, 4096, AOTX_WIN_PAGE_NOACCESS, NULL)) ||
        aotx_vmem_granule_posix_prot(&vm, rip) != (alias ? PROT_NONE : PROT_READ) ||
        aotx_smc_run(&tls->smc, &tls->ctx, rip) != AOTX_S1_OK || tls->ctx.spill_gpr[0] != 17 ||
        tls->jit_cache.slot_count != 1 || !tls->jit_cache.hits) goto destroy;
    struct aotx_smc_slot_range *range = &tls->smc.slot_ranges[0];
    span = range->valid && range->guest_start == rip && range->guest_end == rip + 6;
    perms = f8_fault(tls, rip, AOTX_WIN_PAGE_READWRITE, av) &&
        f8_fault(tls, rip, AOTX_WIN_PAGE_NOACCESS, av) &&
        f8_fault(tls, rip, rx | AOTX_WIN_PAGE_GUARD, AOTX_STATUS_GUARD_PAGE_VIOLATION) &&
        vm.guard_traps == 1 && !(vm.subpages[1].perms & AOTX_VPROT_GUARD);
    prep_call(tls);
    perms = perms && aotx_smc_run(&tls->smc, &tls->ctx, rip) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == 17 && vm.guard_traps == 1;
    pthread_t writer;
    struct patch_target target = {&vm, rip + 1};
    void *result = NULL;
    /* After shootdown a hot miss must not compile through a readable NX page. */
    span = span && !pthread_create(&writer, NULL, patch_shared, &target) &&
        !pthread_join(writer, &result) && result == &vm &&
        f8_fault(tls, rip, AOTX_WIN_PAGE_READONLY, av) && !range->valid &&
        tls->smc.cross_page_invalidations == 1 && tls->jit_cache.compiles == 1;
    prep_call(tls);
    span = span && !aotx_vmem_protect(&vm, rip + 1, 4096, rx, NULL) &&
        aotx_smc_run(&tls->smc, &tls->ctx, rip) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == 42 && tls->smc.recompiles == 1;
    /* Two-page compiled block: early fault on page 1 must NOT speculatively clear GUARD on page 2. */
    const uint8_t early[8] = {0x8b, 0x01, 0xb8, 17, 0, 0, 0, 0xc3};
    uint64_t rip2 = base + 4094;
    prep_call(tls);
    tls->ctx.spill_gpr[1] = tls->ctx.spill_gpr[4]; /* valid stack addr */
    perms = perms && !aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, rip2, early, sizeof(early)) &&
        aotx_smc_run(&tls->smc, &tls->ctx, rip2) == AOTX_S1_OK && tls->ctx.spill_gpr[0] == 17 &&
        !aotx_vmem_protect(&vm, base + 4096, 4096, rx | AOTX_WIN_PAGE_GUARD, NULL);
    uint32_t gt = vm.guard_traps, jh = tls->jit_cache.hits;
    prep_call(tls);
    tls->ctx.spill_gpr[1] = 0; /* faults on page 1 (mov eax, [rcx]) before reaching page 2 */
    perms = perms && aotx_smc_run(&tls->smc, &tls->ctx, rip2) == AOTX_S1_ERR_BOUNDS &&
        tls->jit_cache.hits == jh && vm.guard_traps == gt &&
        (vm.subpages[1].perms & AOTX_VPROT_GUARD);
    prep_call(tls);
    tls->ctx.spill_gpr[1] = tls->ctx.spill_gpr[4]; /* page 1 passes -> reaches GUARD on page 2 */
    perms = perms && aotx_smc_run(&tls->smc, &tls->ctx, rip2) == AOTX_S1_ERR_BOUNDS &&
        tls->s1_eng.last_ntstatus == AOTX_STATUS_GUARD_PAGE_VIOLATION &&
        tls->s1_eng.last_rip == base + 4096 && vm.guard_traps == gt + 1 &&
        !(vm.subpages[1].perms & AOTX_VPROT_GUARD);
destroy:
    aotx_mt_thread_destroy(tls);
out:
    free(tls);
    aotx_vmem_destroy(&vm);
done:
    sum->f8_full_span_compile_ok &= span;
    sum->f8_cache_hit_page2_guard_ok &= perms;
}

static void run_shared_and_fetch_suite(struct w4_2_summary *sum) {
    struct aotx_vmem_arena vm;
    if (aotx_vmem_create(&vm, 16384, 16384)) return;
    uint64_t base = (uintptr_t)vm.guest_base;
    uint32_t rx = AOTX_WIN_PAGE_EXECUTE_READ;
    write_mov_eax_ret(vm.rw_alias, 17);
    pthread_t reader;
    void *result = NULL;
    sum->mt_shared_smc_shootdown_ok = !aotx_vmem_protect(&vm, base, 4096, rx, NULL) &&
        !pthread_create(&reader, NULL, run_shared, &vm) &&
        !pthread_join(reader, &result) && result == &vm;
    struct aotx_mt_tls_state *tls = calloc(1, sizeof(*tls));
    if (!tls || aotx_mt_thread_init(tls, 82, 82, &vm, 0, 0, NULL, 0))
        goto out;
    const uint8_t lea[] = {0x48,0x8d,0x05,0x19,0,0,0,0xc3}; /* +0x100 -> +0x120 */
    const uint8_t mov[] = {0x8b,0x05,0x0a,0,0,0,0xc3};     /* +0x110 -> +0x120 */
    memcpy(vm.rw_alias + 0x100, lea, sizeof(lea));
    memcpy(vm.rw_alias + 0x110, mov, sizeof(mov));
    vm.rw_alias[0x120] = 97;
    vm.rw_alias[0xfff] = 0xc3;
    prep_call(tls);
    sum->f9_no_speculative_guard_clear_ok =
        !aotx_vmem_protect(&vm, base + 4096, 4096, rx | AOTX_WIN_PAGE_GUARD, NULL) &&
        !aotx_vmem_protect(&vm, base + 8192, 4096, AOTX_WIN_PAGE_NOACCESS, NULL) &&
        aotx_smc_run(&tls->smc, &tls->ctx, base + 0xfff) == AOTX_S1_OK &&
        (vm.subpages[1].perms & AOTX_VPROT_GUARD) && !vm.guard_traps && !vm.access_violations;
    vm.rw_alias[0xfff] = 0xb8; /* mov eax,imm32 actually crosses into GUARD */
    prep_call(tls);
    sum->f9_no_speculative_guard_clear_ok &=
        aotx_smc_run(&tls->smc, &tls->ctx, base + 0xfff) == AOTX_S1_ERR_BOUNDS &&
        tls->s1_eng.last_ntstatus == AOTX_STATUS_GUARD_PAGE_VIOLATION && vm.guard_traps == 1;
    prep_call(tls);
    int ok = aotx_vmem_granule_posix_prot(&vm, base) == PROT_NONE &&
        aotx_smc_run(&tls->smc, &tls->ctx, base + 0x100) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == base + 0x120;
    prep_call(tls);
    sum->f10_alias_rip_rel_ok =
        aotx_smc_run(&tls->smc, &tls->ctx, base + 0x110) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == 97 && ok;
    /* call +3; ret; padding; mov rax,[rsp]; ret: observe the logical return RIP. */
    const uint8_t call[] = {0xe8,3,0,0,0,0xc3,0,0,0x48,0x8b,4,0x24,0xc3};
    memcpy(vm.rw_alias + 0x140, call, sizeof(call));
    prep_call(tls);
    sum->f10_alias_rip_rel_ok &=
        aotx_smc_run(&tls->smc, &tls->ctx, base + 0x140) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == base + 0x145;
    /* Force a real data fault at the very end: mov eax,[rcx]; ret. */
    memcpy(vm.rw_alias + vm.total_bytes - 3, "\x8b\x01\xc3", 3);
    prep_call(tls);
    tls->ctx.spill_gpr[1] = base + 0x120;
    sum->f11_arena_tail_safe_ok =
        !aotx_vmem_protect(&vm, base + vm.total_bytes - 4096, 4096, rx, NULL) &&
        aotx_smc_run(&tls->smc, &tls->ctx, base + vm.total_bytes - 3) == AOTX_S1_OK &&
        tls->ctx.spill_gpr[0] == 97;
    vm.rw_alias[vm.total_bytes - 1] = 0x48; /* truncated REX */
    prep_call(tls);
    sum->f11_arena_tail_safe_ok &=
        aotx_smc_run(&tls->smc, &tls->ctx, base + vm.total_bytes - 1) == AOTX_S1_ERR_BOUNDS &&
        tls->s1_eng.last_ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42;
    aotx_mt_thread_destroy(tls);
out:
    free(tls);
    aotx_vmem_destroy(&vm);
}

/* ---- W6-1: W5-3-N1 Stage 1B JIT branch-patch bounds safety regression ---- */
static size_t emit_x86_pad_words(uint8_t *buf, size_t pos, uint32_t words) {
    static const uint8_t m64[10] = {0x48,0xB8,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11};
    while (words >= 4u) { memcpy(buf + pos, m64, 10); pos += 10; words -= 4u; }
    while (words-- > 0u) { buf[pos++] = 0x0Fu; buf[pos++] = 0xC8u; }
    return pos;
}

static const void *compile_synth_block(struct aotx_s1_jit_cache *jit,
                                       const uint8_t *code, size_t len, int bounds) {
    struct aotx_s1_engine eng;
    struct aotx_thread_context ctx = {0};
    uint64_t va = (uint64_t)(uintptr_t)code;
    aotx_s1_engine_init(&eng, 1, 100);
    if (aotx_s1_add_region(&eng, va, len, AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) != 0) return NULL;
    if (bounds) {
        eng.jit_enforce_data_bounds = 1;
        eng.jit_data_base = 0x1111222233334444ULL;
        eng.jit_data_size = 0x111122223333444CULL;
    }
    return aotx_s1_jit_compile_block(jit, &eng, &ctx, va);
}

static int run_jit_patch_bounds_test(void) {
    struct aotx_s1_jit_cache jit;
    if (aotx_s1_jit_init(&jit, 16384, 16, NULL, 0) != 0) return 0;
    int ok = 1;
    uint8_t code[512];
    static const uint8_t sub_rcx[3] = {0x48,0x2B,0x01};
    static const uint8_t heavy[8] = {0x48,0x2B,0x84,0x0A,0x88,0xA9,0xCB,0xED};

    /* 1. emit_check_data_bounds (mov rax,[rcx]; call rel32; ret) across br_ok == 512. */
    for (int kind = 0; kind < 3 && ok; kind++) {
        for (uint32_t pad = 0; pad <= 16u && ok; pad++) {
            size_t pos = 0;
            for (int i = 0; i < 17; i++) { memcpy(code + pos, sub_rcx, 3); pos += 3; }
            pos = emit_x86_pad_words(code, pos, pad);
            if (kind == 0) { memcpy(code + pos, "\x48\x8B\x01\xC3", 4); pos += 4; }
            else if (kind == 1) { code[pos++] = 0xE8u; memset(code + pos, 0, 4); pos += 4; }
            else { code[pos++] = 0xC3u; }
            const void *pc = compile_synth_block(&jit, code, pos, 1);
            if (kind == 2 && pad <= 2u) ok = (pc != NULL);
            else if (pad >= 6u) ok = (pc == NULL);
        }
    }
    /* 2. Jcc rel8 (0x75) & rel32 (0x0F 0x85), self-loop & non-self-loop (br == 512). */
    for (int rel32 = 0; rel32 < 2 && ok; rel32++) {
        for (int self = 0; self < 2 && ok; self++) {
            for (uint32_t pad = 0u; pad <= 18u && ok; pad++) {
                if (pad > 0u && pad < 7u) continue;
                size_t pos = 0;
                for (int i = 0; i < 17; i++) { memcpy(code + pos, sub_rcx, 3); pos += 3; }
                pos = emit_x86_pad_words(code, pos, pad);
                if (!rel32) {
                    code[pos++] = 0x75u;
                    uint8_t r8 = self ? (uint8_t)(int8_t)(-(int)(pos + 1)) : 0x02u;
                    code[pos++] = r8;
                } else {
                    code[pos++] = 0x0Fu; code[pos++] = 0x85u;
                    int32_t rel = self ? -(int32_t)(pos + 4) : 2;
                    memcpy(code + pos, &rel, 4); pos += 4;
                }
                const void *pc = compile_synth_block(&jit, code, pos, 1);
                if (pad == 0u) ok = (pc != NULL);
                else if (pad >= 13u) ok = (pc == NULL);
            }
        }
    }
    /* 3. Exact 512-word compile succeeds; 513-word returns NULL cleanly. */
    for (uint32_t pad = 8u; pad <= 9u && ok; pad++) {
        size_t pos = 0;
        for (int i = 0; i < 25; i++) { memcpy(code + pos, heavy, 8); pos += 8; }
        pos = emit_x86_pad_words(code, pos, pad);
        code[pos++] = 0xC3u;
        const void *pc = compile_synth_block(&jit, code, pos, 0);
        ok = (pad == 8u) ? (pc != NULL && jit.slot_count > 0 &&
                            jit.slots[jit.slot_count - 1u].code_bytes == 512u * 4u)
                         : (pc == NULL);
    }
    aotx_s1_jit_destroy(&jit);
    return ok;
}

/* ---- W6-1 Part 4: Empirical SMC contention benchmark (1 / 2 / 4 threads) ---- */
static uint64_t bench_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

enum { MIXED_OPS = 48000, PATCH_INTERVAL = 200, PATCHES = MIXED_OPS / PATCH_INTERVAL };

struct smc_bench_worker_arg {
    _Alignas(64) _Atomic uint64_t ops_done;
    uint32_t tid, ops_target, patch_interval, n_readers, sample_cap, sample_count;
    int is_writer, mixed_mode, inline_writer, ok;
    struct aotx_vmem_arena *vm;
    uint64_t sp0, sp1, end_ns, jit_hits_delta, patches_done, invalidations_delta, recompiles_delta;
    struct simple_barrier *bar_ready, *bar_start;
    _Atomic uint32_t *readers_done, *stop_writer, *published;
    struct smc_bench_worker_arg *all_readers;
    uint64_t *samples;
};

static void *smc_bench_worker(void *raw) {
    struct smc_bench_worker_arg *arg = (struct smc_bench_worker_arg *)raw;
    if (arg->is_writer) {
        struct aotx_smc_tracker w;
        aotx_smc_init(&w, arg->vm, NULL, NULL);
        if (!barrier_wait(arg->bar_ready)) return NULL;
        barrier_wait(arg->bar_start);
        uint64_t patches = 0;
        int ok = 1;
        do {
            uint64_t sum = 0;
            for (uint32_t r = 0; r < arg->n_readers; r++)
                sum += atomic_load_explicit(&arg->all_readers[r].ops_done, memory_order_relaxed);
            if (patches < PATCHES && (sum / arg->patch_interval + 1ULL) > patches) {
                uint32_t nv = (patches & 1ULL) ? 0x55000001u : 0x55000002u;
                if (aotx_smc_patch_guest_code(&w, NULL, arg->sp1 + 1ULL, &nv, 4) != 0) { ok = 0; break; }
                patches++;
                atomic_store_explicit(arg->published, (uint32_t)patches, memory_order_release);
            } else {
                sched_yield();
            }
        } while (!atomic_load_explicit(arg->stop_writer, memory_order_acquire));
        if (!ok) atomic_store_explicit(arg->stop_writer, 1, memory_order_release);
        arg->patches_done = patches;
        arg->end_ns = bench_now_ns();
        arg->ok = ok;
        return NULL;
    }

    struct aotx_mt_tls_state *tls = (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    int init_ok = (tls != NULL && aotx_mt_thread_init(tls, arg->tid, 0xB0000000ULL | arg->tid,
                                                      arg->vm, 16384, 32, NULL, 0) == 0);
    int ok = init_ok;
    for (int w = 0; w < 6 && ok; w++) {
        prep_call(tls);
        ok = (aotx_smc_run(&tls->smc, &tls->ctx, arg->sp0) == AOTX_S1_OK &&
              tls->ctx.spill_gpr[0] == 0x11223344ULL);
        if (ok && arg->mixed_mode) {
            prep_call(tls);
            ok = (aotx_smc_run(&tls->smc, &tls->ctx, arg->sp1) == AOTX_S1_OK &&
                  (tls->ctx.spill_gpr[0] == 0x55000001ULL || tls->ctx.spill_gpr[0] == 0x55000002ULL));
        }
    }
    uint32_t hits0 = init_ok ? tls->jit_cache.hits : 0u;
    uint32_t inv0 = init_ok ? tls->smc.invalidations : 0u;
    uint32_t rec0 = init_ok ? tls->smc.recompiles : 0u;
    if (!barrier_wait(arg->bar_ready)) {
        if (init_ok) aotx_mt_thread_destroy(tls);
        free(tls);
        return NULL;
    }
    barrier_wait(arg->bar_start);

    uint32_t nsamp = 0;
    uint64_t patches = 0;
    for (uint32_t i = 0; i < arg->ops_target && ok; i++) {
        if (arg->inline_writer && (i % arg->patch_interval == 0u)) {
            uint32_t nv = (patches & 1ULL) ? 0x55000001u : 0x55000002u;
            if (aotx_smc_patch_guest_code(&tls->smc, &tls->ctx, arg->sp1 + 1ULL, &nv, 4) != 0) { ok = 0; break; }
            patches++;
        }
        uint64_t va = (arg->mixed_mode && ((i & 15u) == 15u)) ? arg->sp1 : arg->sp0;
        int samp = ((i & 3u) == 0u) && (nsamp < arg->sample_cap);
        uint64_t s0 = samp ? bench_now_ns() : 0ULL;
        prep_call(tls);
        enum aotx_s1_status st = aotx_smc_run(&tls->smc, &tls->ctx, va);
        if (samp) arg->samples[nsamp++] = bench_now_ns() - s0;
        uint64_t r0 = tls->ctx.spill_gpr[0];
        if (st != AOTX_S1_OK ||
            (va == arg->sp0 ? r0 != 0x11223344ULL : (r0 != 0x55000001ULL && r0 != 0x55000002ULL))) {
            ok = 0; break;
        }
        if (!arg->inline_writer && arg->mixed_mode && ((i & 15u) == 15u)) {
            atomic_store_explicit(&arg->ops_done, (uint64_t)(i + 1u), memory_order_relaxed);
            /* Bound writer lag: fast readers must not finish profile B before
             * a descheduled writer runs. No pacing on profile A. */
            uint32_t due = (i + 1u) / arg->patch_interval;
            if (i + 1u == arg->ops_target) due = PATCHES;
            while (atomic_load_explicit(arg->published, memory_order_acquire) < due &&
                   !atomic_load_explicit(arg->stop_writer, memory_order_acquire)) sched_yield();
        }
    }
    atomic_store_explicit(&arg->ops_done, (uint64_t)arg->ops_target, memory_order_relaxed);
    arg->end_ns = bench_now_ns();
    if (atomic_fetch_add_explicit(arg->readers_done, 1u, memory_order_acq_rel) + 1u == arg->n_readers)
        atomic_store_explicit(arg->stop_writer, 1u, memory_order_release);
    arg->sample_count = nsamp;
    arg->patches_done = patches;
    if (init_ok) {
        arg->jit_hits_delta = (uint64_t)(tls->jit_cache.hits - hits0);
        arg->invalidations_delta = (uint64_t)(tls->smc.invalidations - inv0);
        arg->recompiles_delta = (uint64_t)(tls->smc.recompiles - rec0);
        aotx_mt_thread_destroy(tls);
    }
    free(tls);
    arg->ok = ok;
    return NULL;
}

static int run_smc_bench_point(uint32_t n_threads, int mixed_mode, struct smc_bench_point *pt, int inject_failure) {
    memset(pt, 0, sizeof(*pt));
    uint32_t n_writers = (mixed_mode && n_threads > 1u) ? 1u : 0u;
    uint32_t n_readers = n_threads - n_writers;
    uint32_t ops_per_reader = (mixed_mode ? MIXED_OPS : 120000u) / n_readers;
    uint32_t sample_cap = (ops_per_reader + 3u) / 4u;
    struct aotx_vmem_arena vm;
    if (aotx_vmem_create(&vm, 32768, 16384) != 0) return 0;
    uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base, sp1 = sp0 + 0x1000ULL;
    write_mov_eax_ret(vm.rw_alias, 0x11223344u);
    write_mov_eax_ret(vm.rw_alias + 0x1000, 0x55000001u);
    if (aotx_vmem_protect(&vm, sp0, 8192, AOTX_WIN_PAGE_EXECUTE_READ, NULL) != 0) {
        aotx_vmem_destroy(&vm); return 0;
    }

    struct simple_barrier bar_ready, bar_start;
    barrier_init(&bar_ready, n_threads + 1u);
    barrier_init(&bar_start, n_threads + 1u);
    _Atomic uint32_t readers_done = 0u, stop_writer = 0u, published = 0u;
    struct smc_bench_worker_arg args[4];
    memset(args, 0, sizeof(args));
    pthread_t th[4];
    uint32_t created = 0;
    int setup_ok = 1;
    for (uint32_t i = 0; i < n_threads; i++) {
        int is_wr = (i >= n_readers);
        atomic_init(&args[i].ops_done, 0ULL);
        args[i].tid = 200u + (mixed_mode ? 16u : 0u) + n_threads * 4u + i;
        args[i].is_writer = is_wr; args[i].mixed_mode = mixed_mode;
        args[i].inline_writer = (mixed_mode && n_threads == 1u);
        args[i].ops_target = is_wr ? 0u : ops_per_reader; args[i].patch_interval = PATCH_INTERVAL;
        args[i].n_readers = n_readers; args[i].vm = &vm; args[i].sp0 = sp0; args[i].sp1 = sp1;
        args[i].bar_ready = &bar_ready; args[i].bar_start = &bar_start;
        args[i].readers_done = &readers_done; args[i].stop_writer = &stop_writer; args[i].published = &published;
        args[i].all_readers = args;
        if (!is_wr) {
            args[i].samples = (uint64_t *)calloc(sample_cap, sizeof(uint64_t));
            args[i].sample_cap = args[i].samples ? sample_cap : 0u;
            if (!args[i].samples) setup_ok = 0;
        }
    }
    for (uint32_t i = 0; i < n_threads && setup_ok; i++) {
        int rc = (inject_failure && i == 1) ? EAGAIN :
            pthread_create(&th[i], NULL, smc_bench_worker, &args[i]);
        if (rc) { setup_ok = 0; break; }
        created++;
    }

    uint64_t start_ns = 0ULL;
    if (setup_ok && created == n_threads) {
        barrier_wait(&bar_ready);
        aotx_vmem_lock_prof_reset(&vm, 1);
        start_ns = bench_now_ns();
        barrier_wait(&bar_start);
    }
    if (!setup_ok || created != n_threads) barrier_cancel(&bar_ready);
    int all_ok = setup_ok && (created == n_threads);
    uint64_t max_end_ns = start_ns;
    size_t total_samples = 0;
    for (uint32_t i = 0; i < created; i++) {
        pthread_join(th[i], NULL);
        all_ok = all_ok && args[i].ok;
        if (!args[i].is_writer) {
            if (args[i].end_ns > max_end_ns) max_end_ns = args[i].end_ns;
            pt->jit_hits += args[i].jit_hits_delta;
            pt->invalidations += args[i].invalidations_delta;
            pt->recompiles += args[i].recompiles_delta;
            total_samples += args[i].sample_count;
        }
        pt->patches += args[i].patches_done;
    }
    uint64_t wait_ns = 0, acquires = 0;
    aotx_vmem_lock_prof_read(&vm, &wait_ns, &acquires);
    aotx_vmem_lock_prof_reset(&vm, 0);
    uint64_t *merged = total_samples ? (uint64_t *)malloc(total_samples * sizeof(uint64_t)) : NULL;
    if (merged) {
        size_t off = 0;
        for (uint32_t i = 0; i < n_readers; i++) {
            if (args[i].sample_count) {
                memcpy(merged + off, args[i].samples, args[i].sample_count * sizeof(uint64_t));
                off += args[i].sample_count;
            }
        }
        qsort(merged, total_samples, sizeof(uint64_t), cmp_u64);
        pt->ns_per_op_p50 = merged[((total_samples - 1u) * 50u) / 100u];
        pt->ns_per_op_p99 = merged[((total_samples - 1u) * 99u) / 100u];
        free(merged);
    }
    for (uint32_t i = 0; i < n_threads; i++) free(args[i].samples);
    barrier_destroy(&bar_ready); barrier_destroy(&bar_start);
    aotx_vmem_destroy(&vm);

    uint64_t elapsed_ns = (max_end_ns > start_ns) ? (max_end_ns - start_ns) : 1ULL;
    pt->threads = n_threads; pt->readers = n_readers; pt->writers = n_writers;
    pt->ops = (uint64_t)ops_per_reader * (uint64_t)n_readers;
    pt->elapsed_ms = (double)elapsed_ns / 1e6;
    pt->ops_per_sec = (double)pt->ops * 1e9 / (double)elapsed_ns;
    pt->per_thread_ops_per_sec = pt->ops_per_sec / (double)n_readers;
    pt->lock_acquires = acquires;
    pt->lock_wait_ns_avg = acquires ? ((double)wait_ns / (double)acquires) : 0.0;
    if (inject_failure) return !setup_ok && created == 1 && !args[0].ok;
    pt->ok = all_ok && (acquires + pt->jit_hits >= pt->ops) && (!mixed_mode || pt->patches == PATCHES);
#if defined(__aarch64__)
    if (!mixed_mode) pt->ok = pt->ok && (pt->jit_hits == pt->ops && !acquires);
#endif
    return pt->ok;
}

static void smc_contention_bench(struct smc_bench_summary *out) {
    memset(out, 0, sizeof(*out));
    static const uint32_t counts[3] = {1u, 2u, 4u};
    struct smc_bench_point cancelled;
    int ok = run_smc_bench_point(2, 0, &cancelled, 1);
    for (int i = 0; i < 3; i++) {
        ok = run_smc_bench_point(counts[i], 0, &out->read_only[i], 0) && ok;
        ok = run_smc_bench_point(counts[i], 1, &out->mixed_write[i], 0) && ok;
    }
    double ro_b = out->read_only[0].ops_per_sec > 0.0 ? out->read_only[0].ops_per_sec : 1.0;
    double mw_b = out->mixed_write[0].ops_per_sec > 0.0 ? out->mixed_write[0].ops_per_sec : 1.0;
    for (int i = 0; i < 3; i++) {
        out->read_only[i].scaling_vs_1t = out->read_only[i].ops_per_sec / ro_b;
        out->mixed_write[i].scaling_vs_1t = out->mixed_write[i].ops_per_sec / mw_b;
    }
    out->ok = ok;
}

static void print_bench_point_json(const char *key, const struct smc_bench_point *p, int comma) {
    printf("\"%s\":{\"threads\":%u,\"readers\":%u,\"writers\":%u,\"ops\":%llu,\"jit_hits\":%llu,"
           "\"patches\":%llu,\"invalidations\":%llu,\"recompiles\":%llu,\"elapsed_ms\":%.2f,"
           "\"ops_per_sec\":%.1f,\"per_thread_ops_per_sec\":%.1f,\"ns_per_op_p50\":%llu,"
           "\"ns_per_op_p99\":%llu,\"lock_acquires\":%llu,\"lock_wait_ns_avg\":%.1f,"
           "\"scaling_vs_1t\":%.3f,\"ok\":%s}%s",
           key, p->threads, p->readers, p->writers, (unsigned long long)p->ops,
           (unsigned long long)p->jit_hits, (unsigned long long)p->patches,
           (unsigned long long)p->invalidations, (unsigned long long)p->recompiles,
           p->elapsed_ms, p->ops_per_sec, p->per_thread_ops_per_sec,
           (unsigned long long)p->ns_per_op_p50, (unsigned long long)p->ns_per_op_p99,
           (unsigned long long)p->lock_acquires, p->lock_wait_ns_avg,
           p->scaling_vs_1t, p->ok ? "true" : "false", comma ? "," : "");
}

int main(int argc, char **argv) {
    const char *dump_path = NULL;
    int verbose = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dump-jit") == 0 && i + 1 < argc)
            dump_path = argv[++i];
        else if (strcmp(argv[i], "--verbose") == 0)
            verbose = 1;
    }

    if (aotx_mt_install_sig_handlers() != 0) {
        fprintf(stderr, "failed to install MT signal handlers\n");
        return 1;
    }

    struct w4_2_summary sum;
    memset(&sum, 0, sizeof(sum));

    size_t jit_cap = 131072u, jit_len = 0u;
    uint8_t *jit_dump = (uint8_t *)calloc(1, jit_cap);
    if (!jit_dump)
        return 1;

    if (verbose) fprintf(stderr, "[1] run_smc_suite\n");
    run_smc_suite(&sum, jit_dump, jit_cap, &jit_len);
    if (verbose) fprintf(stderr, "[2] run_vmem16k_suite\n");
    run_vmem16k_suite(&sum, jit_dump, jit_cap, &jit_len);
    if (verbose) fprintf(stderr, "[3] run_mt_suite\n");
    run_mt_suite(&sum);
    if (verbose) fprintf(stderr, "[3b] run_audit_fixes_suite\n");
    run_audit_fixes_suite(&sum);
    run_shared_and_fetch_suite(&sum);
    sum.f8_full_span_compile_ok = sum.f8_cache_hit_page2_guard_ok = 1;
    run_f8_span(&sum, 0);
    run_f8_span(&sum, 1);
    if (verbose) fprintf(stderr, "[4] det_probe\n");

    /* INV-8 determinism check on post-SMC recompiled ARM64 JIT bytes. */
    uint8_t d1[32], d2[32];
    memset(d1, 0, sizeof(d1));
    memset(d2, 0, sizeof(d2));
    size_t b1 = 0, b2 = 0;
    int det1 = run_smc_determinism_probe(d1, &b1, NULL, 0);
    int det2 = run_smc_determinism_probe(d2, &b2, NULL, 0);
    hex64(d1, sum.jit_sha256_run1);
    hex64(d2, sum.jit_sha256_run2);
    sum.jit_smc_deterministic_ok =
        (det1 && det2 && b1 == b2 && b1 > 0 && memcmp(d1, d2, 32) == 0);

    sum.jit_dump_bytes = jit_len;
    if (dump_path && jit_len > 0) {
        FILE *fp = fopen(dump_path, "wb");
        if (!fp || fwrite(jit_dump, 1, jit_len, fp) != jit_len) {
            if (fp)
                fclose(fp);
            free(jit_dump);
            return 2;
        }
        fclose(fp);
    }
    free(jit_dump);

    if (verbose) fprintf(stderr, "[5] run_jit_patch_bounds_test\n");
    sum.w6_1_jit_patch_bounds_ok = run_jit_patch_bounds_test();
    if (verbose) fprintf(stderr, "[6] smc_contention_bench\n");
    smc_contention_bench(&sum.smc_bench);

    aotx_mt_uninstall_sig_handlers();
    sum.rwxp_count = aotx_check_no_rwx_maps();

    printf("W4_2_JSON:{"
           "\"smc_self_patch_ok\":%s,"
           "\"smc_cross_page_ok\":%s,"
           "\"smc_deferred_reset_ok\":%s,"
           "\"smc_thrash_interpret_only_ok\":%s,"
           "\"vmem16k_mixed_subpages_ok\":%s,"
           "\"vmem16k_vprotect_wx_ok\":%s,"
           "\"mt_tls_isolation_ok\":%s,"
           "\"mt_veh_concurrent_add_remove_ok\":%s,"
           "\"jit_smc_deterministic_ok\":%s,"
           "\"all_threads_exit_ok\":%s,"
           "\"per_thread_jit_ok\":%s,"
           "\"f1_no_emutls_signal_ok\":%s,"
           "\"f2_mixed_prot_none_compile_ok\":%s,"
           "\"f3_init_rollback_ok\":%s,"
           "\"f4_cross_subpage_bounds_ok\":%s,"
           "\"f5_veh_drain_ok\":%s,"
           "\"f6_depth_eviction_ok\":%s,"
           "\"f7_ah_bh_store_ok\":%s,"
           "\"mt_shared_smc_shootdown_ok\":%s,"
           "\"f8_cache_hit_page2_guard_ok\":%s,"
           "\"f8_full_span_compile_ok\":%s,"
           "\"f9_no_speculative_guard_clear_ok\":%s,"
           "\"f10_alias_rip_rel_ok\":%s,"
           "\"f11_arena_tail_safe_ok\":%s,"
           "\"host_granule\":%zu,"
           "\"os_page_size\":%zu,"
           "\"smc_epoch\":%llu,"
           "\"smc_hw_write_traps\":%u,"
           "\"recompiles\":%u,"
           "\"invalidations\":%u,"
           "\"cross_page_invalidations\":%u,"
           "\"deferred_resets\":%u,"
           "\"thrash_pages\":%u,"
           "\"thrash_interp_runs\":%u,"
           "\"evictions\":%u,"
           "\"rwx_requests_rejected\":%u,"
           "\"guard_traps\":%u,"
           "\"mixed_rw_emulated_ops\":%u,"
           "\"threads\":%u,"
           "\"thread_cookie_mismatches\":%u,"
           "\"veh_total_adds\":%llu,"
           "\"veh_total_removes\":%llu,"
           "\"veh_total_dispatches\":%llu,"
           "\"jit_dump_bytes\":%zu,"
           "\"jit_sha256_run1\":\"%s\","
           "\"jit_sha256_run2\":\"%s\","
           "\"rwxp_count\":%d,"
           "\"w6_1_jit_patch_bounds_ok\":%s,"
           "\"smc_contention_bench\":{\"ok\":%s,\"read_only_hits\":{",
           sum.smc_self_patch_ok ? "true" : "false",
           sum.smc_cross_page_ok ? "true" : "false",
           sum.smc_deferred_reset_ok ? "true" : "false",
           sum.smc_thrash_interpret_only_ok ? "true" : "false",
           sum.vmem16k_mixed_subpages_ok ? "true" : "false",
           sum.vmem16k_vprotect_wx_ok ? "true" : "false",
           sum.mt_tls_isolation_ok ? "true" : "false",
           sum.mt_veh_concurrent_add_remove_ok ? "true" : "false",
           sum.jit_smc_deterministic_ok ? "true" : "false",
           sum.all_threads_exit_ok ? "true" : "false",
           sum.per_thread_jit_ok ? "true" : "false",
           sum.f1_no_emutls_signal_ok ? "true" : "false",
           sum.f2_mixed_prot_none_compile_ok ? "true" : "false",
           sum.f3_init_rollback_ok ? "true" : "false",
           sum.f4_cross_subpage_bounds_ok ? "true" : "false",
           sum.f5_veh_drain_ok ? "true" : "false",
           sum.f6_depth_eviction_ok ? "true" : "false",
           sum.f7_ah_bh_store_ok ? "true" : "false",
           sum.mt_shared_smc_shootdown_ok ? "true" : "false",
           sum.f8_cache_hit_page2_guard_ok ? "true" : "false",
           sum.f8_full_span_compile_ok ? "true" : "false",
           sum.f9_no_speculative_guard_clear_ok ? "true" : "false",
           sum.f10_alias_rip_rel_ok ? "true" : "false",
           sum.f11_arena_tail_safe_ok ? "true" : "false",
           sum.host_granule,
           sum.os_page_size,
           (unsigned long long)sum.smc_epoch,
           sum.smc_hw_write_traps,
           sum.recompiles,
           sum.invalidations,
           sum.cross_page_invalidations,
           sum.deferred_resets,
           sum.thrash_pages,
           sum.thrash_interp_runs,
           sum.evictions,
           sum.rwx_requests_rejected,
           sum.guard_traps,
           sum.mixed_rw_emulated_ops,
           sum.threads,
           sum.thread_cookie_mismatches,
           (unsigned long long)sum.veh_total_adds,
           (unsigned long long)sum.veh_total_removes,
           (unsigned long long)sum.veh_total_dispatches,
           sum.jit_dump_bytes,
           sum.jit_sha256_run1,
           sum.jit_sha256_run2,
           sum.rwxp_count,
           sum.w6_1_jit_patch_bounds_ok ? "true" : "false",
           sum.smc_bench.ok ? "true" : "false");
    print_bench_point_json("t1", &sum.smc_bench.read_only[0], 1);
    print_bench_point_json("t2", &sum.smc_bench.read_only[1], 1);
    print_bench_point_json("t4", &sum.smc_bench.read_only[2], 0);
    printf("},\"mixed_write_shootdown\":{");
    print_bench_point_json("t1", &sum.smc_bench.mixed_write[0], 1);
    print_bench_point_json("t2", &sum.smc_bench.mixed_write[1], 1);
    print_bench_point_json("t4", &sum.smc_bench.mixed_write[2], 0);
    printf("}}}\n");

    int all_pass = sum.smc_self_patch_ok && sum.smc_cross_page_ok &&
                   sum.smc_deferred_reset_ok &&
                   sum.smc_thrash_interpret_only_ok &&
                   sum.vmem16k_mixed_subpages_ok &&
                   sum.vmem16k_vprotect_wx_ok && sum.mt_tls_isolation_ok &&
                   sum.mt_veh_concurrent_add_remove_ok &&
                   sum.jit_smc_deterministic_ok &&
                   sum.f1_no_emutls_signal_ok &&
                   sum.f2_mixed_prot_none_compile_ok &&
                   sum.f3_init_rollback_ok &&
                   sum.f4_cross_subpage_bounds_ok &&
                   sum.f5_veh_drain_ok &&
                   sum.f6_depth_eviction_ok &&
                   sum.mt_shared_smc_shootdown_ok &&
                   sum.f8_cache_hit_page2_guard_ok &&
                   sum.f8_full_span_compile_ok &&
                   sum.f9_no_speculative_guard_clear_ok &&
                   sum.f10_alias_rip_rel_ok &&
                   sum.f11_arena_tail_safe_ok &&
                   sum.f7_ah_bh_store_ok &&
                   sum.w6_1_jit_patch_bounds_ok &&
                   sum.smc_bench.ok && (sum.rwxp_count == 0);
    return all_pass ? 0 : 1;
}
