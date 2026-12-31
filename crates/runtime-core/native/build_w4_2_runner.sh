#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w42
mkdir -p "$work" "$arm"

find_ndk_cc() {
    local revision=26.3.11579264 ndk
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
        "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
        [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
        grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
        echo "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
        return 0
    done
    echo "Android NDK $revision required" >&2
    return 1
}

write_host_mt_test() {
    cat > "$work/host_w4_2_mt_test.c" <<'C'
#define _GNU_SOURCE
#include "rt_memfd.h"
#include "w4_2_mt.h"
#include "w4_2_vmem.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

/* Host-only dual-map mock so real w4_1_jit.c runs under ASan/UBSan/TSan (zero RWX). */
int aotx_wx_arena_create(struct aotx_wx_arena *o, size_t n) {
    void *p = (o && n) ? calloc(1, n) : NULL;
    if (!p) return o && n ? -ENOMEM : -EINVAL;
    *o = (struct aotx_wx_arena){.fd = -1, .size = n, .rw_base = p, .rx_base = p};
    return 0;
}
void aotx_wx_arena_destroy(struct aotx_wx_arena *a) {
    if (a) { free(a->rw_base); *a = (struct aotx_wx_arena){.fd = -1}; }
}
int aotx_wx_write(struct aotx_wx_arena *a, size_t off, const void *s, size_t n) {
    if (!a || !s || !n || off > a->size || n > a->size - off) return -EINVAL;
    memcpy((uint8_t *)a->rw_base + off, s, n);
    return 0;
}
void aotx_icache_flush(const void *rx, size_t n) { (void)rx; (void)n; }

static size_t emit_pad(uint8_t *b, size_t p, uint32_t w) {
    static const uint8_t m64[10] = {0x48,0xB8,0x44,0x44,0x33,0x33,0x22,0x22,0x11,0x11};
    while (w >= 4u) { memcpy(b + p, m64, 10); p += 10; w -= 4u; }
    while (w-- > 0u) { b[p++] = 0x0Fu; b[p++] = 0xC8u; }
    return p;
}

static const void *host_compile(struct aotx_s1_jit_cache *j, const uint8_t *c, size_t n, int bnd) {
    struct aotx_s1_engine e;
    struct aotx_thread_context ctx = {0};
    uint64_t va = (uint64_t)(uintptr_t)c;
    aotx_s1_engine_init(&e, 1, 100);
    assert(aotx_s1_add_region(&e, va, n, AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
    if (bnd) {
        e.jit_enforce_data_bounds = 1;
        e.jit_data_base = 0x1111222233334444ULL;
        e.jit_data_size = 0x111122223333444CULL;
    }
    return aotx_s1_jit_compile_block(j, &e, &ctx, va);
}

/* W5-3-N1: Sweep emitted words across 512 at emit_check_data_bounds & all 4 Jcc sites. */
static void test_w6_1_jit_patch_bounds(void) {
    struct aotx_s1_jit_cache jit;
    assert(aotx_s1_jit_init(&jit, 16384, 16, NULL, 0) == 0);
    uint8_t c[512];
    static const uint8_t sub_rcx[3] = {0x48,0x2B,0x01};
    static const uint8_t heavy[8] = {0x48,0x2B,0x84,0x0A,0x88,0xA9,0xCB,0xED};
    for (int kind = 0; kind < 3; kind++) {
        for (uint32_t pad = 0; pad <= 16u; pad++) {
            size_t p = 0;
            for (int i = 0; i < 17; i++) { memcpy(c + p, sub_rcx, 3); p += 3; }
            p = emit_pad(c, p, pad);
            if (kind == 0) { memcpy(c + p, "\x48\x8B\x01\xC3", 4); p += 4; }
            else if (kind == 1) { c[p++] = 0xE8u; memset(c + p, 0, 4); p += 4; }
            else { c[p++] = 0xC3u; }
            const void *pc = host_compile(&jit, c, p, 1);
            if (kind == 2 && pad <= 2u) assert(pc != NULL);
            else if (pad >= 6u) assert(pc == NULL);
        }
    }
    for (int rel32 = 0; rel32 < 2; rel32++) {
        for (int self = 0; self < 2; self++) {
            for (uint32_t pad = 0u; pad <= 18u; pad++) {
                if (pad > 0u && pad < 7u) continue;
                size_t p = 0;
                for (int i = 0; i < 17; i++) { memcpy(c + p, sub_rcx, 3); p += 3; }
                p = emit_pad(c, p, pad);
                if (!rel32) {
                    c[p++] = 0x75u;
                    uint8_t r8 = self ? (uint8_t)(int8_t)(-(int)(p + 1)) : 0x02u;
                    c[p++] = r8;
                } else {
                    c[p++] = 0x0Fu; c[p++] = 0x85u;
                    int32_t rel = self ? -(int32_t)(p + 4) : 2;
                    memcpy(c + p, &rel, 4); p += 4;
                }
                const void *pc = host_compile(&jit, c, p, 1);
                if (pad == 0u) assert(pc != NULL);
                else if (pad >= 13u) assert(pc == NULL);
            }
        }
    }
    for (uint32_t pad = 8u; pad <= 9u; pad++) {
        size_t p = 0;
        for (int i = 0; i < 25; i++) { memcpy(c + p, heavy, 8); p += 8; }
        p = emit_pad(c, p, pad);
        c[p++] = 0xC3u;
        const void *pc = host_compile(&jit, c, p, 0);
        if (pad == 8u) assert(pc != NULL && jit.slots[jit.slot_count - 1u].code_bytes == 512u * 4u);
        else assert(pc == NULL);
    }
    aotx_s1_jit_destroy(&jit);
}

/* Host sanitizer check for SMC contention benchmark (Profile A & B, N=1,2,4, 0 races/leaks). */
struct host_smc_arg {
    struct aotx_vmem_arena *vm;
    uint64_t sp0, sp1, patches;
    uint32_t ops, nr;
    int is_wr, mixed, inl;
    _Atomic uint32_t *stop, *done;
};

static void *host_smc_worker(void *raw) {
    struct host_smc_arg *a = (struct host_smc_arg *)raw;
    if (a->is_wr) {
        struct aotx_smc_tracker w;
        aotx_smc_init(&w, a->vm, NULL, NULL);
        do {
            uint32_t nv = (a->patches & 1ULL) ? 0x55000001u : 0x55000002u;
            assert(aotx_smc_patch_guest_code(&w, NULL, a->sp1 + 1ULL, &nv, 4) == 0);
            a->patches++;
            sched_yield();
        } while (!atomic_load_explicit(a->stop, memory_order_acquire));
        return NULL;
    }
    struct aotx_s1_engine eng;
    struct aotx_smc_tracker smc;
    struct aotx_thread_context ctx = {0};
    aotx_s1_engine_init(&eng, 0, 10000);
    assert(aotx_s1_add_region(&eng, (uintptr_t)a->vm->guest_base, a->vm->total_bytes,
                              AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
    aotx_smc_init(&smc, a->vm, &eng, NULL);
    for (uint32_t i = 0; i < a->ops; i++) {
        uint64_t va = (a->mixed && (i & 7u) == 7u) ? a->sp1 : a->sp0;
        eng.steps_executed = 0; eng.root_ret_va = va + 5ULL;
        assert(aotx_smc_run(&smc, &ctx, va) == AOTX_S1_OK);
        assert(va == a->sp0 ? ctx.spill_gpr[0] == 0x11223344ULL
                            : (ctx.spill_gpr[0] == 0x55000001ULL || ctx.spill_gpr[0] == 0x55000002ULL));
        if (a->inl && (i % 32u == 0u)) {
            uint32_t nv = (a->patches & 1ULL) ? 0x55000001u : 0x55000002u;
            assert(aotx_smc_patch_guest_code(&smc, &ctx, a->sp1 + 1ULL, &nv, 4) == 0);
            a->patches++;
        }
    }
    if (atomic_fetch_add_explicit(a->done, 1u, memory_order_acq_rel) + 1u == a->nr)
        atomic_store_explicit(a->stop, 1u, memory_order_release);
    return NULL;
}

static void test_smc_contention_host(void) {
    static const uint32_t ns[3] = {1u, 2u, 4u};
    for (int mixed = 0; mixed < 2; mixed++) {
        for (int k = 0; k < 3; k++) {
            uint32_t n = ns[k], nr = n - ((mixed && n > 1u) ? 1u : 0u);
            struct aotx_vmem_arena vm;
            assert(aotx_vmem_create(&vm, 32768, 16384) == 0);
            uint64_t sp0 = (uintptr_t)vm.guest_base, sp1 = sp0 + 0x1000ULL;
            uint32_t v0 = 0x11223344u, v1 = 0x55000001u;
            vm.rw_alias[0] = 0xB8u; memcpy(vm.rw_alias + 1, &v0, 4); vm.rw_alias[5] = 0xC3u;
            vm.rw_alias[0x1000] = 0xB8u; memcpy(vm.rw_alias + 0x1001, &v1, 4); vm.rw_alias[0x1005] = 0xC3u;
            assert(aotx_vmem_protect(&vm, sp0, 8192, AOTX_WIN_PAGE_EXECUTE_READ, NULL) == 0);
            aotx_vmem_lock_prof_reset(&vm, 1);
            _Atomic uint32_t stop = 0u, done = 0u;
            pthread_t th[4];
            struct host_smc_arg a[4];
            for (uint32_t i = 0; i < n; i++) {
                a[i] = (struct host_smc_arg){&vm, sp0, sp1, 0, 600u / nr, nr, (i >= nr),
                                             mixed, (mixed && n == 1u), &stop, &done};
                assert(pthread_create(&th[i], NULL, host_smc_worker, &a[i]) == 0);
            }
            uint64_t patches = 0, wns = 0, acq = 0;
            for (uint32_t i = 0; i < n; i++) { assert(pthread_join(th[i], NULL) == 0); patches += a[i].patches; }
            aotx_vmem_lock_prof_read(&vm, &wns, &acq);
            aotx_vmem_lock_prof_reset(&vm, 0);
            assert(acq >= (uint64_t)(600u / nr) * nr && (!mixed || patches >= 1ULL));
            aotx_vmem_destroy(&vm);
        }
    }
}

static int host_count_rwx_maps(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    int rwx = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char p[5] = {0};
        if (sscanf(line, "%*[0-9a-f]-%*[0-9a-f] %4s", p) == 1 &&
            (strcmp(p, "rwxp") == 0 || strcmp(p, "rwxs") == 0))
            rwx++;
    }
    fclose(f);
    return rwx;
}

struct veh_arg {
    struct aotx_mt_veh_registry *veh;
    struct aotx_vmem_arena *shared_vm;
    uint32_t tid;
    int is_mutator;
    int ok;
};

struct user_box {
    uint64_t magic;
};

static int32_t user_box_cb(struct aotx_mt_tls_state *tls, uint32_t code,
                           uint64_t va, int wr, void *user) {
    (void)tls; (void)code; (void)va; (void)wr;
    struct user_box *b = (struct user_box *)user;
    assert(b && b->magic == 0x55AA123498765432ULL);
    sched_yield();
    assert(b->magic == 0x55AA123498765432ULL);
    return 0;
}

static int32_t handle_cb(struct aotx_mt_tls_state *tls, uint32_t code,
                         uint64_t va, int wr, void *user) {
    (void)va; (void)wr; (void)user;
    if (!tls || tls->thread_cookie != (0xA0000000ULL | tls->thread_id))
        return 0;
    return code == AOTX_STATUS_ACCESS_VIOLATION_42 ? -1 : 0;
}

static void *worker(void *raw) {
    struct veh_arg *a = (struct veh_arg *)raw;
    if (a->is_mutator) {
        for (int i = 0; i < 400; i++) {
            /* F5: Allocate user object, add, remove, poison & free immediately!
             * ASan catches any UAF; TSan catches any missing happens-before drain! */
            struct user_box *box = (struct user_box *)malloc(sizeof(*box));
            assert(box != NULL);
            box->magic = 0x55AA123498765432ULL;
            uint64_t h = aotx_mt_veh_add(a->veh, i & 1, user_box_cb, box);
            assert(h != 0);
            assert(aotx_mt_veh_remove(a->veh, h) == 1);
            box->magic = 0xDEADDEADDEADDEADULL;
            free(box);
            /* Concurrent VirtualProtect on shared vmem subpages 0 & 1 (no RWX). */
            uint64_t sp = (uint64_t)(uintptr_t)a->shared_vm->guest_base +
                          (uint64_t)(a->tid & 1u) * 4096ULL;
            assert(aotx_vmem_protect(a->shared_vm, sp, 4096,
                                     (i & 1) ? AOTX_WIN_PAGE_READWRITE
                                             : AOTX_WIN_PAGE_EXECUTE_READ,
                                     NULL) == 0);
            assert(aotx_vmem_granule_posix_prot(a->shared_vm, sp) == PROT_NONE);
            assert(aotx_vmem_protect(a->shared_vm, sp, 4096,
                                     AOTX_WIN_PAGE_EXECUTE_READWRITE,
                                     NULL) == -EACCES);
        }
        a->ok = 1;
        return NULL;
    }

    struct aotx_mt_tls_state *tls =
        (struct aotx_mt_tls_state *)calloc(1, sizeof(*tls));
    assert(tls != NULL);
    assert(aotx_mt_thread_init(tls, a->tid, 0xA0000000ULL | a->tid, NULL, 0, 0,
                               NULL, 0) == 0);
    for (int i = 0; i < 400; i++) {
        int32_t rc = aotx_mt_veh_dispatch(a->veh, tls,
                                          AOTX_STATUS_ACCESS_VIOLATION_42,
                                          0x1000ULL + (uint64_t)i, 0);
        assert(rc == -1);
        /* Concurrent fault classification on shared vmem subpages 2 (GUARD/RW) & 3 (NOACCESS). */
        uint64_t sp3 = (uint64_t)(uintptr_t)a->shared_vm->guest_base + 0x3000ULL;
        struct aotx_vmem_fault_result fr =
            aotx_vmem_classify_fault(a->shared_vm, sp3 + 8ULL, 0);
        assert(fr.action == AOTX_VMEM_FAULT_ACCESS_VIOLATION);
        assert(fr.ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42);
    }
    aotx_mt_thread_destroy(tls);
    free(tls);
    a->ok = 1;
    return NULL;
}

/* Stress the actual patch/fetch serialization even on hosts without ARM64 JIT. */
static void *patch_loop(void *arg) {
    struct aotx_vmem_arena *vm = arg;
    struct aotx_smc_tracker writer;
    aotx_smc_init(&writer, vm, NULL, NULL);
    for (unsigned i = 0; i < 1000; ++i) {
        uint32_t v = (i & 1) ? 0x12345678u : 0xabcdef01u;
        assert(!aotx_smc_patch_guest_code(&writer, NULL, (uintptr_t)vm->guest_base + 1,
                                          &v, sizeof(v)));
    }
    return NULL;
}

static void shared_smc_stress(struct aotx_vmem_arena *vm) {
    struct aotx_s1_engine eng;
    struct aotx_smc_tracker reader;
    struct aotx_thread_context ctx = {0};
    uint64_t base = (uintptr_t)vm->guest_base;
    aotx_s1_engine_init(&eng, 0, 10000);
    eng.root_ret_va = base + 5;
    assert(!aotx_s1_add_region(&eng, base, 5, AOTX_S1_MEM_EXEC));
    aotx_smc_init(&reader, vm, &eng, NULL);
    memcpy(vm->rw_alias, "\xb8\x78\x56\x34\x12", 5);
    pthread_t writer;
    assert(!pthread_create(&writer, NULL, patch_loop, vm));
    for (int i = 0; i < 1000; ++i) {
        assert(aotx_smc_run(&reader, &ctx, base) == AOTX_S1_OK);
        assert(ctx.spill_gpr[0] == 0x12345678u || ctx.spill_gpr[0] == 0xabcdef01u);
    }
    assert(!pthread_join(writer, NULL));
    assert(aotx_smc_run(&reader, &ctx, base) == AOTX_S1_OK);
    assert(ctx.spill_gpr[0] == 0x12345678u && reader.local_seen_epoch == 1001);
    /* F8 host check: non-mutating peek across 2 pages (GUARD/RO/NOACCESS) + cross-page span. */
    uint64_t cross = base + 4095;
    memcpy(vm->rw_alias + 4095, "\xb8\x11\x00\x00\x00\xc3", 6);
    assert(!aotx_vmem_protect(vm, base + 4096, 4096, AOTX_WIN_PAGE_EXECUTE_READ, NULL));
    assert(!aotx_vmem_peek_exec_span(vm, cross, 6));
    assert(!aotx_vmem_protect(vm, base + 4096, 4096,
                              AOTX_WIN_PAGE_EXECUTE_READ | AOTX_WIN_PAGE_GUARD, NULL));
    assert(aotx_vmem_peek_exec_span(vm, cross, 6) == -EACCES);
    assert((vm->subpages[1].perms & AOTX_VPROT_GUARD) && !vm->guard_traps);
    assert(!aotx_vmem_protect(vm, base + 4096, 4096, AOTX_WIN_PAGE_READONLY, NULL));
    assert(aotx_vmem_peek_exec_span(vm, cross, 6) == -EACCES);
    assert(!aotx_vmem_protect(vm, base + 4096, 4096, AOTX_WIN_PAGE_READWRITE, NULL));
}

int main(void) {
    struct aotx_vmem_arena vm;
    assert(aotx_vmem_create(&vm, 16384, 16384) == 0);
    assert(vm.host_granule == 16384);
    assert(((uintptr_t)vm.guest_base % 16384u) == 0);

    uint64_t sp0 = (uint64_t)(uintptr_t)vm.guest_base + 0x0000ULL;
    uint64_t sp1 = (uint64_t)(uintptr_t)vm.guest_base + 0x1000ULL;
    uint64_t sp2 = (uint64_t)(uintptr_t)vm.guest_base + 0x2000ULL;
    uint64_t sp3 = (uint64_t)(uintptr_t)vm.guest_base + 0x3000ULL;

    /* Verify strict W^X granule rights and 4 KiB classifier + GUARD one-shot. */
    assert(aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READ, NULL) == 0);
    assert(aotx_vmem_granule_posix_prot(&vm, sp0) == PROT_READ);
    shared_smc_stress(&vm);
    assert(aotx_vmem_protect(&vm, sp2, 4096,
                             AOTX_WIN_PAGE_READWRITE | AOTX_WIN_PAGE_GUARD,
                             NULL) == 0);
    assert(aotx_vmem_protect(&vm, sp3, 4096, AOTX_WIN_PAGE_NOACCESS, NULL) == 0);
    assert(aotx_vmem_granule_posix_prot(&vm, sp0) == PROT_NONE);
    assert(aotx_vmem_protect(&vm, sp0, 4096, AOTX_WIN_PAGE_EXECUTE_READWRITE,
                             NULL) == -EACCES);

    uint64_t w = 0x123456789ABCDEF0ULL, r = 0;
    struct aotx_vmem_fault_result fr;
    assert(aotx_vmem_checked_write(&vm, sp1 + 8, &w, 8, NULL, NULL, &fr) == 0);
    assert(aotx_vmem_checked_read(&vm, sp1 + 8, &r, 8, &fr) == 0 && r == w);
    assert(aotx_vmem_checked_read(&vm, sp2 + 8, &r, 8, &fr) == -EACCES &&
           fr.ntstatus == AOTX_STATUS_GUARD_PAGE_VIOLATION);
    assert(aotx_vmem_checked_read(&vm, sp2 + 8, &r, 8, &fr) == 0); /* one-shot cleared! */
    assert(aotx_vmem_checked_read(&vm, sp3 + 8, &r, 8, &fr) == -EACCES &&
           fr.ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42);
    /* F4: Cross-subpage straddle (sp2 RW | sp3 NOACCESS) and end-of-arena bounds. */
    assert(aotx_vmem_checked_write(&vm, sp2 + 0xFFC, &w, 8, NULL, NULL, &fr) == -EACCES &&
           fr.ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42);
    assert(aotx_vmem_checked_read(&vm, sp0 + vm.total_bytes - 4, &r, 8, &fr) == -EFAULT);

    /* F3: Error-path rollback of sigaltstack & TLS slot. */
    {
        struct aotx_mt_tls_state *ftls =
            (struct aotx_mt_tls_state *)calloc(1, sizeof(*ftls));
        assert(ftls != NULL);
        stack_t sb, sa;
        assert(sigaltstack(NULL, &sb) == 0);
        assert(aotx_mt_thread_init(ftls, 99, 0xF3ULL, &vm, 16384,
                                   AOTX_S1_MAX_JIT_SLOTS + 1u, NULL, 0) == -EINVAL);
        assert(ftls->altstack_installed == 0 && ftls->tls_slot_idx == -1);
        assert(aotx_mt_current_tls() == NULL);
        assert(sigaltstack(NULL, &sa) == 0 && sa.ss_flags == sb.ss_flags &&
               sa.ss_sp == sb.ss_sp);
        free(ftls);
    }

    /* Concurrent 4-thread VEH + vmem stress (race-checked under TSan/ASan!). */
    struct aotx_mt_veh_registry veh;
    assert(aotx_mt_veh_init(&veh) == 0);
    assert(aotx_mt_veh_add(&veh, 0, handle_cb, NULL) != 0);

    pthread_t th[4];
    struct veh_arg args[4];
    for (uint32_t i = 0; i < 4; i++) {
        args[i] = (struct veh_arg){&veh, &vm, i, (i < 2u), 0};
        assert(pthread_create(&th[i], NULL, worker, &args[i]) == 0);
    }
    for (uint32_t i = 0; i < 4; i++) {
        assert(pthread_join(th[i], NULL) == 0);
        assert(args[i].ok == 1);
    }
    uint64_t adds = atomic_load(&veh.total_adds);
    uint64_t removes = atomic_load(&veh.total_removes);
    uint64_t dispatches = atomic_load(&veh.total_dispatches);
    assert(adds >= 800ULL);
    assert(removes >= 800ULL);
    assert(dispatches >= 800ULL);
    assert(host_count_rwx_maps() == 0);

    aotx_mt_veh_destroy(&veh);
    aotx_vmem_destroy(&vm);
    test_w6_1_jit_patch_bounds();
    test_smc_contention_host();
    assert(host_count_rwx_maps() == 0);
    printf("PASS host W4-2 MT+VMEM test (adds=%llu removes=%llu dispatches=%llu rwxp=0 w6_1_jit_patch_bounds_ok=1 smc_bench_ok=1)\n",
           (unsigned long long)adds,
           (unsigned long long)removes,
           (unsigned long long)dispatches);
    return 0;
}
C
}

if [[ ${1:-} == --host-asan ]]; then
    write_host_mt_test
    clang -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -pthread \
        -Wall -Wextra -Werror -O1 -I"$native" \
        "$native/w4_1_interp.c" "$native/w4_1_jit.c" \
        "$native/w4_2_vmem.c" "$native/w4_2_mt.c" "$work/host_w4_2_mt_test.c" \
        -o "$work/host_w4_2_asan"
    "$work/host_w4_2_asan"
    exit 0
fi

if [[ ${1:-} == --host-tsan ]]; then
    write_host_mt_test
    clang -fsanitize=thread -fno-omit-frame-pointer -pthread \
        -Wall -Wextra -Werror -O1 -I"$native" \
        "$native/w4_1_interp.c" "$native/w4_1_jit.c" \
        "$native/w4_2_vmem.c" "$native/w4_2_mt.c" "$work/host_w4_2_mt_test.c" \
        -o "$work/host_w4_2_tsan"
    "$work/host_w4_2_tsan"
    exit 0
fi

if [[ ${1:-} == --jit-emitted ]]; then
    [[ $# == 2 ]] || exit 2
    cc=$(find_ndk_cc)
    python3 - "$2" > "$arm/w4_2_jit_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
assert len(data) > 0 and len(data) % 4 == 0, f"bad jit dump size: {len(data)}"
print('.text')
for word, in struct.iter_unpack('<I', data):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w4_2_jit_emitted_check.S" -o "$arm/w4_2_jit_emitted_check.o"
    echo "BUILT $arm/w4_2_jit_emitted_check.o ($(($(wc -c < "$2") / 4)) post-SMC JIT ARM64 instructions)"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx42.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx42\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w4_2_runner" "$dir/runner" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner --dump-jit jit_dump.bin"
    "${dev[@]}" pull "$dir/jit_dump.bin" "$work/jit_dump.bin" >&2
    exit 0
fi

cc=$(find_ndk_cc)
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 -pthread)
bash "$native/build_native.sh"
for src in w4_1_interp.c w4_1_jit.c w4_1_trampoline.S; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
for src in w4_2_vmem.c w4_2_mt.c w4_2_runner.c; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
# F1: Verify w4_2_mt_sig_handler has 0 emutls/pthread/malloc/printf calls in ARM64 disassembly!
objdump="$(dirname "$cc")/llvm-objdump"
python3 - "$objdump" "$arm/w4_2_mt.o" <<'PY'
import re, subprocess, sys
tool, obj = sys.argv[1], sys.argv[2]
dis = subprocess.check_output([tool, '-d', '--disassemble-symbols=w4_2_mt_sig_handler', obj], text=True)
rel = subprocess.check_output(['readelf', '-r', '-W', obj], text=True)
syms = subprocess.check_output(['readelf', '-s', '-W', obj], text=True)
m = re.search(r'^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+\S+\s+\S+\s+\S+\s+w4_2_mt_sig_handler\b', syms, re.M)
assert m, 'w4_2_mt_sig_handler symbol not found'
lo, hi = int(m.group(1), 16), int(m.group(1), 16) + int(m.group(2))
forbidden = ('__emutls_get_address', 'pthread_', 'malloc', 'free', 'realloc', 'calloc', 'printf')
bad = []
for line in rel.splitlines():
    rm = re.match(r'^([0-9a-f]+)\s+[0-9a-f]+\s+R_AARCH64_(?:CALL26|JUMP26)\s+[0-9a-f]+\s+(\S+)', line)
    if rm and lo <= int(rm.group(1), 16) < hi:
        sym = rm.group(2)
        if any(sym.startswith(f) or f in sym for f in forbidden):
            bad.append(f'{rm.group(1)}:{sym}')
assert not bad, f'F1 async-signal-safety violation in w4_2_mt_sig_handler: {bad}'
assert '__emutls_get_address' not in dis, 'F1 emutls call found in disassembly'
print(f'PASS F1 async-signal-safety: w4_2_mt_sig_handler [{lo:#x}..{hi:#x}) has 0 emutls/pthread/malloc calls')
PY
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w4_1_interp.o,w4_1_jit.o,w4_1_trampoline.o,w4_2_vmem.o,w4_2_mt.o,w4_2_runner.o,libaotx_rt.a} \
    -o "$arm/w4_2_runner"
