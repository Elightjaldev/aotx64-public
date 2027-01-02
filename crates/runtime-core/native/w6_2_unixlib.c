#define _GNU_SOURCE
#include "w10_va.h"
#include "w6_2_unixlib.h"
#include "w10_wow64.h"
#include "w6_2_jit.h"
#include "w5_2_hodll64.h"
#include "w5_maps.h"
#include "w7_1_platform.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/memfd.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define W62_PAGE4K        4096U
#define W62_PAGE16K       16384U
#define W62_MAX_THREADS   128U
#define W62_MAX_MODULES   512U
#define W62_MAX_MAP_RULES 32U
#define W62_MAX_AOT_FILE  (64U << 20)
#define W62_MAX_FUNCTIONS 4096U
#define W62_L1_SLOTS      1024U
#define W62_DEFAULT_STEPS 10000000ULL
#define W62_PATH_MAX      512U

_Static_assert(sizeof(struct aotx_thread_context) == 0x340, "ThreadContext == 0x340");
_Static_assert(sizeof(struct aotx_w62_win64_ctx) == 1232, "Win64 CONTEXT == 1232");
_Static_assert(sizeof(struct aotx_win64_context) == 1232, "aotx_win64_context == 1232");
_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2 &&
               ATOMIC_LLONG_LOCK_FREE == 2, "lock-free atomics");

#define W62_HD_API(X) \
    X(version) X(process_init) X(process_shutdown) X(thread_attach) X(thread_detach) \
    X(register_module) X(register_module_bytes) X(enter_x64) X(exit_thunk) X(notify_memory_protect) \
    X(notify_memory_unmap) X(notify_code_write) X(register_veh) X(unregister_veh) \
    X(dispatch_fault) X(get_stats)

struct w62_hodll_api {
#define W62_HD_DECL(n) __typeof__(&aotx_hodll64_##n) n;
    W62_HD_API(W62_HD_DECL)
#undef W62_HD_DECL
};

struct w62_wx_code { int fd; size_t size; void *rw_base; const void *rx_base; };
struct w62_retired_code { struct w62_wx_code code; struct w62_retired_code *next; };
struct w62_aot_fn  { uint64_t guest_va; const void *rx_pc; uint32_t guest_size, arm64_size; };
struct w62_module  {
    uint64_t base, size, exec_lo, exec_hi, rx_lo, rx_hi;
    uint8_t  in_arena, is_aot, is_ec, valid;
    uint8_t  pe_sha256[32];
    uint8_t  has_pe_sha256, dcache_loaded, dcache_dirty, has_volatile_meta;
    uint32_t dcache_entries;
    struct w62_wx_code code;
    struct w62_retired_code *retire_node;
    struct w62_aot_fn *fns;
    uint32_t fn_count;
    char path[W62_PATH_MAX], aot_path[W62_PATH_MAX];
};
struct w62_map_rule { char key[256], aot_path[W62_PATH_MAX]; uint64_t hex_base; int has_hex; };
struct w62_thread {
    struct aotx_thread_context ctx; /* offset 0, align 64 */
    struct w10_fp fp32;
    uint16_t seg32[6];
    uint64_t adpf_wall_ns, adpf_cpu_ns, adpf_frame;
    unsigned progress_skip;
    struct aotx_w3_2_l1_slot l1[W62_L1_SLOTS];
    struct aotx_thread_context *hodll_ctx;
    uint64_t teb, cpu_area, guest_rip, l1_epoch, rdtsc_counter, last_unknown_page, fault_va;
    int32_t  tls_slot;
    unsigned module_hint, op_depth;
    /* Numeric snapshots only. No module or reallocatable gap pointer escapes. */
    struct { uint64_t page, epoch, lo, hi, rx_lo, rx_hi; } hints[64];
#ifdef __ANDROID__
    uint64_t timer_sample_ns, timer_returns;
#endif
    const uint8_t *fetch32;
    uint16_t x87_cw, x87_sw;
    bool write32;
    uint64_t s1a32;
    uint32_t entry32, hot32[768];
    struct w10_run fault32;
    bool pending32;
    struct w62_jit_thread_state jit;
};
_Static_assert(offsetof(struct w62_thread, ctx) == 0, "w62_thread starts with ctx");
_Static_assert(offsetof(struct w62_thread, fp32)==W62_FP32_OFFSET && offsetof(struct w62_thread,seg32)==W62_FP32_OFFSET+sizeof(struct w10_fp), "fp emitter layout");

struct w62_tls_slot {
    _Alignas(64) _Atomic pid_t tid;
    _Atomic(struct w62_thread *) state;
    _Atomic uint32_t exec_pin, busy;
};
_Static_assert(sizeof(struct w62_tls_slot) == 64u, "w62_tls_slot == 64B cache line");
_Static_assert(_Alignof(struct w62_tls_slot) == 64u, "w62_tls_slot aligned 64");
#if defined(__aarch64__)
static uint64_t counter_hz;
#endif
static struct w62_tls_slot g_tls[W62_MAX_THREADS];
static pthread_key_t       g_tls_key;
static _Atomic uint32_t    g_tls_key_ready; /* 0=uninit, 2=ready, 3=failed */
static pthread_mutex_t  g_life_lock   = PTHREAD_MUTEX_INITIALIZER;
static pthread_rwlock_t g_mod_lock    = PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t  g_retire_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t  g_telem_lock  = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t  g_adpf_lock   = PTHREAD_MUTEX_INITIALIZER;
static struct w62_retired_code *g_retired_head = NULL;

static struct {
    _Atomic uint32_t ready;
    _Alignas(64) _Atomic uint32_t active_ops;
    _Alignas(64) _Atomic uint32_t retired_count;
    void *hodll_lib;
    struct w62_hodll_api hd;
    uint32_t hd_version, rule_count;
    uint8_t *arena_base;
    struct w62_module modules[W62_MAX_MODULES];
    struct w62_map_rule rules[W62_MAX_MAP_RULES];
    char telemetry_path[W62_PATH_MAX], default_aot_path[W62_PATH_MAX];
    bool pin_topology_enabled, adpf_enabled, adpf_active;
    aotx_cpu_topology_t topo;
    aotx_adpf_t adpf;
    pid_t adpf_tid;
    bool game, worker_refill;
    bool disk_cache_enabled, tso18_multiblock, tso18_peephole;
    bool w14_volatile_meta, w14_fastnan, w14_fastround, w14_hotpage_smc, w14_x87_no80bits;
    int  tso18_callret_mode, tso18_flagm_mode;
    char disk_cache_dir[W62_PATH_MAX];
    const _Atomic uint64_t *frames;
    _Atomic uint64_t module_epoch;
    _Atomic uint32_t attached_threads;
    _Atomic uint64_t btcpu_thread_init_calls, btcpu_thread_term_calls, btcpu_simulate_calls;
    _Atomic uint64_t aot_hits, stage1_fallback_entries, stage1_steps, ec_exit_calls;
    _Atomic uint64_t flush_icache_calls, notify_dirty_calls, notify_protect_calls;
    _Atomic uint64_t notify_unmap_calls, rwx_reject_count, l1_hits, l1_misses;
    _Atomic uint64_t hwcap_reject_count, pinned_threads_count, last_pin_mask;
    _Atomic uint64_t dcache_load_hits, dcache_load_misses, dcache_save_ok, dcache_save_fail, dcache_invals;
    _Atomic uint64_t volatile_meta_modules, volatile_meta_accesses, volatile_meta_ranges;
} g_proc;

#define W62_LOAD(x)  atomic_load_explicit(&(x), memory_order_relaxed)
#define W62_INC(x)   atomic_fetch_add_explicit(&(x), 1ULL, memory_order_relaxed)
#define W62_ADD(x,v) atomic_fetch_add_explicit(&(x), (v), memory_order_relaxed)

/* ---- Fast per-thread TLS cache (pthread_getspecific, 0 __emutls_get_address) + lock-free TID fallback ---- */

static void w62_tls_key_init_locked(void) {
    if (atomic_load_explicit(&g_tls_key_ready, memory_order_acquire) == 0u) {
        if (pthread_key_create(&g_tls_key, NULL) == 0)
            atomic_store_explicit(&g_tls_key_ready, 2u, memory_order_release);
        else
            atomic_store_explicit(&g_tls_key_ready, 3u, memory_order_release);
    }
}

static inline pid_t w62_gettid(void) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = __NR_gettid, x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return (pid_t)x0;
#else
    return (pid_t)syscall(SYS_gettid);
#endif
}

static struct w62_thread *w62_tls_current(void) {
    if (__builtin_expect(atomic_load_explicit(&g_tls_key_ready, memory_order_acquire) == 2u, 1)) {
        struct w62_thread *t = (struct w62_thread *)pthread_getspecific(g_tls_key);
        if (__builtin_expect(t != NULL, 1)) return t;
    }
    pid_t self = w62_gettid();
    for (uint32_t i = 0; i < W62_MAX_THREADS; ++i)
        if (atomic_load_explicit(&g_tls[i].tid, memory_order_acquire) == self)
            return atomic_load_explicit(&g_tls[i].state, memory_order_acquire);
    return NULL;
}

static int w62_tls_register(struct w62_thread *t) {
    pid_t self = w62_gettid();
    for (uint32_t i = 0; i < W62_MAX_THREADS; ++i)
        if (atomic_load_explicit(&g_tls[i].tid, memory_order_acquire) == self) return -EALREADY;
    for (uint32_t i = 0; i < W62_MAX_THREADS; ++i) {
        pid_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(&g_tls[i].tid, &expected, (pid_t)-1,
                                                    memory_order_acq_rel, memory_order_relaxed)) {
            atomic_store_explicit(&g_tls[i].exec_pin, 0u, memory_order_relaxed);
            atomic_store_explicit(&g_tls[i].state, t, memory_order_release);
            atomic_store_explicit(&g_tls[i].tid, self, memory_order_release);
            t->tls_slot = (int32_t)i;
            if (atomic_load_explicit(&g_tls_key_ready, memory_order_acquire) == 2u)
                (void)pthread_setspecific(g_tls_key, t);
            return 0;
        }
    }
    return -ENOSPC;
}

static void w62_tls_unregister(struct w62_thread *t) {
    if (atomic_load_explicit(&g_tls_key_ready, memory_order_acquire) == 2u &&
        pthread_getspecific(g_tls_key) == t)
        (void)pthread_setspecific(g_tls_key, NULL);
    if (!t || t->tls_slot < 0 || (uint32_t)t->tls_slot >= W62_MAX_THREADS) return;
    uint32_t i = (uint32_t)t->tls_slot;
    if (atomic_load_explicit(&g_tls[i].state, memory_order_acquire) == t) {
        atomic_store_explicit(&g_tls[i].exec_pin, 0u, memory_order_seq_cst);
        atomic_store_explicit(&g_tls[i].state, NULL, memory_order_release);
        atomic_store_explicit(&g_tls[i].tid, (pid_t)0, memory_order_release);
    }
    t->tls_slot = -1;
}

/* SC publication + recheck pairs with ready=0 + drain. Only the owner
 * writes busy. Nested calls (PGO/telemetry) share the outer lease. The
 * fallback counter covers notifications before thread attachment. */
static inline bool w62_op_enter(void) {
    struct w62_thread *t = w62_tls_current();
    if (t) {
        if (t->op_depth) { ++t->op_depth; return true; }
        struct w62_tls_slot *slot = &g_tls[t->tls_slot];
        atomic_store(&slot->busy, 1);
        if (atomic_load(&g_proc.ready)) { t->op_depth = 1; return true; }
        atomic_store(&slot->busy, 0);
        return false;
    }
    if (atomic_load_explicit(&g_proc.ready, memory_order_acquire) == 0u) return false;
    atomic_fetch_add_explicit(&g_proc.active_ops, 1u, memory_order_seq_cst);
    if (atomic_load_explicit(&g_proc.ready, memory_order_seq_cst) == 0u) {
        atomic_fetch_sub_explicit(&g_proc.active_ops, 1u, memory_order_seq_cst);
        return false;
    }
    return true;
}
static inline void w62_op_leave(void) {
    struct w62_thread *t = w62_tls_current();
    if (t) {
        if (!--t->op_depth) atomic_store(&g_tls[t->tls_slot].busy, 0);
        return;
    }
    atomic_fetch_sub_explicit(&g_proc.active_ops, 1u, memory_order_seq_cst);
}

static aotx_ntstatus_t w62_errno_to_ntstatus(int rc) {
    if (rc >= 0) return AOTX_NTSTATUS_SUCCESS;
    switch (-rc) {
    case EINVAL: case ERANGE: return AOTX_NTSTATUS_INVALID_PARAMETER;
    case ENOMEM: case ENOSPC: return AOTX_NTSTATUS_NO_MEMORY;
    case EACCES:              return AOTX_NTSTATUS_ACCESS_DENIED;
    case EFAULT:              return AOTX_NTSTATUS_ACCESS_VIOLATION;
    case ENOSYS: case ENOTSUP:return AOTX_NTSTATUS_NOT_IMPLEMENTED;
    default:                  return AOTX_NTSTATUS_UNSUCCESSFUL;
    }
}

/* ---- Dual-map memfd W^X code arena (INV-5 / INV-6) ---- */

static void w62_wx_destroy(struct w62_wx_code *c) {
    if (!c) return;
    if (c->size) {
        if (c->rx_base && c->rx_base != MAP_FAILED) munmap((void *)c->rx_base, c->size);
        if (c->rw_base && c->rw_base != MAP_FAILED) munmap(c->rw_base, c->size);
        if (c->fd >= 0) close(c->fd);
    }
    *c = (struct w62_wx_code){.fd = -1};
}

static void w62_drain_retired(void) {
    struct w62_retired_code *to_free = NULL;
    pthread_mutex_lock(&g_retire_lock);
    if (g_retired_head) {
        bool busy = false;
        for (uint32_t i = 0; i < W62_MAX_THREADS; ++i) {
            if (atomic_load_explicit(&g_tls[i].exec_pin, memory_order_seq_cst) != 0u) {
                busy = true;
                break;
            }
        }
        if (!busy) {
            to_free = g_retired_head;
            g_retired_head = NULL;
            atomic_store_explicit(&g_proc.retired_count, 0u, memory_order_seq_cst);
        }
    }
    pthread_mutex_unlock(&g_retire_lock);
    while (to_free) {
        struct w62_retired_code *next = to_free->next;
        w62_wx_destroy(&to_free->code);
        free(to_free);
        to_free = next;
    }
}

static void w62_push_and_drain_retired(struct w62_retired_code *list) {
    if (list) {
        struct w62_retired_code *tail = list;
        uint32_t cnt = 1u;
        while (tail->next) { tail = tail->next; cnt++; }
        pthread_mutex_lock(&g_retire_lock);
        tail->next = g_retired_head;
        g_retired_head = list;
        atomic_fetch_add_explicit(&g_proc.retired_count, cnt, memory_order_seq_cst);
        pthread_mutex_unlock(&g_retire_lock);
    }
    w62_drain_retired();
}

static inline void w62_pin_enter(struct w62_thread *t) {
    atomic_fetch_add_explicit(&g_tls[t->tls_slot].exec_pin, 1u, memory_order_seq_cst);
}
static inline void w62_pin_leave(struct w62_thread *t) {
    if (atomic_fetch_sub_explicit(&g_tls[t->tls_slot].exec_pin, 1u, memory_order_seq_cst) == 1u &&
        atomic_load_explicit(&g_proc.retired_count, memory_order_seq_cst) > 0u)
        w62_drain_retired();
}

static void w62_icache_sync(const void *rw_addr, const void *rx_addr, size_t len) {
#if defined(__aarch64__)
    if (!len) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    if (!(ctr & (1ULL << 28))) {
        size_t dl = 4UL << ((ctr >> 16) & 15U);
        uintptr_t s = (uintptr_t)rw_addr, last = (s + len - 1U) & ~(dl - 1U);
        for (uintptr_t p = s & ~(dl - 1U);; p += dl) {
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
            if (p == last) break;
        }
    }
    __asm__ volatile("dsb ish" ::: "memory");
    if (!(ctr & (1ULL << 29))) {
        size_t il = 4UL << (ctr & 15U);
        uintptr_t s = (uintptr_t)rx_addr, last = (s + len - 1U) & ~(il - 1U);
        for (uintptr_t p = s & ~(il - 1U);; p += il) {
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
            if (p == last) break;
        }
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
#else
    (void)rw_addr; (void)rx_addr; (void)len;
#endif
}

static int w62_wx_create_and_publish(struct w62_wx_code *out, const uint8_t *code, size_t len) {
    *out = (struct w62_wx_code){.fd = -1};
    size_t page = aotx_host_page_size();
    if (!code || !len || !page) return -EINVAL;
    size_t size = aotx_align_up_host_page(len, page);
    if (!size) return -EOVERFLOW;
    int fd = (int)syscall(__NR_memfd_create, "aotx-w62-code", MFD_CLOEXEC);
    if (fd < 0) return -errno;
    struct w62_wx_code c = {fd, size, MAP_FAILED, MAP_FAILED};
    if (ftruncate(fd, (off_t)size) < 0) goto fail;
    c.rw_base = w10_map("aot.rw", size, PROT_READ | PROT_WRITE, MAP_SHARED, fd);
    if (c.rw_base == MAP_FAILED) goto fail;
    c.rx_base = w10_map("aot.rx", size, PROT_READ | PROT_EXEC, MAP_SHARED, fd);
    if (c.rx_base == MAP_FAILED) goto fail;
    memcpy(c.rw_base, code, len);
    w62_icache_sync(c.rw_base, c.rx_base, len);
    if (mprotect(c.rw_base, size, PROT_READ) != 0) goto fail;
    *out = c;
    return 0;
fail: { int e = errno ? -errno : -EIO; w62_wx_destroy(&c); return e; }
}

/* ---- AArch64 AOT trampoline (0 x18/w18, 16B sp, x4=guest RSP) ---- */

#if defined(__aarch64__)
__attribute__((visibility("hidden")))
extern int w62_enter_aot(struct aotx_thread_context *ctx, const void *rx_pc,
                         uint64_t expected_ret_va, uint64_t *deopt_rip_out,
                         uint32_t *deopt_reason_out);
__attribute__((visibility("hidden")))
extern void w62_dispatch_slow(void);
__asm__(
    ".text\n.p2align 2\n"
    ".macro W62_GUEST op\n"
    "  \\op x0,  x1,  [x28, #0xc0]\n  \\op x2,  x3,  [x28, #0xd0]\n"
    "  \\op x4,  x5,  [x28, #0xe0]\n  \\op x6,  x7,  [x28, #0xf0]\n"
    "  \\op x8,  x9,  [x28, #0x100]\n \\op x10, x11, [x28, #0x110]\n"
    "  \\op x12, x13, [x28, #0x120]\n \\op x14, x15, [x28, #0x130]\n"
    "  \\op q0,  q1,  [x28, #0x140]\n \\op q2,  q3,  [x28, #0x160]\n"
    "  \\op q4,  q5,  [x28, #0x180]\n \\op q6,  q7,  [x28, #0x1a0]\n"
    "  \\op q8,  q9,  [x28, #0x1c0]\n \\op q10, q11, [x28, #0x1e0]\n"
    "  \\op q12, q13, [x28, #0x200]\n \\op q14, q15, [x28, #0x220]\n"
    ".endm\n"
    ".macro W62_NAT op\n"
    "  \\op x29, x30, [sp, #32]\n  \\op x19, x20, [sp, #48]\n"
    "  \\op x21, x22, [sp, #64]\n  \\op x23, x24, [sp, #80]\n"
    "  \\op x25, x26, [sp, #96]\n  \\op x27, x28, [sp, #112]\n"
    "  \\op q6,  q7,  [sp, #128]\n \\op q8,  q9,  [sp, #160]\n"
    "  \\op q10, q11, [sp, #192]\n \\op q12, q13, [sp, #224]\n"
    "  \\op q14, q15, [sp, #256]\n"
    ".endm\n"
    ".globl w62_enter_aot\n.hidden w62_enter_aot\n.type w62_enter_aot, %function\nw62_enter_aot:\n"
    "  sub sp, sp, #304\n  W62_NAT stp\n"
    "  mrs x16, fpcr\n  mrs x17, fpsr\n  stp x16, x17, [sp, #288]\n"
    "  mov x29, sp\n  adr x16, .Lw62_deopt\n  str x16, [x29, #0]\n"
    "  stp x3, x4, [x29, #8]\n  mov x28, x0\n  mov x23, x2\n"
    "  ldr w19, [x28, #0x68]\n  mov x20, xzr\n"
    "  ldr x26, [x28, #0x20]\n  ldr x27, [x28, #0x58]\n  mov x16, x1\n"
    "  W62_GUEST ldp\n  blr x16\n  W62_GUEST stp\n"
    "  str w19, [x28, #0x68]\n  mov w21, #3\n  str w21, [x28, #0x0c]\n"
    "  str xzr, [x28, #0x70]\n  mov w0, wzr\n"
    ".Lw62_restore:\n  mov sp, x29\n"
    "  ldp x16, x17, [sp, #288]\n  msr fpcr, x16\n  msr fpsr, x17\n"
    "  W62_NAT ldp\n  add sp, sp, #304\n  ret\n"
    ".Lw62_deopt:\n  W62_GUEST stp\n"
    "  str w19, [x28, #0x68]\n  mov w21, #3\n  str w21, [x28, #0x0c]\n"
    "  str xzr, [x28, #0x70]\n  ldp x21, x22, [x29, #8]\n"
    "  str x16, [x21]\n  str w17, [x22]\n  mov w0, #-1\n  b .Lw62_restore\n"
    ".size w62_enter_aot, .-w62_enter_aot\n"
    ".globl w62_dispatch_slow\n.hidden w62_dispatch_slow\n.type w62_dispatch_slow, %function\nw62_dispatch_slow:\n"
    "  mov w17, #2\n  b .Lw62_deopt\n.size w62_dispatch_slow, .-w62_dispatch_slow\n.previous\n"
);
#endif

/* ---- SHA-256, CRC32C, LEB128 & strict .aot v1.1 validation ---- */

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static inline uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static bool s1_copy_raw(uint64_t addr, void *local, size_t size, bool store);
static bool w62_sha256_impl(const uint8_t *data, size_t len, uint8_t out[32], bool guest) {
    uint8_t page[W62_PAGE4K];
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                     0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    uint8_t tail[128];
    size_t pos = 0;
    for (int pass = 0; pass < 2; ++pass) {
        const uint8_t *src = data;
        size_t total = (len / 64u) * 64u;
        if (pass == 1) {
            memset(tail, 0, sizeof(tail));
            size_t rem = len - pos;
            if (guest && rem) {
                if (!s1_copy_raw((uintptr_t)data + pos, tail, rem, false)) return false;
            } else if (rem && data) memcpy(tail, data + pos, rem);
            tail[rem] = 0x80u;
            total = (rem < 56u) ? 64u : 128u;
            uint64_t bits = (uint64_t)len * 8ULL;
            for (int i = 0; i < 8; ++i) tail[total - 1u - (size_t)i] = (uint8_t)(bits >> (i * 8));
            src = tail; pos = 0;
        }
        for (; pos + 64u <= total; pos += 64u) {
            const uint8_t *block;
            if (guest && !pass) {
                size_t off = pos % sizeof(page);
                size_t n = total - pos < sizeof(page) ? total - pos : sizeof(page);
                if (!off && !s1_copy_raw((uintptr_t)data + pos, page, n, false)) return false;
                block = page + off;
            } else block = src + pos;
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
                w[i] = ((uint32_t)block[i*4]<<24)|((uint32_t)block[i*4+1]<<16)|
                       ((uint32_t)block[i*4+2]<<8)|(uint32_t)block[i*4+3];
            for (int i = 16; i < 64; ++i)
                w[i] = w[i-16] + (ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3)) +
                       w[i-7]  + (ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10));
            uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t t1 = hh + (ror32(e,6)^ror32(e,11)^ror32(e,25)) + ((e&f)^((~e)&g)) + k[i] + w[i];
                uint32_t t2 = (ror32(a,2)^ror32(a,13)^ror32(a,22)) + ((a&b)^(a&c)^(b&c));
                hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
            }
            h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
        }
    }
    for (int i = 0; i < 8; ++i) {
        out[i*4]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
        out[i*4+2]=(uint8_t)(h[i]>>8); out[i*4+3]=(uint8_t)h[i];
    }
    return true;
}
static void w62_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    (void)w62_sha256_impl(data, len, out, false);
}

static uint32_t w62_header_crc(const uint8_t *p) {
    uint32_t v = UINT32_MAX;
    for (unsigned i = 0; i < 0x100u; ++i) {
        if (i < 0xa0u || i >= 0xa4u) v ^= p[i];
        for (int j = 0; j < 8; ++j) v = (v >> 1) ^ ((0u - (v & 1u)) & 0x82f63b78u);
    }
    return ~v;
}

typedef struct { const uint8_t *p, *end; } w62_cur;
static int w62_byte(w62_cur *c) { return c->p == c->end ? -1 : *c->p++; }
static int w62_leb(w62_cur *c, int sign, uint64_t *out) {
    uint64_t v = 0; int prev = 0;
    for (unsigned i = 0; i < 10u; ++i) {
        int b = w62_byte(c);
        if (b < 0 || (i == 9u && b != 0 && b != (sign ? 127 : 1))) return 0;
        v |= (uint64_t)(b & 127) << (7u * i);
        if (!(b & 128)) {
            if (i && ((b == 0 && (!sign || !(prev & 64))) || (sign && b == 127 && (prev & 64)))) return 0;
            if (sign && (b & 64) && i < 9u) v |= UINT64_MAX << (7u * i + 7u);
            *out = v; return 1;
        }
        prev = b;
    }
    return 0;
}
static int w62_valid_reg(int r) { return r >= 0 && r < 64 && r != 18 && r != 31; }
static int w62_loc(w62_cur *c, int slot, int inherit) {
    uint64_t val = 0; unsigned w = slot < 16 ? 8u : slot == 32 ? 4u : 16u;
    switch (w62_byte(c)) {
    case 0: { int r = w62_byte(c); return w62_valid_reg(r) && (slot < 16 ? r < 31 : slot < 32 && r >= 32); }
    case 2: return w62_leb(c, 0, &val) && val <= sizeof(struct aotx_thread_context) - w;
    case 3: return (slot < 16 || slot == 32) && w62_leb(c, 0, &val) && (slot != 32 || val <= UINT32_MAX);
    case 4: { int r = w62_byte(c); return slot < 16 && w62_valid_reg(r) && r < 31 && w62_leb(c, 1, &val); }
    case 5: return inherit;
    default: return 0;
    }
}

static int w62_validate_aot_v11(const uint8_t *p, size_t n, uint64_t base, uint64_t imgsz,
                                const uint8_t sha[32]) {
    if (n < 256u || memcmp(p, "AOTX64\0\1", 8) || rd32(p+8) != AOTX_ABI_VERSION) return 0;
    uint32_t req_ff = AOTX_FEATURE_PAGE16K_SAFE | AOTX_FEATURE_COMPACT_V1_1 | AOTX_FEATURE_PRESERVE_FLAGS;
    uint32_t allow_ff = req_ff | AOTX_FEATURE_LRCPC | AOTX_FEATURE_FLAGM;
    uint32_t ff = rd32(p+12);
    if ((ff & req_ff) != req_ff || (ff & ~allow_ff) != 0u) return 0;
    if (ff & (AOTX_FEATURE_LRCPC | AOTX_FEATURE_FLAGM)) {
        aotx_hwcap_info_t hinfo;
        aotx_hwcap_query(&hinfo);
        if ((ff & AOTX_FEATURE_LRCPC) &&
            (hinfo.hwcap & (AOTX_HWCAP_LRCPC | AOTX_HWCAP_ILRCPC)) !=
                (AOTX_HWCAP_LRCPC | AOTX_HWCAP_ILRCPC)) return 0;
        if ((ff & AOTX_FEATURE_FLAGM) && (hinfo.hwcap & AOTX_HWCAP_FLAGM) != AOTX_HWCAP_FLAGM) return 0;
    }
    if (rd64(p+48) != base || rd64(p+56) != imgsz || rd32(p+92) != 0 ||
        w62_header_crc(p) != rd32(p+160) || memcmp(p+16, sha, 32) != 0) return 0;
    for (unsigned i = 164u; i < 256u; ++i) if (p[i]) return 0;
    unsigned count = rd32(p+88);
    uint64_t code_off = rd64(p+64), code_sz = rd64(p+72);
    if (!count || count > W62_MAX_FUNCTIONS || !code_sz || ((code_off | code_sz) % W62_PAGE16K)) return 0;
    w62_cur pools[6];
    for (unsigned i = 0; i < 6u; ++i) {
        uint64_t off = rd64(p+64u+16u*i), sz = (i == 1u) ? (uint64_t)count * 32u : rd64(p+72u+16u*i);
        if (off < 256u || off > n || sz > n - off) return 0;
        pools[i] = (w62_cur){p + off, p + off + sz};
        for (unsigned j = 0; j < i; ++j)
            if (sz && pools[j].p != pools[j].end && pools[j].p < pools[i].end && pools[i].p < pools[j].end) return 0;
    }
    uint32_t states = 0, nflags = 0, nframes = 0, prologues[W62_MAX_FUNCTIONS];
    w62_cur loc = pools[3], fl = pools[4], unw = pools[5], sp = pools[2];
    while (loc.p < loc.end) {
        int sparse = w62_byte(&loc), last = -1; uint64_t cnt = 33;
        if (sparse != 0 && (sparse != 1 || !states || !w62_leb(&loc, 0, &cnt) || cnt > 33)) return 0;
        for (int i = 0; i < (int)cnt; ++i) {
            int slot = sparse ? w62_byte(&loc) : i;
            if (slot <= last || slot >= 33 || !w62_loc(&loc, slot, !sparse && states)) return 0;
            last = slot;
        }
        ++states;
    }
    while (fl.p < fl.end) {
        int tag = w62_byte(&fl); if (tag < 0 || tag > 4) return 0;
        if (tag) {
            int id = w62_byte(&fl); uint64_t mask = 0;
            if (tag == 3 ? (!w62_valid_reg(id) || id >= 31) : (id < 0 || id > (tag == 2 ? 3 : 2))) return 0;
            if (tag >= 3 && (!w62_leb(&fl, 0, &mask) || mask > UINT32_MAX)) return 0;
        }
        ++nflags;
    }
    while (unw.p < unw.end) {
        uint64_t words = 0, frame = 0, mask = 0;
        if (nframes >= W62_MAX_FUNCTIONS || !w62_leb(&unw, 0, &words) || words > UINT32_MAX ||
            !w62_leb(&unw, 0, &frame) || frame > UINT32_MAX || (frame % 16u) ||
            !w62_leb(&unw, 0, &mask) || (mask >> 31) || (mask & (1ULL << 18)) ||
            8u * (unsigned)__builtin_popcountll(mask) > frame) return 0;
        prologues[nframes++] = (uint32_t)words;
    }
    const uint8_t *dir = pools[1].p, *sp_start = sp.p, *cp = pools[0].p;
    uint64_t end = 0;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *r = dir + 32u * i;
        uint32_t off = rd32(r), sz = rd32(r+4), va = rd32(r+8), len = rd32(r+12), id = rd32(r+24);
        if (!sz || ((off | sz) % 4u) || off < end || (uint64_t)off + sz > code_sz ||
            !len || (uint64_t)va + len > imgsz || rd16(r+22) > 3u || rd32(r+28) ||
            id >= nframes || prologues[id] > sz / 4u || rd32(r+16) != (uint32_t)(sp.p - sp_start)) return 0;
        for (unsigned j = 0; j < i; ++j) if (rd32(dir + 32u * j + 8u) == va) return 0;
        end = (uint64_t)off + sz;
        for (unsigned j = 0, next = 0; j < rd16(r+20); ++j) {
            uint64_t pc = 0, rip = 0, kind = 0, fid = 0, sid = 0;
            if (!w62_leb(&sp, 0, &pc) || pc >= sz / 4u - next || !w62_leb(&sp, 1, &rip) || rip >= len ||
                !w62_leb(&sp, 0, &kind) || kind > 63u || !w62_leb(&sp, 0, &fid) || fid >= nflags ||
                !w62_leb(&sp, 0, &sid) || sid >= states) return 0;
            next += (unsigned)pc + 1u;
        }
    }
    if (code_sz - end < 8u || rd32(cp + end) != 0xf94003b5u || rd32(cp + end + 4u) != 0xd61f02a0u) return 0;
    for (size_t pos = (size_t)end + 8u; pos < code_sz; pos += 4u) if (rd32(cp + pos) != 0xd503201fu) return 0;
    return sp.p == sp.end;
}

/* ---- PE inspection, file I/O & AOTX_MODULE_AOT_MAP resolution ---- */

static bool w62_pe_inspect(uint64_t base, size_t max_len, uint64_t *size_out,
                           uint64_t *elo_out, uint64_t *ehi_out, bool *is_ec_out) {
    uint8_t dos[64], header[264];
    if (!base || max_len < 0x200u || max_len > UINT64_MAX - base ||
        !s1_copy_raw(base, dos, sizeof(dos), false) || rd16(dos) != 0x5a4du) return false;
    uint32_t nt = rd32(dos + 60);
    if (nt > max_len - sizeof(header) || !s1_copy_raw(base + nt, header, sizeof(header), false) ||
        rd32(header) != 0x4550u) return false;
    uint16_t mach = rd16(header + 4), nsec = rd16(header + 6), opt_sz = rd16(header + 20);
    const uint8_t *opt = header + 24;
    uint64_t secs = (uint64_t)nt + 24 + opt_sz;
    if (opt_sz < 112u || secs + (uint64_t)nsec * 40u > max_len || rd16(opt) != 0x20bu) return false;
    uint32_t imgsz = rd32(opt + 56);
    if (!imgsz) return false;
    bool is_ec = (mach == 0xAA64u || mach == 0xA641u || mach == 0xA64Eu);
    if (!is_ec && mach == 0x8664u && opt_sz >= 200u && rd32(opt + 108) > 10u) {
        uint32_t lr = rd32(opt + 192), ls = rd32(opt + 196);
        if (lr && ls >= 208u && (uint64_t)lr + 208u <= max_len) {
            uint64_t chpe;
            if (!s1_copy_raw(base + lr + 200, &chpe, sizeof(chpe), false)) return false;
            is_ec = chpe != 0;
        }
    }
    if (mach != 0x8664u && !is_ec) return false;
    uint64_t elo = UINT64_MAX, ehi = 0;
    for (unsigned i = 0; i < nsec && (elo_out || ehi_out); ++i) {
        uint8_t s[40];
        if (!s1_copy_raw(base + secs + 40u * i, s, sizeof(s), false)) return false;
        if (rd32(s + 36) & 0x20000000u) {
            uint32_t va = rd32(s + 12), vsz = rd32(s + 8), rsz = rd32(s + 16);
            uint32_t span = vsz > rsz ? vsz : rsz;
            if (va < elo) elo = va;
            if ((uint64_t)va + span > ehi) ehi = (uint64_t)va + span;
        }
    }
    if (size_out) *size_out = imgsz;
    if (elo_out) *elo_out = (elo < ehi) ? elo : 0;
    if (ehi_out) *ehi_out = (elo < ehi) ? ehi : imgsz;
    if (is_ec_out) *is_ec_out = is_ec;
    return true;
}

static uint8_t *w62_read_file(const char *path, size_t max_bytes, size_t *len_out) {
    *len_out = 0;
    if (!path || !*path) return NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st; uint8_t *buf = NULL;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size <= max_bytes) {
        size_t n = (size_t)st.st_size;
        buf = w10_heap(n);
        if (buf) {
            for (size_t pos = 0; pos < n;) {
                ssize_t got = read(fd, buf + pos, n - pos);
                if (got < 0 && errno == EINTR) continue;
                if (got <= 0) { free(buf); buf = NULL; break; }
                pos += (size_t)got;
            }
            if (buf) {
                uint8_t extra = 0;
                ssize_t tail;
                do { tail = read(fd, &extra, 1u); } while (tail < 0 && errno == EINTR);
                if (tail != 0) { free(buf); buf = NULL; }
                else *len_out = n;
            }
        }
    }
    close(fd);
    return buf;
}

static bool w62_verify_disk_pe_text(const uint8_t *disk, size_t dn, uint64_t base, uint64_t imgsz) {
    if (dn < 0x200u || rd16(disk) != 0x5a4du) return false;
    uint32_t nt = rd32(disk + 60);
    if (nt > dn - 264u || rd32(disk + nt) != 0x4550u) return false;
    uint16_t nsec = rd16(disk + nt + 6), opt_sz = rd16(disk + nt + 20);
    if (nt + 24u + opt_sz + (uint64_t)nsec * 40u > dn) return false;
    const uint8_t *secs = disk + nt + 24u + opt_sz;
    bool checked = false;
    for (unsigned i = 0; i < nsec; ++i) {
        const uint8_t *s = secs + 40u * i;
        uint32_t va = rd32(s + 12), rsz = rd32(s + 16), roff = rd32(s + 20);
        if (!(rd32(s + 36) & 0x20000000u) || !rsz) continue;
        if ((uint64_t)roff + rsz > dn || (uint64_t)va + rsz > imgsz) return false;
        uint8_t page[W62_PAGE4K];
        for (size_t off = 0; off < rsz; off += sizeof(page)) {
            size_t n = rsz - off < sizeof(page) ? rsz - off : sizeof(page);
            if (!s1_copy_raw(base + va + off, page, n, false) || memcmp(page, disk + roff + off, n)) return false;
        }
        checked = true;
    }
    return checked;
}

static void w62_parse_aot_map(const char *spec) {
    g_proc.rule_count = 0;
    if (!spec || !*spec) return;
    for (const char *p = spec; *p && g_proc.rule_count < W62_MAX_MAP_RULES;) {
        while (*p == ';' || *p == ',' || *p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ';' && *end != ',') ++end;
        const char *eq = memchr(p, '=', (size_t)(end - p));
        if (eq && eq > p && eq + 1 < end) {
            struct w62_map_rule *r = &g_proc.rules[g_proc.rule_count];
            memset(r, 0, sizeof(*r));
            size_t kl = (size_t)(eq - p), vl = (size_t)(end - (eq + 1));
            if (kl < sizeof(r->key) && vl < sizeof(r->aot_path)) {
                memcpy(r->key, p, kl); memcpy(r->aot_path, eq + 1, vl);
                if (kl > 2 && r->key[0] == '0' && (r->key[1] == 'x' || r->key[1] == 'X')) {
                    char *ep = NULL; unsigned long long hv = strtoull(r->key, &ep, 16);
                    if (ep && !*ep) { r->hex_base = hv; r->has_hex = 1; }
                }
                g_proc.rule_count++;
            }
        } else if (!eq && (size_t)(end - p) < sizeof(g_proc.default_aot_path)) {
            memcpy(g_proc.default_aot_path, p, (size_t)(end - p));
            g_proc.default_aot_path[end - p] = '\0';
        }
        p = end;
    }
}

static bool w62_resolve_aot_path(uint64_t base, const char *mod_path,
                                 const char *explicit_aot, char out[W62_PATH_MAX]) {
    out[0] = '\0';
    if (explicit_aot && *explicit_aot) { snprintf(out, W62_PATH_MAX, "%s", explicit_aot); return true; }
    const char *bn = mod_path ? strrchr(mod_path, '/') : NULL;
    bn = bn ? bn + 1 : mod_path;
    for (uint32_t i = 0; i < g_proc.rule_count; ++i) {
        const struct w62_map_rule *r = &g_proc.rules[i];
        if ((r->has_hex && r->hex_base == base) ||
            (bn && *bn && strcasecmp(r->key, bn) == 0) ||
            (mod_path && *mod_path && strcmp(r->key, mod_path) == 0)) {
            snprintf(out, W62_PATH_MAX, "%s", r->aot_path); return true;
        }
    }
    if (mod_path && *mod_path) {
        char cand[W62_PATH_MAX];
        const char *dot = strrchr(mod_path, '.'), *sl = strrchr(mod_path, '/');
        if (dot && (!sl || dot > sl) && (size_t)(dot - mod_path) + 5u < sizeof(cand)) {
            size_t stem = (size_t)(dot - mod_path);
            memcpy(cand, mod_path, stem); memcpy(cand + stem, ".aot", 5u);
            if (access(cand, R_OK) == 0) { snprintf(out, W62_PATH_MAX, "%s", cand); return true; }
        }
        if (snprintf(cand, sizeof(cand), "%s.aot", mod_path) < (int)sizeof(cand) && access(cand, R_OK) == 0) {
            snprintf(out, W62_PATH_MAX, "%s", cand); return true;
        }
    }
    if (g_proc.default_aot_path[0] && access(g_proc.default_aot_path, R_OK) == 0) {
        snprintf(out, W62_PATH_MAX, "%s", g_proc.default_aot_path); return true;
    }
    return false;
}

/* ---- Fail-closed /proc/self/maps W^X scan + JSON telemetry ---- */

static bool w62_owns_mapping(uint64_t lo, uint64_t hi, const char perms[5], const char *line, void *u) {
    (void)perms;
    if (strstr(line, "[anon:aotx") || strstr(line, "/memfd:aotx")) return true;
    const char *sl = strrchr(line, '/');
    if (sl && (!strncmp(sl, "/libaotx_", 9) || !strncmp(sl, "/aotx64ec.", 10) ||
               !strncmp(sl, "/w6_2_", 6) || !strncmp(sl, "/dx11_window_probe.", 19))) return true;
    if (u) {
        uint64_t ab = (uintptr_t)u;
        if (lo < ab + HODLL_ARENA_SIZE && hi > ab) return true;
    }
    return false;
}

static void w62_collect_telemetry_impl(struct aotx_w62_telemetry *o, bool do_maps, bool is_ready) {
    memset(o, 0, sizeof(*o));
    o->btcpu_process_init_ok = is_ready ? 1u : 0u;
    uint8_t *ab = NULL;
    if (is_ready) {
        o->hodll64_loaded = g_proc.hodll_lib ? 1u : 0u;
        o->hodll64_version = g_proc.hd_version;
        ab = g_proc.arena_base;
    }
    o->btcpu_thread_init_calls = W62_LOAD(g_proc.btcpu_thread_init_calls);
    o->btcpu_thread_term_calls = W62_LOAD(g_proc.btcpu_thread_term_calls);
    o->btcpu_simulate_calls = W62_LOAD(g_proc.btcpu_simulate_calls);
    o->aot_hits = W62_LOAD(g_proc.aot_hits);
    o->stage1_fallback_entries = W62_LOAD(g_proc.stage1_fallback_entries);
    o->stage1_steps = W62_LOAD(g_proc.stage1_steps);
    o->ec_exit_calls = W62_LOAD(g_proc.ec_exit_calls);
    o->flush_icache_calls = W62_LOAD(g_proc.flush_icache_calls);
    o->notify_dirty_calls = W62_LOAD(g_proc.notify_dirty_calls);
    o->notify_protect_calls = W62_LOAD(g_proc.notify_protect_calls);
    o->notify_unmap_calls = W62_LOAD(g_proc.notify_unmap_calls);
    o->rwx_reject_count = W62_LOAD(g_proc.rwx_reject_count);
    o->l1_hits = W62_LOAD(g_proc.l1_hits);
    o->l1_misses = W62_LOAD(g_proc.l1_misses);
    w62_jit_get_stats(&o->jit_hits, &o->jit_blocks_compiled, &o->jit_bank_switches);
    if (is_ready && pthread_rwlock_rdlock(&g_mod_lock) == 0) {
        for (unsigned i = 0; i < W62_MAX_MODULES; ++i)
            if (g_proc.modules[i].valid) { o->registered_modules++; if (g_proc.modules[i].is_aot) o->aot_modules++; }
        pthread_rwlock_unlock(&g_mod_lock);
    }
    if (do_maps) {
        struct aotx_wx_scan scan;
        if (aotx_scan_maps_path("/proc/self/maps", w62_owns_mapping, NULL, ab, &scan)) {
            o->maps_scan_ok = 1u;
            o->aotx_wx_count = scan.aotx_wx_count; o->aotx_rwxp_count = scan.aotx_rwxp_count;
            o->total_wx_count = scan.total_wx_count; o->total_rwxp_count = scan.total_rwxp_count;
            o->total_rwxs_count = scan.total_rwxs_count;
            memcpy(o->rwxp_maps_diag, scan.diag, sizeof(o->rwxp_maps_diag));
        }
    }
}

/* Compact Stage 1A fallback opcode profiler (Step 1: dynamic runtime TOP-20).
 * Bucket layout (2368 u64 atomics = 18.5 KiB BSS, relaxed increments):
 *   0x000..0x0FF : plain 1-byte op
 *   0x100..0x1FF : 0F op2
 *   0x200..0x2FF : 66 0F op2
 *   0x300..0x3FF : F2 0F op2
 *   0x400..0x4FF : F3 0F op2
 *   0x500..0x5FF : [66|F2|F3] 0F 38 op3
 *   0x600..0x6FF : [66|F2|F3] 0F 3A op3
 *   0x700..0x7FF : F3/F2 1-byte op (REP MOVS/STOS/CMPS/SCAS, etc.)
 *   0x800..0x8FF : 66 1-byte op (16-bit ALU/MOV)
 *   0x900..0x93F : ModRM /sub groups (FF,F7,C1,D3,F6,80,C0,0FBA)
 *   0x940..0x94F : LOCK 1-byte / 0F (0=LOCK_0F_B1_CMPXCHG, 1=LOCK_0F_C1_XADD, 2=LOCK_ALU, 3=LOCK_OTHER) */
#define S1_PROF_BUCKETS 0x950u
static _Atomic uint64_t g_s1_prof[S1_PROF_BUCKETS];
static _Atomic uint64_t g_s1_jrc_prof[4]; /* 0=MISS_COMPILE, 1=DEOPT_S1A, 2=OTHER */

/* Split misses on the seven plain opcodes from all other buckets. Count only
 * dispatched S1A instructions; deopts and host JIT callbacks do not qualify. */
static _Atomic uint64_t s1_misses[2][M_COUNT];
static inline void s1_prof_hit(struct w62_thread *t, unsigned idx) {
    if (t->jit.miss < M_COUNT) {
        unsigned base = idx == 0x8b || idx == 0x89 || idx == 0x8d || idx == 0x83 ||
                        idx == 0x85 || idx == 0x74 || idx == 0xe8;
        atomic_fetch_add_explicit(&s1_misses[base][t->jit.miss], 1, memory_order_relaxed);
        t->jit.miss = M_COUNT;
    }
    if (idx < S1_PROF_BUCKETS)
        atomic_fetch_add_explicit(&g_s1_prof[idx], 1ULL, memory_order_relaxed);
}
static void s1_prof_bucket_name(unsigned idx, char out[24]) {
    if (idx < 0x100u) snprintf(out, 24, "%02X", idx);
    else if (idx < 0x200u) snprintf(out, 24, "0F_%02X", idx & 0xFFu);
    else if (idx < 0x300u) snprintf(out, 24, "66_0F_%02X", idx & 0xFFu);
    else if (idx < 0x400u) snprintf(out, 24, "F2_0F_%02X", idx & 0xFFu);
    else if (idx < 0x500u) snprintf(out, 24, "F3_0F_%02X", idx & 0xFFu);
    else if (idx < 0x600u) snprintf(out, 24, "0F38_%02X", idx & 0xFFu);
    else if (idx < 0x700u) snprintf(out, 24, "0F3A_%02X", idx & 0xFFu);
    else if (idx < 0x800u) snprintf(out, 24, "REP_%02X", idx & 0xFFu);
    else if (idx < 0x900u) snprintf(out, 24, "66_%02X", idx & 0xFFu);
    else if (idx < 0x940u) {
        static const char *const grp[8] = { "FF", "F7", "C1", "D3", "F6", "80", "C0", "0FBA" };
        unsigned g = (idx - 0x900u) >> 3, s = (idx - 0x900u) & 7u;
        snprintf(out, 24, "%s/%u", grp[g], s);
    } else {
        static const char *const lk[4] = { "LOCK_CMPXCHG", "LOCK_XADD", "LOCK_ALU", "LOCK_OTHER" };
        unsigned k = (idx - 0x940u) & 3u;
        snprintf(out, 24, "%s", lk[k]);
    }
}
static void s1_prof_format_top20(char *out, size_t cap) {
    if (!out || !cap) return;
    out[0] = '\0';
    uint64_t top_v[20] = {0};
    unsigned top_i[20] = {0};
    unsigned ntop = 0u;
    for (unsigned i = 0; i < S1_PROF_BUCKETS; ++i) {
        uint64_t v = atomic_load_explicit(&g_s1_prof[i], memory_order_relaxed);
        if (!v) continue;
        unsigned pos = ntop;
        if (pos == 20u) {
            if (v <= top_v[19]) continue;
            pos = 19u;
        } else {
            ntop++;
        }
        while (pos > 0u && v > top_v[pos - 1u]) {
            top_v[pos] = top_v[pos - 1u];
            top_i[pos] = top_i[pos - 1u];
            pos--;
        }
        top_v[pos] = v;
        top_i[pos] = i;
    }
    size_t off = 0;
    uint64_t r0 = atomic_load_explicit(&g_s1_jrc_prof[0], memory_order_relaxed);
    uint64_t r1 = atomic_load_explicit(&g_s1_jrc_prof[1], memory_order_relaxed);
    if (r0 || r1) {
        int wn = snprintf(out + off, cap - off, "miss=%" PRIu64 ";deopt=%" PRIu64 ";", r0, r1);
        if (wn > 0 && (size_t)wn < cap - off) off += (size_t)wn;
    }
    for (unsigned k = 0; k < ntop && off + 2u < cap; ++k) {
        char nm[24];
        s1_prof_bucket_name(top_i[k], nm);
        int wn = snprintf(out + off, cap - off, "%s%s:%" PRIu64, k ? "," : "", nm, top_v[k]);
        if (wn <= 0 || (size_t)wn >= cap - off) break;
        off += (size_t)wn;
    }
    static const char *const reason[M_COUNT] = {"other","cold","warm","coll","decode","rej66","rejF2","rejF3","lock","67",
                                               "dfe","fetch","lease","budget","smc"};
    for (unsigned i = 0; i < M_COUNT; ++i) {
        uint64_t base = atomic_load_explicit(&s1_misses[1][i], memory_order_relaxed);
        uint64_t all = base + atomic_load_explicit(&s1_misses[0][i], memory_order_relaxed);
        if (!all) continue;
        int n = snprintf(out + off, cap - off, ",%s=%" PRIu64 "/%" PRIu64, reason[i], all, base);
        if (n <= 0 || (size_t)n >= cap - off) return;
        off += (size_t)n;
    }
    if (off + 1 < cap) { out[off++] = ','; w62_jit_format_events(out + off, cap - off); }
}

static void w62_write_telemetry_json_impl(const char *path_override, bool is_ready) {
    const char *path = (path_override && *path_override) ? path_override : (is_ready ? g_proc.telemetry_path : NULL);
    if (!path || !*path) return;
    struct aotx_w62_telemetry t;
    w62_collect_telemetry_impl(&t, true, is_ready);
    bool pin_en = false, adpf_en = false, adpf_avail = false, adpf_act = false;
    uint32_t topo_tiers = 0, topo_online = 0;
    uint64_t adpf_rep = 0;
    if (is_ready) {
        pin_en = g_proc.pin_topology_enabled;
        topo_tiers = g_proc.topo.tier_count;
        topo_online = g_proc.topo.online_count;
        pthread_mutex_lock(&g_adpf_lock);
        adpf_en = g_proc.adpf_enabled;
        adpf_avail = g_proc.adpf.adpf_available;
        adpf_act = g_proc.adpf.session_active;
        adpf_rep = g_proc.adpf.reports_sent;
        pthread_mutex_unlock(&g_adpf_lock);
    }
    char top20[700];
    s1_prof_format_top20(top20, sizeof(top20));
    uint64_t p[JPF_COUNT];
    w62_jit_get_profile(p);
    struct w62_jit_tso18_stats t18;
    w62_jit_get_tso18_stats(&t18);
    struct w62_jit_w14_stats w14;
    w62_jit_get_w14_stats(&w14);
#ifdef __ANDROID__
    /* Same cadence as the telemetry snapshot. Keep each line under the
     * launcher's 512-byte stderr limit, without growing the telemetry ABI. */
    if (is_ready && g_proc.telemetry_path[0] && t.jit_hits) {
        fprintf(stderr, "aotx_sim: jit=%" PRIu64 " s1=%" PRIu64 " ret=%" PRIu64 " ind=%" PRIu64
                " unlinked=%" PRIu64 " special=%" PRIu64 " budget=%" PRIu64 " ret_c=%" PRIu64
                " ind_c=%" PRIu64 " entry=%" PRIu64 " direct_c=%" PRIu64
                " ras=%" PRIu64 " ic=%" PRIu64 " words=%" PRIu64 " sample=%" PRIu64 " rxskip=%" PRIu64 "\n",
                t.jit_hits, t.stage1_steps, p[JPF_RET], p[JPF_IND], p[JPF_UNLINKED], p[JPF_SPECIAL],
                p[JPF_BUDGET], p[JPF_RET_C], p[JPF_IND_C], p[JPF_ENTRY], p[JPF_DIRECT_C],
                p[JPF_RAS], p[JPF_IC], p[JPF_WORDS], p[JPF_SAMPLE], p[JPF_RX_SKIP]);
        fprintf(stderr,"aotx_sim: leaf tls=%llu finite=%llu copy=%llu move=%llu set=%llu cmp=%llu acq=%llu rel=%llu sin=%llu cos=%llu acos=%llu sqrt=%llu isnan=%llu tid=%llu addref=%llu release=%llu refill=%llu\n",
                (unsigned long long)p[JPF_TLS],(unsigned long long)p[JPF_FINITE],
                (unsigned long long)p[JPF_COPY],(unsigned long long)p[JPF_MOVE],
                (unsigned long long)p[JPF_SET],(unsigned long long)p[JPF_CMP],
                (unsigned long long)p[JPF_SRW_ACQ],(unsigned long long)p[JPF_SRW_REL],
                (unsigned long long)p[JPF_SIN],(unsigned long long)p[JPF_COS],
                (unsigned long long)p[JPF_ACOS],(unsigned long long)p[JPF_SQRT],
                (unsigned long long)p[JPF_ISNAN],(unsigned long long)p[JPF_TID],
                (unsigned long long)p[JPF_ADDREF],(unsigned long long)p[JPF_RELEASE],
                (unsigned long long)p[JPF_REFILL]);
        char events[112]; w62_jit_format_events(events, sizeof(events));
        fprintf(stderr, "aotx_sim: exits=%" PRIu64 " ec=%" PRIu64 " cold=%" PRIu64 " page=%" PRIu64
                " range=%" PRIu64 " local=%" PRIu64 " other=%" PRIu64 " rmw=%" PRIu64
                " deopt=%" PRIu64 " bus=%" PRIu64 " fp=%" PRIu64 " fault=%" PRIu64 " %s\n",
                t.jit_hits, p[JPF_EC], p[JPF_COLD], p[JPF_PAGE], p[JPF_RANGE], p[JPF_LOCAL],
                p[JPF_OTHER], p[JPF_RMW], p[JPF_DEOPT], p[JPF_BUS], p[JPF_FP], p[JPF_FAULT], events);
        fprintf(stderr, "aotx_sim: tso18 sb=%" PRIu64 " be=%" PRIu64 " xmm=%" PRIu64
                " cr2=%" PRIu64 "/%" PRIu64 " fm=%" PRIu64 " peep=%" PRIu64
                " dc=%" PRIu64 "/%" PRIu64 "/%" PRIu64 " dcl=%" PRIu64 "/%" PRIu64
                " dcs=%" PRIu64 "/%" PRIu64 " dci=%" PRIu64 "\n",
                t18.superblocks, t18.back_edges_linked, t18.xmm_kept,
                t18.callret2_hits, t18.callret2_mismatches, t18.flagm_emits, t18.peephole_hits,
                t18.dcache_hits, t18.dcache_saves, t18.dcache_misses,
                W62_LOAD(g_proc.dcache_load_hits), W62_LOAD(g_proc.dcache_load_misses),
                W62_LOAD(g_proc.dcache_save_ok), W62_LOAD(g_proc.dcache_save_fail),
                W62_LOAD(g_proc.dcache_invals));
        fprintf(stderr, "aotx_sim: w14 vol=%d(m=%" PRIu64 " e=%" PRIu64 " k=%" PRIu64 ")"
                " fnan=%" PRIu64 " frnd=%" PRIu64 " sren=%" PRIu64 " xhoist=%" PRIu64
                " hp=%" PRIu64 "/%" PRIu64 " pause=%" PRIu64 " tp=%" PRIu64 " no80=%d\n",
                g_proc.w14_volatile_meta ? 1 : 0,
                W62_LOAD(g_proc.volatile_meta_modules),
                w14.volatile_elided, w14.volatile_kept,
                w14.fastnan_emits, w14.fastround_emits,
                w14.scalar_renames, w14.xmm_hoists,
                w14.hotpage_promotions, w14.hotpage_checks,
                w14.pause_yields, w14.two_phase_publishes,
                g_proc.w14_x87_no80bits ? 1 : 0);
        fprintf(stderr, "aotx_sim: top=%" PRIu64 " %.440s\n", t.stage1_steps, top20);
    }
#endif
    char buf[6144];
    int n = snprintf(buf, sizeof(buf),
        "{\"bridge\":\"aotx64ec\",\"pid\":%d,\"btcpu_process_init_ok\":%s,"
        "\"hodll64_loaded\":%s,\"hodll64_version\":%u,"
        "\"btcpu_thread_init_calls\":%" PRIu64 ",\"btcpu_thread_term_calls\":%" PRIu64 ","
        "\"btcpu_simulate_calls\":%" PRIu64 ",\"aot_hits\":%" PRIu64 ","
        "\"jit_has_prev_segv\":%d,\"jit_hwcap_lrcpc\":%d,\"jit_hwcap_ilrcpc\":%d,"
        "\"jit_sigbus_deopts\":%" PRIu64 ",\"jit_dfe_elided\":%" PRIu64 ","
        "\"ras_hits\":%" PRIu64 ",\"ic_hits\":%" PRIu64 ","
        "\"jit_entries\":%" PRIu64 ",\"jit_unlinked\":%" PRIu64 ","
        "\"jit_hits\":%" PRIu64 ",\"jit_blocks_compiled\":%" PRIu64 ","
        "\"tso18_multiblock\":%s,\"tso18_peephole\":%s,"
        "\"tso18_callret_mode\":%d,\"tso18_flagm_mode\":%d,"
        "\"tso18_hwcap_flagm\":%d,\"tso18_hwcap_flagm2\":%d,"
        "\"tso18_superblocks\":%" PRIu64 ",\"tso18_back_edges_linked\":%" PRIu64 ","
        "\"tso18_xmm_kept\":%" PRIu64 ",\"tso18_callret2_hits\":%" PRIu64 ","
        "\"tso18_callret2_mismatches\":%" PRIu64 ",\"tso18_flagm_emits\":%" PRIu64 ","
        "\"tso18_peephole_hits\":%" PRIu64 ","
        "\"dcache_enabled\":%s,\"dcache_hits\":%" PRIu64 ","
        "\"dcache_saves\":%" PRIu64 ",\"dcache_misses\":%" PRIu64 ","
        "\"dcache_load_hits\":%" PRIu64 ",\"dcache_load_misses\":%" PRIu64 ","
        "\"dcache_save_ok\":%" PRIu64 ",\"dcache_save_fail\":%" PRIu64 ","
        "\"dcache_invals\":%" PRIu64 ","
        "\"w14_volatile_meta\":%s,\"w14_fastnan\":%s,\"w14_fastround\":%s,"
        "\"w14_hotpage_smc\":%s,\"w14_x87_no80bits\":%s,"
        "\"w14_volatile_meta_modules\":%" PRIu64 ",\"w14_volatile_meta_accesses\":%" PRIu64 ","
        "\"w14_volatile_meta_ranges\":%" PRIu64 ","
        "\"w14_volatile_elided\":%" PRIu64 ",\"w14_volatile_kept\":%" PRIu64 ","
        "\"w14_fastnan_emits\":%" PRIu64 ",\"w14_fastround_emits\":%" PRIu64 ","
        "\"w14_scalar_renames\":%" PRIu64 ",\"w14_xmm_hoists\":%" PRIu64 ","
        "\"w14_hotpage_promotions\":%" PRIu64 ",\"w14_hotpage_checks\":%" PRIu64 ","
        "\"w14_pause_yields\":%" PRIu64 ",\"w14_two_phase_publishes\":%" PRIu64 ","
        "\"stage1_fallback_entries\":%" PRIu64 ",\"stage1_steps\":%" PRIu64 ","
        "\"ec_exit_calls\":%" PRIu64 ",\"registered_modules\":%u,\"aot_modules\":%u,"
        "\"flush_icache_calls\":%" PRIu64 ",\"notify_dirty_calls\":%" PRIu64 ","
        "\"notify_protect_calls\":%" PRIu64 ",\"notify_unmap_calls\":%" PRIu64 ","
        "\"rwx_reject_count\":%" PRIu64 ",\"l1_hits\":%" PRIu64 ",\"l1_misses\":%" PRIu64 ","
        "\"maps_scan_ok\":%s,\"aotx_wx_count\":%u,\"aotx_rwxp_count\":%u,"
        "\"total_wx_count\":%u,\"total_rwxp_count\":%u,\"total_rwxs_count\":%u,"
        "\"rwxp_maps_diag\":\"%s\",\"host_page_size\":%zu,"
        "\"pin_topology_enabled\":%s,\"pinned_threads_count\":%" PRIu64 ","
        "\"topology_tiers\":%u,\"topology_online\":%u,"
        "\"adpf_enabled\":%s,\"adpf_available\":%s,\"adpf_session_active\":%s,"
        "\"adpf_reports_sent\":%" PRIu64 ",\"hwcap_reject_count\":%" PRIu64 ","
        "\"s1_top20\":\"%s\"}\n",
        (int)getpid(), t.btcpu_process_init_ok ? "true" : "false",
        t.hodll64_loaded ? "true" : "false", t.hodll64_version,
        t.btcpu_thread_init_calls, t.btcpu_thread_term_calls, t.btcpu_simulate_calls,
        t.aot_hits, w62_jit_has_prev_segv(), w62_jit_has_lrcpc(), w62_jit_has_ilrcpc(),
        w62_jit_sigbus_deopts(), w62_jit_dfe_elided(), p[JPF_RAS], p[JPF_IC], p[JPF_ENTRY], p[JPF_UNLINKED],
        t.jit_hits, t.jit_blocks_compiled,
        (is_ready && g_proc.tso18_multiblock) ? "true" : "false",
        (is_ready && g_proc.tso18_peephole) ? "true" : "false",
        is_ready ? g_proc.tso18_callret_mode : 0,
        is_ready ? g_proc.tso18_flagm_mode : 0,
        w62_jit_has_flagm(), w62_jit_has_flagm2(),
        t18.superblocks, t18.back_edges_linked, t18.xmm_kept,
        t18.callret2_hits, t18.callret2_mismatches, t18.flagm_emits, t18.peephole_hits,
        (is_ready && g_proc.disk_cache_enabled) ? "true" : "false",
        t18.dcache_hits, t18.dcache_saves, t18.dcache_misses,
        W62_LOAD(g_proc.dcache_load_hits), W62_LOAD(g_proc.dcache_load_misses),
        W62_LOAD(g_proc.dcache_save_ok), W62_LOAD(g_proc.dcache_save_fail),
        W62_LOAD(g_proc.dcache_invals),
        (is_ready && g_proc.w14_volatile_meta) ? "true" : "false",
        (is_ready && g_proc.w14_fastnan) ? "true" : "false",
        (is_ready && g_proc.w14_fastround) ? "true" : "false",
        (is_ready && g_proc.w14_hotpage_smc) ? "true" : "false",
        (is_ready && g_proc.w14_x87_no80bits) ? "true" : "false",
        W62_LOAD(g_proc.volatile_meta_modules),
        W62_LOAD(g_proc.volatile_meta_accesses),
        W62_LOAD(g_proc.volatile_meta_ranges),
        w14.volatile_elided, w14.volatile_kept,
        w14.fastnan_emits, w14.fastround_emits,
        w14.scalar_renames, w14.xmm_hoists,
        w14.hotpage_promotions, w14.hotpage_checks,
        w14.pause_yields, w14.two_phase_publishes,
        t.stage1_fallback_entries, t.stage1_steps, t.ec_exit_calls,
        t.registered_modules, t.aot_modules, t.flush_icache_calls, t.notify_dirty_calls,
        t.notify_protect_calls, t.notify_unmap_calls, t.rwx_reject_count, t.l1_hits, t.l1_misses,
        t.maps_scan_ok ? "true" : "false", t.aotx_wx_count, t.aotx_rwxp_count,
        t.total_wx_count, t.total_rwxp_count, t.total_rwxs_count, t.rwxp_maps_diag,
        aotx_host_page_size(), pin_en ? "true" : "false", W62_LOAD(g_proc.pinned_threads_count),
        topo_tiers, topo_online, adpf_en ? "true" : "false", adpf_avail ? "true" : "false",
        adpf_act ? "true" : "false", adpf_rep, W62_LOAD(g_proc.hwcap_reject_count), top20);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return;
    pthread_mutex_lock(&g_telem_lock);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        for (size_t pos = 0; pos < (size_t)n;) {
            ssize_t wr = write(fd, buf + pos, (size_t)n - pos);
            if (wr < 0 && errno == EINTR) continue;
            if (wr <= 0) break;
            pos += (size_t)wr;
        }
        close(fd);
    }
    pthread_mutex_unlock(&g_telem_lock);
}

static void w62_write_telemetry_json(const char *path_override) {
    bool is_ready = w62_op_enter();
    w62_write_telemetry_json_impl(path_override, is_ready);
    if (is_ready) w62_op_leave();
}

/* ---- Module registry + .aot loading + /proc/self/maps auto-discovery ---- */

static bool w62_in_arena(uint64_t addr, uint64_t len) {
    if (!g_proc.arena_base || !len || len > HODLL_ARENA_SIZE) return false;
    uint64_t ab = (uintptr_t)g_proc.arena_base;
    return addr >= ab && addr - ab <= HODLL_ARENA_SIZE - len;
}
static void w62_bump_epoch(void) { w62_jit_epoch_change(); atomic_fetch_add_explicit(&g_proc.module_epoch, 1ULL, memory_order_seq_cst); }
static void w62_module_drop_aot_defer(struct w62_module *m, struct w62_retired_code **out_list) {
    if (m->code.size) {
        struct w62_retired_code *n = m->retire_node;
        m->retire_node = NULL;
        if (!n) n = w10_heap(sizeof(*n));
        if (n) { n->code = m->code; n->next = *out_list; *out_list = n; }
        else w62_wx_destroy(&m->code);
        m->code = (struct w62_wx_code){.fd = -1};
    } else if (m->retire_node) {
        free(m->retire_node); m->retire_node = NULL;
    }
    free(m->fns); m->fns = NULL; m->fn_count = 0; m->is_aot = 0;
}
static void w62_module_clear_defer(struct w62_module *m, struct w62_retired_code **out_list) {
    if (m->has_volatile_meta && m->base) w62_jit_clear_volatile_meta(m->base);
    w62_module_drop_aot_defer(m, out_list); memset(m, 0, sizeof(*m)); m->code.fd = -1;
}

/* Wine can notify BEFORE changing the host VMA. Retain the revoked 4K pages
 * after dropping the write lock, even when only part of a module was unmapped.
 * Sorted disjoint [lo,hi) page numbers; g_mod_lock -> JIT compile_lock. */
struct w62_gap { uint64_t lo, hi; };
static struct w62_gap *g_gaps;
static size_t g_ngaps, g_gap_cap;
static bool g_gap_oom;
static void w62_clear_gaps(void) {
    free(g_gaps); g_gaps = NULL; g_ngaps = g_gap_cap = 0; g_gap_oom = false;
}
static bool w62_revoked(uint64_t rip) {
    uint64_t pg = rip >> 12;
    size_t i = 0, j = g_ngaps;
    while (i < j) {
        size_t mid = i + (j-i)/2;
        if (g_gaps[mid].hi <= pg) i = mid + 1; else j = mid;
    }
    return g_gap_oom || (i < g_ngaps && g_gaps[i].lo <= pg);
}
static void w62_set_revoked(uint64_t addr, uint64_t len, bool deny) {
    if (!len || g_gap_oom) return;
    uint64_t lo = addr >> 12;
    uint64_t last = len-1 > UINT64_MAX-addr ? UINT64_MAX : addr+(len-1);
    uint64_t hi = (last >> 12) + 1;
    size_t i = 0;
    while (i < g_ngaps && (deny ? g_gaps[i].hi < lo : g_gaps[i].hi <= lo)) ++i;
    size_t j = i, n = 0;
    struct w62_gap put[2];
    while (j < g_ngaps && (deny ? g_gaps[j].lo <= hi : g_gaps[j].lo < hi)) ++j;
    if (deny) {
        if (i < j && g_gaps[i].lo < lo) lo = g_gaps[i].lo;
        if (i < j && g_gaps[j-1].hi > hi) hi = g_gaps[j-1].hi;
        put[n++] = (struct w62_gap){lo,hi};
    } else {
        if (i == j) return;
        if (g_gaps[i].lo < lo) put[n++] = (struct w62_gap){g_gaps[i].lo,lo};
        if (g_gaps[j-1].hi > hi) put[n++] = (struct w62_gap){hi,g_gaps[j-1].hi};
    }
    if (j == i + 1 && n == 1 && g_gaps[i].lo == put[0].lo && g_gaps[i].hi == put[0].hi) return;
    w62_bump_epoch(); /* before mutating any previously validated page */
    size_t count = g_ngaps - (j-i) + n;
    if (count > g_gap_cap) {
        size_t cap = g_gap_cap ? 2*g_gap_cap : 32;
        struct w62_gap *v = w10_heap(cap*sizeof(*v));
        if (!v) { g_gap_oom = true; return; } /* fail closed */
        if (g_ngaps) memcpy(v,g_gaps,g_ngaps*sizeof(*v));
        free(g_gaps); g_gaps = v; g_gap_cap = cap;
    }
    memmove(g_gaps+i+n, g_gaps+j, (g_ngaps-j)*sizeof(*g_gaps));
    memcpy(g_gaps+i, put, n*sizeof(*put)); g_ngaps = count;
}

static struct w62_retired_code *w62_retire_range_locked(uint64_t addr, uint64_t len, bool unmap_mod) {
    if (!len) return NULL;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : (addr + len);
    struct w62_retired_code *retired = NULL;
    bool invalidated = false;
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
        struct w62_module *m = &g_proc.modules[i];
        if (!m->valid) continue;
        uint64_t mend = (m->size > UINT64_MAX - m->base) ? UINT64_MAX : (m->base + m->size);
        if (m->base >= end || addr >= mend) continue;
        if (m->is_ec) {
            for (unsigned k=0;k<W62_LEAF_COUNT;k++) {
                uint64_t va=atomic_load(&w62_leaves[k]);
                /* Relocations and lazy data mappings are not text revocations. */
                if (va>=m->base && va<mend && (unmap_mod || (addr<m->exec_hi && m->exec_lo<end))) {
                    atomic_store(&w62_leaves[k],0); invalidated=true;
                }
            }
        }
        /* Any overlapping protection/dirty/unmap notice revokes the proof
         * and the per-thread hints, including an RX -> RW -> RX cycle. */
        if (m->rx_lo < end && addr < m->rx_hi) {
            m->rx_lo = m->rx_hi = 0;
            invalidated = true;
        }
        if (unmap_mod && addr <= m->base && end >= mend) {
            w62_module_clear_defer(m, &retired);
            invalidated = true;
        } else if (m->is_aot && (unmap_mod || (m->exec_lo < end && addr < m->exec_hi))) {
            w62_module_drop_aot_defer(m, &retired);
            invalidated = true;
        }
    }
    if (invalidated) w62_bump_epoch();
    return retired;
}

static bool w62_try_disk_pe_aot(const char *pe_path, const uint8_t *aot, size_t aot_n,
                                uint64_t base, uint64_t size) {
    size_t pe_n = 0; uint8_t *pe = w62_read_file(pe_path, W62_MAX_AOT_FILE, &pe_n);
    if (!pe) return false;
    uint8_t sha[32];
    bool ok = w62_verify_disk_pe_text(pe, pe_n, base, size) &&
              (w62_sha256(pe, pe_n, sha), w62_validate_aot_v11(aot, aot_n, base, size, sha) != 0);
    free(pe);
    return ok;
}

/* One verified image per profile. Stable for the lifetime of active_ops;
 * neither code retirement nor a module reload can free a counter. */
#define PGO_CAP 8192u
struct pgo_bucket { _Atomic uint64_t key, hits; _Atomic unsigned reason; };
struct pgo_image {
    uint8_t sha[32];
    uint64_t base, size;
    struct pgo_bucket slots[PGO_CAP];
};
static _Atomic(struct pgo_image *) g_pgo;
static char pgo_out[W62_PATH_MAX];

/* Called under the module write lock and active_ops window. */
static void pgo_bind(const uint8_t *aot) {
    if (!w62_op_enter()) return;
    if (!pgo_out[0] || atomic_load_explicit(&g_pgo, memory_order_acquire)) {
        w62_op_leave();
        return;
    }
    struct pgo_image *p = w10_buffer("pgo.image",sizeof(*p));
    if (p) {
        memcpy(p->sha, aot + 16, 32);
        p->base = rd64(aot + 48); p->size = rd64(aot + 56);
        atomic_store_explicit(&g_pgo, p, memory_order_release);
    }
    w62_op_leave();
}

/* reason 0 = ordinary Stage 1 entry. Keep the highest observed deopt
 * reason for a shared RIP, independent of thread scheduling.
 * Strictly executes inside an active_ops window (W6-4-N1). */
static void pgo_hit(uint64_t rip, unsigned reason) {
    if (!w62_op_enter()) return;
    struct pgo_image *p = atomic_load_explicit(&g_pgo, memory_order_acquire);
    if (!p || rip < p->base || rip - p->base >= p->size) {
        w62_op_leave();
        return;
    }
    uint64_t key = rip - p->base + 1;
    for (unsigned i = 0; i < 32; ++i) {
        struct pgo_bucket *b = &p->slots[(key * 2654435761u + i) % PGO_CAP];
        uint64_t found = W62_LOAD(b->key);
        if (!found && atomic_compare_exchange_strong_explicit(&b->key, &found, key,
                 memory_order_relaxed, memory_order_relaxed)) found = key;
        if (found != key) continue;
        W62_INC(b->hits);
        unsigned old = W62_LOAD(b->reason);
        while (old < reason && !atomic_compare_exchange_weak_explicit(&b->reason,
                 &old, reason, memory_order_relaxed, memory_order_relaxed)) {}
        w62_op_leave();
        return;
    }
    w62_op_leave();
}

struct pgo_row { uint64_t rva, hits; unsigned reason; };
static int pgo_cmp(const void *a, const void *b) {
    uint64_t x = ((const struct pgo_row *)a)->rva, y = ((const struct pgo_row *)b)->rva;
    return (x > y) - (x < y);
}
static void pgo_flush_impl(void) {
    struct pgo_image *p = atomic_load_explicit(&g_pgo, memory_order_acquire);
    if (!p || !pgo_out[0]) return;
    pthread_mutex_lock(&g_telem_lock);
    struct pgo_row *rows = w10_buffer("pgo.rows",PGO_CAP*sizeof(*rows));
    size_t n = 0;
    if (rows) for (unsigned i = 0; i < PGO_CAP; ++i) {
        struct pgo_bucket *b = &p->slots[i];
        uint64_t key = W62_LOAD(b->key), hits = W62_LOAD(b->hits);
        if (key && hits) rows[n++] = (struct pgo_row){key - 1, hits, W62_LOAD(b->reason)};
    }
    if (n) {
        qsort(rows, n, sizeof(*rows), pgo_cmp);
        char tmp[W62_PATH_MAX + 16];
        snprintf(tmp, sizeof(tmp), "%s.XXXXXX", pgo_out);
        int fd = mkstemp(tmp);
        if (fd >= 0) {
            FILE *f = fdopen(fd, "w");
            if (f) {
                fprintf(f, "AOTX_PGO_V1\nmodule_sha256=");
                for (int i = 0; i < 32; ++i) fprintf(f, "%02x", p->sha[i]);
                fprintf(f, "\nimage_base=%" PRIu64 "\n", p->base);
                for (size_t i = 0; i < n; ++i)
                    fprintf(f, "%" PRIu64 " %" PRIu64 " %u\n", rows[i].rva, rows[i].hits, rows[i].reason);
                int err = ferror(f);
                if (fclose(f) || err || rename(tmp, pgo_out)) unlink(tmp);
            } else { close(fd); unlink(tmp); }
        }
    }
    w10_release(rows,PGO_CAP*sizeof(*rows));
    pthread_mutex_unlock(&g_telem_lock);
}
static void pgo_flush(void) {
    if (!w62_op_enter()) return;
    pgo_flush_impl();
    w62_op_leave();
}
/* Caller holds g_life_lock. Idempotent across uc_process_term and w62_on_unload (W6-4-N1). */
static void w62_quiesce_and_teardown_pgo_locked(void) {
    atomic_store_explicit(&g_proc.ready, 0u, memory_order_seq_cst);
    for (unsigned i=0; i<W62_MAX_THREADS; ++i)
        while (atomic_load(&g_tls[i].busy)) sched_yield();
    while (atomic_load_explicit(&g_proc.active_ops, memory_order_seq_cst) != 0u)
        sched_yield();
    pgo_flush_impl();
    w10_release(atomic_exchange_explicit(&g_pgo, NULL, memory_order_acq_rel),sizeof(struct pgo_image));
    pgo_out[0] = '\0';
}

static bool w62_env_enabled(const char *name) {
    const char *v = getenv(name);
    return v && strcmp(v, "1") == 0;
}

static bool w62_env_bool_override(const char *name, bool def_val) {
    const char *v = getenv(name);
    if (!v || !*v) return def_val;
    if (strcmp(v, "0") == 0) return false;
    if (strcmp(v, "1") == 0) return true;
    return def_val;
}

static int w62_env_int_opt(const char *name, int def_val, int min_val, int max_val) {
    const char *v = getenv(name);
    if (!v || !*v) return def_val;
    char *ep = NULL;
    long parsed = strtol(v, &ep, 10);
    if (!ep || *ep != '\0' || parsed < min_val || parsed > max_val) return def_val;
    return (int)parsed;
}

static void w62_dcache_init_dir_locked(void) {
    g_proc.disk_cache_enabled = false;
    g_proc.disk_cache_dir[0] = '\0';
    if (!g_proc.game) return; /* Strict mode leaves Disk Code Cache disabled */
    if (!w62_env_bool_override("AOTX_DISK_CACHE", true)) return;
    if (getenv("AOTX_DCACHE_EXEC") && !w62_env_enabled("AOTX_DCACHE_EXEC")) return;
    const char *dir = getenv("AOTX_DISK_CACHE_DIR");
    if (!dir || !*dir) return;
    if (strlen(dir) >= sizeof(g_proc.disk_cache_dir)) {
        fprintf(stderr, "aotx_dcache: disabled (dir path too long)\n");
        return;
    }
    int rc = aotx_dcache_ensure_dir(dir);
    if (rc != 0 || access(dir, R_OK | W_OK | X_OK) != 0) {
        fprintf(stderr, "aotx_dcache: disabled (dir unusable: %s rc=%d)\n", dir, rc);
        return;
    }
    snprintf(g_proc.disk_cache_dir, sizeof(g_proc.disk_cache_dir), "%s", dir);
    g_proc.disk_cache_enabled = true;
}

static bool w62_compute_module_pe_sha256(uint64_t base, uint64_t size, const char *mod_path,
                                         uint8_t out[32]) {
    if (mod_path && *mod_path && aotx_sha256_file(mod_path, out) == 0) return true;
    if (!base || !size) return false;
    aotx_sha256_ctx_t ctx;
    aotx_sha256_init(&ctx);
    uint8_t page[W62_PAGE4K];
    uint64_t rem = size, off = 0;
    while (rem > 0) {
        size_t chunk = rem > sizeof(page) ? sizeof(page) : (size_t)rem;
        if (!s1_copy_raw(base + off, page, chunk, false)) return false;
        aotx_sha256_update(&ctx, page, chunk);
        off += chunk;
        rem -= chunk;
    }
    aotx_sha256_final(&ctx, out);
    return true;
}

static void w62_dcache_invalidate_range_locked(uint64_t addr, uint64_t len, bool unlink_disk) {
    if (!len) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : (addr + len);
    bool any = false;
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
        struct w62_module *m = &g_proc.modules[i];
        if (!m->valid || !m->has_pe_sha256) continue;
        uint64_t mend = (m->size > UINT64_MAX - m->base) ? UINT64_MAX : (m->base + m->size);
        if (m->base >= end || addr >= mend) continue;
        bool code_hit = (m->exec_lo < end && addr < m->exec_hi) ||
                        (addr <= m->base && end >= mend);
        if (!code_hit) continue;
        m->dcache_loaded = 0;
        m->dcache_entries = 0;
        m->dcache_dirty = 0;
        any = true;
        if (unlink_disk && g_proc.disk_cache_enabled && g_proc.disk_cache_dir[0]) {
            aotx_dcache_key_t key;
            uint32_t jflags = w62_jit_mode_flags();
            uint32_t jmode = (jflags & AOTX_DCACHE_FLAG_I386) ? W62_JIT_MODE_I386
                           : (g_proc.game ? W62_JIT_MODE_GAME_FAST : W62_JIT_MODE_STRICT);
            if (aotx_dcache_make_key(m->pe_sha256, W62_JIT_VERSION, jmode,
                                     jflags, &key) == 0) {
                aotx_dcache_key_set_build_hash(&key, w62_jit_build_hash());
                (void)aotx_dcache_invalidate_file(g_proc.disk_cache_dir, &key);
            }
        }
    }
    if (any) W62_INC(g_proc.dcache_invals);
}

/* Caller holds g_life_lock after quiesce barrier and before w62_jit_shutdown(). */
static void w62_dcache_save_modules_locked(void) {
    if (!g_proc.disk_cache_enabled || !g_proc.disk_cache_dir[0]) return;
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
        struct w62_module *m = &g_proc.modules[i];
        if (!m->valid || !m->has_pe_sha256 || m->is_ec || m->is_aot || !m->base || !m->size)
            continue;
        uint32_t saved = 0;
        int rc = w62_jit_dcache_save_module(g_proc.disk_cache_dir, m->pe_sha256,
                                            m->base, m->size,
                                            AOTX_DCACHE_DEFAULT_QUOTA_BYTES, &saved);
        if (rc == 0 && saved > 0) {
            W62_INC(g_proc.dcache_save_ok);
            m->dcache_dirty = 0;
        } else if (rc < 0 && rc != -ENOENT) {
            W62_INC(g_proc.dcache_save_fail);
        }
    }
}

static void w62_dcache_teardown_locked(void) {
    w62_jit_dcache_detach_all();
    w62_jit_clear_volatile_meta(0);
    g_proc.disk_cache_enabled = false;
    g_proc.disk_cache_dir[0] = '\0';
}

/* Periodic crash-safe checkpoint during live execution (caller holds w62_op_enter, no locks). */
static void w62_dcache_checkpoint(uint64_t now) {
    if (!g_proc.disk_cache_enabled || !g_proc.disk_cache_dir[0]) return;
    static _Atomic uint64_t last_ckpt_ns;
    static _Atomic uint64_t last_ckpt_blocks;
    static _Atomic uint32_t ckpt_busy;
    uint64_t prev_ns = atomic_load_explicit(&last_ckpt_ns, memory_order_relaxed);
    if (prev_ns != 0ULL && now >= prev_ns && now - prev_ns < 8000000000ULL) return;
    uint64_t blocks = 0;
    w62_jit_get_stats(NULL, &blocks, NULL);
    uint64_t prev_blocks = atomic_load_explicit(&last_ckpt_blocks, memory_order_relaxed);
    if (blocks < prev_blocks + 256ULL) return;
    uint32_t exp = 0u;
    if (!atomic_compare_exchange_strong_explicit(&ckpt_busy, &exp, 1u,
                                                 memory_order_acquire, memory_order_relaxed))
        return;
    atomic_store_explicit(&last_ckpt_ns, now, memory_order_relaxed);
    atomic_store_explicit(&last_ckpt_blocks, blocks, memory_order_relaxed);
    struct { uint64_t base, size; uint8_t sha[32]; } mods[W62_MAX_MODULES];
    unsigned nmods = 0u;
    if (pthread_rwlock_rdlock(&g_mod_lock) == 0) {
        for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
            const struct w62_module *m = &g_proc.modules[i];
            if (!m->valid || !m->has_pe_sha256 || m->is_ec || m->is_aot || !m->base || !m->size)
                continue;
            mods[nmods].base = m->base;
            mods[nmods].size = m->size;
            memcpy(mods[nmods].sha, m->pe_sha256, 32u);
            ++nmods;
        }
        pthread_rwlock_unlock(&g_mod_lock);
    }
    for (unsigned i = 0; i < nmods; ++i) {
        uint32_t saved = 0u;
        int rc = w62_jit_dcache_save_module(g_proc.disk_cache_dir, mods[i].sha,
                                            mods[i].base, mods[i].size,
                                            AOTX_DCACHE_DEFAULT_QUOTA_BYTES, &saved);
        if (rc == 0 && saved > 0u) W62_INC(g_proc.dcache_save_ok);
        else if (rc < 0 && rc != -ENOENT) W62_INC(g_proc.dcache_save_fail);
    }
    atomic_store_explicit(&ckpt_busy, 0u, memory_order_release);
}

static bool w62_parse_volatile_meta_outside_lock(uint64_t base, uint64_t size,
                                                 const char *mod_path,
                                                 aotx_pe_volatile_meta_t *out) {
    memset(out, 0, sizeof(*out));
    if (mod_path && *mod_path) {
        if (aotx_pe_volatile_parse_file(mod_path, out) == 0 && out->has_metadata)
            return true;
        aotx_pe_volatile_free(out);
    }
    if (base && size >= 0x100u && size <= AOTX_PE_VOLATILE_MAX_FILE_BYTES) {
        uint8_t hdr[2];
        if (s1_copy_raw(base, hdr, sizeof(hdr), false) && hdr[0] == 'M' && hdr[1] == 'Z') {
            if (aotx_pe_volatile_parse_image((const void *)(uintptr_t)base, (size_t)size, out) == 0 &&
                out->has_metadata) {
                return true;
            }
            aotx_pe_volatile_free(out);
        }
    }
    return false;
}

static bool w62_is_lower_sha256_hex(const char *s) {
    if (!s) return false;
    for (size_t i = 0; i < 64u; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return s[64] == '\0';
}

static bool w62_sha256_matches_hex(const uint8_t *data, size_t len, const char expected_hex[65]) {
    if (!data || !len || !w62_is_lower_sha256_hex(expected_hex)) return false;
    uint8_t digest[32];
    w62_sha256(data, len, digest);
    static const char hex[] = "0123456789abcdef";
    char actual[65];
    for (size_t i = 0; i < 32u; ++i) {
        actual[i * 2u]      = hex[digest[i] >> 4];
        actual[i * 2u + 1u] = hex[digest[i] & 0x0fu];
    }
    actual[64] = '\0';
    unsigned diff = 0u;
    for (size_t i = 0; i < 64u; ++i)
        diff |= (unsigned)((uint8_t)actual[i] ^ (uint8_t)expected_hex[i]);
    return diff == 0u;
}

static bool w62_check_aot_hwcap(const char *aot_path, uint8_t **aot_buf_out, size_t *aot_len_out) {
    if (aot_buf_out) *aot_buf_out = NULL;
    if (aot_len_out) *aot_len_out = 0;
    if (!aot_path || !*aot_path) return true;
    const char *env_meta = getenv("AOTX_HWCAP_META_PATH");
    char sidecar[W62_PATH_MAX + 8];
    const char *meta_path = NULL;
    if (env_meta && *env_meta) {
        meta_path = env_meta;
    } else if (snprintf(sidecar, sizeof(sidecar), "%s.hwcap", aot_path) < (int)sizeof(sidecar) &&
               access(sidecar, F_OK) == 0) {
        meta_path = sidecar;
    }
    if (!meta_path) return true;
    aotx_hwcap_meta_t meta;
    aotx_hwcap_info_t host;
    if (aotx_hwcap_meta_load(meta_path, &meta) != 0) {
        W62_INC(g_proc.hwcap_reject_count);
        return false;
    }
    aotx_hwcap_query(&host);
    if (!aotx_hwcap_check_compat(&host, &meta)) {
        W62_INC(g_proc.hwcap_reject_count);
        return false;
    }
    if (!w62_is_lower_sha256_hex(meta.aot_sha256)) {
        W62_INC(g_proc.hwcap_reject_count);
        return false;
    }
    size_t aot_n = 0;
    uint8_t *aot = w62_read_file(aot_path, W62_MAX_AOT_FILE, &aot_n);
    if (!aot || !w62_sha256_matches_hex(aot, aot_n, meta.aot_sha256)) {
        free(aot);
        W62_INC(g_proc.hwcap_reject_count);
        return false;
    }
    if (aot_buf_out && aot_len_out) {
        *aot_buf_out = aot;
        *aot_len_out = aot_n;
    } else {
        free(aot);
    }
    return true;
}

static int w62_load_aot_for_module(struct w62_module *m, const char *mod_path, const char *aot_path,
                                   const uint8_t *preloaded_aot, size_t preloaded_n) {
    if (!aot_path || !*aot_path) return HODLL_STAGE1;
    uint8_t *owned_aot = NULL;
    const uint8_t *aot = preloaded_aot;
    size_t aot_n = preloaded_n;
    if (!aot || !aot_n) {
        owned_aot = w62_read_file(aot_path, W62_MAX_AOT_FILE, &aot_n);
        if (!owned_aot) return HODLL_STAGE1;
        aot = owned_aot;
    }
    uint8_t sha[32];
    bool valid = (mod_path && *mod_path) && w62_try_disk_pe_aot(mod_path, aot, aot_n, m->base, m->size);
    if (!valid) {
        valid = w62_sha256_impl((const uint8_t *)(uintptr_t)m->base, (size_t)m->size, sha, true) &&
                w62_validate_aot_v11(aot, aot_n, m->base, m->size, sha) != 0;
    }
    if (!valid && !mod_path) {
        const char *dot = strrchr(aot_path, '.');
        char exe[W62_PATH_MAX];
        if (dot && strcmp(dot, ".aot") == 0 && (size_t)(dot - aot_path) + 5u < sizeof(exe)) {
            size_t stem = (size_t)(dot - aot_path);
            memcpy(exe, aot_path, stem); memcpy(exe + stem, ".exe", 5u);
            valid = w62_try_disk_pe_aot(exe, aot, aot_n, m->base, m->size);
        }
    }
    int mode = HODLL_STAGE1;
    if (valid) {
        uint64_t coff = rd64(aot + 64), csz = rd64(aot + 72), doff = rd64(aot + 80);
        uint32_t fcnt = rd32(aot + 88);
        if (w62_wx_create_and_publish(&m->code, aot + coff, (size_t)csz) == 0) {
            m->fns = w10_heap(fcnt*sizeof(*m->fns));
            m->retire_node = w10_calloc(1, sizeof(*m->retire_node));
            if (m->fns && m->retire_node) {
                for (uint32_t i = 0; i < fcnt; ++i) {
                    const uint8_t *r = aot + doff + 32u * i;
                    m->fns[i] = (struct w62_aot_fn){
                        m->base + rd32(r + 8), (const uint8_t *)m->code.rx_base + rd32(r),
                        rd32(r + 12), rd32(r + 4)
                    };
                }
                m->fn_count = fcnt; m->is_aot = 1;
                snprintf(m->aot_path, sizeof(m->aot_path), "%s", aot_path);
                mode = HODLL_AOT;
                pgo_bind(aot);
            } else { free(m->fns); m->fns = NULL; free(m->retire_node); m->retire_node = NULL; w62_wx_destroy(&m->code); }
        }
    }
    free(owned_aot);
    return mode;
}

/* Only the largest private executable VMA may skip the byte hash. Never
 * infer permissions from the PE section table, or trust shared aliases. */
static bool w62_rx_map(uint64_t lo, uint64_t hi, const char perm[5], const char *line, void *u) {
    struct w62_module *m = u;
    (void)line;
    if (memcmp(perm,"r-xp",4)) return false;
    if (lo < m->exec_lo) lo = m->exec_lo;
    if (hi > m->exec_hi) hi = m->exec_hi;
    if (hi > lo && hi-lo > m->rx_hi-m->rx_lo) { m->rx_lo = lo; m->rx_hi = hi; }
    return false;
}

/* Read the loaded PE export directory, not profiled addresses or offsets.
 * No forwarded RVAs, out-of-image strings or non-executable targets. */
static bool leaf_read(const struct w62_module *m, uint64_t off, void *out, size_t n) {
    return off < m->size && n <= m->size-off && s1_copy_raw(m->base+off,out,n,false);
}
/* Wine's guest ARM64X export points to a thunk, not necessarily the
 * destination recorded in the EC bitmap. Resolve only exact CHPE pairs;
 * neither a profiled base nor an RVA survives a reload. */
static uint32_t leaf_ec_rva(const struct w62_module *m, uint32_t nt, uint32_t rva) {
    uint32_t dir[2], meta[14]; uint64_t va;
    if (!leaf_read(m,(uint64_t)nt+216,dir,sizeof(dir))) return 0;
    if (!dir[0] || dir[1] < 208) return rva;
    if (!leaf_read(m,(uint64_t)dir[0]+200,&va,sizeof(va))) return 0;
    if (!va) return rva;
    if (va < m->base || !leaf_read(m,va-m->base,meta,sizeof(meta)) || meta[13] > 65536) return 0;
    uint32_t lo=0, hi=meta[13];
    while (lo<hi) {
        uint32_t mid=lo+(hi-lo)/2, pair[2];
        if (!leaf_read(m,meta[4]+8ULL*mid,pair,sizeof(pair))) return 0;
        if (pair[0]==rva) return pair[1];
        if (pair[0]<rva) lo=mid+1; else hi=mid;
    }
    return rva;
}
/* Non-exported DXVK 2.6.2 ARM64EC methods. RVAs are lookup hints only.
 * Require the entire non-boundary path (including the object offset,
 * atomic ordering, branch, register moves and RET) in the live module.
 * A different compiler/DXVK version or a patched entry is a normal miss. */
static void resolve_dxvk_refs(const struct w62_module *m) {
    static const uint32_t add[] = {0xd10043ff,0xa9007bf3,0x91002009,0x52800028,
        0xb8e80133,0x340000b3,0x11000660,0xa9407bf3,0x910043ff,0xd65f03c0};
    static const uint32_t release[] = {0xd10083ff,0xa9017bf3,0x91002008,0x12800009,
        0xb8e90108,0x71000508,0x540000a0,0x2a0803e0,0xa9417bf3,0x910083ff,0xd65f03c0};
    static const uint32_t refs[][2] = {
        {0x326b30, 0x326b90}, {0x26da10, 0x26da70}, {0x325350, 0x3253b0}
    };
    _Static_assert(sizeof(refs)/sizeof(refs[0]) == W62_DXVK_PAIRS, "DXVK leaf pairs");
    for (unsigned i = 0; i < W62_DXVK_PAIRS; ++i) {
        uint32_t a = refs[i][0], r = refs[i][1], code[sizeof(release)/sizeof(uint32_t)];
        if (r + sizeof(release) > m->size || m->base + a < m->exec_lo ||
            m->base + r + sizeof(release) > m->exec_hi ||
            !leaf_read(m,a,code,sizeof(add)) || memcmp(code,add,sizeof(add)) ||
            !leaf_read(m,r,code,sizeof(release)) || memcmp(code,release,sizeof(release))) continue;
        w62_jit_publish_leaf(14 + 2*i, m->base + a);
        w62_jit_publish_leaf(15 + 2*i, m->base + r);
    }
}
static void resolve_leaves(const struct w62_module *m) {
    static const char *names[] = {"TlsGetValue","_finite","memcpy","memmove","memset","wcsncmp",
        "RtlAcquireSRWLockShared", "RtlReleaseSRWLockShared", "sin", "cos", "acos", "sqrtf", "_isnan", "GetCurrentThreadId"};
    uint32_t nt, dir[2], e[10]; char dll[16] = {0};
    if (!m->is_ec || !leaf_read(m,60,&nt,4) || !leaf_read(m,(uint64_t)nt+136,dir,8) ||
        dir[1]<40 || !leaf_read(m,*dir,e,40) || !leaf_read(m,e[3],dll,15)) return;
    if (!strcasecmp(dll,"d3d11.dll")) { resolve_dxvk_refs(m); return; }
    bool kernel = !strcasecmp(dll,"kernel32.dll");
    bool tls = !strcasecmp(dll,"kernelbase.dll");
    bool ntdll = !strcasecmp(dll,"ntdll.dll");
    if ((!tls && !kernel && !ntdll && strcasecmp(dll,"ucrtbase.dll")) || e[6]>8192) return;
    for (unsigned j=0;j<e[6];++j) {
        char name[32]; uint32_t str, rva; uint16_t ord;
        if (!leaf_read(m,e[8]+4ULL*j,&str,4) || !leaf_read(m,str,name,sizeof(name))) return;
        for (unsigned k=0;k<sizeof(names)/sizeof(*names);++k) {
            if (tls != (k==0) || kernel != (k==13) || ntdll != (k==6 || k==7) || strncmp(names[k],name,sizeof(name))) continue;
            if (!leaf_read(m,e[9]+2ULL*j,&ord,2) || ord>=e[5] || !leaf_read(m,e[7]+4ULL*ord,&rva,4)) return;
            if (rva>=m->size || (rva>=*dir && rva-*dir<dir[1]) ||
                m->base+rva<m->exec_lo || m->base+rva>=m->exec_hi) continue;
            rva=leaf_ec_rva(m,nt,rva);
            if (!rva || rva>=m->size || (rva>=*dir && rva-*dir<dir[1]) ||
                m->base+rva<m->exec_lo || m->base+rva>=m->exec_hi) continue;
            w62_jit_publish_leaf(k, m->base + rva);
#ifdef __ANDROID__
            if (g_proc.telemetry_path[0]) fprintf(stderr,"aotx_jit: EC %s!%s resolved\n",dll,name);
#endif
        }
    }
}

static int w62_register_module_internal(uint64_t base, uint64_t size, const char *mod_path,
                                        const char *aot_path, uint32_t *fn_count_out, uint64_t discovery_epoch) {
    if (fn_count_out) *fn_count_out = 0;
    if (!base || !size || size > UINT64_MAX - base || (base % W62_PAGE4K) || (size % W62_PAGE4K)) return -EINVAL;
    char resolved[W62_PATH_MAX];
    const char *use_aot = w62_resolve_aot_path(base, mod_path, aot_path, resolved) ? resolved : NULL;
    uint8_t *verified_aot = NULL;
    size_t verified_aot_n = 0;
    if (use_aot && !w62_check_aot_hwcap(use_aot, &verified_aot, &verified_aot_n)) use_aot = NULL;
    uint8_t pe_sha256[32];
    bool have_sha256 = false;
    if (g_proc.disk_cache_enabled)
        have_sha256 = w62_compute_module_pe_sha256(base, size, mod_path, pe_sha256);
    aotx_pe_volatile_meta_t vmeta;
    memset(&vmeta, 0, sizeof(vmeta));
    bool have_vmeta = false;
    if (g_proc.w14_volatile_meta)
        have_vmeta = w62_parse_volatile_meta_outside_lock(base, size, mod_path, &vmeta);
    if (pthread_rwlock_wrlock(&g_mod_lock) != 0) {
        aotx_pe_volatile_free(&vmeta);
        free(verified_aot);
        return -EINVAL;
    }
    /* A maps scan is not a map notification: never resurrect a retired page. */
    if (discovery_epoch && discovery_epoch != atomic_load(&g_proc.module_epoch)) {
        pthread_rwlock_unlock(&g_mod_lock); aotx_pe_volatile_free(&vmeta); free(verified_aot); return -EAGAIN;
    }
    struct w62_module *slot = NULL;
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
        struct w62_module *m = &g_proc.modules[i];
        if (!m->valid) { if (!slot) slot = m; continue; }
        if (m->base == base && m->size == size) {
            int cur = m->is_aot ? HODLL_AOT : HODLL_STAGE1;
            if (fn_count_out) *fn_count_out = m->fn_count;
            pthread_rwlock_unlock(&g_mod_lock); aotx_pe_volatile_free(&vmeta); free(verified_aot); return cur;
        }
        if (m->base < base + size && base < m->base + m->size) {
            pthread_rwlock_unlock(&g_mod_lock); aotx_pe_volatile_free(&vmeta); free(verified_aot); return -EEXIST;
        }
    }
    if (!slot) { pthread_rwlock_unlock(&g_mod_lock); aotx_pe_volatile_free(&vmeta); free(verified_aot); return -ENOSPC; }
    memset(slot, 0, sizeof(*slot));
    slot->code.fd = -1; slot->base = base; slot->size = size;
    slot->exec_lo = base; slot->exec_hi = base + size;
    if (mod_path) snprintf(slot->path, sizeof(slot->path), "%s", mod_path);
    int rc;
    if (w62_in_arena(base, size) && g_proc.hd.register_module) {
        slot->in_arena = 1;
        rc = verified_aot ? g_proc.hd.register_module_bytes(base, (size_t)size, verified_aot, verified_aot_n)
                          : g_proc.hd.register_module(base, (size_t)size, use_aot);
        free(verified_aot);
        if (rc < 0) { pthread_rwlock_unlock(&g_mod_lock); aotx_pe_volatile_free(&vmeta); return rc; }
        slot->is_aot = (rc == HODLL_AOT) ? 1u : 0u;
    } else {
        uint64_t psz = size, elo = 0, ehi = size; bool is_ec = false;
        if (w62_pe_inspect(base, (size_t)size, &psz, &elo, &ehi, &is_ec)) {
            slot->exec_lo = base + elo; slot->exec_hi = base + ehi; slot->is_ec = is_ec ? 1u : 0u;
        }
        rc = slot->is_ec ? HODLL_STAGE1
                         : w62_load_aot_for_module(slot, mod_path, use_aot, verified_aot, verified_aot_n);
        free(verified_aot); verified_aot = NULL;
    }
    if (!slot->is_aot && !slot->is_ec) {
        struct aotx_wx_scan scan;
        if (!aotx_scan_maps_path("/proc/self/maps", NULL, w62_rx_map, slot, &scan))
            slot->rx_lo = slot->rx_hi = 0;
    }
    resolve_leaves(slot);
    if (have_sha256) {
        memcpy(slot->pe_sha256, pe_sha256, sizeof(slot->pe_sha256));
        slot->has_pe_sha256 = 1u;
    }
    slot->valid = 1;
    bool is_ec_local = (slot->is_ec != 0u);
    bool try_dcache = g_proc.disk_cache_enabled && slot->has_pe_sha256 &&
                      !slot->is_aot && !slot->is_ec;
    char dcache_dir[W62_PATH_MAX];
    if (try_dcache) snprintf(dcache_dir, sizeof(dcache_dir), "%s", g_proc.disk_cache_dir);
    if (!discovery_epoch) w62_set_revoked(base, size, false);
    w62_bump_epoch();
    w62_jit_invalidate_range(base, size);
    w62_jit_dcache_invalidate_range(base, size);
    uint64_t load_epoch = atomic_load_explicit(&g_proc.module_epoch, memory_order_acquire);
    if (fn_count_out) *fn_count_out = slot->fn_count;
    pthread_rwlock_unlock(&g_mod_lock);
    if (have_vmeta && !is_ec_local &&
        atomic_load_explicit(&g_proc.module_epoch, memory_order_acquire) == load_epoch) {
        _Static_assert(sizeof(aotx_pe_volatile_range_t) == sizeof(struct w62_volatile_range),
                       "volatile range size mismatch");
        _Static_assert(offsetof(aotx_pe_volatile_range_t, size) ==
                       offsetof(struct w62_volatile_range, size),
                       "volatile range offset mismatch");
        if (w62_jit_set_volatile_meta(base, size,
                                      vmeta.access_rvas, vmeta.access_count,
                                      (const struct w62_volatile_range *)vmeta.ranges,
                                      vmeta.range_count) == 0) {
            if (atomic_load_explicit(&g_proc.module_epoch, memory_order_acquire) != load_epoch) {
                w62_jit_clear_volatile_meta(base);
            } else {
                W62_INC(g_proc.volatile_meta_modules);
                W62_ADD(g_proc.volatile_meta_accesses, (uint64_t)vmeta.access_count);
                W62_ADD(g_proc.volatile_meta_ranges, (uint64_t)vmeta.range_count);
                if (pthread_rwlock_wrlock(&g_mod_lock) == 0) {
                    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
                        struct w62_module *m = &g_proc.modules[i];
                        if (m->valid && m->base == base && m->size == size) {
                            m->has_volatile_meta = 1u;
                            break;
                        }
                    }
                    pthread_rwlock_unlock(&g_mod_lock);
                }
            }
        }
    }
    aotx_pe_volatile_free(&vmeta);
    if (try_dcache && dcache_dir[0]) {
        uint32_t loaded_cnt = 0;
        int drc = w62_jit_dcache_load_module(dcache_dir, pe_sha256, base, size, &loaded_cnt);
        if (drc == 0 && loaded_cnt > 0) {
            /* Guard against concurrent SMC/unmap while loading outside g_mod_lock. */
            if (atomic_load_explicit(&g_proc.module_epoch, memory_order_acquire) != load_epoch) {
                w62_jit_dcache_invalidate_range(base, size);
                W62_INC(g_proc.dcache_invals);
            } else {
                W62_INC(g_proc.dcache_load_hits);
                if (pthread_rwlock_wrlock(&g_mod_lock) == 0) {
                    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) {
                        struct w62_module *m = &g_proc.modules[i];
                        if (m->valid && m->base == base && m->size == size) {
                            m->dcache_loaded = 1u;
                            m->dcache_entries = loaded_cnt;
                            break;
                        }
                    }
                    pthread_rwlock_unlock(&g_mod_lock);
                }
            }
        } else {
            W62_INC(g_proc.dcache_load_misses);
        }
    }
    w62_write_telemetry_json(NULL);
    return rc;
}

struct w62_probe_map { uint64_t rip, found_lo, pe_base; char path[W62_PATH_MAX]; int found; };
static bool w62_find_rip_cb(uint64_t lo, uint64_t hi, const char p[5], const char *line, void *u) {
    struct w62_probe_map *pm = u;
    if (!pm->found && pm->rip >= lo && pm->rip < hi && p[2] == 'x') {
        pm->found_lo = lo; pm->found = 1;
        const char *sl = strchr(line, '/'); if (sl) snprintf(pm->path, sizeof(pm->path), "%s", sl);
    }
    return false;
}
static bool w62_probe_header(uint64_t base, uint64_t *psz) {
    return w62_pe_inspect(base, W62_PAGE4K, psz, NULL, NULL, NULL);
}
static bool w62_find_pe_base_cb(uint64_t lo, uint64_t hi, const char p[5], const char *line, void *u) {
    struct w62_probe_map *pm = u;
    if (lo > pm->rip || p[0] != 'r') return false;
    if (pm->path[0]) {
        const char *sl = strchr(line, '/');
        if (sl && strcmp(sl, pm->path) == 0 && (!pm->pe_base || lo < pm->pe_base)) pm->pe_base = lo;
    } else if (hi - lo >= W62_PAGE4K && pm->rip - lo < UINT32_MAX) {
        uint64_t psz = 0;
        if (w62_probe_header(lo, &psz) &&
            pm->rip - lo < psz) pm->pe_base = lo;
    }
    return false;
}
static void w62_autodiscover_rip(uint64_t rip, uint64_t epoch) {
    struct w62_probe_map pm = {.rip = rip}; struct aotx_wx_scan dummy;
    if (!aotx_scan_maps_path("/proc/self/maps", NULL, w62_find_rip_cb, &pm, &dummy) || !pm.found) return;
    (void)aotx_scan_maps_path("/proc/self/maps", NULL, w62_find_pe_base_cb, &pm, &dummy);
    uint64_t base = pm.pe_base ? pm.pe_base : (pm.found_lo & ~UINT64_C(0xffff)), psz = 0;
    if (!base || base > rip) return;
    if (!w62_probe_header(base, &psz)) {
        if (pm.found_lo < W62_PAGE4K) return;
        base = pm.found_lo - W62_PAGE4K;
        if (!w62_probe_header(base, &psz)) return;
    }
    if (rip >= base && rip - base < psz)
        (void)w62_register_module_internal(base, psz, pm.path[0] ? pm.path : NULL, NULL, NULL, epoch);
}

/* ---- CONTEXT (ARM64EC_NT_CONTEXT) <-> ThreadContext (0x340) ---- */

static void w62_win_to_thread(const struct aotx_w62_win64_ctx *wc, struct aotx_thread_context *tc,
                              uint64_t *rip_out, uint32_t flags) {
    if (flags & AOTX_W62_CTX_INTEGER) {
        const uint64_t *g = &wc->Rax;
        for (int i = 0; i < 16; ++i) if (i != 4) tc->spill_gpr[i] = g[i];
    }
    if (flags & AOTX_W62_CTX_CONTROL) {
        tc->spill_gpr[4] = wc->Rsp;
        tc->eflags_mat = (wc->EFlags & 0x00000cd5u) | 0x0002u;
        tc->df_flag = (wc->EFlags >> 10) & 1u;
        tc->cf_style = AOTX_CF_DIRTY;
        if (rip_out) *rip_out = wc->Rip;
    }
    if (flags & AOTX_W62_CTX_FLOATING_POINT) {
        memcpy(tc->spill_xmm, wc->Xmm, sizeof(tc->spill_xmm));
        tc->mxcsr = wc->FltMxCsr ? wc->FltMxCsr : (wc->MxCsr ? wc->MxCsr : 0x1f80u);
    }
}

static void w62_thread_to_win(const struct aotx_thread_context *tc, uint64_t rip,
                              struct aotx_w62_win64_ctx *wc, uint32_t flags) {
    if (flags & AOTX_W62_CTX_INTEGER) {
        uint64_t *g = &wc->Rax;
        for (int i = 0; i < 16; ++i) if (i != 4) g[i] = tc->spill_gpr[i];
    }
    if (flags & AOTX_W62_CTX_CONTROL) {
        wc->Rsp = tc->spill_gpr[4]; wc->Rip = rip;
        wc->EFlags = (tc->eflags_mat & 0x00000cd5u) | (tc->df_flag ? 0x0400u : 0u) | 0x0202u;
    }
    if (flags & AOTX_W62_CTX_FLOATING_POINT) {
        memcpy(wc->Xmm, tc->spill_xmm, sizeof(wc->Xmm));
        wc->MxCsr = wc->FltMxCsr = tc->mxcsr;
    }
}

/* ---- Direct-memory Stage 1A x86-64 interpreter (Win64 + SSE2) ---- */

#define S1_CF 0x0001u
#define S1_PF 0x0004u
#define S1_AF 0x0010u
#define S1_ZF 0x0040u
#define S1_SF 0x0080u
#define S1_DF 0x0400u
#define S1_OF 0x0800u
#define S1_FX 0x0002u

static inline uint32_t s1_par(uint8_t x) { x ^= x >> 4; x ^= x >> 2; x ^= x >> 1; return (uint32_t)((~x) & 1u) << 2; }
static inline uint64_t s1_msk(unsigned b) { return b == 64u ? ~0ULL : (1ULL << b) - 1ULL; }
static inline uint64_t s1_sxt(uint64_t v, unsigned b) {
    if (b == 64u) return v;
    uint64_t s = 1ULL << (b - 1u);
    return ((v & s1_msk(b)) ^ s) - s;
}
static inline uint32_t s1_gf(const struct aotx_thread_context *c) {
    return ((c->eflags_mat & ~S1_DF) | (c->df_flag ? S1_DF : 0u) | S1_FX) & 0x0cd7u;
}
static inline void s1_sf(struct aotx_thread_context *c, uint32_t f) {
    c->df_flag = (f & S1_DF) ? 1u : 0u; c->eflags_mat = (f & 0x0cd5u) | S1_FX; c->cf_style = AOTX_CF_DIRTY;
}
static uint64_t s1_gr(const struct aotx_thread_context *c, uint8_t r, unsigned b, int rex) {
    if (b == 8u && !rex && r >= 4u && r <= 7u) return (c->spill_gpr[r - 4u] >> 8) & 0xffULL;
    return c->spill_gpr[r & 15u] & s1_msk(b);
}
static void s1_sr(struct aotx_thread_context *c, uint8_t r, unsigned b, int rex, uint64_t v) {
    if (b == 8u && !rex && r >= 4u && r <= 7u) {
        c->spill_gpr[r - 4u] = (c->spill_gpr[r - 4u] & ~0xff00ULL) | ((v & 0xffULL) << 8); return;
    }
    r &= 15u;
    if (b == 64u) c->spill_gpr[r] = v;
    else if (b == 32u) c->spill_gpr[r] = (uint32_t)v;
    else { uint64_t m = s1_msk(b); c->spill_gpr[r] = (c->spill_gpr[r] & ~m) | (v & m); }
}
static uint32_t s1_calc_flog(uint32_t orig_f, uint64_t r, unsigned b) {
    r &= s1_msk(b);
    uint32_t f = (orig_f & S1_DF) | S1_FX | s1_par((uint8_t)r);
    if (!r) f |= S1_ZF;
    if ((r >> (b - 1u)) & 1ULL) f |= S1_SF;
    return f;
}
static void s1_flog(struct aotx_thread_context *c, uint64_t r, unsigned b) {
    s1_sf(c, s1_calc_flog(s1_gf(c), r, b));
}
static uint64_t s1_calc_addsub(uint32_t orig_f, uint64_t a, uint64_t b,
                               uint64_t cin, int sub, unsigned bits, int keep_cf,
                               uint32_t *out_f) {
    uint64_t m = s1_msk(bits); a &= m; b &= m;
    uint64_t r = sub ? ((a - b - cin) & m) : ((a + b + cin) & m);
    uint32_t ocf = orig_f & S1_CF, f = (orig_f & S1_DF) | S1_FX | s1_par((uint8_t)r);
    if (!r) f |= S1_ZF;
    if ((r >> (bits - 1u)) & 1ULL) f |= S1_SF;
    if (((a ^ b ^ r) >> 4) & 1ULL) f |= S1_AF;
    if (sub) {
        if (keep_cf ? (ocf != 0) : (a < b || (cin && a == b))) f |= S1_CF;
        if ((((a ^ b) & (a ^ r)) >> (bits - 1u)) & 1ULL) f |= S1_OF;
    } else {
        uint64_t s1 = (a + b) & m;
        if (keep_cf ? (ocf != 0) : (s1 < a || (cin && ((s1 + cin) & m) < s1))) f |= S1_CF;
        if ((((~(a ^ b)) & (a ^ r)) >> (bits - 1u)) & 1ULL) f |= S1_OF;
    }
    *out_f = f; return r;
}
static uint64_t s1_addsub(struct aotx_thread_context *c, uint64_t a, uint64_t b,
                          uint64_t cin, int sub, unsigned bits, int keep_cf) {
    uint32_t f = 0;
    uint64_t r = s1_calc_addsub(s1_gf(c), a, b, cin, sub, bits, keep_cf, &f);
    s1_sf(c, f); return r;
}
static int s1_cc(uint32_t f, uint8_t cc) {
    int cf = !!(f&S1_CF), pf = !!(f&S1_PF), zf = !!(f&S1_ZF), sf = !!(f&S1_SF), of = !!(f&S1_OF), v = 0;
    switch (cc >> 1) {
    case 0: v = of; break; case 1: v = cf; break; case 2: v = zf; break; case 3: v = cf || zf; break;
    case 4: v = sf; break; case 5: v = pf; break; case 6: v = sf != of; break; case 7: v = zf || (sf != of); break;
    }
    return (cc & 1u) ? !v : v;
}
static double s1_sqrtd(double x) {
    if (x < 0) return -__builtin_nan("");
#if defined(__aarch64__)
    double r; __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(x)); return r;
#elif defined(__x86_64__)
    double r; __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x)); return r;
#else
    if (x <= 0.0) return x < 0.0 ? __builtin_nan("") : x;
    double g = x; for (int i = 0; i < 12; ++i) g = 0.5 * (g + x / g); return g;
#endif
}
static float s1_sqrtf(float x) {
    if (x < 0) return -__builtin_nanf("");
#if defined(__aarch64__)
    float r; __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x)); return r;
#elif defined(__x86_64__)
    float r; __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x)); return r;
#else
    return (float)s1_sqrtd((double)x);
#endif
}

static float s1_rsqrtf(float x) {
    uint32_t bits; memcpy(&bits, &x, 4);
    if (!(bits & 0x7f800000u)) {
        bits = (bits & 0x80000000u) | 0x7f800000u;
        memcpy(&x, &bits, 4); return x;
    }
    if (x < 0) return -__builtin_nanf("");
    return 1.0f / s1_sqrtf(x);
}

struct s1_cur { const uint8_t *p; uint64_t rip; const uint8_t *end; };
struct s1_modrm { uint8_t mod, reg, rm; int is_mem, rip_rel, addr32; bool legacy; uint64_t ea, seg_base; };
static inline uint8_t  c_u8(struct s1_cur *c)  { uint8_t v = *c->p++; c->rip += 1; return v; }
static inline uint16_t c_u16(struct s1_cur *c) { uint16_t v = rd16(c->p); c->p += 2; c->rip += 2; return v; }
static inline uint32_t c_u32(struct s1_cur *c) { uint32_t v = rd32(c->p); c->p += 4; c->rip += 4; return v; }
static inline uint64_t c_u64(struct s1_cur *c) { uint64_t v = rd64(c->p); c->p += 8; c->rip += 8; return v; }
static inline uint64_t s1_ea(const struct s1_modrm *m, uint64_t next) {
    uint64_t a = m->rip_rel ? next + m->ea : m->ea;
    if (m->legacy) return (uint32_t)((m->addr32?(uint16_t)a:(uint32_t)a)+m->seg_base);
    return (m->addr32 ? (uint64_t)(uint32_t)a : a) + m->seg_base;
}
static void s1_dec_rm(struct s1_cur *c, const struct aotx_thread_context *ctx,
                      uint8_t rex, int seg, struct s1_modrm *m) {
    memset(m, 0, sizeof(*m));
    uint8_t b = c_u8(c), rml = b & 7u;
    m->mod = b >> 6; m->reg = ((b >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
    m->rm = rml | ((rex & 1u) ? 8u : 0u);
    if (m->mod == 3u) return;
    m->is_mem = 1; uint64_t ea = 0; int db = 0;
    m->legacy=(seg&0x200)!=0;
    if (m->legacy && (seg&0x100)) {
        /* BX+SI, BX+DI, BP+SI, BP+DI, SI, DI, BP/disp16, BX. */
        static const uint8_t bases[8]={3,3,5,5,6,7,5,3};
        if (!m->mod && rml==6) ea=c_u16(c);
        else {
            ea=ctx->spill_gpr[bases[rml]];
            if (rml<4) ea+=ctx->spill_gpr[6+(rml&1)];
            if (m->mod==1) ea+=(int8_t)c_u8(c);
            if (m->mod==2) ea+=c_u16(c);
        }
        goto finish_ea;
    }
    if (rml == 4u) {
        uint8_t sib = c_u8(c), idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u), bl = sib & 7u;
        if (idx != 4u) ea += ctx->spill_gpr[idx] << (sib >> 6);
        if (m->mod == 0u && bl == 5u) db = 4; else ea += ctx->spill_gpr[bl | ((rex & 1u) ? 8u : 0u)];
    } else if (m->mod == 0u && rml == 5u) { m->rip_rel = !m->legacy; db = 4; }
    else ea += ctx->spill_gpr[m->rm];
    if (m->mod == 1u) db = 1; else if (m->mod == 2u) db = 4;
    if (db == 1) ea += (uint64_t)(int64_t)(int8_t)c_u8(c);
    else if (db == 4) ea += (uint64_t)(int64_t)(int32_t)c_u32(c);
finish_ea:
    m->addr32 = (seg & 0x100) != 0;
    int s = seg & 0xFF;
    m->seg_base = (s == 0x65) ? ctx->gs_base : (s == 0x64) ? ctx->fs_base : 0ULL;
    m->ea = ea;
}
static uint64_t s1_imm(struct s1_cur *c, unsigned b, int s32) {
    if (b == 8u) return c_u8(c); if (b == 16u) return c_u16(c);
    uint32_t v = c_u32(c); return s32 ? (uint64_t)(int64_t)(int32_t)v : (uint64_t)v;
}
static uint64_t s1_alu(struct aotx_thread_context *c, uint8_t k, uint64_t d, uint64_t s, unsigned b, int *wb) {
    *wb = 1; uint32_t cf = (s1_gf(c) & S1_CF) ? 1u : 0u; uint64_t r = d;
    switch (k & 7u) {
    case 0: r = s1_addsub(c, d, s, 0, 0, b, 0); break;
    case 1: r = (d | s) & s1_msk(b); s1_flog(c, r, b); break;
    case 2: r = s1_addsub(c, d, s, cf, 0, b, 0); break;
    case 3: r = s1_addsub(c, d, s, cf, 1, b, 0); break;
    case 4: r = (d & s) & s1_msk(b); s1_flog(c, r, b); break;
    case 5: r = s1_addsub(c, d, s, 0, 1, b, 0); break;
    case 6: r = (d ^ s) & s1_msk(b); s1_flog(c, r, b); break;
    case 7: (void)s1_addsub(c, d, s, 0, 1, b, 0); *wb = 0; break;
    }
    return r;
}

/* Guest fault PCs only; the native buffer must be valid. Stage split
 * reads and check every page before storing, without writing stale bytes
 * back into a concurrent RMW. Keep the kernel fallback before JIT init. */
static bool s1_copy_raw(uint64_t addr, void *local, size_t size, bool store) {
    if (!size || addr > UINT64_MAX - (size-1)) return false;
#if defined(__aarch64__)
    if (w62_jit_access_ready()) {
        bool split = (addr >> 12) != ((addr+size-1) >> 12);
        if (store) {
            if (split) {
                if (!w62_probe_write(addr)) return false;
                for (uint64_t p = (addr | 4095) + 1; p && p-addr < size; p += 4096)
                    if (!w62_probe_write(p)) return false;
            }
            return w62_probe_store(addr, local, size);
        }
        if (!split) return w62_jit_probe_read(addr, local, size);
        if (size > W62_PAGE4K) return false;
        uint8_t tmp[W62_PAGE4K];
        if (!w62_jit_probe_read(addr,tmp,size)) return false;
        memcpy(local,tmp,size);
        return true;
    }
#endif
    struct iovec here = {local, size}, guest = {(void *)(uintptr_t)addr, size};
    ssize_t n;
    do {
        n = store ? process_vm_writev(getpid(), &here, 1, &guest, 1, 0)
                  : process_vm_readv(getpid(), &here, 1, &guest, 1, 0);
    } while (n < 0 && errno == EINTR);
    return n == (ssize_t)size;
}
static bool s1_probe_writable(uint64_t addr, size_t size);
static bool s1_copy(uint64_t addr, void *local, size_t size, bool store) {
    if (!size || size > 16u || addr > UINT64_MAX - (size - 1u)) return false;
    if (store && size <= 8u) __atomic_thread_fence(__ATOMIC_RELEASE);
#if defined(__aarch64__)
    if (!w62_jit_access_ready())
#endif
    if (store && size > 1u && (addr >> 12) != ((addr + size - 1u) >> 12)) {
        if (!s1_probe_writable(addr, size)) return false;
    }
    if (!s1_copy_raw(addr, local, size, store)) return false;
    if (!store && size <= 8u) __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return true;
}
static int s1_access_fault(aotx_ntstatus_t *nt_out) {
    *nt_out = AOTX_NTSTATUS_ACCESS_VIOLATION;
    return 1;
}

/* Checked operand transfers. A failed transfer must leave its caller before
 * it can publish a result. In particular POP and LEAVE must not advance RSP.
 * Keep the lock-prefixed RMWs on their separate atomic path. */
static bool s1_operand(struct w62_thread *t, uint64_t addr, void *local, size_t size, bool store) {
#if defined(__aarch64__)
    if (!t->jit.i386 && (size == 1 || size == 2 || size == 4 || size == 8 || size == 16) &&
        !(addr & (size - 1)) && w62_jit_access_ready()) {
        if (w62_s1_transfer(addr, local, size, store)) return true;
    } else
#endif
    if (s1_copy(addr, local, size, store)) return true;
    t->write32=store;
    t->fault_va = addr;
    if (size > 1 && size <= 16 && (addr & 4095u) + size > 4096u) {
        uint8_t first;
        if (s1_copy_raw(addr, &first, 1, false) && (!store || s1_probe_writable(addr, 1)))
            t->fault_va = (addr | 4095u) + 1;
    }
    return false;
}
#define S1_TRANSFER(addr, buf, size, store) do { \
    if (!s1_operand(t, (addr), (buf), (size), (store))) return s1_access_fault(nt_out); \
} while (0)
#define s1_load_scalar(addr, size) ({ uint64_t value_ = 0; \
    S1_TRANSFER(addr, &value_, size, false); value_; })
#define s1_rd_rm(ctx, m, next, bits, rex) ((m)->is_mem ? \
    s1_load_scalar(s1_ea(m, next), (bits) / 8u) : s1_gr(ctx, (m)->rm, bits, rex))
#define s1_wr_rm(ctx, m, next, bits, rex, val) do { \
    uint64_t result_ = (val); \
    if (!(m)->is_mem) s1_sr(ctx, (m)->rm, bits, rex, result_); \
    else if (!s1_operand(t, s1_ea(m, next), &result_, (bits) / 8u, true)) { \
        s1_sf(ctx, entry_flags); return s1_access_fault(nt_out); \
    } \
} while (0)
#define s1_push(ctx, val) do { \
    uint64_t pushed_ = (val), sp_ = (ctx)->spill_gpr[4] - 8; \
    S1_TRANSFER(sp_, &pushed_, 8, true); (ctx)->spill_gpr[4] = sp_; \
} while (0)
#define s1_pop(ctx) ({ uint64_t popped_ = s1_load_scalar((ctx)->spill_gpr[4], 8); \
    (ctx)->spill_gpr[4] += 8; popped_; })
#define s1_xrd(ctx, m, next, dst, size) do { \
    if ((m)->is_mem) S1_TRANSFER(s1_ea(m, next), dst, size, false); \
    else memmove(dst, (ctx)->spill_xmm[(m)->rm], size); \
} while (0)
#define s1_xwr(ctx, m, next, src, size) do { \
    if ((m)->is_mem) S1_TRANSFER(s1_ea(m, next), src, size, true); \
    else memmove((ctx)->spill_xmm[(m)->rm], src, size); \
} while (0)

/* All hardware RMWs share this lock; a split copy/eval/store excludes every width. */
static pthread_rwlock_t g_s1_rmw_lock = PTHREAD_RWLOCK_INITIALIZER;

/* Kernel-safe atomic no-op write check via FUTEX_WAKE_OP(FUTEX_OP_OR, 0):
 * returns false on PROT_READ / PROT_NONE / unmapped without SIGSEGV, without
 * mutating memory, and without racing concurrent hardware atomics (INV-3). */
static bool s1_probe_word_writable(uint64_t addr) {
#if defined(__aarch64__)
    if (w62_jit_access_ready()) return w62_probe_write(addr);
#endif
    _Alignas(4) uint32_t dummy = 0;
    long r;
    do {
        r = syscall(SYS_futex, &dummy, 5 | 128, 0, (void *)0,
                    (void *)(uintptr_t)(addr & ~UINT64_C(3)), (int)(2u << 28));
    } while (r < 0 && errno == EINTR);
    return r >= 0;
}
static bool s1_probe_writable(uint64_t addr, size_t size) {
    if (!size || size > 16u || addr > UINT64_MAX - (size - 1u)) return false;
    if (!s1_probe_word_writable(addr)) return false;
    if ((addr >> 12) != ((addr + size - 1u) >> 12) &&
        !s1_probe_word_writable(addr + size - 1u)) return false;
    return true;
}

static uint64_t s1_rmw_eval(enum s1_rmw_op op, uint32_t orig_f, uint64_t old,
                            uint64_t arg, uint64_t acc, unsigned bits, uint32_t *new_f) {
    uint64_t msk = s1_msk(bits), r = old;
    uint32_t cf = (orig_f & S1_CF) ? 1u : 0u;
    *new_f = orig_f;
    switch (op) {
    case S1_RMW_CX16: return old; /* Pair handled separately by do_cx16. */
    case S1_RMW_ADD: case S1_RMW_XADD:
        return s1_calc_addsub(orig_f, old, arg, 0, 0, bits, 0, new_f);
    case S1_RMW_OR:  r = (old | arg) & msk; *new_f = s1_calc_flog(orig_f, r, bits); return r;
    case S1_RMW_ADC: return s1_calc_addsub(orig_f, old, arg, cf, 0, bits, 0, new_f);
    case S1_RMW_SBB: return s1_calc_addsub(orig_f, old, arg, cf, 1, bits, 0, new_f);
    case S1_RMW_AND: r = (old & arg) & msk; *new_f = s1_calc_flog(orig_f, r, bits); return r;
    case S1_RMW_SUB: return s1_calc_addsub(orig_f, old, arg, 0, 1, bits, 0, new_f);
    case S1_RMW_XOR: r = (old ^ arg) & msk; *new_f = s1_calc_flog(orig_f, r, bits); return r;
    case S1_RMW_INC: return s1_calc_addsub(orig_f, old, 1, 0, 0, bits, 1, new_f);
    case S1_RMW_DEC: return s1_calc_addsub(orig_f, old, 1, 0, 1, bits, 1, new_f);
    case S1_RMW_NOT: return (~old) & msk;
    case S1_RMW_NEG: return s1_calc_addsub(orig_f, 0, old, 0, 1, bits, 0, new_f);
    case S1_RMW_XCHG: return arg & msk;
    case S1_RMW_CMPXCHG:
        (void)s1_calc_addsub(orig_f, acc, old, 0, 1, bits, 0, new_f);
        return (old == (acc & msk)) ? (arg & msk) : old;
    case S1_RMW_BTS: case S1_RMW_BTR: case S1_RMW_BTC: {
        uint64_t bm = 1ULL << arg;
        *new_f = (orig_f & ~S1_CF) | ((old & bm) ? S1_CF : 0u);
        return op == S1_RMW_BTS ? (old | bm) : op == S1_RMW_BTR ? (old & ~bm) : (old ^ bm);
    }
    }
    return r;
}

static bool s1_atomic_locked(uint64_t ea, unsigned bits, enum s1_rmw_op op, uint32_t orig_f,
                           uint64_t arg, uint64_t acc, uint64_t *old_out,
                           uint32_t *new_f_out, int *matched_out) {
    size_t sz = bits / 8u;
    if (!s1_probe_writable(ea, sz)) return false;
    if ((ea & (sz - 1u)) == 0u) {
#define S1_ATOMIC_CAS(T) do { \
        T *ptr = (T *)(uintptr_t)ea; \
        if (op == S1_RMW_XCHG) { \
            *old_out = (uint64_t)__atomic_exchange_n(ptr, (T)arg, __ATOMIC_SEQ_CST); \
            *new_f_out = orig_f; *matched_out = 1; return true; \
        } \
        if (op == S1_RMW_CMPXCHG) { \
            T exp = (T)acc; \
            bool hit = __atomic_compare_exchange_n(ptr, &exp, (T)arg, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); \
            uint64_t obs = hit ? (acc & s1_msk(bits)) : (uint64_t)exp; \
            (void)s1_calc_addsub(orig_f, acc, obs, 0, 1, bits, 0, new_f_out); \
            *old_out = obs; *matched_out = hit ? 1 : 0; return true; \
        } \
        T cur = __atomic_load_n(ptr, __ATOMIC_SEQ_CST); \
        for (;;) { \
            uint32_t nf = orig_f; \
            T nv = (T)s1_rmw_eval(op, orig_f, (uint64_t)cur, arg, acc, bits, &nf); \
            if (__atomic_compare_exchange_n(ptr, &cur, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) { \
                *old_out = (uint64_t)cur; *new_f_out = nf; *matched_out = 1; return true; \
            } \
        } \
    } while (0)
        if (bits == 8u)       S1_ATOMIC_CAS(uint8_t);
        else if (bits == 16u) S1_ATOMIC_CAS(uint16_t);
        else if (bits == 32u) S1_ATOMIC_CAS(uint32_t);
        else if (bits == 64u) S1_ATOMIC_CAS(uint64_t);
#undef S1_ATOMIC_CAS
        return false;
    }
    uint64_t cur = 0;
    if (!s1_copy(ea, &cur, sz, false)) return false;
    cur &= s1_msk(bits);
    uint32_t nf = orig_f;
    uint64_t nv = s1_rmw_eval(op, orig_f, cur, arg, acc, bits, &nf);
    int hit = (op != S1_RMW_CMPXCHG) || (cur == (acc & s1_msk(bits)));
    if (hit && !s1_copy(ea, &nv, sz, true)) return false;
    *old_out = cur; *new_f_out = nf; *matched_out = hit;
    return true;
}

static bool s1_atomic_exec(uint64_t *fault_va, uint64_t ea, unsigned bits, enum s1_rmw_op op, uint32_t orig_f,
                           uint64_t arg, uint64_t acc, uint64_t *old_out,
                           uint32_t *new_f_out, int *matched_out) {
    *fault_va = ea;
    bool split = (ea & (bits / 8u - 1u)) != 0;
    if (split ? pthread_rwlock_wrlock(&g_s1_rmw_lock) : pthread_rwlock_rdlock(&g_s1_rmw_lock)) return false;
    /* The rwlock excludes other C RMWs. Exclude aligned LSE from the
     * split critical section as well; the JIT never spins under contention. */
    if (split) {
        uintptr_t expected = 0;
        while (!atomic_compare_exchange_weak_explicit(&w62_jit_rmw_owner, &expected, 1,
                                                       memory_order_acquire, memory_order_relaxed)) {
            expected = 0;
            sched_yield();
        }
    }
    bool ok = s1_atomic_locked(ea, bits, op, orig_f, arg, acc, old_out, new_f_out, matched_out);
    if (split) atomic_store_explicit(&w62_jit_rmw_owner, 0, memory_order_release);
    pthread_rwlock_unlock(&g_s1_rmw_lock);
    return ok;
}

static bool do_cx16(struct aotx_thread_context *ctx, uint64_t ea);

/* The emitted exit has already computed the effective address. Use the same
 * atomic domain as S1A, including exclusion for split/unaligned operations. */
bool w62_jit_rmw_exec(struct aotx_thread_context *ctx, struct w62_jit_rmw d, uint64_t *ea) {
    if (d.op == S1_RMW_CX16) return do_cx16(ctx, *ea);
    unsigned bits = d.bits;
    int rex = d.src & 16u;
    uint8_t reg = d.src & 15u;
    uint64_t arg = d.src == UINT8_MAX ? (uint64_t)(int64_t)d.imm : s1_gr(ctx, reg, bits, rex);
    if (d.op >= S1_RMW_BTS) {
        if (d.src != UINT8_MAX) {
            int64_t index = (int64_t)s1_sxt(arg, bits);
            *ea += (uint64_t)(index >> (bits == 64 ? 6 : bits == 32 ? 5 : 4)) * (bits / 8);
        }
        arg &= bits - 1u;
    }
    uint64_t old;
    uint32_t nf;
    int matched;
    if (!s1_atomic_exec(ea, *ea, bits, (enum s1_rmw_op)d.op, s1_gf(ctx), arg, s1_gr(ctx, 0, bits, rex),
                        &old, &nf, &matched)) return false;
    if (d.op == S1_RMW_CMPXCHG && !matched) s1_sr(ctx, 0, bits, rex, old);
    if (d.op == S1_RMW_XADD || d.op == S1_RMW_XCHG) s1_sr(ctx, reg, bits, rex, old);
    s1_sf(ctx, nf);
    return true;
}

static int s1_shift(uint32_t *new_rflags, uint8_t op, uint64_t v, uint8_t raw, unsigned b, uint64_t *out) {
    unsigned cnt = raw & (b == 64u ? 63u : 31u); uint64_t m = s1_msk(b); v &= m;
    if (!cnt) { *out = v; return 0; }
    uint32_t f = *new_rflags, cf = 0; uint64_t r = v;
    if (op <= 3u) {
        if (op <= 1u) {
            unsigned e = cnt % b;
            if (op == 0u) { if (e) r = ((v << e) | (v >> (b - e))) & m; cf = (uint32_t)(r & 1u); }
            else          { if (e) r = ((v >> e) | (v << (b - e))) & m; cf = (uint32_t)((r >> (b - 1u)) & 1u); }
        } else {
            cf = (f & S1_CF) ? 1u : 0u;
            unsigned e = cnt % (b + 1u);
            for (unsigned i = 0; i < e; ++i) {
                if (op == 2u) { uint32_t n = (uint32_t)((r >> (b - 1u)) & 1u); r = ((r << 1) | cf) & m; cf = n; }
                else          { uint32_t n = (uint32_t)(r & 1u); r = (r >> 1) | ((uint64_t)cf << (b - 1u)); cf = n; }
            }
        }
        f = (f & ~S1_CF) | cf;
        if (cnt == 1u) {
            uint32_t top = (uint32_t)((r >> (b - 1u)) & 1u);
            uint32_t prev = (op == 0u || op == 2u) ? cf : (uint32_t)((r >> (b - 2u)) & 1u);
            f = (f & ~S1_OF) | ((top ^ prev) ? S1_OF : 0u);
        }
        *new_rflags = f; *out = r; return 0;
    }
    if (op == 4u || op == 6u) {
        cf = (cnt <= b) ? (uint32_t)((v >> (b - cnt)) & 1u) : 0u;
        r = (cnt < b) ? ((v << cnt) & m) : 0ULL;
    } else if (op == 5u) {
        cf = (cnt <= b) ? (uint32_t)((v >> (cnt - 1u)) & 1u) : 0u;
        r = (cnt < b) ? (v >> cnt) : 0ULL;
    } else if (op == 7u) {
        int64_t sv = (int64_t)s1_sxt(v, b); uint64_t u = (uint64_t)sv;
        cf = (uint32_t)((u >> (cnt <= b ? cnt - 1u : 63u)) & 1u);
        r = (cnt < b) ? ((sv < 0) ? (((u >> cnt) | (~0ULL << (64u - cnt))) & m) : ((u >> cnt) & m))
                      : (sv < 0 ? m : 0ULL);
    } else return -1;
    uint32_t nf = (f & S1_DF) | S1_FX | cf | s1_par((uint8_t)r);
    if (!r) nf |= S1_ZF;
    if ((r >> (b - 1u)) & 1u) nf |= S1_SF;
    if (cnt == 1u && ((op == 4u || op == 6u) ? ((((r >> (b - 1u)) & 1u) ^ cf) != 0)
                                             : (op == 5u && ((v >> (b - 1u)) & 1u) != 0))) nf |= S1_OF;
    *new_rflags = nf; *out = r; return 0;
}

static uint64_t s1_vget(const uint8_t v[16], unsigned i, unsigned u) {
    uint64_t x = 0; memcpy(&x, v + i * u, u); return x;
}
static void s1_vset(uint8_t v[16], unsigned i, unsigned u, uint64_t x) {
    memcpy(v + i * u, &x, u);
}
static int32_t s1_ftoi32(double v, int trunc) {
    if (v != v || v >= 2147483648.0 || v < -2147483648.0) return (int32_t)0x80000000u;
    if (trunc) return (int32_t)v;
    int64_t t = (int64_t)v; double f = v - (double)t;
    if (f > 0.5 || (f == 0.5 && (t & 1))) ++t;
    else if (f < -0.5 || (f == -0.5 && (t & 1))) --t;
    return (t > 2147483647LL || t < -2147483648LL) ? (int32_t)0x80000000u : (int32_t)t;
}
static double s1_fround(double v, uint8_t imm, uint32_t mxcsr) {
    if (v != v || v >= 4503599627370496.0 || v <= -4503599627370496.0) return v;
    unsigned mode = (imm & 4u) ? ((mxcsr >> 13) & 3u) : (imm & 3u);
    int64_t t = (int64_t)v; double f = v - (double)t;
    if (mode == 0u) { if (f > 0.5 || (f == 0.5 && (t & 1))) ++t; else if (f < -0.5 || (f == -0.5 && (t & 1))) --t; }
    else if (mode == 1u) { if (f < 0.0) --t; }
    else if (mode == 2u) { if (f > 0.0) ++t; }
    return (double)t;
}
static void s1_vshift(uint8_t dst[16], unsigned u, int right, int arith, uint64_t cnt) {
    unsigned b = u * 8u, n = 16u / u; uint64_t m = s1_msk(b);
    for (unsigned i = 0; i < n; ++i) {
        uint64_t v = s1_vget(dst, i, u), r = 0;
        if (arith) {
            int64_t sv = (int64_t)s1_sxt(v, b);
            unsigned sh = cnt >= b ? (b - 1u) : (unsigned)cnt;
            r = (sv < 0 ? ~((~(uint64_t)sv) >> sh) : ((uint64_t)sv >> sh)) & m;
        } else if (cnt < b) {
            r = (right ? (v >> cnt) : (v << cnt)) & m;
        }
        s1_vset(dst, i, u, r);
    }
}
static int s1_fcmp(double a, double b, uint8_t p) {
    int un = (a != a || b != b);
    switch (p & 7u) {
    case 0: return !un && a == b; case 1: return !un && a < b; case 2: return !un && a <= b;
    case 3: return un;            case 4: return un || a != b; case 5: return un || !(a < b);
    case 6: return un || !(a <= b); default: return !un;
    }
}

static int s1_cmpxchg16b(uint64_t *p, uint64_t *lo, uint64_t *hi, uint64_t nlo, uint64_t nhi) {
#if defined(__aarch64__)
    uint64_t olo, ohi; uint32_t st;
    __asm__ __volatile__(
        "1: ldaxp %0, %1, [%5]\n"
        "   cmp %0, %3\n"
        "   ccmp %1, %4, #0, eq\n"
        "   b.ne 2f\n"
        "   stlxp %w2, %6, %7, [%5]\n"
        "   cbnz %w2, 1b\n"
        "   b 3f\n"
        /* Even a miss needs a successful exclusive write to validate both
         * halves of LDAXP on CPUs without single-copy 128-bit loads. */
        "2: stlxp %w2, %0, %1, [%5]\n"
        "   cbnz %w2, 1b\n"
        "   mov %w2, #1\n"
        "3:\n"
        : "=&r"(olo), "=&r"(ohi), "=&r"(st)
        : "r"(*lo), "r"(*hi), "r"(p), "r"(nlo), "r"(nhi)
        : "memory", "cc");
    if (st == 0u) return 1;
    *lo = olo; *hi = ohi; return 0;
#elif defined(__x86_64__)
    bool hit;
    __asm__ __volatile__("lock cmpxchg16b %1"
                         : "=@ccz"(hit), "+m"(*(uint64_t (*)[2])p), "+a"(*lo), "+d"(*hi)
                         : "b"(nlo), "c"(nhi) : "memory");
    return hit;
#else
#error "Stage 1 requires an atomic 128-bit compare-exchange implementation"
#endif
}

static bool do_cx16(struct aotx_thread_context *ctx, uint64_t ea) {
    if ((ea & 15) || pthread_rwlock_rdlock(&g_s1_rmw_lock)) return false;
    bool ok=s1_probe_writable(ea,16);
    if (ok) {
        uint32_t f=s1_gf(ctx) & ~S1_ZF;
        uint64_t lo=ctx->spill_gpr[0], hi=ctx->spill_gpr[2];
        if (s1_cmpxchg16b((uint64_t *)(uintptr_t)ea, &lo, &hi, ctx->spill_gpr[3], ctx->spill_gpr[1]))
            f|=S1_ZF;
        else { ctx->spill_gpr[0]=lo; ctx->spill_gpr[2]=hi; }
        s1_sf(ctx,f);
    }
    pthread_rwlock_unlock(&g_s1_rmw_lock);
    return ok;
}

/* A speculative fetch is padded to 32 bytes. Check how much the decoder
 * consumed, before using an operand or modifying the guest. The raw ModR/M
 * and immediate helpers above only advance the cursor and read registers. */
enum { S1_SHORT_FETCH = 3 };
#define S1_CHECK_CURSOR(cursor) do { \
    if ((cursor)->end && (cursor)->p > (cursor)->end) return S1_SHORT_FETCH; \
} while (0)
#define S1_DECODE(cursor,read) ({ __auto_type value_=(read); S1_CHECK_CURSOR(cursor); value_; })
#define c_u8(c)  S1_DECODE(c, (c_u8)(c))
#define c_u16(c) S1_DECODE(c, (c_u16)(c))
#define c_u32(c) S1_DECODE(c, (c_u32)(c))
#define c_u64(c) S1_DECODE(c, (c_u64)(c))
#define s1_imm(c,b,ext) S1_DECODE(c, (s1_imm)(c,b,ext))
#define s1_dec_rm(c,...) do { (s1_dec_rm)(c,__VA_ARGS__); S1_CHECK_CURSOR(c); } while (0)

static int w62_s1_step0f(struct w62_thread *t, struct s1_cur *c, uint8_t op2, uint8_t rex,
                         int has_rex, int op16, int f2, int f3, int seg, int lock, unsigned bits,
                         uint64_t *rip_io, aotx_ntstatus_t *nt_out) {
    struct aotx_thread_context *ctx = &t->ctx; struct s1_modrm m;
    const uint32_t entry_flags = s1_gf(ctx);
    if (op2 == 0x05u) { *rip_io = c->rip; *nt_out = AOTX_NTSTATUS_EMULATION_SYSCALL; return 1; }
    if (op2 == 0x0Bu) { *nt_out = AOTX_NTSTATUS_ILLEGAL_INSTRUCTION; return 1; }
    if (op2 == 0x01u) {
        uint8_t b3 = c_u8(c);
        /* OSXSAVE=0 in CPUID.1:ECX[27] -> XGETBV MUST raise #UD (architectural consistency). */
        if (b3 == 0xD0u) { *nt_out = AOTX_NTSTATUS_ILLEGAL_INSTRUCTION; return 1; }
        if (b3 == 0xF9u) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            uint64_t v = (t->rdtsc_counter += 100ULL);
            ctx->spill_gpr[0] = (uint32_t)v; ctx->spill_gpr[2] = (uint32_t)(v >> 32);
            ctx->spill_gpr[1] = 0ULL; *rip_io = c->rip; return 0;
        }
        return -1;
    }
    if (op2 == 0x0Du || op2 == 0x18u || op2 == 0x1Fu) { s1_dec_rm(c, ctx, rex, seg, &m); *rip_io = c->rip; return 0; }
    if (op2 == 0xC7u && !op16 && !f2 && !f3) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        if (!m.is_mem || (m.reg & 7u) != 1u) return -1;
        uint64_t ea = s1_ea(&m, c->rip);
        if (rex & 8u) {
            if (!do_cx16(ctx, ea)) return s1_access_fault(nt_out);
            *rip_io=c->rip; return 0;
        }
        if ((ea & 7) || pthread_rwlock_rdlock(&g_s1_rmw_lock)) return s1_access_fault(nt_out);
        if (!s1_probe_writable(ea, 8)) {
            pthread_rwlock_unlock(&g_s1_rmw_lock);
            return s1_access_fault(nt_out);
        }
        uint32_t f = s1_gf(ctx) & ~S1_ZF;
        {
            uint64_t exp = ((uint64_t)(uint32_t)ctx->spill_gpr[2] << 32) | (uint32_t)ctx->spill_gpr[0];
            uint64_t des = ((uint64_t)(uint32_t)ctx->spill_gpr[1] << 32) | (uint32_t)ctx->spill_gpr[3];
            if (__atomic_compare_exchange_n((uint64_t *)(uintptr_t)ea, &exp, des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
                f |= S1_ZF;
            else { ctx->spill_gpr[0] = (uint32_t)exp; ctx->spill_gpr[2] = (uint32_t)(exp >> 32); }
        }
        pthread_rwlock_unlock(&g_s1_rmw_lock);
        s1_sf(ctx, f); *rip_io = c->rip; return 0;
    }
    if (op2 == 0xB8u && f3) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        uint64_t v = 0;
        if (m.is_mem) {
            if (!s1_operand(t, s1_ea(&m, c->rip), &v, bits / 8u, false)) return s1_access_fault(nt_out);
        } else v = s1_gr(ctx, m.rm, bits, has_rex);
        v &= s1_msk(bits);
        uint64_t r = (uint64_t)__builtin_popcountll(v);
        s1_sr(ctx, m.reg, bits, has_rex, r);
        uint32_t f = (s1_gf(ctx) & S1_DF) | S1_FX | (!v ? S1_ZF : 0u);
        s1_sf(ctx, f); *rip_io = c->rip; return 0;
    }
    if (op2 == 0xAEu && !op16 && !f2 && !f3) {
        s1_dec_rm(c, ctx, rex, seg, &m); unsigned sub = m.reg & 7u;
        if (!m.is_mem) {
            if (sub >= 5u) { __atomic_thread_fence(__ATOMIC_SEQ_CST); *rip_io = c->rip; return 0; }
            return -1;
        }
        if (sub == 2u) {
            uint32_t v = 0;
            if (!s1_operand(t, s1_ea(&m, c->rip), &v, 4, false)) return s1_access_fault(nt_out);
            ctx->mxcsr = v;
        } else if (sub == 3u) {
            uint32_t v = ctx->mxcsr;
            if (!s1_operand(t, s1_ea(&m, c->rip), &v, 4, true)) return s1_access_fault(nt_out);
        } else if (sub != 7u) return -1;
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x31u) {
        uint64_t v = (t->rdtsc_counter += 100ULL);
        ctx->spill_gpr[0] = (uint32_t)v; ctx->spill_gpr[2] = (uint32_t)(v >> 32); *rip_io = c->rip; return 0;
    }
    /* Unified honest CPUID (AOT<->Stage 1 safe contract): advertise ONLY ISA features
     * truly implemented in Stage 1A so fallback never dispatches into VEX/XSAVE/etc.
     * 1.ECX = 0x80982203: SSE3(0) | PCLMUL(1) | SSSE3(9) | CX16(13) | SSE4.1(19) | SSE4.2(20) | POPCNT(23) | HV(31);
     *   explicitly 0: FMA3, MOVBE, AES, XSAVE, OSXSAVE, AVX, F16C, RDRAND.
     * 7.0.* = 0 (no BMI1/2, AVX2, AVX-512, ADX, SHA).
     * 80000001.ECX = 0x00000121 (LAHF_LM | PREFETCHW | LZCNT), EDX = 0x20100800 (RDTSCP=0). */
    if (op2 == 0xA2u) {
        uint32_t l = (uint32_t)ctx->spill_gpr[0], a = 0, b = 0, cx = 0, d = 0;
        if (l == 0u) { a = 7u; b = 0x756e6547u; d = 0x49656e69u; cx = 0x6c65746eu; }
        else if (l == 1u) { a = 0x000806e9u; b = 0x00010800u; cx = 0x80982203u; d = 0x078bfbffu; }
        else if (l == 0x80000000u) a = 0x80000001u;
        else if (l == 0x80000001u) { cx = 0x00000121u; d = 0x20100800u; }
        ctx->spill_gpr[0] = a; ctx->spill_gpr[3] = b; ctx->spill_gpr[1] = cx; ctx->spill_gpr[2] = d;
        *rip_io = c->rip; return 0;
    }
    if (op2 >= 0xC8u && op2 <= 0xCFu) {
        uint8_t r = (op2 - 0xC8u) | ((rex & 1u) ? 8u : 0u);
        ctx->spill_gpr[r] = (rex & 8u) ? __builtin_bswap64(ctx->spill_gpr[r])
                                       : (uint64_t)__builtin_bswap32((uint32_t)ctx->spill_gpr[r]);
        *rip_io = c->rip; return 0;
    }
    if (op2 >= 0x80u && op2 <= 0x8Fu) {
        int32_t rel = (int32_t)c_u32(c);
        *rip_io = s1_cc(s1_gf(ctx), op2 & 15u) ? c->rip + (uint64_t)(int64_t)rel : c->rip; return 0;
    }
    if (op2 >= 0x90u && op2 <= 0x9Fu) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        s1_wr_rm(ctx, &m, c->rip, 8u, has_rex, s1_cc(s1_gf(ctx), op2 & 15u) ? 1u : 0u);
        *rip_io = c->rip; return 0;
    }
    if (op2 >= 0x40u && op2 <= 0x4Fu) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint64_t sv = s1_rd_rm(ctx, &m, c->rip, bits, has_rex);
        if (s1_cc(s1_gf(ctx), op2 & 15u)) s1_sr(ctx, m.reg, bits, has_rex, sv);
        else if (bits == 32u) s1_sr(ctx, m.reg, 32u, has_rex, s1_gr(ctx, m.reg, 32u, has_rex));
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
        s1_dec_rm(c, ctx, rex, seg, &m); unsigned sb = (op2 == 0xB6u || op2 == 0xBEu) ? 8u : 16u;
        uint64_t sv = s1_rd_rm(ctx, &m, c->rip, sb, has_rex);
        if (op2 >= 0xBEu) sv = s1_sxt(sv, sb);
        s1_sr(ctx, m.reg, bits, has_rex, sv); *rip_io = c->rip; return 0;
    }
    if (op2 == 0xAFu) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        __int128 p = (__int128)(int64_t)s1_sxt(s1_gr(ctx, m.reg, bits, has_rex), bits) *
                     (__int128)(int64_t)s1_sxt(s1_rd_rm(ctx, &m, c->rip, bits, has_rex), bits);
        uint64_t tr = (uint64_t)p & s1_msk(bits); s1_sr(ctx, m.reg, bits, has_rex, tr);
        int ov = p != (__int128)(int64_t)s1_sxt(tr, bits);
        s1_sf(ctx, (s1_gf(ctx) & ~(S1_CF | S1_OF)) | (ov ? (S1_CF | S1_OF) : 0u));
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu || op2 == 0xBAu) {
        s1_dec_rm(c, ctx, rex, seg, &m); int is_imm = (op2 == 0xBAu);
        if (is_imm && (m.reg & 7u) < 4u) return -1;
        uint8_t k = is_imm ? (uint8_t)((m.reg & 7u) - 4u) : (uint8_t)((op2 - 0xA3u) >> 3);
        int64_t idx = is_imm ? (int64_t)c_u8(c) : (int64_t)s1_sxt(s1_gr(ctx, m.reg, bits, has_rex), bits);
        uint32_t bp = (uint32_t)((uint64_t)idx & (bits - 1u)); uint64_t val = 0, ea = 0;
        if (!m.is_mem) val = s1_gr(ctx, m.rm, bits, has_rex);
        else {
            ea = s1_ea(&m, c->rip);
            if (!is_imm) {
                int64_t sb = (bits == 64u) ? idx : (int64_t)(int32_t)idx, b = (int64_t)bits;
                int64_t q = sb / b, rem = sb % b; if (rem < 0) q--;
                ea += (uint64_t)q * (bits / 8u);
                if (m.legacy) ea=(uint32_t)ea;
            }
            if (lock && k) {
                uint32_t nf = 0; int matched = 0;
                if (!s1_atomic_exec(&t->fault_va, ea, bits, (enum s1_rmw_op)(S1_RMW_BTS + (k - 1u)),
                                    s1_gf(ctx), bp, 0, &val, &nf, &matched))
                    return s1_access_fault(nt_out);
                s1_sf(ctx, nf); *rip_io = c->rip; return 0;
            }
            if (!s1_operand(t, ea, &val, bits / 8u, false)) return s1_access_fault(nt_out);
            val &= s1_msk(bits);
        }
        uint64_t bm = 1ULL << bp, nv = k == 1u ? (val | bm) : k == 2u ? (val & ~bm) : k == 3u ? (val ^ bm) : val;
        if (k) {
            if (!m.is_mem) s1_sr(ctx, m.rm, bits, has_rex, nv);
            else if (!s1_operand(t, ea, &nv, bits / 8u, true)) return s1_access_fault(nt_out);
        }
        s1_sf(ctx, (s1_gf(ctx) & ~S1_CF) | ((val & bm) ? 1u : 0u)); *rip_io = c->rip; return 0;
    }
    if (op2 == 0xBCu || op2 == 0xBDu) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint64_t v = s1_rd_rm(ctx, &m, c->rip, bits, has_rex);
        if (f3) { /* TZCNT is implemented independently of the rest of BMI1. */
            v &= s1_msk(bits);
            unsigned count = !v ? bits : op2 == 0xBCu ? (unsigned)__builtin_ctzll(v)
                                : (unsigned)__builtin_clzll(v) - (64u - bits);
            s1_sr(ctx, m.reg, bits, has_rex, count);
            s1_sf(ctx, (s1_gf(ctx) & ~(S1_CF|S1_ZF)) | (!v ? S1_CF : 0u) | (!count ? S1_ZF : 0u));
            *rip_io = c->rip; return 0;
        }
        uint32_t f = s1_gf(ctx) & ~S1_ZF;
        if (!v) f |= S1_ZF; else s1_sr(ctx, m.reg, bits, has_rex,
            (op2 == 0xBCu) ? (uint64_t)__builtin_ctzll(v) : (uint64_t)(63 - __builtin_clzll(v)));
        s1_sf(ctx, f); *rip_io = c->rip; return 0;
    }
    if (op2 == 0xB0u || op2 == 0xB1u || op2 == 0xC0u || op2 == 0xC1u) {
        unsigned wb = (op2 == 0xB0u || op2 == 0xC0u) ? 8u : bits;
        s1_dec_rm(c, ctx, rex, seg, &m);
        uint64_t src = s1_gr(ctx, m.reg, wb, has_rex);
        if (lock && m.is_mem) {
            uint64_t old = 0, acc = s1_gr(ctx, 0, wb, has_rex);
            uint32_t nf = 0; int matched = 0;
            enum s1_rmw_op aop = (op2 <= 0xB1u) ? S1_RMW_CMPXCHG : S1_RMW_XADD;
            if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c->rip), wb, aop, s1_gf(ctx), src, acc, &old, &nf, &matched))
                return s1_access_fault(nt_out);
            if (aop == S1_RMW_CMPXCHG) { if (!matched) s1_sr(ctx, 0, wb, has_rex, old); }
            else s1_sr(ctx, m.reg, wb, has_rex, old);
            s1_sf(ctx, nf); *rip_io = c->rip; return 0;
        }
        uint64_t dst = s1_rd_rm(ctx, &m, c->rip, wb, has_rex);
        if (op2 <= 0xB1u) {
            uint64_t acc = s1_gr(ctx, 0, wb, has_rex); (void)s1_addsub(ctx, acc, dst, 0, 1, wb, 0);
            if (acc == dst) s1_wr_rm(ctx, &m, c->rip, wb, has_rex, src); else s1_sr(ctx, 0, wb, has_rex, dst);
        } else {
            s1_wr_rm(ctx, &m, c->rip, wb, has_rex, s1_addsub(ctx, dst, src, 0, 0, wb, 0));
            s1_sr(ctx, m.reg, wb, has_rex, dst);
        }
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0xA4u || op2 == 0xA5u || op2 == 0xACu || op2 == 0xADu) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        unsigned cnt = ((op2 & 1u) ? (uint8_t)ctx->spill_gpr[1] : c_u8(c)) & (bits == 64u ? 63u : 31u);
        if (cnt && cnt < bits) {
            uint64_t dst = s1_rd_rm(ctx, &m, c->rip, bits, has_rex), src = s1_gr(ctx, m.reg, bits, has_rex);
            int left = (op2 <= 0xA5u);
            uint32_t cf = (uint32_t)((dst >> (left ? bits - cnt : cnt - 1u)) & 1u);
            uint64_t r = (left ? ((dst << cnt) | (src >> (bits - cnt))) : ((dst >> cnt) | (src << (bits - cnt)))) & s1_msk(bits);
            s1_wr_rm(ctx, &m, c->rip, bits, has_rex, r); s1_flog(ctx, r, bits);
            s1_sf(ctx, (s1_gf(ctx) & ~S1_CF) | cf);
        }
        *rip_io = c->rip; return 0;
    }
    /* SSE / SSE2 unpacks: UNPCKL/HPS/PD and PUNPCKL/H BW/WD/DQ/QDQ. */
    if (!f2 && !f3 && (op2 == 0x14u || op2 == 0x15u ||
        (op16 && (op2 == 0x60u || op2 == 0x61u || op2 == 0x62u || op2 == 0x68u ||
                  op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Cu || op2 == 0x6Du)))) {
        s1_dec_rm(c, ctx, rex, seg, &m);
        uint8_t a[16], b[16], r[16], xr = m.reg & 15u;
        memcpy(a, ctx->spill_xmm[xr], 16); s1_xrd(ctx, &m, c->rip, b, 16);
        size_t u = (op2 == 0x14u || op2 == 0x15u) ? (op16 ? 8u : 4u)
                 : (op2 == 0x6Cu || op2 == 0x6Du) ? 8u : (size_t)1u << (op2 & 3u);
        size_t off = (op2 == 0x15u || op2 == 0x68u || op2 == 0x69u || op2 == 0x6Au || op2 == 0x6Du) ? 8u : 0u;
        for (size_t i = 0; i < 8u; i += u) {
            memcpy(r + 2u * i, a + off + i, u);
            memcpy(r + 2u * i + u, b + off + i, u);
        }
        memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
    }
    /* SSE2 immediate shifts: PSRL/PSRA/PSLL W/D/Q and PSRLDQ/PSLLDQ. */
    if (op16 && !f2 && !f3 && (op2 == 0x71u || op2 == 0x72u || op2 == 0x73u)) {
        s1_dec_rm(c, ctx, rex, seg, &m); unsigned sub = m.reg & 7u;
        if (m.is_mem) return -1;
        uint8_t *dst = ctx->spill_xmm[m.rm & 15u];
        if (op2 == 0x73u && (sub == 3u || sub == 7u)) {
            unsigned n = c_u8(c);
            if (n >= 16u) memset(dst, 0, 16);
            else if (sub == 3u) { memmove(dst, dst + n, 16u - n); memset(dst + 16u - n, 0, n); }
            else { memmove(dst + n, dst, 16u - n); memset(dst, 0, n); }
            *rip_io = c->rip; return 0;
        }
        if (!(sub == 2u || sub == 6u || (sub == 4u && op2 != 0x73u))) return -1;
        s1_vshift(dst, 2u << (op2 - 0x71u), sub != 6u, sub == 4u, c_u8(c));
        *rip_io = c->rip; return 0;
    }
    /* SSE2 register/memory-count shifts: PSRL/PSRA/PSLL W/D/Q. */
    if (op16 && !f2 && !f3 && ((op2 >= 0xD1u && op2 <= 0xD3u) || op2 == 0xE1u || op2 == 0xE2u ||
        (op2 >= 0xF1u && op2 <= 0xF3u))) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t src[16]; s1_xrd(ctx, &m, c->rip, src, 16);
        uint64_t cnt = 0; memcpy(&cnt, src, 8);
        s1_vshift(ctx->spill_xmm[m.reg & 15u], 2u << ((op2 & 3u) - 1u), op2 < 0xF0u, (op2 & 0xF0u) == 0xE0u, cnt);
        *rip_io = c->rip; return 0;
    }
    /* SSE2 packed integer compares (PCMPEQ/PCMPGT B/W/D) and move masks (PMOVMSKB/MOVMSKPS/PD). */
    if (op16 && !f2 && !f3 && ((op2 >= 0x74u && op2 <= 0x76u) || (op2 >= 0x64u && op2 <= 0x66u))) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t src[16], *dst = ctx->spill_xmm[m.reg & 15u];
        s1_xrd(ctx, &m, c->rip, src, 16);
        unsigned u = 1u << (op2 & 3u), b = u * 8u, n = 16u / u; int is_eq = (op2 >= 0x74u);
        for (unsigned i = 0; i < n; ++i) {
            uint64_t a = s1_vget(dst, i, u), bv = s1_vget(src, i, u);
            int hit = is_eq ? (a == bv) : ((int64_t)s1_sxt(a, b) > (int64_t)s1_sxt(bv, b));
            s1_vset(dst, i, u, hit ? ~0ULL : 0ULL);
        }
        *rip_io = c->rip; return 0;
    }
    if (!f2 && !f3 && ((op16 && op2 == 0xD7u) || op2 == 0x50u)) {
        s1_dec_rm(c, ctx, rex, seg, &m); if (m.is_mem) return -1;
        const uint8_t *src = ctx->spill_xmm[m.rm & 15u];
        unsigned u = (op2 == 0xD7u) ? 1u : (op16 ? 8u : 4u); uint32_t mask = 0;
        for (unsigned i = 0; i < 16u / u; ++i) if (src[i * u + u - 1u] & 0x80u) mask |= 1u << i;
        s1_sr(ctx, m.reg, 32u, has_rex, mask); *rip_io = c->rip; return 0;
    }
    /* SSE2 packed integer arithmetic, min/max, mul, pack, avg, sad. */
    if (op16 && !f2 && !f3 && (op2 == 0xD4u || (op2 >= 0xF8u && op2 <= 0xFEu) ||
        op2 == 0xD8u || op2 == 0xD9u || op2 == 0xDCu || op2 == 0xDDu ||
        op2 == 0xE8u || op2 == 0xE9u || op2 == 0xECu || op2 == 0xEDu ||
        op2 == 0xDAu || op2 == 0xDEu || op2 == 0xEAu || op2 == 0xEEu ||
        op2 == 0xD5u || op2 == 0xE4u || op2 == 0xE5u || op2 == 0xF4u || op2 == 0xF5u ||
        op2 == 0x63u || op2 == 0x67u || op2 == 0x6Bu || op2 == 0xE0u || op2 == 0xE3u || op2 == 0xF6u)) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t a[16], b[16], r[16] = {0}, xr = m.reg & 15u;
        memcpy(a, ctx->spill_xmm[xr], 16); s1_xrd(ctx, &m, c->rip, b, 16);
        if (op2 == 0x63u || op2 == 0x67u || op2 == 0x6Bu) {
            unsigned du = (op2 == 0x6Bu) ? 2u : 1u, su = du * 2u, half = 8u / du;
            int64_t lo = (op2 == 0x67u) ? 0 : (du == 1u ? -128 : -32768);
            int64_t hi = (op2 == 0x67u) ? 255 : (du == 1u ? 127 : 32767);
            for (unsigned i = 0; i < 16u / du; ++i) {
                int64_t sv = (int64_t)s1_sxt(s1_vget(i < half ? a : b, i % half, su), su * 8u);
                if (sv < lo) sv = lo; else if (sv > hi) sv = hi;
                s1_vset(r, i, du, (uint64_t)sv);
            }
        } else if (op2 == 0xF4u) {
            for (unsigned i = 0; i < 2u; ++i) s1_vset(r, i, 8u, s1_vget(a, 2u * i, 4u) * s1_vget(b, 2u * i, 4u));
        } else if (op2 == 0xF5u) {
            for (unsigned i = 0; i < 4u; ++i) {
                int32_t s0 = (int16_t)s1_vget(a, 2u * i, 2u) * (int16_t)s1_vget(b, 2u * i, 2u);
                int32_t s1 = (int16_t)s1_vget(a, 2u * i + 1u, 2u) * (int16_t)s1_vget(b, 2u * i + 1u, 2u);
                s1_vset(r, i, 4u, (uint32_t)s0 + (uint32_t)s1);
            }
        } else if (op2 == 0xF6u) {
            for (unsigned h = 0; h < 2u; ++h) {
                uint64_t sum = 0;
                for (unsigned i = 0; i < 8u; ++i) { int d = (int)a[h*8u+i] - (int)b[h*8u+i]; sum += (uint64_t)(d < 0 ? -d : d); }
                s1_vset(r, h, 8u, sum);
            }
        } else {
            unsigned u = (op2 == 0xD4u || op2 == 0xFBu) ? 8u
                       : (op2 == 0xFAu || op2 == 0xFEu) ? 4u
                       : (op2 == 0xD5u || op2 == 0xD9u || op2 == 0xDDu || op2 == 0xE3u || op2 == 0xE4u ||
                          op2 == 0xE5u || op2 == 0xE9u || op2 == 0xEAu || op2 == 0xEDu || op2 == 0xEEu ||
                          op2 == 0xF9u || op2 == 0xFDu) ? 2u : 1u;
            unsigned bits_u = u * 8u; uint64_t msk = s1_msk(bits_u);
            int64_t slo = -(int64_t)(1ULL << (bits_u - 1u)), shi = (int64_t)((1ULL << (bits_u - 1u)) - 1ULL);
            for (unsigned i = 0; i < 16u / u; ++i) {
                uint64_t av = s1_vget(a, i, u), bv = s1_vget(b, i, u), rv = 0;
                int64_t sa = (int64_t)s1_sxt(av, bits_u), sb = (int64_t)s1_sxt(bv, bits_u);
                if (op2 == 0xD4u || (op2 >= 0xFCu && op2 <= 0xFEu)) rv = av + bv;
                else if (op2 >= 0xF8u && op2 <= 0xFBu) rv = av - bv;
                else if (op2 == 0xDCu || op2 == 0xDDu) rv = (av + bv > msk) ? msk : (av + bv);
                else if (op2 == 0xD8u || op2 == 0xD9u) rv = (av < bv) ? 0ULL : (av - bv);
                else if (op2 == 0xECu || op2 == 0xEDu) { int64_t t = sa + sb; rv = (uint64_t)(t < slo ? slo : t > shi ? shi : t); }
                else if (op2 == 0xE8u || op2 == 0xE9u) { int64_t t = sa - sb; rv = (uint64_t)(t < slo ? slo : t > shi ? shi : t); }
                else if (op2 == 0xDAu) rv = av < bv ? av : bv;
                else if (op2 == 0xDEu) rv = av > bv ? av : bv;
                else if (op2 == 0xEAu) rv = (uint64_t)(sa < sb ? sa : sb);
                else if (op2 == 0xEEu) rv = (uint64_t)(sa > sb ? sa : sb);
                else if (op2 == 0xD5u) rv = (uint64_t)(sa * sb);
                else if (op2 == 0xE5u) rv = (uint64_t)((uint32_t)(sa * sb) >> 16);
                else if (op2 == 0xE4u) rv = (av * bv) >> 16;
                else rv = (av + bv + 1ULL) >> 1; /* PAVGB/PAVGW */
                s1_vset(r, i, u, rv);
            }
        }
        memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
    }
    /* SSE / SSE2 operations. */
    if (op2 == 0x10u || op2 == 0x11u || op2 == 0x28u || op2 == 0x29u || op2 == 0x6Fu || op2 == 0x7Fu ||
        op2 == 0x2Bu || (op16 && op2 == 0xE7u) || (f2 && op2 == 0xF0u)) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        size_t sz = (op2 <= 0x11u && f3) ? 4u : (op2 <= 0x11u && f2) ? 8u : 16u;
        if (op2 == 0x10u || op2 == 0x28u || op2 == 0x6Fu || op2 == 0xF0u) {
            uint8_t tmp[16]; s1_xrd(ctx, &m, c->rip, tmp, sz);
            memcpy(ctx->spill_xmm[xr], tmp, sz);
            if (m.is_mem && sz < 16u) memset(ctx->spill_xmm[xr] + sz, 0, 16u - sz);
        } else s1_xwr(ctx, &m, c->rip, ctx->spill_xmm[xr], sz);
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0xC3u && !op16 && !f2 && !f3) {
        s1_dec_rm(c, ctx, rex, seg, &m); unsigned wb = (rex & 8u) ? 64u : 32u;
        s1_wr_rm(ctx, &m, c->rip, wb, has_rex, s1_gr(ctx, m.reg, wb, has_rex));
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x6Eu || op2 == 0x7Eu || op2 == 0xD6u) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (f3 && op2 == 0x7Eu) { uint64_t lo; s1_xrd(ctx, &m, c->rip, &lo, 8); memcpy(ctx->spill_xmm[xr], &lo, 8); memset(ctx->spill_xmm[xr] + 8, 0, 8); }
        else if (op16 && op2 == 0xD6u) s1_xwr(ctx, &m, c->rip, ctx->spill_xmm[xr], 8);
        else if (op2 == 0x6Eu) {
            unsigned wb = (rex & 8u) ? 64u : 32u; uint64_t v = s1_rd_rm(ctx, &m, c->rip, wb, has_rex);
            memset(ctx->spill_xmm[xr], 0, 16); memcpy(ctx->spill_xmm[xr], &v, wb / 8u);
        } else {
            unsigned wb = (rex & 8u) ? 64u : 32u; uint64_t v = 0;
            memcpy(&v, ctx->spill_xmm[xr], wb / 8u); s1_wr_rm(ctx, &m, c->rip, wb, has_rex, v);
        }
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x54u || op2 == 0x55u || op2 == 0x56u || op2 == 0x57u ||
        op2 == 0xDBu || op2 == 0xDFu || op2 == 0xEBu || op2 == 0xEFu) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u, src[16]; s1_xrd(ctx, &m, c->rip, src, 16);
        for (int i = 0; i < 16; ++i) {
            uint8_t a = ctx->spill_xmm[xr][i], b = src[i];
            ctx->spill_xmm[xr][i] = (op2 == 0x54u || op2 == 0xDBu) ? (uint8_t)(a & b) :
                (op2 == 0x55u || op2 == 0xDFu) ? (uint8_t)((~a) & b) :
                (op2 == 0x56u || op2 == 0xEBu) ? (uint8_t)(a | b) : (uint8_t)(a ^ b);
        }
        *rip_io = c->rip; return 0;
    }
    if ((op2 == 0x2Au || op2 == 0x2Cu || op2 == 0x2Du) && (f3 || f2)) {
        s1_dec_rm(c, ctx, rex, seg, &m); unsigned wb = (rex & 8u) ? 64u : 32u; uint8_t xr = m.reg & 15u;
        if (op2 == 0x2Au) {
            int64_t iv = (int64_t)s1_sxt(s1_rd_rm(ctx, &m, c->rip, wb, has_rex), wb);
            if (f3) { float fv = (float)iv; memcpy(ctx->spill_xmm[xr], &fv, 4); }
            else    { double dv = (double)iv; memcpy(ctx->spill_xmm[xr], &dv, 8); }
        } else {
            double dv = 0;
            if (f3) { float fv = 0; s1_xrd(ctx, &m, c->rip, &fv, 4); dv = fv; }
            else    { s1_xrd(ctx, &m, c->rip, &dv, 8); }
            int64_t iv;
            if (wb == 32u) iv = s1_ftoi32(op2 == 0x2Cu ? dv : s1_fround(dv, 4, ctx->mxcsr), 1);
            else if (dv != dv || dv >= 9223372036854775808.0 || dv < -9223372036854775808.0) iv = INT64_MIN;
            else iv = (int64_t)s1_fround(dv, op2 == 0x2Cu ? 3u : 4u, ctx->mxcsr);
            s1_sr(ctx, m.reg, wb, has_rex, (uint64_t)iv);
        }
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x2Eu || op2 == 0x2Fu) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u; double a = 0, b = 0;
        if (op16) { memcpy(&a, ctx->spill_xmm[xr], 8); s1_xrd(ctx, &m, c->rip, &b, 8); }
        else { float fa = 0, fb = 0; memcpy(&fa, ctx->spill_xmm[xr], 4); s1_xrd(ctx, &m, c->rip, &fb, 4); a = fa; b = fb; }
        uint32_t f = (s1_gf(ctx) & S1_DF) | S1_FX;
        if (a != a || b != b) f |= S1_ZF | S1_PF | S1_CF; else if (a < b) f |= S1_CF; else if (a == b) f |= S1_ZF;
        s1_sf(ctx, f); *rip_io = c->rip; return 0;
    }
    if (op2 == 0x5Au) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (f3)      { float f = 0; s1_xrd(ctx, &m, c->rip, &f, 4); double d = f; memcpy(ctx->spill_xmm[xr], &d, 8); }
        else if (f2) { double d = 0; s1_xrd(ctx, &m, c->rip, &d, 8); float f = (float)d; memcpy(ctx->spill_xmm[xr], &f, 4); }
        else if (op16) { double d[2]; s1_xrd(ctx, &m, c->rip, d, 16); float f[4] = {(float)d[0], (float)d[1], 0, 0}; memcpy(ctx->spill_xmm[xr], f, 16); }
        else { float f[2]; s1_xrd(ctx, &m, c->rip, f, 8); double d[2] = {f[0], f[1]}; memcpy(ctx->spill_xmm[xr], d, 16); }
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x5Bu || op2 == 0xE6u) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (op2 == 0x5Bu && !op16 && !f2 && !f3) {
            int32_t iv[4]; float fv[4]; s1_xrd(ctx, &m, c->rip, iv, 16);
            for (int i = 0; i < 4; ++i) fv[i] = (float)iv[i];
            memcpy(ctx->spill_xmm[xr], fv, 16);
        } else if (op2 == 0x5Bu && (op16 || f3)) {
            float fv[4]; int32_t iv[4]; s1_xrd(ctx, &m, c->rip, fv, 16);
            for (int i = 0; i < 4; ++i) iv[i] = s1_ftoi32(f3 ? fv[i] : s1_fround(fv[i], 4u, ctx->mxcsr), 1);
            memcpy(ctx->spill_xmm[xr], iv, 16);
        } else if (op2 == 0xE6u && f3) {
            int32_t iv[2]; double dv[2]; s1_xrd(ctx, &m, c->rip, iv, 8);
            dv[0] = (double)iv[0]; dv[1] = (double)iv[1]; memcpy(ctx->spill_xmm[xr], dv, 16);
        } else if (op2 == 0xE6u && (op16 || f2)) {
            double dv[2]; int32_t iv[4] = {0, 0, 0, 0}; s1_xrd(ctx, &m, c->rip, dv, 16);
            iv[0] = s1_ftoi32(dv[0], op16); iv[1] = s1_ftoi32(dv[1], op16); memcpy(ctx->spill_xmm[xr], iv, 16);
        } else return -1;
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x51u || op2 == 0x52u || op2 == 0x53u || op2 == 0x58u || op2 == 0x59u ||
        op2 == 0x5Cu || op2 == 0x5Du || op2 == 0x5Eu || op2 == 0x5Fu) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (f3 || (!f2 && !op16)) {
            int ln = f3 ? 1 : 4; float a[4], b[4];
            memcpy(a, ctx->spill_xmm[xr], (size_t)ln * 4u); s1_xrd(ctx, &m, c->rip, b, (size_t)ln * 4u);
            for (int i = 0; i < ln; ++i)
                a[i] = op2==0x51u ? s1_sqrtf(b[i]) : op2==0x52u ? s1_rsqrtf(b[i]) :
                       op2==0x53u ? (1.0f / b[i]) : op2==0x58u ? a[i]+b[i] : op2==0x59u ? a[i]*b[i] :
                       op2==0x5Cu ? a[i]-b[i] : op2==0x5Du ? (a[i]<b[i]?a[i]:b[i]) :
                       op2==0x5Eu ? a[i]/b[i] : (a[i]>b[i]?a[i]:b[i]);
            memcpy(ctx->spill_xmm[xr], a, (size_t)ln * 4u);
        } else if (op2 != 0x52u && op2 != 0x53u) {
            int ln = f2 ? 1 : 2; double a[2], b[2];
            memcpy(a, ctx->spill_xmm[xr], (size_t)ln * 8u); s1_xrd(ctx, &m, c->rip, b, (size_t)ln * 8u);
            for (int i = 0; i < ln; ++i)
                a[i] = op2==0x51u ? s1_sqrtd(b[i]) : op2==0x58u ? a[i]+b[i] : op2==0x59u ? a[i]*b[i] :
                       op2==0x5Cu ? a[i]-b[i] : op2==0x5Du ? (a[i]<b[i]?a[i]:b[i]) :
                       op2==0x5Eu ? a[i]/b[i] : (a[i]>b[i]?a[i]:b[i]);
            memcpy(ctx->spill_xmm[xr], a, (size_t)ln * 8u);
        } else return -1;
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0xC2u) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t imm = c_u8(c), xr = m.reg & 15u;
        if (op16 && !f2 && !f3) {
            uint8_t src[16]; s1_xrd(ctx, &m, c->rip, src, 16);
            *nt_out = w62_packed_fp(ctx, 0xc20000u | ((unsigned)imm << 8) | xr, src);
            if (*nt_out) return 1;
        } else if (f3 || (!f2 && !op16)) {
            int ln = f3 ? 1 : 4; float a[4], b[4]; uint32_t r[4];
            memcpy(a, ctx->spill_xmm[xr], (size_t)ln * 4u); s1_xrd(ctx, &m, c->rip, b, (size_t)ln * 4u);
            for (int i = 0; i < ln; ++i) r[i] = s1_fcmp(a[i], b[i], imm) ? 0xffffffffu : 0u;
            memcpy(ctx->spill_xmm[xr], r, (size_t)ln * 4u);
        } else {
            int ln = f2 ? 1 : 2; double a[2], b[2]; uint64_t r[2];
            memcpy(a, ctx->spill_xmm[xr], (size_t)ln * 8u); s1_xrd(ctx, &m, c->rip, b, (size_t)ln * 8u);
            for (int i = 0; i < ln; ++i) r[i] = s1_fcmp(a[i], b[i], imm) ? ~0ULL : 0ULL;
            memcpy(ctx->spill_xmm[xr], r, (size_t)ln * 8u);
        }
        *rip_io = c->rip; return 0;
    }
    if ((op2 == 0x7Cu || op2 == 0x7Du) && (op16 || f2)) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (f2) {
            float a[4], b[4], r[4]; memcpy(a, ctx->spill_xmm[xr], 16);
            s1_xrd(ctx, &m, c->rip, b, 16);
            int sub = (op2 == 0x7Du);
            r[0]=sub?a[0]-a[1]:a[0]+a[1]; r[1]=sub?a[2]-a[3]:a[2]+a[3];
            r[2]=sub?b[0]-b[1]:b[0]+b[1]; r[3]=sub?b[2]-b[3]:b[2]+b[3];
            memcpy(ctx->spill_xmm[xr], r, 16);
        } else {
            double a[2], b[2], r[2]; memcpy(a, ctx->spill_xmm[xr], 16);
            s1_xrd(ctx, &m, c->rip, b, 16);
            r[0] = (op2 == 0x7Du) ? a[0]-a[1] : a[0]+a[1]; r[1] = (op2 == 0x7Du) ? b[0]-b[1] : b[0]+b[1];
            memcpy(ctx->spill_xmm[xr], r, 16);
        }
        *rip_io = c->rip; return 0;
    }
    /* SSE3 ADDSUBPS (F2 0F D0) / ADDSUBPD (66 0F D0). */
    if (op2 == 0xD0u && (f2 != op16) && !f3) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        if (f2) {
            uint8_t src[16]; s1_xrd(ctx, &m, c->rip, src, 16);
            *nt_out = w62_packed_fp(ctx, 0xd00000u | xr, src);
            if (*nt_out) return 1;
        } else {
            double a[2], b[2], r[2]; memcpy(a, ctx->spill_xmm[xr], 16);
            s1_xrd(ctx, &m, c->rip, b, 16);
            r[0] = a[0] - b[0]; r[1] = a[1] + b[1];
            memcpy(ctx->spill_xmm[xr], r, 16);
        }
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x12u || op2 == 0x13u || op2 == 0x16u || op2 == 0x17u) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u, tmp[16];
        if (op2 == 0x12u && f2) {
            s1_xrd(ctx, &m, c->rip, tmp, 8); memcpy(ctx->spill_xmm[xr], tmp, 8); memcpy(ctx->spill_xmm[xr]+8, tmp, 8);
        } else if ((op2 == 0x12u || op2 == 0x16u) && f3) {
            uint32_t s[4], r[4]; s1_xrd(ctx, &m, c->rip, s, 16); int o = (op2 == 0x16u);
            r[0]=r[1]=s[o]; r[2]=r[3]=s[2+o]; memcpy(ctx->spill_xmm[xr], r, 16);
        } else if (op2 == 0x12u) {
            if (m.is_mem) { uint64_t v = s1_load_scalar(s1_ea(&m, c->rip), 8u); memcpy(tmp, &v, 8); }
            else memcpy(tmp, ctx->spill_xmm[m.rm&15u]+8, 8);
            memcpy(ctx->spill_xmm[xr], tmp, 8);
        } else if (op2 == 0x13u) s1_xwr(ctx, &m, c->rip, ctx->spill_xmm[xr], 8);
        else if (op2 == 0x16u) {
            if (m.is_mem) { uint64_t v = s1_load_scalar(s1_ea(&m, c->rip), 8u); memcpy(tmp, &v, 8); }
            else memcpy(tmp, ctx->spill_xmm[m.rm&15u], 8);
            memcpy(ctx->spill_xmm[xr]+8, tmp, 8);
        } else s1_xwr(ctx, &m, c->rip, ctx->spill_xmm[xr]+8, 8);
        *rip_io = c->rip; return 0;
    }
    if (op2 == 0x70u || op2 == 0xC6u) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t imm = c_u8(c), xr = m.reg & 15u;
        uint8_t a[16], b[16], r[16]; memcpy(a, ctx->spill_xmm[xr], 16); s1_xrd(ctx, &m, c->rip, b, 16);
        if (op2 == 0x70u && op16) {
            for (unsigned i = 0; i < 4u; ++i) s1_vset(r, i, 4u, s1_vget(b, (imm >> (2u * i)) & 3u, 4u));
        } else if (op2 == 0x70u && (f2 || f3)) {
            memcpy(r, b, 16); unsigned base = f3 ? 4u : 0u;
            for (unsigned i = 0; i < 4u; ++i) s1_vset(r, base + i, 2u, s1_vget(b, base + ((imm >> (2u * i)) & 3u), 2u));
        } else if (op2 == 0xC6u && !op16 && !f2 && !f3) {
            s1_vset(r,0,4u,s1_vget(a,imm&3u,4u)); s1_vset(r,1,4u,s1_vget(a,(imm>>2)&3u,4u));
            s1_vset(r,2,4u,s1_vget(b,(imm>>4)&3u,4u)); s1_vset(r,3,4u,s1_vget(b,(imm>>6)&3u,4u));
        } else if (op2 == 0xC6u && op16 && !f2 && !f3) {
            s1_vset(r,0,8u,s1_vget(a,imm&1u,8u)); s1_vset(r,1,8u,s1_vget(b,(imm>>1)&1u,8u));
        } else return -1;
        memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
    }
    if (op16 && !f2 && !f3 && (op2 == 0xC4u || op2 == 0xC5u)) {
        s1_dec_rm(c, ctx, rex, seg, &m); uint8_t imm = c_u8(c);
        if (op2 == 0xC4u) {
            uint16_t v = (uint16_t)s1_rd_rm(ctx, &m, c->rip, m.is_mem ? 16u : 32u, has_rex);
            s1_vset(ctx->spill_xmm[m.reg & 15u], imm & 7u, 2u, v);
        } else {
            if (m.is_mem) return -1;
            s1_sr(ctx, m.reg, 32u, has_rex, s1_vget(ctx->spill_xmm[m.rm & 15u], imm & 7u, 2u));
        }
        *rip_io = c->rip; return 0;
    }
    /* SSE4.2 CRC32 (F2 [66] 0F 38 F0/F1) */
    if (op2 == 0x38u && f2 && !f3) {
        uint8_t op3 = c_u8(c);
        if (op3 == 0xF0u || op3 == 0xF1u) {
            s1_dec_rm(c, ctx, rex, seg, &m);
            unsigned sbits = (op3 == 0xF0u) ? 8u : (rex & 8u) ? 64u : op16 ? 16u : 32u;
            unsigned nbytes = sbits / 8u;
            uint64_t val = 0;
            if (m.is_mem) {
                if (!s1_operand(t, s1_ea(&m, c->rip), &val, nbytes, false)) return s1_access_fault(nt_out);
            } else {
                val = s1_gr(ctx, m.rm, sbits, has_rex);
            }
            uint32_t crc = (uint32_t)ctx->spill_gpr[m.reg & 15u];
            for (unsigned i = 0; i < nbytes; ++i) {
                crc ^= (uint32_t)((val >> (i * 8u)) & 0xFFu);
                for (unsigned bi = 0; bi < 8u; ++bi)
                    crc = (crc >> 1) ^ ((crc & 1u) ? 0x82F63B78u : 0u);
            }
            ctx->spill_gpr[m.reg & 15u] = (uint64_t)crc;
            *rip_io = c->rip; return 0;
        }
        return -1;
    }
    /* SSSE3 / SSE4.1 / SSE4.2 (0F 38 / 0F 3A) */
    if (op2 == 0x38u && op16 && !f2 && !f3) {
        uint8_t op3 = c_u8(c); s1_dec_rm(c, ctx, rex, seg, &m); uint8_t xr = m.reg & 15u;
        uint8_t a[16], b[16] = {0}, r[16] = {0}; memcpy(a, ctx->spill_xmm[xr], 16);
        if ((op3 >= 0x20u && op3 <= 0x25u) || (op3 >= 0x30u && op3 <= 0x35u)) {
            static const uint8_t su[6] = {1,1,1,2,2,4}, du[6] = {2,4,8,4,8,8};
            unsigned k = op3 & 7u, n = 16u / du[k];
            s1_xrd(ctx, &m, c->rip, b, (size_t)n * su[k]);
            for (unsigned i = 0; i < n; ++i) {
                uint64_t v = s1_vget(b, i, su[k]);
                if (op3 < 0x30u) v = s1_sxt(v, su[k] * 8u);
                s1_vset(r, i, du[k], v);
            }
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        s1_xrd(ctx, &m, c->rip, b, 16);
        if (op3 == 0x00u) {
            for (int i = 0; i < 16; ++i) r[i] = (b[i] & 0x80u) ? 0u : a[b[i] & 15u];
        } else if (op3 == 0x01u || op3 == 0x03u || op3 == 0x05u || op3 == 0x07u) {
            /* PHADDW / PHADDSW / PHSUBW / PHSUBSW */
            int sub = (op3 >= 0x05u), sat = (op3 == 0x03u || op3 == 0x07u);
            for (unsigned i = 0; i < 8u; ++i) {
                const uint8_t *s = (i < 4u) ? a : b; unsigned k = (i & 3u) * 2u;
                int32_t x = (int16_t)s1_vget(s, k, 2u), y = (int16_t)s1_vget(s, k + 1u, 2u);
                int32_t v = sub ? (x - y) : (x + y);
                if (sat) v = v < -32768 ? -32768 : v > 32767 ? 32767 : v;
                s1_vset(r, i, 2u, (uint16_t)v);
            }
        } else if (op3 == 0x02u || op3 == 0x06u) {
            /* PHADDD / PHSUBD */
            int sub = (op3 == 0x06u);
            for (unsigned i = 0; i < 4u; ++i) {
                const uint8_t *s = (i < 2u) ? a : b; unsigned k = (i & 1u) * 2u;
                uint32_t x = (uint32_t)s1_vget(s, k, 4u), y = (uint32_t)s1_vget(s, k + 1u, 4u);
                s1_vset(r, i, 4u, sub ? (x - y) : (x + y));
            }
        } else if (op3 == 0x04u) {
            /* PMADDUBSW: unsigned bytes in dst (a) * signed bytes in src (b), signed-sat i16 */
            for (unsigned i = 0; i < 8u; ++i) {
                int32_t s = (int32_t)a[2u * i] * (int32_t)(int8_t)b[2u * i] +
                            (int32_t)a[2u * i + 1u] * (int32_t)(int8_t)b[2u * i + 1u];
                s = s < -32768 ? -32768 : s > 32767 ? 32767 : s;
                s1_vset(r, i, 2u, (uint16_t)(int16_t)s);
            }
        } else if (op3 >= 0x08u && op3 <= 0x0Au) {
            /* PSIGNB / PSIGNW / PSIGND */
            unsigned u = 1u << (op3 - 0x08u), bu = u * 8u;
            for (unsigned i = 0; i < 16u / u; ++i) {
                int64_t sa = (int64_t)s1_sxt(s1_vget(a, i, u), bu);
                int64_t sb = (int64_t)s1_sxt(s1_vget(b, i, u), bu);
                uint64_t rv = sb < 0 ? (uint64_t)(-sa) : sb == 0 ? 0ULL : (uint64_t)sa;
                s1_vset(r, i, u, rv);
            }
        } else if (op3 == 0x0Bu) {
            /* PMULHRSW */
            for (unsigned i = 0; i < 8u; ++i) {
                int32_t p = (int32_t)(int16_t)s1_vget(a, i, 2u) * (int32_t)(int16_t)s1_vget(b, i, 2u);
                s1_vset(r, i, 2u, (uint16_t)((p + 0x4000) >> 15));
            }
        } else if (op3 == 0x10u || op3 == 0x14u || op3 == 0x15u) {
            /* PBLENDVB (10) / BLENDVPS (14) / BLENDVPD (15) using sign bit of XMM0 */
            unsigned u = (op3 == 0x10u) ? 1u : (op3 == 0x14u) ? 4u : 8u;
            const uint8_t *msk = ctx->spill_xmm[0];
            for (unsigned i = 0; i < 16u / u; ++i) {
                const uint8_t *src = (msk[i * u + u - 1u] & 0x80u) ? b : a;
                memcpy(r + i * u, src + i * u, u);
            }
        } else if (op3 == 0x17u) {
            uint8_t z = 0, cf = 0;
            for (int i = 0; i < 16; ++i) { z |= (uint8_t)(a[i] & b[i]); cf |= (uint8_t)((~a[i]) & b[i]); }
            uint32_t f = (s1_gf(ctx) & S1_DF) | S1_FX | (!z ? S1_ZF : 0u) | (!cf ? S1_CF : 0u);
            s1_sf(ctx, f); *rip_io = c->rip; return 0;
        } else if (op3 >= 0x1Cu && op3 <= 0x1Eu) {
            unsigned u = 1u << (op3 - 0x1Cu);
            for (unsigned i = 0; i < 16u / u; ++i) {
                int64_t sv = (int64_t)s1_sxt(s1_vget(b, i, u), u * 8u);
                s1_vset(r, i, u, (uint64_t)(sv < 0 ? -sv : sv));
            }
        } else if (op3 == 0x28u) {
            /* PMULDQ: signed i32 lanes 0,2 -> i64 lanes 0,1 */
            int64_t p0 = (int64_t)(int32_t)s1_vget(a, 0, 4u) * (int64_t)(int32_t)s1_vget(b, 0, 4u);
            int64_t p1 = (int64_t)(int32_t)s1_vget(a, 2, 4u) * (int64_t)(int32_t)s1_vget(b, 2, 4u);
            s1_vset(r, 0, 8u, (uint64_t)p0); s1_vset(r, 1, 8u, (uint64_t)p1);
        } else if (op3 == 0x2Au) {
            /* MOVNTDQA: 16B load from memory */
            if (!m.is_mem) return -1;
            memcpy(r, b, 16);
        } else if (op3 == 0x2Bu) {
            /* PACKUSDW: signed i32 -> unsigned saturated u16 */
            for (unsigned i = 0; i < 8u; ++i) {
                int32_t v = (int32_t)s1_vget(i < 4u ? a : b, i & 3u, 4u);
                uint16_t sv = v < 0 ? 0u : (v > 65535 ? 65535u : (uint16_t)v);
                s1_vset(r, i, 2u, sv);
            }
        } else if (op3 == 0x29u || op3 == 0x37u) {
            for (unsigned i = 0; i < 2u; ++i) {
                uint64_t av = s1_vget(a, i, 8u), bv = s1_vget(b, i, 8u);
                int hit = (op3 == 0x29u) ? (av == bv) : ((int64_t)av > (int64_t)bv);
                s1_vset(r, i, 8u, hit ? ~0ULL : 0ULL);
            }
        } else if (op3 == 0x40u) {
            for (unsigned i = 0; i < 4u; ++i) s1_vset(r, i, 4u, (uint32_t)(s1_vget(a, i, 4u) * s1_vget(b, i, 4u)));
        } else if (op3 == 0x41u) {
            /* PHMINPOSUW: min u16 value in lane 0, index in lane 1, upper lanes zero */
            uint16_t mv = (uint16_t)s1_vget(b, 0, 2u), mi = 0u;
            for (unsigned i = 1; i < 8u; ++i) {
                uint16_t v = (uint16_t)s1_vget(b, i, 2u);
                if (v < mv) { mv = v; mi = (uint16_t)i; }
            }
            memset(r, 0, 16); s1_vset(r, 0, 2u, mv); s1_vset(r, 1, 2u, mi);
        } else if (op3 >= 0x38u && op3 <= 0x3Fu) {
            unsigned k = op3 & 3u, u = (k == 0u) ? 1u : (k == 2u) ? 2u : 4u;
            int is_max = (op3 >= 0x3Cu), is_sig = (k < 2u);
            for (unsigned i = 0; i < 16u / u; ++i) {
                uint64_t av = s1_vget(a, i, u), bv = s1_vget(b, i, u);
                int pick_a = is_sig ? ((int64_t)s1_sxt(av, u*8u) > (int64_t)s1_sxt(bv, u*8u)) : (av > bv);
                s1_vset(r, i, u, (pick_a == is_max) ? av : bv);
            }
        } else return -1;
        memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
    }
    if (op2 == 0x3Au && op16 && !f2 && !f3) {
        uint8_t op3 = c_u8(c); s1_dec_rm(c, ctx, rex, seg, &m); uint8_t imm = c_u8(c), xr = m.reg & 15u;
        uint8_t a[16], b[16], r[16]; memcpy(a, ctx->spill_xmm[xr], 16);
        if (op3 == 0x0Fu) {
            s1_xrd(ctx, &m, c->rip, b, 16);
            uint8_t cat[32]; memcpy(cat, b, 16); memcpy(cat + 16, a, 16);
            for (unsigned i = 0; i < 16u; ++i) r[i] = (i + imm < 32u) ? cat[i + imm] : 0u;
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        if (op3 >= 0x0Cu && op3 <= 0x0Eu) {
            s1_xrd(ctx, &m, c->rip, b, 16);
            unsigned u = (op3 == 0x0Cu) ? 4u : (op3 == 0x0Du) ? 8u : 2u;
            for (unsigned i = 0; i < 16u / u; ++i) s1_vset(r, i, u, s1_vget(((imm >> i) & 1u) ? b : a, i, u));
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        if (op3 == 8) {
            uint8_t src[16]; s1_xrd(ctx, &m, c->rip, src, 16);
            *nt_out = w62_packed_fp(ctx, 0x080000u | ((unsigned)imm << 8) | xr, src);
            if (*nt_out) return 1;
            *rip_io = c->rip; return 0;
        }
        if (op3 >= 0x09u && op3 <= 0x0Bu) {
            int dbl = (op3 & 1u) != 0, sc = (op3 >= 0x0Au);
            if (!dbl) {
                float s[4]; memcpy(r, a, 16);
                s1_xrd(ctx, &m, c->rip, s, sc ? 4u : 16u);
                for (int i = 0; i < (sc ? 1 : 4); ++i) { float rv = (float)s1_fround(s[i], imm, ctx->mxcsr); memcpy(r + i * 4, &rv, 4); }
            } else {
                double s[2]; memcpy(r, a, 16);
                s1_xrd(ctx, &m, c->rip, s, sc ? 8u : 16u);
                for (int i = 0; i < (sc ? 1 : 2); ++i) { double rv = s1_fround(s[i], imm, ctx->mxcsr); memcpy(r + i * 8, &rv, 8); }
            }
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        if (op3 >= 0x14u && op3 <= 0x17u) {
            unsigned u = (op3 == 0x14u) ? 1u : (op3 == 0x15u) ? 2u : (op3 == 0x16u && (rex & 8u)) ? 8u : 4u;
            uint64_t v = s1_vget(a, imm & ((16u / u) - 1u), u);
            s1_wr_rm(ctx, &m, c->rip, m.is_mem ? u * 8u : (u == 8u ? 64u : 32u), has_rex, v);
            *rip_io = c->rip; return 0;
        }
        if (op3 == 0x20u || op3 == 0x22u) {
            unsigned u = (op3 == 0x20u) ? 1u : (rex & 8u) ? 8u : 4u;
            uint64_t v = s1_rd_rm(ctx, &m, c->rip, m.is_mem ? u * 8u : (u == 8u ? 64u : 32u), has_rex);
            s1_vset(ctx->spill_xmm[xr], imm & ((16u / u) - 1u), u, v); *rip_io = c->rip; return 0;
        }
        if (op3 == 0x21u) {
            /* INSERTPS xmm1, xmm2/m32, imm8 */
            uint32_t lane = 0;
            if (m.is_mem) {
                if (!s1_operand(t, s1_ea(&m, c->rip), &lane, 4, false)) return s1_access_fault(nt_out);
            } else {
                memcpy(&lane, ctx->spill_xmm[m.rm & 15u] + (((imm >> 6) & 3u) * 4u), 4);
            }
            memcpy(r, a, 16);
            memcpy(r + (((imm >> 4) & 3u) * 4u), &lane, 4);
            for (unsigned i = 0; i < 4u; ++i) if ((imm >> i) & 1u) memset(r + i * 4u, 0, 4);
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        if (op3 == 0x40u || op3 == 0x41u) {
            /* DPPS (40) / DPPD (41) */
            s1_xrd(ctx, &m, c->rip, b, 16);
            if (op3 == 0x40u) {
                float fa[4], fb[4], fr[4]; memcpy(fa, a, 16); memcpy(fb, b, 16);
                float t0 = (imm & 0x10u) ? (fa[0] * fb[0]) : 0.0f;
                float t1 = (imm & 0x20u) ? (fa[1] * fb[1]) : 0.0f;
                float t2 = (imm & 0x40u) ? (fa[2] * fb[2]) : 0.0f;
                float t3 = (imm & 0x80u) ? (fa[3] * fb[3]) : 0.0f;
                float sum = (t0 + t1) + (t2 + t3);
                for (unsigned i = 0; i < 4u; ++i) fr[i] = ((imm >> i) & 1u) ? sum : 0.0f;
                memcpy(ctx->spill_xmm[xr], fr, 16);
            } else {
                double da[2], db[2], dr[2]; memcpy(da, a, 16); memcpy(db, b, 16);
                double t0 = (imm & 0x10u) ? (da[0] * db[0]) : 0.0;
                double t1 = (imm & 0x20u) ? (da[1] * db[1]) : 0.0;
                double sum = t0 + t1;
                dr[0] = (imm & 0x01u) ? sum : 0.0;
                dr[1] = (imm & 0x02u) ? sum : 0.0;
                memcpy(ctx->spill_xmm[xr], dr, 16);
            }
            *rip_io = c->rip; return 0;
        }
        if (op3 == 0x44u) { /* PCLMULQDQ: carry-less 64x64 -> 128. */
            s1_xrd(ctx, &m, c->rip, b, 16);
            uint64_t x = s1_vget(a, imm & 1u, 8), y = s1_vget(b, (imm >> 4) & 1u, 8);
            __uint128_t product = 0;
            for (unsigned i = 0; i < 64; ++i)
                product ^= (__uint128_t)(x & (0ULL - ((y >> i) & 1u))) << i;
            memcpy(ctx->spill_xmm[xr], &product, 16); *rip_io = c->rip; return 0;
        }
        if (op3 == 0x42u) {
            /* MPSADBW */
            s1_xrd(ctx, &m, c->rip, b, 16);
            unsigned src_off = (imm & 3u) * 4u, dst_off = ((imm >> 2) & 1u) * 4u;
            for (unsigned k = 0; k < 8u; ++k) {
                uint32_t sum = 0;
                for (unsigned j = 0; j < 4u; ++j) {
                    int diff = (int)a[dst_off + k + j] - (int)b[src_off + j];
                    sum += (uint32_t)(diff < 0 ? -diff : diff);
                }
                s1_vset(r, k, 2u, (uint16_t)sum);
            }
            memcpy(ctx->spill_xmm[xr], r, 16); *rip_io = c->rip; return 0;
        }
        if (op3 >= 0x60u && op3 <= 0x63u) {
            /* SSE4.2 PCMPESTRM(60) / PCMPESTRI(61) / PCMPISTRM(62) / PCMPISTRI(63) */
            s1_xrd(ctx, &m, c->rip, b, 16);
            int is_exp = (op3 == 0x60u || op3 == 0x61u);
            int is_idx = (op3 == 0x61u || op3 == 0x63u);
            unsigned word = imm & 1u, sgn = (imm >> 1) & 1u;
            unsigned agg = (imm >> 2) & 3u, pol = (imm >> 4) & 3u, outsel = (imm >> 6) & 1u;
            unsigned nl = word ? 8u : 16u, la = nl, lb = nl;
            int zf = 0, sf = 0;
            if (is_exp) {
                int64_t sa = (rex & 8u) ? (int64_t)ctx->spill_gpr[0] : (int64_t)(int32_t)ctx->spill_gpr[0];
                int64_t sb = (rex & 8u) ? (int64_t)ctx->spill_gpr[2] : (int64_t)(int32_t)ctx->spill_gpr[2];
                uint64_t ma = sa < 0 ? (0ULL - (uint64_t)sa) : (uint64_t)sa;
                uint64_t mb = sb < 0 ? (0ULL - (uint64_t)sb) : (uint64_t)sb;
                la = ma < nl ? (unsigned)ma : nl;
                lb = mb < nl ? (unsigned)mb : nl;
                sf = ma < nl; zf = mb < nl;
            } else {
                for (unsigned i = 0; i < nl; ++i) {
                    uint16_t va = word ? (uint16_t)(a[2u * i] | ((uint16_t)a[2u * i + 1u] << 8)) : a[i];
                    if (!va) { la = i; sf = 1; break; }
                }
                for (unsigned i = 0; i < nl; ++i) {
                    uint16_t vb = word ? (uint16_t)(b[2u * i] | ((uint16_t)b[2u * i + 1u] << 8)) : b[i];
                    if (!vb) { lb = i; zf = 1; break; }
                }
            }
            int32_t ea[16], eb[16];
            for (unsigned i = 0; i < nl; ++i) {
                uint16_t va = word ? (uint16_t)(a[2u * i] | ((uint16_t)a[2u * i + 1u] << 8)) : a[i];
                uint16_t vb = word ? (uint16_t)(b[2u * i] | ((uint16_t)b[2u * i + 1u] << 8)) : b[i];
                ea[i] = sgn ? (word ? (int16_t)va : (int8_t)va) : (int32_t)va;
                eb[i] = sgn ? (word ? (int16_t)vb : (int8_t)vb) : (int32_t)vb;
            }
            uint32_t res1 = 0;
            if (agg == 0u) {
                for (unsigned j = 0; j < lb; ++j)
                    for (unsigned i = 0; i < la; ++i)
                        if (ea[i] == eb[j]) { res1 |= 1u << j; break; }
            } else if (agg == 1u) {
                for (unsigned j = 0; j < lb; ++j)
                    for (unsigned i = 0; i + 1u < la; i += 2u)
                        if (eb[j] >= ea[i] && eb[j] <= ea[i + 1u]) { res1 |= 1u << j; break; }
            } else if (agg == 2u) {
                for (unsigned i = 0; i < nl; ++i) {
                    int va_ok = i < la, vb_ok = i < lb;
                    if ((!va_ok && !vb_ok) || (va_ok && vb_ok && ea[i] == eb[i])) res1 |= 1u << i;
                }
            } else {
                for (unsigned j = 0; j < nl; ++j) {
                    int match = 1;
                    for (unsigned i = 0; i < la && j + i < nl; ++i)
                        if (j + i >= lb || ea[i] != eb[j + i]) { match = 0; break; }
                    if (match) res1 |= 1u << j;
                }
            }
            uint32_t full = (1u << nl) - 1u, res2 = res1;
            if (pol == 1u) {
                res2 = (~res1) & full;
            } else if (pol == 3u) {
                uint32_t valid_b = lb ? ((1u << lb) - 1u) : 0u;
                res2 = (res1 & ~valid_b) | ((~res1) & valid_b);
            }
            if (is_idx) {
                unsigned idx = nl;
                if (res2) idx = outsel ? (31u - (unsigned)__builtin_clz(res2)) : (unsigned)__builtin_ctz(res2);
                ctx->spill_gpr[1] = (uint64_t)idx;
            } else {
                memset(r, 0, 16);
                if (!outsel) {
                    r[0] = (uint8_t)(res2 & 0xFFu); r[1] = (uint8_t)((res2 >> 8) & 0xFFu);
                } else {
                    for (unsigned i = 0; i < nl; ++i) {
                        uint8_t fill = (res2 & (1u << i)) ? 0xFFu : 0x00u;
                        if (word) { r[2u * i] = fill; r[2u * i + 1u] = fill; }
                        else r[i] = fill;
                    }
                }
                memcpy(ctx->spill_xmm[0], r, 16);
            }
            uint32_t f = (s1_gf(ctx) & S1_DF) | S1_FX;
            if (res2 != 0u) f |= S1_CF;
            if (zf) f |= S1_ZF;
            if (sf) f |= S1_SF;
            if (res2 & 1u) f |= S1_OF;
            s1_sf(ctx, f);
            *rip_io = c->rip; return 0;
        }
        return -1;
    }
    return -1;
}

/* Bound each span by guest pages, address-size wrap and MOVS dependencies.
 * A failed chunk leaves the scalar path to identify the first failing element. */
static size_t s1_rep_span(uint64_t addr, unsigned el, bool back) {
    size_t off = addr & (W62_PAGE4K - 1u);
    if (off + el > W62_PAGE4K) return 0;
    return back ? off / el + 1u : (W62_PAGE4K - off) / el;
}
static size_t s1_rep_chunk(uint64_t dst, uint64_t si, uint64_t base, uint64_t value,
                           uint64_t left, unsigned el, bool back, bool movs) {
    uint8_t buf[W62_PAGE4K];
    size_t n = s1_rep_span(dst, el, back);
    if (n > left) n = (size_t)left;
    uint64_t src = base + si;
    if (movs) {
        size_t span = s1_rep_span(src, el, back);
        if (n > span) n = span;
        if (base && (span = s1_rep_span(si, el, back)) < n) n = span;
        /* In the destructive direction the next source can be a previous result. */
        uint64_t gap = back ? src - dst : dst - src;
        if (gap && gap < n * el) n = gap / el;
    }
    if (n < 2) return 0;
    size_t bytes = n * el, delta = back ? bytes - el : 0;
    if (movs) {
        if (!s1_copy_raw(src - delta, buf, bytes, false)) return 0;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
    } else if (el == 1) memset(buf, (int)(uint8_t)value, bytes);
    else {
        memcpy(buf, &value, el);
        for (size_t done = el; done < bytes; done *= 2)
            memcpy(buf + done, buf, done < bytes - done ? done : bytes - done);
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return s1_copy_raw(dst - delta, buf, bytes, true) ? n : 0;
}

#include "w10_i386_step.h"

static int w62_s1_step(struct w62_thread *t, uint64_t *rip_io, aotx_ntstatus_t *nt_out, const uint8_t *pc) {
    struct aotx_thread_context *ctx = &t->ctx;
    const uint32_t entry_flags = s1_gf(ctx);
    struct s1_cur c = {pc, *rip_io, t->fetch32};
    bool legacy=t->jit.i386;
    int op16 = 0, f2 = 0, f3 = 0, seg = 0, lock = 0, has_rex = 0;
    uint8_t rex = 0, op = 0;
    for (;;) {
        if (c.rip - *rip_io >= 15) return -1;
        op = c_u8(&c);
        if (op == 0x66u) op16 = 1; else if (op == 0xF2u) f2 = 1; else if (op == 0xF3u) f3 = 1;
        else if (op == 0x64u || op == 0x65u) seg = (seg & 0x100) | op;
        else if (op == 0x67u) seg |= 0x100;
        else if (op == 0xF0u) lock = 1;
        else if (op == 0x2Eu || op == 0x3Eu || op == 0x26u || op == 0x36u) {}
        else if (!legacy && (op & 0xF0u) == 0x40u) { has_rex = 1; rex = op; op = c_u8(&c); break; }
        else break;
    }
    unsigned bits = (rex & 8u) ? 64u : (op16 ? 16u : 32u);
    struct s1_modrm m;
    if (legacy) {
        seg|=0x200;
        if (op==0x82) op=0x80;
        int rc=i386_legacy(t,c,op,bits,seg,f2||f3,rip_io,nt_out);
        if (rc!=2) return rc;
    }
    /* Profiling must not fetch even one byte from the next guest page. */
    const uint64_t start_page = *rip_io >> 12;
    if (op == 0x0Fu) {
        uint8_t op2 = c_u8(&c);
        unsigned bkt;
        if (lock) {
            bkt = (op2 == 0xB0u || op2 == 0xB1u) ? 0x940u : (op2 == 0xC0u || op2 == 0xC1u) ? 0x941u : 0x943u;
        } else if ((op2 == 0x38u || op2 == 0x3Au) && ((c.rip >> 12) == start_page && c.rip - *rip_io < 15u)) {
            bkt = (op2 == 0x38u ? 0x500u : 0x600u) | c.p[0];
        } else if (op2 == 0xBAu && ((c.rip >> 12) == start_page && c.rip - *rip_io < 15u)) {
            bkt = 0x938u | ((c.p[0] >> 3) & 7u);
        } else {
            bkt = (f3 ? 0x400u : f2 ? 0x300u : op16 ? 0x200u : 0x100u) | op2;
        }
        s1_prof_hit(t, bkt);
        return w62_s1_step0f(t, &c, op2, rex, has_rex, op16, f2, f3, seg, lock, bits, rip_io, nt_out);
    }
    {
        unsigned bkt = op;
        if (lock) {
            bkt = 0x942u;
        } else if (f3 || f2) {
            bkt = 0x700u | op;
        } else if (op16 && !(rex & 8u)) {
            bkt = 0x800u | op;
        } else if ((c.rip >> 12) == start_page && c.rip - *rip_io < 15u) {
            unsigned sub = (c.p[0] >> 3) & 7u;
            if (op == 0xFFu) bkt = 0x900u | sub;
            else if (op == 0xF7u) bkt = 0x908u | sub;
            else if (op == 0xC1u) bkt = 0x910u | sub;
            else if (op == 0xD3u) bkt = 0x918u | sub;
            else if (op == 0xF6u) bkt = 0x920u | sub;
            else if (op == 0x80u) bkt = 0x928u | sub;
            else if (op == 0xC0u) bkt = 0x930u | sub;
        }
        s1_prof_hit(t, bkt);
    }
    /* ARM64X ntdll may select INT 2E instead of SYSCALL. Wine consumes
     * RAX/R10 and the PC of the following RET in dispatch_syscall(). */
    if (op == 0xCDu && !lock && c_u8(&c) == 0x2eu) {
        *rip_io = c.rip; *nt_out = AOTX_NTSTATUS_EMULATION_SYSCALL; return 1;
    }
    if (op == 0xCCu) { *nt_out = AOTX_NTSTATUS_BREAKPOINT; return 1; }
    if (op >= 0x90u && op <= 0x97u) {
        uint8_t r = (op - 0x90u) | ((rex & 1u) ? 8u : 0u);
        if (r) {
            uint64_t a = s1_gr(ctx, 0, bits, has_rex), b = s1_gr(ctx, r, bits, has_rex);
            s1_sr(ctx, 0, bits, has_rex, b); s1_sr(ctx, r, bits, has_rex, a);
        }
        *rip_io = c.rip; return 0;
    }
    if (op == 0x98u || op == 0x99u) {
        if (op == 0x98u) {
            if (rex & 8u) ctx->spill_gpr[0] = (uint64_t)(int64_t)(int32_t)ctx->spill_gpr[0];
            else if (op16) s1_sr(ctx, 0, 16u, has_rex, (uint64_t)(int64_t)(int8_t)ctx->spill_gpr[0]);
            else ctx->spill_gpr[0] = (uint32_t)(int32_t)(int16_t)ctx->spill_gpr[0];
        } else {
            if (rex & 8u) ctx->spill_gpr[2] = ((int64_t)ctx->spill_gpr[0] < 0) ? ~0ULL : 0ULL;
            else if (op16) s1_sr(ctx, 2, 16u, has_rex, ((int16_t)ctx->spill_gpr[0] < 0) ? 0xffffu : 0u);
            else ctx->spill_gpr[2] = ((int32_t)ctx->spill_gpr[0] < 0) ? 0xffffffffu : 0u;
        }
        *rip_io = c.rip; return 0;
    }
    if (op == 0x9Eu || op == 0x9Fu) {
        uint32_t msk = S1_SF | S1_ZF | S1_AF | S1_PF | S1_CF, fl = s1_gf(ctx);
        if (op == 0x9Fu) s1_sr(ctx, 4, 8u, 0, (fl & msk) | S1_FX);
        else s1_sf(ctx, (fl & ~msk) | ((uint32_t)s1_gr(ctx, 4, 8u, 0) & msk));
        *rip_io = c.rip; return 0;
    }
    if (op == 0x9Bu) { *rip_io = c.rip; return 0; } /* WAIT / FWAIT */
    if (op == 0xD9u || op == 0xDBu || op == 0xDDu || op == 0xDFu) {
        s1_dec_rm(&c, ctx, rex, seg, &m); unsigned sub = m.reg & 7u;
        if (m.is_mem && ((op == 0xD9u && (sub == 5u || sub == 7u)) || (op == 0xDDu && sub == 7u))) {
            uint16_t word = op == 0xD9u ? t->x87_cw : t->x87_sw;
            if (!s1_operand(t, s1_ea(&m, c.rip), &word, sizeof(word), sub == 7u)) return s1_access_fault(nt_out);
            if (sub == 5u) t->x87_cw = word;
        } else if (op == 0xDFu && !m.is_mem && sub == 4u && (m.rm & 7u) == 0u) {
            s1_sr(ctx, 0, 16u, 0, t->x87_sw);
        } else if (op == 0xDBu && !m.is_mem && sub == 4u && (m.rm & 7u) == 2u) {
            t->x87_sw &= (uint16_t)~0x80ffu; /* FNCLEX: B, ES, SF, exceptions */
        } else if (op == 0xDBu && !m.is_mem && sub == 4u && (m.rm & 7u) == 3u) {
            t->x87_cw = 0x037f; t->x87_sw = 0;
        } else return -1;
        *rip_io = c.rip; return 0;
    }
    if (op == 0x9Cu) { s1_push(ctx, s1_gf(ctx)); *rip_io = c.rip; return 0; }
    if (op == 0x9Du) { s1_sf(ctx, (uint32_t)s1_pop(ctx)); *rip_io = c.rip; return 0; }
    if (op == 0x86u || op == 0x87u) {
        unsigned wb = (op == 0x86u) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m);
        uint64_t b = s1_gr(ctx, m.reg, wb, has_rex);
        if (m.is_mem) {
            /* XCHG with memory operand always has implicit LOCK semantics on x86-64. */
            uint64_t old = 0; uint32_t nf = 0; int matched = 0;
            if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c.rip), wb, S1_RMW_XCHG, s1_gf(ctx), b, 0, &old, &nf, &matched))
                return s1_access_fault(nt_out);
            s1_sr(ctx, m.reg, wb, has_rex, old);
        } else {
            uint64_t a = s1_gr(ctx, m.rm, wb, has_rex);
            s1_sr(ctx, m.rm, wb, has_rex, b); s1_sr(ctx, m.reg, wb, has_rex, a);
        }
        *rip_io = c.rip; return 0;
    }
    if ((op >= 0xA4u && op <= 0xA7u) || (op >= 0xAAu && op <= 0xAFu)) {
        unsigned width = (op & 1u) ? bits : 8u, el = width / 8u;
        bool rep = f2 || f3, use_src = op <= 0xA7u || (op & ~1u) == 0xACu;
        bool lods = (op & ~1u) == 0xACu, cmp = (op & ~1u) == 0xA6u || (op & ~1u) == 0xAEu;
        uint64_t mask = legacy ? ((seg&0x100)?UINT16_MAX:UINT32_MAX) : (seg & 0x100) ? UINT32_MAX : UINT64_MAX;
        uint64_t base = (seg & 0xff) == 0x65 ? ctx->gs_base : (seg & 0xff) == 0x64 ? ctx->fs_base : 0;
        uint64_t *g = ctx->spill_gpr, left = rep ? (g[1] & mask) : 1;
        bool back = (s1_gf(ctx) & S1_DF) != 0;
        while (left) {
            uint64_t si = g[6] & mask, di = g[7] & mask;
            if (rep && !cmp && !lods && left > 1 && (!legacy || (mask==UINT32_MAX && !base))) {
                size_t n = s1_rep_chunk(di, si, base, g[0], left, el, back, use_src);
                if (n) {
                    uint64_t delta = back ? 0ULL - n * el : n * el;
                    if (use_src) g[6] = (si + delta) & mask;
                    g[7] = (di + delta) & mask;
                    g[1] = (left -= n);
                    continue;
                }
            }
            uint64_t lhs = g[0], rhs = 0;
            if (use_src && !s1_operand(t, legacy?(uint32_t)(base+si):base+si, &lhs, el, false)) return s1_access_fault(nt_out);
            if (cmp) {
                if (!s1_operand(t, di, &rhs, el, false)) return s1_access_fault(nt_out);
                (void)s1_addsub(ctx, lhs, rhs, 0, 1, width, 0);
            } else if (lods) {
                s1_sr(ctx, 0, width, 1, lhs);
            } else if (!s1_operand(t, di, &lhs, el, true)) return s1_access_fault(nt_out);
            /* Commit only the completed iteration, including the REP count. */
            if (use_src) g[6] = (mask==UINT16_MAX ? g[6]&~mask : 0) | ((back ? si - el : si + el) & mask);
            if (!lods) g[7] = (mask==UINT16_MAX ? g[7]&~mask : 0) | ((back ? di - el : di + el) & mask);
            --left;
            if (rep) g[1] = (mask==UINT16_MAX ? g[1]&~mask : 0)|left;
            if (cmp && ((f3 && !(s1_gf(ctx) & S1_ZF)) || (f2 && (s1_gf(ctx) & S1_ZF)))) break;
        }
        *rip_io = c.rip; return 0;
    }
    if (op == 0xF8u || op == 0xF9u || op == 0xF5u || op == 0xFCu || op == 0xFDu) {
        uint32_t f = s1_gf(ctx);
        f = op==0xF8u ? f&~S1_CF : op==0xF9u ? f|S1_CF : op==0xF5u ? f^S1_CF : op==0xFCu ? f&~S1_DF : f|S1_DF;
        s1_sf(ctx, f); *rip_io = c.rip; return 0;
    }
    if (op >= 0x50u && op <= 0x57u) { s1_push(ctx, ctx->spill_gpr[(op - 0x50u) | ((rex & 1u) ? 8u : 0u)]); *rip_io = c.rip; return 0; }
    if (op >= 0x58u && op <= 0x5Fu) { ctx->spill_gpr[(op - 0x58u) | ((rex & 1u) ? 8u : 0u)] = s1_pop(ctx); *rip_io = c.rip; return 0; }
    if (op == 0x68u || op == 0x6Au) {
        s1_push(ctx, (op == 0x6Au) ? (uint64_t)(int64_t)(int8_t)c_u8(&c) : (uint64_t)(int64_t)(int32_t)c_u32(&c));
        *rip_io = c.rip; return 0;
    }
    if (op == 0x8Fu) {
        /* POP computes a memory destination using post-increment RSP. */
        ctx->spill_gpr[4] += 8;
        s1_dec_rm(&c, ctx, rex, seg, &m);
        ctx->spill_gpr[4] -= 8;
        if (m.reg & 7u) return -1;
        uint64_t popped = s1_load_scalar(ctx->spill_gpr[4], 8);
        s1_wr_rm(ctx, &m, c.rip, 64u, has_rex, popped);
        if (m.is_mem || m.rm != 4) ctx->spill_gpr[4] += 8;
        *rip_io = c.rip; return 0;
    }
    if (op == 0xC9u) {
        uint64_t bp = s1_load_scalar(ctx->spill_gpr[5], 8);
        ctx->spill_gpr[4] = ctx->spill_gpr[5] + 8; ctx->spill_gpr[5] = bp;
        *rip_io = c.rip; return 0;
    }
    if (op == 0x69u || op == 0x6Bu) {
        s1_dec_rm(&c, ctx, rex, seg, &m);
        uint64_t imm = (op == 0x6Bu) ? (uint64_t)(int64_t)(int8_t)c_u8(&c) : s1_imm(&c, bits == 16u ? 16u : 32u, 1);
        __int128 p = (__int128)(int64_t)s1_sxt(s1_rd_rm(ctx, &m, c.rip, bits, has_rex), bits) * (__int128)(int64_t)imm;
        uint64_t tr = (uint64_t)p & s1_msk(bits); s1_sr(ctx, m.reg, bits, has_rex, tr);
        int ov = p != (__int128)(int64_t)s1_sxt(tr, bits);
        s1_sf(ctx, (s1_gf(ctx) & ~(S1_CF | S1_OF)) | (ov ? (S1_CF | S1_OF) : 0u));
        *rip_io = c.rip; return 0;
    }
    if (op >= 0xB0u && op <= 0xBFu) {
        unsigned wb = (op < 0xB8u) ? 8u : bits;
        uint64_t imm = (wb == 64u) ? c_u64(&c) : s1_imm(&c, wb, 0);
        s1_sr(ctx, (op & 7u) | ((rex & 1u) ? 8u : 0u), wb, has_rex, imm); *rip_io = c.rip; return 0;
    }
    if (op == 0x88u || op == 0x89u || op == 0x8Au || op == 0x8Bu || op == 0x8Du || op == 0x63u) {
        unsigned wb = (op == 0x88u || op == 0x8Au) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m);
        if (op == 0x8Du) { if (!m.is_mem) return -1; if (legacy) m.seg_base=0; s1_sr(ctx, m.reg, bits, has_rex, s1_ea(&m, c.rip)); }
        else if (op == 0x63u) s1_sr(ctx, m.reg, bits, has_rex, s1_sxt(s1_rd_rm(ctx, &m, c.rip, 32u, has_rex), 32u));
        else if (op == 0x88u || op == 0x89u) s1_wr_rm(ctx, &m, c.rip, wb, has_rex, s1_gr(ctx, m.reg, wb, has_rex));
        else s1_sr(ctx, m.reg, wb, has_rex, s1_rd_rm(ctx, &m, c.rip, wb, has_rex));
        *rip_io = c.rip; return 0;
    }
    if (op == 0xC6u || op == 0xC7u) {
        unsigned wb = (op == 0xC6u) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m);
        uint64_t imm = s1_imm(&c, wb == 64u ? 32u : wb, 1);
        s1_wr_rm(ctx, &m, c.rip, wb, has_rex, imm); *rip_io = c.rip; return 0;
    }
    if (op < 0x40u && (op & 7u) <= 5u) {
        uint8_t k = op >> 3, fm = op & 7u; unsigned wb = (fm & 1u) ? bits : 8u; int wbf = 1;
        if (fm >= 4u) {
            uint64_t r = s1_alu(ctx, k, s1_gr(ctx, 0, wb, has_rex), s1_imm(&c, wb == 64u ? 32u : wb, 1), wb, &wbf);
            if (wbf) s1_sr(ctx, 0, wb, has_rex, r);
        } else {
            s1_dec_rm(&c, ctx, rex, seg, &m);
            if (lock && fm <= 1u && m.is_mem && k != 7u) {
                uint64_t old = 0; uint32_t nf = 0; int matched = 0;
                if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c.rip), wb, (enum s1_rmw_op)k, s1_gf(ctx),
                                    s1_gr(ctx, m.reg, wb, has_rex), 0, &old, &nf, &matched))
                    return s1_access_fault(nt_out);
                s1_sf(ctx, nf); *rip_io = c.rip; return 0;
            }
            uint64_t a = fm <= 1u ? s1_rd_rm(ctx, &m, c.rip, wb, has_rex) : s1_gr(ctx, m.reg, wb, has_rex);
            uint64_t b = fm <= 1u ? s1_gr(ctx, m.reg, wb, has_rex) : s1_rd_rm(ctx, &m, c.rip, wb, has_rex);
            uint64_t r = s1_alu(ctx, k, a, b, wb, &wbf);
            if (wbf) { if (fm <= 1u) s1_wr_rm(ctx, &m, c.rip, wb, has_rex, r); else s1_sr(ctx, m.reg, wb, has_rex, r); }
        }
        *rip_io = c.rip; return 0;
    }
    if (op == 0x80u || op == 0x81u || op == 0x83u) {
        unsigned wb = (op == 0x80u) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m); int wbf = 1;
        uint64_t imm = (op == 0x83u) ? (uint64_t)(int64_t)(int8_t)c_u8(&c) : s1_imm(&c, wb == 64u ? 32u : wb, 1);
        uint8_t k = m.reg & 7u;
        if (lock && m.is_mem && k != 7u) {
            uint64_t old = 0; uint32_t nf = 0; int matched = 0;
            if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c.rip), wb, (enum s1_rmw_op)k, s1_gf(ctx), imm, 0, &old, &nf, &matched))
                return s1_access_fault(nt_out);
            s1_sf(ctx, nf); *rip_io = c.rip; return 0;
        }
        uint64_t r = s1_alu(ctx, k, s1_rd_rm(ctx, &m, c.rip, wb, has_rex), imm, wb, &wbf);
        if (wbf) s1_wr_rm(ctx, &m, c.rip, wb, has_rex, r);
        *rip_io = c.rip; return 0;
    }
    if (op == 0x84u || op == 0x85u || op == 0xA8u || op == 0xA9u) {
        unsigned wb = (op == 0x84u || op == 0xA8u) ? 8u : bits;
        if (op <= 0x85u) {
            s1_dec_rm(&c, ctx, rex, seg, &m);
            s1_flog(ctx, s1_rd_rm(ctx, &m, c.rip, wb, has_rex) & s1_gr(ctx, m.reg, wb, has_rex), wb);
        } else s1_flog(ctx, s1_gr(ctx, 0, wb, has_rex) & s1_imm(&c, wb == 64u ? 32u : wb, 1), wb);
        *rip_io = c.rip; return 0;
    }
    if (op == 0xC0u || op == 0xC1u || op == 0xD0u || op == 0xD1u || op == 0xD2u || op == 0xD3u) {
        unsigned wb = (op & 1u) ? bits : 8u; s1_dec_rm(&c, ctx, rex, seg, &m);
        uint8_t cnt = (op <= 0xC1u) ? c_u8(&c) : (op >= 0xD2u ? (uint8_t)ctx->spill_gpr[1] : 1u);
        uint32_t new_rflags = s1_gf(ctx);
        uint64_t r = 0, value = 0, ea = s1_ea(&m, c.rip);
        if (m.is_mem) {
            if (!s1_operand(t, ea, &value, wb / 8u, false)) return s1_access_fault(nt_out);
        } else value = s1_gr(ctx, m.rm, wb, has_rex);
        if (s1_shift(&new_rflags, m.reg & 7u, value, cnt, wb, &r) != 0) return -1;
        if (m.is_mem) {
            if (!s1_operand(t, ea, &r, wb / 8u, true)) return s1_access_fault(nt_out);
        } else s1_sr(ctx, m.rm, wb, has_rex, r);
        s1_sf(ctx, new_rflags);
        *rip_io = c.rip; return 0;
    }
    if (op == 0xF6u || op == 0xF7u) {
        unsigned wb = (op == 0xF6u) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m); uint8_t sub = m.reg & 7u;
        if (sub <= 1u) {
            uint64_t imm = s1_imm(&c, wb == 64u ? 32u : wb, 1);
            s1_flog(ctx, s1_rd_rm(ctx, &m, c.rip, wb, has_rex) & imm, wb);
        }
        else if (sub <= 3u) {
            if (lock && m.is_mem) {
                uint64_t old = 0; uint32_t nf = 0; int matched = 0;
                if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c.rip), wb, sub == 2u ? S1_RMW_NOT : S1_RMW_NEG,
                                    s1_gf(ctx), 0, 0, &old, &nf, &matched))
                    return s1_access_fault(nt_out);
                s1_sf(ctx, nf); *rip_io = c.rip; return 0;
            }
            uint64_t v = s1_rd_rm(ctx, &m, c.rip, wb, has_rex);
            s1_wr_rm(ctx, &m, c.rip, wb, has_rex, sub == 2u ? ((~v) & s1_msk(wb)) : s1_addsub(ctx, 0, v, 0, 1, wb, 0));
        } else if (sub <= 5u) {
            uint64_t a = s1_gr(ctx, 0, wb, has_rex), b = s1_rd_rm(ctx, &m, c.rip, wb, has_rex), lo, hi; int ov;
            if (sub == 4u) {
                unsigned __int128 p = (unsigned __int128)a * b;
                lo = (uint64_t)p & s1_msk(wb); hi = (uint64_t)(p >> wb) & s1_msk(wb); ov = hi != 0;
            } else {
                __int128 p = (__int128)(int64_t)s1_sxt(a, wb) * (int64_t)s1_sxt(b, wb);
                lo = (uint64_t)p & s1_msk(wb); hi = (uint64_t)((unsigned __int128)p >> wb) & s1_msk(wb);
                ov = p != (__int128)(int64_t)s1_sxt(lo, wb);
            }
            if (wb == 8u) s1_sr(ctx, 0, 16u, has_rex, (hi << 8) | lo);
            else { s1_sr(ctx, 0, wb, has_rex, lo); s1_sr(ctx, 2, wb, has_rex, hi); }
            s1_sf(ctx, (s1_gf(ctx) & ~(S1_CF | S1_OF)) | (ov ? (S1_CF | S1_OF) : 0u));
        } else {
            uint64_t d = s1_rd_rm(ctx, &m, c.rip, wb, has_rex);
            if (!d) { *nt_out = AOTX_NTSTATUS_INTEGER_DIVIDE_BY_ZERO; return 1; }
            if (sub == 6u) {
                unsigned __int128 num = (wb == 8u) ? (uint16_t)ctx->spill_gpr[0]
                    : (((unsigned __int128)s1_gr(ctx, 2, wb, has_rex) << wb) | s1_gr(ctx, 0, wb, has_rex));
                unsigned __int128 q = num / d, rem = num % d;
                if (q > s1_msk(wb)) { *nt_out = AOTX_NTSTATUS_INTEGER_OVERFLOW; return 1; }
                if (wb == 8u) s1_sr(ctx, 0, 16u, has_rex, ((uint64_t)rem << 8) | (uint64_t)q);
                else { s1_sr(ctx, 0, wb, has_rex, (uint64_t)q); s1_sr(ctx, 2, wb, has_rex, (uint64_t)rem); }
            } else {
                int64_t sd = (int64_t)s1_sxt(d, wb);
                __int128 num = (wb == 8u) ? (int16_t)ctx->spill_gpr[0]
                    : (__int128)(int64_t)s1_sxt(s1_gr(ctx, 2, wb, has_rex), wb) * ((__int128)1 << wb)
                      + s1_gr(ctx, 0, wb, has_rex); /* avoid shifting a negative high half */
                if (wb == 64u && sd == -1 && num == -((__int128)1 << 126) - ((__int128)1 << 126)) {
                    *nt_out = AOTX_NTSTATUS_INTEGER_OVERFLOW; return 1;
                }
                __int128 q = num / sd, rem = num % sd;
                if (q != (__int128)(int64_t)s1_sxt((uint64_t)q, wb)) { *nt_out = AOTX_NTSTATUS_INTEGER_OVERFLOW; return 1; }
                if (wb == 8u) s1_sr(ctx, 0, 16u, has_rex, (((uint64_t)rem & 0xffu) << 8) | ((uint64_t)q & 0xffu));
                else { s1_sr(ctx, 0, wb, has_rex, (uint64_t)q); s1_sr(ctx, 2, wb, has_rex, (uint64_t)rem); }
            }
        }
        *rip_io = c.rip; return 0;
    }
    if (op == 0xFEu || op == 0xFFu) {
        unsigned wb = (op == 0xFEu) ? 8u : bits; s1_dec_rm(&c, ctx, rex, seg, &m); uint8_t sub = m.reg & 7u;
        if (sub <= 1u) {
            if (lock && m.is_mem) {
                uint64_t old = 0; uint32_t nf = 0; int matched = 0;
                if (!s1_atomic_exec(&t->fault_va, s1_ea(&m, c.rip), wb, sub == 0u ? S1_RMW_INC : S1_RMW_DEC,
                                    s1_gf(ctx), 0, 0, &old, &nf, &matched))
                    return s1_access_fault(nt_out);
                s1_sf(ctx, nf); *rip_io = c.rip; return 0;
            }
            s1_wr_rm(ctx, &m, c.rip, wb, has_rex, s1_addsub(ctx, s1_rd_rm(ctx, &m, c.rip, wb, has_rex), 1, 0, sub == 1u, wb, 1));
            *rip_io = c.rip; return 0;
        }
        if (op == 0xFFu && (sub == 2u || sub == 4u)) {
            uint64_t tgt = s1_rd_rm(ctx, &m, c.rip, 64u, 1);
            if (sub == 2u) s1_push(ctx, c.rip);
            *rip_io = tgt; return 0;
        }
        if (op == 0xFFu && sub == 6u) { s1_push(ctx, s1_rd_rm(ctx, &m, c.rip, 64u, 1)); *rip_io = c.rip; return 0; }
        return -1;
    }
    if (op >= 0x70u && op <= 0x7Fu) {
        int8_t rel = (int8_t)c_u8(&c);
        *rip_io = s1_cc(s1_gf(ctx), op & 15u) ? c.rip + (uint64_t)(int64_t)rel : c.rip; return 0;
    }
    if (op == 0xEBu) { int8_t rel = (int8_t)c_u8(&c); *rip_io = c.rip + (uint64_t)(int64_t)rel; return 0; }
    if (op == 0xE8u || op == 0xE9u) {
        int32_t rel = (int32_t)c_u32(&c);
        if (op == 0xE8u) s1_push(ctx, c.rip);
        *rip_io = c.rip + (uint64_t)(int64_t)rel; return 0;
    }
    if (op == 0xC2u || op == 0xC3u) {
        uint16_t adj = (op == 0xC2u) ? c_u16(&c) : 0u;
        *rip_io = s1_pop(ctx); ctx->spill_gpr[4] += adj; return 0;
    }
    return -1;
}

/* ---- Lookup RIP + L1 AOT cache + dynamic hodll64 loader ---- */

struct w62_rip_lookup { int is_x64, mod_has_aot; const void *aot_rx_pc; uint64_t exec_lo, exec_hi, rx_lo, rx_hi; };

#undef c_u8
#undef c_u16
#undef c_u32
#undef c_u64
#undef s1_imm
#undef s1_dec_rm
#undef S1_DECODE
#undef S1_CHECK_CURSOR

static inline bool w62_is_ec_bitmap(uint64_t bm_ptr, uint64_t va) {
    if (!bm_ptr || va >= (1ULL << 47)) return false;
    return ((((const uint64_t *)(uintptr_t)bm_ptr)[va >> 18] >> ((va >> 12) & 63u)) & 1ULL) != 0;
}

/* The write lock serializes snapshot creation and epoch publication.
 * Hits never touch shared mutable payload (even speculatively). */
static inline bool w62_stage1_hint(struct w62_thread *t, uint64_t rip, struct w62_rip_lookup *lk) {
    uint64_t pg = rip >> 12;
    const typeof(t->hints[0]) *h = &t->hints[(pg ^ (pg >> 6)) & 63];
    bool hit = h->page == pg && rip >= h->lo && rip < h->hi &&
               h->epoch == t->l1_epoch && h->epoch == atomic_load(&g_proc.module_epoch);
    if (hit) *lk = (struct w62_rip_lookup){.is_x64=1, .exec_lo=h->lo, .exec_hi=h->hi, .rx_lo=h->rx_lo, .rx_hi=h->rx_hi};
    if (hit) {
        t->last_unknown_page = 0;
        W62_INC(g_proc.l1_misses);
    }
    return hit;
}

static struct w62_rip_lookup w62_lookup_rip(struct w62_thread *t, uint64_t rip, bool allow_aot) {
    struct w62_rip_lookup res = {0};
    uint64_t ep = atomic_load_explicit(&g_proc.module_epoch, memory_order_seq_cst);
    if (t->l1_epoch != ep) {
        for (unsigned i = 0; i < W62_L1_SLOTS; ++i) { t->l1[i].va = i ^ 1u; t->l1[i].pc = NULL; }
        t->jit.asm_l1_module_epoch = 0;
        t->l1_epoch = ep; t->last_unknown_page = 0;
    }
    struct aotx_w3_2_l1_slot *slot = &t->l1[rip & (W62_L1_SLOTS - 1u)];
    if (allow_aot && slot->va == rip && slot->pc) {
        W62_INC(g_proc.l1_hits); return (struct w62_rip_lookup){1, 1, slot->pc, 0, 0, 0, 0};
    }
    uint64_t page = rip & ~UINT64_C(0xfff);
    for (int att = 0; att < 2; ++att) {
        if (pthread_rwlock_rdlock(&g_mod_lock) != 0) break;
        if (w62_revoked(rip)) { pthread_rwlock_unlock(&g_mod_lock); break; }
        bool found = false;
        for (unsigned n = 0; n < W62_MAX_MODULES; ++n) {
            unsigned i = (t->module_hint + n) % W62_MAX_MODULES;
            const struct w62_module *m = &g_proc.modules[i];
            if (!m->valid || rip < m->base || rip >= m->base + m->size) continue;
            t->module_hint = i;
            found = true;
            if (!m->is_ec && rip >= m->exec_lo && rip < m->exec_hi) {
                res.is_x64 = 1;
                res.mod_has_aot = m->is_aot ? 1 : 0;
                res.exec_lo = m->exec_lo;
                res.exec_hi = m->exec_hi;
                res.rx_lo = m->rx_lo; res.rx_hi = m->rx_hi;
                if (!m->is_aot && ep == atomic_load(&g_proc.module_epoch)) {
                    uint64_t pg = rip >> 12;
                    t->hints[(pg ^ (pg >> 6)) & 63] = (typeof(t->hints[0])){pg,ep,m->exec_lo,m->exec_hi,m->rx_lo,m->rx_hi};
                }
                if (allow_aot && m->is_aot && m->fns) {
                    for (uint32_t j = 0; j < m->fn_count; ++j)
                        if (m->fns[j].guest_va == rip) {
                            res.aot_rx_pc = m->fns[j].rx_pc; slot->va = rip; slot->pc = res.aot_rx_pc; break;
                        }
                }
            }
            break;
        }
        pthread_rwlock_unlock(&g_mod_lock);
        if (found || page == t->last_unknown_page) break;
        w62_autodiscover_rip(rip, ep);
        if (att == 0) t->last_unknown_page = page;
    }
    if (res.is_x64) t->last_unknown_page = 0;
    W62_INC(g_proc.l1_misses);
    return res;
}

/* Only the standalone compatibility runner supplies a library path. Wine must
 * retain ntdll's signal handlers and alternate stack until JIT installation. */
static int w62_open_hodll64(const char *path) {
    void *lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) return -ENOENT;
#define W62_RES(n) g_proc.hd.n = dlsym(lib, "aotx_hodll64_" #n); \
    if (!g_proc.hd.n) { dlclose(lib); memset(&g_proc.hd, 0, sizeof(g_proc.hd)); return -ENOSYS; }
    W62_HD_API(W62_RES)
#undef W62_RES
    uint32_t ver = g_proc.hd.version();
    if (ver != HODLL_VERSION) { dlclose(lib); memset(&g_proc.hd, 0, sizeof(g_proc.hd)); return -EINVAL; }
    g_proc.hodll_lib = lib; g_proc.hd_version = ver;
    return 0;
}

/* ---- Wine unixcall entrypoints ---- */

static aotx_ntstatus_t uc_process_init(void *raw) {
    struct aotx_uc_process_init_args *a = raw;
    if (!a) return AOTX_NTSTATUS_INVALID_PARAMETER;
    pthread_mutex_lock(&g_life_lock);
    w62_tls_key_init_locked();
    if (atomic_load_explicit(&g_proc.ready, memory_order_acquire)) {
        a->guest_arena_base = (uintptr_t)g_proc.arena_base; a->hodll64_version = g_proc.hd_version;
        a->unixlib_abi_version = AOTX_W62_UNIXLIB_ABI_VERSION;
        pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_SUCCESS;
    }
    const char *hd = (const char *)(uintptr_t)a->hodll64_path_ptr;
    const char *mp = (const char *)(uintptr_t)a->module_aot_map_ptr;
    const char *tp = (const char *)(uintptr_t)a->telemetry_path_ptr;
    const char *ae = getenv("AOTX_AOT_PATH");
    if (!mp || !*mp) mp = getenv("AOTX_MODULE_AOT_MAP");
    if (!tp || !*tp) tp = getenv("AOTX_W62_TELEMETRY_PATH");
    g_proc.default_aot_path[0] = g_proc.telemetry_path[0] = '\0';
    if (ae && *ae) snprintf(g_proc.default_aot_path, sizeof(g_proc.default_aot_path), "%s", ae);
    if (tp && *tp) {
        bool allow_telem = true;
        const char *eager = getenv("AOTX_BRIDGE_EAGER_PROC");
        if (eager && *eager) {
            int cfd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
            if (cfd >= 0) {
                char cmd[512];
                ssize_t cn = read(cfd, cmd, sizeof(cmd) - 1u);
                close(cfd);
                if (cn > 0) {
                    for (ssize_t i = 0; i < cn; ++i) if (cmd[i] == '\0') cmd[i] = ' ';
                    cmd[cn] = '\0';
                    allow_telem = (strcasestr(cmd, eager) != NULL);
                }
            }
        }
        if (allow_telem) snprintf(g_proc.telemetry_path, sizeof(g_proc.telemetry_path), "%s", tp);
    }
    const char *profile = getenv("AOTX_PGO_PROFILE_OUT");
    pgo_out[0] = 0;
    if (profile && strlen(profile) < sizeof(pgo_out)) strcpy(pgo_out, profile);
    w62_parse_aot_map(mp);

    uint8_t *base = NULL;
    if (hd && *hd) {
        int rc = w62_open_hodll64(hd);
        if (rc != 0) { pthread_mutex_unlock(&g_life_lock); return w62_errno_to_ntstatus(rc); }
        rc = g_proc.hd.process_init((uintptr_t)a->reserve_at, &base);
        if (rc == -EADDRINUSE && (a->flags & AOTX_W62_INIT_ALLOW_ARENA_FALLBACK))
            rc = g_proc.hd.process_init(0, &base);
        if (rc != 0) {
            dlclose(g_proc.hodll_lib); g_proc.hodll_lib = NULL; g_proc.hd_version = 0;
            memset(&g_proc.hd, 0, sizeof(g_proc.hd));
            pthread_mutex_unlock(&g_life_lock); return w62_errno_to_ntstatus(rc);
        }
    }
    g_proc.arena_base = base;
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) g_proc.modules[i].code.fd = -1;
    atomic_store_explicit(&g_proc.module_epoch, 1ULL, memory_order_seq_cst);
    bool game = w62_env_enabled("AOTX_GAME_FAST");
    g_proc.game = game;
    g_proc.worker_refill = game && w62_env_enabled("AOTX_GAME_WORKER_REFILL");
    w62_jit_game(game);
    bool tso18_mb = game && w62_env_bool_override("AOTX_MULTIBLOCK", true);
    bool tso18_peep = game && w62_env_bool_override("AOTX_PEEPHOLE", true);
    int  tso18_callret = game ? w62_env_int_opt("AOTX_CALLRET", 2, 0, 2) : 0;
    int  tso18_flagm = game ? w62_env_int_opt("AOTX_FLAGM", -1, -1, 2) : 0;
    w62_jit_multiblock(tso18_mb);
    w62_jit_peephole(tso18_peep);
    w62_jit_callret(tso18_callret);
    w62_jit_flagm(tso18_flagm);
    g_proc.tso18_multiblock = tso18_mb;
    g_proc.tso18_peephole = tso18_peep;
    g_proc.tso18_callret_mode = tso18_callret;
    g_proc.tso18_flagm_mode = tso18_flagm;
    bool w14_vol  = game && w62_env_bool_override("AOTX_VOLATILE_META", true);
    bool w14_fnan = game && w62_env_bool_override("AOTX_FASTNAN", false);
    bool w14_frnd = game && w62_env_bool_override("AOTX_FASTROUND", false);
    bool w14_hotp = game && w62_env_bool_override("AOTX_HOTPAGE_SMC", true);
    bool w14_no80 = game && w62_env_bool_override("AOTX_X87_NO80BITS", true);
    w62_jit_volatile_meta(w14_vol);
    w62_jit_fastnan(w14_fnan);
    w62_jit_fastround(w14_frnd);
    w62_jit_hotpage_smc(w14_hotp);
    w62_jit_x87_no80bits(w14_no80);
    g_proc.w14_volatile_meta = w14_vol;
    g_proc.w14_fastnan = w14_fnan;
    g_proc.w14_fastround = w14_frnd;
    g_proc.w14_hotpage_smc = w14_hotp;
    g_proc.w14_x87_no80bits = w14_no80;
    bool game_fp = getenv("AOTX_FAST_FP") ? w62_env_enabled("AOTX_FAST_FP") : game;
    if (getenv("AOTX_GAME_FAST") && !game) game_fp=false;
    const char *tso = getenv("AOTX_TSO");
    w62_jit_relax(game && tso && !strcmp(tso,"relaxed"));
    w62_jit_fast_fp(game_fp);
    if (game_fp) fprintf(stderr,"aotx_jit: fast_fp=1 (guarded NEON)\n");
    if (!w62_env_enabled("AOTX_DISABLE_STAGE1B_JIT")) (void)w62_jit_init(0, 0);
    w62_dcache_init_dir_locked();
    bool dcache_exec = game && w62_env_enabled("AOTX_DCACHE_EXEC");
    w62_jit_dcache_exec(dcache_exec);
    if (game) {
        fprintf(stderr, "aotx_jit: tso18 mb=%d peep=%d callret=%d flagm=%d(hw=%d/%d) dcache=%d(exec=%d)"
                " w14(vol=%d fnan=%d frnd=%d hotp=%d no80=%d refill=%d stso=%d)\n",
                tso18_mb ? 1 : 0, tso18_peep ? 1 : 0, tso18_callret, tso18_flagm,
                w62_jit_has_flagm(), w62_jit_has_flagm2(),
                g_proc.disk_cache_enabled ? 1 : 0, dcache_exec ? 1 : 0,
                w14_vol ? 1 : 0, w14_fnan ? 1 : 0, w14_frnd ? 1 : 0,
                w14_hotp ? 1 : 0, w14_no80 ? 1 : 0,
                g_proc.worker_refill ? 1 : 0,
                (w62_jit_mode_flags() & AOTX_DCACHE_FLAG_STACK_TSO_OFF) ? 1 : 0);
    }
    /* Opt-in W7-1 platform hooks (strictly OFF by default). */
    g_proc.pin_topology_enabled = false;
    memset(&g_proc.topo, 0, sizeof(g_proc.topo));
    if (w62_env_enabled("AOTX_PIN_TOPOLOGY") && aotx_topology_detect(&g_proc.topo) == 0) {
        g_proc.pin_topology_enabled = true;
    }
    pthread_mutex_lock(&g_adpf_lock);
    memset(&g_proc.adpf, 0, sizeof(g_proc.adpf));
    g_proc.adpf_enabled = w62_env_enabled("AOTX_ENABLE_ADPF");
    __atomic_store_n(&g_proc.adpf_active, false, __ATOMIC_RELEASE);
    if (g_proc.adpf_enabled) {
        int64_t target_ns = 16666667LL;
        const char *tv = getenv("AOTX_ADPF_TARGET_NS");
        if (tv && *tv) {
            errno = 0;
            char *ep = NULL;
            long long parsed = strtoll(tv, &ep, 10);
            if (errno == 0 && ep && !*ep && parsed > 0) {
                if (parsed < 1000000LL) parsed = 1000000LL;
                else if (parsed > 250000000LL) parsed = 250000000LL;
                target_ns = (int64_t)parsed;
            }
        }
        int32_t self_tid = (int32_t)w62_gettid();
        /* Wine's initial Windows thread is the thread group leader. The
         * preloaded reader supplies frame boundaries from that same PID. */
        g_proc.frames = game ? dlsym(RTLD_DEFAULT,"aotx_wine_frames") : NULL;
        if (game) self_tid = getpid();
        g_proc.adpf_tid = self_tid;
        (void)aotx_adpf_init(&g_proc.adpf, target_ns, &self_tid, 1u);
        __atomic_store_n(&g_proc.adpf_active, g_proc.adpf.session_active, __ATOMIC_RELEASE);
        if (game) fprintf(stderr,"aotx_adpf: tid=%d init=%d target=%lld frames=%d active=%d\n",
                          self_tid,w62_gettid(),(long long)target_ns,!!g_proc.frames,
                          __atomic_load_n(&g_proc.adpf_active, __ATOMIC_RELAXED));
    }
    pthread_mutex_unlock(&g_adpf_lock);
    a->guest_arena_base = (uintptr_t)base; a->hodll64_version = g_proc.hd_version;
    a->unixlib_abi_version = AOTX_W62_UNIXLIB_ABI_VERSION;
#if defined(__aarch64__)
    __asm__ volatile("mrs %0,cntfrq_el0" : "=r"(counter_hz));
#endif
    atomic_store_explicit(&g_proc.ready, 1u, memory_order_release);
    pthread_mutex_unlock(&g_life_lock);
    w62_write_telemetry_json(NULL);
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_process_term(void *raw) {
    struct aotx_uc_process_term_args *a = raw;
    pthread_mutex_lock(&g_life_lock);
    if (!atomic_load_explicit(&g_proc.ready, memory_order_acquire)) {
        pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_INVALID_PARAMETER;
    }
    if (atomic_load_explicit(&g_proc.attached_threads, memory_order_acquire) != 0) {
        pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_UNSUCCESSFUL;
    }
    w62_quiesce_and_teardown_pgo_locked();
    w62_dcache_save_modules_locked();
    struct aotx_w62_telemetry tel; w62_collect_telemetry_impl(&tel, true, true);
    if (a && a->flush_telemetry) w62_write_telemetry_json_impl(NULL, true);
    if (a) { a->maps_scan_ok = tel.maps_scan_ok; a->aotx_wx_count = tel.aotx_wx_count; a->total_wx_count = tel.total_wx_count; }
    w62_dcache_teardown_locked();
    w62_jit_shutdown();
    pthread_mutex_lock(&g_adpf_lock);
    aotx_adpf_close(&g_proc.adpf);
    __atomic_store_n(&g_proc.adpf_active, false, __ATOMIC_RELEASE);
    g_proc.adpf_enabled = false;
    g_proc.pin_topology_enabled = false;
    pthread_mutex_unlock(&g_adpf_lock);
    struct w62_retired_code *ret = NULL;
    pthread_rwlock_wrlock(&g_mod_lock);
    w62_clear_gaps();
    for (unsigned i = 0; i < W62_MAX_MODULES; ++i) w62_module_clear_defer(&g_proc.modules[i], &ret);
    w62_bump_epoch();
    pthread_rwlock_unlock(&g_mod_lock);
    w62_push_and_drain_retired(ret);
    if (g_proc.hd.process_shutdown) (void)g_proc.hd.process_shutdown();
    if (g_proc.hodll_lib) dlclose(g_proc.hodll_lib);
    g_proc.hodll_lib = NULL; memset(&g_proc.hd, 0, sizeof(g_proc.hd));
    g_proc.arena_base = NULL; g_proc.hd_version = g_proc.rule_count = 0;
    pthread_mutex_unlock(&g_life_lock);
    return AOTX_NTSTATUS_SUCCESS;
}

static void w62_adpf_sync_threads_locked(void) {
    /* Lock order: g_life_lock -> g_adpf_lock (matches uc_process_init / uc_process_term). */
    int32_t tids[W62_MAX_THREADS + 1U];
    size_t n = 0u;
    if (g_proc.adpf_tid > 0) tids[n++] = (int32_t)g_proc.adpf_tid;
    for (uint32_t i = 0u; i < W62_MAX_THREADS; ++i) {
        pid_t tid = atomic_load_explicit(&g_tls[i].tid, memory_order_acquire);
        if (tid > 0 && n < W62_MAX_THREADS + 1U) tids[n++] = (int32_t)tid;
    }
    if (!n) return;
    pthread_mutex_lock(&g_adpf_lock);
    if (g_proc.adpf.session_active && g_proc.adpf.fn_set_threads) {
        (void)aotx_adpf_set_threads(&g_proc.adpf, tids, n);
    }
    pthread_mutex_unlock(&g_adpf_lock);
}

static aotx_ntstatus_t uc_thread_init(void *raw) {
    struct aotx_uc_thread_init_args *a = raw;
    if (!a) return AOTX_NTSTATUS_INVALID_PARAMETER;
    pthread_mutex_lock(&g_life_lock);
    if (!atomic_load_explicit(&g_proc.ready, memory_order_acquire)) {
        pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_UNSUCCESSFUL;
    }
    struct w62_thread *cur = w62_tls_current();
    if (cur) { a->thread_ctx_ptr = (uintptr_t)&cur->ctx; pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_SUCCESS; }
    struct w62_thread *t = NULL;
    if (posix_memalign((void **)&t, 64, sizeof(*t)) != 0 || !w10_high_va(t)) {
        free(t);
        pthread_mutex_unlock(&g_life_lock); return AOTX_NTSTATUS_NO_MEMORY;
    }
    memset(t, 0, sizeof(*t));
    t->tls_slot = -1; t->teb = a->teb ? a->teb : (uintptr_t)t; t->cpu_area = a->cpu_area;
    t->rdtsc_counter = 0x0000000100000000ULL;
    t->x87_cw = 0x037f; t->x87_sw = 0;
    w62_jit_thread_init(&t->jit);
    /* CHPE_V2_CPU_AREA_INFO.SuspendDoorbell, asserted in the PE bridge. */
    if (g_proc.game && t->cpu_area && (g_proc.worker_refill || w62_gettid() == getpid()))
        t->jit.doorbell = (const uint32_t *const *)(uintptr_t)(t->cpu_area + 0x20);
    t->ctx.magic = AOTX_CTX_MAGIC; t->ctx.abi_version = AOTX_ABI_VERSION; t->ctx.cf_style = AOTX_CF_DIRTY;
    t->ctx.gs_base = t->teb; t->ctx.l1_icache_ptr = (uintptr_t)t->l1;
    t->ctx.mxcsr = 0x1f80u; t->ctx.eflags_mat = 0x0202u;
#if defined(__aarch64__)
    t->ctx.dispatch_slow_fn = (uintptr_t)w62_dispatch_slow;
#endif
    for (unsigned i = 0; i < W62_L1_SLOTS; ++i) t->l1[i].va = i ^ 1u;
    if (g_proc.hd.thread_attach) {
        stack_t prev_alt;
        int restore_alt = (sigaltstack(NULL, &prev_alt) == 0 && !(prev_alt.ss_flags & SS_DISABLE));
        int rc = g_proc.hd.thread_attach((void *)(uintptr_t)t->teb, a->jit_slots ? a->jit_slots : 16u, &t->hodll_ctx);
        if (rc == 0 && restore_alt) (void)sigaltstack(&prev_alt, NULL);
        if (rc != 0) { free(t); pthread_mutex_unlock(&g_life_lock); return w62_errno_to_ntstatus(rc); }
    }
    int rc = w62_tls_register(t);
    if (rc != 0) {
        if (t->hodll_ctx) (void)g_proc.hd.thread_detach(t->hodll_ctx);
        free(t); pthread_mutex_unlock(&g_life_lock); return w62_errno_to_ntstatus(rc);
    }
    atomic_fetch_add_explicit(&g_proc.attached_threads, 1u, memory_order_acq_rel);
    W62_INC(g_proc.btcpu_thread_init_calls);
    if (g_proc.pin_topology_enabled) {
        uint64_t applied = 0;
        /* Only the process leader is known to be Main. Wine's other threads
         * inherit its narrow affinity; restore the full online set for them.
         * Let Android cpusets and Wine nice levels arbitrate Render/RHI/UE. */
        aotx_cpu_topology_t topo = g_proc.topo;
        if (w62_gettid() != getpid()) topo.perf_mask = topo.online_mask;
        if (aotx_pin_thread_role(&topo, AOTX_ROLE_MAIN_GAME, &applied) == 0) {
            W62_INC(g_proc.pinned_threads_count);
            atomic_store_explicit(&g_proc.last_pin_mask, applied, memory_order_relaxed);
        }
    }
    if (__atomic_load_n(&g_proc.adpf_active, __ATOMIC_RELAXED)) w62_adpf_sync_threads_locked();
    a->thread_ctx_ptr = (uintptr_t)&t->ctx;
    pthread_mutex_unlock(&g_life_lock);
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_thread_term(void *raw) {
    struct aotx_uc_thread_term_args *a = raw;
    struct w62_thread *t = w62_tls_current();
    if (!t) return AOTX_NTSTATUS_INVALID_HANDLE;
    W62_INC(g_proc.btcpu_thread_term_calls);
    w62_jit_flush_thread_hits(&t->jit);
    if (!a || a->flush_telemetry) w62_write_telemetry_json(NULL);
    pthread_mutex_lock(&g_life_lock);
    int rc = g_proc.hd.thread_detach ? g_proc.hd.thread_detach(t->hodll_ctx) : 0;
    if (rc == 0) {
        w62_tls_unregister(t);
        if (__atomic_load_n(&g_proc.adpf_active, __ATOMIC_RELAXED)) w62_adpf_sync_threads_locked();
        free(t);
        atomic_fetch_sub_explicit(&g_proc.attached_threads, 1u, memory_order_acq_rel);
    }
    pthread_mutex_unlock(&g_life_lock);
    return w62_errno_to_ntstatus(rc);
}

static aotx_ntstatus_t uc_register_module(void *raw) {
    struct aotx_uc_register_module_args *a = raw;
    if (!a || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    uint32_t fcnt = 0;
    int rc = w62_register_module_internal(a->image_base, a->image_size,
        (const char *)(uintptr_t)a->module_path_ptr, (const char *)(uintptr_t)a->aot_path_ptr, &fcnt, 0);
    w62_op_leave();
    a->mode = rc; a->fn_count = fcnt;
    return rc < 0 ? w62_errno_to_ntstatus(rc) : AOTX_NTSTATUS_SUCCESS;
}

bool w62_jit_begin_compile(void *opaque, uint64_t rip) {
    const struct w62_thread *t = opaque;
    if (pthread_rwlock_rdlock(&g_mod_lock)) return false;
    if (t->jit.i386 || (t->l1_epoch == atomic_load(&g_proc.module_epoch) && !w62_revoked(rip))) return true;
    pthread_rwlock_unlock(&g_mod_lock);
    return false;
}
void w62_jit_end_compile(void) { pthread_rwlock_unlock(&g_mod_lock); }

static int w62_jit_s1_step_cb(void *opaque, uint64_t *rip_io, aotx_ntstatus_t *nt_out, const uint8_t *pc) {
    return w62_s1_step((struct w62_thread *)opaque, rip_io, nt_out, pc);
}

static _Atomic uint64_t g_last_telem_ns;
static inline uint64_t w62_mono_ns(void) {
#if defined(__aarch64__)
    if (counter_hz) {
        uint64_t ticks;
        __asm__ volatile("mrs %0,cntvct_el0" : "=r"(ticks)); /* coarse pacing only */
        return (ticks / counter_hz) * 1000000000ULL + (ticks % counter_hz) * 1000000000ULL / counter_hz;
    }
#endif
    struct timespec ts = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* One session, one registered TID. EC transitions split a work period into
 * many short calls. Sample owner CPU time across those boundaries; do not
 * count sleeps or submit a stale period after a pause. */
static void w62_adpf_progress(struct w62_thread *t) {
    uint64_t now = w62_mono_ns();
    int64_t raw_target = __atomic_load_n(&g_proc.adpf.target_ns, __ATOMIC_RELAXED);
    uint64_t period = raw_target > 16000000LL ? (uint64_t)raw_target : 16000000ULL; /* bound Binder traffic */
    uint64_t frame = g_proc.frames ? atomic_load_explicit(g_proc.frames,memory_order_relaxed) : 0;
    if (frame && frame == t->adpf_frame) return;
    if (now < t->adpf_wall_ns) return;
    uint64_t elapsed = now - t->adpf_wall_ns;
    if (!frame && t->adpf_wall_ns && elapsed < period) return;
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts)) return;
    uint64_t cpu = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (t->adpf_wall_ns && (frame ? frame == t->adpf_frame+1 && elapsed < 200000000 : elapsed / period < 4) && cpu > t->adpf_cpu_ns) {
        pthread_mutex_lock(&g_adpf_lock);
        (void)aotx_adpf_report_actual(&g_proc.adpf, (int64_t)(cpu - t->adpf_cpu_ns));
        pthread_mutex_unlock(&g_adpf_lock);
    }
    t->adpf_frame = frame;
    t->adpf_wall_ns = now;
    t->adpf_cpu_ns = cpu;
}

#ifdef __ANDROID__
/* Wine may mark whole ARM64EC DLLs in the bitmap before a loader
 * notification. The first EC exit then precedes normal RIP discovery.
 * Sample only on startup, never on every dispatch. The existing module
 * record, including revoked exports, wins on duplicate discoveries. */
static void discover_ec_modules(struct w62_thread *t) {
    uint64_t peb,ldr,node;
    if (!t->ctx.gs_base || !s1_copy_raw(t->ctx.gs_base+0x60,&peb,8,false) || !peb ||
        !s1_copy_raw(peb+0x18,&ldr,8,false) || !ldr || !s1_copy_raw(ldr+0x10,&node,8,false)) return;
    for (unsigned i=0;i<256 && node && node!=ldr+0x10;i++) {
        uint64_t base,namep,next,psz; uint16_t name[14],len;
        if (!s1_copy_raw(node,&next,8,false)) break;
        if (s1_copy_raw(node+0x58,&len,2,false) && (len==24 || len==28) &&
            s1_copy_raw(node+0x60,&namep,8,false) && s1_copy_raw(namep,name,len,false)) {
            char lower[15]={0};
            for (unsigned j=0;j<len/2;++j) lower[j]=name[j]<128?(char)name[j]:0;
            if ((!strcasecmp(lower,"kernelbase.dll") || !strcasecmp(lower,"ucrtbase.dll")) &&
                s1_copy_raw(node+0x30,&base,8,false) && w62_probe_header(base,&psz))
                (void)w62_register_module_internal(base,psz,NULL,NULL,NULL,atomic_load(&g_proc.module_epoch));
        }
        node=next;
    }
}
#endif

static aotx_ntstatus_t uc_simulate(void *raw) {
    struct aotx_uc_simulate_args *a = raw;
    struct w62_thread *t = w62_tls_current();
    if (!a || !a->win_ctx_ptr || !t || !w62_op_enter()) {
        if (a) { a->stop_reason = AOTX_SIM_STOP_ERROR; a->ntstatus = AOTX_NTSTATUS_INVALID_PARAMETER; }
        return AOTX_NTSTATUS_INVALID_PARAMETER;
    }
    struct aotx_w62_win64_ctx *wc = (struct aotx_w62_win64_ctx *)(uintptr_t)a->win_ctx_ptr;
    uint64_t sim_num = W62_INC(g_proc.btcpu_simulate_calls) + 1ULL, rip = wc->Rip;
#ifdef __ANDROID__
    const uint64_t entry_rip = rip;
    /* Unity 6000.0.60f1: QPC returns to RVA 35c28d, after push rbx; sub rsp,20h.
     * Filter by aligned image offset + instruction signature, read two slots only. */
    if ((rip & 0xffffu) == 0xc28du && g_proc.telemetry_path[0]) {
        uint64_t now = w62_mono_ns();
        ++t->timer_returns;
        if (now - t->timer_sample_ns >= 1000000000ULL) {
            t->timer_sample_ns = now;
            uint64_t code, pair[2];
            if (s1_copy_raw(rip, &code, sizeof(code), false) && code == UINT64_C(0xc0570f30244c8b48) &&
                wc->Rsp <= UINT64_MAX - 0x38 && s1_copy_raw(wc->Rsp + 0x28, pair, sizeof(pair), false))
                fprintf(stderr, "aotx_timer: tid=%d rip=%" PRIx64 " caller=%" PRIx64 " qpc=%" PRIu64
                        " start=%" PRIu64 " mono_ns=%" PRIu64 " returns=%" PRIu64 "\n",
                        w62_gettid(), rip, pair[0], pair[1], wc->Rbx, now, t->timer_returns);
        }
    }
#endif
    w62_win_to_thread(wc, &t->ctx, &rip, AOTX_W62_CTX_FULL);
    uint64_t max_steps = a->max_steps ? a->max_steps : W62_DEFAULT_STEPS, steps = 0, s1_d = 0;
    uint32_t aot_d = 0;
    bool allow_aot = !(a->flags & AOTX_SIM_FLAG_NO_AOT), skip_once = false, in_s1 = false;
    a->stop_reason = AOTX_SIM_STOP_ERROR; a->ntstatus = AOTX_NTSTATUS_SUCCESS; a->fault_va = a->target_ec_va = 0;

    bool counted_deopt = false;
    while (steps < max_steps) {
        if (a->stop_rip && rip == a->stop_rip) { a->stop_reason = AOTX_SIM_STOP_RETURN; break; }
        if (a->ec_code_bitmap && w62_is_ec_bitmap(a->ec_code_bitmap, rip)) {
#ifdef __ANDROID__
            uint64_t c=W62_LOAD(g_proc.ec_exit_calls);
            if (c>=64 && !(c & (c-1)) &&
                (!atomic_load(&w62_leaves[0]) || !atomic_load(&w62_leaves[2]))) discover_ec_modules(t);
#endif
            a->stop_reason = AOTX_SIM_STOP_CALL_EC; a->target_ec_va = rip; W62_INC(g_proc.ec_exit_calls); break;
        }
        struct w62_rip_lookup lk;
        uint64_t jf_start = rip;
        bool hinted = !skip_once && w62_stage1_hint(t, rip, &lk);
        if (!hinted) {
            w62_pin_enter(t);
            lk = w62_lookup_rip(t, rip, allow_aot && !skip_once);
        }
        skip_once = false;
        if (!lk.is_x64 && !a->ec_code_bitmap) {
            w62_pin_leave(t);
            a->stop_reason = AOTX_SIM_STOP_CALL_EC; a->target_ec_va = rip; W62_INC(g_proc.ec_exit_calls); break;
        }
#if defined(__aarch64__)
        if (lk.aot_rx_pc) {
            uint64_t exp_ret = 0, deopt_rip = 0; uint32_t deopt_reason = 0;
            memcpy(&exp_ret, (const void *)(uintptr_t)t->ctx.spill_gpr[4], 8);
            aot_d++; W62_INC(g_proc.aot_hits); in_s1 = false;
            int rc = w62_enter_aot(&t->ctx, lk.aot_rx_pc, exp_ret, &deopt_rip, &deopt_reason);
            w62_pin_leave(t);
            steps++;
            if (rc == 0) { rip = exp_ret; continue; }
            pgo_hit(deopt_rip, deopt_reason);
            counted_deopt = true;
            rip = deopt_rip; skip_once = (deopt_reason != 2u); continue;
        }
#else
        if (lk.aot_rx_pc) {
            uint32_t rx_word = *(const volatile uint32_t *)lk.aot_rx_pc;
            (void)rx_word;
        }
#endif
        if (!hinted) w62_pin_leave(t);
        if (!in_s1) {
            if (!counted_deopt) pgo_hit(rip, 0);
            counted_deopt = false;
            in_s1 = true; s1_d++; W62_INC(g_proc.stage1_fallback_entries);
        }
        {
            uint64_t jsteps = 0, jfva = rip;
            uint64_t jlo = lk.mod_has_aot ? rip : lk.exec_lo;
            uint64_t jhi = lk.mod_has_aot ? (rip + 1ULL) : lk.exec_hi;
            bool denied = false;
            if (!hinted && !lk.is_x64) {
                if (pthread_rwlock_rdlock(&g_mod_lock)) { a->ntstatus = AOTX_NTSTATUS_UNSUCCESSFUL; break; }
                denied = w62_revoked(rip);
                pthread_rwlock_unlock(&g_mod_lock);
            }
            if (t->l1_epoch != atomic_load(&g_proc.module_epoch)) continue;
            t->jit.rx_lo = lk.rx_lo;
            t->jit.rx_hi = lk.rx_hi;
            int jrc = denied ? W62_JIT_RC_FAULT : w62_jit_try_exec(&t->ctx, &t->jit, t->tls_slot, &rip,
                                       jlo, jhi, a->stop_rip, a->ec_code_bitmap,
                                       max_steps - steps, &jsteps, &jfva,
                                       w62_jit_s1_step_cb, t);
            if (jrc == W62_JIT_RC_OK) {
                steps += jsteps;
                if (t->jit.interrupted) {
                    t->jit.interrupted = false;
                    a->stop_reason = AOTX_SIM_STOP_STEP_LIMIT; /* PE checks SuspendDoorbell before resuming */
                    break;
                }
                continue;
            }
            if (jrc == W62_JIT_RC_FP) {
                steps += jsteps;
                a->stop_reason = AOTX_SIM_STOP_EXCEPTION;
                a->ntstatus = (aotx_ntstatus_t)jfva; a->fault_va = rip;
                break;
            }
            if (jrc == W62_JIT_RC_FAULT) {
                steps += jsteps;
                a->stop_reason = AOTX_SIM_STOP_EXCEPTION;
                a->ntstatus = AOTX_NTSTATUS_ACCESS_VIOLATION;
                a->fault_va = jfva;
                break;
            }
            if (jrc == W62_JIT_RC_DEOPT_S1A) {
                t->jit.miss = M_COUNT;
                atomic_fetch_add_explicit(&g_s1_jrc_prof[1], 1ULL, memory_order_relaxed);
                steps += jsteps;
                w62_thread_to_win(&t->ctx, rip, wc, AOTX_W62_CTX_FULL);
                if (steps >= max_steps) break;
            } else {
                atomic_fetch_add_explicit(&g_s1_jrc_prof[0], 1ULL, memory_order_relaxed);
            }
        }
        aotx_ntstatus_t exc = AOTX_NTSTATUS_SUCCESS;
        /* Wine may unwind out of any guest load or store. No module lease may
         * survive a raw fetch, even at the last byte of a page. */
        bool check = !lk.is_x64 || (rip >> 12) != (jf_start >> 12);
        if (check && pthread_rwlock_rdlock(&g_mod_lock)) { a->ntstatus = AOTX_NTSTATUS_UNSUCCESSFUL; break; }
        bool stale = t->l1_epoch != atomic_load_explicit(&g_proc.module_epoch, memory_order_seq_cst);
        bool revoked = check && w62_revoked(rip);
        if (check) pthread_rwlock_unlock(&g_mod_lock);
        if (stale) continue;
        if (revoked) {
            a->stop_reason = AOTX_SIM_STOP_EXCEPTION; a->ntstatus = AOTX_NTSTATUS_ACCESS_VIOLATION;
            a->fault_va = rip; break;
        }
        uint8_t insn[32] = {0};
        const uint8_t *pc = (const uint8_t *)(uintptr_t)rip;
        if ((rip & 4095u) <= 4096u - 15u) {
            if (!s1_copy_raw(rip, insn, 15, false)) {
                a->stop_reason = AOTX_SIM_STOP_EXCEPTION; a->ntstatus = AOTX_NTSTATUS_ACCESS_VIOLATION;
                a->fault_va = rip; break;
            }
            pc = insn;
        }
        t->fault_va = rip;
        int st = w62_s1_step(t, &rip, &exc, pc);
        steps++; W62_INC(g_proc.stage1_steps);
        if (st == 1) { a->stop_reason = AOTX_SIM_STOP_EXCEPTION; a->ntstatus = exc; a->fault_va = t->fault_va; break; }
        if (st < 0)  { a->stop_reason = AOTX_SIM_STOP_UNSUPPORTED; a->ntstatus = AOTX_NTSTATUS_ILLEGAL_INSTRUCTION; a->fault_va = rip; break; }
    }
    if (steps >= max_steps && a->stop_reason == AOTX_SIM_STOP_ERROR) a->stop_reason = AOTX_SIM_STOP_STEP_LIMIT;
    t->guest_rip = rip;
    w62_thread_to_win(&t->ctx, rip, wc, AOTX_W62_CTX_FULL);
    a->executed_steps = steps; a->aot_hits_delta = aot_d; a->stage1_delta = s1_d;
    /* EC returns can now hit AOT thousands of times. Coalesce diagnostics;
     * ProcessTerm still takes an unconditional final snapshot. */
    if (__atomic_load_n(&g_proc.adpf_active, __ATOMIC_ACQUIRE) && t->tls_slot >= 0 && (uint32_t)t->tls_slot < W62_MAX_THREADS &&
        atomic_load_explicit(&g_tls[t->tls_slot].tid, memory_order_relaxed) == g_proc.adpf_tid) {
        /* Sample the first and then every 64th short EC exit. Long work and
         * other stops still check immediately. Keep CPU-time accounting,
         * stale-period rejection and telemetry independent of this divisor. */
        if (a->stop_reason == AOTX_SIM_STOP_CALL_EC && steps < 4096 && t->progress_skip) {
            --t->progress_skip;
        } else {
            t->progress_skip = 63;
            w62_adpf_progress(t);
        }
    }
    w62_jit_flush_thread_hits(&t->jit);
    if (sim_num == 1ULL) {
        atomic_store_explicit(&g_last_telem_ns, w62_mono_ns(), memory_order_relaxed);
        w62_write_telemetry_json_impl(NULL, true);
    } else if ((sim_num & 1023ULL) == 0ULL) {
        uint64_t now = w62_mono_ns();
        uint64_t prev = atomic_load_explicit(&g_last_telem_ns, memory_order_relaxed);
        if (now >= prev && now - prev >= 500000000ULL &&
            atomic_compare_exchange_strong_explicit(&g_last_telem_ns, &prev, now,
                                                    memory_order_relaxed, memory_order_relaxed)) {
#ifdef __ANDROID__
            /* Rate-limited sample of a real simulation boundary, not a backtrace. */
            static _Atomic uint64_t last_sample_ns;
            uint64_t last = atomic_load_explicit(&last_sample_ns, memory_order_relaxed);
            if (g_proc.telemetry_path[0] && now - last >= 1000000000ULL &&
                atomic_compare_exchange_strong(&last_sample_ns, &last, now))
                fprintf(stderr, "aotx_sim: tid=%d entry=%" PRIx64 " exit=%" PRIx64 " stop=%d steps=%" PRIu64 "\n",
                        w62_gettid(), entry_rip, rip, a->stop_reason, (uint64_t)steps);
#endif
            w62_dcache_checkpoint(now);
            w62_write_telemetry_json_impl(NULL, true);
        }
    }
    w62_op_leave();
    return (a->stop_reason == AOTX_SIM_STOP_ERROR) ? a->ntstatus : AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_code_inval(void *raw, bool is_dirty) {
    struct aotx_uc_mem_args *a = raw;
    if (!a || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    if (is_dirty) W62_INC(g_proc.notify_dirty_calls); else W62_INC(g_proc.flush_icache_calls);
    uint64_t len = a->size ? a->size : W62_PAGE4K;
    struct w62_retired_code *ret = NULL;
    if (pthread_rwlock_wrlock(&g_mod_lock)) { w62_op_leave(); return AOTX_NTSTATUS_UNSUCCESSFUL; }
    ret = w62_retire_range_locked(a->addr, len, false);
    w62_dcache_invalidate_range_locked(a->addr, len, true);
    w62_jit_invalidate_range(a->addr, len);
    w62_jit_dcache_invalidate_range(a->addr, len);
    w62_jit_reset_callret();
    pthread_rwlock_unlock(&g_mod_lock);
    w62_push_and_drain_retired(ret);
    aotx_ntstatus_t st = AOTX_NTSTATUS_SUCCESS;
    if (w62_in_arena(a->addr, len) && g_proc.hd.notify_code_write)
        st = w62_errno_to_ntstatus(g_proc.hd.notify_code_write(a->addr, (size_t)len, (const void *)(uintptr_t)a->patch_ptr));
    w62_op_leave();
    return st;
}
static aotx_ntstatus_t uc_flush_icache(void *raw) { return uc_code_inval(raw, false); }
static aotx_ntstatus_t uc_notify_dirty(void *raw) { return uc_code_inval(raw, true); }

/* The JIT can chain directly into another page within a burst. Revoke
 * every slot on affected 4K pages, even for an unaligned notification. */
static void w62_invalidate_pages(uint64_t addr, uint64_t len) {
    uint64_t start = addr & ~UINT64_C(4095);
    uint64_t last = len-1 > UINT64_MAX-addr ? UINT64_MAX : (addr+len-1) | UINT64_C(4095);
    uint64_t span = last == UINT64_MAX ? last-start : last-start+1;
    w62_jit_invalidate_range(start, span);
    w62_jit_dcache_invalidate_range(start, span);
    w62_jit_reset_callret();
}
static aotx_ntstatus_t uc_notify_protect(void *raw) {
    struct aotx_uc_mem_args *a = raw;
    if (!a || !a->size || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    W62_INC(g_proc.notify_protect_calls);
    uint32_t bp = a->prot_or_flags & 0xFFu;
    uint32_t guard = a->prot_or_flags & AOTX_WIN_PAGE_GUARD;
    bool is_rwx = (bp == AOTX_WIN_PAGE_EXECUTE_READWRITE || bp == AOTX_WIN_PAGE_EXECUTE_WRITECOPY);
    if (is_rwx) W62_INC(g_proc.rwx_reject_count);
    struct w62_retired_code *ret = NULL;
    if (pthread_rwlock_wrlock(&g_mod_lock)) { w62_op_leave(); return AOTX_NTSTATUS_UNSUCCESSFUL; }
    if (bp != AOTX_WIN_PAGE_EXECUTE_READ || guard) {
        ret = w62_retire_range_locked(a->addr, a->size, false);
        w62_dcache_invalidate_range_locked(a->addr, a->size, true);
    }
    if (!is_rwx) w62_set_revoked(a->addr, a->size, bp == AOTX_WIN_PAGE_NOACCESS || guard || !bp);
    w62_invalidate_pages(a->addr, a->size);
    pthread_rwlock_unlock(&g_mod_lock);
    w62_push_and_drain_retired(ret);
    aotx_ntstatus_t st = is_rwx ? AOTX_NTSTATUS_ACCESS_DENIED : AOTX_NTSTATUS_SUCCESS;
    if (w62_in_arena(a->addr, a->size) && g_proc.hd.notify_memory_protect)
        st = w62_errno_to_ntstatus(g_proc.hd.notify_memory_protect(a->addr, (size_t)a->size, bp | guard));
    w62_op_leave();
    return st;
}

static aotx_ntstatus_t uc_notify_unmap(void *raw) {
    struct aotx_uc_mem_args *a = raw;
    if (!a || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    W62_INC(g_proc.notify_unmap_calls);
    uint64_t len = a->size;
    struct w62_retired_code *ret = NULL;
    if (pthread_rwlock_wrlock(&g_mod_lock) == 0) {
        if (!len) {
            for (unsigned i = 0; i < W62_MAX_MODULES; ++i)
                if (g_proc.modules[i].valid && g_proc.modules[i].base == a->addr) { len = g_proc.modules[i].size; break; }
            if (!len) len = W62_PAGE4K;
        }
        ret = w62_retire_range_locked(a->addr, len, true);
        w62_dcache_invalidate_range_locked(a->addr, len, true);
        w62_set_revoked(a->addr, len, true);
        w62_invalidate_pages(a->addr, len);
        w62_jit_clear_hotpages(a->addr, len);
        pthread_rwlock_unlock(&g_mod_lock);
    } else { w62_op_leave(); return AOTX_NTSTATUS_UNSUCCESSFUL; }
    w62_push_and_drain_retired(ret);
    if (!len) len = W62_PAGE4K;
    aotx_ntstatus_t st = AOTX_NTSTATUS_SUCCESS;
    if (w62_in_arena(a->addr, len) && g_proc.hd.notify_memory_unmap)
        st = w62_errno_to_ntstatus(g_proc.hd.notify_memory_unmap(a->addr, (size_t)len));
    w62_op_leave();
    return st;
}

static aotx_ntstatus_t uc_notify_map(void *raw) {
    struct aotx_uc_map_args *a = raw;
    if (!a || !a->base || !a->size || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    uint64_t psz = a->size; bool is_ec = false;
    if (!w62_pe_inspect(a->base, (size_t)a->size, &psz, NULL, NULL, &is_ec)) {
        w62_op_leave(); return AOTX_NTSTATUS_SUCCESS;
    }
    int rc = w62_register_module_internal(a->base, psz, (const char *)(uintptr_t)a->image_path_ptr, NULL, NULL, 0);
    w62_op_leave();
    a->mode = rc;
    return rc < 0 && rc != -EEXIST ? w62_errno_to_ntstatus(rc) : AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_get_context(void *raw) {
    struct aotx_uc_context_args *a = raw; struct w62_thread *t = w62_tls_current();
    if (!a || !a->win_ctx_ptr || !t) return AOTX_NTSTATUS_INVALID_PARAMETER;
    struct aotx_w62_win64_ctx *wc = (struct aotx_w62_win64_ctx *)(uintptr_t)a->win_ctx_ptr;
    uint32_t fl = a->context_flags ? a->context_flags : (wc->ContextFlags ? wc->ContextFlags : AOTX_W62_CTX_FULL);
    w62_thread_to_win(&t->ctx, t->guest_rip, wc, fl); wc->ContextFlags |= fl;
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_set_context(void *raw) {
    struct aotx_uc_context_args *a = raw; struct w62_thread *t = w62_tls_current();
    if (!a || !a->win_ctx_ptr || !t) return AOTX_NTSTATUS_INVALID_PARAMETER;
    const struct aotx_w62_win64_ctx *wc = (const struct aotx_w62_win64_ctx *)(uintptr_t)a->win_ctx_ptr;
    uint32_t fl = a->context_flags ? a->context_flags : (wc->ContextFlags ? wc->ContextFlags : AOTX_W62_CTX_FULL);
    w62_win_to_thread(wc, &t->ctx, &t->guest_rip, fl);
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_reset_consistent(void *raw) {
    struct aotx_uc_reset_args *a = raw; struct w62_thread *t = w62_tls_current();
    if (!a || !t) return AOTX_NTSTATUS_INVALID_PARAMETER;
    a->handled = 0;
    if (a->win_ctx_ptr) w62_win_to_thread((const struct aotx_w62_win64_ctx *)(uintptr_t)a->win_ctx_ptr,
                                          &t->ctx, &t->guest_rip, AOTX_W62_CTX_FULL);
    t->ctx.pending_exc_ptr = a->exception_record_ptr; t->ctx.pending_ctx_ptr = a->win_ctx_ptr;
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_get_telemetry(void *raw) {
    struct aotx_uc_telemetry_args *a = raw;
    if (!a) return AOTX_NTSTATUS_INVALID_PARAMETER;
    bool is_ready = w62_op_enter();
    if (a->out_ptr) w62_collect_telemetry_impl((struct aotx_w62_telemetry *)(uintptr_t)a->out_ptr, a->do_maps_scan != 0, is_ready);
    const char *p = (const char *)(uintptr_t)a->write_json_path_ptr;
    if ((p && *p) || !a->out_ptr) w62_write_telemetry_json_impl(p, is_ready);
    if (is_ready && a->process_exit) pgo_flush();
    if (is_ready) w62_op_leave();
    return AOTX_NTSTATUS_SUCCESS;
}

static aotx_ntstatus_t uc_enter_arena_x64(void *raw) {
    struct aotx_uc_arena_enter_args *a = raw; struct w62_thread *t = w62_tls_current();
    if (!a || !t || !t->hodll_ctx || !w62_op_enter()) return AOTX_NTSTATUS_INVALID_PARAMETER;
    if (!g_proc.hd.enter_x64) { w62_op_leave(); return AOTX_NTSTATUS_INVALID_PARAMETER; }
    struct aotx_w62_win64_ctx *wc = (struct aotx_w62_win64_ctx *)(uintptr_t)a->win_ctx_ptr;
    uint64_t saved_rsp = t->hodll_ctx->spill_gpr[4];
    if (wc) {
        /* Import DF as well, but keep the private HODLL stack. */
        w62_win_to_thread(wc, t->hodll_ctx, NULL, AOTX_W62_CTX_FULL);
        t->hodll_ctx->spill_gpr[4] = saved_rsp;
    }
    struct hodll_stats b = {0}, e = {0};
    if (g_proc.hd.get_stats) (void)g_proc.hd.get_stats(&b);
    int rc = g_proc.hd.enter_x64(t->hodll_ctx, a->target_rip, NULL);
    if (g_proc.hd.get_stats && g_proc.hd.get_stats(&e) == 0) {
        W62_ADD(g_proc.aot_hits, e.aot_hits - b.aot_hits);
        W62_ADD(g_proc.stage1_fallback_entries, e.stage1_deopts - b.stage1_deopts);
        W62_ADD(g_proc.l1_hits, e.l1_hits - b.l1_hits);
        W62_ADD(g_proc.l1_misses, e.l1_misses - b.l1_misses);
    }
    if (wc) {
        /* Return arithmetic flags and DF without exporting the arena RIP/RSP. */
        w62_thread_to_win(t->hodll_ctx, a->target_rip, wc, AOTX_W62_CTX_INTEGER | AOTX_W62_CTX_FLOATING_POINT);
        wc->EFlags = (wc->EFlags & ~0x0cd7u) | s1_gf(t->hodll_ctx);
    }
    a->rc = rc;
    w62_op_leave();
    return w62_errno_to_ntstatus(rc);
}

/* CPU32 shares the JIT banks, not the HODLL64 lifecycle. */
#include "w10_i386_run.h"
static aotx_ntstatus_t uc_wow64(void *opaque) {
    static _Atomic uint32_t gate;
    struct w10_call *a=opaque;
    if (!a || a->mode!=W62_MODE_X86_32) return AOTX_NTSTATUS_INVALID_PARAMETER;
    aotx_ntstatus_t rc=AOTX_NTSTATUS_SUCCESS;
    uint32_t bop=atomic_load(&gate);
    if (a->op==W10_PROCESS) {
        uint32_t empty=0;
        if (!a->bop || a->bop>UINT32_MAX-4) return AOTX_NTSTATUS_INVALID_PARAMETER;
        if (w62_jit_init_i386()) return AOTX_NTSTATUS_NO_MEMORY;
        if (atomic_compare_exchange_strong(&gate,&empty,a->bop)) ++wow64_init;
        else if (empty!=a->bop) return AOTX_NTSTATUS_INVALID_HANDLE;
    } else if (!bop || a->bop!=bop) return AOTX_NTSTATUS_INVALID_HANDLE;
    else switch (a->op) {
    case W10_THREAD:
        if (!a->fs_base) return AOTX_NTSTATUS_INVALID_PARAMETER;
        break;
    case W10_RUN: rc=i386_run(opaque); break;
    case W10_DETACH: i386_detach(); break;
    case W10_SIM_TRACE:
    case W10_SIM:
    case W10_SYSCALL:
        if (a->op!=W10_SYSCALL) ++wow64_sim_enter;
        if (!a->fs_base || !a->esp || a->esp>UINT32_MAX-8)
            rc=AOTX_NTSTATUS_ACCESS_VIOLATION;
        else if (a->eip!=bop) rc=AOTX_NTSTATUS_NOT_IMPLEMENTED;
        else if (a->op!=W10_SYSCALL) {
            a->args=a->esp+8; /* ret to ntdll stub, ret to caller, arguments */
            rc=AOTX_NTSTATUS_EMULATION_SYSCALL;
        } else if (a->args!=a->esp+8) rc=AOTX_NTSTATUS_INVALID_PARAMETER;
        else {
            uint64_t count=++wow64_syscall_exit;
            struct w62_thread *t=w62_tls_current();
            if (t && t->jit.i386 && !(count%1024)) i386_returns(t,a->eax);
            if (t && t->jit.i386 && (count<5 || !(count%1024) || a->eax==W10_NT_CONTINUE || a->eax==W10_NT_CONTINUE_EX || a->eax==W10_NT_TERMINATE_PROCESS))
                i386_stats(t,a->eax==W10_NT_TERMINATE_PROCESS?"NtTerminateProcess":(a->eax==W10_NT_CONTINUE||a->eax==W10_NT_CONTINUE_EX)?"NtContinue":"service",a->eax);
        }
        break;
    case W10_TERM:
        i386_detach();
        if (!atomic_load(&g_proc.ready)) w62_jit_shutdown();
        atomic_store(&gate,0); break;
    case W10_RECOVER: {
        struct w62_thread *t=w62_tls_current();
        if (t && t->jit.i386 && t->pending32) {
            *(struct w10_run *)opaque=t->fault32;
            t->pending32=false;
        }
        break;
    }
    case W10_RESET: break;
    case W10_FLUSH: {
        uint64_t faddr = a->esp ? a->eip : 0;
        uint64_t flen  = a->esp ? a->esp : (UINT64_C(1) << 32);
        w62_jit_invalidate_range(faddr, flen);
        w62_jit_dcache_invalidate_range(faddr, flen);
        w62_jit_reset_callret();
        break;
    }
    default: return AOTX_NTSTATUS_INVALID_PARAMETER;
    }
    a->wow64_init=wow64_init;
    a->wow64_sim_enter=wow64_sim_enter;
    a->wow64_syscall_exit=wow64_syscall_exit;
    const char *event = a->op==W10_PROCESS ? "BTCpuProcessInit" : a->op==W10_THREAD ? "BTCpuThreadInit" :
                        a->op==W10_TERM ? "BTCpuProcessTerm" : NULL;
    if (event) fprintf(stderr,"aotx_wow64: pid=%d %s wow64_init=%llu teb32=%08x\n",getpid(),event,
                       (unsigned long long)a->wow64_init,a->fs_base);
    if ((a->op==W10_SIM || a->op==W10_SIM_TRACE) && a->wow64_sim_enter==1) {
        struct aotx_wx_scan scan;
        int wx=aotx_scan_maps_path("/proc/self/maps",NULL,NULL,NULL,&scan) ? (int)scan.total_wx_count : -1;
        char hex[33]="unreadable";
        if (a->op==W10_SIM_TRACE) {
            const struct w10_trace *t=opaque;
            for (unsigned i=0;i<16;++i) snprintf(hex+2*i,3,"%02x",t->bytes[i]);
        }
        fprintf(stderr,"aotx_wow64: pid=%d BTCpuSimulate wow64_init=%llu wow64_sim_enter=%llu "
                "eip=%08x esp=%08x teb32=%08x code=%s wx=%d rc=%08x reason=%s\n",getpid(),
                (unsigned long long)a->wow64_init,(unsigned long long)a->wow64_sim_enter,
                a->eip,a->esp,a->fs_base,hex,wx,(unsigned)rc,
                rc==AOTX_NTSTATUS_NOT_IMPLEMENTED ? "no-i386-decoder" :
                rc==AOTX_NTSTATUS_EMULATION_SYSCALL ? "bop" : "invalid-context");
    }
    return rc;
}

__attribute__((visibility("default")))
const aotx_unixlib_entry_t __wine_unix_call_funcs[AOTX_UC_COUNT] = {
    [AOTX_UC_WOW64] = uc_wow64,
    [AOTX_UC_PROCESS_INIT] = uc_process_init,       [AOTX_UC_PROCESS_TERM] = uc_process_term,
    [AOTX_UC_THREAD_INIT]  = uc_thread_init,        [AOTX_UC_THREAD_TERM]  = uc_thread_term,
    [AOTX_UC_REGISTER_MODULE] = uc_register_module, [AOTX_UC_SIMULATE]     = uc_simulate,
    [AOTX_UC_FLUSH_ICACHE] = uc_flush_icache,       [AOTX_UC_NOTIFY_DIRTY] = uc_notify_dirty,
    [AOTX_UC_NOTIFY_PROTECT] = uc_notify_protect,   [AOTX_UC_NOTIFY_UNMAP] = uc_notify_unmap,
    [AOTX_UC_NOTIFY_MAP]   = uc_notify_map,         [AOTX_UC_GET_CONTEXT]  = uc_get_context,
    [AOTX_UC_SET_CONTEXT]  = uc_set_context,        [AOTX_UC_RESET_CONSISTENT] = uc_reset_consistent,
    [AOTX_UC_GET_TELEMETRY] = uc_get_telemetry,     [AOTX_UC_ENTER_ARENA_X64]  = uc_enter_arena_x64,
};

__attribute__((destructor))
static void w62_on_unload(void) {
    pthread_mutex_lock(&g_life_lock);
    bool was_ready = (atomic_load_explicit(&g_proc.ready, memory_order_acquire) != 0u);
    /* Same quiesce barrier as uc_process_term: stops new ops, drains active_ops==0,
     * flushes & frees g_pgo idempotently (fixes W6-4-N1). */
    w62_quiesce_and_teardown_pgo_locked();
    w62_dcache_save_modules_locked();
    if (was_ready && g_proc.telemetry_path[0]) {
        w62_write_telemetry_json_impl(NULL, true);
    }
    w62_dcache_teardown_locked();
    w62_jit_shutdown();
    w62_clear_gaps();
    pthread_mutex_lock(&g_adpf_lock);
    aotx_adpf_close_session_only(&g_proc.adpf);
    __atomic_store_n(&g_proc.adpf_active, false, __ATOMIC_RELEASE);
    g_proc.adpf_enabled = false;
    g_proc.pin_topology_enabled = false;
    pthread_mutex_unlock(&g_adpf_lock);
    if (atomic_exchange_explicit(&g_tls_key_ready, 0u, memory_order_acq_rel) == 2u)
        (void)pthread_key_delete(g_tls_key);
    pthread_mutex_unlock(&g_life_lock);
}
