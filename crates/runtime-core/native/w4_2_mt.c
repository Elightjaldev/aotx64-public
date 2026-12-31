/* W4-2: Multi-threaded per-thread TLS isolation + thread-safe VEH registry +
 * per-thread sigaltstack SIGSEGV dispatch (zero emutls / zero locks in signal handler). */
#define _GNU_SOURCE
#include "w4_2_mt.h"
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <ucontext.h>
#include <unistd.h>

/* F1: Lock-free async-signal-safe TID -> TLS table (0 emutls / 0 libc calls on aarch64). */
struct aotx_mt_tls_slot {
    _Atomic pid_t tid; /* 0 = free, -1 = claiming, >0 = published kernel tid */
    _Atomic(struct aotx_mt_tls_state *) state;
};

static struct aotx_mt_tls_slot g_tls_slots[AOTX_MT_MAX_THREADS];
static struct sigaction g_mt_old_segv, g_mt_old_bus;
static int g_mt_sig_installed;

static inline pid_t mt_gettid_async_safe(void) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = __NR_gettid;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return (pid_t)x0;
#else
    return (pid_t)syscall(SYS_gettid);
#endif
}

static inline struct aotx_mt_tls_state *mt_tls_lookup_async_safe(void) {
    pid_t self = mt_gettid_async_safe();
    for (uint32_t i = 0; i < AOTX_MT_MAX_THREADS; i++) {
        if (atomic_load_explicit(&g_tls_slots[i].tid, memory_order_acquire) ==
            self) {
            return atomic_load_explicit(&g_tls_slots[i].state,
                                        memory_order_acquire);
        }
    }
    return NULL;
}

static int mt_tls_register(struct aotx_mt_tls_state *tls) {
    pid_t self = mt_gettid_async_safe();
    for (uint32_t i = 0; i < AOTX_MT_MAX_THREADS; i++) {
        if (atomic_load_explicit(&g_tls_slots[i].tid, memory_order_acquire) ==
            self) {
            atomic_store_explicit(&g_tls_slots[i].state, tls,
                                  memory_order_release);
            tls->tls_slot_idx = (int32_t)i;
            return 0;
        }
    }
    for (uint32_t i = 0; i < AOTX_MT_MAX_THREADS; i++) {
        pid_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_tls_slots[i].tid, &expected, (pid_t)-1, memory_order_acq_rel,
                memory_order_relaxed)) {
            atomic_store_explicit(&g_tls_slots[i].state, tls,
                                  memory_order_release);
            atomic_store_explicit(&g_tls_slots[i].tid, self,
                                  memory_order_release);
            tls->tls_slot_idx = (int32_t)i;
            return 0;
        }
    }
    return -ENOSPC;
}

static void mt_tls_unregister(struct aotx_mt_tls_state *tls) {
    if (!tls || tls->tls_slot_idx < 0 ||
        (uint32_t)tls->tls_slot_idx >= AOTX_MT_MAX_THREADS)
        return;
    uint32_t idx = (uint32_t)tls->tls_slot_idx;
    if (atomic_load_explicit(&g_tls_slots[idx].state, memory_order_acquire) ==
        tls) {
        atomic_store_explicit(&g_tls_slots[idx].state, NULL,
                              memory_order_release);
        atomic_store_explicit(&g_tls_slots[idx].tid, (pid_t)0,
                              memory_order_release);
    }
    tls->tls_slot_idx = -1;
}

struct aotx_mt_tls_state *aotx_mt_current_tls(void) {
    return mt_tls_lookup_async_safe();
}

/* ---- Thread-safe VEH registry (rwlock + snapshot dispatch + epoch drain) ---- */

int aotx_mt_veh_init(struct aotx_mt_veh_registry *reg) {
    if (!reg)
        return -EINVAL;
    memset(reg, 0, sizeof(*reg));
    if (pthread_rwlock_init(&reg->lock, NULL) != 0)
        return -errno;
    if (pthread_mutex_init(&reg->drain_lock, NULL) != 0) {
        int e = errno;
        pthread_rwlock_destroy(&reg->lock);
        return -e;
    }
    reg->next_handle = 1ULL;
    atomic_store_explicit(&reg->dispatch_epoch, 0u, memory_order_relaxed);
    atomic_store_explicit(&reg->in_flight[0], 0ULL, memory_order_relaxed);
    atomic_store_explicit(&reg->in_flight[1], 0ULL, memory_order_relaxed);
    atomic_store_explicit(&reg->generation, 1ULL, memory_order_relaxed);
    return 0;
}

void aotx_mt_veh_destroy(struct aotx_mt_veh_registry *reg) {
    if (!reg)
        return;
    pthread_mutex_destroy(&reg->drain_lock);
    pthread_rwlock_destroy(&reg->lock);
    memset(reg, 0, sizeof(*reg));
}

uint64_t aotx_mt_veh_add(struct aotx_mt_veh_registry *reg, int first,
                         aotx_mt_veh_fn fn, void *user) {
    if (!reg || !fn)
        return 0;
    pthread_rwlock_wrlock(&reg->lock);
    if (reg->count >= AOTX_MT_MAX_VEH) {
        pthread_rwlock_unlock(&reg->lock);
        return 0;
    }
    uint64_t h = reg->next_handle++;
    if (first && reg->count > 0) {
        memmove(&reg->entries[1], &reg->entries[0],
                reg->count * sizeof(struct aotx_mt_veh_entry));
        reg->entries[0] = (struct aotx_mt_veh_entry){h, fn, user};
    } else {
        reg->entries[reg->count] = (struct aotx_mt_veh_entry){h, fn, user};
    }
    reg->count++;
    atomic_fetch_add_explicit(&reg->generation, 1ULL, memory_order_release);
    atomic_fetch_add_explicit(&reg->total_adds, 1ULL, memory_order_relaxed);
    pthread_rwlock_unlock(&reg->lock);
    return h;
}

int aotx_mt_veh_remove(struct aotx_mt_veh_registry *reg, uint64_t handle) {
    if (!reg || !handle)
        return 0;

    struct aotx_mt_tls_state *self_tls = mt_tls_lookup_async_safe();
    int in_self_dispatch =
        (self_tls && (self_tls->veh_dispatch_ep_count[0] +
                      self_tls->veh_dispatch_ep_count[1]) > 0);
    if (!in_self_dispatch)
        pthread_mutex_lock(&reg->drain_lock);

    pthread_rwlock_wrlock(&reg->lock);
    int found = 0;
    for (uint32_t i = 0; i < reg->count; i++) {
        if (reg->entries[i].handle == handle) {
            if (i + 1u < reg->count) {
                memmove(&reg->entries[i], &reg->entries[i + 1u],
                        (reg->count - i - 1u) * sizeof(struct aotx_mt_veh_entry));
            }
            reg->count--;
            found = 1;
            atomic_fetch_add_explicit(&reg->generation, 1ULL,
                                      memory_order_release);
            atomic_fetch_add_explicit(&reg->total_removes, 1ULL,
                                      memory_order_relaxed);
            break;
        }
    }
    uint32_t old_ep = 0;
    if (found && !in_self_dispatch) {
        old_ep = atomic_load_explicit(&reg->dispatch_epoch,
                                      memory_order_relaxed) &
                 1u;
        atomic_store_explicit(&reg->dispatch_epoch, old_ep ^ 1u,
                              memory_order_release);
    }
    pthread_rwlock_unlock(&reg->lock);

    /* F5: Wait for all dispatches that snapshotted before removal (old_ep) to finish
     * so caller may safely free `user` / unload callback immediately after return. */
    if (found && !in_self_dispatch) {
        while (atomic_load_explicit(&reg->in_flight[old_ep],
                                    memory_order_acquire) > 0ULL) {
            sched_yield();
        }
    }
    if (!in_self_dispatch)
        pthread_mutex_unlock(&reg->drain_lock);
    return found;
}

int32_t aotx_mt_veh_dispatch(struct aotx_mt_veh_registry *reg,
                             struct aotx_mt_tls_state *tls, uint32_t exc_code,
                             uint64_t fault_va, int is_write) {
    if (!reg || !tls)
        return 0;
    struct aotx_mt_veh_entry snap[AOTX_MT_MAX_VEH];
    pthread_rwlock_rdlock(&reg->lock);
    uint32_t ep =
        atomic_load_explicit(&reg->dispatch_epoch, memory_order_acquire) & 1u;
    atomic_fetch_add_explicit(&reg->in_flight[ep], 1ULL, memory_order_acq_rel);
    uint32_t n = reg->count;
    if (n > 0)
        memcpy(snap, reg->entries, n * sizeof(struct aotx_mt_veh_entry));
    pthread_rwlock_unlock(&reg->lock);

    atomic_fetch_add_explicit(&reg->total_dispatches, 1ULL,
                              memory_order_relaxed);
    tls->veh_dispatch_ep_count[ep]++;
    int32_t res = 0;
    for (uint32_t i = 0; i < n; i++) {
        int32_t ret = snap[i].fn(tls, exc_code, fault_va, is_write, snap[i].user);
        if (ret == -1) {
            res = -1;
            break;
        }
    }
    tls->veh_dispatch_ep_count[ep]--;
    atomic_fetch_sub_explicit(&reg->in_flight[ep], 1ULL, memory_order_release);
    return res;
}

/* ---- Per-thread signal handler (zero shared mutable state, zero locks) ---- */

#if defined(__aarch64__)
static int parse_esr_write(const ucontext_t *uc, int fallback) {
    const uint8_t *buf = uc->uc_mcontext.__reserved;
    size_t rem = sizeof(uc->uc_mcontext.__reserved);
    while (rem >= sizeof(struct _aarch64_ctx)) {
        struct _aarch64_ctx hdr;
        __builtin_memcpy(&hdr, buf, sizeof(hdr));
        size_t sz = hdr.size;
        if (!hdr.magic || sz < sizeof(hdr) || sz > rem || (sz & 15u))
            break;
        if (hdr.magic == ESR_MAGIC && sz >= sizeof(struct esr_context)) {
            uint64_t esr = 0;
            __builtin_memcpy(&esr, buf + offsetof(struct esr_context, esr), 8);
            return (int)((esr >> 6) & 1u);
        }
        buf += sz;
        rem -= sz;
    }
    return fallback;
}
#endif

static void w4_2_mt_sig_handler(int signo, siginfo_t *info, void *raw) {
    struct aotx_mt_tls_state *tls = mt_tls_lookup_async_safe();
    if (!tls || !tls->in_guarded_access || !info || info->si_code <= 0) {
        const struct sigaction *old =
            (signo == SIGBUS) ? &g_mt_old_bus : &g_mt_old_segv;
        if ((old->sa_flags & SA_SIGINFO) && old->sa_sigaction) {
            old->sa_sigaction(signo, info, raw);
            return;
        }
        if (!(old->sa_flags & SA_SIGINFO) && old->sa_handler != SIG_DFL &&
            old->sa_handler != SIG_IGN) {
            old->sa_handler(signo);
            return;
        }
        _exit(128 + signo);
    }
    uintptr_t cur_sp = 0;
#if defined(__aarch64__)
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
#else
    volatile uint8_t marker = 0;
    cur_sp = (uintptr_t)&marker;
#endif
    uintptr_t alt_lo = (uintptr_t)tls->alt_stack;
    tls->last_ran_on_altstack =
        (cur_sp >= alt_lo && (cur_sp - alt_lo) < sizeof(tls->alt_stack)) ? 1 : 0;
    if (tls->last_ran_on_altstack)
        tls->altstack_trap_count++;
    tls->last_fault_va = (uint64_t)(uintptr_t)info->si_addr;
    tls->last_fault_signo = signo;
#if defined(__aarch64__)
    tls->last_fault_is_write =
        parse_esr_write((const ucontext_t *)raw, tls->last_fault_is_write);
#elif defined(__x86_64__)
    if (raw) {
        const ucontext_t *uc = (const ucontext_t *)raw;
        tls->last_fault_is_write = (int)((uc->uc_mcontext.gregs[REG_ERR] >> 1) & 1);
    }
#else
    (void)raw;
#endif
    tls->in_guarded_access = 0;
    siglongjmp(tls->fault_jmp, 1);
}

int aotx_mt_install_sig_handlers(void) {
    if (g_mt_sig_installed)
        return 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = w4_2_mt_sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGSEGV);
    sigaddset(&sa.sa_mask, SIGBUS);
    if (sigaction(SIGSEGV, &sa, &g_mt_old_segv) != 0)
        return -errno;
    if (sigaction(SIGBUS, &sa, &g_mt_old_bus) != 0) {
        sigaction(SIGSEGV, &g_mt_old_segv, NULL);
        return -errno;
    }
    g_mt_sig_installed = 1;
    return 0;
}

void aotx_mt_uninstall_sig_handlers(void) {
    if (!g_mt_sig_installed)
        return;
    sigaction(SIGSEGV, &g_mt_old_segv, NULL);
    sigaction(SIGBUS, &g_mt_old_bus, NULL);
    g_mt_sig_installed = 0;
}

/* Forward declaration for hardware-trapped Stage 1A write-tracking step. */
static enum aotx_s1_status
w4_2_mt_guarded_interp_step(struct aotx_smc_tracker *smc,
                            struct aotx_thread_context *ctx, uint64_t *rip_io,
                            void *user);

/* ---- Per-thread TLS initialization & teardown ---- */

int aotx_mt_thread_init(struct aotx_mt_tls_state *tls, uint32_t tid,
                        uint64_t cookie, struct aotx_vmem_arena *vmem,
                        size_t jit_arena_bytes, uint32_t jit_max_slots,
                        uint8_t *jit_dump_buf, size_t jit_dump_cap) {
    if (!tls)
        return -EINVAL;
    memset(tls, 0, sizeof(*tls));
    tls->tls_slot_idx = -1;
    tls->thread_id = tid;
    tls->thread_cookie = cookie;

    tls->ctx.magic = AOTX_CTX_MAGIC;
    tls->ctx.abi_version = AOTX_ABI_VERSION;
    tls->ctx.cf_style = AOTX_CF_DIRTY;
    tls->ctx.host_tramp_sp =
        ((uintptr_t)(tls->host_tramp_stack + sizeof(tls->host_tramp_stack))) &
        ~15ULL;
    tls->ctx.alt_stack_top =
        (uint64_t)(uintptr_t)(tls->alt_stack + sizeof(tls->alt_stack));
    tls->ctx.rev_thunk_frames_ptr = (uint64_t)(uintptr_t)&tls->rev_stack;
    tls->ctx.mxcsr = 0x1f80u;
    tls->ctx.eflags_mat = 0x2u;
    tls->rev_stack.max_depth = AOTX_W3_2_MAX_REV_DEPTH;

    uint64_t rsp =
        ((uintptr_t)(tls->guest_stack + sizeof(tls->guest_stack) - 64) & ~15ULL) -
        8ULL;
    *(uint64_t *)(uintptr_t)rsp = 0;
    tls->ctx.spill_gpr[4] = rsp;

    stack_t st = {.ss_sp = tls->alt_stack,
                  .ss_size = sizeof(tls->alt_stack),
                  .ss_flags = 0};
    if (sigaltstack(&st, &tls->old_altstack) != 0)
        return -errno;
    tls->altstack_installed = 1;

    int rc = 0;
    if (jit_max_slots > AOTX_S1_MAX_JIT_SLOTS) {
        rc = -EINVAL;
        goto fail;
    }

    aotx_s1_engine_init(&tls->s1_eng, AOTX_S1_DEFAULT_HOT, AOTX_S1_DEFAULT_STEPS);
    if (aotx_s1_add_region(&tls->s1_eng, (uintptr_t)tls->guest_stack,
                           sizeof(tls->guest_stack),
                           AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE) != 0) {
        rc = -EINVAL;
        goto fail;
    }
    if (vmem) {
        if (aotx_s1_add_region(&tls->s1_eng, (uintptr_t)vmem->guest_base,
                               vmem->total_bytes,
                               AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE |
                                   AOTX_S1_MEM_EXEC) != 0) {
            rc = -EINVAL;
            goto fail;
        }
    }

#if defined(__aarch64__)
    if (jit_arena_bytes > 0 && jit_max_slots > 0) {
        if (aotx_s1_jit_init(&tls->jit_cache, jit_arena_bytes, jit_max_slots,
                             jit_dump_buf, jit_dump_cap) != 0) {
            rc = -ENOMEM;
            goto fail;
        }
        tls->s1_eng.jit = &tls->jit_cache;
    }
    aotx_smc_init(&tls->smc, vmem, &tls->s1_eng,
                  (jit_arena_bytes > 0 && jit_max_slots > 0) ? &tls->jit_cache
                                                             : NULL);
#else
    (void)jit_arena_bytes;
    (void)jit_dump_buf;
    (void)jit_dump_cap;
    aotx_smc_init(&tls->smc, vmem, &tls->s1_eng, NULL);
#endif
    if (vmem) {
        tls->smc.step_interp_hook = w4_2_mt_guarded_interp_step;
        tls->smc.step_interp_user = tls;
    }
    rc = mt_tls_register(tls);
    if (rc != 0)
        goto fail;
    return 0;

fail:
    /* F3: Complete rollback of any partially initialized state (no dangling altstack). */
    mt_tls_unregister(tls);
#if defined(__aarch64__)
    if (tls->jit_cache.enabled)
        aotx_s1_jit_destroy(&tls->jit_cache);
#endif
    if (tls->altstack_installed) {
        sigaltstack(&tls->old_altstack, NULL);
        tls->altstack_installed = 0;
    }
    return rc;
}

void aotx_mt_thread_destroy(struct aotx_mt_tls_state *tls) {
    if (!tls)
        return;
    mt_tls_unregister(tls);
#if defined(__aarch64__)
    if (tls->jit_cache.enabled)
        aotx_s1_jit_destroy(&tls->jit_cache);
#endif
    if (tls->altstack_installed) {
        sigaltstack(&tls->old_altstack, NULL);
        tls->altstack_installed = 0;
    }
}

/* Perform real hardware load/store to guest_base; trap SIGSEGV via per-thread
 * sigaltstack and validate full [addr, addr+8) range across all 4 KiB subpages
 * before alias emulation + thread-safe VEH dispatch (F4/INV-7). */
uint32_t aotx_mt_guarded_access(struct aotx_mt_tls_state *tls,
                                struct aotx_vmem_arena *vm,
                                struct aotx_mt_veh_registry *veh,
                                uint64_t addr, int is_write, uint64_t *val_io) {
    if (!tls || !vm || !val_io)
        return AOTX_STATUS_ACCESS_VIOLATION_42;

    uint64_t base = (uint64_t)(uintptr_t)vm->guest_base;
    /* F4: Overflow-safe range check against vm->total_bytes before any hardware access. */
    if (addr < base || 8u > vm->total_bytes ||
        (addr - base) > vm->total_bytes - 8u) {
        uint32_t code = AOTX_STATUS_ACCESS_VIOLATION_42;
        tls->last_fault_va = addr;
        tls->last_fault_is_write = is_write;
        if (veh) {
            tls->exc_depth++;
            int32_t vret = aotx_mt_veh_dispatch(veh, tls, code, addr, is_write);
            tls->exc_depth--;
            if (vret == -1)
                return 0;
        }
        return code;
    }

    tls->last_fault_is_write = is_write;
    tls->last_fault_va = 0;
    tls->last_ran_on_altstack = 0;

    if (sigsetjmp(tls->fault_jmp, 1) == 0) {
        tls->in_guarded_access = 1;
        volatile uint64_t *ptr = (volatile uint64_t *)(uintptr_t)addr;
        if (is_write) {
            *ptr = *val_io;
        } else {
            *val_io = *ptr;
        }
        tls->in_guarded_access = 0;
        return 0; /* Hardware granule allowed direct access (fast path)! */
    }

    /* Trapped SIGSEGV on this thread's sigaltstack -> validate full [addr, addr+8)
     * across EVERY spanned 4 KiB subpage before rw_alias access (F4). */
    tls->handled_faults++;
    struct aotx_vmem_fault_result fr;
    memset(&fr, 0, sizeof(fr));
    int rc = is_write
                 ? aotx_vmem_checked_write(vm, addr, val_io, 8u, &tls->smc,
                                           &tls->ctx, &fr)
                 : aotx_vmem_checked_read(vm, addr, val_io, 8u, &fr);
    if (rc == 0)
        return 0;

    uint32_t code = fr.ntstatus ? fr.ntstatus : AOTX_STATUS_ACCESS_VIOLATION_42;
    if (veh) {
        tls->exc_depth++;
        int32_t vret =
            aotx_mt_veh_dispatch(veh, tls, code, tls->last_fault_va, is_write);
        tls->exc_depth--;
        if (vret == -1)
            return 0;
    }
    return code;
}

/* Execute one Stage 1A guest instruction with full INV-7 PROT_NONE fetch support
 * and per-thread hardware SIGSEGV write/read tracking (F2/F7, zero RWX). */
static enum aotx_s1_status
w4_2_mt_guarded_interp_step(struct aotx_smc_tracker *smc,
                            struct aotx_thread_context *ctx, uint64_t *rip_io,
                            void *user) {
    struct aotx_mt_tls_state *tls = (struct aotx_mt_tls_state *)user;
    if (!tls || !smc || !smc->vmem || !g_mt_sig_installed)
        return aotx_s1_step_interp(smc->eng, ctx, rip_io);

    struct aotx_vmem_arena *vm = smc->vmem;
    uint64_t rip = *rip_io;
    uint64_t vm_base = (uint64_t)(uintptr_t)vm->guest_base;
    uint64_t alias_base = (uint64_t)(uintptr_t)vm->rw_alias;
    int in_vmem = (rip >= vm_base && (rip - vm_base) < vm->total_bytes);

    /* F2: Validate 4 KiB VPROT_EXEC strictly; if granule is PROT_NONE, fetch bytes
     * through rw_alias scoped strictly to validated RX bytes without lowering PROT_NONE. */
    size_t rem = 15;
    int use_alias = 0;
    if (in_vmem) {
        uint32_t exec_nt = 0;
        if (aotx_vmem_check_exec_span(vm, rip, 1, &exec_nt) != 0) {
            smc->eng->last_ntstatus = exec_nt;
            return AOTX_S1_ERR_BOUNDS;
        }
        size_t off = rip - vm_base;
        if (rem > vm->total_bytes - off) rem = vm->total_bytes - off;
        size_t first = AOTX_VMEM_SUBPAGE_SIZE - off % AOTX_VMEM_SUBPAGE_SIZE;
        use_alias = rem < 15 || first < rem || aotx_vmem_granule_posix_prot(vm, rip) == PROT_NONE;
        if (first < rem && aotx_vmem_peek_exec_span(vm, rip + first, rem - first))
            rem = first;
    }

    int prev_wr = tls->last_fault_is_write;
    uint64_t prev_va = tls->last_fault_va;
    int prev_alt = tls->last_ran_on_altstack;
    tls->last_fault_is_write = 0;
    tls->last_fault_va = 0;
    tls->last_ran_on_altstack = 0;

    if (sigsetjmp(tls->fault_jmp, 1) == 0) {
        tls->in_guarded_access = 1;
        enum aotx_s1_status st;
        if (use_alias) {
            struct aotx_s1_engine step_eng = *smc->eng;
            /* Never let the fetch window extend into a neighbouring region. */
            for (uint32_t i = 0; i < step_eng.region_count; ++i)
                step_eng.regions[i].perms &= ~AOTX_S1_MEM_EXEC;
            step_eng.fetch_bias = alias_base - vm_base;
            if (aotx_s1_add_region(&step_eng, rip + step_eng.fetch_bias, rem,
                                   AOTX_S1_MEM_EXEC) != 0) {
                tls->in_guarded_access = 0;
                return AOTX_S1_ERR_INTERNAL;
            }
            st = aotx_s1_step_interp(&step_eng, ctx, rip_io);
            tls->in_guarded_access = 0;
            tls->last_fault_is_write = prev_wr;
            tls->last_fault_va = prev_va;
            tls->last_ran_on_altstack = prev_alt;
            smc->eng->steps_executed = step_eng.steps_executed;
            smc->eng->rdtsc_counter = step_eng.rdtsc_counter;
            smc->eng->last_ntstatus = step_eng.last_ntstatus;
            /* Charge GUARD/AV only if the decoder actually needed that byte. */
            if (step_eng.fetch_fault_rip == rip + rem) {
                uint32_t nt = 0;
                aotx_vmem_check_exec_span(vm, rip + rem, 1, &nt);
                smc->eng->last_ntstatus = nt ? nt : AOTX_STATUS_ACCESS_VIOLATION_42;
                return AOTX_S1_ERR_BOUNDS;
            }
            return st;
        }
        st = aotx_s1_step_interp(smc->eng, ctx, rip_io);
        tls->in_guarded_access = 0;
        tls->last_fault_is_write = prev_wr;
        tls->last_fault_va = prev_va;
        tls->last_ran_on_altstack = prev_alt;
        return st;
    }

    /* Hardware SIGSEGV caught on tls->alt_stack during guest Stage 1A memory op! */
    tls->handled_faults++;
    struct aotx_vmem_fault_result fr;
    memset(&fr, 0, sizeof(fr));

    /* Read faulting instruction bytes safely via rw_alias if inside vmem (never re-fault!). */
    uint8_t window[15];
    const uint8_t *ins = (const uint8_t *)(uintptr_t)rip;
    if (in_vmem) {
        memcpy(window, vm->rw_alias + (rip - vm_base), rem);
        ins = window;
    }
    uint8_t b0 = ins[0];

    /* F2: Distinguish write faults vs read/fetch faults using hardware ESR/REG_ERR! */
    if (tls->last_fault_is_write == 1) {
        /* Case 1: REP STOSB (F3 AA) or STOSB (AA). */
        if ((b0 == 0xF3u && rem > 1 && ins[1] == 0xAAu) || b0 == 0xAAu) {
            int is_rep = (b0 == 0xF3u);
            uint64_t cnt = is_rep ? ctx->spill_gpr[1] : 1ULL;
            if (cnt == 0ULL) {
                *rip_io = rip + (is_rep ? 2ULL : 1ULL);
                return AOTX_S1_OK;
            }
            int df = ctx->df_flag != 0;
            uint64_t rdi = ctx->spill_gpr[7];
            if (df && rdi < cnt - 1ULL) {
                smc->eng->last_ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
                return AOTX_S1_ERR_BOUNDS;
            }
            uint64_t dst_lo = df ? (rdi - (cnt - 1ULL)) : rdi;
            uint8_t al = (uint8_t)ctx->spill_gpr[0];
            uint8_t buf[256];
            if (cnt <= sizeof(buf)) {
                memset(buf, al, (size_t)cnt);
                if (aotx_vmem_checked_write(vm, dst_lo, buf, (size_t)cnt, smc,
                                            ctx, &fr) == 0) {
                    ctx->spill_gpr[7] = df ? (rdi - cnt) : (rdi + cnt);
                    if (is_rep)
                        ctx->spill_gpr[1] = 0;
                    *rip_io = rip + (is_rep ? 2ULL : 1ULL);
                    smc->eng->steps_executed += cnt;
                    tls->smc_hw_write_traps++;
                    return AOTX_S1_OK;
                }
            }
            smc->eng->last_ntstatus =
                fr.ntstatus ? fr.ntstatus : AOTX_STATUS_ACCESS_VIOLATION_42;
            return AOTX_S1_ERR_BOUNDS;
        }

        /* Case 2: [REX] 89 /r (MOV [mem], r32/r64) or [REX] 88 /r (MOV [mem], r8). */
        size_t pos = 0;
        uint8_t rex = 0;
        if ((b0 & 0xF0u) == 0x40u) {
            rex = b0;
            pos = 1;
        }
        if (pos >= rem) goto truncated;
        uint8_t op = ins[pos++];
        if (op == 0x89u || op == 0x88u) {
            if (pos >= rem) goto truncated;
            uint8_t modrm = ins[pos++];
            uint8_t mod = modrm >> 6;
            uint8_t reg = ((modrm >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
            uint8_t rm_low = modrm & 7u;
            if (mod != 3u) {
                int disp = 0;
                if (rm_low == 4u) {
                    if (pos >= rem) goto truncated;
                    uint8_t sib = ins[pos++];
                    if (mod == 0u && (sib & 7u) == 5u)
                        disp = 4;
                } else if (mod == 0u && rm_low == 5u) {
                    disp = 4;
                }
                if (mod == 1u)
                    disp = 1;
                else if (mod == 2u)
                    disp = 4;
                if ((size_t)disp > rem - pos) goto truncated;
                pos += (size_t)disp;

                size_t len = (op == 0x88u) ? 1u : ((rex & 8u) ? 8u : 4u);
                uint64_t val = 0;
                /* F7: 0x88 without REX and reg 4..7 encodes AH/CH/DH/BH! */
                if (op == 0x88u && rex == 0u && reg >= 4u && reg <= 7u) {
                    val = (ctx->spill_gpr[reg - 4u] >> 8) & 0xFFULL;
                } else {
                    val = ctx->spill_gpr[reg];
                }
                if (aotx_vmem_checked_write(vm, tls->last_fault_va, &val, len,
                                            smc, ctx, &fr) == 0) {
                    *rip_io = rip + pos;
                    smc->eng->steps_executed++;
                    tls->smc_hw_write_traps++;
                    return AOTX_S1_OK;
                }
            }
        }

        if (!fr.ntstatus)
            fr = aotx_vmem_classify_fault(vm, tls->last_fault_va, 1);
        smc->eng->last_ntstatus =
            fr.ntstatus ? fr.ntstatus : AOTX_STATUS_ACCESS_VIOLATION_42;
        return AOTX_S1_ERR_BOUNDS;
    }

    /* F2: Read fault (last_fault_is_write == 0) on a PROT_NONE granule!
     * Emulate [REX] 8B /r (MOV r32/r64, [mem]) or [REX] 8A /r (MOV r8, [mem])
     * through rw_alias after strict 4 KiB read/GUARD/NOACCESS validation. */
    size_t pos = 0;
    uint8_t rex = 0;
    if ((b0 & 0xF0u) == 0x40u) {
        rex = b0;
        pos = 1;
    }
    if (pos >= rem) goto truncated;
    uint8_t op = ins[pos++];
    if (op == 0x8Bu || op == 0x8Au) {
        if (pos >= rem) goto truncated;
        uint8_t modrm = ins[pos++];
        uint8_t mod = modrm >> 6;
        uint8_t reg = ((modrm >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
        uint8_t rm_low = modrm & 7u;
        if (mod != 3u) {
            int disp = 0;
            if (rm_low == 4u) {
                if (pos >= rem) goto truncated;
                uint8_t sib = ins[pos++];
                if (mod == 0u && (sib & 7u) == 5u)
                    disp = 4;
            } else if (mod == 0u && rm_low == 5u) {
                disp = 4;
            }
            if (mod == 1u)
                disp = 1;
            else if (mod == 2u)
                disp = 4;
            if ((size_t)disp > rem - pos) goto truncated;
            pos += (size_t)disp;

            size_t len = (op == 0x8Au) ? 1u : ((rex & 8u) ? 8u : 4u);
            uint64_t val = 0;
            if (aotx_vmem_checked_read(vm, tls->last_fault_va, &val, len,
                                       &fr) == 0) {
                if (op == 0x8Au) {
                    if (rex == 0u && reg >= 4u && reg <= 7u) {
                        uint64_t cur = ctx->spill_gpr[reg - 4u];
                        ctx->spill_gpr[reg - 4u] =
                            (cur & ~0xFF00ULL) | ((val & 0xFFULL) << 8);
                    } else {
                        ctx->spill_gpr[reg] =
                            (ctx->spill_gpr[reg] & ~0xFFULL) | (val & 0xFFULL);
                    }
                } else if (len == 4u) {
                    ctx->spill_gpr[reg] = (uint32_t)val;
                } else {
                    ctx->spill_gpr[reg] = val;
                }
                *rip_io = rip + pos;
                smc->eng->steps_executed++;
                tls->hw_read_traps++;
                return AOTX_S1_OK;
            }
        }
    }

    if (!fr.ntstatus)
        fr = aotx_vmem_classify_fault(vm, tls->last_fault_va, 0);
    smc->eng->last_ntstatus =
        fr.ntstatus ? fr.ntstatus : AOTX_STATUS_ACCESS_VIOLATION_42;
    return AOTX_S1_ERR_BOUNDS;

truncated:
    smc->eng->last_ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
    return AOTX_S1_ERR_BOUNDS;
}
