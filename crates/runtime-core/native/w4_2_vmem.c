/* W4-2: Virtual 4 KiB subpage permission manager over 16 KiB host granule
 * (INV-5 strict W^X, INV-6 I-Cache flush, INV-7 4K-over-16K, INV-8 deterministic
 * smc_epoch & thrash control). Portable to Android ARM64 and host ASan/TSan. */
#define _GNU_SOURCE
#include "w4_2_vmem.h"
#include <sched.h>
#include <errno.h>
#include <linux/memfd.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static inline int vmem_lock_timed(struct aotx_vmem_arena *vm) {
    if (!atomic_load_explicit(&vm->lock_prof_enabled, memory_order_relaxed)) {
        pthread_mutex_lock(&vm->lock);
        return 0;
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_mutex_lock(&vm->lock);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (vm->lock_prof_depth == 0u) {
        int64_t ns = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000000000LL + (int64_t)(t1.tv_nsec - t0.tv_nsec);
        if (ns > 0) vm->lock_wait_ns_total += (uint64_t)ns;
        vm->lock_acquires++;
    }
    vm->lock_prof_depth++;
    return 1;
}

static inline void vmem_unlock_timed(struct aotx_vmem_arena *vm, int tracked) {
    if (tracked && vm->lock_prof_depth > 0u) vm->lock_prof_depth--;
    pthread_mutex_unlock(&vm->lock);
}

static uint32_t win_to_vprot(uint32_t wp, int *rejected_rwx) {
    *rejected_rwx = 0;
    uint32_t base = wp & ~AOTX_WIN_PAGE_GUARD;
    uint32_t guard = (wp & AOTX_WIN_PAGE_GUARD) ? AOTX_VPROT_GUARD : 0u;
    if (base == AOTX_WIN_PAGE_EXECUTE_READWRITE ||
        base == AOTX_WIN_PAGE_EXECUTE_WRITECOPY) {
        *rejected_rwx = 1;
        return 0;
    }
    if (base == AOTX_WIN_PAGE_NOACCESS)
        return AOTX_VPROT_NONE | guard;
    if (base == AOTX_WIN_PAGE_READONLY)
        return AOTX_VPROT_READ | guard;
    if (base == AOTX_WIN_PAGE_READWRITE)
        return AOTX_VPROT_READ | AOTX_VPROT_WRITE | guard;
    if (base == AOTX_WIN_PAGE_EXECUTE_READ)
        return AOTX_VPROT_READ | AOTX_VPROT_EXEC | guard;
    *rejected_rwx = 1;
    return 0;
}

static uint32_t vprot_to_win(uint32_t vp) {
    uint32_t g = (vp & AOTX_VPROT_GUARD) ? AOTX_WIN_PAGE_GUARD : 0u;
    uint32_t b = vp & ~AOTX_VPROT_GUARD;
    if (b == AOTX_VPROT_NONE)
        return AOTX_WIN_PAGE_NOACCESS | g;
    if (b == (AOTX_VPROT_READ | AOTX_VPROT_EXEC))
        return AOTX_WIN_PAGE_EXECUTE_READ | g;
    if (b == (AOTX_VPROT_READ | AOTX_VPROT_WRITE))
        return AOTX_WIN_PAGE_READWRITE | g;
    return AOTX_WIN_PAGE_READONLY | g;
}

/* Strict W^X granule rights computation (INV-5 + INV-7):
 * NEVER returns PROT_WRITE|PROT_EXEC; guest_base never needs PROT_EXEC because
 * ARM64 JIT executes out of its own separate rt_memfd RX arena.
 *  - Any GUARD or NOACCESS subpage in granule -> PROT_NONE (traps all accesses
 *    so 4 KiB classifier runs without exposing guarded/noaccess siblings).
 *  - Any RX, R-only, or HAS_JIT_CODE subpage -> PROT_READ (writes trap for
 *    mixed-RW emulation or SMC invalidation).
 *  - All subpages purely RW (no JIT, no RX, no GUARD/NOACCESS) -> PROT_READ|PROT_WRITE. */
static int compute_granule_prot_locked(const struct aotx_vmem_arena *vm,
                                       uint32_t granule_idx) {
    uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
    uint32_t first = granule_idx * spg;
    int any_none_or_guard = 0;
    int any_ro_or_code = 0;
    for (uint32_t i = 0; i < spg && (first + i) < vm->subpage_count; i++) {
        const struct aotx_vmem_subpage *sp = &vm->subpages[first + i];
        if ((sp->perms & AOTX_VPROT_GUARD) != 0 ||
            (sp->perms & (AOTX_VPROT_READ | AOTX_VPROT_WRITE | AOTX_VPROT_EXEC)) == 0) {
            any_none_or_guard = 1;
        }
        if ((sp->perms & AOTX_VPROT_WRITE) == 0 ||
            (sp->perms & AOTX_VPROT_EXEC) != 0 ||
            (sp->flags & AOTX_VFLAG_HAS_JIT_CODE) != 0) {
            any_ro_or_code = 1;
        }
    }
    if (any_none_or_guard)
        return PROT_NONE;
    if (any_ro_or_code)
        return PROT_READ;
    return PROT_READ | PROT_WRITE;
}

static int apply_granule_prot_locked(struct aotx_vmem_arena *vm,
                                     uint32_t granule_idx) {
    int p = compute_granule_prot_locked(vm, granule_idx);
    void *addr = vm->guest_base + (size_t)granule_idx * vm->host_granule;
    return mprotect(addr, vm->host_granule, p) == 0 ? 0 : -errno;
}

/* Writers hold the recursive arena lock. Publish the entire span together,
 * never exposing mutable C subpage fields to a seqlock reader. Execution
 * pins close the check/use gap (including mprotect of a shared granule).
 * SC ordering between pin, second seq read, odd transition and drain means
 * either the writer sees the pin or the reader sees the odd/new sequence. */
#define META_MAPPED 16u
#define META_THRASH 32u
#define META_SHIFT  6u
static uint64_t page_snapshot(const struct aotx_vmem_arena *vm, unsigned i) {
    const struct aotx_vmem_subpage *sp = &vm->subpages[i];
    /* Permission/GUARD epochs advance even for reversible protection changes.
     * Code invalidation uses a separate epoch so restoring RX need not evict. */
    uint64_t version = (atomic_load_explicit(&vm->domain.global_seq, memory_order_relaxed) + 1) >> 1;
    return (version << META_SHIFT) | sp->perms |
           (sp->perms ? META_MAPPED : 0u) |
           ((sp->flags & AOTX_VFLAG_CODE_THRASH) ? META_THRASH : 0u);
}
static void change_begin(struct aotx_vmem_arena *vm) {
    atomic_fetch_add(&vm->domain.global_seq, 1);
    for (unsigned i = 0; i < AOTX_SMC_LANES; ++i)
        while (atomic_load(&vm->domain.lanes[i].pins)) sched_yield();
}
static void change_end(struct aotx_vmem_arena *vm, unsigned lo, unsigned hi) {
    for (unsigned i = lo; i <= hi; ++i)
        atomic_store_explicit(&vm->domain.page_meta[i], page_snapshot(vm, i), memory_order_release);
    atomic_fetch_add_explicit(&vm->domain.global_seq, 1, memory_order_release);
}

int aotx_vmem_create(struct aotx_vmem_arena *vm, size_t total_bytes,
                     size_t host_granule_min) {
    if (!vm || !total_bytes)
        return -EINVAL;
    memset(vm, 0, sizeof(*vm));
    vm->fd = -1;

    long ps = sysconf(_SC_PAGESIZE);
    size_t os_ps = (ps > 0 && (((size_t)ps & ((size_t)ps - 1u)) == 0u) &&
                    (size_t)ps >= AOTX_VMEM_SUBPAGE_SIZE)
                       ? (size_t)ps
                       : AOTX_VMEM_SUBPAGE_SIZE;
    size_t gran = host_granule_min ? host_granule_min : AOTX_VMEM_DEFAULT_GRANULE;
    if ((gran & (gran - 1u)) != 0 || gran < AOTX_VMEM_SUBPAGE_SIZE)
        return -EINVAL;
    if (gran < os_ps)
        gran = os_ps;
    if (total_bytes > SIZE_MAX - 2u * gran)
        return -EINVAL;

    size_t aligned_total = (total_bytes + gran - 1u) & ~(gran - 1u);
    uint32_t subpages = (uint32_t)(aligned_total / AOTX_VMEM_SUBPAGE_SIZE);
    if (subpages == 0 || subpages > AOTX_VMEM_MAX_SUBPAGES)
        return -EINVAL;

    int fd = (int)syscall(__NR_memfd_create, "aotx-vmem", MFD_CLOEXEC);
    if (fd < 0)
        return -errno;
    if (ftruncate(fd, (off_t)aligned_total) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    /* Reserve aligned_total + 2*gran with PROT_NONE so guest_base % gran == 0
     * and there is always at least one PROT_NONE guard granule after guest_base. */
    size_t res_sz = aligned_total + 2u * gran;
    void *res = mmap(NULL, res_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (res == MAP_FAILED) {
        int e = errno;
        close(fd);
        return -e;
    }
    uintptr_t aligned_addr = ((uintptr_t)res + gran - 1u) & ~(gran - 1u);
    void *gbase = mmap((void *)aligned_addr, aligned_total,
                       PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
    if (gbase == MAP_FAILED) {
        int e = errno;
        munmap(res, res_sz);
        close(fd);
        return -e;
    }
    void *alias = mmap(NULL, aligned_total, PROT_READ | PROT_WRITE, MAP_SHARED,
                       fd, 0);
    if (alias == MAP_FAILED) {
        int e = errno;
        munmap(res, res_sz);
        close(fd);
        return -e;
    }

    vm->fd = fd;
    vm->raw_reserve = res;
    vm->raw_reserve_size = res_sz;
    vm->guest_base = (uint8_t *)gbase;
    vm->rw_alias = (uint8_t *)alias;
    vm->total_bytes = aligned_total;
    vm->host_granule = gran;
    vm->os_page_size = os_ps;
    vm->subpage_count = subpages;
    vm->granule_count = (uint32_t)(aligned_total / gran);
    /* Serialize slow blocks (including nested fault emulation) and writers.
     * Never hold this lock for a whole guest run, nor take it in a signal handler. */
    pthread_mutexattr_t attr;
    int rc = pthread_mutexattr_init(&attr);
    if (!rc) {
        rc = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        if (!rc) rc = pthread_mutex_init(&vm->lock, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    if (rc) {
        munmap(alias, aligned_total);
        munmap(res, res_sz);
        close(fd);
        memset(vm, 0, sizeof(*vm));
        vm->fd = -1;
        return -rc;
    }
    atomic_init(&vm->domain.global_seq, 0);
    atomic_init(&vm->domain.next_lane, 0);
    for (unsigned i = 0; i < AOTX_SMC_LANES; ++i) atomic_init(&vm->domain.lanes[i].pins, 0);
    atomic_init(&vm->domain.global_epoch, 1);
    atomic_init(&vm->lock_prof_enabled, 0u);

    for (uint32_t i = 0; i < subpages; i++) {
        vm->subpages[i].perms = AOTX_VPROT_READ | AOTX_VPROT_WRITE;
        vm->subpages[i].flags = 0;
        vm->subpages[i].smc_count = 0;
        atomic_init(&vm->domain.page_meta[i], page_snapshot(vm, i));
    }
    return 0;
}

void aotx_vmem_destroy(struct aotx_vmem_arena *vm) {
    if (!vm)
        return;
    if (vm->rw_alias)
        munmap(vm->rw_alias, vm->total_bytes);
    if (vm->raw_reserve)
        munmap(vm->raw_reserve, vm->raw_reserve_size);
    if (vm->fd >= 0)
        close(vm->fd);
    pthread_mutex_destroy(&vm->lock);
    memset(vm, 0, sizeof(*vm));
    vm->fd = -1;
}

void aotx_vmem_lock_prof_reset(struct aotx_vmem_arena *vm, int enable) {
    if (!vm) return;
    pthread_mutex_lock(&vm->lock);
    vm->lock_wait_ns_total = 0;
    vm->lock_acquires = 0;
    vm->lock_prof_depth = 0;
    atomic_store_explicit(&vm->lock_prof_enabled, enable ? 1u : 0u, memory_order_release);
    pthread_mutex_unlock(&vm->lock);
}

void aotx_vmem_lock_prof_read(struct aotx_vmem_arena *vm, uint64_t *wait_ns_out,
                              uint64_t *acquires_out) {
    if (!vm) return;
    pthread_mutex_lock(&vm->lock);
    if (wait_ns_out) *wait_ns_out = vm->lock_wait_ns_total;
    if (acquires_out) *acquires_out = vm->lock_acquires;
    pthread_mutex_unlock(&vm->lock);
}

static int addr_to_subpage_range(const struct aotx_vmem_arena *vm,
                                 uint64_t addr, size_t len, uint32_t *lo_out,
                                 uint32_t *hi_out) {
    if (!vm || !vm->guest_base || len == 0)
        return -1;
    uint64_t base = (uint64_t)(uintptr_t)vm->guest_base;
    if (addr < base || len > vm->total_bytes ||
        (addr - base) > vm->total_bytes - len)
        return -1;
    uint64_t rel_lo = addr - base;
    uint64_t rel_hi = rel_lo + len - 1ULL;
    *lo_out = (uint32_t)(rel_lo / AOTX_VMEM_SUBPAGE_SIZE);
    *hi_out = (uint32_t)(rel_hi / AOTX_VMEM_SUBPAGE_SIZE);
    return 0;
}

int aotx_vmem_protect(struct aotx_vmem_arena *vm, uint64_t addr, size_t len,
                      uint32_t win_prot, uint32_t *old_win_prot_out) {
    if (!vm)
        return -EINVAL;
    int rejected = 0;
    uint32_t vp = win_to_vprot(win_prot, &rejected);
    int tracked = vmem_lock_timed(vm);
    if (rejected) {
        vm->rwx_requests_rejected++;
        vmem_unlock_timed(vm, tracked);
        return -EACCES;
    }
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, addr, len, &lo, &hi) != 0) {
        vmem_unlock_timed(vm, tracked);
        return -EFAULT;
    }
    if (old_win_prot_out)
        *old_win_prot_out = vprot_to_win(vm->subpages[lo].perms);

    change_begin(vm);
    for (uint32_t i = lo; i <= hi; i++)
        vm->subpages[i].perms = vp;

    uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
    uint32_t g_lo = lo / spg;
    uint32_t g_hi = hi / spg;
    int rc = 0;
    for (uint32_t g = g_lo; g <= g_hi; g++) {
        int mrc = apply_granule_prot_locked(vm, g);
        if (mrc != 0 && rc == 0)
            rc = mrc;
    }
    change_end(vm, lo, hi);
    vmem_unlock_timed(vm, tracked);
    return rc;
}

int aotx_vmem_granule_posix_prot(struct aotx_vmem_arena *vm,
                                 uint64_t addr) {
    if (!vm)
        return -1;
    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    int prot = -1;
    if (addr_to_subpage_range(vm, addr, 1, &lo, &hi) == 0) {
        uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
        prot = compute_granule_prot_locked(vm, lo / spg);
    }
    pthread_mutex_unlock(&vm->lock);
    return prot;
}

int aotx_vmem_peek_exec_span(struct aotx_vmem_arena *vm, uint64_t addr, size_t len) {
    if (!vm || !len) return -EINVAL;
    pthread_mutex_lock(&vm->lock);
    uint32_t lo, hi;
    int rc = addr_to_subpage_range(vm, addr, len, &lo, &hi);
    if (!rc) {
        const uint32_t rx = AOTX_VPROT_READ | AOTX_VPROT_EXEC;
        for (uint32_t i = lo; i <= hi; ++i)
            if ((vm->subpages[i].perms & (rx | AOTX_VPROT_GUARD)) != rx) {
                rc = -EACCES;
                break;
            }
    }
    pthread_mutex_unlock(&vm->lock);
    return rc;
}

int aotx_vmem_check_exec_span(struct aotx_vmem_arena *vm, uint64_t addr,
                              size_t len, uint32_t *ntstatus_out) {
    if (ntstatus_out)
        *ntstatus_out = 0;
    if (!vm || !len)
        return 0;
    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, addr, len, &lo, &hi) != 0) {
        pthread_mutex_unlock(&vm->lock);
        return 0; /* outside vmem arena */
    }
    uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
    for (uint32_t i = lo; i <= hi; i++) {
        struct aotx_vmem_subpage *sp = &vm->subpages[i];
        if ((sp->perms & AOTX_VPROT_GUARD) != 0) {
            change_begin(vm);
            sp->perms &= ~AOTX_VPROT_GUARD;
            (void)apply_granule_prot_locked(vm, i / spg);
            change_end(vm, i, i);
            vm->guard_traps++;
            if (ntstatus_out)
                *ntstatus_out = AOTX_STATUS_GUARD_PAGE_VIOLATION;
            pthread_mutex_unlock(&vm->lock);
            return -EACCES;
        }
        if ((sp->perms & (AOTX_VPROT_READ | AOTX_VPROT_EXEC)) !=
            (AOTX_VPROT_READ | AOTX_VPROT_EXEC)) {
            vm->access_violations++;
            if (ntstatus_out)
                *ntstatus_out = AOTX_STATUS_ACCESS_VIOLATION_42;
            pthread_mutex_unlock(&vm->lock);
            return -EACCES;
        }
    }
    pthread_mutex_unlock(&vm->lock);
    return 0;
}

struct aotx_vmem_fault_result
aotx_vmem_classify_fault(struct aotx_vmem_arena *vm, uint64_t fault_va,
                         int is_write) {
    struct aotx_vmem_fault_result r;
    memset(&r, 0, sizeof(r));
    r.fault_va = fault_va;
    r.is_write = is_write;

    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, fault_va, 1, &lo, &hi) != 0) {
        r.action = AOTX_VMEM_FAULT_UNMANAGED;
        pthread_mutex_unlock(&vm->lock);
        return r;
    }
    r.subpage_idx = lo;
    struct aotx_vmem_subpage *sp = &vm->subpages[lo];

    /* 1. One-shot GUARD page (Windows PAGE_GUARD semantics). */
    if ((sp->perms & AOTX_VPROT_GUARD) != 0) {
        change_begin(vm);
        sp->perms &= ~AOTX_VPROT_GUARD;
        uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
        (void)apply_granule_prot_locked(vm, lo / spg);
        change_end(vm, lo, lo);
        vm->guard_traps++;
        r.action = AOTX_VMEM_FAULT_GUARD_TRIGGERED;
        r.ntstatus = AOTX_STATUS_GUARD_PAGE_VIOLATION;
        pthread_mutex_unlock(&vm->lock);
        return r;
    }

    /* 2. Check exact 4 KiB subpage permissions! */
    uint32_t need = is_write ? AOTX_VPROT_WRITE : AOTX_VPROT_READ;
    if ((sp->perms & need) == need) {
        vm->mixed_rw_emulated_ops++;
        r.action = AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS;
        r.ntstatus = 0;
    } else {
        vm->access_violations++;
        r.action = AOTX_VMEM_FAULT_ACCESS_VIOLATION;
        r.ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
    }
    pthread_mutex_unlock(&vm->lock);
    return r;
}

static int vmem_checked_access_locked(struct aotx_vmem_arena *vm, uint64_t addr,
                                      void *buf, size_t len, int is_write,
                                      struct aotx_vmem_fault_result *res_out) {
    struct aotx_vmem_fault_result r;
    memset(&r, 0, sizeof(r));
    r.fault_va = addr;
    r.is_write = is_write;

    if (!vm || !buf || !len) {
        r.action = AOTX_VMEM_FAULT_UNMANAGED;
        r.ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
        if (res_out)
            *res_out = r;
        return -EINVAL;
    }

    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, addr, len, &lo, &hi) != 0) {
        r.action = AOTX_VMEM_FAULT_UNMANAGED;
        r.ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
        vm->access_violations++;
        pthread_mutex_unlock(&vm->lock);
        if (res_out)
            *res_out = r;
        return -EFAULT;
    }

    uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
    uint32_t need = is_write ? AOTX_VPROT_WRITE : AOTX_VPROT_READ;
    for (uint32_t i = lo; i <= hi; i++) {
        struct aotx_vmem_subpage *sp = &vm->subpages[i];
        uint64_t sp_va =
            (i == lo) ? addr
                      : ((uint64_t)(uintptr_t)vm->guest_base +
                         (uint64_t)i * AOTX_VMEM_SUBPAGE_SIZE);
        if ((sp->perms & AOTX_VPROT_GUARD) != 0) {
            change_begin(vm);
            sp->perms &= ~AOTX_VPROT_GUARD;
            (void)apply_granule_prot_locked(vm, i / spg);
            change_end(vm, i, i);
            vm->guard_traps++;
            r.action = AOTX_VMEM_FAULT_GUARD_TRIGGERED;
            r.ntstatus = AOTX_STATUS_GUARD_PAGE_VIOLATION;
            r.subpage_idx = i;
            r.fault_va = sp_va;
            pthread_mutex_unlock(&vm->lock);
            if (res_out)
                *res_out = r;
            return -EACCES;
        }
        if ((sp->perms & need) != need) {
            vm->access_violations++;
            r.action = AOTX_VMEM_FAULT_ACCESS_VIOLATION;
            r.ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
            r.subpage_idx = i;
            r.fault_va = sp_va;
            pthread_mutex_unlock(&vm->lock);
            if (res_out)
                *res_out = r;
            return -EACCES;
        }
    }

    size_t off = (size_t)(addr - (uint64_t)(uintptr_t)vm->guest_base);
    if (is_write) {
        change_begin(vm); /* paired in publish_write_locked after memcpy */
        memcpy(vm->rw_alias + off, buf, len);
    } else
        memcpy(buf, vm->rw_alias + off, len);
    vm->mixed_rw_emulated_ops++;
    r.action = AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS;
    r.ntstatus = 0;
    r.subpage_idx = lo;
    pthread_mutex_unlock(&vm->lock);
    if (res_out)
        *res_out = r;
    return 0;
}

int aotx_vmem_checked_read(struct aotx_vmem_arena *vm, uint64_t addr, void *dst,
                           size_t len, struct aotx_vmem_fault_result *res_out) {
    if (!vm)
        return vmem_checked_access_locked(vm, addr, dst, len, 0, res_out);
    int tracked = vmem_lock_timed(vm);
    int rc = vmem_checked_access_locked(vm, addr, dst, len, 0, res_out);
    vmem_unlock_timed(vm, tracked);
    return rc;
}

static void publish_write_locked(struct aotx_vmem_arena *vm,
                                 struct aotx_smc_tracker *smc,
                                 struct aotx_thread_context *ctx,
                                 uint64_t addr, size_t len);

int aotx_vmem_checked_write(struct aotx_vmem_arena *vm, uint64_t addr,
                            const void *src, size_t len,
                            struct aotx_smc_tracker *smc,
                            struct aotx_thread_context *ctx,
                            struct aotx_vmem_fault_result *res_out) {
    if (!vm || (smc && smc->vmem != vm)) return -EINVAL;
    int tracked = vmem_lock_timed(vm);
    int rc = vmem_checked_access_locked(vm, addr, (void *)(uintptr_t)src, len,
                                        1, res_out);
    if (!rc) publish_write_locked(vm, smc, ctx, addr, len);
    vmem_unlock_timed(vm, tracked);
    return rc;
}

/* ---- SMC Tracker & Stage 1B JIT Invalidation Controller ---- */

void aotx_smc_init(struct aotx_smc_tracker *smc, struct aotx_vmem_arena *vmem,
                   struct aotx_s1_engine *eng, struct aotx_s1_jit_cache *jit) {
    memset(smc, 0, sizeof(*smc));
    smc->vmem = vmem;
    smc->eng = eng;
    smc->jit = jit;
    smc->smc_epoch = 1ULL;
    if (vmem && jit)
        smc->lane = atomic_fetch_add_explicit(&vmem->domain.next_lane, 1, memory_order_relaxed) % AOTX_SMC_LANES;
    if (vmem)
        smc->local_seen_epoch = atomic_load_explicit(&vmem->domain.global_epoch,
                                                      memory_order_acquire);
}

/* Deterministically read an executable guest byte: when addr lies in vmem,
 * strictly validate 4 KiB VPROT_READ|VPROT_EXEC (rejecting GUARD and NOACCESS)
 * and read through vm->rw_alias so PROT_NONE 16 KiB granules never fault (INV-7). */
static int check_exec_byte_vmem(struct aotx_vmem_arena *vm,
                                const struct aotx_s1_engine *eng, uint64_t addr,
                                uint8_t *out) {
    if (vm) {
        pthread_mutex_lock(&vm->lock);
        uint32_t lo = 0, hi = 0;
        if (addr_to_subpage_range(vm, addr, 1, &lo, &hi) == 0) {
            const struct aotx_vmem_subpage *sp = &vm->subpages[lo];
            int ok = ((sp->perms & AOTX_VPROT_GUARD) == 0) &&
                     ((sp->perms & (AOTX_VPROT_READ | AOTX_VPROT_EXEC)) ==
                      (AOTX_VPROT_READ | AOTX_VPROT_EXEC));
            if (ok) {
                size_t off =
                    (size_t)(addr - (uint64_t)(uintptr_t)vm->guest_base);
                *out = vm->rw_alias[off];
            }
            pthread_mutex_unlock(&vm->lock);
            return ok ? 0 : -1;
        }
        pthread_mutex_unlock(&vm->lock);
    }
    for (uint32_t i = 0; i < eng->region_count; i++) {
        const struct aotx_s1_region *r = &eng->regions[i];
        if ((r->perms & AOTX_S1_MEM_EXEC) != AOTX_S1_MEM_EXEC)
            continue;
        if (addr >= r->base && (addr - r->base) < r->size) {
            memcpy(out, (const void *)(uintptr_t)addr, 1);
            return 0;
        }
    }
    return -1;
}

static size_t measure_modrm_info(struct aotx_vmem_arena *vm,
                                 const struct aotx_s1_engine *eng, uint64_t p,
                                 uint8_t *modrm_out, int *rip_rel_out) {
    uint8_t m = 0;
    if (check_exec_byte_vmem(vm, eng, p, &m) != 0)
        return 0;
    if (modrm_out)
        *modrm_out = m;
    if (rip_rel_out)
        *rip_rel_out = 0;
    uint8_t mod = m >> 6, rm = m & 7u;
    size_t n = 1;
    if (mod == 3u)
        return n;
    int disp = 0;
    if (rm == 4u) {
        uint8_t sib = 0;
        if (check_exec_byte_vmem(vm, eng, p + n, &sib) != 0)
            return 0;
        n++;
        if (mod == 0u && (sib & 7u) == 5u)
            disp = 4;
    } else if (mod == 0u && rm == 5u) {
        if (rip_rel_out)
            *rip_rel_out = 1;
        disp = 4;
    }
    if (mod == 1u)
        disp = 1;
    else if (mod == 2u)
        disp = 4;
    for (int d = 0; d < disp; d++) {
        uint8_t tmp = 0;
        if (check_exec_byte_vmem(vm, eng, p + n + (uint64_t)d, &tmp) != 0)
            return 0;
    }
    return n + (size_t)disp;
}

/* Measure exact guest x86-64 byte span matching w4_1_jit.c termination rules (F2/F7).
 * Optionally reports whether the block is RIP-independent and terminates with RET
 * so a PROT_NONE granule RX subpage can be compiled safely via rw_alias. */
static size_t measure_block_bytes_vmem(struct aotx_vmem_arena *vm,
                                       const struct aotx_s1_engine *eng,
                                       uint64_t start_rip,
                                       int *rip_indep_ret_out) {
    uint64_t cur = start_rip;
    int rip_dep = 0;
    int ended_ret = 0;
    for (uint32_t ins = 0; ins < 32u; ins++) {
        uint64_t p = cur;
        uint8_t op = 0, rex = 0;
        if (check_exec_byte_vmem(vm, eng, p, &op) != 0)
            break;
        p++;
        if (op == 0x66u)
            break;
        if ((op & 0xF0u) == 0x40u) {
            rex = op;
            if (check_exec_byte_vmem(vm, eng, p, &op) != 0)
                break;
            p++;
        }
        int is64 = (rex & 8u) != 0;
        if (op == 0x90u && !(rex & 1u)) {
            cur = p;
        } else if (op == 0x0Fu) {
            uint8_t op2 = 0;
            if (check_exec_byte_vmem(vm, eng, p, &op2) != 0)
                break;
            p++;
            if (op2 >= 0xC8u && op2 <= 0xCFu) {
                cur = p;
            } else if (op2 == 0xB6u || op2 == 0xB7u) {
                uint8_t m = 0;
                int rr = 0;
                size_t ml = measure_modrm_info(vm, eng, p, &m, &rr);
                if (!ml || (m >> 6) == 3u)
                    break;
                if (rr)
                    rip_dep = 1;
                cur = p + ml;
            } else if (op2 >= 0x80u && op2 <= 0x8Fu) {
                uint8_t tmp = 0;
                int ok = 1;
                for (uint64_t d = 0; d < 4u; d++)
                    if (check_exec_byte_vmem(vm, eng, p + d, &tmp) != 0)
                        ok = 0;
                if (!ok)
                    break;
                rip_dep = 1;
                cur = p + 4u;
                break;
            } else {
                break;
            }
        } else if (op >= 0xB8u && op <= 0xBFu) {
            size_t ilen = is64 ? 8u : 4u;
            uint8_t tmp = 0;
            int ok = 1;
            for (size_t d = 0; d < ilen; d++)
                if (check_exec_byte_vmem(vm, eng, p + d, &tmp) != 0)
                    ok = 0;
            if (!ok)
                break;
            cur = p + ilen;
        } else if (op == 0x89u || op == 0x8Bu || op == 0x8Du) {
            uint8_t m = 0;
            int rr = 0;
            size_t ml = measure_modrm_info(vm, eng, p, &m, &rr);
            if (!ml)
                break;
            if (op == 0x8Du && (m >> 6) == 3u)
                break;
            if (rr)
                rip_dep = 1;
            cur = p + ml;
        } else if (op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu ||
                   op == 0x21u || op == 0x23u || op == 0x29u || op == 0x2Bu ||
                   op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) {
            uint8_t m = 0;
            int rr = 0;
            size_t ml = measure_modrm_info(vm, eng, p, &m, &rr);
            if (!ml)
                break;
            int is_mem = (m >> 6) != 3u;
            int reg_dst = (op & 2u) != 0;
            uint8_t alu = op >> 3;
            if (is_mem && !reg_dst && alu != 7u)
                break; /* mem-RMW stays in interp (matches w4_1_jit.c:494) */
            if (rr)
                rip_dep = 1;
            cur = p + ml;
        } else if (op == 0x81u || op == 0x83u) {
            uint8_t m = 0;
            size_t ml = measure_modrm_info(vm, eng, p, &m, NULL);
            uint8_t alu = (m >> 3) & 7u;
            if (!ml || (m >> 6) != 3u || alu == 2u || alu == 3u)
                break;
            size_t ilen = (op == 0x81u) ? 4u : 1u;
            uint8_t tmp = 0;
            int ok = 1;
            for (size_t d = 0; d < ilen; d++)
                if (check_exec_byte_vmem(vm, eng, p + ml + d, &tmp) != 0)
                    ok = 0;
            if (!ok)
                break;
            cur = p + ml + ilen;
        } else if (op == 0xC1u) {
            uint8_t m = 0;
            size_t ml = measure_modrm_info(vm, eng, p, &m, NULL);
            uint8_t sub = (m >> 3) & 7u;
            if (!ml || (m >> 6) != 3u ||
                !(sub == 0u || sub == 1u || sub == 4u || sub == 5u))
                break;
            uint8_t tmp = 0;
            if (check_exec_byte_vmem(vm, eng, p + ml, &tmp) != 0)
                break;
            cur = p + ml + 1u;
        } else if (op == 0xFFu) {
            uint8_t m = 0;
            size_t ml = measure_modrm_info(vm, eng, p, &m, NULL);
            uint8_t sub = (m >> 3) & 7u;
            if (!ml || (m >> 6) != 3u || !(sub == 0u || sub == 1u))
                break; /* FF /2..7 or mem stays in interp (matches w4_1_jit.c:604) */
            cur = p + ml;
        } else if ((op >= 0x70u && op <= 0x7Fu) || op == 0xEBu) {
            uint8_t tmp = 0;
            if (check_exec_byte_vmem(vm, eng, p, &tmp) != 0)
                break;
            rip_dep = 1;
            cur = p + 1u;
            break;
        } else if (op == 0xE9u || op == 0xE8u) {
            uint8_t tmp = 0;
            int ok = 1;
            for (uint64_t d = 0; d < 4u; d++)
                if (check_exec_byte_vmem(vm, eng, p + d, &tmp) != 0)
                    ok = 0;
            if (!ok)
                break;
            rip_dep = 1;
            cur = p + 4u;
            break;
        } else if (op == 0xC3u) {
            ended_ret = 1;
            cur = p;
            break;
        } else {
            break;
        }
    }
    if (rip_indep_ret_out)
        *rip_indep_ret_out = (!rip_dep && ended_ret && cur > start_rip) ? 1 : 0;
    return (cur > start_rip) ? (size_t)(cur - start_rip) : 0u;
}

size_t aotx_smc_measure_block_bytes(const struct aotx_s1_engine *eng,
                                    uint64_t start_rip) {
    size_t bytes = measure_block_bytes_vmem(NULL, eng, start_rip, NULL);
    return bytes ? bytes : 1u; /* Public diagnostic convention, not a compile span. */
}

static int was_ever_invalidated(const struct aotx_smc_tracker *smc,
                                uint64_t rip) {
    for (uint32_t i = 0; i < smc->ever_invalidated_count; i++) {
        if (smc->ever_invalidated[i] == rip)
            return 1;
    }
    return 0;
}

static void record_invalidated(struct aotx_smc_tracker *smc, uint64_t rip) {
    if (!was_ever_invalidated(smc, rip) && smc->ever_invalidated_count < 64u)
        smc->ever_invalidated[smc->ever_invalidated_count++] = rip;
}

static void mark_subpages_has_jit(struct aotx_vmem_arena *vm, uint64_t start,
                                  size_t len) {
    if (!vm)
        return;
    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, start, len, &lo, &hi) == 0) {
        uint32_t spg = (uint32_t)(vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE);
        for (uint32_t i = lo; i <= hi; i++)
            vm->subpages[i].flags |= AOTX_VFLAG_HAS_JIT_CODE;
        for (uint32_t g = lo / spg; g <= hi / spg; g++)
            (void)apply_granule_prot_locked(vm, g);
    }
    pthread_mutex_unlock(&vm->lock);
}

static int subpages_have_thrash_or_noexec(struct aotx_vmem_arena *vm,
                                          uint64_t start, size_t len,
                                          int *is_thrash_out,
                                          int *no_exec_out) {
    *is_thrash_out = 0;
    *no_exec_out = 0;
    if (!vm)
        return 0;
    pthread_mutex_lock(&vm->lock);
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(vm, start, len, &lo, &hi) == 0) {
        for (uint32_t i = lo; i <= hi; i++) {
            if ((vm->subpages[i].flags & AOTX_VFLAG_CODE_THRASH) != 0)
                *is_thrash_out = 1;
            if ((vm->subpages[i].perms & AOTX_VPROT_EXEC) == 0)
                *no_exec_out = 1;
        }
    }
    pthread_mutex_unlock(&vm->lock);
    return 0;
}

static void invalidate_local(struct aotx_smc_tracker *smc,
                             struct aotx_thread_context *ctx, uint64_t addr,
                             size_t len, int touched_code) {
    uint64_t wr_end = addr + len;
    /* Scan all active JIT slots for byte-range or cross-page overlap. */
    if (smc->jit) {
        for (uint32_t i = 0; i < smc->jit->slot_count; i++) {
            if (smc->jit->slots[i].epoch == 0)
                continue;
            uint64_t gs = smc->slot_ranges[i].valid
                              ? smc->slot_ranges[i].guest_start
                              : smc->jit->slots[i].guest_rip;
            uint64_t ge = smc->slot_ranges[i].valid ? smc->slot_ranges[i].guest_end
                                                    : (gs + 1ULL);
            uint64_t s_pg_lo = gs >> 12;
            uint64_t s_pg_hi = (ge > gs ? (ge - 1ULL) : gs) >> 12;
            uint64_t w_pg_lo = addr >> 12;
            uint64_t w_pg_hi = (wr_end - 1ULL) >> 12;
            int overlap = (gs < wr_end && addr < ge) ||
                          (s_pg_lo <= w_pg_hi && w_pg_lo <= s_pg_hi);
            if (overlap) {
                touched_code = 1;
                smc->jit->slots[i].epoch = 0; /* immediately invisible to lookup */
                smc->slot_ranges[i].valid = 0;
                smc->invalidations++;
                if (s_pg_lo != s_pg_hi)
                    smc->cross_page_invalidations++;
                record_invalidated(smc, gs);
                /* Reset Stage 1 hotness counter so re-interpretation precedes recompile. */
                if (smc->eng) {
                    for (uint32_t h = 0; h < smc->eng->hot_count; h++) {
                        if (smc->eng->hot[h].rip == gs) {
                            smc->eng->hot[h].hits = 0;
                            smc->eng->hot[h].uncompilable = 0;
                        }
                    }
                }
            }
        }
    }

    if (touched_code) {
        smc->smc_epoch++;
        if (ctx)
            ctx->smc_epoch = smc->smc_epoch;
        if (smc->jit && smc->force_reset_on_smc) {
            if (smc->active_jit_depth > 0) {
                smc->pending_epoch_reset = 1;
                smc->deferred_reset_count++;
            } else {
                smc->jit->slot_count = 0;
                smc->jit->write_cursor = 0;
                smc->jit->cache_epoch++;
                smc->jit->evictions++;
                memset(smc->slot_ranges, 0, sizeof(smc->slot_ranges));
            }
        }
    }
}

static void sync_shared_locked(struct aotx_smc_tracker *smc,
                               struct aotx_thread_context *ctx) {
    struct aotx_vmem_arena *vm = smc->vmem;
    uint64_t epoch = atomic_load_explicit(&vm->domain.global_epoch, memory_order_acquire);
    if (smc->local_seen_epoch == epoch) return;
    for (uint32_t i = 0; i < vm->subpage_count;) {
        if (vm->domain.page_epoch[i] <= smc->local_seen_epoch) {
            ++i;
            continue;
        }
        uint32_t first = i++;
        while (i < vm->subpage_count && vm->domain.page_epoch[i] > smc->local_seen_epoch)
            ++i;
        invalidate_local(smc, ctx, (uintptr_t)vm->guest_base + first * AOTX_VMEM_SUBPAGE_SIZE,
                         (i - first) * AOTX_VMEM_SUBPAGE_SIZE, 1);
    }
    smc->local_seen_epoch = epoch;
}

static void publish_write_locked(struct aotx_vmem_arena *vm,
                                 struct aotx_smc_tracker *smc,
                                 struct aotx_thread_context *ctx,
                                 uint64_t addr, size_t len) {
    /* Drain older peer writes before advancing the writer's own cursor. */
    if (smc) sync_shared_locked(smc, ctx);
    uint32_t lo = 1, hi = 0;
    int code = 0;
    uint64_t epoch = atomic_load_explicit(&vm->domain.global_epoch, memory_order_relaxed) + 1;
    if (!addr_to_subpage_range(vm, addr, len, &lo, &hi)) {
        for (uint32_t i = lo; i <= hi; ++i) {
            struct aotx_vmem_subpage *sp = &vm->subpages[i];
            if (!(sp->flags & (AOTX_VFLAG_HAS_JIT_CODE | AOTX_VFLAG_CODE_THRASH)) &&
                !(sp->perms & AOTX_VPROT_EXEC)) continue;
            code = 1;
            vm->domain.page_epoch[i] = epoch;
            sp->flags |= AOTX_VFLAG_CODE_DIRTY;
            if (++sp->smc_count >= AOTX_SMC_THRASH_THRESHOLD &&
                !(sp->flags & AOTX_VFLAG_CODE_THRASH)) {
                sp->flags |= AOTX_VFLAG_CODE_THRASH;
                if (smc) smc->thrash_pages++;
            }
        }
    }
    if (code) {
        atomic_store_explicit(&vm->domain.global_epoch, epoch, memory_order_release);
        if (smc) smc->local_seen_epoch = epoch;
    }
    if (smc) invalidate_local(smc, ctx, addr, len, code);
    change_end(vm, lo, hi);
}

void aotx_smc_on_write(struct aotx_smc_tracker *smc,
                       struct aotx_thread_context *ctx, uint64_t addr, size_t len) {
    if (!smc || !len || addr > UINT64_MAX - len) return;
    if (!smc->vmem) {
        invalidate_local(smc, ctx, addr, len, 0);
        return;
    }
    int tracked = vmem_lock_timed(smc->vmem);
    change_begin(smc->vmem);
    publish_write_locked(smc->vmem, smc, ctx, addr, len);
    vmem_unlock_timed(smc->vmem, tracked);
}

void aotx_smc_enter_jit(struct aotx_smc_tracker *smc) {
    if (smc)
        smc->active_jit_depth++;
}

void aotx_smc_leave_jit(struct aotx_smc_tracker *smc,
                        struct aotx_thread_context *ctx) {
    if (!smc || smc->active_jit_depth == 0)
        return;
    smc->active_jit_depth--;
    if (smc->active_jit_depth == 0 && smc->pending_epoch_reset && smc->jit) {
        smc->jit->slot_count = 0;
        smc->jit->write_cursor = 0;
        smc->jit->cache_epoch++;
        smc->jit->evictions++;
        memset(smc->slot_ranges, 0, sizeof(smc->slot_ranges));
        smc->smc_epoch++;
        if (ctx)
            ctx->smc_epoch = smc->smc_epoch;
        smc->pending_epoch_reset = 0;
        smc->executed_deferred_resets++;
    }
}

int aotx_smc_patch_guest_code(struct aotx_smc_tracker *smc,
                              struct aotx_thread_context *ctx, uint64_t addr,
                              const void *src, size_t len) {
    if (!smc || !smc->vmem || !src || !len)
        return -EINVAL;
    uint32_t lo = 0, hi = 0;
    if (addr_to_subpage_range(smc->vmem, addr, len, &lo, &hi) != 0)
        return -EFAULT;
    size_t off = (size_t)(addr - (uint64_t)(uintptr_t)smc->vmem->guest_base);
    int tracked = vmem_lock_timed(smc->vmem);
    change_begin(smc->vmem);
    memcpy(smc->vmem->rw_alias + off, src, len);
    publish_write_locked(smc->vmem, smc, ctx, addr, len);
    vmem_unlock_timed(smc->vmem, tracked);
    return 0;
}

static struct aotx_s1_hot_entry *smc_hot_entry(struct aotx_s1_engine *eng,
                                               uint64_t rip) {
    for (uint32_t i = 0; i < eng->hot_count; i++) {
        if (eng->hot[i].rip == rip)
            return &eng->hot[i];
    }
    if (eng->hot_count < 64u) {
        struct aotx_s1_hot_entry *e = &eng->hot[eng->hot_count++];
        e->rip = rip;
        e->hits = 0;
        e->uncompilable = 0;
        return e;
    }
    return NULL;
}

#if defined(__aarch64__)
/* Slow path: vm->lock spans compilation and execution. A denied
 * hit is not a miss: let Stage 1A take the fault at the precise instruction. */
static int smc_hit_executable(const struct aotx_smc_tracker *smc, uint64_t rip,
                              const void *rx_pc) {
    if (!smc->vmem) return 1;
    const struct aotx_s1_jit_cache *jit = smc->jit;
    for (uint32_t i = 0; i < jit->slot_count; ++i) {
        const struct aotx_s1_jit_slot *slot = &jit->slots[i];
        if (slot->epoch != jit->cache_epoch || slot->guest_rip != rip ||
            (const uint8_t *)jit->arena.rx_base + slot->arena_off != rx_pc) continue;
        const struct aotx_smc_slot_range *r = &smc->slot_ranges[i];
        return r->valid && r->guest_start == rip && r->guest_end > rip &&
               !aotx_vmem_peek_exec_span(smc->vmem, rip, r->guest_end - rip);
    }
    return 0;
}

static uint64_t run_cached(struct aotx_smc_tracker *smc, struct aotx_thread_context *ctx,
                           const void *pc) {
    int64_t sd = 0;
    aotx_smc_enter_jit(smc);
    uint64_t next = aotx_w4_1_run_jit_block(ctx, pc, &sd);
    aotx_smc_leave_jit(smc, ctx);
    smc->eng->accum_sp_delta += sd;
    smc->jit->hits++;
    smc->eng->jit_hits++;
    smc->eng->steps_executed++;
    return next;
}

static bool try_cached(struct aotx_smc_tracker *smc, struct aotx_thread_context *ctx,
                       uint64_t *next) {
    struct aotx_vmem_arena *vm = smc->vmem;
    struct aotx_s1_jit_cache *jit = smc->jit;
    uint64_t rip = *next;
    if (!vm || !jit || !jit->enabled || rip == smc->eng->root_ret_va ||
        smc->eng->steps_executed >= smc->eng->max_steps) return false;
    uint64_t s1 = atomic_load_explicit(&vm->domain.global_seq, memory_order_acquire);
    if ((s1 & 1) || smc->local_seen_epoch !=
        atomic_load_explicit(&vm->domain.global_epoch, memory_order_acquire)) return false;
    /* Slot ownership is thread-local. Never fetch guest bytes on this path. */
    for (unsigned i = 0; i < jit->slot_count; ++i) {
        const struct aotx_s1_jit_slot *slot = &jit->slots[i];
        if (slot->guest_rip != rip || slot->epoch != jit->cache_epoch) continue;
        const struct aotx_smc_slot_range *r = &smc->slot_ranges[i];
        unsigned lo, hi;
        if (!r->valid || r->guest_start != rip || r->guest_end <= rip ||
            addr_to_subpage_range(vm, rip, r->guest_end - rip, &lo, &hi)) return false;
        const unsigned rx = META_MAPPED | AOTX_VPROT_READ | AOTX_VPROT_EXEC;
        for (unsigned j = lo; j <= hi; ++j) {
            uint64_t m = atomic_load_explicit(&vm->domain.page_meta[j], memory_order_acquire);
            if ((m & (rx | AOTX_VPROT_GUARD | META_THRASH)) != rx ||
                (m >> META_SHIFT) > (s1 >> 1)) return false;
        }
        _Atomic uint32_t *pin = &vm->domain.lanes[smc->lane].pins;
        atomic_fetch_add(pin, 1);
        bool ok = atomic_load(&vm->domain.global_seq) == s1;
        if (ok) *next = run_cached(smc, ctx, (const uint8_t *)jit->arena.rx_base + slot->arena_off);
        atomic_fetch_sub_explicit(pin, 1, memory_order_release);
        return ok;
    }
    return false;
}

static const void *smc_compile_locked(struct aotx_smc_tracker *smc,
                                      struct aotx_thread_context *ctx,
                                      struct aotx_s1_hot_entry *hot) {
    struct aotx_vmem_arena *vm = smc->vmem;
    struct aotx_s1_jit_cache *jit = smc->jit;
    uint64_t rip = hot->rip, fetch_rip = rip;
    int rip_indep_ret = 0;
    size_t bytes = measure_block_bytes_vmem(vm, smc->eng, rip, &rip_indep_ret);
    if (!bytes || rip > UINT64_MAX - bytes) return NULL;
    if (vm) {
        uint32_t lo, hi;
        if (addr_to_subpage_range(vm, rip, bytes, &lo, &hi) ||
            aotx_vmem_peek_exec_span(vm, rip, bytes)) return NULL;
        uint32_t spg = vm->host_granule / AOTX_VMEM_SUBPAGE_SIZE;
        for (uint32_t i = lo; i <= hi; ++i) {
            if (vm->subpages[i].flags & AOTX_VFLAG_CODE_THRASH) return NULL;
            if (compute_granule_prot_locked(vm, i / spg) == PROT_NONE) {
                if (!rip_indep_ret) return NULL;
                fetch_rip = (uintptr_t)vm->rw_alias + (rip - (uintptr_t)vm->guest_base);
            }
        }
    }
    /* The emitter can evict on either limit. Never reuse active code. */
    if (smc->active_jit_depth && (jit->slot_count >= jit->max_slots ||
                                 jit->write_cursor + 2048u > jit->arena.size)) {
        smc->pending_epoch_reset = 1;
        smc->deferred_reset_count++;
        return NULL;
    }
    /* One bounded EXEC window even when guest_base is directly readable.
     * Only the fetch address may be an alias; slot metadata is always logical. */
    struct aotx_s1_engine window = *smc->eng;
    window.region_count = 0;
    if (aotx_s1_add_region(&window, fetch_rip, bytes, AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC))
        return NULL;
    uint32_t evictions = jit->evictions;
    const void *pc = aotx_s1_jit_compile_block(jit, &window, ctx, fetch_rip);
    if (jit->evictions != evictions) {
        memset(smc->slot_ranges, 0, sizeof(smc->slot_ranges));
        if (jit->cache_epoch > smc->smc_epoch) smc->smc_epoch = jit->cache_epoch;
        ctx->smc_epoch = smc->smc_epoch;
    }
    if (!pc || !jit->slot_count) {
        hot->uncompilable = 1;
        return NULL;
    }
    /* W4-1 appends a slot only after successful emission and cache flush. */
    uint32_t idx = jit->slot_count - 1u;
    jit->slots[idx].guest_rip = rip;
    smc->slot_ranges[idx] = (struct aotx_smc_slot_range){rip, rip + bytes, 1};
    mark_subpages_has_jit(vm, rip, bytes);
    if (was_ever_invalidated(smc, rip)) smc->recompiles++;
    return pc;
}
#endif

static enum aotx_s1_status smc_step_locked(struct aotx_smc_tracker *smc,
                                           struct aotx_thread_context *ctx,
                                           uint64_t *next_rip) {
    struct aotx_s1_engine *eng = smc->eng;
    uint64_t rip = *next_rip;
    if (smc->vmem) sync_shared_locked(smc, ctx);
    if (rip != eng->root_ret_va) {
        if (eng->steps_executed >= eng->max_steps) {
            eng->last_rip = rip;
            eng->last_status = AOTX_S1_ERR_STEP_LIMIT;
            return AOTX_S1_ERR_STEP_LIMIT;
        }

        uint32_t exec_nt = 0;
        if (smc->vmem &&
            aotx_vmem_check_exec_span(smc->vmem, rip, 1, &exec_nt) != 0) {
            eng->last_rip = rip;
            eng->last_ntstatus =
                exec_nt ? exec_nt : AOTX_STATUS_ACCESS_VIOLATION_42;
            eng->last_status = AOTX_S1_ERR_BOUNDS;
            return AOTX_S1_ERR_BOUNDS;
        }

        int is_thrash = 0, no_exec = 0;
        subpages_have_thrash_or_noexec(smc->vmem, rip, 1, &is_thrash, &no_exec);
        if (no_exec) {
            eng->last_rip = rip;
            eng->last_ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
            eng->last_status = AOTX_S1_ERR_BOUNDS;
            return AOTX_S1_ERR_BOUNDS;
        }

#if defined(__aarch64__)
        if (smc->jit && smc->jit->enabled && !is_thrash) {
            const void *rx_pc = aotx_s1_jit_lookup(smc->jit, rip);
            if (rx_pc) {
                if (!smc_hit_executable(smc, rip, rx_pc)) rx_pc = NULL;
            } else {
                struct aotx_s1_hot_entry *h = smc_hot_entry(eng, rip);
                if (h && !h->uncompilable && ++h->hits >= eng->hot_threshold)
                    rx_pc = smc_compile_locked(smc, ctx, h);
            }
            if (rx_pc) {
                *next_rip = run_cached(smc, ctx, rx_pc);
                return AOTX_S1_OK;
            }
        }
#else
        (void)smc_hot_entry;
        (void)mark_subpages_has_jit;
#endif
        if (is_thrash)
            smc->thrash_interp_runs++;
        eng->interp_blocks++;
        enum aotx_s1_status st =
            smc->step_interp_hook
                ? smc->step_interp_hook(smc, ctx, &rip, smc->step_interp_user)
                : aotx_s1_step_interp(eng, ctx, &rip);
        if (st != AOTX_S1_OK) {
            eng->last_rip = rip;
            eng->last_status = st;
            return st;
        }
    }
    *next_rip = rip;
    return AOTX_S1_OK;
}

enum aotx_s1_status aotx_smc_run(struct aotx_smc_tracker *smc,
                                 struct aotx_thread_context *ctx,
                                 uint64_t start_rip) {
    if (!smc || !smc->eng || !ctx)
        return AOTX_S1_ERR_INTERNAL;
    struct aotx_s1_engine *eng = smc->eng;
    uint64_t rip = start_rip;

    do {
#if defined(__aarch64__)
        if (try_cached(smc, ctx, &rip)) continue;
#endif
        int tracked = 0;
        if (smc->vmem) tracked = vmem_lock_timed(smc->vmem);
        enum aotx_s1_status st = smc_step_locked(smc, ctx, &rip);
        if (smc->vmem) vmem_unlock_timed(smc->vmem, tracked);
        if (st != AOTX_S1_OK) return st;
    } while (rip != eng->root_ret_va);
    eng->last_rip = rip;
    eng->last_status = AOTX_S1_OK;
    return AOTX_S1_OK;
}
