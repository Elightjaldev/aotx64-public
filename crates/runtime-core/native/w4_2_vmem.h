#ifndef AOTX_W4_2_VMEM_H
#define AOTX_W4_2_VMEM_H

#include "rt_abi.h"
#include "w4_1_stage1.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define AOTX_VMEM_SUBPAGE_SIZE     4096U
#define AOTX_VMEM_DEFAULT_GRANULE  16384U
#define AOTX_VMEM_MAX_SUBPAGES     64U
#define AOTX_SMC_THRASH_THRESHOLD  4U

/* Windows VirtualProtect constants (INV-5: RWX rejected). */
#define AOTX_WIN_PAGE_NOACCESS          0x001U
#define AOTX_WIN_PAGE_READONLY          0x002U
#define AOTX_WIN_PAGE_READWRITE         0x004U
#define AOTX_WIN_PAGE_EXECUTE_READ      0x020U
#define AOTX_WIN_PAGE_EXECUTE_READWRITE 0x040U
#define AOTX_WIN_PAGE_EXECUTE_WRITECOPY 0x080U
#define AOTX_WIN_PAGE_GUARD             0x100U

/* Windows NTSTATUS codes. */
#define AOTX_STATUS_GUARD_PAGE_VIOLATION 0x80000001U
#define AOTX_STATUS_ACCESS_VIOLATION_42  0xC0000005U

/* Virtual 4 KiB subpage permission bits. */
#define AOTX_VPROT_NONE   0U
#define AOTX_VPROT_READ   (1U << 0)
#define AOTX_VPROT_WRITE  (1U << 1)
#define AOTX_VPROT_EXEC   (1U << 2)
#define AOTX_VPROT_GUARD  (1U << 3)

/* Subpage SMC state flags. */
#define AOTX_VFLAG_HAS_JIT_CODE  (1U << 0)
#define AOTX_VFLAG_CODE_DIRTY    (1U << 1)
#define AOTX_VFLAG_CODE_THRASH   (1U << 2)

struct aotx_vmem_subpage {
    uint32_t perms;     /* AOTX_VPROT_* */
    uint32_t flags;     /* AOTX_VFLAG_* */
    uint32_t smc_count; /* consecutive/total SMC writes to this 4 KiB subpage */
    uint32_t _pad;
};

/* Lossless range log: coalesce writes by guest page (at most 64).
 * Only the owning thread ever mutates its JIT slots. */
/* Cache-line spacing without imposing over-alignment on arena allocations. */
#define AOTX_SMC_LANES 16u
struct aotx_smc_lane { _Atomic uint32_t pins; uint8_t pad[60]; };
struct aotx_smc_shared_domain {
    _Atomic uint64_t global_seq;
    _Atomic uint64_t page_meta[AOTX_VMEM_MAX_SUBPAGES];
    _Atomic uint32_t next_lane;
    struct aotx_smc_lane lanes[AOTX_SMC_LANES];
    _Atomic uint64_t global_epoch;
    uint64_t page_epoch[AOTX_VMEM_MAX_SUBPAGES]; /* under arena lock */
};

struct aotx_vmem_arena {
    struct aotx_smc_shared_domain domain;
    int fd;
    void *raw_reserve;
    size_t raw_reserve_size;
    uint8_t *guest_base;    /* aligned to host_granule, OS mprotect per granule */
    uint8_t *rw_alias;      /* private MAP_SHARED RW alias of same memfd (zero RWX) */
    size_t total_bytes;
    size_t host_granule;    /* 16384 in emulated 16K mode, or actual OS page size if >= 16K */
    size_t os_page_size;
    uint32_t subpage_count; /* total_bytes / 4096 */
    uint32_t granule_count; /* total_bytes / host_granule */
    struct aotx_vmem_subpage subpages[AOTX_VMEM_MAX_SUBPAGES];
    pthread_mutex_t lock;
    /* Telemetry. */
    uint32_t rwx_requests_rejected;
    uint32_t guard_traps;
    uint32_t mixed_rw_emulated_ops;
    uint32_t access_violations;
    /* Opt-in outer vm->lock wait profiling (zero overhead when disabled). */
    _Atomic uint8_t lock_prof_enabled;
    uint32_t lock_prof_depth;
    uint64_t lock_wait_ns_total;
    uint64_t lock_acquires;
};

/* Fault classification outcome for a 4 KiB subpage inside a 16 KiB granule. */
enum aotx_vmem_fault_action {
    AOTX_VMEM_FAULT_UNMANAGED        = 0, /* address not inside this vmem arena */
    AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS  = 1, /* allowed 4 KiB subpage in mixed 16 KiB granule */
    AOTX_VMEM_FAULT_GUARD_TRIGGERED  = 2, /* one-shot GUARD cleared -> STATUS_GUARD_PAGE_VIOLATION */
    AOTX_VMEM_FAULT_ACCESS_VIOLATION = 3, /* disallowed 4 KiB subpage -> STATUS_ACCESS_VIOLATION */
};

struct aotx_vmem_fault_result {
    enum aotx_vmem_fault_action action;
    uint32_t ntstatus;
    uint32_t subpage_idx;
    uint64_t fault_va;
    int is_write;
};

struct aotx_smc_slot_range {
    uint64_t guest_start;
    uint64_t guest_end; /* exclusive */
    uint8_t valid;
};

/* SMC write-tracker & deferred-reset controller layered cleanly over W4-1's
 * aotx_s1_jit_cache + aotx_s1_engine without modifying frozen W4-1 files. */
struct aotx_smc_tracker {
    struct aotx_vmem_arena *vmem;
    struct aotx_s1_engine *eng;
    struct aotx_s1_jit_cache *jit;
    struct aotx_smc_slot_range slot_ranges[AOTX_S1_MAX_JIT_SLOTS];
    uint64_t ever_invalidated[64];
    uint32_t ever_invalidated_count;

    uint32_t lane;
    uint64_t local_seen_epoch;
    uint64_t smc_epoch;
    uint32_t active_jit_depth;
    uint32_t pending_epoch_reset;
    uint32_t deferred_reset_count;
    uint32_t executed_deferred_resets;
    uint32_t invalidations;
    uint32_t cross_page_invalidations;
    uint32_t recompiles;
    uint32_t thrash_pages;
    uint32_t thrash_interp_runs;
    int force_reset_on_smc; /* test hook to force epoch reset path when testing deferred reset */
    /* Optional hook to run one Stage 1A step under per-thread hardware SIGSEGV write-tracking. */
    enum aotx_s1_status (*step_interp_hook)(struct aotx_smc_tracker *smc,
                                            struct aotx_thread_context *ctx,
                                            uint64_t *rip_io, void *user);
    void *step_interp_user;
};

/* Virtual 4 KiB / 16 KiB memory manager API. */
int aotx_vmem_create(struct aotx_vmem_arena *vm, size_t total_bytes,
                     size_t host_granule_min);
void aotx_vmem_destroy(struct aotx_vmem_arena *vm);

/* Set Windows VirtualProtect-style rights on [addr, addr+len) at 4 KiB granularity.
 * Rejects PAGE_EXECUTE_READWRITE / WRITECOPY with -EACCES (INV-5). */
int aotx_vmem_protect(struct aotx_vmem_arena *vm, uint64_t addr, size_t len,
                      uint32_t win_prot, uint32_t *old_win_prot_out);

/* Return the effective POSIX mprotect flags currently applied to granule containing addr. */
int aotx_vmem_granule_posix_prot(struct aotx_vmem_arena *vm, uint64_t addr);

/* Read/validate executable guest bytes through rw_alias after 4 KiB VPROT_EXEC check (INV-7). */
int aotx_vmem_check_exec_span(struct aotx_vmem_arena *vm, uint64_t addr,
                              size_t len, uint32_t *ntstatus_out);

/* Probe without committing a guard fault, changing mappings or statistics. */
int aotx_vmem_peek_exec_span(struct aotx_vmem_arena *vm, uint64_t addr, size_t len);

/* Classify a fault at fault_va against exact 4 KiB subpage permissions (INV-7). */
struct aotx_vmem_fault_result
aotx_vmem_classify_fault(struct aotx_vmem_arena *vm, uint64_t fault_va,
                         int is_write);

/* Safe controlled read/write through private rw_alias after 4 KiB subpage check
 * (used for mixed 16 KiB granule store/load emulation and SMC patches, zero RWX). */
int aotx_vmem_checked_read(struct aotx_vmem_arena *vm, uint64_t addr, void *dst,
                           size_t len, struct aotx_vmem_fault_result *res_out);
int aotx_vmem_checked_write(struct aotx_vmem_arena *vm, uint64_t addr,
                            const void *src, size_t len,
                            struct aotx_smc_tracker *smc,
                            struct aotx_thread_context *ctx,
                            struct aotx_vmem_fault_result *res_out);

/* SMC tracker API over W4-1 Stage 1 engine & JIT cache. */
void aotx_smc_init(struct aotx_smc_tracker *smc, struct aotx_vmem_arena *vmem,
                   struct aotx_s1_engine *eng, struct aotx_s1_jit_cache *jit);

/* Measure exact guest x86-64 byte extent of the basic block starting at rip. */
size_t aotx_smc_measure_block_bytes(const struct aotx_s1_engine *eng,
                                    uint64_t start_rip);

/* Handle a write to guest range [addr, addr+len): updates smc_epoch, invalidates
 * overlapping single-page & cross-page JIT slots, tracks CODE_THRASH, defers
 * arena reset if active_jit_depth > 0. */
void aotx_smc_on_write(struct aotx_smc_tracker *smc,
                       struct aotx_thread_context *ctx, uint64_t addr,
                       size_t len);

/* Enter/leave active JIT execution scope (flushes deferred epoch reset at depth 0). */
void aotx_smc_enter_jit(struct aotx_smc_tracker *smc);
void aotx_smc_leave_jit(struct aotx_smc_tracker *smc,
                        struct aotx_thread_context *ctx);

/* Write new x86-64 bytes into a guest code address (via rw_alias + SMC invalidation). */
int aotx_smc_patch_guest_code(struct aotx_smc_tracker *smc,
                              struct aotx_thread_context *ctx, uint64_t addr,
                              const void *src, size_t len);

/* Execute guest code from start_rip with full SMC, CODE_THRASH, and 4 KiB EXEC checks. */
enum aotx_s1_status aotx_smc_run(struct aotx_smc_tracker *smc,
                                 struct aotx_thread_context *ctx,
                                 uint64_t start_rip);

/* Opt-in outer vm->lock wait-time profiling for contention benchmarks. */
void aotx_vmem_lock_prof_reset(struct aotx_vmem_arena *vm, int enable);
void aotx_vmem_lock_prof_read(struct aotx_vmem_arena *vm,
                              uint64_t *wait_ns_out,
                              uint64_t *acquires_out);

#endif
