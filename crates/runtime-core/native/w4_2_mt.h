#ifndef AOTX_W4_2_MT_H
#define AOTX_W4_2_MT_H

#include "rt_abi.h"
#include "w3_1_fault_recon.h"
#include "w3_2_seh.h"
#include "w4_1_stage1.h"
#include "w4_2_vmem.h"
#include <pthread.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <stdint.h>

#define AOTX_MT_MAX_VEH     32U
#define AOTX_MT_MAX_THREADS 64U

struct aotx_mt_tls_state;

/* Thread-safe VEH callback invoked outside signal context on the faulting thread.
 * Returns -1 (CONTINUE_EXECUTION) or 0 (CONTINUE_SEARCH). */
typedef int32_t (*aotx_mt_veh_fn)(struct aotx_mt_tls_state *tls,
                                  uint32_t exc_code, uint64_t fault_va,
                                  int is_write, void *user);

struct aotx_mt_veh_entry {
    uint64_t handle;
    aotx_mt_veh_fn fn;
    void *user;
};

/* Thread-safe global VEH registry (rwlock + snapshot dispatch + epoch drain). */
struct aotx_mt_veh_registry {
    pthread_rwlock_t lock;
    pthread_mutex_t drain_lock;
    struct aotx_mt_veh_entry entries[AOTX_MT_MAX_VEH];
    uint32_t count;
    uint64_t next_handle;
    _Atomic uint32_t dispatch_epoch;
    _Atomic uint64_t in_flight[2];
    _Atomic uint64_t generation;
    _Atomic uint64_t total_dispatches;
    _Atomic uint64_t total_adds;
    _Atomic uint64_t total_removes;
};

/* Isolated per-thread runtime state stored in lock-free tid->state table (INV-1/INV-2). */
struct aotx_mt_tls_state {
    struct aotx_thread_context ctx;
    _Alignas(16) uint8_t guest_stack[65536];
    _Alignas(16) uint8_t host_tramp_stack[32768];
    _Alignas(16) uint8_t alt_stack[65536];
    struct aotx_fault_snapshot fault_snap;
    struct aotx_w3_2_rev_stack rev_stack;
    struct aotx_s1_engine s1_eng;
    struct aotx_s1_jit_cache jit_cache;
    struct aotx_smc_tracker smc;

    uint32_t thread_id;
    uint64_t thread_cookie;
    uint32_t exc_depth;
    uint32_t veh_dispatch_ep_count[2];
    int32_t tls_slot_idx;

    /* Per-thread synchronous fault recovery slot (touched ONLY by owning thread). */
    volatile sig_atomic_t in_guarded_access;
    sigjmp_buf fault_jmp;
    uint64_t last_fault_va;
    int last_fault_signo;
    int last_fault_is_write;
    int last_ran_on_altstack;
    uint32_t altstack_trap_count;
    uint32_t handled_faults;
    uint32_t hw_read_traps;
    uint32_t smc_hw_write_traps;
    uint32_t cookie_mismatches;
    stack_t old_altstack;
    int altstack_installed;
};

/* VEH registry lifecycle & concurrent operations. */
int aotx_mt_veh_init(struct aotx_mt_veh_registry *reg);
void aotx_mt_veh_destroy(struct aotx_mt_veh_registry *reg);
uint64_t aotx_mt_veh_add(struct aotx_mt_veh_registry *reg, int first,
                         aotx_mt_veh_fn fn, void *user);
int aotx_mt_veh_remove(struct aotx_mt_veh_registry *reg, uint64_t handle);
int32_t aotx_mt_veh_dispatch(struct aotx_mt_veh_registry *reg,
                             struct aotx_mt_tls_state *tls, uint32_t exc_code,
                             uint64_t fault_va, int is_write);

/* Global SIGSEGV/SIGBUS SA_SIGINFO|SA_ONSTACK handler routing strictly via TLS. */
int aotx_mt_install_sig_handlers(void);
void aotx_mt_uninstall_sig_handlers(void);

/* Per-thread TLS state init/bind/teardown (installs per-thread sigaltstack!). */
int aotx_mt_thread_init(struct aotx_mt_tls_state *tls, uint32_t tid,
                        uint64_t cookie, struct aotx_vmem_arena *vmem,
                        size_t jit_arena_bytes, uint32_t jit_max_slots,
                        uint8_t *jit_dump_buf, size_t jit_dump_cap);
void aotx_mt_thread_destroy(struct aotx_mt_tls_state *tls);
struct aotx_mt_tls_state *aotx_mt_current_tls(void);

/* Perform a real hardware memory access to addr inside vmem; if OS granule traps
 * SIGSEGV on this thread's sigaltstack, classifies via 4 KiB vmem and dispatches
 * per-thread VEH cleanly outside signal context!
 * Returns 0 on success (including transparent mixed-16K RW access or VEH resume),
 * or NTSTATUS (STATUS_GUARD_PAGE_VIOLATION / STATUS_ACCESS_VIOLATION). */
uint32_t aotx_mt_guarded_access(struct aotx_mt_tls_state *tls,
                                struct aotx_vmem_arena *vm,
                                struct aotx_mt_veh_registry *veh,
                                uint64_t addr, int is_write, uint64_t *val_io);

#endif
