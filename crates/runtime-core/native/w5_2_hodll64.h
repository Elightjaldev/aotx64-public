#ifndef AOTX_W5_2_HODLL64_H
#define AOTX_W5_2_HODLL64_H

/* One synthetic address per exit, not a native function pointer. */
#define HODLL_THUNK_BASE 0x7ffe0000
#define HODLL_THUNK_COUNT 64
#ifndef __ASSEMBLER__
#include "w4_2_mt.h"

#define HODLL_VERSION 1u
#define HODLL_ARENA_SIZE (4096u * AOTX_VMEM_MAX_SUBPAGES)
#define HODLL_STAGE1 0
#define HODLL_AOT 1
#define HODLL_BOUNDARY ((int32_t)AOTX_STATUS_UNWIND_CONSOLIDATE)

struct hodll_exits {
    uint32_t version, count;
    int (*invoke)(struct aotx_thread_context *, uint32_t id, void *user, uint64_t *rax);
    void *user;
};

/* Snapshot of the calling thread only. No borrowed pointers into modules. */
struct hodll_stats {
    uint64_t aot_hits, stage1_deopts, interp_steps, jit_hits, jit_compiles;
    uint64_t invalidations, local_epoch, domain_epoch;
    uint64_t last_fault_rip, last_fault_va, last_sentinel;
    uint32_t exits, depth, peak_depth, overflows, signals, altstack_signals;
    uint32_t veh_dispatches, seh_frames, pdata_frames, boundary_stops;
    uint32_t last_signo, last_status, last_map_version;
    uint64_t l1_hits, l1_misses;
};

#define HD_API __attribute__((visibility("default")))
HD_API uint32_t aotx_hodll64_version(void);
/* reserve_at == 0 allows the OS to choose a base; never replace an existing mapping. */
HD_API int aotx_hodll64_process_init(uintptr_t reserve_at, uint8_t **guest_base);
HD_API int aotx_hodll64_process_shutdown(void);
HD_API int aotx_hodll64_thread_attach(void *teb, uint32_t jit_slots,
                                     struct aotx_thread_context **ctx);
HD_API int aotx_hodll64_thread_detach(struct aotx_thread_context *ctx);
HD_API int aotx_hodll64_register_module(uint64_t image_base, size_t image_size,
                                       const char *optional_aot_path);
/* Borrow an immutable, verified snapshot for the duration of registration only. */
HD_API int aotx_hodll64_register_module_bytes(uint64_t image_base, size_t image_size,
                                             const uint8_t *bytes, size_t length);
HD_API int aotx_hodll64_enter_x64(struct aotx_thread_context *ctx, uint64_t target_rip,
                                 const struct hodll_exits *exit_callback_table);
HD_API int aotx_hodll64_exit_thunk(struct aotx_thread_context *ctx, uint32_t thunk_id);
HD_API int aotx_hodll64_notify_memory_protect(uint64_t addr, size_t len, uint32_t prot);
HD_API int aotx_hodll64_notify_memory_unmap(uint64_t addr, size_t len);
/* patch == NULL: external dirty notification. Otherwise checked copy + publication. */
HD_API int aotx_hodll64_notify_code_write(uint64_t addr, size_t len, const void *patch);
HD_API uint64_t aotx_hodll64_register_veh(int first, aotx_mt_veh_fn fn, void *user);
HD_API int aotx_hodll64_unregister_veh(uint64_t handle);
HD_API int aotx_hodll64_dispatch_fault(struct aotx_thread_context *ctx);
HD_API int aotx_hodll64_get_stats(struct hodll_stats *out);
#undef HD_API
#endif
#endif
