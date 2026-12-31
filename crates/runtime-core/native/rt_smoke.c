#include "rt_abi.h"
#include "rt_memfd.h"
#include "rt_sig.h"
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static int saved_patterns_ok(void) {
    struct aotx_thread_context ctx = {.magic = AOTX_CTX_MAGIC, .abi_version = AOTX_ABI_VERSION};
    aotx_rt_probe_save(&ctx);
    if (ctx.magic != AOTX_CTX_MAGIC || ctx.abi_version != AOTX_ABI_VERSION) return 0;
    for (unsigned i = 0; i < 16; ++i) {
        uint64_t gpr = i ? (0xbeef000000000000ULL | i) : (uintptr_t)&ctx;
        if (ctx.spill_gpr[i] != gpr) return 0;
        for (unsigned j = 0; j < 16; ++j)
            if (ctx.spill_xmm[i][j] != 0xa0 + i) return 0;
    }
    return 1;
}

static int patch_and_run(struct aotx_wx_arena *arena, uint32_t mov) {
    const uint32_t code[] = {mov, 0xd65f03c0}; /* mov w0, #imm; ret */
    int rc = aotx_wx_write(arena, 0, code, sizeof(code));
    if (rc) return rc;
    aotx_icache_flush(arena->rx_base, sizeof(code));
    return (int)aotx_rt_probe_call_rx((uint32_t (*)(void))arena->rx_base);
}

int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    if (page != 4096 && page != 16384) {
        printf("{\"error\":\"page_size\",\"page_size\":%ld}\n", page);
        return 1;
    }
    struct aotx_wx_arena arena;
    size_t requested = (size_t)page + 8;
    int rc = aotx_wx_arena_create(&arena, requested);
    if (rc) {
        printf("{\"error\":\"arena_create\",\"rc\":%d}\n", rc);
        return 1;
    }
    int dual = arena.rw_base != arena.rx_base;
    size_t size = arena.size;
    int first = patch_and_run(&arena, 0x52800540);
    int second = patch_and_run(&arena, 0x52800c60);
    int rwxp = aotx_check_no_rwx_maps();
    aotx_wx_arena_destroy(&arena);
    struct aotx_signal_result sig;
    rc = aotx_signal_probe(&sig);
    int save_ok = saved_patterns_ok();
    printf("{\"page_size\":%ld,\"page_aligned_arena_size\":%zu,\"dual_map\":%d,"
           "\"rc_42\":%d,\"rc_99\":%d,\"rwxp_count\":%d,\"signal_rc\":%d,"
           "\"caught\":%d,\"signo\":%d,\"ran_on_altstack\":%d,\"fault_addr\":%" PRIu64 ","
           "\"pc\":%" PRIu64 ",\"pstate\":%" PRIu64 ",\"sp\":%" PRIu64 ","
           "\"has_fpsimd\":%d,\"neon_ok\":%d,\"has_esr\":%d,\"esr\":%" PRIu64 ",\"save_ctx_ok\":%d}\n",
           page, size, dual, first, second, rwxp, rc, sig.caught, sig.signo,
           sig.ran_on_altstack, sig.fault_addr, sig.pc, sig.pstate, sig.sp,
           sig.has_fpsimd, sig.neon_ok, sig.has_esr, sig.esr, save_ok);
    return !(dual && size == 2 * (size_t)page && first == 42 && second == 99 &&
             rwxp == 0 && rc == 0 && sig.caught && sig.signo == SIGSEGV &&
             sig.ran_on_altstack && !sig.fault_addr && sig.has_fpsimd && sig.neon_ok && save_ok);
}
