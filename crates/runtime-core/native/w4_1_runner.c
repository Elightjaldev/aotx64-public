/* W4-1 RMX5051 live Stage 1A (interpreter) + Stage 1B (Baseline JIT over memfd
 * RW+RX) + W3-2 mid-function VEH resume + .aot roundtrip verification harness. */
#define _POSIX_C_SOURCE 200809L
#include "rt_abi.h"
#include "rt_memfd.h"
#include "w3_1_fault_recon.h"
#include "w3_2_seh.h"
#include "w4_1_stage1.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "w4_1:%d: %s (errno=%d)\n", __LINE__, #x, errno);        \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static struct aotx_aot_view g_view;
static struct aotx_thread_context g_ctx;
static struct aotx_w3_2_rev_stack g_rev_stack;
static struct aotx_w3_2_runtime g_w32_rt;
static _Alignas(16) struct aotx_w3_2_l1_slot g_l1[1024];
static _Alignas(16) uint8_t g_guest_stack[262144];
static _Alignas(16) uint8_t g_host_tramp[131072];
static _Alignas(16) uint8_t g_w32_tramps[AOTX_W3_2_MAX_EXC_DEPTH * 32768];
static _Alignas(16) uint8_t g_alt_stack[65536];

static struct aotx_w3_2_l1_slot *g_fn_by_va;
static uint8_t *g_pe_image;
static uint64_t g_image_base, g_image_size;
static uint8_t *g_aot_file_map, *g_aot_rx_map;
static size_t g_aot_file_size, g_aot_rx_size;

static struct aotx_s1_engine g_s1;
static struct aotx_s1_jit_cache g_jit;
static uint8_t g_jit_dump1[32768];
static uint8_t g_jit_dump2[32768];

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)le16(p) | ((uint32_t)le16(p + 2) << 16);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static int cmp_slot(const void *a, const void *b) {
    const struct aotx_w3_2_l1_slot *x = a, *y = b;
    return (x->va > y->va) - (x->va < y->va);
}

static const void *find_aot_pc(uint64_t va, void *user) {
    (void)user;
    struct aotx_w3_2_l1_slot key = {va, NULL};
    const struct aotx_w3_2_l1_slot *hit =
        bsearch(&key, g_fn_by_va, g_view.fn_dir_count,
                sizeof(struct aotx_w3_2_l1_slot), cmp_slot);
    return hit ? hit->pc : NULL;
}

static int call_aot_from_stage1(struct aotx_thread_context *ctx,
                                const void *arm64_pc, uint64_t expected_ret_va,
                                int64_t *out_sp_delta, void *user) {
    (void)user;
    return aotx_w4_1_enter_aot(ctx, arm64_pc, expected_ret_va, out_sp_delta);
}

/* ABI v1 deopt_stage1_fn (offset 0x30 in ThreadContext). */
static int deopt_stage1_handler(struct aotx_thread_context *ctx,
                                uint64_t guest_rip, uint32_t reason) {
    (void)reason;
    enum aotx_s1_status st = aotx_s1_run(&g_s1, ctx, guest_rip);
    return (int)st;
}

static void load_pe_image(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size >= 256);
    size_t sz = (size_t)st.st_size;
    const uint8_t *p = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED && close(fd) == 0);
    uint32_t nt = le32(p + 60);
    g_image_base = le64(p + nt + 48);
    g_image_size = le32(p + nt + 80);
    uint32_t hdr_sz = le32(p + nt + 84);
    uint32_t tbl = nt + 24 + le16(p + nt + 20), nsec = le16(p + nt + 6);
    g_pe_image = mmap((void *)(uintptr_t)g_image_base, g_image_size,
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    CHECK(g_pe_image == (void *)(uintptr_t)g_image_base);
    memcpy(g_pe_image, p, hdr_sz);
    for (uint32_t i = 0; i < nsec; i++) {
        const uint8_t *s = p + tbl + i * 40;
        uint32_t va = le32(s + 12), rlen = le32(s + 16), raw = le32(s + 20);
        if (rlen)
            memcpy(g_pe_image + va, p + raw, rlen);
    }
    CHECK(munmap((void *)p, sz) == 0);
}

static void load_aot_file(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size >= 256);
    g_aot_file_size = (size_t)st.st_size;
    g_aot_file_map = mmap(NULL, g_aot_file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(g_aot_file_map != MAP_FAILED);
    uint64_t code_off = le64(g_aot_file_map + 0x40);
    uint64_t code_size = le64(g_aot_file_map + 0x48);
    g_aot_rx_size = (size_t)code_size;
    g_aot_rx_map = mmap(NULL, g_aot_rx_size, PROT_READ | PROT_EXEC, MAP_PRIVATE,
                        fd, (off_t)code_off);
    CHECK(g_aot_rx_map != MAP_FAILED && close(fd) == 0);
    CHECK(aotx_check_no_rwx_maps() == 0);
    CHECK(aotx_w3_1_init_view(&g_view, g_aot_file_map, g_aot_file_size,
                              g_aot_rx_map) == 0);

    g_fn_by_va = calloc(g_view.fn_dir_count, sizeof(struct aotx_w3_2_l1_slot));
    CHECK(g_fn_by_va);
    for (uint32_t i = 0; i < g_view.fn_dir_count; i++) {
        const uint8_t *row = g_view.fn_dir + (size_t)i * 32u;
        uint32_t arm_off = le32(row + 0);
        uint32_t rva = le32(row + 8);
        g_fn_by_va[i] = (struct aotx_w3_2_l1_slot){
            g_view.guest_image_base + rva, g_aot_rx_map + arm_off};
    }
    qsort(g_fn_by_va, g_view.fn_dir_count, sizeof(struct aotx_w3_2_l1_slot),
          cmp_slot);
    for (size_t i = 0; i < 1024; i++)
        g_l1[i].va = i ^ 1;
}

static void reset_ctx(void) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.magic = AOTX_CTX_MAGIC;
    g_ctx.abi_version = AOTX_ABI_VERSION;
    g_ctx.cf_style = AOTX_CF_DIRTY;
    g_ctx.l1_icache_ptr = (uintptr_t)g_l1;
    g_ctx.dispatch_slow_fn = (uintptr_t)aotx_w3_2_dispatch_slow_trampoline;
    g_ctx.deopt_stage1_fn = (uintptr_t)deopt_stage1_handler;
    g_ctx.host_tramp_sp =
        (uintptr_t)(g_host_tramp + sizeof(g_host_tramp)) & ~15ULL;
    g_ctx.rev_thunk_frames_ptr = (uintptr_t)&g_rev_stack;
    g_ctx.mxcsr = 0x1f80u;
    g_ctx.eflags_mat = 0x2u;

    uint64_t rsp =
        ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64) & ~15ULL) - 8ULL;
    *(uint64_t *)(uintptr_t)rsp = 0; /* root_ret_va = 0 */
    g_ctx.spill_gpr[4] = rsp;
    aotx_s1_reset_run_stats(&g_s1);
}

static void setup_base_s1_regions(struct aotx_s1_engine *eng) {
    CHECK(aotx_s1_add_region(eng, g_image_base, g_image_size,
                             AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE |
                                 AOTX_S1_MEM_EXEC) == 0);
    CHECK(aotx_s1_add_region(eng, (uintptr_t)g_guest_stack, sizeof(g_guest_stack),
                             AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE) == 0);
}

/* Dynamic x86-64 checksum loop (32 bytes):
 *   RCX = buf_ptr, RDX = len (32), EAX = init_acc
 * loop_top (offset 0):
 *   movzx r8d, byte ptr [rcx]  ; 44 0F B6 01
 *   bswap r8d                  ; 41 0F C8
 *   rol eax, 5                 ; C1 C0 05
 *   add eax, r8d               ; 44 01 C0
 *   xor eax, edx               ; 31 D0
 *   inc rcx                    ; 48 FF C1
 *   dec edx                    ; FF CA
 *   jnz loop_top (-22 = 0xEA)  ; 75 EA
 *   ret                        ; C3
 */
static const uint8_t DYN_HOT_LOOP_X64[] = {
    0x44, 0x0F, 0xB6, 0x01,
    0x41, 0x0F, 0xC8,
    0xC1, 0xC0, 0x05,
    0x44, 0x01, 0xC0,
    0x31, 0xD0,
    0x48, 0xFF, 0xC1,
    0xFF, 0xCA,
    0x75, 0xEA,
    0xC3
};

static uint32_t ref_checksum(const uint8_t *buf, uint32_t len, uint32_t acc) {
    for (uint32_t rem = len; rem > 0; rem--) {
        uint32_t v = ((uint32_t)*buf++) << 24; /* bswap32(byte) */
        acc = (acc << 5) | (acc >> 27);
        acc = (acc + v) ^ rem;
    }
    return acc;
}

/* Build a distinct dynamic x86-64 block #k:
 *   mov eax, ecx; add eax, imm32(0x100 + k*7); bswap eax; xor eax, imm32(k); ret */
static size_t emit_dyn_evict_block(uint8_t *dst, uint32_t k) {
    uint32_t add_v = 0x100u + k * 7u;
    uint32_t xor_v = 0xA500u + k;
    size_t n = 0;
    dst[n++] = 0x89; dst[n++] = 0xC8; /* mov eax, ecx */
    dst[n++] = 0x81; dst[n++] = 0xC0; /* add eax, imm32 */
    memcpy(dst + n, &add_v, 4); n += 4;
    dst[n++] = 0x0F; dst[n++] = 0xC8; /* bswap eax */
    dst[n++] = 0x81; dst[n++] = 0xF0; /* xor eax, imm32 */
    memcpy(dst + n, &xor_v, 4); n += 4;
    dst[n++] = 0xC3;                  /* ret */
    return n;
}

static uint32_t ref_evict_block(uint32_t x, uint32_t k) {
    uint32_t v = x + (0x100u + k * 7u);
    v = __builtin_bswap32(v);
    return v ^ (0xA500u + k);
}

int main(int argc, char **argv) {
    const char *dump_path = NULL;
    if (argc != 3 && !(argc == 5 && strcmp(argv[3], "--dump-jit") == 0)) {
        fprintf(stderr, "usage: w4_1_runner w4_1_probe.aot w4_1_probe.exe [--dump-jit file]\n");
        return 2;
    }
    if (argc == 5)
        dump_path = argv[4];

    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = ps > 0 ? (size_t)ps : 4096;

    load_pe_image(argv[2]);
    load_aot_file(argv[1]);

    aotx_s1_engine_init(&g_s1, AOTX_S1_DEFAULT_HOT, AOTX_S1_DEFAULT_STEPS);
    setup_base_s1_regions(&g_s1);
    g_s1.aot_lookup = find_aot_pc;
    g_s1.aot_call = call_aot_from_stage1;

    CHECK(aotx_s1_jit_init(&g_jit, 65536u, 32u, g_jit_dump1, sizeof(g_jit_dump1)) == 0);
    g_s1.jit = &g_jit;

    /* 1. deopt_cpuid_rdtsc_ok */
    bool deopt_cpuid_rdtsc_ok = false;
    {
        uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                               "probe_cpuid_rdtsc");
        const void *pc = find_aot_pc(va, NULL);
        CHECK(va && pc);
        reset_ctx();
        int64_t sd = -1;
        int rc = aotx_w4_1_enter_aot(&g_ctx, pc, 0, &sd);
        deopt_cpuid_rdtsc_ok = (rc == 0 && g_ctx.spill_gpr[0] == 1ULL && sd == 0 &&
                                g_s1.interp_blocks > 0);
    }

    /* 2. deopt_rare_ops_ok */
    bool deopt_rare_ops_ok = false;
    {
        uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                               "probe_rare_ops");
        const void *pc = find_aot_pc(va, NULL);
        CHECK(va && pc);
        reset_ctx();
        int64_t sd = -1;
        int rc = aotx_w4_1_enter_aot(&g_ctx, pc, 0, &sd);
        deopt_rare_ops_ok = (rc == 0 && g_ctx.spill_gpr[0] == 1ULL && sd == 0);
    }

    /* 3. deopt_ud2_fault_ok */
    bool deopt_ud2_fault_ok = false;
    {
        uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                               "probe_ud2_stage1");
        uint64_t ud2_va = va + 4ULL; /* xor eax,eax (2B) + cpuid (2B) before ud2 */
        const void *pc = find_aot_pc(va, NULL);
        CHECK(va && pc);
        reset_ctx();
        int64_t sd = -1;
        int rc = aotx_w4_1_enter_aot(&g_ctx, pc, 0, &sd);
        deopt_ud2_fault_ok = (rc == AOTX_S1_ERR_UD2 &&
                              g_s1.last_ntstatus == AOTX_STATUS_ILLEGAL_INSTRUCTION &&
                              g_s1.last_rip == ud2_va && sd == 0);
    }

    /* 4. jit_hot_loop_ok: dynamic x86-64 checksum loop in PROT_READ buffer */
    bool jit_hot_loop_ok = false;
    uint64_t hot_interp_hits = 0;
    uint32_t hot_jit_compiles = 0;
    uint64_t hot_jit_hits = 0;
    int64_t hot_sp_delta = 0;
    void *dyn_ro_page = mmap((void *)(uintptr_t)0x140100000ULL, page_size,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                             -1, 0);
    if (dyn_ro_page == MAP_FAILED) {
        dyn_ro_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    CHECK(dyn_ro_page != MAP_FAILED);
    uint8_t *dyn_code = (uint8_t *)dyn_ro_page;
    uint8_t *dyn_data = (uint8_t *)dyn_ro_page + 256;
    memcpy(dyn_code, DYN_HOT_LOOP_X64, sizeof(DYN_HOT_LOOP_X64));
    for (uint32_t i = 0; i < 64; i++)
        dyn_data[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    /* Write 10 distinct eviction blocks at offset 512..1024 inside same RO page. */
    uint64_t evict_vas[10];
    for (uint32_t k = 0; k < 10; k++) {
        size_t off = 512u + (size_t)k * 32u;
        emit_dyn_evict_block(dyn_code + off, k);
        evict_vas[k] = (uintptr_t)(dyn_code + off);
    }
    /* Lock dynamic x86-64 guest code/data page to PROT_READ (never RWX!). */
    CHECK(mprotect(dyn_ro_page, page_size, PROT_READ) == 0);
    CHECK(aotx_s1_add_region(&g_s1, (uintptr_t)dyn_ro_page, page_size,
                             AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);

    {
        aotx_s1_jit_reset_stats(&g_jit);
        g_jit.slot_count = 0;
        g_jit.write_cursor = 0;
        g_s1.hot_count = 0;
        g_s1.interp_blocks = 0;
        g_s1.jit_hits = 0;
        g_s1.accum_sp_delta = 0;
        bool all_iters_ok = true;
        for (uint32_t run = 0; run < 12; run++) {
            uint32_t init_acc = 0x13579BDFU + run * 17u;
            uint32_t want = ref_checksum(dyn_data, 32u, init_acc);
            memset(&g_ctx, 0, sizeof(g_ctx));
            g_ctx.magic = AOTX_CTX_MAGIC;
            g_ctx.abi_version = AOTX_ABI_VERSION;
            g_ctx.eflags_mat = 0x2u;
            uint64_t rsp =
                ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64) & ~15ULL) - 8ULL;
            *(uint64_t *)(uintptr_t)rsp = 0;
            g_ctx.spill_gpr[0] = init_acc;            /* EAX */
            g_ctx.spill_gpr[1] = (uintptr_t)dyn_data; /* RCX */
            g_ctx.spill_gpr[2] = 32u;                 /* EDX */
            g_ctx.spill_gpr[4] = rsp;
            g_s1.steps_executed = 0;
            enum aotx_s1_status st = aotx_s1_run(&g_s1, &g_ctx, (uintptr_t)dyn_code);
            if (st != AOTX_S1_OK || (uint32_t)g_ctx.spill_gpr[0] != want)
                all_iters_ok = false;
        }
        hot_interp_hits = g_s1.interp_blocks;
        hot_jit_compiles = g_jit.compiles;
        hot_jit_hits = g_s1.jit_hits;
        hot_sp_delta = g_s1.accum_sp_delta;
        jit_hot_loop_ok = (all_iters_ok && hot_interp_hits >= AOTX_S1_DEFAULT_HOT &&
                           hot_jit_compiles >= 1 && hot_jit_hits >= 8 &&
                           hot_sp_delta == 0);
    }

    /* 5. jit_eviction_ok: constrained cache (4 slots, 4096B memfd) compiling 10 blocks */
    bool jit_eviction_ok = false;
    uint32_t evict_count = 0;
    uint64_t evict_epoch = 0;
    {
        struct aotx_s1_jit_cache small_jit;
        struct aotx_s1_engine ev_eng;
        CHECK(aotx_s1_jit_init(&small_jit, page_size, 4u, NULL, 0) == 0);
        aotx_s1_engine_init(&ev_eng, 2u, 10000u);
        setup_base_s1_regions(&ev_eng);
        CHECK(aotx_s1_add_region(&ev_eng, (uintptr_t)dyn_ro_page, page_size,
                                 AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        ev_eng.jit = &small_jit;
        bool all_ok = true;
        for (uint32_t k = 0; k < 10; k++) {
            for (uint32_t rep = 0; rep < 3; rep++) {
                uint32_t x = 0x1000u + k * 13u + rep;
                uint32_t want = ref_evict_block(x, k);
                memset(&g_ctx, 0, sizeof(g_ctx));
                g_ctx.magic = AOTX_CTX_MAGIC;
                g_ctx.abi_version = AOTX_ABI_VERSION;
                g_ctx.eflags_mat = 0x2u;
                uint64_t rsp =
                    ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64) & ~15ULL) - 8ULL;
                *(uint64_t *)(uintptr_t)rsp = 0;
                g_ctx.spill_gpr[1] = x;
                g_ctx.spill_gpr[4] = rsp;
                ev_eng.steps_executed = 0;
                enum aotx_s1_status st = aotx_s1_run(&ev_eng, &g_ctx, evict_vas[k]);
                if (st != AOTX_S1_OK || (uint32_t)g_ctx.spill_gpr[0] != want)
                    all_ok = false;
            }
        }
        evict_count = small_jit.evictions;
        evict_epoch = small_jit.cache_epoch;
        jit_eviction_ok = (all_ok && small_jit.compiles == 10u &&
                           evict_count >= 2u && evict_epoch >= 3ULL &&
                           ev_eng.accum_sp_delta == 0);
        aotx_s1_jit_destroy(&small_jit);
    }

    /* 6. jit_determinism_ok: compile same hot loop + 10 blocks in 2 fresh memfd caches */
    bool jit_determinism_ok = false;
    char jit_sha1[65], jit_sha2[65];
    size_t jit_dump_bytes = 0;
    {
        struct aotx_s1_jit_cache c1, c2;
        CHECK(aotx_s1_jit_init(&c1, 65536u, 32u, g_jit_dump1, sizeof(g_jit_dump1)) == 0);
        CHECK(aotx_s1_jit_init(&c2, 65536u, 32u, g_jit_dump2, sizeof(g_jit_dump2)) == 0);
        CHECK(aotx_s1_jit_compile_block(&c1, &g_s1, &g_ctx, (uintptr_t)dyn_code) != NULL);
        CHECK(aotx_s1_jit_compile_block(&c2, &g_s1, &g_ctx, (uintptr_t)dyn_code) != NULL);
        for (uint32_t k = 0; k < 10; k++) {
            CHECK(aotx_s1_jit_compile_block(&c1, &g_s1, &g_ctx, evict_vas[k]) != NULL);
            CHECK(aotx_s1_jit_compile_block(&c2, &g_s1, &g_ctx, evict_vas[k]) != NULL);
        }
        uint8_t d1[32], d2[32];
        aotx_s1_sha256(g_jit_dump1, c1.dump_len, d1);
        aotx_s1_sha256(g_jit_dump2, c2.dump_len, d2);
        aotx_s1_sha256_hex(d1, jit_sha1);
        aotx_s1_sha256_hex(d2, jit_sha2);
        jit_dump_bytes = c1.dump_len;
        jit_determinism_ok = (c1.dump_len > 0 && c1.dump_len == c2.dump_len &&
                              memcmp(d1, d2, 32) == 0);
        if (dump_path) {
            int dfd = open(dump_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            CHECK(dfd >= 0);
            ssize_t wr = write(dfd, g_jit_dump1, c1.dump_len);
            CHECK(wr == (ssize_t)c1.dump_len && close(dfd) == 0);
        }
        aotx_s1_jit_destroy(&c1);
        aotx_s1_jit_destroy(&c2);
    }

    /* 7. midfunc_veh_resume_ok: real W3-2 VEH mid-function redirect -> Stage 1 resume! */
    bool midfunc_veh_resume_ok = false;
    {
        void *unmapped_page =
            mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(unmapped_page != MAP_FAILED);

        memset(&g_w32_rt, 0, sizeof(g_w32_rt));
        g_w32_rt.view = &g_view;
        g_w32_rt.ctx = &g_ctx;
        g_w32_rt.rev_stack = &g_rev_stack;
        g_w32_rt.l1_table = g_l1;
        g_w32_rt.fn_by_va = g_fn_by_va;
        g_w32_rt.fn_count = g_view.fn_dir_count;
        g_w32_rt.pe_image = g_pe_image;
        g_w32_rt.image_base = g_image_base;
        g_w32_rt.image_size = g_image_size;
        g_w32_rt.guest_stack_lo = (uintptr_t)g_guest_stack;
        g_w32_rt.guest_stack_hi = (uintptr_t)(g_guest_stack + sizeof(g_guest_stack));
        g_w32_rt.tramp_stacks_base = g_w32_tramps;
        g_w32_rt.tramp_slice_size = 32768u;
        g_w32_rt.page_size = page_size;
        g_rev_stack.max_depth = AOTX_W3_2_MAX_REV_DEPTH;

        CHECK(aotx_w3_2_init(&g_w32_rt, g_alt_stack, sizeof(g_alt_stack)) == 0);
        uint64_t veh_va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                                   "veh_midfunc_resume");
        uint64_t caller_va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                                      "test_midfunc_caller");
        const void *caller_pc = find_aot_pc(caller_va, NULL);
        CHECK(veh_va && caller_va && caller_pc);
        CHECK(aotx_w3_2_add_veh(1, veh_va) != 0);

        reset_ctx();
        g_ctx.host_tramp_sp =
            ((uintptr_t)(g_w32_tramps + 32768u)) & ~15ULL;
        g_ctx.spill_gpr[1] = (uintptr_t)unmapped_page;
        int64_t w32_sd = 0;
        int w32_rc = aotx_w3_2_enter_aot(&g_ctx, caller_pc, &w32_sd);
        CHECK(w32_rc == AOTX_W3_2_EXIT_STAGE1_FALLBACK &&
              g_w32_rt.stats.stage1_midfunc_fallback == 1);
        uint64_t resume_rip = g_w32_rt.stats.stage1_target_rip;
        aotx_w3_2_shutdown();

        /* Seamlessly continue from mid-function RIP in Stage 1! */
        g_ctx.host_tramp_sp =
            (uintptr_t)(g_host_tramp + sizeof(g_host_tramp)) & ~15ULL;
        g_ctx.deopt_stage1_fn = (uintptr_t)deopt_stage1_handler;
        aotx_s1_reset_run_stats(&g_s1);
        g_s1.jit = NULL; /* interpret mid-function tail + .aot helper call cleanly */
        enum aotx_s1_status s1_rc = aotx_s1_run(&g_s1, &g_ctx, resume_rip);
        uint64_t mid_res = g_ctx.spill_gpr[0];
        uint64_t aot_calls = g_s1.returned_to_aot_calls;
        int64_t s1_sd = g_s1.accum_sp_delta;

        /* Query guest-side callee-saved verification flag (RBX/RSI/RDI/XMM6..15). */
        uint64_t cs_va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                                  "get_midfunc_cs_ok");
        const void *cs_pc = find_aot_pc(cs_va, NULL);
        CHECK(cs_va && cs_pc);
        reset_ctx();
        int64_t cs_sd = -1;
        CHECK(aotx_w4_1_enter_aot(&g_ctx, cs_pc, 0, &cs_sd) == 0 && cs_sd == 0);
        uint64_t cs_ok = g_ctx.spill_gpr[0];

        midfunc_veh_resume_ok = (s1_rc == AOTX_S1_OK && mid_res == 0x247ULL &&
                                 aot_calls >= 1 && s1_sd == 0 && cs_ok == 1ULL);
        g_s1.jit = &g_jit;
        CHECK(munmap(unmapped_page, page_size) == 0);
    }

    /* 8. aot_roundtrip_ok: .aot -> deopt (BSWAP) -> Stage 1 -> .aot helper -> return */
    bool aot_roundtrip_ok = false;
    {
        uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                               "probe_aot_roundtrip");
        const void *pc = find_aot_pc(va, NULL);
        CHECK(va && pc);
        reset_ctx();
        uint32_t inp = 0x11223344U;
        uint32_t want = (__builtin_bswap32(inp) + 10u) * 3u;
        g_ctx.spill_gpr[1] = inp;
        int64_t sd = -1;
        int rc = aotx_w4_1_enter_aot(&g_ctx, pc, 0, &sd);
        aot_roundtrip_ok = (rc == 0 && (uint32_t)g_ctx.spill_gpr[0] == want &&
                            g_s1.returned_to_aot_calls >= 1 &&
                            g_s1.accum_sp_delta == 0 && sd == 0);
    }

    /* 9. step_limit_ok & bounds_ok */
    bool step_limit_ok = false;
    bool bounds_ok = false;
    {
        uint8_t inf_loop[2] = {0xEB, 0xFE}; /* jmp -2 */
        struct aotx_s1_engine lim_eng;
        aotx_s1_engine_init(&lim_eng, 4u, 500u);
        CHECK(aotx_s1_add_region(&lim_eng, (uintptr_t)inf_loop, sizeof(inf_loop),
                                 AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        memset(&g_ctx, 0, sizeof(g_ctx));
        g_ctx.eflags_mat = 0x2u;
        enum aotx_s1_status st = aotx_s1_run(&lim_eng, &g_ctx, (uintptr_t)inf_loop);
        step_limit_ok = (st == AOTX_S1_ERR_STEP_LIMIT && lim_eng.steps_executed == 500u);

        /* 9b. Truncated instruction + OOB read (INV-3: RAX untouched) + write to RO page */
        uint8_t trunc_code[2] = {0x48, 0x8B}; /* truncated mov r64, r/m64 */
        uint8_t oob_read[3]   = {0x48, 0x8B, 0x01}; /* mov rax, [rcx] */
        uint8_t ro_write[3]   = {0x48, 0x89, 0x01}; /* mov [rcx], rax */
        struct aotx_s1_engine b_eng;
        aotx_s1_engine_init(&b_eng, 4u, 100u);
        CHECK(aotx_s1_add_region(&b_eng, (uintptr_t)trunc_code, sizeof(trunc_code),
                                 AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        CHECK(aotx_s1_add_region(&b_eng, (uintptr_t)oob_read, sizeof(oob_read),
                                 AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        CHECK(aotx_s1_add_region(&b_eng, (uintptr_t)ro_write, sizeof(ro_write),
                                 AOTX_S1_MEM_READ | AOTX_S1_MEM_EXEC) == 0);
        CHECK(aotx_s1_add_region(&b_eng, (uintptr_t)dyn_ro_page, page_size,
                                 AOTX_S1_MEM_READ) == 0); /* RO only */

        uint64_t r1 = (uintptr_t)trunc_code;
        enum aotx_s1_status st_trunc = aotx_s1_step_interp(&b_eng, &g_ctx, &r1);

        g_ctx.spill_gpr[0] = 0x55AA55AAULL;
        g_ctx.spill_gpr[1] = 0x0000DEADBEEF0000ULL; /* unmapped */
        uint64_t r2 = (uintptr_t)oob_read;
        enum aotx_s1_status st_oob = aotx_s1_step_interp(&b_eng, &g_ctx, &r2);
        bool inv3_preserved = (g_ctx.spill_gpr[0] == 0x55AA55AAULL);

        g_ctx.spill_gpr[1] = (uintptr_t)dyn_ro_page; /* RO page */
        uint64_t r3 = (uintptr_t)ro_write;
        enum aotx_s1_status st_ro = aotx_s1_step_interp(&b_eng, &g_ctx, &r3);

        bounds_ok = (st_trunc == AOTX_S1_ERR_BOUNDS &&
                     st_oob == AOTX_S1_ERR_BOUNDS && inv3_preserved &&
                     st_ro == AOTX_S1_ERR_BOUNDS);
    }

    /* 10. Strict W^X check AFTER all JIT + eviction tests! */
    int rwx = aotx_check_no_rwx_maps();
    CHECK(rwx == 0);

    bool all_ok = deopt_cpuid_rdtsc_ok && deopt_rare_ops_ok && deopt_ud2_fault_ok &&
                  jit_hot_loop_ok && jit_eviction_ok && jit_determinism_ok &&
                  midfunc_veh_resume_ok && aot_roundtrip_ok && step_limit_ok &&
                  bounds_ok && (rwx == 0);

    printf("W4_1_JSON:{"
           "\"all_ok\":%s,"
           "\"deopt_cpuid_rdtsc_ok\":%s,"
           "\"deopt_rare_ops_ok\":%s,"
           "\"deopt_ud2_fault_ok\":%s,"
           "\"jit_hot_loop_ok\":%s,"
           "\"hot_threshold\":%u,"
           "\"interp_hits\":%" PRIu64 ","
           "\"jit_compiles\":%u,"
           "\"jit_hits\":%" PRIu64 ","
           "\"jit_sp_delta\":%" PRId64 ","
           "\"jit_eviction_ok\":%s,"
           "\"evictions\":%u,"
           "\"cache_epoch\":%" PRIu64 ","
           "\"jit_determinism_ok\":%s,"
           "\"jit_dump_bytes\":%zu,"
           "\"jit_sha256_run1\":\"%s\","
           "\"jit_sha256_run2\":\"%s\","
           "\"midfunc_veh_resume_ok\":%s,"
           "\"aot_roundtrip_ok\":%s,"
           "\"step_limit_ok\":%s,"
           "\"bounds_ok\":%s,"
           "\"rwxp_count\":%d}\n",
           all_ok ? "true" : "false",
           deopt_cpuid_rdtsc_ok ? "true" : "false",
           deopt_rare_ops_ok ? "true" : "false",
           deopt_ud2_fault_ok ? "true" : "false",
           jit_hot_loop_ok ? "true" : "false",
           AOTX_S1_DEFAULT_HOT,
           hot_interp_hits,
           hot_jit_compiles,
           hot_jit_hits,
           hot_sp_delta,
           jit_eviction_ok ? "true" : "false",
           evict_count,
           evict_epoch,
           jit_determinism_ok ? "true" : "false",
           jit_dump_bytes,
           jit_sha1,
           jit_sha2,
           midfunc_veh_resume_ok ? "true" : "false",
           aot_roundtrip_ok ? "true" : "false",
           step_limit_ok ? "true" : "false",
           bounds_ok ? "true" : "false",
           rwx);

    aotx_s1_jit_destroy(&g_jit);
    CHECK(munmap(dyn_ro_page, page_size) == 0);
    free(g_fn_by_va);
    CHECK(munmap(g_aot_rx_map, g_aot_rx_size) == 0);
    CHECK(munmap(g_aot_file_map, g_aot_file_size) == 0);
    return all_ok ? 0 : 1;
}
