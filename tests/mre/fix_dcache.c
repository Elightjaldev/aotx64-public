/* Regression MRE for FIX-DCACHE:
 *  1) End-to-end ASLR export/reload at base2 != base1, real ARM64 reloc decoding
 *     (GUEST_RVA, HELPER_SYM, DISPATCH, self-contained budget_stub rel19/rel26),
 *     non-relocatable slot skip, multi-bank export (JIT-13), and live execution
 *     via w62_jit_try_exec matching Stage 1A reference state.
 *  2) Negative & boundary matrix covering every mode flag, i386, build_hash,
 *     invalid BRANCH26, x86_bytes==0, sorted/unsorted duplicate RVAs, unknown
 *     reloc_kind / HELPER_SYM, symlink (-ELOOP), truncation, non-zero padding,
 *     overflowed module_base+module_size (SAN-04), and orphaned .tmp.*.part reap.
 *  3) Multithreaded stress (6 threads): concurrent acquire/release, lookup,
 *     save_module, evict_lru, dedup attach replacement, and invalidate_range
 *     under ASan+UBSan+LSan and TSan (0 races, 0 UAF, 0 leaks). */
#define _GNU_SOURCE
#include "../../crates/runtime-core/native/w10_va.h"
#include "../../crates/runtime-core/native/w6_2_jit.h"
#include "../../crates/runtime-core/native/w7_1_platform.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#if !defined(__aarch64__)
extern void w62_leaf(void);
extern void w62_fp_bridge(void);
#endif

/* Minimal callbacks provided by w6_2_unixlib.c when linked into aotx64ec.so. */
bool w62_jit_begin_compile(void *thread_opaque, uint64_t rip) { (void)thread_opaque; (void)rip; return true; }
void w62_jit_end_compile(void) {}
bool w62_jit_rmw_exec(struct aotx_thread_context *ctx, struct w62_jit_rmw d, uint64_t *ea) {
    (void)ctx; (void)d; (void)ea; return false;
}

static void rm_rf(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[PATH_MAX];
        if (snprintf(p, sizeof(p), "%s/%s", dir, de->d_name) < (int)sizeof(p))
            (void)unlink(p);
    }
    closedir(d);
    (void)rmdir(dir);
}

static uint8_t *read_file_all(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz > 0 && fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    CHECK(buf != NULL);
    CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
    CHECK(fclose(f) == 0);
    *len_out = (size_t)sz;
    return buf;
}

static void write_file_all(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (len > 0) CHECK(fwrite(data, 1, len, f) == len);
    CHECK(fclose(f) == 0);
}

static void scan_maps_perm(const void *ptr, size_t len, const char *expect_perm,
                           uint32_t *wx_out, bool *found_out, bool *perm_ok_out) {
    FILE *f = fopen("/proc/self/maps", "r");
    CHECK(f != NULL);
    char line[1024];
    uint32_t wx = 0;
    bool found = false, perm_ok = false;
    uintptr_t lo = (uintptr_t)ptr, hi = lo + len;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) != 3) continue;
        if (strchr(perms, 'w') && strchr(perms, 'x')) ++wx;
        if (ptr && len && (uintptr_t)s <= lo && (uintptr_t)e >= hi) {
            found = true;
            perm_ok = (strcmp(perms, expect_perm) == 0);
        }
    }
    fclose(f);
    if (wx_out) *wx_out = wx;
    if (found_out) *found_out = found;
    if (perm_ok_out) *perm_ok_out = perm_ok;
}

static uint64_t decode_movzk64(const uint8_t *base, size_t off, uint32_t *rd_out) {
    uint32_t w[4];
    memcpy(w, base + off, sizeof(w));
    uint32_t rd = w[0] & 0x1FU;
    CHECK((w[0] & 0xFFE00000U) == 0xD2800000U);
    uint64_t val = (uint64_t)((w[0] >> 5) & 0xFFFFU);
    for (uint32_t hw = 1u; hw < 4u; ++hw) {
        CHECK((w[hw] & 0xFFE00000U) == (0xF2800000U | (hw << 21)));
        CHECK((w[hw] & 0x1FU) == rd);
        val |= ((uint64_t)((w[hw] >> 5) & 0xFFFFU)) << (hw * 16u);
    }
    if (rd_out) *rd_out = rd;
    return val;
}

static int64_t decode_b_rel_bytes(uint32_t w) {
    CHECK((w & 0x7C000000U) == 0x14000000U);
    int32_t imm26 = (int32_t)(w & 0x03FFFFFFU);
    if (imm26 & (1 << 25)) imm26 |= ~0x03FFFFFF;
    return (int64_t)imm26 * 4;
}

static int64_t decode_bcond_rel_bytes(uint32_t w) {
    CHECK((w & 0xFF000010U) == 0x54000000U);
    int32_t imm19 = (int32_t)((w >> 5) & 0x7FFFFU);
    if (imm19 & (1 << 18)) imm19 |= ~0x7FFFF;
    return (int64_t)imm19 * 4;
}

/* Minimal Stage 1A interpreter covering the instructions used by our MRE blocks. */
struct mre_vm {
    struct aotx_thread_context ctx;
};

static int mre_step_cb(void *opaque, uint64_t *rip_io, aotx_ntstatus_t *nt_out, const uint8_t *pc) {
    struct mre_vm *vm = (struct mre_vm *)opaque;
    struct aotx_thread_context *c = &vm->ctx;
    *nt_out = AOTX_NTSTATUS_SUCCESS;
    uint64_t rip = *rip_io;

    if (pc[0] == 0x48 && pc[1] == 0x8B && pc[2] == 0x05) { /* mov rax, [rip+disp32] */
        int32_t disp;
        memcpy(&disp, pc + 3, 4);
        uint64_t ea = rip + 7u + (uint64_t)(int64_t)disp;
        memcpy(&c->spill_gpr[0], (const void *)(uintptr_t)ea, 8);
        *rip_io = rip + 7u;
        return 0;
    }
    if (pc[0] == 0x48 && pc[1] == 0x83 && pc[2] == 0xC0) { /* add rax, imm8 */
        c->spill_gpr[0] += (uint64_t)(int64_t)(int8_t)pc[3];
        *rip_io = rip + 4u;
        return 0;
    }
    if (pc[0] == 0x48 && pc[1] == 0x83 && pc[2] == 0xE9) { /* sub rcx, imm8 */
        uint64_t a = c->spill_gpr[1];
        uint64_t b = (uint64_t)(int64_t)(int8_t)pc[3];
        uint64_t r = a - b;
        c->spill_gpr[1] = r;
        c->eflags_mat = (c->eflags_mat & ~0x41u) | (r == 0 ? 0x40u : 0u) | (a < b ? 1u : 0u);
        *rip_io = rip + 4u;
        return 0;
    }
    if (pc[0] == 0x75) { /* jne rel8 */
        int8_t r8 = (int8_t)pc[1];
        *rip_io = !(c->eflags_mat & 0x40u) ? (rip + 2u + (uint64_t)(int64_t)r8) : (rip + 2u);
        return 0;
    }
    if (pc[0] == 0xE8) { /* call rel32 */
        int32_t r32;
        memcpy(&r32, pc + 1, 4);
        uint64_t ret_rip = rip + 5u;
        c->spill_gpr[4] -= 8u;
        memcpy((void *)(uintptr_t)c->spill_gpr[4], &ret_rip, 8);
        *rip_io = ret_rip + (uint64_t)(int64_t)r32;
        return 0;
    }
    if (pc[0] == 0xC3) { /* ret */
        uint64_t ret_rip = 0;
        memcpy(&ret_rip, (const void *)(uintptr_t)c->spill_gpr[4], 8);
        c->spill_gpr[4] += 8u;
        *rip_io = ret_rip;
        return 0;
    }
    if (pc[0] == 0x90) { /* nop */
        *rip_io = rip + 1u;
        return 0;
    }
    fprintf(stderr, "unexpected opcode %02x %02x %02x at 0x%" PRIx64 "\n", pc[0], pc[1], pc[2], rip);
    return -1;
}

static uint32_t read_u32_le(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static bool buf_contains_u64(const uint8_t *buf, size_t len, uint64_t needle) {
    if (len < 8u) return false;
    for (size_t i = 0; i <= len - 8u; ++i) {
        uint64_t v;
        memcpy(&v, buf + i, 8);
        if (v == needle) return true;
    }
    return false;
}

static bool code_contains_movzk_addr(const uint8_t *code, size_t len, uint64_t target) {
    if (len < 16u) return false;
    for (size_t i = 0; i + 16u <= len; i += 4u) {
        uint32_t w0 = read_u32_le(code + i);
        if ((w0 & 0xFFE00000U) != 0xD2800000U) continue;
        uint32_t rd = w0 & 0x1FU;
        uint32_t w1 = read_u32_le(code + i + 4u);
        uint32_t w2 = read_u32_le(code + i + 8u);
        uint32_t w3 = read_u32_le(code + i + 12u);
        if ((w1 & 0xFFE0001FU) == (0xF2A00000U | rd) &&
            (w2 & 0xFFE0001FU) == (0xF2C00000U | rd) &&
            (w3 & 0xFFE0001FU) == (0xF2E00000U | rd)) {
            uint64_t v = ((uint64_t)((w0 >> 5) & 0xFFFFU))
                       | ((uint64_t)((w1 >> 5) & 0xFFFFU) << 16)
                       | ((uint64_t)((w2 >> 5) & 0xFFFFU) << 32)
                       | ((uint64_t)((w3 >> 5) & 0xFFFFU) << 48);
            if (v == target) return true;
        }
    }
    return false;
}

static void populate_guest_mod(uint8_t *base, uint64_t outside_va, uint64_t data_val) {
    memset(base, 0, 0x4000u);
    /* Block A @ +0x1000: call +0x1080 (rel32 = +0x7B) */
    base[0x1000] = 0xE8;
    int32_t call_rel = 0x7B;
    memcpy(base + 0x1001, &call_rel, 4);
    /* Block A callee @ +0x1080: add rax, 7; ret */
    uint8_t callee[] = { 0x48, 0x83, 0xC0, 0x07, 0xC3 };
    memcpy(base + 0x1080, callee, sizeof(callee));

    /* Block B @ +0x1100: mov rax, [rip + disp] -> +0x2000; add rax, 5; ret */
    base[0x1100] = 0x48; base[0x1101] = 0x8B; base[0x1102] = 0x05;
    int32_t rip_disp = (int32_t)(0x2000 - 0x1107);
    memcpy(base + 0x1103, &rip_disp, 4);
    base[0x1107] = 0x48; base[0x1108] = 0x83; base[0x1109] = 0xC0; base[0x110A] = 0x05;
    base[0x110B] = 0xC3;

    /* Block C @ +0x1200: add rax, 1; sub rcx, 1; jne -10 (0xF6) */
    uint8_t loop[] = { 0x48, 0x83, 0xC0, 0x01, 0x48, 0x83, 0xE9, 0x01, 0x75, 0xF6 };
    memcpy(base + 0x1200, loop, sizeof(loop));

    /* Block D @ +0x1300: RIP-rel load pointing OUTSIDE module [base, base+0x4000) (when within int32) */
    uint64_t next_rip = (uint64_t)(uintptr_t)(base + 0x1307);
    int64_t out_diff = (int64_t)(outside_va - next_rip);
    CHECK(out_diff >= INT32_MIN && out_diff <= INT32_MAX);
    int32_t out_disp = (int32_t)out_diff;
    base[0x1300] = 0x48; base[0x1301] = 0x8B; base[0x1302] = 0x05;
    memcpy(base + 0x1303, &out_disp, 4);
    base[0x1307] = 0xC3;

    /* Block E @ +0x1400: add rax, 3; ret (used for multi-bank flip test) */
    uint8_t blk_e[] = { 0x48, 0x83, 0xC0, 0x03, 0xC3 };
    memcpy(base + 0x1400, blk_e, sizeof(blk_e));

    /* Module data @ +0x2000 */
    memcpy(base + 0x2000, &data_val, 8);
}

static void compile_block_at(struct mre_vm *vm, struct w62_jit_thread_state *ts,
                             uint64_t rip, uint64_t lo, uint64_t hi, uint64_t steps_limit) {
    uint64_t cur = rip, steps = 0, fva = 0;
    uint64_t before_c = 0, after_c = 0;
    w62_jit_get_stats(NULL, &before_c, NULL);
    for (int iter = 0; iter < 4; ++iter) {
        cur = rip;
        vm->ctx.spill_gpr[1] = 1; /* rcx = 1 for loop */
        uint8_t stack[128];
        memset(stack, 0, sizeof(stack));
        uint64_t ret_stop = hi + 0x1000u;
        memcpy(stack + 96, &ret_stop, 8);
        vm->ctx.spill_gpr[4] = (uint64_t)(uintptr_t)(stack + 96);
        int rc = w62_jit_try_exec(&vm->ctx, ts, 0, &cur, lo, hi, ret_stop, 0,
                                  steps_limit, &steps, &fva, mre_step_cb, vm);
        (void)rc;
        w62_jit_get_stats(NULL, &after_c, NULL);
        if (after_c > before_c) break;
    }
}

static void test_scenario1_aslr_reloc_and_exec(const char *dir) {
    uint8_t pe_sha[32];
    for (int i = 0; i < 32; ++i) pe_sha[i] = (uint8_t)(0x31u + i * 7u);

    /* Allocate base1, outside page, and base2 (distinct addresses -> ASLR). */
    size_t mod_sz = 0x4000u;
    uint8_t *base1 = (uint8_t *)mmap(NULL, mod_sz + 0x4000u, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base1 != MAP_FAILED);
    uint64_t outside_va = (uint64_t)(uintptr_t)(base1 + mod_sz + 0x1000u);
    populate_guest_mod(base1, outside_va, 0x1122334455667788ULL);

    w62_jit_game(true);
    w62_jit_dcache_enable(true);
    w62_jit_relax(false);
    w62_jit_fast_fp(false);
    w62_jit_reset_tso18_stats();
    CHECK(w62_jit_init(4U << 20, 1U) == 0);

    struct mre_vm vm;
    struct w62_jit_thread_state ts;
    memset(&vm, 0, sizeof(vm));
    w62_jit_thread_init(&ts);

    uint64_t b1 = (uint64_t)(uintptr_t)base1;
    uint64_t hi1 = b1 + mod_sz;
    compile_block_at(&vm, &ts, b1 + 0x1000u, b1, hi1, 4); /* Block A: CALL */
    compile_block_at(&vm, &ts, b1 + 0x1100u, b1, hi1, 8); /* Block B: RIP-rel load + ret */
    compile_block_at(&vm, &ts, b1 + 0x1200u, b1, hi1, 8); /* Block C: loop */
    compile_block_at(&vm, &ts, b1 + 0x1300u, b1, hi1, 4); /* Block D: out-of-module RIP-rel */

    /* Save at base1. Block D must be cleanly skipped; Blocks A, B, C must save. */
    uint32_t saved = 0;
    CHECK(w62_jit_dcache_save_module(dir, pe_sha, b1, mod_sz,
                                     AOTX_DCACHE_DEFAULT_QUOTA_BYTES, &saved) == 0);
    CHECK(saved >= 3u);

    /* Inspect saved file on disk: v3, PIC_CODE clear, build_hash matches, zero raw base1/host ptrs. */
    aotx_dcache_key_t key;
    CHECK(aotx_dcache_make_key(pe_sha, W62_JIT_VERSION, W62_JIT_MODE_GAME_FAST,
                               w62_jit_mode_flags(), &key) == 0);
    aotx_dcache_key_set_build_hash(&key, w62_jit_build_hash());
    CHECK((key.flags & AOTX_DCACHE_FLAG_PIC_CODE) == 0u);
    char cpath[PATH_MAX];
    CHECK(aotx_dcache_path(dir, &key, cpath, sizeof(cpath)) == 0);

    aotx_dcache_loaded_t raw_ld;
    memset(&raw_ld, 0, sizeof(raw_ld));
    CHECK(aotx_dcache_load_file(cpath, &key, &raw_ld) == 0 && raw_ld.valid == 1);
    CHECK(raw_ld.header.format_ver == AOTX_DCACHE_FORMAT_VER);
    CHECK(raw_ld.header.build_hash == w62_jit_build_hash());
    CHECK(raw_ld.code_raw != NULL && raw_ld.code_rx == NULL);
    CHECK(!buf_contains_u64(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x1005u));
    CHECK(!buf_contains_u64(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x1080u));
    CHECK(!buf_contains_u64(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x2000u));
    CHECK(!code_contains_movzk_addr(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x1005u));
    CHECK(!code_contains_movzk_addr(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x1080u));
    CHECK(!code_contains_movzk_addr(raw_ld.code_raw, (size_t)raw_ld.header.code_size, b1 + 0x2000u));
    CHECK(!code_contains_movzk_addr(raw_ld.code_raw, (size_t)raw_ld.header.code_size, (uint64_t)(uintptr_t)&w62_jit_rmw_owner));
    /* Every GUEST_RVA/HELPER_SYM 4-word sequence in raw file must be canonical imm=0. */
    bool saw_guest_rva = false, saw_dispatch = false;
    for (uint32_t i = 0; i < raw_ld.header.reloc_count; ++i) {
        const aotx_dcache_reloc_t *r = &raw_ld.relocs[i];
        if (r->reloc_kind == AOTX_DCACHE_RELOC_GUEST_RVA) {
            saw_guest_rva = true;
            CHECK(decode_movzk64(raw_ld.code_raw, r->code_off, NULL) == 0ULL);
        } else if (r->reloc_kind == AOTX_DCACHE_RELOC_DISPATCH) {
            saw_dispatch = true;
            CHECK(read_u32_le(raw_ld.code_raw + r->code_off) == 0xD503201FU);
        }
    }
    CHECK(saw_guest_rva && saw_dispatch);
    /* Block D (RVA 0x1300) must have been cleanly skipped! */
    CHECK(aotx_dcache_find_entry(&raw_ld, 0x1300u) == NULL);
    /* Block A (0x1000), B (0x1100), C (0x1200) must be present. */
    CHECK(aotx_dcache_find_entry(&raw_ld, 0x1000u) != NULL);
    CHECK(aotx_dcache_find_entry(&raw_ld, 0x1100u) != NULL);
    CHECK(aotx_dcache_find_entry(&raw_ld, 0x1200u) != NULL);

    /* Fresh JIT instance (simulating new process) and distinct ASLR base2 != base1.
     * Use hot_threshold=4 so the Strict-gate miss check doesn't populate RAM bank before rc_dc. */
    w62_jit_shutdown();
    CHECK(w62_jit_init(4U << 20, 4U) == 0);
    w62_jit_reset_tso18_stats();

    uint8_t *base2 = (uint8_t *)mmap(NULL, mod_sz, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base2 != MAP_FAILED && base2 != base1);
    uint64_t b2 = (uint64_t)(uintptr_t)base2;
    populate_guest_mod(base2, b2 + 0x2000u, 0xCAFEBABEDEADBEEFULL);

    uint32_t loaded_cnt = 0;
    CHECK(w62_jit_dcache_load_module(dir, pe_sha, b2, mod_sz, &loaded_cnt) == 0);
    CHECK(loaded_cnt == saved);

    /* Verify attached RX mapping perms, VA>=4G, W^X=0, and relocated instruction decoding. */
    const void *rx_a = NULL, *rx_b = NULL, *rx_c = NULL;
    uint32_t xb_a = 0, xb_b = 0, xb_c = 0, ic_a = 0, ic_b = 0, ic_c = 0;
    uint32_t h_a = 0, h_b = 0, h_c = 0;
    CHECK(w62_jit_dcache_acquire(b2 + 0x1000u, &rx_a, &xb_a, &ic_a, &h_a));
    CHECK(w62_jit_dcache_acquire(b2 + 0x1100u, &rx_b, &xb_b, &ic_b, &h_b));
    CHECK(w62_jit_dcache_acquire(b2 + 0x1200u, &rx_c, &xb_c, &ic_c, &h_c));
    CHECK(!w62_jit_dcache_lookup(b2 + 0x1300u, NULL, NULL));

    uint32_t wx = 99;
    bool found_rx = false, rx_ok = false;
    scan_maps_perm(rx_a, 16, "r-xs", &wx, &found_rx, &rx_ok);
    CHECK(wx == 0u && found_rx && rx_ok);
    CHECK((uintptr_t)rx_a >= UINT64_C(0x100000000));
    /* Confirm zero surviving writable aliases to the dcache memfd. */
    {
        FILE *mf = fopen("/proc/self/maps", "r");
        CHECK(mf != NULL);
        char line[1024];
        while (fgets(line, sizeof(line), mf)) {
            if (strstr(line, "aotx-w62-dcache")) {
                char perms[8] = {0};
                if (sscanf(line, "%*x-%*x %7s", perms) == 1)
                    CHECK(strchr(perms, 'w') == NULL && strcmp(perms, "r-xs") == 0);
            }
        }
        fclose(mf);
    }

    const aotx_dcache_entry_t *ea = aotx_dcache_find_entry(&raw_ld, 0x1000u);
    const aotx_dcache_entry_t *eb = aotx_dcache_find_entry(&raw_ld, 0x1100u);
    const aotx_dcache_entry_t *ec = aotx_dcache_find_entry(&raw_ld, 0x1200u);
    const uint8_t *rx_blob = (const uint8_t *)rx_a - ea->code_off;
    size_t stub_off = ((size_t)raw_ld.header.code_size + 15u) & ~15u;

    /* Verify direct_stub at stub_off. */
    CHECK(read_u32_le(rx_blob + stub_off) == 0xAA1703F4U);
    CHECK(read_u32_le(rx_blob + stub_off + 4u) == 0xD2E00031U);

    /* Verify every GUEST_RVA decodes to b2 + rva, and every DISPATCH targets stub_off. */
    for (uint32_t i = 0; i < raw_ld.header.reloc_count; ++i) {
        const aotx_dcache_reloc_t *r = &raw_ld.relocs[i];
        if (r->reloc_kind == AOTX_DCACHE_RELOC_GUEST_RVA) {
            CHECK(decode_movzk64(rx_blob, r->code_off, NULL) == b2 + r->target_or_sym);
        } else if (r->reloc_kind == AOTX_DCACHE_RELOC_DISPATCH) {
            uint32_t w = read_u32_le(rx_blob + r->code_off);
            CHECK(((w & 0x80000000U) != 0u) == (r->target_or_sym == 1ULL));
            CHECK((int64_t)r->code_off + decode_b_rel_bytes(w) == (int64_t)stub_off);
        }
    }
    /* Verify self-contained budget_stub rel19 (at word 1) targets the block tail inside entry. */
    {
        uint32_t bw = read_u32_le(rx_blob + eb->code_off + 4u);
        int64_t tgt = (int64_t)eb->code_off + 4 + decode_bcond_rel_bytes(bw);
        CHECK(tgt == (int64_t)(eb->code_off + eb->code_bytes - 16u));
        CHECK(read_u32_le(rx_blob + (size_t)tgt + 4u) == (0x52800011U | (6u << 5)));
    }
    {
        uint32_t bw = read_u32_le(rx_blob + ec->code_off + 4u);
        int64_t tgt = (int64_t)ec->code_off + 4 + decode_bcond_rel_bytes(bw);
        CHECK(tgt == (int64_t)(ec->code_off + ec->code_bytes - 16u));
    }
    w62_jit_dcache_release(h_a);
    w62_jit_dcache_release(h_b);
    w62_jit_dcache_release(h_c);
    aotx_dcache_unload(&raw_ld);

    /* Execute Block B via w62_jit_try_exec hitting dcache, compare vs Stage 1A reference. */
    struct mre_vm vm_dc, vm_ref;
    struct w62_jit_thread_state ts_dc;
    memset(&vm_dc, 0, sizeof(vm_dc));
    memset(&vm_ref, 0, sizeof(vm_ref));
    w62_jit_thread_init(&ts_dc);
    uint8_t stack_dc[64] = {0}, stack_ref[64] = {0};
    uint64_t stop_rip = b2 + mod_sz + 0x1000u;
    memcpy(stack_dc + 32, &stop_rip, 8);
    memcpy(stack_ref + 32, &stop_rip, 8);
    vm_dc.ctx.spill_gpr[4] = (uint64_t)(uintptr_t)(stack_dc + 32);
    vm_ref.ctx.spill_gpr[4] = (uint64_t)(uintptr_t)(stack_ref + 32);

    /* Strict gate check: dcache_exec_en=false must NOT hit dcache during try_exec. */
    w62_jit_dcache_enable(false);
    struct w62_jit_tso18_stats st0, st1;
    w62_jit_reset_tso18_stats();
    uint64_t rip_dc = b2 + 0x1100u, steps_dc = 0, fva_dc = 0;
    int rc_strict = w62_jit_try_exec(&vm_dc.ctx, &ts_dc, 0, &rip_dc, b2, b2 + mod_sz, stop_rip,
                                     0, 16, &steps_dc, &fva_dc, mre_step_cb, &vm_dc);
    CHECK(rc_strict == W62_JIT_RC_MISS);
    w62_jit_get_tso18_stats(&st0);
    CHECK(st0.dcache_hits == 0u);

    /* Game Fast gate: dcache_exec_en=true MUST hit dcache and match Stage 1A! */
    w62_jit_dcache_enable(true);
    int rc_dc = w62_jit_try_exec(&vm_dc.ctx, &ts_dc, 0, &rip_dc, b2, b2 + mod_sz, stop_rip,
                                 0, 16, &steps_dc, &fva_dc, mre_step_cb, &vm_dc);
    CHECK(rc_dc == W62_JIT_RC_OK && steps_dc == 3u && rip_dc == stop_rip);
    w62_jit_get_tso18_stats(&st1);
    CHECK(st1.dcache_hits > 0u);

    uint64_t rip_ref = b2 + 0x1100u;
    for (int s = 0; s < 3; ++s) {
        aotx_ntstatus_t exc = 0;
        CHECK(mre_step_cb(&vm_ref, &rip_ref, &exc, base2 + (rip_ref - b2)) == 0);
    }
    CHECK(rip_dc == rip_ref);
    CHECK(vm_dc.ctx.spill_gpr[0] == 0xCAFEBABEDEADBEEFULL + 5u);
    CHECK(vm_dc.ctx.spill_gpr[0] == vm_ref.ctx.spill_gpr[0]);
    CHECK(vm_dc.ctx.spill_gpr[4] == (uint64_t)(uintptr_t)(stack_dc + 40));

    /* Helper symbol relocation test: W62_LEAF, W62_RMW_OWNER, W62_FP_BRIDGE. */
    {
        uint8_t hsha[32];
        memset(hsha, 0x5A, sizeof(hsha));
        aotx_dcache_key_t hk;
        CHECK(aotx_dcache_make_key(hsha, W62_JIT_VERSION, W62_JIT_MODE_GAME_FAST,
                                   w62_jit_mode_flags(), &hk) == 0);
        aotx_dcache_key_set_build_hash(&hk, w62_jit_build_hash());
        uint32_t hcode[12] = {
            0xD2800010U, 0xF2A00010U, 0xF2C00010U, 0xF2E00010U, /* x16 */
            0xD2800011U, 0xF2A00011U, 0xF2C00011U, 0xF2E00011U, /* x17 */
            0xD2800013U, 0xF2A00013U, 0xF2C00013U, 0xF2E00013U, /* x19 */
        };
        aotx_dcache_entry_t hent = { .rva = 0x100u, .code_off = 0u, .code_bytes = sizeof(hcode),
                                     .x86_bytes = 1u, .insn_count = 1u, .flags = 0u, .reloc_base = 0u };
        aotx_dcache_reloc_t hrels[3] = {
            { .code_off = 0u,  .reloc_kind = AOTX_DCACHE_RELOC_HELPER_SYM, .target_or_sym = AOTX_DCACHE_SYM_W62_LEAF },
            { .code_off = 16u, .reloc_kind = AOTX_DCACHE_RELOC_HELPER_SYM, .target_or_sym = AOTX_DCACHE_SYM_W62_RMW_OWNER },
            { .code_off = 32u, .reloc_kind = AOTX_DCACHE_RELOC_HELPER_SYM, .target_or_sym = AOTX_DCACHE_SYM_W62_FP_BRIDGE },
        };
        CHECK(aotx_dcache_save(dir, &hk, &hent, 1u, hrels, 3u, hcode, sizeof(hcode),
                               AOTX_DCACHE_DEFAULT_QUOTA_BYTES) == 0);
        aotx_dcache_loaded_t hld;
        memset(&hld, 0, sizeof(hld));
        CHECK(aotx_dcache_load(dir, &hk, &hld) == 0);
        uint64_t hbase = UINT64_C(0x500000000000);
        CHECK(w62_jit_dcache_attach(&hld, hbase, 0x1000u) == 0);
        aotx_dcache_unload(&hld);
        const void *hrx = NULL;
        uint32_t hh = 0u;
        CHECK(w62_jit_dcache_acquire(hbase + 0x100u, &hrx, NULL, NULL, &hh));
        uint32_t rd0 = 0, rd1 = 0, rd2 = 0;
        CHECK(decode_movzk64((const uint8_t *)hrx, 0u, &rd0) == (uint64_t)(uintptr_t)w62_leaf && rd0 == 16u);
        CHECK(decode_movzk64((const uint8_t *)hrx, 16u, &rd1) == (uint64_t)(uintptr_t)&w62_jit_rmw_owner && rd1 == 17u);
        CHECK(decode_movzk64((const uint8_t *)hrx, 32u, &rd2) == (uint64_t)(uintptr_t)w62_fp_bridge && rd2 == 19u);
        w62_jit_dcache_release(hh);
        w62_jit_dcache_invalidate_range(hbase, 0x1000u);
    }

    /* Multi-bank export test (JIT-13): small 4 KiB bank forces flip between blocks. */
    w62_jit_shutdown();
    CHECK(w62_jit_init(4096u, 1U) == 0);
    w62_jit_thread_init(&ts);
    uint32_t sw0 = 0, sw1 = 0;
    w62_jit_get_stats(NULL, NULL, &sw0);
    /* Compile blocks until bank flips at least once. */
    uint8_t *mb = (uint8_t *)mmap(NULL, 0x8000u, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mb != MAP_FAILED);
    uint64_t mb_base = (uint64_t)(uintptr_t)mb;
    for (unsigned k = 0; k < 24u; ++k) {
        size_t off = 0x100u + (size_t)k * 0x40u;
        /* Distinct block: add rax, 1..; ret */
        uint8_t code_k[] = { 0x48, 0x83, 0xC0, (uint8_t)(k + 1u), 0x48, 0x83, 0xC0, 0x01, 0xC3 };
        memcpy(mb + off, code_k, sizeof(code_k));
        compile_block_at(&vm, &ts, mb_base + off, mb_base, mb_base + 0x8000u, 4);
        w62_jit_get_stats(NULL, NULL, &sw1);
    }
    /* Export across both banks and confirm count exceeds a single bank if flipped. */
    uint32_t nent = 0, nrel = 0;
    size_t csz = 0;
    CHECK(w62_jit_dcache_export(mb_base, 0x8000u, NULL, 0, &nent, NULL, 0, &nrel, NULL, 0, &csz) >= 0);
    CHECK(sw1 > sw0 && nent >= 16u); /* spans both 4 KiB banks! */
    munmap(mb, 0x8000u);

    w62_jit_shutdown();
    munmap(base2, mod_sz);
    munmap(base1, mod_sz + 0x4000u);
    printf("PASS scenario1: ASLR reloc, helper syms, multi-bank(sw=%u,ent=%u), exec==S1A\n", sw1 - sw0, nent);
}

static void check_flag_miss(const char *dir, const uint8_t pe_sha[32], uint64_t base, uint64_t sz,
                            const char *label) {
    uint32_t cnt = 0;
    int rc = w62_jit_dcache_load_module(dir, pe_sha, base, sz, &cnt);
    if (rc != -ENOENT) {
        fprintf(stderr, "FAIL flag_miss '%s': expected -ENOENT got %d (flags=0x%x)\n",
                label, rc, w62_jit_mode_flags());
        exit(1);
    }
}

static void test_scenario2_negative_and_boundary(const char *dir) {
    uint8_t pe_sha[32];
    memset(pe_sha, 0x77, sizeof(pe_sha));
    uint64_t mbase = UINT64_C(0x600000000000), msz = 0x10000u;

    /* Save baseline file with known knob configuration. */
    w62_jit_shutdown();
    w62_jit_game(true);
    w62_jit_relax(false);
    w62_jit_fast_fp(false);
    w62_jit_callret(2);
    w62_jit_flagm(1);
    w62_jit_x87_no80bits(false);
    CHECK(w62_jit_init(4U << 20, 1U) == 0);

    aotx_dcache_key_t base_key;
    uint32_t base_flags = w62_jit_mode_flags();
    CHECK(aotx_dcache_make_key(pe_sha, W62_JIT_VERSION, W62_JIT_MODE_GAME_FAST, base_flags, &base_key) == 0);
    aotx_dcache_key_set_build_hash(&base_key, w62_jit_build_hash());
    uint32_t ok_code[4] = { 0x14000000U, 0xD65F03C0U, 0xD503201FU, 0xD65F03C0U };
    aotx_dcache_entry_t ok_ent = { .rva = 0x100u, .code_off = 0u, .code_bytes = 16u,
                                   .x86_bytes = 4u, .insn_count = 1u };
    CHECK(aotx_dcache_save(dir, &base_key, &ok_ent, 1u, NULL, 0u, ok_code, sizeof(ok_code),
                           AOTX_DCACHE_DEFAULT_QUOTA_BYTES) == 0);

    /* Sanity: baseline hits. */
    uint32_t cnt = 0;
    CHECK(w62_jit_dcache_load_module(dir, pe_sha, mbase, msz, &cnt) == 0 && cnt == 1u);
    w62_jit_dcache_detach_all();

    /* Toggle EVERY single knob -> MUST miss with -ENOENT. */
    w62_jit_fastnan(false);        check_flag_miss(dir, pe_sha, mbase, msz, "fastnan");        w62_jit_fastnan(true);
    w62_jit_fastround(false);      check_flag_miss(dir, pe_sha, mbase, msz, "fastround");      w62_jit_fastround(true);
    w62_jit_volatile_meta(false);  check_flag_miss(dir, pe_sha, mbase, msz, "volatile_meta");  w62_jit_volatile_meta(true);
    w62_jit_peephole(false);       check_flag_miss(dir, pe_sha, mbase, msz, "peephole");       w62_jit_peephole(true);
    w62_jit_relax(true);           check_flag_miss(dir, pe_sha, mbase, msz, "relaxed_tso");    w62_jit_relax(false);
    w62_jit_fast_fp(true);         check_flag_miss(dir, pe_sha, mbase, msz, "fast_fp");        w62_jit_fast_fp(false);
    w62_jit_callret(0);            check_flag_miss(dir, pe_sha, mbase, msz, "callret=0");
    w62_jit_callret(1);            check_flag_miss(dir, pe_sha, mbase, msz, "callret=1");      w62_jit_callret(2);
    w62_jit_flagm(0);              check_flag_miss(dir, pe_sha, mbase, msz, "flagm=0");
    w62_jit_flagm(2);              check_flag_miss(dir, pe_sha, mbase, msz, "flagm=2");        w62_jit_flagm(1);
    w62_jit_hotpage_smc(false);    check_flag_miss(dir, pe_sha, mbase, msz, "hotpage_smc");    w62_jit_hotpage_smc(true);
    w62_jit_x87_no80bits(true);    check_flag_miss(dir, pe_sha, mbase, msz, "x87_no80bits");   w62_jit_x87_no80bits(false);

    /* stack_tso_off via env var override ("0" disables Game Fast default) + re-init */
    w62_jit_shutdown();
    setenv("AOTX_STACK_TSO_OFF", "0", 1);
    CHECK(w62_jit_init(4U << 20, 1U) == 0);
    check_flag_miss(dir, pe_sha, mbase, msz, "stack_tso_off");
    unsetenv("AOTX_STACK_TSO_OFF");

    /* i386 mode */
    w62_jit_shutdown();
    CHECK(w62_jit_init_i386() == 0);
    check_flag_miss(dir, pe_sha, mbase, msz, "i386");
    w62_jit_shutdown();
    CHECK(w62_jit_init(4U << 20, 1U) == 0);

    /* build_hash mismatch */
    char base_path[PATH_MAX];
    CHECK(aotx_dcache_path(dir, &base_key, base_path, sizeof(base_path)) == 0);
    aotx_dcache_key_t bad_bh = base_key;
    aotx_dcache_key_set_build_hash(&bad_bh, base_key.build_hash ^ 1U);
    aotx_dcache_loaded_t tmp_ld;
    memset(&tmp_ld, 0, sizeof(tmp_ld));
    CHECK(aotx_dcache_load_file(base_path, &bad_bh, &tmp_ld) < 0);

    /* Invalid BRANCH26 (+255 MiB and -255 MiB), x86_bytes==0, sorted/unsorted dup RVA, unknown reloc/sym:
     * verify save_file rejects them cleanly AND load_file independently rejects crafted on-disk files. */
    char bad_file[PATH_MAX];
    CHECK(snprintf(bad_file, sizeof(bad_file), "%s/bad.aotxdc", dir) < (int)sizeof(bad_file));
    aotx_dcache_reloc_t br_hi = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_BRANCH26, .target_or_sym = (255ULL << 20) };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &ok_ent, 1u, &br_hi, 1u, ok_code, sizeof(ok_code)) < 0);

    aotx_dcache_reloc_t br_neg = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_BRANCH26, .target_or_sym = UINT64_MAX - 3ULL };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &ok_ent, 1u, &br_neg, 1u, ok_code, sizeof(ok_code)) < 0);

    aotx_dcache_entry_t zent = ok_ent; zent.x86_bytes = 0u;
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &zent, 1u, NULL, 0u, ok_code, sizeof(ok_code)) < 0);

    aotx_dcache_entry_t dup_s[2] = { ok_ent, ok_ent };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, dup_s, 2u, NULL, 0u, ok_code, sizeof(ok_code)) < 0);

    aotx_dcache_entry_t dup_u[3] = {
        { .rva = 0x300u, .code_off = 0u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
        { .rva = 0x100u, .code_off = 4u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
        { .rva = 0x300u, .code_off = 8u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
    };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, dup_u, 3u, NULL, 0u, ok_code, sizeof(ok_code)) < 0);

    /* Unknown reloc_kind & unknown HELPER_SYM. */
    aotx_dcache_reloc_t unk_rk = { .code_off = 0u, .reloc_kind = 99U, .target_or_sym = 0u };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &ok_ent, 1u, &unk_rk, 1u, ok_code, sizeof(ok_code)) < 0);

    aotx_dcache_reloc_t unk_sym = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_HELPER_SYM, .target_or_sym = 99U };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &ok_ent, 1u, &unk_sym, 1u, ok_code, sizeof(ok_code)) < 0);

    /* Also test load_file directly against crafted on-disk bad reloc/entry tables (recomputed SHA+CRC). */
    {
        aotx_dcache_reloc_t good_rel = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_BRANCH26, .target_or_sym = 4u };
        aotx_dcache_entry_t good_e3[3] = {
            { .rva = 0x300u, .code_off = 0u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
            { .rva = 0x100u, .code_off = 4u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
            { .rva = 0x200u, .code_off = 8u, .code_bytes = 4u, .x86_bytes = 1u, .insn_count = 1u },
        };
        CHECK(aotx_dcache_save_file(bad_file, &base_key, good_e3, 3u, &good_rel, 1u, ok_code, sizeof(ok_code)) == 0);
        size_t bsz = 0;
        uint8_t *buf = read_file_all(bad_file, &bsz);
        aotx_dcache_header_t bh;
        memcpy(&bh, buf, sizeof(bh));

        /* Unsorted duplicate RVA */
        aotx_dcache_entry_t bad_e;
        memcpy(&bad_e, buf + bh.entries_off + 2u * sizeof(bad_e), sizeof(bad_e));
        bad_e.rva = 0x300u;
        memcpy(buf + bh.entries_off + 2u * sizeof(bad_e), &bad_e, sizeof(bad_e));
        aotx_sha256_buf(buf + bh.entries_off, bsz - (size_t)bh.entries_off, bh.payload_sha256);
        bh.header_crc32 = aotx_dcache_header_crc32(&bh);
        memcpy(buf, &bh, sizeof(bh));
        write_file_all(bad_file, buf, bsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);

        /* x86_bytes == 0 */
        bad_e.rva = 0x200u; bad_e.x86_bytes = 0u;
        memcpy(buf + bh.entries_off + 2u * sizeof(bad_e), &bad_e, sizeof(bad_e));
        aotx_sha256_buf(buf + bh.entries_off, bsz - (size_t)bh.entries_off, bh.payload_sha256);
        bh.header_crc32 = aotx_dcache_header_crc32(&bh);
        memcpy(buf, &bh, sizeof(bh));
        write_file_all(bad_file, buf, bsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);

        /* Restore entry, corrupt reloc to +255 MiB BRANCH26 */
        bad_e.x86_bytes = 1u;
        memcpy(buf + bh.entries_off + 2u * sizeof(bad_e), &bad_e, sizeof(bad_e));
        memcpy(buf + bh.relocs_off, &br_hi, sizeof(br_hi));
        aotx_sha256_buf(buf + bh.entries_off, bsz - (size_t)bh.entries_off, bh.payload_sha256);
        bh.header_crc32 = aotx_dcache_header_crc32(&bh);
        memcpy(buf, &bh, sizeof(bh));
        write_file_all(bad_file, buf, bsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);

        /* Corrupt reloc to unknown HELPER_SYM */
        memcpy(buf + bh.relocs_off, &unk_sym, sizeof(unk_sym));
        aotx_sha256_buf(buf + bh.entries_off, bsz - (size_t)bh.entries_off, bh.payload_sha256);
        bh.header_crc32 = aotx_dcache_header_crc32(&bh);
        memcpy(buf, &bh, sizeof(bh));
        write_file_all(bad_file, buf, bsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);

        /* Corrupt reloc to unknown reloc_kind */
        memcpy(buf + bh.relocs_off, &unk_rk, sizeof(unk_rk));
        aotx_sha256_buf(buf + bh.entries_off, bsz - (size_t)bh.entries_off, bh.payload_sha256);
        bh.header_crc32 = aotx_dcache_header_crc32(&bh);
        memcpy(buf, &bh, sizeof(bh));
        write_file_all(bad_file, buf, bsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);

        free(buf);
    }

    /* DATA_OFF accepted by format validator but rejected by w62_jit_dcache_attach with -ENOTSUP. */
    aotx_dcache_reloc_t data_rel = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_DATA_OFF, .target_or_sym = 4u };
    CHECK(aotx_dcache_save_file(bad_file, &base_key, &ok_ent, 1u, &data_rel, 1u, ok_code, sizeof(ok_code)) == 0);
    CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) == 0);
    CHECK(w62_jit_dcache_attach(&tmp_ld, mbase, msz) == -ENOTSUP);
    aotx_dcache_unload(&tmp_ld);

    /* Overflowed module_base + module_size and module_base == 0 (SAN-04). */
    CHECK(aotx_dcache_load_file(base_path, &base_key, &tmp_ld) == 0);
    CHECK(w62_jit_dcache_attach(&tmp_ld, 0u, 0x1000u) == -EINVAL);
    CHECK(w62_jit_dcache_attach(&tmp_ld, UINT64_MAX - 0x100u, 0x2000u) == -EINVAL);
    aotx_dcache_unload(&tmp_ld);
    CHECK(w62_jit_dcache_load_module(dir, pe_sha, UINT64_MAX - 0x100u, 0x2000u, &cnt) == -EINVAL);

    /* Symlink file and symlink dir (-ELOOP). */
    char sym_file[PATH_MAX], sym_dir[PATH_MAX];
    CHECK(snprintf(sym_file, sizeof(sym_file), "%s/sym.aotxdc", dir) < (int)sizeof(sym_file));
    CHECK(snprintf(sym_dir, sizeof(sym_dir), "%s_symdir", dir) < (int)sizeof(sym_dir));
    (void)unlink(sym_file);
    (void)unlink(sym_dir);
    CHECK(symlink(base_path, sym_file) == 0);
    CHECK(aotx_dcache_load_file(sym_file, &base_key, &tmp_ld) == -ELOOP);
    CHECK(unlink(sym_file) == 0);
    CHECK(symlink(dir, sym_dir) == 0);
    CHECK(aotx_dcache_ensure_dir(sym_dir) == -ELOOP);
    CHECK(unlink(sym_dir) == 0);

    /* Truncated file & non-zero padding byte (recomputed SHA-256 + CRC32). */
    size_t fsz = 0;
    uint8_t *raw = read_file_all(base_path, &fsz);
    write_file_all(bad_file, raw, sizeof(aotx_dcache_header_t) - 1u);
    CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) < 0);
    {
        aotx_dcache_header_t hdr;
        memcpy(&hdr, raw, sizeof(hdr));
        CHECK(hdr.code_off + hdr.code_size < fsz);
        raw[hdr.code_off + hdr.code_size] = 0xAAu; /* tail_pad byte */
        aotx_sha256_buf(raw + hdr.entries_off, fsz - (size_t)hdr.entries_off, hdr.payload_sha256);
        hdr.header_crc32 = aotx_dcache_header_crc32(&hdr);
        memcpy(raw, &hdr, sizeof(hdr));
        write_file_all(bad_file, raw, fsz);
        CHECK(aotx_dcache_load_file(bad_file, &base_key, &tmp_ld) == -EINVAL);
    }
    free(raw);
    (void)unlink(bad_file);

    /* Orphaned .tmp.*.part reaping: dead PID and old mtime. */
    pid_t dead_pid = fork();
    CHECK(dead_pid >= 0);
    if (dead_pid == 0) _exit(0);
    CHECK(waitpid(dead_pid, NULL, 0) == dead_pid);
    char part_dead[PATH_MAX], part_old[PATH_MAX];
    CHECK(snprintf(part_dead, sizeof(part_dead), "%s/.tmp.%d.1.part", dir, (int)dead_pid) < (int)sizeof(part_dead));
    CHECK(snprintf(part_old, sizeof(part_old), "%s/.tmp.%d.2.part", dir, (int)getpid()) < (int)sizeof(part_old));
    uint8_t junk[128] = {1};
    write_file_all(part_dead, junk, sizeof(junk));
    write_file_all(part_old, junk, sizeof(junk));
    struct timespec old_ts[2] = {
        { .tv_sec = time(NULL) - (AOTX_DCACHE_PART_GRACE_SEC + 120), .tv_nsec = 0 },
        { .tv_sec = time(NULL) - (AOTX_DCACHE_PART_GRACE_SEC + 120), .tv_nsec = 0 },
    };
    int pfd = open(part_old, O_RDONLY);
    CHECK(pfd >= 0 && futimens(pfd, old_ts) == 0 && close(pfd) == 0);
    uint32_t evicted = 0;
    CHECK(aotx_dcache_evict_lru(dir, AOTX_DCACHE_DEFAULT_QUOTA_BYTES, NULL, &evicted) == 0);
    CHECK(access(part_dead, F_OK) != 0);
    CHECK(access(part_old, F_OK) != 0);

    w62_jit_shutdown();
    printf("PASS scenario2: all mode flags, validator matrix, symlinks, padding, SAN-04, .part reap\n");
}

struct stress_ctx {
    const char *dir;
    uint64_t module_base;
    uint64_t module_size;
    aotx_dcache_loaded_t tmpl;
    uint8_t pe_sha[32];
    _Atomic int stop;
    _Atomic uint64_t acq_ok;
};

static void *thr_reader(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    for (int i = 0; i < 4000; ++i) {
        const void *rx = NULL;
        uint32_t xb = 0, ic = 0, h = 0;
        if (w62_jit_dcache_acquire(s->module_base + 0x100u, &rx, &xb, &ic, &h)) {
            volatile uint32_t w = read_u32_le((const uint8_t *)rx);
            CHECK(w == 0x14000002U || w == 0xD65F03C0U);
            if ((i & 31) == 0) sched_yield();
            w62_jit_dcache_release(h);
            atomic_fetch_add_explicit(&s->acq_ok, 1ULL, memory_order_relaxed);
        }
    }
    return NULL;
}

static void *thr_lookup(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        const void *rx = NULL;
        uint32_t xb = 0;
        (void)w62_jit_dcache_lookup(s->module_base + 0x100u, &rx, &xb);
        sched_yield();
    }
    return NULL;
}

static void *thr_saver(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        uint32_t saved = 0;
        (void)w62_jit_dcache_save_module(s->dir, s->pe_sha, s->module_base, s->module_size,
                                         1024ULL * 1024ULL, &saved);
        uint32_t ev = 0;
        (void)aotx_dcache_evict_lru(s->dir, 1024ULL * 1024ULL, NULL, &ev);
        sched_yield();
    }
    return NULL;
}

static void *thr_replacer(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    for (int i = 0; i < 120; ++i) {
        CHECK(w62_jit_dcache_attach(&s->tmpl, s->module_base, s->module_size) == 0);
        sched_yield();
    }
    return NULL;
}

static void *thr_invalidator(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    for (int i = 0; i < 120; ++i) {
        w62_jit_dcache_invalidate_range(s->module_base, s->module_size);
        CHECK(w62_jit_dcache_attach(&s->tmpl, s->module_base, s->module_size) == 0);
        sched_yield();
    }
    return NULL;
}

static void test_scenario3_mt_stress(const char *dir) {
    w62_jit_game(true);
    CHECK(w62_jit_init(4U << 20, 1U) == 0);

    struct stress_ctx s;
    memset(&s, 0, sizeof(s));
    s.dir = dir;
    s.module_base = UINT64_C(0x610000000000);
    s.module_size = 0x4000u;
    memset(s.pe_sha, 0x99, sizeof(s.pe_sha));

    aotx_dcache_key_t k;
    CHECK(aotx_dcache_make_key(s.pe_sha, W62_JIT_VERSION, W62_JIT_MODE_GAME_FAST,
                               w62_jit_mode_flags(), &k) == 0);
    aotx_dcache_key_set_build_hash(&k, w62_jit_build_hash());
    uint32_t code[4] = { 0x14000000U, 0xD65F03C0U, 0xD65F03C0U, 0xD503201FU };
    aotx_dcache_entry_t ent = { .rva = 0x100u, .code_off = 0u, .code_bytes = sizeof(code),
                                .x86_bytes = 4u, .insn_count = 1u };
    aotx_dcache_reloc_t rel = { .code_off = 0u, .reloc_kind = AOTX_DCACHE_RELOC_BRANCH26, .target_or_sym = 8u };
    CHECK(aotx_dcache_save(dir, &k, &ent, 1u, &rel, 1u, code, sizeof(code),
                           AOTX_DCACHE_DEFAULT_QUOTA_BYTES) == 0);
    CHECK(aotx_dcache_load(dir, &k, &s.tmpl) == 0);
    CHECK(w62_jit_dcache_attach(&s.tmpl, s.module_base, s.module_size) == 0);

    pthread_t r1, r2, lu, sv, rp, inv;
    CHECK(pthread_create(&r1, NULL, thr_reader, &s) == 0);
    CHECK(pthread_create(&r2, NULL, thr_reader, &s) == 0);
    CHECK(pthread_create(&lu, NULL, thr_lookup, &s) == 0);
    CHECK(pthread_create(&sv, NULL, thr_saver, &s) == 0);
    CHECK(pthread_create(&rp, NULL, thr_replacer, &s) == 0);
    CHECK(pthread_create(&inv, NULL, thr_invalidator, &s) == 0);

    pthread_join(r1, NULL);
    pthread_join(r2, NULL);
    pthread_join(rp, NULL);
    pthread_join(inv, NULL);
    atomic_store_explicit(&s.stop, 1, memory_order_release);
    pthread_join(lu, NULL);
    pthread_join(sv, NULL);

    aotx_dcache_unload(&s.tmpl);
    w62_jit_shutdown();
    printf("PASS scenario3: 6-thread stress ok (acq_ok=%" PRIu64 ")\n",
           atomic_load_explicit(&s.acq_ok, memory_order_relaxed));
}

int main(void) {
    char dir[PATH_MAX];
    CHECK(snprintf(dir, sizeof(dir), "/tmp/aotx_fix_dcache_mre_%d", (int)getpid()) < (int)sizeof(dir));
    rm_rf(dir);
    CHECK(aotx_dcache_ensure_dir(dir) == 0);

    test_scenario1_aslr_reloc_and_exec(dir);
    test_scenario2_negative_and_boundary(dir);
    test_scenario3_mt_stress(dir);

    rm_rf(dir);
    printf("PASS fix_dcache: all 3 scenarios ok\n");
    return 0;
}
