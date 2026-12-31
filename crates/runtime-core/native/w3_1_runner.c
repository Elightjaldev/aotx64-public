/* W3-1 RMX5051 live fault reconstruction harness (tests both .aotmap v1.0 & v1.1). */
#define _POSIX_C_SOURCE 200809L
#include "rt_abi.h"
#include "rt_memfd.h"
#include "w3_1_fault_recon.h"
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
      fprintf(stderr, "w3_1:%d: %s (errno=%d)\n", __LINE__, #x, errno);        \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

typedef struct aotx_thread_context Context;
typedef struct {
    uint64_t va;
    const void *pc;
} Slot;

static struct aotx_aot_view g_view;
static Context g_ctx;
static struct aotx_fault_snapshot g_snap;
static _Alignas(16) uint8_t g_host_stack[131072];
static _Alignas(16) uint8_t g_guest_stack[131072];
static _Alignas(16) uint8_t g_alt_stack[65536];
static _Alignas(16) Slot g_l1[1024];

static Slot *g_fn_by_va;
static size_t g_fn_count;
static uint8_t *g_pe_image;
static uint64_t g_image_base, g_image_size;

/* Guard-page recovery state for W3-0-F1 smoke test. */
static void *g_guard_page;
static size_t g_page_size;
static int g_guard_resume_mode;
static int g_guard_resumed_count;
static uint32_t g_safe_trap_calls;
static uint32_t g_soft_trap_calls;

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
    const Slot *x = a, *y = b;
    return (x->va > y->va) - (x->va < y->va);
}

static const void *find_code(uint64_t va) {
    Slot key = {va, NULL};
    const Slot *hit = bsearch(&key, g_fn_by_va, g_fn_count, sizeof(Slot), cmp_slot);
    return hit ? hit->pc : NULL;
}

static uint64_t find_export(const char *name) {
    uint32_t nt = le32(g_pe_image + 60);
    uint32_t exp_rva = le32(g_pe_image + nt + 0x88);
    uint32_t exp_sz = le32(g_pe_image + nt + 0x8c);
    CHECK(exp_rva && exp_sz >= 40);
    const uint8_t *exp = g_pe_image + exp_rva;
    uint32_t num_funcs = le32(exp + 20);
    uint32_t num_names = le32(exp + 24);
    uint32_t funcs_rva = le32(exp + 28);
    uint32_t names_rva = le32(exp + 32);
    uint32_t ords_rva = le32(exp + 36);
    for (uint32_t i = 0; i < num_names; i++) {
        uint32_t nrva = le32(g_pe_image + names_rva + 4 * i);
        const char *ename = (const char *)(g_pe_image + nrva);
        if (strcmp(ename, name) == 0) {
            uint16_t idx = le16(g_pe_image + ords_rva + 2 * i);
            CHECK(idx < num_funcs);
            uint32_t frva = le32(g_pe_image + funcs_rva + 4 * idx);
            return g_image_base + frva;
        }
    }
    return 0;
}

int aotx_w3_1_safe_trap_handler(Context *c) {
    g_safe_trap_calls++;
    CHECK(c == &g_ctx);
    uintptr_t local = (uintptr_t)&c;
    CHECK(local >= (uintptr_t)g_host_stack && local < g_ctx.host_tramp_sp);
    if (g_guard_resume_mode && g_guard_resumed_count == 0 &&
        g_snap.valid && g_snap.ntstatus == AOTX_STATUS_ACCESS_VIOLATION &&
        g_snap.exception_info[0] == 1 &&
        g_snap.exception_info[1] == (uint64_t)(uintptr_t)g_guard_page) {
        /* W3-0-F1: unprotect page outside signal context and resume at fault_arm64_pc! */
        CHECK(mprotect(g_guard_page, g_page_size, PROT_READ | PROT_WRITE) == 0);
        g_guard_resumed_count++;
        return 1;
    }
    return 0;
}

void aotx_w3_1_soft_trap_handler(Context *c, uint64_t guest_rip, uint32_t reason,
                                 uint64_t x24_addr) {
    g_soft_trap_calls++;
    CHECK(c == &g_ctx);
    CHECK(aotx_w3_1_reconstruct_soft_trap(&g_view, c, guest_rip, reason,
                                          x24_addr, &g_snap) == 0);
}

static void reset_ctx(bool set_df) {
    g_safe_trap_calls = 0;
    g_soft_trap_calls = 0;
    g_guard_resume_mode = 0;
    g_guard_resumed_count = 0;
    memset(&g_snap, 0, sizeof(g_snap));
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.magic = AOTX_CTX_MAGIC;
    g_ctx.abi_version = AOTX_ABI_VERSION;
    g_ctx.cf_style = AOTX_CF_DIRTY;
    g_ctx.l1_icache_ptr = (uintptr_t)g_l1;
    g_ctx.host_tramp_sp = (uintptr_t)(g_host_stack + sizeof(g_host_stack));
    g_ctx.alt_stack_top = (uintptr_t)(g_alt_stack + sizeof(g_alt_stack));
    g_ctx.mxcsr = 0x1f80u;
    g_ctx.df_flag = set_df ? 1u : 0u;
    g_ctx.eflags_mat = 0x2u;
    uint64_t rsp = ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64) & ~15ULL) - 8ULL;
    *(uint64_t *)(uintptr_t)rsp = 0;
    g_ctx.spill_gpr[4] = rsp;
}

struct loaded_aot {
    uint8_t *file_map;
    size_t file_size;
    uint8_t *rx_map;
    size_t rx_size;
};

static void load_aot_file(const char *path, struct loaded_aot *out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size >= 256);
    out->file_size = (size_t)st.st_size;
    out->file_map = mmap(NULL, out->file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(out->file_map != MAP_FAILED);
    uint64_t code_off = le64(out->file_map + 0x40);
    uint64_t code_size = le64(out->file_map + 0x48);
    out->rx_size = (size_t)code_size;
    out->rx_map = mmap(NULL, out->rx_size, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd,
                       (off_t)code_off);
    CHECK(out->rx_map != MAP_FAILED && close(fd) == 0);
    CHECK(aotx_check_no_rwx_maps() == 0);
    CHECK(aotx_w3_1_init_view(&g_view, out->file_map, out->file_size, out->rx_map) == 0);

    free(g_fn_by_va);
    g_fn_count = g_view.fn_dir_count;
    g_fn_by_va = calloc(g_fn_count, sizeof(Slot));
    CHECK(g_fn_by_va);
    for (size_t i = 0; i < g_fn_count; i++) {
        const uint8_t *row = g_view.fn_dir + i * 32u;
        uint32_t arm_off = le32(row + 0);
        uint32_t rva = le32(row + 8);
        g_fn_by_va[i] = (Slot){g_view.guest_image_base + rva, out->rx_map + arm_off};
    }
    qsort(g_fn_by_va, g_fn_count, sizeof(Slot), cmp_slot);
    for (size_t i = 0; i < 1024; i++)
        g_l1[i].va = i ^ 1;
}

static void unload_aot_file(struct loaded_aot *a) {
    if (a->rx_map)
        munmap(a->rx_map, a->rx_size);
    if (a->file_map)
        munmap(a->file_map, a->file_size);
    memset(a, 0, sizeof(*a));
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

struct variant_results {
    bool segv_read_ok;
    bool segv_write_inv3_ok;
    bool nzcv_add_ok;
    bool nzcv_sub_ok;
    bool mat_reg_ok;
    bool lazy_tuple_ok;
    bool mxcsr_dirty_fpsr_clean_ok;
    bool mxcsr_rd_ru_swap_ok;
    bool gs_null_x24_ok;
    bool align_fault_ok;
    bool div_zero_ok;
    bool div_overflow_ok;
    bool ud2_ok;
    bool guard_resume_ok;
    uint32_t flags_tag_nzcv_add;
    uint32_t flags_tag_nzcv_sub;
    uint32_t flags_tag_mat;
    uint64_t sp_pool_bytes;
    uint64_t loc_pool_bytes;
    uint64_t flags_pool_bytes;
    uint64_t unwind_pool_bytes;
    uint64_t fn_dir_bytes;
};

static struct variant_results run_suite(const char *aot_path) {
    struct loaded_aot aot;
    load_aot_file(aot_path, &aot);
    CHECK(aotx_w3_1_install_sig_handlers(&g_view, &g_ctx, &g_snap, g_alt_stack,
                                         sizeof(g_alt_stack)) == 0);

    struct variant_results r;
    memset(&r, 0, sizeof(r));
    r.fn_dir_bytes = (uint64_t)g_view.fn_dir_count * 32ULL;
    r.sp_pool_bytes = g_view.safepoint_pool_size;
    r.loc_pool_bytes = g_view.loc_pool_size;
    r.flags_pool_bytes = g_view.flags_pool_size;
    r.unwind_pool_bytes = g_view.unwind_pool_size;

    /* Prepare unmapped page (PROT_NONE) and read-only page (PROT_READ). */
    void *unmapped_page = mmap(NULL, g_page_size, PROT_NONE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *ro_page = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    g_guard_page = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(unmapped_page != MAP_FAILED && ro_page != MAP_FAILED &&
          g_guard_page != MAP_FAILED);
    *(uint64_t *)g_guard_page = 0x1111111111111111ULL;
    CHECK(mprotect(ro_page, g_page_size, PROT_READ) == 0);
    CHECK(mprotect(g_guard_page, g_page_size, PROT_READ) == 0);

    /* 1. SIGSEGV read -> STATUS_ACCESS_VIOLATION, info[0]==0, 128b XMM, altstack, saved frame. */
    {
        uint64_t va = find_export("probe_segv_read");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(true); /* DF=1 */
        uint64_t fault_va = (uintptr_t)unmapped_page + 0x40;
        g_ctx.spill_gpr[8] = fault_va; /* R8 */
        uint8_t xmm5_pat[16] = {0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
                                0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8};
        memcpy(g_ctx.spill_xmm[5], xmm5_pat, 16);
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.segv_read_ok =
            (g_safe_trap_calls == 1 && g_snap.valid && g_snap.found_safepoint &&
             g_snap.ran_on_altstack == 1 &&
             g_snap.ntstatus == AOTX_STATUS_ACCESS_VIOLATION &&
             g_snap.num_params == 2 && g_snap.exception_info[0] == 0 &&
             g_snap.exception_info[1] == fault_va &&
             g_snap.guest_rip == va + 10 && /* after movabs r11, imm64 (10 bytes) */
             g_snap.gpr[11] == 0x123456789ABCDEF0ULL &&
             memcmp(g_snap.xmm[5], xmm5_pat, 16) == 0 &&
             (g_snap.eflags & 0x402u) == 0x402u && /* DF=1 + fixed bit 1 */
             (g_snap.context_eflags & 0x602u) == 0x602u &&
             g_snap.resume.fault_arm64_pc >= (uintptr_t)aot.rx_map &&
             g_snap.resume.fault_native_sp != 0 &&
             g_snap.resume.saved_x28 == (uintptr_t)&g_ctx &&
             g_snap.resume.saved_x30 != 0);
    }

    /* 2. SIGSEGV write to PROT_READ -> info[0]==1, INV-3 EFLAGS intact. */
    {
        uint64_t va = find_export("probe_segv_write_inv3");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        uint64_t fault_va = (uintptr_t)ro_page + 0x18;
        g_ctx.spill_gpr[8] = fault_va;
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        /* probe sets 0x7fffffff + 1 -> OF=1(0x800), SF=1(0x80), AF=1(0x10), PF=1(0x4), ZF=0, CF=0 */
        uint32_t want = 0x896u;
        r.segv_write_inv3_ok =
            (g_safe_trap_calls == 1 && g_snap.valid &&
             g_snap.ntstatus == AOTX_STATUS_ACCESS_VIOLATION &&
             g_snap.exception_info[0] == 1 &&
             g_snap.exception_info[1] == fault_va &&
             g_snap.eflags == want);
    }

    /* 3a. NZCV_WITH_MASK (Add) on v1.1 (or MATERIALIZED on v1.0). */
    {
        uint64_t va = find_export("probe_nzcv_add");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        g_ctx.spill_gpr[8] = (uintptr_t)unmapped_page;
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.flags_tag_nzcv_add = g_snap.flags_tag;
        /* 0x7fffffff + 1: OF=1, SF=1, ZF=0, CF=0 (0x882 for NZCV; 0x896 with PF+AF). */
        uint32_t nzcv_bits = g_snap.eflags & 0x8c3u;
        bool tag_ok = g_view.is_v1_1 ? (g_snap.flags_tag == AOTX_FLAG_TAG_NZCV_WITH_MASK &&
                                        g_snap.cf_style == AOTX_CF_ADD)
                                     : (g_snap.flags_tag == AOTX_FLAG_TAG_MATERIALIZED);
        r.nzcv_add_ok = (g_safe_trap_calls == 1 && tag_ok && nzcv_bits == 0x882u);
    }

    /* 3b. NZCV_WITH_MASK (Sub, ARM C borrow inversion!) on v1.1. */
    {
        uint64_t va = find_export("probe_nzcv_sub");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        g_ctx.spill_gpr[8] = (uintptr_t)unmapped_page;
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.flags_tag_nzcv_sub = g_snap.flags_tag;
        /* 0 - 1: CF=1(0x1), SF=1(0x80), ZF=0, OF=0 -> nzcv_bits = 0x83 */
        uint32_t nzcv_bits = g_snap.eflags & 0x8c3u;
        bool tag_ok = g_view.is_v1_1 ? (g_snap.flags_tag == AOTX_FLAG_TAG_NZCV_WITH_MASK &&
                                        g_snap.cf_style == AOTX_CF_SUB)
                                     : (g_snap.flags_tag == AOTX_FLAG_TAG_MATERIALIZED);
        r.nzcv_sub_ok = (g_safe_trap_calls == 1 && tag_ok && nzcv_bits == 0x83u);
    }

    /* 3c. MATERIALIZED_REG(19, undef=AF=0x10) on v1.1 (xor eax, eax -> ZF=1, PF=1). */
    {
        uint64_t va = find_export("probe_mat_reg");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(true); /* DF=1 */
        g_ctx.spill_gpr[8] = (uintptr_t)unmapped_page;
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.flags_tag_mat = g_snap.flags_tag;
        /* xor eax, eax: ZF=1(0x40), PF=1(0x4), DF=1(0x400), bit1(0x2) = 0x446 (AF=0x10 undef). */
        bool tag_ok = g_view.is_v1_1
                          ? (g_snap.flags_tag == AOTX_FLAG_TAG_MATERIALIZED_REG &&
                             g_snap.undefined_flags_mask == 0x10u)
                          : (g_snap.flags_tag == AOTX_FLAG_TAG_MATERIALIZED);
        r.mat_reg_ok = (g_safe_trap_calls == 1 && tag_ok &&
                        (g_snap.eflags & ~0x10u) == 0x446u);
    }

    /* 3d. LAZY_TUPLE reconstructor exact bit-level verification (Add/Sub/Inc/Logic). */
    {
        uint32_t f_add = aotx_w3_1_finalize_eflags(
            aotx_w3_1_reconstruct_eflags_lazy(AOTX_LAZY_OP_ADD32, 0x7fffffffU,
                                              1U, 0x80000000U, 0, AOTX_CF_ADD),
            0, 0);
        uint32_t f_sub = aotx_w3_1_finalize_eflags(
            aotx_w3_1_reconstruct_eflags_lazy(AOTX_LAZY_OP_SUB32, 0U, 1U,
                                              0xffffffffU, 0, AOTX_CF_SUB),
            0, 0);
        uint32_t f_inc = aotx_w3_1_finalize_eflags(
            aotx_w3_1_reconstruct_eflags_lazy(AOTX_LAZY_OP_INC32, 0x0fU, 1U,
                                              0x10U, 1, AOTX_CF_DIRTY),
            1, 0);
        /* f_add: OF(0x800)|SF(0x80)|AF(0x10)|PF(0x4)|bit1(0x2) = 0x896
         * f_sub: SF(0x80)|AF(0x10)|PF(0x4)|CF(0x1)|bit1(0x2) = 0x97
         * f_inc: DF(0x400)|AF(0x10)|CF(prev=1)|bit1(0x2) = 0x413 (0x10 low byte has odd popcount -> PF=0) */
        r.lazy_tuple_ok = (f_add == 0x896u && f_sub == 0x97u && f_inc == 0x413u);
    }

    /* 4. W3-0-F2: dirty FPSR=0x1F before pre-fp_begin SSE memory fault MUST NOT leak into MXCSR,
     * plus live hardware FPCR.RMode <-> MXCSR.RC RD/RU swap check for all 4 modes! */
    {
        uint64_t va = find_export("probe_sse_mem_fault");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        g_ctx.mxcsr = 0x3f80u; /* RC=01 (RD), all masks set, zero sticky bits */
        g_ctx.spill_gpr[8] = (uintptr_t)unmapped_page;
        /* Deliberately dirty hardware FPSR with all 5 sticky flags (0x1F) before entering! */
        aotx_w3_1_enter_aot(&g_ctx, pc, 0x1fULL);
        r.mxcsr_dirty_fpsr_clean_ok =
            (g_safe_trap_calls == 1 && g_snap.valid && g_snap.used_fpsr == 0 &&
             g_snap.mxcsr == 0x3f80u && (g_snap.resume.saved_fpsr & 0x1fu) == 0x1fu);

        /* Bidirectional RD/RU swap across all 4 modes on live RMX5051 FPCR hardware. */
        const uint32_t expected_rmode[4] = {0u, 2u, 1u, 3u}; /* RN=0, RD->RM(2), RU->RP(1), RZ=3 */
        bool swap_ok = true;
        for (uint32_t rc = 0; rc < 4; rc++) {
            uint32_t mx = 0x1f80u | (rc << 13);
            uint32_t rm = aotx_w3_1_mxcsr_rc_to_fpcr_rmode(mx);
            uint32_t hw_fpcr = aotx_w3_1_hw_fpcr_roundtrip(rm << 22);
            uint32_t back_rc = aotx_w3_1_fpcr_rmode_to_mxcsr_rc(hw_fpcr);
            uint32_t recon = aotx_w3_1_reconstruct_mxcsr(0x1f80u, hw_fpcr, 0x1fu,
                                                         0, 1, NULL);
            if (rm != expected_rmode[rc] || back_rc != rc || recon != mx)
                swap_ok = false;
        }
        /* Also verify in_active_fp_region==1 maps FPSR bits IOC/DZC/OFC/UFC/IXC -> IE/ZE/OE/UE/PE. */
        uint32_t used = 0;
        uint32_t merged = aotx_w3_1_reconstruct_mxcsr(0x1f80u, 0, 0x1fu, 1, 0, &used);
        if (used != 1 || merged != (0x1f80u | 0x3du))
            swap_ok = false;
        r.mxcsr_rd_ru_swap_ok = swap_ok;
    }

    /* 5. W3-0-F5: GsBaseNull -> STATUS_ACCESS_VIOLATION, info[1] == x24 (rcx*8 + 0x1480). */
    {
        uint64_t va = find_export("probe_gs_null");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        g_ctx.gs_base = 0;
        g_ctx.spill_gpr[1] = 3; /* RCX = 3 -> x24 = 0x1480 + 24 = 0x1498 */
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.gs_null_x24_ok =
            (g_soft_trap_calls == 1 && g_snap.valid &&
             g_snap.ntstatus == AOTX_STATUS_ACCESS_VIOLATION &&
             g_snap.num_params == 2 && g_snap.exception_info[1] == 0x1498ULL &&
             g_snap.gpr[0] == 0x1122334455667788ULL);
    }

    /* 6. ALIGN_FAULT -> STATUS_DATATYPE_MISALIGNMENT, XMM2 untouched. */
    {
        uint64_t va = find_export("probe_align_fault");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        uint8_t xmm2_pat[16] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                                0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8};
        memcpy(g_ctx.spill_xmm[2], xmm2_pat, 16);
        g_ctx.spill_gpr[8] = (uintptr_t)ro_page + 1; /* misaligned */
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.align_fault_ok =
            (g_soft_trap_calls == 1 && g_snap.valid &&
             g_snap.ntstatus == AOTX_STATUS_DATATYPE_MISALIGNMENT &&
             g_snap.guest_rip == va &&
             memcmp(g_snap.xmm[2], xmm2_pat, 16) == 0);
    }

    /* 7. DIV_ZERO, DIV_OVERFLOW, UD2. */
    {
        uint64_t va_div = find_export("probe_div");
        const void *pc_div = find_code(va_div);
        CHECK(va_div && pc_div);
        reset_ctx(false);
        g_ctx.spill_gpr[1] = 0; /* ECX = 0 */
        aotx_w3_1_enter_aot(&g_ctx, pc_div, 0);
        r.div_zero_ok = (g_soft_trap_calls == 1 &&
                         g_snap.ntstatus == AOTX_STATUS_INTEGER_DIVIDE_BY_ZERO &&
                         g_snap.guest_rip == va_div);

        reset_ctx(false);
        g_ctx.spill_gpr[1] = 1; /* ECX = 1 */
        g_ctx.spill_gpr[2] = 2; /* EDX = 2 -> overflow */
        aotx_w3_1_enter_aot(&g_ctx, pc_div, 0);
        r.div_overflow_ok = (g_soft_trap_calls == 1 &&
                             g_snap.ntstatus == AOTX_STATUS_INTEGER_OVERFLOW &&
                             g_snap.guest_rip == va_div);

        uint64_t va_ud2 = find_export("probe_ud2");
        const void *pc_ud2 = find_code(va_ud2);
        CHECK(va_ud2 && pc_ud2);
        reset_ctx(false);
        aotx_w3_1_enter_aot(&g_ctx, pc_ud2, 0);
        r.ud2_ok = (g_soft_trap_calls == 1 &&
                    g_snap.ntstatus == AOTX_STATUS_ILLEGAL_INSTRUCTION &&
                    g_snap.guest_rip == va_ud2);
    }

    /* 9. W3-0-F1 live PAGE_GUARD-style direct resume to fault_arm64_pc! */
    {
        uint64_t va = find_export("probe_guard_write_resume");
        const void *pc = find_code(va);
        CHECK(va && pc);
        reset_ctx(false);
        uint64_t init_rsp = g_ctx.spill_gpr[4];
        g_ctx.spill_gpr[1] = (uintptr_t)g_guard_page; /* RCX = guard_page */
        g_guard_resume_mode = 1;
        aotx_w3_1_enter_aot(&g_ctx, pc, 0);
        r.guard_resume_ok =
            (g_safe_trap_calls == 1 && g_guard_resumed_count == 1 &&
             *(uint64_t *)g_guard_page == 0xCAFE123456789ABCULL &&
             g_ctx.spill_gpr[0] == 0x1001ULL &&
             g_ctx.spill_gpr[4] == init_rsp + 8);
    }

    CHECK(munmap(unmapped_page, g_page_size) == 0);
    CHECK(munmap(ro_page, g_page_size) == 0);
    CHECK(munmap(g_guard_page, g_page_size) == 0);
    g_guard_page = NULL;
    aotx_w3_1_uninstall_sig_handlers();
    unload_aot_file(&aot);
    return r;
}

static bool all_variant_ok(const struct variant_results *r) {
    return r->segv_read_ok && r->segv_write_inv3_ok && r->nzcv_add_ok &&
           r->nzcv_sub_ok && r->mat_reg_ok && r->lazy_tuple_ok &&
           r->mxcsr_dirty_fpsr_clean_ok && r->mxcsr_rd_ru_swap_ok &&
           r->gs_null_x24_ok && r->align_fault_ok && r->div_zero_ok &&
           r->div_overflow_ok && r->ud2_ok && r->guard_resume_ok;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr,
                "usage: w3_1_runner fault_probe_v1_0.aot fault_probe_v1_1.aot fault_probe.exe\n");
        return 2;
    }
    long ps = sysconf(_SC_PAGESIZE);
    g_page_size = ps > 0 ? (size_t)ps : 4096;
    load_pe_image(argv[3]);

    struct variant_results r10 = run_suite(argv[1]);
    struct variant_results r11 = run_suite(argv[2]);
    int rwx = aotx_check_no_rwx_maps();
    CHECK(rwx == 0);

    printf("W3_1_JSON:{"
           "\"v1_0_all_ok\":%s,\"v1_1_all_ok\":%s,"
           "\"segv_read_ok\":%s,\"segv_write_inv3_ok\":%s,"
           "\"nzcv_add_ok\":%s,\"nzcv_sub_ok\":%s,\"mat_reg_ok\":%s,"
           "\"lazy_tuple_ok\":%s,"
           "\"flags_tag_v1_1\":{\"nzcv_add\":%u,\"nzcv_sub\":%u,\"mat_reg\":%u},"
           "\"mxcsr_dirty_fpsr_clean_ok\":%s,\"mxcsr_rd_ru_swap_ok\":%s,"
           "\"gs_null_x24_ok\":%s,\"align_fault_ok\":%s,"
           "\"div_zero_ok\":%s,\"div_overflow_ok\":%s,\"ud2_ok\":%s,"
           "\"guard_resume_ok\":%s,"
           "\"pools_v1_0\":{\"fn_dir\":%" PRIu64 ",\"safepoint\":%" PRIu64
           ",\"loc\":%" PRIu64 ",\"flags\":%" PRIu64 ",\"unwind\":%" PRIu64 "},"
           "\"pools_v1_1\":{\"fn_dir\":%" PRIu64 ",\"safepoint\":%" PRIu64
           ",\"loc\":%" PRIu64 ",\"flags\":%" PRIu64 ",\"unwind\":%" PRIu64 "},"
           "\"rwxp_count\":%d}\n",
           all_variant_ok(&r10) ? "true" : "false",
           all_variant_ok(&r11) ? "true" : "false",
           (r10.segv_read_ok && r11.segv_read_ok) ? "true" : "false",
           (r10.segv_write_inv3_ok && r11.segv_write_inv3_ok) ? "true" : "false",
           (r10.nzcv_add_ok && r11.nzcv_add_ok) ? "true" : "false",
           (r10.nzcv_sub_ok && r11.nzcv_sub_ok) ? "true" : "false",
           (r10.mat_reg_ok && r11.mat_reg_ok) ? "true" : "false",
           (r10.lazy_tuple_ok && r11.lazy_tuple_ok) ? "true" : "false",
           r11.flags_tag_nzcv_add, r11.flags_tag_nzcv_sub, r11.flags_tag_mat,
           (r10.mxcsr_dirty_fpsr_clean_ok && r11.mxcsr_dirty_fpsr_clean_ok) ? "true" : "false",
           (r10.mxcsr_rd_ru_swap_ok && r11.mxcsr_rd_ru_swap_ok) ? "true" : "false",
           (r10.gs_null_x24_ok && r11.gs_null_x24_ok) ? "true" : "false",
           (r10.align_fault_ok && r11.align_fault_ok) ? "true" : "false",
           (r10.div_zero_ok && r11.div_zero_ok) ? "true" : "false",
           (r10.div_overflow_ok && r11.div_overflow_ok) ? "true" : "false",
           (r10.ud2_ok && r11.ud2_ok) ? "true" : "false",
           (r10.guard_resume_ok && r11.guard_resume_ok) ? "true" : "false",
           r10.fn_dir_bytes, r10.sp_pool_bytes, r10.loc_pool_bytes,
           r10.flags_pool_bytes, r10.unwind_pool_bytes,
           r11.fn_dir_bytes, r11.sp_pool_bytes, r11.loc_pool_bytes,
           r11.flags_pool_bytes, r11.unwind_pool_bytes,
           rwx);

    free(g_fn_by_va);
    return (all_variant_ok(&r10) && all_variant_ok(&r11) && rwx == 0) ? 0 : 1;
}
