/* W3-2 RMX5051 live Windows x64 VEH/SEH/RtlUnwindEx/NtContinue harness. */
#define _POSIX_C_SOURCE 200809L
#include "rt_abi.h"
#include "rt_memfd.h"
#include "w3_1_fault_recon.h"
#include "w3_2_seh.h"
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
      fprintf(stderr, "w3_2:%d: %s (errno=%d)\n", __LINE__, #x, errno);        \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static struct aotx_aot_view g_view;
static struct aotx_thread_context g_ctx;
static struct aotx_w3_2_rev_stack g_rev_stack;
static struct aotx_w3_2_runtime g_rt;
static _Alignas(16) struct aotx_w3_2_l1_slot g_l1[1024];
static _Alignas(16) uint8_t g_guest_stack[262144];
static _Alignas(16) uint8_t g_tramp_stacks[AOTX_W3_2_MAX_EXC_DEPTH * 32768];
static _Alignas(16) uint8_t g_alt_stack[65536];

static struct aotx_w3_2_l1_slot *g_fn_by_va;
static uint8_t *g_pe_image;
static uint64_t g_image_base, g_image_size;
static uint8_t *g_aot_file_map, *g_aot_rx_map;
static size_t g_aot_file_size, g_aot_rx_size;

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

static uint64_t thunk_va_for_import(const char *dll, const char *name) {
    (void)dll;
    uint32_t id = 0;
    if (strcmp(name, "ExitProcess") == 0)
        id = AOTX_THUNK_EXIT_PROCESS;
    else if (strcmp(name, "GetModuleHandleA") == 0)
        id = AOTX_THUNK_GET_MODULE_HANDLE_A;
    else if (strcmp(name, "GetProcAddress") == 0)
        id = AOTX_THUNK_GET_PROC_ADDRESS;
    else if (strcmp(name, "RunCallbackDemo") == 0)
        id = AOTX_THUNK_RUN_CALLBACK_DEMO;
    return id ? (AOTX_W3_2_THUNK_VA_BASE + (uint64_t)id * AOTX_W3_2_THUNK_VA_STRIDE)
              : 0;
}

static void bind_pe_iat(void) {
    uint32_t nt = le32(g_pe_image + 60);
    uint32_t imp_rva = le32(g_pe_image + nt + 0x90);
    uint32_t imp_sz = le32(g_pe_image + nt + 0x94);
    if (!imp_rva || imp_sz < 20)
        return;
    for (uint32_t off = imp_rva; off + 20 <= imp_rva + imp_sz; off += 20) {
        uint32_t orig_thunk = le32(g_pe_image + off + 0);
        uint32_t name_rva = le32(g_pe_image + off + 12);
        uint32_t first_thunk = le32(g_pe_image + off + 16);
        if (!name_rva || !first_thunk)
            break;
        const char *dll = (const char *)(g_pe_image + name_rva);
        uint32_t src = orig_thunk ? orig_thunk : first_thunk;
        for (uint32_t idx = 0;; idx++) {
            uint64_t entry = le64(g_pe_image + src + idx * 8ULL);
            if (!entry)
                break;
            if (entry & (1ULL << 63))
                continue;
            const char *sym = (const char *)(g_pe_image + (uint32_t)entry + 2);
            uint64_t tva = thunk_va_for_import(dll, sym);
            if (tva) {
                memcpy(g_pe_image + first_thunk + idx * 8ULL, &tva, 8);
            }
        }
    }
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
    bind_pe_iat();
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

static void reset_guest_ctx(void) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.magic = AOTX_CTX_MAGIC;
    g_ctx.abi_version = AOTX_ABI_VERSION;
    g_ctx.cf_style = AOTX_CF_DIRTY;
    g_ctx.l1_icache_ptr = (uintptr_t)g_l1;
    g_ctx.dispatch_slow_fn = (uintptr_t)aotx_w3_2_dispatch_slow_trampoline;
    g_ctx.rev_thunk_frames_ptr = (uintptr_t)&g_rev_stack;
    g_ctx.mxcsr = 0x1f80u;
    g_ctx.eflags_mat = 0x2u;

    uint64_t rsp = ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64) & ~15ULL) - 8ULL;
    *(uint64_t *)(uintptr_t)rsp = AOTX_W3_2_ROOT_RET_VA;
    g_ctx.spill_gpr[4] = rsp;

    g_rev_stack.max_depth = AOTX_W3_2_MAX_REV_DEPTH;
    aotx_w3_2_reset_stats(&g_rt);
}

static int call_guest_export(const char *name, uint64_t a1, uint64_t a2,
                             uint64_t *rax_out, int64_t *sp_delta_out) {
    uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base,
                                           g_image_size, name);
    const void *pc = aotx_w3_2_lookup_code(va);
    CHECK(va && pc);
    reset_guest_ctx();
    g_ctx.spill_gpr[1] = a1; /* RCX */
    g_ctx.spill_gpr[2] = a2; /* RDX */
    int64_t sp_delta = -9999;
    int rc = aotx_w3_2_enter_aot(&g_ctx, pc, &sp_delta);
    if (rax_out)
        *rax_out = g_ctx.spill_gpr[0];
    if (sp_delta_out)
        *sp_delta_out = sp_delta;
    return rc;
}

struct guest_seh_tel {
    uint32_t fin_len;
    uint32_t fin0;
    uint32_t fin1;
    uint32_t callee_ok;
    uint32_t caught_code;
    uint32_t _pad14;
    uint64_t p0;
    uint64_t p1;
};

static struct guest_seh_tel read_guest_telemetry(void) {
    struct guest_seh_tel tel;
    memset(&tel, 0, sizeof(tel));
    uint64_t va = aotx_w3_2_find_pe_export(g_pe_image, g_image_base,
                                           g_image_size, "get_seh_telemetry");
    const void *pc = aotx_w3_2_lookup_code(va);
    CHECK(va && pc);
    reset_guest_ctx();
    g_ctx.spill_gpr[1] = (uintptr_t)&tel;
    int64_t sd = 0;
    CHECK(aotx_w3_2_enter_aot(&g_ctx, pc, &sd) == 0 && sd == 0);
    return tel;
}

/* Negative tests for CHAININFO cycle and depth > 16 (and valid depth == 16). */
static bool test_chaininfo_negative_cases(void) {
    uint8_t buf[1024];
    memset(buf, 0, sizeof(buf));
    /* Helper: write UNWIND_INFO at off with CHAININFO pointing to next_off. */
    /* Case 1: cycle 0x10 -> 0x30 -> 0x10 */
    buf[0x10] = (uint8_t)(1u | (AOTX_UNW_FLAG_CHAININFO << 3));
    uint32_t next1 = 0x30;
    memcpy(buf + 0x10 + 4 + 8, &next1, 4);
    buf[0x30] = (uint8_t)(1u | (AOTX_UNW_FLAG_CHAININFO << 3));
    uint32_t next2 = 0x10;
    memcpy(buf + 0x30 + 4 + 8, &next2, 4);
    int rc_cycle = aotx_w3_2_validate_unwind_chain(buf, sizeof(buf), 0x10, NULL);

    /* Case 2: chain depth 17 (> limit 16) -> TOO_DEEP */
    memset(buf, 0, sizeof(buf));
    for (uint32_t i = 0; i < 17; i++) {
        uint32_t off = 0x20 + i * 32u;
        if (i < 16) {
            buf[off] = (uint8_t)(1u | (AOTX_UNW_FLAG_CHAININFO << 3));
            uint32_t nxt = 0x20 + (i + 1u) * 32u;
            memcpy(buf + off + 4 + 8, &nxt, 4);
        } else {
            buf[off] = 1u; /* leaf tail */
        }
    }
    int rc_deep17 = aotx_w3_2_validate_unwind_chain(buf, sizeof(buf), 0x20, NULL);

    /* Case 3: chain depth 16 (valid boundary!) -> OK */
    uint32_t d16 = 0;
    int rc_deep16 =
        aotx_w3_2_validate_unwind_chain(buf, sizeof(buf), 0x20 + 32u, &d16);

    return (rc_cycle == AOTX_UNWIND_ERR_LOOP &&
            rc_deep17 == AOTX_UNWIND_ERR_TOO_DEEP &&
            rc_deep16 == AOTX_UNWIND_OK && d16 == 16u);
}

/* F3 & F4b: synthetic PE .pdata/.xdata tests for CHAININFO handler extraction and
 * UWOP_PUSH_MACHFRAME returning Rip == BeginAddress (suppressing -1 on next step). */
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static bool test_f3_chaininfo_and_f4_machframe(bool *f3_out, bool *f4b_out) {
    uint8_t img[0x400];
    uint64_t stk[32];
    memset(img, 0, sizeof(img));
    memset(stk, 0, sizeof(stk));
    const uint64_t base = 0x140000000ULL;
    put_u32(img + 60, 0x80); /* e_lfanew */
    /* Exception directory at nt + 0xA0 = 0x120: 3 RUNTIME_FUNCTION entries (36 bytes) at 0x200. */
    put_u32(img + 0x120, 0x200);
    put_u32(img + 0x124, 36);

    /* RF[0]: [0x300, 0x320) -> UNWIND_INFO at 0x240 (CHAININFO -> 0x260 with EHANDLER|UHANDLER). */
    put_u32(img + 0x200, 0x300); put_u32(img + 0x204, 0x320); put_u32(img + 0x208, 0x240);
    /* RF[1]: [0x320, 0x340) -> UNWIND_INFO at 0x280 (UWOP_PUSH_MACHFRAME). */
    put_u32(img + 0x20C, 0x320); put_u32(img + 0x210, 0x340); put_u32(img + 0x214, 0x280);
    /* RF[2]: [0x340, 0x360) -> UNWIND_INFO at 0x290 (EHANDLER=0x355, adjacent to RF[1]!). */
    put_u32(img + 0x218, 0x340); put_u32(img + 0x21C, 0x360); put_u32(img + 0x220, 0x290);

    /* 0x240: child UNWIND_INFO (ver=1, flags=CHAININFO(4), count=1: ALLOC_SMALL 0x20). */
    img[0x240] = (uint8_t)(1u | (AOTX_UNW_FLAG_CHAININFO << 3));
    img[0x242] = 1;
    img[0x244] = 4; img[0x245] = (uint8_t)((3u << 4) | 2u); /* ALLOC_SMALL (3+1)*8=0x20 */
    /* Chained RF at 0x248..0x253 -> UnwindData = 0x260 */
    put_u32(img + 0x248, 0x300); put_u32(img + 0x24C, 0x320); put_u32(img + 0x250, 0x260);
    /* 0x260: primary UNWIND_INFO (ver=1, flags=EHANDLER|UHANDLER(3), count=1: ALLOC_SMALL 0x10). */
    img[0x260] = (uint8_t)(1u | ((AOTX_UNW_FLAG_EHANDLER | AOTX_UNW_FLAG_UHANDLER) << 3));
    img[0x262] = 1;
    img[0x264] = 4; img[0x265] = (uint8_t)((1u << 4) | 2u); /* ALLOC_SMALL (1+1)*8=0x10 */
    put_u32(img + 0x268, 0x0350); /* Handler RVA */
    put_u32(img + 0x26C, 0xBEEF); /* HandlerData */

    /* 0x280: UWOP_PUSH_MACHFRAME (info=0: Rip at [Rsp+0], Rsp at [Rsp+24]). */
    img[0x280] = 1u; img[0x282] = 1;
    img[0x284] = 0; img[0x285] = 10u; /* UWOP_PUSH_MACHFRAME */
    /* 0x290: leaf+EHANDLER at RF[2] BeginAddress=0x340. */
    img[0x290] = (uint8_t)(1u | (AOTX_UNW_FLAG_EHANDLER << 3));
    put_u32(img + 0x294, 0x0355);

    /* Test F3: unwind RF[0] -> must extract handler 0x350 + flags 3 + establisher = stk + 0x20! */
    struct aotx_win64_context wc;
    memset(&wc, 0, sizeof(wc));
    wc.Rip = base + 0x310;
    wc.Rsp = (uint64_t)(uintptr_t)&stk[4];
    stk[4 + 6] = base + 0x330; /* ret addr at +0x30 = +48 bytes (6 qwords) */
    uint64_t est = 0, hva = 0, hdata = 0;
    uint32_t hflags = 0;
    int mach = -1;
    int rc3 = aotx_w3_2_virtual_unwind(img, base, sizeof(img),
                                       (uint64_t)(uintptr_t)stk,
                                       (uint64_t)(uintptr_t)(stk + 32), &wc,
                                       &est, &hva, &hdata, &hflags, NULL, &mach);
    *f3_out = (rc3 == AOTX_UNWIND_OK && hva == base + 0x350 &&
               hflags == (AOTX_UNW_FLAG_EHANDLER | AOTX_UNW_FLAG_UHANDLER) &&
               hdata == base + 0x26C && est == (uint64_t)(uintptr_t)&stk[4] + 0x20 &&
               wc.Rip == base + 0x330 && mach == 0);

    /* Test F4b: unwind RF[1] (MACHFRAME) -> Rip = base + 0x340 (RF[2] BeginAddress), mach == 1! */
    memset(&wc, 0, sizeof(wc));
    wc.Rip = base + 0x324;
    wc.Rsp = (uint64_t)(uintptr_t)&stk[2];
    stk[2] = base + 0x340; /* interrupted Rip == RF[2].BeginAddress */
    stk[5] = (uint64_t)(uintptr_t)&stk[10]; /* interrupted Rsp */
    stk[10] = AOTX_W3_2_ROOT_RET_VA;
    int rc4a = aotx_w3_2_virtual_unwind(img, base, sizeof(img),
                                        (uint64_t)(uintptr_t)stk,
                                        (uint64_t)(uintptr_t)(stk + 32), &wc,
                                        NULL, NULL, NULL, NULL, NULL, &mach);
    /* Next step uses is_return_pc = mach ? 0 : 1 -> must NOT subtract 1 from 0x340! */
    int is_ret = mach ? 0 : 1;
    uint64_t next_lookup = is_ret ? (wc.Rip - 1ULL) : wc.Rip;
    wc.Rip = next_lookup;
    uint64_t hva2 = 0;
    const struct aotx_runtime_function *rf2 = NULL;
    int rc4b = aotx_w3_2_virtual_unwind(img, base, sizeof(img),
                                        (uint64_t)(uintptr_t)stk,
                                        (uint64_t)(uintptr_t)(stk + 32), &wc,
                                        NULL, &hva2, NULL, NULL, &rf2, NULL);
    *f4b_out = (rc4a == AOTX_UNWIND_OK && mach == 1 && next_lookup == base + 0x340 &&
                rc4b == AOTX_UNWIND_OK && rf2 != NULL && rf2->BeginAddress == 0x340 &&
                hva2 == base + 0x355);
    return *f3_out && *f4b_out;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: w3_2_runner seh_probe.aot seh_probe.exe\n");
        return 2;
    }
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = ps > 0 ? (size_t)ps : 4096;

    load_pe_image(argv[2]);
    load_aot_file(argv[1]);

    memset(&g_rt, 0, sizeof(g_rt));
    g_rt.view = &g_view;
    g_rt.ctx = &g_ctx;
    g_rt.rev_stack = &g_rev_stack;
    g_rt.l1_table = g_l1;
    g_rt.fn_by_va = g_fn_by_va;
    g_rt.fn_count = g_view.fn_dir_count;
    g_rt.pe_image = g_pe_image;
    g_rt.image_base = g_image_base;
    g_rt.image_size = g_image_size;
    g_rt.guest_stack_lo = (uintptr_t)g_guest_stack;
    g_rt.guest_stack_hi = (uintptr_t)(g_guest_stack + sizeof(g_guest_stack));
    g_rt.tramp_stacks_base = g_tramp_stacks;
    g_rt.tramp_slice_size = 32768u;
    g_rt.page_size = page_size;
    g_rev_stack.max_depth = AOTX_W3_2_MAX_REV_DEPTH;

    CHECK(aotx_w3_2_init(&g_rt, g_alt_stack, sizeof(g_alt_stack)) == 0);

    void *unmapped_page =
        mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *guard_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(unmapped_page != MAP_FAILED && guard_page != MAP_FAILED);
    *(uint64_t *)guard_page = 0x1111111111111111ULL;
    CHECK(mprotect(guard_page, page_size, PROT_READ) == 0);

    /* 0. Resolve Win32 SEH/VEH APIs inside guest PE via GetProcAddress. */
    uint64_t rax = 0;
    int64_t sd = 0;
    CHECK(call_guest_export("init_apis", 0, 0, &rax, &sd) == 0 && rax == 1 && sd == 0);

    /* 1. VEH First vs Last order + RemoveVectoredExceptionHandler. */
    aotx_w3_2_clear_veh();
    int rc1 = call_guest_export("test_veh_order_and_remove", 0, 0, &rax, &sd);
    bool veh_order_remove_ok = (rc1 == 0 && rax == 1 && sd == 0 &&
                                g_rt.stats.veh_calls == 5);

    /* 2. VEH PAGE_GUARD direct resume (W3-0-F1, x24-GPR unchanged). */
    aotx_w3_2_clear_veh();
    int rc2 = call_guest_export("test_veh_page_guard", (uintptr_t)guard_page, 0,
                                &rax, &sd);
    bool veh_page_guard_ok =
        (rc2 == 0 && rax == 0xCAFE123456789ABCULL &&
         *(uint64_t *)guard_page == 0xCAFE123456789ABCULL && sd == 0 &&
         g_rt.stats.direct_resume_count == 1 &&
         g_rt.stats.w3_0_n1_x24_recomputed == 0);

    /* 3. W3-0-N1 stale-x24 protection (VEH modifies RBX -> reads 0xCAFEBABE!). */
    aotx_w3_2_clear_veh();
    int rc3 = call_guest_export("test_w3_0_n1_stale_x24",
                                (uintptr_t)unmapped_page + 0x20, 0, &rax, &sd);
    bool w3_0_n1_ok = (rc3 == 0 && rax == 0xCAFEBABEULL && sd == 0 &&
                       g_rt.stats.w3_0_n1_x24_recomputed == 1);

    /* 4a. VEH Rip != fault_guest_rip redirect loop (5 iters -> sp_delta == 0!). */
    aotx_w3_2_clear_veh();
    int rc4a = call_guest_export("test_veh_rip_redirect_loop",
                                 (uintptr_t)unmapped_page, 0, &rax, &sd);
    int64_t redirect_loop_sp_delta = sd;
    bool veh_rip_redirect_loop_ok =
        (rc4a == 0 && rax == 0x505ULL && sd == 0 &&
         g_rt.stats.rip_redirect_count == 5);

    /* 4b. Mid-function Rip redirect -> controlled Stage 1 fallback marker. */
    aotx_w3_2_clear_veh();
    uint64_t expected_mid_rip =
        aotx_w3_2_find_pe_export(g_pe_image, g_image_base, g_image_size,
                                 "redirect_recovery_fn") + 4ULL;
    int rc4b = call_guest_export("test_veh_midfunc_redirect",
                                 (uintptr_t)unmapped_page, 0, &rax, &sd);
    bool midfunc_stage1_ok =
        (rc4b == AOTX_W3_2_EXIT_STAGE1_FALLBACK &&
         g_rt.stats.stage1_midfunc_fallback == 1 &&
         g_rt.stats.stage1_target_rip == expected_mid_rip);

    /* 5 & 6. Table-based SEH (.pdata/.xdata) + Multi-frame RtlUnwindEx + __finally
     * across SIGSEGV (0), DIV_ZERO (1), and RaiseException with custom params (2). */
    aotx_w3_2_clear_veh();
    int rc5_segv = call_guest_export("seh_outer_try", 0, (uintptr_t)unmapped_page,
                                     &rax, &sd);
    uint32_t unw_segv = g_rt.stats.seh_uhandler_calls;
    uint32_t rtl_segv = g_rt.stats.rtl_unwind_ex_calls;
    struct guest_seh_tel tel_segv = read_guest_telemetry();
    bool seh_segv_ok =
        (rc5_segv == 0 && rax == AOTX_STATUS_ACCESS_VIOLATION && sd == 0 &&
         unw_segv == 2 && rtl_segv == 1 && tel_segv.fin_len == 2 &&
         tel_segv.fin0 == 10 && tel_segv.fin1 == 20 && tel_segv.callee_ok == 1);

    int rc5_div0 = call_guest_export("seh_outer_try", 1, 0, &rax, &sd);
    uint32_t unw_div0 = g_rt.stats.seh_uhandler_calls;
    struct guest_seh_tel tel_div0 = read_guest_telemetry();
    bool seh_div0_ok =
        (rc5_div0 == 0 && rax == AOTX_STATUS_INTEGER_DIVIDE_BY_ZERO && sd == 0 &&
         unw_div0 == 2 && tel_div0.fin_len == 2 && tel_div0.fin0 == 10 &&
         tel_div0.fin1 == 20 && tel_div0.callee_ok == 1);

    int rc5_raise = call_guest_export("seh_outer_try", 2, 0, &rax, &sd);
    uint32_t unw_raise = g_rt.stats.seh_uhandler_calls;
    struct guest_seh_tel tel_raise = read_guest_telemetry();
    bool seh_raise_ok =
        (rc5_raise == 0 && rax == 0xE000BEEFULL && sd == 0 && unw_raise == 2 &&
         tel_raise.fin_len == 2 && tel_raise.fin0 == 10 &&
         tel_raise.fin1 == 20 && tel_raise.callee_ok == 1 &&
         tel_raise.p0 == 0x1111222233334444ULL &&
         tel_raise.p1 == 0x5555666677778888ULL);

    /* 6b. Direct NtContinue test. */
    aotx_w3_2_clear_veh();
    int rc6b = call_guest_export("test_nt_continue", 0, 0, &rax, &sd);
    bool nt_continue_ok = (rc6b == 0 && rax == 0x9001ULL && sd == 0 &&
                           g_rt.stats.nt_continue_calls == 1);

    /* 7a. Reverse-thunk exception caught inside guest callback. */
    aotx_w3_2_clear_veh();
    int rc7a = call_guest_export("test_rev_thunk_caught",
                                 (uintptr_t)unmapped_page, 0, &rax, &sd);
    uint32_t rev_depth_after_7a = g_rev_stack.depth;
    struct guest_seh_tel tel_7a = read_guest_telemetry();
    bool rev_caught_ok =
        (rc7a == 0 && rax == 0x7777ULL && sd == 0 && rev_depth_after_7a == 0 &&
         tel_7a.fin_len == 1 && tel_7a.fin0 == 33);

    /* 7b. Reverse-thunk uncaught exception -> runs inner __finally, stops cleanly at
     * sentinel_ret_va, restores native sp & depth=0, returns STATUS_UNWIND_CONSOLIDATE! */
    aotx_w3_2_clear_veh();
    int rc7b = call_guest_export("test_rev_thunk_boundary",
                                 (uintptr_t)unmapped_page, 0, &rax, &sd);
    uint32_t rev_depth_after_7b = g_rev_stack.depth;
    uint32_t rev_stops_7b = g_rt.stats.rev_boundary_stops;
    uint32_t rev_code_7b = g_rt.stats.rev_boundary_exc_code;
    struct guest_seh_tel tel_7b = read_guest_telemetry();
    bool rev_boundary_ok =
        (rc7b == 0 && rax == AOTX_STATUS_UNWIND_CONSOLIDATE && sd == 0 &&
         rev_depth_after_7b == 0 && rev_stops_7b == 1 &&
         rev_code_7b == AOTX_STATUS_ACCESS_VIOLATION &&
         tel_7b.fin_len == 1 && tel_7b.fin0 == 33);

    /* 8a. Nested exceptions (depth == 2). */
    aotx_w3_2_clear_veh();
    int rc8a = call_guest_export("test_nested_exception",
                                 (uintptr_t)unmapped_page, 0, &rax, &sd);
    uint32_t peak_nested = g_rt.stats.peak_exc_depth;
    bool nested_exc_ok = (rc8a == 0 && rax == 0x778ULL && sd == 0 &&
                          peak_nested == 2);

    /* 8b. Nested exception recursion cap (depth > 8). */
    aotx_w3_2_clear_veh();
    int rc8b = call_guest_export("test_recursion_cap", 0, 0, &rax, &sd);
    bool recursion_cap_ok = (rc8b == AOTX_W3_2_EXIT_EXC_OVERFLOW &&
                             g_rt.stats.exc_depth_overflow == 1 &&
                             g_rt.stats.peak_exc_depth == AOTX_W3_2_MAX_EXC_DEPTH);

    /* 9. Unhandled exception clean report. */
    aotx_w3_2_clear_veh();
    uint64_t unhandled_expected_rip = aotx_w3_2_find_pe_export(
        g_pe_image, g_image_base, g_image_size, "test_unhandled_segv");
    int rc9 = call_guest_export("test_unhandled_segv",
                                (uintptr_t)unmapped_page, 0, &rax, &sd);
    bool unhandled_ok = (rc9 == AOTX_W3_2_EXIT_UNHANDLED &&
                         g_rt.stats.unhandled == 1 &&
                         g_rt.stats.unhandled_code == AOTX_STATUS_ACCESS_VIOLATION &&
                         g_rt.stats.unhandled_rip == unhandled_expected_rip);

    /* 10. Negative .pdata/.xdata CHAININFO cycle & depth > 16 tests. */
    bool chaininfo_neg_ok = test_chaininfo_negative_cases();

    /* 11. W3-2 audit regression tests (F1..F7). */
    /* F1: NtContinue [RSP]==0 rejected + rev callback outer RSP stops at sentinel_ret_va. */
    aotx_w3_2_clear_veh();
    int rcf1a = call_guest_export("test_f1_ntcont_zero_ret", 0, 0, &rax, &sd);
    uint32_t rej1a = g_rt.stats.ceiling_rejects;
    int rcf1b = call_guest_export("test_f1_rev_ntcont_outer", 0, 0, &rax, &sd);
    bool f1_ceiling_ok = (rcf1a == AOTX_W3_2_EXIT_UNHANDLED && rej1a == 1 &&
                          rcf1b == 0 && rax == AOTX_STATUS_UNWIND_CONSOLIDATE &&
                          sd == 0 && g_rev_stack.depth == 0 &&
                          g_rt.stats.ceiling_rejects == 1 &&
                          g_rt.stats.rev_boundary_stops == 1);

    /* F2: RMW fallback (no stale x23), ADD r,[m] updates x21, 0x88 AH writes 0xA5. */
    aotx_w3_2_clear_veh();
    CHECK(mprotect(guard_page, page_size, PROT_READ | PROT_WRITE) == 0);
    *(uint64_t *)guard_page = 100ULL;
    CHECK(mprotect(guard_page, page_size, PROT_READ) == 0);
    int rcf2a = call_guest_export("test_f2_rmw", (uintptr_t)guard_page, 0, &rax, &sd);
    bool f2a_ok = (rcf2a == AOTX_W3_2_EXIT_STAGE1_FALLBACK &&
                   g_rt.stats.w3_0_n1_blocked_fallback == 1 &&
                   *(uint64_t *)guard_page == 100ULL);
    aotx_w3_2_clear_veh();
    int rcf2b = call_guest_export("test_f2_add_reg_mem", (uintptr_t)unmapped_page, 0, &rax, &sd);
    bool f2b_ok = (rcf2b == 0 && rax == 0xCAFEBBBEULL && sd == 0);
    aotx_w3_2_clear_veh();
    CHECK(mprotect(guard_page, page_size, PROT_READ | PROT_WRITE) == 0);
    *(uint64_t *)guard_page = 0ULL;
    CHECK(mprotect(guard_page, page_size, PROT_READ) == 0);
    int rcf2c = call_guest_export("test_f2_mov_ah", (uintptr_t)guard_page, 0, &rax, &sd);
    bool f2c_ok = (rcf2c == 0 && rax == 0xA5ULL && *(uint8_t *)guard_page == 0xA5u && sd == 0);
    bool f2_w3_0_n1_ok = f2a_ok && f2b_ok && f2c_ok;

    /* F3 + F4b: CHAININFO handler extraction + UWOP_PUSH_MACHFRAME BeginAddress boundary. */
    bool f3_chaininfo_ok = false, f4b_ok = false;
    test_f3_chaininfo_and_f4_machframe(&f3_chaininfo_ok, &f4b_ok);

    /* F4a: RaiseException directly at EndRva of __try scope caught at frame 0. */
    aotx_w3_2_clear_veh();
    int rcf4a = call_guest_export("test_f4_raise_at_end", 0, 0, &rax, &sd);
    bool f4_controlpc_ok = (rcf4a == 0 && rax == 0xF401ULL && sd == 0 && f4b_ok);

    /* F5: PAGE_GUARD direct resume on SETcc [mem] and STMXCSR [mem] preserves x16! */
    aotx_w3_2_clear_veh();
    CHECK(mprotect(guard_page, page_size, PROT_READ | PROT_WRITE) == 0);
    memset(guard_page, 0xEE, 16);
    CHECK(mprotect(guard_page, page_size, PROT_READ) == 0);
    int rcf5 = call_guest_export("test_f5_setcc_stmxcsr", (uintptr_t)guard_page, 0, &rax, &sd);
    bool f5_x16_resume_ok = (rcf5 == 0 && sd == 0 && (rax & 0xFFULL) == 1ULL &&
                             (rax >> 8) == 0x1F80ULL &&
                             g_rt.stats.direct_resume_count == 2);

    /* F6: 0x66 0xC7 imm16 / reg!=0 + MOVAPS unaligned remap -> STATUS_DATATYPE_MISALIGNMENT. */
    const uint8_t c7_ok[] = {0x66, 0xC7, 0x03, 0x34, 0x12};
    const uint8_t c7_bad[] = {0x66, 0xC7, 0x0B, 0x34, 0x12};
    const uint8_t movaps_b[] = {0x0F, 0x28, 0x03};
    uint8_t dec_len = 0;
    int dec_al = 0;
    bool f6_dec_ok = (aotx_w3_2_decode_mem_for_test(c7_ok, sizeof(c7_ok), &dec_len, NULL) == 0 &&
                      dec_len == 5 &&
                      aotx_w3_2_decode_mem_for_test(c7_bad, sizeof(c7_bad), NULL, NULL) != 0 &&
                      aotx_w3_2_decode_mem_for_test(movaps_b, sizeof(movaps_b), &dec_len, &dec_al) == 0 &&
                      dec_len == 3 && dec_al == 1);
    aotx_w3_2_clear_veh();
    int rcf6 = call_guest_export("test_f6_movaps_unaligned", (uintptr_t)unmapped_page, 0, &rax, &sd);
    bool f6_c7_movaps_ok = (f6_dec_ok && rcf6 == AOTX_W3_2_EXIT_STAGE1_FALLBACK &&
                            g_rt.stats.unhandled_code == AOTX_STATUS_DATATYPE_MISALIGNMENT);

    /* F7: EXCEPTION_NONCONTINUABLE rejected + ExceptionCollidedUnwind re-reads ControlPc. */
    aotx_w3_2_clear_veh();
    int rcf7a = call_guest_export("test_f7_noncontinuable", 0, 0, &rax, &sd);
    bool f7a_ok = (rcf7a == AOTX_W3_2_EXIT_UNHANDLED &&
                   g_rt.stats.unhandled_code == AOTX_STATUS_NONCONTINUABLE_EXCEPTION);
    aotx_w3_2_clear_veh();
    int rcf7b = call_guest_export("test_f7_collided", 0, 0, &rax, &sd);
    bool f7b_ok = (rcf7b == 0 && rax == 0xF702ULL && sd == 0 &&
                   g_rt.stats.collided_unwinds == 1);
    bool f7_noncont_collided_ok = f7a_ok && f7b_ok;

    int rwx = aotx_check_no_rwx_maps();
    CHECK(rwx == 0);

    bool all_ok = veh_order_remove_ok && veh_page_guard_ok && w3_0_n1_ok &&
                  veh_rip_redirect_loop_ok && midfunc_stage1_ok &&
                  seh_segv_ok && seh_div0_ok && seh_raise_ok &&
                  nt_continue_ok && rev_caught_ok && rev_boundary_ok &&
                  nested_exc_ok && recursion_cap_ok && unhandled_ok &&
                  chaininfo_neg_ok && f1_ceiling_ok && f2_w3_0_n1_ok &&
                  f3_chaininfo_ok && f4_controlpc_ok && f5_x16_resume_ok &&
                  f6_c7_movaps_ok && f7_noncont_collided_ok;

    printf("W3_2_JSON:{"
           "\"all_ok\":%s,"
           "\"context_sizeof\":%zu,"
           "\"veh_order_remove_ok\":%s,"
           "\"veh_page_guard_ok\":%s,"
           "\"w3_0_n1_stale_x24_ok\":%s,"
           "\"veh_rip_redirect_loop_ok\":%s,"
           "\"redirect_loop_sp_delta\":%" PRId64 ","
           "\"midfunc_stage1_ok\":%s,"
           "\"seh_segv_multiframe_finally_ok\":%s,"
           "\"seh_div0_multiframe_finally_ok\":%s,"
           "\"seh_raise_params_finally_ok\":%s,"
           "\"callee_saved_all_ok\":%s,"
           "\"nt_continue_ok\":%s,"
           "\"rev_thunk_caught_ok\":%s,"
           "\"rev_thunk_boundary_stop_ok\":%s,"
           "\"nested_exc_depth2_ok\":%s,"
           "\"nested_peak_depth\":%u,"
           "\"recursion_cap_depth8_ok\":%s,"
           "\"unhandled_exc_ok\":%s,"
           "\"chaininfo_cycle_depth17_ok\":%s,"
           "\"f1_ceiling_ok\":%s,"
           "\"f2_w3_0_n1_ok\":%s,"
           "\"f3_chaininfo_ok\":%s,"
           "\"f4_controlpc_ok\":%s,"
           "\"f5_x16_resume_ok\":%s,"
           "\"f6_c7_movaps_ok\":%s,"
           "\"f7_noncont_collided_ok\":%s,"
           "\"rwxp_count\":%d}\n",
           all_ok ? "true" : "false",
           sizeof(struct aotx_win64_context),
           veh_order_remove_ok ? "true" : "false",
           veh_page_guard_ok ? "true" : "false",
           w3_0_n1_ok ? "true" : "false",
           veh_rip_redirect_loop_ok ? "true" : "false",
           redirect_loop_sp_delta,
           midfunc_stage1_ok ? "true" : "false",
           seh_segv_ok ? "true" : "false",
           seh_div0_ok ? "true" : "false",
           seh_raise_ok ? "true" : "false",
           (tel_segv.callee_ok && tel_div0.callee_ok && tel_raise.callee_ok)
               ? "true"
               : "false",
           nt_continue_ok ? "true" : "false",
           rev_caught_ok ? "true" : "false",
           rev_boundary_ok ? "true" : "false",
           nested_exc_ok ? "true" : "false",
           peak_nested,
           recursion_cap_ok ? "true" : "false",
           unhandled_ok ? "true" : "false",
           chaininfo_neg_ok ? "true" : "false",
           f1_ceiling_ok ? "true" : "false",
           f2_w3_0_n1_ok ? "true" : "false",
           f3_chaininfo_ok ? "true" : "false",
           f4_controlpc_ok ? "true" : "false",
           f5_x16_resume_ok ? "true" : "false",
           f6_c7_movaps_ok ? "true" : "false",
           f7_noncont_collided_ok ? "true" : "false",
           rwx);

    CHECK(munmap(unmapped_page, page_size) == 0);
    CHECK(munmap(guard_page, page_size) == 0);
    aotx_w3_2_shutdown();
    free(g_fn_by_va);
    CHECK(munmap(g_aot_rx_map, g_aot_rx_size) == 0);
    CHECK(munmap(g_aot_file_map, g_aot_file_size) == 0);
    return all_ok ? 0 : 1;
}
