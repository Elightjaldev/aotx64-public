/* W7-1 Runner: HWCAP, Dynamic Topology, ADPF, HWCAP Mismatch Fallback,
 * 16-KiB Host Page Compat, ARM64 TSO Litmus + Bench, Paired FP Bench, FPCR check.
 * Zero x18/w18, zero __emutls_get_address, zero libm, strict W^X. */
#define _GNU_SOURCE
#include "rt_abi.h"
#include "w4_1_stage1.h"
#include "w4_2_vmem.h"
#include "w5_2_hodll64.h"
#include "w5_maps.h"
#include "w6_2_unixlib.h"
#include "w7_1_platform.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/memfd.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(e) do { if (!(e)) { fprintf(stderr, "FAIL %s:%d: %s (errno=%d)\n", __func__, __LINE__, #e, errno); exit(1); } } while (0)
#define PROBE_BASE      UINT64_C(0x40000000)
#define SENTINEL_RET_VA UINT64_C(0xDEAD000071717171)

static uint16_t le16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t le32(const uint8_t *p) { return le16(p) | ((uint32_t)le16(p + 2) << 16); }

static unsigned count_fds(void) {
    DIR *d = opendir("/proc/self/fd"); CHECK(d);
    unsigned n = 0; while (readdir(d)) ++n;
    CHECK(closedir(d) == 0); return n;
}

static uint8_t *read_blob(const char *path, size_t *sz_out) {
    FILE *f = fopen(path, "rb"); CHECK(f && fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz > 0 && sz <= (32L << 20) && fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = malloc((size_t)sz);
    CHECK(buf && fread(buf, 1, (size_t)sz, f) == (size_t)sz && fclose(f) == 0);
    *sz_out = (size_t)sz; return buf;
}

static void write_blob(const char *path, const void *buf, size_t sz) {
    FILE *f = fopen(path, "wb"); CHECK(f && fwrite(buf, 1, sz, f) == sz && fclose(f) == 0);
}

static uint64_t get_affinity_mask64(void) {
    cpu_set_t set; CPU_ZERO(&set);
    CHECK(sched_getaffinity(0, sizeof(set), &set) == 0);
    uint64_t mask = 0;
    for (int i = 0; i < (int)AOTX_MAX_CPUS; ++i)
        if (CPU_ISSET(i, &set)) mask |= (1ULL << i);
    return mask;
}

static bool is_own_map(uint64_t lo, uint64_t hi, const char perms[5], const char *line, void *u) {
    (void)lo; (void)hi; (void)perms; (void)u;
    return strstr(line, "aotx") || strstr(line, "w7_1") || strstr(line, "memfd:aotx");
}

struct leak_scan { uint32_t cnt; };
static bool count_aotx_maps(uint64_t lo, uint64_t hi, const char perms[5], const char *line, void *u) {
    (void)lo; (void)hi; (void)perms;
    struct leak_scan *ls = u;
    if (strstr(line, "memfd:aotx") || strstr(line, "aotx64ec.so") || strstr(line, "libaotx_hodll64.so"))
        ls->cnt++;
    return false;
}

/* ---- 16-KiB Host Page Compatibility Test (Host ASan/TSan & ARM64 --live) ---- */

static bool test_page16k_compat(size_t host_ps) {
    CHECK(host_ps >= 4096u && (host_ps & (host_ps - 1u)) == 0);
    const size_t sizes[2] = {host_ps, 16384u};
    for (int s = 0; s < 2; ++s) {
        size_t ps = sizes[s];
        CHECK(aotx_align_up_host_page(0u, ps) == 0u && aotx_align_up_host_page(1u, ps) == ps);
        CHECK(aotx_align_up_host_page(ps, ps) == ps && aotx_align_up_host_page(ps + 1u, ps) == 2u * ps);
        CHECK(aotx_align_down_host_page(ps - 1u, ps) == 0u && aotx_align_down_host_page(ps + 99u, ps) == ps);
    }

    struct aotx_vmem_arena vm;
    CHECK(aotx_vmem_create(&vm, 32768u, 16384u) == 0);
    CHECK(vm.host_granule >= 16384u && ((uintptr_t)vm.guest_base % vm.host_granule) == 0 && vm.subpage_count >= 8u);

    uint64_t g0 = (uint64_t)(uintptr_t)vm.guest_base;
    uint64_t sp0 = g0, sp1 = g0 + 0x1000ULL, sp2 = g0 + 0x2000ULL, sp3 = g0 + 0x3000ULL;
    uint64_t sp4 = g0 + 0x4000ULL, sp5 = g0 + 0x5000ULL, sp6 = g0 + 0x6000ULL, sp7 = g0 + 0x7000ULL;

    /* Granule 0: mixed RX + RO + RW + NOACCESS inside one 16-KiB host granule. */
    CHECK(aotx_vmem_protect(&vm, sp0, 4096u, AOTX_WIN_PAGE_EXECUTE_READ, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp1, 4096u, AOTX_WIN_PAGE_READONLY, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp2, 4096u, AOTX_WIN_PAGE_READWRITE, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp3, 4096u, AOTX_WIN_PAGE_NOACCESS, NULL) == 0);
    CHECK(aotx_vmem_granule_posix_prot(&vm, sp0) == PROT_NONE);
    CHECK(aotx_vmem_protect(&vm, sp0, 4096u, AOTX_WIN_PAGE_EXECUTE_READWRITE, NULL) == -EACCES);

    struct aotx_vmem_fault_result fr;
    CHECK(aotx_vmem_classify_fault(&vm, sp0 + 16ULL, 0).action == AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS);
    CHECK(aotx_vmem_classify_fault(&vm, sp0 + 16ULL, 1).action == AOTX_VMEM_FAULT_ACCESS_VIOLATION);
    CHECK(aotx_vmem_classify_fault(&vm, sp1 + 16ULL, 0).action == AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS);
    CHECK(aotx_vmem_classify_fault(&vm, sp1 + 16ULL, 1).action == AOTX_VMEM_FAULT_ACCESS_VIOLATION);
    CHECK(aotx_vmem_classify_fault(&vm, sp2 + 16ULL, 1).action == AOTX_VMEM_FAULT_ALLOW_VIA_ALIAS);
    CHECK(aotx_vmem_classify_fault(&vm, sp3 + 16ULL, 0).action == AOTX_VMEM_FAULT_ACCESS_VIOLATION);

    uint64_t wval = UINT64_C(0x1122334455667788), rval = 0;
    uint32_t nt = 0;
    CHECK(aotx_vmem_checked_write(&vm, sp2 + 32ULL, &wval, 8u, NULL, NULL, &fr) == 0);
    CHECK(aotx_vmem_checked_read(&vm, sp2 + 32ULL, &rval, 8u, &fr) == 0 && rval == wval);
    CHECK(aotx_vmem_checked_write(&vm, sp1 + 32ULL, &wval, 8u, NULL, NULL, &fr) == -EACCES);
    CHECK(aotx_vmem_checked_read(&vm, sp1 + 32ULL, &rval, 8u, &fr) == 0);
    CHECK(aotx_vmem_checked_read(&vm, sp3 + 32ULL, &rval, 8u, &fr) == -EACCES);
    CHECK(aotx_vmem_checked_write(&vm, sp2 + 4092ULL, &wval, 8u, NULL, NULL, &fr) == -EACCES &&
          fr.ntstatus == AOTX_STATUS_ACCESS_VIOLATION_42);
    CHECK(aotx_vmem_check_exec_span(&vm, sp0, 64u, &nt) == 0);
    CHECK(aotx_vmem_peek_exec_span(&vm, sp0 + 4092ULL, 8u) == -EACCES);

    /* Granule 1: one-shot GUARD + RW + RX + RO + end-of-arena bounds. */
    CHECK(aotx_vmem_protect(&vm, sp4, 4096u, AOTX_WIN_PAGE_READWRITE | AOTX_WIN_PAGE_GUARD, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp5, 4096u, AOTX_WIN_PAGE_READWRITE, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp6, 4096u, AOTX_WIN_PAGE_EXECUTE_READ, NULL) == 0);
    CHECK(aotx_vmem_protect(&vm, sp7, 4096u, AOTX_WIN_PAGE_READONLY, NULL) == 0);
    CHECK(aotx_vmem_granule_posix_prot(&vm, sp4) == PROT_NONE);
    CHECK(aotx_vmem_peek_exec_span(&vm, sp4, 16u) == -EACCES && (vm.subpages[4].perms & AOTX_VPROT_GUARD));
    CHECK(aotx_vmem_checked_read(&vm, sp4 + 16ULL, &rval, 8u, &fr) == -EACCES &&
          fr.action == AOTX_VMEM_FAULT_GUARD_TRIGGERED && fr.ntstatus == AOTX_STATUS_GUARD_PAGE_VIOLATION);
    CHECK(aotx_vmem_checked_read(&vm, sp4 + 16ULL, &rval, 8u, &fr) == 0);
    CHECK(aotx_vmem_granule_posix_prot(&vm, sp4) == PROT_READ);
    CHECK(aotx_vmem_checked_read(&vm, g0 + vm.total_bytes - 4ULL, &rval, 8u, &fr) == -EFAULT);

    aotx_vmem_destroy(&vm);
    return true;
}

/* ---- HWCAP Mismatch Negative Fallback Test via aotx64ec.so + libaotx_hodll64.so ---- */

static bool test_hwcap_mismatch_fallback(const char *unixlib_path, const char *hodll_path,
                                         const char *pe_path, const char *aot_path,
                                         const aotx_hwcap_info_t *host_hw) {
    unsigned fds_before = count_fds();
    struct leak_scan ls_before = {0}, ls_after = {0};
    struct aotx_wx_scan wx_chk;
    CHECK(aotx_scan_maps_path("/proc/self/maps", is_own_map, count_aotx_maps, &ls_before, &wx_chk));

    size_t pe_sz = 0, aot_sz = 0;
    uint8_t *pe = read_blob(pe_path, &pe_sz), *aot = read_blob(aot_path, &aot_sz);
    uint8_t pe_sha[32], aot_sha[32];
    char pe_hex[65], aot_hex[65];
    aotx_s1_sha256(pe, pe_sz, pe_sha); aotx_s1_sha256_hex(pe_sha, pe_hex);
    aotx_s1_sha256(aot, aot_sz, aot_sha); aotx_s1_sha256_hex(aot_sha, aot_hex);

    char tmp_aot[256], tmp_meta[280], meta_txt[1024];
    snprintf(tmp_aot, sizeof(tmp_aot), "./w71_mismatch_%d.aot", (int)getpid());
    snprintf(tmp_meta, sizeof(tmp_meta), "%s.hwcap", tmp_aot);
    write_blob(tmp_aot, aot, aot_sz);
    int mn = snprintf(meta_txt, sizeof(meta_txt),
        "AOTX_HWCAP_META_V1\ncache_key_version=AOTX_CACHE_KEY_V1\ncache_key_sha256=%s\n"
        "pe_sha256=%s\naot_sha256=%s\ncompiler_version=0.1.0\ntso_mode=barrier\nfast_fp=0\n"
        "pgo_sha256=none\npdata_stack_opt=0\nrequired_hwcap=0x0000000000000003\n"
        "required_hwcap2=0x4000000000000000\ntarget_page_size=16384\n",
        aot_hex, pe_hex, aot_hex);
    CHECK(mn > 0 && (size_t)mn < sizeof(meta_txt));
    write_blob(tmp_meta, meta_txt, (size_t)mn);

    aotx_hwcap_meta_t bad_meta;
    CHECK(aotx_hwcap_meta_load(tmp_meta, &bad_meta) == 0 && bad_meta.valid == 1);
    CHECK(bad_meta.required_hwcap2 == (1ULL << 62) && aotx_hwcap_check_compat(host_hw, &bad_meta) == 0);

    void *lib = dlopen(unixlib_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) fprintf(stderr, "dlopen(%s): %s\n", unixlib_path, dlerror());
    CHECK(lib);
    const aotx_unixlib_entry_t *uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs");
    CHECK(uc);

    char map_rule[512];
    snprintf(map_rule, sizeof(map_rule), "w7_1_tso_probe.exe=%s", tmp_aot);
    struct aotx_uc_process_init_args pinit = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK,
        .hodll64_path_ptr = (uintptr_t)hodll_path, .module_aot_map_ptr = (uintptr_t)map_rule,
    };
    CHECK(uc[AOTX_UC_PROCESS_INIT](&pinit) == AOTX_NTSTATUS_SUCCESS);
    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = {.teb = (uintptr_t)&teb_tag, .jit_slots = 8u};
    CHECK(uc[AOTX_UC_THREAD_INIT](&ti) == AOTX_NTSTATUS_SUCCESS);

    size_t map_sz = aotx_align_up_host_page(pe_sz, aotx_host_page_size());
    void *mapped = mmap((void *)(uintptr_t)PROBE_BASE, map_sz, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mapped == (void *)(uintptr_t)PROBE_BASE);
    memcpy(mapped, pe, pe_sz);
    CHECK(mprotect(mapped, map_sz, PROT_READ | PROT_EXEC) == 0);

    /* Control: compatible AOT loads in HODLL_AOT mode. */
    struct aotx_uc_register_module_args rm_ok = {
        .image_base = PROBE_BASE, .image_size = pe_sz,
        .module_path_ptr = (uintptr_t)pe_path, .aot_path_ptr = (uintptr_t)aot_path,
    };
    CHECK(uc[AOTX_UC_REGISTER_MODULE](&rm_ok) == AOTX_NTSTATUS_SUCCESS &&
          rm_ok.mode == HODLL_AOT && rm_ok.fn_count >= 10u);
    struct aotx_uc_mem_args un = {.addr = PROBE_BASE, .size = 0};
    CHECK(uc[AOTX_UC_NOTIFY_UNMAP](&un) == AOTX_NTSTATUS_SUCCESS);

    /* Negative: synthetic required_hwcap2=(1<<62) rejects AOT -> Stage 1 execution without SIGILL. */
    struct aotx_uc_register_module_args rm_bad = {
        .image_base = PROBE_BASE, .image_size = pe_sz,
        .module_path_ptr = (uintptr_t)pe_path, .aot_path_ptr = (uintptr_t)tmp_aot,
    };
    CHECK(uc[AOTX_UC_REGISTER_MODULE](&rm_bad) == AOTX_NTSTATUS_SUCCESS &&
          rm_bad.mode == HODLL_STAGE1 && rm_bad.fn_count == 0u);

    uint32_t entry_rva = le32(pe + le32(pe + 60) + 40);
    _Alignas(16) uint8_t stack[8192] = {0};
    uint64_t stop_va = SENTINEL_RET_VA;
    uint64_t rsp0 = ((uintptr_t)(stack + sizeof(stack) - 64) & ~UINT64_C(15)) - 8u;
    memcpy((void *)(uintptr_t)rsp0, &stop_va, 8);
    struct aotx_w62_win64_ctx wc = {
        .ContextFlags = AOTX_W62_CTX_FULL, .Rip = PROBE_BASE + entry_rva, .Rsp = rsp0,
    };
    struct aotx_uc_simulate_args sim = {.win_ctx_ptr = (uintptr_t)&wc, .stop_rip = stop_va};
    CHECK(uc[AOTX_UC_SIMULATE](&sim) == AOTX_NTSTATUS_SUCCESS &&
          sim.stop_reason == AOTX_SIM_STOP_RETURN && wc.Rax == UINT64_C(0x54534F31) &&
          sim.aot_hits_delta == 0u && sim.stage1_delta > 0u);

    CHECK(uc[AOTX_UC_NOTIFY_UNMAP](&un) == AOTX_NTSTATUS_SUCCESS && munmap(mapped, map_sz) == 0);
    struct aotx_uc_thread_term_args tt = {.teb = (uintptr_t)&teb_tag};
    struct aotx_uc_process_term_args pt = {0};
    CHECK(uc[AOTX_UC_THREAD_TERM](&tt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(uc[AOTX_UC_PROCESS_TERM](&pt) == AOTX_NTSTATUS_SUCCESS &&
          pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);
    CHECK(dlclose(lib) == 0);

    (void)unlink(tmp_meta); (void)unlink(tmp_aot);
    free(aot); free(pe);
    CHECK(count_fds() == fds_before);
    CHECK(aotx_scan_maps_path("/proc/self/maps", is_own_map, count_aotx_maps, &ls_after, &wx_chk));
    CHECK(wx_chk.maps_read_ok && !wx_chk.aotx_wx_count && !wx_chk.total_wx_count && ls_after.cnt == ls_before.cnt);
    return true;
}

/* ---- ARM64 Live AOT Bridge, TSO Litmus, TSO Bench & FP Bench ---- */
#if defined(__aarch64__)

static uint64_t le64(const uint8_t *p) { return le32(p) | ((uint64_t)le32(p + 4) << 32); }
static double now_sec(void) {
    struct timespec ts; CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
static double median5(double a[5]) {
    double b[5]; memcpy(b, a, sizeof(b));
    for (int i = 1; i < 5; ++i) {
        double v = b[i]; int j = i;
        while (j > 0 && b[j - 1] > v) { b[j] = b[j - 1]; --j; }
        b[j] = v;
    }
    return b[2];
}
static uint32_t f32_bits(float v) { uint32_t u; memcpy(&u, &v, 4); return u; }
static bool f32_bad(float v) { return (f32_bits(v) & 0x7f800000u) == 0x7f800000u; }
static float f32_abs(float v) { uint32_t u = f32_bits(v) & 0x7fffffffu; float r; memcpy(&r, &u, 4); return r; }
static uint32_t f32_ulp(float a, float b) {
    uint32_t ua = f32_bits(a), ub = f32_bits(b);
    if (((ua | ub) & 0x7fffffffu) == 0) return 0u;
    int32_t ia = (ua & 0x80000000u) ? -(int32_t)(ua & 0x7fffffffu) : (int32_t)ua;
    int32_t ib = (ub & 0x80000000u) ? -(int32_t)(ub & 0x7fffffffu) : (int32_t)ub;
    int64_t d = (int64_t)ia - (int64_t)ib;
    return (uint32_t)(d < 0 ? -d : d);
}

/* Thread-safe (zero globals), zero-x18 ABI v1 AOT entry bridge. Captures raw
 * ARM64 FPCR immediately before & after `blr x16` BEFORE restoring host FPCR. */
__asm__(
    ".text\n.p2align 2\n"
    ".macro w71_guest op\n"
    "\\op x0,x1,[x28,#0xc0];  \\op x2,x3,[x28,#0xd0];  \\op x4,x5,[x28,#0xe0];  \\op x6,x7,[x28,#0xf0]\n"
    "\\op x8,x9,[x28,#0x100]; \\op x10,x11,[x28,#0x110]; \\op x12,x13,[x28,#0x120]; \\op x14,x15,[x28,#0x130]\n"
    "\\op q0,q1,[x28,#0x140]; \\op q2,q3,[x28,#0x160]; \\op q4,q5,[x28,#0x180]; \\op q6,q7,[x28,#0x1a0]\n"
    "\\op q8,q9,[x28,#0x1c0]; \\op q10,q11,[x28,#0x1e0]; \\op q12,q13,[x28,#0x200]; \\op q14,q15,[x28,#0x220]\n"
    ".endm\n"
    ".globl w7_1_enter_aot_raw\n.type w7_1_enter_aot_raw, %function\n"
    "w7_1_enter_aot_raw:\n"
    "sub sp, sp, #224\n"
    "stp x29,x30,[sp,#16];  stp x19,x20,[sp,#32];  stp x21,x22,[sp,#48];  stp x23,x24,[sp,#64]\n"
    "stp x25,x26,[sp,#80];  stp x27,x28,[sp,#96];  stp d8,d9,[sp,#112];   stp d10,d11,[sp,#128]\n"
    "stp d12,d13,[sp,#144]; stp d14,d15,[sp,#160]\n"
    "mrs x16, fpcr; mrs x17, fpsr; stp x16,x17,[sp,#176]; stp x3,x4,[sp,#192]\n"
    "mov x29, sp; adr x17, .Lw71_deopt; str x17, [x29, #0]\n"
    "cbz x3, 1f; str x16, [x3]\n"
    "1: mov x28, x0; mov x16, x1; mov x23, x2\n"
    "ldr x26, [x28,#0x20]; ldr x27, [x28,#0x58]; ldr w19, [x28,#0x68]; mov w20, wzr\n"
    "w71_guest ldp; blr x16\n"
    "mrs x16, fpcr; ldr x17, [x29,#200]; cbz x17, 2f; str x16, [x17]\n"
    "2: w71_guest stp; str w19, [x28,#0x68]; mov w0, #0\n"
    ".Lw71_restore:\n"
    "mov sp, x29; ldp x16,x17,[sp,#176]; msr fpcr, x16; msr fpsr, x17\n"
    "ldp d14,d15,[sp,#160]; ldp d12,d13,[sp,#144]; ldp d10,d11,[sp,#128]; ldp d8,d9,[sp,#112]\n"
    "ldp x27,x28,[sp,#96];  ldp x25,x26,[sp,#80];  ldp x23,x24,[sp,#64];  ldp x21,x22,[sp,#48]\n"
    "ldp x19,x20,[sp,#32];  ldp x29,x30,[sp,#16];  add sp, sp, #224; ret\n"
    ".Lw71_deopt:\n"
    "mrs x21, fpcr; ldr x22, [x29,#200]; cbz x22, 3f; str x21, [x22]\n"
    "3: str x16, [x28,#0x98]; str x17, [x28,#0xa0]; mov w0, #-1; b .Lw71_restore\n"
    ".size w7_1_enter_aot_raw, .-w7_1_enter_aot_raw\n"
    ".section .note.GNU-stack,\"\",%progbits\n"
);

extern int w7_1_enter_aot_raw(struct aotx_thread_context *ctx, const void *pc,
                              uint64_t expected_ret_va, uint64_t *fpcr_b, uint64_t *fpcr_a);

static uint64_t read_arm64_fpcr(void) { uint64_t v = 0; __asm__ volatile("mrs %0, fpcr" : "=r"(v)); return v; }

static void w71_icache_sync(const void *rw_addr, const void *rx_addr, size_t len) {
    if (!len) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    if (!(ctr & (1ULL << 28))) {
        size_t dl = 4UL << ((ctr >> 16) & 15U);
        uintptr_t s = (uintptr_t)rw_addr, last = (s + len - 1U) & ~(dl - 1U);
        for (uintptr_t p = s & ~(dl - 1U);; p += dl) {
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
            if (p == last) break;
        }
    }
    __asm__ volatile("dsb ish" ::: "memory");
    if (!(ctr & (1ULL << 29))) {
        size_t il = 4UL << (ctr & 15U);
        uintptr_t s = (uintptr_t)rx_addr, last = (s + len - 1U) & ~(il - 1U);
        for (uintptr_t p = s & ~(il - 1U);; p += il) {
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
            if (p == last) break;
        }
    }
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

static bool pe_rva_to_off(const uint8_t *pe, size_t sz, uint32_t rva, size_t need, size_t *off) {
    if (sz < 64) return false;
    uint32_t nt = le32(pe + 60);
    if (nt + 24 > sz) return false;
    uint16_t nsec = le16(pe + nt + 6), opt_sz = le16(pe + nt + 20);
    size_t sec = (size_t)nt + 24u + opt_sz;
    if (sec + (size_t)nsec * 40u > sz) return false;
    for (uint16_t i = 0; i < nsec; ++i) {
        const uint8_t *s = pe + sec + (size_t)i * 40u;
        uint32_t vsz = le32(s + 8), va = le32(s + 12), rsz = le32(s + 16), raw = le32(s + 20);
        uint32_t span = vsz > rsz ? vsz : rsz;
        if (rva >= va && rva < va + span) {
            uint32_t d = rva - va;
            if ((size_t)raw + d + need <= sz) { *off = (size_t)raw + d; return true; }
            return false;
        }
    }
    return false;
}

static uint32_t pe_find_export_rva(const uint8_t *pe, size_t sz, const char *name) {
    uint32_t exp_rva = le32(pe + le32(pe + 60) + 24 + 112);
    size_t eo = 0, fo = 0, no = 0, oo = 0;
    CHECK(exp_rva && pe_rva_to_off(pe, sz, exp_rva, 40, &eo));
    uint32_t nnames = le32(pe + eo + 24);
    CHECK(pe_rva_to_off(pe, sz, le32(pe + eo + 28), 4, &fo));
    CHECK(pe_rva_to_off(pe, sz, le32(pe + eo + 32), nnames * 4u, &no));
    CHECK(pe_rva_to_off(pe, sz, le32(pe + eo + 36), nnames * 2u, &oo));
    for (uint32_t i = 0; i < nnames; ++i) {
        size_t s_off = 0;
        CHECK(pe_rva_to_off(pe, sz, le32(pe + no + i * 4u), 1, &s_off));
        if (strcmp((const char *)(pe + s_off), name) == 0)
            return le32(pe + fo + (size_t)le16(pe + oo + i * 2u) * 4u);
    }
    fprintf(stderr, "export not found: %s\n", name); exit(1);
}

struct aot_fn_rec { uint32_t rva, off, code_size; };
struct aot_module {
    uint8_t *pe; size_t pe_sz;
    const uint8_t *rx_base; size_t rx_sz;
    uint32_t feature_flags, fn_count;
    struct aot_fn_rec *fns;
};

static void aot_module_load(struct aot_module *m, const char *pe_path, const char *aot_path,
                            const aotx_hwcap_info_t *hw) {
    memset(m, 0, sizeof(*m));
    m->pe = read_blob(pe_path, &m->pe_sz);
    size_t aot_sz = 0; uint8_t *aot = read_blob(aot_path, &aot_sz);
    CHECK(aot_sz >= 256u && !memcmp(aot, "AOTX64\0\1", 8) && le32(aot + 8) == AOTX_ABI_VERSION);
    uint8_t sha[32]; aotx_s1_sha256(m->pe, m->pe_sz, sha);
    CHECK(!memcmp(aot + 16, sha, 32));

    char meta_path[512];
    snprintf(meta_path, sizeof(meta_path), "%s.hwcap", aot_path);
    if (access(meta_path, R_OK) == 0) {
        aotx_hwcap_meta_t meta;
        CHECK(aotx_hwcap_meta_load(meta_path, &meta) == 0 && meta.valid == 1);
        CHECK(aotx_hwcap_check_compat(hw, &meta) == 1);
    }

    m->feature_flags = le32(aot + 12);
    uint64_t coff = le64(aot + 64), csz = le64(aot + 72), doff = le64(aot + 80);
    m->fn_count = le32(aot + 88);
    CHECK(coff && csz && coff + csz <= aot_sz && m->fn_count > 0 && doff + (uint64_t)m->fn_count * 32u <= aot_sz);

    size_t map_sz = aotx_align_up_host_page((size_t)csz, aotx_host_page_size());
    int fd = (int)syscall(__NR_memfd_create, "aotx-w71-code", MFD_CLOEXEC);
    CHECK(fd >= 0 && ftruncate(fd, (off_t)map_sz) == 0);
    void *rw = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(rw != MAP_FAILED);
    void *rx = mmap(NULL, map_sz, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    CHECK(rx != MAP_FAILED);
    memcpy(rw, aot + coff, (size_t)csz);
    w71_icache_sync(rw, rx, (size_t)csz);
    CHECK(munmap(rw, map_sz) == 0 && close(fd) == 0);

    m->rx_base = rx; m->rx_sz = map_sz;
    m->fns = calloc(m->fn_count, sizeof(*m->fns)); CHECK(m->fns);
    for (uint32_t i = 0; i < m->fn_count; ++i) {
        const uint8_t *row = aot + doff + (size_t)i * 32u;
        m->fns[i] = (struct aot_fn_rec){le32(row + 8), le32(row), le32(row + 4)};
    }
    free(aot);
}

static void aot_module_unload(struct aot_module *m) {
    if (m->rx_base) CHECK(munmap((void *)m->rx_base, m->rx_sz) == 0);
    free(m->fns); free(m->pe); memset(m, 0, sizeof(*m));
}

static const void *aot_module_sym(const struct aot_module *m, const char *name, uint32_t *sz_out) {
    uint32_t rva = pe_find_export_rva(m->pe, m->pe_sz, name);
    for (uint32_t i = 0; i < m->fn_count; ++i) {
        if (m->fns[i].rva == rva) {
            if (sz_out) *sz_out = m->fns[i].code_size;
            return m->rx_base + m->fns[i].off;
        }
    }
    fprintf(stderr, "AOT dir missing RVA 0x%x (%s)\n", rva, name); exit(1);
}

static uint64_t call_aot4(const void *pc, uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                          uint64_t *fb, uint64_t *fa) {
    _Alignas(64) struct aotx_thread_context ctx;
    _Alignas(16) uint8_t gstack[4096];
    memset(&ctx, 0, sizeof(ctx));
    ctx.magic = AOTX_CTX_MAGIC; ctx.abi_version = AOTX_ABI_VERSION;
    ctx.mxcsr = 0x1f80u; ctx.eflags_mat = 0x2u;
    uint64_t rsp0 = ((uintptr_t)(gstack + sizeof(gstack) - 64) & ~UINT64_C(15)) - 8u;
    memcpy((void *)(uintptr_t)rsp0, &(uint64_t){SENTINEL_RET_VA}, 8);
    ctx.spill_gpr[1] = rcx; ctx.spill_gpr[2] = rdx; ctx.spill_gpr[4] = rsp0;
    ctx.spill_gpr[8] = r8;  ctx.spill_gpr[9] = r9;
    CHECK(w7_1_enter_aot_raw(&ctx, pc, SENTINEL_RET_VA, fb, fa) == 0 && ctx.spill_gpr[4] == rsp0 + 8u);
    return ctx.spill_gpr[0];
}

/* ---- TSO Litmus Harness (>=100,000 iters each across 2 pinned physical cores) ---- */

#define LITMUS_ROUNDS 100U
#define LITMUS_BATCH  1024U
#define LITMUS_ITERS  (LITMUS_ROUNDS * LITMUS_BATCH)

struct litmus_hist { uint64_t iters, violations, c00, c10, c01, c11; };
struct tso_suite_result { struct litmus_hist mp, lb, corr, sb_nofence, sb_mfence, sb_xchg; };

struct litmus_shared {
    _Alignas(64) _Atomic uint32_t go_round;
    _Alignas(64) _Atomic uint32_t done_cnt;
    uint32_t cpu[2], round_step;
    const void *fn[2];
    uint64_t arg0[2], arg1[2], arg2[2], ret_acc[2];
    int use_round_as_arg2;
};
struct litmus_warg { struct litmus_shared *s; uint32_t tid; };

static void *litmus_worker(void *raw) {
    struct litmus_warg *wa = raw;
    struct litmus_shared *s = wa->s;
    uint32_t tid = wa->tid;
    CHECK(aotx_pin_thread_cpu(s->cpu[tid]) == 0 && get_affinity_mask64() == (1ULL << s->cpu[tid]));
    uint64_t acc = 0;
    for (uint32_t r = 1; r <= LITMUS_ROUNDS; ++r) {
        while (atomic_load_explicit(&s->go_round, memory_order_acquire) < r)
            __asm__ volatile("yield" ::: "memory");
        uint64_t a2 = s->use_round_as_arg2 ? (uint64_t)(r * s->round_step) : s->arg2[tid];
        acc += call_aot4(s->fn[tid], s->arg0[tid], s->arg1[tid], a2, 0, NULL, NULL);
        atomic_fetch_add_explicit(&s->done_cnt, 1u, memory_order_release);
    }
    s->ret_acc[tid] = acc;
    return NULL;
}

static void run_litmus_pair(uint32_t c0, uint32_t c1, const void *f0, const void *f1,
                            uint8_t *slots, size_t stride, uint32_t *o0, uint32_t *o1,
                            int clr, int rnd_val, uint32_t rstep, struct litmus_hist *res) {
    memset(res, 0, sizeof(*res)); res->iters = LITMUS_ITERS;
    memset(slots, 0, LITMUS_BATCH * stride);
    struct litmus_shared sh = {0};
    atomic_init(&sh.go_round, 0u); atomic_init(&sh.done_cnt, 0u);
    sh.cpu[0] = c0; sh.cpu[1] = c1; sh.fn[0] = f0; sh.fn[1] = f1;
    sh.use_round_as_arg2 = rnd_val; sh.round_step = rstep;
    sh.arg0[0] = sh.arg0[1] = (uintptr_t)slots;
    if (o0 && o1) {
        sh.arg1[0] = (uintptr_t)o0; sh.arg1[1] = (uintptr_t)o1;
        sh.arg2[0] = sh.arg2[1] = LITMUS_BATCH;
    } else {
        sh.arg1[0] = sh.arg1[1] = LITMUS_BATCH;
    }
    struct litmus_warg wa[2] = {{&sh, 0}, {&sh, 1}};
    pthread_t th[2];
    CHECK(!pthread_create(&th[0], NULL, litmus_worker, &wa[0]) &&
          !pthread_create(&th[1], NULL, litmus_worker, &wa[1]));
    for (uint32_t r = 1; r <= LITMUS_ROUNDS; ++r) {
        if (clr) memset(slots, 0, LITMUS_BATCH * stride);
        atomic_store_explicit(&sh.done_cnt, 0u, memory_order_relaxed);
        atomic_store_explicit(&sh.go_round, r, memory_order_release);
        while (atomic_load_explicit(&sh.done_cnt, memory_order_acquire) < 2u)
            __asm__ volatile("yield" ::: "memory");
        if (o0 && o1) {
            for (uint32_t i = 0; i < LITMUS_BATCH; ++i) {
                uint32_t a = o0[i] != 0u, b = o1[i] != 0u;
                if (!a && !b) res->c00++; else if (a && !b) res->c10++;
                else if (!a && b) res->c01++; else res->c11++;
            }
        }
    }
    CHECK(!pthread_join(th[0], NULL) && !pthread_join(th[1], NULL));
    if (!o0) res->violations = sh.ret_acc[0] + sh.ret_acc[1];
}

static void run_tso_suite(const struct aot_module *m, uint32_t c0, uint32_t c1,
                          bool strict_assert, struct tso_suite_result *out) {
    memset(out, 0, sizeof(*out));
    uint8_t *slots = NULL; uint32_t *o0 = NULL, *o1 = NULL;
    CHECK(!posix_memalign((void **)&slots, 64u, LITMUS_BATCH * 128u) &&
          !posix_memalign((void **)&o0, 64u, LITMUS_BATCH * 4u) &&
          !posix_memalign((void **)&o1, 64u, LITMUS_BATCH * 4u));
    run_litmus_pair(c0, c1, aot_module_sym(m, "mp_writer_batch", NULL),
                    aot_module_sym(m, "mp_reader_batch", NULL), slots, 128u, NULL, NULL, 0, 1, 1u, &out->mp);
    run_litmus_pair(c0, c1, aot_module_sym(m, "lb_t0_batch", NULL),
                    aot_module_sym(m, "lb_t1_batch", NULL), slots, 128u, o0, o1, 1, 0, 0u, &out->lb);
    out->lb.violations = out->lb.c11;
    run_litmus_pair(c0, c1, aot_module_sym(m, "corr_writer_batch", NULL),
                    aot_module_sym(m, "corr_reader_batch", NULL), slots, 64u, NULL, NULL, 0, 1, 2u, &out->corr);
    run_litmus_pair(c0, c1, aot_module_sym(m, "sb_nofence_t0_batch", NULL),
                    aot_module_sym(m, "sb_nofence_t1_batch", NULL), slots, 128u, o0, o1, 1, 0, 0u, &out->sb_nofence);
    out->sb_nofence.violations = out->sb_nofence.c00;
    run_litmus_pair(c0, c1, aot_module_sym(m, "sb_mfence_t0_batch", NULL),
                    aot_module_sym(m, "sb_mfence_t1_batch", NULL), slots, 128u, o0, o1, 1, 0, 0u, &out->sb_mfence);
    out->sb_mfence.violations = out->sb_mfence.c00;
    run_litmus_pair(c0, c1, aot_module_sym(m, "sb_xchg_t0_batch", NULL),
                    aot_module_sym(m, "sb_xchg_t1_batch", NULL), slots, 128u, o0, o1, 1, 0, 0u, &out->sb_xchg);
    out->sb_xchg.violations = out->sb_xchg.c00;
    if (strict_assert) {
        CHECK(!out->mp.violations && !out->lb.violations && !out->corr.violations &&
              !out->sb_mfence.violations && !out->sb_xchg.violations);
    }
    free(o1); free(o0); free(slots);
}

/* ---- Paired TSO Throughput Bench & Paired FP Bench ---- */

struct tso_bench_metrics {
    double barrier_ms, lrcpc2_ms, barrier_mops, lrcpc2_mops, barrier_ns_op, lrcpc2_ns_op, speedup;
    uint32_t barrier_code_bytes, lrcpc2_code_bytes;
    uint64_t checksum;
};

static void run_tso_paired_bench(const struct aot_module *mb, const struct aot_module *ml,
                                 uint32_t pin_cpu, struct tso_bench_metrics *out) {
    CHECK(aotx_pin_thread_cpu(pin_cpu) == 0);
    const uint64_t iters = 2000000ULL;
    const double ops = (double)iters * 10.0;
    uint32_t bsz = 0, lsz = 0;
    const void *fb = aot_module_sym(mb, "tso_bench_kernel", &bsz);
    const void *fl = aot_module_sym(ml, "tso_bench_kernel", &lsz);
    _Alignas(64) uint64_t bb[16], bl[16];
    double tb[5], tl[5]; uint64_t cref = 0;
    for (int t = -1; t < 5; ++t) {
        for (int o = 0; o < 2; ++o) {
            int rl = (t >= 0 && (t & 1)) ? (o == 0) : (o == 1);
            uint64_t *buf = rl ? bl : bb;
            for (int i = 0; i < 16; ++i) buf[i] = 0x1001ULL + (uint64_t)i * 7ULL;
            double t0 = now_sec();
            uint64_t chk = call_aot4(rl ? fl : fb, (uintptr_t)buf, iters, 0, 0, NULL, NULL);
            double ms = (now_sec() - t0) * 1000.0;
            if (t == -1 && o == 0) cref = chk; else CHECK(chk == cref);
            if (t >= 0) { if (rl) tl[t] = ms; else tb[t] = ms; }
        }
        CHECK(!memcmp(bb, bl, sizeof(bb)));
    }
    *out = (struct tso_bench_metrics){
        .barrier_ms = median5(tb), .lrcpc2_ms = median5(tl),
        .barrier_code_bytes = bsz, .lrcpc2_code_bytes = lsz, .checksum = cref,
    };
    out->barrier_mops = ops / (out->barrier_ms * 1e3); out->lrcpc2_mops = ops / (out->lrcpc2_ms * 1e3);
    out->barrier_ns_op = (out->barrier_ms * 1e6) / ops; out->lrcpc2_ns_op = (out->lrcpc2_ms * 1e6) / ops;
    out->speedup = out->barrier_ms / out->lrcpc2_ms;
}

struct w7_1_fp_params {
    const float *matrices, *verts_in, *weights;
    float *verts_out, *aabb_out;
    uint64_t count, repeats;
};
struct fp_bench_metrics {
    double strict_ms, fast_ms, speedup, max_abs_err;
    uint32_t strict_code_bytes, fast_code_bytes, max_ulp, exact_normal_max_ulp, nan_inf_count;
    bool fpcr_restored_ok;
    uint64_t fpcr_before, fpcr_after;
};

static void run_fp_paired_bench(const struct aot_module *ms, const struct aot_module *mf,
                                uint32_t pin_cpu, struct fp_bench_metrics *out) {
    memset(out, 0, sizeof(*out));
    CHECK(aotx_pin_thread_cpu(pin_cpu) == 0);
    const uint64_t count = 1024ULL, repeats = 400ULL;
    _Alignas(64) float mats[36] = {
         0.866f, 0.500f, 0.0f, 0.0f,  -0.500f, 0.866f, 0.0f, 0.0f,
         0.0f,   0.0f,   1.25f, 0.0f,  0.350f,-0.450f, 0.65f, 1.0f,
         0.250f, 0.750f,-0.50f, 1.0f,  0.01f, 0.01f, 0.01f, 0.01f,
        10.0f,  10.0f,  10.0f, 10.0f,  1e9f, 1e9f, 1e9f, 1e9f, -1e9f, -1e9f, -1e9f, -1e9f,
    };
    float *vin = NULL, *wt = NULL, *os = NULL, *of = NULL;
    CHECK(!posix_memalign((void **)&vin, 64u, count * 16u) && !posix_memalign((void **)&wt, 64u, count * 16u) &&
          !posix_memalign((void **)&os,  64u, count * 16u) && !posix_memalign((void **)&of, 64u, count * 16u));
    for (uint64_t i = 0; i < count; ++i) {
        float t = (float)((i % 97u) + 1u) * 0.03125f, u = (float)((i % 53u) + 1u) * 0.046875f;
        vin[i * 4] = 0.5f + t; vin[i * 4 + 1] = -1.25f + u;
        vin[i * 4 + 2] = 0.75f + 0.5f * t - 0.25f * u; vin[i * 4 + 3] = 1.0f;
        float w0 = 0.25f + (float)(i % 32u) * 0.015625f;
        wt[i * 4] = w0; wt[i * 4 + 1] = 1.0f - w0; wt[i * 4 + 2] = wt[i * 4 + 3] = 0.0f;
    }
    _Alignas(64) float as[12], af[12];
    struct w7_1_fp_params ps = {mats, vin, wt, os, as, count, repeats};
    struct w7_1_fp_params pf = {mats, vin, wt, of, af, count, repeats};
    uint32_t ssz = 0, fsz = 0;
    const void *fns = aot_module_sym(ms, "fp_skin_aabb_kernel", &ssz);
    const void *fnf = aot_module_sym(mf, "fp_skin_aabb_kernel", &fsz);
    double ts[5], tf[5]; bool fpcr_ok = true; uint64_t fb = 0, fa = 0;
    for (int t = -1; t < 5; ++t) {
        for (int o = 0; o < 2; ++o) {
            int rf = (t >= 0 && (t & 1)) ? (o == 0) : (o == 1);
            uint64_t cb = read_arm64_fpcr(), rb = 0, ra = 0;
            double t0 = now_sec();
            CHECK(call_aot4(rf ? fnf : fns, (uintptr_t)(rf ? &pf : &ps), 0, 0, 0, &rb, &ra) == count);
            double ms_t = (now_sec() - t0) * 1000.0;
            uint64_t ca = read_arm64_fpcr();
            if (rf) { fb = rb; fa = ra; if (rb != ra || cb != ca) fpcr_ok = false; if (t >= 0) tf[t] = ms_t; }
            else    { if (cb != ca) fpcr_ok = false; if (t >= 0) ts[t] = ms_t; }
        }
    }
    CHECK(fpcr_ok);
    uint32_t max_ulp = 0, bad = 0; double max_abs = 0.0;
    for (uint64_t i = 0; i < count * 4u; ++i) {
        if (f32_bad(os[i]) || f32_bad(of[i])) bad++;
        uint32_t u = f32_ulp(os[i], of[i]); if (u > max_ulp) max_ulp = u;
        double e = (double)f32_abs(os[i] - of[i]); if (e > max_abs) max_abs = e;
    }
    for (int i = 0; i < 11; ++i) {
        if (f32_bad(as[i]) || f32_bad(af[i])) bad++;
        uint32_t u = f32_ulp(as[i], af[i]); if (u > max_ulp) max_ulp = u;
        double e = (double)f32_abs(as[i] - af[i]); if (e > max_abs) max_abs = e;
    }
    CHECK(bad == 0u && max_abs < 1e-3);

    uint64_t eb = 0, ea = 0; uint32_t ex_ulp = 0;
    CHECK(call_aot4(aot_module_sym(ms, "fp_exact_mat_aabb_kernel", NULL), (uintptr_t)&ps, 0, 0, 0, NULL, NULL) == count);
    CHECK(call_aot4(aot_module_sym(mf, "fp_exact_mat_aabb_kernel", NULL), (uintptr_t)&pf, 0, 0, 0, &eb, &ea) == count && eb == ea);
    for (uint64_t i = 0; i < count * 4u; ++i) {
        CHECK(!f32_bad(os[i]) && !f32_bad(of[i]));
        uint32_t u = f32_ulp(os[i], of[i]); if (u > ex_ulp) ex_ulp = u;
    }
    for (int i = 0; i < 10; ++i) { uint32_t u = f32_ulp(as[i], af[i]); if (u > ex_ulp) ex_ulp = u; }
    CHECK(ex_ulp == 0u);

    *out = (struct fp_bench_metrics){
        .strict_ms = median5(ts), .fast_ms = median5(tf), .max_abs_err = max_abs,
        .strict_code_bytes = ssz, .fast_code_bytes = fsz, .max_ulp = max_ulp,
        .exact_normal_max_ulp = ex_ulp, .nan_inf_count = bad,
        .fpcr_restored_ok = fpcr_ok, .fpcr_before = fb, .fpcr_after = fa,
    };
    out->speedup = out->strict_ms / out->fast_ms;
    free(of); free(os); free(wt); free(vin);
}

static void pick_two_fast_cpus(const aotx_cpu_topology_t *t, uint32_t *c0, uint32_t *c1) {
    int b0 = -1, b1 = -1; uint32_t s0 = 0, s1 = 0;
    for (uint32_t i = 0; i <= t->max_cpu_id && i < AOTX_MAX_CPUS; ++i) {
        if (!(t->online_mask & (1ULL << i))) continue;
        uint32_t sc = t->cpu_capacity[i] ? t->cpu_capacity[i] : t->cpu_max_freq_khz[i];
        if (b0 < 0 || sc > s0) { b1 = b0; s1 = s0; b0 = (int)i; s0 = sc; }
        else if (b1 < 0 || sc > s1) { b1 = (int)i; s1 = sc; }
    }
    CHECK(b0 >= 0 && b1 >= 0 && b0 != b1);
    *c0 = (uint32_t)b0; *c1 = (uint32_t)b1;
}
#endif

int main(int argc, char **argv) {
    CHECK(argc >= 6 && (!strcmp(argv[1], "--host") || !strcmp(argv[1], "--live")));
    bool live = !strcmp(argv[1], "--live");
#if defined(__aarch64__)
    if (live) CHECK(argc == 11);
#else
    CHECK(!live);
#endif

    aotx_hwcap_info_t hw; aotx_hwcap_query(&hw);
    size_t host_ps = aotx_host_page_size();

    aotx_cpu_topology_t topo;
    CHECK(aotx_topology_detect(&topo) == 0 && topo.online_count >= 1u &&
          topo.tier_count >= 1u && topo.tier_count <= 3u && topo.online_mask != 0ULL);
    cpu_set_t orig_set; CHECK(sched_getaffinity(0, sizeof(orig_set), &orig_set) == 0);
    uint64_t exp_m = aotx_topology_mask_for_role(&topo, AOTX_ROLE_MAIN_GAME);
    uint64_t exp_b = aotx_topology_mask_for_role(&topo, AOTX_ROLE_BG_PGO);
    uint64_t app_m = 0, app_b = 0;
    CHECK(aotx_pin_thread_role(&topo, AOTX_ROLE_MAIN_GAME, &app_m) == 0);
    uint64_t act_m = get_affinity_mask64(); CHECK(act_m && !(act_m & ~exp_m));
    CHECK(aotx_pin_thread_role(&topo, AOTX_ROLE_BG_PGO, &app_b) == 0);
    uint64_t act_b = get_affinity_mask64(); CHECK(act_b && !(act_b & ~exp_b));
    CHECK(sched_setaffinity(0, sizeof(orig_set), &orig_set) == 0);

    aotx_adpf_t adpf; int32_t self_tid = (int32_t)syscall(SYS_gettid);
    CHECK(aotx_adpf_init(&adpf, 16666667LL, &self_tid, 1u) == 0);
    if (adpf.session_active) {
        (void)aotx_adpf_update_target(&adpf, 8333333LL);
        (void)aotx_adpf_report_actual(&adpf, 6500000LL);
        (void)aotx_adpf_report_actual(&adpf, 6200000LL);
    }
    bool ad_dl = adpf.dlopen_ok, ad_sy = adpf.symbols_ok, ad_av = adpf.adpf_available, ad_ac = adpf.session_active;
    uint64_t ad_rep = adpf.reports_sent;
    char ad_diag[384]; aotx_maps_json_escape(ad_diag, sizeof(ad_diag), adpf.diag);
    aotx_adpf_close(&adpf);

    bool hwcap_mismatch_ok = test_hwcap_mismatch_fallback(argv[2], argv[3], argv[4], live ? argv[6] : argv[5], &hw);
    bool page16k_ok = test_page16k_compat(host_ps);

#if defined(__aarch64__)
    uint32_t cpu0 = 0, cpu1 = 0;
    struct tso_suite_result tso_bar, tso_lrc;
    struct litmus_hist tso_off_mp = {0};
    struct tso_bench_metrics tso_bm = {0};
    struct fp_bench_metrics fp_bm = {0};
    if (live) {
        pick_two_fast_cpus(&topo, &cpu0, &cpu1);
        struct aot_module m_off, m_bar, m_lrc, m_fps, m_fpf;
        aot_module_load(&m_off, argv[4], argv[5], &hw);
        aot_module_load(&m_bar, argv[4], argv[6], &hw);
        aot_module_load(&m_lrc, argv[4], argv[7], &hw);
        CHECK((m_lrc.feature_flags & 0x04u) != 0u);
        uint8_t *tmp_s = NULL; CHECK(!posix_memalign((void **)&tmp_s, 64u, LITMUS_BATCH * 128u));
        run_litmus_pair(cpu0, cpu1, aot_module_sym(&m_off, "mp_writer_batch", NULL),
                        aot_module_sym(&m_off, "mp_reader_batch", NULL), tmp_s, 128u, NULL, NULL, 0, 1, 1u, &tso_off_mp);
        free(tmp_s);
        run_tso_suite(&m_bar, cpu0, cpu1, true, &tso_bar);
        run_tso_suite(&m_lrc, cpu0, cpu1, true, &tso_lrc);
        run_tso_paired_bench(&m_bar, &m_lrc, cpu0, &tso_bm);
        aot_module_unload(&m_off); aot_module_unload(&m_bar); aot_module_unload(&m_lrc);

        aot_module_load(&m_fps, argv[8], argv[9], &hw);
        aot_module_load(&m_fpf, argv[8], argv[10], &hw);
        run_fp_paired_bench(&m_fps, &m_fpf, cpu0, &fp_bm);
        aot_module_unload(&m_fps); aot_module_unload(&m_fpf);
        CHECK(sched_setaffinity(0, sizeof(orig_set), &orig_set) == 0);
    }
#endif

    struct aotx_wx_scan scan;
    CHECK(aotx_scan_maps_path("/proc/self/maps", is_own_map, NULL, NULL, &scan));
    CHECK(scan.maps_read_ok && !scan.aotx_wx_count && !scan.total_wx_count);

    printf("{\"runner\":\"w7_1_runner\",\"mode\":\"%s\",\"host_page_size\":%zu,"
           "\"hwcap\":\"0x%016" PRIx64 "\",\"hwcap2\":\"0x%016" PRIx64 "\",\"hwcap_from_auxval\":%s,"
           "\"hwcap_features\":{\"fp\":%s,\"asimd\":%s,\"atomics\":%s,\"lrcpc\":%s,\"ilrcpc\":%s,\"flagm\":%s,\"flagm2\":%s},"
           "\"topology\":{\"online_count\":%u,\"tier_count\":%u,\"max_cpu_id\":%u,\"sysfs_used\":%s,"
           "\"online_mask\":\"0x%" PRIx64 "\",\"prime_mask\":\"0x%" PRIx64 "\",\"perf_mask\":\"0x%" PRIx64 "\","
           "\"eff_mask\":\"0x%" PRIx64 "\",\"pin_main_game_mask\":\"0x%" PRIx64 "\",\"pin_bg_pgo_mask\":\"0x%" PRIx64 "\",\"cpus\":[",
           argv[1], host_ps, hw.hwcap, hw.hwcap2, hw.from_auxval ? "true" : "false",
           (hw.hwcap & AOTX_HWCAP_FP) ? "true" : "false", (hw.hwcap & AOTX_HWCAP_ASIMD) ? "true" : "false",
           (hw.hwcap & AOTX_HWCAP_ATOMICS) ? "true" : "false", (hw.hwcap & AOTX_HWCAP_LRCPC) ? "true" : "false",
           (hw.hwcap & AOTX_HWCAP_ILRCPC) ? "true" : "false", (hw.hwcap & AOTX_HWCAP_FLAGM) ? "true" : "false",
           (hw.hwcap2 & AOTX_HWCAP2_FLAGM2) ? "true" : "false",
           topo.online_count, topo.tier_count, topo.max_cpu_id, topo.sysfs_used ? "true" : "false",
           topo.online_mask, topo.prime_mask, topo.perf_mask, topo.eff_mask, act_m, act_b);
    bool first = true;
    for (uint32_t i = 0; i <= topo.max_cpu_id && i < AOTX_MAX_CPUS; ++i) {
        if (!(topo.online_mask & (1ULL << i))) continue;
        printf("%s{\"id\":%u,\"capacity\":%u,\"max_freq_khz\":%u,\"package_id\":%d}",
               first ? "" : ",", i, topo.cpu_capacity[i], topo.cpu_max_freq_khz[i], topo.cpu_package_id[i]);
        first = false;
    }
    printf("]},\"adpf\":{\"dlopen_ok\":%s,\"symbols_ok\":%s,\"adpf_available\":%s,\"session_active\":%s,"
           "\"reports_sent\":%" PRIu64 ",\"diag\":\"%s\"},"
           "\"w7_1_hwcap_mismatch_fallback_ok\":%s,\"w7_1_page16k_compat_ok\":%s",
           ad_dl ? "true" : "false", ad_sy ? "true" : "false", ad_av ? "true" : "false",
           ad_ac ? "true" : "false", ad_rep, ad_diag,
           hwcap_mismatch_ok ? "true" : "false", page16k_ok ? "true" : "false");
#if defined(__aarch64__)
    if (live) {
        printf(",\"tso_litmus\":{\"cpu0\":%u,\"cpu1\":%u,\"iters_per_test\":%u,\"off_mp_violations_info\":%" PRIu64 ","
               "\"barrier\":{\"mp_violations\":%" PRIu64 ",\"lb_violations\":%" PRIu64 ",\"corr_violations\":%" PRIu64 ","
               "\"sb_nofence_00\":%" PRIu64 ",\"sb_mfence_00\":%" PRIu64 ",\"sb_xchg_00\":%" PRIu64 "},"
               "\"lrcpc2\":{\"mp_violations\":%" PRIu64 ",\"lb_violations\":%" PRIu64 ",\"corr_violations\":%" PRIu64 ","
               "\"sb_nofence_00\":%" PRIu64 ",\"sb_mfence_00\":%" PRIu64 ",\"sb_xchg_00\":%" PRIu64 "}},"
               "\"tso_bench\":{\"runs\":5,\"ops_per_run\":20000000,\"checksum\":\"0x%" PRIx64 "\","
               "\"barrier_ms\":%.3f,\"barrier_mops\":%.2f,\"barrier_ns_op\":%.3f,\"barrier_code_bytes\":%u,"
               "\"lrcpc2_ms\":%.3f,\"lrcpc2_mops\":%.2f,\"lrcpc2_ns_op\":%.3f,\"lrcpc2_code_bytes\":%u,\"speedup\":%.3f},"
               "\"fp_bench\":{\"runs\":5,\"vertices_per_run\":409600,\"strict_ms\":%.3f,\"fast_ms\":%.3f,\"speedup\":%.3f,"
               "\"strict_code_bytes\":%u,\"fast_code_bytes\":%u,\"max_ulp\":%u,\"exact_normal_max_ulp\":%u,"
               "\"max_abs_err\":%.8f,\"nan_inf_count\":%u},\"w7_1_fast_fp_fpcr_restored_ok\":%s,"
               "\"fpcr_before\":\"0x%" PRIx64 "\",\"fpcr_after\":\"0x%" PRIx64 "\"",
               cpu0, cpu1, LITMUS_ITERS, tso_off_mp.violations,
               tso_bar.mp.violations, tso_bar.lb.violations, tso_bar.corr.violations,
               tso_bar.sb_nofence.c00, tso_bar.sb_mfence.c00, tso_bar.sb_xchg.c00,
               tso_lrc.mp.violations, tso_lrc.lb.violations, tso_lrc.corr.violations,
               tso_lrc.sb_nofence.c00, tso_lrc.sb_mfence.c00, tso_lrc.sb_xchg.c00,
               tso_bm.checksum, tso_bm.barrier_ms, tso_bm.barrier_mops, tso_bm.barrier_ns_op, tso_bm.barrier_code_bytes,
               tso_bm.lrcpc2_ms, tso_bm.lrcpc2_mops, tso_bm.lrcpc2_ns_op, tso_bm.lrcpc2_code_bytes, tso_bm.speedup,
               fp_bm.strict_ms, fp_bm.fast_ms, fp_bm.speedup, fp_bm.strict_code_bytes, fp_bm.fast_code_bytes,
               fp_bm.max_ulp, fp_bm.exact_normal_max_ulp, fp_bm.max_abs_err, fp_bm.nan_inf_count,
               fp_bm.fpcr_restored_ok ? "true" : "false", fp_bm.fpcr_before, fp_bm.fpcr_after);
    }
#endif
    printf(",\"maps_scan_ok\":true,\"aotx_wx_count\":%u,\"total_wx_count\":%u}\n",
           scan.aotx_wx_count, scan.total_wx_count);
    return 0;
}
