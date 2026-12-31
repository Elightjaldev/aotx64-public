/* W5-1 RMX5051 live runner: loads d3d11_probe.aot (v1.1 compact map) +
 * d3d11_probe.exe, routes DXGI/D3D11 COM vtable calls to native Vulkan +
 * AHardwareBuffer zero-copy, verifies rendered 256x256 RGBA8 GPU pixels,
 * measures frame time & COM call overhead, and audits W^X /proc/self/maps. */
#define _POSIX_C_SOURCE 200809L
#include "rt_abi.h"
#include "rt_memfd.h"
#include "w5_1_dxgi_d3d11.h"
#include "w5_1_shaders_spv.h"
#include "w5_maps.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define CHECK(x)                                                               \
    do {                                                                       \
        if (!(x)) {                                                            \
            fprintf(stderr, "w5_1:%d: %s (errno=%d)\n", __LINE__, #x, errno);  \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

typedef struct {
    uint64_t va;
    const void *pc;
} L1Slot;
_Static_assert(sizeof(L1Slot) == 16, "L1Slot size");

/* Shared probe telemetry struct exported by d3d11_probe.exe. */
struct w5_1_guest_telemetry {
    uint32_t magic;
    uint32_t com_qi_addref_release_ok;
    uint32_t com_zero_copy_map_ok;
    uint32_t com_callee_saved_ok;
    uint32_t com_float_lod_ok;
    uint32_t present_frames_called;
    uint64_t mapped_ptr_seen;
    uint64_t bench_calls;
    uint64_t bench_elapsed_ns;
};

struct win64_peb {
    uint8_t reserved0[0x10];
    uint64_t image_base_address;
    uint8_t reserved1[0x100];
};

struct win64_teb {
    uint64_t exception_list;
    uint64_t stack_base;
    uint64_t stack_limit;
    uint64_t sub_system_tib;
    uint64_t fiber_data;
    uint64_t arbitrary_user;
    uint64_t self;
    uint8_t pad38[0x20];
    uint64_t tls_array_ptr;
    uint64_t peb_ptr;
    uint32_t last_error_value;
    uint8_t pad6c[0x1480 - 0x6c];
    uint64_t tls_slots[64];
    uint8_t tail[0x180];
};

struct w5_1_thread_entry {
    struct aotx_thread_context ctx;
    uintptr_t root_fp;
    struct aotx_w5_1_dxgi_runtime *rt, *probe_rt;
    unsigned slow_calls;
};
_Static_assert(sizeof(struct aotx_thread_context) == 0x340, "ThreadContext frozen");
_Static_assert(offsetof(struct w5_1_thread_entry, root_fp) == 0x340, "native root slot");
_Static_assert(offsetof(struct w5_1_thread_entry, rt) == 0x348, "native rt slot");
#if defined(__aarch64__)
extern void aotx_w5_1_deopt_trampoline(void);
extern void aotx_w5_1_enter_aot(struct w5_1_thread_entry *thread,
                                const void *pc);
extern void aotx_w5_1_dispatch_slow_trampoline(void);
extern void aotx_w5_1_call_thunk(void);
extern void aotx_w5_1_call_thunk_addref(void);
extern void aotx_w5_1_call_thunk_release(void);
#else
void aotx_w5_1_clobber_aapcs64_volatile(void) {}
#endif

static uint64_t g_image_size;
static uint8_t *g_guest_image;
static uint8_t *g_aot_rx;
static size_t g_aot_rx_len;
static _Alignas(16) uint8_t g_host_stack[131072];
static _Alignas(16) uint8_t g_guest_stack[131072];
#if defined(__aarch64__)
static _Alignas(16) L1Slot g_l1[1024];
static L1Slot *g_fn_by_va;
static size_t g_fn_count;
static uint64_t g_image_base, g_entry_va;
static uint32_t g_aot_feature_flags;
static struct w5_1_thread_entry g_thread;
static _Alignas(64) struct win64_teb g_teb;
static _Alignas(64) struct win64_peb g_peb;
static struct aotx_w5_1_dxgi_runtime g_rt;
static uint32_t g_stage1_calls, g_fault_reason, g_bound_iat_count;
static uint64_t g_fault_rip;
#endif

#if defined(__aarch64__)
static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)le16(p) | ((uint32_t)le16(p + 2) << 16);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static uint32_t header_crc32c(const uint8_t *p) {
    uint32_t crc = ~0u;
    for (size_t i = 0; i < 256; i++) {
        if (i < 0xa0 || i >= 0xa4)
            crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static int cmp_slot(const void *a, const void *b) {
    const L1Slot *x = a, *y = b;
    return (x->va > y->va) - (x->va < y->va);
}

static const L1Slot *find_code(uint64_t va) {
    L1Slot key = {va, NULL};
    return (const L1Slot *)bsearch(&key, g_fn_by_va, g_fn_count, sizeof(L1Slot),
                                   cmp_slot);
}

const void *aotx_w5_1_lookup(struct aotx_thread_context *c, uint64_t va) {
    (void)c;
    uint32_t id = aotx_w5_1_va_to_thunk_id(va);
    if (id >= AOTX_W5_1_COM_THUNK_BASE + 0x100u &&
        id <= AOTX_W5_1_COM_THUNK_BASE + 0x0FFFu) {
        uint8_t slot = (uint8_t)(id & 0xFFu);
        const void *pc = (slot == 1u) ? (const void *)aotx_w5_1_call_thunk_addref
                       : (slot == 2u) ? (const void *)aotx_w5_1_call_thunk_release
                                      : (const void *)aotx_w5_1_call_thunk;
        g_l1[va & 1023u] = (L1Slot){va, pc};
        return pc;
    }
    if (id >= 1u && id <= 23u) {
        g_l1[va & 1023u] = (L1Slot){va, (const void *)aotx_w5_1_call_thunk};
        return (const void *)aotx_w5_1_call_thunk;
    }
    const L1Slot *hit = find_code(va);
    if (!hit)
        return NULL;
    g_l1[va & 1023u] = *hit;
    return hit->pc;
}

int aotx_w5_1_host_dispatch(struct aotx_thread_context *c, uint64_t thunk_va,
                            struct aotx_w5_1_thunk_frame *f) {
    struct w5_1_thread_entry *e = (void *)c;
    if (e->probe_rt) {
        ++e->slow_calls;
        return aotx_w5_1_thunk_dispatch(e->probe_rt, thunk_va, f);
    }
    return aotx_w5_1_thunk_dispatch(&g_rt, thunk_va, f);
}

static void stage1_deopt_handler(struct aotx_thread_context *c, uint64_t rip,
                                 uint32_t reason) {
    (void)c;
    g_fault_rip = rip;
    g_fault_reason = reason;
    g_stage1_calls++;
}

static int open_file(const char *path, uint64_t *sz_out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
          st.st_size >= 256);
    *sz_out = (uint64_t)st.st_size;
    return fd;
}

static void load_aot(const char *path) {
    uint64_t sz = 0;
    int fd = open_file(path, &sz);
    uint8_t h[256];
    CHECK(pread(fd, h, sizeof(h), 0) == (ssize_t)sizeof(h));
    CHECK(memcmp(h, "AOTX64\0\1", 8) == 0 &&
          le32(h + 8) == AOTX_ABI_VERSION &&
          header_crc32c(h) == le32(h + 0xa0));
    g_aot_feature_flags = le32(h + 0x0c);
    /* Accept v1.0 and v1.1 compact map (bit 3 PAGE16K_SAFE required, bits 0..4 allowed). */
    CHECK((g_aot_feature_flags & ~0x1Fu) == 0u &&
          (g_aot_feature_flags & 0x08u) != 0u);
    g_image_base = le64(h + 0x30);
    g_image_size = le64(h + 0x38);
    uint64_t off = le64(h + 0x40), len = le64(h + 0x48), dir = le64(h + 0x50);
    g_fn_count = le32(h + 0x58);
    CHECK(off && len && (off % 16384u) == 0 && (len % 16384u) == 0 &&
          off <= sz && len <= sz - off);
    CHECK(g_fn_count && g_fn_count <= 65536u && dir >= 256u && dir <= sz &&
          g_fn_count <= (sz - dir) / 32u);

    g_aot_rx_len = (size_t)len;
    g_aot_rx = (uint8_t *)mmap(NULL, g_aot_rx_len, PROT_READ | PROT_EXEC,
                               MAP_PRIVATE, fd, (off_t)off);
    CHECK(g_aot_rx != MAP_FAILED);

    g_fn_by_va = (L1Slot *)calloc(g_fn_count, sizeof(L1Slot));
    CHECK(g_fn_by_va != NULL);
    for (size_t i = 0; i < g_fn_count; i++) {
        uint8_t row[32];
        CHECK(pread(fd, row, sizeof(row), (off_t)(dir + 32u * i)) ==
              (ssize_t)sizeof(row));
        uint64_t start = le32(row + 0), bytes = le32(row + 4),
                 rva = le32(row + 8), span = le32(row + 12);
        CHECK((start % 4u) == 0 && bytes && (bytes % 4u) == 0 &&
              start + bytes <= len);
        CHECK(span && rva + span <= g_image_size);
        g_fn_by_va[i] = (L1Slot){g_image_base + rva, g_aot_rx + start};
    }
    CHECK(close(fd) == 0);
    qsort(g_fn_by_va, g_fn_count, sizeof(L1Slot), cmp_slot);
    for (size_t i = 1; i < g_fn_count; i++)
        CHECK(g_fn_by_va[i - 1].va < g_fn_by_va[i].va);
    for (size_t i = 0; i < 1024; i++)
        g_l1[i].va = i ^ 1u;
}

static void bind_pe_imports(uint8_t *img) {
    uint32_t nt = le32(img + 60);
    uint32_t imp_rva = le32(img + nt + 0x90);
    uint32_t imp_sz = le32(img + nt + 0x94);
    if (!imp_rva || imp_sz < 20u || (uint64_t)imp_rva + 20u > g_image_size)
        return;
    for (uint32_t off = imp_rva; off + 20u <= g_image_size; off += 20u) {
        uint32_t orig_thunk = le32(img + off + 0);
        uint32_t name_rva = le32(img + off + 12);
        uint32_t first_thunk = le32(img + off + 16);
        if (!orig_thunk && !name_rva && !first_thunk)
            break;
        CHECK(name_rva < g_image_size && first_thunk < g_image_size);
        const char *dll = (const char *)(img + name_rva);
        uint32_t lookup = orig_thunk ? orig_thunk : first_thunk;
        for (uint32_t idx = 0;
             (uint64_t)lookup + 8ULL * idx + 8ULL <= g_image_size &&
             (uint64_t)first_thunk + 8ULL * idx + 8ULL <= g_image_size;
             idx++) {
            uint64_t val = le64(img + lookup + 8ULL * idx);
            if (!val)
                break;
            uint64_t bound = 0;
            if (!(val & (1ULL << 63))) {
                uint32_t hn = (uint32_t)val;
                if (hn + 2u < g_image_size) {
                    const char *sym = (const char *)(img + hn + 2u);
                    uint32_t tid = aotx_w5_1_lookup_import_thunk(dll, sym);
                    if (tid) {
                        bound = aotx_w5_1_thunk_id_to_va(tid);
                        g_bound_iat_count++;
                    }
                }
            }
            memcpy(img + first_thunk + 8ULL * idx, &bound, 8);
        }
    }
}

static uint64_t find_guest_export(const char *sym_name) {
    uint32_t nt = le32(g_guest_image + 60);
    uint32_t exp_rva = le32(g_guest_image + nt + 0x88);
    uint32_t exp_sz = le32(g_guest_image + nt + 0x8c);
    if (!exp_rva || exp_sz < 40u || (uint64_t)exp_rva + exp_sz > g_image_size)
        return 0;
    const uint8_t *exp = g_guest_image + exp_rva;
    uint32_t num_funcs = le32(exp + 20);
    uint32_t num_names = le32(exp + 24);
    uint32_t funcs_rva = le32(exp + 28);
    uint32_t names_rva = le32(exp + 32);
    uint32_t ords_rva = le32(exp + 36);
    for (uint32_t i = 0; i < num_names; i++) {
        uint32_t nrva = le32(g_guest_image + names_rva + 4u * i);
        if (nrva < g_image_size &&
            strcmp((const char *)(g_guest_image + nrva), sym_name) == 0) {
            uint16_t oi = le16(g_guest_image + ords_rva + 2u * i);
            if (oi < num_funcs) {
                uint32_t frva = le32(g_guest_image + funcs_rva + 4u * oi);
                return g_image_base + frva;
            }
        }
    }
    return 0;
}

static void load_pe_image(const char *path) {
    uint64_t sz = 0;
    int fd = open_file(path, &sz);
    const uint8_t *p = (const uint8_t *)mmap(NULL, (size_t)sz, PROT_READ,
                                             MAP_PRIVATE, fd, 0);
    CHECK(p != MAP_FAILED && close(fd) == 0 && memcmp(p, "MZ", 2) == 0);
    uint32_t nt = le32(p + 60);
    CHECK(nt + 0x108u <= sz && memcmp(p + nt, "PE\0\0", 4) == 0);
    CHECK(le64(p + nt + 48) == g_image_base &&
          le32(p + nt + 80) == g_image_size);
    g_entry_va = g_image_base + le32(p + nt + 40);
    uint32_t hdr_sz = le32(p + nt + 84);
    uint32_t tbl = nt + 24u + le16(p + nt + 20), nsec = le16(p + nt + 6);

    g_guest_image = (uint8_t *)mmap(
        (void *)(uintptr_t)g_image_base, (size_t)g_image_size,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    CHECK(g_guest_image == (void *)(uintptr_t)g_image_base);
    memcpy(g_guest_image, p, hdr_sz);
    for (uint32_t i = 0; i < nsec; i++) {
        const uint8_t *s = p + tbl + 40u * i;
        uint32_t va = le32(s + 12), rlen = le32(s + 16), raw = le32(s + 20);
        if (rlen) {
            CHECK((uint64_t)raw + rlen <= sz &&
                  (uint64_t)va + rlen <= g_image_size);
            memcpy(g_guest_image + va, p + raw, rlen);
        }
    }
    CHECK(munmap((void *)p, (size_t)sz) == 0);
    bind_pe_imports(g_guest_image);
}
#endif

/* Honest fail-closed W^X audit of /proc/self/maps (W5-F6). */
struct rwx_audit {
    int maps_read_ok;
    int aotx_rwxp_count;
    int aotx_wx_count;
    int total_rwxp_count;
    int total_rwxs_count;
    int total_wx_count;
    char diag[768];
};

static int ranges_overlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return (a0 < b1 && b0 < a1);
}

static bool w5_1_owns_mapping(uint64_t lo, uint64_t hi, const char perms[5],
                              const char *line, void *user) {
    (void)perms;
    int is_pre_vulkan = *(const int *)user;
    uint64_t rx0 = (uint64_t)(uintptr_t)g_aot_rx, rx1 = rx0 + g_aot_rx_len;
    uint64_t pe0 = (uint64_t)(uintptr_t)g_guest_image, pe1 = pe0 + g_image_size;
    uint64_t gs0 = (uint64_t)(uintptr_t)g_guest_stack, gs1 = gs0 + sizeof(g_guest_stack);
    uint64_t hs0 = (uint64_t)(uintptr_t)g_host_stack, hs1 = hs0 + sizeof(g_host_stack);
    return is_pre_vulkan ||
           (g_aot_rx_len && ranges_overlap(lo, hi, rx0, rx1)) ||
           (g_image_size && ranges_overlap(lo, hi, pe0, pe1)) ||
           ranges_overlap(lo, hi, gs0, gs1) ||
           ranges_overlap(lo, hi, hs0, hs1) ||
           strstr(line, "aotx") != NULL || strstr(line, "w5_1") != NULL ||
           strstr(line, "d3d11_probe") != NULL || strstr(line, "[stack]") != NULL;
}

static void fail_closed_audit(struct rwx_audit *out) {
    *out = (struct rwx_audit){
        .maps_read_ok = 0, .aotx_rwxp_count = -1, .aotx_wx_count = -1,
        .total_rwxp_count = -1, .total_rwxs_count = -1, .total_wx_count = -1,
    };
}

static int apply_scan_result(bool ok, const struct aotx_wx_scan *scan, struct rwx_audit *out) {
    if (!ok || !scan->maps_read_ok) {
        fail_closed_audit(out);
        return 0;
    }
    *out = (struct rwx_audit){
        .maps_read_ok = 1,
        .aotx_rwxp_count = (int)scan->aotx_rwxp_count,
        .aotx_wx_count = (int)scan->aotx_wx_count,
        .total_rwxp_count = (int)scan->total_rwxp_count,
        .total_rwxs_count = (int)scan->total_rwxs_count,
        .total_wx_count = (int)scan->total_wx_count,
    };
    memcpy(out->diag, scan->diag, sizeof(out->diag));
    return 1;
}

static int audit_rwx_maps_path(const char *path, struct rwx_audit *out, int is_pre_vulkan) {
    struct aotx_wx_scan scan;
    bool ok = aotx_scan_maps_path(path, w5_1_owns_mapping, NULL, &is_pre_vulkan, &scan);
    return apply_scan_result(ok, &scan, out);
}

static int audit_rwx_maps_text(const char *text, struct rwx_audit *out, int is_pre_vulkan) {
    int pfd[2];
    if (pipe(pfd) != 0) { fail_closed_audit(out); return 0; }
    size_t len = strlen(text);
    ssize_t wr = len ? write(pfd[1], text, len) : 0;
    close(pfd[1]);
    FILE *f = fdopen(pfd[0], "r");
    if (!f) { close(pfd[0]); fail_closed_audit(out); return 0; }
    struct aotx_wx_scan scan;
    bool ok = (wr == (ssize_t)len) &&
              aotx_scan_maps_stream(f, w5_1_owns_mapping, NULL, &is_pre_vulkan, &scan);
    fclose(f);
    return apply_scan_result(ok, &scan, out);
}

static int f6_maps_fail_closed_probe(void) {
    struct rwx_audit a;
    if (audit_rwx_maps_path("/proc/self/nonexistent_w5_f6_maps", &a, 0) ||
        a.maps_read_ok || a.aotx_rwxp_count >= 0 || a.aotx_wx_count >= 0 || a.total_wx_count >= 0)
        return 0;
    if (audit_rwx_maps_path("/dev/null", &a, 0) || a.maps_read_ok || a.aotx_rwxp_count >= 0)
        return 0;
    if (audit_rwx_maps_text("", &a, 0) || a.maps_read_ok || a.total_wx_count >= 0)
        return 0;
    if (audit_rwx_maps_text("1000-2000 r-xp 00000000 00:00 0 /truncated_no_nl", &a, 0) ||
        a.maps_read_ok || a.total_wx_count >= 0)
        return 0;
    if (audit_rwx_maps_text("malformed_line\n", &a, 0) || a.maps_read_ok)
        return 0;
    static const char synthetic[] =
        "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
        "2000-3000 rwxp 00000000 00:00 0 /memfd:aotx-code\n"
        "3000-4000 rwxs 00000000 00:00 0 /memfd:aotx-shared\n"
        "4000-5000 -wxs 00000000 00:00 0 /data/local/tmp/w5_1_runner\n"
        "5000-6000 -wxp 00000000 00:00 0 /vendor/lib64/driver.so\n";
    if (!audit_rwx_maps_text(synthetic, &a, 0) || !a.maps_read_ok)
        return 0;
    return a.total_wx_count == 4 && a.total_rwxp_count == 1 && a.total_rwxs_count == 1 &&
           a.aotx_wx_count == 3 && a.aotx_rwxp_count == 1;
}

#if defined(__aarch64__)
static int channel_near(uint8_t got, uint8_t want, int tol) {
    int d = (int)got - (int)want;
    return d >= -tol && d <= tol;
}

/* Both deopts must be live at once. Each must return on its own native stack
 * and restore the previous root slot. No TLS runtime or guest stack is involved. */
static pthread_mutex_t deopt_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t deopt_ready = PTHREAD_COND_INITIALIZER;
static int deopt_arrivals;

static void concurrent_deopt(struct aotx_thread_context *ctx, uint64_t rip, uint32_t reason) {
    (void)rip; (void)reason;
    pthread_mutex_lock(&deopt_lock);
    if (++deopt_arrivals == 2) pthread_cond_broadcast(&deopt_ready);
    while (deopt_arrivals < 2) pthread_cond_wait(&deopt_ready, &deopt_lock);
    ctx->spill_gpr[0] = (uintptr_t)ctx;
    pthread_mutex_unlock(&deopt_lock);
}

static void *root_worker(void *arg) {
    struct w5_1_thread_entry entry = {0};
    _Alignas(16) uint8_t stack[32768];
    entry.root_fp = (uintptr_t)arg;
    entry.ctx.host_tramp_sp = (uintptr_t)(stack + sizeof(stack));
    entry.ctx.deopt_stage1_fn = (uintptr_t)concurrent_deopt;
    aotx_w5_1_enter_aot(&entry, aotx_w5_1_deopt_trampoline);
    return entry.root_fp == (uintptr_t)arg && entry.ctx.spill_gpr[0] == (uintptr_t)&entry.ctx
        ? arg : NULL;
}

static int concurrent_roots_ok(void) {
    pthread_t workers[2];
    for (int i = 0; i < 2; ++i)
        CHECK(!pthread_create(&workers[i], NULL, root_worker, &workers[i]));
    int ok = 1;
    for (int i = 0; i < 2; ++i) {
        void *result;
        CHECK(!pthread_join(workers[i], &result));
        ok &= result == &workers[i];
    }
    return ok;
}
#endif

/* Exercise the real dispatcher and Vulkan device independently of guest telemetry. */
struct negative_results {
    int unknown_hwnd_ok, invalid_handle_ok, double_map_ok, initial_map_failure_ok;
    int vb_stride_offset_vuid_ok, pipeline_rebuild_ok, notimpl_ok, forced_cleanup_ok, stack_overflow_ok;
    int w5_f4_context_bind_refcount_ok, w5_f5_viewport_vuid_ok;
    uint32_t forced_cleanup_count, pipeline_builds;
};

#if defined(__aarch64__)
static VkResult VKAPI_CALL reject_map(VkDevice d, VkDeviceMemory m, VkDeviceSize off,
                                     VkDeviceSize len, VkMemoryMapFlags flags, void **out) {
    (void)d; (void)m; (void)off; (void)len; (void)flags; (void)out;
    return VK_ERROR_MEMORY_MAP_FAILED;
}
#endif

static uint32_t probe_call(struct aotx_w5_1_dxgi_runtime *rt, uint64_t *stack,
                           uint32_t iface, uint32_t slot, uint64_t obj,
                           uint64_t arg2, uint64_t arg3, uint64_t arg4) {
    uint32_t id = iface ? AOTX_W5_1_COM_THUNK_BASE + (iface << 8) + slot : slot;
    struct aotx_w5_1_thunk_frame f = {0};
    f.gpr[1] = obj; f.gpr[2] = arg2; f.gpr[4] = (uintptr_t)stack;
    f.gpr[8] = arg3; f.gpr[9] = arg4;
    if (aotx_w5_1_thunk_dispatch(rt, aotx_w5_1_thunk_id_to_va(id), &f))
        return UINT32_MAX;
    return (uint32_t)f.gpr[0];
}

/* CLI has no real ANativeWindow. Inject only WSI callbacks to verify all
 * post-create failures, INHERIT-only caps and destruction on rebind. */
struct surface_probe { int fail_at, destroyed, swapchains, inherit; };
static VkResult VKAPI_CALL stub_surface(VkInstance instance, const VkAndroidSurfaceCreateInfoKHR *ci,
                                       const VkAllocationCallbacks *a, VkSurfaceKHR *out) {
    (void)instance; (void)a;
    *out = (VkSurfaceKHR)ci->window;
    return VK_SUCCESS;
}
static void VKAPI_CALL stub_destroy_surface(VkInstance instance, VkSurfaceKHR s,
                                           const VkAllocationCallbacks *a) {
    (void)instance; (void)a;
    ((struct surface_probe *)s)->destroyed++;
}
static VkResult VKAPI_CALL stub_support(VkPhysicalDevice d, uint32_t q, VkSurfaceKHR s,
                                       VkBool32 *out) {
    (void)d; (void)q;
    *out = ((struct surface_probe *)s)->fail_at != 1;
    return VK_SUCCESS;
}
static VkResult VKAPI_CALL stub_caps(VkPhysicalDevice d, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *out) {
    (void)d;
    out->currentExtent = (VkExtent2D){32,32};
    out->supportedCompositeAlpha = VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR;
    out->supportedUsageFlags = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
    return ((struct surface_probe *)s)->fail_at == 2 ? VK_ERROR_SURFACE_LOST_KHR : VK_SUCCESS;
}
static VkResult VKAPI_CALL stub_formats(VkPhysicalDevice d, VkSurfaceKHR s, uint32_t *count,
                                       VkSurfaceFormatKHR *out) {
    (void)d;
    int stage = ((struct surface_probe *)s)->fail_at;
    *count = stage == 3 ? 0 : 1;
    if (out && stage == 4) return VK_INCOMPLETE;
    if (out) out->format = VK_FORMAT_UNDEFINED;
    return VK_SUCCESS;
}
static VkResult VKAPI_CALL stub_swap(VkDevice d, const VkSwapchainCreateInfoKHR *ci,
                                    const VkAllocationCallbacks *a, VkSwapchainKHR *out) {
    (void)d; (void)a;
    struct surface_probe *p = (struct surface_probe *)ci->surface;
    if (p->fail_at == 5) return VK_ERROR_SURFACE_LOST_KHR;
    p->inherit = ci->compositeAlpha == VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR &&
                 ci->imageFormat == VK_FORMAT_B8G8R8A8_UNORM;
    *out = (VkSwapchainKHR)p;
    return VK_SUCCESS;
}
static void VKAPI_CALL stub_destroy_swap(VkDevice d, VkSwapchainKHR s, const VkAllocationCallbacks *a) {
    (void)d; (void)a;
    ((struct surface_probe *)s)->swapchains++;
}
static VkResult VKAPI_CALL stub_idle(VkDevice d) { (void)d; return VK_SUCCESS; }

static int surface_cleanup_probe(void) {
    struct surface_probe p = {0};
    struct aotx_w5_1_vk vk = {
        .p_CreateAndroidSurfaceKHR = stub_surface, .p_DestroySurfaceKHR = stub_destroy_surface,
        .p_GetPhysicalDeviceSurfaceSupportKHR = stub_support,
        .p_GetPhysicalDeviceSurfaceCapabilitiesKHR = stub_caps,
        .p_GetPhysicalDeviceSurfaceFormatsKHR = stub_formats,
        .p_CreateSwapchainKHR = stub_swap, .p_DestroySwapchainKHR = stub_destroy_swap,
        .p_DeviceWaitIdle = stub_idle, .color_format = VK_FORMAT_B8G8R8A8_UNORM,
    };
    struct ANativeWindow *test_window = (struct ANativeWindow *)&p;
    for (p.fail_at = 1; p.fail_at <= 5; ++p.fail_at)
        if (!aotx_w5_1_vk_bind_surface(&vk, test_window) || vk.surface || vk.swapchain ||
            p.destroyed != p.fail_at) return 0;
    struct aotx_w5_1_dxgi_runtime rt = {.vk = vk, .vk_ready = 1};
    struct dxgi_swap_chain_desc desc = {.output_window = 0x100000020ULL};
    uint64_t stack[16] = {[8] = (uintptr_t)&desc};
    rt.guest_stack_limit = (uintptr_t)stack;
    rt.guest_stack_base = (uintptr_t)(stack + 16);
    uint32_t create = W5_1_THUNK_D3D11_CREATE_DEV_AND_SC;
    return !aotx_w5_1_register_window(&rt, desc.output_window, test_window) &&
           !probe_call(&rt, stack, 0, create, 0, 0, 0, 0) && p.inherit &&
           !probe_call(&rt, stack, 0, create, 0, 0, 0, 0) &&
           !aotx_w5_1_vk_bind_surface(&rt.vk, NULL) && !rt.vk.surface && !rt.vk.swapchain &&
           !aotx_w5_1_register_window(&rt, desc.output_window, NULL) &&
           probe_call(&rt, stack, 0, create, 0, 0, 0, 0) == W5_1_E_INVALIDARG &&
           p.destroyed == 7 && p.swapchains == 2;
}

/* Never pass a negative probe to a real driver, even on a regression. */
static unsigned unexpected_pipeline_calls, unexpected_viewport_calls;
static VkResult VKAPI_CALL reject_pipeline(VkDevice d, VkPipelineCache c, uint32_t n,
    const VkGraphicsPipelineCreateInfo *ci, const VkAllocationCallbacks *a, VkPipeline *out) {
    (void)d; (void)c; (void)n; (void)ci; (void)a; (void)out;
    ++unexpected_pipeline_calls;
    return VK_ERROR_INITIALIZATION_FAILED;
}
#if defined(__aarch64__)
static unsigned unexpected_bind_vb_calls;
static void VKAPI_CALL reject_bind_vb(VkCommandBuffer cb, uint32_t first, uint32_t count,
    const VkBuffer *bufs, const VkDeviceSize *offs) {
    (void)cb; (void)first; (void)count; (void)bufs; (void)offs;
    ++unexpected_bind_vb_calls;
}
#endif
static void VKAPI_CALL reject_set_viewport(VkCommandBuffer cb, uint32_t first, uint32_t count,
    const VkViewport *vps) {
    (void)cb; (void)first; (void)count; (void)vps;
    ++unexpected_viewport_calls;
}

/* W5-F2 mock Vulkan callbacks for compound submit->timeout->waitidle failure. */
struct f2_mock {
    VkResult wait_fence_rc, dev_idle_rc;
    unsigned destroy_buf, free_mem, destroy_sh, destroy_dev, submit, wait_idle;
    uintptr_t next_buf, next_mem, next_sh;
};
static struct f2_mock *g_f2;
static VkResult VKAPI_CALL f2_create_buf(VkDevice d, const VkBufferCreateInfo *ci, const VkAllocationCallbacks *a, VkBuffer *o) {
    (void)d;(void)ci;(void)a; *o = (VkBuffer)(0x1000u + ++g_f2->next_buf); return VK_SUCCESS;
}
static void VKAPI_CALL f2_buf_req(VkDevice d, VkBuffer b, VkMemoryRequirements *r) {
    (void)d;(void)b; *r = (VkMemoryRequirements){.size = 64, .alignment = 16, .memoryTypeBits = 1};
}
static VkResult VKAPI_CALL f2_alloc_mem(VkDevice d, const VkMemoryAllocateInfo *ai, const VkAllocationCallbacks *a, VkDeviceMemory *o) {
    (void)d;(void)ai;(void)a; *o = (VkDeviceMemory)(0x2000u + ++g_f2->next_mem); return VK_SUCCESS;
}
static VkResult VKAPI_CALL f2_bind_buf(VkDevice d, VkBuffer b, VkDeviceMemory m, VkDeviceSize o) {
    (void)d;(void)b;(void)m;(void)o; return VK_SUCCESS;
}
static void VKAPI_CALL f2_destroy_buf(VkDevice d, VkBuffer b, const VkAllocationCallbacks *a) {
    (void)d;(void)b;(void)a; g_f2->destroy_buf++;
}
static void VKAPI_CALL f2_free_mem(VkDevice d, VkDeviceMemory m, const VkAllocationCallbacks *a) {
    (void)d;(void)m;(void)a; g_f2->free_mem++;
}
static void VKAPI_CALL f2_destroy_dev(VkDevice d, const VkAllocationCallbacks *a) {
    (void)d;(void)a; g_f2->destroy_dev++;
}
static VkResult VKAPI_CALL f2_create_sh(VkDevice d, const VkShaderModuleCreateInfo *ci, const VkAllocationCallbacks *a, VkShaderModule *o) {
    (void)d;(void)ci;(void)a; *o = (VkShaderModule)(0x3000u + ++g_f2->next_sh); return VK_SUCCESS;
}
static void VKAPI_CALL f2_destroy_sh(VkDevice d, VkShaderModule s, const VkAllocationCallbacks *a) {
    (void)d;(void)s;(void)a; g_f2->destroy_sh++;
}
static VkResult VKAPI_CALL f2_ok_fence(VkDevice d, uint32_t n, const VkFence *f) { (void)d;(void)n;(void)f; return VK_SUCCESS; }
static VkResult VKAPI_CALL f2_ok_rcb(VkCommandBuffer cb, VkCommandBufferResetFlags fl) { (void)cb;(void)fl; return VK_SUCCESS; }
static VkResult VKAPI_CALL f2_ok_bcb(VkCommandBuffer cb, const VkCommandBufferBeginInfo *bi) { (void)cb;(void)bi; return VK_SUCCESS; }
static VkResult VKAPI_CALL f2_ok_ecb(VkCommandBuffer cb) { (void)cb; return VK_SUCCESS; }
static void VKAPI_CALL f2_noop_brp(VkCommandBuffer cb, const VkRenderPassBeginInfo *bi, VkSubpassContents c) { (void)cb;(void)bi;(void)c; }
static void VKAPI_CALL f2_noop_erp(VkCommandBuffer cb) { (void)cb; }
static void VKAPI_CALL f2_noop_pipe(VkCommandBuffer cb, VkPipelineBindPoint bp, VkPipeline p) { (void)cb;(void)bp;(void)p; }
static void VKAPI_CALL f2_noop_vp(VkCommandBuffer cb, uint32_t f, uint32_t n, const VkViewport *vp) { (void)cb;(void)f;(void)n;(void)vp; }
static void VKAPI_CALL f2_noop_sc(VkCommandBuffer cb, uint32_t f, uint32_t n, const VkRect2D *sc) { (void)cb;(void)f;(void)n;(void)sc; }
static void VKAPI_CALL f2_noop_vb(VkCommandBuffer cb, uint32_t f, uint32_t n, const VkBuffer *b, const VkDeviceSize *o) { (void)cb;(void)f;(void)n;(void)b;(void)o; }
static void VKAPI_CALL f2_noop_draw(VkCommandBuffer cb, uint32_t vc, uint32_t ic, uint32_t fv, uint32_t fi) { (void)cb;(void)vc;(void)ic;(void)fv;(void)fi; }
static VkResult VKAPI_CALL f2_submit(VkQueue q, uint32_t n, const VkSubmitInfo *si, VkFence f) {
    (void)q;(void)n;(void)si;(void)f; g_f2->submit++; return VK_SUCCESS;
}
static VkResult VKAPI_CALL f2_wait_fences(VkDevice d, uint32_t n, const VkFence *f, VkBool32 all, uint64_t t) {
    (void)d;(void)n;(void)f;(void)all;(void)t; return g_f2->wait_fence_rc;
}
static VkResult VKAPI_CALL f2_dev_idle(VkDevice d) { (void)d; g_f2->wait_idle++; return g_f2->dev_idle_rc; }

static void init_mock_dxgi_rt(struct aotx_w5_1_dxgi_runtime *rt, uint64_t stack[16],
                              struct f2_mock *m) {
    g_f2 = m;
    aotx_w5_1_dxgi_init(rt, 0, (uintptr_t)stack, (uintptr_t)(stack + 16), NULL);
    rt->vk_ready = 1;
    rt->vk.device = (VkDevice)(uintptr_t)0x1;
    rt->vk.queue = (VkQueue)(uintptr_t)0x2;
    rt->vk.cmd_buf = (VkCommandBuffer)(uintptr_t)0x3;
    rt->vk.frame_fence = (VkFence)(uintptr_t)0x4;
    rt->vk.pipeline = (VkPipeline)(uintptr_t)0x5;
    rt->vk.width = rt->vk.height = 64;
    rt->vk.viewport = (struct aotx_w5_1_vk_viewport){0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    rt->vk.max_vertex_input_binding_stride = 2048;
    rt->vk.max_viewport_dims[0] = rt->vk.max_viewport_dims[1] = 4096;
    rt->vk.viewport_bounds_range[0] = -8192.0f;
    rt->vk.viewport_bounds_range[1] = 8192.0f;
    rt->vk.mem_props.memoryTypeCount = 1;
    rt->vk.mem_props.memoryTypes[0].propertyFlags =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    rt->vk.p_CreateBuffer = f2_create_buf;
    rt->vk.p_GetBufferMemoryRequirements = f2_buf_req;
    rt->vk.p_AllocateMemory = f2_alloc_mem;
    rt->vk.p_BindBufferMemory = f2_bind_buf;
    rt->vk.p_DestroyBuffer = f2_destroy_buf;
    rt->vk.p_FreeMemory = f2_free_mem;
    rt->vk.p_DestroyDevice = f2_destroy_dev;
    rt->vk.p_CreateShaderModule = f2_create_sh;
    rt->vk.p_DestroyShaderModule = f2_destroy_sh;
    rt->vk.p_ResetFences = f2_ok_fence;
    rt->vk.p_ResetCommandBuffer = f2_ok_rcb;
    rt->vk.p_BeginCommandBuffer = f2_ok_bcb;
    rt->vk.p_EndCommandBuffer = f2_ok_ecb;
    rt->vk.p_CmdBeginRenderPass = f2_noop_brp;
    rt->vk.p_CmdEndRenderPass = f2_noop_erp;
    rt->vk.p_CmdBindPipeline = f2_noop_pipe;
    rt->vk.p_CmdSetViewport = f2_noop_vp;
    rt->vk.p_CmdSetScissor = f2_noop_sc;
    rt->vk.p_CmdBindVertexBuffers = f2_noop_vb;
    rt->vk.p_CmdDraw = f2_noop_draw;
    rt->vk.p_QueueSubmit = f2_submit;
    rt->vk.p_WaitForFences = f2_wait_fences;
    rt->vk.p_DeviceWaitIdle = f2_dev_idle;
}

static int f2_run_compound_case(VkResult drain_rc) {
    struct f2_mock m = {.wait_fence_rc = VK_TIMEOUT, .dev_idle_rc = VK_ERROR_OUT_OF_HOST_MEMORY};
    struct aotx_w5_1_dxgi_runtime rt;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0, vb = 0, vs = 0, ps = 0;
    init_mock_dxgi_rt(&rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    if (probe_call(&rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0)) return 0;
    stack[5] = (uintptr_t)&vs;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 12, dev, (uintptr_t)W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV), 0)) return 0;
    stack[5] = (uintptr_t)&ps;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 15, dev, (uintptr_t)W5_1_FRAG_SPV, sizeof(W5_1_FRAG_SPV), 0)) return 0;
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 11, ctx, vs, 0, 0);
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 9, ctx, ps, 0, 0);
    rt.vk.active_vs_id = rt.vk.bound_vs_id;
    rt.vk.active_ps_id = rt.vk.bound_ps_id;
    rt.vk.active_stride = 20;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb)) return 0;
    uint32_t stride = 20, offset = 0;
    stack[5] = (uintptr_t)&stride; stack[6] = (uintptr_t)&offset;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 18, ctx, 0, 1, (uintptr_t)&vb)) return 0;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 13, ctx, 3, 0, 0)) return 0;
    /* 1. Present: submit OK, WaitForFences VK_TIMEOUT, DeviceWaitIdle non-terminal error. */
    if (probe_call(&rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 8, sc, 0, 0, 0) != W5_1_E_FAIL) return 0;
    if (!rt.vk.gpu_quiesce_unconfirmed || m.submit != 1) return 0;
    /* 2. Unbind + COM Release of VB: must defer vkDestroyBuffer/vkFreeMemory. */
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 18, ctx, 0, 0, 0);
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0);
    if (m.destroy_buf != 0 || m.free_mem != 0 || rt.vk.deferred_in_flight_destroys == 0 ||
        rt.vk.deferred_buf_count != 1) return 0;
    /* 3. Teardown while DeviceWaitIdle still fails non-terminally: must fail & NOT destroy. */
    if (aotx_w5_1_dxgi_destroy(&rt) == 0) return 0;
    if (m.destroy_buf != 0 || m.free_mem != 0 || m.destroy_dev != 0 || !rt.vk_ready) return 0;
    /* 4. Subsequent drain on VK_SUCCESS or terminal VK_ERROR_DEVICE_LOST: must clean up all. */
    m.dev_idle_rc = drain_rc;
    if (aotx_w5_1_dxgi_destroy(&rt) != 0) return 0;
    return m.destroy_buf == 1 && m.free_mem == 1 && m.destroy_sh == 2 && m.destroy_dev == 1 &&
           !rt.vk_ready && !rt.com_live_objects;
}

static int f2_compound_wait_fail_safe_probe(void) {
    if (!f2_run_compound_case(VK_SUCCESS) || !f2_run_compound_case(VK_ERROR_DEVICE_LOST))
        return 0;
    /* Immediate terminal VK_ERROR_DEVICE_LOST from WaitForFences permits immediate cleanup. */
    struct f2_mock m = {.wait_fence_rc = VK_ERROR_DEVICE_LOST, .dev_idle_rc = VK_ERROR_DEVICE_LOST};
    struct aotx_w5_1_dxgi_runtime rt;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0, vb = 0, vs = 0, ps = 0;
    init_mock_dxgi_rt(&rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    if (probe_call(&rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0)) return 0;
    stack[5] = (uintptr_t)&vs;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 12, dev, (uintptr_t)W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV), 0)) return 0;
    stack[5] = (uintptr_t)&ps;
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 15, dev, (uintptr_t)W5_1_FRAG_SPV, sizeof(W5_1_FRAG_SPV), 0)) return 0;
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 11, ctx, vs, 0, 0);
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 9, ctx, ps, 0, 0);
    rt.vk.active_vs_id = rt.vk.bound_vs_id; rt.vk.active_ps_id = rt.vk.bound_ps_id; rt.vk.active_stride = 20;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    if (probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb)) return 0;
    uint32_t stride = 20, offset = 0;
    stack[5] = (uintptr_t)&stride; stack[6] = (uintptr_t)&offset;
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 18, ctx, 0, 1, (uintptr_t)&vb);
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 13, ctx, 3, 0, 0);
    if (probe_call(&rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 8, sc, 0, 0, 0) != W5_1_E_FAIL) return 0;
    if (!rt.vk.device_lost || rt.vk.gpu_quiesce_unconfirmed) return 0;
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 18, ctx, 0, 0, 0);
    probe_call(&rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0);
    return m.destroy_buf == 1 && m.free_mem == 1 && !aotx_w5_1_dxgi_destroy(&rt) && m.destroy_dev == 1;
}

/* W5-3-N2: Verify deferred queue handles 48 (>32) buffers with 0 premature destroys,
 * deduplication, clean drain on VK_SUCCESS/VK_ERROR_DEVICE_LOST, and overflow safety
 * forbidding vkDestroyDevice (VUID-vkDestroyDevice-device-00378). */
static int w6_1_deferred_48_case(VkResult drain_rc) {
    struct f2_mock m = {.wait_fence_rc = VK_TIMEOUT, .dev_idle_rc = VK_ERROR_OUT_OF_HOST_MEMORY};
    struct aotx_w5_1_dxgi_runtime *rt = calloc(1, sizeof(*rt));
    if (!rt) return 0;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0, vb0 = 0, vs = 0, ps = 0;
    uint64_t bufs[48] = {0};
    init_mock_dxgi_rt(rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    int ok = !probe_call(rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0);
    stack[5] = (uintptr_t)&vs;
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 12, dev, (uintptr_t)W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV), 0);
    stack[5] = (uintptr_t)&ps;
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 15, dev, (uintptr_t)W5_1_FRAG_SPV, sizeof(W5_1_FRAG_SPV), 0);
    probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 11, ctx, vs, 0, 0);
    probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 9, ctx, ps, 0, 0);
    rt->vk.active_vs_id = rt->vk.bound_vs_id;
    rt->vk.active_ps_id = rt->vk.bound_ps_id;
    rt->vk.active_stride = 20;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb0);
    uint32_t stride = 20, offset = 0;
    stack[5] = (uintptr_t)&stride; stack[6] = (uintptr_t)&offset;
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 18, ctx, 0, 1, (uintptr_t)&vb0);
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 13, ctx, 3, 0, 0);
    for (uint32_t i = 0; ok && i < 48u; ++i)
        ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&bufs[i]) && bufs[i];
    /* Trigger gpu_quiesce_unconfirmed == 1 via WaitForFences timeout + non-terminal WaitIdle error. */
    ok &= probe_call(rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 8, sc, 0, 0, 0) == W5_1_E_FAIL;
    ok &= rt->vk.gpu_quiesce_unconfirmed == 1;
    /* Release all 48 (>32) buffers while unconfirmed. */
    for (uint32_t i = 0; ok && i < 48u; ++i)
        ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, bufs[i], 0, 0, 0) == 0u;
    ok &= m.destroy_buf == 0u && m.free_mem == 0u &&
          rt->vk.deferred_buf_count == 48u && rt->vk.deferred_overflow_count == 0u;
    /* Deduplication: pushing already-deferred buffer & shader handles must not duplicate. */
    if (ok) {
        struct aotx_w5_1_vk_buffer dup_b = {
            .buffer = rt->vk.deferred_bufs[0].buffer,
            .memory = rt->vk.deferred_bufs[0].memory,
        };
        ok &= aotx_w5_1_vk_destroy_buffer(&rt->vk, &dup_b) != 0 &&
              rt->vk.deferred_buf_count == 48u && rt->vk.deferred_overflow_count == 0u;
        struct aotx_w5_1_vk_shader s1 = {.module = (VkShaderModule)(uintptr_t)0x9001u};
        struct aotx_w5_1_vk_shader s2 = {.module = (VkShaderModule)(uintptr_t)0x9001u};
        ok &= aotx_w5_1_vk_destroy_shader(&rt->vk, &s1) != 0 &&
              aotx_w5_1_vk_destroy_shader(&rt->vk, &s2) != 0 &&
              rt->vk.deferred_shader_count == 1u && rt->vk.deferred_overflow_count == 0u;
    }
    /* Confirm idle (VK_SUCCESS or VK_ERROR_DEVICE_LOST): all 48 buffers + 1 shader drain cleanly. */
    m.dev_idle_rc = drain_rc;
    ok &= aotx_w5_1_vk_confirm_idle(&rt->vk) == 0;
    ok &= m.destroy_buf == 48u && m.free_mem == 48u && m.destroy_sh == 1u &&
          rt->vk.deferred_buf_count == 0u && rt->vk.deferred_shader_count == 0u &&
          rt->vk.deferred_overflow_count == 0u;
    ok &= aotx_w5_1_dxgi_destroy(rt) == 0 && m.destroy_dev == 1u &&
          m.destroy_buf == 49u && m.free_mem == 49u && m.destroy_sh == 3u &&
          !rt->vk_ready && rt->com_live_objects == 0;
    free(rt);
    return ok;
}

static int w6_1_deferred_overflow_case(int test_shader) {
    struct f2_mock m = {.wait_fence_rc = VK_TIMEOUT, .dev_idle_rc = VK_ERROR_OUT_OF_HOST_MEMORY};
    struct aotx_w5_1_dxgi_runtime *rt = calloc(1, sizeof(*rt));
    if (!rt) return 0;
    uint64_t stack[16] = {0};
    init_mock_dxgi_rt(rt, stack, &m);
    rt->vk.gpu_quiesce_unconfirmed = 1;
    int ok = 1;
    if (!test_shader) {
        for (uint32_t i = 0; i < AOTX_W5_1_MAX_DEFERRED_RESOURCES; ++i) {
            struct aotx_w5_1_vk_buffer b = {
                .buffer = (VkBuffer)(uintptr_t)(0x4000u + i),
                .memory = (VkDeviceMemory)(uintptr_t)(0x5000u + i),
            };
            ok &= aotx_w5_1_vk_destroy_buffer(&rt->vk, &b) != 0;
        }
        ok &= rt->vk.deferred_buf_count == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              rt->vk.deferred_overflow_count == 0u && m.destroy_buf == 0u;
        /* Duplicate while queue full must deduplicate without triggering overflow. */
        struct aotx_w5_1_vk_buffer dup_b = {
            .buffer = (VkBuffer)(uintptr_t)0x4000u,
            .memory = (VkDeviceMemory)(uintptr_t)0x5000u,
        };
        ok &= aotx_w5_1_vk_destroy_buffer(&rt->vk, &dup_b) != 0 &&
              rt->vk.deferred_overflow_count == 0u;
        /* One extra distinct buffer overflows queue and marks deferred_overflow_count. */
        struct aotx_w5_1_vk_buffer over_b = {
            .buffer = (VkBuffer)(uintptr_t)0x6001u,
            .memory = (VkDeviceMemory)(uintptr_t)0x7001u,
        };
        ok &= aotx_w5_1_vk_destroy_buffer(&rt->vk, &over_b) != 0 &&
              rt->vk.deferred_buf_count == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              rt->vk.deferred_overflow_count == 1u && m.destroy_buf == 0u;
        /* Even after idle confirmation succeeds, vkDestroyDevice must remain blocked! */
        m.dev_idle_rc = VK_SUCCESS;
        ok &= aotx_w5_1_dxgi_destroy(rt) != 0 && m.destroy_dev == 0u &&
              m.destroy_buf == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              m.free_mem == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              rt->vk.deferred_buf_count == 0u && rt->vk.deferred_overflow_count == 1u &&
              rt->vk_ready == 1 && rt->com_live_objects == 0;
    } else {
        for (uint32_t i = 0; i < AOTX_W5_1_MAX_DEFERRED_RESOURCES; ++i) {
            struct aotx_w5_1_vk_shader s = {.module = (VkShaderModule)(uintptr_t)(0x8000u + i)};
            ok &= aotx_w5_1_vk_destroy_shader(&rt->vk, &s) != 0;
        }
        ok &= rt->vk.deferred_shader_count == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              rt->vk.deferred_overflow_count == 0u && m.destroy_sh == 0u;
        struct aotx_w5_1_vk_shader dup_s = {.module = (VkShaderModule)(uintptr_t)0x8000u};
        ok &= aotx_w5_1_vk_destroy_shader(&rt->vk, &dup_s) != 0 &&
              rt->vk.deferred_overflow_count == 0u;
        struct aotx_w5_1_vk_shader over_s = {.module = (VkShaderModule)(uintptr_t)0x9001u};
        ok &= aotx_w5_1_vk_destroy_shader(&rt->vk, &over_s) != 0 &&
              rt->vk.deferred_overflow_count == 1u && m.destroy_sh == 0u;
        m.dev_idle_rc = VK_SUCCESS;
        ok &= aotx_w5_1_dxgi_destroy(rt) != 0 && m.destroy_dev == 0u &&
              m.destroy_sh == AOTX_W5_1_MAX_DEFERRED_RESOURCES &&
              rt->vk.deferred_shader_count == 0u && rt->vk.deferred_overflow_count == 1u &&
              rt->vk_ready == 1 && rt->com_live_objects == 0;
    }
    free(rt);
    return ok;
}

static int w6_1_deferred_capacity_probe(void) {
    return w6_1_deferred_48_case(VK_SUCCESS) &&
           w6_1_deferred_48_case(VK_ERROR_DEVICE_LOST) &&
           w6_1_deferred_overflow_case(0) &&
           w6_1_deferred_overflow_case(1);
}

/* W5-1b-A5: Verify optimized COM AddRef/Release fast path preserves every safety check
 * (unknown/unaligned/stale/double-release, generation, interface, UINT32_MAX overflow). */
#if defined(__aarch64__)
/* x10 is volatile in Win64. Pass the synthetic VA in it through guest_ctx
 * and tail-enter the two actual ASM leaves, not the C reference path. */
extern void w64_add(void), w64_release(void);
__asm__(".text\n.p2align 2\n"
        ".globl w64_add\nw64_add: mov x16,x10\n b aotx_w5_1_call_thunk_addref\n"
        ".globl w64_release\nw64_release: mov x16,x10\n b aotx_w5_1_call_thunk_release\n.previous\n");

static int asm_com_case(struct aotx_w5_1_dxgi_runtime *rt, uint64_t *stack,
                        uint64_t obj, unsigned slot, unsigned expected, int missing_rt) {
    struct w5_1_thread_entry entry = {.rt = missing_rt ? NULL : rt, .probe_rt = rt};
    struct aotx_thread_context *c = &entry.ctx;
    for (unsigned i = 0; i < 16; ++i) {
        c->spill_gpr[i] = UINT64_C(0xbadc0ffee0000000) + i;
        for (unsigned j = 0; j < 16; ++j) c->spill_xmm[i][j] = (uint8_t)(16*i + j);
    }
    stack[0] = 0; /* x23 at top-level entry */
    c->spill_gpr[1] = obj;
    c->spill_gpr[4] = (uintptr_t)stack;
    c->spill_gpr[10] = aotx_w5_1_thunk_id_to_va(AOTX_W5_1_COM_THUNK_BASE +
                          (W5_1_IFACE_ID3D11_DEVICE << 8) + slot);
    const struct aotx_thread_context before = *c;
    uint64_t calls = rt->com_total_calls;
    aotx_w5_1_enter_aot(&entry, slot == 1 ? w64_add : w64_release);
    if (entry.slow_calls != 1 || rt->com_total_calls != calls + 1 ||
        c->spill_gpr[0] != expected || c->spill_gpr[4] != (uintptr_t)(stack + 1)) return 0;
    static const unsigned saved[] = {3,5,6,7,12,13,14,15};
    for (unsigned i = 0; i < sizeof(saved)/sizeof(saved[0]); ++i)
        if (c->spill_gpr[saved[i]] != before.spill_gpr[saved[i]]) return 0;
    return !memcmp(c->spill_xmm[6], before.spill_xmm[6], 10 * 16);
}

static int asm_com_negative(void) {
    struct f2_mock m = {.wait_fence_rc = VK_SUCCESS, .dev_idle_rc = VK_SUCCESS};
    struct aotx_w5_1_dxgi_runtime *rt = calloc(1, sizeof(*rt));
    if (!rt) return 0;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0;
    init_mock_dxgi_rt(rt, stack, &m);
    struct dxgi_swap_chain_desc desc = {0};
    stack[8] = (uintptr_t)&desc; stack[9] = (uintptr_t)&sc;
    stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    int ok = !probe_call(rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0) && dev;
    if (ok) {
        struct w5_1_com_identity *id = (void *)(uintptr_t)dev;
        struct w5_1_com_slot *sl = &rt->slots[id->slot];
        struct w5_1_com_slot saved = *sl;
        for (unsigned op = 1; op <= 2; ++op) {
            /* refcount > 1 ensures Release must reject before the destroy test. */
            sl->refcount = 3;
            const unsigned bad = W5_1_E_INVALIDARG;
            ok &= asm_com_case(rt, stack, 0, op, bad, 1);
            ok &= asm_com_case(rt, stack, (uintptr_t)stack, op, bad, 0);
            ok &= asm_com_case(rt, stack, dev + 1, op, bad, 0);
            uint32_t idx = id->slot;
            id->slot = W5_1_MAX_LIVE;
            ok &= asm_com_case(rt, stack, dev, op, bad, 0);
            id->slot = idx;
            sl->active = NULL;
            ok &= asm_com_case(rt, stack, dev, op, bad, 0);
            sl->active = saved.active; sl->guest = NULL;
            ok &= asm_com_case(rt, stack, dev, op, bad, 0);
            sl->guest = id; sl->generation++;
            ok &= asm_com_case(rt, stack, dev, op, bad, 0);
            sl->generation--; sl->iface_id = W5_1_IFACE_ID3D11_BUFFER;
            ok &= asm_com_case(rt, stack, dev, op, bad, 0);
            sl->iface_id = saved.iface_id;
            ok &= sl->refcount == 3;
        }
        sl->refcount = UINT32_MAX;
        ok &= asm_com_case(rt, stack, dev, 1, 0, 0) && sl->refcount == UINT32_MAX;
        sl->refcount = 1;
        ok &= asm_com_case(rt, stack, dev, 2, 0, 0) && !sl->active;
        probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 2, ctx, 0, 0, 0);
        probe_call(rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 2, sc, 0, 0, 0);
    }
    ok &= !aotx_w5_1_dxgi_destroy(rt) && !rt->forced_cleanup_count;
    free(rt);
    return ok;
}
#endif

static int w6_1_com_fastpath_safety_probe(void) {
    struct f2_mock m = {.wait_fence_rc = VK_SUCCESS, .dev_idle_rc = VK_SUCCESS};
    struct aotx_w5_1_dxgi_runtime *rt = calloc(1, sizeof(*rt));
    if (!rt) return 0;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0, vb = 0, vb2 = 0;
    init_mock_dxgi_rt(rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    int ok = !probe_call(rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0) && dev && sc && ctx;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb) && vb;
    /* Balanced AddRef / fast Release (refcount > 1) + IUnknown polymorphic AddRef/Release. */
    uint64_t calls_before = rt->com_total_calls;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 1, dev, 0, 0, 0) == 2u;
    ok &= probe_call(rt, stack, W5_1_IFACE_IUNKNOWN, 1, dev, 0, 0, 0) == 3u;
    ok &= probe_call(rt, stack, W5_1_IFACE_IUNKNOWN, 2, dev, 0, 0, 0) == 2u;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 2, dev, 0, 0, 0) == 1u;
    /* Interface mismatch rejected on both AddRef and Release without mutating refcount. */
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 1, dev, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, dev, 0, 0, 0) == W5_1_E_INVALIDARG;
    /* Unknown / unaligned pointers rejected. */
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 1, 0ULL, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 1, UINT64_MAX, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 2, dev + 1, 0, 0, 0) == W5_1_E_INVALIDARG;
    /* Generation mismatch rejected even when guest pointer matches slot->guest. */
    uint32_t dev_slot = ((const struct w5_1_com_identity *)(uintptr_t)dev)->slot;
    rt->slots[dev_slot].generation++;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 1, dev, 0, 0, 0) == W5_1_E_INVALIDARG;
    rt->slots[dev_slot].generation--;
    /* UINT32_MAX refcount overflow saturation returns 0 without wrapping. */
    rt->slots[dev_slot].refcount = UINT32_MAX;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 1, dev, 0, 0, 0) == 0u &&
          rt->slots[dev_slot].refcount == UINT32_MAX;
    rt->slots[dev_slot].refcount = 1u;
    /* Double Release after destroy + stale pointer after slot reuse rejected. */
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0) == 0u;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= !probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb2) && vb2 != vb;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 1, vb, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0) == W5_1_E_INVALIDARG;
    ok &= rt->com_total_calls == calls_before + 16u;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb2, 0, 0, 0) == 0u;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE_CONTEXT, 2, ctx, 0, 0, 0) == 0u;
    ok &= probe_call(rt, stack, W5_1_IFACE_ID3D11_DEVICE, 2, dev, 0, 0, 0) == 0u;
    ok &= probe_call(rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 2, sc, 0, 0, 0) == 0u;
    ok &= rt->com_live_objects == 0 && !aotx_w5_1_dxgi_destroy(rt) && rt->forced_cleanup_count == 0;
    free(rt);
    return ok;
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Micro-breakdown: measure direct aotx_w5_1_thunk_dispatch cost (4000 AddRef/Release pairs)
 * separately from full guest AOT + trampoline com_thunk_ns_per_call. */
static double measure_com_dispatch_only_ns(uint64_t *calls_out) {
    struct f2_mock m = {.wait_fence_rc = VK_SUCCESS, .dev_idle_rc = VK_SUCCESS};
    struct aotx_w5_1_dxgi_runtime *rt = calloc(1, sizeof(*rt));
    if (!rt) return 0.0;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0;
    init_mock_dxgi_rt(rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    if (probe_call(rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0) || !dev) {
        aotx_w5_1_dxgi_destroy(rt);
        free(rt);
        return 0.0;
    }
    struct aotx_w5_1_thunk_frame f = {0};
    f.gpr[1] = dev;
    f.gpr[4] = (uintptr_t)stack;
    uint64_t va_addref = aotx_w5_1_thunk_id_to_va(
        AOTX_W5_1_COM_THUNK_BASE + (W5_1_IFACE_ID3D11_DEVICE << 8) + 1u);
    uint64_t va_release = aotx_w5_1_thunk_id_to_va(
        AOTX_W5_1_COM_THUNK_BASE + (W5_1_IFACE_ID3D11_DEVICE << 8) + 2u);
    for (uint32_t i = 0; i < 256u; ++i) {
        aotx_w5_1_thunk_dispatch(rt, va_addref, &f);
        aotx_w5_1_thunk_dispatch(rt, va_release, &f);
    }
    const uint32_t pairs = 4000u;
    uint64_t t0 = monotonic_ns();
    for (uint32_t i = 0; i < pairs; ++i) {
        aotx_w5_1_thunk_dispatch(rt, va_addref, &f);
        aotx_w5_1_thunk_dispatch(rt, va_release, &f);
    }
    uint64_t t1 = monotonic_ns();
    uint64_t total_calls = (uint64_t)pairs * 2ULL;
    double ns_per_call = (f.gpr[0] == 1u && t1 > t0)
        ? ((double)(t1 - t0) / (double)total_calls) : 0.0;
    if (calls_out) *calls_out = total_calls;
    aotx_w5_1_dxgi_destroy(rt);
    free(rt);
    return ns_per_call;
}

/* W5-F4: Bind VB/VS/PS/RTV, client calls Release on all of them, Draw+Present
 * still succeed via context-held refs, and releasing context leaves 0 leaks. */
static int f4_context_bind_refcount_probe(int use_real_vk) {
    struct f2_mock m = {.wait_fence_rc = VK_SUCCESS, .dev_idle_rc = VK_SUCCESS};
    struct aotx_w5_1_dxgi_runtime rt;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0, tex = 0, rtv = 0, vb = 0, vs = 0, ps = 0;
    if (use_real_vk) {
        aotx_w5_1_dxgi_init(&rt, 0, (uintptr_t)stack, (uintptr_t)(stack + 16), NULL);
    } else {
        init_mock_dxgi_rt(&rt, stack, &m);
    }
    struct dxgi_swap_chain_desc scd = {0};
    scd.buffer_desc.width = scd.buffer_desc.height = 32;
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    int ok = !probe_call(&rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0) && sc && dev && ctx;
    if (!ok) { aotx_w5_1_dxgi_destroy(&rt); return 0; }
    ok &= !probe_call(&rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 9, sc, 0, 0, (uintptr_t)&tex) && tex;
    ok &= !probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 9, dev, tex, 0, (uintptr_t)&rtv) && rtv;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    ok &= !probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb) && vb;
    stack[5] = (uintptr_t)&vs;
    ok &= !probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 12, dev, (uintptr_t)W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV), 0) && vs;
    stack[5] = (uintptr_t)&ps;
    ok &= !probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 15, dev, (uintptr_t)W5_1_FRAG_SPV, sizeof(W5_1_FRAG_SPV), 0) && ps;
    uint32_t stride = 20, offset = 0;
    stack[5] = (uintptr_t)&stride; stack[6] = (uintptr_t)&offset;
    const uint32_t C = W5_1_IFACE_ID3D11_DEVICE_CONTEXT;
    ok &= !probe_call(&rt, stack, C, 18, ctx, 0, 1, (uintptr_t)&vb);
    ok &= !probe_call(&rt, stack, C, 18, ctx, 0, 1, (uintptr_t)&vb); /* self-rebind */
    ok &= !probe_call(&rt, stack, C, 11, ctx, vs, 0, 0);
    ok &= !probe_call(&rt, stack, C, 11, ctx, vs, 0, 0);             /* self-rebind */
    ok &= !probe_call(&rt, stack, C, 9, ctx, ps, 0, 0);
    ok &= !probe_call(&rt, stack, C, 9, ctx, ps, 0, 0);              /* self-rebind */
    ok &= !probe_call(&rt, stack, C, 33, ctx, 1, (uintptr_t)&rtv, 0);
    if (!use_real_vk) {
        rt.vk.active_vs_id = rt.vk.bound_vs_id; rt.vk.active_ps_id = rt.vk.bound_ps_id; rt.vk.active_stride = 20;
    }
    /* Client releases VB, VS, PS, RTV, TEX while still bound to context! */
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_BUFFER, 2, vb, 0, 0, 0) == 1u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_VERTEX_SHADER, 2, vs, 0, 0, 0) == 1u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_PIXEL_SHADER, 2, ps, 0, 0, 0) == 1u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_RTV, 2, rtv, 0, 0, 0) == 1u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_TEXTURE2D, 2, tex, 0, 0, 0) == 0u;
    /* Draw and Present must still succeed! */
    ok &= !probe_call(&rt, stack, C, 13, ctx, 3, 0, 0);
    ok &= !probe_call(&rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 8, sc, 0, 0, 0);
    /* Releasing context + device + swapchain must drop all context-held refs -> 0 leaks. */
    ok &= probe_call(&rt, stack, C, 2, ctx, 0, 0, 0) == 0u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_ID3D11_DEVICE, 2, dev, 0, 0, 0) == 0u;
    ok &= probe_call(&rt, stack, W5_1_IFACE_IDXGI_SWAP_CHAIN, 2, sc, 0, 0, 0) == 0u;
    ok &= rt.com_live_objects == 0 && rt.com_total_created == rt.com_total_destroyed;
    ok &= !aotx_w5_1_dxgi_destroy(&rt) && rt.forced_cleanup_count == 0;
    return ok;
}

/* W5-F5: Reject invalid viewports at both COM RSSetViewports and Vulkan present levels. */
static int f5_viewport_vuid_checks(struct aotx_w5_1_dxgi_runtime *rt, uint64_t *stack, uint64_t ctx) {
    struct aotx_w5_1_vk *vk = &rt->vk;
    struct aotx_w5_1_vk_viewport saved = vk->viewport;
    float max_w = vk->max_viewport_dims[0] ? (float)vk->max_viewport_dims[0] + 1.0f : 0.0f;
    float lo_b = vk->viewport_bounds_range[1] > vk->viewport_bounds_range[0]
        ? vk->viewport_bounds_range[0] - 10.0f : -1.0f;
    const struct d3d11_viewport bad[] = {
        {0.0f, 0.0f, 0.0f, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, -1.0f, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, NAN, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, INFINITY, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, max_w, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, 32.0f, 0.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, 32.0f, -4.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, 32.0f, NAN, 0.0f, 1.0f},
        {0.0f, 0.0f, 32.0f, INFINITY, 0.0f, 1.0f},
        {NAN, 0.0f, 32.0f, 32.0f, 0.0f, 1.0f},
        {0.0f, INFINITY, 32.0f, 32.0f, 0.0f, 1.0f},
        {lo_b, 0.0f, lo_b < -1.0f ? 32.0f : 0.0f, 32.0f, 0.0f, 1.0f},
        {0.0f, 0.0f, 32.0f, 32.0f, -0.1f, 1.0f},
        {0.0f, 0.0f, 32.0f, 32.0f, 0.0f, 1.1f},
        {0.0f, 0.0f, 32.0f, 32.0f, NAN, 1.0f},
    };
    unsigned prev_pipe = unexpected_pipeline_calls, prev_vp = unexpected_viewport_calls;
    struct aotx_w5_1_vk probe = *vk;
    probe.p_CreateGraphicsPipelines = reject_pipeline;
    probe.p_CmdSetViewport = reject_set_viewport;
    probe.has_draw = 0;
    int ok = 1;
    const uint32_t C = W5_1_IFACE_ID3D11_DEVICE_CONTEXT;
    ok &= probe_call(rt, stack, C, 44, ctx, 0, (uintptr_t)&bad[0], 0) == W5_1_E_INVALIDARG;
    ok &= probe_call(rt, stack, C, 44, ctx, 1, 0, 0) == W5_1_E_INVALIDARG;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        ok &= probe_call(rt, stack, C, 44, ctx, 1, (uintptr_t)&bad[i], 0) == W5_1_E_INVALIDARG;
        ok &= vk->viewport.width == saved.width && vk->viewport.height == saved.height;
        probe.viewport = (struct aotx_w5_1_vk_viewport){
            bad[i].top_left_x, bad[i].top_left_y, bad[i].width, bad[i].height,
            bad[i].min_depth, bad[i].max_depth};
        probe.pipeline = VK_NULL_HANDLE; /* new pipeline path */
        ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
        probe.pipeline = (VkPipeline)(uintptr_t)1; /* cached pipeline path */
        probe.active_vs_id = probe.bound_vs_id;
        probe.active_ps_id = probe.bound_ps_id;
        probe.active_stride = probe.bound_vb_stride ? probe.bound_vb_stride : sizeof(struct aotx_w5_1_vertex);
        ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
    }
    return ok && unexpected_pipeline_calls == prev_pipe && unexpected_viewport_calls == prev_vp;
}

#if defined(__aarch64__)

static int vb_checks(struct aotx_w5_1_dxgi_runtime *rt, uint64_t *stack, uint64_t ctx, uint64_t vb) {
    struct aotx_w5_1_vk *vk = &rt->vk;
    VkPhysicalDeviceProperties props;
    vk->p_GetPhysicalDeviceProperties(vk->phys_dev, &props);
    if (vk->max_vertex_input_binding_stride != props.limits.maxVertexInputBindingStride ||
        vk->max_vertex_input_binding_stride < sizeof(struct aotx_w5_1_vertex)) return 0;
    uint32_t stride = 20, offset = 4;
    stack[5] = (uintptr_t)&stride;
    stack[6] = (uintptr_t)&offset;
    const uint32_t iface = W5_1_IFACE_ID3D11_DEVICE_CONTEXT;
    if (probe_call(rt, stack, iface, 18, ctx, 1, 1, (uintptr_t)&vb) != W5_1_E_INVALIDARG) return 0;
    if (probe_call(rt, stack, iface, 18, ctx, 0, 1, (uintptr_t)&vb) || !vk->bound_vb) return 0;
    int ok = probe_call(rt, stack, iface, 13, ctx, 3, 0, 0) == W5_1_S_OK &&
             probe_call(rt, stack, iface, 13, ctx, 4, 0, 0) == W5_1_E_INVALIDARG &&
             probe_call(rt, stack, iface, 13, ctx, UINT32_MAX, UINT32_MAX, 0) == W5_1_E_INVALIDARG;
    vk->has_draw = 0;
    struct aotx_w5_1_vk probe = *vk;
    probe.p_CreateGraphicsPipelines = reject_pipeline;
    probe.p_CmdBindVertexBuffers = reject_bind_vb;
    probe.has_draw = 1;
    probe.draw_vertex_count = 3;
    uint32_t size = (uint32_t)probe.bound_vb->size;
    const uint32_t invalid[][2] = {{props.limits.maxVertexInputBindingStride + 1u, 0},
                                   {0, 0}, {20, size}, {20, size + 1u}};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        stride = probe.bound_vb_stride = invalid[i][0];
        offset = probe.bound_vb_offset = invalid[i][1];
        ok &= probe_call(rt, stack, iface, 18, ctx, 0, 1, (uintptr_t)&vb) == W5_1_E_INVALIDARG;
        ok &= vk->bound_vb_stride == 20 && vk->bound_vb_offset == 4;
        ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
    }
    /* Cached-pipeline hit with valid stride must still reject out-of-bounds offset/range. */
    probe.pipeline = (VkPipeline)(uintptr_t)1;
    probe.active_vs_id = probe.bound_vs_id;
    probe.active_ps_id = probe.bound_ps_id;
    probe.active_stride = 20;
    probe.bound_vb_stride = 20;
    probe.bound_vb_offset = size;
    ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
    probe.bound_vb_offset = 5; /* 5 + 3*20 > 64 */
    ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
    probe.bound_vb_offset = 0;
    probe.draw_first_vertex = probe.draw_vertex_count = UINT32_MAX;
    ok &= aotx_w5_1_vk_present_frame(&probe) != 0;
    return ok && !unexpected_pipeline_calls && !unexpected_bind_vb_calls;
}

static struct negative_results run_negative_probes(void) {
    struct negative_results res = {0};
    struct aotx_w5_1_dxgi_runtime rt;
    uint64_t stack[16] = {0}, dev = 0, ctx = 0, vb = 0, bad = 0;
    struct dxgi_swap_chain_desc desc = {0};
    desc.buffer_desc.width = desc.buffer_desc.height = 32;
    aotx_w5_1_dxgi_init(&rt, 0, (uintptr_t)stack, (uintptr_t)(stack + 16), NULL);
    stack[8] = (uintptr_t)&desc;
    stack[10] = (uintptr_t)&dev;
    stack[12] = (uintptr_t)&ctx;
    const uint32_t device = W5_1_IFACE_ID3D11_DEVICE;
    const uint32_t context = W5_1_IFACE_ID3D11_DEVICE_CONTEXT;
    const uint32_t create = W5_1_THUNK_D3D11_CREATE_DEV_AND_SC;
    if (probe_call(&rt, stack, 0, create, 0, 0, 0, 0) || !dev || !ctx) goto done;
    stack[10] = stack[12] = 0;
    desc.output_window = UINT64_MAX;
    res.unknown_hwnd_ok = probe_call(&rt, stack, 0, create, 0, 0, 0, 0) == W5_1_E_INVALIDARG;
    res.notimpl_ok = rt.identities[0].lp_vtbl[4] != 0 &&
        probe_call(&rt, stack, device, 4, dev, 0, 0, 0) == W5_1_E_NOTIMPL;
    /* The fifth argument starts at UINT64_MAX: addr+8 must not wrap to 7. */
    res.stack_overflow_ok = probe_call(&rt, (uint64_t *)(UINT64_MAX - 0x28ULL), device, 12,
        dev, (uintptr_t)W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV), 0) == W5_1_E_INVALIDARG;
    struct d3d11_buffer_desc bd = {.byte_width = 64};
    if (probe_call(&rt, stack, device, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb) || !vb)
        goto done;
    struct d3d11_mapped_subresource map = {0};
    stack[6] = (uintptr_t)&map;
    res.double_map_ok = !probe_call(&rt, stack, context, 14, ctx, vb, 0, 4) && map.p_data &&
        probe_call(&rt, stack, context, 14, ctx, vb, 0, 4) == W5_1_E_FAIL;
    probe_call(&rt, stack, context, 15, ctx, vb, 0, 0);
    struct d3d11_subresource_data data = {.p_sys_mem = (uintptr_t)stack};
    PFN_vkMapMemory real_map = rt.vk.p_MapMemory;
    rt.vk.p_MapMemory = reject_map;
    res.initial_map_failure_ok = probe_call(&rt, stack, device, 3, dev, (uintptr_t)&bd,
        (uintptr_t)&data, (uintptr_t)&bad) == W5_1_E_FAIL && !bad;
    rt.vk.p_MapMemory = real_map;
    /* Release then reuse a slot: the old guest identity must not be resurrected. */
    const uint32_t buffer = W5_1_IFACE_ID3D11_BUFFER;
    uint64_t old = vb;
    if (probe_call(&rt, stack, buffer, 2, vb, 0, 0, 0) ||
        probe_call(&rt, stack, device, 3, dev, (uintptr_t)&bd, 0, (uintptr_t)&vb)) goto done;
    res.invalid_handle_ok = old != vb &&
        probe_call(&rt, stack, buffer, 1, UINT64_MAX, 0, 0, 0) == W5_1_E_INVALIDARG &&
        probe_call(&rt, stack, buffer, 1, vb + 1, 0, 0, 0) == W5_1_E_INVALIDARG &&
        probe_call(&rt, stack, buffer, 1, old, 0, 0, 0) == W5_1_E_INVALIDARG;
    uint64_t vs = 0, ps = 0;
    stack[5] = (uintptr_t)&vs;
    if (probe_call(&rt, stack, device, 12, dev, (uintptr_t)W5_1_VERT_SPV,
                   sizeof(W5_1_VERT_SPV), 0)) goto done;
    stack[5] = (uintptr_t)&ps;
    if (probe_call(&rt, stack, device, 15, dev, (uintptr_t)W5_1_FRAG_SPV,
                   sizeof(W5_1_FRAG_SPV), 0)) goto done;
    probe_call(&rt, stack, context, 11, ctx, vs, 0, 0);
    probe_call(&rt, stack, context, 9, ctx, ps, 0, 0);
    res.vb_stride_offset_vuid_ok = vb_checks(&rt, stack, ctx, vb);
    res.w5_f5_viewport_vuid_ok = f5_viewport_vuid_checks(&rt, stack, ctx);
    if (aotx_w5_1_vk_present_frame(&rt.vk)) goto done;
    VkPipeline first = rt.vk.pipeline;
    if (aotx_w5_1_vk_present_frame(&rt.vk) || rt.vk.pipeline != first) goto done;
    rt.vk.bound_vb_stride = 24;
    if (aotx_w5_1_vk_present_frame(&rt.vk) || rt.vk.info.pipeline_builds != 2 ||
        rt.vk.active_stride != 24) goto done;
    stack[5] = (uintptr_t)&vs;
    if (probe_call(&rt, stack, device, 12, dev, (uintptr_t)W5_1_VERT_SPV,
                   sizeof(W5_1_VERT_SPV), 0)) goto done;
    probe_call(&rt, stack, context, 11, ctx, vs, 0, 0);
    if (aotx_w5_1_vk_present_frame(&rt.vk) || rt.vk.info.pipeline_builds != 3) goto done;
    stack[5] = (uintptr_t)&ps;
    if (probe_call(&rt, stack, device, 15, dev, (uintptr_t)W5_1_FRAG_SPV,
                   sizeof(W5_1_FRAG_SPV), 0)) goto done;
    probe_call(&rt, stack, context, 9, ctx, ps, 0, 0);
    res.pipeline_rebuild_ok = !aotx_w5_1_vk_present_frame(&rt.vk) && rt.vk.info.pipeline_builds == 4;
done:
    res.pipeline_builds = rt.vk.info.pipeline_builds;
    aotx_w5_1_dxgi_destroy(&rt);
    res.forced_cleanup_count = rt.forced_cleanup_count;
    res.forced_cleanup_ok = rt.forced_cleanup_count == 7 && !rt.com_live_objects &&
                            rt.com_total_created == rt.com_total_destroyed;
    res.w5_f4_context_bind_refcount_ok = f4_context_bind_refcount_probe(1);
    return res;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: w5_1_runner d3d11_probe.aot d3d11_probe.exe\n");
        return 2;
    }

    load_aot(argv[1]);
    load_pe_image(argv[2]);

    /* Verify strict W^X before Vulkan/driver libraries are even dlopen'd. */
    struct rwx_audit pre_rwx;
    int pre_maps_ok = audit_rwx_maps_path("/proc/self/maps", &pre_rwx, 1);

    memset(&g_peb, 0, sizeof(g_peb));
    g_peb.image_base_address = g_image_base;

    memset(&g_teb, 0, sizeof(g_teb));
    g_teb.stack_base = (uintptr_t)(g_guest_stack + sizeof(g_guest_stack));
    g_teb.stack_limit = (uintptr_t)g_guest_stack;
    g_teb.self = (uintptr_t)&g_teb;
    g_teb.tls_array_ptr = (uintptr_t)&g_teb.tls_slots[0];
    g_teb.peb_ptr = (uintptr_t)&g_peb;

    memset(&g_thread.ctx, 0, sizeof(g_thread.ctx));
    g_thread.ctx.magic = AOTX_CTX_MAGIC;
    g_thread.ctx.abi_version = AOTX_ABI_VERSION;
    g_thread.ctx.cf_style = AOTX_CF_DIRTY;
    g_thread.ctx.gs_base = (uintptr_t)&g_teb;
    g_thread.ctx.l1_icache_ptr = (uintptr_t)g_l1;
    g_thread.ctx.dispatch_slow_fn = (uintptr_t)aotx_w5_1_dispatch_slow_trampoline;
    g_thread.ctx.deopt_stage1_fn = (uintptr_t)stage1_deopt_handler;
    g_thread.ctx.host_tramp_sp = (uintptr_t)(g_host_stack + sizeof(g_host_stack));
    g_thread.ctx.mxcsr = 0x1f80u;
    g_thread.ctx.eflags_mat = 0x2u;

    uint64_t rsp =
        ((uintptr_t)(g_guest_stack + sizeof(g_guest_stack) - 64u) & ~15ULL) -
        8ULL;
    *(uint64_t *)(uintptr_t)rsp = 0;
    g_thread.ctx.spill_gpr[4] = rsp;

    aotx_w5_1_dxgi_init(&g_rt, g_image_base, g_teb.stack_limit, g_teb.stack_base,
                        &g_teb.last_error_value);
    g_thread.rt = &g_rt;

    const L1Slot *entry = find_code(g_entry_va);
    CHECK(entry != NULL);
    aotx_w5_1_enter_aot(&g_thread, entry->pc);

    if (g_stage1_calls != 0) {
        fprintf(stderr, "unexpected deopt: calls=%u rip=0x%" PRIx64 " reason=%u\n",
                g_stage1_calls, g_fault_rip, g_fault_reason);
    }

    /* Read rendered GPU pixels (corner (4,4) + triangle center (128,128)) before
     * destroying the Vulkan context. */
    uint8_t corner[4] = {0, 0, 0, 0};
    uint8_t center[4] = {0, 0, 0, 0};
    int pixels_read =
        g_rt.vk_ready &&
        (aotx_w5_1_vk_read_pixels(&g_rt.vk, 4u, 4u, corner, 128u, 128u,
                                  center) == 0);

    /* Expected clear color {0.05, 0.10, 0.35, 1.0} -> RGBA (13, 26, 89, 255) +/-2.
     * Expected triangle center at (128, 128) -> vivid red-orange (~249, 64, 29, 255):
     * R >= 220, R > G + 120, R > B + 150, clearly distinct from dark-blue background. */
    int corner_ok = pixels_read && channel_near(corner[0], 13, 2) &&
                    channel_near(corner[1], 26, 2) &&
                    channel_near(corner[2], 89, 2) &&
                    channel_near(corner[3], 255, 2);
    int center_ok = pixels_read && (center[0] >= 220u) &&
                    ((int)center[0] > (int)center[1] + 120) &&
                    ((int)center[0] > (int)center[2] + 150) &&
                    channel_near(center[3], 255, 2);
    int gpu_render_pixel_check_ok = corner_ok && center_ok;

    int thread_root_ok = concurrent_roots_ok();
    int surface_cleanup_ok = surface_cleanup_probe();
    int f2_ok = f2_compound_wait_fail_safe_probe();
    int w6_1_deferred_ok = w6_1_deferred_capacity_probe();
    int asm_neg_ok = asm_com_negative();
    int w6_1_com_safety_ok = w6_1_com_fastpath_safety_probe();
    uint64_t com_dispatch_only_calls = 0;
    double com_dispatch_only_ns_per_call = measure_com_dispatch_only_ns(&com_dispatch_only_calls);
    int f6_ok = f6_maps_fail_closed_probe();
    struct negative_results neg = run_negative_probes();
    neg.invalid_handle_ok &= w6_1_com_safety_ok;
    struct aotx_w5_1_vk_info *info = &g_rt.vk.info;
    int qfot_ok = !info->ahb_zero_copy || (info->qfot_releases == info->present_frames &&
        info->qfot_acquires > 0 && info->qfot_acquires + 1 == info->qfot_releases);

    /* Audit /proc/self/maps AFTER Vulkan init & 64 GPU frames (W5-F6 fail-closed). */
    struct rwx_audit post_rwx;
    int post_maps_ok = audit_rwx_maps_path("/proc/self/maps", &post_rwx, 0);
    int maps_scan_ok = pre_maps_ok && post_maps_ok && pre_rwx.maps_read_ok && post_rwx.maps_read_ok;
    int aotx_rwxp = maps_scan_ok ? (pre_rwx.aotx_rwxp_count + post_rwx.aotx_rwxp_count) : -1;
    int aotx_wx = maps_scan_ok ? (pre_rwx.aotx_wx_count + post_rwx.aotx_wx_count) : -1;

    /* Inspect exported guest telemetry from d3d11_probe.exe. */
    struct w5_1_guest_telemetry tel;
    memset(&tel, 0, sizeof(tel));
    uint64_t tel_va = find_guest_export("g_w5_1_probe_tel");
    if (tel_va >= g_image_base &&
        tel_va + sizeof(tel) <= g_image_base + g_image_size) {
        memcpy(&tel, (const void *)(uintptr_t)tel_va, sizeof(tel));
    }

    int com_qi_addref_release_ok =
        (tel.magic == 0x57353154u && tel.com_qi_addref_release_ok == 1u &&
         g_rt.qi_ok_count >= 1u && g_rt.qi_noiface_count >= 1u);
    int com_zero_copy_map_ok =
        (tel.magic == 0x57353154u && tel.com_zero_copy_map_ok == 1u &&
         g_rt.map_calls >= 1u && g_rt.unmap_calls >= 1u &&
         tel.mapped_ptr_seen == g_rt.first_mapped_vk_ptr &&
         g_rt.first_mapped_vk_ptr != 0ULL);
    int com_callee_saved_ok =
        (tel.magic == 0x57353154u && tel.com_callee_saved_ok == 1u &&
         tel.com_float_lod_ok == 1u && g_rt.viewport_set_ok == 1);
    double com_thunk_ns_per_call =
        (tel.bench_calls > 0ULL)
            ? ((double)tel.bench_elapsed_ns / (double)tel.bench_calls)
            : 0.0;

    char gpu_esc[512] = {0};
    aotx_maps_json_escape(gpu_esc, sizeof(gpu_esc), g_rt.vk.info.gpu_name);
    char api_ver_str[32];
    snprintf(api_ver_str, sizeof(api_ver_str), "%u.%u.%u",
             VK_VERSION_MAJOR(g_rt.vk.info.api_version),
             VK_VERSION_MINOR(g_rt.vk.info.api_version),
             VK_VERSION_PATCH(g_rt.vk.info.api_version));

    /* Preserve pre-cleanup leak telemetry; a forced reap must not mask a leak. */
    int guest_leaks = g_rt.com_live_objects;
    struct aotx_w5_1_vk_info saved_info = *info;
    info = &saved_info;
    aotx_w5_1_dxgi_destroy(&g_rt);
    printf("W5_1_JSON:{"
           "\"w6_4_com_asm_neg_ok\":%s,"
           "\"guest_exit_code\":%u,"
           "\"stage1_deopts\":%u,"
           "\"aot_compact_v1_1\":%s,"
           "\"bound_iat_count\":%u,"
           "\"gpu_name\":\"%s\","
           "\"vendor_id\":\"0x%04x\","
           "\"device_id\":\"0x%04x\","
           "\"vk_api_version\":\"%s\","
           "\"driver_version\":\"0x%08x\","
           "\"ahb_ext_supported\":%s,"
           "\"android_surface_ext_supported\":%s,"
           "\"swapchain_ext_supported\":%s,"
           "\"ahb_zero_copy\":%s,"
           "\"ahb_zero_copy_status\":\"%s\","
           "\"ahb_stride_pixels\":%u,"
           "\"vk_android_surface_sym_ok\":%s,"
           "\"anativewindow_present\":\"%s\","
           "\"com_qi_addref_release_ok\":%s,"
           "\"com_zero_copy_map_ok\":%s,"
           "\"com_callee_saved_ok\":%s,"
           "\"com_float_lod_ok\":%s,"
           "\"com_viewport_ok\":%s,"
           "\"com_total_created\":%u,"
           "\"com_total_destroyed\":%u,"
           "\"com_refcount_leaks\":%d,"
           "\"com_total_calls\":%" PRIu64 ","
           "\"corner_rgba\":[%u,%u,%u,%u],"
           "\"center_rgba\":[%u,%u,%u,%u],"
           "\"gpu_render_pixel_check_ok\":%s,"
           "\"device_init_ms\":%.3f,"
           "\"pipeline_create_ms\":%.3f,"
           "\"present_frames\":%u,"
           "\"measured_frames\":%u,"
           "\"avg_frame_ms\":%.4f,"
           "\"com_bench_calls\":%" PRIu64 ","
           "\"com_thunk_ns_per_call\":%.2f,"
           "\"com_dispatch_only_calls\":%" PRIu64 ","
           "\"com_dispatch_only_ns_per_call\":%.2f,"
           "\"ahb_qfot_barrier_mode\":\"%s\","
           "\"qfot_releases\":%u,\"qfot_acquires\":%u,"
           "\"pipeline_builds\":%u,\"probe_pipeline_builds\":%u,"
           "\"forced_cleanup_count\":%u,\"probe_forced_cleanup_count\":%u,"
           "\"stack_arg_overflow_ok\":%s,"
           "\"mock_surface_cleanup_ok\":%s,"
           "\"per_thread_root_ok\":%s,"
           "\"unknown_hwnd_ok\":%s,"
           "\"invalid_handle_ok\":%s,"
           "\"double_map_ok\":%s,"
           "\"initial_map_failure_ok\":%s,"
           "\"vb_stride_offset_vuid_ok\":%s,"
           "\"pipeline_rebuild_ok\":%s,"
           "\"notimpl_ok\":%s,"
            "\"forced_cleanup_ok\":%s,"
            "\"w5_f2_compound_wait_fail_safe_ok\":%s,"
            "\"w5_f4_context_bind_refcount_ok\":%s,"
            "\"w5_f5_viewport_vuid_ok\":%s,"
            "\"w5_f6_maps_fail_closed_ok\":%s,"
            "\"w6_1_deferred_capacity_ok\":%s,"
            "\"maps_scan_ok\":%s,"
            "\"pre_maps_read_ok\":%s,"
            "\"post_maps_read_ok\":%s,"
            "\"aotx_rwxp_count\":%d,"
            "\"aotx_wx_count\":%d,"
            "\"total_rwxp_count\":%d,"
            "\"total_rwxs_count\":%d,"
            "\"total_wx_count\":%d,"
            "\"pre_total_wx_count\":%d,"
            "\"rwxp_maps_diag\":\"%s\""
            "}\n",
            asm_neg_ok ? "true" : "false", g_rt.guest_exit_code, g_stage1_calls,
            (g_aot_feature_flags & 0x10u) ? "true" : "false", g_bound_iat_count,
            gpu_esc, info->vendor_id, info->device_id, api_ver_str,
            info->driver_version,
            info->ahb_ext_supported ? "true" : "false",
            info->android_surface_ext_supported ? "true" : "false",
            info->swapchain_ext_supported ? "true" : "false",
            info->ahb_zero_copy ? "true" : "false",
            info->ahb_zero_copy_status, info->ahb_stride_pixels,
            info->vk_android_surface_sym_ok ? "true" : "false",
            info->anativewindow_present_status,
            com_qi_addref_release_ok ? "true" : "false",
            com_zero_copy_map_ok ? "true" : "false",
            com_callee_saved_ok ? "true" : "false",
            tel.com_float_lod_ok ? "true" : "false",
            g_rt.viewport_set_ok ? "true" : "false", g_rt.com_total_created,
            g_rt.com_total_destroyed, guest_leaks,
            g_rt.com_total_calls, corner[0], corner[1], corner[2], corner[3],
            center[0], center[1], center[2], center[3],
            gpu_render_pixel_check_ok ? "true" : "false",
            info->device_init_ms, info->pipeline_create_ms,
            info->present_frames, info->measured_frames,
            info->avg_frame_ms, tel.bench_calls, com_thunk_ns_per_call,
            com_dispatch_only_calls, com_dispatch_only_ns_per_call,
            info->ahb_qfot_barrier_mode ? info->ahb_qfot_barrier_mode : "unavailable",
            info->qfot_releases, info->qfot_acquires,
            info->pipeline_builds, neg.pipeline_builds,
            g_rt.forced_cleanup_count, neg.forced_cleanup_count,
            neg.stack_overflow_ok ? "true" : "false",
            surface_cleanup_ok ? "true" : "false",
            thread_root_ok ? "true" : "false",
            neg.unknown_hwnd_ok ? "true" : "false",
            neg.invalid_handle_ok ? "true" : "false",
            neg.double_map_ok ? "true" : "false",
            neg.initial_map_failure_ok ? "true" : "false",
            neg.vb_stride_offset_vuid_ok ? "true" : "false",
            neg.pipeline_rebuild_ok ? "true" : "false",
            neg.notimpl_ok ? "true" : "false",
            neg.forced_cleanup_ok ? "true" : "false",
            f2_ok ? "true" : "false",
            neg.w5_f4_context_bind_refcount_ok ? "true" : "false",
            neg.w5_f5_viewport_vuid_ok ? "true" : "false",
            f6_ok ? "true" : "false",
            w6_1_deferred_ok ? "true" : "false",
            maps_scan_ok ? "true" : "false",
            pre_maps_ok ? "true" : "false",
            post_maps_ok ? "true" : "false",
            aotx_rwxp, aotx_wx, post_rwx.total_rwxp_count, post_rwx.total_rwxs_count,
            post_rwx.total_wx_count, pre_rwx.total_wx_count, post_rwx.diag);

    int all_ok = (asm_neg_ok && g_rt.guest_exited == 1 && g_rt.guest_exit_code == 0u &&
                  g_stage1_calls == 0u && (g_aot_feature_flags & 0x10u) != 0u &&
                  com_qi_addref_release_ok && com_zero_copy_map_ok &&
                  com_callee_saved_ok && guest_leaks == 0 &&
                  gpu_render_pixel_check_ok && info->present_frames >= 60u &&
                  neg.stack_overflow_ok && surface_cleanup_ok && qfot_ok && thread_root_ok && info->pipeline_builds == 1 &&
                  neg.unknown_hwnd_ok &&
                  neg.invalid_handle_ok &&
                  neg.double_map_ok &&
                  neg.initial_map_failure_ok &&
                  neg.vb_stride_offset_vuid_ok &&
                  neg.pipeline_rebuild_ok &&
                  neg.notimpl_ok &&
                  neg.forced_cleanup_ok &&
                  f2_ok && neg.w5_f4_context_bind_refcount_ok &&
                  neg.w5_f5_viewport_vuid_ok && f6_ok && w6_1_deferred_ok &&
                  maps_scan_ok && aotx_rwxp == 0 && aotx_wx == 0 &&
                  pre_rwx.total_wx_count == 0 && post_rwx.total_wx_count == 0);

    free(g_fn_by_va);
    if (g_aot_rx && g_aot_rx != MAP_FAILED)
        munmap(g_aot_rx, g_aot_rx_len);
    if (g_guest_image && g_guest_image != MAP_FAILED)
        munmap(g_guest_image, (size_t)g_image_size);
    return all_ok ? 0 : 1;
}
#else
int main(void) {
    struct rwx_audit self_rwx;
    int maps_ok = audit_rwx_maps_path("/proc/self/maps", &self_rwx, 1);
    int surface_ok = surface_cleanup_probe();
    int f2_ok = f2_compound_wait_fail_safe_probe();
    int f4_ok = f4_context_bind_refcount_probe(0);
    struct f2_mock m = {.wait_fence_rc = VK_SUCCESS, .dev_idle_rc = VK_SUCCESS};
    struct aotx_w5_1_dxgi_runtime rt;
    uint64_t stack[16] = {0}, sc = 0, dev = 0, ctx = 0;
    init_mock_dxgi_rt(&rt, stack, &m);
    struct dxgi_swap_chain_desc scd = {0};
    stack[8] = (uintptr_t)&scd; stack[9] = (uintptr_t)&sc; stack[10] = (uintptr_t)&dev; stack[12] = (uintptr_t)&ctx;
    int f5_ok = !probe_call(&rt, stack, 0, W5_1_THUNK_D3D11_CREATE_DEV_AND_SC, 0, 0, 0, 0) &&
                f5_viewport_vuid_checks(&rt, stack, ctx) && !aotx_w5_1_dxgi_destroy(&rt);
    int f6_ok = f6_maps_fail_closed_probe();
    int w6_1_deferred_ok = w6_1_deferred_capacity_probe();
    int w6_1_com_safety_ok = w6_1_com_fastpath_safety_probe();
    uint64_t dispatch_calls = 0;
    double dispatch_ns = measure_com_dispatch_only_ns(&dispatch_calls);
    printf("PASS host W5-1 ASan: surface=%d f2=%d f4=%d f5=%d f6=%d w6_1_deferred=%d com_safety=%d dispatch_ns=%.2f(%llu) maps_ok=%d wx=%d/%d\n",
           surface_ok, f2_ok, f4_ok, f5_ok, f6_ok, w6_1_deferred_ok, w6_1_com_safety_ok,
           dispatch_ns, (unsigned long long)dispatch_calls, maps_ok, self_rwx.aotx_wx_count, self_rwx.total_wx_count);
    return (surface_ok && f2_ok && f4_ok && f5_ok && f6_ok && w6_1_deferred_ok &&
            w6_1_com_safety_ok && dispatch_calls == 8000ULL && maps_ok &&
            self_rwx.aotx_wx_count == 0 && self_rwx.total_wx_count == 0) ? 0 : 1;
}
#endif
