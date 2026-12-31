/* W5-1: COM vtable bridge for IUnknown / DXGI / D3D11 backed by native Vulkan
 * + AHardwareBuffer zero-copy. */
#define _POSIX_C_SOURCE 200809L
#include "w5_1_dxgi_d3d11.h"
#include <ctype.h>
#include <stdio.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define HANDLE_STDOUT           0x1001ULL
#define HANDLE_STDERR           0x1002ULL
#define ERROR_INVALID_PARAMETER 87U
#define ERROR_MOD_NOT_FOUND     126U
#define ERROR_PROC_NOT_FOUND    127U

static const struct win64_guid GUID_IUNKNOWN = {0x00000000u, 0x0000u, 0x0000u, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const struct win64_guid GUID_IDXGI_OBJECT = {0xAEC22FB8u, 0x76F3u, 0x4639u, {0x9B, 0xE0, 0x28, 0xEB, 0x43, 0xA6, 0x7A, 0x2E}};
static const struct win64_guid GUID_IDXGI_SUBOBJ = {0x3D3E0379u, 0xF9DEu, 0x4D58u, {0xBB, 0x6C, 0x18, 0xD6, 0x29, 0x92, 0xF1, 0xA6}};
static const struct win64_guid GUID_IDXGI_SWAP_CHAIN = {0x310D36A0u, 0xD2E7u, 0x4C0Au, {0xAA, 0x04, 0x6A, 0x9D, 0x23, 0xB8, 0x88, 0x6A}};
static const struct win64_guid GUID_IDXGI_FACTORY = {0x7B7166ECu, 0x21C7u, 0x44AEu, {0xB2, 0x1A, 0xC9, 0xAE, 0x32, 0x1A, 0xE3, 0x69}};
static const struct win64_guid GUID_IDXGI_FACTORY1 = {0x770AAE78u, 0xF26Fu, 0x4DBAu, {0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87}};
static const struct win64_guid GUID_ID3D11_DEVICE = {0xDB6F6DDBu, 0xAC77u, 0x4E88u, {0x82, 0x53, 0x81, 0x9D, 0xF9, 0xBB, 0xF1, 0x40}};
static const struct win64_guid GUID_ID3D11_CHILD = {0x1841E5C8u, 0x16B0u, 0x489Bu, {0xBC, 0xC8, 0x44, 0xCF, 0xB0, 0xD5, 0xDE, 0xAE}};
static const struct win64_guid GUID_ID3D11_RES = {0xDC8E63F3u, 0xD12Bu, 0x4952u, {0xB4, 0x7B, 0x5E, 0x45, 0x02, 0x6A, 0x86, 0x2D}};
static const struct win64_guid GUID_ID3D11_BUFFER = {0x48570B85u, 0xD1EEu, 0x4FCDu, {0xA2, 0x50, 0xEB, 0x35, 0x07, 0x22, 0xB0, 0x37}};
static const struct win64_guid GUID_ID3D11_TEX2D = {0x6F15AAF2u, 0xD208u, 0x4E89u, {0x9A, 0xB4, 0x48, 0x95, 0x35, 0xD3, 0x4F, 0x9C}};
static const struct win64_guid GUID_ID3D11_VIEW = {0x839D1216u, 0xBB2Eu, 0x412Bu, {0xB7, 0xF4, 0xA9, 0xDB, 0xEB, 0xE0, 0x8E, 0xD1}};
static const struct win64_guid GUID_ID3D11_RTV = {0xDFDBA067u, 0x0B8Du, 0x4865u, {0x87, 0x5B, 0xD7, 0xB4, 0x51, 0x6C, 0xC1, 0x64}};
static const struct win64_guid GUID_ID3D11_VS = {0x3B301D64u, 0xD678u, 0x4289u, {0x88, 0x97, 0x22, 0xF8, 0x92, 0x8B, 0x72, 0xF3}};
static const struct win64_guid GUID_ID3D11_PS = {0xEA82E40Du, 0x51DCu, 0x4F33u, {0x93, 0xD4, 0xDB, 0x7C, 0x91, 0x25, 0xAE, 0x8C}};
static const struct win64_guid GUID_ID3D11_CTX = {0xC0BFA96Cu, 0xE089u, 0x44FBu, {0x8E, 0xAF, 0x26, 0xF8, 0x79, 0x61, 0x90, 0xDA}};

struct aotx_w5_1_com_obj {
    struct w5_1_com_identity *guest;
    uint32_t slot;
    uint8_t iface_id;
    struct aotx_w5_1_dxgi_runtime *rt;
    struct aotx_w5_1_vk_buffer vk_buf;
    struct aotx_w5_1_vk_shader vk_shader;
    uint32_t width, height, format, byte_width, bind_flags, usage, cpu_access_flags;
};

static uint64_t g_vtbl_iunk[3], g_vtbl_sc[18], g_vtbl_fac[14], g_vtbl_dev[43],
    g_vtbl_ctx[115], g_vtbl_tex[11], g_vtbl_buf[11], g_vtbl_rtv[9],
    g_vtbl_vs[7], g_vtbl_ps[7];
static pthread_once_t g_vtables_once = PTHREAD_ONCE_INIT;

static uint32_t com_thunk_id(uint8_t iface_id, uint8_t slot) {
    return AOTX_W5_1_COM_THUNK_BASE + ((uint32_t)iface_id << 8) + slot;
}

uint64_t aotx_w5_1_thunk_id_to_va(uint32_t id) {
    return id ? (AOTX_W5_1_THUNK_VA_BASE + (uint64_t)id * AOTX_W5_1_THUNK_VA_STRIDE) : 0ULL;
}

static inline uint32_t va_to_thunk_id_inline(uint64_t va) {
    uint64_t d = va - AOTX_W5_1_THUNK_VA_BASE;
    if ((d & ~0xFFFF0ULL) != 0ULL || d == 0ULL)
        return 0u;
    return (uint32_t)(d >> 4);
}

uint32_t aotx_w5_1_va_to_thunk_id(uint64_t va) {
    return va_to_thunk_id_inline(va);
}

int aotx_w5_1_is_valid_thunk_va(uint64_t va) {
    uint32_t id = aotx_w5_1_va_to_thunk_id(va);
    return (id >= 1u && id <= 23u) ||
           (id >= AOTX_W5_1_COM_THUNK_BASE + 0x100u &&
            id <= AOTX_W5_1_COM_THUNK_BASE + 0x0FFFu);
}

/* Every in-range slot has a valid thunk. The dispatch default is E_NOTIMPL. */
static void init_vtable_slots(uint64_t *tbl, size_t count, uint8_t iface_id) {
    for (size_t i = 0; i < count; ++i)
        tbl[i] = aotx_w5_1_thunk_id_to_va(com_thunk_id(iface_id, (uint8_t)i));
}

static void init_vtables(void) {
#define INIT(table, iface) init_vtable_slots(table, sizeof(table) / sizeof((table)[0]), iface)
    INIT(g_vtbl_iunk, W5_1_IFACE_IUNKNOWN);
    INIT(g_vtbl_sc, W5_1_IFACE_IDXGI_SWAP_CHAIN);
    INIT(g_vtbl_fac, W5_1_IFACE_IDXGI_FACTORY1);
    INIT(g_vtbl_dev, W5_1_IFACE_ID3D11_DEVICE);
    INIT(g_vtbl_ctx, W5_1_IFACE_ID3D11_DEVICE_CONTEXT);
    INIT(g_vtbl_tex, W5_1_IFACE_ID3D11_TEXTURE2D);
    INIT(g_vtbl_buf, W5_1_IFACE_ID3D11_BUFFER);
    INIT(g_vtbl_rtv, W5_1_IFACE_ID3D11_RTV);
    INIT(g_vtbl_vs, W5_1_IFACE_ID3D11_VERTEX_SHADER);
    INIT(g_vtbl_ps, W5_1_IFACE_ID3D11_PIXEL_SHADER);
#undef INIT
}

static const uint64_t *vtable_for_iface(uint8_t iface_id) {
    switch (iface_id) {
    case W5_1_IFACE_IUNKNOWN: return g_vtbl_iunk;
    case W5_1_IFACE_IDXGI_SWAP_CHAIN: return g_vtbl_sc;
    case W5_1_IFACE_IDXGI_FACTORY1: return g_vtbl_fac;
    case W5_1_IFACE_ID3D11_DEVICE: return g_vtbl_dev;
    case W5_1_IFACE_ID3D11_DEVICE_CONTEXT: return g_vtbl_ctx;
    case W5_1_IFACE_ID3D11_TEXTURE2D: return g_vtbl_tex;
    case W5_1_IFACE_ID3D11_BUFFER: return g_vtbl_buf;
    case W5_1_IFACE_ID3D11_RTV: return g_vtbl_rtv;
    case W5_1_IFACE_ID3D11_VERTEX_SHADER: return g_vtbl_vs;
    case W5_1_IFACE_ID3D11_PIXEL_SHADER: return g_vtbl_ps;
    default: return NULL;
    }
}

static int guid_eq(const struct win64_guid *a, const struct win64_guid *b) {
    return a && b && memcmp(a, b, sizeof(struct win64_guid)) == 0;
}

static int iface_supports_guid(uint8_t iface_id, const struct win64_guid *g) {
    if (guid_eq(g, &GUID_IUNKNOWN)) return 1;
    switch (iface_id) {
    case W5_1_IFACE_IDXGI_SWAP_CHAIN:
        return guid_eq(g, &GUID_IDXGI_SWAP_CHAIN) || guid_eq(g, &GUID_IDXGI_SUBOBJ) || guid_eq(g, &GUID_IDXGI_OBJECT);
    case W5_1_IFACE_IDXGI_FACTORY1:
        return guid_eq(g, &GUID_IDXGI_FACTORY1) || guid_eq(g, &GUID_IDXGI_FACTORY) || guid_eq(g, &GUID_IDXGI_OBJECT);
    case W5_1_IFACE_ID3D11_DEVICE:
        return guid_eq(g, &GUID_ID3D11_DEVICE);
    case W5_1_IFACE_ID3D11_DEVICE_CONTEXT:
        return guid_eq(g, &GUID_ID3D11_CTX) || guid_eq(g, &GUID_ID3D11_CHILD);
    case W5_1_IFACE_ID3D11_TEXTURE2D:
        return guid_eq(g, &GUID_ID3D11_TEX2D) || guid_eq(g, &GUID_ID3D11_RES) || guid_eq(g, &GUID_ID3D11_CHILD);
    case W5_1_IFACE_ID3D11_BUFFER:
        return guid_eq(g, &GUID_ID3D11_BUFFER) || guid_eq(g, &GUID_ID3D11_RES) || guid_eq(g, &GUID_ID3D11_CHILD);
    case W5_1_IFACE_ID3D11_RTV:
        return guid_eq(g, &GUID_ID3D11_RTV) || guid_eq(g, &GUID_ID3D11_VIEW) || guid_eq(g, &GUID_ID3D11_CHILD);
    case W5_1_IFACE_ID3D11_VERTEX_SHADER:
        return guid_eq(g, &GUID_ID3D11_VS) || guid_eq(g, &GUID_ID3D11_CHILD);
    case W5_1_IFACE_ID3D11_PIXEL_SHADER:
        return guid_eq(g, &GUID_ID3D11_PS) || guid_eq(g, &GUID_ID3D11_CHILD);
    default: return 0;
    }
}

static struct aotx_w5_1_com_obj *com_obj_alloc(struct aotx_w5_1_dxgi_runtime *rt, uint8_t iface_id) {
    if (rt->com_total_created >= W5_1_MAX_IDENTITIES) return NULL;
    uint32_t slot = 0;
    while (slot < W5_1_MAX_LIVE && rt->slots[slot].active) ++slot;
    if (slot == W5_1_MAX_LIVE) return NULL;
    struct aotx_w5_1_com_obj *obj = calloc(1, sizeof(*obj));
    if (!obj) return NULL;
    struct w5_1_com_identity *guest = &rt->identities[rt->com_total_created];
    uint32_t gen = ++rt->slots[slot].generation;
    *guest = (struct w5_1_com_identity){vtable_for_iface(iface_id), slot, gen};
    rt->slots[slot].active = obj;
    rt->slots[slot].guest = guest;
    rt->slots[slot].refcount = 1u;
    rt->slots[slot].iface_id = iface_id;
    obj->slot = slot;
    obj->guest = guest;
    obj->iface_id = iface_id;
    obj->rt = rt;
    rt->com_total_created++;
    rt->com_live_objects++;
    return obj;
}

static inline struct w5_1_com_slot *check_slot(struct aotx_w5_1_dxgi_runtime *rt,
                                               uint64_t ptr, uint8_t expect_iface) {
    uint64_t offset = ptr - (uintptr_t)rt->identities;
    if ((offset & ~((uint64_t)AOTX_W5_1_ID_ARRAY_BYTES - AOTX_W5_1_ID_SIZE)) != 0ULL)
        return NULL;
    const struct w5_1_com_identity *id = (const struct w5_1_com_identity *)(uintptr_t)ptr;
    uint32_t s = id->slot;
    if (s >= W5_1_MAX_LIVE) return NULL;
    struct w5_1_com_slot *slot = &rt->slots[s];
    if (!slot->active || slot->guest != id || slot->generation != id->generation) return NULL;
    if (expect_iface > W5_1_IFACE_IUNKNOWN && slot->iface_id != expect_iface) return NULL;
    return slot;
}

static inline struct aotx_w5_1_com_obj *check_obj(struct aotx_w5_1_dxgi_runtime *rt,
                                                  uint64_t ptr, uint8_t expect_iface) {
    struct w5_1_com_slot *slot = check_slot(rt, ptr, expect_iface);
    return slot ? slot->active : NULL;
}

static inline uint32_t com_add_ref(struct aotx_w5_1_com_obj *obj) {
    if (!obj) return 0u;
    struct w5_1_com_slot *sl = &obj->rt->slots[obj->slot];
    if (sl->refcount == UINT32_MAX) return 0u;
    return ++sl->refcount;
}

static uint32_t com_release(struct aotx_w5_1_com_obj *obj);

/* W5-F4: AddRef new binding BEFORE releasing previous (safe on self-rebind). */
static int bind_com_slot(struct aotx_w5_1_com_obj **slot, struct aotx_w5_1_com_obj *next) {
    if (next && !com_add_ref(next)) return -1;
    struct aotx_w5_1_com_obj *prev = *slot;
    *slot = next;
    if (prev) com_release(prev);
    return 0;
}

static void unbind_all_context_slots(struct aotx_w5_1_dxgi_runtime *rt) {
    rt->vk.bound_vb = NULL;
    rt->vk.bound_vb_stride = 0;
    rt->vk.bound_vb_offset = 0;
    rt->vk.bound_vs = VK_NULL_HANDLE;
    rt->vk.bound_vs_id = 0;
    rt->vk.bound_ps = VK_NULL_HANDLE;
    rt->vk.bound_ps_id = 0;
    (void)bind_com_slot(&rt->bound_vb_obj, NULL);
    (void)bind_com_slot(&rt->bound_vs_obj, NULL);
    (void)bind_com_slot(&rt->bound_ps_obj, NULL);
    (void)bind_com_slot(&rt->bound_rtv_obj, NULL);
}

static uint32_t com_release(struct aotx_w5_1_com_obj *obj) {
    if (!obj) return 0u;
    struct aotx_w5_1_dxgi_runtime *rt = obj->rt;
    struct w5_1_com_slot *sl = &rt->slots[obj->slot];
    if (sl->refcount == 0u) return 0u;
    uint32_t rem = --sl->refcount;
    if (rem == 0u) {
        if (rt->immediate_ctx == obj) {
            rt->immediate_ctx = NULL;
            unbind_all_context_slots(rt);
        }
        if (rt->primary_device == obj) rt->primary_device = NULL;
        if (rt->primary_swapchain == obj) rt->primary_swapchain = NULL;
        if (rt->bound_vb_obj == obj) { rt->bound_vb_obj = NULL; rt->vk.bound_vb = NULL; }
        if (rt->bound_vs_obj == obj) { rt->bound_vs_obj = NULL; rt->vk.bound_vs = VK_NULL_HANDLE; rt->vk.bound_vs_id = 0; }
        if (rt->bound_ps_obj == obj) { rt->bound_ps_obj = NULL; rt->vk.bound_ps = VK_NULL_HANDLE; rt->vk.bound_ps_id = 0; }
        if (rt->bound_rtv_obj == obj) rt->bound_rtv_obj = NULL;
        if (rt->vk_ready) {
            if (obj->iface_id == W5_1_IFACE_ID3D11_BUFFER)
                (void)aotx_w5_1_vk_destroy_buffer(&rt->vk, &obj->vk_buf);
            else if (obj->iface_id == W5_1_IFACE_ID3D11_VERTEX_SHADER ||
                     obj->iface_id == W5_1_IFACE_ID3D11_PIXEL_SHADER)
                (void)aotx_w5_1_vk_destroy_shader(&rt->vk, &obj->vk_shader);
        }
        rt->com_total_destroyed++;
        rt->com_live_objects--;
        sl->active = NULL;
        sl->guest = NULL;
        sl->iface_id = 0u;
        free(obj);
    }
    return rem;
}

static uint64_t stack_arg(const struct aotx_w5_1_dxgi_runtime *rt,
                          const struct aotx_w5_1_thunk_frame *f, size_t idx_from_5) {
    if (idx_from_5 > (UINT64_MAX - 0x28ULL) / 8ULL) return 0;
    uint64_t offset = 0x28ULL + (uint64_t)idx_from_5 * 8ULL;
    if (f->gpr[4] > UINT64_MAX - offset) return 0;
    uint64_t addr = f->gpr[4] + offset;
    if (addr > UINT64_MAX - 8ULL || addr < rt->guest_stack_limit || addr + 8ULL > rt->guest_stack_base)
        return 0;
    uint64_t v = 0;
    memcpy(&v, (const void *)(uintptr_t)addr, 8);
    return v;
}

static int ascii_eq_ci_dll(const char *a, const char *canon_dll) {
    char buf[64];
    size_t n = 0;
    while (a && a[n] && n + 5 < sizeof(buf)) {
        buf[n] = (char)tolower((unsigned char)a[n]);
        n++;
    }
    if (!a || a[n]) return 0;
    buf[n] = '\0';
    if (n < 4 || strcmp(buf + n - 4, ".dll") != 0) strcat(buf, ".dll");
    return strcmp(buf, canon_dll) == 0;
}

uint32_t aotx_w5_1_lookup_import_thunk(const char *dll, const char *sym) {
    if (!dll || !sym) return 0;
    static const struct { const char *dll; const char *sym; uint32_t id; } TBL[] = {
        {"kernel32.dll", "ExitProcess", W5_1_THUNK_EXIT_PROCESS},
        {"kernel32.dll", "GetStdHandle", W5_1_THUNK_GET_STD_HANDLE},
        {"kernel32.dll", "WriteFile", W5_1_THUNK_WRITE_FILE},
        {"kernel32.dll", "GetLastError", W5_1_THUNK_GET_LAST_ERROR},
        {"kernel32.dll", "SetLastError", W5_1_THUNK_SET_LAST_ERROR},
        {"kernel32.dll", "GetTickCount64", W5_1_THUNK_GET_TICK_COUNT64},
        {"kernel32.dll", "QueryPerformanceCounter", W5_1_THUNK_QUERY_PERFORMANCE_COUNTER},
        {"kernel32.dll", "QueryPerformanceFrequency", W5_1_THUNK_QUERY_PERFORMANCE_FREQUENCY},
        {"kernel32.dll", "GetModuleHandleA", W5_1_THUNK_GET_MODULE_HANDLE_A},
        {"kernel32.dll", "GetProcAddress", W5_1_THUNK_GET_PROC_ADDRESS},
        {"d3d11.dll", "D3D11CreateDeviceAndSwapChain", W5_1_THUNK_D3D11_CREATE_DEV_AND_SC},
        {"dxgi.dll", "CreateDXGIFactory1", W5_1_THUNK_CREATE_DXGI_FACTORY1},
    };
    int k32 = ascii_eq_ci_dll(dll, "kernel32.dll") || ascii_eq_ci_dll(dll, "kernelbase.dll");
    int d3d = ascii_eq_ci_dll(dll, "d3d11.dll");
    int dxgi = ascii_eq_ci_dll(dll, "dxgi.dll");
    for (size_t i = 0; i < sizeof(TBL) / sizeof(TBL[0]); i++) {
        int m = (k32 && TBL[i].dll[0] == 'k') || (d3d && TBL[i].dll[1] == '3') || (dxgi && TBL[i].dll[1] == 'x');
        if (m && strcmp(TBL[i].sym, sym) == 0)
            return TBL[i].id;
    }
    return 0;
}

void aotx_w5_1_dxgi_init(struct aotx_w5_1_dxgi_runtime *rt,
                         uint64_t guest_image_base, uint64_t guest_stack_limit,
                         uint64_t guest_stack_base, uint32_t *teb_last_error) {
    memset(rt, 0, sizeof(*rt));
    rt->guest_image_base = guest_image_base;
    rt->guest_stack_limit = guest_stack_limit;
    rt->guest_stack_base = guest_stack_base;
    rt->teb_last_error_ptr = teb_last_error;
    rt->guest_exit_code = 0xFFFFFFFFU;
    pthread_once(&g_vtables_once, init_vtables);
}

int aotx_w5_1_register_window(struct aotx_w5_1_dxgi_runtime *rt, uint64_t hwnd,
                              struct ANativeWindow *window) {
    if (!rt || !hwnd) return -1;
    struct w5_1_window *entry = NULL;
    for (size_t i = 0; i < W5_1_MAX_WINDOWS; ++i) {
        if (rt->windows[i].hwnd == hwnd) { entry = &rt->windows[i]; break; }
        if (!rt->windows[i].hwnd) entry = &rt->windows[i];
    }
    if (!entry || (!window && !entry->hwnd)) return -1;
    *entry = (struct w5_1_window){window ? hwnd : 0, window};
    return 0;
}

int aotx_w5_1_dxgi_destroy(struct aotx_w5_1_dxgi_runtime *rt) {
    if (!rt) return 0;
    if (rt->vk_ready) (void)aotx_w5_1_vk_confirm_idle(&rt->vk);
    unbind_all_context_slots(rt);
    for (size_t i = 0; i < W5_1_MAX_LIVE; ++i) {
        struct aotx_w5_1_com_obj *obj = rt->slots[i].active;
        if (!obj) continue;
        rt->forced_cleanup_count++;
        rt->slots[i].refcount = 1u;
        com_release(obj);
    }
    if (rt->vk_ready) {
        if (aotx_w5_1_vk_destroy(&rt->vk) != 0)
            return -1;
        rt->vk_ready = 0;
    }
    return 0;
}

static void record_stdout(struct aotx_w5_1_dxgi_runtime *rt, const void *buf, size_t len) {
    if (!buf || !len) return;
    size_t avail = sizeof(rt->stdout_buf) - 1u - rt->stdout_len;
    size_t copy = len < avail ? len : avail;
    if (copy) {
        memcpy(rt->stdout_buf + rt->stdout_len, buf, copy);
        rt->stdout_len += copy;
        rt->stdout_buf[rt->stdout_len] = '\0';
    }
}

static int dispatch_com_method(struct aotx_w5_1_dxgi_runtime *rt,
                               uint8_t iface_id, uint8_t slot,
                               struct aotx_w5_1_thunk_frame *f) {
    rt->com_total_calls++;
    uint64_t rcx = f->gpr[1], rdx = f->gpr[2], r8 = f->gpr[8], r9 = f->gpr[9];
    struct aotx_w5_1_com_obj *self = check_obj(rt, rcx, iface_id);
    if (!self) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }

    if (slot == 0u) { /* QueryInterface */
        const struct win64_guid *riid = (const struct win64_guid *)(uintptr_t)rdx;
        uint64_t *ppv = (uint64_t *)(uintptr_t)r8;
        if (!ppv) { f->gpr[0] = W5_1_E_POINTER; return 0; }
        if (riid && iface_supports_guid(self->iface_id, riid)) {
            if (!com_add_ref(self)) { *ppv = 0; f->gpr[0] = W5_1_E_FAIL; return 0; }
            *ppv = (uintptr_t)self->guest;
            rt->qi_ok_count++;
            f->gpr[0] = W5_1_S_OK;
        } else {
            *ppv = 0;
            rt->qi_noiface_count++;
            f->gpr[0] = W5_1_E_NOINTERFACE;
        }
        return 0;
    }
    if (slot == 1u) { f->gpr[0] = com_add_ref(self); return 0; }
    if (slot == 2u) { f->gpr[0] = com_release(self); return 0; }

    switch (iface_id) {
    case W5_1_IFACE_IDXGI_SWAP_CHAIN:
        if (slot == 8u) { /* Present */
            int rc = rt->vk_ready ? aotx_w5_1_vk_present_frame(&rt->vk) : -1;
            aotx_w5_1_clobber_aapcs64_volatile();
            f->gpr[0] = (rc == 0) ? W5_1_S_OK : W5_1_E_FAIL;
            return 0;
        }
        if (slot == 9u) { /* GetBuffer */
            uint64_t *pp_surf = (uint64_t *)(uintptr_t)r9;
            const struct win64_guid *riid = (const struct win64_guid *)(uintptr_t)r8;
            if ((uint32_t)rdx != 0u || !pp_surf) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            if (riid && !iface_supports_guid(W5_1_IFACE_ID3D11_TEXTURE2D, riid)) {
                *pp_surf = 0; f->gpr[0] = W5_1_E_NOINTERFACE; return 0;
            }
            struct aotx_w5_1_com_obj *tex = com_obj_alloc(rt, W5_1_IFACE_ID3D11_TEXTURE2D);
            if (!tex) { *pp_surf = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
            tex->width = rt->vk.width; tex->height = rt->vk.height; tex->format = 28u;
            *pp_surf = (uintptr_t)tex->guest;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 12u) { /* GetDesc */
            struct dxgi_swap_chain_desc *d = (struct dxgi_swap_chain_desc *)(uintptr_t)rdx;
            if (!d) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            memset(d, 0, sizeof(*d));
            d->buffer_desc.width = rt->vk.width; d->buffer_desc.height = rt->vk.height;
            d->buffer_desc.format = 28u; d->sample_desc.count = 1u;
            d->buffer_count = 1u; d->windowed = 1;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        break;

    case W5_1_IFACE_ID3D11_DEVICE:
        if (slot == 3u) { /* CreateBuffer */
            const struct d3d11_buffer_desc *bd = (const struct d3d11_buffer_desc *)(uintptr_t)rdx;
            const struct d3d11_subresource_data *init = (const struct d3d11_subresource_data *)(uintptr_t)r8;
            uint64_t *pp_buf = (uint64_t *)(uintptr_t)r9;
            if (!bd || !pp_buf || !bd->byte_width || !rt->vk_ready) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            struct aotx_w5_1_com_obj *buf = com_obj_alloc(rt, W5_1_IFACE_ID3D11_BUFFER);
            if (!buf) { *pp_buf = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
            if (aotx_w5_1_vk_create_buffer(&rt->vk, bd->byte_width, &buf->vk_buf) != 0) {
                com_release(buf); *pp_buf = 0; f->gpr[0] = W5_1_E_FAIL; return 0;
            }
            buf->byte_width = bd->byte_width; buf->usage = bd->usage;
            buf->bind_flags = bd->bind_flags; buf->cpu_access_flags = bd->cpu_access_flags;
            if (init) {
                void *dst = NULL;
                if (!init->p_sys_mem || aotx_w5_1_vk_map_buffer(&rt->vk, &buf->vk_buf, &dst)) {
                    com_release(buf);
                    *pp_buf = 0;
                    f->gpr[0] = init->p_sys_mem ? W5_1_E_FAIL : W5_1_E_INVALIDARG;
                    return 0;
                }
                memcpy(dst, (const void *)(uintptr_t)init->p_sys_mem, bd->byte_width);
                aotx_w5_1_vk_unmap_buffer(&rt->vk, &buf->vk_buf);
            }
            *pp_buf = (uintptr_t)buf->guest;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 5u) { /* CreateTexture2D */
            const struct d3d11_texture2d_desc *td = (const struct d3d11_texture2d_desc *)(uintptr_t)rdx;
            uint64_t *pp_tex = (uint64_t *)(uintptr_t)r9;
            if (!td || !pp_tex) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            struct aotx_w5_1_com_obj *tex = com_obj_alloc(rt, W5_1_IFACE_ID3D11_TEXTURE2D);
            if (!tex) { *pp_tex = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
            tex->width = td->width; tex->height = td->height; tex->format = td->format;
            *pp_tex = (uintptr_t)tex->guest;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 9u) { /* CreateRenderTargetView */
            struct aotx_w5_1_com_obj *res = check_obj(rt, rdx, W5_1_IFACE_ID3D11_TEXTURE2D);
            uint64_t *pp_rtv = (uint64_t *)(uintptr_t)r9;
            if (!res || !pp_rtv) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            struct aotx_w5_1_com_obj *rtv = com_obj_alloc(rt, W5_1_IFACE_ID3D11_RTV);
            if (!rtv) { *pp_rtv = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
            rtv->width = res->width; rtv->height = res->height; rtv->format = res->format;
            *pp_rtv = (uintptr_t)rtv->guest;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 12u || slot == 15u) { /* CreateVertexShader / CreatePixelShader */
            const void *code = (const void *)(uintptr_t)rdx;
            size_t len = (size_t)r8;
            uint64_t *pp_sh = (uint64_t *)(uintptr_t)stack_arg(rt, f, 0);
            if (!code || !len || !pp_sh || !rt->vk_ready) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            int is_vs = (slot == 12u);
            struct aotx_w5_1_com_obj *sh = com_obj_alloc(
                rt, is_vs ? W5_1_IFACE_ID3D11_VERTEX_SHADER : W5_1_IFACE_ID3D11_PIXEL_SHADER);
            if (!sh) { *pp_sh = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
            if (aotx_w5_1_vk_create_shader(&rt->vk, code, len, is_vs, &sh->vk_shader) != 0) {
                com_release(sh); *pp_sh = 0; f->gpr[0] = W5_1_E_INVALIDARG; return 0;
            }
            *pp_sh = (uintptr_t)sh->guest;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 40u) { /* GetImmediateContext */
            uint64_t *pp_ctx = (uint64_t *)(uintptr_t)rdx;
            if (pp_ctx && rt->immediate_ctx) {
                if (!com_add_ref(rt->immediate_ctx)) { *pp_ctx = 0; return 0; }
                *pp_ctx = (uintptr_t)rt->immediate_ctx->guest;
            }
            return 0;
        }
        break;

    case W5_1_IFACE_ID3D11_DEVICE_CONTEXT:
        if (slot == 9u) { /* PSSetShader */
            struct aotx_w5_1_com_obj *ps = NULL;
            if (rdx) {
                ps = check_obj(rt, rdx, W5_1_IFACE_ID3D11_PIXEL_SHADER);
                if (!ps) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            }
            if (bind_com_slot(&rt->bound_ps_obj, ps) != 0) { f->gpr[0] = W5_1_E_FAIL; return 0; }
            rt->vk.bound_ps_id = ps ? ps->vk_shader.id : 0;
            rt->vk.bound_ps = ps ? ps->vk_shader.module : VK_NULL_HANDLE;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 11u) { /* VSSetShader */
            struct aotx_w5_1_com_obj *vs = NULL;
            if (rdx) {
                vs = check_obj(rt, rdx, W5_1_IFACE_ID3D11_VERTEX_SHADER);
                if (!vs) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            }
            if (bind_com_slot(&rt->bound_vs_obj, vs) != 0) { f->gpr[0] = W5_1_E_FAIL; return 0; }
            rt->vk.bound_vs_id = vs ? vs->vk_shader.id : 0;
            rt->vk.bound_vs = vs ? vs->vk_shader.module : VK_NULL_HANDLE;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 13u) { /* Draw */
            if (!rt->vk_ready ||
                !aotx_w5_1_vk_valid_vb(&rt->vk, rt->vk.bound_vb, rt->vk.bound_vb_stride,
                                       rt->vk.bound_vb_offset, (uint32_t)r8, (uint32_t)rdx)) {
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            f->gpr[0] = W5_1_S_OK;
            rt->vk.draw_vertex_count = (uint32_t)rdx;
            rt->vk.draw_first_vertex = (uint32_t)r8;
            rt->vk.has_draw = 1;
            return 0;
        }
        if (slot == 14u) { /* Map */
            struct aotx_w5_1_com_obj *buf = check_obj(rt, rdx, W5_1_IFACE_ID3D11_BUFFER);
            struct d3d11_mapped_subresource *mapped =
                (struct d3d11_mapped_subresource *)(uintptr_t)stack_arg(rt, f, 1);
            if (!buf || !mapped || !rt->vk_ready) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            void *vk_ptr = NULL;
            if (aotx_w5_1_vk_map_buffer(&rt->vk, &buf->vk_buf, &vk_ptr) != 0) {
                f->gpr[0] = W5_1_E_FAIL; return 0;
            }
            mapped->p_data = (uint64_t)(uintptr_t)vk_ptr;
            mapped->row_pitch = buf->byte_width;
            mapped->depth_pitch = buf->byte_width;
            rt->map_calls++;
            if (!rt->first_mapped_vk_ptr) rt->first_mapped_vk_ptr = mapped->p_data;
            rt->last_mapped_vk_ptr = mapped->p_data;
            aotx_w5_1_clobber_aapcs64_volatile();
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 15u) { /* Unmap */
            struct aotx_w5_1_com_obj *buf = check_obj(rt, rdx, W5_1_IFACE_ID3D11_BUFFER);
            if (buf && rt->vk_ready && buf->vk_buf.is_mapped) {
                aotx_w5_1_vk_unmap_buffer(&rt->vk, &buf->vk_buf);
                rt->unmap_calls++;
            }
            aotx_w5_1_clobber_aapcs64_volatile();
            return 0;
        }
        if (slot == 18u) { /* IASetVertexBuffers */
            const uint64_t *pp_vbs = (const uint64_t *)(uintptr_t)r9;
            const uint32_t *strides = (const uint32_t *)(uintptr_t)stack_arg(rt, f, 0);
            const uint32_t *offsets = (const uint32_t *)(uintptr_t)stack_arg(rt, f, 1);
            if (!rt->vk_ready || (uint32_t)rdx != 0u) {
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            if ((uint32_t)r8 == 0u || (pp_vbs && pp_vbs[0] == 0ULL)) {
                (void)bind_com_slot(&rt->bound_vb_obj, NULL);
                rt->vk.bound_vb = NULL;
                rt->vk.bound_vb_stride = 0;
                rt->vk.bound_vb_offset = 0;
                f->gpr[0] = W5_1_S_OK;
                return 0;
            }
            struct aotx_w5_1_com_obj *vb = pp_vbs
                ? check_obj(rt, pp_vbs[0], W5_1_IFACE_ID3D11_BUFFER) : NULL;
            if (!vb || !strides || !offsets ||
                !aotx_w5_1_vk_valid_vb(&rt->vk, &vb->vk_buf, strides[0], offsets[0], 0, 0)) {
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            if (bind_com_slot(&rt->bound_vb_obj, vb) != 0) {
                f->gpr[0] = W5_1_E_FAIL;
                return 0;
            }
            rt->vk.bound_vb = &vb->vk_buf;
            rt->vk.bound_vb_stride = strides[0];
            rt->vk.bound_vb_offset = offsets[0];
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 33u) { /* OMSetRenderTargets */
            const uint64_t *pp_rtvs = (const uint64_t *)(uintptr_t)r8;
            struct aotx_w5_1_com_obj *rtv = NULL;
            if ((uint32_t)rdx >= 1u && pp_rtvs && pp_rtvs[0] != 0ULL) {
                rtv = check_obj(rt, pp_rtvs[0], W5_1_IFACE_ID3D11_RTV);
                if (!rtv) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
            }
            if (bind_com_slot(&rt->bound_rtv_obj, rtv) != 0) { f->gpr[0] = W5_1_E_FAIL; return 0; }
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 44u) { /* RSSetViewports (W5-F5: validate VUID-VkViewport-width-01770) */
            const struct d3d11_viewport *vp = (const struct d3d11_viewport *)(uintptr_t)r8;
            if (!rt->vk_ready || (uint32_t)rdx < 1u || !vp) {
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            struct aotx_w5_1_vk_viewport cand = {
                vp->top_left_x, vp->top_left_y, vp->width, vp->height, vp->min_depth, vp->max_depth};
            if (!aotx_w5_1_vk_valid_viewport(&rt->vk, &cand)) {
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            rt->vk.viewport = cand;
            rt->vk.has_viewport = 1;
            if (vp->width == (float)rt->vk.width && vp->height == (float)rt->vk.height)
                rt->viewport_set_ok = 1;
            f->gpr[0] = W5_1_S_OK;
            return 0;
        }
        if (slot == 50u) { /* ClearRenderTargetView */
            const float *rgba = (const float *)(uintptr_t)r8;
            if (rgba) memcpy(rt->vk.clear_rgba, rgba, 16);
            return 0;
        }
        if (slot == 55u) { /* SetResourceMinLOD (Win64 positional float in XMM2!) */
            memcpy(&rt->vk.min_lod_test_val, f->xmm[2], sizeof(float));
            return 0;
        }
        if (slot == 56u) { /* GetResourceMinLOD -> float in XMM0 */
            memset(f->xmm[0], 0, 16);
            memcpy(f->xmm[0], &rt->vk.min_lod_test_val, sizeof(float));
            return 0;
        }
        break;

    case W5_1_IFACE_ID3D11_TEXTURE2D:
        if (slot == 10u) {
            struct d3d11_texture2d_desc *td = (struct d3d11_texture2d_desc *)(uintptr_t)rdx;
            if (td) {
                memset(td, 0, sizeof(*td));
                td->width = self->width; td->height = self->height;
                td->mip_levels = 1u; td->array_size = 1u;
                td->format = self->format; td->sample_desc.count = 1u;
            }
            return 0;
        }
        break;
    case W5_1_IFACE_ID3D11_BUFFER:
        if (slot == 10u) {
            struct d3d11_buffer_desc *bd = (struct d3d11_buffer_desc *)(uintptr_t)rdx;
            if (bd) {
                memset(bd, 0, sizeof(*bd));
                bd->byte_width = self->byte_width; bd->usage = self->usage;
                bd->bind_flags = self->bind_flags; bd->cpu_access_flags = self->cpu_access_flags;
            }
            return 0;
        }
        break;
    case W5_1_IFACE_IDXGI_FACTORY1:
        if (slot == 13u) { f->gpr[0] = 1; return 0; }
        break;
    default: break;
    }
    f->gpr[0] = W5_1_E_NOTIMPL;
    return 0;
}

static __attribute__((noinline)) int dispatch_thunk_slow(
    struct aotx_w5_1_dxgi_runtime *rt, uint32_t id,
    struct aotx_w5_1_thunk_frame *f) {
    if (id >= AOTX_W5_1_COM_THUNK_BASE + 0x100u) {
        uint32_t rel = id - AOTX_W5_1_COM_THUNK_BASE;
        return dispatch_com_method(rt, (uint8_t)(rel >> 8), (uint8_t)(rel & 0xFFu), f);
    }

    uint64_t rcx = f->gpr[1], rdx = f->gpr[2], r8 = f->gpr[8], r9 = f->gpr[9];
    switch (id) {
    case W5_1_THUNK_EXIT_PROCESS:
        rt->guest_exit_code = (uint32_t)rcx;
        rt->guest_exited = 1;
        return 1;
    case W5_1_THUNK_GET_STD_HANDLE: {
        int32_t kind = (int32_t)(uint32_t)rcx;
        f->gpr[0] = (kind == -11) ? HANDLE_STDOUT : (kind == -12) ? HANDLE_STDERR : UINT64_MAX;
        return 0;
    }
    case W5_1_THUNK_WRITE_FILE: {
        const void *buf = (const void *)(uintptr_t)rdx;
        uint32_t len = (uint32_t)r8;
        uint32_t *written = (uint32_t *)(uintptr_t)r9;
        int fd = (rcx == HANDLE_STDOUT) ? STDOUT_FILENO : (rcx == HANDLE_STDERR) ? STDERR_FILENO : -1;
        if (fd < 0 || (!buf && len > 0)) {
            if (rt->teb_last_error_ptr) *rt->teb_last_error_ptr = ERROR_INVALID_PARAMETER;
            f->gpr[0] = 0; return 0;
        }
        ssize_t done = len ? write(fd, buf, len) : 0;
        if (done < 0) { f->gpr[0] = 0; return 0; }
        if (rcx == HANDLE_STDOUT) record_stdout(rt, buf, (size_t)done);
        if (written) *written = (uint32_t)done;
        f->gpr[0] = 1;
        return 0;
    }
    case W5_1_THUNK_GET_LAST_ERROR:
        f->gpr[0] = rt->teb_last_error_ptr ? *rt->teb_last_error_ptr : 0u;
        return 0;
    case W5_1_THUNK_SET_LAST_ERROR:
        if (rt->teb_last_error_ptr) *rt->teb_last_error_ptr = (uint32_t)rcx;
        return 0;
    case W5_1_THUNK_GET_TICK_COUNT64: {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        f->gpr[0] = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
        return 0;
    }
    case W5_1_THUNK_QUERY_PERFORMANCE_COUNTER: {
        int64_t *out = (int64_t *)(uintptr_t)rcx;
        if (!out) { f->gpr[0] = 0; return 0; }
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        *out = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
        f->gpr[0] = 1;
        return 0;
    }
    case W5_1_THUNK_QUERY_PERFORMANCE_FREQUENCY: {
        int64_t *out = (int64_t *)(uintptr_t)rcx;
        if (!out) { f->gpr[0] = 0; return 0; }
        *out = 1000000000LL; f->gpr[0] = 1;
        return 0;
    }
    case W5_1_THUNK_GET_MODULE_HANDLE_A: {
        const char *name = (const char *)(uintptr_t)rcx;
        if (!name) { f->gpr[0] = rt->guest_image_base; return 0; }
        if (ascii_eq_ci_dll(name, "kernel32.dll")) f->gpr[0] = AOTX_W5_1_HMOD_KERNEL32;
        else if (ascii_eq_ci_dll(name, "kernelbase.dll")) f->gpr[0] = AOTX_W5_1_HMOD_KERNELBASE;
        else if (ascii_eq_ci_dll(name, "d3d11.dll")) f->gpr[0] = AOTX_W5_1_HMOD_D3D11;
        else if (ascii_eq_ci_dll(name, "dxgi.dll")) f->gpr[0] = AOTX_W5_1_HMOD_DXGI;
        else { if (rt->teb_last_error_ptr) *rt->teb_last_error_ptr = ERROR_MOD_NOT_FOUND; f->gpr[0] = 0; }
        return 0;
    }
    case W5_1_THUNK_GET_PROC_ADDRESS: {
        const char *sym = (const char *)(uintptr_t)rdx;
        const char *dll = (rcx == AOTX_W5_1_HMOD_KERNEL32) ? "kernel32.dll"
                        : (rcx == AOTX_W5_1_HMOD_KERNELBASE) ? "kernelbase.dll"
                        : (rcx == AOTX_W5_1_HMOD_D3D11) ? "d3d11.dll"
                        : (rcx == AOTX_W5_1_HMOD_DXGI) ? "dxgi.dll" : NULL;
        if (dll && sym && (uintptr_t)sym >= 0x10000u) {
            uint32_t tid = aotx_w5_1_lookup_import_thunk(dll, sym);
            if (tid) { f->gpr[0] = aotx_w5_1_thunk_id_to_va(tid); return 0; }
        }
        if (rt->teb_last_error_ptr) *rt->teb_last_error_ptr = ERROR_PROC_NOT_FOUND;
        f->gpr[0] = 0;
        return 0;
    }
    case W5_1_THUNK_D3D11_CREATE_DEV_AND_SC: {
        const struct dxgi_swap_chain_desc *scd =
            (const struct dxgi_swap_chain_desc *)(uintptr_t)stack_arg(rt, f, 3);
        uint64_t *pp_sc = (uint64_t *)(uintptr_t)stack_arg(rt, f, 4);
        uint64_t *pp_dev = (uint64_t *)(uintptr_t)stack_arg(rt, f, 5);
        uint32_t *p_fl = (uint32_t *)(uintptr_t)stack_arg(rt, f, 6);
        uint64_t *pp_ctx = (uint64_t *)(uintptr_t)stack_arg(rt, f, 7);
        uint32_t w = (scd && scd->buffer_desc.width) ? scd->buffer_desc.width : 256u;
        uint32_t h = (scd && scd->buffer_desc.height) ? scd->buffer_desc.height : 256u;
        if (pp_sc) *pp_sc = 0;
        if (pp_dev) *pp_dev = 0;
        if (pp_ctx) *pp_ctx = 0;
        struct ANativeWindow *win = NULL;
        if (scd && scd->output_window) {
            for (size_t i = 0; i < W5_1_MAX_WINDOWS; ++i)
                if (rt->windows[i].hwnd == scd->output_window) win = rt->windows[i].window;
            if (!win) { f->gpr[0] = W5_1_E_INVALIDARG; return 0; }
        }
        if (!rt->vk_ready) {
            if (aotx_w5_1_vk_init(&rt->vk, w, h) != 0) { f->gpr[0] = W5_1_E_FAIL; return 0; }
            rt->vk_ready = 1;
        }
        if (win && aotx_w5_1_vk_bind_surface(&rt->vk, win)) {
            f->gpr[0] = W5_1_E_FAIL;
            return 0;
        }
        struct aotx_w5_1_com_obj *sc_obj = NULL, *dev_obj = NULL, *ctx_obj = NULL;
        if (pp_sc) { if (!(sc_obj = com_obj_alloc(rt, W5_1_IFACE_IDXGI_SWAP_CHAIN))) goto oom; rt->primary_swapchain = sc_obj; *pp_sc = (uintptr_t)sc_obj->guest; }
        if (pp_dev) { if (!(dev_obj = com_obj_alloc(rt, W5_1_IFACE_ID3D11_DEVICE))) goto oom; rt->primary_device = dev_obj; *pp_dev = (uintptr_t)dev_obj->guest; }
        if (pp_ctx) { if (!(ctx_obj = com_obj_alloc(rt, W5_1_IFACE_ID3D11_DEVICE_CONTEXT))) goto oom; rt->immediate_ctx = ctx_obj; *pp_ctx = (uintptr_t)ctx_obj->guest; }
        if (p_fl) *p_fl = 0xB000u;
        f->gpr[0] = W5_1_S_OK;
        return 0;
    oom:
        if (pp_sc) *pp_sc = 0;
        if (pp_dev) *pp_dev = 0;
        if (pp_ctx) *pp_ctx = 0;
        if (sc_obj) com_release(sc_obj);
        if (dev_obj) com_release(dev_obj);
        if (ctx_obj) com_release(ctx_obj);
        f->gpr[0] = W5_1_E_OUTOFMEMORY;
        return 0;
    }
    case W5_1_THUNK_CREATE_DXGI_FACTORY1: {
        const struct win64_guid *riid = (const struct win64_guid *)(uintptr_t)rcx;
        uint64_t *pp_fac = (uint64_t *)(uintptr_t)rdx;
        if (!pp_fac) { f->gpr[0] = W5_1_E_POINTER; return 0; }
        if (riid && !iface_supports_guid(W5_1_IFACE_IDXGI_FACTORY1, riid)) {
            *pp_fac = 0; f->gpr[0] = W5_1_E_NOINTERFACE; return 0;
        }
        struct aotx_w5_1_com_obj *fac = com_obj_alloc(rt, W5_1_IFACE_IDXGI_FACTORY1);
        if (!fac) { *pp_fac = 0; f->gpr[0] = W5_1_E_OUTOFMEMORY; return 0; }
        *pp_fac = (uintptr_t)fac->guest;
        f->gpr[0] = W5_1_S_OK;
        return 0;
    }
    default: return -1;
    }
}

/* Leaf fast path for IUnknown::AddRef (slot 1) & IUnknown::Release (slot 2 when
 * refcount > 1) using packed 32B slots with 0 callee-saved spills and 0 heap
 * chasing; preserves 100% of validation, saturation, and com_total_calls. */
int aotx_w5_1_thunk_dispatch(struct aotx_w5_1_dxgi_runtime *rt,
                             uint64_t thunk_va,
                             struct aotx_w5_1_thunk_frame *f) {
    uint32_t id = va_to_thunk_id_inline(thunk_va);
    if (!rt || !f || !id) return -1;
    if (id >= AOTX_W5_1_COM_THUNK_BASE + 0x100u) {
        uint32_t rel = id - AOTX_W5_1_COM_THUNK_BASE;
        uint8_t method_slot = (uint8_t)(rel & 0xFFu);
        if (method_slot == 1u || method_slot == 2u) {
            struct w5_1_com_slot *sl = check_slot(rt, f->gpr[1], (uint8_t)(rel >> 8));
            if (!sl) {
                rt->com_total_calls++;
                f->gpr[0] = W5_1_E_INVALIDARG;
                return 0;
            }
            uint32_t rc = sl->refcount;
            if (method_slot == 1u) {
                rt->com_total_calls++;
                if (rc == UINT32_MAX) {
                    f->gpr[0] = 0u;
                    return 0;
                }
                sl->refcount = ++rc;
                f->gpr[0] = rc;
                return 0;
            }
            if (rc > 1u) {
                rt->com_total_calls++;
                sl->refcount = --rc;
                f->gpr[0] = rc;
                return 0;
            }
            /* rc <= 1u: fall through to dispatch_thunk_slow (increments com_total_calls once). */
        }
    }
    return dispatch_thunk_slow(rt, id, f);
}
