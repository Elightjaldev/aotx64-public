#ifndef AOTX_WIN32U_VK_HELPER
/* Included in the Android Wine 11 nulldrv (driver.c). Only the Wine queue
 * thread calls USER/GDI. Dirty notifications from dce.c hold a surface lock,
 * so they must neither compose nor enter the server. */
#include <dlfcn.h>
#include <stdatomic.h>

typedef int (*input_cb)(unsigned,int,int,unsigned,unsigned);
static int (*sb_frame)(const void *,int,int,int,int);
static int (*sb_fd)(void);
static int (*sb_drain)(input_cb);
static void (*sb_dirty)(void);
static pthread_once_t sb_once = PTHREAD_ONCE_INIT;
static _Atomic DWORD sb_owner;

static void sb_load(void)
{
    const char *path = getenv("AOTX_SURFACE_BRIDGE_PATH");
    void *lib;
    if (!path || !getenv("AOTX_SURFACE_SOCK") || !(lib = dlopen(path, RTLD_NOW|RTLD_LOCAL))) return;
    sb_frame = dlsym(lib, "aotx_sb_publish_gdi_frame");
    sb_fd = dlsym(lib, "aotx_sb_input_fd");
    sb_drain = dlsym(lib, "aotx_sb_drain_input");
    sb_dirty = dlsym(lib, "aotx_sb_dirty");
}

/* Like winex11.drv: wake a message queue via its display fd. No polling
 * timeout hacks in GetMessage, and no fabricated TEB on the IPC pthread. */
static void sb_bind_queue(void)
{
    HANDLE handle;
    int fd, status;
    DWORD expected = 0;
    pthread_once(&sb_once, sb_load);
    if (!sb_fd || !sb_frame || !sb_drain || !sb_dirty) return;
    if (atomic_compare_exchange_strong(&sb_owner, &expected, GetCurrentThreadId()))
    {
        fd = sb_fd();
        if (fd < 0 || wine_server_fd_to_handle(fd, GENERIC_READ|SYNCHRONIZE, 0, &handle))
        {
            atomic_store(&sb_owner, 0);
            return;
        }
        SERVER_START_REQ(set_queue_fd)
        {
            req->handle = wine_server_obj_handle(handle);
            status = wine_server_call(req);
        }
        SERVER_END_REQ;
        NtClose(handle);
        if (status) { atomic_store(&sb_owner, 0); return; }
    }
}

void aotx_window_dirty(void)
{
    sb_bind_queue();
    if (atomic_load(&sb_owner)) sb_dirty();
}

static int sb_send(unsigned type, int x, int y, unsigned data, unsigned flags)
{
    INPUT in = {.type = type};
    if (type == INPUT_MOUSE)
    {
        if (flags & MOUSEEVENTF_ABSOLUTE)
        {
            RECT r = get_virtual_screen_rect(0, MDT_RAW_DPI);
            x = r.left + ((UINT)x * (r.right - r.left) >> 16);
            y = r.top + ((UINT)y * (r.bottom - r.top) >> 16);
        }
        in.mi.dx = x; in.mi.dy = y;
        in.mi.mouseData = data; in.mi.dwFlags = flags;
    }
    else if (type == INPUT_KEYBOARD)
    {
        in.ki.wVk = x; in.ki.wScan = y;
        in.ki.dwFlags = flags;
    }
    else return 0;
    return send_hardware_message(get_desktop_window(), 0, &in, 0) == 0;
}

/* Snapshot one DIB, clipping both the padded surface and its visible area.
 * window_surface_get pins it even if another thread destroys the HWND. */
static BOOL sb_blit(HWND hwnd, RECT screen, DWORD *dst, int pitch)
{
    char buf[FIELD_OFFSET(BITMAPINFO, bmiColors[256])];
    BITMAPINFO *bi = (BITMAPINFO *)buf;
    struct window_rects wr;
    struct window_surface *s;
    const DWORD *src;
    RECT r;
    int width, height, x, y, row;
    BOOL copied = FALSE;
    if (!is_window_visible(hwnd) || is_iconic(hwnd) ||
        !get_window_rects(hwnd, COORDS_SCREEN, &wr, 0) ||
        !intersect_rect(&r, &screen, &wr.visible) || !(s = window_surface_get(hwnd))) return FALSE;
    window_surface_lock(s);
    if (s == &dummy_surface || !(src = window_surface_get_color(s, bi)) || bi->bmiHeader.biBitCount != 32) goto done;
    width = bi->bmiHeader.biWidth;
    height = abs(bi->bmiHeader.biHeight);
    x = wr.visible.left + s->rect.left;
    y = wr.visible.top + s->rect.top;
    r.left = max(r.left, x); r.top = max(r.top, y);
    r.right = min(r.right, x + width); r.bottom = min(r.bottom, y + height);
    if (IsRectEmpty(&r)) goto done;
    for (row = r.top; row < r.bottom; ++row)
    {
        int sy = bi->bmiHeader.biHeight < 0 ? row - y : height - 1 - (row - y);
        DWORD *d = dst + (row - screen.top) * pitch + (r.left - screen.left);
        const DWORD *p = src + (size_t)sy * width + (r.left - x);
        memcpy(d, p, (r.right - r.left) * 4);
    }
    copied = TRUE;
done:
    window_surface_unlock(s);
    window_surface_release(s);
    return copied;
}

static void sb_compose(void)
{
    RECT screen = get_virtual_screen_rect(0, MDT_RAW_DPI);
    int w = screen.right - screen.left, h = screen.bottom - screen.top, i;
    BITMAPINFO bi = {{sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB}};
    HBITMAP bitmap;
    HDC dc;
    DWORD *bits, bg;
    HWND *list;
    CURSORINFO ci = {sizeof(ci)};
    BOOL copied;
    if (w <= 0 || h <= 0 || w > 2560 || h > 1440) return;
    bitmap = NtGdiCreateDIBSection(0, NULL, 0, &bi, DIB_RGB_COLORS, 0, 0, 0, (void **)&bits);
    if (!bitmap) return;
    bg = get_sys_color(COLOR_BACKGROUND);
    bg = RGB(GetBValue(bg), GetGValue(bg), GetRValue(bg));
    for (i = 0; i < w*h; i++) bits[i] = bg;
    copied = sb_blit(get_desktop_window(), screen, bits, w);
    if ((list = list_window_children(0)))
    {
        for (i = 0; list[i]; ++i) ;
        while (i) copied |= sb_blit(list[--i], screen, bits, w);
        free(list);
    }
    if (copied && NtUserGetCursorInfo(&ci) && (ci.flags & CURSOR_SHOWING) && !ci.hCursor)
        ci.hCursor = LoadImageW(0, (WCHAR *)IDC_ARROW, IMAGE_CURSOR, 0, 0, LR_SHARED|LR_DEFAULTSIZE);
    if (ci.hCursor && (ci.flags & CURSOR_SHOWING) && (dc = NtGdiCreateCompatibleDC(0)))
    {
        ICONINFO ii = {0};
        NtGdiSelectBitmap(dc, bitmap);
        NtUserGetIconInfo(ci.hCursor, &ii, NULL, NULL, NULL, 0);
        NtUserDrawIconEx(dc, ci.ptScreenPos.x - ii.xHotspot - screen.left,
                         ci.ptScreenPos.y - ii.yHotspot - screen.top, ci.hCursor, 0,0,0,0,DI_NORMAL);
        if (ii.hbmColor) NtGdiDeleteObjectApp(ii.hbmColor);
        if (ii.hbmMask) NtGdiDeleteObjectApp(ii.hbmMask);
        NtGdiDeleteObjectApp(dc);
    }
    if (copied) sb_frame(bits, w, h, w*4, 0);
    NtGdiDeleteObjectApp(bitmap);
}
#else /* AOTX_WIN32U_VK_HELPER */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define AOTX_WIN32U_VK_SANITIZER_V1 1

/* Wine's winevulkan thunk64_vkCreateDevice allocates VkDeviceCreateInfo and
 * its pNext feature structs from an uninitialized stack conversion_context
 * buffer (dlls/winevulkan/vulkan_private.h:66, vulkan_thunks.c:56699,56706),
 * leaving 4-byte struct padding words containing stale stack residue.
 * Qualcomm Adreno Vulkan Driver 0.800.36 rejects such structs with
 * VK_ERROR_FEATURE_NOT_PRESENT (-8) even when every requested feature bit is
 * supported (diffs=0, pad_nz=12 -> r_zpad=0 on RMX5051). */
static __attribute__((noinline)) void aotx_vk_zero_stack(void)
{
    volatile unsigned char buf[16384];
    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = 0;
}

static inline unsigned int aotx_vk_pnext_tail_pad_offset(uint32_t stype)
{
    switch (stype)
    {
    case 1000059000u: return 236u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2 */
    case 51u:         return 204u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES */
    case 53u:         return 76u;  /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES */
    case 55u:         return 100u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_4_FEATURES */
    case 1000455000u: return 140u; /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_3_FEATURES_EXT */
    case 1000251000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FRAGMENT_SHADER_INTERLOCK_FEATURES_EXT */
    case 1000272000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAP_MEMORY_PLACED_FEATURES_EXT */
    case 1000286000u: return 28u;  /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT/KHR */
    case 1000102000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_CLIP_ENABLE_FEATURES_EXT */
    case 1000238000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PRIORITY_FEATURES_EXT */
    case 1000248000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR */
    case 1000275000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SWAPCHAIN_MAINTENANCE_1_FEATURES_EXT */
    case 1000294001u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR */
    case 1000320000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GRAPHICS_PIPELINE_LIBRARY_FEATURES_EXT */
    case 1000339000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT */
    case 1000392000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTI_DRAW_FEATURES_EXT */
    case 1000412000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PAGEABLE_DEVICE_LOCAL_MEMORY_FEATURES_EXT */
    case 1000422000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_NON_SEAMLESS_CUBE_MAP_FEATURES_EXT */
    case 1000462000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_MODULE_IDENTIFIER_FEATURES_EXT */
    case 1000470000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES_KHR */
    case 1000546000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_POOL_OVERALLOCATION_FEATURES_NV */
    case 1000555000u:              /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAW_ACCESS_CHAINS_FEATURES_NV */
    case 1000562000u: return 20u;  /* VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_7_FEATURES_KHR */
    default:          return 0u;
    }
}

static inline unsigned int aotx_vk_clear_u32_pad(unsigned char *base, size_t off)
{
    uint32_t v = 0, zero = 0;
    memcpy(&v, base + off, sizeof(v));
    if (!v) return 0u;
    memcpy(base + off, &zero, sizeof(zero));
    return 1u;
}

static inline unsigned int aotx_vk_sanitize_device_create_info(void *ci_ptr)
{
    unsigned char *ci = (unsigned char *)ci_ptr;
    unsigned char *node = NULL;
    unsigned int cleared = 0u, steps = 0u;
    if (!ci) return 0u;
    /* VkDeviceCreateInfo 64-bit ABI padding holes: +4 (sType..pNext),
     * +36 (enabledLayerCount..ppEnabledLayerNames), +52 (enabledExtensionCount..ppEnabledExtensionNames). */
    cleared += aotx_vk_clear_u32_pad(ci, 4u);
    cleared += aotx_vk_clear_u32_pad(ci, 36u);
    cleared += aotx_vk_clear_u32_pad(ci, 52u);
    memcpy(&node, ci + 8u, sizeof(node));
    while (node && steps++ < 128u)
    {
        uint32_t stype = 0u;
        unsigned int tail_off;
        unsigned char *next = NULL;
        memcpy(&stype, node, sizeof(stype));
        cleared += aotx_vk_clear_u32_pad(node, 4u);
        tail_off = aotx_vk_pnext_tail_pad_offset(stype);
        if (tail_off) cleared += aotx_vk_clear_u32_pad(node, tail_off);
        memcpy(&next, node + 8u, sizeof(next));
        node = next;
    }
    return cleared;
}
#endif /* !AOTX_WIN32U_VK_HELPER */
