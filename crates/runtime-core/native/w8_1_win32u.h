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
