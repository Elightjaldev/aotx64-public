/* W7-2a LD_PRELOAD Wine path + AImageReader -> ANativeWindow live frame bridge.
 * DT_NEEDED <= {libc.so, libdl.so}, 0 x18/w18, 0 __emutls_get_address, 0 W+X. */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"
#include "w8_2c_pixels.h"
#ifndef __ANDROID__
/* Never interpose on the host sanitizer/runtime. */
#define dlopen sb_test_dlopen
#define realpath sb_test_realpath
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

typedef struct AImageReader AImageReader;
typedef struct AImage AImage;
struct ANativeWindow;
typedef struct { void *context; void (*onImageAvailable)(void *, AImageReader *); } AImageReader_ImageListener;

typedef void *(*pfn_dlopen_t)(const char *, int);
typedef void *(*pfn_loader_dlopen_t)(const char *, int, const void *);
typedef char *(*pfn_realpath_t)(const char *, char *);
typedef int32_t (*pfn_ir_new)(int32_t, int32_t, int32_t, int32_t, AImageReader **);
typedef int32_t (*pfn_ir_new_u)(int32_t, int32_t, int32_t, uint64_t, int32_t, AImageReader **);
typedef void    (*pfn_ir_del)(AImageReader *);
typedef int32_t (*pfn_ir_win)(AImageReader *, struct ANativeWindow **);
typedef int32_t (*pfn_ir_lst)(AImageReader *, AImageReader_ImageListener *);
typedef int32_t (*pfn_ir_acq)(AImageReader *, AImage **);
typedef void    (*pfn_im_del)(AImage *);
typedef int32_t (*pfn_im_i32)(const AImage *, int32_t *);
typedef int32_t (*pfn_im_pi32)(const AImage *, int, int32_t *);
typedef int32_t (*pfn_im_pdata)(const AImage *, int, uint8_t **, int *);

static _Atomic(pfn_dlopen_t)        g_real_dlopen;
static _Atomic(pfn_loader_dlopen_t) g_loader_dlopen;
static _Atomic(pfn_realpath_t)      g_real_realpath;
static pthread_mutex_t g_sb_lock = PTHREAD_MUTEX_INITIALIZER;

static struct {
    bool media_init; void *media_lib;
    pfn_ir_new fn_new; pfn_ir_new_u fn_new_usage; pfn_ir_del fn_delete;
    pfn_ir_win fn_get_window; pfn_ir_lst fn_set_listener;
    pfn_ir_acq fn_acquire_latest, fn_acquire_next;
    pfn_im_del fn_image_delete; pfn_im_i32 fn_get_width, fn_get_height;
    pfn_im_pdata fn_get_plane_data; pfn_im_pi32 fn_get_row_stride, fn_get_pixel_stride;
    int sock_fd, shm_fd;
    uint8_t *shm_ptr; size_t shm_size;
    uint32_t slot_bytes, frame_seq, last_paused, last_cap_w, last_cap_h;
    uint64_t last_connect_fail_ns;
} g_sb = { .sock_fd = -1, .shm_fd = -1 };

static uint64_t sb_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static pfn_loader_dlopen_t sb_loader_dlopen(void) {
    pfn_loader_dlopen_t fn = atomic_load_explicit(&g_loader_dlopen, memory_order_acquire);
    if (!fn) {
        fn = (pfn_loader_dlopen_t)dlsym(RTLD_NEXT, "__loader_dlopen");
        if (!fn) fn = (pfn_loader_dlopen_t)dlsym(RTLD_DEFAULT, "__loader_dlopen");
        if (fn) atomic_store_explicit(&g_loader_dlopen, fn, memory_order_release);
    }
    return fn;
}
static pfn_dlopen_t sb_real_dlopen(void) {
    pfn_dlopen_t fn = atomic_load_explicit(&g_real_dlopen, memory_order_acquire);
    if (!fn && (fn = (pfn_dlopen_t)dlsym(RTLD_NEXT, "dlopen")))
        atomic_store_explicit(&g_real_dlopen, fn, memory_order_release);
    return fn;
}
static pfn_realpath_t sb_real_realpath(void) {
    pfn_realpath_t fn = atomic_load_explicit(&g_real_realpath, memory_order_acquire);
    if (!fn && (fn = (pfn_realpath_t)dlsym(RTLD_NEXT, "realpath")))
        atomic_store_explicit(&g_real_realpath, fn, memory_order_release);
    return fn;
}
static const char *sb_base(const char *p) { const char *s = p ? strrchr(p, '/') : NULL; return s ? s + 1 : (p ? p : ""); }
static bool sb_ends(const char *s, const char *x) {
    size_t sl = s ? strlen(s) : 0, xl = x ? strlen(x) : 0;
    return sl >= xl && strcmp(s + sl - xl, x) == 0;
}
static bool sb_starts(const char *s, const char *p) { return s && p && *p && strncmp(s, p, strlen(p)) == 0; }
static char *sb_ret_path(const char *val, char *buf) {
    if (!val) return NULL;
    if (!buf) return strdup(val);
    size_t n = strlen(val);
    if (n >= PATH_MAX) { errno = ENAMETOOLONG; return NULL; }
    memcpy(buf, val, n + 1u); return buf;
}

/* 1) realpath() interposition for Android 15 untrusted_app Wine symlink root. */
__attribute__((visibility("default")))
char *realpath(const char *path, char *resolved_path) {
    const char *wroot = getenv("AOTX_WINE_ROOT");
    if (wroot && *wroot && path && *path) {
        const char *ndir = getenv("AOTX_NATIVE_LIB_DIR");
        char out[PATH_MAX];
        if (strcmp(path, "/proc/self/exe") == 0) {
            char lb[PATH_MAX]; ssize_t rl = readlink("/proc/self/exe", lb, sizeof(lb) - 1u);
            if (rl > 0) {
                lb[rl] = '\0'; const char *bn = sb_base(lb);
                if (!strcmp(bn, "libwine_bin.so") || !strcmp(bn, "wine")) {
                    if (snprintf(out, sizeof(out), "%s/lib/wine/aarch64-unix/wine", wroot) < (int)sizeof(out))
                        return sb_ret_path(out, resolved_path);
                } else if (!strcmp(bn, "libwine_preloader.so") || !strcmp(bn, "wine-preloader")) {
                    if (snprintf(out, sizeof(out), "%s/lib/wine/aarch64-unix/wine-preloader", wroot) < (int)sizeof(out))
                        return sb_ret_path(out, resolved_path);
                } else if (!strcmp(bn, "libwine_wineserver.so") || !strcmp(bn, "wineserver")) {
                    if (snprintf(out, sizeof(out), "%s/bin/wineserver", wroot) < (int)sizeof(out))
                        return sb_ret_path(out, resolved_path);
                }
            }
        } else {
            const char *bn = sb_base(path);
            bool managed = sb_starts(path, wroot) || sb_starts(path, ndir);
            if (!strcmp(bn, "libwine_wineserver.so") || (managed && !strcmp(bn, "wineserver"))) {
                if (snprintf(out, sizeof(out), "%s/bin/wineserver", wroot) < (int)sizeof(out))
                    return sb_ret_path(out, resolved_path);
            }
            const char *mapped = NULL;
            if (!strcmp(bn, "libwine_unix_ntdll.so") || (managed && !strcmp(bn, "ntdll.so"))) mapped = "ntdll.so";
            else if (!strcmp(bn, "libwine_bin.so") || (managed && !strcmp(bn, "wine"))) mapped = "wine";
            else if (!strcmp(bn, "libwine_preloader.so") || (managed && !strcmp(bn, "wine-preloader"))) mapped = "wine-preloader";
            if (mapped && snprintf(out, sizeof(out), "%s/lib/wine/aarch64-unix/%s", wroot, mapped) < (int)sizeof(out))
                return sb_ret_path(out, resolved_path);
        }
    }
    pfn_realpath_t fn = sb_real_realpath();
    if (!fn) { errno = ENOSYS; return NULL; }
    return fn(path, resolved_path);
}

/* 2) Real libmediandk.so loader & AF_UNIX + memfd RGBA frame transport. */
static bool sb_ensure_media_locked(void) {
    if (g_sb.media_init) return g_sb.media_lib != NULL;
    g_sb.media_init = true;
    pfn_dlopen_t ro = sb_real_dlopen();
    if (!ro) return false;
    void *lib = ro("/system/lib64/libmediandk.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) lib = ro("libmediandk.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return false;
    g_sb.media_lib = lib;
    *(void **)(&g_sb.fn_new)              = dlsym(lib, "AImageReader_new");
    *(void **)(&g_sb.fn_new_usage)        = dlsym(lib, "AImageReader_newWithUsage");
    *(void **)(&g_sb.fn_delete)           = dlsym(lib, "AImageReader_delete");
    *(void **)(&g_sb.fn_get_window)       = dlsym(lib, "AImageReader_getWindow");
    *(void **)(&g_sb.fn_set_listener)     = dlsym(lib, "AImageReader_setImageListener");
    *(void **)(&g_sb.fn_acquire_latest)   = dlsym(lib, "AImageReader_acquireLatestImage");
    *(void **)(&g_sb.fn_acquire_next)     = dlsym(lib, "AImageReader_acquireNextImage");
    *(void **)(&g_sb.fn_image_delete)     = dlsym(lib, "AImage_delete");
    *(void **)(&g_sb.fn_get_width)        = dlsym(lib, "AImage_getWidth");
    *(void **)(&g_sb.fn_get_height)       = dlsym(lib, "AImage_getHeight");
    *(void **)(&g_sb.fn_get_plane_data)   = dlsym(lib, "AImage_getPlaneData");
    *(void **)(&g_sb.fn_get_row_stride)   = dlsym(lib, "AImage_getPlaneRowStride");
    *(void **)(&g_sb.fn_get_pixel_stride) = dlsym(lib, "AImage_getPlanePixelStride");
    return true;
}

static pthread_t input_worker;
static _Atomic bool input_stop;
static atomic_flag publishing = ATOMIC_FLAG_INIT;
static aotx_pcm_shm_t *sink; /* protected against unmap; the producer never waits */
static aotx_sb_input_ctx_t g_sb_input_ctx;

__attribute__((visibility("default")))
const aotx_sb_input_ctx_t *aotx_sb_get_input_ctx(void) { return &g_sb_input_ctx; }

static void sb_reset_input_ctx(void) {
#define ZR(f) atomic_store_explicit(&g_sb_input_ctx.f, 0, memory_order_relaxed)
    ZR(events_total); ZR(mouse_events); ZR(key_events); ZR(gamepad_events); ZR(cursor_x); ZR(cursor_y);
    ZR(rel_dx_accum); ZR(rel_dy_accum); ZR(wheel_accum); ZR(mouse_buttons); ZR(gp_connected_mask);
    for (size_t i = 0; i < 8u; ++i) ZR(key_bitmap[i]);
    for (size_t s = 0; s < AOTX_INPUT_MAX_SLOTS; ++s) { ZR(gp_buttons[s]); ZR(gp_triggers[s]); for (size_t a = 0; a < 4u; ++a) ZR(gp_axes[s][a]); }
#undef ZR
}
static void sb_apply_input_event(const aotx_input_event_t *ev) {
    aotx_sb_input_ctx_t *x = &g_sb_input_ctx;
    atomic_fetch_add_explicit(&x->events_total, 1u, memory_order_relaxed);
    if (ev->type == AOTX_EV_MOUSE_ABS) {
        atomic_store_explicit(&x->cursor_x, (int32_t)ev->x, memory_order_relaxed); atomic_store_explicit(&x->cursor_y, (int32_t)ev->y, memory_order_relaxed);
        atomic_store_explicit(&x->mouse_buttons, (uint32_t)ev->btn_or_vk, memory_order_relaxed); atomic_fetch_add_explicit(&x->mouse_events, 1u, memory_order_relaxed);
    } else if (ev->type == AOTX_EV_MOUSE_REL) {
        atomic_fetch_add_explicit(&x->rel_dx_accum, (int32_t)ev->x, memory_order_relaxed); atomic_fetch_add_explicit(&x->rel_dy_accum, (int32_t)ev->y, memory_order_relaxed);
        atomic_store_explicit(&x->mouse_buttons, (uint32_t)ev->btn_or_vk, memory_order_relaxed); atomic_fetch_add_explicit(&x->mouse_events, 1u, memory_order_relaxed);
    } else if (ev->type == AOTX_EV_MOUSE_BTN) {
        atomic_store_explicit(&x->mouse_buttons, (uint32_t)ev->btn_or_vk, memory_order_relaxed); atomic_fetch_add_explicit(&x->mouse_events, 1u, memory_order_relaxed);
    } else if (ev->type == AOTX_EV_MOUSE_WHEEL) {
        atomic_fetch_add_explicit(&x->wheel_accum, ev->scan_or_wheel, memory_order_relaxed); atomic_fetch_add_explicit(&x->mouse_events, 1u, memory_order_relaxed);
    } else if (ev->type == AOTX_EV_KEY) {
        if (ev->btn_or_vk >= 0 && ev->btn_or_vk < 256) {
            uint32_t w = (uint32_t)ev->btn_or_vk >> 5, b = 1u << ((uint32_t)ev->btn_or_vk & 31u);
            if (ev->flags) atomic_fetch_or_explicit(&x->key_bitmap[w], b, memory_order_relaxed); else atomic_fetch_and_explicit(&x->key_bitmap[w], ~b, memory_order_relaxed);
        }
        atomic_fetch_add_explicit(&x->key_events, 1u, memory_order_relaxed);
    } else if (ev->type == AOTX_EV_GAMEPAD && ev->gp.slot < AOTX_INPUT_MAX_SLOTS) {
        uint8_t s = ev->gp.slot; uint32_t bit = 1u << s;
        if (ev->gp.connected) atomic_fetch_or_explicit(&x->gp_connected_mask, bit, memory_order_relaxed); else atomic_fetch_and_explicit(&x->gp_connected_mask, ~bit, memory_order_relaxed);
        atomic_store_explicit(&x->gp_buttons[s], ev->gp.buttons, memory_order_relaxed);
        atomic_store_explicit(&x->gp_triggers[s], (uint32_t)ev->gp.left_trigger | ((uint32_t)ev->gp.right_trigger << 8), memory_order_relaxed);
        atomic_store_explicit(&x->gp_axes[s][0], ev->gp.thumb_lx, memory_order_relaxed); atomic_store_explicit(&x->gp_axes[s][1], ev->gp.thumb_ly, memory_order_relaxed);
        atomic_store_explicit(&x->gp_axes[s][2], ev->gp.thumb_rx, memory_order_relaxed); atomic_store_explicit(&x->gp_axes[s][3], ev->gp.thumb_ry, memory_order_relaxed);
        atomic_fetch_add_explicit(&x->gamepad_events, 1u, memory_order_relaxed);
    }
}
#ifdef __ANDROID__
static bool sb_cmdline_matches(const char *needle) {
    if (!needle || !*needle) return false;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC); if (fd < 0) return false;
    char buf[1024]; ssize_t n = read(fd, buf, sizeof(buf) - 1u); close(fd); if (n <= 0) return false;
    buf[n] = '\0';
    /* start.exe carries the requested .exe as an argument, not argv[0]. */
    const char *name = sb_base(buf), *backslash = strrchr(name, '\\');
    return !strcasecmp(backslash ? backslash + 1 : name, needle);
}
#endif
__attribute__((visibility("default")))
size_t aotx_sb_publish_pcm_f32(const float *stereo, size_t frames) {
    if (!stereo || atomic_flag_test_and_set_explicit(&publishing, memory_order_acquire)) return 0;
    size_t n = 0;
    if (sink) {
        uint32_t w = atomic_load_explicit(&sink->write_idx, memory_order_relaxed);
        uint32_t used = w - atomic_load_explicit(&sink->read_idx, memory_order_acquire);
        while (used < AOTX_AUDIO_RING_FRAMES && n < frames) {
            memcpy(sink->samples[w++ % AOTX_AUDIO_RING_FRAMES], stereo + 2*n, 2*sizeof(float)); ++n; ++used;
        }
        atomic_store(&sink->producer_pid, getpid());
        atomic_store_explicit(&sink->write_idx, w, memory_order_release);
    }
    atomic_flag_clear_explicit(&publishing, memory_order_release); return n;
}
/* One writer (IPC), one reader (Wine USER). Keep just one wake byte per
 * event in the pipe: even a two-page pipe can buffer the startup burst. */
typedef struct { uint32_t type; int x, y; uint32_t data, flags; } sb_input;
enum { SB_PENDING = 4 * AOTX_INPUT_RING_CAP };
static sb_input pending[SB_PENDING];
static pthread_mutex_t pending_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned pending_head, pending_tail;
static int wake_fd[2] = {-1,-1};
static _Atomic bool queue_ready, gdi_dirty;
static _Atomic uint64_t vulkan_active_ts, gdi_last;
static _Atomic bool paint_queued;
#define SB_API __attribute__((visibility("default")))
#define SB_VK_NS 500000000ULL
#define SB_FRAME_NS 16666667ULL
static bool sb_connect_locked(void);

SB_API void aotx_sb_dirty(void) { atomic_store(&gdi_dirty, true); }
SB_API int aotx_sb_input_fd(void) {
#ifdef __ANDROID__
    const char *target = getenv("AOTX_BRIDGE_EAGER_PROC");
    if (!target || !sb_cmdline_matches(target)) return -1;
#endif
    pthread_mutex_lock(&g_sb_lock);
    int fd = sb_connect_locked() ? wake_fd[0] : -1;
    if (fd >= 0) atomic_store(&queue_ready, true);
    pthread_mutex_unlock(&g_sb_lock);
    return fd;
}
static bool sb_write_input(const sb_input *input) {
    ssize_t n = 0;
    pthread_mutex_lock(&pending_lock);
    if (pending_head - pending_tail < SB_PENDING) {
        do { n = write(wake_fd[1], "w", 1); } while (n < 0 && errno == EINTR);
        if (n == 1) pending[pending_head++ % SB_PENDING] = *input;
    }
    pthread_mutex_unlock(&pending_lock);
    return n == 1;
}
static bool sb_enqueue(const aotx_input_event_t *ev) {
    sb_input in = {0};
    switch (ev->type) {
    case AOTX_EV_MOUSE_ABS:
        in.flags = 0x8001; /* MOVE | ABSOLUTE, converted to raw desktop px by win32u */
        in.x = ev->abs_x; in.y = ev->abs_y; break;
    case AOTX_EV_MOUSE_REL:
        in.flags = 1; in.x = (int)ev->x; in.y = (int)ev->y; break;
    case AOTX_EV_MOUSE_BTN:
        for (unsigned i = 0; i < 3; ++i) {
            unsigned bit = 1u << i;
            if (ev->flags & bit) in.flags |= (ev->btn_or_vk & bit ? 2u : 4u) << (2*i);
        }
        break;
    case AOTX_EV_MOUSE_WHEEL:
        in.flags = 0x800; in.data = ev->scan_or_wheel; break;
    case AOTX_EV_KEY: {
        unsigned vk = ev->btn_or_vk, scan = ev->scan_or_wheel;
        in.type = 1; in.x = vk; in.y = scan & 255;
        in.flags = ev->flags ? 0 : 2; /* KEYUP */
        if ((scan >> 8) == 0xe0 || (scan >> 8) == 1 || vk == 0xa3 || vk == 0xa5 ||
            (vk >= 0x5b && vk <= 0x5d) || vk == 0x6f || (!scan &&
            ((vk >= 0x21 && vk <= 0x28) || vk == 0x2d || vk == 0x2e))) in.flags |= 1;
        break;
    }
    default: return true; /* XInput has its own mailbox. */
    }
    return sb_write_input(&in);
}
SB_API int aotx_sb_drain_input(int (*cb)(unsigned,int,int,unsigned,unsigned)) {
    sb_input in;
    unsigned delivered = 0, failed = 0;
    bool repaint = false;
    if (!cb || !atomic_load(&queue_ready)) return 0;
    for (unsigned i = 0; i < AOTX_INPUT_RING_CAP; ++i) {
        char token;
        if (read(wake_fd[0], &token, 1) != 1) break;
        pthread_mutex_lock(&pending_lock);
        in = pending[pending_tail++ % SB_PENDING];
        pthread_mutex_unlock(&pending_lock);
        if (in.type == 2) { repaint = true; continue; }
        if (cb(in.type, in.x, in.y, in.data, in.flags)) ++delivered; else ++failed;
        if (!in.type) aotx_sb_dirty();
    }
    /* Do not hold the bridge mutex across reentrant Wine server calls. */
    pthread_mutex_lock(&g_sb_lock);
    aotx_surface_channels_t *io = (void *)g_sb.shm_ptr;
    if (io) {
        atomic_fetch_add(&io->delivered, delivered);
        atomic_fetch_add(&io->failed, failed);
    }
    pthread_mutex_unlock(&g_sb_lock);
    if (repaint) atomic_store(&paint_queued, false);
    return repaint;
}
static void *sb_io_worker(void *arg) {
    aotx_surface_channels_t *io = arg; aotx_input_channel_t *c = &io->input;
    uint32_t tail = atomic_load(&c->tail), types = 0;
    atomic_store(&c->receiver_pid, getpid());
    struct pollfd peer = {g_sb.sock_fd, 0, 0};
    while (!atomic_load(&input_stop)) {
        /* The presenter can replace an idle client without another frame. */
        if (poll(&peer, 1, 0) > 0) break;
        uint32_t head = atomic_load_explicit(&c->head, memory_order_acquire);
        while (tail != head && !atomic_load(&input_stop)) {
            const aotx_input_event_t *ev = &c->events[tail % AOTX_INPUT_RING_CAP];
            /* Buffer early keys even before USER binds the wake fd. A full
             * queue leaves tail on the unconsumed event for the next poll. */
            if (!sb_enqueue(ev)) break;
            ++tail;
            if (ev->type <= AOTX_EV_GAMEPAD) types |= 1u << ev->type;
            sb_apply_input_event(ev);
        }
        if (atomic_load(&queue_ready) && atomic_load(&gdi_dirty) && !atomic_load(&paint_queued)) {
            uint64_t now = sb_now_ns();
            if (now - atomic_load(&gdi_last) >= SB_FRAME_NS && now - atomic_load(&vulkan_active_ts) >= SB_VK_NS) {
                atomic_store(&paint_queued, true);
                atomic_exchange(&gdi_dirty, false);
                if (!sb_write_input(&(sb_input){.type=2})) {
                    atomic_store(&paint_queued, false); aotx_sb_dirty();
                }
            }
        }
        atomic_store(&c->received_types, types);
        atomic_store_explicit(&c->tail, tail, memory_order_release);
        if (atomic_exchange(&io->pcm.request_probe, 0)) {
            /* Explicit diagnostic only; the bundled DX11 probe has no sound. */
            float block[960];
            for (int i = 0; i < 480; ++i) block[2*i] = block[2*i+1] = (i % 96 - 48) / 4096.f;
            aotx_sb_publish_pcm_f32(block, 480);
        }
        usleep(1000);
    }
    return NULL;
}
static void sb_disconnect_locked(void) {
    if (g_sb.shm_ptr) {
        atomic_store(&input_stop, true); pthread_join(input_worker, NULL);
        while (atomic_flag_test_and_set(&publishing)) usleep(50);
        sink = NULL; atomic_flag_clear(&publishing);
    }
    if (g_sb.shm_ptr && g_sb.shm_ptr != MAP_FAILED && g_sb.shm_size) munmap(g_sb.shm_ptr, g_sb.shm_size);
    g_sb.shm_ptr = NULL; g_sb.shm_size = 0; g_sb.slot_bytes = 0;
    g_sb.last_cap_w = g_sb.last_cap_h = 0;
    if (g_sb.shm_fd >= 0) { close(g_sb.shm_fd); g_sb.shm_fd = -1; }
    if (g_sb.sock_fd >= 0) { close(g_sb.sock_fd); g_sb.sock_fd = -1; }
}
__attribute__((visibility("default")))
int aotx_sb_read_input_mailbox(aotx_input_shm_mailbox_t *out) {
    if (!out) return -EINVAL;
    pthread_mutex_lock(&g_sb_lock);
    bool ok = g_sb.shm_ptr && g_sb.shm_size >= AOTX_SURF_HDR_BYTES;
    if (ok) ok = aotx_input_snapshot((void *)g_sb.shm_ptr, out);
    pthread_mutex_unlock(&g_sb_lock);
    return (ok && out->magic == AOTX_INPUT_SHM_MAGIC) ? 0 : -ENOENT;
}

static bool sb_io_all(int fd, void *buf, size_t len, bool is_send) {
    bool retry = !is_send;
    uint8_t *p = (uint8_t *)buf;
    for (size_t off = 0; off < len;) {
        ssize_t n = is_send ? send(fd, p + off, len - off, MSG_NOSIGNAL) : recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        /* Resume the same ACK, including any prefix already received. */
        if (retry && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            retry = false;
            fprintf(stderr, "aotx_sb: pid=%d slow ACK; retrying\n", getpid());
            continue;
        }
        if (n <= 0) { if (!n) errno = ECONNRESET; return false; }
        off += (size_t)n;
    }
    return true;
}

static bool sb_connect_locked(void) {
    if (g_sb.sock_fd >= 0 && g_sb.shm_ptr) return true;
    const char *sname = getenv("AOTX_SURFACE_SOCK");
    if (!sname || !*sname) return false;
    uint64_t now = sb_now_ns();
    if (g_sb.last_connect_fail_ns && now - g_sb.last_connect_fail_ns < 250000000ULL) return false;
    if (wake_fd[0] < 0 && pipe2(wake_fd, O_CLOEXEC | O_NONBLOCK)) return false;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { g_sb.last_connect_fail_ns = now; return false; }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 500000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = 0; tv.tv_usec = 200000;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr; memset(&addr, 0, sizeof(addr)); addr.sun_family = AF_UNIX;
    if (sname[0] == '@') sname++;
    size_t nlen = strlen(sname);
    if (!nlen || nlen >= sizeof(addr.sun_path) - 1u) { close(fd); g_sb.last_connect_fail_ns = now; return false; }
    addr.sun_path[0] = '\0'; memcpy(addr.sun_path + 1, sname, nlen);
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);
    if (connect(fd, (struct sockaddr *)&addr, slen) != 0) {
        fprintf(stderr, "aotx_sb: connect(@%s) failed errno=%d\n", sname, errno);
        close(fd); g_sb.last_connect_fail_ns = now; return false;
    }

    aotx_surf_hello_t hello; memset(&hello, 0, sizeof(hello));
    int shm_fd = aotx_recv_hello(fd, &hello);
    void *ptr = shm_fd < 0 ? MAP_FAILED : mmap(NULL, hello.shm_total_bytes,
                    PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        fprintf(stderr, "aotx_sb: hello/mmap failed shm_fd=%d magic=0x%x errno=%d\n", shm_fd, hello.magic, errno);
        if (shm_fd >= 0) close(shm_fd);
        close(fd); g_sb.last_connect_fail_ns = now; return false;
    }
    fprintf(stderr, "aotx_sb: connected @%s shm=%u slot=%u\n", sname, hello.shm_total_bytes, hello.slot_bytes);
    atomic_store(&input_stop, false);
    sb_reset_input_ctx();
    while (atomic_flag_test_and_set(&publishing)) usleep(50);
    sink = &((aotx_surface_channels_t *)ptr)->pcm;
    g_sb.sock_fd = fd;
    if (pthread_create(&input_worker, NULL, sb_io_worker, ptr)) {
        g_sb.sock_fd = -1; sink = NULL; atomic_flag_clear(&publishing);
        munmap(ptr, hello.shm_total_bytes); close(shm_fd); close(fd); return false;
    }
    atomic_flag_clear(&publishing);
    g_sb.shm_fd = shm_fd; g_sb.shm_ptr = (uint8_t *)ptr;
    g_sb.shm_size = hello.shm_total_bytes; g_sb.slot_bytes = hello.slot_bytes; g_sb.last_connect_fail_ns = 0;
    return true;
}

#ifndef __ANDROID__
int aotx_host_bridge_connect(void) { pthread_mutex_lock(&g_sb_lock); bool ok = sb_connect_locked(); pthread_mutex_unlock(&g_sb_lock); return ok ? 0 : -1; }
void aotx_host_bridge_disconnect(void) { pthread_mutex_lock(&g_sb_lock); sb_disconnect_locked(); pthread_mutex_unlock(&g_sb_lock); }
int aotx_host_bridge(void) { if (aotx_host_bridge_connect() != 0) return 1; sleep(12); return 0; }
#endif
static bool sb_send_frame_locked(uint32_t w, uint32_t h, uint32_t flags) {
    uint32_t seq = g_sb.frame_seq;
    aotx_surf_frame_msg_t fm = { AOTX_SURF_MAGIC, seq, seq % AOTX_SURF_SLOTS, w, h, w*4, flags, 0, sb_now_ns() };
    aotx_surf_ack_msg_t ack;
    bool sent = sb_io_all(g_sb.sock_fd, &fm, sizeof(fm), true);
    bool got = sent && sb_io_all(g_sb.sock_fd, &ack, sizeof(ack), false);
    if (!got || ack.magic != AOTX_SURF_MAGIC || ack.ack_seq != seq) {
        fprintf(stderr, "aotx_sb: pid=%d %s failed seq=%u errno=%d\n", getpid(),
                sent ? "ACK" : "send", seq, got ? EPROTO : errno);
        sb_disconnect_locked();
        return false;
    }
    if (seq == 1u) fprintf(stderr, "aotx_sb: first frame forwarded %ux%u\n", w, h);
    g_sb.last_paused = ack.paused;
    if ((ack.flags & 1u) && ack.host_width && ack.host_height) { g_sb.last_cap_w = ack.host_width; g_sb.last_cap_h = ack.host_height; }
    else g_sb.last_cap_w = g_sb.last_cap_h = 0u;
    return true;
}
#ifndef __ANDROID__
void aotx_host_mark_vulkan(void) { atomic_store(&vulkan_active_ts, sb_now_ns()); }
#endif
/* 0: top-down BGRX DIB, 1: RGBA. Alpha on an opaque GDI desktop is undefined. */
SB_API int aotx_sb_publish_gdi_frame(const void *pixels, int width, int height, int stride, int format) {
    if (!pixels || width < 1 || height < 1 || width > (int)AOTX_SURF_MAX_W || height > (int)AOTX_SURF_MAX_H ||
        stride < width*4 || stride > (int)AOTX_SURF_MAX_W*4 || (unsigned)format > 1) return -EINVAL;
    pthread_mutex_lock(&g_sb_lock);
    int rc = -EAGAIN;
    uint64_t now = sb_now_ns();
    if (now - atomic_load(&vulkan_active_ts) < SB_VK_NS || now - atomic_load(&gdi_last) < SB_FRAME_NS) {
        aotx_sb_dirty(); /* retry the latest surfaces, not a stale bitmap */
    } else if (sb_connect_locked()) {
        uint32_t slot = ++g_sb.frame_seq % AOTX_SURF_SLOTS;
        uint8_t *dst = g_sb.shm_ptr + AOTX_SURF_HDR_BYTES + (size_t)slot*g_sb.slot_bytes;
        for (int y = 0; y < height; ++y) {
            const uint8_t *p = (const uint8_t *)pixels + (size_t)y*stride;
            for (int x = 0; x < width; ++x, p += 4, dst += 4) {
                dst[0] = p[format ? 0 : 2]; dst[1] = p[1]; dst[2] = p[format ? 2 : 0]; dst[3] = 255;
            }
        }
        atomic_store(&gdi_last, now);
        rc = sb_send_frame_locked(width, height, 1) ? 0 : -EIO;
    }
    pthread_mutex_unlock(&g_sb_lock);
    return rc;
}
static void sb_forward_image_locked(const AImage *img) {
    static bool first = true;
    if (first) {
        first = false;
        fprintf(stderr, "aotx_sb: pid=%d first Vulkan AImage publication\n", getpid());
    }
    if (!img || !g_sb.fn_get_width || !g_sb.fn_get_height || !g_sb.fn_get_plane_data ||
        !g_sb.fn_get_row_stride || !g_sb.fn_get_pixel_stride || !sb_connect_locked()) return;
    int32_t w = 0, h = 0, rs = 0, ps = 0; uint8_t *src = NULL; int slen = 0;
    if (g_sb.fn_get_width(img, &w) != 0 || g_sb.fn_get_height(img, &h) != 0 || w <= 0 || h <= 0 ||
        g_sb.fn_get_plane_data(img, 0, &src, &slen) != 0 || !src || slen <= 0 ||
        g_sb.fn_get_row_stride(img, 0, &rs) != 0 || g_sb.fn_get_pixel_stride(img, 0, &ps) != 0 ||
        rs <= 0 || ps < 4) return;
    uint64_t row_bytes = (uint64_t)(w - 1) * ps + 4;
    if (row_bytes > (uint32_t)rs || (uint64_t)(h - 1) * rs + row_bytes > (uint32_t)slen) {
        fprintf(stderr, "aotx_sb: invalid plane %dx%d rs=%d ps=%d len=%d\n", w, h, rs, ps, slen);
        return;
    }
    /* Both NDK acquire functions are synchronous (not the Async variants).
     * Plane data is CPU-locked until AImage_delete; ACK precedes slot reuse. */
    static uint32_t vk_idx;
    static bool saw_color;
    ++vk_idx;
    if (w82c_probe_due(vk_idx, saw_color)) {
        struct w82c_rgb p = w82c_pixels(src, w, h, rs, ps);
        if (w82c_probe_due(vk_idx, true) || p.max_rgb)
            fprintf(stderr, "aotx_sb: AImage frame_idx=%u seq=%u %dx%d rowStride=%d pixelStride=%d "
                    "nonzero_rgb_pixels=%u max_rgb=%u sync=blocking\n",
                    vk_idx, g_sb.frame_seq + 1u, w, h, rs, ps, p.nonzero, p.max_rgb);
        saw_color |= p.max_rgb != 0;
    }

    uint32_t max_w = AOTX_SURF_MAX_W, max_h = AOTX_SURF_MAX_H;
    if (g_sb.last_cap_w && g_sb.last_cap_w < max_w) max_w = g_sb.last_cap_w;
    if (g_sb.last_cap_h && g_sb.last_cap_h < max_h) max_h = g_sb.last_cap_h;
    uint32_t dw = (uint32_t)w, dh = (uint32_t)h;
    if (dw > max_w) { dh = (uint32_t)(((uint64_t)dh * max_w) / dw); dw = max_w; }
    if (dh > max_h) { dw = (uint32_t)(((uint64_t)dw * max_h) / dh); dh = max_h; }
    if (!dw) dw = 1u;
    if (!dh) dh = 1u;
    while ((uint64_t)dw * dh * 4ULL > g_sb.slot_bytes && (dw > 1u || dh > 1u)) {
        dw = dw > 1u ? dw / 2u : 1u; dh = dh > 1u ? dh / 2u : 1u;
    }
    uint32_t seq = ++g_sb.frame_seq, slot = seq % AOTX_SURF_SLOTS, dstride = dw * 4u;
    uint8_t *dst = g_sb.shm_ptr + AOTX_SURF_HDR_BYTES + (size_t)slot * (size_t)g_sb.slot_bytes;
    if (dw == (uint32_t)w && dh == (uint32_t)h && ps == 4) {
        for (uint32_t y = 0; y < dh && (size_t)y * (size_t)rs + dstride <= (size_t)slen; ++y)
            memcpy(dst + (size_t)y * dstride, src + (size_t)y * (size_t)rs, dstride);
    } else {
        for (uint32_t y = 0; y < dh; ++y) {
            uint32_t ry = (uint32_t)(((uint64_t)y * (uint32_t)h) / dh); if (ry >= (uint32_t)h) ry = (uint32_t)h - 1u;
            uint8_t *drow = dst + (size_t)y * dstride;
            for (uint32_t x = 0; x < dw; ++x) {
                uint32_t rx = (uint32_t)(((uint64_t)x * (uint32_t)w) / dw); if (rx >= (uint32_t)w) rx = (uint32_t)w - 1u;
                size_t poff = (size_t)ry * (size_t)rs + (size_t)rx * (size_t)ps;
                if (poff + 4u <= (size_t)slen) memcpy(drow + (size_t)x * 4u, src + poff, 4u);
            }
        }
    }
    atomic_store(&vulkan_active_ts, sb_now_ns());
    (void)sb_send_frame_locked(dw, dh, 0);
}

#include <elf.h>
#include <sys/stat.h>
#ifdef AOTX_GPU_TEST
#include <adrenotools/driver.h>
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#endif

/* Only a signed APK's extracted native libraries, never a path from game storage. */
static bool sb_turnip_elf(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st; Elf64_Ehdr h; Elf64_Phdr ph[64];
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && read(fd, &h, sizeof(h)) == sizeof(h) &&
        !memcmp(h.e_ident, ELFMAG, SELFMAG) && h.e_ident[EI_CLASS] == ELFCLASS64 &&
        h.e_ident[EI_DATA] == ELFDATA2LSB && h.e_type == ET_DYN && h.e_machine == EM_AARCH64 &&
        h.e_phentsize == sizeof(*ph) && h.e_phnum && h.e_phnum <= 64 && h.e_phoff >= sizeof(h) &&
        h.e_phoff <= (uint64_t)st.st_size && pread(fd, ph, h.e_phnum*sizeof(*ph), h.e_phoff) == (ssize_t)(h.e_phnum*sizeof(*ph));
    close(fd);
    bool code = false;
    if (!ok) return false;
    for (unsigned i = 0; i < h.e_phnum; ++i) {
        Elf64_Phdr p = ph[i];
        if (p.p_type != PT_LOAD) continue;
        if (p.p_align != 0x4000 || ((p.p_vaddr ^ p.p_offset) & 0x3fff) || p.p_filesz > p.p_memsz ||
            p.p_offset > (uint64_t)st.st_size || p.p_filesz > (uint64_t)st.st_size - p.p_offset ||
            (p.p_flags & (PF_X | PF_W)) == (PF_X | PF_W)) return false;
        if ((p.p_flags & PF_X) && p.p_filesz) code = true;
    }
    return code;
}

#ifdef AOTX_GPU_TEST
/* A non-null Android loader may still have fallen back to the vendor HAL. */
static bool sb_probe_turnip(void *lib) {
    PFN_vkGetInstanceProcAddr get = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vkGetInstanceProcAddr");
    if (!get) return false;
    VkInstance inst = NULL;
#define VK_PROC(name) PFN_vk##name name = (PFN_vk##name)get(inst, "vk" #name)
    VK_PROC(CreateInstance);
    VkApplicationInfo ai = {.sType=VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion=VK_API_VERSION_1_2};
    VkInstanceCreateInfo ci = {.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo=&ai};
    if (!CreateInstance || CreateInstance(&ci, NULL, &inst) != VK_SUCCESS) return false;
    VK_PROC(DestroyInstance); VK_PROC(EnumeratePhysicalDevices); VK_PROC(GetPhysicalDeviceProperties2);
    VK_PROC(GetPhysicalDeviceQueueFamilyProperties); VK_PROC(CreateDevice); VK_PROC(DestroyDevice);
#undef VK_PROC
    VkPhysicalDevice gpu; uint32_t n = 1; bool ok = false;
    if (!DestroyInstance || !EnumeratePhysicalDevices || !GetPhysicalDeviceProperties2 ||
        !GetPhysicalDeviceQueueFamilyProperties || !CreateDevice || !DestroyDevice ||
        EnumeratePhysicalDevices(inst, &n, &gpu) != VK_SUCCESS || !n) goto end;
    VkPhysicalDeviceDriverProperties drv = {.sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES};
    VkPhysicalDeviceProperties2 props = {.sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, .pNext=&drv};
    GetPhysicalDeviceProperties2(gpu, &props);
    fprintf(stderr,"aotx_sb: ICD %s %s\n", drv.driverName, props.properties.deviceName);
    if (drv.driverID != VK_DRIVER_ID_MESA_TURNIP) goto end;
    VkQueueFamilyProperties q[16]; n = 16;
    GetPhysicalDeviceQueueFamilyProperties(gpu, &n, q);
    for (uint32_t i = 0; i < n; ++i) if (q[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
        float priority = 1; VkDevice dev;
        VkDeviceQueueCreateInfo qi = {.sType=VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
            .queueFamilyIndex=i, .queueCount=1, .pQueuePriorities=&priority};
        VkDeviceCreateInfo di = {.sType=VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            .queueCreateInfoCount=1, .pQueueCreateInfos=&qi};
        VkResult r = CreateDevice(gpu, &di, NULL, &dev);
        fprintf(stderr,"aotx_sb: Turnip vkCreateDevice=%d\n", r);
        if (r == VK_SUCCESS) { DestroyDevice(dev, NULL); ok = true; }
        break;
    }
end:
    if (DestroyInstance) DestroyInstance(inst, NULL);
    return ok;
}
#endif

static void *sb_custom_vulkan(const char *policy, const char *dir) {
    if (!policy || strcmp(policy, "custom_turnip") || !dir) return NULL;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/libvulkan_freedreno.so", dir) >= (int)sizeof(path) || !sb_turnip_elf(path)) {
        fprintf(stderr, "aotx_sb: Turnip absent or invalid ELF/16K; fallback system\n");
        return NULL;
    }
#ifdef AOTX_GPU_TEST
    char base[PATH_MAX]; snprintf(base, sizeof(base), "%s/", dir);
    snprintf(path, sizeof(path), "%s/libadrenotools.so", dir);
    void *at = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    __typeof__(&adrenotools_open_libvulkan) load = at ? dlsym(at,"adrenotools_open_libvulkan") : NULL;
    /* Keep hooks resident for the lifetime of the Vulkan loader. */
    bool (*ready)(void) = at ? dlsym(at, "linkernsbypass_load_status") : NULL;
    fprintf(stderr,"aotx_sb: adrenotools ready=%d namespaces=%d\n", load != NULL, ready && ready());
    void *lib = load ? load(RTLD_NOW | RTLD_LOCAL, ADRENOTOOLS_DRIVER_CUSTOM, NULL,
                            dir, base, "libvulkan_freedreno.so", NULL, NULL) : NULL;
    fprintf(stderr,"aotx_sb: Turnip open=%d\n", lib != NULL);
    if (lib && sb_probe_turnip(lib)) return lib;
    if (lib) dlclose(lib);
    fprintf(stderr, "aotx_sb: Turnip %s failed; fallback system\n", !load ? "adrenotools" : lib ? "probe" : "open");
#endif
    return NULL;
}

/* 3) dlopen("libmediandk.so") interposition + exported AImageReader/AImage wrappers. */
static void aotx_sb_anchor(void) {}

__attribute__((visibility("default")))
void *dlopen(const char *filename, int flags) {
    const void *caller = __builtin_return_address(0);
    pfn_loader_dlopen_t ldo = sb_loader_dlopen();
    pfn_dlopen_t ro = ldo ? NULL : sb_real_dlopen();
    if (!ldo && !ro) return NULL;
    if (filename && !strcmp(filename, "libvulkan.so") && getenv("AOTX_SURFACE_SOCK")) {
        const char *target = getenv("AOTX_GPU_TURNIP_PID");
        /* The HAL may itself call dlopen. Never wait on recursive initialization. */
        static atomic_bool loading;
        if (target && strtol(target, NULL, 10) == getpid() && !atomic_exchange(&loading, true)) {
            fprintf(stderr, "aotx_sb: opening Turnip for Wine pid=%ld\n", (long)getpid());
            void *lib = sb_custom_vulkan("custom_turnip", getenv("AOTX_NATIVE_LIB_DIR"));
            atomic_store(&loading, false);
            if (lib) return lib;
        }
    }
    if (filename && (!strcmp(filename, "libmediandk.so") || sb_ends(filename, "/libmediandk.so"))) {
        const char *sn = getenv("AOTX_SURFACE_SOCK");
        if (sn && *sn) {
            pthread_mutex_lock(&g_sb_lock); bool ok = sb_ensure_media_locked(); pthread_mutex_unlock(&g_sb_lock);
            if (ok) {
                Dl_info info;
                const char *sp = (dladdr((const void *)&aotx_sb_anchor, &info) && info.dli_fname && info.dli_fname[0])
                                 ? info.dli_fname : getenv("AOTX_SURFACE_BRIDGE_PATH");
                if (sp && *sp) {
                    void *self = ldo ? ldo(sp, RTLD_NOW | RTLD_LOCAL, (const void *)&aotx_sb_anchor)
                                     : ro(sp, RTLD_NOW | RTLD_LOCAL);
                    if (self) return self;
                }
            }
        }
    }
    void *ret = ldo ? ldo(filename, flags, caller) : ro(filename, flags);
    return ret;
}

__attribute__((visibility("default")))
int32_t AImageReader_newWithUsage(int32_t w, int32_t h, int32_t fmt, uint64_t usage, int32_t max_img, AImageReader **r) {
    pthread_mutex_lock(&g_sb_lock);
    bool ok = sb_ensure_media_locked(); pfn_ir_new_u fu = g_sb.fn_new_usage; pfn_ir_new fn = g_sb.fn_new;
    pthread_mutex_unlock(&g_sb_lock);
    if (!ok) return -10000;
    if (fu) {
        if (fu(w, h, fmt, usage | 0x203ULL, max_img, r) == 0 && r && *r) {
            fprintf(stderr, "aotx_sb: AImageReader_newWithUsage(%d,%d,0x%llx) ok\n", w, h, (unsigned long long)(usage | 0x203ULL));
            return 0;
        }
        if (fu(w, h, fmt, usage, max_img, r) == 0 && r && *r) return 0;
    }
    int32_t rc = fn ? fn(w, h, fmt, max_img, r) : -10000;
    fprintf(stderr, "aotx_sb: AImageReader fallback(%d,%d) rc=%d\n", w, h, rc);
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_new(int32_t w, int32_t h, int32_t fmt, int32_t max_img, AImageReader **r) {
    return AImageReader_newWithUsage(w, h, fmt, 0x203ULL, max_img, r);
}
__attribute__((visibility("default")))
void AImageReader_delete(AImageReader *r) {
    pthread_mutex_lock(&g_sb_lock); pfn_ir_del fn = sb_ensure_media_locked() ? g_sb.fn_delete : NULL; pthread_mutex_unlock(&g_sb_lock);
    if (fn) fn(r);
}
__attribute__((visibility("default")))
int32_t AImageReader_getWindow(AImageReader *r, struct ANativeWindow **w) {
    pthread_mutex_lock(&g_sb_lock); pfn_ir_win fn = sb_ensure_media_locked() ? g_sb.fn_get_window : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(r, w) : -10000;
}
__attribute__((visibility("default")))
int32_t AImageReader_setImageListener(AImageReader *r, AImageReader_ImageListener *l) {
    pthread_mutex_lock(&g_sb_lock); pfn_ir_lst fn = sb_ensure_media_locked() ? g_sb.fn_set_listener : NULL; pthread_mutex_unlock(&g_sb_lock);
    int32_t rc = fn ? fn(r, l) : -10000;
    if (!rc && l) {
        /* Connect before DXVK's first Present, even without any GDI flush. */
        pthread_mutex_lock(&g_sb_lock);
        if (sb_connect_locked()) fprintf(stderr, "aotx_sb: pid=%d Vulkan listener ready\n", getpid());
        pthread_mutex_unlock(&g_sb_lock);
    }
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireNextImage(AImageReader *r, AImage **im) {
    pthread_mutex_lock(&g_sb_lock); pfn_ir_acq fn = sb_ensure_media_locked() ? g_sb.fn_acquire_next : NULL; pthread_mutex_unlock(&g_sb_lock);
    if (!fn) return -10000;
    int32_t rc = fn(r, im);
    if (rc == 0 && im && *im) { pthread_mutex_lock(&g_sb_lock); sb_forward_image_locked(*im); pthread_mutex_unlock(&g_sb_lock); }
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireLatestImage(AImageReader *r, AImage **im) {
    pthread_mutex_lock(&g_sb_lock);
    bool ok = sb_ensure_media_locked();
    pfn_ir_acq fn_n = ok ? g_sb.fn_acquire_next : NULL, fn_l = ok ? g_sb.fn_acquire_latest : NULL;
    uint32_t paused = g_sb.last_paused;
    pthread_mutex_unlock(&g_sb_lock);
    int32_t rc = -10000;
    if (ok) {
        if (!paused && fn_n) { rc = fn_n(r, im); if (rc != 0 && fn_l) rc = fn_l(r, im); }
        else if (fn_l) rc = fn_l(r, im);
        if (rc == 0 && im && *im) { pthread_mutex_lock(&g_sb_lock); sb_forward_image_locked(*im); pthread_mutex_unlock(&g_sb_lock); }
    }
    static atomic_bool logged;
    if (rc && !atomic_exchange(&logged, true))
        fprintf(stderr, "aotx_sb: pid=%d acquireLatestImage rc=%d\n", getpid(), rc);
    return rc;
}
__attribute__((visibility("default")))
void AImage_delete(AImage *im) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_del fn = sb_ensure_media_locked() ? g_sb.fn_image_delete : NULL; pthread_mutex_unlock(&g_sb_lock);
    if (fn) fn(im);
}
__attribute__((visibility("default")))
int32_t AImage_getWidth(const AImage *im, int32_t *o) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_i32 fn = sb_ensure_media_locked() ? g_sb.fn_get_width : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(im, o) : -10000;
}
__attribute__((visibility("default")))
int32_t AImage_getHeight(const AImage *im, int32_t *o) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_i32 fn = sb_ensure_media_locked() ? g_sb.fn_get_height : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(im, o) : -10000;
}
__attribute__((visibility("default")))
int32_t AImage_getPlaneData(const AImage *im, int p, uint8_t **d, int *l) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_pdata fn = sb_ensure_media_locked() ? g_sb.fn_get_plane_data : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(im, p, d, l) : -10000;
}
__attribute__((visibility("default")))
int32_t AImage_getPlaneRowStride(const AImage *im, int p, int32_t *o) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_pi32 fn = sb_ensure_media_locked() ? g_sb.fn_get_row_stride : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(im, p, o) : -10000;
}
__attribute__((visibility("default")))
int32_t AImage_getPlanePixelStride(const AImage *im, int p, int32_t *o) {
    pthread_mutex_lock(&g_sb_lock); pfn_im_pi32 fn = sb_ensure_media_locked() ? g_sb.fn_get_pixel_stride : NULL; pthread_mutex_unlock(&g_sb_lock);
    return fn ? fn(im, p, o) : -10000;
}
__attribute__((destructor))
static void sb_on_unload(void) {
    pthread_mutex_lock(&g_sb_lock);
    sb_disconnect_locked();
    if (wake_fd[0] >= 0) { close(wake_fd[0]); close(wake_fd[1]); }
    pthread_mutex_unlock(&g_sb_lock);
}
