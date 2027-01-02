/* W7-2a LD_PRELOAD Wine path + AImageReader -> ANativeWindow live frame bridge.
 * DT_NEEDED <= {libc.so, libdl.so}, 0 x18/w18, 0 __emutls_get_address, 0 W+X. */
#define _GNU_SOURCE
#include "w10_va.h"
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
#include "w7_2a_ahb_sync.h"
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
#define SB_MAX_PENDING 16u
#define SB_MAX_PENDING_TOTAL 256u
#define SB_MAX_INFLIGHT 8u
#define SB_DISC_FENCE_WAIT_NS 500000000ULL
#define SB_DEL_FENCE_WAIT_NS  2000000000ULL
/* Lock order (outer -> inner): g_sb_io_lock -> g_sb_lock -> pending_lock.
 * Never acquire g_sb_io_lock while holding g_sb_lock, and never hold g_sb_lock
 * across blocking socket I/O (connect/send/recv/EAGAIN retry), poll, or pthread_join. */
static pthread_mutex_t g_sb_io_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sb_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sb_cv = PTHREAD_COND_INITIALIZER;

static struct {
    bool media_init, disable_ahb, worker_started; void *media_lib;
    int (*get_ahb)(const AImage *, void **);
    int (*send_ahb)(const void *, int);
    void (*delete_async)(AImage *, int);
    struct { const AImage *image; AImageReader *reader; int fd; } pending[SB_MAX_PENDING_TOTAL];
    struct { const AImage *image; AImageReader *reader; bool active, reader_deleting, image_deleting; } inflight[SB_MAX_INFLIGHT];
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
static struct { aotx_surface_channels_t *io; int sock_fd; } g_worker_arg;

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
    void *android = ro("libandroid.so", RTLD_NOW|RTLD_LOCAL);
    if (android) *(void **)(&g_sb.send_ahb) = dlsym(android,"AHardwareBuffer_sendHandleToUnixSocket");
    *(void **)(&g_sb.get_ahb) = dlsym(lib,"AImage_getHardwareBuffer");
    *(void **)(&g_sb.delete_async) = dlsym(lib,"AImage_deleteAsync");
    const char *opt=getenv("AOTX_AHB");
    g_sb.disable_ahb = !opt || strcmp(opt,"1") || !g_sb.get_ahb || !g_sb.send_ahb || !g_sb.delete_async;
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

#include "w9_input_shm.h"
#include "w9_audio_aaudio.h"
static struct w9_pad pads[W9_SLOTS];
__attribute__((visibility("default")))
int aotx_sb_pad(unsigned slot, struct w9_packet *state) {
    return slot<W9_SLOTS && w9_snapshot(&pads[slot],state);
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
        atomic_store(&sink->producer_pid, getpid());
        n=w9_push(sink,stereo,frames);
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
static bool sb_connect_io_locked(void);

SB_API void aotx_sb_dirty(void) { atomic_store(&gdi_dirty, true); }
SB_API int aotx_sb_input_fd(void) {
#ifdef __ANDROID__
    const char *target = getenv("AOTX_BRIDGE_EAGER_PROC");
    if (!target || !sb_cmdline_matches(target)) return -1;
#endif
    pthread_mutex_lock(&g_sb_io_lock);
    bool ok = sb_connect_io_locked();
    int fd = -1;
    if (ok) {
        pthread_mutex_lock(&g_sb_lock);
        fd = wake_fd[0];
        if (fd >= 0) atomic_store(&queue_ready, true);
        pthread_mutex_unlock(&g_sb_lock);
    }
    pthread_mutex_unlock(&g_sb_io_lock);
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
    struct { aotx_surface_channels_t *io; int sock_fd; } *wa = arg;
    aotx_surface_channels_t *io = wa->io; aotx_input_channel_t *c = &io->input;
    uint32_t tail = atomic_load(&c->tail), types = 0;
    atomic_store(&c->receiver_pid, getpid());
    struct pollfd peer = {wa->sock_fd, 0, 0};
    uint32_t seen = UINT32_MAX;
    while (!atomic_load(&input_stop)) {
        aotx_input_shm_mailbox_t m;
        if (seen!=atomic_load(&c->seq) && aotx_input_snapshot(c,&m)) {
            for (unsigned i=0;i<W9_SLOTS;i++) w9_publish(&pads[i],&m.pads[i]);
            if (seen==UINT32_MAX) fprintf(stderr,"W9 initial pad connected=%u seq=%u\n",m.pads[0].connected,m.seq);
            seen=m.seq;
        }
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
/* Poll detached sync_file fds in parallel up to timeout_ns, then close each once.
 * Caller must NOT hold g_sb_lock. */
static void sb_wait_close_fences(const int *fds, unsigned nfds, uint64_t timeout_ns, const char *ctx) {
    if (!nfds) return;
    struct pollfd pfds[SB_MAX_PENDING_TOTAL];
    unsigned count = nfds <= SB_MAX_PENDING_TOTAL ? nfds : SB_MAX_PENDING_TOTAL;
    for (unsigned i = 0; i < count; ++i) pfds[i] = (struct pollfd){ fds[i], POLLIN, 0 };
    uint64_t deadline = sb_now_ns() + timeout_ns;
    for (;;) {
        bool any = false;
        for (unsigned i = 0; i < count; ++i) if (pfds[i].fd >= 0) { any = true; break; }
        if (!any) break;
        uint64_t now = sb_now_ns();
        if (now >= deadline) break;
        int timeout_ms = (int)((deadline - now + 999999ULL) / 1000000ULL);
        int pr = poll(pfds, count, timeout_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        for (unsigned i = 0; i < count; ++i) {
            if (pfds[i].fd >= 0 && (pfds[i].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
                close(pfds[i].fd);
                pfds[i].fd = -1;
            }
        }
    }
    for (unsigned i = 0; i < count; ++i) {
        if (pfds[i].fd >= 0) {
            fprintf(stderr, "aotx_sb: %s fence wait timed out fd=%d\n", ctx, pfds[i].fd);
            close(pfds[i].fd);
        }
    }
}
static void sb_clear_inflight(unsigned idx, bool set_disable_ahb) {
    pthread_mutex_lock(&g_sb_lock);
    if (idx < SB_MAX_INFLIGHT) {
        g_sb.inflight[idx].image = NULL;
        g_sb.inflight[idx].reader = NULL;
        g_sb.inflight[idx].active = false;
        g_sb.inflight[idx].reader_deleting = false;
        g_sb.inflight[idx].image_deleting = false;
    }
    if (set_disable_ahb) g_sb.disable_ahb = true;
    pthread_cond_broadcast(&g_sb_cv);
    pthread_mutex_unlock(&g_sb_lock);
}
/* Caller must hold g_sb_io_lock and must NOT hold g_sb_lock. */
static void sb_disconnect_io_locked(void) {
    int pend_fds[SB_MAX_PENDING_TOTAL];
    unsigned npend = 0;
    pthread_mutex_lock(&g_sb_lock);
    bool had_worker = g_sb.worker_started;
    pthread_t old_worker = input_worker;
    uint8_t *old_shm = g_sb.shm_ptr;
    size_t old_shm_size = g_sb.shm_size;
    int old_shm_fd = g_sb.shm_fd;
    int old_sock_fd = g_sb.sock_fd;
    g_sb.worker_started = false;
    g_sb.shm_ptr = NULL; g_sb.shm_size = 0; g_sb.slot_bytes = 0;
    g_sb.last_cap_w = g_sb.last_cap_h = 0;
    g_sb.shm_fd = -1; g_sb.sock_fd = -1;
    for (unsigned i = 0; i < SB_MAX_PENDING_TOTAL; ++i) {
        if (g_sb.pending[i].image && g_sb.pending[i].fd >= 0 && npend < SB_MAX_PENDING_TOTAL)
            pend_fds[npend++] = g_sb.pending[i].fd;
        g_sb.pending[i].fd = -1;
        g_sb.pending[i].image = NULL;
        g_sb.pending[i].reader = NULL;
    }
    pthread_mutex_unlock(&g_sb_lock);

    if (npend > 0) sb_wait_close_fences(pend_fds, npend, SB_DISC_FENCE_WAIT_NS, "disconnect");
    if (had_worker) {
        atomic_store(&input_stop, true); pthread_join(old_worker, NULL);
        for (unsigned i=0;i<W9_SLOTS;i++) w9_publish(&pads[i],&(aotx_xinput_state_t){0});
        while (atomic_flag_test_and_set(&publishing)) usleep(50);
        sink = NULL; atomic_flag_clear(&publishing);
    }
    if (old_shm && old_shm != MAP_FAILED && old_shm_size) munmap(old_shm, old_shm_size);
    if (old_shm_fd >= 0) close(old_shm_fd);
    if (old_sock_fd >= 0) close(old_sock_fd);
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

/* Caller must hold g_sb_io_lock and must NOT hold g_sb_lock. */
static bool sb_connect_io_locked(void) {
    pthread_mutex_lock(&g_sb_lock);
    bool already = (g_sb.sock_fd >= 0 && g_sb.shm_ptr);
    uint64_t last_fail = g_sb.last_connect_fail_ns;
    if (!already && wake_fd[0] < 0 && pipe2(wake_fd, O_CLOEXEC | O_NONBLOCK)) {
        pthread_mutex_unlock(&g_sb_lock);
        return false;
    }
    pthread_mutex_unlock(&g_sb_lock);
    if (already) return true;
    const char *sname = getenv("AOTX_SURFACE_SOCK");
    if (!sname || !*sname) return false;
    uint64_t now = sb_now_ns();
    if (last_fail && now - last_fail < 250000000ULL) return false;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { pthread_mutex_lock(&g_sb_lock); g_sb.last_connect_fail_ns = now; pthread_mutex_unlock(&g_sb_lock); return false; }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 500000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = 0; tv.tv_usec = 200000;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr; memset(&addr, 0, sizeof(addr)); addr.sun_family = AF_UNIX;
    if (sname[0] == '@') sname++;
    size_t nlen = strlen(sname);
    if (!nlen || nlen >= sizeof(addr.sun_path) - 1u) {
        close(fd);
        pthread_mutex_lock(&g_sb_lock); g_sb.last_connect_fail_ns = now; pthread_mutex_unlock(&g_sb_lock);
        return false;
    }
    addr.sun_path[0] = '\0'; memcpy(addr.sun_path + 1, sname, nlen);
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nlen);
    if (connect(fd, (struct sockaddr *)&addr, slen) != 0) {
        fprintf(stderr, "aotx_sb: connect(@%s) failed errno=%d\n", sname, errno);
        close(fd);
        pthread_mutex_lock(&g_sb_lock); g_sb.last_connect_fail_ns = now; pthread_mutex_unlock(&g_sb_lock);
        return false;
    }

    aotx_surf_hello_t hello; memset(&hello, 0, sizeof(hello));
    int shm_fd = aotx_recv_hello(fd, &hello);
    void *ptr = shm_fd < 0 ? MAP_FAILED : w10_map("surface.wine", hello.shm_total_bytes,
                    PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd);
    if (ptr == MAP_FAILED) {
        fprintf(stderr, "aotx_sb: hello/mmap failed shm_fd=%d magic=0x%x errno=%d\n", shm_fd, hello.magic, errno);
        if (shm_fd >= 0) close(shm_fd);
        close(fd);
        pthread_mutex_lock(&g_sb_lock); g_sb.last_connect_fail_ns = now; pthread_mutex_unlock(&g_sb_lock);
        return false;
    }
    fprintf(stderr, "aotx_sb: connected @%s shm=%u slot=%u\n", sname, hello.shm_total_bytes, hello.slot_bytes);
    atomic_store(&input_stop, false);
    sb_reset_input_ctx();
    while (atomic_flag_test_and_set(&publishing)) usleep(50);
    sink = &((aotx_surface_channels_t *)ptr)->pcm;
    /* Publish before the worker takes ownership: a headless client may
     * query XInput immediately on the same thread that connected. */
    aotx_input_shm_mailbox_t initial;
    if (aotx_input_snapshot(&((aotx_surface_channels_t *)ptr)->input,&initial))
        for (unsigned i=0;i<W9_SLOTS;i++) w9_publish(&pads[i],&initial.pads[i]);
    g_worker_arg.io = (aotx_surface_channels_t *)ptr;
    g_worker_arg.sock_fd = fd;
    if (pthread_create(&input_worker, NULL, sb_io_worker, &g_worker_arg)) {
        sink = NULL; atomic_flag_clear(&publishing);
        munmap(ptr, hello.shm_total_bytes); close(shm_fd); close(fd);
        return false;
    }
    atomic_flag_clear(&publishing);
    pthread_mutex_lock(&g_sb_lock);
    g_sb.sock_fd = fd; g_sb.shm_fd = shm_fd; g_sb.shm_ptr = (uint8_t *)ptr;
    g_sb.shm_size = hello.shm_total_bytes; g_sb.slot_bytes = hello.slot_bytes;
    g_sb.last_connect_fail_ns = 0; g_sb.worker_started = true;
    pthread_mutex_unlock(&g_sb_lock);
    return true;
}

__attribute__((visibility("default")))
int aotx_sb_connect_media(void) {
    pthread_mutex_lock(&g_sb_io_lock);
    bool ok = sb_connect_io_locked();
    pthread_mutex_unlock(&g_sb_io_lock);
    return ok ? 0 : -1;
}
#ifndef __ANDROID__
int aotx_host_bridge_connect(void) { pthread_mutex_lock(&g_sb_io_lock); bool ok = sb_connect_io_locked(); pthread_mutex_unlock(&g_sb_io_lock); return ok ? 0 : -1; }
void aotx_host_bridge_disconnect(void) { pthread_mutex_lock(&g_sb_io_lock); sb_disconnect_io_locked(); pthread_mutex_unlock(&g_sb_io_lock); }
int aotx_host_bridge(void) { if (aotx_host_bridge_connect() != 0) return 1; sleep(12); return 0; }
#endif
/* Caller must hold g_sb_io_lock and must NOT hold g_sb_lock. */
static bool sb_send_frame_io_locked(int sock_fd, uint32_t seq, uint32_t w, uint32_t h, uint32_t flags) {
    aotx_surf_frame_msg_t fm = { AOTX_SURF_MAGIC, seq, seq % AOTX_SURF_SLOTS, w, h, w*4, flags, 0, sb_now_ns() };
    aotx_surf_ack_msg_t ack;
    bool sent = sb_io_all(sock_fd, &fm, sizeof(fm), true);
    bool got = sent && sb_io_all(sock_fd, &ack, sizeof(ack), false);
    if (!got || ack.magic != AOTX_SURF_MAGIC || ack.ack_seq != seq) {
        fprintf(stderr, "aotx_sb: pid=%d %s failed seq=%u errno=%d\n", getpid(),
                sent ? "ACK" : "send", seq, got ? EPROTO : errno);
        sb_disconnect_io_locked();
        return false;
    }
    if (seq == 1u) fprintf(stderr, "aotx_sb: first frame forwarded %ux%u\n", w, h);
    pthread_mutex_lock(&g_sb_lock);
    g_sb.last_paused = ack.paused;
    if ((ack.flags & 1u) && ack.host_width && ack.host_height) { g_sb.last_cap_w = ack.host_width; g_sb.last_cap_h = ack.host_height; }
    else g_sb.last_cap_w = g_sb.last_cap_h = 0u;
    pthread_mutex_unlock(&g_sb_lock);
    return true;
}
#ifndef __ANDROID__
void aotx_host_mark_vulkan(void) { atomic_store(&vulkan_active_ts, sb_now_ns()); }
#endif
/* 0: top-down BGRX DIB, 1: RGBA. Alpha on an opaque GDI desktop is undefined. */
SB_API int aotx_sb_publish_gdi_frame(const void *pixels, int width, int height, int stride, int format) {
    if (!pixels || width < 1 || height < 1 || width > (int)AOTX_SURF_MAX_W || height > (int)AOTX_SURF_MAX_H ||
        stride < width*4 || stride > (int)AOTX_SURF_MAX_W*4 || (unsigned)format > 1) return -EINVAL;
    pthread_mutex_lock(&g_sb_io_lock);
    int rc = -EAGAIN;
    uint64_t now = sb_now_ns();
    if (now - atomic_load(&vulkan_active_ts) < SB_VK_NS || now - atomic_load(&gdi_last) < SB_FRAME_NS) {
        aotx_sb_dirty(); /* retry the latest surfaces, not a stale bitmap */
    } else if (sb_connect_io_locked()) {
        pthread_mutex_lock(&g_sb_lock);
        uint32_t slot_bytes = g_sb.slot_bytes;
        uint8_t *shm = g_sb.shm_ptr;
        int sock_fd = g_sb.sock_fd;
        if (!shm || (uint64_t)width * height * 4 > slot_bytes) {
            pthread_mutex_unlock(&g_sb_lock);
            pthread_mutex_unlock(&g_sb_io_lock);
            return -EMSGSIZE;
        }
        uint32_t seq = ++g_sb.frame_seq;
        pthread_mutex_unlock(&g_sb_lock);
        uint32_t slot = seq % AOTX_SURF_SLOTS;
        uint8_t *dst = shm + AOTX_SURF_HDR_BYTES + (size_t)slot * slot_bytes;
        for (int y = 0; y < height; ++y) {
            const uint8_t *p = (const uint8_t *)pixels + (size_t)y*stride;
            for (int x = 0; x < width; ++x, p += 4, dst += 4) {
                dst[0] = p[format ? 0 : 2]; dst[1] = p[1]; dst[2] = p[format ? 2 : 0]; dst[3] = 255;
            }
        }
        atomic_store(&gdi_last, now);
        rc = sb_send_frame_io_locked(sock_fd, seq, width, height, 1) ? 0 : -EIO;
    }
    pthread_mutex_unlock(&g_sb_io_lock);
    return rc;
}
/* The preload and unixlib share the Wine process. One completion marker
 * per published image, not one per EC exit or per UI vsync. */
SB_API _Atomic uint64_t aotx_wine_frames;
/* Acquire is synchronous. Do not lock the plane before deciding whether
 * the consumer can sample it. The caller still owns the returned AImage.
 * Caller must hold g_sb_io_lock and must NOT hold g_sb_lock. */
static bool sb_try_ahb_io_locked(AImageReader *reader, const AImage *img, uint32_t w, uint32_t h) {
    pthread_mutex_lock(&g_sb_lock);
    bool ineligible = g_sb.disable_ahb || w>AOTX_SURF_MAX_W || h>AOTX_SURF_MAX_H ||
        (uint64_t)w*h*4>g_sb.slot_bytes || (g_sb.last_cap_w && w>g_sb.last_cap_w) ||
        (g_sb.last_cap_h && h>g_sb.last_cap_h);
    unsigned r_pend = 0, free_slot = SB_MAX_PENDING_TOTAL, inf_idx = SB_MAX_INFLIGHT;
    if (!ineligible) {
        for (unsigned i = 0; i < SB_MAX_PENDING_TOTAL; ++i) {
            if (g_sb.pending[i].image) {
                if (g_sb.pending[i].reader == reader) ++r_pend;
            } else if (free_slot == SB_MAX_PENDING_TOTAL) {
                free_slot = i;
            }
        }
        if (r_pend < SB_MAX_PENDING && free_slot < SB_MAX_PENDING_TOTAL) {
            for (unsigned i = 0; i < SB_MAX_INFLIGHT; ++i) {
                if (!g_sb.inflight[i].active) {
                    inf_idx = i;
                    g_sb.inflight[i].image = img;
                    g_sb.inflight[i].reader = reader;
                    g_sb.inflight[i].active = true;
                    g_sb.inflight[i].reader_deleting = false;
                    g_sb.inflight[i].image_deleting = false;
                    break;
                }
            }
        }
    }
    int (*get_ahb)(const AImage *, void **) = g_sb.get_ahb;
    int (*send_ahb)(const void *, int) = g_sb.send_ahb;
    int s = g_sb.sock_fd;
    pthread_mutex_unlock(&g_sb_lock);
    if (ineligible) return false;
    if (r_pend >= SB_MAX_PENDING || free_slot == SB_MAX_PENDING_TOTAL || inf_idx == SB_MAX_INFLIGHT) {
        fprintf(stderr, "aotx_sb: AHB pending slots saturated (reader=%u global_free=%d), falling back to SHM\n",
                r_pend, free_slot < SB_MAX_PENDING_TOTAL ? 1 : 0);
        return false;
    }
    void *ahb = NULL;
    if (!get_ahb || !send_ahb || s < 0 || get_ahb(img, &ahb) || !ahb) {
        sb_clear_inflight(inf_idx, false);
        return false;
    }
    uint32_t seq = ++g_sb.frame_seq;
    aotx_surf_frame_msg_t m = {AOTX_SURF_MAGIC,seq,seq%AOTX_SURF_SLOTS,w,h,w*4,W72_FRAME_AHB,0,sb_now_ns()};
    aotx_surf_ack_msg_t ack;
    if (!sb_io_all(s,&m,sizeof(m),true) || send_ahb(ahb,s) ||
        !sb_io_all(s,&ack,sizeof(ack),false) || ack.magic!=AOTX_SURF_MAGIC || ack.ack_seq!=seq) goto broken;
    pthread_mutex_lock(&g_sb_lock);
    g_sb.last_paused = ack.paused;
    pthread_mutex_unlock(&g_sb_lock);
    if (ack.flags & W72_ACK_FALLBACK) {
        sb_clear_inflight(inf_idx, true);
        fprintf(stderr,"aotx_sb: AHB import unavailable, switching to SHM\n");
        return false; /* same frame, no Vulkan work pending */
    }
    if (ack.flags & W72_ACK_RELEASE) {
        int fd = w72_sync_file(s, -1);
        if (fd < 0) goto broken;
        pthread_mutex_lock(&g_sb_lock);
        bool drop = g_sb.inflight[inf_idx].reader_deleting || g_sb.inflight[inf_idx].image_deleting;
        if (drop) {
            /* Keep inflight active while waiting so delete waits for the GPU fence. */
            pthread_mutex_unlock(&g_sb_lock);
            sb_wait_close_fences(&fd, 1u, SB_DEL_FENCE_WAIT_NS, "inflight_drop");
            sb_clear_inflight(inf_idx, false);
            return true;
        }
        unsigned slot = 0, cur_r = 0;
        while (slot < SB_MAX_PENDING_TOTAL && g_sb.pending[slot].image) ++slot;
        for (unsigned i = 0; i < SB_MAX_PENDING_TOTAL; ++i)
            if (g_sb.pending[i].image && g_sb.pending[i].reader == reader) ++cur_r;
        if (slot < SB_MAX_PENDING_TOTAL && cur_r < SB_MAX_PENDING) {
            g_sb.pending[slot].image = img;
            g_sb.pending[slot].reader = reader;
            g_sb.pending[slot].fd = fd;
            g_sb.inflight[inf_idx].image = NULL;
            g_sb.inflight[inf_idx].reader = NULL;
            g_sb.inflight[inf_idx].active = false;
            g_sb.inflight[inf_idx].reader_deleting = false;
            g_sb.inflight[inf_idx].image_deleting = false;
            pthread_cond_broadcast(&g_sb_cv);
            pthread_mutex_unlock(&g_sb_lock);
        } else {
            pthread_mutex_unlock(&g_sb_lock);
            sb_wait_close_fences(&fd, 1u, SB_DEL_FENCE_WAIT_NS, "pending_overflow");
            goto broken;
        }
        return true;
    }
    sb_clear_inflight(inf_idx, false);
    return true;
broken:
    /* A broken stream cannot carry a second frame. Reconnect in SHM mode. */
    sb_clear_inflight(inf_idx, true);
    sb_disconnect_io_locked();
    fprintf(stderr,"aotx_sb: AHB transport failed seq=%u errno=%d\n",seq,errno);
    return true;
}
/* Caller must hold g_sb_io_lock and must NOT hold g_sb_lock. */
static void sb_forward_image_io_locked(AImageReader *reader, const AImage *img) {
    static bool first = true;
    if (first) {
        first = false;
        fprintf(stderr, "aotx_sb: pid=%d first Vulkan AImage publication\n", getpid());
    }
    pthread_mutex_lock(&g_sb_lock);
    pfn_im_i32 fn_w = g_sb.fn_get_width, fn_h = g_sb.fn_get_height;
    pfn_im_pdata fn_pd = g_sb.fn_get_plane_data;
    pfn_im_pi32 fn_rs = g_sb.fn_get_row_stride, fn_ps = g_sb.fn_get_pixel_stride;
    pthread_mutex_unlock(&g_sb_lock);
    if (!img || !fn_w || !fn_h || !fn_pd || !fn_rs || !fn_ps || !sb_connect_io_locked()) return;
    int32_t w = 0, h = 0, rs = 0, ps = 0; uint8_t *src = NULL; int slen = 0;
    if (fn_w(img, &w) != 0 || fn_h(img, &h) != 0 || w <= 0 || h <= 0) return;
    atomic_fetch_add_explicit(&aotx_wine_frames,1,memory_order_relaxed);
    if (sb_try_ahb_io_locked(reader, img, (uint32_t)w, (uint32_t)h)) return;
    if (fn_pd(img, 0, &src, &slen) != 0 || !src || slen <= 0 ||
        fn_rs(img, 0, &rs) != 0 || fn_ps(img, 0, &ps) != 0 ||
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

    pthread_mutex_lock(&g_sb_lock);
    uint32_t max_w = AOTX_SURF_MAX_W, max_h = AOTX_SURF_MAX_H;
    if (g_sb.last_cap_w && g_sb.last_cap_w < max_w) max_w = g_sb.last_cap_w;
    if (g_sb.last_cap_h && g_sb.last_cap_h < max_h) max_h = g_sb.last_cap_h;
    uint32_t slot_bytes = g_sb.slot_bytes;
    uint8_t *shm = g_sb.shm_ptr;
    int sock_fd = g_sb.sock_fd;
    pthread_mutex_unlock(&g_sb_lock);
    if (!shm || !slot_bytes || sock_fd < 0) return;

    uint32_t dw = (uint32_t)w, dh = (uint32_t)h;
    if (dw > max_w) { dh = (uint32_t)(((uint64_t)dh * max_w) / dw); dw = max_w; }
    if (dh > max_h) { dw = (uint32_t)(((uint64_t)dw * max_h) / dh); dh = max_h; }
    if (!dw) dw = 1u;
    if (!dh) dh = 1u;
    while ((uint64_t)dw * dh * 4ULL > slot_bytes && (dw > 1u || dh > 1u)) {
        dw = dw > 1u ? dw / 2u : 1u; dh = dh > 1u ? dh / 2u : 1u;
    }
    uint32_t seq = ++g_sb.frame_seq, slot = seq % AOTX_SURF_SLOTS, dstride = dw * 4u;
    uint8_t *dst = shm + AOTX_SURF_HDR_BYTES + (size_t)slot * (size_t)slot_bytes;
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
    (void)sb_send_frame_io_locked(sock_fd, seq, dw, dh, 0);
}

/* 3) dlopen("libmediandk.so") interposition + exported AImageReader/AImage wrappers. */
static void aotx_sb_anchor(void) {}

__attribute__((visibility("default")))
void *dlopen(const char *filename, int flags) {
    const void *caller = __builtin_return_address(0);
    pfn_loader_dlopen_t ldo = sb_loader_dlopen();
    pfn_dlopen_t ro = ldo ? NULL : sb_real_dlopen();
    if (!ldo && !ro) return NULL;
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
    bool ok = sb_ensure_media_locked();
    bool disable_ahb = g_sb.disable_ahb;
    pfn_ir_new_u fu = g_sb.fn_new_usage; pfn_ir_new fn = g_sb.fn_new;
    pthread_mutex_unlock(&g_sb_lock);
    if (!ok) return -10000;
    int32_t clamped_max = max_img > (int32_t)SB_MAX_PENDING ? (int32_t)SB_MAX_PENDING : max_img;
    if (max_img > (int32_t)SB_MAX_PENDING)
        fprintf(stderr, "aotx_sb: clamping maxImages=%d to %u\n", max_img, SB_MAX_PENDING);
    if (fu) {
        const char *game=getenv("AOTX_GAME_FAST");
        int depth = game && !strcmp(game,"1") && clamped_max>0 && clamped_max<3 ? 3 : clamped_max;
        if (!disable_ahb && fu(w,h,fmt,usage|0x303ULL,depth,r)==0 && r && *r) {
            fprintf(stderr,"aotx_sb: AHB maxImages=%d requested=%d\n",depth,max_img);
            return 0;
        }
        if (fu(w, h, fmt, usage | 0x203ULL, clamped_max, r) == 0 && r && *r) {
            fprintf(stderr, "aotx_sb: AImageReader_newWithUsage(%d,%d,0x%llx) ok\n", w, h, (unsigned long long)(usage | 0x203ULL));
            return 0;
        }
        if (fu(w, h, fmt, usage, clamped_max, r) == 0 && r && *r) return 0;
    }
    int32_t rc = fn ? fn(w, h, fmt, clamped_max, r) : -10000;
    fprintf(stderr, "aotx_sb: AImageReader fallback(%d,%d) rc=%d\n", w, h, rc);
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_new(int32_t w, int32_t h, int32_t fmt, int32_t max_img, AImageReader **r) {
    return AImageReader_newWithUsage(w, h, fmt, 0x203ULL, max_img, r);
}
__attribute__((visibility("default")))
void AImageReader_delete(AImageReader *r) {
    int fds[SB_MAX_PENDING_TOTAL];
    unsigned nfds = 0;
    pthread_mutex_lock(&g_sb_lock);
    pfn_ir_del fn = sb_ensure_media_locked() ? g_sb.fn_delete : NULL;
    if (r) {
        for (;;) {
            bool waiting = false;
            for (unsigned i = 0; i < SB_MAX_INFLIGHT; ++i) {
                if (g_sb.inflight[i].active && g_sb.inflight[i].reader == r) {
                    g_sb.inflight[i].reader_deleting = true;
                    waiting = true;
                }
            }
            if (!waiting) break;
            pthread_cond_wait(&g_sb_cv, &g_sb_lock);
        }
        for (unsigned i = 0; i < SB_MAX_PENDING_TOTAL; ++i) {
            if (g_sb.pending[i].image && g_sb.pending[i].reader == r) {
                if (g_sb.pending[i].fd >= 0 && nfds < SB_MAX_PENDING_TOTAL)
                    fds[nfds++] = g_sb.pending[i].fd;
                g_sb.pending[i].fd = -1;
                g_sb.pending[i].image = NULL;
                g_sb.pending[i].reader = NULL;
            }
        }
    }
    pthread_mutex_unlock(&g_sb_lock);
    if (nfds > 0) sb_wait_close_fences(fds, nfds, SB_DEL_FENCE_WAIT_NS, "AImageReader_delete");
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
        pthread_mutex_lock(&g_sb_io_lock);
        if (sb_connect_io_locked()) fprintf(stderr, "aotx_sb: pid=%d Vulkan listener ready\n", getpid());
        pthread_mutex_unlock(&g_sb_io_lock);
    }
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireNextImage(AImageReader *r, AImage **im) {
    pthread_mutex_lock(&g_sb_lock); pfn_ir_acq fn = sb_ensure_media_locked() ? g_sb.fn_acquire_next : NULL; pthread_mutex_unlock(&g_sb_lock);
    if (!fn) return -10000;
    int32_t rc = fn(r, im);
    if (rc == 0 && im && *im) { pthread_mutex_lock(&g_sb_io_lock); sb_forward_image_io_locked(r, *im); pthread_mutex_unlock(&g_sb_io_lock); }
    return rc;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireLatestImage(AImageReader *r, AImage **im) {
    pthread_mutex_lock(&g_sb_lock);
    bool ok = sb_ensure_media_locked();
    pfn_ir_acq fn_n = ok ? g_sb.fn_acquire_next : NULL, fn_l = ok ? g_sb.fn_acquire_latest : NULL;
    pthread_mutex_unlock(&g_sb_lock);
    int32_t rc = -10000;
    if (ok) {
        /* The NDK releases skipped images; only the returned image is caller-owned. */
        if (fn_l) rc = fn_l(r, im);
        else if (fn_n) rc = fn_n(r, im);
        if (rc == 0 && im && *im) { pthread_mutex_lock(&g_sb_io_lock); sb_forward_image_io_locked(r, *im); pthread_mutex_unlock(&g_sb_io_lock); }
    }
    static atomic_bool logged;
    if (rc && !atomic_exchange(&logged, true))
        fprintf(stderr, "aotx_sb: pid=%d acquireLatestImage rc=%d\n", getpid(), rc);
    return rc;
}
__attribute__((visibility("default")))
void AImage_delete(AImage *im) {
    pthread_mutex_lock(&g_sb_lock);
    pfn_im_del fn = sb_ensure_media_locked() ? g_sb.fn_image_delete : NULL;
    if (im) {
        for (;;) {
            bool waiting = false;
            for (unsigned i = 0; i < SB_MAX_INFLIGHT; ++i) {
                if (g_sb.inflight[i].active && g_sb.inflight[i].image == im) {
                    g_sb.inflight[i].image_deleting = true;
                    waiting = true;
                }
            }
            if (!waiting) break;
            pthread_cond_wait(&g_sb_cv, &g_sb_lock);
        }
        for (unsigned i = 0; i < SB_MAX_PENDING_TOTAL; ++i) if (g_sb.pending[i].image == im) {
            int fd = g_sb.pending[i].fd;
            void (*del_async)(AImage *, int) = g_sb.delete_async;
            g_sb.pending[i].image = NULL;
            g_sb.pending[i].reader = NULL;
            g_sb.pending[i].fd = -1;
            pthread_mutex_unlock(&g_sb_lock);
            if (del_async) {
                del_async(im, fd); /* takes ownership of fd */
                return;
            }
            if (fd >= 0) close(fd);
            if (fn) fn(im);
            return;
        }
    }
    pthread_mutex_unlock(&g_sb_lock);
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
    pthread_mutex_lock(&g_sb_io_lock);
    sb_disconnect_io_locked();
    pthread_mutex_lock(&g_sb_lock);
    if (wake_fd[0] >= 0) { close(wake_fd[0]); wake_fd[0] = -1; }
    if (wake_fd[1] >= 0) { close(wake_fd[1]); wake_fd[1] = -1; }
    pthread_mutex_unlock(&g_sb_lock);
    pthread_mutex_unlock(&g_sb_io_lock);
}
