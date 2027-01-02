/* W7-2a Android Launcher JNI Bridge, untrusted_app Wine/DXVK Lifecycle,
 * ANativeWindow Live Presenter, AOTX_CACHE_KEY_V1 Cache Manager, and Telemetry.
 * DT_NEEDED <= {libc.so, libdl.so}, 0 x18/w18, 0 __emutls_get_address, 0 W+X. */
#define _GNU_SOURCE
#include "w10_va.h"
#include "w10_prefix.h"
#include "w7_2a_launcher_jni.h"
#include "w5_maps.h"
#include "w9_audio_aaudio.h"
static _Atomic bool w9_selected, w9_ahb;
#include "w7_2b_driver.h"
#include "w7_2b_upscaler.h"
#include "w8_2c_pixels.h"
#include "w7_2a_ahb_sync.h"
#ifdef __ANDROID__
#include <android/hardware_buffer.h>
int w72_present_ahb(aotx_w72b_upscaler_t *, AHardwareBuffer *, uint64_t, uint32_t, uint32_t, int *);
static int (*recv_ahb)(int,AHardwareBuffer **);
static void (*release_ahb)(AHardwareBuffer *);
static void (*describe_ahb)(const AHardwareBuffer *,AHardwareBuffer_Desc *);
static int (*id_ahb)(const AHardwareBuffer *,uint64_t *);
#endif
static _Atomic int game_hz;
static int (*set_frame_rate)(void *,float,int8_t);
#include "w7_2b_input.h"
#include "w7_2b_metrics.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/memfd.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__ANDROID__)
#include <jni.h>
#endif

#define W72A_PATH_MAX   768U
#define W72A_FRAME_RING 1024U
#define W72A_LOG_TAG    "AOTX_W7_2A"

struct aotx_anw_buffer { int32_t width, height, stride, format; void *bits; uint32_t reserved[6]; };
struct aotx_anw_rect   { int32_t left, top, right, bottom; };
struct aotx_anw_api {
    void *lib_android, *lib_natwin, *lib_log;
    void   *(*from_surface)(void *, void *);
    void    (*acquire)(void *);
    void    (*release)(void *);
    int32_t (*get_width)(void *);
    int32_t (*get_height)(void *);
    int32_t (*set_geometry)(void *, int32_t, int32_t, int32_t);
    int32_t (*lock)(void *, struct aotx_anw_buffer *, struct aotx_anw_rect *);
    int32_t (*unlock_and_post)(void *);
    int     (*log_print)(int, const char *, const char *, ...);
};

/* Strict lock discipline: NEVER hold g_present_lock and g_state_lock simultaneously. */
static pthread_mutex_t g_present_lock    = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_state_lock      = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_audio_prod_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t  g_anw_once        = PTHREAD_ONCE_INIT;
static pthread_once_t  g_w72b_once       = PTHREAD_ONCE_INIT;
static struct aotx_anw_api g_anw;
static aotx_w72a_present_cb_t g_test_present_cb;
static void *g_test_present_user;
static aotx_w72b_upscaler_bind_cb_t g_test_upscaler_bind_cb;
static struct {
    bool ready, drv_probed, driver_fallback_ok, driver_window_reinit_ok, audio_selftest_ok, ipc_selftest_ok; int32_t render_preset;
    aotx_w72b_audio_t audio; aotx_w72b_metrics_t metrics; aotx_w72b_input_t input;
    aotx_w72b_upscaler_t *upscaler; aotx_vk_driver_info_t drv; aotx_audio_status_t audio_live_snap;
} g_w72b;

static struct {
    bool env_ready, topo_ready, paused, session_active, running, needs_represent;
    bool stop_requested, presenter_started, monitor_started;
    bool enable_pin_topology, enable_adpf, presenter_pin_active, presenter_adpf_active;
    bool enable_pgo, enable_fast_fp, pdata_stack_opt, drive_d_mounted, last_maps_ok;
    bool probe_seen, probe_resize_buffers_ok, wine_telem_valid, wine_maps_scan_ok;
    bool wine_adpf_active, wine_pin_enabled, cache_hit, active_game_fast, dcache_exec;
    int exit_code, listen_fd, shm_fd, wake_pipe[2], stdout_fd, stderr_fd;
    pid_t child_pid;
    int32_t surface_width, surface_height, render_width, render_height, launch_mode, tso_mode, fps_limit;
    int32_t active_cpu_engine_kind, render_backend;
    uint32_t session_seq, surface_resize_count, frame_resize_count, pause_count, resume_count;
    uint32_t frame_width, frame_height, frame_ms_count, frame_ms_head, stderr_tail_head, stderr_tail_count;
    uint32_t last_frame_w, last_frame_h, last_frame_stride, probe_resize_count, probe_measured_frames;
    uint32_t wine_aotx_wx_count, wine_total_wx_count, last_app_wx;
    uint64_t presenter_adpf_reports, frames_presented, last_frame_ts_ns, last_maps_ns;
    uint64_t wine_aot_hits, wine_stage1_steps, wine_stage1_fallbacks, wine_btcpu_sim_calls;
    uint64_t wine_jit_hits, wine_jit_blocks_compiled;
    uint64_t wine_dcache_hits, wine_dcache_load_hits, wine_ec_exit_calls;
    uint64_t ahb_staged_frames, ahb_frames;
    float last_cpu_frame_ms;
    int wine_jit_has_prev_segv;
    uint64_t wine_adpf_reports, wine_pinned_threads;
    double probe_p50_ms, probe_p99_ms, probe_avg_ms, wine_maxrss_mb;
    double frame_ms_ring[W72A_FRAME_RING];
    void *window;
    uint8_t *shm_ptr, *last_frame_rgba;
    size_t shm_size, last_frame_cap;
    _Atomic bool have_frame;
    bool staged_frame; /* frame bytes and dimensions protected by g_present_lock */
    pthread_t presenter_thread, monitor_thread;
    aotx_hwcap_info_t hwcap;
    aotx_cpu_topology_t topo;
    char files_dir[W72A_PATH_MAX], cache_dir[W72A_PATH_MAX], native_lib_dir[W72A_PATH_MAX];
    char wine_root[W72A_PATH_MAX], wine_prefix[W72A_PATH_MAX];
    char telemetry_path[W72A_PATH_MAX], stderr_log_path[W72A_PATH_MAX];
    char drive_d_path[W72A_PATH_MAX], ext_games_dir[W72A_PATH_MAX], stderr_tail[32][220];
    char surf_sock_name[96], selinux_ctx[192], cache_key[65], last_error[256], wine_user[64];
    char cpu_engine[32];
} g_st = { .exit_code = -1, .listen_fd = -1, .shm_fd = -1, .wake_pipe = {-1, -1}, .stdout_fd = -1, .stderr_fd = -1, .last_cpu_frame_ms = -1.0f };

/* ---- Dynamic Android NDK Loader (zero extra DT_NEEDED) ---- */

static void anw_init_once(void) {
    g_anw.lib_android = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    g_anw.lib_natwin  = dlopen("libnativewindow.so", RTLD_NOW | RTLD_LOCAL);
    g_anw.lib_log     = dlopen("liblog.so", RTLD_NOW | RTLD_LOCAL);
    if (g_anw.lib_android) *(void **)(&g_anw.from_surface) = dlsym(g_anw.lib_android, "ANativeWindow_fromSurface");
    void *libs[2] = { g_anw.lib_android, g_anw.lib_natwin };
    for (int i = 0; i < 2; ++i) {
        if (!libs[i]) continue;
#ifdef __ANDROID__
        if (!recv_ahb) *(void **)(&recv_ahb)=dlsym(libs[i],"AHardwareBuffer_recvHandleFromUnixSocket");
        if (!release_ahb) *(void **)(&release_ahb)=dlsym(libs[i],"AHardwareBuffer_release");
        if (!describe_ahb) *(void **)(&describe_ahb)=dlsym(libs[i],"AHardwareBuffer_describe");
        if (!id_ahb) *(void **)(&id_ahb)=dlsym(libs[i],"AHardwareBuffer_getId");
#endif
        if (!set_frame_rate) *(void **)(&set_frame_rate)=dlsym(libs[i],"ANativeWindow_setFrameRate");
        if (!g_anw.acquire)         *(void **)(&g_anw.acquire)         = dlsym(libs[i], "ANativeWindow_acquire");
        if (!g_anw.release)         *(void **)(&g_anw.release)         = dlsym(libs[i], "ANativeWindow_release");
        if (!g_anw.get_width)       *(void **)(&g_anw.get_width)       = dlsym(libs[i], "ANativeWindow_getWidth");
        if (!g_anw.get_height)      *(void **)(&g_anw.get_height)      = dlsym(libs[i], "ANativeWindow_getHeight");
        if (!g_anw.set_geometry)    *(void **)(&g_anw.set_geometry)    = dlsym(libs[i], "ANativeWindow_setBuffersGeometry");
        if (!g_anw.lock)            *(void **)(&g_anw.lock)            = dlsym(libs[i], "ANativeWindow_lock");
        if (!g_anw.unlock_and_post) *(void **)(&g_anw.unlock_and_post) = dlsym(libs[i], "ANativeWindow_unlockAndPost");
    }
    if (g_anw.lib_log) *(void **)(&g_anw.log_print) = dlsym(g_anw.lib_log, "__android_log_print");
}
static void anw_ensure_loaded(void) { (void)pthread_once(&g_anw_once, anw_init_once); }
static void w72b_init_once_fn(void) {
    anw_ensure_loaded();
    aotx_cpu_topology_t topo; bool tok = (aotx_topology_detect(&topo) == 0);
    aotx_w72b_metrics_init(&g_w72b.metrics, g_anw.lib_android, tok ? &topo : NULL);
    (void)aotx_w72b_audio_init(&g_w72b.audio); aotx_w72b_input_init(&g_w72b.input);
    g_w72b.upscaler = aotx_w72b_upscaler_create();
    snprintf(g_w72b.drv.active_driver, sizeof(g_w72b.drv.active_driver), "system");
    snprintf(g_w72b.drv.selected_lib_path, sizeof(g_w72b.drv.selected_lib_path), "libvulkan.so");
    g_w72b.ready = true;
}
static void w72b_ensure_init(void) { (void)pthread_once(&g_w72b_once, w72b_init_once_fn); }
static void w72b_sync_input_shm_locked(void) {
    if (g_st.shm_ptr && g_st.shm_size >= AOTX_SURF_HDR_BYTES)
        (void)aotx_w72b_input_sync_to_shm(&g_w72b.input, g_st.shm_ptr, AOTX_SURF_HDR_BYTES);
}
__attribute__((destructor)) static void w72b_on_unload(void) {
    if (!g_w72b.ready) return;
    pthread_mutex_lock(&g_audio_prod_lock); aotx_w72b_audio_destroy(&g_w72b.audio); pthread_mutex_unlock(&g_audio_prod_lock);
    pthread_mutex_lock(&g_present_lock); if (g_w72b.upscaler) { aotx_w72b_upscaler_destroy(g_w72b.upscaler); g_w72b.upscaler = NULL; } pthread_mutex_unlock(&g_present_lock);
    aotx_w72b_metrics_destroy(&g_w72b.metrics);
}
#ifndef SYS_futex_waitv
#if defined(__aarch64__) || defined(__x86_64__)
#define SYS_futex_waitv 449
#endif
#endif

static const char *w72a_probe_futex_waitv(bool *out_ok) {
    *out_ok = false;
#ifndef SYS_futex_waitv
    return "unsupported";
#else
    /* Probe inside a short-lived child so strict seccomp (TRAP/KILL) cannot kill Wine. */
    pid_t p = fork();
    if (p < 0) return "fork_err";
    if (p == 0) {
        errno = 0;
        long rc = syscall(SYS_futex_waitv, (void *)NULL, 0UL, 0U, (void *)NULL, 0);
        if (rc == 0) _exit(1);
        if (errno == EINVAL) _exit(0);
        if (errno == ENOSYS) _exit(2);
        if (errno == EPERM) _exit(3);
        if (errno == EACCES) _exit(4);
        _exit(5);
    }
    int status = 0;
    pid_t wr;
    do { wr = waitpid(p, &status, 0); } while (wr < 0 && errno == EINTR);
    if (wr < 0) return "wait_err";
    if (WIFSIGNALED(status)) {
        return (WTERMSIG(status) == SIGSYS) ? "sigsys" : "killed";
    }
    if (!WIFEXITED(status)) return "unknown";
    switch (WEXITSTATUS(status)) {
        case 0: *out_ok = true; return "ok_einval";
        case 1: return "unexpected_ok";
        case 2: return "enosys";
        case 3: return "eperm";
        case 4: return "eacces";
        default: return "other_err";
    }
#endif
}

static void w72a_apply_os_wine_boost(void) {
    /* 1. Raise RLIMIT_NOFILE up to rlim_max (preserving rlim_cur if already >= rlim_max). */
    unsigned long long cur_nofile = 0, max_nofile = 0;
    struct rlimit rl;
    if (prlimit(0, RLIMIT_NOFILE, NULL, &rl) == 0 || getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        if (rl.rlim_cur < rl.rlim_max) {
            struct rlimit want = rl;
            want.rlim_cur = rl.rlim_max;
            if (prlimit(0, RLIMIT_NOFILE, &want, NULL) == 0) rl.rlim_cur = want.rlim_cur;
        }
        cur_nofile = (unsigned long long)rl.rlim_cur;
        max_nofile = (unsigned long long)rl.rlim_max;
    }
    bool nofile_ok = (cur_nofile >= 4096ULL);

    /* 2. Probe eventfd2(0, EFD_CLOEXEC | EFD_NONBLOCK); set WINEESYNC=1 if safe & unoverridden. */
    bool efd_ok = false;
#ifdef SYS_eventfd2
    long efd = syscall(SYS_eventfd2, 0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd >= 0) { efd_ok = true; close((int)efd); }
#endif
    const char *esync_env = getenv("WINEESYNC");
    const char *esync_state = "0";
    if (esync_env && esync_env[0]) {
        esync_state = (!strcmp(esync_env, "0")) ? "user_0" : "user_set";
    } else if (efd_ok && nofile_ok) {
        esync_state = (setenv("WINEESYNC", "1", 0) == 0) ? "1" : "err";
    } else {
        esync_state = efd_ok ? "low_nofile" : "no_efd";
    }

    /* 3. Safe runtime probe for futex_waitv (SYS_futex_waitv / 449); set WINEFSYNC=1 if safe. */
    bool fsync_ok = false;
    const char *fsync_probe = "skip";
    const char *fsync_env = getenv("WINEFSYNC");
    const char *fsync_state = "0";
    if (fsync_env && fsync_env[0]) {
        fsync_state = (!strcmp(fsync_env, "0")) ? "user_0" : "user_set";
    } else {
        fsync_probe = w72a_probe_futex_waitv(&fsync_ok);
        if (fsync_ok) fsync_state = (setenv("WINEFSYNC", "1", 0) == 0) ? "1" : "err";
    }

    /* 4. Enable WINE_LARGE_ADDRESS_AWARE=1 if not explicitly overridden. */
    const char *laa_env = getenv("WINE_LARGE_ADDRESS_AWARE");
    const char *laa_state = "0";
    if (laa_env && laa_env[0]) {
        laa_state = (!strcmp(laa_env, "0")) ? "user_0" : "user_set";
    } else {
        laa_state = (setenv("WINE_LARGE_ADDRESS_AWARE", "1", 0) == 0) ? "1" : "err";
    }

    /* 5. Best-effort timer slack tuning (50 us); never fatal. */
    errno = 0;
    int ts_rc = prctl(PR_SET_TIMERSLACK, 50000UL, 0, 0, 0);
    int ts_err = (ts_rc == 0) ? 0 : errno;
    if (ts_rc == 0) {
        dprintf(2, "W14_OS_BOOST rlimit_nofile=%llu/%llu esync=%s fsync=%s(%s) laa=%s timerslack=50000\n",
                cur_nofile, max_nofile, esync_state, fsync_state, fsync_probe, laa_state);
    } else {
        dprintf(2, "W14_OS_BOOST rlimit_nofile=%llu/%llu esync=%s fsync=%s(%s) laa=%s timerslack=err:%d\n",
                cur_nofile, max_nofile, esync_state, fsync_state, fsync_probe, laa_state, ts_err);
    }
}

static void w72a_log(int prio, const char *fmt, ...) {
    anw_ensure_loaded();
    if (!g_anw.log_print) return;
    char msg[512]; va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof(msg), fmt, ap); va_end(ap);
    g_anw.log_print(prio, W72A_LOG_TAG, "%s", msg);
}

/* ---- Streaming SHA-256 (FIPS 180-4, zero external deps) ---- */

typedef struct { uint32_t h[8]; uint64_t total; uint8_t buf[64]; size_t blen; } sha256_ctx_t;
static inline uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static void sha256_block(sha256_ctx_t *c, const uint8_t b[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; ++i)
        w[i] = w[i-16] + (ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3)) +
               w[i-7]  + (ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10));
    uint32_t a=c->h[0],bb=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],hh=c->h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = hh + (ror32(e,6)^ror32(e,11)^ror32(e,25)) + ((e&f)^((~e)&g)) + k[i] + w[i];
        uint32_t t2 = (ror32(a,2)^ror32(a,13)^ror32(a,22)) + ((a&bb)^(a&cc)^(bb&cc));
        hh=g; g=f; f=e; e=d+t1; d=cc; cc=bb; bb=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=bb; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=hh;
}
static void sha256_init(sha256_ctx_t *c) {
    static const uint32_t iv[8] = { 0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                                    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u };
    memcpy(c->h, iv, sizeof(iv)); c->total = 0; c->blen = 0;
}
static void sha256_update(sha256_ctx_t *c, const uint8_t *d, size_t len) {
    if (!d || !len) return;
    c->total += len; size_t off = 0;
    if (c->blen) {
        size_t take = 64u - c->blen; if (take > len) take = len;
        memcpy(c->buf + c->blen, d, take); c->blen += take; off += take;
        if (c->blen == 64u) { sha256_block(c, c->buf); c->blen = 0; }
    }
    for (; off + 64u <= len; off += 64u) sha256_block(c, d + off);
    if (off < len) { c->blen = len - off; memcpy(c->buf, d + off, c->blen); }
}
static void sha256_final_hex(sha256_ctx_t *c, char out_hex[65]) {
    static const char lut[] = "0123456789abcdef";
    uint64_t bits = c->total * 8ULL;
    c->buf[c->blen++] = 0x80u;
    if (c->blen > 56u) { memset(c->buf + c->blen, 0, 64u - c->blen); sha256_block(c, c->buf); c->blen = 0; }
    memset(c->buf + c->blen, 0, 56u - c->blen);
    for (int i = 0; i < 8; ++i) c->buf[63 - i] = (uint8_t)(bits >> (i * 8));
    sha256_block(c, c->buf);
    for (int i = 0; i < 8; ++i) {
        uint8_t v[4] = { (uint8_t)(c->h[i]>>24), (uint8_t)(c->h[i]>>16), (uint8_t)(c->h[i]>>8), (uint8_t)c->h[i] };
        for (int j = 0; j < 4; ++j) { out_hex[(i*4+j)*2] = lut[v[j]>>4]; out_hex[(i*4+j)*2+1] = lut[v[j]&15u]; }
    }
    out_hex[64] = '\0';
}
static bool is_lower_hex64(const char *s) {
    if (!s) return false;
    for (size_t i = 0; i < 64u; ++i)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    return s[64] == '\0';
}
static bool ct_eq_hex64(const char *a, const char *b) {
    if (!is_lower_hex64(a) || !is_lower_hex64(b)) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < 64u; ++i) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0u;
}
void aotx_w72a_sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    sha256_ctx_t c; sha256_init(&c); sha256_update(&c, data, len); sha256_final_hex(&c, out_hex);
}
int aotx_w72a_sha256_file_hex(const char *path, size_t max_bytes, char out_hex[65]) {
    if (!path || !*path || !out_hex) return -EINVAL;
    out_hex[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (max_bytes && (uint64_t)st.st_size > (uint64_t)max_bytes)) { close(fd); return -EINVAL; }
    sha256_ctx_t c; sha256_init(&c);
    uint8_t buf[16384]; size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { int e = errno; close(fd); return -e; }
        if (n == 0) break;
        total += (size_t)n;
        if (max_bytes && total > max_bytes) { close(fd); return -EFBIG; }
        sha256_update(&c, buf, (size_t)n);
    }
    close(fd); sha256_final_hex(&c, out_hex);
    return 0;
}

/* ---- AOTX_CACHE_KEY_V1 & .aot.hwcap Integrity Manager ---- */

static void set_err(char *out, size_t cap, const char *fmt, ...) {
    if (!out || !cap) return;
    va_list ap; va_start(ap, fmt); vsnprintf(out, cap, fmt, ap); va_end(ap);
}
int aotx_w72a_cache_key_v1(const aotx_cache_key_params_t *p, char out_hex[65]) {
    if (!p || !out_hex || !is_lower_hex64(p->pe_sha256_hex)) return -EINVAL;
    const char *cver = (p->compiler_version && *p->compiler_version) ? p->compiler_version : AOTX_W72A_COMPILER_VER;
    const char *tso  = (p->tso_mode && *p->tso_mode) ? p->tso_mode : "off";
    const char *pgo  = (p->pgo_sha256_hex && *p->pgo_sha256_hex) ? p->pgo_sha256_hex : "none";
    if (strcmp(tso, "off") && strcmp(tso, "barrier") && strcmp(tso, "lrcpc2")) return -EINVAL;
    if (strcmp(pgo, "none") && !is_lower_hex64(pgo)) return -EINVAL;
    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
        "AOTX_CACHE_KEY_V1\npe_sha256=%s\ncompiler_version=%s\ntso_mode=%s\nfast_fp=%u\n"
        "pgo_sha256=%s\npdata_stack_opt=%u\nrequired_hwcap=0x%016" PRIx64 "\n"
        "required_hwcap2=0x%016" PRIx64 "\ntarget_page_size=%u\n",
        p->pe_sha256_hex, cver, tso, p->fast_fp ? 1u : 0u, pgo, p->pdata_stack_opt ? 1u : 0u,
        p->required_hwcap, p->required_hwcap2, p->target_page_size ? p->target_page_size : 16384u);
    if (n <= 0 || (size_t)n >= sizeof(payload)) return -ENAMETOOLONG;
    aotx_w72a_sha256_bytes_hex((const uint8_t *)payload, (size_t)n, out_hex);
    return 0;
}

int aotx_w72a_verify_aot_sidecar(const char *aot_path, const char *hwcap_path,
                                 const char *expected_pe_sha256, aotx_hwcap_meta_t *meta_out,
                                 char *err_out, size_t err_cap) {
    if (err_out && err_cap) err_out[0] = '\0';
    if (!aot_path || !*aot_path || !hwcap_path || !*hwcap_path) { set_err(err_out, err_cap, "missing path"); return -EINVAL; }
    aotx_hwcap_meta_t meta; int rc = aotx_hwcap_meta_load(hwcap_path, &meta);
    if (rc != 0) { set_err(err_out, err_cap, "hwcap sidecar load failed (%d)", rc); return rc; }
    aotx_hwcap_info_t host; aotx_hwcap_query(&host);
    if (!aotx_hwcap_check_compat(&host, &meta)) {
        set_err(err_out, err_cap, "hwcap mismatch (req=0x%" PRIx64 "/0x%" PRIx64 ")", meta.required_hwcap, meta.required_hwcap2);
        return -EACCES;
    }
    if (expected_pe_sha256 && *expected_pe_sha256 && !ct_eq_hex64(meta.pe_sha256, expected_pe_sha256)) {
        set_err(err_out, err_cap, "pe_sha256 mismatch"); return -EINVAL;
    }
    char actual[65];
    rc = aotx_w72a_sha256_file_hex(aot_path, AOTX_W72A_MAX_AOT_BYTES, actual);
    if (rc != 0) { set_err(err_out, err_cap, "aot sha256 read failed (%d)", rc); return rc; }
    if (!ct_eq_hex64(actual, meta.aot_sha256)) {
        set_err(err_out, err_cap, "aot_sha256 mismatch (W7-1-N3 tamper rejected)"); return -EINVAL;
    }
    if (meta_out) *meta_out = meta;
    return 0;
}

/* Both names are basenames; never unlink the previous import on failure. */
int aotx_finish_import_ext(const char *dir, const char *tmp, const char *name, int64_t size, const char *req_ext) {
    if (!dir || !tmp || strncmp(tmp,".import-",8) || strchr(tmp,'/') || !name ||
        name[0]=='.' || strchr(name,'/') || strstr(name,"..") || !req_ext ||
        (strcmp(req_ext,".exe") && strcmp(req_ext,".so"))) return -EINVAL;
    size_t nlen = strlen(name), elen = strlen(req_ext);
    if (nlen <= elen || strcasecmp(name + nlen - elen, req_ext)) return -EINVAL;
    int d=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (d<0) return -errno;
    struct stat st; int rc=-EINVAL;
    if (size>0 && !fstatat(d,tmp,&st,AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode) && st.st_size==size)
        rc=renameat(d,tmp,d,name)==0 ? 0 : -errno;
    if (rc) (void)unlinkat(d,tmp,0);
    close(d); return rc;
}
int aotx_finish_import(const char *dir, const char *tmp, const char *name, int64_t size) {
    return aotx_finish_import_ext(dir, tmp, name, size, ".exe");
}
static bool canonical_in_dir(const char *path, const char *root_dir, const char *suffix, bool allow_sub, bool want_dir) {
    char pbuf[PATH_MAX], rbase[PATH_MAX], resolved[PATH_MAX]; struct stat st, lst;
    if (!path || *path!='/' || strstr(path,"..") || !root_dir || *root_dir!='/' || strstr(root_dir,"..")) return false;
    size_t plen = strlen(path); if (plen >= sizeof(pbuf)) return false;
    memcpy(pbuf, path, plen + 1u); if (want_dir && plen > 1u && pbuf[plen - 1u] == '/') pbuf[--plen] = '\0';
    if (!realpath(root_dir, rbase) || strcmp(root_dir, rbase) || !realpath(pbuf, resolved) || strcmp(pbuf, resolved) ||
        lstat(resolved, &lst) || S_ISLNK(lst.st_mode) || stat(resolved, &st)) return false;
    if (want_dir ? !S_ISDIR(st.st_mode) : (!S_ISREG(st.st_mode) || st.st_size <= 0)) return false;
    size_t rlen = strlen(rbase);
    if (want_dir && !strcmp(resolved, rbase)) return true;
    if (strncmp(resolved, rbase, rlen) || resolved[rlen] != '/' || !resolved[rlen + 1u]) return false;
    if (!allow_sub && strchr(resolved + rlen + 1u, '/')) return false;
    if (!want_dir && suffix && *suffix) { size_t ext = strlen(suffix); if (strlen(resolved) <= rlen + 1u + ext || strcasecmp(resolved + strlen(resolved) - ext, suffix)) return false; }
    return true;
}
bool aotx_w82_shared_root(const char *path, bool manager) {
    return manager && path && !strcmp(path, AOTX_SHARED_GAMES);
}
static bool readable_dir(const char *path) {
    return path && canonical_in_dir(path, path, NULL, false, true) && !access(path, R_OK | X_OK);
}
static bool valid_game_path(const char *fdir, const char *ext_dir, bool shared, const char *path, bool want_dir) {
    char sub[W72A_PATH_MAX]; const char *sfx = want_dir ? NULL : ".exe";
    if (snprintf(sub, sizeof(sub), "%s/preset", fdir) < (int)sizeof(sub) && canonical_in_dir(path, sub, sfx, false, want_dir)) return true;
    if (snprintf(sub, sizeof(sub), "%s/games", fdir) < (int)sizeof(sub) && canonical_in_dir(path, sub, sfx, true, want_dir)) return true;
    if (shared && canonical_in_dir(path, AOTX_SHARED_GAMES, sfx, true, want_dir)) return true;
    if (ext_dir && *ext_dir && canonical_in_dir(path, ext_dir, sfx, true, want_dir)) return true;
    return false;
}
static bool private_file(const char *path, const char *root, const char *subdir, const char *suffix) {
    char resolved[PATH_MAX], base[PATH_MAX], prefix[PATH_MAX]; struct stat st;
    if (!path || *path!='/' || strstr(path,"..") || !realpath(root,base) || !realpath(path,resolved) ||
        strcmp(path,resolved) || stat(path,&st) || !S_ISREG(st.st_mode) || st.st_size<=0) return false;
    int n=snprintf(prefix,sizeof(prefix),"%s/%s/",base,subdir);
    size_t len=strlen(path), ext=strlen(suffix);
    return n>0 && n<(int)sizeof(prefix) && len>(size_t)n+ext && !strncmp(path,prefix,n) &&
           !strchr(path+n,'/') && !strcasecmp(path+len-ext,suffix);
}

static bool safe_cache_root(const char *cdir, char out[W72A_PATH_MAX]) {
    if (!cdir || cdir[0] != '/' || strstr(cdir, "..") != NULL) return false;
    char canonical[PATH_MAX]; struct stat st;
    if (!realpath(cdir,canonical)) return false;
    int n = snprintf(out, W72A_PATH_MAX, "%s/aot_cache", canonical);
    if (n <= 0 || (size_t)n >= W72A_PATH_MAX) return false;
    return lstat(out,&st)==0 ? S_ISDIR(st.st_mode) : errno==ENOENT;
}
static int mkdir_p(const char *path, mode_t mode) {
    char tmp[W72A_PATH_MAX]; size_t len = strlen(path);
    if (!len || len >= sizeof(tmp)) return -ENAMETOOLONG;
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1; i < len; ++i) if (tmp[i] == '/') {
        tmp[i] = '\0'; if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -errno; tmp[i] = '/';
    }
    return (mkdir(tmp, mode) == 0 || errno == EEXIST) ? 0 : -errno;
}
static int copy_file_atomic(const char *src, const char *dst, size_t max_bytes) {
    int ifd = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (ifd < 0) return -errno;
    struct stat st;
    if (fstat(ifd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (max_bytes && (uint64_t)st.st_size > (uint64_t)max_bytes)) { close(ifd); return -EINVAL; }
    char tmp[W72A_PATH_MAX + 32];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", dst) >= (int)sizeof(tmp)) { close(ifd); return -ENAMETOOLONG; }
    int ofd = mkstemp(tmp);
    if (ofd < 0) { int e = errno; close(ifd); return -e; }
    uint8_t buf[16384]; size_t total = 0; int rc = 0;
    for (;;) {
        ssize_t r = read(ifd, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { rc = -errno; break; }
        if (r == 0) break;
        if (max_bytes && (total += (size_t)r) > max_bytes) { rc = -EFBIG; break; }
        for (size_t off = 0; off < (size_t)r;) {
            ssize_t w = write(ofd, buf + off, (size_t)r - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { rc = -errno; break; }
            off += (size_t)w;
        }
        if (rc) break;
    }
    close(ifd);
    if (!rc && fchmod(ofd, 0600) != 0) rc = -errno;
    if (close(ofd) != 0 && !rc) rc = -errno;
    if (rc || rename(tmp, dst) != 0) { if (!rc) rc = -errno; unlink(tmp); return rc; }
    return 0;
}

int aotx_w72a_cache_store(const char *cdir, const char *aot_src, const char *hwc_src,
                          const char *pe_sha, char *aot_out, size_t aot_cap,
                          char *hwc_out, size_t hwc_cap, char *key_out, size_t key_cap,
                          char *err_out, size_t err_cap) {
    char root[W72A_PATH_MAX];
    if (!safe_cache_root(cdir, root)) { set_err(err_out, err_cap, "invalid cache_dir"); return -EINVAL; }
    aotx_hwcap_meta_t meta;
    int rc = aotx_w72a_verify_aot_sidecar(aot_src, hwc_src, pe_sha, &meta, err_out, err_cap);
    if (rc != 0) return rc;
    if (!is_lower_hex64(meta.cache_key_sha256)) { set_err(err_out, err_cap, "bad cache_key"); return -EINVAL; }
    if ((rc = mkdir_p(root, 0700)) != 0) return rc;
    char da[W72A_PATH_MAX], dh[W72A_PATH_MAX];
    if (snprintf(da, sizeof(da), "%s/%s.aot", root, meta.cache_key_sha256) >= (int)sizeof(da) ||
        snprintf(dh, sizeof(dh), "%s/%s.aot.hwcap", root, meta.cache_key_sha256) >= (int)sizeof(dh)) return -ENAMETOOLONG;
    if ((rc = copy_file_atomic(aot_src, da, AOTX_W72A_MAX_AOT_BYTES)) != 0) return rc;
    if ((rc = copy_file_atomic(hwc_src, dh, 16384u)) != 0) { unlink(da); return rc; }
    if (aot_out && aot_cap) snprintf(aot_out, aot_cap, "%s", da);
    if (hwc_out && hwc_cap) snprintf(hwc_out, hwc_cap, "%s", dh);
    if (key_out && key_cap) snprintf(key_out, key_cap, "%s", meta.cache_key_sha256);
    return 0;
}

int aotx_w72a_cache_lookup(const char *cdir, const char *key_hex, const char *pe_sha,
                           char *aot_out, size_t aot_cap, char *hwc_out, size_t hwc_cap,
                           char *err_out, size_t err_cap) {
    char root[W72A_PATH_MAX], ca[W72A_PATH_MAX], ch[W72A_PATH_MAX];
    if (!safe_cache_root(cdir, root) || !is_lower_hex64(key_hex)) return -EINVAL;
    if (snprintf(ca, sizeof(ca), "%s/%s.aot", root, key_hex) >= (int)sizeof(ca) ||
        snprintf(ch, sizeof(ch), "%s/%s.aot.hwcap", root, key_hex) >= (int)sizeof(ch)) return -ENAMETOOLONG;
    if (!private_file(ca,cdir,"aot_cache",".aot") || !private_file(ch,cdir,"aot_cache",".aot.hwcap")) return -ENOENT;
    aotx_hwcap_meta_t meta;
    int rc = aotx_w72a_verify_aot_sidecar(ca, ch, pe_sha, &meta, err_out, err_cap);
    if (rc != 0) return rc;
    if (!ct_eq_hex64(meta.cache_key_sha256, key_hex)) { set_err(err_out, err_cap, "cache_key mismatch"); return -EINVAL; }
    if (aot_out && aot_cap) snprintf(aot_out, aot_cap, "%s", ca);
    if (hwc_out && hwc_cap) snprintf(hwc_out, hwc_cap, "%s", ch);
    return 0;
}

/* Scan cacheDir/aot_cache for any .aot + .aot.hwcap matching expected_pe_sha256 with strict AT_HWCAP + SHA-256 verification. */
static int aot_cache_find_by_pe_sha(const char *cdir, const char *pe_sha,
                                    char *aot_out, size_t aot_cap,
                                    char *hwc_out, size_t hwc_cap,
                                    char *key_out, size_t key_cap,
                                    char *err_out, size_t err_cap) {
    char root[W72A_PATH_MAX];
    if (!safe_cache_root(cdir, root) || !is_lower_hex64(pe_sha)) return -EINVAL;
    DIR *d = opendir(root);
    if (!d) return -ENOENT;
    struct dirent *de;
    int found = -ENOENT;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t nl = strlen(nm);
        if (nl <= 4u || strcasecmp(nm + nl - 4u, ".aot") != 0) continue;
        char ca[W72A_PATH_MAX], ch[W72A_PATH_MAX];
        if (snprintf(ca, sizeof(ca), "%s/%s", root, nm) >= (int)sizeof(ca) ||
            snprintf(ch, sizeof(ch), "%s.hwcap", ca) >= (int)sizeof(ch)) continue;
        if (!private_file(ca, cdir, "aot_cache", ".aot") ||
            !private_file(ch, cdir, "aot_cache", ".aot.hwcap")) continue;
        aotx_hwcap_meta_t meta;
        if (aotx_w72a_verify_aot_sidecar(ca, ch, pe_sha, &meta, err_out, err_cap) == 0) {
            if (aot_out && aot_cap) snprintf(aot_out, aot_cap, "%s", ca);
            if (hwc_out && hwc_cap) snprintf(hwc_out, hwc_cap, "%s", ch);
            if (key_out && key_cap) snprintf(key_out, key_cap, "%s", meta.cache_key_sha256);
            if (err_out && err_cap) err_out[0] = '\0';
            found = 0;
            break;
        }
    }
    closedir(d);
    return found;
}

static int64_t dir_size_rec(const char *path, int depth) {
    if (depth > 8) return 0;
    DIR *d = opendir(path); if (!d) return 0;
    int64_t tot = 0; struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char c[W72A_PATH_MAX]; struct stat st;
        if (snprintf(c, sizeof(c), "%s/%s", path, de->d_name) >= (int)sizeof(c) || lstat(c, &st) != 0) continue;
        if (S_ISREG(st.st_mode) && st.st_size > 0) tot += (int64_t)st.st_size;
        else if (S_ISDIR(st.st_mode)) tot += dir_size_rec(c, depth + 1);
    }
    closedir(d); return tot;
}
int64_t aotx_w72a_cache_size_bytes(const char *cdir) {
    char root[W72A_PATH_MAX]; struct stat st;
    return (safe_cache_root(cdir, root) && lstat(root, &st) == 0 && S_ISDIR(st.st_mode)) ? dir_size_rec(root, 0) : 0;
}
static int dir_clear_rec(const char *path, int depth, bool rm_self) {
    if (depth > 8) return -ELOOP;
    DIR *d = opendir(path); if (!d) return errno == ENOENT ? 0 : -errno;
    int rc = 0; struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char c[W72A_PATH_MAX]; struct stat st;
        if (snprintf(c, sizeof(c), "%s/%s", path, de->d_name) >= (int)sizeof(c) || lstat(c, &st) != 0) continue;
        int sub = S_ISDIR(st.st_mode) ? dir_clear_rec(c, depth + 1, true)
                                      : ((unlink(c) == 0 || errno == ENOENT) ? 0 : -errno);
        if (sub && !rc) rc = sub;
    }
    closedir(d);
    if (rm_self && rmdir(path) != 0 && errno != ENOENT && !rc) rc = -errno;
    return rc;
}
int aotx_w72a_cache_clear(const char *cdir) {
    char root[W72A_PATH_MAX]; struct stat st;
    if (!safe_cache_root(cdir, root)) return -EINVAL;
    if (lstat(root, &st) != 0) return errno == ENOENT ? 0 : -errno;
    return S_ISDIR(st.st_mode) ? dir_clear_rec(root, 0, false) : -ENOTDIR;
}

int aotx_w72c_list_aot_cache_json(const char *cdir, char *out, size_t out_cap) {
    if (!out || out_cap < 4u) return -EINVAL;
    char root[W72A_PATH_MAX]; if (!safe_cache_root(cdir, root)) return -EINVAL;
    DIR *d = opendir(root); if (!d) { if (errno == ENOENT) { memcpy(out, "[]", 3u); return 2; } return -errno; }
    aotx_hwcap_info_t host; aotx_hwcap_query(&host);
    size_t pos = 0; out[pos++] = '['; bool first = true; struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name; size_t nl = strlen(nm);
        bool is_aot = (nl > 4u && !strcasecmp(nm + nl - 4u, ".aot")), is_pgo = (nl > 4u && !strcasecmp(nm + nl - 4u, ".pgo"));
        char full[W72A_PATH_MAX], hwc[W72A_PATH_MAX], esc[512]; struct stat st; aotx_hwcap_meta_t m;
        if ((!is_aot && !is_pgo) || snprintf(full, sizeof(full), "%s/%s", root, nm) >= (int)sizeof(full) || lstat(full, &st) || !S_ISREG(st.st_mode)) continue;
        const char *status = (is_aot && snprintf(hwc, sizeof(hwc), "%s.hwcap", full) < (int)sizeof(hwc) && !aotx_hwcap_meta_load(hwc, &m))
            ? (aotx_hwcap_check_compat(&host, &m) ? "compatible" : "stale") : "unknown";
        aotx_maps_json_escape(esc, sizeof(esc), nm);
        int w = snprintf(out + pos, out_cap - pos, "%s{\"name\":\"%s\",\"kind\":\"%s\",\"size_bytes\":%" PRId64 ",\"status\":\"%s\"}", first ? "" : ",", esc, is_aot ? "aot" : "pgo", (int64_t)st.st_size, status);
        if (w <= 0 || pos + (size_t)w + 2u >= out_cap) { closedir(d); return -ENOBUFS; }
        pos += (size_t)w; first = false;
    }
    closedir(d); out[pos++] = ']'; out[pos] = '\0'; return (int)pos;
}
/* Private profile tokens are consumed below, never exported as Wine variables.
 * Do not turn this into a general WINEDLLOVERRIDES bypass. */
static bool profile_dll_valid(const char *v) {
    static const char *const names[] = { "d3dx9_36", "d3dx9_43", "d3dcompiler_43", "d3dcompiler_47",
                                         "msvcp140", "vcruntime140", "xaudio2_7" };
    if (!v || !*v || strlen(v) > 128) return false;
    unsigned seen = 0;
    while (true) {
        size_t n = strcspn(v, "=;");
        if (v[n] != '=') return false;
        size_t i = 0;
        while (i < sizeof(names)/sizeof(*names) && (strlen(names[i]) != n || memcmp(names[i], v, n))) ++i;
        if (i == sizeof(names)/sizeof(*names) || (seen & (1u << i))) return false;
        seen |= 1u << i;
        v += n + 1;
        if (!strncmp(v, "n,b", 3) || !strncmp(v, "b,n", 3)) v += 3;
        else if (*v == 'b') ++v;
        else return false;
        if (!*v) return true;
        if (*v++ != ';') return false;
    }
}
int aotx_w72c_validate_env_line(const char *line, char *key_out, size_t kcap, char *val_out, size_t vcap) {
    if (!line || !*line) return -EINVAL;
    size_t len = strlen(line); while (len > 0u && line[len - 1u] == '\r') --len;
    if (!len || len > 1100u) return -EINVAL;
    const char *eq = NULL;
    for (size_t i = 0; i < len; ++i) { unsigned char ch = (unsigned char)line[i]; if (ch < 0x20u || ch == 0x7fu) return -EINVAL; if (!eq && ch == '=') eq = line + i; }
    if (!eq || eq == line) return -EINVAL;
    size_t klen = (size_t)(eq - line), vlen = len - klen - 1u;
    if (!klen || klen > 64u || vlen > 1024u || !(isalpha((unsigned char)line[0]) || line[0] == '_')) return -EINVAL;
    for (size_t i = 1u; i < klen; ++i) if (!(isalnum((unsigned char)line[i]) || line[i] == '_')) return -EINVAL;
    char key[65]; memcpy(key, line, klen); key[klen] = '\0';
    static const char *const k_pfx[] = { "LD_","DYLD_","AOTX_","XDG_","MALLOC_","ANDROID_","VK_","WINE" };
    static const char *const k_eq[] = { "HODLL64","PATH","HOME","TMPDIR","TEMP","TMP","SHELL","IFS","ENV","BASH_ENV","GCONV_PATH","HOSTALIASES","LOCALDOMAIN","RES_OPTIONS" };
    for (size_t i = 0; i < sizeof(k_pfx)/sizeof(k_pfx[0]); ++i) if (!strncasecmp(key, k_pfx[i], strlen(k_pfx[i]))) return -EACCES;
    for (size_t i = 0; i < sizeof(k_eq)/sizeof(k_eq[0]); ++i) if (!strcasecmp(key, k_eq[i])) return -EACCES;
    if (!strcmp(key, "W13_DLL") || !strcmp(key, "W13_GPU")) {
        char token[129];
        if (vlen >= sizeof(token)) return -EINVAL;
        memcpy(token, eq + 1, vlen); token[vlen] = '\0';
        if (!strcmp(key, "W13_DLL") ? !profile_dll_valid(token)
                                    : strcmp(token, "4096") && strcmp(token, "8192")) return -EINVAL;
    }
    if (key_out) { if (kcap <= klen) return -ENOBUFS; memcpy(key_out, key, klen + 1u); }
    if (val_out) { if (vcap <= vlen) return -ENOBUFS; memcpy(val_out, eq + 1, vlen); val_out[vlen] = '\0'; }
    return 0;
}
/* Match GameLibraryStore.installed's complete default, not arbitrary Unity
 * command lines. Only change this launch; never edit PlayerPrefs or saves. */
static const char *tld_profile(bool adreno810, const char *suffix, const char *args, int *w, int *h) {
    if (!adreno810 || strcmp(suffix, "_tld") || *w != 1280 || *h != 720 || !args ||
        strcmp(args, "-force-d3d11 -screen-fullscreen 0 -screen-width 1280 -screen-height 720"))
        return args;
    *w = 960;
    *h = 540;
    return "-force-d3d11 -screen-fullscreen 0 -screen-width 960 -screen-height 540";
}

static int parse_user_args(const char *s, char *storage, size_t scap, char *argv_out[32]) {
    int argc = 0; if (!s || !*s) return 0;
    size_t pos = 0; const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p || argc >= 32) break;
        if (pos >= scap) return -ENOBUFS;
        argv_out[argc++] = storage + pos; char q = 0;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            if ((unsigned char)*p < 0x20u && *p != '\t') return -EINVAL;
            if (q) { if (*p == q) { q = 0; ++p; continue; } if (q == '"' && *p == '\\' && (p[1] == '"' || p[1] == '\\')) ++p; }
            else if (*p == '\'' || *p == '"') { q = *p++; continue; }
            if (pos + 1u >= scap) return -ENOBUFS;
            storage[pos++] = *p++;
        }
        if (q) return -EINVAL;
        storage[pos++] = '\0';
    }
    return argc;
}
/* ---- Helpers: Time, Symlinks, /proc, Minimal JSON Extractors ---- */

static uint64_t now_mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static int ensure_symlink(const char *target, const char *link_path) {
    char cur[W72A_PATH_MAX]; ssize_t n = readlink(link_path, cur, sizeof(cur) - 1u);
    if (n > 0) { cur[n] = '\0'; if (!strcmp(cur, target)) return 0; }
    else if (errno != ENOENT) return -errno;
    if (n >= 0 && unlink(link_path)) return -errno;
    return symlink(target, link_path) ? -errno : 0;
}
static void stage_if_exists(const char *src, const char *dst) {
    struct stat ss, ds;
    if (stat(src, &ss) != 0 || !S_ISREG(ss.st_mode)) return;
    if (stat(dst, &ds) == 0 && S_ISREG(ds.st_mode) && ds.st_size == ss.st_size &&
        (ds.st_mtim.tv_sec > ss.st_mtim.tv_sec || (ds.st_mtim.tv_sec == ss.st_mtim.tv_sec &&
         ds.st_mtim.tv_nsec >= ss.st_mtim.tv_nsec))) return;
    (void)copy_file_atomic(src, dst, 64U << 20);
}
static void resolve_wine_user(char *out, size_t cap) {
    const char *name = getenv("USER");
    struct passwd pw, *res = NULL;
    char pbuf[512];
    if (!name || !*name) {
        if (getpwuid_r(getuid(), &pw, pbuf, sizeof(pbuf), &res) == 0 && res && res->pw_name && res->pw_name[0])
            name = res->pw_name;
    }
    if (!name || !*name) name = "wine";
    const char *sl = strrchr(name, '/'); if (sl) name = sl + 1;
    sl = strrchr(name, '\\'); if (sl) name = sl + 1;
    size_t n = 0;
    for (; name[n] && n + 1u < cap; ++n) {
        unsigned char ch = (unsigned char)name[n];
        out[n] = (isalnum(ch) || ch == '_' || ch == '-' || ch == '.') ? (char)ch : '_';
    }
    if (!n || (n == 1u && out[0] == '.') || (n == 2u && out[0] == '.' && out[1] == '.'))
        snprintf(out, cap, "wine");
    else
        out[n] = '\0';
}
static int verify_dir_writable(const char *dir) {
    struct stat st;
    if (stat(dir, &st) != 0) return -errno;
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    if (access(dir, R_OK | W_OK | X_OK) != 0) return -errno;
    char probe[W72A_PATH_MAX];
    if (snprintf(probe, sizeof(probe), "%s/.aotx_wtest_%d", dir, (int)getpid()) >= (int)sizeof(probe))
        return -ENAMETOOLONG;
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -errno;
    ssize_t w = write(fd, "ok", 2);
    int saved = (w == 2) ? 0 : (errno ? -errno : -EIO);
    close(fd);
    if (unlink(probe) != 0 && !saved) saved = -errno;
    return saved;
}
static int seed_wine_user_reg(const char *pf, const char *user) {
    char rpath[W72A_PATH_MAX], tpath[W72A_PATH_MAX];
    if (snprintf(rpath, sizeof(rpath), "%s/user.reg", pf) >= (int)sizeof(rpath) ||
        snprintf(tpath, sizeof(tpath), "%s/user.reg.aotx.tmp", pf) >= (int)sizeof(tpath))
        return -ENAMETOOLONG;
    char *existing = NULL;
    size_t elen = 0;
    FILE *rf = fopen(rpath, "rb");
    if (rf) {
        if (fseek(rf, 0, SEEK_END) == 0) {
            long sz = ftell(rf);
            if (sz > 0 && sz <= (4L << 20) && fseek(rf, 0, SEEK_SET) == 0) {
                existing = w10_heap((size_t)sz + 1u);
                if (existing) {
                    elen = fread(existing, 1, (size_t)sz, rf);
                    existing[elen] = '\0';
                }
            }
        }
        fclose(rf);
    }
    bool has_wmi = existing && strcasestr(existing,"4590f811-1d3a-11d0-891f-00aa004b2e24");
    bool has_hdr  = existing && strstr(existing, "WINE REGISTRY Version 2") != NULL;
    bool has_ver  = existing && (strstr(existing, "[Software\\\\Wine]") != NULL);
    bool has_sf   = existing && (strstr(existing, "Explorer\\\\Shell Folders]") != NULL);
    bool has_usf  = existing && (strstr(existing, "Explorer\\\\User Shell Folders]") != NULL);
    if (has_hdr && has_ver && has_sf && has_usf && has_wmi) { free(existing); return 0; }

    int fd = open(tpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { int e = errno; free(existing); return -e; }
    FILE *wf = fdopen(fd, "wb");
    if (!wf) { int e = errno; close(fd); (void)unlink(tpath); free(existing); return -e; }
    if (existing && elen > 0u) {
        (void)fwrite(existing, 1, elen, wf);
        if (existing[elen - 1u] != '\n') fputc('\n', wf);
    } else {
        fputs("WINE REGISTRY Version 2\n;; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\n#arch=win64\n", wf);
    }
    if (!has_hdr) fputs("\n[Software\\\\Wine\\\\Drivers] 1704067200\n\"Graphics\"=\"null\"\n", wf);
    if (!has_ver) {
        fputs("\n[Software\\\\Wine] 1704067200\n\"Version\"=\"win10\"\n", wf);
    }
    if (!has_ver) fputs("\n"
        "[Software\\\\Wine\\\\Fonts\\\\Replacements]\n"
        "\"Arial\"=\"Tahoma\"\n\"Segoe UI\"=\"Tahoma\"\n\"MS Shell Dlg\"=\"Tahoma\"\n\n", wf);
    if (!has_wmi) fputs("\n"
        "[Software\\\\Classes\\\\CLSID\\\\{4590F811-1D3A-11D0-891F-00AA004B2E24}\\\\InprocServer32]\n"
        "@=\"wbemprox.dll\"\n\"ThreadingModel\"=\"Both\"\n\n", wf);
    if (!has_sf) {
        fprintf(wf,
            "\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\Shell Folders] 1704067200\n"
            "\"AppData\"=\"C:\\\\users\\\\%s\\\\AppData\\\\Roaming\"\n"
            "\"Desktop\"=\"C:\\\\users\\\\%s\\\\Desktop\"\n"
            "\"Local AppData\"=\"C:\\\\users\\\\%s\\\\AppData\\\\Local\"\n"
            "\"LocalAppDataLow\"=\"C:\\\\users\\\\%s\\\\AppData\\\\LocalLow\"\n"
            "\"Personal\"=\"C:\\\\users\\\\%s\\\\Documents\"\n"
            "\"{A520A1A4-1780-4FF6-BD18-167343C5AF16}\"=\"C:\\\\users\\\\%s\\\\AppData\\\\LocalLow\"\n"
            "\"{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}\"=\"C:\\\\users\\\\%s\\\\Saved Games\"\n",
            user, user, user, user, user, user, user);
    }
    if (!has_usf) {
        fputs(
            "\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\User Shell Folders] 1704067200\n"
            "\"AppData\"=str(2):\"%USERPROFILE%\\\\AppData\\\\Roaming\"\n"
            "\"Desktop\"=str(2):\"%USERPROFILE%\\\\Desktop\"\n"
            "\"Local AppData\"=str(2):\"%USERPROFILE%\\\\AppData\\\\Local\"\n"
            "\"Personal\"=str(2):\"%USERPROFILE%\\\\Documents\"\n"
            "\"{A520A1A4-1780-4FF6-BD18-167343C5AF16}\"=str(2):\"%USERPROFILE%\\\\AppData\\\\LocalLow\"\n"
            "\"{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}\"=str(2):\"%USERPROFILE%\\\\Saved Games\"\n",
            wf);
    }
    int ferr = ferror(wf);
    if (fclose(wf) != 0 || ferr) { (void)unlink(tpath); free(existing); return -EIO; }
    free(existing);
    if (rename(tpath, rpath) != 0) { int e = errno; (void)unlink(tpath); return -e; }
    return 0;
}
static int ensure_one_user_dirs(const char *pf, const char *user) {
    static const char *const user_subs[] = {
        "AppData/Local",
        "AppData/Local/Temp",
        "AppData/LocalLow",
        "AppData/Roaming",
        "Documents",
        "Desktop",
        "Saved Games",
    };
    char p[W72A_PATH_MAX];
    for (size_t i = 0; i < sizeof(user_subs) / sizeof(user_subs[0]); ++i) {
        if (snprintf(p, sizeof(p), "%s/drive_c/users/%s/%s", pf, user, user_subs[i]) >= (int)sizeof(p))
            return -ENAMETOOLONG;
        struct stat lst, st;
        if (lstat(p, &lst) == 0 && S_ISLNK(lst.st_mode) && stat(p, &st) != 0) (void)unlink(p);
        int rc = mkdir_p(p, 0700);
        if (rc) return rc;
    }
    static const char *const verify_subs[] = { "AppData/Local", "AppData/LocalLow", "AppData/Roaming", "Documents" };
    for (size_t i = 0; i < sizeof(verify_subs) / sizeof(verify_subs[0]); ++i) {
        if (snprintf(p, sizeof(p), "%s/drive_c/users/%s/%s", pf, user, verify_subs[i]) >= (int)sizeof(p))
            return -ENAMETOOLONG;
        int rc = verify_dir_writable(p);
        if (rc) {
            w72a_log(6, "WINEPREFIX dir not writable: %s rc=%d", p, rc);
            return rc;
        }
    }
    return 0;
}
static int ensure_wine_prefix_user(const char *pf, const char *user) {
    char p[W72A_PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/drive_c/users/Public/Documents", pf) >= (int)sizeof(p)) return -ENAMETOOLONG;
    int rc = mkdir_p(p, 0700);
    if (rc) return rc;
    /* Packaged Wine advapi32!GetUserNameW returns "xuser"; always provision and verify it
     * in addition to the POSIX user so SHGetKnownFolderPath(%USERPROFILE%\...) always resolves. */
    rc = ensure_one_user_dirs(pf, "xuser");
    if (rc) return rc;
    if (user && *user && strcmp(user, "xuser") != 0) {
        rc = ensure_one_user_dirs(pf, user);
        if (rc) return rc;
    }
    return seed_wine_user_reg(pf, "xuser");
}
/* UE regenerates Windows/Engine.ini. Seed only an empty, private file; never
 * override an existing profile or follow a prefix link onto the game drive. */
static int lushfoil_ini(int dir) {
    static const char profile[] = "[SystemSettings]\r\n"
        "r.AmbientOcclusionLevels=0\r\n"
        "r.ShadowQuality=0\r\n"
        "r.AntiAliasingMethod=1\r\n";
    int fd = openat(dir, "Engine.ini", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return -errno;
    struct stat st;
    int rc = -EINVAL;
    if (fstat(fd, &st) < 0) rc = -errno;
    else if (S_ISREG(st.st_mode) && st.st_nlink == 1) {
        char existing[sizeof(profile)-1];
        if (!st.st_size) {
            ssize_t n = write(fd, profile, sizeof(profile)-1);
            rc = n < 0 ? -errno : n == sizeof(profile)-1 ? 0 : -EIO;
        } else if (st.st_size == sizeof(existing) && read(fd, existing, sizeof(existing)) == sizeof(existing) &&
                   !memcmp(existing, profile, sizeof(existing))) rc = 0;
        else rc = -EEXIST;
    }
    close(fd);
    return rc;
}

/* Unity standalone PlayerPrefs: DJB2-XOR("UnityGraphicsQuality").
 * Force just this value in the private TLD prefix. Never append a duplicate section,
 * follow links, or replace a file changed while preparing the prefix. */
static int tld_low_prefs(const char *prefix) {
    static const char section[] = "[Software\\\\Hinterland\\\\TheLongDark]";
    static const char quality[] = "\"UnityGraphicsQuality_h1669003810\"=dword:00000000\n";
    int dir = open(prefix, O_DIRECTORY|O_CLOEXEC|O_RDONLY|O_NOFOLLOW);
    if (dir < 0) return -errno;
    int rc = -EINVAL, out = -1, fd = openat(dir,"user.reg",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    struct stat st, cur;
    char *buf = NULL;
    if (fd < 0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size < 24 || st.st_size > 4194304) goto done;
    size_t n = st.st_size;
    buf = w10_heap(n+1);
    if (!buf || read(fd,buf,n)!=(ssize_t)n || memchr(buf,0,n)) goto done;
    buf[n]=0;
    if (strncmp(buf,"WINE REGISTRY Version 2\n",24)) goto done;
    char *key = strcasestr(buf,section);
    char *pos = key ? strchr(key,'\n') : buf+n;
    if (!pos || (key && key[-1]!='\n')) goto done;
    if (key) {
        pos++;
        if (*pos=='#') { pos=strchr(pos,'\n'); if (!pos) goto done; pos++; }
    }
    char *tail=pos;
    int changed=1;
    if (key) {
        const size_t match=sizeof(quality)-10;
        for (char *p=pos; *p && *p!='['; ) {
            char *end=strchr(p,'\n');
            if (!end) goto done;
            if (!strncasecmp(p,quality,match)) {
                if (end-p!=(ptrdiff_t)(match+8) || strspn(p+match,"0123456789abcdefABCDEF")!=8) goto done;
                if (!memcmp(p+match,"00000000",8)) { rc=0; goto done; }
                pos=p; tail=end+1; changed=2; break;
            }
            p=end+1;
        }
    }
    out=openat(dir,".tld-low.tmp",O_EXCL|O_CREAT|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    if (out<0) goto done;
    size_t cut=pos-buf;
    if (write(out,buf,cut)!=(ssize_t)cut || (!key && dprintf(out,"\n%s 1704067200\n",section)<0) ||
        write(out,quality,sizeof(quality)-1)!=sizeof(quality)-1 || write(out,tail,buf+n-tail)!=buf+n-tail || fsync(out)) goto done;
    if (fstatat(dir,"user.reg",&cur,AT_SYMLINK_NOFOLLOW) || st.st_ino!=cur.st_ino || st.st_size!=cur.st_size ||
        st.st_mtim.tv_sec!=cur.st_mtim.tv_sec || st.st_mtim.tv_nsec!=cur.st_mtim.tv_nsec) goto done;
    rc=renameat(dir,".tld-low.tmp",dir,"user.reg") ? -errno : changed;
done:
    if (out>=0) { close(out); if (rc<0) unlinkat(dir,".tld-low.tmp",0); }
    if (fd>=0) close(fd);
    free(buf); close(dir); return rc;
}

static int lushfoil_profile(const char *prefix) {
    static const char *const parts[] = {"drive_c", "users", "xuser", "AppData", "Local", "LushfoilSim", "Saved", "Config", "Windows"};
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int dir = open(prefix, flags);
    if (dir < 0) return -errno;
    for (size_t i = 0; i < sizeof(parts)/sizeof(*parts); i++) {
        int child = openat(dir, parts[i], flags);
        if (child < 0 && errno == ENOENT && !mkdirat(dir, parts[i], 0700))
            child = openat(dir, parts[i], flags);
        int err = errno;
        close(dir);
        if (child < 0) return -err;
        dir = child;
    }
    int rc = lushfoil_ini(dir);
    close(dir);
    return rc;
}
static void dump_stderr_diag_file(const char *path) {
    if (!path || !*path) return;
    FILE *f = fopen(path, "rb");
    if (!f) return;
    char line[512];
    unsigned emitted = 0u;
    while (fgets(line, sizeof(line), f) && emitted < 60u) {
        size_t n = strlen(line);
        while (n > 0u && (line[n - 1u] == '\n' || line[n - 1u] == '\r')) line[--n] = '\0';
        if (!n || strstr(line, "/proc/")) continue;
        if (strstr(line, "set_window_text") || strstr(line, "WM_SETTEXT") ||
            strstr(line, "WM_INITDIALOG") || strstr(line, "DIALOG_") ||
            strstr(line, "MessageBox") || strstr(line, "TaskDialog") ||
            strstr(line, "EDIT_WM_SetText") || strstr(line, ":trace:edit:") ||
            strstr(line, "w82_ro:") || strstr(line, "SetDlgItemText") ||
            strstr(line, "Fatal") || strstr(line, "DX11") || strstr(line, "DirectX") ||
            strstr(line, "Shader") || strstr(line, "AVX") || strstr(line, "SSE")) {
            w72a_log(4, "stderr_diag: %s", line);
            emitted++;
            nanosleep(&(struct timespec){0, 4000000}, NULL);
        }
    }
    fclose(f);
}
static void dump_game_log_file(const char *path, const char *rel) {
    FILE *f = fopen(path, "rb");
    if (!f) return;
    struct stat st;
    long long fsz = (fstat(fileno(f), &st) == 0) ? (long long)st.st_size : -1LL;
    w72a_log(4, "game_log_file: %s (%lld bytes)", rel, fsz);
    char line[384], tail[48][384];
    unsigned total = 0, head_lim = 32u, tail_cnt = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (!n) continue;
        if (total < head_lim) w72a_log(4, "game_log[%s]: %s", rel, line);
        else { snprintf(tail[tail_cnt % 48u], sizeof(tail[0]), "%s", line); tail_cnt++; }
        total++;
    }
    fclose(f);
    if (tail_cnt > 0u) {
        unsigned start = tail_cnt > 48u ? tail_cnt - 48u : 0u;
        if (start > 0u) w72a_log(4, "game_log[%s]: ... (%u lines omitted) ...", rel, start);
        for (unsigned i = start; i < tail_cnt; ++i)
            w72a_log(4, "game_log[%s]: %s", rel, tail[i % 48u]);
    }
}
static void scan_game_logs_rec(const char *root, const char *rel, int depth, unsigned *budget, time_t min_mtime) {
    if (depth > 5 || !*budget) return;
    DIR *d = opendir(root);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *budget) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char full[W72A_PATH_MAX], nrel[256];
        if (snprintf(full, sizeof(full), "%s/%s", root, de->d_name) >= (int)sizeof(full)) continue;
        snprintf(nrel, sizeof(nrel), "%s%s%s", rel, rel[0] ? "/" : "", de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth <= 1) w72a_log(4, "game_appdata_dir: %s", nrel);
            scan_game_logs_rec(full, nrel, depth + 1, budget, min_mtime);
        } else if (S_ISREG(st.st_mode)) {
            size_t nl = strlen(de->d_name);
            if (nl >= 4u && !strcasecmp(de->d_name + nl - 4u, ".log") &&
                (min_mtime <= 0 || st.st_mtime >= min_mtime)) {
                (*budget)--;
                dump_game_log_file(full, nrel);
            }
        }
    }
    closedir(d);
}
static void dump_s1_prof_from_telemetry(const char *tpath) {
    if (!tpath || !*tpath) return;
    FILE *f = fopen(tpath, "rb");
    if (!f) return;
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1u, f);
    fclose(f);
    buf[n] = '\0';
    const char *p = strstr(buf, "\"s1_top20\":\"");
    if (!p) return;
    p += 12;
    const char *e = strchr(p, '"');
    if (!e || e == p) return;
    size_t len = (size_t)(e - p);
    char out[700];
    if (len >= sizeof(out)) len = sizeof(out) - 1u;
    memcpy(out, p, len);
    out[len] = '\0';
    if (len <= 420u) {
        w72a_log(4, "s1_prof_top20: %s", out);
    } else {
        size_t cut = 380u;
        while (cut > 200u && out[cut] != ',') cut--;
        if (out[cut] == ',') {
            out[cut] = '\0';
            w72a_log(4, "s1_prof_top20_1: %s", out);
            w72a_log(4, "s1_prof_top20_2: %s", out + cut + 1u);
        } else {
            w72a_log(4, "s1_prof_top20_1: %.380s", out);
            w72a_log(4, "s1_prof_top20_2: %s", out + 380u);
        }
    }
}
static double read_proc_rss_mb(pid_t pid) {
    char path[64], line[256];
    if (pid <= 0) snprintf(path, sizeof(path), "/proc/self/status");
    else snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r"); if (!f) return 0.0;
    double mb = 0.0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long kb = 0;
        if (!strncmp(line, "VmRSS:", 6) && sscanf(line + 6, "%llu", &kb) == 1) { mb = (double)kb / 1024.0; break; }
    }
    fclose(f); return mb;
}
static void read_selinux_ctx(char out[192]) {
    snprintf(out, 192, "unknown");
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return;
    char buf[192]; ssize_t n = read(fd, buf, sizeof(buf) - 1u); close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == '\0')) buf[--n] = '\0';
    if (n > 0) snprintf(out, 192, "%s", buf);
}
static bool json_find(const char *j, const char *key, const char **v) {
    char ndl[96]; int n = snprintf(ndl, sizeof(ndl), "\"%s\"", key);
    if (!j || n <= 0 || (size_t)n >= sizeof(ndl)) return false;
    const char *p = strstr(j, ndl); if (!p) return false;
    p += n; while (*p == ' ' || *p == '\t') ++p;
    if (*p != ':') return false;
    ++p; while (*p == ' ' || *p == '\t') ++p;
    *v = p; return true;
}
static bool json_bool(const char *j, const char *k, bool *o) {
    const char *v; if (!json_find(j, k, &v)) return false;
    if (!strncmp(v, "true", 4)) { *o = true; return true; }
    if (!strncmp(v, "false", 5)) { *o = false; return true; }
    return false;
}
static bool json_u64(const char *j, const char *k, uint64_t *o) {
    const char *v; if (!json_find(j, k, &v) || !isdigit((unsigned char)*v)) return false;
    errno = 0; char *ep = NULL; unsigned long long x = strtoull(v, &ep, 10);
    if (!ep || ep == v || errno == ERANGE) return false;
    *o = (uint64_t)x; return true;
}
static bool json_dbl(const char *j, const char *k, double *o) {
    const char *v; if (!json_find(j, k, &v)) return false;
    char *ep = NULL; double x = strtod(v, &ep);
    if (!ep || ep == v) return false;
    *o = x; return true;
}
static void refresh_wine_telemetry_locked(void) {
    if (!g_st.telemetry_path[0]) return;
    int fd = open(g_st.telemetry_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK); if (fd < 0) return;
    char buf[6144]; ssize_t n = read(fd, buf, sizeof(buf) - 1u); close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    uint64_t u = 0, ah = 0, s1 = 0, sim = 0, awx = 0, twx = 0, jh = 0, jb = 0;
    uint64_t dh = 0, dlh = 0, ec_ex = 0;
    bool b = false, mok = false;
    bool has_ah = json_u64(buf, "aot_hits", &ah), has_s1 = json_u64(buf, "stage1_steps", &s1);
    bool has_sim = json_u64(buf, "btcpu_simulate_calls", &sim);
    bool has_jh = json_u64(buf, "jit_hits", &jh), has_jb = json_u64(buf, "jit_blocks_compiled", &jb);
    bool has_dh = json_u64(buf, "dcache_hits", &dh), has_dlh = json_u64(buf, "dcache_load_hits", &dlh);
    bool has_ec = json_u64(buf, "ec_exit_calls", &ec_ex);
    bool has_mok = json_bool(buf, "maps_scan_ok", &mok);
    bool has_awx = json_u64(buf, "aotx_wx_count", &awx), has_twx = json_u64(buf, "total_wx_count", &twx);
    if (g_st.wine_telem_valid && ((g_st.wine_aot_hits > 0 && (!has_ah || ah < g_st.wine_aot_hits)) ||
                                  (g_st.wine_stage1_steps > 0 && (!has_s1 || s1 < g_st.wine_stage1_steps)) ||
                                  (g_st.wine_jit_hits > 0 && (!has_jh || jh < g_st.wine_jit_hits)) ||
                                  (g_st.wine_jit_blocks_compiled > 0 && (!has_jb || jb < g_st.wine_jit_blocks_compiled)) ||
                                  (g_st.wine_dcache_hits > 0 && (!has_dh || dh < g_st.wine_dcache_hits)) ||
                                  (g_st.wine_ec_exit_calls > 0 && (!has_ec || ec_ex < g_st.wine_ec_exit_calls)) ||
                                  (g_st.wine_btcpu_sim_calls > 0 && (!has_sim || sim < g_st.wine_btcpu_sim_calls)))) {
        if (has_mok && !mok) g_st.wine_maps_scan_ok = false;
        if (has_awx && (uint32_t)awx > g_st.wine_aotx_wx_count) g_st.wine_aotx_wx_count = (uint32_t)awx;
        if (has_twx && (uint32_t)twx > g_st.wine_total_wx_count) g_st.wine_total_wx_count = (uint32_t)twx;
        return;
    }
    if (has_ah)                                       g_st.wine_aot_hits = ah;
    if (json_u64(buf, "jit_has_prev_segv", &u)) g_st.wine_jit_has_prev_segv = (int)u;
    if (has_jh)                                       g_st.wine_jit_hits = jh;
    if (has_jb)                                       g_st.wine_jit_blocks_compiled = jb;
    if (has_dh)                                       g_st.wine_dcache_hits = dh;
    if (has_dlh)                                      g_st.wine_dcache_load_hits = dlh;
    if (has_ec)                                       g_st.wine_ec_exit_calls = ec_ex;
    if (g_w72b.ready && (has_jh || has_jb))
        aotx_w72b_metrics_set_jit_stats(&g_w72b.metrics, g_st.wine_jit_hits, g_st.wine_jit_blocks_compiled);
    if (has_s1)                                       g_st.wine_stage1_steps = s1;
    if (json_u64(buf, "stage1_fallback_entries", &u)) g_st.wine_stage1_fallbacks = u;
    if (has_sim)                                      g_st.wine_btcpu_sim_calls = sim;
    if (has_mok)                                      g_st.wine_maps_scan_ok = mok;
    if (has_awx)                                      g_st.wine_aotx_wx_count = (uint32_t)awx;
    if (has_twx)                                      g_st.wine_total_wx_count = (uint32_t)twx;
    if (json_bool(buf, "adpf_session_active", &b))    g_st.wine_adpf_active = b;
    if (json_u64(buf, "adpf_reports_sent", &u))       g_st.wine_adpf_reports = u;
    if (json_bool(buf, "pin_topology_enabled", &b))   g_st.wine_pin_enabled = b;
    if (json_u64(buf, "pinned_threads_count", &u))    g_st.wine_pinned_threads = u;
    g_st.wine_telem_valid = true;
}
static bool w72a_owns_mapping(uint64_t lo, uint64_t hi, const char p[5], const char *line, void *u) {
    (void)lo; (void)hi; (void)p; (void)u;
    if (strstr(line, "[anon:aotx") || strstr(line, "/memfd:aotx")) return true;
    const char *sl = strrchr(line, '/');
    return sl && (!strncmp(sl, "/libaotx_", 9) || !strncmp(sl, "/aotx64ec.", 10) ||
                  !strncmp(sl, "/libaotx64ec.", 13) || !strncmp(sl, "/w7_2a_", 7));
}
static void wake_presenter_locked(void) {
    if (g_st.wake_pipe[1] >= 0) { uint8_t b = 1; ssize_t r = write(g_st.wake_pipe[1], &b, 1); (void)r; }
}

/* ---- Frame Blitting onto ANativeWindow (or host test callback) ---- */

static int blit_rgba_locked(void *win, const uint8_t *rgba, uint32_t w, uint32_t h,
                            uint32_t stride, int32_t cap_w, int32_t cap_h, struct w82c_upload *probe) {
    if (!win || !rgba || !w || !h || stride < w * 4u) return -EINVAL;
    if (g_test_present_cb) return g_test_present_cb(win, rgba, w, h, stride, g_test_present_user);
    if (g_w72b.upscaler) {
        int vrc = w82c_present_rgba(g_w72b.upscaler, rgba, w, h, stride, probe);
        if (vrc == 0) return 0;
        if (vrc != -ENODEV) return vrc;
    }
    if (!g_anw.set_geometry || !g_anw.lock || !g_anw.unlock_and_post) return -ENOSYS;
    uint32_t ow = w, oh = h;
    if (cap_w > 0 && cap_h > 0 && (ow > (uint32_t)cap_w || oh > (uint32_t)cap_h)) { ow = (uint32_t)cap_w; oh = (uint32_t)cap_h; }
    (void)g_anw.set_geometry(win, (int32_t)ow, (int32_t)oh, 1); /* RGBA_8888 */
    struct aotx_anw_buffer buf; memset(&buf, 0, sizeof(buf));
    if (g_anw.lock(win, &buf, NULL) != 0) return -EIO;
    if (!buf.bits || buf.width <= 0 || buf.height <= 0 || buf.stride < buf.width) {
        (void)g_anw.unlock_and_post(win); return -EIO;
    }
    uint32_t bw = (uint32_t)buf.width, bh = (uint32_t)buf.height;
    size_t dstride = (size_t)buf.stride * 4u; uint8_t *dst = (uint8_t *)buf.bits;
    if (bw == w && bh == h) {
        for (uint32_t y = 0; y < bh; ++y) memcpy(dst + (size_t)y * dstride, rgba + (size_t)y * stride, (size_t)w * 4u);
    } else {
        for (uint32_t y = 0; y < bh; ++y) {
            uint32_t sy = (uint32_t)(((uint64_t)y * h) / bh); if (sy >= h) sy = h - 1u;
            const uint8_t *srow = rgba + (size_t)sy * stride; uint8_t *drow = dst + (size_t)y * dstride;
            for (uint32_t x = 0; x < bw; ++x) {
                uint32_t sx = (uint32_t)(((uint64_t)x * w) / bw); if (sx >= w) sx = w - 1u;
                memcpy(drow + (size_t)x * 4u, srow + (size_t)sx * 4u, 4u);
            }
        }
    }
    return g_anw.unlock_and_post(win) == 0 ? 0 : -EIO;
}

extern const uint8_t *w72b_last_upload(aotx_w72b_upscaler_t *, uint32_t, uint32_t);

static void save_frame_locked(const uint8_t *src) {
    size_t bytes = (size_t)g_st.last_frame_stride * g_st.last_frame_h;
    if (src && bytes > g_st.last_frame_cap) {
        uint8_t *nb = w10_buffer("fallback.rgba",bytes);
        if (nb) { w10_release(g_st.last_frame_rgba,g_st.last_frame_cap); g_st.last_frame_rgba = nb; g_st.last_frame_cap = bytes; }
    }
    bool valid = src && bytes <= g_st.last_frame_cap;
    if (valid) memcpy(g_st.last_frame_rgba, src, bytes);
    g_st.staged_frame = false;
    g_st.have_frame = valid;
}

/* A Vulkan upload is already an owned copy. Snapshot only for replay or
 * before detaching its window. Never hold an IPC pointer after ACK. */
static void snapshot_locked(void) {
    if (g_st.staged_frame)
        save_frame_locked(w72b_last_upload(g_w72b.upscaler, g_st.last_frame_w, g_st.last_frame_h));
}

static int represent_last_frame_now(void) {
    pthread_mutex_lock(&g_state_lock);
    int32_t rw = g_st.render_width, rh = g_st.render_height;
    bool paused = g_st.paused;
    g_st.needs_represent = false;
    pthread_mutex_unlock(&g_state_lock);
    if (paused || !g_st.have_frame) return 0;
    int rc = -ENOENT;
    pthread_mutex_lock(&g_present_lock);
    snapshot_locked();
    if (g_st.window && g_st.have_frame)
        rc = blit_rgba_locked(g_st.window, g_st.last_frame_rgba, g_st.last_frame_w, g_st.last_frame_h,
                              g_st.last_frame_stride, rw, rh, NULL);
    pthread_mutex_unlock(&g_present_lock);
    if (rc == 0) { pthread_mutex_lock(&g_state_lock); g_st.frames_presented++; pthread_mutex_unlock(&g_state_lock); }
    return rc;
}

static int submit_rgba(const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t stride,
                       uint64_t ts_ns, struct w82c_upload *probe, void *ahb, uint64_t id, int *fd) {
#ifndef __ANDROID__
    (void)id; (void)fd;
#endif
    if ((!rgba && !ahb) || !w || !h || w > AOTX_SURF_MAX_W || h > AOTX_SURF_MAX_H || stride < w * 4u) return -EINVAL;
    size_t fbytes = (size_t)stride * h;
    if (fbytes > (size_t)AOTX_SURF_SLOT_BYTES) return -EINVAL;
    if (!ts_ns) ts_ns = now_mono_ns();

    pthread_mutex_lock(&g_state_lock);
    if (g_st.frame_width && g_st.frame_height && (g_st.frame_width != w || g_st.frame_height != h))
        g_st.frame_resize_count++;
    g_st.frame_width = w; g_st.frame_height = h;
    if (g_st.last_frame_ts_ns && ts_ns > g_st.last_frame_ts_ns) {
        double dt = (double)(ts_ns - g_st.last_frame_ts_ns) / 1000000.0;
        if (dt > 0.001 && dt < 5000.0) {
            g_st.frame_ms_ring[g_st.frame_ms_head] = dt;
            g_st.frame_ms_head = (g_st.frame_ms_head + 1u) % W72A_FRAME_RING;
            if (g_st.frame_ms_count < W72A_FRAME_RING) g_st.frame_ms_count++;
            if (g_w72b.ready) aotx_w72b_metrics_push_ms(&g_w72b.metrics, (float)dt);
        }
    }
    g_st.last_frame_ts_ns = ts_ns;
    bool paused = g_st.paused; int32_t rw = g_st.render_width, rh = g_st.render_height;
    pthread_mutex_unlock(&g_state_lock);
    int rc = 0; bool pres = false;
    pthread_mutex_lock(&g_present_lock);
#ifdef __ANDROID__
    if (ahb && !paused && g_st.window) {
        rc=w72_present_ahb(g_w72b.upscaler,ahb,id,w,h,fd); pres=rc==0;
    } else
#endif
    if (rgba && !paused && g_st.window) { rc = blit_rgba_locked(g_st.window, rgba, w, h, stride, rw, rh, probe); pres = (rc == 0); }
    g_st.last_frame_w = w; g_st.last_frame_h = h;
    if (ahb) {
        /* An imported image cannot be represented after returning it to Wine. */
        g_st.have_frame=false; g_st.staged_frame=false;
    } else if (pres && !g_test_present_cb && w72b_last_upload(g_w72b.upscaler, w, h)) {
        g_st.last_frame_stride = w * 4;
        g_st.staged_frame = true;
        g_st.have_frame = true;
    } else {
        g_st.last_frame_stride = stride;
        save_frame_locked(rgba); /* paused, CPU blit, or no active window */
    }
    pthread_mutex_unlock(&g_present_lock);
    if (pres) { pthread_mutex_lock(&g_state_lock); g_st.frames_presented++; pthread_mutex_unlock(&g_state_lock); }
    return rc;
}

int aotx_w72a_submit_frame_rgba(const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t stride, uint64_t ts_ns) {
    return submit_rgba(rgba, w, h, stride, ts_ns, NULL, NULL, 0, NULL);
}

/* ---- Surface IPC Presenter Thread ---- */

static bool sock_io_all(int fd, void *buf, size_t len, bool is_send) {
    uint8_t *p = (uint8_t *)buf;
    for (size_t off = 0; off < len;) {
        ssize_t n = is_send ? send(fd, p + off, len - off, MSG_NOSIGNAL) : recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}
static bool send_shm_hello(int cfd, int sfd, uint32_t total, uint32_t slot_b) {
    aotx_surf_hello_t h = { AOTX_SURF_MAGIC, AOTX_SURF_PROTO_VER, total, slot_b };
    struct iovec iov = { &h, sizeof(h) };
    union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl; memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr m; memset(&m, 0, sizeof(m));
    m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = ctrl.b; m.msg_controllen = sizeof(ctrl.b);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &sfd, sizeof(int));
    ssize_t r; do { r = sendmsg(cfd, &m, MSG_NOSIGNAL); } while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof(h);
}

static void *presenter_thread_main(void *arg) {
    (void)arg;
    aotx_cpu_topology_t topo; memset(&topo, 0, sizeof(topo));
    pthread_mutex_lock(&g_state_lock);
    bool pin_en = g_st.enable_pin_topology, adpf_en = g_st.enable_adpf;
    if (g_st.topo_ready) topo = g_st.topo;
    int lfd = g_st.listen_fd, wake_r = g_st.wake_pipe[0], sfd = g_st.shm_fd;
    uint8_t *shm = g_st.shm_ptr; size_t shm_sz = g_st.shm_size;
    uint32_t slot_bytes = (shm_sz - AOTX_SURF_HDR_BYTES) / AOTX_SURF_SLOTS;
    pthread_mutex_unlock(&g_state_lock);

    if (pin_en && topo.online_count && aotx_pin_thread_role(&topo, AOTX_ROLE_RENDER, NULL) == 0) {
        pthread_mutex_lock(&g_state_lock); g_st.presenter_pin_active = true; pthread_mutex_unlock(&g_state_lock);
    }
    aotx_adpf_t adpf; memset(&adpf, 0, sizeof(adpf));
    if (adpf_en) {
        int32_t tid = (int32_t)syscall(SYS_gettid);
        (void)aotx_adpf_init(&adpf, 16666667LL, &tid, 1u);
        pthread_mutex_lock(&g_state_lock); g_st.presenter_adpf_active = adpf.session_active; pthread_mutex_unlock(&g_state_lock);
    }

    int cfd = -1, peer_pid = -1;
    unsigned seen_sources = 0;
    uint32_t vk_idx = 0;
    bool saw_color = false;
    for (;;) {
        pthread_mutex_lock(&g_state_lock);
        bool stop = g_st.stop_requested, rep = g_st.needs_represent;
        if (atomic_load(&g_w72b.input.enqueued_count) != atomic_load(&g_w72b.input.drained_count)) w72b_sync_input_shm_locked();
        pthread_mutex_unlock(&g_state_lock);
        if (stop) break;
        if (rep) (void)represent_last_frame_now();
        struct pollfd pf[3]; nfds_t nf = 0; int iw = -1, il = -1, ic = -1;
        if (wake_r >= 0) { iw = (int)nf; pf[nf++] = (struct pollfd){ wake_r, POLLIN, 0 }; }
        if (lfd >= 0)    { il = (int)nf; pf[nf++] = (struct pollfd){ lfd, POLLIN, 0 }; }
        if (cfd >= 0)    { ic = (int)nf; pf[nf++] = (struct pollfd){ cfd, POLLIN, 0 }; }
        int pr = poll(pf, nf, 20);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (iw >= 0 && (pf[iw].revents & POLLIN)) { uint8_t dr[32]; while (read(wake_r, dr, sizeof(dr)) > 0) {} }
        if (il >= 0 && (pf[il].revents & POLLIN)) {
            int nfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
            if (nfd >= 0) {
                struct ucred peer; socklen_t plen = sizeof(peer);
                if (getsockopt(nfd,SOL_SOCKET,SO_PEERCRED,&peer,&plen) || peer.uid!=getuid()) {
                    close(nfd); continue;
                }
                struct timeval tv = { 0, 200000 };
                (void)setsockopt(nfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)setsockopt(nfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (sfd >= 0 && send_shm_hello(nfd, sfd, (uint32_t)shm_sz, slot_bytes)) {
                    w72a_log(4, "surface IPC pid=%d previous=%d", peer.pid, cfd >= 0 ? peer_pid : -1);
                    if (cfd >= 0) close(cfd);
                    peer_pid = peer.pid; seen_sources = 0; vk_idx = 0; saw_color = false;
                    cfd = nfd; ic = -1; /* poll result belonged to the previous client */
                } else close(nfd);
            }
        }
        if (ic >= 0 && (pf[ic].revents & (POLLIN | POLLHUP | POLLERR))) {
            aotx_surf_frame_msg_t fm;
            if (!sock_io_all(cfd, &fm, sizeof(fm), false) || fm.magic != AOTX_SURF_MAGIC) {
                close(cfd); cfd = -1; continue;
            }
            uint64_t t0 = now_mono_ns();
            int release=-1;
            bool retry=false;
            if (shm && fm.slot < AOTX_SURF_SLOTS && fm.width && fm.width <= AOTX_SURF_MAX_W && fm.height && fm.height <= AOTX_SURF_MAX_H && fm.stride_bytes >= fm.width * 4u &&
                (uint64_t)fm.stride_bytes * fm.height <= slot_bytes) {
                const uint8_t *src = shm + AOTX_SURF_HDR_BYTES + (size_t)fm.slot * slot_bytes;
                unsigned source = (fm.flags & 1u) ? 1u : 2u;
                struct w82c_upload p = {0};
#ifdef __ANDROID__
                if (fm.flags & W72_FRAME_AHB) {
                    AHardwareBuffer *buf=NULL;
                    if (!recv_ahb || !release_ahb || !describe_ahb || recv_ahb(cfd,&buf) || !buf) {
                        close(cfd); cfd=-1; continue;
                    }
                    AHardwareBuffer_Desc desc={0}; uint64_t id=0;
                    describe_ahb(buf,&desc);
                    if (id_ahb && id_ahb(buf,&id)) id=0;
                    int rc=-EINVAL;
                    if (desc.width==fm.width && desc.height==fm.height && desc.layers==1 &&
                        (desc.usage & AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE))
                        rc=submit_rgba(NULL,fm.width,fm.height,fm.stride_bytes,fm.timestamp_ns,NULL,buf,id,&release);
                    if (!rc) {
                        atomic_store(&w9_ahb,true);
                        pthread_mutex_lock(&g_state_lock); g_st.ahb_frames++; pthread_mutex_unlock(&g_state_lock);
                    }
                    else if (release>=0) {
                        struct pollfd pfd = { release, POLLIN, 0 };
                        int pr;
                        do { pr = poll(&pfd, 1, 2000); } while (pr < 0 && errno == EINTR);
                        close(release); release=-1;
                    }
                    release_ahb(buf);
                    retry=rc && rc!=-EAGAIN && release==-1;
                    if (w82c_probe_due(++vk_idx,true) || retry || rc==-EAGAIN)
                        w72a_log(4,"upscaler frame_idx=%u seq=%u %ux%u staged=0 AHB id=%llu fmt=%u usage=%llx fence=%d submit=%d",
                            vk_idx,fm.seq,fm.width,fm.height,(unsigned long long)id,desc.format,
                            (unsigned long long)desc.usage,release>=0,rc);
                    if (!rc) seen_sources|=source;
                } else
#endif
                {
                bool probe = source == 2 && w82c_probe_due(++vk_idx, saw_color);
                int rc = submit_rgba(src, fm.width, fm.height, fm.stride_bytes, fm.timestamp_ns, probe ? &p : NULL, NULL, 0, NULL);
                if (!rc && source==2) {
                    atomic_store(&w9_ahb,false);
                    pthread_mutex_lock(&g_state_lock); g_st.ahb_staged_frames++; pthread_mutex_unlock(&g_state_lock);
                }
                if (probe && (w82c_probe_due(vk_idx, true) || p.rgb.max_rgb || rc)) {
                    w72a_log(4, "upscaler frame_idx=%u seq=%u %ux%u staged=%u nonzero_rgb_pixels=%u "
                             "max_rgb=%u aspect_mode=%u upscaler_mode=%u submit=%d", vk_idx, fm.seq,
                             fm.width, fm.height, p.staged, p.rgb.nonzero, p.rgb.max_rgb, p.aspect, p.mode, rc);
                    if (!rc && p.rgb.max_rgb) saw_color = true;
                }
                if (!(seen_sources & source)) {
                    w72a_log(4, "surface IPC pid=%d first %s %ux%u submit=%d", peer_pid,
                             source == 1 ? "GDI" : "Vulkan", fm.width, fm.height, rc);
                    seen_sources |= source;
                }
                }
            }
            uint64_t t1 = now_mono_ns();
            if (adpf.session_active) {
                (void)aotx_adpf_report_actual(&adpf, t1 > t0 ? (int64_t)(t1 - t0) : 100000LL);
                pthread_mutex_lock(&g_state_lock); g_st.presenter_adpf_reports = adpf.reports_sent; pthread_mutex_unlock(&g_state_lock);
            }
            pthread_mutex_lock(&g_state_lock);
            g_st.last_cpu_frame_ms = (t1 > t0) ? (float)((double)(t1 - t0) / 1000000.0) : 0.0f;
            w72b_sync_input_shm_locked();
            bool paused = g_st.paused; int32_t sw = g_st.surface_width, sh = g_st.surface_height, rp = g_w72b.render_preset;
            pthread_mutex_unlock(&g_state_lock);
            if (paused && wake_r >= 0) { struct pollfd pw = { wake_r, POLLIN, 0 }; (void)poll(&pw, 1, 45); }
            uint32_t aw = sw > 0 ? (uint32_t)sw : 0u, ah = sh > 0 ? (uint32_t)sh : 0u, af = 0u;
            if (rp > AOTX_RENDER_NATIVE && rp < AOTX_RENDER_PRESET_COUNT) {
                int32_t pw = 0, ph = 0; aotx_w72b_upscaler_preset_dims((aotx_render_preset_t)rp, &pw, &ph);
                if (pw > 0 && ph > 0) { aw = (uint32_t)pw; ah = (uint32_t)ph; af = 1u; }
            }
            if (retry) af|=W72_ACK_FALLBACK;
            if (release>=0) af|=W72_ACK_RELEASE;
            aotx_surf_ack_msg_t ack = { AOTX_SURF_MAGIC, fm.seq, aw, ah, paused ? 1u : 0u, af };
            if (!sock_io_all(cfd,&ack,sizeof(ack),true) || (release>=0 && w72_sync_file(cfd,release))) {
                close(cfd); cfd=-1;
            }
            if (release>=0) close(release);
        }
    }
    if (cfd >= 0) close(cfd);
    if (adpf_en) {
        aotx_adpf_close(&adpf);
        pthread_mutex_lock(&g_state_lock); g_st.presenter_adpf_active = false; pthread_mutex_unlock(&g_state_lock);
    }
    return NULL;
}

/* ---- Child Wine Monitor & Clean wineserver Shutdown ---- */

static void run_wineserver_kill(const char *wroot, const char *wpref, const char *cdir, const char *ndir) {
    if (!wpref || !*wpref) return;
    char b1[W72A_PATH_MAX] = {0}, b2[W72A_PATH_MAX] = {0};
    if (ndir && *ndir) snprintf(b1, sizeof(b1), "%s/libwine_wineserver.so", ndir);
    if (wroot && *wroot) snprintf(b2, sizeof(b2), "%s/bin/wineserver", wroot);
    const char *exe = (b1[0] && access(b1, X_OK) == 0) ? b1 : (b2[0] && access(b2, X_OK) == 0) ? b2 : NULL;
    if (!exe) return;
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
        setenv("WINEPREFIX", wpref, 1);
        if (cdir && *cdir) {
            char td[W72A_PATH_MAX]; snprintf(td, sizeof(td), "%s/tmp", cdir);
            setenv("TMPDIR", td, 1); setenv("XDG_RUNTIME_DIR", td, 1);
        }
        unsetenv("LD_PRELOAD");
        char *av[] = { (char *)exe, "-k", NULL };
        execv(exe, av); _exit(127);
    }
    if (pid > 0) {
        for (int i = 0; i < 30; ++i) {
            int st = 0; pid_t w = waitpid(pid, &st, WNOHANG);
            if (w == pid || (w < 0 && errno != EINTR)) return;
            nanosleep(&(struct timespec){0, 50000000}, NULL);
        }
        (void)kill(pid, SIGKILL); while (waitpid(pid, NULL, 0)<0 && errno==EINTR) {}
    }
}

static void parse_probe_line(const char *line) {
    if (!line || !strstr(line, "\"probe\"")) return;
    bool rb = false; uint64_t rc = 0, mf = 0; double p50 = 0, p99 = 0, avg = 0;
    bool hrb = json_bool(line, "resize_buffers_ok", &rb), hrc = json_u64(line, "resize_count", &rc);
    bool hmf = json_u64(line, "measured_frames", &mf), hp50 = json_dbl(line, "frame_ms_p50", &p50);
    bool hp99 = json_dbl(line, "frame_ms_p99", &p99), havg = json_dbl(line, "frame_ms_avg", &avg);
    pthread_mutex_lock(&g_state_lock);
    g_st.probe_seen = true;
    if (hrb) g_st.probe_resize_buffers_ok = rb;
    if (hrc) g_st.probe_resize_count = (uint32_t)rc;
    if (hmf) g_st.probe_measured_frames = (uint32_t)mf;
    if (hp50) g_st.probe_p50_ms = p50;
    if (hp99) g_st.probe_p99_ms = p99;
    if (havg) g_st.probe_avg_ms = avg;
    pthread_mutex_unlock(&g_state_lock);
}

/* Only the app can read its private Player.log. Forward new lines while
 * Wine is alive; never forward a previous launch's unchanged file. */
static void forward_player_log(const char *path, off_t *offset, time_t started, bool final) {
    struct stat st;
    if (lstat(path, &st) || !S_ISREG(st.st_mode) || st.st_mtime < started) return;
    if (st.st_size < *offset) *offset = 0;
    if (st.st_size == *offset) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[2048];
    if (fseeko(f, *offset, SEEK_SET) == 0) {
        for (int i = 0; i < 128 && fgets(line, sizeof(line), f); ++i) {
            size_t n = strlen(line);
            if (!final && n && n < sizeof(line)-1 && line[n-1] != '\n') break;
            line[strcspn(line, "\r\n")] = 0;
            w72a_log(4, "Player.log: %s", line);
            *offset = ftello(f);
        }
    }
    fclose(f);
}
static void *monitor_thread_main(void *arg) {
    (void)arg;
    char elog_p[W72A_PATH_MAX], wroot[W72A_PATH_MAX], wpref[W72A_PATH_MAX], cdir[W72A_PATH_MAX], ndir[W72A_PATH_MAX], tpath[W72A_PATH_MAX];
    char wuser[64]; int lmode = 0;
    time_t started_wall = time(NULL);
    pthread_mutex_lock(&g_state_lock);
    uint64_t started = now_mono_ns();
    pid_t pid = g_st.child_pid;
    lmode = g_st.launch_mode;
    int ofd = g_st.stdout_fd; g_st.stdout_fd = -1;
    int efd = g_st.stderr_fd; g_st.stderr_fd = -1;
    snprintf(elog_p, sizeof(elog_p), "%s", g_st.stderr_log_path);
    snprintf(wroot,  sizeof(wroot),  "%s", g_st.wine_root);
    snprintf(wpref,  sizeof(wpref),  "%s", g_st.wine_prefix);
    snprintf(cdir,   sizeof(cdir),   "%s", g_st.cache_dir);
    snprintf(ndir,   sizeof(ndir),   "%s", g_st.native_lib_dir);
    snprintf(tpath,  sizeof(tpath),  "%s", g_st.telemetry_path);
    snprintf(wuser,  sizeof(wuser),  "%s", g_st.wine_user[0] ? g_st.wine_user : "wine");
    pthread_mutex_unlock(&g_state_lock);

    FILE *elog = elog_p[0] ? fopen(elog_p, "w") : NULL;
    char oline[2048], eline[512], first_err[220] = {0}, tail_err[16][220];
    size_t opos = 0, epos = 0, ewr = 0; unsigned elog_lines = 0, spam_n = 0, tail_cnt = 0, msg_lines = 0, win_lines = 0;
    /* The monitor is the only signal/reap owner. EOF is not a lifetime signal:
     * descendants may inherit both pipes, or the child may close them early. */
    int st = 0; struct rusage ru = {0}; bool reaped = false;
    char player[W72A_PATH_MAX] = {0}; off_t player_offset = 0;
    if (strstr(wpref, "/prefix_tld") && snprintf(player, sizeof(player),
            "%s/drive_c/users/xuser/AppData/LocalLow/Hinterland/TheLongDark/Player.log", wpref) >= (int)sizeof(player))
        player[0] = 0;
    uint64_t deadline = 0, next_player = 0;
    for (;;) {
        if (!reaped && *player && now_mono_ns() >= next_player) {
            forward_player_log(player, &player_offset, started_wall, false);
            next_player = now_mono_ns() + 1000000000ULL;
        }
        pthread_mutex_lock(&g_state_lock); bool stopping = g_st.stop_requested; pthread_mutex_unlock(&g_state_lock);
        if (!reaped && stopping && !deadline) {
            (void)kill(-pid, SIGTERM); (void)kill(pid, SIGTERM);
            deadline = now_mono_ns() + 500000000ULL;
        }
        if (!reaped && deadline && now_mono_ns() >= deadline) {
            (void)kill(-pid, SIGKILL); (void)kill(pid, SIGKILL);
        }
        /* A quick exit can race the last diagnostic writes. Drain queued
         * bytes without waiting for EOF from long-lived Wine descendants. */
        if (!reaped) {
            pid_t done = wait4(pid, &st, WNOHANG, &ru);
            if (done < 0 && errno != EINTR) break;
            if (done == pid) {
                reaped = true;
                deadline = now_mono_ns() + 100000000ULL;
            }
        }
        if (reaped && now_mono_ns() >= deadline) break;
        struct pollfd pf[2]; nfds_t n = 0; int io = -1, ie = -1;
        if (ofd >= 0) { io = (int)n; pf[n++] = (struct pollfd){ ofd, POLLIN, 0 }; }
        if (efd >= 0) { ie = (int)n; pf[n++] = (struct pollfd){ efd, POLLIN, 0 }; }
        int pr = poll(pf, n, reaped ? 0 : 50);
        if (reaped && !pr) break;
        if (pr < 0) continue;
        if (io >= 0 && (pf[io].revents & (POLLIN | POLLHUP | POLLERR))) {
            char ch[512]; ssize_t r = read(ofd, ch, sizeof(ch));
            if (r <= 0) { close(ofd); ofd = -1; }
            else for (ssize_t k = 0; k < r; ++k) {
                if (ch[k] == '\n' || opos + 1u >= sizeof(oline)) {
                    oline[opos] = '\0';
                    if (opos) { parse_probe_line(oline); w72a_log(4, "wine_stdout: %s", oline); }
                    opos = 0;
                } else if (ch[k] != '\r') oline[opos++] = ch[k];
            }
        }
        if (ie >= 0 && (pf[ie].revents & (POLLIN | POLLHUP | POLLERR))) {
            char ch[1024]; ssize_t r = read(efd, ch, sizeof(ch));
            if (r <= 0) { close(efd); efd = -1; }
            else {
                if (elog && ewr < (1U << 20)) { ewr += fwrite(ch, 1, (size_t)r, elog); fflush(elog); }
                for (ssize_t k = 0; k < r; ++k) {
                    if (ch[k] == '\n' || epos + 1u >= sizeof(eline)) {
                        eline[epos] = '\0';
                        if (epos) {
                            bool prio_diag = strstr(eline,":msgbox:") || strstr(eline,":d3d9:") ||
                                strstr(eline,"PhysXCore") || strstr(eline,"PhysXDevice") || strstr(eline,"PhysXCooking") ||
                                strstr(eline,"NxCharacter") || !strncmp(eline, "aotx_wow64:", 11) || strstr(eline,"W10 XInput") ||
                                strstr(eline,"module:MODULE_InitDLL") || strstr(eline,"module:call_dll_entry") || strstr(eline,"load_wow64_ntdll") ||
                                             !strncmp(eline, "W9 ", 3) || !strncmp(eline, "info:  ", 7) || !strncmp(eline, "warn:  ", 7) ||
                                             !strncmp(eline, "err:   ", 7) || strstr(eline, "set_window_text") != NULL ||
                                             strstr(eline, "WM_SETTEXT") != NULL ||
                                             strstr(eline, "WM_INITDIALOG") != NULL ||
                                             strstr(eline, "DIALOG_") != NULL ||
                                             strstr(eline, "MessageBox") != NULL ||
                                             strstr(eline, "TaskDialog") != NULL ||
                                             strstr(eline, "EDIT_WM_SetText") != NULL ||
                                             strstr(eline, "w82_ro:") != NULL ||
                                             strstr(eline, "aotx_sb:") != NULL || strstr(eline, "aotx_sim:") != NULL ||
                                             strstr(eline, "W11 ") ||
                                             strstr(eline, "aotx_timer:") != NULL;
                            bool is_msg = strstr(eline, ":trace:message:") != NULL;
                            bool is_win = strstr(eline, ":trace:win:") != NULL || strstr(eline, ":trace:dialog:") != NULL;
                            bool spam = !prio_diag && (
                                        strstr(eline, "_r_debug not found") || strstr(eline, "bcrypt:key_asymmetric_create") ||
                                        strstr(eline, ":err:ole:") ||
                                        (is_msg && (strstr(eline, "WM_MOUSEMOVE") || strstr(eline, "WM_SETCURSOR") ||
                                                    strstr(eline, "WM_NCHITTEST") || strstr(eline, "WM_TIMER") ||
                                                    msg_lines >= 16u)) ||
                                        (is_win && win_lines >= 16u));
                            bool hot = prio_diag || strstr(eline, "err:") || strstr(eline, "warn:") ||
                                       strstr(eline, ":loaddll:") || strstr(eline, ":seh:") || strstr(eline, "Vulkan") || strstr(eline, "Adreno") ||
                                       strstr(eline, "DXVK") || strstr(eline, "Presenter") || strstr(eline, "failed") ||
                                       strstr(eline, "could not") || is_win || is_msg;
                            if (!spam) {
                                if (!prio_diag && is_msg) msg_lines++;
                                if (!prio_diag && is_win) win_lines++;
                                snprintf(tail_err[tail_cnt % 16u], sizeof(tail_err[0]), "%s", eline);
                                tail_cnt++;
                                pthread_mutex_lock(&g_state_lock);
                                snprintf(g_st.stderr_tail[g_st.stderr_tail_head % 32u], sizeof(g_st.stderr_tail[0]), "%s", eline);
                                g_st.stderr_tail_head++;
                                if (g_st.stderr_tail_count < 32u) g_st.stderr_tail_count++;
                                pthread_mutex_unlock(&g_state_lock);
                            }
                            if (prio_diag || strstr(eline,"W10.va ") || ((!spam || ++spam_n <= 3u) && (elog_lines < 240u || (hot && !spam && elog_lines < 4096u)))) {
                                ++elog_lines; w72a_log(4, "wine_stderr: %s", eline);
                            }
                            if (!spam && (!first_err[0] || strstr(eline, "err:") || strstr(eline, "aotx_sb:") ||
                                          strstr(eline, "failed") || strstr(eline, "could not") || strstr(eline, "cannot"))) {
                                snprintf(first_err, sizeof(first_err), "%s", eline);
                            }
                        }
                        epos = 0;
                    } else if (ch[k] != '\r') eline[epos++] = ch[k];
                }
            }
        }
    }
    if (opos) { oline[opos] = '\0'; parse_probe_line(oline); w72a_log(4, "wine_stdout: %s", oline); }
    if (epos) {
        eline[epos] = '\0'; w72a_log(4, "wine_stderr: %s", eline);
        if (!first_err[0]) snprintf(first_err, sizeof(first_err), "%s", eline);
        pthread_mutex_lock(&g_state_lock);
        snprintf(g_st.stderr_tail[g_st.stderr_tail_head % 32u], sizeof(g_st.stderr_tail[0]), "%s", eline);
        g_st.stderr_tail_head++; if (g_st.stderr_tail_count < 32u) g_st.stderr_tail_count++;
        pthread_mutex_unlock(&g_state_lock);
    }
    if (elog_lines >= 240u && tail_cnt > 0u) {
        unsigned start = tail_cnt > 16u ? tail_cnt - 16u : 0u;
        for (unsigned i = start; i < tail_cnt; ++i) w72a_log(4, "wine_stderr_tail: %s", tail_err[i % 16u]);
    }
    if (ofd >= 0) close(ofd);
    if (efd >= 0) close(efd);
    if (elog) fclose(elog);

    double alive_ms = (double)(now_mono_ns() - started) / 1e6;
    int ec = -1; double maxrss = 0.0;
    if (reaped) {
        if (WIFEXITED(st)) ec = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) ec = 128 + WTERMSIG(st);
        if (ru.ru_maxrss > 0) maxrss = (double)ru.ru_maxrss / 1024.0;
    }
    pthread_mutex_lock(&g_state_lock); refresh_wine_telemetry_locked(); pthread_mutex_unlock(&g_state_lock);
    if (*player) forward_player_log(player, &player_offset, started_wall, true);
    run_wineserver_kill(wroot, wpref, cdir, ndir);
    pthread_mutex_lock(&g_state_lock);
    refresh_wine_telemetry_locked();
    g_st.running = false; g_st.exit_code = ec; g_st.child_pid = -1;
    if (maxrss > 0.0) g_st.wine_maxrss_mb = maxrss;
    if (ec != 0 && !g_st.last_error[0])
        snprintf(g_st.last_error, sizeof(g_st.last_error), "wine exit=%d: %s", ec, first_err[0] ? first_err : "no stderr");
    pthread_mutex_unlock(&g_state_lock);
    w72a_log(4, "Wine exited pid=%d ec=%d maxrss=%.1fMB observed_ms=%.1f", (int)pid, ec, maxrss, alive_ms);
    if (lmode == AOTX_LAUNCH_MODE_GAME && wpref[0]) {
        dump_s1_prof_from_telemetry(tpath);
        char ad[W72A_PATH_MAX];
        unsigned budget = 8u;
        time_t min_mt = started_wall > 1 ? started_wall - 1 : 0;
        if (snprintf(ad, sizeof(ad), "%s/drive_c/users/xuser/AppData", wpref) < (int)sizeof(ad))
            scan_game_logs_rec(ad, "xuser/AppData", 0, &budget, min_mt);
        if (strcmp(wuser, "xuser") != 0 &&
            snprintf(ad, sizeof(ad), "%s/drive_c/users/%s/AppData", wpref, wuser) < (int)sizeof(ad))
            scan_game_logs_rec(ad, "AppData", 0, &budget, min_mt);
        dump_stderr_diag_file(elog_p);
    }
    return NULL;
}

/* ---- Public C API ---- */

void aotx_w72a_set_test_present_cb(aotx_w72a_present_cb_t cb, void *user) {
    pthread_mutex_lock(&g_present_lock); g_test_present_cb = cb; g_test_present_user = user; pthread_mutex_unlock(&g_present_lock);
}
void aotx_w72b_set_test_upscaler_bind_cb(aotx_w72b_upscaler_bind_cb_t cb) {
    pthread_mutex_lock(&g_present_lock); g_test_upscaler_bind_cb = cb; pthread_mutex_unlock(&g_present_lock);
}

/* WINEDLLPATH only accepts Wine builtins. Expose pinned native add-ons in
 * the matching private system directory, never in the game or ELF path.
 * Do not replace existing entries (including user-supplied symlinks). */
static int w11_link_packs(const char *files, const char *prefix, bool cpu32) {
    char src[PATH_MAX], dst[PATH_MAX];
    if (snprintf(src,sizeof src,"%s/w11-packs/%s-windows",files,cpu32?"i386":"aarch64") >= (int)sizeof src ||
        snprintf(dst,sizeof dst,"%s/drive_c/windows/%s",prefix,cpu32?"syswow64":"system32") >= (int)sizeof dst)
        return -ENAMETOOLONG;
    DIR *packs = opendir(src);
    if (!packs) return errno == ENOENT ? 0 : -errno;
    int rc = 0;
    if (!canonical_in_dir(src,files,NULL,true,true) || !canonical_in_dir(dst,files,NULL,true,true)) {
        closedir(packs); return -EACCES;
    }
    DIR *system = opendir(dst);
    if (!system) { rc=-errno; closedir(packs); return rc; }
    /* Remove only a stale link to our own matching filename. */
    for (unsigned pass=0; pass<2 && !rc; ++pass) {
        struct dirent *e;
        while ((e=readdir(pass?packs:system))) {
            const char *name=e->d_name;
            size_t n=strlen(name);
            if (n<5 || n>64 || strcmp(name+n-4,".dll") || strchr(name,'.')!=name+n-4) continue;
            char path[PATH_MAX], target[PATH_MAX];
            if (snprintf(path,sizeof path,"%s/%s",src,name)>=(int)sizeof path) { rc=-ENAMETOOLONG; break; }
            int fd=dirfd(system);
            if (!pass) {
                ssize_t k=readlinkat(fd,name,target,sizeof target);
                if (k==(ssize_t)strlen(path) && !memcmp(path,target,(size_t)k) &&
                    access(path,F_OK) && errno==ENOENT && unlinkat(fd,name,0)) { rc=-errno; break; }
            } else if (canonical_in_dir(path,src,".dll",false,false) && symlinkat(path,fd,name) && errno!=EEXIST) {
                rc=-errno; break;
            }
        }
    }
    closedir(system); closedir(packs); return rc;
}

static int prepare_prefix(const char *fdir, const char *pf, const char *wuser, const char *drive_d) {
    char dd[W72A_PATH_MAX], s32[W72A_PATH_MAX], wd[W72A_PATH_MAX], lp[W72A_PATH_MAX], tp[W72A_PATH_MAX];
    if (snprintf(dd, sizeof(dd), "%s/dosdevices", pf) >= (int)sizeof(dd) - 3 ||
        snprintf(s32, sizeof(s32), "%s/drive_c/windows/system32", pf) >= (int)sizeof(s32) - 16 ||
        snprintf(wd, sizeof(wd), "%s/wine/lib/wine/aarch64-windows", fdir) >= (int)sizeof(wd) - 16)
        return -ENAMETOOLONG;
    int rc;
    if ((rc = mkdir_p(dd, 0700)) || (rc = mkdir_p(s32, 0700)) || (rc = ensure_wine_prefix_user(pf, wuser))) return rc;
    snprintf(lp, sizeof(lp), "%s/c:", dd); if ((rc = ensure_symlink("../drive_c", lp))) return rc;
    snprintf(lp, sizeof(lp), "%s/d:", dd); if ((rc = ensure_symlink(drive_d, lp))) return rc;
    snprintf(lp, sizeof(lp), "%s/z:", dd); if ((rc = ensure_symlink("/", lp))) return rc;
    const char *dx[] = { "d3d8.dll", "d3d9.dll", "d3d10core.dll", "d3d11.dll", "dxgi.dll" };
    for (size_t i=0; i<sizeof dx/sizeof *dx; ++i) {
        snprintf(tp, sizeof(tp), "%s/dxvk/%s", fdir, dx[i]);
        snprintf(lp, sizeof(lp), "%s/%s", s32, dx[i]);
        stage_if_exists(tp,lp);
    }
    snprintf(tp, sizeof(tp), "%s/aotx64ec.dll", wd);     snprintf(lp, sizeof(lp), "%s/aotx64ec.dll", s32); stage_if_exists(tp, lp);

    return 0;
}

int aotx_w72a_init_env(const char *fdir, const char *cdir, const char *ndir) {
    if (!fdir || !*fdir || !cdir || !*cdir || !ndir || !*ndir) return -EINVAL;
    w72b_ensure_init();
    char wr[W72A_PATH_MAX], wb[W72A_PATH_MAX], wl[W72A_PATH_MAX], ud[W72A_PATH_MAX], wd[W72A_PATH_MAX];
    char pf[W72A_PATH_MAX], hm[W72A_PATH_MAX], dcd[W72A_PATH_MAX];
    char td[W72A_PATH_MAX], dc[W72A_PATH_MAX], xd[W72A_PATH_MAX], ac[W72A_PATH_MAX];
    if (snprintf(wr, sizeof(wr), "%s/wine", fdir) >= (int)sizeof(wr) ||
        snprintf(wb, sizeof(wb), "%s/wine/bin", fdir) >= (int)sizeof(wb) ||
        snprintf(wl, sizeof(wl), "%s/wine/lib", fdir) >= (int)sizeof(wl) ||
        snprintf(ud, sizeof(ud), "%s/wine/lib/wine/aarch64-unix", fdir) >= (int)sizeof(ud) ||
        snprintf(wd, sizeof(wd), "%s/wine/lib/wine/aarch64-windows", fdir) >= (int)sizeof(wd) ||
        snprintf(pf, sizeof(pf), "%s/prefix", fdir) >= (int)sizeof(pf) ||
        snprintf(hm, sizeof(hm), "%s/home", fdir) >= (int)sizeof(hm) ||
        snprintf(dcd, sizeof(dcd), "%s/dcache", fdir) >= (int)sizeof(dcd) ||
        snprintf(td, sizeof(td), "%s/tmp", cdir) >= (int)sizeof(td) ||
        snprintf(dc, sizeof(dc), "%s/dxvk_cache", cdir) >= (int)sizeof(dc) ||
        snprintf(xd, sizeof(xd), "%s/xdg", cdir) >= (int)sizeof(xd) ||
        snprintf(ac, sizeof(ac), "%s/aot_cache", cdir) >= (int)sizeof(ac)) return -ENAMETOOLONG;
    const char *dirs[] = { wb, wl, ud, wd, hm, dcd, td, dc, xd, ac };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) { int rc = mkdir_p(dirs[i], 0700); if (rc) return rc; }

    char lp[W72A_PATH_MAX], tp[W72A_PATH_MAX], wuser[64];
    resolve_wine_user(wuser, sizeof(wuser));
    int urc = prepare_prefix(fdir, pf, wuser, "../../games");
    if (urc) return urc;

    struct { const char *src, *dst_dir, *dst_name; } fl[] = {
        { "libwine_bin.so", wb, "wine" }, { "libwine_preloader.so", wb, "wine-preloader" },
        { "libwine_wineserver.so", wb, "wineserver" }, { "libwine_bin.so", ud, "wine" },
        { "libwine_preloader.so", ud, "wine-preloader" }, { "libaotx64ec.so", ud, "aotx64ec.so" },
        { "libaotx_hodll64.so", ud, "libaotx_hodll64.so" }, { "libfreetype.so", wl, "libfreetype.so" },
        { "libandroid-shmem.so", wl, "libandroid-shmem.so" },
    };
    for (size_t i = 0; i < sizeof(fl) / sizeof(fl[0]); ++i)
        if (snprintf(tp, sizeof(tp), "%s/%s", ndir, fl[i].src) < (int)sizeof(tp) && access(tp, F_OK) == 0 &&
            snprintf(lp, sizeof(lp), "%s/%s", fl[i].dst_dir, fl[i].dst_name) < (int)sizeof(lp))
            ensure_symlink(tp, lp);

    DIR *nd = opendir(ndir);
    if (nd) {
        struct dirent *de;
        while ((de = readdir(nd)) != NULL) {
            if (strncmp(de->d_name, "libwine_unix_", 13) != 0 || !de->d_name[13]) continue;
            if (snprintf(tp, sizeof(tp), "%s/%s", ndir, de->d_name) < (int)sizeof(tp) &&
                snprintf(lp, sizeof(lp), "%s/%s", ud, de->d_name + 13) < (int)sizeof(lp))
                ensure_symlink(tp, lp);
        }
        closedir(nd);
    }

    aotx_hwcap_info_t hwc; aotx_hwcap_query(&hwc);
    aotx_cpu_topology_t topo; bool tok = (aotx_topology_detect(&topo) == 0);
    aotx_vk_driver_info_t drv; (void)aotx_w72b_driver_select(fdir, AOTX_VK_DRV_AUTO, NULL, &drv);
    char sctx[192]; read_selinux_ctx(sctx);
    pthread_mutex_lock(&g_state_lock);
    snprintf(g_st.files_dir, sizeof(g_st.files_dir), "%s", fdir);
    snprintf(g_st.cache_dir, sizeof(g_st.cache_dir), "%s", cdir);
    snprintf(g_st.native_lib_dir, sizeof(g_st.native_lib_dir), "%s", ndir);
    snprintf(g_st.wine_root, sizeof(g_st.wine_root), "%s", wr);
    snprintf(g_st.wine_prefix, sizeof(g_st.wine_prefix), "%s", pf);
    snprintf(g_st.wine_user, sizeof(g_st.wine_user), "%s", wuser);
    snprintf(g_st.telemetry_path, sizeof(g_st.telemetry_path), "%s/tmp/aotx64ec_telemetry.json", cdir);
    snprintf(g_st.stderr_log_path, sizeof(g_st.stderr_log_path), "%s/tmp/wine_stderr.log", cdir);
    snprintf(g_st.selinux_ctx, sizeof(g_st.selinux_ctx), "%s", sctx);
    snprintf(g_st.drive_d_path, sizeof(g_st.drive_d_path), "%s/games", fdir);
    g_st.drive_d_mounted = true; g_st.ext_games_dir[0] = '\0';
    g_st.hwcap = hwc; g_st.topo = topo; g_st.topo_ready = tok; g_st.env_ready = true;
    if (!g_w72b.drv_probed) { g_w72b.drv = drv; g_w72b.drv_probed = true; }
    pthread_mutex_unlock(&g_state_lock);
    return 0;
}

static int setup_surface_ipc_locked(void) {
    if (pipe2(g_st.wake_pipe, O_CLOEXEC | O_NONBLOCK) != 0) return -errno;
    int sfd = (int)syscall(__NR_memfd_create, "aotx-w72a-fb", MFD_CLOEXEC);
    if (sfd < 0) return -errno;
    uint32_t slot = AOTX_SURF_SLOT_BYTES;
    if ((uint32_t)g_st.render_width - 1 < AOTX_SURF_MAX_W && (uint32_t)g_st.render_height - 1 < AOTX_SURF_MAX_H)
        slot = (uint32_t)g_st.render_width * g_st.render_height * 4u;
    const size_t total = AOTX_SURF_HDR_BYTES + AOTX_SURF_SLOTS * slot;
    if (ftruncate(sfd, (off_t)total) != 0) { int e = errno; close(sfd); return -e; }
    void *ptr = w10_map("surface.launcher", total, PROT_READ | PROT_WRITE, MAP_SHARED, sfd);
    if (ptr == MAP_FAILED) { int e = errno; close(sfd); return -e; }
    w72a_log(4,"W10.va surface.launcher %zu %p input=%p pcm=%p ring=%p",total,ptr,
        &((aotx_surface_channels_t *)ptr)->input,&((aotx_surface_channels_t *)ptr)->pcm,g_w72b.audio.ring);
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) { int e = errno; munmap(ptr, total); close(sfd); return -e; }
    snprintf(g_st.surf_sock_name, sizeof(g_st.surf_sock_name), "aotx_w72a_surf_%d_%u", (int)getpid(), g_st.session_seq);
    struct sockaddr_un a; memset(&a, 0, sizeof(a)); a.sun_family = AF_UNIX; a.sun_path[0] = '\0';
    size_t nl = strlen(g_st.surf_sock_name); memcpy(a.sun_path + 1, g_st.surf_sock_name, nl);
    socklen_t sl = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + nl);
    if (bind(lfd, (struct sockaddr *)&a, sl) != 0 || listen(lfd, 4) != 0) {
        int e = errno; close(lfd); munmap(ptr, total); close(sfd); return -e;
    }
    g_st.shm_fd = sfd; g_st.shm_ptr = (uint8_t *)ptr; g_st.shm_size = total; g_st.listen_fd = lfd;
    return 0;
}
static void cleanup_surface_ipc_locked(void) {
    if (g_st.listen_fd >= 0) { close(g_st.listen_fd); g_st.listen_fd = -1; }
    if (g_st.shm_ptr && g_st.shm_ptr != MAP_FAILED && g_st.shm_size) munmap(g_st.shm_ptr, g_st.shm_size);
    g_st.shm_ptr = NULL; g_st.shm_size = 0;
    if (g_st.shm_fd >= 0) { close(g_st.shm_fd); g_st.shm_fd = -1; }
    for (int i = 0; i < 2; ++i) if (g_st.wake_pipe[i] >= 0) { close(g_st.wake_pipe[i]); g_st.wake_pipe[i] = -1; }
}

static int32_t classify_cpu_engine_kind(const char *engine_id) {
    if (engine_id && (strcasestr(engine_id, "fex") != NULL)) return AOTX_MET_ENGINE_FEX;
    if (engine_id && (strcasestr(engine_id, "box64") != NULL)) return AOTX_MET_ENGINE_BOX64;
    return AOTX_MET_ENGINE_AOTX64;
}
static int32_t detect_render_backend(const char *fdir, bool cpu32, bool is_game) {
    if (!is_game) return AOTX_MET_BACKEND_VK;
    if (cpu32 && fdir && fdir[0]) {
        char bp[W72A_PATH_MAX], buf[32] = {0};
        if (snprintf(bp, sizeof(bp), "%s/w11-backend", fdir) < (int)sizeof(bp)) {
            int fd = open(bp, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1u);
                close(fd);
                if (n > 0 && strncmp(buf, "wined3d", 7) == 0) return AOTX_MET_BACKEND_D3D9;
            }
        }
    }
    return AOTX_MET_BACKEND_DXVK;
}

/* Start, rollback and stop must not reuse IPC state until both old threads have joined. */
static pthread_mutex_t session_lock = PTHREAD_MUTEX_INITIALIZER;
static void stop_session_locked(void);
static int start_session_ex_locked(const aotx_w72c_session_opts_t *opts) {
    if (!opts || opts->launch_mode < AOTX_LAUNCH_MODE_GAME || opts->launch_mode > AOTX_LAUNCH_MODE_TASKMGR) return -EINVAL;
    bool is_game = (opts->launch_mode == AOTX_LAUNCH_MODE_GAME);
    const char *exe_path = opts->exe_path, *aot_path = opts->aot_path;
    if (is_game && (!exe_path || !*exe_path)) return -EINVAL;
    int32_t tso_mode = (opts->tso_mode >= 0 && opts->tso_mode <= 2) ? opts->tso_mode : 0;
    const char *tso_str = tso_mode == 1 ? "lrcpc2" : (tso_mode == 2 ? "barrier" : "off");
    int render_width = opts->render_width, render_height = opts->render_height;

    char fdir[W72A_PATH_MAX], cdir[W72A_PATH_MAX], ndir[W72A_PATH_MAX];
    char wroot[W72A_PATH_MAX], wpref[W72A_PATH_MAX], tpath[W72A_PATH_MAX], wuser[64];
    char dpath[W72A_PATH_MAX], extdir[W72A_PATH_MAX];
    pthread_mutex_lock(&g_state_lock);
    bool adreno810 = g_w72b.drv.vendor_id == 0x5143u && g_w72b.drv.device_id == 0x44010000u &&
                     !strcmp(g_w72b.drv.active_driver, "system");
    bool ready = g_st.env_ready;
    snprintf(fdir, sizeof(fdir), "%s", g_st.files_dir);   snprintf(cdir, sizeof(cdir), "%s", g_st.cache_dir);
    snprintf(ndir, sizeof(ndir), "%s", g_st.native_lib_dir); snprintf(wroot, sizeof(wroot), "%s", g_st.wine_root);
    snprintf(wpref, sizeof(wpref), "%s", g_st.wine_prefix);  snprintf(tpath, sizeof(tpath), "%s", g_st.telemetry_path);
    snprintf(dpath, sizeof(dpath), "%s", g_st.drive_d_path); snprintf(extdir, sizeof(extdir), "%s", g_st.ext_games_dir);
    snprintf(wuser, sizeof(wuser), "%s", g_st.wine_user[0] ? g_st.wine_user : "wine");
    pthread_mutex_unlock(&g_state_lock);
    if (!ready) return -EINVAL;
    bool shared = aotx_w82_shared_root(dpath, true);
    if (shared && !readable_dir(dpath)) return -EACCES;
    bool direct = shared && is_game && canonical_in_dir(exe_path, dpath, ".exe", true, false);
    if (is_game && !valid_game_path(fdir, extdir, shared, exe_path, false)) return -EACCES;
    if (is_game && aot_path && *aot_path && !private_file(aot_path,fdir,"preset",".aot") &&
        !private_file(aot_path,cdir,"aot_cache",".aot")) return -EACCES;
    if (opts->cwd && opts->cwd[0] && !valid_game_path(fdir, extdir, shared, opts->cwd, true)) return -EACCES;

    const char *bn = (is_game && exe_path) ? strrchr(exe_path, '/') : NULL;
    bn = bn ? bn + 1 : (is_game ? exe_path : "explorer.exe");
    const bool cpu32=is_game && w10_i386(exe_path);
    const char *suffix = cpu32 ? "_x86" : !direct ? "" : !strcasecmp(bn, "tld.exe") ? "_tld" :
        !strcasecmp(bn, "LushfoilSim-Win64-Shipping.exe") ? "_lushfoil" : "";
    const bool play=direct && atomic_load(&w9_selected);
    const char *args = play ? opts->args : tld_profile(adreno810, suffix, opts->args, &render_width, &render_height);
    char arg_buf[1024] = {0}, *uargs[32] = {0};
    int uargc = is_game ? parse_user_args(args, arg_buf, sizeof(arg_buf), uargs) : 0;
    if (uargc < 0) return uargc;

    stop_session_locked();
    /* The two built-in Adreno game presets start at 540p/Bilinear. The
     * live configuration control can still select SGSR HQ afterwards. */
    const bool mobile = adreno810 && *suffix && render_width == 960 && render_height == 540;
    atomic_store(&w9_ahb,false);
    if (mobile && !play) {
        render_width = 960; render_height = 540;
        aotx_w72b_upscaler_set_config(g_w72b.upscaler, AOTX_UPSCALE_OFF, 0.0f, AOTX_RENDER_540P);
    }
    char dc[W72A_PATH_MAX];
    if (snprintf(wpref, sizeof(wpref), "%s/prefix%s", fdir, suffix) >= (int)sizeof(wpref) ||
        snprintf(dc, sizeof(dc), "%s/dxvk_cache%s", cdir, suffix) >= (int)sizeof(dc)) return -ENAMETOOLONG;
    char dp[W72A_PATH_MAX*4];
    int dll_len = cpu32 ? snprintf(dp,sizeof dp,"%s/lib/wine:%s/x86/lib/wine",wroot,wroot)
                        : snprintf(dp,sizeof dp,"%s/lib/wine:%s/dxvk",wroot,fdir);
    if (dll_len<0 || (size_t)dll_len>=sizeof dp) return -ENAMETOOLONG;
    char req_cpu_engine[32] = {0};
    pthread_mutex_lock(&g_state_lock);
    snprintf(req_cpu_engine, sizeof(req_cpu_engine), "%s", g_st.cpu_engine[0] ? g_st.cpu_engine : "aotx64");
    pthread_mutex_unlock(&g_state_lock);
    char cpu_pack_dir[W72A_PATH_MAX];
    cpu_pack_dir[0] = '\0';
    int cpu_dn = snprintf(cpu_pack_dir, sizeof(cpu_pack_dir), "%s/compat_packs/cpu", fdir);
    if (cpu_dn <= 0 || (size_t)cpu_dn >= sizeof(cpu_pack_dir)) cpu_pack_dir[0] = '\0';
    w16_cpu_resolved_t cpu_res;
    w16_cpu_resolve_engine(cpu_pack_dir, req_cpu_engine, cpu32, &cpu_res);

    int prc = mkdir_p(dc, 0700);
    if (!prc) prc = prepare_prefix(fdir, wpref, wuser, dpath);
    if (!prc && cpu32) {
        /* Never put CPU32 or its registry entry into the x64 game prefixes. */
        char src[W72A_PATH_MAX], dst[W72A_PATH_MAX];
        if (snprintf(src,sizeof src,"%s/wine/lib/wine/aarch64-windows/aotx_wow64cpu.dll",fdir)>=(int)sizeof src ||
            snprintf(dst,sizeof dst,"%s/drive_c/windows/system32/aotx_wow64cpu.dll",wpref)>=(int)sizeof dst)
            return -ENAMETOOLONG;
        prc=copy_file_atomic(src,dst,4U<<20);
        if (!prc) prc=w10_seed_x86(wpref);
        if (!prc && cpu_res.use_external) {
            char edst[W72A_PATH_MAX];
            if (snprintf(edst, sizeof(edst), "%s/drive_c/windows/system32/%s", wpref, cpu_res.dll_name) >= (int)sizeof(edst) ||
                w16_cpu_copy_verified_atomic(cpu_pack_dir, cpu_res.dll_name, cpu_res.sha256_hex, edst, W16_CPU_MAX_DLL_BYTES) != 0) {
                cpu_res.use_external = false;
                snprintf(cpu_res.engine_id, sizeof(cpu_res.engine_id), "aotx64");
                snprintf(cpu_res.dll_name, sizeof(cpu_res.dll_name), "aotx_wow64cpu.dll");
                snprintf(cpu_res.fallback_reason, sizeof(cpu_res.fallback_reason), "stage_copy_failed");
            }
        }
        /* Compiled wow64.dll reads HKLM\Software\Microsoft\Wow64\x86 default REG_SZ (bare filename). */
        if (!prc) (void)w16_set_wow64_reg_key(wpref, "x86", cpu_res.dll_name);
        /* Wine resolves unixlibs beside the PE tree. Both architectures
         * must share the very same ARM64 modules and their SHM state. */
        if (snprintf(src,sizeof src,"%s/lib/wine/aarch64-unix",wroot)>=(int)sizeof src ||
            snprintf(dst,sizeof dst,"%s/x86/lib/wine/aarch64-unix",wroot)>=(int)sizeof dst) return -ENAMETOOLONG;
        if (!prc) prc=ensure_symlink(src,dst);
        if (snprintf(dst,sizeof dst,"%s/drive_c/windows/syswow64",wpref)>=(int)sizeof dst) return -ENAMETOOLONG;
        if (!prc) prc=mkdir_p(dst,0700);
        const char *dx[]={"d3d8.dll","d3d9.dll","d3d10core.dll","d3d11.dll","dxgi.dll"};
        for (size_t i=0; !prc && i<sizeof dx/sizeof *dx; ++i) {
            if (snprintf(src,sizeof src,"%s/x86/lib/wine/i386-windows/%s",wroot,dx[i])>=(int)sizeof src ||
                snprintf(dst,sizeof dst,"%s/drive_c/windows/syswow64/%s",wpref,dx[i])>=(int)sizeof dst) return -ENAMETOOLONG;
            prc=copy_file_atomic(src,dst,32U<<20);
        }
    } else if (!prc) {
        prc=w11_seed_system(wpref,0);
        if (!prc && cpu_res.use_external) {
            char edst[W72A_PATH_MAX];
            if (snprintf(edst, sizeof(edst), "%s/drive_c/windows/system32/%s", wpref, cpu_res.dll_name) >= (int)sizeof(edst) ||
                w16_cpu_copy_verified_atomic(cpu_pack_dir, cpu_res.dll_name, cpu_res.sha256_hex, edst, W16_CPU_MAX_DLL_BYTES) != 0) {
                cpu_res.use_external = false;
                snprintf(cpu_res.engine_id, sizeof(cpu_res.engine_id), "aotx64");
                snprintf(cpu_res.dll_name, sizeof(cpu_res.dll_name), "aotx64ec.dll");
                snprintf(cpu_res.fallback_reason, sizeof(cpu_res.fallback_reason), "stage_copy_failed");
            }
        }
        /* Keep HKLM\Software\Microsoft\Wow64\amd64 aligned with HODLL64 (bare filename). */
        if (!prc) (void)w16_set_wow64_reg_key(wpref, "amd64", cpu_res.dll_name);
    }
    if (!prc) prc=w11_link_packs(fdir,wpref,cpu32);
    if (prc) return prc;
    if (adreno810 && !strcmp(suffix, "_tld")) {
        int quality=tld_low_prefs(wpref);
        w72a_log(4,"TLD UnityGraphicsQuality=0 (0=verified,1=insert,2=replace) status=%d", quality);
    }
    if (adreno810 && !strcmp(suffix, "_lushfoil"))
        w72a_log(4, "Lushfoil UE profile: Adreno 810 status=%d", lushfoil_profile(wpref));
    char pe_sha[65] = {0}, raot[W72A_PATH_MAX] = {0}, rhwc[W72A_PATH_MAX] = {0}, ckey[65] = {0}, cerr[256] = {0};
    bool chit = false;
    if (is_game && aotx_w72a_sha256_file_hex(exe_path, (size_t)512U << 20, pe_sha) == 0) {
        if (aot_path && *aot_path && access(aot_path, R_OK) == 0) {
            char sc[W72A_PATH_MAX];
            if (snprintf(sc, sizeof(sc), "%s.hwcap", aot_path) < (int)sizeof(sc) &&
                (private_file(sc,fdir,"preset",".aot.hwcap") || private_file(sc,cdir,"aot_cache",".aot.hwcap"))) {
                aotx_hwcap_meta_t m;
                if (aotx_hwcap_meta_load(sc, &m) == 0 && is_lower_hex64(m.cache_key_sha256) &&
                    aotx_w72a_cache_lookup(cdir, m.cache_key_sha256, pe_sha, raot, sizeof(raot), rhwc, sizeof(rhwc), NULL, 0) == 0) {
                    chit = true; snprintf(ckey, sizeof(ckey), "%s", m.cache_key_sha256);
                } else if (aotx_w72a_cache_store(cdir, aot_path, sc, pe_sha, raot, sizeof(raot), rhwc, sizeof(rhwc),
                                                 ckey, sizeof(ckey), cerr, sizeof(cerr)) != 0) {
                    raot[0] = rhwc[0] = '\0';
                }
            } else return -EINVAL;
        } else {
            uint64_t rhw = AOTX_HWCAP_FP | AOTX_HWCAP_ASIMD | (tso_mode == 1 ? (AOTX_HWCAP_LRCPC | AOTX_HWCAP_ILRCPC) : 0ULL);
            aotx_cache_key_params_t kp = { pe_sha, AOTX_W72A_COMPILER_VER, tso_str, "none",
                                           ((mobile && !play) || opts->enable_fast_fp) ? 1u : 0u, opts->pdata_stack_opt ? 1u : 0u, 16384u, rhw, 0ULL };
            if ((aotx_w72a_cache_key_v1(&kp, ckey) == 0 &&
                 aotx_w72a_cache_lookup(cdir, ckey, pe_sha, raot, sizeof(raot), rhwc, sizeof(rhwc), cerr, sizeof(cerr)) == 0) ||
                aot_cache_find_by_pe_sha(cdir, pe_sha, raot, sizeof(raot), rhwc, sizeof(rhwc), ckey, sizeof(ckey), cerr, sizeof(cerr)) == 0) {
                chit = true;
            } else {
                raot[0] = rhwc[0] = '\0';
            }
        }
    }

    if (raot[0] && (!private_file(raot,cdir,"aot_cache",".aot") ||
                    !private_file(rhwc,cdir,"aot_cache",".aot.hwcap"))) return -EACCES;
    if (opts->aspect_mode >= 0 && opts->aspect_mode < AOTX_ASPECT_MODE_COUNT && g_w72b.upscaler)
        (void)aotx_w72b_upscaler_set_aspect(g_w72b.upscaler, (aotx_aspect_mode_t)opts->aspect_mode);
    (void)unlink(tpath);
    char sname[96];
    const bool session_game_fast = (mobile && !play) || opts->enable_fast_fp;
    const int32_t session_eng_kind = classify_cpu_engine_kind(cpu_res.engine_id);
    const int32_t session_backend = detect_render_backend(fdir, cpu32, is_game);
    pthread_mutex_lock(&g_state_lock);
    const bool session_dcache_exec = session_game_fast && g_st.dcache_exec;
    snprintf(g_st.wine_prefix, sizeof(g_st.wine_prefix), "%s", wpref);
    g_st.paused = false; g_st.pause_count = g_st.resume_count = g_st.surface_resize_count = 0;
    if ((render_width <= 0 || render_height <= 0) && g_w72b.render_preset > AOTX_RENDER_NATIVE)
        aotx_w72b_upscaler_preset_dims((aotx_render_preset_t)g_w72b.render_preset, &render_width, &render_height);
    if (g_w72b.ready) { aotx_w72b_metrics_reset(&g_w72b.metrics); g_w72b.ipc_selftest_ok = false; }
    g_st.session_seq++; g_st.stop_requested = false; g_st.session_active = g_st.running = true;
    g_st.exit_code = -1; g_st.child_pid = -1; g_st.render_width = render_width; g_st.render_height = render_height;
    g_st.launch_mode = opts->launch_mode; g_st.tso_mode = tso_mode; g_st.fps_limit = opts->fps_limit;
    g_st.active_game_fast = session_game_fast; g_st.active_cpu_engine_kind = session_eng_kind; g_st.render_backend = session_backend;
    g_st.enable_pgo = opts->enable_pgo; g_st.enable_fast_fp = opts->enable_fast_fp;
    g_st.pdata_stack_opt = opts->pdata_stack_opt;
    g_st.enable_pin_topology = opts->enable_pin_topology; g_st.enable_adpf = opts->enable_adpf;
    g_st.stderr_tail_head = g_st.stderr_tail_count = 0;
    g_st.presenter_pin_active = g_st.presenter_adpf_active = false; g_st.presenter_adpf_reports = 0;
    g_st.frames_presented = g_st.last_frame_ts_ns = 0;
    g_st.ahb_staged_frames = g_st.ahb_frames = 0;
    g_st.last_cpu_frame_ms = -1.0f;
    g_st.frame_width = g_st.frame_height = g_st.frame_resize_count = g_st.frame_ms_count = g_st.frame_ms_head = 0;
    g_st.probe_seen = g_st.probe_resize_buffers_ok = g_st.wine_telem_valid = g_st.wine_maps_scan_ok = false;
    g_st.probe_resize_count = g_st.probe_measured_frames = g_st.wine_aotx_wx_count = g_st.wine_total_wx_count = 0;
    g_st.wine_aot_hits = g_st.wine_stage1_steps = g_st.wine_stage1_fallbacks = g_st.wine_btcpu_sim_calls = 0;
    g_st.wine_jit_hits = g_st.wine_jit_blocks_compiled = 0;
    g_st.wine_dcache_hits = g_st.wine_dcache_load_hits = g_st.wine_ec_exit_calls = 0;
    g_st.wine_jit_has_prev_segv = -1;
    g_st.wine_adpf_active = g_st.wine_pin_enabled = false; g_st.wine_adpf_reports = g_st.wine_pinned_threads = 0;
    g_st.probe_p50_ms = g_st.probe_p99_ms = g_st.probe_avg_ms = g_st.wine_maxrss_mb = 0.0;
    g_st.cache_hit = chit; snprintf(g_st.cache_key, sizeof(g_st.cache_key), "%s", ckey);
    snprintf(g_st.last_error, sizeof(g_st.last_error), "%s", cerr);

    int ipc_rc = setup_surface_ipc_locked();
    if (ipc_rc != 0) {
        cleanup_surface_ipc_locked();
        g_st.running = g_st.session_active = false;
        snprintf(g_st.last_error, sizeof(g_st.last_error), "ipc failed (%d)", ipc_rc);
        pthread_mutex_unlock(&g_state_lock); return ipc_rc;
    }
    aotx_input_config_t cfg = g_w72b.input.cfg;
    aotx_w72b_input_reset(&g_w72b.input); g_w72b.input.cfg = cfg;
    aotx_w72b_input_set_bounds(&g_w72b.input, g_st.surface_width, g_st.surface_height);
    snprintf(sname, sizeof(sname), "%s", g_st.surf_sock_name);
    w72b_sync_input_shm_locked();
    if (pthread_create(&g_st.presenter_thread, NULL, presenter_thread_main, NULL) != 0) {
        cleanup_surface_ipc_locked(); g_st.running = g_st.session_active = false;
        pthread_mutex_unlock(&g_state_lock); return -EAGAIN;
    }
    g_st.presenter_started = true;
    pthread_mutex_unlock(&g_state_lock);

    int op[2] = {-1,-1}, ep[2] = {-1,-1};
    if (pipe2(op, O_CLOEXEC) != 0 || pipe2(ep, O_CLOEXEC) != 0) {
        int saved = errno;
        if (op[0] >= 0) { close(op[0]); close(op[1]); }
        if (ep[0] >= 0) { close(ep[0]); close(ep[1]); }
        stop_session_locked(); return -saved;
    }
    char wlink[W72A_PATH_MAX], wdir[W72A_PATH_MAX], bso[W72A_PATH_MAX], hso[W72A_PATH_MAX], ws[W72A_PATH_MAX];
    char ldl[W72A_PATH_MAX*2], td[W72A_PATH_MAX], xd[W72A_PATH_MAX], hm[W72A_PATH_MAX], dcd[W72A_PATH_MAX];
    char mspec[W72A_PATH_MAX + 256] = {0};
    snprintf(wlink, sizeof(wlink), "%s/lib/wine/aarch64-unix/wine", wroot);
    snprintf(wdir,  sizeof(wdir),  "%s/libwine_bin.so", ndir);
    snprintf(bso,   sizeof(bso),   "%s/libaotx_surface_bridge.so", ndir);
    snprintf(hso,   sizeof(hso),   "%s/libaotx_hodll64.so", ndir);
    snprintf(ws,    sizeof(ws),    "%s/bin/wineserver", wroot);
    snprintf(ldl,   sizeof(ldl),   "%s/lib/wine/aarch64-unix:%s/lib:%s", wroot, wroot, ndir);
    snprintf(td,    sizeof(td),    "%s/tmp", cdir);
    snprintf(xd,    sizeof(xd),    "%s/xdg", cdir);
    snprintf(hm,    sizeof(hm),    "%s/home", fdir);
    snprintf(dcd,   sizeof(dcd),   "%s/dcache", fdir);
    (void)mkdir_p(dcd, 0700);
    if (raot[0]) snprintf(mspec, sizeof(mspec), "%s=%s", bn, raot);
    char desk_arg[64] = {0};
    if (!is_game || (!mspec[0] && !direct && !cpu32)) {
        int dw = render_width > 0 ? render_width : 1280, dh = render_height > 0 ? render_height : 720;
        snprintf(desk_arg, sizeof(desk_arg), "/desktop=aotx,%dx%d", dw, dh);
    }
    struct { char k[65]; char v[1025]; } *uenv = NULL; int uenv_n = 0;
    if (opts->env_kv && opts->env_kv[0]) {
        uenv = w10_calloc(32u, sizeof(*uenv));
        if (uenv) {
            const char *p = opts->env_kv;
            while (*p && uenv_n < 32) {
                const char *nl = strchr(p, '\n'); size_t l = nl ? (size_t)(nl - p) : strlen(p);
                if (l > 0u && l <= 1100u) {
                    char lb[1101]; memcpy(lb, p, l); lb[l] = '\0';
                    if (aotx_w72c_validate_env_line(lb, uenv[uenv_n].k, sizeof(uenv[0].k), uenv[uenv_n].v, sizeof(uenv[0].v)) == 0)
                        ++uenv_n;
                }
                if (!nl) break;
                p = nl + 1;
            }
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno; free(uenv); close(op[0]); close(op[1]); close(ep[0]); close(ep[1]);
        stop_session_locked(); return -e;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int dn = open("/dev/null", O_RDONLY); if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
        dup2(op[1], 1); dup2(ep[1], 2);
        close(op[0]); close(op[1]); close(ep[0]); close(ep[1]);
        const char *gpu_cap = NULL, *dll = NULL;
        for (int i = 0; i < uenv_n; ++i) {
            const char *k = uenv[i].k, *v = uenv[i].v;
            if (!strcmp(k, "W13_GPU")) {
                gpu_cap = v;
            } else if (!strcmp(k, "W13_DLL")) {
                dll = v;
            } else setenv(k, v, 1);
        }
        setenv("WINEPREFIX", wpref, 1); setenv("HOME", hm, 1); setenv("TMPDIR", td, 1);
        setenv("USER", "xuser", 1); setenv("USERNAME", "xuser", 1); setenv("LOGNAME", "xuser", 1);
        setenv("XDG_RUNTIME_DIR", td, 1); setenv("XDG_CACHE_HOME", xd, 1);
        setenv("WINESERVER", ws, 1); setenv("WINELOADER", wlink, 1); setenv("WINEDLLPATH", dp, 1);
        setenv("LD_LIBRARY_PATH", ldl, 1);
        if (shared) {
            if (access(bso, R_OK) || setenv("AOTX_PRIVATE_FILES", fdir, 1) ||
                setenv("AOTX_PRIVATE_CACHE", cdir, 1) || setenv("LD_PRELOAD", bso, 1)) _exit(126);
        }
        if (access(bso, R_OK) == 0) { setenv("LD_PRELOAD", bso, 1); setenv("AOTX_SURFACE_BRIDGE_PATH", bso, 1); }
        setenv("AOTX_WINE_ROOT", wroot, 1); setenv("AOTX_NATIVE_LIB_DIR", ndir, 1);
        setenv("AOTX_SURFACE_SOCK", sname, 1);
        setenv("AOTX_VA_TRACE", "1", 1);
        /* Compiled proton-11.0-3 ntdll.dll reads HODLL64 (bare filename in system32).
         * External CPU engine never disables Zero-Copy AHB, AAudio, XInput, or DXVK_CONFIG. */
        setenv("HODLL64", (!cpu32 && cpu_res.use_external) ? cpu_res.dll_name : "aotx64ec.dll", 1);
        if (direct || cpu32 || cpu_res.use_external) unsetenv("AOTX_HODLL64");
        else setenv("AOTX_HODLL64", hso, 1);
        setenv("AOTX_W62_TELEMETRY_PATH", tpath, 1);
        setenv("AOTX_PIN_TOPOLOGY", opts->enable_pin_topology ? "1" : "0", 1);
        setenv("AOTX_ENABLE_ADPF", opts->enable_adpf ? "1" : "0", 1);
        setenv("AOTX_TSO_MODE", tso_str, 1);
        const bool game = session_game_fast;
        setenv("AOTX_ADPF_TARGET_NS", (mobile || play) && !game ? "33333333" : "16666667",1);
        setenv("AOTX_AHB", (mobile || play) ? "1" : "0", 1);
        /* Retain short worker slices outside the measured Unity profile. */
        setenv("AOTX_GAME_WORKER_REFILL", game && !strcmp(suffix,"_tld") ? "1" : "0",1);
        setenv("AOTX_GAME_FAST", game ? "1" : "0", 1);
        setenv("AOTX_FAST_FP", game ? "1" : "0", 1);
        setenv("AOTX_DISK_CACHE_DIR", dcd, 1);
        setenv("AOTX_DCACHE_EXEC", (game && session_dcache_exec) ? "1" : "0", 1);
        setenv("AOTX_PDATA_STACK_OPT", opts->pdata_stack_opt ? "1" : "0", 1);
        setenv("AOTX_ENABLE_PGO", opts->enable_pgo ? "1" : "0", 1);
        /* Only shipped PE modules live on WINEDLLPATH. Never prefer a game's
         * own XInput, audio or graphics shim. Wine expands names, not globs. */
        static const char builtin_dlls[] =
               "xinput1_3,xinput1_4,xinput9_1_0,winepulse.drv,d3d8,d3d9,d3d10core,d3d11,dxgi=b;"
               "vcruntime140,vcruntime140_1,msvcp140,msvcp140_1,msvcp140_2,concrt140,"
               "msvcr100,msvcr110,msvcr120,msvcp100,msvcp110,msvcp120,"
               "d3dcompiler_39,d3dcompiler_42,d3dcompiler_43,d3dcompiler_46,d3dcompiler_47,"
               "d3dx9_36,d3dx9_37,d3dx9_38,d3dx9_39,d3dx9_40,d3dx9_41,d3dx9_42,d3dx9_43,"
               "d3dx10_43,d3dx11_43,xaudio2_7,xaudio2_8,xaudio2_9,xactengine3_7,"
               "physxloader,physxcore,physxcooking,physxdevice,physxextensions=n,b;mscoree,mshtml=";
        char overrides[sizeof(builtin_dlls) + 130];
        snprintf(overrides, sizeof(overrides), "%s%s%s", builtin_dlls, dll ? ";" : "", dll ? dll : "");
        setenv("WINEDLLOVERRIDES", overrides, 1);
        setenv("DXVK_STATE_CACHE_PATH", dc, 1); setenv("DXVK_LOG_PATH", dc, 1);
        setenv("DXVK_LOG_LEVEL", "info", 1);
        const char *wdbg = "fixme-all";
        if (cpu32) {
            setenv("AOTX_WOW64_VULKAN", "1", 1);
            wdbg = exe_path && strstr(exe_path,"/mafia2.exe")
                ? "-all,err+all,+msgbox,+win,+d3d9,+loaddll,warn+module"
                : "-all,err+all,+loaddll,+module";
        }
        else if (direct) wdbg = "+loaddll,err+all";
        if (is_game && exe_path && strstr(exe_path,"/preset/compat_probe_")) wdbg = "-all,err+all,+loaddll,warn+module";
        setenv("WINEDEBUG", wdbg, 1);
        if (direct || cpu32) {
            setenv("DXVK_SHADER_CACHE_PATH", dc, 1);
            char config[384];
            // DXVK clamps reported memory, it does not allocate or guarantee this amount.
            snprintf(config, sizeof(config), "dxgi.maxDeviceMemory = %s; dxgi.maxSharedMemory = 2048; dxvk.numCompilerThreads = 3%s",
                     gpu_cap ? gpu_cap : "2048", gpu_cap ? "; dxgi.customVendorId = 1002; dxgi.customDeviceId = 67df; "
                     "d3d9.customVendorId = 1002; d3d9.customDeviceId = 67df" : "");
            setenv("DXVK_CONFIG", config, 1);
            dprintf(2, "W82 exec=%s cwd=%s args=%s WINEDEBUG=%s cache=%s WINEPREFIX=%s DXVK_LOG_LEVEL=%s\n", exe_path,
                    opts->cwd ? opts->cwd : "auto", args ? args : "", getenv("WINEDEBUG"), dc, wpref, getenv("DXVK_LOG_LEVEL"));
        }
        if (opts->fps_limit > 0) { char fb[16]; snprintf(fb, sizeof(fb), "%d", opts->fps_limit); setenv("DXVK_FRAME_RATE", fb, 1); }
        else unsetenv("DXVK_FRAME_RATE");
        if (opts->launch_mode == AOTX_LAUNCH_MODE_EXPLORER) setenv("AOTX_BRIDGE_EAGER_PROC", "explorer.exe", 1);
        else if (opts->launch_mode == AOTX_LAUNCH_MODE_WINECFG) setenv("AOTX_BRIDGE_EAGER_PROC", "winecfg.exe", 1);
        else if (opts->launch_mode == AOTX_LAUNCH_MODE_TASKMGR) setenv("AOTX_BRIDGE_EAGER_PROC", "taskmgr.exe", 1);
        else setenv("AOTX_BRIDGE_EAGER_PROC", bn, 1);
        unsetenv("XDG_DATA_DIRS");
        if (mspec[0]) {
            setenv("AOTX_MODULE_AOT_MAP", mspec, 1); setenv("AOTX_AOT_PATH", raot, 1);
            if (rhwc[0]) setenv("AOTX_HWCAP_META_PATH", rhwc, 1); else unsetenv("AOTX_HWCAP_META_PATH");
        } else { unsetenv("AOTX_MODULE_AOT_MAP"); unsetenv("AOTX_AOT_PATH"); unsetenv("AOTX_HWCAP_META_PATH"); }
        if (render_width > 0 && render_height > 0) {
            char nb[32];
            snprintf(nb, sizeof(nb), "%d", render_width);  setenv("AOTX_RENDER_WIDTH", nb, 1);
            snprintf(nb, sizeof(nb), "%d", render_height); setenv("AOTX_RENDER_HEIGHT", nb, 1);
        }
        w72a_apply_os_wine_boost();
        dprintf(2, "W16_CPU_ENGINE req=%s resolved=%s dll=%s ext=%d arch=%s ahb=%s fallback=%s\n",
                req_cpu_engine, cpu_res.engine_id, cpu_res.dll_name, cpu_res.use_external ? 1 : 0,
                cpu_res.arch, (mobile || play) ? "1" : "0",
                cpu_res.fallback_reason[0] ? cpu_res.fallback_reason : "none");
        if (opts->cwd && opts->cwd[0]) { if (chdir(opts->cwd)) _exit(126); }
        else if (is_game) {
            char wd_buf[W72A_PATH_MAX]; snprintf(wd_buf, sizeof(wd_buf), "%s", exe_path);
            char *sl = strrchr(wd_buf, '/'); if (sl && sl > wd_buf) { *sl = '\0'; if (chdir(wd_buf)) _exit(126); }
        } else { (void)chdir(dpath[0] ? dpath : fdir); }
        /* A detached nulldrv desktop has no drawable parent region for WM_PAINT.
         * Let Explorer own the desktop, but keep the SHM socket for the actual
         * utility/installer. AOT games retain the original direct exec path. */
        char *av1[40] = {0}, *av2[40] = {0}; int ac = 0;
        av1[ac] = wlink; av2[ac] = wdir; ac++;
        if (desk_arg[0]) {
            av1[ac] = av2[ac] = "explorer.exe"; ac++;
            av1[ac] = av2[ac] = desk_arg; ac++;
            if (is_game) {
                av1[ac] = av2[ac] = "start.exe"; ac++;
                av1[ac] = av2[ac] = "/unix"; ac++;
            }
        }
        if (is_game) {
            av1[ac] = av2[ac] = (char *)exe_path; ac++;
            for (int i = 0; i < uargc; ++i) { av1[ac] = av2[ac] = uargs[i]; ac++; }
        } else if (opts->launch_mode != AOTX_LAUNCH_MODE_EXPLORER) {
            av1[ac] = av2[ac] = opts->launch_mode == AOTX_LAUNCH_MODE_WINECFG ? "winecfg.exe" : "taskmgr.exe";
            ac++;
        }
        av1[ac] = av2[ac] = NULL;
        execv(wlink, av1); dprintf(2, "execv(%s) failed errno=%d\n", wlink, errno);
        execv(wdir, av2);  dprintf(2, "execv(%s) failed errno=%d\n", wdir, errno);
        _exit(127);
    }
    free(uenv);
    (void)setpgid(pid, pid);
    close(op[1]); close(ep[1]);

    pthread_mutex_lock(&g_state_lock);
    g_st.child_pid = pid; g_st.stdout_fd = op[0]; g_st.stderr_fd = ep[0];
    if (pthread_create(&g_st.monitor_thread, NULL, monitor_thread_main, NULL) != 0) {
        close(g_st.stdout_fd); close(g_st.stderr_fd); g_st.stdout_fd = g_st.stderr_fd = -1; g_st.running = false;
        pthread_mutex_unlock(&g_state_lock);
        (void)kill(-pid, SIGKILL); (void)kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0)<0 && errno==EINTR) {}
        run_wineserver_kill(wroot, wpref, cdir, ndir);
        stop_session_locked(); return -EAGAIN;
    }
    g_st.monitor_started = true;
    pthread_mutex_unlock(&g_state_lock);
    if (g_w72b.ready) {
        pthread_mutex_lock(&g_audio_prod_lock);
        if (opts->audio_buf_mult > 0) (void)aotx_w72b_audio_set_options(&g_w72b.audio, opts->audio_safe, opts->audio_buf_mult);
        g_w72b.audio.pcm = &((aotx_surface_channels_t *)g_st.shm_ptr)->pcm;
        int arc = aotx_w72b_audio_start(&g_w72b.audio, 48000, 2, AOTX_AUDIO_FMT_F32, false);
        if (arc) { pthread_mutex_unlock(&g_audio_prod_lock); stop_session_locked(); return arc; }
        pthread_mutex_unlock(&g_audio_prod_lock);
    }
    w72a_log(4, "Started Wine pid=%d mode=%d target=%s cache_hit=%d", (int)pid, opts->launch_mode, bn, chit ? 1 : 0);
    return 0;
}

static void stop_session_locked(void) {
    pthread_mutex_lock(&g_state_lock);
    g_st.stop_requested = true; wake_presenter_locked();
    bool jp = g_st.presenter_started, jm = g_st.monitor_started;
    g_st.presenter_started = g_st.monitor_started = false;
    pthread_t tp = g_st.presenter_thread, tm = g_st.monitor_thread;
    pthread_mutex_unlock(&g_state_lock);
    if (jm) (void)pthread_join(tm, NULL);
    if (jp) (void)pthread_join(tp, NULL);
    if (g_w72b.ready) {
        pthread_mutex_lock(&g_audio_prod_lock);
        aotx_w72b_audio_stop(&g_w72b.audio);
        if (g_w72b.audio.pcm) w72a_log(4,"W9 AAudio CLOSED");
        g_w72b.audio.pcm = NULL;
        pthread_mutex_unlock(&g_audio_prod_lock);
    }

    pthread_mutex_lock(&g_state_lock);
    cleanup_surface_ipc_locked();
    if (g_st.stdout_fd >= 0) { close(g_st.stdout_fd); g_st.stdout_fd = -1; }
    if (g_st.stderr_fd >= 0) { close(g_st.stderr_fd); g_st.stderr_fd = -1; }
    g_st.running = g_st.session_active = false; g_st.child_pid = -1;
    pthread_mutex_unlock(&g_state_lock);
    pthread_mutex_lock(&g_present_lock);
    g_st.have_frame = g_st.staged_frame = false;
    w10_release(g_st.last_frame_rgba,g_st.last_frame_cap); g_st.last_frame_rgba = NULL;
    g_st.last_frame_cap = 0; g_st.last_frame_w = g_st.last_frame_h = g_st.last_frame_stride = 0;
    pthread_mutex_unlock(&g_present_lock);
}

int aotx_w82_mount_games(const char *app_games, bool manager) {
    char internal[W72A_PATH_MAX], link_path[W72A_PATH_MAX];
    const char *external = readable_dir(app_games) ? app_games : "";
    if (strlen(external) >= W72A_PATH_MAX) return -ENAMETOOLONG;
    pthread_mutex_lock(&session_lock);
    pthread_mutex_lock(&g_state_lock);
    int rc = -EINVAL;
    if (!g_st.env_ready) goto out;
    if (snprintf(internal, sizeof(internal), "%s/games", g_st.files_dir) >= (int)sizeof(internal) ||
        snprintf(link_path, sizeof(link_path), "%s/dosdevices/d:", g_st.wine_prefix) >= (int)sizeof(link_path)) {
        rc = -ENAMETOOLONG; goto out;
    }
    const char *root = manager && readable_dir(AOTX_SHARED_GAMES) ? AOTX_SHARED_GAMES : internal;
    if (!readable_dir(root)) { rc = -EACCES; goto out; }
    if (g_st.running && strcmp(root, g_st.drive_d_path)) { rc = -EBUSY; goto out; }
    rc = ensure_symlink(root, link_path);
    if (!rc) {
        g_st.drive_d_mounted = true;
        snprintf(g_st.drive_d_path, sizeof(g_st.drive_d_path), "%s", root);
        snprintf(g_st.ext_games_dir, sizeof(g_st.ext_games_dir), "%s", external);
    }
out:
    pthread_mutex_unlock(&g_state_lock);
    pthread_mutex_unlock(&session_lock);
    return rc;
}
int aotx_w72c_start_session_ex(const aotx_w72c_session_opts_t *opts) {
    pthread_mutex_lock(&session_lock);
    int rc = start_session_ex_locked(opts);
    pthread_mutex_unlock(&session_lock);
    return rc;
}
int aotx_w72a_start_session(const char *exe, const char *aot, bool pgo, bool lr, bool fp,
                            bool pin, bool adpf, int w, int h) {
    aotx_w72c_session_opts_t o = {
        .launch_mode = AOTX_LAUNCH_MODE_GAME, .exe_path = exe, .aot_path = aot,
        .enable_pgo = pgo, .tso_mode = lr ? 1 : 0, .enable_fast_fp = fp,
        .enable_pin_topology = pin, .enable_adpf = adpf, .render_width = w, .render_height = h,
        .aspect_mode = -1, .audio_buf_mult = 0
    };
    return aotx_w72c_start_session_ex(&o);
}
int aotx_w72c_set_aspect_mode(int aspect_mode) {
    w72b_ensure_init(); if (!g_w72b.upscaler) return -ENOMEM;
    int rc = aotx_w72b_upscaler_set_aspect(g_w72b.upscaler, (aotx_aspect_mode_t)aspect_mode);
    if (rc == 0) {
        pthread_mutex_lock(&g_state_lock);
        g_st.needs_represent = g_st.have_frame;
        bool hp = g_st.presenter_started; if (hp) wake_presenter_locked();
        pthread_mutex_unlock(&g_state_lock);
        if (!hp) (void)represent_last_frame_now();
    }
    return rc;
}
int aotx_w72c_set_audio_config(bool safe_mode, int32_t buf_mult) {
    w72b_ensure_init();
    pthread_mutex_lock(&g_audio_prod_lock);
    int rc = aotx_w72b_audio_set_options(&g_w72b.audio, safe_mode, buf_mult);
    pthread_mutex_unlock(&g_audio_prod_lock);
    return rc;
}
int aotx_w72c_get_stderr_tail(char *out, size_t out_cap, int max_lines) {
    if (!out || !out_cap) return -EINVAL;
    out[0] = '\0';
    uint32_t lim = (max_lines <= 0 || max_lines > 32) ? 32u : (uint32_t)max_lines;
    pthread_mutex_lock(&g_state_lock);
    uint32_t cnt = g_st.stderr_tail_count, head = g_st.stderr_tail_head;
    uint32_t take = cnt < lim ? cnt : lim, start = head - take;
    size_t pos = 0;
    for (uint32_t i = 0; i < take && pos + 1u < out_cap; ++i) {
        int w = snprintf(out + pos, out_cap - pos, "%s%s", i ? "\n" : "", g_st.stderr_tail[(start + i) % 32u]);
        if (w <= 0) break;
        pos += ((size_t)w < out_cap - pos) ? (size_t)w : (out_cap - pos - 1u);
    }
    pthread_mutex_unlock(&g_state_lock);
    return (int)pos;
}
void aotx_w72a_stop_session(void) {
    pthread_mutex_lock(&session_lock);
    stop_session_locked();
    pthread_mutex_unlock(&session_lock);
}

static void release_anw(void *w) { if (w && !g_test_present_cb && g_anw.release) g_anw.release(w); }

static int bind_upscaler_with_fallback_locked(void *win, int32_t w, int32_t h, const char *vklib,
                                              bool using_turnip, bool *reinit_ok_out) {
    if (reinit_ok_out) *reinit_ok_out = false;
    if (!g_w72b.upscaler || !win) return -EINVAL;
    int vrc = g_test_upscaler_bind_cb ? g_test_upscaler_bind_cb(g_w72b.upscaler, win, w, h, vklib)
                                      : aotx_w72b_upscaler_set_window(g_w72b.upscaler, win, w, h, vklib);
    if (vrc != 0 && using_turnip) {
        aotx_w72b_upscaler_detach_window(g_w72b.upscaler);
        vrc = g_test_upscaler_bind_cb ? g_test_upscaler_bind_cb(g_w72b.upscaler, win, w, h, "libvulkan.so")
                                      : aotx_w72b_upscaler_set_window(g_w72b.upscaler, win, w, h, "libvulkan.so");
        if (vrc == 0 && reinit_ok_out) *reinit_ok_out = true;
    }
    return vrc;
}

static void attach_window_locked_swap(void *win, int32_t w, int32_t h) {
    char vklib[512]; bool using_turnip = false;
    pthread_mutex_lock(&g_state_lock);
    snprintf(vklib, sizeof(vklib), "%s", g_w72b.drv.selected_lib_path[0] ? g_w72b.drv.selected_lib_path : "libvulkan.so");
    using_turnip = g_w72b.drv.using_turnip && strcmp(vklib, "libvulkan.so") != 0;
    pthread_mutex_unlock(&g_state_lock);
    int vrc = 0; bool reinit_ok = false;
    pthread_mutex_lock(&g_present_lock);
    snapshot_locked();
    void *old = g_st.window;
    int hz = atomic_load(&game_hz);
    if (win && !g_test_present_cb && set_frame_rate)
        w72a_log(4,"Surface rate=%d compatibility=default rc=%d",hz ? hz : 60,set_frame_rate(win,hz ? (float)hz : 60.0f,0));
    if ((!g_test_present_cb || g_test_upscaler_bind_cb) && g_w72b.upscaler) {
        if (old && old != win) aotx_w72b_upscaler_detach_window(g_w72b.upscaler);
        g_st.window = win;
        aotx_w72b_game_present(g_w72b.upscaler, hz != 0);
        vrc = bind_upscaler_with_fallback_locked(win, w, h, vklib, using_turnip, &reinit_ok);
        if (hz && !vrc) w72a_log(4,"TSO17 Present: %s",aotx_w72b_present_info(g_w72b.upscaler));
    } else g_st.window = win;
    pthread_mutex_unlock(&g_present_lock);
    if (old) release_anw(old);
    pthread_mutex_lock(&g_state_lock);
    if (using_turnip && (reinit_ok || vrc != 0)) {
        g_w72b.drv.using_turnip = false; g_w72b.drv.fallback_triggered = true;
        snprintf(g_w72b.drv.active_driver, sizeof(g_w72b.drv.active_driver), "system");
        snprintf(g_w72b.drv.selected_lib_path, sizeof(g_w72b.drv.selected_lib_path), "libvulkan.so");
        snprintf(g_w72b.drv.fallback_reason, sizeof(g_w72b.drv.fallback_reason),
                 reinit_ok ? "turnip window init failed; reinitialized system vulkan" : "turnip+system window init failed");
        if (reinit_ok) g_w72b.driver_window_reinit_ok = true;
    }
    aotx_w72b_input_set_bounds(&g_w72b.input, w, h);
    pthread_mutex_unlock(&g_state_lock);
}

int aotx_w72a_set_surface_handle(void *win, int width, int height) {
    if (!win) return -EINVAL;
    w72b_ensure_init();
    int32_t w = width, h = height;
    if (!g_test_present_cb) {
        if (w <= 0 && g_anw.get_width) w = g_anw.get_width(win);
        if (h <= 0 && g_anw.get_height) h = g_anw.get_height(win);
    }
    attach_window_locked_swap(win, w, h);
    pthread_mutex_lock(&g_state_lock);
    g_st.surface_width = w; g_st.surface_height = h;
    g_st.needs_represent = (win != NULL && g_st.have_frame);
    bool hp = g_st.presenter_started; if (hp) wake_presenter_locked();
    pthread_mutex_unlock(&g_state_lock);
    if (!hp && win) (void)represent_last_frame_now();
    return 0;
}

int aotx_w72a_surface_changed_handle(void *win, int width, int height) {
    if (!win) return -EINVAL;
    w72b_ensure_init();
    int32_t w = width, h = height;
    if (!g_test_present_cb) {
        if (w <= 0 && g_anw.get_width) w = g_anw.get_width(win);
        if (h <= 0 && g_anw.get_height) h = g_anw.get_height(win);
    }
    attach_window_locked_swap(win, w, h);
    pthread_mutex_lock(&g_state_lock);
    if (g_st.surface_width > 0 && g_st.surface_height > 0 && w > 0 && h > 0 &&
        (w != g_st.surface_width || h != g_st.surface_height)) g_st.surface_resize_count++;
    if (w > 0) g_st.surface_width = w;
    if (h > 0) g_st.surface_height = h;
    g_st.needs_represent = g_st.have_frame;
    bool hp = g_st.presenter_started; if (hp) wake_presenter_locked();
    pthread_mutex_unlock(&g_state_lock);
    if (!hp) (void)represent_last_frame_now();
    return 0;
}

void aotx_w72a_surface_destroyed(void) {
    pthread_mutex_lock(&g_present_lock);
    snapshot_locked();
    void *old = g_st.window; g_st.window = NULL;
    if (g_w72b.upscaler) aotx_w72b_upscaler_detach_window(g_w72b.upscaler);
    pthread_mutex_unlock(&g_present_lock);
    if (old) release_anw(old);
    pthread_mutex_lock(&g_state_lock);
    if (g_w72b.ready) { aotx_w72b_input_release_all(&g_w72b.input); w72b_sync_input_shm_locked(); }
    g_st.needs_represent = false; wake_presenter_locked(); pthread_mutex_unlock(&g_state_lock);
}
void aotx_w72a_on_pause(void) {
    if (g_w72b.ready) (void)aotx_w72b_audio_pause(&g_w72b.audio);
    pthread_mutex_lock(&g_state_lock);
    if (g_w72b.ready) { aotx_w72b_input_release_all(&g_w72b.input); w72b_sync_input_shm_locked(); }
    g_st.paused = true; g_st.pause_count++; wake_presenter_locked(); pthread_mutex_unlock(&g_state_lock);
}
void aotx_w72a_on_resume(void) {
    if (g_w72b.ready) (void)aotx_w72b_audio_resume(&g_w72b.audio);
    pthread_mutex_lock(&g_state_lock);
    g_st.paused = false; g_st.resume_count++; g_st.needs_represent = g_st.have_frame;
    bool hp = g_st.presenter_started; if (hp) wake_presenter_locked();
    pthread_mutex_unlock(&g_state_lock);
    if (!hp) (void)represent_last_frame_now();
}

/* ---- W7-2b Subsystem Public C Bridge ---- */
int aotx_w72b_set_upscaler_config(int mode, float sharpness, int render_preset) {
    w72b_ensure_init(); if (!g_w72b.upscaler) return -ENOMEM;
    int rc = aotx_w72b_upscaler_set_config(g_w72b.upscaler, (aotx_upscale_mode_t)mode, sharpness, (aotx_render_preset_t)render_preset);
    if (rc == 0) {
        int32_t pw = 0, ph = 0; aotx_w72b_upscaler_preset_dims((aotx_render_preset_t)render_preset, &pw, &ph);
        pthread_mutex_lock(&g_state_lock);
        g_w72b.render_preset = render_preset; g_st.render_width = pw; g_st.render_height = ph;
        g_st.needs_represent = g_st.have_frame;
        bool hp = g_st.presenter_started; if (hp) wake_presenter_locked();
        pthread_mutex_unlock(&g_state_lock);
        if (!hp) (void)represent_last_frame_now();
    }
    return rc;
}
int aotx_w72b_configure_vulkan_driver(int policy, const char *custom_path) {
    w72b_ensure_init(); char fdir[W72A_PATH_MAX];
    pthread_mutex_lock(&g_state_lock); snprintf(fdir, sizeof(fdir), "%s", g_st.files_dir); pthread_mutex_unlock(&g_state_lock);
    aotx_vk_driver_info_t di; int rc = aotx_w72b_driver_select(fdir[0] ? fdir : NULL, (aotx_vk_driver_policy_t)policy, custom_path, &di);
    if (rc == 0) { pthread_mutex_lock(&g_state_lock); g_w72b.drv = di; g_w72b.drv_probed = true; pthread_mutex_unlock(&g_state_lock); }
    return rc;
}
int aotx_w72b_run_driver_fallback_selftest(const char *files_dir) {
    w72b_ensure_init(); char fdir[W72A_PATH_MAX]; int32_t sw = 0, sh = 0;
    pthread_mutex_lock(&g_state_lock);
    if (files_dir && *files_dir) snprintf(fdir, sizeof(fdir), "%s", files_dir);
    else snprintf(fdir, sizeof(fdir), "%s", g_st.files_dir);
    sw = g_st.surface_width; sh = g_st.surface_height;
    pthread_mutex_unlock(&g_state_lock);
    aotx_vk_driver_info_t di; int rc = aotx_w72b_driver_fallback_selftest(fdir, &di);
    bool reinit_ok = false, had_win = false;
    char bad_win[W72A_PATH_MAX];
    if (rc == 0 && snprintf(bad_win, sizeof(bad_win), "%s/drivers/bad_turnip_win.so", fdir) < (int)sizeof(bad_win)) {
        pthread_mutex_lock(&g_present_lock);
        if (g_st.window && (!g_test_present_cb || g_test_upscaler_bind_cb) && g_w72b.upscaler) {
            snapshot_locked();
            had_win = true;
            if (bind_upscaler_with_fallback_locked(g_st.window, sw, sh, bad_win, true, &reinit_ok) != 0) rc = -EIO;
        }
        pthread_mutex_unlock(&g_present_lock);
    }
    pthread_mutex_lock(&g_state_lock);
    g_w72b.driver_fallback_ok = (rc == 0);
    if (reinit_ok) g_w72b.driver_window_reinit_ok = true;
    if (rc == 0) { g_w72b.drv = di; g_w72b.drv_probed = true; }
    bool hp = g_st.presenter_started;
    if (reinit_ok) { g_st.needs_represent = g_st.have_frame; if (hp) wake_presenter_locked(); }
    pthread_mutex_unlock(&g_state_lock);
    if (had_win && reinit_ok && !hp) (void)represent_last_frame_now();
    return rc;
}
int aotx_w72b_audio_selftest(void) {
    w72b_ensure_init(); aotx_audio_status_t st; memset(&st, 0, sizeof(st));
    pthread_mutex_lock(&g_audio_prod_lock); aotx_w72b_audio_stop(&g_w72b.audio);
    aotx_w72b_audio_t tmp; int rc = aotx_w72b_audio_init(&tmp);
    if (rc == 0) { rc = aotx_w72b_audio_live_selftest(&tmp, &st); aotx_w72b_audio_destroy(&tmp); }
    pthread_mutex_lock(&g_state_lock); bool running = g_st.running, paused = g_st.paused;
    g_w72b.audio_selftest_ok = (rc == 0 && st.live_ok); g_w72b.audio_live_snap = st; pthread_mutex_unlock(&g_state_lock);
    if (running && aotx_w72b_audio_start(&g_w72b.audio, 48000, 2, AOTX_AUDIO_FMT_F32, false) == 0) {
        if (paused) (void)aotx_w72b_audio_pause(&g_w72b.audio);
    }
    pthread_mutex_unlock(&g_audio_prod_lock); return rc;
}
int aotx_w72b_send_mouse_event(int mode, float x, float y, int btns, int wheel, bool rel) {
    w72b_ensure_init();
    aotx_upscaler_stats_t us = {0};
    if (mode == AOTX_MOUSE_DIRECT && g_w72b.upscaler) aotx_w72b_upscaler_get_stats(g_w72b.upscaler, &us);
    pthread_mutex_lock(&g_state_lock);
    if (mode == AOTX_MOUSE_DIRECT && g_st.frame_width && g_st.frame_height &&
        g_st.surface_width > 0 && g_st.surface_height > 0) {
        int32_t vx, vy;
        uint32_t vw, vh;
        aotx_w72b_upscaler_compute_viewport(g_st.frame_width, g_st.frame_height,
                g_st.surface_width, g_st.surface_height, us.active_aspect, &vx, &vy, &vw, &vh);
        if (vw && vh) {
            x = (x - vx) * g_w72b.input.bounds_w / vw;
            y = (y - vy) * g_w72b.input.bounds_h / vh;
        }
    }
    int rc = aotx_w72b_input_push_mouse(&g_w72b.input, (aotx_mouse_mode_t)mode, x, y, (uint32_t)btns, wheel, rel);
    w72b_sync_input_shm_locked(); pthread_mutex_unlock(&g_state_lock); return rc;
}
int aotx_w72b_send_key_event(int vk, int scan, bool pressed) {
    w72b_ensure_init(); pthread_mutex_lock(&g_state_lock); int rc = aotx_w72b_input_push_key(&g_w72b.input, vk, scan, pressed);
    w72b_sync_input_shm_locked(); pthread_mutex_unlock(&g_state_lock); return rc;
}
int aotx_w72b_send_gamepad_state(int slot, bool conn, int btns, int lt, int rt, int lx, int ly, int rx, int ry, bool phys) {
    w72b_ensure_init(); pthread_mutex_lock(&g_state_lock); int rc = aotx_w72b_input_push_gamepad(&g_w72b.input, (uint8_t)slot, conn, (uint16_t)btns, (uint8_t)lt, (uint8_t)rt, (int16_t)lx, (int16_t)ly, (int16_t)rx, (int16_t)ry, phys);
    w72b_sync_input_shm_locked(); pthread_mutex_unlock(&g_state_lock); return rc;
}
int aotx_w72b_set_input_preset(int preset, int mouse_mode, float sx, float sy, float dz, bool rmb_toggle) {
    w72b_ensure_init(); aotx_input_config_t cfg = { (aotx_input_preset_t)preset, (aotx_mouse_mode_t)mouse_mode, sx, sy, dz, rmb_toggle };
    pthread_mutex_lock(&g_state_lock); int rc = aotx_w72b_input_set_config(&g_w72b.input, &cfg);
    w72b_sync_input_shm_locked(); pthread_mutex_unlock(&g_state_lock); return rc;
}
/* Explicit diagnostic: wait for a live Wine bridge, not merely a connected socket. */
int aotx_w72b_ipc_selftest(void) {
    for (int i = 0; i < 10000; ++i) {
        pthread_mutex_lock(&g_state_lock);
        aotx_surface_channels_t *io = (void *)g_st.shm_ptr;
        bool ready = io && g_st.running && atomic_load(&io->input.receiver_pid);
        if (ready) atomic_store(&io->pcm.request_probe, 1);
        pthread_mutex_unlock(&g_state_lock);
        if (ready) break;
        if (i == 9999) return -ETIMEDOUT;
        usleep(1000);
    }
    for (int i = 0; i < 512; ++i) {
        if (aotx_w72b_send_mouse_event(AOTX_MOUSE_DIRECT,i,i,0,0,false) ||
            aotx_w72b_send_key_event(0x57,0x11,!(i&1)) ||
            aotx_w72b_send_gamepad_state(0,!(i&1),i&1?0:4096,0,0,0,0,0,0,false)) return -EIO;
        if (!(i % 16)) usleep(2000);
    }
    for (int i = 0; i < 500; ++i) {
#ifndef __ANDROID__
        float out[960]; aotx_w72b_audio_pump_virtual(&g_w72b.audio, out, 480);
#endif
        pthread_mutex_lock(&g_state_lock);
        w72b_sync_input_shm_locked();
        aotx_surface_channels_t *io = (void *)g_st.shm_ptr;
        uint32_t tail = io ? atomic_load(&io->input.tail) : 0u;
        uint64_t enq = atomic_load(&g_w72b.input.enqueued_count), drp = atomic_load(&g_w72b.input.dropped_count);
        bool ok = io && g_st.running && tail > 1024u && tail == enq && drp == 0u &&
            (atomic_load(&io->input.received_types) & 98u) == 98u && atomic_load(&io->pcm.energy_q30);
        if (ok) g_w72b.ipc_selftest_ok = true;
        pthread_mutex_unlock(&g_state_lock);
        if (ok) return 0;
        usleep(1000);
    }
    return -ETIMEDOUT;
}
static inline int64_t u64_to_i64_sat(uint64_t v) {
    return v > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)v;
}
static inline bool f32_is_finite_jni(float v) {
    uint32_t b = 0u;
    memcpy(&b, &v, sizeof(b));
    return (b & 0x7f800000u) != 0x7f800000u;
}
int aotx_w72b_get_metrics_snapshot64(float *out_f, size_t fcap, int32_t *out_i, size_t icap,
                                     int64_t *out_l, size_t lcap) {
    if (!out_f || !out_i || fcap < 8u || icap < 72u) return -EINVAL;
    w72b_ensure_init();
    aotx_w72b_metrics_snapshot_t ms; aotx_w72b_metrics_snapshot(&g_w72b.metrics, &ms);
    aotx_upscaler_stats_t us; memset(&us, 0, sizeof(us)); if (g_w72b.upscaler) aotx_w72b_upscaler_get_stats(g_w72b.upscaler, &us);
    aotx_audio_status_t as; aotx_w72b_audio_get_status(&g_w72b.audio, &as);
    bool want_ex = (fcap >= 14u && icap >= 84u);
    bool want_l = (out_l != NULL && lcap > 0u);
    bool want_telem = (want_ex || want_l || icap >= 90u || fcap >= 16u);
    uint64_t now = want_ex ? now_mono_ns() : 0ULL;
    bool need_scan = false;
    pthread_mutex_lock(&g_state_lock); aotx_input_stats_t is; aotx_w72b_input_get_stats(&g_w72b.input, &is);
    bool turnip = g_w72b.drv.using_turnip;
    if (want_telem) {
        refresh_wine_telemetry_locked();
        if (want_ex) need_scan = (!g_st.last_maps_ns || (now > g_st.last_maps_ns && now - g_st.last_maps_ns >= 1000000000ULL));
    }
    pthread_mutex_unlock(&g_state_lock);
    if (need_scan) {
        struct aotx_wx_scan sc; bool ok = aotx_scan_maps_path("/proc/self/maps", w72a_owns_mapping, NULL, NULL, &sc);
        pthread_mutex_lock(&g_state_lock); g_st.last_maps_ns = now; g_st.last_maps_ok = ok; g_st.last_app_wx = sc.total_wx_count; pthread_mutex_unlock(&g_state_lock);
    }
    out_f[0] = ms.fps; out_f[1] = ms.low_1pct_fps; out_f[2] = ms.low_01pct_fps; out_f[3] = ms.p50_ms;
    out_f[4] = ms.p99_ms; out_f[5] = ms.avg_ms; out_f[6] = ms.thermal_headroom; out_f[7] = (float)us.p50_pass_ms;
    out_i[0] = (int32_t)ms.cpu_freq_khz[0]; out_i[1] = (int32_t)ms.cpu_freq_khz[1]; out_i[2] = (int32_t)ms.cpu_freq_khz[2];
    out_i[3] = (int32_t)us.active_mode; out_i[4] = !us.vulkan_active ? -1 : (turnip ? 1 : 0);
    out_i[5] = !as.running ? 0 : (as.virtual_mode ? 1 : (as.low_latency_active ? 3 : 2));
    out_i[6] = (int32_t)is.preset; out_i[7] = (int32_t)ms.graph_count;
    for (uint32_t i = 0; i < AOTX_W72B_GRAPH_POINTS; ++i) out_i[8u + i] = i < ms.graph_count ? (int32_t)ms.frame_ms_x10[i] : 0;
    if (want_telem) {
        pthread_mutex_lock(&g_state_lock);
        bool run = g_st.running, wval = g_st.wine_telem_valid, wmok = g_st.wine_maps_scan_ok, amok = g_st.last_maps_ok;
        bool gfast = g_st.active_game_fast;
        pid_t cpid = g_st.child_pid; double wrss = g_st.wine_maxrss_mb;
        uint64_t ah = g_st.wine_aot_hits, s1 = g_st.wine_stage1_steps, fp = g_st.frames_presented;
        uint64_t jh = g_st.wine_jit_hits, jb = g_st.wine_jit_blocks_compiled;
        uint64_t dh = g_st.wine_dcache_hits, dlh = g_st.wine_dcache_load_hits, ecex = g_st.wine_ec_exit_calls;
        uint64_t ahb_st = g_st.ahb_staged_frames, ahb_fr = g_st.ahb_frames, sim = g_st.wine_btcpu_sim_calls;
        float cpu_ms = g_st.last_cpu_frame_ms;
        uint32_t fw = g_st.frame_width, fh = g_st.frame_height, twx = g_st.last_app_wx + (wval ? g_st.wine_total_wx_count : 0u);
        int32_t ec = g_st.exit_code, lm = g_st.launch_mode, eng_kind = g_st.active_cpu_engine_kind, rbackend = g_st.render_backend;
        int32_t fmask = (g_st.tso_mode == 1 ? 1 : 0) | (g_st.enable_pgo ? 2 : 0) | (g_st.enable_fast_fp ? 4 : 0) |
            ((g_st.enable_adpf || g_st.presenter_adpf_active || g_st.wine_adpf_active) ? 8 : 0) |
            ((g_st.enable_pin_topology || g_st.presenter_pin_active || g_st.wine_pin_enabled) ? 16 : 0) |
            (g_st.pdata_stack_opt ? 32 : 0) | ((amok && (!wval || wmok)) ? 64 : 0);
        pthread_mutex_unlock(&g_state_lock);
        if (want_ex) {
            double rss = read_proc_rss_mb(0) + ((run && cpid > 0) ? read_proc_rss_mb(cpid) : wrss);
            out_f[8]  = (float)rss;
            out_f[9]  = (ah + s1 > 0u) ? (float)(100.0 * (double)ah / (double)(ah + s1)) : -1.0f;
            out_f[10] = (float)s1; out_f[11] = (float)fw; out_f[12] = (float)fh; out_f[13] = (float)us.dst_width;
            out_i[72] = (int32_t)us.dst_height; out_i[73] = (int32_t)us.active_aspect;
            out_i[74] = (int32_t)twx; out_i[75] = fmask;
            out_i[76] = (int32_t)(ah > INT32_MAX ? INT32_MAX : ah);
            out_i[77] = (int32_t)(s1 > INT32_MAX ? INT32_MAX : s1);
            out_i[78] = run ? 1 : 0; out_i[79] = ec;
            out_i[80] = (int32_t)(fp > INT32_MAX ? INT32_MAX : fp);
            out_i[81] = (int32_t)(us.swapchain_recreates > INT32_MAX ? INT32_MAX : us.swapchain_recreates);
            out_i[82] = as.buffer_mult > 0 ? as.buffer_mult : 1; out_i[83] = lm;
            if (icap >= 86u) {
                out_i[84] = (int32_t)(jh > INT32_MAX ? INT32_MAX : jh);
                out_i[85] = (int32_t)(jb > INT32_MAX ? INT32_MAX : jb);
            }
        }
        if (fcap >= AOTX_MET_F_LEN_64) {
            out_f[14] = cpu_ms;
            out_f[15] = -1.0f; /* No Vulkan GPU timestamp queries in presenter yet. */
        }
        if (icap >= AOTX_MET_I_LEN_64) {
            out_i[86] = eng_kind;
            out_i[87] = rbackend != AOTX_MET_BACKEND_UNKNOWN ? rbackend : (us.vulkan_active ? AOTX_MET_BACKEND_VK : AOTX_MET_BACKEND_UNKNOWN);
            out_i[88] = atomic_load(&w9_ahb) ? 1 : 0;
            out_i[89] = gfast ? 1 : 0;
        }
        if (want_l) {
            int64_t tmp_l[AOTX_MET_L_LEN] = {
                u64_to_i64_sat(ah), u64_to_i64_sat(s1), u64_to_i64_sat(fp),
                u64_to_i64_sat(us.swapchain_recreates), u64_to_i64_sat(jh), u64_to_i64_sat(jb),
                u64_to_i64_sat(dh), u64_to_i64_sat(dlh), u64_to_i64_sat(ecex),
                u64_to_i64_sat(ahb_st), u64_to_i64_sat(as.underrun_count),
                u64_to_i64_sat(sim), u64_to_i64_sat(ahb_fr)
            };
            size_t cn = lcap < AOTX_MET_L_LEN ? lcap : AOTX_MET_L_LEN;
            memcpy(out_l, tmp_l, cn * sizeof(int64_t));
        }
    }
    return 0;
}
int aotx_w72b_get_metrics_snapshot(float *out_f, size_t fcap, int32_t *out_i, size_t icap) {
    return aotx_w72b_get_metrics_snapshot64(out_f, fcap, out_i, icap, NULL, 0u);
}
int aotx_w72b_format_metrics_csv_row64(char *out, size_t out_cap, int64_t ts_ms,
                                       const float *f, size_t fcap,
                                       const int32_t *iv, size_t icap,
                                       const int64_t *lv, size_t lcap,
                                       float watts, float temp_c) {
    if (!out || out_cap < 64u) return -EINVAL;
    float fps = (f && fcap > 0u && f32_is_finite_jni(f[0])) ? f[0] : 0.0f;
    float low1 = (f && fcap > 1u && f32_is_finite_jni(f[1])) ? f[1] : 0.0f;
    float low01 = (f && fcap > 2u && f32_is_finite_jni(f[2])) ? f[2] : 0.0f;
    float p50 = (f && fcap > 3u && f32_is_finite_jni(f[3])) ? f[3] : 0.0f;
    float p99 = (f && fcap > 4u && f32_is_finite_jni(f[4])) ? f[4] : 0.0f;
    float avg = (f && fcap > 5u && f32_is_finite_jni(f[5])) ? f[5] : 0.0f;
    float thm = (f && fcap > 6u && f32_is_finite_jni(f[6])) ? f[6] : -1.0f;
    float rss = (f && fcap > 8u && f32_is_finite_jni(f[8])) ? f[8] : 0.0f;
    float aot_pct = (f && fcap > 9u && f32_is_finite_jni(f[9])) ? f[9] : -1.0f;
    float cpu_ms = (f && fcap > 14u && f32_is_finite_jni(f[14])) ? f[14] : -1.0f;
    float gpu_ms = (f && fcap > 15u && f32_is_finite_jni(f[15])) ? f[15] : -1.0f;
    float wf = f32_is_finite_jni(watts) ? watts : 0.0f;
    float tf = f32_is_finite_jni(temp_c) ? temp_c : 0.0f;
    int32_t wx = (iv && icap > 74u) ? iv[74] : 0;
    int32_t up = (iv && icap > 3u) ? iv[3] : 0;
    int32_t asp = (iv && icap > 73u) ? iv[73] : 0;
    int64_t s1 = (lv && lcap > AOTX_MET_L_STAGE1_STEPS) ? lv[AOTX_MET_L_STAGE1_STEPS] : ((iv && icap > 77u) ? (int64_t)iv[77] : 0);
    int64_t sw = (lv && lcap > AOTX_MET_L_SWAPCHAIN_RECR) ? lv[AOTX_MET_L_SWAPCHAIN_RECR] : ((iv && icap > 81u) ? (int64_t)iv[81] : 0);
    int64_t jh = (lv && lcap > AOTX_MET_L_JIT_HITS) ? lv[AOTX_MET_L_JIT_HITS] : ((iv && icap > 84u) ? (int64_t)iv[84] : 0);
    int64_t jb = (lv && lcap > AOTX_MET_L_JIT_BLOCKS) ? lv[AOTX_MET_L_JIT_BLOCKS] : ((iv && icap > 85u) ? (int64_t)iv[85] : 0);
    int64_t ah = (lv && lcap > AOTX_MET_L_AOT_HITS) ? lv[AOTX_MET_L_AOT_HITS] : ((iv && icap > 76u) ? (int64_t)iv[76] : 0);
    int64_t fp = (lv && lcap > AOTX_MET_L_FRAMES) ? lv[AOTX_MET_L_FRAMES] : ((iv && icap > 80u) ? (int64_t)iv[80] : 0);
    int64_t dh = (lv && lcap > AOTX_MET_L_DCACHE_HITS) ? lv[AOTX_MET_L_DCACHE_HITS] : 0;
    int64_t dlh = (lv && lcap > AOTX_MET_L_DCACHE_LOAD_HITS) ? lv[AOTX_MET_L_DCACHE_LOAD_HITS] : 0;
    int64_t ecex = (lv && lcap > AOTX_MET_L_EC_EXITS) ? lv[AOTX_MET_L_EC_EXITS] : 0;
    int64_t ahb_st = (lv && lcap > AOTX_MET_L_AHB_STAGED) ? lv[AOTX_MET_L_AHB_STAGED] : 0;
    int64_t xruns = (lv && lcap > AOTX_MET_L_AAUDIO_XRUNS) ? lv[AOTX_MET_L_AAUDIO_XRUNS] : 0;
    int64_t sim = (lv && lcap > AOTX_MET_L_BTCPU_SIM_CALLS) ? lv[AOTX_MET_L_BTCPU_SIM_CALLS] : 0;
    int64_t ahb_fr = (lv && lcap > AOTX_MET_L_AHB_FRAMES) ? lv[AOTX_MET_L_AHB_FRAMES] : 0;
    int n = snprintf(out, out_cap,
        "%" PRId64 ",%.1f,%.1f,%.1f,%.2f,%.2f,%.2f,%.2f,%.2f,%.1f,%.1f,%.1f,"
        "%" PRId64 ",%d,%d,%d,%" PRId64 ",%" PRId64 ",%" PRId64 ","
        "%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64 ","
        "%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64 ",%.2f,%.2f",
        ts_ms, (double)fps, (double)low1, (double)low01, (double)p50, (double)p99, (double)avg, (double)thm,
        (double)wf, (double)tf, (double)rss, (double)aot_pct,
        s1, wx, up, asp, sw, jh, jb, ah, fp, dh, dlh, ecex, ahb_st, xruns, sim, ahb_fr,
        (double)cpu_ms, (double)gpu_ms);
    return (n > 0 && (size_t)n < out_cap) ? n : -ENOBUFS;
}

/* ---- Thread-safe Telemetry & Runtime Info JSON ---- */

static int cmp_dbl(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

int aotx_w72a_get_telemetry_json(char *out, size_t out_cap) {
    if (!out || out_cap < 64u) return -EINVAL;
    struct aotx_wx_scan scan;
    bool app_ok = aotx_scan_maps_path("/proc/self/maps", w72a_owns_mapping, NULL, NULL, &scan);
    double self_rss = read_proc_rss_mb(0), samples[W72A_FRAME_RING];

    pthread_mutex_lock(&g_state_lock);
    refresh_wine_telemetry_locked();
    bool running = g_st.running, probe_rb = g_st.probe_resize_buffers_ok, chit = g_st.cache_hit;
    bool wvalid = g_st.wine_telem_valid, wmok = g_st.wine_maps_scan_ok;
    bool adpf_act = g_st.presenter_adpf_active || g_st.wine_adpf_active;
    bool pin_act  = g_st.presenter_pin_active  || g_st.wine_pin_enabled;
    bool paused = g_st.paused; unsigned session = g_st.session_seq;
    int ec = g_st.exit_code; pid_t cpid = g_st.child_pid;
    int32_t sw = g_st.surface_width, sh = g_st.surface_height;
    uint32_t sres = g_st.surface_resize_count, fres = g_st.frame_resize_count, pres = g_st.probe_resize_count;
    uint32_t pc = g_st.pause_count, rc = g_st.resume_count, fw = g_st.frame_width, fh = g_st.frame_height;
    uint32_t waot_wx = g_st.wine_aotx_wx_count, wtot_wx = g_st.wine_total_wx_count;
    uint64_t fpres = g_st.frames_presented, ahits = g_st.wine_aot_hits, s1s = g_st.wine_stage1_steps;
    int prev_segv = g_st.wine_telem_valid ? g_st.wine_jit_has_prev_segv : -1;
    uint64_t jhits = g_st.wine_jit_hits, jblks = g_st.wine_jit_blocks_compiled;
    uint64_t dhits = g_st.wine_dcache_hits, dlhits = g_st.wine_dcache_load_hits, ecex = g_st.wine_ec_exit_calls;
    uint64_t ahb_st = g_st.ahb_staged_frames, ahb_fr = g_st.ahb_frames;
    int32_t eng_kind = g_st.active_cpu_engine_kind, rbackend = g_st.render_backend;
    bool gfast = g_st.active_game_fast;
    float cpu_ms = g_st.last_cpu_frame_ms;
    uint64_t sims = g_st.wine_btcpu_sim_calls, adpf_rep = g_st.presenter_adpf_reports + g_st.wine_adpf_reports;
    uint64_t wpinned = g_st.wine_pinned_threads;
    double wrss = g_st.wine_maxrss_mb, pp50 = g_st.probe_p50_ms, pp99 = g_st.probe_p99_ms, pavg = g_st.probe_avg_ms;
    aotx_hwcap_info_t hwc = g_st.hwcap; if (!hwc.hwcap && !hwc.hwcap2) aotx_hwcap_query(&hwc);
    char ckey[65], err_raw[256], ctx_raw[192], dd_raw[W72A_PATH_MAX], wpref_raw[W72A_PATH_MAX];
    bool dd_ok = g_st.drive_d_mounted; int32_t lmode = g_st.launch_mode;
    snprintf(ckey, sizeof(ckey), "%s", g_st.cache_key); snprintf(err_raw, sizeof(err_raw), "%s", g_st.last_error);
    snprintf(ctx_raw, sizeof(ctx_raw), "%s", g_st.selinux_ctx[0] ? g_st.selinux_ctx : "unknown");
    snprintf(dd_raw, sizeof(dd_raw), "%s", g_st.drive_d_path); snprintf(wpref_raw, sizeof(wpref_raw), "%s", g_st.wine_prefix);
    uint32_t scnt = g_st.frame_ms_count > W72A_FRAME_RING ? W72A_FRAME_RING : g_st.frame_ms_count;
    if (scnt) memcpy(samples, g_st.frame_ms_ring, (size_t)scnt * sizeof(double));
    aotx_vk_driver_info_t drv = g_w72b.drv;
    bool dfb_ok = g_w72b.driver_fallback_ok, dwr_ok = g_w72b.driver_window_reinit_ok, al_ok = g_w72b.audio_selftest_ok;
    bool ipc_ok = g_w72b.ipc_selftest_ok;
    aotx_audio_status_t als = g_w72b.audio_live_snap;
    aotx_surface_channels_t *io = (void *)g_st.shm_ptr;
    uint32_t received = io ? atomic_load(&io->input.tail) : 0, peer = io ? atomic_load(&io->input.receiver_pid) : 0;
    uint32_t delivered = io ? atomic_load(&io->delivered) : 0, failed = io ? atomic_load(&io->failed) : 0;
    uint32_t types = io ? atomic_load(&io->input.received_types) : 0;
    uint64_t pcm = io ? atomic_load(&io->pcm.frames_received) : 0, energy = io ? atomic_load(&io->pcm.energy_q30) : 0;
    bool pcm_ok = pcm && energy && peer && peer != (uint32_t)getpid() && peer == atomic_load(&io->pcm.producer_pid);
    aotx_input_stats_t is = {0}; if (g_w72b.ready) aotx_w72b_input_get_stats(&g_w72b.input, &is);
    bool drained = peer && peer != (uint32_t)getpid() && received > 1024 && !is.dropped && (received == is.enqueued || (!running && ipc_ok));
    pthread_mutex_unlock(&g_state_lock);
    aotx_w72b_metrics_snapshot_t ms; memset(&ms, 0, sizeof(ms)); ms.thermal_headroom = -1.0f;
    aotx_upscaler_stats_t us; memset(&us, 0, sizeof(us));
    aotx_audio_status_t as; memset(&as, 0, sizeof(as));
    if (g_w72b.ready) {
        aotx_w72b_metrics_snapshot(&g_w72b.metrics, &ms);
        if (g_w72b.upscaler) aotx_w72b_upscaler_get_stats(g_w72b.upscaler, &us);
        aotx_w72b_audio_get_status(&g_w72b.audio, &as);
    }
    bool aa_ll = as.low_latency_active || als.low_latency_active;
    uint64_t aa_cb = as.callbacks > 0u ? as.callbacks : als.callbacks;
    int32_t aa_sr = as.sample_rate > 0 ? as.sample_rate : als.sample_rate;

    double rss_mb = self_rss + ((running && cpid > 0) ? read_proc_rss_mb(cpid) : wrss);
    double p50 = 0, p99 = 0, avg = 0, fps = 0;
    if (scnt >= 2u) {
        double sum = 0; for (uint32_t i = 0; i < scnt; ++i) sum += samples[i];
        qsort(samples, scnt, sizeof(double), cmp_dbl);
        avg = sum / scnt; p50 = samples[(50u * scnt - 1u) / 100u]; p99 = samples[(99u * scnt - 1u) / 100u];
    } else if (pavg > 0.0) { p50 = pp50; p99 = pp99; avg = pavg; }
    if (avg > 0.001) fps = 1000.0 / avg;

    uint32_t rcnt = sres + (fres > pres ? fres : pres);
    bool rb_ok = probe_rb || fres > 0u;
    bool mok = app_ok && (!wvalid || wmok);
    uint32_t awx = scan.aotx_wx_count + (wvalid ? waot_wx : 0u);
    uint32_t twx = scan.total_wx_count + (wvalid ? wtot_wx : 0u);
    char dd_sym[W72A_PATH_MAX] = {0}, dd_lnk[W72A_PATH_MAX + 32];
    if (wpref_raw[0] && snprintf(dd_lnk, sizeof(dd_lnk), "%s/dosdevices/d:", wpref_raw) < (int)sizeof(dd_lnk)) {
        ssize_t rl = readlink(dd_lnk, dd_sym, sizeof(dd_sym) - 1u); if (rl > 0) dd_sym[rl] = '\0';
    }
    dd_ok = dd_ok && dd_sym[0] && (!strcmp(dd_sym, dd_raw) || !strcmp(dd_sym, "../../games"));
    char eerr[512], ectx[384], edev[256], efbr[384], eddp[1024], edds[1024];
    aotx_maps_json_escape(eerr, sizeof(eerr), err_raw); aotx_maps_json_escape(ectx, sizeof(ectx), ctx_raw);
    aotx_maps_json_escape(edev, sizeof(edev), drv.device_name); aotx_maps_json_escape(efbr, sizeof(efbr), drv.fallback_reason);
    aotx_maps_json_escape(eddp, sizeof(eddp), dd_raw); aotx_maps_json_escape(edds, sizeof(edds), dd_sym);

    int n = snprintf(out, out_cap,
        "{\"running\":%s,\"exit_code\":%d,\"fps\":%.2f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"avg_ms\":%.3f,"
        "\"low_1pct_fps\":%.2f,\"low_01pct_fps\":%.2f,\"thermal_headroom\":%.3f,\"cpu_freq_khz\":[%u,%u,%u],\"frame_ms_x10_count\":%u,"
        "\"w7_2b_aaudio_live_ok\":%s,\"aaudio_loaded\":%s,\"aaudio_low_latency\":%s,\"aaudio_underrun_count\":%" PRIu64 ","
        "\"aaudio_callbacks\":%" PRIu64 ",\"aaudio_sample_rate\":%d,\"audio_safe_mode\":%s,\"audio_buffer_mult\":%d,"
        "\"vk_vendor_id\":\"0x%04x\",\"vk_device_id\":\"0x%08x\",\"vk_device_name\":\"%s\",\"vk_active_driver\":\"%s\","
        "\"vk_fallback_triggered\":%s,\"vk_fallback_reason\":\"%s\",\"w7_2b_driver_fallback_ok\":%s,\"w7_2b_driver_window_reinit_ok\":%s,"
        "\"upscaler_vulkan_active\":%s,\"upscaler_pipelines_ready\":%s,\"upscaler_mode\":%u,\"upscaler_sharpness\":%.2f,"
        "\"upscaler_aspect_mode\":%u,\"upscaler_swapchain_recreates\":%" PRIu64 ","
        "\"render_preset\":%u,\"upscaler_pass_p50_ms\":%.3f,\"upscaler_pass_p99_ms\":%.3f,\"upscaler_frames_presented\":%" PRIu64 ","
        "\"win32_input_delivered\":%u,\"win32_input_failed\":%u,"
        "\"bridge_pid\":%u,\"input_received\":%u,\"input_types\":%u,\"w7_2b_input_drain_ok\":%s,"
        "\"pcm_frames_received\":%" PRIu64 ",\"pcm_energy_q30\":%" PRIu64 ",\"w7_2b_audio_shm_pcm_ok\":%s,"
        "\"input_preset\":%u,\"mouse_mode\":%u,\"input_enqueued\":%" PRIu64 ",\"input_dropped\":%" PRIu64 ","
        "\"physical_gamepad_detected\":%s,\"touch_overlay_hidden\":%s,\"xinput_connected_mask\":%u,"
        "\"frames_presented\":%" PRIu64 ",\"resize_count\":%u,\"resize_buffers_ok\":%s,"
        "\"surface_resize_count\":%u,\"frame_resizes_observed\":%u,"
        "\"pause_count\":%u,\"resume_count\":%u,\"surface_width\":%d,\"surface_height\":%d,"
        "\"frame_width\":%u,\"frame_height\":%u,\"aot_hits\":%" PRIu64 ",\"stage1_steps\":%" PRIu64 ","
        "\"jit_has_prev_segv\":%d,\"jit_hits\":%" PRIu64 ",\"jit_blocks_compiled\":%" PRIu64 ","
        "\"dcache_hits\":%" PRIu64 ",\"dcache_load_hits\":%" PRIu64 ",\"ec_exit_calls\":%" PRIu64 ","
        "\"ahb_active\":%s,\"ahb_staged_frames\":%" PRIu64 ",\"ahb_frames\":%" PRIu64 ","
        "\"cpu_engine_kind\":%d,\"render_backend\":%d,\"jit_fast\":%s,\"cpu_frame_ms\":%.3f,"
        "\"btcpu_simulate_calls\":%" PRIu64 ",\"adpf_active\":%s,\"adpf_reports_sent\":%" PRIu64 ","
        "\"pin_topology_active\":%s,\"wine_pinned_threads\":%" PRIu64 ","
        "\"hwcap\":\"0x%016" PRIx64 "\",\"hwcap2\":\"0x%016" PRIx64 "\",\"rss_mb\":%.2f,"
        "\"maps_scan_ok\":%s,\"aotx_wx_count\":%u,\"total_wx_count\":%u,"
        "\"wine_telemetry_valid\":%s,\"wine_maps_scan_ok\":%s,\"wine_total_wx_count\":%u,"
        "\"probe_p50_ms\":%.3f,\"probe_p99_ms\":%.3f,\"probe_avg_ms\":%.3f,"
        "\"cache_hit\":%s,\"cache_key\":\"%s\",\"last_error\":\"%s\","
        "\"drive_d_mounted\":%s,\"drive_d_path\":\"%s\",\"drive_d_symlink\":\"%s\",\"launch_mode\":%d,"
        "\"session\":%u,\"paused\":%s,\"pid\":%d,\"child_pid\":%d,\"selinux_ctx\":\"%s\",\"host_page_size\":%zu}",
        running?"true":"false", ec, fps, p50, p99, avg,
        (double)ms.low_1pct_fps, (double)ms.low_01pct_fps, (double)ms.thermal_headroom,
        ms.cpu_freq_khz[0], ms.cpu_freq_khz[1], ms.cpu_freq_khz[2], ms.graph_count,
        (al_ok || as.live_ok)?"true":"false", as.lib_loaded?"true":"false", aa_ll?"true":"false",
        as.underrun_count, aa_cb, aa_sr, as.safe_mode?"true":"false", as.buffer_mult > 0 ? as.buffer_mult : 1,
        drv.vendor_id, drv.device_id, edev, drv.active_driver[0]?drv.active_driver:"system",
        drv.fallback_triggered?"true":"false", efbr, dfb_ok?"true":"false", dwr_ok?"true":"false",
        us.vulkan_active?"true":"false", us.pipelines_ready?"true":"false", us.active_mode, (double)us.sharpness,
        us.active_aspect, us.swapchain_recreates,
        us.render_preset, us.p50_pass_ms, us.p99_pass_ms, us.frames_presented,
        delivered, failed, peer, received, types, drained?"true":"false", pcm, energy, pcm_ok?"true":"false",
        is.preset, is.mouse_mode, is.enqueued, is.dropped,
        is.physical_gamepad_detected?"true":"false", is.touch_overlay_hidden?"true":"false", (unsigned)is.connected_slots_mask,
        fpres, rcnt, rb_ok?"true":"false", sres, fres,
        pc, rc, sw, sh, fw, fh, ahits, s1s, prev_segv, jhits, jblks,
        dhits, dlhits, ecex, atomic_load(&w9_ahb)?"true":"false", ahb_st, ahb_fr,
        eng_kind, rbackend, gfast?"true":"false", (double)cpu_ms, sims, adpf_act?"true":"false", adpf_rep,
        pin_act?"true":"false", wpinned, hwc.hwcap, hwc.hwcap2, rss_mb, mok?"true":"false", awx, twx,
        wvalid?"true":"false", wmok?"true":"false", wtot_wx, pp50, pp99, pavg,
        chit?"true":"false", ckey, eerr, dd_ok?"true":"false", eddp, edds, lmode,
        session, paused?"true":"false", (int)getpid(), (int)cpid, ectx, aotx_host_page_size());
    return (n > 0 && (size_t)n < out_cap) ? n : -ENOBUFS;
}

int aotx_w72a_get_runtime_info_json(char *out, size_t out_cap) {
    if (!out || out_cap < 64u) return -EINVAL;
    aotx_hwcap_info_t hwc; aotx_hwcap_query(&hwc);
    aotx_cpu_topology_t topo; bool tok = (aotx_topology_detect(&topo) == 0);
    char sctx[192], ectx[384]; read_selinux_ctx(sctx); aotx_maps_json_escape(ectx, sizeof(ectx), sctx);
    bool lr = (hwc.hwcap & (AOTX_HWCAP_LRCPC | AOTX_HWCAP_ILRCPC)) == (AOTX_HWCAP_LRCPC | AOTX_HWCAP_ILRCPC);
    int n = snprintf(out, out_cap,
        "{\"abi_version\":1,\"compiler_version\":\"%s\",\"host_page_size\":%zu,"
        "\"hwcap\":\"0x%016" PRIx64 "\",\"hwcap2\":\"0x%016" PRIx64 "\","
        "\"lrcpc2\":%s,\"flagm\":%s,\"flagm2\":%s,\"cpu_online\":%u,\"cpu_tiers\":%u,"
        "\"prime_mask\":\"0x%" PRIx64 "\",\"perf_mask\":\"0x%" PRIx64 "\",\"eff_mask\":\"0x%" PRIx64 "\","
        "\"pid\":%d,\"selinux_ctx\":\"%s\"}",
        AOTX_W72A_COMPILER_VER, aotx_host_page_size(), hwc.hwcap, hwc.hwcap2,
        lr?"true":"false", (hwc.hwcap & AOTX_HWCAP_FLAGM)?"true":"false", (hwc.hwcap2 & AOTX_HWCAP2_FLAGM2)?"true":"false",
        tok?topo.online_count:0u, tok?topo.tier_count:0u,
        tok?topo.prime_mask:UINT64_C(0), tok?topo.perf_mask:UINT64_C(0), tok?topo.eff_mask:UINT64_C(0),
        (int)getpid(), ectx);
    return (n > 0 && (size_t)n < out_cap) ? n : -ENOBUFS;
}

int aotx_w72c_set_dcache_exec(bool enable) {
    pthread_mutex_lock(&g_state_lock);
    g_st.dcache_exec = enable;
    pthread_mutex_unlock(&g_state_lock);
    return 0;
}

/* ---- JNI Exports (dev.aotx64.launcher.LauncherBridge) ---- */
#if defined(__ANDROID__)
static bool jstr_copy(JNIEnv *e, jstring s, char *b, size_t cap) {
    if (!b || !cap) return false;
    b[0] = '\0'; if (!s) return false;
    const char *u = (*e)->GetStringUTFChars(e, s, NULL); if (!u) return false;
    bool fits = strlen(u)<cap;
    if (fits) memcpy(b,u,strlen(u)+1);
    (*e)->ReleaseStringUTFChars(e, s, u); return fits;
}
#define JNI_EXP __attribute__((visibility("default"))) JNIEXPORT

JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeInitEnv(
        JNIEnv *e, jclass c, jstring f, jstring ca, jstring n) {
    (void)c; char fd[W72A_PATH_MAX], cd[W72A_PATH_MAX], nd[W72A_PATH_MAX];
    if (!jstr_copy(e, f, fd, sizeof(fd)) || !jstr_copy(e, ca, cd, sizeof(cd)) || !jstr_copy(e, n, nd, sizeof(nd)))
        return -EINVAL;
    return (jint)aotx_w72a_init_env(fd, cd, nd);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeFinishImport(
        JNIEnv *e, jclass c, jstring dir, jstring tmp, jstring name, jlong size) {
    (void)c; char d[W72A_PATH_MAX], t[256], n[256];
    if (!jstr_copy(e,dir,d,sizeof(d)) || !jstr_copy(e,tmp,t,sizeof(t)) || !jstr_copy(e,name,n,sizeof(n))) return -EINVAL;
    return aotx_finish_import(d,t,n,size);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeStartSession(
        JNIEnv *e, jclass c, jstring exe, jstring aot, jboolean pgo, jboolean lr, jboolean ffp,
        jboolean pin, jboolean adpf, jint rw, jint rh) {
    (void)c; char ex[W72A_PATH_MAX], ao[W72A_PATH_MAX];
    if (!jstr_copy(e, exe, ex, sizeof(ex))) return -EINVAL;
    if (!jstr_copy(e, aot, ao, sizeof(ao)) && aot) return -EINVAL;
    return (jint)aotx_w72a_start_session(ex, ao[0] ? ao : NULL, pgo == JNI_TRUE, lr == JNI_TRUE,
                                         ffp == JNI_TRUE, pin == JNI_TRUE, adpf == JNI_TRUE, (int)rw, (int)rh);
}
JNI_EXP void JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeStopSession(JNIEnv *e, jclass c) {
    (void)e; (void)c; aotx_w72a_stop_session();
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetSurface(
        JNIEnv *e, jclass c, jobject s, jint w, jint h, jint hz) {
    atomic_store(&game_hz, hz);
    (void)c; anw_ensure_loaded();
    void *win = (s && g_anw.from_surface && g_anw.release) ? g_anw.from_surface(e, s) : NULL;
    return (jint)aotx_w72a_set_surface_handle(win, (int)w, (int)h);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeOnSurfaceChanged(
        JNIEnv *e, jclass c, jobject s, jint w, jint h) {
    (void)c; anw_ensure_loaded();
    void *win = (s && g_anw.from_surface && g_anw.release) ? g_anw.from_surface(e, s) : NULL;
    return (jint)aotx_w72a_surface_changed_handle(win, (int)w, (int)h);
}
JNI_EXP void JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeOnSurfaceDestroyed(JNIEnv *e, jclass c) {
    (void)e; (void)c; aotx_w72a_surface_destroyed();
}
JNI_EXP void JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeOnPause(JNIEnv *e, jclass c) {
    (void)e; (void)c; aotx_w72a_on_pause();
}
JNI_EXP void JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeOnResume(JNIEnv *e, jclass c) {
    (void)e; (void)c; aotx_w72a_on_resume();
}
JNI_EXP jstring JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetTelemetryJson(JNIEnv *e, jclass c) {
    (void)c; char b[8192];
    if (aotx_w72a_get_telemetry_json(b, sizeof(b)) < 0) snprintf(b, sizeof(b), "{}");
    return (*e)->NewStringUTF(e, b);
}
JNI_EXP jlong JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetCacheSizeBytes(JNIEnv *e, jclass c, jstring ca) {
    (void)c; char cd[W72A_PATH_MAX]; return jstr_copy(e, ca, cd, sizeof(cd)) ? (jlong)aotx_w72a_cache_size_bytes(cd) : 0;
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeClearAotCache(JNIEnv *e, jclass c, jstring ca) {
    (void)c; char cd[W72A_PATH_MAX]; return jstr_copy(e, ca, cd, sizeof(cd)) ? (jint)aotx_w72a_cache_clear(cd) : -EINVAL;
}
JNI_EXP jstring JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetRuntimeInfoJson(JNIEnv *e, jclass c) {
    (void)c; char b[1024];
    if (aotx_w72a_get_runtime_info_json(b, sizeof(b)) < 0) snprintf(b, sizeof(b), "{}");
    return (*e)->NewStringUTF(e, b);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetUpscalerConfig(JNIEnv *e, jclass c, jint m, jfloat s, jint p) { (void)e; (void)c; return (jint)aotx_w72b_set_upscaler_config((int)m, (float)s, (int)p); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeConfigureVulkanDriver(JNIEnv *e, jclass c, jint pol, jstring path) { (void)c; char p[W72A_PATH_MAX] = {0}; return (path && !jstr_copy(e, path, p, sizeof(p))) ? -EINVAL : (jint)aotx_w72b_configure_vulkan_driver((int)pol, p[0] ? p : NULL); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeRunDriverFallbackSelfTest(JNIEnv *e, jclass c, jstring fd) { (void)c; char d[W72A_PATH_MAX] = {0}; return (fd && !jstr_copy(e, fd, d, sizeof(d))) ? -EINVAL : (jint)aotx_w72b_run_driver_fallback_selftest(d[0] ? d : NULL); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeIpcSelfTest(JNIEnv *e, jclass c) {
    (void)e; (void)c; return aotx_w72b_ipc_selftest();
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeAudioSelfTest(JNIEnv *e, jclass c) { (void)e; (void)c; return (jint)aotx_w72b_audio_selftest(); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSendMouseEvent(JNIEnv *e, jclass c, jint m, jfloat x, jfloat y, jint b, jint w, jboolean r) { (void)e; (void)c; return (jint)aotx_w72b_send_mouse_event((int)m, (float)x, (float)y, (int)b, (int)w, r == JNI_TRUE); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSendKeyEvent(JNIEnv *e, jclass c, jint vk, jint sc, jboolean dn) { (void)e; (void)c; return (jint)aotx_w72b_send_key_event((int)vk, (int)sc, dn == JNI_TRUE); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSendGamepadState(JNIEnv *e, jclass c, jint sl, jboolean co, jint b, jint lt, jint rt, jint lx, jint ly, jint rx, jint ry, jboolean ph) { (void)e; (void)c; return (jint)aotx_w72b_send_gamepad_state((int)sl, co == JNI_TRUE, (int)b, (int)lt, (int)rt, (int)lx, (int)ly, (int)rx, (int)ry, ph == JNI_TRUE); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetInputPreset(JNIEnv *e, jclass c, jint pr, jint mm, jfloat sx, jfloat sy, jfloat dz, jboolean rmb) { (void)e; (void)c; return (jint)aotx_w72b_set_input_preset((int)pr, (int)mm, (float)sx, (float)sy, (float)dz, rmb == JNI_TRUE); }
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetMetricsSnapshot(JNIEnv *e, jclass c, jfloatArray jf, jintArray ji) {
    (void)c; if (!jf || !ji) return -EINVAL;
    jsize fl = (*e)->GetArrayLength(e, jf), il = (*e)->GetArrayLength(e, ji);
    if (fl < 8 || il < 72) return -EINVAL;
    size_t fn = fl >= 14 ? 14u : 8u, in = il >= 86 ? 86u : il >= 84 ? 84u : 72u;
    float f[14] = {0}; int32_t iv[86] = {0};
    int rc = aotx_w72b_get_metrics_snapshot(f, fn, iv, in);
    if (rc == 0) { (*e)->SetFloatArrayRegion(e, jf, 0, (jsize)fn, f); (*e)->SetIntArrayRegion(e, ji, 0, (jsize)in, (const jint *)iv); }
    return (jint)rc;
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetMetricsSnapshot64(JNIEnv *e, jclass c, jfloatArray jf, jintArray ji, jlongArray jl) {
    (void)c; if (!jf || !ji || !jl) return -EINVAL;
    jsize fl = (*e)->GetArrayLength(e, jf), il = (*e)->GetArrayLength(e, ji), ll = (*e)->GetArrayLength(e, jl);
    if (fl < 8 || il < 72 || ll < 1) return -EINVAL;
    size_t fn = fl >= 16 ? 16u : fl >= 14 ? 14u : 8u;
    size_t in = il >= 90 ? 90u : il >= 86 ? 86u : il >= 84 ? 84u : 72u;
    size_t ln = ll >= (jsize)AOTX_MET_L_LEN ? AOTX_MET_L_LEN : (size_t)ll;
    float f[AOTX_MET_F_LEN_64] = {0}; int32_t iv[AOTX_MET_I_LEN_64] = {0}; int64_t lv[AOTX_MET_L_LEN] = {0};
    int rc = aotx_w72b_get_metrics_snapshot64(f, fn, iv, in, lv, ln);
    if (rc == 0) {
        (*e)->SetFloatArrayRegion(e, jf, 0, (jsize)fn, f);
        (*e)->SetIntArrayRegion(e, ji, 0, (jsize)in, (const jint *)iv);
        (*e)->SetLongArrayRegion(e, jl, 0, (jsize)ln, (const jlong *)lv);
    }
    return (jint)rc;
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetDriveD(JNIEnv *e, jclass c, jobject app) {
    char dir[W72A_PATH_MAX];
    jmethodID app_dir = (*e)->GetStaticMethodID(e, c, "appGamesPath", "(Landroid/content/Context;)Ljava/lang/String;");
    if (!app || !app_dir) return -EINVAL;
    jstring path = (*e)->CallStaticObjectMethod(e, c, app_dir, app);
    if ((*e)->ExceptionCheck(e) || !jstr_copy(e, path, dir, sizeof(dir))) return -EINVAL;
    jmethodID granted = (*e)->GetStaticMethodID(e, c, "sharedGranted", "()Z");
    if (!granted) return -EACCES;
    jboolean manager = (*e)->CallStaticBooleanMethod(e, c, granted);
    if ((*e)->ExceptionCheck(e)) return -EACCES;
    return aotx_w82_mount_games(dir, manager == JNI_TRUE);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetAspectMode(JNIEnv *e, jclass c, jint a) { (void)e; (void)c; return (jint)aotx_w72c_set_aspect_mode((int)a); }
JNI_EXP void JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativePlaySettings(JNIEnv *e,jclass c,jboolean explicit_profile,jint volume) {
    (void)e; (void)c; w72b_ensure_init();
    atomic_store(&w9_selected,explicit_profile==JNI_TRUE);
    atomic_store(&g_w72b.audio.volume,volume<0?0:volume>100?100:volume);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativePlayStatus(JNIEnv *e,jclass c,jboolean report) {
    (void)e; (void)c;
    if (report) {
        char info[320]; pthread_mutex_lock(&g_audio_prod_lock);
        w9_audio_report(&g_w72b.audio,info,sizeof info);
        pthread_mutex_unlock(&g_audio_prod_lock);
        w72a_log(4,"W9 %s",info);
    }
    return atomic_load(&w9_ahb) | (atomic_load(&g_w72b.audio.stream_active)<<1);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetAudioConfig(JNIEnv *e, jclass c, jboolean s, jint m) { (void)e; (void)c; return (jint)aotx_w72c_set_audio_config(s == JNI_TRUE, (int32_t)m); }
JNI_EXP jstring JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeGetLastStderrTail(JNIEnv *e, jclass c, jint ml) {
    (void)c; char *b = w10_calloc(1u, 8192u); if (!b) return (*e)->NewStringUTF(e, "");
    (void)aotx_w72c_get_stderr_tail(b, 8192u, (int)ml); jstring r = (*e)->NewStringUTF(e, b); free(b); return r;
}
JNI_EXP jstring JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeListAotCacheJson(JNIEnv *e, jclass c, jstring ca) {
    (void)c; char cd[W72A_PATH_MAX]; char *b = jstr_copy(e, ca, cd, sizeof(cd)) ? w10_calloc(1u, 32768u) : NULL;
    if (!b) return (*e)->NewStringUTF(e, "[]");
    if (aotx_w72c_list_aot_cache_json(cd, b, 32768u) < 0) snprintf(b, 32768u, "[]");
    jstring r = (*e)->NewStringUTF(e, b); free(b); return r;
}
static int w16_set_cpu_engine_internal(const char *engine) {
    pthread_mutex_lock(&g_state_lock);
    if (!engine || !engine[0] || strcmp(engine, "aotx64") == 0) {
        snprintf(g_st.cpu_engine, sizeof(g_st.cpu_engine), "aotx64");
        pthread_mutex_unlock(&g_state_lock);
        return 0;
    }
    if (w16_cpu_is_allowed_name(engine, NULL)) {
        snprintf(g_st.cpu_engine, sizeof(g_st.cpu_engine), "%s", engine);
        pthread_mutex_unlock(&g_state_lock);
        return 0;
    }
    /* Fail closed back to built-in aotx64 on invalid or traversal input. */
    snprintf(g_st.cpu_engine, sizeof(g_st.cpu_engine), "aotx64");
    pthread_mutex_unlock(&g_state_lock);
    return -EINVAL;
}

static int w16_list_cpu_engines_json_internal(const char *files_dir, char *out, size_t out_cap) {
    if (!out || out_cap < 8u) return -EINVAL;
    int pos = snprintf(out, out_cap,
        "[{\"id\":\"aotx64\",\"label\":\"aotx64 (Встроенный)\",\"arch\":\"both\",\"verified\":true}");
    if (pos <= 0 || (size_t)pos + 4u >= out_cap) return -ENOBUFS;
    if (files_dir && files_dir[0]) {
        char cpu_dir[W72A_PATH_MAX];
        if (snprintf(cpu_dir, sizeof(cpu_dir), "%s/compat_packs/cpu", files_dir) < (int)sizeof(cpu_dir)) {
            w16_cpu_mod_t mods[4];
            size_t n = w16_cpu_list_verified(cpu_dir, mods, 4u);
            for (size_t i = 0; i < n; ++i) {
                const char *arch_lbl = strcmp(mods[i].arch, "wow64") == 0 ? "WoW64" : "ARM64EC";
                int w = snprintf(out + pos, out_cap - (size_t)pos,
                    ",{\"id\":\"%s\",\"label\":\"%s (%s)\",\"arch\":\"%s\",\"verified\":true,\"sha256\":\"%s\"}",
                    mods[i].name, mods[i].name, arch_lbl, mods[i].arch, mods[i].sha256_hex);
                if (w <= 0 || (size_t)pos + (size_t)w + 2u >= out_cap) break;
                pos += w;
            }
        }
    }
    if ((size_t)pos + 2u >= out_cap) return -ENOBUFS;
    out[pos++] = ']';
    out[pos] = '\0';
    return pos;
}

JNI_EXP jstring JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeListCpuEnginesJson(JNIEnv *e, jclass c, jstring fdir) {
    (void)c;
    char fd[W72A_PATH_MAX] = {0};
    if (fdir && !jstr_copy(e, fdir, fd, sizeof(fd))) fd[0] = '\0';
    char buf[2048];
    if (w16_list_cpu_engines_json_internal(fd[0] ? fd : NULL, buf, sizeof(buf)) < 0) {
        return (*e)->NewStringUTF(e, "[{\"id\":\"aotx64\",\"label\":\"aotx64 (Встроенный)\",\"arch\":\"both\",\"verified\":true}]");
    }
    return (*e)->NewStringUTF(e, buf);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetDcacheExec(JNIEnv *e, jclass c, jboolean enabled) {
    (void)e; (void)c;
    return (jint)aotx_w72c_set_dcache_exec(enabled == JNI_TRUE);
}

JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeSetCpuEngine(JNIEnv *e, jclass c, jstring engine) {
    (void)c;
    char en[64] = {0};
    if (!engine) return (jint)w16_set_cpu_engine_internal("aotx64");
    if (!jstr_copy(e, engine, en, sizeof(en))) {
        (void)w16_set_cpu_engine_internal("aotx64");
        return -EINVAL;
    }
    return (jint)w16_set_cpu_engine_internal(en);
}

JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeFinishImportAny(JNIEnv *e, jclass c, jstring dir, jstring tmp, jstring name, jlong sz, jstring ext) {
    (void)c; char d[W72A_PATH_MAX], t[256], n[256], x[16];
    if (!jstr_copy(e, dir, d, sizeof(d)) || !jstr_copy(e, tmp, t, sizeof(t)) || !jstr_copy(e, name, n, sizeof(n)) || !jstr_copy(e, ext, x, sizeof(x))) return -EINVAL;
    return (jint)aotx_finish_import_ext(d, t, n, (int64_t)sz, x);
}
JNI_EXP jint JNICALL Java_dev_aotx64_launcher_LauncherBridge_nativeStartSessionEx(
        JNIEnv *e, jclass c, jint lm, jstring exe, jstring aot, jstring cwd, jstring args, jstring env,
        jboolean pgo, jint tso, jboolean ffp, jboolean pdata, jboolean pin, jboolean adpf,
        jint rw, jint rh, jint fps, jint asp, jboolean asafe, jint amult) {
    (void)c; char ex[W72A_PATH_MAX] = {0}, ao[W72A_PATH_MAX] = {0}, cw[W72A_PATH_MAX] = {0}, ar[1024] = {0}; char *ev = NULL;
    if ((exe && !jstr_copy(e, exe, ex, sizeof(ex))) || (aot && !jstr_copy(e, aot, ao, sizeof(ao))) ||
        (cwd && !jstr_copy(e, cwd, cw, sizeof(cw))) || (args && !jstr_copy(e, args, ar, sizeof(ar)))) return -EINVAL;
    if (env && (!(ev = w10_calloc(1u, 4096u)) || !jstr_copy(e, env, ev, 4096u))) { free(ev); return ev ? -EINVAL : -ENOMEM; }
    aotx_w72c_session_opts_t o = { (int32_t)lm, ex[0]?ex:NULL, ao[0]?ao:NULL, cw[0]?cw:NULL, ar[0]?ar:NULL, (ev&&ev[0])?ev:NULL,
        pgo==JNI_TRUE, (int32_t)tso, ffp==JNI_TRUE, pdata==JNI_TRUE, pin==JNI_TRUE, adpf==JNI_TRUE,
        (int32_t)rw, (int32_t)rh, (int32_t)fps, (int32_t)asp, asafe==JNI_TRUE, amult>0?(int32_t)amult:1 };
    int rc = aotx_w72c_start_session_ex(&o); free(ev); return (jint)rc;
}
#endif
