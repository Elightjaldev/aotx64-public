#ifndef AOTX_W7_2A_LAUNCHER_JNI_H
#define AOTX_W7_2A_LAUNCHER_JNI_H

#include "w7_1_platform.h"
#include "w7_2b_audio.h"
#include "w7_2b_input.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Surface Frame Bridge IPC Protocol (AF_UNIX abstract socket + memfd). */
#define AOTX_SURF_MAGIC       0x31465441U /* "ATF1" */
#define AOTX_SURF_PROTO_VER   2U
#define AOTX_SURF_SLOTS       2U
#define AOTX_SURF_HDR_BYTES   131072U
#define AOTX_SURF_MAX_W       2560U
#define AOTX_SURF_MAX_H       1440U
#define AOTX_SURF_SLOT_BYTES  (AOTX_SURF_MAX_W * AOTX_SURF_MAX_H * 4U)
#define AOTX_SURF_SHM_TOTAL   (AOTX_SURF_HDR_BYTES + AOTX_SURF_SLOTS * AOTX_SURF_SLOT_BYTES)

typedef struct { aotx_input_channel_t input; aotx_pcm_shm_t pcm; _Atomic uint32_t delivered, failed; } aotx_surface_channels_t;
_Static_assert(sizeof(aotx_surface_channels_t) <= AOTX_SURF_HDR_BYTES, "header overflow");
int aotx_w72b_ipc_selftest(void);
typedef struct aotx_surf_hello {
    uint32_t magic, version, shm_total_bytes, slot_bytes;
} aotx_surf_hello_t;

/* SCM_RIGHTS installs descriptors even if a stream read returns a short header. */
static inline int aotx_recv_hello(int fd, aotx_surf_hello_t *h) {
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl = {0};
    struct iovec vec = { h, sizeof(*h) };
    struct msghdr m = {.msg_iov=&vec, .msg_iovlen=1, .msg_control=ctrl.buf, .msg_controllen=sizeof(ctrl.buf)};
    ssize_t n; do { n=recvmsg(fd,&m,MSG_CMSG_CLOEXEC | MSG_WAITALL); } while (n<0 && errno==EINTR);
    if (n<0) return -1;
    bool ok = n==(ssize_t)sizeof(*h) && !(m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) &&
              h->magic==AOTX_SURF_MAGIC && h->version==AOTX_SURF_PROTO_VER &&
              h->slot_bytes && !(h->slot_bytes & 3) && h->slot_bytes <= AOTX_SURF_SLOT_BYTES &&
              h->shm_total_bytes == AOTX_SURF_HDR_BYTES + AOTX_SURF_SLOTS * h->slot_bytes;
    int received = -1;
    for (struct cmsghdr *c=CMSG_FIRSTHDR(&m); c; c=CMSG_NXTHDR(&m,c)) {
        if (c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) continue;
        for (size_t i=0; CMSG_LEN(i+sizeof(int))<=c->cmsg_len; i+=sizeof(int)) {
            int right; memcpy(&right, (char *)CMSG_DATA(c)+i, sizeof(right));
            if (received<0) received=right;
            else { close(right); ok=false; }
        }
    }
    struct stat st;
    if (ok && received >= 0 && (fstat(received, &st) || st.st_size != h->shm_total_bytes)) ok = false;
    if (!ok && received>=0) { close(received); return -1; }
    return received;
}
int aotx_finish_import(const char *dir, const char *tmp, const char *name, int64_t size);

typedef struct aotx_surf_frame_msg {
    uint32_t magic, seq, slot, width, height, stride_bytes, flags, _pad;
    uint64_t timestamp_ns;
} aotx_surf_frame_msg_t;

typedef struct aotx_surf_ack_msg {
    uint32_t magic, ack_seq, host_width, host_height, paused, flags;
} aotx_surf_ack_msg_t;

/* AOTX_CACHE_KEY_V1 & .aot.hwcap Integrity Manager. */
#define AOTX_W72A_MAX_AOT_BYTES (64U << 20)
#define AOTX_W72A_COMPILER_VER  "0.1.0"

typedef struct aotx_cache_key_params {
    const char *pe_sha256_hex, *compiler_version, *tso_mode, *pgo_sha256_hex;
    uint32_t    fast_fp, pdata_stack_opt, target_page_size;
    uint64_t    required_hwcap, required_hwcap2;
} aotx_cache_key_params_t;

void    aotx_w72a_sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[65]);
int     aotx_w72a_sha256_file_hex(const char *path, size_t max_bytes, char out_hex[65]);
int     aotx_w72a_cache_key_v1(const aotx_cache_key_params_t *p, char out_hex[65]);
int     aotx_w72a_verify_aot_sidecar(const char *aot_path, const char *hwcap_path,
                                     const char *expected_pe_sha256, aotx_hwcap_meta_t *meta_out,
                                     char *err_out, size_t err_cap);
int     aotx_w72a_cache_store(const char *cache_dir, const char *aot_src, const char *hwcap_src,
                              const char *expected_pe_sha256, char *cached_aot_out, size_t cached_aot_cap,
                              char *cached_hwcap_out, size_t cached_hwcap_cap, char *cache_key_out,
                              size_t cache_key_cap, char *err_out, size_t err_cap);
int     aotx_w72a_cache_lookup(const char *cache_dir, const char *cache_key_hex,
                               const char *expected_pe_sha256, char *aot_path_out, size_t aot_path_cap,
                               char *hwcap_path_out, size_t hwcap_path_cap, char *err_out, size_t err_cap);
int64_t aotx_w72a_cache_size_bytes(const char *cache_dir);
int     aotx_w72a_cache_clear(const char *cache_dir);

/* Launcher Lifecycle & Surface State Machine (host-testable + JNI-backed). */
typedef int (*aotx_w72a_present_cb_t)(void *surface_handle, const uint8_t *rgba,
                                      uint32_t width, uint32_t height, uint32_t stride_bytes, void *user);
void aotx_w72a_set_test_present_cb(aotx_w72a_present_cb_t cb, void *user);
int  aotx_w72a_init_env(const char *files_dir, const char *cache_dir, const char *native_lib_dir);
int  aotx_w72a_start_session(const char *exe_path, const char *aot_path, bool enable_pgo,
                             bool enable_lrcpc2, bool enable_fast_fp, bool enable_pin_topology,
                             bool enable_adpf, int render_width, int render_height);
void aotx_w72a_stop_session(void);
int  aotx_w72a_set_surface_handle(void *native_window, int width, int height);
int  aotx_w72a_surface_changed_handle(void *native_window, int width, int height);
void aotx_w72a_surface_destroyed(void);
void aotx_w72a_on_pause(void);
void aotx_w72a_on_resume(void);
int  aotx_w72a_submit_frame_rgba(const uint8_t *rgba, uint32_t width, uint32_t height,
                                 uint32_t stride_bytes, uint64_t timestamp_ns);
int  aotx_w72a_get_telemetry_json(char *out, size_t out_cap);
int  aotx_w72a_get_runtime_info_json(char *out, size_t out_cap);

/* W7-2b Vertical Slice Extensions (Upscaler, Driver Policy, AAudio, Input, Flat Metrics). */
typedef int (*aotx_w72b_upscaler_bind_cb_t)(void *upscaler, void *win, int32_t width, int32_t height, const char *vk_lib_path);
void aotx_w72b_set_test_upscaler_bind_cb(aotx_w72b_upscaler_bind_cb_t cb);
int  aotx_w72b_set_upscaler_config(int mode, float sharpness, int render_preset);
int  aotx_w72b_configure_vulkan_driver(int policy, const char *custom_driver_path);
int  aotx_w72b_run_driver_fallback_selftest(const char *files_dir);
int  aotx_w72b_audio_selftest(void);
int  aotx_w72b_send_mouse_event(int mode, float x_or_dx, float y_or_dy, int buttons_mask, int wheel_delta, bool is_relative);
int  aotx_w72b_send_key_event(int win_vk, int scan_code, bool pressed);
int  aotx_w72b_send_gamepad_state(int slot, bool connected, int buttons_mask, int lt, int rt, int lx, int ly, int rx, int ry, bool is_physical);
int  aotx_w72b_set_input_preset(int preset, int mouse_mode, float sens_x, float sens_y, float deadzone, bool rmb_toggle);
int  aotx_w72b_get_metrics_snapshot(float *out_floats, size_t float_cap, int32_t *out_ints, size_t int_cap);

#define AOTX_MET_F_LEN_64           16U
#define AOTX_MET_I_LEN_64           90U
#define AOTX_MET_L_LEN              13U
#define AOTX_MET_ENGINE_AOTX64      0
#define AOTX_MET_ENGINE_FEX         1
#define AOTX_MET_ENGINE_BOX64       2
#define AOTX_MET_BACKEND_UNKNOWN    0
#define AOTX_MET_BACKEND_DXVK       1
#define AOTX_MET_BACKEND_D3D9       2
#define AOTX_MET_BACKEND_VK         3
#define AOTX_MET_L_AOT_HITS         0U
#define AOTX_MET_L_STAGE1_STEPS     1U
#define AOTX_MET_L_FRAMES           2U
#define AOTX_MET_L_SWAPCHAIN_RECR   3U
#define AOTX_MET_L_JIT_HITS         4U
#define AOTX_MET_L_JIT_BLOCKS       5U
#define AOTX_MET_L_DCACHE_HITS      6U
#define AOTX_MET_L_DCACHE_LOAD_HITS 7U
#define AOTX_MET_L_EC_EXITS         8U
#define AOTX_MET_L_AHB_STAGED       9U
#define AOTX_MET_L_AAUDIO_XRUNS     10U
#define AOTX_MET_L_BTCPU_SIM_CALLS  11U
#define AOTX_MET_L_AHB_FRAMES       12U

int  aotx_w72b_get_metrics_snapshot64(float *out_floats, size_t float_cap,
                                      int32_t *out_ints, size_t int_cap,
                                      int64_t *out_longs, size_t long_cap);
int  aotx_w72b_format_metrics_csv_row64(char *out, size_t out_cap, int64_t ts_ms,
                                        const float *f, size_t fcap,
                                        const int32_t *iv, size_t icap,
                                        const int64_t *lv, size_t lcap,
                                        float watts, float temp_c);

/* W7-2c Standalone Launcher Extensions (Launch modes, D:\, Env filter, Aspect, Audio, Diagnostics). */
typedef enum aotx_launch_mode {
    AOTX_LAUNCH_MODE_GAME = 0, AOTX_LAUNCH_MODE_EXPLORER = 1,
    AOTX_LAUNCH_MODE_WINECFG = 2, AOTX_LAUNCH_MODE_TASKMGR = 3
} aotx_launch_mode_t;

typedef struct aotx_w72c_session_opts {
    int32_t     launch_mode;
    const char *exe_path, *aot_path, *cwd, *args, *env_kv;
    bool        enable_pgo;
    int32_t     tso_mode; /* 0=off, 1=lrcpc2, 2=barrier */
    bool        enable_fast_fp, pdata_stack_opt, enable_pin_topology, enable_adpf;
    int32_t     render_width, render_height, fps_limit, aspect_mode;
    bool        audio_safe;
    int32_t     audio_buf_mult;
} aotx_w72c_session_opts_t;

typedef struct aotx_sb_input_ctx {
    _Atomic uint64_t events_total, mouse_events, key_events, gamepad_events;
    _Atomic int32_t  cursor_x, cursor_y, rel_dx_accum, rel_dy_accum, wheel_accum;
    _Atomic uint32_t mouse_buttons, key_bitmap[8];
    _Atomic uint32_t gp_connected_mask, gp_buttons[AOTX_INPUT_MAX_SLOTS], gp_triggers[AOTX_INPUT_MAX_SLOTS];
    _Atomic int32_t  gp_axes[AOTX_INPUT_MAX_SLOTS][4];
} aotx_sb_input_ctx_t;

const aotx_sb_input_ctx_t *aotx_sb_get_input_ctx(void);
int  aotx_finish_import_ext(const char *dir, const char *tmp, const char *name, int64_t size, const char *required_ext);
#define AOTX_SHARED_GAMES "/storage/emulated/0/games"
/* app_games is trusted Context.getExternalFilesDir("games"), never a user path. */
int aotx_w82_mount_games(const char *app_games, bool manager);
bool aotx_w82_shared_root(const char *path, bool manager);
int  aotx_w72c_validate_env_line(const char *line, char *key_out, size_t kcap, char *val_out, size_t vcap);
int  aotx_w72c_start_session_ex(const aotx_w72c_session_opts_t *opts);
int  aotx_w72c_set_aspect_mode(int aspect_mode);
int  aotx_w72c_set_audio_config(bool safe_mode, int32_t buf_mult);
int  aotx_w72c_set_dcache_exec(bool enable);
int  aotx_w72c_get_stderr_tail(char *out, size_t out_cap, int max_lines);
int  aotx_w72c_list_aot_cache_json(const char *cache_dir, char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif
#endif /* AOTX_W7_2A_LAUNCHER_JNI_H */
