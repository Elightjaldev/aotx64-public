/* W7-2b Block 2: Vulkan 5-Mode Fullscreen Presenter / Upscaler
 * (Off/Bilinear, SGSR 1 Fast, SGSR 1 HQ Edge-Dir, NIS, Integer/Sharp Pixel). */
#ifndef AOTX_W7_2B_UPSCALER_H
#define AOTX_W7_2B_UPSCALER_H

#include <stdbool.h>
#include <stdint.h>

typedef enum aotx_upscale_mode {
    AOTX_UPSCALE_OFF = 0, AOTX_UPSCALE_SGSR1 = 1, AOTX_UPSCALE_SGSR1_HQ = 2,
    AOTX_UPSCALE_NIS = 3, AOTX_UPSCALE_INTEGER = 4, AOTX_UPSCALE_MODE_COUNT = 5
} aotx_upscale_mode_t;

typedef enum aotx_render_preset {
    AOTX_RENDER_NATIVE = 0, AOTX_RENDER_540P = 1, AOTX_RENDER_720P = 2,
    AOTX_RENDER_900P = 3, AOTX_RENDER_1080P = 4, AOTX_RENDER_PRESET_COUNT = 5
} aotx_render_preset_t;

typedef enum aotx_aspect_mode {
    AOTX_ASPECT_FIT = 0, AOTX_ASPECT_FILL = 1, AOTX_ASPECT_16_9 = 2,
    AOTX_ASPECT_16_10 = 3, AOTX_ASPECT_4_3 = 4, AOTX_ASPECT_NATIVE = 5,
    AOTX_ASPECT_MODE_COUNT = 6
} aotx_aspect_mode_t;

typedef struct aotx_upscaler_stats {
    bool vulkan_active, pipelines_ready;
    uint32_t pipeline_count, active_mode, render_preset, active_aspect, dst_width, dst_height;
    float sharpness;
    uint64_t frames_presented, swapchain_recreates, fence_timeout_count;
    double last_pass_ms, p50_pass_ms, p99_pass_ms;
    char active_driver[16];
    char last_error[192];
} aotx_upscaler_stats_t;

typedef struct aotx_w72b_upscaler aotx_w72b_upscaler_t;

void aotx_w72b_upscaler_preset_dims(aotx_render_preset_t preset, int32_t *w_out, int32_t *h_out);
void aotx_w72b_upscaler_compute_viewport(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h,
                                         aotx_aspect_mode_t mode, int32_t *vx, int32_t *vy,
                                         uint32_t *vw, uint32_t *vh);
aotx_w72b_upscaler_t *aotx_w72b_upscaler_create(void);
void aotx_w72b_game_present(aotx_w72b_upscaler_t *u, bool game);
const char *aotx_w72b_present_info(aotx_w72b_upscaler_t *u);
void aotx_w72b_upscaler_destroy(aotx_w72b_upscaler_t *u);
int  aotx_w72b_upscaler_set_window(aotx_w72b_upscaler_t *u, void *native_window, int32_t width,
                                   int32_t height, const char *vk_lib_path);
void aotx_w72b_upscaler_detach_window(aotx_w72b_upscaler_t *u);
int  aotx_w72b_upscaler_set_config(aotx_w72b_upscaler_t *u, aotx_upscale_mode_t mode,
                                   float sharpness, aotx_render_preset_t preset);
int  aotx_w72b_upscaler_set_aspect(aotx_w72b_upscaler_t *u, aotx_aspect_mode_t aspect);
int  aotx_w72b_upscaler_present_rgba(aotx_w72b_upscaler_t *u, const uint8_t *rgba,
                                     uint32_t src_w, uint32_t src_h, uint32_t src_stride);
void aotx_w72b_upscaler_get_stats(aotx_w72b_upscaler_t *u, aotx_upscaler_stats_t *out);
void aotx_w72b_upscaler_reset_mode_stats(aotx_w72b_upscaler_t *u);

#endif /* AOTX_W7_2B_UPSCALER_H */
