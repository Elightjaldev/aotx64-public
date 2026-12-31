#ifndef AOTX_W7_2B_INPUT_H
#define AOTX_W7_2B_INPUT_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AOTX_INPUT_RING_CAP    512U
#define AOTX_INPUT_MAX_SLOTS   4U
#define AOTX_INPUT_SHM_MAGIC   0x31504E49U /* "INP1" */
#define AOTX_INPUT_SHM_OFFSET  256U
#define AOTX_MBTN_LEFT 0x01U
#define AOTX_MBTN_RIGHT 0x02U
#define AOTX_MBTN_MIDDLE 0x04U
/* XInput button mask bits. */
enum {
    AOTX_XINPUT_DPAD_UP = 0x0001U, AOTX_XINPUT_DPAD_DOWN = 0x0002U, AOTX_XINPUT_DPAD_LEFT = 0x0004U, AOTX_XINPUT_DPAD_RIGHT = 0x0008U,
    AOTX_XINPUT_START = 0x0010U, AOTX_XINPUT_BACK = 0x0020U, AOTX_XINPUT_LTHUMB = 0x0040U, AOTX_XINPUT_RTHUMB = 0x0080U,
    AOTX_XINPUT_LB = 0x0100U, AOTX_XINPUT_RB = 0x0200U, AOTX_XINPUT_A = 0x1000U, AOTX_XINPUT_B = 0x2000U, AOTX_XINPUT_X = 0x4000U, AOTX_XINPUT_Y = 0x8000U
};

typedef enum aotx_mouse_mode { AOTX_MOUSE_DIRECT = 0, AOTX_MOUSE_TRACKPAD = 1, AOTX_MOUSE_FPS_RAW = 2 } aotx_mouse_mode_t;
typedef enum aotx_input_preset { AOTX_PRESET_EXPLORER = 0, AOTX_PRESET_XBOX = 1, AOTX_PRESET_PC_FPS = 2, AOTX_PRESET_PC_RTS = 3 } aotx_input_preset_t;
typedef enum aotx_input_ev_type {
    AOTX_EV_MOUSE_ABS = 1, AOTX_EV_MOUSE_REL = 2, AOTX_EV_MOUSE_BTN = 3,
    AOTX_EV_MOUSE_WHEEL = 4, AOTX_EV_KEY = 5, AOTX_EV_GAMEPAD = 6
} aotx_input_ev_type_t;

typedef struct aotx_xinput_state {
    uint8_t connected, slot, left_trigger, right_trigger;
    uint16_t buttons, _pad;
    int16_t thumb_lx, thumb_ly, thumb_rx, thumb_ry;
} aotx_xinput_state_t;

typedef struct aotx_input_event {
    uint32_t type, flags;
    float x, y;
    int32_t btn_or_vk, scan_or_wheel;
    aotx_xinput_state_t gp;
    uint16_t abs_x, abs_y; /* normalized viewport position */
    uint64_t ts_ns;
} aotx_input_event_t;

typedef struct aotx_input_config {
    aotx_input_preset_t preset;
    aotx_mouse_mode_t mouse_mode;
    float sens_x, sens_y, deadzone;
    bool rmb_toggle;
} aotx_input_config_t;

typedef struct aotx_input_stats {
    uint64_t enqueued, drained, dropped;
    uint32_t pending, preset, mouse_mode, rmb_latched;
    bool physical_gamepad_detected, touch_overlay_hidden;
    uint8_t connected_slots_mask;
} aotx_input_stats_t;

/* Local, coherent copy; concurrent access to the shared words must be atomic. */
typedef struct aotx_input_shm_mailbox {
    uint32_t magic, seq, preset, mouse_mode, buttons_mask;
    int32_t cursor_x, cursor_y, accum_dx, accum_dy, accum_wheel;
    aotx_xinput_state_t pads[AOTX_INPUT_MAX_SLOTS];
    uint32_t last_vk, last_scan, last_pressed, events_total;
} aotx_input_shm_mailbox_t;

#define INPUT_WORDS (sizeof(aotx_input_shm_mailbox_t) / sizeof(uint32_t))
typedef struct aotx_input_channel {
    uint8_t reserved[AOTX_INPUT_SHM_OFFSET];
    _Atomic uint32_t seq, words[INPUT_WORDS];
    _Atomic uint32_t head, tail, received_types, receiver_pid;
    aotx_input_event_t events[AOTX_INPUT_RING_CAP];
} aotx_input_channel_t;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2 && sizeof(aotx_input_shm_mailbox_t) % 4 == 0, "SHM words");
static inline bool aotx_input_snapshot(aotx_input_channel_t *c, aotx_input_shm_mailbox_t *out) {
    uint32_t words[INPUT_WORDS];
    for (unsigned tries = 0; tries < 100000u; ++tries) {
        uint32_t s1 = atomic_load_explicit(&c->seq, memory_order_acquire);
        if (s1 & 1u) continue;
        for (size_t i = 0; i < INPUT_WORDS; ++i) words[i] = atomic_load_explicit(&c->words[i], memory_order_acquire);
        if (s1 != atomic_load_explicit(&c->seq, memory_order_acquire)) continue;
        memcpy(out, words, sizeof(*out)); out->seq = s1;
        return out->magic == AOTX_INPUT_SHM_MAGIC;
    }
    return false;
}
typedef struct aotx_input_slot { _Atomic uint32_t seq; aotx_input_event_t ev; } aotx_input_slot_t;

typedef struct aotx_w72b_input {
    _Atomic uint32_t head, tail, meta_lock;
    _Atomic uint64_t enqueued_count, drained_count, dropped_count;
    bool keys[256];
    int32_t scans[256];
    aotx_input_slot_t slots[AOTX_INPUT_RING_CAP];
    aotx_input_config_t cfg;
    float bounds_w, bounds_h, cursor_x, cursor_y;
    int32_t accum_dx, accum_dy, accum_wheel;
    uint32_t buttons_mask, rmb_latched, last_vk, last_scan, last_pressed;
    bool physical_gamepad_detected, touch_overlay_hidden, touch_overlay_override;
    uint8_t connected_slots_mask;
    aotx_xinput_state_t pads[AOTX_INPUT_MAX_SLOTS];
} aotx_w72b_input_t;

void aotx_w72b_input_init(aotx_w72b_input_t *q);
void aotx_w72b_input_release_all(aotx_w72b_input_t *q);
void aotx_w72b_input_reset(aotx_w72b_input_t *q);
void aotx_w72b_input_set_bounds(aotx_w72b_input_t *q, float width, float height);
int  aotx_w72b_input_set_config(aotx_w72b_input_t *q, const aotx_input_config_t *cfg);
int  aotx_w72b_input_get_config(aotx_w72b_input_t *q, aotx_input_config_t *out);
int  aotx_w72b_input_push_mouse(aotx_w72b_input_t *q, aotx_mouse_mode_t mode, float x_or_dx, float y_or_dy, uint32_t buttons_mask, int32_t wheel_delta, bool is_relative);
int  aotx_w72b_input_push_trackpad_gesture(aotx_w72b_input_t *q, uint32_t fingers, bool tap, float dx, float dy, int32_t scroll_y);
int  aotx_w72b_input_push_fps_aim_fire(aotx_w72b_input_t *q, bool lmb_down, float dx, float dy);
int  aotx_w72b_input_push_rmb_action(aotx_w72b_input_t *q, bool pressed);
int  aotx_w72b_input_push_key(aotx_w72b_input_t *q, int32_t win_vk, int32_t scan_code, bool pressed);
int  aotx_w72b_input_push_gamepad(aotx_w72b_input_t *q, uint8_t slot, bool connected, uint16_t buttons, uint8_t lt, uint8_t rt, int16_t lx, int16_t ly, int16_t rx, int16_t ry, bool is_physical);
void aotx_w72b_input_set_touch_overlay_override(aotx_w72b_input_t *q, bool force_show);
bool aotx_w72b_input_pop_event(aotx_w72b_input_t *q, aotx_input_event_t *out);
int  aotx_w72b_input_get_gamepad(aotx_w72b_input_t *q, uint8_t slot, aotx_xinput_state_t *out);
void aotx_w72b_input_get_stats(aotx_w72b_input_t *q, aotx_input_stats_t *out);
int  aotx_w72b_input_sync_to_shm(aotx_w72b_input_t *q, void *shm_base, size_t hdr_bytes);

static inline int aotx_w72b_input_fps_aim_fire(aotx_w72b_input_t *q, bool d, float x, float y) { return aotx_w72b_input_push_fps_aim_fire(q, d, x, y); }
static inline int aotx_w72b_input_rmb_action(aotx_w72b_input_t *q, bool p) { return aotx_w72b_input_push_rmb_action(q, p); }

#ifdef __cplusplus
}
#endif
#endif /* AOTX_W7_2B_INPUT_H */
