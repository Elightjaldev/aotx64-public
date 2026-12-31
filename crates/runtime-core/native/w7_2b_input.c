/* W7-2b Lock-free MPMC Vyukov Input Queue, 3-Mode Mouse, XInput Slots 0..3 & SHM Mailbox.
 * DT_NEEDED <= {libc.so, libdl.so}, 0 libm, 0 x18/w18, 0 __emutls_get_address. */
#define _GNU_SOURCE
#include "w7_2b_input.h"
#include <errno.h>
#include <sched.h>
#include <string.h>
#include <time.h>

_Static_assert((AOTX_INPUT_RING_CAP & (AOTX_INPUT_RING_CAP - 1u)) == 0u, "ring cap pow2");
_Static_assert(sizeof(aotx_input_shm_mailbox_t) <= 4096u, "shm mailbox <= 4096B");

static uint64_t input_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static bool is_finite_f(float x) { uint32_t u; memcpy(&u, &x, 4); return (u & 0x7f800000u) != 0x7f800000u; }
static float clampf(float v, float lo, float hi) { return !is_finite_f(v) ? lo : (v < lo ? lo : (v > hi ? hi : v)); }
static int32_t wrap_add_i32(int32_t a, int32_t b) { return (int32_t)((uint32_t)a + (uint32_t)b); }
static float fast_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    uint32_t u; float g; memcpy(&u, &x, 4); u = (u >> 1) + 0x1fc00000u; memcpy(&g, &u, 4);
    g = 0.5f * (g + x / g); g = 0.5f * (g + x / g); return 0.5f * (g + x / g);
}
static float fast_hypot(float dx, float dy) {
    float ax = dx < 0.0f ? -dx : dx, ay = dy < 0.0f ? -dy : dy, mx = ax > ay ? ax : ay;
    return mx == 0.0f ? 0.0f : mx * fast_sqrtf(1.0f + ((ax < ay ? ax : ay) / mx) * ((ax < ay ? ax : ay) / mx));
}
static void meta_lock(aotx_w72b_input_t *q) { while (atomic_exchange_explicit(&q->meta_lock, 1u, memory_order_acquire)) sched_yield(); }
static void meta_unlock(aotx_w72b_input_t *q) { atomic_store_explicit(&q->meta_lock, 0u, memory_order_release); }

/* Lock-free bounded MPMC Vyukov enqueue. */
static int ring_push(aotx_w72b_input_t *q, const aotx_input_event_t *ev) {
    uint32_t pos = atomic_load_explicit(&q->head, memory_order_relaxed);
    for (;;) {
        aotx_input_slot_t *s = &q->slots[pos & (AOTX_INPUT_RING_CAP - 1u)];
        int32_t diff = (int32_t)(atomic_load_explicit(&s->seq, memory_order_acquire) - pos);
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(&q->head, &pos, pos + 1u, memory_order_relaxed, memory_order_relaxed)) {
                s->ev = *ev;
                atomic_store_explicit(&s->seq, pos + 1u, memory_order_release);
                atomic_fetch_add_explicit(&q->enqueued_count, 1u, memory_order_relaxed);
                return 0;
            }
        } else if (diff < 0) { atomic_fetch_add_explicit(&q->dropped_count, 1u, memory_order_relaxed); return -EAGAIN; }
        else pos = atomic_load_explicit(&q->head, memory_order_relaxed);
    }
}

void aotx_w72b_input_init(aotx_w72b_input_t *q) {
    if (!q) return;
    memset(q, 0, sizeof(*q));
    atomic_init(&q->head, 0u); atomic_init(&q->tail, 0u); atomic_init(&q->meta_lock, 0u);
    atomic_init(&q->enqueued_count, 0u); atomic_init(&q->drained_count, 0u); atomic_init(&q->dropped_count, 0u);
    for (uint32_t i = 0; i < AOTX_INPUT_RING_CAP; ++i) atomic_init(&q->slots[i].seq, i);
    q->cfg = (aotx_input_config_t){ AOTX_PRESET_EXPLORER, AOTX_MOUSE_DIRECT, 1.0f, 1.0f, 0.25f, false };
    q->bounds_w = 1920.0f; q->bounds_h = 1080.0f;
}
void aotx_w72b_input_reset(aotx_w72b_input_t *q) { aotx_w72b_input_init(q); }

void aotx_w72b_input_set_bounds(aotx_w72b_input_t *q, float width, float height) {
    if (!q) return;
    meta_lock(q); if (is_finite_f(width) && width > 0.0f) q->bounds_w = width; if (is_finite_f(height) && height > 0.0f) q->bounds_h = height; meta_unlock(q);
}

int aotx_w72b_input_set_config(aotx_w72b_input_t *q, const aotx_input_config_t *cfg) {
    if (!q || !cfg || (uint32_t)cfg->preset > (uint32_t)AOTX_PRESET_PC_RTS ||
        (uint32_t)cfg->mouse_mode > (uint32_t)AOTX_MOUSE_FPS_RAW ||
        !is_finite_f(cfg->sens_x) || !is_finite_f(cfg->sens_y) || !is_finite_f(cfg->deadzone)) return -EINVAL;
    meta_lock(q);
    q->cfg.preset = cfg->preset; q->cfg.mouse_mode = cfg->mouse_mode;
    q->cfg.sens_x = clampf(cfg->sens_x, 0.05f, 20.0f); q->cfg.sens_y = clampf(cfg->sens_y, 0.05f, 20.0f);
    q->cfg.deadzone = clampf(cfg->deadzone, 0.0f, 100.0f); q->cfg.rmb_toggle = cfg->rmb_toggle;
    if (!q->cfg.rmb_toggle) q->rmb_latched = 0u;
    meta_unlock(q);
    return 0;
}

int aotx_w72b_input_get_config(aotx_w72b_input_t *q, aotx_input_config_t *out) {
    if (!q || !out) return -EINVAL;
    meta_lock(q); *out = q->cfg; meta_unlock(q); return 0;
}

int aotx_w72b_input_push_mouse(aotx_w72b_input_t *q, aotx_mouse_mode_t mode, float x_or_dx,
                               float y_or_dy, uint32_t buttons_mask, int32_t wheel_delta, bool is_relative) {
    if (!q || !is_finite_f(x_or_dx) || !is_finite_f(y_or_dy) || (uint32_t)mode > (uint32_t)AOTX_MOUSE_FPS_RAW) return -EINVAL;
    (void)is_relative;
    uint64_t ts = input_now_ns();
    aotx_input_event_t move_ev = {0}, btn_ev = {0}, whl_ev = {0};
    bool emit_move = false, emit_btn = false, emit_whl = (wheel_delta != 0);
    meta_lock(q);
    uint32_t prev_btns = q->buttons_mask; q->buttons_mask = buttons_mask;
    if (buttons_mask != prev_btns) {
        emit_btn = true;
        btn_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_BTN, .flags = buttons_mask ^ prev_btns, .btn_or_vk = (int32_t)buttons_mask, .ts_ns = ts };
    }
    if (mode == AOTX_MOUSE_DIRECT) {
        q->cursor_x = clampf(x_or_dx, 0.0f, q->bounds_w); q->cursor_y = clampf(y_or_dy, 0.0f, q->bounds_h);
        emit_move = true;
        move_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_ABS,
            .abs_x = (uint16_t)(65535.0f * (q->cursor_x / q->bounds_w)),
            .abs_y = (uint16_t)(65535.0f * (q->cursor_y / q->bounds_h)), .flags = (uint32_t)mode, .x = q->cursor_x, .y = q->cursor_y, .btn_or_vk = (int32_t)buttons_mask, .ts_ns = ts };
    } else if (mode == AOTX_MOUSE_TRACKPAD) {
        float gain = 1.0f + clampf(fast_hypot(x_or_dx, y_or_dy) * 0.04f, 0.0f, 2.5f);
        float adx = clampf(x_or_dx * gain * q->cfg.sens_x, -1e6f, 1e6f), ady = clampf(y_or_dy * gain * q->cfg.sens_y, -1e6f, 1e6f);
        if (adx != 0.0f || ady != 0.0f) {
            q->cursor_x = clampf(q->cursor_x + adx, 0.0f, q->bounds_w); q->cursor_y = clampf(q->cursor_y + ady, 0.0f, q->bounds_h);
            q->accum_dx = wrap_add_i32(q->accum_dx, (int32_t)adx); q->accum_dy = wrap_add_i32(q->accum_dy, (int32_t)ady);
            emit_move = true;
            move_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_REL, .flags = (uint32_t)mode, .x = adx, .y = ady, .btn_or_vk = (int32_t)buttons_mask, .ts_ns = ts };
        }
    } else if (fast_hypot(x_or_dx, y_or_dy) >= q->cfg.deadzone && (x_or_dx != 0.0f || y_or_dy != 0.0f)) {
        float sdx = clampf(x_or_dx * q->cfg.sens_x, -1e6f, 1e6f), sdy = clampf(y_or_dy * q->cfg.sens_y, -1e6f, 1e6f);
        q->accum_dx = wrap_add_i32(q->accum_dx, (int32_t)sdx); q->accum_dy = wrap_add_i32(q->accum_dy, (int32_t)sdy);
        emit_move = true;
        move_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_REL, .flags = (uint32_t)mode, .x = sdx, .y = sdy, .btn_or_vk = (int32_t)buttons_mask, .ts_ns = ts };
    }
    if (emit_whl) { q->accum_wheel = wrap_add_i32(q->accum_wheel, wheel_delta); whl_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_WHEEL, .scan_or_wheel = wheel_delta, .ts_ns = ts }; }
    meta_unlock(q);
    int rc = 0, r;
    if (emit_move && (r = ring_push(q, &move_ev)) < 0) rc = r;
    if (emit_btn && (r = ring_push(q, &btn_ev)) < 0 && rc == 0) rc = r;
    if (emit_whl && (r = ring_push(q, &whl_ev)) < 0 && rc == 0) rc = r;
    return rc;
}

int aotx_w72b_input_push_trackpad_gesture(aotx_w72b_input_t *q, uint32_t fingers, bool tap, float dx, float dy, int32_t scroll_y) {
    if (!q || !is_finite_f(dx) || !is_finite_f(dy)) return -EINVAL;
    uint64_t ts = input_now_ns();
    if (tap) {
        int32_t btn = (int32_t)((fingers >= 2u) ? AOTX_MBTN_RIGHT : AOTX_MBTN_LEFT);
        aotx_input_event_t dn = { .type = AOTX_EV_MOUSE_BTN, .flags = (unsigned)btn, .btn_or_vk = btn, .ts_ns = ts };
        aotx_input_event_t up = { .type = AOTX_EV_MOUSE_BTN, .flags = (unsigned)btn, .btn_or_vk = 0, .ts_ns = ts };
        int r1 = ring_push(q, &dn), r2 = ring_push(q, &up);
        return r1 < 0 ? r1 : r2;
    }
    if (fingers >= 2u && scroll_y != 0) {
        meta_lock(q); q->accum_wheel = wrap_add_i32(q->accum_wheel, scroll_y); meta_unlock(q);
        aotx_input_event_t wh = { .type = AOTX_EV_MOUSE_WHEEL, .scan_or_wheel = scroll_y, .ts_ns = ts };
        return ring_push(q, &wh);
    }
    meta_lock(q); uint32_t btns = q->buttons_mask; meta_unlock(q);
    return aotx_w72b_input_push_mouse(q, AOTX_MOUSE_TRACKPAD, dx, dy, btns, scroll_y, true);
}

int aotx_w72b_input_push_fps_aim_fire(aotx_w72b_input_t *q, bool lmb_down, float dx, float dy) {
    if (!q || !is_finite_f(dx) || !is_finite_f(dy)) return -EINVAL;
    uint64_t ts = input_now_ns();
    aotx_input_event_t btn_ev = { .type = AOTX_EV_MOUSE_BTN, .flags = AOTX_MBTN_LEFT, .btn_or_vk = lmb_down ? AOTX_MBTN_LEFT : 0, .ts_ns = ts }, rel_ev = {0};
    bool emit_rel = false;
    meta_lock(q);
    if (lmb_down) q->buttons_mask |= AOTX_MBTN_LEFT; else q->buttons_mask &= ~AOTX_MBTN_LEFT;
    uint32_t btns = q->buttons_mask;
    if (fast_hypot(dx, dy) >= q->cfg.deadzone && (dx != 0.0f || dy != 0.0f)) {
        float sdx = clampf(dx * q->cfg.sens_x, -1e6f, 1e6f), sdy = clampf(dy * q->cfg.sens_y, -1e6f, 1e6f);
        q->accum_dx = wrap_add_i32(q->accum_dx, (int32_t)sdx); q->accum_dy = wrap_add_i32(q->accum_dy, (int32_t)sdy);
        emit_rel = true;
        rel_ev = (aotx_input_event_t){ .type = AOTX_EV_MOUSE_REL, .flags = (uint32_t)AOTX_MOUSE_FPS_RAW, .x = sdx, .y = sdy, .btn_or_vk = (int32_t)btns, .ts_ns = ts };
    }
    meta_unlock(q);
    int r1 = ring_push(q, &btn_ev), r2 = emit_rel ? ring_push(q, &rel_ev) : 0;
    return r1 < 0 ? r1 : r2;
}

int aotx_w72b_input_push_rmb_action(aotx_w72b_input_t *q, bool pressed) {
    if (!q) return -EINVAL;
    bool emit = false, state = false;
    meta_lock(q);
    if (q->cfg.rmb_toggle) { if (pressed) { q->rmb_latched ^= 1u; state = q->rmb_latched != 0u; emit = true; } }
    else { q->rmb_latched = pressed ? 1u : 0u; state = pressed; emit = true; }
    if (emit) { if (state) q->buttons_mask |= AOTX_MBTN_RIGHT; else q->buttons_mask &= ~AOTX_MBTN_RIGHT; }
    meta_unlock(q);
    if (!emit) return 0;
    aotx_input_event_t ev = { .type = AOTX_EV_MOUSE_BTN, .flags = AOTX_MBTN_RIGHT, .btn_or_vk = state ? AOTX_MBTN_RIGHT : 0, .ts_ns = input_now_ns() };
    return ring_push(q, &ev);
}

int aotx_w72b_input_push_key(aotx_w72b_input_t *q, int32_t win_vk, int32_t scan_code, bool pressed) {
    if (!q || win_vk <= 0 || win_vk > 0xFF) return -EINVAL;
    meta_lock(q); q->keys[win_vk] = pressed; q->scans[win_vk] = scan_code; q->last_vk = (uint32_t)win_vk; q->last_scan = (uint32_t)scan_code; q->last_pressed = pressed ? 1u : 0u; meta_unlock(q);
    aotx_input_event_t ev = { .type = AOTX_EV_KEY, .flags = pressed ? 1u : 0u, .btn_or_vk = win_vk, .scan_or_wheel = scan_code, .ts_ns = input_now_ns() };
    return ring_push(q, &ev);
}

int aotx_w72b_input_push_gamepad(aotx_w72b_input_t *q, uint8_t slot, bool connected, uint16_t buttons,
                                 uint8_t lt, uint8_t rt, int16_t lx, int16_t ly, int16_t rx, int16_t ry, bool is_physical) {
    if (!q || slot >= AOTX_INPUT_MAX_SLOTS) return -EINVAL;
    aotx_xinput_state_t st = { connected ? 1u : 0u, slot, lt, rt, buttons, 0u, lx, ly, rx, ry };
    meta_lock(q);
    q->pads[slot] = st;
    if (connected) q->connected_slots_mask |= (uint8_t)(1u << slot); else q->connected_slots_mask &= (uint8_t)~(1u << slot);
    if (is_physical) { q->physical_gamepad_detected = true; if (!q->touch_overlay_override) q->touch_overlay_hidden = true; }
    meta_unlock(q);
    aotx_input_event_t ev = { .type = AOTX_EV_GAMEPAD, .flags = is_physical ? 1u : 0u, .gp = st, .ts_ns = input_now_ns() };
    return ring_push(q, &ev);
}

void aotx_w72b_input_set_touch_overlay_override(aotx_w72b_input_t *q, bool force_show) {
    if (!q) return;
    meta_lock(q); q->touch_overlay_override = force_show; q->touch_overlay_hidden = force_show ? false : q->physical_gamepad_detected; meta_unlock(q);
}

bool aotx_w72b_input_pop_event(aotx_w72b_input_t *q, aotx_input_event_t *out) {
    if (!q || !out) return false;
    uint32_t pos = atomic_load_explicit(&q->tail, memory_order_relaxed);
    for (;;) {
        aotx_input_slot_t *s = &q->slots[pos & (AOTX_INPUT_RING_CAP - 1u)];
        int32_t diff = (int32_t)(atomic_load_explicit(&s->seq, memory_order_acquire) - (pos + 1u));
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(&q->tail, &pos, pos + 1u, memory_order_relaxed, memory_order_relaxed)) {
                *out = s->ev;
                atomic_store_explicit(&s->seq, pos + AOTX_INPUT_RING_CAP, memory_order_release);
                atomic_fetch_add_explicit(&q->drained_count, 1u, memory_order_relaxed);
                return true;
            }
        } else if (diff < 0) return false;
        else pos = atomic_load_explicit(&q->tail, memory_order_relaxed);
    }
}

int aotx_w72b_input_get_gamepad(aotx_w72b_input_t *q, uint8_t slot, aotx_xinput_state_t *out) {
    if (!q || !out || slot >= AOTX_INPUT_MAX_SLOTS) return -EINVAL;
    meta_lock(q); *out = q->pads[slot]; meta_unlock(q); return 0;
}

void aotx_w72b_input_get_stats(aotx_w72b_input_t *q, aotx_input_stats_t *out) {
    if (!q || !out) return;
    memset(out, 0, sizeof(*out));
    uint64_t enq = atomic_load_explicit(&q->enqueued_count, memory_order_relaxed), drn = atomic_load_explicit(&q->drained_count, memory_order_relaxed);
    out->enqueued = enq; out->drained = drn; out->dropped = atomic_load_explicit(&q->dropped_count, memory_order_relaxed);
    uint64_t pend = (enq > drn) ? (enq - drn) : 0u;
    out->pending = (uint32_t)(pend > AOTX_INPUT_RING_CAP ? AOTX_INPUT_RING_CAP : pend);
    meta_lock(q);
    out->preset = (uint32_t)q->cfg.preset; out->mouse_mode = (uint32_t)q->cfg.mouse_mode; out->rmb_latched = q->rmb_latched;
    out->physical_gamepad_detected = q->physical_gamepad_detected; out->touch_overlay_hidden = q->touch_overlay_hidden;
    out->connected_slots_mask = q->connected_slots_mask;
    meta_unlock(q);
}

void aotx_w72b_input_release_all(aotx_w72b_input_t *q) {
    if (!q) return;
    int32_t scans[256]; bool keys[256], pads[AOTX_INPUT_MAX_SLOTS]; uint32_t btns;
    meta_lock(q);
    q->rmb_latched = 0u; btns = q->buttons_mask;
    memcpy(keys, q->keys, sizeof(keys)); memcpy(scans, q->scans, sizeof(scans));
    for (uint32_t i = 0; i < AOTX_INPUT_MAX_SLOTS; ++i) pads[i] = q->pads[i].connected != 0u;
    meta_unlock(q);
    if (btns) (void)aotx_w72b_input_push_mouse(q, AOTX_MOUSE_FPS_RAW, 0, 0, 0, 0, true);
    for (int k = 1; k < 256; ++k) if (keys[k]) (void)aotx_w72b_input_push_key(q, k, scans[k], false);
    for (uint8_t i = 0; i < AOTX_INPUT_MAX_SLOTS; ++i) if (pads[i])
        (void)aotx_w72b_input_push_gamepad(q, i, true, 0, 0, 0, 0, 0, 0, 0, false);
}

int aotx_w72b_input_sync_to_shm(aotx_w72b_input_t *q, void *shm_base, size_t hdr_bytes) {
    if (!q || !shm_base || hdr_bytes < sizeof(aotx_input_channel_t)) return -EINVAL;
    aotx_input_shm_mailbox_t mb; memset(&mb, 0, sizeof(mb));
    meta_lock(q);
    aotx_input_channel_t *c = shm_base;
    uint32_t h = atomic_load_explicit(&c->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&c->tail, memory_order_acquire);
    while (h - tail < AOTX_INPUT_RING_CAP && aotx_w72b_input_pop_event(q, &c->events[h % AOTX_INPUT_RING_CAP])) ++h;
    atomic_store_explicit(&c->head, h, memory_order_release);
    mb.magic = AOTX_INPUT_SHM_MAGIC;
    mb.preset = (uint32_t)q->cfg.preset; mb.mouse_mode = (uint32_t)q->cfg.mouse_mode; mb.buttons_mask = q->buttons_mask;
    mb.cursor_x = (int32_t)q->cursor_x; mb.cursor_y = (int32_t)q->cursor_y;
    mb.accum_dx = q->accum_dx; mb.accum_dy = q->accum_dy; mb.accum_wheel = q->accum_wheel;
    memcpy(mb.pads, q->pads, sizeof(mb.pads));
    mb.last_vk = q->last_vk; mb.last_scan = q->last_scan; mb.last_pressed = q->last_pressed;
    mb.events_total = (uint32_t)atomic_load_explicit(&q->enqueued_count, memory_order_relaxed);
    uint32_t words[INPUT_WORDS]; memcpy(words, &mb, sizeof(words));
    atomic_fetch_add_explicit(&c->seq, 1, memory_order_release);
    /* Release/acquire per word: seeing new data also orders the odd version. */
    for (size_t i = 0; i < INPUT_WORDS; ++i) atomic_store_explicit(&c->words[i], words[i], memory_order_release);
    atomic_fetch_add_explicit(&c->seq, 1, memory_order_release);
    meta_unlock(q);
    return 0;
}
