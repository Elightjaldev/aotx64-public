#define _GNU_SOURCE
#include "w10_va.h"
#include "w9_audio_aaudio.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
enum { AA_OK = 0, AA_ERR_DISC = -899, AA_FMT_I16 = 1, AA_FMT_F32 = 2, AA_SHARED = 1, AA_PERF_NONE = 10, AA_LOW_LAT = 12 };
enum { S_CREATE = 0, S_FMT, S_CH, S_RATE, S_PERF, S_SHARE, S_DCB, S_ECB, S_OPEN,
       S_DEL, S_START, S_PAUSE, S_STOP, S_CLOSE, S_GPERF, S_GRATE, S_GBURST, S_COUNT };
#define RING_MASK (AOTX_AUDIO_RING_FRAMES - 1u)
#define LD(x) atomic_load_explicit(&(x), memory_order_acquire)
#define LDR(x) atomic_load_explicit(&(x), memory_order_relaxed)
#define ST(x, v) atomic_store_explicit(&(x), (v), memory_order_release)
#define FN(a, i, ty) ((ty)(uintptr_t)(a)->aa_syms[(i)])
#define CALL1(a, i, arg) FN((a), (i), int32_t (*)(void *))((arg))
#define BSET(a, i, b, v) FN((a), (i), void (*)(void *, int32_t))((b), (v))
typedef int32_t (*aa_dcb_t)(void *, void *, void *, int32_t);
typedef void (*aa_ecb_t)(void *, void *, int32_t);
static bool load_syms(aotx_w72b_audio_t *a, void *h) {
    static const char *const k_sym[S_COUNT] = {
        "AAudio_createStreamBuilder", "AAudioStreamBuilder_setFormat", "AAudioStreamBuilder_setChannelCount",
        "AAudioStreamBuilder_setSampleRate", "AAudioStreamBuilder_setPerformanceMode", "AAudioStreamBuilder_setSharingMode",
        "AAudioStreamBuilder_setDataCallback", "AAudioStreamBuilder_setErrorCallback", "AAudioStreamBuilder_openStream",
        "AAudioStreamBuilder_delete", "AAudioStream_requestStart", "AAudioStream_requestPause",
        "AAudioStream_requestStop", "AAudioStream_close", "AAudioStream_getPerformanceMode",
        "AAudioStream_getSampleRate", "AAudioStream_getFramesPerBurst"
    };
    for (int i = 0; i < S_COUNT; ++i) if (!(a->aa_syms[i] = dlsym(h, k_sym[i]))) return false;
    a->fn_set_buf_size = dlsym(h, "AAudioStream_setBufferSizeInFrames");
    return true;
}
static size_t consume_lockfree(aotx_w72b_audio_t *a, void *out, size_t frames, bool as_i16) {
    atomic_fetch_add_explicit(&a->callbacks, 1u, memory_order_relaxed);
    uint32_t ch = (uint32_t)LDR(a->channels);
    if (ch == 0u || ch > AOTX_AUDIO_MAX_CH) ch = 2u;
    size_t sb = as_i16 ? sizeof(int16_t) : sizeof(float);
    if (LD(a->paused) || !LD(a->running) || !a->ring) { if (out && frames) memset(out, 0, frames * ch * sb); return 0u; }
    aotx_pcm_shm_t *p = a->pcm;
    if (p && out && ch==2 && !as_i16) return w9_render(a,out,frames);
    if (p) {
        uint32_t rd = LDR(p->read_idx), avail = LD(p->write_idx) - rd;
        size_t left = avail < frames ? avail : frames;
        while (left && avail <= AOTX_AUDIO_RING_FRAMES) {
            size_t pos = rd & RING_MASK, span = AOTX_AUDIO_RING_FRAMES - pos;
            size_t got = aotx_w72b_audio_write_f32(a, p->samples[pos], left < span ? left : span);
            if (!got) break;
            rd += got; left -= got;
        }
        ST(p->read_idx, rd);
    }
    double energy = 0;
    uint64_t r = LDR(a->read_idx), w = LD(a->write_idx);
    size_t n = frames < (w - r) ? frames : (size_t)(w - r);
    if (out) {
        for (size_t i = 0; i < n; ++i) {
            const float *src = &a->ring[((r + i) & RING_MASK) * AOTX_AUDIO_MAX_CH];
            for (uint32_t c = 0; c < ch; ++c) {
                float s = src[c];
                if (p) energy += (double)s * s;
                if (as_i16) ((int16_t *)out)[i * ch + c] = (int16_t)((s < -1.0f ? -1.0f : (s > 1.0f ? 1.0f : s)) * 32767.0f);
                else ((float *)out)[i * ch + c] = s;
            }
        }
        if (n < frames) memset((uint8_t *)out + n * ch * sb, 0, (frames - n) * ch * sb);
    }
    if (p && n && out) {
        if (energy > 0 && energy < 1e9) atomic_fetch_add_explicit(&p->energy_q30, (uint64_t)(energy * 1073741824.), memory_order_relaxed);
        atomic_fetch_add_explicit(&p->frames_received, n, memory_order_release);
    }
    if (n < frames) atomic_fetch_add_explicit(&a->underrun_count, 1u, memory_order_relaxed);
    if (n > 0u) ST(a->read_idx, r + n);
    return n;
}
static int32_t aaudio_data_cb(void *s, void *u, void *buf, int32_t nf) {
    (void)s; aotx_w72b_audio_t *a = (aotx_w72b_audio_t *)u;
    if (a && nf > 0) consume_lockfree(a, buf, (size_t)nf, LDR(a->stream_fmt) == AOTX_AUDIO_FMT_I16);
    return 0;
}
static void aaudio_err_cb(void *s, void *u, int32_t err) {
    (void)s; aotx_w72b_audio_t *a = (aotx_w72b_audio_t *)u;
    if (!a || err != AA_ERR_DISC) return;
    ST(a->stream_active, false); ST(a->reconnect_pending, true);
    if (LD(a->paused) || LD(a->worker_stop)) return;
    int wfd = LD(a->wake_wfd); if (wfd >= 0) { uint8_t b = 1u; ssize_t r = write(wfd, &b, 1u); (void)r; }
}
static void close_live_locked(aotx_w72b_audio_t *a) {
    if (a->stream) { CALL1(a, S_STOP, a->stream); CALL1(a, S_CLOSE, a->stream); a->stream = NULL; }
}
static int open_live_locked(aotx_w72b_audio_t *a) {
    void *b = NULL, *st = NULL;
    int32_t rc = FN(a, S_CREATE, int32_t (*)(void **))(&b), sr = LDR(a->sample_rate);
    if (rc != AA_OK || !b) { if (b) CALL1(a, S_DEL, b); snprintf(a->diag, sizeof(a->diag), "builder_err=%d", rc); return -EIO; }
    bool safe = LD(a->safe_mode);
    int32_t mult = LD(a->buffer_mult); if (mult < 1) mult = 1;
    BSET(a, S_FMT, b, LDR(a->stream_fmt) == AOTX_AUDIO_FMT_I16 ? AA_FMT_I16 : AA_FMT_F32);
    BSET(a, S_CH, b, LDR(a->channels)); BSET(a, S_RATE, b, sr);
    BSET(a, S_PERF, b, safe ? AA_PERF_NONE : AA_LOW_LAT); BSET(a, S_SHARE, b, AA_SHARED);
    FN(a, S_DCB, void (*)(void *, aa_dcb_t, void *))(b, aaudio_data_cb, a);
    FN(a, S_ECB, void (*)(void *, aa_ecb_t, void *))(b, aaudio_err_cb, a);
    rc = FN(a, S_OPEN, int32_t (*)(void *, void **))(b, &st);
    CALL1(a, S_DEL, b);
    if (rc != AA_OK || !st) { if (st) CALL1(a, S_CLOSE, st); snprintf(a->diag, sizeof(a->diag), "open_err=%d", rc); return -EIO; }
    a->stream = st;
    int32_t pm = CALL1(a, S_GPERF, st), asr = CALL1(a, S_GRATE, st), burst = CALL1(a, S_GBURST, st);
    if (burst > 0 && a->fn_set_buf_size)
        ((int32_t (*)(void *, int32_t))(uintptr_t)a->fn_set_buf_size)(st, burst * mult);
    ST(a->perf_mode, pm); ST(a->sample_rate, asr > 0 ? asr : sr); ST(a->frames_per_burst, burst);
    ST(a->low_latency_active, pm == AA_LOW_LAT);
    snprintf(a->diag, sizeof(a->diag), "live_ok sr=%d perf=%d burst=%d safe=%d mult=%d", asr, pm, burst, safe ? 1 : 0, mult);
    return 0;
}
static int reconnect_locked(aotx_w72b_audio_t *a) {
    ST(a->stream_active, false);
    close_live_locked(a);
    if (!LD(a->virtual_mode) && (open_live_locked(a) || CALL1(a, S_START, a->stream) != AA_OK)) {
        close_live_locked(a); ST(a->low_latency_active, false);
        atomic_fetch_add(&a->reconnect_fail_count, 1);
        snprintf(a->diag, sizeof(a->diag), "reconnect failed"); return -EIO;
    }
    ST(a->stream_active, true); atomic_fetch_add(&a->reconnect_ok_count, 1);
    snprintf(a->diag, sizeof(a->diag), "reconnected"); return 0;
}
/* frames_received counts consumption, not publication. Wait for SHM data
 * before opening a real stream; standalone/self-test streams stay eager. */
static bool awaiting_pcm_locked(aotx_w72b_audio_t *a) {
    return a->pcm && !a->stream && !LD(a->virtual_mode) && !LD(a->reconnect_pending);
}
static void *worker_fn(void *arg) {
    aotx_w72b_audio_t *a = (aotx_w72b_audio_t *)arg;
    bool armed = a->pcm && !LD(a->virtual_mode);
    while (!LD(a->worker_stop)) {
        int rfd = LD(a->wake_rfd); if (rfd < 0) break;
        struct pollfd pfd = { .fd = rfd, .events = POLLIN, .revents = 0 };
        int ready = poll(&pfd, 1, armed ? 40 : 200);
        if (ready < 0 || (!ready && (!armed || LD(a->pcm->write_idx) == LD(a->pcm->read_idx)))) continue;
        uint8_t drain[32]; while (read(rfd, drain, sizeof(drain)) > 0) {}
        pthread_mutex_lock(&a->ctrl_lock);
        if (LD(a->running) && !LD(a->worker_stop) && !LD(a->paused)) {
            if (armed && LD(a->pcm->write_idx) != LD(a->pcm->read_idx)) {
                armed = false;
                if (open_live_locked(a) == 0 && CALL1(a, S_START, a->stream) == AA_OK)
                    ST(a->stream_active, true);
                else { close_live_locked(a); ST(a->low_latency_active, false); ST(a->virtual_mode, true); }
            } else if (atomic_exchange(&a->reconnect_pending, false)) reconnect_locked(a);
        }
        pthread_mutex_unlock(&a->ctrl_lock);
    }
    return NULL;
}
int aotx_w72b_audio_init(aotx_w72b_audio_t *a) {
    if (!a) return -EINVAL;
    memset(a, 0, sizeof(*a));
    atomic_init(&a->wake_rfd, -1); atomic_init(&a->wake_wfd, -1); atomic_init(&a->sample_rate, 48000); atomic_init(&a->channels, 2);
    atomic_init(&a->volume,100);
    atomic_init(&a->safe_mode, false); atomic_init(&a->buffer_mult, 1);
    a->ring = (float *)w10_buffer("audio.ring",AOTX_AUDIO_RING_FRAMES * AOTX_AUDIO_MAX_CH * sizeof(float));
    if (!a->ring || pthread_mutex_init(&a->ctrl_lock, NULL) != 0) { w10_release(a->ring,AOTX_AUDIO_RING_FRAMES * AOTX_AUDIO_MAX_CH * sizeof(float)); a->ring = NULL; return -ENOMEM; }
    a->lock_init = true;
    void *h = dlopen("libaaudio.so", RTLD_LAZY | RTLD_LOCAL);
    if (h && load_syms(a, h)) { a->lib_handle = h; ST(a->lib_loaded, true); snprintf(a->diag, sizeof(a->diag), "aaudio_loaded"); }
    else { if (h) dlclose(h); snprintf(a->diag, sizeof(a->diag), "virtual_sink_only"); }
    return 0;
}
int aotx_w72b_audio_set_options(aotx_w72b_audio_t *a, bool safe_mode, int32_t buf_mult) {
    if (!a) return -EINVAL;
    int32_t m = buf_mult <= 1 ? 1 : (buf_mult <= 2 ? 2 : 4);
    if (a->lock_init) pthread_mutex_lock(&a->ctrl_lock);
    bool changed = (LD(a->safe_mode) != safe_mode) || (LD(a->buffer_mult) != m);
    ST(a->safe_mode, safe_mode); ST(a->buffer_mult, m);
    if (changed && LD(a->running) && !LD(a->virtual_mode) && !awaiting_pcm_locked(a)) {
        if (LD(a->paused)) ST(a->reconnect_pending, true);
        else {
            ST(a->stream_active, false); close_live_locked(a);
            if (open_live_locked(a) == 0 && CALL1(a, S_START, a->stream) == AA_OK) ST(a->stream_active, true);
            else { close_live_locked(a); ST(a->low_latency_active, false); }
        }
    }
    if (a->lock_init) pthread_mutex_unlock(&a->ctrl_lock);
    return 0;
}
void aotx_w72b_audio_destroy(aotx_w72b_audio_t *a) {
    if (!a) return;
    aotx_w72b_audio_stop(a);
    if (a->lib_handle) { dlclose(a->lib_handle); a->lib_handle = NULL; }
    w10_release(a->ring,AOTX_AUDIO_RING_FRAMES * AOTX_AUDIO_MAX_CH * sizeof(float)); a->ring = NULL;
    if (a->lock_init) { pthread_mutex_destroy(&a->ctrl_lock); a->lock_init = false; }
}
int aotx_w72b_audio_start(aotx_w72b_audio_t *a, int32_t sr, int32_t ch, aotx_audio_fmt_t fmt, bool fv) {
    if (!a || !a->ring) return -EINVAL;
    aotx_w72b_audio_stop(a);
    int fds[2] = { -1, -1 }; if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) return -errno;
    pthread_mutex_lock(&a->ctrl_lock);
    a->tone_phase = 0.0f; ST(a->wake_rfd, fds[0]); ST(a->wake_wfd, fds[1]); ST(a->worker_stop, false); ST(a->reconnect_pending, false);
    ST(a->sample_rate, sr > 0 ? sr : 48000); ST(a->channels, (ch >= 1 && ch <= (int32_t)AOTX_AUDIO_MAX_CH) ? ch : 2);
    ST(a->peak,0);
    ST(a->stream_fmt, (int32_t)fmt); ST(a->write_idx, 0u); ST(a->read_idx, 0u); ST(a->callbacks, 0u);
    ST(a->underrun_count, 0u); ST(a->reconnect_ok_count, 0u); ST(a->reconnect_fail_count, 0u); ST(a->paused, false);
    bool defer = a->pcm && !fv && LD(a->lib_loaded);
    int rc = defer ? 0 : (!fv && LD(a->lib_loaded)) ? open_live_locked(a) : -ENODEV;
    if (defer) {
        ST(a->virtual_mode, false); ST(a->running, true); ST(a->low_latency_active, false);
        snprintf(a->diag, sizeof(a->diag), "waiting for PCM");
    } else if (rc == 0) {
        ST(a->virtual_mode, false); ST(a->running, true);
        if (CALL1(a, S_START, a->stream) != AA_OK) { close_live_locked(a); rc = -EIO; }
    }
    if (rc != 0) {
        ST(a->write_idx, 0u); ST(a->virtual_mode, true); ST(a->perf_mode, 0); ST(a->frames_per_burst, 192);
        ST(a->low_latency_active, false); ST(a->running, true);
        if (fv) snprintf(a->diag, sizeof(a->diag), "virtual_forced");
    }
    ST(a->stream_active, !defer);
    int err = pthread_create(&a->worker_thread, NULL, worker_fn, a);
    a->worker_started = !err;
    pthread_mutex_unlock(&a->ctrl_lock);
    if (err) aotx_w72b_audio_stop(a);
    return -err;
}
static int set_paused(aotx_w72b_audio_t *a, bool p) {
    if (!a) return -EINVAL;
    pthread_mutex_lock(&a->ctrl_lock);
    int rc = 0;
    if (LD(a->running) && !LD(a->worker_stop) && LD(a->paused) != p) {
        if (!p && a->pcm && !a->stream) ST(a->pcm->read_idx,LD(a->pcm->write_idx));
        ST(a->paused, p); ST(a->stream_active, false);
        if (p || awaiting_pcm_locked(a)) {
            if (a->stream && CALL1(a, S_PAUSE, a->stream) != AA_OK) ST(a->reconnect_pending, true);
            if (p && a->pcm && a->stream) {
                close_live_locked(a);
                ST(a->reconnect_pending,true);
            }
        } else if (atomic_exchange(&a->reconnect_pending, false) ||
                   (!LD(a->virtual_mode) && (!a->stream || CALL1(a, S_START, a->stream) != AA_OK))) rc = reconnect_locked(a);
        else ST(a->stream_active, true);
    }
    pthread_mutex_unlock(&a->ctrl_lock);
    return rc;
}
int aotx_w72b_audio_pause(aotx_w72b_audio_t *a) { return set_paused(a, true); }
int aotx_w72b_audio_resume(aotx_w72b_audio_t *a) { return set_paused(a, false); }
void aotx_w72b_audio_stop(aotx_w72b_audio_t *a) {
    if (!a || !a->lock_init) return;
    pthread_t thr; bool join = false;
    pthread_mutex_lock(&a->ctrl_lock);
    ST(a->worker_stop, true); ST(a->stream_active, false);
    int wfd = LD(a->wake_wfd); if (wfd >= 0) { uint8_t b = 0u; ssize_t r = write(wfd, &b, 1u); (void)r; }
    if (a->worker_started) { thr = a->worker_thread; a->worker_started = false; join = true; }
    pthread_mutex_unlock(&a->ctrl_lock);
    if (join) pthread_join(thr, NULL);
    pthread_mutex_lock(&a->ctrl_lock);
    ST(a->running, false); ST(a->paused, false); close_live_locked(a);
    int rfd = atomic_exchange_explicit(&a->wake_rfd, -1, memory_order_acq_rel);
    wfd = atomic_exchange_explicit(&a->wake_wfd, -1, memory_order_acq_rel);
    if (rfd >= 0) close(rfd); if (wfd >= 0) close(wfd);
    pthread_mutex_unlock(&a->ctrl_lock);
}
static size_t ring_reserve(aotx_w72b_audio_t *a, size_t frames, uint64_t *w_out, uint32_t *ch_out) {
    if (!a || !a->ring || !frames) return 0u;
    uint32_t ch = (uint32_t)LDR(a->channels); *ch_out = (ch == 0u || ch > AOTX_AUDIO_MAX_CH) ? 2u : ch;
    uint64_t w = LDR(a->write_idx), r = LD(a->read_idx), used = w - r;
    if (used >= AOTX_AUDIO_RING_FRAMES) return 0u;
    *w_out = w;
    return frames < (size_t)(AOTX_AUDIO_RING_FRAMES - used) ? frames : (size_t)(AOTX_AUDIO_RING_FRAMES - used);
}
static size_t write_pcm(aotx_w72b_audio_t *a, const void *in, size_t frames, bool is_i16) {
    uint64_t w = 0; uint32_t ch = 2u; size_t n = in ? ring_reserve(a, frames, &w, &ch) : 0u;
    for (size_t i = 0; i < n; ++i) {
        float *dst = &a->ring[((w + i) & RING_MASK) * AOTX_AUDIO_MAX_CH];
        for (uint32_t c = 0; c < ch; ++c) dst[c] = is_i16 ? (float)((const int16_t *)in)[i * ch + c] * (1.0f / 32768.0f) : ((const float *)in)[i * ch + c];
    }
    if (n) ST(a->write_idx, w + n);
    return n;
}
size_t aotx_w72b_audio_write_f32(aotx_w72b_audio_t *a, const float *in, size_t frames) { return write_pcm(a, in, frames, false); }
size_t aotx_w72b_audio_write_i16(aotx_w72b_audio_t *a, const int16_t *in, size_t frames) { return write_pcm(a, in, frames, true); }
size_t aotx_w72b_audio_write_test_tone(aotx_w72b_audio_t *a, size_t frames, float amp) {
    uint64_t w = 0; uint32_t ch = 2u; size_t n = ring_reserve(a, frames, &w, &ch);
    if (!n) return 0u;
    float dp = 880.0f / (float)(LDR(a->sample_rate) > 0 ? LDR(a->sample_rate) : 48000);
    amp = amp < 0.0f ? 0.0f : (amp > 1.0f ? 1.0f : amp);
    for (size_t i = 0; i < n; ++i) {
        float s = 0.0f;
        if (amp > 0.0f) {
            float p = a->tone_phase, y = 4.0f * p * (1.0f - (p < 0.0f ? -p : p));
            s = (0.225f * (y * (y < 0.0f ? -y : y) - y) + y) * amp;
            p += dp; a->tone_phase = (p >= 1.0f) ? p - 2.0f : p;
        }
        float *dst = &a->ring[((w + i) & RING_MASK) * AOTX_AUDIO_MAX_CH];
        for (uint32_t c = 0; c < ch; ++c) dst[c] = s;
    }
    ST(a->write_idx, w + n);
    return n;
}
size_t aotx_w72b_audio_pump_virtual(aotx_w72b_audio_t *a, float *out, size_t frames) { return (a && frames) ? consume_lockfree(a, out, frames, false) : 0u; }
int aotx_w72b_audio_simulate_disconnect(aotx_w72b_audio_t *a) {
    if (!a || !LD(a->running)) return -EINVAL;
    uint64_t before = LD(a->reconnect_ok_count), failed = LD(a->reconnect_fail_count);
    aaudio_err_cb(NULL, a, AA_ERR_DISC);
    if (LD(a->paused)) return -EAGAIN;
    struct timespec ts = { 0, 1000000 };
    for (int i = 0; i < 200 && !LD(a->worker_stop); ++i) { if (LD(a->reconnect_ok_count) > before) return 0; if (LD(a->reconnect_fail_count) > failed) return -EIO; nanosleep(&ts, NULL); }
    return -ETIMEDOUT;
}
void aotx_w72b_audio_get_status(aotx_w72b_audio_t *a, aotx_audio_status_t *out) {
    if (!a || !out) return;
    memset(out, 0, sizeof(*out));
    out->stream_active = LD(a->stream_active); out->reconnect_fail_count = LD(a->reconnect_fail_count);
    out->lib_loaded = LD(a->lib_loaded); out->virtual_mode = LD(a->virtual_mode); out->running = LD(a->running);
    out->paused = LD(a->paused); out->low_latency_active = LD(a->low_latency_active); out->live_ok = LD(a->live_ok);
    out->safe_mode = LD(a->safe_mode); out->buffer_mult = LD(a->buffer_mult);
    out->sample_rate = LD(a->sample_rate); out->channels = LD(a->channels); out->perf_mode = LD(a->perf_mode);
    out->frames_per_burst = LD(a->frames_per_burst); out->frames_written = LD(a->write_idx); out->frames_read = LD(a->read_idx);
    out->callbacks = LD(a->callbacks); out->underrun_count = LD(a->underrun_count); out->reconnect_ok_count = LD(a->reconnect_ok_count);
    if (a->lock_init) { pthread_mutex_lock(&a->ctrl_lock); snprintf(out->diag, sizeof(out->diag), "%s", a->diag); pthread_mutex_unlock(&a->ctrl_lock); }
}
int aotx_w72b_audio_live_selftest(aotx_w72b_audio_t *a, aotx_audio_status_t *out) {
    if (!a) return -EINVAL;
    if (!LD(a->lib_loaded) || aotx_w72b_audio_start(a, 48000, 2, AOTX_AUDIO_FMT_F32, false) != 0 || LD(a->virtual_mode)) {
        int err = !LD(a->lib_loaded) ? -ENOSYS : -EIO;
        aotx_w72b_audio_stop(a); ST(a->live_ok, false); if (out) aotx_w72b_audio_get_status(a, out); return err;
    }
    struct timespec ts = { 0, 10000000 };
    for (int i = 0; i < 15; ++i) { nanosleep(&ts, NULL); if (i >= 7 && LD(a->callbacks) > 0u) break; }
    bool ok = LD(a->callbacks) > 0u && LD(a->perf_mode) == AA_LOW_LAT;
    ST(a->live_ok, ok); aotx_w72b_audio_stop(a); if (out) aotx_w72b_audio_get_status(a, out);
    return ok ? 0 : -EIO;
}
