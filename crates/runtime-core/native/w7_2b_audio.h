#ifndef AOTX_W7_2B_AUDIO_H
#define AOTX_W7_2B_AUDIO_H
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define AOTX_AUDIO_RING_FRAMES 8192U
#define AOTX_AUDIO_MAX_CH      2U
/* Single Wine F32/48kHz/stereo publisher and single AAudio callback. */
typedef struct aotx_pcm_shm {
    _Atomic uint32_t write_idx, read_idx, request_probe, producer_pid;
    _Atomic uint64_t frames_received, energy_q30;
    float samples[AOTX_AUDIO_RING_FRAMES][2];
} aotx_pcm_shm_t;
size_t aotx_sb_publish_pcm_f32(const float *stereo, size_t frames);
typedef enum aotx_audio_fmt { AOTX_AUDIO_FMT_F32 = 0, AOTX_AUDIO_FMT_I16 = 1 } aotx_audio_fmt_t;
typedef struct aotx_audio_status {
    bool stream_active, lib_loaded, virtual_mode, running, paused, low_latency_active, live_ok, safe_mode;
    int32_t sample_rate, channels, perf_mode, frames_per_burst, buffer_mult;
    uint64_t frames_written, frames_read, callbacks, underrun_count, reconnect_ok_count, reconnect_fail_count;
    char diag[128];
} aotx_audio_status_t;
typedef struct aotx_w72b_audio {
    void *lib_handle, *stream, *aa_syms[17], *fn_set_buf_size;
    aotx_pcm_shm_t *pcm; /* immutable between start and close */
    _Atomic uint32_t peak;
    _Atomic int volume;
    float *ring, tone_phase;
    pthread_mutex_t ctrl_lock;
    pthread_t worker_thread;
    bool lock_init, worker_started;
    _Atomic int wake_rfd, wake_wfd;
    _Atomic bool stream_active, lib_loaded, virtual_mode, running, paused, low_latency_active, live_ok, worker_stop, reconnect_pending, safe_mode;
    _Atomic int32_t sample_rate, channels, perf_mode, frames_per_burst, stream_fmt, buffer_mult;
    _Atomic uint64_t write_idx, read_idx, callbacks, underrun_count, reconnect_ok_count, reconnect_fail_count;
    char diag[128];
} aotx_w72b_audio_t;
int    aotx_w72b_audio_init(aotx_w72b_audio_t *a);
void   aotx_w72b_audio_destroy(aotx_w72b_audio_t *a);
int    aotx_w72b_audio_set_options(aotx_w72b_audio_t *a, bool safe_mode, int32_t buf_mult);
int    aotx_w72b_audio_start(aotx_w72b_audio_t *a, int32_t sample_rate, int32_t channels, aotx_audio_fmt_t fmt, bool force_virtual);
int    aotx_w72b_audio_pause(aotx_w72b_audio_t *a);
int    aotx_w72b_audio_resume(aotx_w72b_audio_t *a);
void   aotx_w72b_audio_stop(aotx_w72b_audio_t *a);
size_t aotx_w72b_audio_write_f32(aotx_w72b_audio_t *a, const float *interleaved, size_t frames);
size_t aotx_w72b_audio_write_i16(aotx_w72b_audio_t *a, const int16_t *interleaved, size_t frames);
size_t aotx_w72b_audio_write_test_tone(aotx_w72b_audio_t *a, size_t frames, float amplitude);
size_t aotx_w72b_audio_pump_virtual(aotx_w72b_audio_t *a, float *out_buf, size_t frames);
int    aotx_w72b_audio_simulate_disconnect(aotx_w72b_audio_t *a);
void   aotx_w72b_audio_get_status(aotx_w72b_audio_t *a, aotx_audio_status_t *out);
int    aotx_w72b_audio_live_selftest(aotx_w72b_audio_t *a, aotx_audio_status_t *out);
#ifdef __cplusplus
}
#endif
#endif /* AOTX_W7_2B_AUDIO_H */
