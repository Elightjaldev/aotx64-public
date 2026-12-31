#define _GNU_SOURCE
#include "w7_2b_metrics.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RING_MASK (AOTX_W72B_METRICS_RING - 1u)
#define LOAD_SYM(h, dst, name) do { void *p_ = dlsym((h), (name)); memcpy(&(dst), &p_, sizeof(dst)); } while (0)

static uint32_t f32_bits(float v) { uint32_t b = 0; memcpy(&b, &v, 4u); return b; }
static float bits_f32(uint32_t b) { float v = 0.0f; memcpy(&v, &b, 4u); return v; }
static bool is_finite_f32(float v) { return (f32_bits(v) & 0x7f800000u) != 0x7f800000u; }

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 1ULL;
    uint64_t ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return ns ? ns : 1ULL;
}

static uint32_t read_cpu_freq_khz(uint32_t cpu_id) {
    char path[96], buf[32];
    snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpufreq/scaling_cur_freq", cpu_id);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0u;
    ssize_t n;
    do { n = read(fd, buf, sizeof(buf) - 1u); } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return 0u;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) --n;
    uint64_t val = 0;
    for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] < '0' || buf[i] > '9') return 0u;
        val = val * 10u + (uint64_t)(buf[i] - '0');
        if (val > UINT32_MAX) return 0u;
    }
    return n > 0 ? (uint32_t)val : 0u;
}

static void shell_sort_f32(float *d, uint32_t n) {
    uint32_t h = 1u;
    while (h < n / 3u) h = 3u * h + 1u;
    for (; h >= 1u; h /= 3u) {
        for (uint32_t i = h; i < n; ++i) {
            float v = d[i]; uint32_t j = i;
            while (j >= h && d[j - h] > v) { d[j] = d[j - h]; j -= h; }
            d[j] = v;
        }
    }
}

void aotx_w72b_metrics_init(aotx_w72b_metrics_t *m, void *lib_android_handle,
                            const aotx_cpu_topology_t *topo) {
    if (!m) return;
    memset(m, 0, sizeof(*m));
    atomic_init(&m->write_seq, 0u);
    atomic_init(&m->last_thermal_ns, 0u);
    atomic_init(&m->cached_thermal_bits, f32_bits(-1.0f));
    atomic_init(&m->last_freq_ns, 0u);
    atomic_init(&m->jit_hits, 0u);
    atomic_init(&m->jit_blocks_compiled, 0u);
    for (uint32_t i = 0; i < 3u; ++i) atomic_init(&m->cached_freq_khz[i], 0u);
    for (uint32_t i = 0; i < AOTX_W72B_METRICS_RING; ++i) atomic_init(&m->ring_bits[i], 0u);
    m->cluster_cpu[0] = (topo && topo->eff_mask) ? (uint32_t)__builtin_ctzll(topo->eff_mask) : 0u;
    m->cluster_cpu[1] = (topo && topo->perf_mask) ? (uint32_t)__builtin_ctzll(topo->perf_mask) : 4u;
    m->cluster_cpu[2] = (topo && topo->prime_mask) ? (uint32_t)__builtin_ctzll(topo->prime_mask) : 7u;
    if (lib_android_handle) {
        LOAD_SYM(lib_android_handle, m->fn_thermal_acquire, "AThermal_acquireManager");
        LOAD_SYM(lib_android_handle, m->fn_thermal_release, "AThermal_releaseManager");
        LOAD_SYM(lib_android_handle, m->fn_thermal_headroom, "AThermal_getThermalHeadroom");
        if (m->fn_thermal_acquire && m->fn_thermal_release && m->fn_thermal_headroom)
            m->thermal_mgr = m->fn_thermal_acquire();
    }
}

void aotx_w72b_metrics_destroy(aotx_w72b_metrics_t *m) {
    if (!m || !m->thermal_mgr || !m->fn_thermal_release) return;
    m->fn_thermal_release(m->thermal_mgr);
    m->thermal_mgr = NULL;
}

void aotx_w72b_metrics_reset(aotx_w72b_metrics_t *m) {
    if (!m) return;
    atomic_store_explicit(&m->write_seq, 0u, memory_order_release);
    atomic_store_explicit(&m->jit_hits, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->jit_blocks_compiled, 0u, memory_order_relaxed);
}

void aotx_w72b_metrics_set_jit_stats(aotx_w72b_metrics_t *m, uint64_t jit_hits, uint64_t jit_blocks_compiled) {
    if (!m) return;
    atomic_store_explicit(&m->jit_hits, jit_hits, memory_order_relaxed);
    atomic_store_explicit(&m->jit_blocks_compiled, jit_blocks_compiled, memory_order_relaxed);
}

void aotx_w72b_metrics_push_ms(aotx_w72b_metrics_t *m, float frame_ms) {
    if (!m || !is_finite_f32(frame_ms) || frame_ms <= 0.0f) return;
    uint64_t seq = atomic_load_explicit(&m->write_seq, memory_order_relaxed);
    atomic_store_explicit(&m->ring_bits[seq & RING_MASK], f32_bits(frame_ms), memory_order_release);
    atomic_store_explicit(&m->write_seq, seq + 1u, memory_order_release);
}

void aotx_w72b_metrics_compute_stats(const float *samples, uint32_t count,
                                     aotx_w72b_metrics_snapshot_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->thermal_headroom = -1.0f;
    if (!samples || count == 0u) return;

    float stack_d[AOTX_W72B_METRICS_RING];
    float *d = count <= AOTX_W72B_METRICS_RING ? stack_d : (float *)malloc((size_t)count * sizeof(float));
    if (!d) { d = stack_d; count = AOTX_W72B_METRICS_RING; }
    uint32_t n = 0u;
    for (uint32_t i = 0; i < count; ++i)
        if (is_finite_f32(samples[i]) && samples[i] > 0.0f) d[n++] = samples[i];
    if (n == 0u) { if (d != stack_d) free(d); return; }

    uint32_t g = n < AOTX_W72B_GRAPH_POINTS ? n : AOTX_W72B_GRAPH_POINTS;
    out->graph_count = g;
    for (uint32_t i = 0; i < g; ++i) {
        double x10 = (double)d[n - g + i] * 10.0 + 0.5;
        out->frame_ms_x10[i] = (uint16_t)(x10 < 0.0 ? 0.0 : (x10 > 65535.0 ? 65535.0 : x10));
    }

    shell_sort_f32(d, n);
    double sum = 0.0;
    for (uint32_t i = 0; i < n; ++i) sum += (double)d[i];
    double avg = sum / (double)n;
    out->sample_count = n;
    out->avg_ms = (float)avg;
    out->fps = avg > 0.0 ? (float)(1000.0 / avg) : 0.0f;
    out->p50_ms = d[(uint32_t)((50ULL * n - 1ULL) / 100ULL)];
    out->p99_ms = d[(uint32_t)((99ULL * n - 1ULL) / 100ULL)];

    uint32_t k1 = (n + 99u) / 100u, k01 = (n + 999u) / 1000u;
    double s1 = 0.0, s01 = 0.0;
    for (uint32_t i = n - k1; i < n; ++i) s1 += (double)d[i];
    for (uint32_t i = n - k01; i < n; ++i) s01 += (double)d[i];
    float low1 = s1 > 0.0 ? (float)(1000.0 / (s1 / (double)k1)) : 0.0f;
    float low01 = s01 > 0.0 ? (float)(1000.0 / (s01 / (double)k01)) : 0.0f;
    if (low1 > out->fps) low1 = out->fps;
    if (low01 > low1) low01 = low1;
    out->low_1pct_fps = low1;
    out->low_01pct_fps = low01;
    if (d != stack_d) free(d);
}

void aotx_w72b_metrics_snapshot(aotx_w72b_metrics_t *m, aotx_w72b_metrics_snapshot_t *out) {
    if (!out) return;
    if (!m) { memset(out, 0, sizeof(*out)); out->thermal_headroom = -1.0f; return; }
    float buf[AOTX_W72B_METRICS_RING];
    uint32_t n = 0u;
    for (int attempt = 0; attempt < 3; ++attempt) {
        uint64_t seq = atomic_load_explicit(&m->write_seq, memory_order_acquire);
        n = seq < AOTX_W72B_METRICS_RING ? (uint32_t)seq : AOTX_W72B_METRICS_RING;
        uint64_t start = seq - n;
        for (uint32_t i = 0; i < n; ++i)
            buf[i] = bits_f32(atomic_load_explicit(&m->ring_bits[(start + i) & RING_MASK],
                                                   memory_order_acquire));
        uint64_t seq2 = atomic_load_explicit(&m->write_seq, memory_order_acquire);
        if (seq2 >= start && (seq2 - start) <= AOTX_W72B_METRICS_RING) break;
    }
    aotx_w72b_metrics_compute_stats(buf, n, out);

    uint64_t now = monotonic_ns();
    uint64_t prev_th = atomic_load_explicit(&m->last_thermal_ns, memory_order_relaxed);
    if (m->thermal_mgr && m->fn_thermal_headroom &&
        (prev_th == 0u || (now > prev_th && now - prev_th >= 2000000000ULL))) {
        if (atomic_compare_exchange_strong_explicit(&m->last_thermal_ns, &prev_th, now,
                                                    memory_order_acq_rel, memory_order_relaxed)) {
            float th = m->fn_thermal_headroom(m->thermal_mgr, 10);
            if (is_finite_f32(th) && th >= 0.0f)
                atomic_store_explicit(&m->cached_thermal_bits, f32_bits(th), memory_order_release);
        }
    }
    out->thermal_headroom = bits_f32(atomic_load_explicit(&m->cached_thermal_bits, memory_order_acquire));

    uint64_t prev_fr = atomic_load_explicit(&m->last_freq_ns, memory_order_relaxed);
    if (prev_fr == 0u || (now > prev_fr && now - prev_fr >= 250000000ULL)) {
        if (atomic_compare_exchange_strong_explicit(&m->last_freq_ns, &prev_fr, now,
                                                    memory_order_acq_rel, memory_order_relaxed)) {
            for (uint32_t i = 0; i < 3u; ++i)
                atomic_store_explicit(&m->cached_freq_khz[i], read_cpu_freq_khz(m->cluster_cpu[i]),
                                      memory_order_release);
        }
    }
    for (uint32_t i = 0; i < 3u; ++i)
        out->cpu_freq_khz[i] = atomic_load_explicit(&m->cached_freq_khz[i], memory_order_acquire);
    out->jit_hits = atomic_load_explicit(&m->jit_hits, memory_order_relaxed);
    out->jit_blocks_compiled = atomic_load_explicit(&m->jit_blocks_compiled, memory_order_relaxed);
}
