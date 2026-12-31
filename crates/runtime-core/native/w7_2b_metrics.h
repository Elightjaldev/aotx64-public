#ifndef AOTX_W7_2B_METRICS_H
#define AOTX_W7_2B_METRICS_H

#include "w7_1_platform.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AOTX_W72B_METRICS_RING  128U
#define AOTX_W72B_GRAPH_POINTS  64U

typedef struct aotx_w72b_metrics_snapshot {
    float fps, low_1pct_fps, low_01pct_fps, p50_ms, p99_ms, avg_ms, thermal_headroom;
    uint32_t sample_count, graph_count, cpu_freq_khz[3];
    uint16_t frame_ms_x10[AOTX_W72B_GRAPH_POINTS];
    uint64_t jit_hits, jit_blocks_compiled;
} aotx_w72b_metrics_snapshot_t;

typedef struct aotx_w72b_metrics {
    _Atomic uint32_t ring_bits[AOTX_W72B_METRICS_RING];
    _Atomic uint64_t write_seq;
    void *thermal_mgr;
    void *(*fn_thermal_acquire)(void);
    void (*fn_thermal_release)(void *mgr);
    float (*fn_thermal_headroom)(void *mgr, int forecast_seconds);
    _Atomic uint64_t last_thermal_ns;
    _Atomic uint32_t cached_thermal_bits;
    uint32_t cluster_cpu[3];
    _Atomic uint64_t last_freq_ns;
    _Atomic uint32_t cached_freq_khz[3];
    _Atomic uint64_t jit_hits;
    _Atomic uint64_t jit_blocks_compiled;
} aotx_w72b_metrics_t;

void aotx_w72b_metrics_init(aotx_w72b_metrics_t *m, void *lib_android_handle,
                            const aotx_cpu_topology_t *topo);
void aotx_w72b_metrics_destroy(aotx_w72b_metrics_t *m);
void aotx_w72b_metrics_reset(aotx_w72b_metrics_t *m);
void aotx_w72b_metrics_push_ms(aotx_w72b_metrics_t *m, float frame_ms);
void aotx_w72b_metrics_set_jit_stats(aotx_w72b_metrics_t *m, uint64_t jit_hits, uint64_t jit_blocks_compiled);
void aotx_w72b_metrics_compute_stats(const float *samples, uint32_t count,
                                     aotx_w72b_metrics_snapshot_t *out);
void aotx_w72b_metrics_snapshot(aotx_w72b_metrics_t *m, aotx_w72b_metrics_snapshot_t *out);

#ifdef __cplusplus
}
#endif
#endif /* AOTX_W7_2B_METRICS_H */
