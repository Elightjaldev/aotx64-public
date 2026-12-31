#ifndef AOTX_W5_2_WSI_H
#define AOTX_W5_2_WSI_H

#include "w5_2_icd.h"

enum { MAX_FRAMES_IN_FLIGHT = 2, AOTX_WARMUP = 30, AOTX_MEASURED = 180, AOTX_WINDOWS = 16 };

/* Single owner: keep the acquired native reference until the render worker
 * has joined. No registry writes while a worker is borrowing the window. */
typedef struct {
    struct ANativeWindow *windows[AOTX_WINDOWS];
    uint32_t generations[AOTX_WINDOWS];
} aotx_hwnd_table_t;
uint64_t aotx_hwnd_add(aotx_hwnd_table_t *t, struct ANativeWindow *window);
struct ANativeWindow *aotx_hwnd_lookup(const aotx_hwnd_table_t *t, uint64_t hwnd);
bool aotx_hwnd_remove(aotx_hwnd_table_t *t, uint64_t hwnd);

typedef struct {
    uint32_t warmup_discarded, measured_frames;
    double samples[AOTX_MEASURED];
} aotx_frames_t;
typedef struct { double frame_ms_p50, frame_ms_p99, frame_ms_avg; } aotx_stats_t;
void aotx_frames_push(aotx_frames_t *frames, double ms);
bool aotx_frames_stats(const aotx_frames_t *frames, aotx_stats_t *stats);

struct aotx_chain;
typedef struct {
    aotx_icd_t *vk;
    VkSurfaceKHR surface;
    struct aotx_chain *chain;
    VkExtent2D extent, requested;
    uint32_t image_count, recreate_count;
    bool lost;
} aotx_wsi_t;

/* The ICD's checked PFNs are also the host mock vtable. One queue, one
 * rendering thread. All outputs except the ICD are owned by this WSI. */
VkResult aotx_wsi_open(aotx_wsi_t *w, aotx_icd_t *vk, const aotx_hwnd_table_t *windows,
                       uint64_t hwnd, VkExtent2D size);
VkResult aotx_wsi_recreate(aotx_wsi_t *w, VkExtent2D size);
VkResult aotx_wsi_draw(aotx_wsi_t *w, VkExtent2D size, float phase, bool *presented);
/* After a failed wait, a non-null surface still belongs to w. Retry close
 * before unloading its ICD. Device loss is terminal and consumes ownership. */
VkResult aotx_wsi_close(aotx_wsi_t *w);

#endif
