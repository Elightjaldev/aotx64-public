#ifndef AOTX_W9_AUDIO_H
#define AOTX_W9_AUDIO_H
#include "w7_2b_audio.h"
/* Interleaved float stereo only. The two cursors wrap modulo 2^32. */
static inline size_t w9_push(aotx_pcm_shm_t *p,const float *src,size_t frames) {
    uint32_t w=atomic_load_explicit(&p->write_idx,memory_order_relaxed);
    uint32_t used=w-atomic_load_explicit(&p->read_idx,memory_order_acquire);
    size_t n=0;
    while (used<AOTX_AUDIO_RING_FRAMES && n<frames) {
        float *dst=p->samples[w++ % AOTX_AUDIO_RING_FRAMES];
        dst[0]=src[2*n]; dst[1]=src[2*n+1]; ++n; ++used;
    }
    atomic_store_explicit(&p->write_idx,w,memory_order_release);
    return n;
}
size_t w9_render(aotx_w72b_audio_t *,float *,size_t);
void w9_audio_report(aotx_w72b_audio_t *,char *,size_t);
#endif
