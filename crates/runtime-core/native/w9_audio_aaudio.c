#include "w9_audio_aaudio.h"
#include <math.h>
#include <stdio.h>
#ifdef __ANDROID__
#include <aaudio/AAudio.h>
#endif
_Static_assert(ATOMIC_INT_LOCK_FREE==2 && ATOMIC_LLONG_LOCK_FREE==2,"AAudio atomics");
/* Invoked only by the AAudio consumer. Never touches the control plane. */
size_t w9_render(aotx_w72b_audio_t *a,float *out,size_t frames) {
    aotx_pcm_shm_t *p=a->pcm;
    uint32_t r=atomic_load_explicit(&p->read_idx,memory_order_relaxed);
    uint32_t available=atomic_load_explicit(&p->write_idx,memory_order_acquire)-r;
    size_t n=available>AOTX_AUDIO_RING_FRAMES?0:(available<frames?available:frames);
    float gain=atomic_load_explicit(&a->volume,memory_order_relaxed)*0.01f, peak=0;
    double sum=0;
    for (size_t i=0;i<n;i++) {
        const float *pair=p->samples[(r+i)%AOTX_AUDIO_RING_FRAMES];
        for (unsigned c=0;c<2;c++) {
            float v=pair[c];
            v=v>1?1:(v< -1?-1:(v==v?v:0));
            v*=gain;
            if (fabsf(v)>peak) peak=fabsf(v);
            sum+=(double)v*v;
            out[2*i+c]=v;
        }
    }
    for (size_t i=2*n;i<2*frames;i++) out[i]=0;
    atomic_store_explicit(&p->read_idx,r+n,memory_order_release);
    atomic_fetch_add_explicit(&p->frames_received,n,memory_order_relaxed);
    atomic_fetch_add_explicit(&p->energy_q30,(uint64_t)(sum*1073741824.),memory_order_relaxed);
    uint32_t q=(uint32_t)(peak*1000000.f);
    if (q>atomic_load_explicit(&a->peak,memory_order_relaxed)) atomic_store_explicit(&a->peak,q,memory_order_relaxed);
    if (n<frames) atomic_fetch_add_explicit(&a->underrun_count,1,memory_order_relaxed);
    return n;
}
/* Caller holds the session lock preventing detach; never called by the mixer. */
void w9_audio_report(aotx_w72b_audio_t *a,char *out,size_t capacity) {
    if (!a->lock_init) { *out=0; return; }
    pthread_mutex_lock(&a->ctrl_lock);
    aotx_pcm_shm_t *p=a->pcm;
    unsigned long long frames=p?atomic_load(&p->frames_received):0;
    double rms=frames?sqrt(atomic_load(&p->energy_q30)/(2147483648.*frames)):0;
    int xruns=0, buf=0, state=0;
    long long written=0;
#ifdef __ANDROID__
    if (a->stream) {
        state=AAudioStream_getState(a->stream);
        xruns=AAudioStream_getXRunCount(a->stream);
        buf=AAudioStream_getBufferSizeInFrames(a->stream);
        written=AAudioStream_getFramesWritten(a->stream);
    }
#endif
    snprintf(out,capacity,"AAudio %s state=%d rate=%d buffer=%d burst=%d low=%d frames_written=%lld pcm=%llu rms=%.7f peak=%.6f xruns=%d underruns=%llu volume=%d",
        state==4?"STARTED":(!a->stream?"CLOSED":"IDLE"),state,atomic_load(&a->sample_rate),buf,
        atomic_load(&a->frames_per_burst),atomic_load(&a->low_latency_active),written,frames,rms,
        atomic_load(&a->peak)*1e-6,xruns,(unsigned long long)atomic_load(&a->underrun_count),atomic_load(&a->volume));
    pthread_mutex_unlock(&a->ctrl_lock);
}
