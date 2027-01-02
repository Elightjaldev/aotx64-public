#include "w9_audio_aaudio.h"
#include "w9_input_shm.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <sched.h>
static aotx_pcm_shm_t pcm;
static struct w9_pad pad;
static aotx_w72b_audio_t engine;
static _Atomic bool done;
#define N 600000u
static void *producer(void *unused) {
    float samples[106];
    for (unsigned n=0;n<N;) {
        unsigned k=N-n>53?53:N-n;
        for (unsigned i=0;i<k;i++) { samples[2*i]=((n+i)&255)/256.f; samples[2*i+1]=-samples[2*i]; }
        n+=w9_push(&pcm,samples,k);
        w9_publish(&pad,&(aotx_xinput_state_t){.connected=1,.buttons=(uint16_t)n,.left_trigger=n,.thumb_lx=n,.thumb_ry=~n});
        if (k==0) sched_yield();
    }
    atomic_store(&done,true); return unused;
}
int main(void) {
    pthread_t writer;
    struct w9_packet p;
    float out[158];
    engine.pcm=&pcm; engine.volume=50;
    pcm.read_idx=pcm.write_idx=UINT32_MAX-70;
    assert(!w9_snapshot(&pad,&p));
    assert(!pthread_create(&writer,NULL,producer,NULL));
    unsigned n=0, reads=0;
    while (n<N || !atomic_load(&done)) {
        size_t got=w9_render(&engine,out,79);
        if (w9_snapshot(&pad,&p)) {
            assert((uint8_t)p.lx==p.lt && (uint16_t)p.lx==p.buttons && p.ry==~p.lx); ++reads;
        }
        for (unsigned i=0;i<79;i++) {
            assert(out[2*i]==(i<got?((n+i)&255)/512.f:0) && out[2*i+1]==-out[2*i]);
        }
        n+=got;
    }
    assert(!pthread_join(writer,NULL));
    assert(n==N && reads && pcm.frames_received==N && pcm.energy_q30 && engine.peak);
    assert(!w9_render(&engine,out,79) && engine.underrun_count);
    engine.volume=0;
    assert(w9_push(&pcm,(float[]){1,-1},1)==1 && w9_render(&engine,out,1)==1 && !out[0] && !out[1]);
    w9_publish(&pad,&(aotx_xinput_state_t){.connected=1,.thumb_lx=INT16_MIN,.thumb_ry=INT16_MAX});
    assert(w9_snapshot(&pad,&p) && p.lx==INT16_MIN && p.ry==INT16_MAX);
    w9_publish(&pad,&(aotx_xinput_state_t){0}); assert(!w9_snapshot(&pad,&p));
    puts("PASS concurrent PCM, cursor wrap, mute, silence, two-axis packet, unplug");
}
