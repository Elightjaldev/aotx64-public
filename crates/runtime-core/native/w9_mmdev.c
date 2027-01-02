/* MMDevAPI render-only unixlib for the bundled Wine. The PE shell occupies
 * the first default driver slot (pulse); there is no libpulse dependency.
 * Wine timer threads advance one mixer clock. No Wine locks / API calls
 * from AAudio, and no allocation on the steady-state render path. */
#include "config.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <stdarg.h>
#include "w10_va.h"
#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "winternl.h"
#include "wine/unixlib.h"
#include "../mmdevapi/unixlib.h"

#define RATE 48000
#define STEP 240
struct voice {
    struct voice *next;
    int playing, finished, floating, shared, event_mode;
    unsigned capacity, period, held, cursor, reserved, channels, rate, phase;
    UINT64 position;
    HANDLE event;
    float gain[2], *fifo;
    BYTE *data;
    int guest;
};
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static struct voice *voices;
static int (*connect_media)(void);
static size_t (*publish)(const float *,size_t);
static UINT64 last_tick;
static UINT64 now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec * 10000000ULL + ts.tv_nsec/100;
}
static NTSTATUS attach(void *arg)
{
    const char *path=getenv("AOTX_SURFACE_BRIDGE_PATH");
    void *lib=path?dlopen(path,RTLD_NOW|RTLD_LOCAL):NULL;
    if (lib) connect_media=dlsym(lib,"aotx_sb_connect_media");
    if (lib) publish=dlsym(lib,"aotx_sb_publish_pcm_f32");
    fprintf(stderr,"W9 MMDevAPI attach bridge=%d\n",!!publish);
    return publish ? 0 : STATUS_DLL_NOT_FOUND;
}
static NTSTATUS noop(void *arg) { return 0; }
static NTSTATUS probe(void *arg)
{
    ((struct test_connect_params *)arg)->priority=publish?Priority_Preferred:Priority_Unavailable;
    return 0;
}
static NTSTATUS loop(void *arg) { return NtSetEvent(((struct main_loop_params *)arg)->event,NULL); }
static NTSTATUS devices(void *arg)
{
    struct get_endpoint_ids_params *p=arg;
    static const WCHAR name[]=u"Speakers (Android AAudio)";
    static const char id[]="aaudio";
    unsigned size=sizeof(struct endpoint)+sizeof(name)+sizeof(id);
    p->result=S_OK; p->num=p->default_idx=0;
    if (p->flow!=eRender) return 0;
    if (p->size<size) { p->size=size; p->result=HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER); return 0; }
    p->num=1;
    p->endpoints->name=sizeof(struct endpoint);
    p->endpoints->device=p->endpoints->name+sizeof(name);
    memcpy((char *)p->endpoints+p->endpoints->name,name,sizeof(name));
    memcpy((char *)p->endpoints+p->endpoints->device,id,sizeof(id));
    return 0;
}
static const GUID fp32={3,0,0x10,{0x80,0,0,0xaa,0,0x38,0x9b,0x71}};
static NTSTATUS mix_format(void *arg)
{
    struct get_mix_format_params *p=arg;
    WAVEFORMATEXTENSIBLE *f=p->fmt;
    memset(f,0,sizeof(*f));
    f->Format=(WAVEFORMATEX){WAVE_FORMAT_EXTENSIBLE,2,RATE,RATE*8,8,32,22};
    f->Samples.wValidBitsPerSample=32; f->dwChannelMask=3; f->SubFormat=fp32;
    p->result=p->flow==eRender?S_OK:AUDCLNT_E_UNSUPPORTED_FORMAT;
    return 0;
}
static int supports(EDataFlow flow,const WAVEFORMATEX *f)
{
    unsigned tag=f->wFormatTag;
    if (flow!=eRender || f->nChannels<1 || f->nChannels>2 ||
        f->nSamplesPerSec<8000 || f->nSamplesPerSec>96000 ||
        f->nBlockAlign!=f->nChannels*f->wBitsPerSample/8) return 0;
    if (tag==WAVE_FORMAT_EXTENSIBLE && f->cbSize>=22) {
        GUID id=((const WAVEFORMATEXTENSIBLE *)f)->SubFormat;
        tag=id.Data1; id.Data1=3;
        if (memcmp(&id,&fp32,sizeof(id))) return 0;
    }
    return (tag==3 && f->wBitsPerSample==32) || (tag==1 && f->wBitsPerSample==16);
}
static NTSTATUS supported(void *arg)
{
    struct is_format_supported_params *p=arg;
    p->result=supports(p->flow,p->fmt_in)?S_OK:AUDCLNT_E_UNSUPPORTED_FORMAT;
    return 0;
}
static NTSTATUS periods(void *arg)
{
    struct get_device_period_params *p=arg;
    if (p->def_period) *p->def_period=100000;
    if (p->min_period) *p->min_period=50000;
    p->result=S_OK;
    return 0;
}
static void free_samples(struct voice *s)
{
    if (s->guest) {
        SIZE_T size=0;
        void *p=s->data;
        NtFreeVirtualMemory(GetCurrentProcess(),&p,&size,MEM_RELEASE);
    } else free(s->data);
}
static NTSTATUS new_voice(void *arg,int guest)
{
    struct create_stream_params *p=arg;
    const WAVEFORMATEX *f=p->fmt;
    struct voice *s;
    p->result=AUDCLNT_E_UNSUPPORTED_FORMAT;
    if (!supports(p->flow,f) || p->duration<0 || p->duration>50000000 || p->period<0 || p->period>50000000) return 0;
    if (guest && (!connect_media || connect_media())) { p->result=AUDCLNT_E_DEVICE_INVALIDATED; return 0; }
    p->result=E_OUTOFMEMORY;
    if (!(s=w10_calloc(1,sizeof(*s)))) return 0;
    s->rate=f->nSamplesPerSec;
    s->period=(p->period*s->rate+9999999)/10000000;
    if (!s->period) s->period=s->rate/100;
    s->capacity=(p->duration*s->rate+9999999)/10000000;
    if (s->capacity<s->period*3) s->capacity=s->period*3;
    s->guest=guest;
    if (guest) {
        /* Only the application's IAudioRenderClient scratch space belongs to
         * the Wine guest VM. Mixer/FIFO, SHM and native voice stay above 4G. */
        SIZE_T bytes=(SIZE_T)s->capacity*f->nBlockAlign;
        void *ptr=NULL;
        if (NtAllocateVirtualMemory(GetCurrentProcess(),&ptr,0x7fffffff,&bytes,
                                    MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE)) { free(s); return 0; }
        s->data=ptr;
    } else s->data=w10_calloc(s->capacity,f->nBlockAlign);
    s->fifo=w10_calloc(s->capacity,2*sizeof(float));
    if (!s->fifo || !s->data) { free_samples(s); free(s->fifo); free(s); return 0; }
    s->floating=f->wBitsPerSample==32; s->shared=p->share==AUDCLNT_SHAREMODE_SHARED;
    s->event_mode=p->flags&AUDCLNT_STREAMFLAGS_EVENTCALLBACK;
    s->gain[0]=s->gain[1]=1;
    *p->channel_count=s->channels=f->nChannels;
    pthread_mutex_lock(&lock);
    s->next=voices; voices=s;
    pthread_mutex_unlock(&lock);
    *p->stream=(uintptr_t)s; p->result=S_OK;
    fprintf(stderr,"W9 MMDevAPI render %uHz x%u bits=%u frames=%u period=%u\n",s->rate,s->channels,f->wBitsPerSample,s->capacity,s->period);
    return 0;
}
static NTSTATUS create(void *arg) { return new_voice(arg,0); }
static NTSTATUS create_guest(void *arg) { return new_voice(arg,1); }
static NTSTATUS destroy(void *arg)
{
    struct release_stream_params *p=arg;
    struct voice *s=(void *)(uintptr_t)p->stream, **link;
    pthread_mutex_lock(&lock);
    s->finished=1;
    for (link=&voices;*link;link=&(*link)->next) if (*link==s) { *link=s->next; break; }
    pthread_mutex_unlock(&lock);
    if (p->timer_thread) { NtWaitForSingleObject(p->timer_thread,FALSE,NULL); NtClose(p->timer_thread); }
    free_samples(s); free(s->fifo); free(s); p->result=S_OK;
    return 0;
}
static void mix(void)
{
    float block[STEP*2]={0};
    struct voice *s;
    int active=0;
    for (s=voices;s;s=s->next) {
        if (!s->playing) continue;
        active=1;
        for (unsigned i=0;i<STEP && s->held;i++) {
            for (unsigned c=0;c<2;c++) block[2*i+c]+=s->gain[c]*s->fifo[2*s->cursor+c];
            s->phase+=s->rate;
            while (s->phase>=RATE) {
                s->phase-=RATE;
                if (s->held) { --s->held; ++s->position; s->cursor=(s->cursor+1)%s->capacity; }
            }
        }
        if (s->event && s->held+s->period<=s->capacity) NtSetEvent(s->event,NULL);
    }
    if (active) publish(block,STEP);
}
static NTSTATUS timer(void *arg)
{
    struct voice *s=(void *)(uintptr_t)((struct timer_loop_params *)arg)->stream;
    for (;;) {
        UINT64 t;
        pthread_mutex_lock(&lock);
        if (s->finished) { pthread_mutex_unlock(&lock); break; }
        t=now();
        if (!last_tick || t-last_tick>1000000) last_tick=t-50000;
        while (t-last_tick>=50000) { mix(); last_tick+=50000; }
        pthread_mutex_unlock(&lock);
        nanosleep(&(struct timespec){0,3000000},NULL);
    }
    return 0;
}
#define STREAM(name,op,body) static NTSTATUS name(void *arg) { \
    struct op##_params *p=arg; struct voice *s=(void *)(uintptr_t)p->stream; \
    pthread_mutex_lock(&lock); p->result=S_OK; body; pthread_mutex_unlock(&lock); return 0; }
STREAM(begin,start,
    if (s->playing) p->result=AUDCLNT_E_NOT_STOPPED;
    else if (s->event_mode && !s->event) p->result=AUDCLNT_E_EVENTHANDLE_NOT_SET;
    else s->playing=1;)
STREAM(halt,stop, if (!s->playing) p->result=S_FALSE; s->playing=0;)
STREAM(clear_stream,reset,
    if (s->playing) p->result=AUDCLNT_E_NOT_STOPPED;
    else if (s->reserved) p->result=AUDCLNT_E_BUFFER_OPERATION_PENDING;
    else s->cursor=s->held=s->position=s->phase=0;)
STREAM(buffer,get_render_buffer,
    if (s->reserved) p->result=AUDCLNT_E_OUT_OF_ORDER;
    else if (p->frames>s->capacity-s->held) p->result=AUDCLNT_E_BUFFER_TOO_LARGE;
    else { s->reserved=p->frames; *p->data=s->data; })
STREAM(commit,release_render_buffer,
    if (p->written_frames>s->reserved) p->result=AUDCLNT_E_INVALID_SIZE;
    else {
        for (unsigned i=0;i<p->written_frames;i++) {
            unsigned dst=(s->cursor+s->held++)%s->capacity;
            for (unsigned c=0;c<2;c++) {
                unsigned src=i*s->channels+c%s->channels;
                float x=(p->flags&AUDCLNT_BUFFERFLAGS_SILENT)?0:
                    (s->floating?((float *)s->data)[src]:((int16_t *)s->data)[src]/32768.f);
                s->fifo[2*dst+c]=x>=-1 && x<=1?x:(x>1?1:(x< -1?-1:0));
            }
        }
        s->reserved=0;
    })
STREAM(size_query,get_buffer_size, *p->frames=s->capacity;)
STREAM(latency,get_latency, *p->latency=10000000ULL*s->period/s->rate;)
STREAM(padding,get_current_padding, *p->padding=s->held;)
STREAM(frequency,get_frequency, *p->freq=s->rate*(s->shared?s->channels*(s->floating?4:2):1);)
STREAM(position,get_position,
    *p->pos=s->position*((s->shared && !p->device)?s->channels*(s->floating?4:2):1);
    if (p->qpctime) { LARGE_INTEGER q; NtQueryPerformanceCounter(&q,NULL); *p->qpctime=q.QuadPart; })
STREAM(event,set_event_handle,
    if (!s->event_mode) p->result=AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    else if (s->event) p->result=HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    else s->event=p->event;)
STREAM(rate,set_sample_rate, if (p->rate>=8000 && p->rate<=96000) s->rate=p->rate; else p->result=E_INVALIDARG;)
STREAM(started,is_started, p->result=s->playing?S_OK:S_FALSE;)
static NTSTATUS volume(void *arg)
{
    struct set_volumes_params *p=arg;
    struct voice *s=(void *)(uintptr_t)p->stream;
    pthread_mutex_lock(&lock);
    for (unsigned c=0;c<2;c++) {
        unsigned i=c%s->channels;
        s->gain[c]=p->master_volume*p->volumes[i]*p->session_volumes[i];
    }
    pthread_mutex_unlock(&lock);
    return 0;
}
static NTSTATUS prop(void *arg) { ((struct get_prop_value_params *)arg)->result=E_NOTIMPL; return 0; }
/* MMDevAPI asserts NT_SUCCESS even for optional driver operations.
 * Report unsupported features via HRESULT / the device count instead. */
#define UNSUPPORTED(name) static NTSTATUS no_##name(void *arg) { \
    ((struct name##_params *)arg)->result=E_NOTIMPL; return 0; }
UNSUPPORTED(get_capture_buffer)
UNSUPPORTED(release_capture_buffer)
UNSUPPORTED(get_loopback_capture_device)
UNSUPPORTED(get_next_packet_size)
static NTSTATUS no_midi(void *arg) { ((WCHAR *)arg)[0]=0; return 0; }
static NTSTATUS no_init(void *arg) { *((struct midi_init_params *)arg)->err=6; return 0; }
static NTSTATUS no_wait(void *arg) { *((struct midi_notify_wait_params *)arg)->quit=TRUE; return 0; }
#define NO_DEVICES(name) static NTSTATUS no_##name(void *arg) { \
    struct name##_params *p=arg; *p->err=0; return 0; }
NO_DEVICES(midi_in_message)
NO_DEVICES(midi_out_message)
NO_DEVICES(aux_message)
const unixlib_entry_t __wine_unix_call_funcs[]={
    attach,noop,loop,devices,create,destroy,begin,halt,clear_stream,timer,buffer,commit,
    no_get_capture_buffer,no_release_capture_buffer,supported,no_get_loopback_capture_device,mix_format,periods,size_query,latency,padding,
    no_get_next_packet_size,frequency,position,volume,event,rate,probe,started,prop,
    no_midi,no_init,noop,no_midi_out_message,no_midi_in_message,no_wait,no_aux_message
};
C_ASSERT(ARRAYSIZE(__wine_unix_call_funcs)==funcs_count);

#define FIXME(...) ((void)0)
#include "w10_mmdev_thunks.h"
#undef FIXME
static NTSTATUS midi_init32(void *p) { *(UINT*)ULongToPtr(*(UINT*)p)=6; return 0; }
static NTSTATUS midi_wait32(void *p) { *(BOOL*)ULongToPtr(*(UINT*)p)=TRUE; return 0; }
static NTSTATUS midi_msg32(void *p) { *(UINT*)ULongToPtr(((UINT*)p)[5])=0; return 0; }
#define WOW(f) pulse_wow64_##f
const unixlib_entry_t __wine_unix_call_wow64_funcs[]={
    attach,noop,WOW(main_loop),WOW(get_endpoint_ids),WOW(create_stream),WOW(release_stream),
    begin,halt,clear_stream,timer,WOW(get_render_buffer),commit,WOW(get_capture_buffer),
    no_release_capture_buffer,WOW(is_format_supported),WOW(get_loopback_capture_device),
    WOW(get_mix_format),WOW(get_device_period),WOW(get_buffer_size),WOW(get_latency),
    WOW(get_current_padding),WOW(get_next_packet_size),WOW(get_frequency),WOW(get_position),
    WOW(set_volumes),WOW(set_event_handle),rate,WOW(test_connect),started,WOW(get_prop_value),
    no_midi,midi_init32,noop,midi_msg32,midi_msg32,midi_wait32,midi_msg32
};
#undef WOW
C_ASSERT(ARRAYSIZE(__wine_unix_call_wow64_funcs)==funcs_count);
