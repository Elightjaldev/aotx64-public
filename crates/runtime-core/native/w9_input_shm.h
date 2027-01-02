#ifndef AOTX_W9_INPUT_H
#define AOTX_W9_INPUT_H
#include "w7_2b_input.h"
/* The existing aotx_input_channel_t is the transport: ordered keyboard and
 * relative mouse ring plus a seq-protected controller mailbox. Keep the last
 * two packets local to Wine so GetState never races SHM teardown or waits
 * for presentation. Exactly one IPC worker publishes. */
#define W9_SLOTS 2
struct w9_packet {
    uint32_t number;
    uint16_t buttons;
    uint8_t lt, rt;
    int16_t lx, ly, rx, ry;
};
_Static_assert(sizeof(struct w9_packet)==16, "XINPUT_STATE");
struct w9_pad {
    _Atomic uint32_t seq, connected, words[4];
    struct w9_packet previous;
    bool active;
};
static inline void w9_publish(struct w9_pad *p, const aotx_xinput_state_t *s) {
    struct w9_packet next = {p->previous.number, s->buttons, s->left_trigger, s->right_trigger,
                            s->thumb_lx, s->thumb_ly, s->thumb_rx, s->thumb_ry};
    if (p->active == !!s->connected && !memcmp(&next,&p->previous,sizeof next)) return;
    ++next.number;
    p->previous=next; p->active=!!s->connected;
    uint32_t words[4]; memcpy(words,&next,sizeof words);
    atomic_fetch_add(&p->seq,1);
    atomic_store(&p->connected,p->active);
    for (unsigned i=0;i<4;i++) atomic_store(&p->words[i],words[i]);
    atomic_fetch_add(&p->seq,1);
}
static inline bool w9_snapshot(const struct w9_pad *p, struct w9_packet *out) {
    uint32_t words[4], before;
    for (;;) {
        before=atomic_load(&p->seq);
        if (before&1) continue;
        bool connected=atomic_load(&p->connected);
        for (unsigned i=0;i<4;i++) words[i]=atomic_load(&p->words[i]);
        if (atomic_load(&p->seq)!=before) continue;
        memcpy(out,words,sizeof words);
        return connected;
    }
}
#endif
