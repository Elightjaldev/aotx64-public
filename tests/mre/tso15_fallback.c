#include "w7_2a_surface_bridge.c"
#include <assert.h>
static int handles, planes;
static uint8_t input[20] = {1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 9, 10, 11, 12, 13, 14, 15, 16};
static uint8_t region[AOTX_SURF_HDR_BYTES + 2 * 16];
static int get(const AImage *im, void **o) {
    *o = (void *)im;
    return 0;
}
static int pass(const void *p, int fd) {
    ++handles;
    return 0;
}
static int dim(const AImage *im, int *n) {
    *n = 2;
    return 0;
}
static int rs(const AImage *im, int i, int *n) {
    *n = 12;
    return 0;
}
static int ps(const AImage *im, int i, int *n) {
    *n = 4;
    return 0;
}
static int plane(const AImage *im, int i, uint8_t **p, int *n) {
    ++planes;
    *p = input;
    *n = 20;
    return 0;
}
int main(void) {
    int f[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, f));
    assert(AOTX_SURF_SLOTS == 2);
    g_sb.sock_fd = f[0];
    g_sb.shm_ptr = region;
    g_sb.slot_bytes = 16;
    g_sb.fn_get_width = g_sb.fn_get_height = dim;
    g_sb.fn_get_pixel_stride = ps;
    g_sb.fn_get_row_stride = rs;
    g_sb.fn_get_plane_data = plane;
    g_sb.get_ahb = get;
    g_sb.send_ahb = pass;
    for (int i = 1; i <= 3; i++) {
        aotx_surf_ack_msg_t ack = {
            .magic = AOTX_SURF_MAGIC, .ack_seq = i, .flags = i == 1 ? W72_ACK_FALLBACK : 0};
        assert(sb_io_all(f[1], &ack, sizeof(ack), true));
    }
    for (int i = 0; i < 2; ++i) {
        input[0] = 1 + i;
        pthread_mutex_lock(&g_sb_io_lock);
        sb_forward_image_io_locked(NULL, (const AImage *)input);
        pthread_mutex_unlock(&g_sb_io_lock);
        aotx_surf_frame_msg_t m;
        assert(sb_io_all(f[1], &m, sizeof(m), false));
        if (!i) {
            assert((m.flags & W72_FRAME_AHB) && m.slot == 1);
            assert(sb_io_all(f[1], &m, sizeof(m), false));
        }
        assert(m.flags == 0 && m.slot == i && m.stride_bytes == 8);
        uint8_t *b = region + AOTX_SURF_HDR_BYTES + 16 * i;
        assert(!memcmp(b, input, 8) && !memcmp(b + 8, input + 12, 8));
    }
    assert(planes == 2 && handles == 1 && g_sb.disable_ahb && region[AOTX_SURF_HDR_BYTES] == 1);
    g_sb.shm_ptr = NULL;
    g_sb.sock_fd = -1; /* fixture owns region, no sb_connect_locked worker */
    close(f[0]);
    close(f[1]);
    puts("PASS: AHB reject -> same frame RGBA padded rows, SHM slots 0 and 1, no repeated handles");
}
