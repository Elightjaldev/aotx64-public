/* W8-1: real host bridge, with only the launcher's surface socket mocked. */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/un.h>

extern int aotx_host_bridge_connect(void);
extern void aotx_host_bridge_disconnect(void);
extern void aotx_host_mark_vulkan(void);
extern int aotx_sb_publish_gdi_frame(const void *, int, int, int, int);
extern int aotx_sb_input_fd(void);
extern int aotx_sb_drain_input(int (*)(unsigned, int, int, unsigned, unsigned));

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); return false; } } while (0)

static int listener, memfd;
static bool slow_ack;
static aotx_surface_channels_t *shm;
static bool server_ok;

static bool serve(int fd) {
    struct timeval timeout = {.tv_sec = 5};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    aotx_surf_hello_t hello = {AOTX_SURF_MAGIC, AOTX_SURF_PROTO_VER, AOTX_SURF_SHM_TOTAL, AOTX_SURF_SLOT_BYTES};
    struct iovec vec = {&hello, sizeof(hello)};
    union { struct cmsghdr align; char buf[CMSG_SPACE(sizeof(int))]; } ctrl = {0};
    struct msghdr msg = {.msg_iov = &vec, .msg_iovlen = 1, .msg_control = ctrl.buf, .msg_controllen = sizeof(ctrl.buf)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(memfd));
    memcpy(CMSG_DATA(c), &memfd, sizeof(memfd));
    CHECK(sendmsg(fd, &msg, MSG_NOSIGNAL) == sizeof(hello));

    static const uint8_t expected[][16] = {
        {3,2,1,255, 6,5,4,255, 9,8,7,255, 12,11,10,255},
        {1,2,3,255, 4,5,6,255, 7,8,9,255, 10,11,12,255}
    };
    for (unsigned i = 0; i < 2; ++i) {
        aotx_surf_frame_msg_t f;
        CHECK(recv(fd, &f, sizeof(f), MSG_WAITALL) == sizeof(f));
        CHECK(f.magic == AOTX_SURF_MAGIC && f.seq == i + 1 && f.slot == f.seq % AOTX_SURF_SLOTS);
        CHECK(f.width == 2 && f.height == 2 && f.stride_bytes == 8 && f.flags == 1);
        const uint8_t *pixels = (uint8_t *)shm + AOTX_SURF_HDR_BYTES + f.slot * AOTX_SURF_SLOT_BYTES;
        CHECK(!memcmp(pixels, expected[i], sizeof(expected[i])));
        aotx_surf_ack_msg_t ack = {.magic = AOTX_SURF_MAGIC, .ack_seq = f.seq};
        size_t prefix = 0;
        if (!i && slow_ack) {
            /* Resume a split ACK after one receive timeout, without resending the frame. */
            prefix = sizeof(ack.magic);
            CHECK(send(fd, &ack, prefix, MSG_NOSIGNAL) == (ssize_t)prefix);
            usleep(3000000);
        }
        CHECK(send(fd, (char *)&ack + prefix, sizeof(ack) - prefix, MSG_NOSIGNAL) == (ssize_t)(sizeof(ack) - prefix));
    }
    char extra;
    CHECK(recv(fd, &extra, 1, 0) == 0); /* disconnect, no third frame */
    return true;
}

static void *server(void *unused) {
    (void)unused;
    struct pollfd p = {.fd = listener, .events = POLLIN};
    if (poll(&p, 1, 2000) == 1) {
        int fd = accept(listener, NULL, NULL);
        if (fd >= 0) {
            server_ok = serve(fd);
            close(fd);
        }
    }
    return NULL;
}

static bool setup(void) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    char *name = addr.sun_path + 1;
    int n = snprintf(name, sizeof(addr.sun_path) - 1, "aotx.w8.1.%ld", (long)getpid());
    CHECK(n > 0 && (size_t)n < sizeof(addr.sun_path) - 1);
    listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listener >= 0 && !bind(listener, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + 1 + n));
    CHECK(!listen(listener, 1) && !setenv("AOTX_SURFACE_SOCK", name, 1));
    memfd = memfd_create("w8-1", MFD_CLOEXEC);
    CHECK(memfd >= 0 && !ftruncate(memfd, AOTX_SURF_SHM_TOTAL));
    shm = mmap(NULL, AOTX_SURF_SHM_TOTAL, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
    CHECK(shm != MAP_FAILED);
    return true;
}

static bool test_gdi(void) {
    static const uint8_t p[] = {1,2,3,0, 4,5,6,42, 99,99,99,99, 7,8,9,1, 10,11,12,128, 88,88,88,88};
    CHECK(aotx_sb_publish_gdi_frame(NULL, 2, 2, 12, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 0, 2, 12, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, -1, 12, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, AOTX_SURF_MAX_W + 1, 1, (AOTX_SURF_MAX_W + 1) * 4, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, AOTX_SURF_MAX_H + 1, 12, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, 2, 7, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, 2, AOTX_SURF_MAX_W * 4 + 4, 0) < 0);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, 2, 12, 2) < 0);
    CHECK(!aotx_sb_publish_gdi_frame(p, 2, 2, 12, 0));
    usleep(30000); /* Outside the ordinary 60 Hz throttle. */
    aotx_host_mark_vulkan();
    CHECK(aotx_sb_publish_gdi_frame(p, 2, 2, 12, 0) == -EAGAIN);
    usleep(400000);
    CHECK(aotx_sb_publish_gdi_frame(p, 2, 2, 12, 0) == -EAGAIN);
    usleep(150000);
    CHECK(!aotx_sb_publish_gdi_frame(p, 2, 2, 12, 1));
    return true;
}

static const struct { unsigned type; int x, y; unsigned data, flags; } sequence[] = {
    {0,65535,0,0,0x8001}, {0,0,0,0,0x02}, {0,0,0,120,0x800}, /* absolute, L down, wheel */
    {0,-7,11,0,1}, {0,0,0,0,0x08}, {0,0,0,(unsigned)-120,0x800}, /* relative, R down */
    {0,21845,43690,0,0x8001}, {0,0,0,0,0x24}, {0,0,0,0,0x50}, /* L up + M down, R + M up */
    {1,'A',0x1e,0,0}, {1,'A',0x1e,0,2},
    {1,0x27,0x4d,0,1}, {1,0x27,0x4d,0,3} /* extended right arrow */
};
enum { CYCLE = sizeof(sequence) / sizeof(sequence[0]), BATCH = 10 * CYCLE, TOTAL = 10 * BATCH };
static unsigned callbacks;
static aotx_w72b_input_t queue;

static int receive_input(unsigned type, int x, int y, unsigned data, unsigned flags) {
    unsigned i = callbacks % CYCLE;
    CHECK(type == sequence[i].type && x == sequence[i].x && y == sequence[i].y);
    CHECK(data == sequence[i].data && flags == sequence[i].flags);
    ++callbacks;
    return 1;
}

static bool test_input(void) {
    struct pollfd p = {.fd = -1, .events = POLLIN};
    aotx_w72b_input_set_bounds(&queue, 600, 300);
    for (unsigned target = BATCH; target <= TOTAL; target += BATCH) {
        for (unsigned i = 0; i < BATCH / CYCLE; ++i) {
            CHECK(!aotx_w72b_input_push_mouse(&queue, AOTX_MOUSE_DIRECT, 600, 0, 1, 120, false));
            CHECK(!aotx_w72b_input_push_mouse(&queue, AOTX_MOUSE_FPS_RAW, -7, 11, 3, -120, true));
            CHECK(!aotx_w72b_input_push_mouse(&queue, AOTX_MOUSE_DIRECT, 200, 200, 6, 0, false));
            CHECK(!aotx_w72b_input_push_mouse(&queue, AOTX_MOUSE_FPS_RAW, 0, 0, 0, 0, true));
            CHECK(!aotx_w72b_input_push_key(&queue, 'A', 0x1e, true));
            CHECK(!aotx_w72b_input_push_key(&queue, 'A', 0x1e, false));
            CHECK(!aotx_w72b_input_push_key(&queue, 0x27, 0xe04d, true));
            CHECK(!aotx_w72b_input_push_key(&queue, 0x27, 0xe04d, false));
        }
        CHECK(!aotx_w72b_input_sync_to_shm(&queue, shm, AOTX_SURF_HDR_BYTES));
        CHECK(atomic_load(&shm->input.head) == target);
        if (p.fd < 0) {
            /* Pure D3D11: the IPC worker must not wait for a GDI paint or USER fd. */
            for (unsigned j = 0; j < 500 && !atomic_load(&shm->input.tail); ++j) usleep(1000);
            CHECK(atomic_load(&shm->input.tail) > 0);
            p.fd = aotx_sb_input_fd();
            CHECK(p.fd >= 0);
        }
        /* Bound even a broken bridge that wakes repeatedly without INPUTs. */
        for (unsigned wakes = 0; callbacks < target; ++wakes) {
            CHECK(wakes < 2 * BATCH);
            CHECK(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
            /* Drain returns a repaint hint, not the number of INPUTs. */
            aotx_sb_drain_input(receive_input);
            CHECK(!atomic_load(&shm->failed));
        }
        CHECK(callbacks == target && atomic_load(&shm->delivered) == target);
    }
    return true;
}

int main(void) {
    pthread_t thread;
    aotx_w72b_input_init(&queue);
    slow_ack = getenv("AOTX_TEST_SLOW_ACK") != NULL;
    if (!setup() || pthread_create(&thread, NULL, server, NULL)) return 1;
    bool connected = !aotx_host_bridge_connect();
    bool input = connected && test_input();
    bool gdi = connected && test_gdi();
    aotx_host_bridge_disconnect();
    pthread_join(thread, NULL);
    gdi = gdi && server_ok;
    aotx_input_stats_t stats;
    aotx_w72b_input_get_stats(&queue, &stats);
    input = input && stats.enqueued == TOTAL && stats.drained == TOTAL && !stats.dropped &&
            atomic_load(&shm->input.tail) == TOTAL;
    munmap(shm, AOTX_SURF_SHM_TOTAL);
    close(memfd);
    close(listener);
    printf("{\"w8_1_gdi_bridge_ok\":%s,\"w8_1_win32_input_ok\":%s,\"input_dropped\":%" PRIu64
           ",\"input_callbacks\":%u}\n", gdi ? "true" : "false", input ? "true" : "false", stats.dropped, callbacks);
    return gdi && input ? 0 : 1;
}
