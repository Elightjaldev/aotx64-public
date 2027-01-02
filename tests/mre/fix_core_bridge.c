/* Regression MRE suite for FIX-CORE-ABI wave:
 *   EC-01, EC-02, EC-10, SG-04 (w7_2a_surface_bridge.c)
 *   EC-08 (w7_2a_ahb_sync.h)
 *   EC-09 (w7_2b_upscaler.c)
 *   OS-06, OS-07 (w10_prefix.h)
 *   SG-02 (w10_va.h)
 *
 * Build modes:
 *   -DMRE_MOCK_ANDROID  -> libandroid.so mock for surface bridge host test
 *   -DMRE_MOCK_MEDIA    -> libmediandk.so mock for surface bridge host test
 *   -DMRE_EC08_TEST     -> standalone w7_2a_ahb_sync.h malformed cmsghdr MRE
 *   -DMRE_EC09_TEST     -> standalone w7_2b_upscaler.c export_fd MRE
 *   -DMRE_OS07_TEST     -> standalone w10_prefix.h + w10_va.h MRE
 *   (default)           -> link with w7_2a_surface_bridge.c for EC-01/02/10/SG-04
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

__attribute__((unused)) static uint64_t mre_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#if defined(MRE_MOCK_ANDROID)
__attribute__((visibility("default")))
int AHardwareBuffer_sendHandleToUnixSocket(const void *ahb, int sock) {
    (void)ahb;
    char b = 'H';
    ssize_t n;
    do { n = send(sock, &b, 1, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == 1 ? 0 : -1;
}

#elif defined(MRE_MOCK_MEDIA)
typedef struct AImageReader AImageReader;
typedef struct AImage AImage;
struct ANativeWindow;
typedef struct { void *context; void (*onImageAvailable)(void *, AImageReader *); } AImageReader_ImageListener;

struct mock_img {
    int32_t w, h;
    uint8_t px[16 * 16 * 4];
};
struct mock_reader {
    int32_t max_images;
    int next_id;
    struct mock_img imgs[32];
};

typedef struct mock_media_state {
    int32_t last_max_images;
    int sync_del_calls;
    int async_del_calls;
    int last_async_fd;
    int reader_del_calls;
    uint64_t reader_del_ts_ns;
    const AImage *last_sync_img;
    const AImage *last_async_img;
    void (*async_hook)(const AImage *, int);
} mock_media_state_t;

static pthread_mutex_t g_mm_lock = PTHREAD_MUTEX_INITIALIZER;
static mock_media_state_t g_mm = { .last_async_fd = -1 };
static int g_dummy_ahb = 1;

__attribute__((visibility("default")))
void mock_media_reset(void) {
    pthread_mutex_lock(&g_mm_lock);
    memset(&g_mm, 0, sizeof(g_mm));
    g_mm.last_async_fd = -1;
    pthread_mutex_unlock(&g_mm_lock);
}
__attribute__((visibility("default")))
void mock_media_set_async_hook(void (*cb)(const AImage *, int)) {
    pthread_mutex_lock(&g_mm_lock);
    g_mm.async_hook = cb;
    pthread_mutex_unlock(&g_mm_lock);
}
__attribute__((visibility("default")))
void mock_media_snapshot(mock_media_state_t *out) {
    pthread_mutex_lock(&g_mm_lock);
    *out = g_mm;
    pthread_mutex_unlock(&g_mm_lock);
}

__attribute__((visibility("default")))
int32_t AImageReader_newWithUsage(int32_t w, int32_t h, int32_t fmt, uint64_t usage, int32_t max_img, AImageReader **out) {
    (void)w; (void)h; (void)fmt; (void)usage;
    struct mock_reader *mr = calloc(1, sizeof(*mr));
    if (!mr) return -1;
    mr->max_images = max_img;
    pthread_mutex_lock(&g_mm_lock);
    g_mm.last_max_images = max_img;
    pthread_mutex_unlock(&g_mm_lock);
    *out = (AImageReader *)mr;
    return 0;
}
__attribute__((visibility("default")))
int32_t AImageReader_new(int32_t w, int32_t h, int32_t fmt, int32_t max_img, AImageReader **out) {
    return AImageReader_newWithUsage(w, h, fmt, 0x203ULL, max_img, out);
}
__attribute__((visibility("default")))
void AImageReader_delete(AImageReader *r) {
    pthread_mutex_lock(&g_mm_lock);
    g_mm.reader_del_calls++;
    g_mm.reader_del_ts_ns = mre_now_ns();
    pthread_mutex_unlock(&g_mm_lock);
    free(r);
}
__attribute__((visibility("default")))
int32_t AImageReader_getWindow(AImageReader *r, struct ANativeWindow **w) { (void)r; *w = NULL; return 0; }
__attribute__((visibility("default")))
int32_t AImageReader_setImageListener(AImageReader *r, AImageReader_ImageListener *l) { (void)r; (void)l; return 0; }
__attribute__((visibility("default")))
int32_t AImageReader_acquireNextImage(AImageReader *r, AImage **im) {
    struct mock_reader *mr = (struct mock_reader *)r;
    int idx = mr->next_id++ % 32;
    struct mock_img *mi = &mr->imgs[idx];
    mi->w = 16; mi->h = 16;
    memset(mi->px, 0x42, sizeof(mi->px));
    *im = (AImage *)mi;
    return 0;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireLatestImage(AImageReader *r, AImage **im) {
    return AImageReader_acquireNextImage(r, im);
}
__attribute__((visibility("default")))
int32_t AImage_getHardwareBuffer(const AImage *im, void **out) { (void)im; *out = &g_dummy_ahb; return 0; }
__attribute__((visibility("default")))
void AImage_deleteAsync(AImage *im, int fd) {
    void (*hook)(const AImage *, int);
    pthread_mutex_lock(&g_mm_lock);
    g_mm.async_del_calls++;
    g_mm.last_async_fd = fd;
    g_mm.last_async_img = im;
    hook = g_mm.async_hook;
    pthread_mutex_unlock(&g_mm_lock);
    if (hook) hook(im, fd);
    if (fd >= 0) close(fd);
}
__attribute__((visibility("default")))
void AImage_delete(AImage *im) {
    pthread_mutex_lock(&g_mm_lock);
    g_mm.sync_del_calls++;
    g_mm.last_sync_img = im;
    pthread_mutex_unlock(&g_mm_lock);
}
__attribute__((visibility("default")))
int32_t AImage_getWidth(const AImage *im, int32_t *o) { *o = ((const struct mock_img *)im)->w; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getHeight(const AImage *im, int32_t *o) { *o = ((const struct mock_img *)im)->h; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getPlaneData(const AImage *im, int p, uint8_t **d, int *l) {
    (void)p;
    struct mock_img *mi = (struct mock_img *)im;
    *d = mi->px; *l = (int)sizeof(mi->px);
    return 0;
}
__attribute__((visibility("default")))
int32_t AImage_getPlaneRowStride(const AImage *im, int p, int32_t *o) {
    (void)im; (void)p; *o = 16 * 4; return 0;
}
__attribute__((visibility("default")))
int32_t AImage_getPlanePixelStride(const AImage *im, int p, int32_t *o) {
    (void)im; (void)p; *o = 4; return 0;
}

#elif defined(MRE_EC08_TEST)
#include <dlfcn.h>
#include <sys/wait.h>
#include "w7_2a_ahb_sync.h"

static int g_inject_mode = 0; /* 0=real, 1=cmsg_len=0, 2=cmsg_len=1024 */
static int g_bait_fd = -1;

ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags) {
    if (!g_inject_mode) {
        static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
        if (!real_recvmsg) real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
        return real_recvmsg(sockfd, msg, flags);
    }
    char *b = (char *)msg->msg_iov[0].iov_base;
    *b = 'F';
    struct cmsghdr *c = (struct cmsghdr *)msg->msg_control;
    memset(msg->msg_control, 0, msg->msg_controllen);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    if (g_inject_mode == 1) {
        c->cmsg_len = 0; /* underflows (c->cmsg_len - CMSG_LEN(0)) */
        msg->msg_controllen = sizeof(struct cmsghdr);
    } else if (g_inject_mode == 2) {
        /* Over-declared cmsg_len with valid bait fd sitting inside data. */
        c->cmsg_len = CMSG_LEN(1024);
        memcpy(CMSG_DATA(c), &g_bait_fd, sizeof(g_bait_fd));
    }
    return 1;
}

static int run_child_case(int mode) {
    pid_t pid = fork();
    if (pid == 0) {
        int p[2];
        if (pipe(p) != 0) _exit(90);
        g_bait_fd = p[0];
        g_inject_mode = mode;
        int rc = w72_sync_file(-1, -1);
        int fd_alive = (fcntl(p[0], F_GETFD) != -1);
        close(p[1]);
        if (fd_alive) close(p[0]);
        if (rc != -1) _exit(10);
        if (!fd_alive) _exit(11);
        _exit(0);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL EC-08 mode=%d status=%d signaled=%d sig=%d\n",
                mode, WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0);
        return 1;
    }
    return 0;
}

int main(void) {
    int fails = 0;
    /* Valid SCM_RIGHTS round-trip first. */
    int sv[2], p[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(pipe(p) == 0);
    assert(w72_sync_file(sv[0], p[0]) == 0);
    int got = w72_sync_file(sv[1], -1);
    assert(got >= 0);
    assert(write(p[1], "x", 1) == 1);
    char ch = 0;
    assert(read(got, &ch, 1) == 1 && ch == 'x');
    close(got); close(p[0]); close(p[1]);

    /* Multi-fd truncated SCM_RIGHTS must not leak or return an fd. */
    {
        union { struct cmsghdr align; char data[CMSG_SPACE(2 * sizeof(int))]; } buf = {0};
        int p1[2], p2[2];
        assert(pipe(p1) == 0 && pipe(p2) == 0);
        int fds[2] = { p1[0], p2[0] };
        char byte = 'F';
        struct iovec v = { &byte, 1 };
        struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = buf.data, .msg_controllen = sizeof(buf.data) };
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(fds));
        memcpy(CMSG_DATA(c), fds, sizeof(fds));
        assert(sendmsg(sv[0], &m, MSG_NOSIGNAL) == 1);
        assert(w72_sync_file(sv[1], -1) == -1);
        close(p1[0]); close(p1[1]); close(p2[0]); close(p2[1]);
    }
    close(sv[0]); close(sv[1]);

    fails += run_child_case(1); /* cmsg_len < CMSG_LEN(0) */
    fails += run_child_case(2); /* cmsg_len > remaining ctrl bytes */
    if (fails) return 1;
    printf("PASS EC-08 (valid SCM_RIGHTS, MSG_CTRUNC, cmsg_len=0, cmsg_len=1024)\n");
    return 0;
}

#elif defined(MRE_EC09_TEST)
#include "w7_2b_upscaler.c"

static VkResult g_export_result = VK_SUCCESS;
static int g_wait_idle_calls = 0;

static VkResult VKAPI_CALL vk_ok_cmd(VkCommandBuffer b, VkCommandBufferResetFlags f) { (void)b; (void)f; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_ok_begin(VkCommandBuffer b, const VkCommandBufferBeginInfo *i) { (void)b; (void)i; return VK_SUCCESS; }
static void VKAPI_CALL vk_noop_bar(VkCommandBuffer b, VkPipelineStageFlags s, VkPipelineStageFlags d, VkDependencyFlags f,
                                   uint32_t mc, const VkMemoryBarrier *mb, uint32_t bc, const VkBufferMemoryBarrier *bb,
                                   uint32_t ic, const VkImageMemoryBarrier *ib) {
    (void)b;(void)s;(void)d;(void)f;(void)mc;(void)mb;(void)bc;(void)bb;(void)ic;(void)ib;
}
static void VKAPI_CALL vk_noop_rp(VkCommandBuffer b, const VkRenderPassBeginInfo *i, VkSubpassContents c) { (void)b;(void)i;(void)c; }
static void VKAPI_CALL vk_noop_vp(VkCommandBuffer b, uint32_t f, uint32_t c, const VkViewport *v) { (void)b;(void)f;(void)c;(void)v; }
static void VKAPI_CALL vk_noop_sc(VkCommandBuffer b, uint32_t f, uint32_t c, const VkRect2D *r) { (void)b;(void)f;(void)c;(void)r; }
static void VKAPI_CALL vk_noop_pl(VkCommandBuffer b, VkPipelineBindPoint p, VkPipeline l) { (void)b;(void)p;(void)l; }
static void VKAPI_CALL vk_noop_ds(VkCommandBuffer b, VkPipelineBindPoint p, VkPipelineLayout l, uint32_t fs, uint32_t dc,
                                  const VkDescriptorSet *s, uint32_t doc, const uint32_t *doff) {
    (void)b;(void)p;(void)l;(void)fs;(void)dc;(void)s;(void)doc;(void)doff;
}
static void VKAPI_CALL vk_noop_pc(VkCommandBuffer b, VkPipelineLayout l, VkShaderStageFlags s, uint32_t o, uint32_t sz, const void *v) {
    (void)b;(void)l;(void)s;(void)o;(void)sz;(void)v;
}
static void VKAPI_CALL vk_noop_draw(VkCommandBuffer b, uint32_t vc, uint32_t ic, uint32_t fv, uint32_t fi) { (void)b;(void)vc;(void)ic;(void)fv;(void)fi; }
static void VKAPI_CALL vk_noop_endrp(VkCommandBuffer b) { (void)b; }
static VkResult VKAPI_CALL vk_ok_end(VkCommandBuffer b) { (void)b; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_ok_acq(VkDevice d, VkSwapchainKHR s, uint64_t t, VkSemaphore sem, VkFence f, uint32_t *idx) {
    (void)d;(void)s;(void)t;(void)sem;(void)f; *idx = 0; return VK_SUCCESS;
}
static VkResult VKAPI_CALL vk_ok_rf(VkDevice d, uint32_t c, const VkFence *f) { (void)d;(void)c;(void)f; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_ok_sub(VkQueue q, uint32_t c, const VkSubmitInfo *s, VkFence f) { (void)q;(void)c;(void)s;(void)f; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_ok_pres(VkQueue q, const VkPresentInfoKHR *p) { (void)q;(void)p; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_ok_idle(VkDevice d) { (void)d; g_wait_idle_calls++; return VK_SUCCESS; }
static VkResult VKAPI_CALL vk_fake_export(VkDevice d, const VkSemaphoreGetFdInfoKHR *i, int *pfd) {
    (void)d; (void)i;
    *pfd = (g_export_result == VK_SUCCESS) ? -1 : 99;
    return g_export_result;
}
static VkResult VKAPI_CALL vk_fake_ahb_props(VkDevice d, const struct AHardwareBuffer *b, VkAndroidHardwareBufferPropertiesANDROID *p) {
    (void)d; (void)b; (void)p; return VK_ERROR_INVALID_EXTERNAL_HANDLE;
}

static void init_fake_u(aotx_w72b_upscaler_t *u) {
    memset(u, 0, sizeof(*u));
    pthread_mutex_init(&u->cfg_lock, NULL);
    u->vulkan_active = true;
    u->swapchain_valid = true;
    u->dev = (VkDevice)(uintptr_t)1;
    u->queue = (VkQueue)(uintptr_t)1;
    u->swapchain = (VkSwapchainKHR)(uintptr_t)1;
    u->sc_count = 1;
    u->depth = 2;
    u->extent = (VkExtent2D){ 16, 16 };
    u->ahb_props = vk_fake_ahb_props;
    u->export_fd = vk_fake_export;
    static VkFramebuffer fb = (VkFramebuffer)(uintptr_t)1;
    static VkSemaphore sem = (VkSemaphore)(uintptr_t)1;
    u->fbs = &fb;
    u->render_done = &sem;
    u->frames[0].idle = true;
    u->frames[0].ahb_id = 77;
    u->frames[0].src_w = 16;
    u->frames[0].src_h = 16;
    u->frames[0].release = (VkSemaphore)(uintptr_t)2;
    u->frames[1] = u->frames[0];
    u->vk.AcquireNextImageKHR = vk_ok_acq;
    u->vk.ResetCommandBuffer = vk_ok_cmd;
    u->vk.BeginCommandBuffer = vk_ok_begin;
    u->vk.CmdPipelineBarrier = vk_noop_bar;
    u->vk.CmdBeginRenderPass = vk_noop_rp;
    u->vk.CmdSetViewport = vk_noop_vp;
    u->vk.CmdSetScissor = vk_noop_sc;
    u->vk.CmdBindPipeline = vk_noop_pl;
    u->vk.CmdBindDescriptorSets = vk_noop_ds;
    u->vk.CmdPushConstants = vk_noop_pc;
    u->vk.CmdDraw = vk_noop_draw;
    u->vk.CmdEndRenderPass = vk_noop_endrp;
    u->vk.EndCommandBuffer = vk_ok_end;
    u->vk.ResetFences = vk_ok_rf;
    u->vk.QueueSubmit = vk_ok_sub;
    u->vk.QueuePresentKHR = vk_ok_pres;
    u->vk.DeviceWaitIdle = vk_ok_idle;
}

int main(void) {
    aotx_w72b_upscaler_t u;
    struct AHardwareBuffer *ahb = (struct AHardwareBuffer *)(uintptr_t)0x1000;
    int rel = 0;

    /* 1. Transient export_fd failure: must return -EAGAIN, keep ahb_props, restore f->idle=true. */
    init_fake_u(&u);
    g_wait_idle_calls = 0;
    g_export_result = VK_ERROR_TOO_MANY_OBJECTS;
    int rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
    if (rc != -EAGAIN || !u.frames[0].idle || !u.ahb_props || u.reset_required || u.swapchain_valid || rel != -1 || g_wait_idle_calls != 1) {
        fprintf(stderr, "FAIL EC-09 transient: rc=%d idle=%d ahb_props=%p reset=%d sc_valid=%d rel=%d waits=%d\n",
                rc, u.frames[0].idle, (void *)u.ahb_props, u.reset_required, u.swapchain_valid, rel, g_wait_idle_calls);
        pthread_mutex_destroy(&u.cfg_lock);
        return 1;
    }
    /* Next frame recovers cleanly. */
    u.swapchain_valid = true;
    g_export_result = VK_SUCCESS;
    rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
    assert(rc == 0 && rel == -2 && u.ahb_props != NULL);
    pthread_mutex_destroy(&u.cfg_lock);

    /* 2. Missing extension -> permanent disable (-ENOTSUP, ahb_props=NULL). */
    init_fake_u(&u);
    g_export_result = VK_ERROR_EXTENSION_NOT_PRESENT;
    rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
    assert(rc == -ENOTSUP && u.ahb_props == NULL && rel == -1);
    pthread_mutex_destroy(&u.cfg_lock);

    /* 3. Device lost -> gpu_error (-EIO, reset_required=true, ahb_props=NULL). */
    init_fake_u(&u);
    g_export_result = VK_ERROR_DEVICE_LOST;
    rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
    assert(rc == -EIO && u.reset_required && u.ahb_props == NULL && rel == -1);
    pthread_mutex_destroy(&u.cfg_lock);

    printf("PASS EC-09 (transient -EAGAIN/idle/keep-AHB, recovery, ext-missing, device-lost)\n");
    return 0;
}

#elif defined(MRE_OS07_TEST)
#include <dlfcn.h>
#include "w10_va.h"
#include "w10_prefix.h"

static _Atomic int g_read_fault_mode = 0; /* 0=off, 1=short read, 2=EIO */
static _Atomic bool g_read_fault_armed = false;
static _Atomic int g_read_fault_fd = -1;

ssize_t read(int fd, void *buf, size_t count) {
    static ssize_t (*real_read)(int, void *, size_t);
    if (!real_read) real_read = dlsym(RTLD_NEXT, "read");
    if (atomic_load(&g_read_fault_armed) && fd >= 0) {
        int expected = -1;
        atomic_compare_exchange_strong(&g_read_fault_fd, &expected, fd);
        if (atomic_load(&g_read_fault_fd) == fd) {
            int mode = atomic_load(&g_read_fault_mode);
            if (mode == 2) { errno = EIO; return -1; }
            if (mode == 1) {
                /* Return at most 8 bytes once, then EOF -> simulates short read. */
                atomic_store(&g_read_fault_mode, 3);
                return real_read(fd, buf, count > 8 ? 8 : count);
            }
            if (mode == 3) return 0;
        }
    }
    return real_read(fd, buf, count);
}

static void write_file_all(const char *path, const void *data, size_t len) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    assert(fd >= 0);
    assert(write(fd, data, len) == (ssize_t)len);
    close(fd);
}

static size_t read_file_all(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, out, cap - 1);
    assert(n >= 0);
    out[n] = '\0';
    close(fd);
    return (size_t)n;
}

static void build_arm64_pe(uint8_t pe[0x400]) {
    memset(pe, 0, 0x400);
    pe[0] = 'M'; pe[1] = 'Z';
    uint32_t off = 0x80;
    memcpy(pe + 0x3C, &off, 4);
    pe[off] = 'P'; pe[off + 1] = 'E';
    uint16_t machine = 0xAA64, nsec = 1, opt_sz = 0xF0, magic = 0x020B;
    memcpy(pe + off + 4, &machine, 2);
    memcpy(pe + off + 6, &nsec, 2);
    memcpy(pe + off + 20, &opt_sz, 2);
    memcpy(pe + off + 24, &magic, 2);
}

struct reg_thread_arg { const char *dir; const char *dll; int fails; };
static void *reg_hammer(void *vp) {
    struct reg_thread_arg *a = vp;
    for (int i = 0; i < 64; ++i) {
        if (w16_set_wow64_reg_key(a->dir, "amd64", a->dll) != 0) a->fails++;
    }
    return NULL;
}

int main(void) {
    /* SG-02 */
    void *bad = w10_map("wx", 4096, PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    assert(bad == MAP_FAILED && errno == EINVAL);
    void *good = w10_map("rw", 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    assert(good != MAP_FAILED && w10_high_va(good));
    w10_release(good, 4096);

    char tmpl[] = "/tmp/aotx_mre_os07_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char reg_path[512], sha_path[512], dll_path[512], sym_path[512], dst_path[512];
    snprintf(reg_path, sizeof(reg_path), "%s/system.reg", dir);
    snprintf(sha_path, sizeof(sha_path), "%s/enabled.sha256", dir);
    snprintf(dll_path, sizeof(dll_path), "%s/box64ec.dll", dir);
    snprintf(sym_path, sizeof(sym_path), "%s/libarm64ecfex.dll", dir);
    snprintf(dst_path, sizeof(dst_path), "%s/staged.dll", dir);

    const char *orig_reg =
        "WINE REGISTRY Version 2\n"
        "[Software\\\\Microsoft\\\\Wow64\\\\amd64]\n"
        "@=\"aotx64ec.dll\"\n";
    write_file_all(reg_path, orig_reg, strlen(orig_reg));

    /* OS-07a: short read must NOT truncate system.reg. */
    atomic_store(&g_read_fault_fd, -1);
    atomic_store(&g_read_fault_mode, 1);
    atomic_store(&g_read_fault_armed, true);
    int rc = w16_set_wow64_reg_key(dir, "amd64", "box64ec.dll");
    atomic_store(&g_read_fault_armed, false);
    char after[512];
    read_file_all(reg_path, after, sizeof(after));
    if (rc >= 0 || strcmp(after, orig_reg) != 0) {
        fprintf(stderr, "FAIL OS-07 short read system.reg: rc=%d after=[%s]\n", rc, after);
        return 1;
    }

    /* OS-07b: read EIO must return -EIO and keep system.reg untouched. */
    atomic_store(&g_read_fault_fd, -1);
    atomic_store(&g_read_fault_mode, 2);
    atomic_store(&g_read_fault_armed, true);
    rc = w16_set_wow64_reg_key(dir, "amd64", "box64ec.dll");
    atomic_store(&g_read_fault_armed, false);
    read_file_all(reg_path, after, sizeof(after));
    if (rc != -EIO || strcmp(after, orig_reg) != 0) {
        fprintf(stderr, "FAIL OS-07 EIO system.reg: rc=%d after=[%s]\n", rc, after);
        return 1;
    }

    /* OS-07c: w16_cpu_lookup_sha256 must reject short read and EIO with -EIO. */
    uint8_t pe[0x400];
    build_arm64_pe(pe);
    write_file_all(dll_path, pe, sizeof(pe));
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    int ffd = openat(dfd, "box64ec.dll", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    char hex[65] = {0};
    assert(w16_sha256_fd_hex(ffd, W16_CPU_MAX_DLL_BYTES, hex) == 0);
    close(ffd);
    char manifest[512];
    int mn = snprintf(manifest, sizeof(manifest), "%s  box64ec.dll\n%s  libarm64ecfex.dll\n", hex, hex);
    write_file_all(sha_path, manifest, (size_t)mn);

    char out_hex[65] = {0};
    atomic_store(&g_read_fault_fd, -1);
    atomic_store(&g_read_fault_mode, 1);
    atomic_store(&g_read_fault_armed, true);
    rc = w16_cpu_lookup_sha256(dfd, "box64ec.dll", out_hex);
    atomic_store(&g_read_fault_armed, false);
    if (rc != -EIO) {
        fprintf(stderr, "FAIL OS-07 short read lookup_sha256: rc=%d\n", rc);
        close(dfd);
        return 1;
    }

    atomic_store(&g_read_fault_fd, -1);
    atomic_store(&g_read_fault_mode, 2);
    atomic_store(&g_read_fault_armed, true);
    rc = w16_cpu_lookup_sha256(dfd, "box64ec.dll", out_hex);
    atomic_store(&g_read_fault_armed, false);
    close(dfd);
    if (rc != -EIO) {
        fprintf(stderr, "FAIL OS-07 EIO lookup_sha256: rc=%d\n", rc);
        return 1;
    }

    /* OS-07d: concurrent w16_set_wow64_reg_key must use unique temp files and never fail/corrupt. */
    struct reg_thread_arg args[4] = {
        { dir, "aotx64ec.dll", 0 }, { dir, "box64ec.dll", 0 },
        { dir, "libarm64ecfex.dll", 0 }, { dir, "aotx64ec.dll", 0 },
    };
    pthread_t th[4];
    for (int i = 0; i < 4; ++i) assert(pthread_create(&th[i], NULL, reg_hammer, &args[i]) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);
    int total_fails = args[0].fails + args[1].fails + args[2].fails + args[3].fails;
    if (total_fails != 0) {
        fprintf(stderr, "FAIL OS-07 concurrent reg updates: %d failures\n", total_fails);
        return 1;
    }
    struct stat st_fixed;
    char fixed_tmp[512];
    snprintf(fixed_tmp, sizeof(fixed_tmp), "%s/.w16-sysreg-tmp", dir);
    assert(lstat(fixed_tmp, &st_fixed) != 0 && errno == ENOENT);
    read_file_all(reg_path, after, sizeof(after));
    assert(strstr(after, "[Software\\\\Microsoft\\\\Wow64\\\\amd64]") != NULL);

    /* OS-06: symlink rejection + verified atomic copy. */
    assert(symlink(dll_path, sym_path) == 0);
    char rpath[512], rsha[65], rerr[96];
    assert(w16_cpu_validate_module(dir, "libarm64ecfex.dll", rpath, sizeof(rpath), rsha, rerr, sizeof(rerr)) == -ELOOP);
#ifdef MRE_TEST_OS06_COPY
    assert(w16_cpu_copy_verified_atomic(dir, "libarm64ecfex.dll", hex, dst_path, W16_CPU_MAX_DLL_BYTES) == -ELOOP);
    char bad_hex[65];
    memset(bad_hex, '0', 64); bad_hex[64] = '\0';
    assert(w16_cpu_copy_verified_atomic(dir, "box64ec.dll", bad_hex, dst_path, W16_CPU_MAX_DLL_BYTES) == -EINVAL);
    assert(w16_cpu_copy_verified_atomic(dir, "box64ec.dll", hex, dst_path, W16_CPU_MAX_DLL_BYTES) == 0);
    int cfd = open(dst_path, O_RDONLY | O_NOFOLLOW);
    assert(cfd >= 0);
    char csha[65] = {0};
    assert(w16_sha256_fd_hex(cfd, W16_CPU_MAX_DLL_BYTES, csha) == 0 && strcmp(csha, hex) == 0);
    close(cfd);
    unlink(dst_path);
#endif
    unlink(sym_path); unlink(dll_path); unlink(sha_path); unlink(reg_path); rmdir(dir);
    printf("PASS OS-06/OS-07/SG-02 (W^X split, short-read/EIO, unique tmp, concurrent reg, O_NOFOLLOW)\n");
    return 0;
}

#else /* Surface bridge host test: EC-01, EC-02, EC-10, SG-04 */
#include <dlfcn.h>
#include "w7_2a_launcher_jni.h"
#include "w7_2a_ahb_sync.h"

typedef struct AImageReader AImageReader;
typedef struct AImage AImage;

extern int32_t AImageReader_newWithUsage(int32_t, int32_t, int32_t, uint64_t, int32_t, AImageReader **);
extern void AImageReader_delete(AImageReader *);
extern int32_t AImageReader_acquireNextImage(AImageReader *, AImage **);
extern void AImage_delete(AImage *);
extern int aotx_sb_connect_media(void);
extern void aotx_host_bridge_disconnect(void);
extern int aotx_sb_publish_gdi_frame(const void *, int, int, int, int);
extern int aotx_sb_read_input_mailbox(aotx_input_shm_mailbox_t *);

typedef struct mock_media_state {
    int32_t last_max_images;
    int sync_del_calls;
    int async_del_calls;
    int last_async_fd;
    int reader_del_calls;
    uint64_t reader_del_ts_ns;
    const AImage *last_sync_img;
    const AImage *last_async_img;
    void (*async_hook)(const AImage *, int);
} mock_media_state_t;

static void (*g_mock_reset)(void);
static void (*g_mock_set_hook)(void (*)(const AImage *, int));
static void (*g_mock_snap)(mock_media_state_t *);

static struct {
    pthread_mutex_t lock;
    int listen_fd;
    pthread_t th;
    _Atomic bool stop;
    int next_fence_fd;
    _Atomic int ack_delay_ms;
    _Atomic bool frame_received;
    _Atomic uint64_t frame_recv_ns;
    int shm_fd;
    size_t shm_sz;
    uint32_t slot_bytes;
} g_srv = { .lock = PTHREAD_MUTEX_INITIALIZER, .listen_fd = -1, .next_fence_fd = -1, .shm_fd = -1 };

static void srv_set_fence(int fd) {
    pthread_mutex_lock(&g_srv.lock);
    if (g_srv.next_fence_fd >= 0) close(g_srv.next_fence_fd);
    g_srv.next_fence_fd = fd;
    pthread_mutex_unlock(&g_srv.lock);
}

static bool srv_io_all(int fd, void *buf, size_t len, bool is_send) {
    uint8_t *p = buf;
    for (size_t off = 0; off < len;) {
        ssize_t n = is_send ? send(fd, p + off, len - off, MSG_NOSIGNAL) : recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static void *srv_main(void *arg) {
    (void)arg;
    while (!atomic_load(&g_srv.stop)) {
        int cfd = accept(g_srv.listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        aotx_surf_hello_t hello = { AOTX_SURF_MAGIC, AOTX_SURF_PROTO_VER, (uint32_t)g_srv.shm_sz, g_srv.slot_bytes };
        union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } cb = {0};
        struct iovec iov = { &hello, sizeof(hello) };
        struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb.data, .msg_controllen = sizeof(cb.data) };
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &g_srv.shm_fd, sizeof(int));
        if (sendmsg(cfd, &mh, MSG_NOSIGNAL) != (ssize_t)sizeof(hello)) { close(cfd); continue; }

        while (!atomic_load(&g_srv.stop)) {
            aotx_surf_frame_msg_t fm;
            if (!srv_io_all(cfd, &fm, sizeof(fm), false)) break;
            if (fm.flags & W72_FRAME_AHB) {
                char dummy = 0;
                if (!srv_io_all(cfd, &dummy, 1, false)) break;
            }
            atomic_store(&g_srv.frame_recv_ns, mre_now_ns());
            atomic_store(&g_srv.frame_received, true);
            int delay = atomic_load(&g_srv.ack_delay_ms);
            if (delay > 0) usleep((useconds_t)delay * 1000u);

            aotx_surf_ack_msg_t ack = { AOTX_SURF_MAGIC, fm.seq, 0, 0, 0, (fm.flags & W72_FRAME_AHB) ? W72_ACK_RELEASE : 0u };
            if (!srv_io_all(cfd, &ack, sizeof(ack), true)) break;
            if (fm.flags & W72_FRAME_AHB) {
                pthread_mutex_lock(&g_srv.lock);
                int rfd = g_srv.next_fence_fd;
                g_srv.next_fence_fd = -1;
                pthread_mutex_unlock(&g_srv.lock);
                if (rfd < 0) {
                    int tp[2];
                    if (pipe(tp) == 0) { close(tp[1]); rfd = tp[0]; }
                }
                if (rfd >= 0) {
                    (void)w72_sync_file(cfd, rfd);
                    close(rfd);
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static void srv_start(const char *sock_name) {
    g_srv.slot_bytes = 64u * 64u * 4u;
    g_srv.shm_sz = AOTX_SURF_HDR_BYTES + (size_t)AOTX_SURF_SLOTS * g_srv.slot_bytes;
    g_srv.shm_fd = memfd_create("mre_sb_shm", MFD_CLOEXEC);
    assert(g_srv.shm_fd >= 0 && ftruncate(g_srv.shm_fd, (off_t)g_srv.shm_sz) == 0);
    aotx_surface_channels_t *ch = mmap(NULL, g_srv.shm_sz, PROT_READ | PROT_WRITE, MAP_SHARED, g_srv.shm_fd, 0);
    assert(ch != MAP_FAILED);
    aotx_input_shm_mailbox_t mb_init = {0};
    mb_init.magic = AOTX_INPUT_SHM_MAGIC;
    uint32_t words[sizeof(mb_init) / 4];
    memcpy(words, &mb_init, sizeof(mb_init));
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
        atomic_store(&ch->input.words[i], words[i]);
    atomic_store(&ch->input.seq, 2u);
    munmap(ch, g_srv.shm_sz);

    g_srv.listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(g_srv.listen_fd >= 0);
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    size_t n = strlen(sock_name);
    memcpy(addr.sun_path + 1, sock_name, n);
    socklen_t slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + n);
    assert(bind(g_srv.listen_fd, (struct sockaddr *)&addr, slen) == 0);
    assert(listen(g_srv.listen_fd, 4) == 0);
    atomic_store(&g_srv.stop, false);
    assert(pthread_create(&g_srv.th, NULL, srv_main, NULL) == 0);
}

static void srv_stop(void) {
    atomic_store(&g_srv.stop, true);
    shutdown(g_srv.listen_fd, SHUT_RDWR);
    pthread_join(g_srv.th, NULL);
    close(g_srv.listen_fd);
    close(g_srv.shm_fd);
    if (g_srv.next_fence_fd >= 0) close(g_srv.next_fence_fd);
}

static _Atomic bool g_async_hook_mailbox_ok = false;
static void on_async_del_hook(const AImage *im, int fd) {
    (void)im; (void)fd;
    aotx_input_shm_mailbox_t mb;
    int rc = aotx_sb_read_input_mailbox(&mb);
    atomic_store(&g_async_hook_mailbox_ok, rc == 0 || rc == -ENOENT);
}

struct fence_sig_arg { int wfd; uint64_t sig_ts_ns; };
static void *signal_fence_delayed(void *vp) {
    struct fence_sig_arg *a = vp;
    usleep(45000);
    a->sig_ts_ns = mre_now_ns();
    close(a->wfd);
    return NULL;
}

static void *gdi_publish_thread(void *vp) {
    (void)vp;
    static uint8_t px[16 * 16 * 4];
    memset(px, 0x7f, sizeof(px));
    (void)aotx_sb_publish_gdi_frame(px, 16, 16, 16 * 4, 1);
    return NULL;
}

int main(void) {
    void *mlib = dlopen("libmediandk.so", RTLD_NOW | RTLD_GLOBAL);
    assert(mlib != NULL);
    g_mock_reset = dlsym(mlib, "mock_media_reset");
    g_mock_set_hook = dlsym(mlib, "mock_media_set_async_hook");
    g_mock_snap = dlsym(mlib, "mock_media_snapshot");
    assert(g_mock_reset && g_mock_set_hook && g_mock_snap);

    char sname[64];
    snprintf(sname, sizeof(sname), "aotx_mre_sb_%ld", (long)getpid());
    setenv("AOTX_SURFACE_SOCK", sname, 1);
    setenv("AOTX_AHB", "1", 1);
    srv_start(sname);

    /* EC-10: clamp maxImages <= 16. */
    g_mock_reset();
    AImageReader *r1 = NULL, *r2 = NULL;
    assert(AImageReader_newWithUsage(16, 16, 1, 0, 32, &r1) == 0 && r1 != NULL);
    mock_media_state_t ms;
    g_mock_snap(&ms);
    if (ms.last_max_images != 16) {
        fprintf(stderr, "FAIL EC-10: maxImages=%d expected=16\n", ms.last_max_images);
        srv_stop();
        return 1;
    }

    /* EC-01: disconnect must close detached pending sync_file fds and clear slots so AImage_delete falls back to sync. */
    assert(aotx_sb_connect_media() == 0);
    int ep[2];
    assert(pipe(ep) == 0);
    close(ep[1]);
    srv_set_fence(ep[0]);
    AImage *im1 = NULL;
    assert(AImageReader_acquireNextImage(r1, &im1) == 0 && im1 != NULL);
    aotx_host_bridge_disconnect();
    g_mock_reset();
    AImage_delete(im1);
    g_mock_snap(&ms);
    if (ms.sync_del_calls != 1 || ms.async_del_calls != 0) {
        fprintf(stderr, "FAIL EC-01: after disconnect sync=%d async=%d (expected sync=1 async=0)\n",
                ms.sync_del_calls, ms.async_del_calls);
        srv_stop();
        return 1;
    }

    /* EC-02: AImageReader_delete(r1) waits for r1's pending fence fd and clears it; r2 stays intact. */
    assert(aotx_sb_connect_media() == 0);
    assert(AImageReader_newWithUsage(16, 16, 1, 0, 4, &r2) == 0 && r2 != NULL);
    int fp[2], fp2[2];
    assert(pipe(fp) == 0 && pipe(fp2) == 0);
    srv_set_fence(fp[0]);
    AImage *im_r1 = NULL, *im_r2 = NULL;
    assert(AImageReader_acquireNextImage(r1, &im_r1) == 0 && im_r1 != NULL);
    close(fp2[1]);
    srv_set_fence(fp2[0]);
    assert(AImageReader_acquireNextImage(r2, &im_r2) == 0 && im_r2 != NULL);

    g_mock_reset();
    struct fence_sig_arg fsa = { .wfd = fp[1], .sig_ts_ns = 0 };
    pthread_t sig_th;
    assert(pthread_create(&sig_th, NULL, signal_fence_delayed, &fsa) == 0);
    AImageReader_delete(r1);
    pthread_join(sig_th, NULL);
    g_mock_snap(&ms);
    if (ms.reader_del_calls != 1 || fsa.sig_ts_ns == 0 || ms.reader_del_ts_ns < fsa.sig_ts_ns) {
        fprintf(stderr, "FAIL EC-02: reader_del ran before fence signal (del=%llu sig=%llu)\n",
                (unsigned long long)ms.reader_del_ts_ns, (unsigned long long)fsa.sig_ts_ns);
        srv_stop();
        return 1;
    }
    /* Deleting im_r1 afterwards must use sync fn_image_delete (slot cleared). */
    AImage_delete(im_r1);
    g_mock_snap(&ms);
    assert(ms.sync_del_calls == 1 && ms.async_del_calls == 0);

    /* r2's image must still take async path and invoke hook outside g_sb_lock. */
    g_mock_set_hook(on_async_del_hook);
    atomic_store(&g_async_hook_mailbox_ok, false);
    AImage_delete(im_r2);
    g_mock_snap(&ms);
    assert(ms.async_del_calls == 1 && atomic_load(&g_async_hook_mailbox_ok));
    AImageReader_delete(r2);

    /* SG-04: aotx_sb_read_input_mailbox must not stall on blocking frame ACK.
     * Run before EC-10 SHM fallback sets vulkan_active_ts (which throttles GDI for 500ms). */
    atomic_store(&g_srv.frame_received, false);
    atomic_store(&g_srv.ack_delay_ms, 250);
    pthread_t gdi_th;
    assert(pthread_create(&gdi_th, NULL, gdi_publish_thread, NULL) == 0);
    uint64_t wait_start = mre_now_ns();
    while (!atomic_load(&g_srv.frame_received)) {
        assert((mre_now_ns() - wait_start) < 2000000000ULL);
        usleep(1000);
    }
    usleep(20000);
    aotx_input_shm_mailbox_t mb;
    uint64_t t0 = mre_now_ns();
    int mrc = aotx_sb_read_input_mailbox(&mb);
    uint64_t dt_ms = (mre_now_ns() - t0) / 1000000ULL;
    pthread_join(gdi_th, NULL);
    atomic_store(&g_srv.ack_delay_ms, 0);
    if (mrc != 0 || dt_ms >= 50) {
        fprintf(stderr, "FAIL SG-04: mailbox stalled during frame ACK (rc=%d dt_ms=%llu)\n",
                mrc, (unsigned long long)dt_ms);
        aotx_host_bridge_disconnect();
        srv_stop();
        return 1;
    }

    /* EC-10 saturation: fill all 16 pending slots, 17th falls back cleanly to SHM. */
    AImageReader *r3 = NULL;
    assert(AImageReader_newWithUsage(16, 16, 1, 0, 16, &r3) == 0 && r3 != NULL);
    AImage *held[17];
    for (int i = 0; i < 17; ++i) {
        assert(AImageReader_acquireNextImage(r3, &held[i]) == 0 && held[i] != NULL);
    }
    g_mock_reset();
    AImage_delete(held[16]); /* fell back to SHM -> sync delete */
    g_mock_snap(&ms);
    assert(ms.sync_del_calls == 1 && ms.async_del_calls == 0);
    for (int i = 0; i < 16; ++i) AImage_delete(held[i]);
    g_mock_snap(&ms);
    assert(ms.async_del_calls == 16);
    AImageReader_delete(r3);

    aotx_host_bridge_disconnect();
    srv_stop();
    printf("PASS EC-01/EC-02/EC-10/SG-04 (mailbox_dt_ms=%llu)\n", (unsigned long long)dt_ms);
    return 0;
}
#endif
