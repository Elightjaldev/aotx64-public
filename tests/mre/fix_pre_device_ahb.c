/* Regression MRE for FIX-PRE-DEVICE-ALL Block 1:
 *   RS-SB-01: AImageReader_delete(r) must wait for in-flight send_ahb + fence before fn_delete(r)
 *   RS-SB-02: AImage_delete(im) during in-flight send_ahb must wait and not leak slot/fd in pending[]
 *   SB-EC10:  2+ concurrent AImageReaders (each <= 16) must not saturate global pending[]
 *   SB-DISC:  sb_disconnect_io_locked() must poll unsignaled pending sync_file fds before closing
 *   EC-09:    QueuePresentKHR error/OUT_OF_DATE_KHR after export_fd must drain GPU & close release fd;
 *             export_fd returning a real fd on error must not leak it
 *
 * Build modes:
 *   -DMRE_MOCK_ANDROID -> mock libandroid.so
 *   -DMRE_MOCK_MEDIA   -> mock libmediandk.so
 *   -DMRE_EC09_TEST    -> standalone w7_2b_upscaler.c (-DAOTX_TEST_VK) test
 *   (default)          -> link with w7_2a_surface_bridge.c
 */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

__attribute__((unused)) static uint64_t ahb_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#if defined(MRE_MOCK_ANDROID)
typedef void (*pfn_send_hook_t)(int sock);
static _Atomic(pfn_send_hook_t) g_send_hook = NULL;
__attribute__((visibility("default")))
void mock_android_set_hook(pfn_send_hook_t h) { atomic_store(&g_send_hook, h); }
__attribute__((visibility("default")))
int AHardwareBuffer_sendHandleToUnixSocket(const void *buf, int sock) {
    (void)buf;
    pfn_send_hook_t h = atomic_load(&g_send_hook);
    if (h) h(sock);
    char tag = 'A';
    ssize_t n;
    do { n = send(sock, &tag, 1, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == 1 ? 0 : -1;
}

#elif defined(MRE_MOCK_MEDIA)
typedef struct AImageReader AImageReader;
typedef struct AImage AImage;
typedef struct { void *context; void (*onImageAvailable)(void *, AImageReader *); } AImageReader_ImageListener;
struct ANativeWindow;

typedef struct mock_stats {
    int reader_del_calls;
    int sync_img_del_calls;
    int async_img_del_calls;
    int last_async_fd;
    int last_max_images;
    uint64_t reader_del_ts_ns;
    uint64_t sync_img_del_ts_ns;
} mock_stats_t;

static pthread_mutex_t g_mm_mu = PTHREAD_MUTEX_INITIALIZER;
static mock_stats_t g_mm = { .last_async_fd = -1 };
static uintptr_t g_next_id = 0x10000;
static uint8_t g_dummy_px[16 * 16 * 4];
static _Atomic(AImage *) g_last_acq = NULL;

__attribute__((visibility("default")))
void mock_media_reset(void) {
    pthread_mutex_lock(&g_mm_mu);
    memset(&g_mm, 0, sizeof(g_mm));
    g_mm.last_async_fd = -1;
    pthread_mutex_unlock(&g_mm_mu);
}
__attribute__((visibility("default")))
void mock_media_snapshot(mock_stats_t *out) {
    pthread_mutex_lock(&g_mm_mu);
    *out = g_mm;
    pthread_mutex_unlock(&g_mm_mu);
}
__attribute__((visibility("default")))
AImage *mock_media_last_acq(void) { return atomic_load(&g_last_acq); }
__attribute__((visibility("default")))
int32_t AImageReader_newWithUsage(int32_t w, int32_t h, int32_t fmt, uint64_t usage, int32_t max_img, AImageReader **r) {
    (void)w; (void)h; (void)fmt; (void)usage;
    pthread_mutex_lock(&g_mm_mu);
    g_mm.last_max_images = max_img;
    *r = (AImageReader *)(g_next_id += 16);
    pthread_mutex_unlock(&g_mm_mu);
    return 0;
}
__attribute__((visibility("default")))
int32_t AImageReader_new(int32_t w, int32_t h, int32_t fmt, int32_t max_img, AImageReader **r) {
    return AImageReader_newWithUsage(w, h, fmt, 0, max_img, r);
}
__attribute__((visibility("default")))
void AImageReader_delete(AImageReader *r) {
    (void)r;
    pthread_mutex_lock(&g_mm_mu);
    g_mm.reader_del_calls++;
    g_mm.reader_del_ts_ns = ahb_now_ns();
    pthread_mutex_unlock(&g_mm_mu);
}
__attribute__((visibility("default")))
int32_t AImageReader_getWindow(AImageReader *r, struct ANativeWindow **w) { (void)r; *w = NULL; return 0; }
__attribute__((visibility("default")))
int32_t AImageReader_setImageListener(AImageReader *r, AImageReader_ImageListener *l) { (void)r; (void)l; return 0; }
__attribute__((visibility("default")))
int32_t AImageReader_acquireNextImage(AImageReader *r, AImage **im) {
    (void)r;
    pthread_mutex_lock(&g_mm_mu);
    *im = (AImage *)(g_next_id += 16);
    atomic_store(&g_last_acq, *im);
    pthread_mutex_unlock(&g_mm_mu);
    return 0;
}
__attribute__((visibility("default")))
int32_t AImageReader_acquireLatestImage(AImageReader *r, AImage **im) {
    return AImageReader_acquireNextImage(r, im);
}
__attribute__((visibility("default")))
void AImage_delete(AImage *im) {
    (void)im;
    pthread_mutex_lock(&g_mm_mu);
    g_mm.sync_img_del_calls++;
    g_mm.sync_img_del_ts_ns = ahb_now_ns();
    pthread_mutex_unlock(&g_mm_mu);
}
__attribute__((visibility("default")))
void AImage_deleteAsync(AImage *im, int fd) {
    (void)im;
    pthread_mutex_lock(&g_mm_mu);
    g_mm.async_img_del_calls++;
    g_mm.last_async_fd = fd;
    pthread_mutex_unlock(&g_mm_mu);
    if (fd >= 0) close(fd);
}
__attribute__((visibility("default")))
int32_t AImage_getHardwareBuffer(const AImage *im, void **out) { *out = (void *)im; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getWidth(const AImage *im, int32_t *o) { (void)im; *o = 16; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getHeight(const AImage *im, int32_t *o) { (void)im; *o = 16; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getPlaneData(const AImage *im, int p, uint8_t **d, int *l) {
    (void)im; (void)p; *d = g_dummy_px; *l = (int)sizeof(g_dummy_px); return 0;
}
__attribute__((visibility("default")))
int32_t AImage_getPlaneRowStride(const AImage *im, int p, int32_t *o) { (void)im; (void)p; *o = 64; return 0; }
__attribute__((visibility("default")))
int32_t AImage_getPlanePixelStride(const AImage *im, int p, int32_t *o) { (void)im; (void)p; *o = 4; return 0; }

#elif defined(MRE_EC09_TEST)
#include "w7_2b_upscaler.c"

static VkResult g_export_rc = VK_SUCCESS;
static VkResult g_present_rc = VK_SUCCESS;
static VkResult g_idle_rc = VK_SUCCESS;
static int g_export_fd = -1;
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
static VkResult VKAPI_CALL vk_fake_pres(VkQueue q, const VkPresentInfoKHR *p) { (void)q;(void)p; return g_present_rc; }
static VkResult VKAPI_CALL vk_fake_idle(VkDevice d) { (void)d; g_wait_idle_calls++; return g_idle_rc; }
static VkResult VKAPI_CALL vk_fake_export(VkDevice d, const VkSemaphoreGetFdInfoKHR *i, int *pfd) {
    (void)d; (void)i;
    *pfd = g_export_fd;
    return g_export_rc;
}
static VkResult VKAPI_CALL vk_fake_ahb_props(VkDevice d, const struct AHardwareBuffer *b, VkAndroidHardwareBufferPropertiesANDROID *p) {
    (void)d; (void)b; (void)p; return VK_ERROR_INVALID_EXTERNAL_HANDLE;
}

static void init_u(aotx_w72b_upscaler_t *u) {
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
    u->vk.QueuePresentKHR = vk_fake_pres;
    u->vk.DeviceWaitIdle = vk_fake_idle;
}

struct sig_arg { int wfd; _Atomic uint64_t sig_ns; };
static void *sig_delayed(void *vp) {
    struct sig_arg *a = vp;
    usleep(45000);
    atomic_store(&a->sig_ns, ahb_now_ns());
    close(a->wfd);
    return NULL;
}

int main(void) {
    int fails = 0;
    aotx_w72b_upscaler_t u;
    struct AHardwareBuffer *ahb = (struct AHardwareBuffer *)(uintptr_t)0x1000;

    /* (a) OUT_OF_DATE_KHR after export_fd succeeded must wait DeviceWaitIdle, close fd, set rel=-1, idle=true. */
    {
        int p[2];
        assert(pipe(p) == 0);
        int saved_r = p[0];
        init_u(&u);
        g_wait_idle_calls = 0;
        g_export_rc = VK_SUCCESS;
        g_present_rc = VK_ERROR_OUT_OF_DATE_KHR;
        g_idle_rc = VK_SUCCESS;
        g_export_fd = p[0];
        int rel = -9;
        int rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
        bool fd_closed = (fcntl(saved_r, F_GETFD) == -1);
        close(p[1]);
        if (!fd_closed) close(saved_r);
        pthread_mutex_destroy(&u.cfg_lock);
        if (rc != -EAGAIN || g_wait_idle_calls != 1 || rel != -1 || !fd_closed || !u.frames[0].idle || !u.frames[1].idle) {
            fprintf(stderr, "FAIL EC-09a (OUT_OF_DATE_KHR): rc=%d waits=%d rel=%d fd_closed=%d idle=%d/%d\n",
                    rc, g_wait_idle_calls, rel, fd_closed, u.frames[0].idle, u.frames[1].idle);
            fails++;
        }
    }

    /* (b) QueuePresentKHR hard error + DeviceWaitIdle fails -> must poll release fd until signaled before closing. */
    {
        int p[2];
        assert(pipe(p) == 0);
        int saved_r = p[0];
        struct sig_arg sa = { .wfd = p[1] };
        atomic_init(&sa.sig_ns, 0);
        pthread_t th;
        assert(pthread_create(&th, NULL, sig_delayed, &sa) == 0);
        init_u(&u);
        g_wait_idle_calls = 0;
        g_export_rc = VK_SUCCESS;
        g_present_rc = VK_ERROR_DEVICE_LOST;
        g_idle_rc = VK_ERROR_DEVICE_LOST;
        g_export_fd = p[0];
        int rel = -9;
        int rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
        uint64_t done_ns = ahb_now_ns();
        pthread_join(th, NULL);
        uint64_t sig_ns = atomic_load(&sa.sig_ns);
        bool fd_closed = (fcntl(saved_r, F_GETFD) == -1);
        if (!fd_closed) close(saved_r);
        pthread_mutex_destroy(&u.cfg_lock);
        if (rc != -EIO || g_wait_idle_calls != 1 || rel != -1 || !fd_closed || sig_ns == 0 || done_ns < sig_ns) {
            fprintf(stderr, "FAIL EC-09b (present err + idle fail): rc=%d waits=%d rel=%d fd_closed=%d waited=%d\n",
                    rc, g_wait_idle_calls, rel, fd_closed, (sig_ns != 0 && done_ns >= sig_ns));
            fails++;
        }
    }

    /* (c) Non-conforming ICD writes real fd on export_fd error -> must close it without leaking. */
    {
        int p[2];
        assert(pipe(p) == 0);
        int saved_r = p[0];
        init_u(&u);
        g_wait_idle_calls = 0;
        g_export_rc = VK_ERROR_TOO_MANY_OBJECTS;
        g_present_rc = VK_SUCCESS;
        g_idle_rc = VK_SUCCESS;
        g_export_fd = p[0];
        int rel = 0;
        int rc = present_source(&u, NULL, 16, 16, 64, NULL, ahb, 77, &rel);
        bool fd_closed = (fcntl(saved_r, F_GETFD) == -1);
        close(p[1]);
        if (!fd_closed) close(saved_r);
        pthread_mutex_destroy(&u.cfg_lock);
        if (rc != -EAGAIN || rel != -1 || !fd_closed || g_wait_idle_calls != 1 || !u.frames[0].idle) {
            fprintf(stderr, "FAIL EC-09c (export err leaked fd): rc=%d rel=%d fd_closed=%d waits=%d\n",
                    rc, rel, fd_closed, g_wait_idle_calls);
            fails++;
        }
    }

    if (fails) {
        fprintf(stderr, "fix_pre_device_ahb (EC-09): %d FAILURE(S)\n", fails);
        return 1;
    }
    printf("PASS fix_pre_device_ahb (EC-09)\n");
    return 0;
}

#else /* Surface bridge: RS-SB-01, RS-SB-02, SB-EC10, SB-DISC */
#include <dlfcn.h>
#include "w7_2a_launcher_jni.h"
#include "w7_2a_ahb_sync.h"

typedef struct AImageReader AImageReader;
typedef struct AImage AImage;

extern int aotx_sb_connect_media(void);
extern void aotx_host_bridge_disconnect(void);
extern int32_t AImageReader_newWithUsage(int32_t, int32_t, int32_t, uint64_t, int32_t, AImageReader **);
extern void AImageReader_delete(AImageReader *);
extern int32_t AImageReader_acquireNextImage(AImageReader *, AImage **);
extern void AImage_delete(AImage *);

typedef struct mock_stats {
    int reader_del_calls;
    int sync_img_del_calls;
    int async_img_del_calls;
    int last_async_fd;
    int last_max_images;
    uint64_t reader_del_ts_ns;
    uint64_t sync_img_del_ts_ns;
} mock_stats_t;

static void (*g_mm_reset)(void);
static void (*g_mm_snap)(mock_stats_t *);
static AImage *(*g_mm_last_acq)(void);
static void (*g_ma_hook)(void (*)(int));

static unsigned count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    unsigned n = 0; struct dirent *de;
    while ((de = readdir(d)) != NULL) if (de->d_name[0] != '.') n++;
    closedir(d); return n;
}

static struct {
    pthread_mutex_t lock;
    int lfd;
    pthread_t th;
    _Atomic int stop;
    int next_fence_fd;
    int shm_fd;
    size_t shm_size;
    char sname[64];
} g_srv = { .lock = PTHREAD_MUTEX_INITIALIZER, .lfd = -1, .next_fence_fd = -1, .shm_fd = -1 };

static void srv_set_fence(int fd) {
    pthread_mutex_lock(&g_srv.lock);
    if (g_srv.next_fence_fd >= 0) close(g_srv.next_fence_fd);
    g_srv.next_fence_fd = fd;
    pthread_mutex_unlock(&g_srv.lock);
}

static int send_hello_fd(int sock, const aotx_surf_hello_t *h, int fd) {
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl = {0};
    struct iovec vec = { (void *)h, sizeof(*h) };
    struct msghdr m = { .msg_iov = &vec, .msg_iovlen = 1, .msg_control = ctrl.buf, .msg_controllen = sizeof(ctrl.buf) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    ssize_t n;
    do { n = sendmsg(sock, &m, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)sizeof(*h) ? 0 : -1;
}

static void *srv_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_srv.stop)) {
        struct pollfd pfd = { g_srv.lfd, POLLIN, 0 };
        if (poll(&pfd, 1, 20) <= 0) continue;
        int cfd = accept4(g_srv.lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        aotx_surf_hello_t hello = { AOTX_SURF_MAGIC, AOTX_SURF_PROTO_VER, (uint32_t)g_srv.shm_size, 64u * 1024u };
        if (send_hello_fd(cfd, &hello, g_srv.shm_fd) != 0) { close(cfd); continue; }
        while (!atomic_load(&g_srv.stop)) {
            aotx_surf_frame_msg_t fm;
            if (recv(cfd, &fm, sizeof(fm), MSG_WAITALL) != (ssize_t)sizeof(fm)) break;
            if (fm.flags & W72_FRAME_AHB) {
                char tag = 0;
                if (recv(cfd, &tag, 1, MSG_WAITALL) != 1) break;
            }
            aotx_surf_ack_msg_t ack = { AOTX_SURF_MAGIC, fm.seq, 0, 0, 0, (fm.flags & W72_FRAME_AHB) ? W72_ACK_RELEASE : 0u };
            if (send(cfd, &ack, sizeof(ack), MSG_NOSIGNAL) != (ssize_t)sizeof(ack)) break;
            if (ack.flags & W72_ACK_RELEASE) {
                pthread_mutex_lock(&g_srv.lock);
                int rfd = g_srv.next_fence_fd;
                g_srv.next_fence_fd = -1;
                pthread_mutex_unlock(&g_srv.lock);
                if (rfd >= 0) {
                    (void)w72_sync_file(cfd, rfd);
                    close(rfd);
                } else {
                    int ep[2];
                    if (pipe(ep) == 0) {
                        close(ep[1]);
                        (void)w72_sync_file(cfd, ep[0]);
                        close(ep[0]);
                    }
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static void srv_start(void) {
    snprintf(g_srv.sname, sizeof(g_srv.sname), "aotx_fix_ahb_%ld", (long)getpid());
    g_srv.shm_size = AOTX_SURF_HDR_BYTES + AOTX_SURF_SLOTS * 64u * 1024u;
    g_srv.shm_fd = memfd_create("fix_ahb", MFD_CLOEXEC);
    assert(g_srv.shm_fd >= 0 && ftruncate(g_srv.shm_fd, (off_t)g_srv.shm_size) == 0);
    g_srv.lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(g_srv.lfd >= 0);
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    size_t n = strlen(g_srv.sname);
    memcpy(addr.sun_path + 1, g_srv.sname, n);
    assert(bind(g_srv.lfd, (struct sockaddr *)&addr, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1u + n)) == 0);
    assert(listen(g_srv.lfd, 8) == 0);
    setenv("AOTX_SURFACE_SOCK", g_srv.sname, 1);
    setenv("AOTX_AHB", "1", 1);
    atomic_store(&g_srv.stop, 0);
    assert(pthread_create(&g_srv.th, NULL, srv_thread, NULL) == 0);
}

static void srv_stop(void) {
    atomic_store(&g_srv.stop, 1);
    pthread_join(g_srv.th, NULL);
    close(g_srv.lfd);
    close(g_srv.shm_fd);
    pthread_mutex_lock(&g_srv.lock);
    if (g_srv.next_fence_fd >= 0) { close(g_srv.next_fence_fd); g_srv.next_fence_fd = -1; }
    pthread_mutex_unlock(&g_srv.lock);
}

static _Atomic int g_in_send = 0;
static _Atomic int g_allow_exit = 0;
static _Atomic uint64_t g_send_exit_ns = 0;
static _Atomic uint64_t g_fence_sig_ns = 0;

static void pause_send_hook(int sock) {
    (void)sock;
    atomic_store(&g_in_send, 1);
    while (!atomic_load(&g_allow_exit)) usleep(1000);
    atomic_store(&g_send_exit_ns, ahb_now_ns());
}

struct unblk_arg { int delay_ms; int fence_wfd; };
static void *unblock_thread(void *vp) {
    struct unblk_arg *a = vp;
    usleep((useconds_t)a->delay_ms * 1000u);
    atomic_store(&g_allow_exit, 1);
    if (a->fence_wfd >= 0) {
        usleep(35000);
        atomic_store(&g_fence_sig_ns, ahb_now_ns());
        close(a->fence_wfd);
    }
    return NULL;
}

static void *acq_thread(void *vp) {
    AImageReader *r = ((void **)vp)[0];
    AImage **out = ((void **)vp)[1];
    assert(AImageReader_acquireNextImage(r, out) == 0);
    return NULL;
}

int main(void) {
    int fails = 0;
    void *alib = dlopen("libandroid.so", RTLD_NOW | RTLD_GLOBAL);
    void *mlib = dlopen("libmediandk.so", RTLD_NOW | RTLD_GLOBAL);
    assert(alib && mlib);
    g_ma_hook = dlsym(alib, "mock_android_set_hook");
    g_mm_reset = dlsym(mlib, "mock_media_reset");
    g_mm_snap = dlsym(mlib, "mock_media_snapshot");
    g_mm_last_acq = dlsym(mlib, "mock_media_last_acq");
    assert(g_ma_hook && g_mm_reset && g_mm_snap && g_mm_last_acq);

    srv_start();
    assert(aotx_sb_connect_media() == 0);

    /* 1. RS-SB-01: AImageReader_delete(r) waits for in-flight send_ahb AND fence before fn_delete(r). */
    {
        unsigned fds0 = count_fds();
        g_mm_reset();
        AImageReader *r = NULL;
        assert(AImageReader_newWithUsage(16, 16, 1, 0, 4, &r) == 0 && r);
        int fp[2];
        assert(pipe(fp) == 0);
        srv_set_fence(fp[0]);
        atomic_store(&g_in_send, 0);
        atomic_store(&g_allow_exit, 0);
        atomic_store(&g_send_exit_ns, 0);
        atomic_store(&g_fence_sig_ns, 0);
        g_ma_hook(pause_send_hook);

        AImage *im = NULL;
        void *pair[2] = { r, &im };
        pthread_t th, ub;
        assert(pthread_create(&th, NULL, acq_thread, pair) == 0);
        while (!atomic_load(&g_in_send)) usleep(1000);
        struct unblk_arg ua = { .delay_ms = 50, .fence_wfd = fp[1] };
        assert(pthread_create(&ub, NULL, unblock_thread, &ua) == 0);
        AImageReader_delete(r);
        pthread_join(ub, NULL);
        pthread_join(th, NULL);
        g_ma_hook(NULL);
        mock_stats_t st;
        g_mm_snap(&st);
        if (im) AImage_delete(im);
        uint64_t se = atomic_load(&g_send_exit_ns), fs = atomic_load(&g_fence_sig_ns);
        unsigned fds1 = count_fds();
        if (st.reader_del_calls != 1 || se == 0 || fs == 0 || st.reader_del_ts_ns < se || st.reader_del_ts_ns < fs || fds0 != fds1) {
            fprintf(stderr, "FAIL RS-SB-01: del_calls=%d del_after_send=%d del_after_fence=%d fds=%u->%u\n",
                    st.reader_del_calls, (se && st.reader_del_ts_ns >= se), (fs && st.reader_del_ts_ns >= fs), fds0, fds1);
            fails++;
        }
    }

    /* 2. RS-SB-02: AImage_delete(im) during in-flight send_ahb waits, does not insert im into pending[], zero fd/slot leak. */
    {
        unsigned fds0 = count_fds();
        g_mm_reset();
        AImageReader *r = NULL;
        assert(AImageReader_newWithUsage(16, 16, 1, 0, 16, &r) == 0 && r);
        int fp[2];
        assert(pipe(fp) == 0);
        srv_set_fence(fp[0]);
        atomic_store(&g_in_send, 0);
        atomic_store(&g_allow_exit, 0);
        atomic_store(&g_send_exit_ns, 0);
        atomic_store(&g_fence_sig_ns, 0);
        g_ma_hook(pause_send_hook);

        AImage *im = NULL;
        void *pair[2] = { r, &im };
        pthread_t th, ub;
        assert(pthread_create(&th, NULL, acq_thread, pair) == 0);
        while (!atomic_load(&g_in_send)) usleep(1000);
        AImage *inflight_im = g_mm_last_acq();
        assert(inflight_im != NULL);
        struct unblk_arg ua = { .delay_ms = 50, .fence_wfd = fp[1] };
        assert(pthread_create(&ub, NULL, unblock_thread, &ua) == 0);
        AImage_delete(inflight_im);
        pthread_join(ub, NULL);
        pthread_join(th, NULL);
        g_ma_hook(NULL);
        mock_stats_t st;
        g_mm_snap(&st);
        uint64_t se = atomic_load(&g_send_exit_ns), fs = atomic_load(&g_fence_sig_ns);
        bool waited_ok = (st.sync_img_del_calls == 1 && st.async_img_del_calls == 0 &&
                          se != 0 && fs != 0 && st.sync_img_del_ts_ns >= se && st.sync_img_del_ts_ns >= fs);

        /* Fill 16 fresh images on the same reader: all 16 must take async path (0 leaked slots). */
        g_mm_reset();
        AImage *imgs[16] = {0};
        for (int i = 0; i < 16; ++i) assert(AImageReader_acquireNextImage(r, &imgs[i]) == 0 && imgs[i]);
        for (int i = 0; i < 16; ++i) AImage_delete(imgs[i]);
        g_mm_snap(&st);
        AImageReader_delete(r);
        unsigned fds1 = count_fds();
        if (!waited_ok || st.async_img_del_calls != 16 || st.sync_img_del_calls != 0 || fds0 != fds1) {
            fprintf(stderr, "FAIL RS-SB-02: waited_ok=%d async16=%d sync16=%d fds=%u->%u\n",
                    waited_ok, st.async_img_del_calls, st.sync_img_del_calls, fds0, fds1);
            fails++;
        }
    }

    /* 3. SB-EC10: Two concurrent readers (16 images each = 32 total) must all use AHB; 17th on r1 falls back to SHM. */
    {
        unsigned fds0 = count_fds();
        AImageReader *r1 = NULL, *r2 = NULL;
        assert(AImageReader_newWithUsage(16, 16, 1, 0, 32, &r1) == 0 && r1);
        mock_stats_t st;
        g_mm_snap(&st);
        assert(st.last_max_images == 16);
        assert(AImageReader_newWithUsage(16, 16, 1, 0, 16, &r2) == 0 && r2);
        AImage *h1[17] = {0}, *h2[16] = {0};
        for (int i = 0; i < 16; ++i) assert(AImageReader_acquireNextImage(r1, &h1[i]) == 0 && h1[i]);
        for (int i = 0; i < 16; ++i) assert(AImageReader_acquireNextImage(r2, &h2[i]) == 0 && h2[i]);
        assert(AImageReader_acquireNextImage(r1, &h1[16]) == 0 && h1[16]); /* 17th on r1 -> SHM */
        g_mm_reset();
        for (int i = 0; i < 17; ++i) AImage_delete(h1[i]);
        for (int i = 0; i < 16; ++i) AImage_delete(h2[i]);
        g_mm_snap(&st);
        AImageReader_delete(r1);
        AImageReader_delete(r2);
        unsigned fds1 = count_fds();
        if (st.async_img_del_calls != 32 || st.sync_img_del_calls != 1 || fds0 != fds1) {
            fprintf(stderr, "FAIL SB-EC10: async=%d (want 32) sync=%d (want 1) fds=%u->%u\n",
                    st.async_img_del_calls, st.sync_img_del_calls, fds0, fds1);
            fails++;
        }
    }

    /* 4. SB-DISC: sb_disconnect_io_locked must wait for unsignaled pending sync_file fence before closing. */
    {
        unsigned fds0 = count_fds();
        AImageReader *r = NULL;
        assert(AImageReader_newWithUsage(16, 16, 1, 0, 4, &r) == 0 && r);
        int fp[2];
        assert(pipe(fp) == 0);
        srv_set_fence(fp[0]);
        AImage *im = NULL;
        assert(AImageReader_acquireNextImage(r, &im) == 0 && im);
        atomic_store(&g_fence_sig_ns, 0);
        struct unblk_arg ua = { .delay_ms = 20, .fence_wfd = fp[1] };
        pthread_t ub;
        assert(pthread_create(&ub, NULL, unblock_thread, &ua) == 0);
        aotx_host_bridge_disconnect();
        uint64_t disc_done_ns = ahb_now_ns();
        pthread_join(ub, NULL);
        uint64_t fs = atomic_load(&g_fence_sig_ns);
        AImage_delete(im);
        AImageReader_delete(r);
        assert(aotx_sb_connect_media() == 0);
        unsigned fds1 = count_fds();
        if (fs == 0 || disc_done_ns < fs || fds0 != fds1) {
            fprintf(stderr, "FAIL SB-DISC: waited=%d disc_delta_ms=%lld fds=%u->%u\n",
                    (fs != 0 && disc_done_ns >= fs),
                    fs ? (long long)((int64_t)(disc_done_ns - fs) / 1000000LL) : -999LL,
                    fds0, fds1);
            fails++;
        }
    }

    aotx_host_bridge_disconnect();
    srv_stop();
    if (fails) {
        fprintf(stderr, "fix_pre_device_ahb (SB): %d FAILURE(S)\n", fails);
        return 1;
    }
    printf("PASS fix_pre_device_ahb (RS-SB-01, RS-SB-02, SB-EC10, SB-DISC)\n");
    return 0;
}
#endif
