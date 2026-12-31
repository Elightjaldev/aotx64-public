/* W7-2b Host ASan + UBSan + LSan + TSan Verification Suite (W7-2b blocks + W7-2a regressions). */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"
#include "w7_2b_audio.h"
#include "w7_2b_driver.h"
/* Exercise the Android Vulkan dispatch path with a fault-injecting table. */
#define AOTX_TEST_VK
#include "w7_2b_upscaler.c"
#include "w7_2b_input.h"
#include "w7_2b_metrics.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); return 1; } } while (0)

static int write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t off = 0; off < len;) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return -EIO; }
        off += (size_t)n;
    }
    return close(fd) == 0 ? 0 : -errno;
}
static int fd_count(void) {
    DIR *d = opendir("/proc/self/fd"); if (!d) return -1;
    int n = 0; while (readdir(d)) ++n;
    closedir(d); return n;
}
static int write_hwcap(const char *path, const char *key, const char *pe, const char *aot,
                       const char *tso, uint32_t ffp, uint64_t hw, uint64_t hw2) {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf),
        "AOTX_HWCAP_META_V1\ncache_key_version=AOTX_CACHE_KEY_V1\ncache_key_sha256=%s\n"
        "pe_sha256=%s\naot_sha256=%s\ncompiler_version=0.1.0\ntso_mode=%s\nfast_fp=%u\n"
        "pgo_sha256=none\npdata_stack_opt=0\nrequired_hwcap=0x%016" PRIx64 "\n"
        "required_hwcap2=0x%016" PRIx64 "\ntarget_page_size=16384\n", key, pe, aot, tso, ffp, hw, hw2);
    return (n > 0 && (size_t)n < sizeof(buf)) ? write_file(path, buf, (size_t)n) : -EINVAL;
}

/* ---- Block 1: AAudio SPSC Ring, Pause/Resume, Underrun, Async Disconnect/Reconnect ---- */
struct audio_ctx { aotx_w72b_audio_t *a; _Atomic bool stop; };
static void *audio_prod_fn(void *arg) {
    struct audio_ctx *c = (struct audio_ctx *)arg;
    float fbuf[128 * 2]; int16_t ibuf[128 * 2];
    for (int i = 0; i < 256; ++i) { fbuf[i] = 0.25f; ibuf[i] = 8192; }
    for (int iter = 0; iter < 400; ++iter) {
        if ((iter % 3) == 0) (void)aotx_w72b_audio_write_f32(c->a, fbuf, 128u);
        else if ((iter % 3) == 1) (void)aotx_w72b_audio_write_i16(c->a, ibuf, 128u);
        else (void)aotx_w72b_audio_write_test_tone(c->a, 128u, 0.1f);
        if ((iter & 31) == 0) usleep(200);
    }
    atomic_store_explicit(&c->stop, true, memory_order_release);
    return NULL;
}
static int fail_builder(void **b) { *b = NULL; return -1; }
static int test_audio_ring(void) {
    aotx_w72b_audio_t a; CHECK(aotx_w72b_audio_init(&a) == 0, "audio_init");
    CHECK(aotx_w72b_audio_start(&a, 48000, 2, AOTX_AUDIO_FMT_F32, true) == 0, "audio_start virtual");
    struct audio_ctx ctx = { &a, false };
    pthread_t pt; CHECK(pthread_create(&pt, NULL, audio_prod_fn, &ctx) == 0, "spawn audio prod");
    float out[256 * 2];
    while (!atomic_load_explicit(&ctx.stop, memory_order_acquire)) {
        (void)aotx_w72b_audio_pump_virtual(&a, out, 192u); usleep(150);
    }
    pthread_join(pt, NULL);
    for (int i = 0; i < 128; ++i) (void)aotx_w72b_audio_pump_virtual(&a, out, 256u);
    aotx_audio_status_t st; aotx_w72b_audio_get_status(&a, &st);
    CHECK(st.running && st.virtual_mode && st.frames_written > 10000 && st.frames_read > 10000 && st.underrun_count > 0, "audio spsc+underrun");

    CHECK(aotx_w72b_audio_pause(&a) == 0, "audio pause");
    aotx_w72b_audio_get_status(&a, &st); uint64_t ur0 = st.underrun_count;
    for (int i = 0; i < 4; ++i) {
        memset(out, 0x55, sizeof(out));
        (void)aotx_w72b_audio_pump_virtual(&a, out, 128u);
        CHECK(out[0] == 0.0f && out[255] == 0.0f, "paused outputs silence");
    }
    aotx_w72b_audio_get_status(&a, &st); CHECK(st.paused && st.underrun_count == ur0, "paused no underrun");
    CHECK(aotx_w72b_audio_simulate_disconnect(&a) != 0, "no reconnect during pause");
    aotx_w72b_audio_get_status(&a, &st); CHECK(!st.reconnect_ok_count, "pause suppresses reconnect");
    CHECK(aotx_w72b_audio_resume(&a) == 0, "audio resume");
    CHECK(aotx_w72b_audio_write_test_tone(&a, 256u, 0.25f) == 256u, "tone after resume");
    (void)aotx_w72b_audio_pump_virtual(&a, out, 128u);
    CHECK(aotx_w72b_audio_simulate_disconnect(&a) == 0, "simulate disconnect");
    for (int i = 0; i < 200; ++i) {
        aotx_w72b_audio_get_status(&a, &st);
        if (st.reconnect_ok_count >= 1u) break;
        usleep(5000);
    }
    CHECK(st.reconnect_ok_count >= 1u, "async reconnect_ok_count >= 1");
    /* Substitute only AAudio_createStreamBuilder; use the actual worker. */
    uint64_t ok = st.reconnect_ok_count;
    pthread_mutex_lock(&a.ctrl_lock); a.aa_syms[0] = (void *)fail_builder; atomic_store(&a.virtual_mode, false); pthread_mutex_unlock(&a.ctrl_lock);
    CHECK(aotx_w72b_audio_simulate_disconnect(&a) == -EIO, "builder failure");
    aotx_w72b_audio_get_status(&a, &st);
    CHECK(!st.stream_active && st.reconnect_ok_count == ok && st.reconnect_fail_count == 1, "failed reconnect status");
    aotx_w72b_audio_destroy(&a);
    CHECK(!a.worker_started && a.wake_rfd < 0 && a.wake_wfd < 0, "joined worker and closed pipe");
    return 0;
}

/* ---- Block 2 & 3: Vulkan Driver Fallback, Path Validation & Upscaler Presets ---- */
static VkResult wait_result;
static VkResult fake_wait(VkDevice d, uint32_t n, const VkFence *f, VkBool32 all, uint64_t ns) {
    (void)d; (void)n; (void)f; (void)all; (void)ns; return wait_result;
}
static VkResult fake_idle(VkDevice d) { (void)d; return VK_SUCCESS; }
static int phase, destroyed;
static VkResult fake_caps(VkPhysicalDevice d, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c) {
    (void)d; (void)s; *c = (VkSurfaceCapabilitiesKHR){.currentExtent={32,32}, .minImageCount=1, .supportedCompositeAlpha=1};
    return phase ? VK_SUCCESS : VK_ERROR_SURFACE_LOST_KHR;
}
static VkResult fake_formats(VkPhysicalDevice d, VkSurfaceKHR s, uint32_t *n, VkSurfaceFormatKHR *f) {
    (void)d; (void)s; *n = 1; if (f) f->format = VK_FORMAT_R8G8B8A8_UNORM; return VK_SUCCESS;
}
static VkResult fake_create(VkDevice d, const VkSwapchainCreateInfoKHR *i, const VkAllocationCallbacks *a, VkSwapchainKHR *sc) {
    (void)d; (void)i; (void)a; *sc = (VkSwapchainKHR)1; return phase == 1 ? VK_ERROR_OUT_OF_DATE_KHR : VK_SUCCESS;
}
static VkResult fake_images(VkDevice d, VkSwapchainKHR s, uint32_t *n, VkImage *im) {
    (void)d; (void)s; (void)im; *n = 2; return VK_SUCCESS;
}
#define FAKE_OBJECT(name, fail) \
static VkResult new_##name(VkDevice d, const Vk##name##CreateInfo *i, const VkAllocationCallbacks *a, Vk##name *h) { \
    (void)d; (void)i; (void)a; if (phase == fail) return VK_ERROR_OUT_OF_DEVICE_MEMORY; *h = (Vk##name)1; return VK_SUCCESS; }
#define FAKE_FREE(name) static void free_##name(VkDevice d, Vk##name h, const VkAllocationCallbacks *a) { \
    (void)d; (void)h; (void)a; ++destroyed; }
FAKE_OBJECT(ImageView, 2) FAKE_OBJECT(Semaphore, -1) FAKE_OBJECT(Framebuffer, 3)
FAKE_FREE(ImageView) FAKE_FREE(Semaphore) FAKE_FREE(Framebuffer) FAKE_FREE(SwapchainKHR)
static int test_vk_faults(void) {
    aotx_w72b_upscaler_t *u = aotx_w72b_upscaler_create();
    u->vk = (vk_disp_t){.WaitForFences=fake_wait, .DeviceWaitIdle=fake_idle,
        .GetPhysicalDeviceSurfaceCapabilitiesKHR=fake_caps, .GetPhysicalDeviceSurfaceFormatsKHR=fake_formats,
        .CreateSwapchainKHR=fake_create, .GetSwapchainImagesKHR=fake_images, .DestroySwapchainKHR=free_SwapchainKHR,
        .CreateImageView=new_ImageView, .CreateSemaphore=new_Semaphore, .CreateFramebuffer=new_Framebuffer,
        .DestroyImageView=free_ImageView, .DestroySemaphore=free_Semaphore, .DestroyFramebuffer=free_Framebuffer};
    u->dev = (VkDevice)1; u->render_pass = (VkRenderPass)1; u->sc_format = VK_FORMAT_R8G8B8A8_UNORM;
    for (phase = 0; phase <= 4; ++phase) {
        u->swapchain = (VkSwapchainKHR)1; destroyed = 0;
        int rc = build_swapchain(u, 32, 32);
        if (phase == 4) CHECK(!rc && u->swapchain_valid && u->sc_count == 2, "swapchain retry");
        else CHECK(rc < 0 && !u->swapchain_valid && !u->swapchain && !u->sc_count && !u->sc_views && !u->fbs &&
                   destroyed == (phase < 2 ? 1 : phase == 2 ? 2 : 4), "complete swapchain rollback");
    }
    u->vulkan_active = true; uint8_t px[4] = {0}; wait_result = VK_TIMEOUT;
    for (int i=0; i<2; ++i) CHECK(aotx_w72b_upscaler_present_rgba(u, px, 1, 1, 4) == -EAGAIN, "no GPU reuse on timeout");
    CHECK(u->fence_timeout_count == 2 && !u->frames_presented, "no frame counted");
    wait_result = VK_ERROR_DEVICE_LOST;
    CHECK(aotx_w72b_upscaler_present_rgba(u, px, 1, 1, 4) < 0 && u->reset_required, "device lost");
    destroy_swapchain_views(u); u->dev = NULL; aotx_w72b_upscaler_destroy(u); return 0;
}
struct drv_reinit_probe { int calls; bool saw_turnip, saw_system; };
static struct drv_reinit_probe g_reinit_probe;
static int fake_upscaler_bind(void *u, void *win, int32_t w, int32_t h, const char *lib) {
    (void)u; (void)win; (void)w; (void)h;
    ++g_reinit_probe.calls;
    if (lib && strcmp(lib, "libvulkan.so") != 0) { g_reinit_probe.saw_turnip = true; return -EIO; }
    g_reinit_probe.saw_system = true;
    return 0;
}
static int test_driver_and_upscaler(const char *root) {
    char fdir[512], ddir[512], okp[560], trav[560], symp[560], txtp[560];
    snprintf(fdir, sizeof(fdir), "%s/drv_files", root); snprintf(ddir, sizeof(ddir), "%s/drivers", fdir);
    CHECK(!mkdir(fdir, 0700) && !mkdir(ddir, 0700), "mkdir drivers");
    snprintf(okp, sizeof(okp), "%s/ok.so", ddir); snprintf(txtp, sizeof(txtp), "%s/notso.txt", ddir);
    snprintf(trav, sizeof(trav), "%s/../drivers/ok.so", ddir); snprintf(symp, sizeof(symp), "%s/link.so", ddir);
    CHECK(!write_file(okp, "ELF", 3) && !write_file(txtp, "TXT", 3) && !symlink(okp, symp), "driver test files");
    CHECK(aotx_w72b_driver_validate_path(fdir, okp), "valid driver path");
    CHECK(!aotx_w72b_driver_validate_path(fdir, trav) && !aotx_w72b_driver_validate_path(fdir, "/tmp/ext.so") &&
          !aotx_w72b_driver_validate_path(fdir, symp) && !aotx_w72b_driver_validate_path(fdir, txtp), "reject unsafe driver paths");

    aotx_vk_driver_info_t info;
    CHECK(aotx_w72b_driver_fallback_selftest(fdir, &info) == 0, "driver fallback selftest");
    CHECK(!info.using_turnip && info.fallback_triggered && info.fallback_reason[0] != '\0' && !strcmp(info.active_driver, "system"), "fallback fields");
    CHECK(aotx_w72b_driver_select(fdir, AOTX_VK_DRV_AUTO, NULL, &info) == 0 && !strcmp(info.active_driver, "system"), "auto system");
    aotx_vk_driver_info_t a810 = { .vendor_id = 0x5143u, .device_id = 0x44010000u, .device_name = "Adreno (TM) 810" };
    aotx_vk_driver_info_t a750 = { .vendor_id = 0x5143u, .device_id = 0x43050a01u, .device_name = "Adreno (TM) 750" };
    aotx_w72b_driver_classify_gpu(&a810); aotx_w72b_driver_classify_gpu(&a750);
    CHECK(a810.adreno_8xx_detected && !a810.turnip_compatible_gpu && !a750.adreno_8xx_detected && a750.turnip_compatible_gpu, "adreno classify");

    int32_t pw = 0, ph = 0;
    aotx_w72b_upscaler_preset_dims(AOTX_RENDER_540P, &pw, &ph); CHECK(pw == 960 && ph == 540, "540p");
    aotx_w72b_upscaler_preset_dims(AOTX_RENDER_720P, &pw, &ph); CHECK(pw == 1280 && ph == 720, "720p");
    aotx_w72b_upscaler_preset_dims(AOTX_RENDER_900P, &pw, &ph); CHECK(pw == 1600 && ph == 900, "900p");
    aotx_w72b_upscaler_preset_dims(AOTX_RENDER_1080P, &pw, &ph); CHECK(pw == 1920 && ph == 1080, "1080p");
    aotx_w72b_upscaler_t *u = aotx_w72b_upscaler_create(); CHECK(u != NULL, "upscaler create");
    CHECK(aotx_w72b_upscaler_set_config(u, AOTX_UPSCALE_SGSR1_HQ, 0.7f, AOTX_RENDER_720P) == 0, "upscaler cfg");
    aotx_upscaler_stats_t us; aotx_w72b_upscaler_get_stats(u, &us);
    CHECK(us.active_mode == AOTX_UPSCALE_SGSR1_HQ && us.render_preset == AOTX_RENDER_720P && fabsf(us.sharpness - 0.7f) < 0.01f, "upscaler stats");
    int dummy_win = 7;
    CHECK(aotx_w72b_upscaler_set_window(u, &dummy_win, 640, 480, okp) < 0 && !u->vk_lib && !u->vulkan_active, "bad turnip set_window cleanup");
    aotx_w72b_upscaler_destroy(u);
    return 0;
}

/* ---- Block 4: Input 3 Mouse Modes, Overflow/TSan Stress, XInput 0..3, Auto-Hide, SHM ---- */
struct inp_ctx { aotx_w72b_input_t *q; int tid; _Atomic bool stop; };
static void *inp_prod_fn(void *arg) {
    struct inp_ctx *c = (struct inp_ctx *)arg;
    for (int i = 0; i < 300; ++i) {
        if (c->tid == 0) (void)aotx_w72b_input_push_mouse(c->q, AOTX_MOUSE_FPS_RAW, 5.0f, -3.0f, 1, 0, true);
        else if (c->tid == 1) (void)aotx_w72b_input_push_key(c->q, 0x57, 0x11, (i & 1) == 0);
        else (void)aotx_w72b_input_push_gamepad(c->q, (uint8_t)(i & 3), true, 0x1000u, 100u, 200u, 1000, -1000, 500, -500, false);
    }
    return NULL;
}
struct snapshot_test { aotx_w72b_input_t q; aotx_input_channel_t channel; _Atomic bool done; };
static void *snapshot_writer(void *arg) {
    struct snapshot_test *t = arg;
    for (unsigned i = 1; i <= 50000; ++i) {
        t->q.last_vk = i; t->q.last_scan = ~i; t->q.pads[3].buttons = (uint16_t)i;
        aotx_w72b_input_sync_to_shm(&t->q, &t->channel, sizeof(t->channel));
    }
    atomic_store(&t->done, true); return NULL;
}
static int test_snapshot(void) {
    struct snapshot_test t = {0}; aotx_w72b_input_init(&t.q); pthread_t th;
    CHECK(!pthread_create(&th, NULL, snapshot_writer, &t), "start snapshot writer");
    unsigned reads = 0; aotx_input_shm_mailbox_t m;
    do {
        if (!aotx_input_snapshot(&t.channel, &m)) continue;
        CHECK(!(m.seq & 1) && m.last_scan == ~m.last_vk && m.pads[3].buttons == (uint16_t)m.last_vk, "torn snapshot");
        ++reads;
    } while (!atomic_load(&t.done));
    pthread_join(th, NULL); CHECK(reads && aotx_input_snapshot(&t.channel, &m) && m.last_vk == 50000, "snapshot progress");
    return 0;
}
static int test_input_subsystem(void) {
    aotx_w72b_input_t q; aotx_w72b_input_init(&q);
    aotx_input_config_t cfg = { AOTX_PRESET_EXPLORER, AOTX_MOUSE_DIRECT, 1.0f, 1.0f, 0.0f, false };
    aotx_w72b_input_set_config(&q, &cfg);
    CHECK(aotx_w72b_input_push_mouse(&q, AOTX_MOUSE_DIRECT, 320.0f, 240.0f, 1, 0, false) == 0, "direct mouse");
    aotx_input_event_t ev; CHECK(aotx_w72b_input_pop_event(&q, &ev) && ev.type == AOTX_EV_MOUSE_ABS, "pop abs");
    CHECK(aotx_w72b_input_pop_event(&q, &ev) && ev.type == AOTX_EV_MOUSE_BTN, "pop btn");

    cfg.mouse_mode = AOTX_MOUSE_TRACKPAD; aotx_w72b_input_set_config(&q, &cfg);
    CHECK(aotx_w72b_input_push_trackpad_gesture(&q, 1, false, 40.0f, 0.0f, 0) == 0, "trackpad fast");
    CHECK(aotx_w72b_input_pop_event(&q, &ev) && ev.type == AOTX_EV_MOUSE_REL && ev.x > 40.0f, "trackpad accel > 1");
    CHECK(aotx_w72b_input_push_trackpad_gesture(&q, 2, true, 0.0f, 0.0f, 0) == 0, "trackpad 2f rmb");
    CHECK(aotx_w72b_input_push_trackpad_gesture(&q, 2, false, 0.0f, 0.0f, 3) == 0, "trackpad scroll");
    bool saw_btn = false, saw_whl = false;
    while (aotx_w72b_input_pop_event(&q, &ev)) { if (ev.type == AOTX_EV_MOUSE_BTN) saw_btn = true; if (ev.type == AOTX_EV_MOUSE_WHEEL) saw_whl = true; }
    CHECK(saw_btn && saw_whl, "trackpad rmb+scroll");

    cfg = (aotx_input_config_t){ AOTX_PRESET_PC_FPS, AOTX_MOUSE_FPS_RAW, 2.0f, 2.0f, 1.5f, true };
    aotx_w72b_input_set_config(&q, &cfg);
    (void)aotx_w72b_input_push_mouse(&q, AOTX_MOUSE_FPS_RAW, 0.5f, 0.5f, 1, 0, true);
    CHECK(!aotx_w72b_input_pop_event(&q, &ev), "fps deadzone suppressed");
    CHECK(aotx_w72b_input_push_fps_aim_fire(&q, true, 10.0f, -5.0f) == 0, "fps aim+fire");
    bool saw_rel = false; saw_btn = false;
    while (aotx_w72b_input_pop_event(&q, &ev)) { if (ev.type == AOTX_EV_MOUSE_REL && fabsf(ev.x - 20.0f) < 0.1f) saw_rel = true; if (ev.type == AOTX_EV_MOUSE_BTN) saw_btn = true; }
    CHECK(saw_rel && saw_btn, "fps aim+fire emits btn+rel");
    (void)aotx_w72b_input_push_rmb_action(&q, true); (void)aotx_w72b_input_push_rmb_action(&q, false);
    aotx_input_stats_t is; aotx_w72b_input_get_stats(&q, &is); CHECK(is.rmb_latched == 1u, "rmb toggle latched");
    (void)aotx_w72b_input_push_rmb_action(&q, true); aotx_w72b_input_get_stats(&q, &is); CHECK(is.rmb_latched == 0u, "rmb toggle unlatched");
    aotx_w72b_input_push_rmb_action(&q,true); aotx_w72b_input_push_fps_aim_fire(&q,true,3,4);
    aotx_w72b_input_push_key(&q, 87, 17, true); aotx_w72b_input_release_all(&q);
    CHECK(!q.buttons_mask && !q.rmb_latched && !q.last_pressed, "release aim, toggle and keys");

    /* Overflow + drain + multi-producer TSan stress */
    for (int i = 0; i < 600; ++i) (void)aotx_w72b_input_push_key(&q, 0x41, 0x1E, true);
    aotx_w72b_input_get_stats(&q, &is); CHECK(is.dropped > 0, "overflow dropped > 0");
    while (aotx_w72b_input_pop_event(&q, &ev)) {}
    struct inp_ctx ic[3] = { {&q, 0, false}, {&q, 1, false}, {&q, 2, false} };
    pthread_t th[3]; for (int i = 0; i < 3; ++i) CHECK(pthread_create(&th[i], NULL, inp_prod_fn, &ic[i]) == 0, "inp prod");
    for (int i = 0; i < 2000; ++i) { (void)aotx_w72b_input_pop_event(&q, &ev); if ((i & 63) == 0) usleep(100); }
    for (int i = 0; i < 3; ++i) pthread_join(th[i], NULL);
    while (aotx_w72b_input_pop_event(&q, &ev)) {}

    /* XInput 0..3, physical auto-hide + override, shm mailbox */
    for (uint8_t s = 0; s < 4u; ++s)
        CHECK(aotx_w72b_input_push_gamepad(&q, s, true, (uint16_t)(0x1000u + s), 50u, 150u, 100, -100, 200, -200, s == 0) == 0, "gp slot");
    aotx_xinput_state_t gp; CHECK(aotx_w72b_input_get_gamepad(&q, 3u, &gp) == 0 && gp.connected && gp.buttons == 0x1003u, "gp slot 3");
    aotx_w72b_input_get_stats(&q, &is); CHECK(is.connected_slots_mask == 0x0Fu && is.physical_gamepad_detected && is.touch_overlay_hidden, "auto-hide");
    aotx_w72b_input_set_touch_overlay_override(&q, true);
    aotx_w72b_input_get_stats(&q, &is); CHECK(!is.touch_overlay_hidden, "override shows overlay");
    aotx_input_channel_t shm = {0}; aotx_input_shm_mailbox_t snap, *mb = &snap;
    CHECK(!aotx_w72b_input_sync_to_shm(&q, &shm, sizeof(shm)) && aotx_input_snapshot(&shm, mb), "read snapshot");
    CHECK(mb->magic == AOTX_INPUT_SHM_MAGIC && mb->seq > 0 && mb->pads[0].connected == 1u && mb->pads[3].buttons == 0x1003u, "shm mailbox");
    return 0;
}

/* ---- Block 5: Metrics Ring (1%/0.1% Lows, 64-pt Graph, TSan Stress) ---- */
struct met_ctx { aotx_w72b_metrics_t *m; _Atomic bool stop; };
static void *met_reader_fn(void *arg) {
    struct met_ctx *c = (struct met_ctx *)arg; aotx_w72b_metrics_snapshot_t s;
    for (int i = 0; i < 400 || !atomic_load_explicit(&c->stop, memory_order_acquire); ++i) {
        aotx_w72b_metrics_snapshot(c->m, &s);
        if (i >= 1500) break;
    }
    return NULL;
}
static int test_metrics_subsystem(void) {
    float samp[200];
    for (int i = 0; i < 197; ++i) samp[i] = 10.0f;
    samp[197] = 50.0f; samp[198] = 50.0f; samp[199] = 100.0f;
    aotx_w72b_metrics_snapshot_t s; aotx_w72b_metrics_compute_stats(samp, 200u, &s);
    CHECK(fabsf(s.avg_ms - 10.85f) < 0.05f && fabsf(s.p50_ms - 10.0f) < 0.01f && fabsf(s.p99_ms - 50.0f) < 0.01f, "p50/p99/avg");
    CHECK(fabsf(s.low_1pct_fps - (1000.0f / 75.0f)) < 0.2f && fabsf(s.low_01pct_fps - 10.0f) < 0.2f, "1%/0.1% lows");
    CHECK(s.low_01pct_fps <= s.low_1pct_fps && s.low_1pct_fps <= s.fps, "monotonic lows");

    aotx_w72b_metrics_t m; aotx_w72b_metrics_init(&m, NULL, NULL);
    for (int i = 1; i <= 80; ++i) aotx_w72b_metrics_push_ms(&m, (float)i);
    aotx_w72b_metrics_snapshot(&m, &s);
    CHECK(s.sample_count == 80u && s.graph_count == 64u && s.frame_ms_x10[0] == 170u && s.frame_ms_x10[63] == 800u && s.thermal_headroom < 0.0f, "64pt graph + thermal");

    struct met_ctx mc = { &m, false }; pthread_t th[3];
    for (int i = 0; i < 3; ++i) CHECK(pthread_create(&th[i], NULL, met_reader_fn, &mc) == 0, "met reader");
    for (int i = 0; i < 1000; ++i) aotx_w72b_metrics_push_ms(&m, 8.0f + (float)(i % 15));
    atomic_store_explicit(&mc.stop, true, memory_order_release);
    for (int i = 0; i < 3; ++i) pthread_join(th[i], NULL);
    aotx_w72b_metrics_destroy(&m);
    return 0;
}

/* ---- W7-2a Regressions + Integrated Bridge Checks ---- */
struct mock_pres { _Atomic uint64_t calls; _Atomic uint32_t lw, lh; };
static int mock_cb(void *win, const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t st, void *u) {
    struct mock_pres *m = (struct mock_pres *)u; if (!win || !rgba || !w || !h || st < w * 4u) return -EINVAL;
    atomic_store_explicit(&m->lw, w, memory_order_relaxed); atomic_store_explicit(&m->lh, h, memory_order_relaxed);
    atomic_fetch_add_explicit(&m->calls, 1ULL, memory_order_relaxed); return 0;
}
struct rctx { _Atomic bool stop; _Atomic uint64_t ok, tot; };
static void *reader_fn(void *arg) {
    struct rctx *r = (struct rctx *)arg; char j[8192]; float mf[8]; int32_t mi[72];
    for (int i = 0; i < 40 || !atomic_load_explicit(&r->stop, memory_order_acquire); ++i) {
        int tn = aotx_w72a_get_telemetry_json(j, sizeof(j)), mn = aotx_w72b_get_metrics_snapshot(mf, 8, mi, 72);
        atomic_fetch_add_explicit(&r->tot, 1ULL, memory_order_relaxed);
        if (tn > 0 && mn == 0 && strstr(j, "\"maps_scan_ok\":true") && strstr(j, "\"aotx_wx_count\":0") && strstr(j, "\"total_wx_count\":0"))
            atomic_fetch_add_explicit(&r->ok, 1ULL, memory_order_relaxed);
        if (i >= 1500) break;
    }
    return NULL;
}
static int test_w72a_regressions(const char *root, char *telem, size_t tcap) {
    aotx_cache_key_params_t g = { "9ac9b64d702f9ab0e5a90ccba24c0677730f387ae23c32159efddd535132e7aa", "0.1.0", "lrcpc2", "none", 0u, 0u, 16384u, 0x0000000004008003ULL, 0ULL };
    char gkey[65], cdir[512], pe[512], aot[512], hwc[512], ihwc[512], oa[512], oh[512], ok[65], err[256], psha[65], asha[65], khex[65];
    CHECK(!aotx_w72a_cache_key_v1(&g, gkey) && !strcmp(gkey, "3678c181ee986441ebdd1235064e8f34bfbaa21396b1565b259579715c502700"), "golden key");
    snprintf(cdir, sizeof(cdir), "%s/cache", root); snprintf(pe, sizeof(pe), "%s/p.exe", root);
    snprintf(aot, sizeof(aot), "%s/p.aot", root); snprintf(hwc, sizeof(hwc), "%s/p.aot.hwcap", root); snprintf(ihwc, sizeof(ihwc), "%s/inc.hwcap", root);
    CHECK(!mkdir(cdir, 0700), "mkdir cache");
    uint8_t peb[256], aotb[512]; for (size_t i = 0; i < 256; ++i) peb[i] = (uint8_t)(i * 7 + 3); for (size_t i = 0; i < 512; ++i) aotb[i] = (uint8_t)(i * 13 + 5);
    CHECK(!write_file(pe, peb, sizeof(peb)) && !write_file(aot, aotb, sizeof(aotb)), "write pe/aot");
    CHECK(!aotx_w72a_sha256_file_hex(pe, 1 << 20, psha) && !aotx_w72a_sha256_file_hex(aot, 1 << 20, asha), "sha256");
    aotx_hwcap_info_t host; aotx_hwcap_query(&host); uint64_t rhw = host.hwcap & (AOTX_HWCAP_FP | AOTX_HWCAP_ASIMD);
    aotx_cache_key_params_t kp = { psha, "0.1.0", "off", "none", 0u, 0u, 16384u, rhw, 0ULL };
    CHECK(!aotx_w72a_cache_key_v1(&kp, khex) && !write_hwcap(hwc, khex, psha, asha, "off", 0u, rhw, 0ULL), "hwcap");
    CHECK(!aotx_w72a_cache_store(cdir, aot, hwc, psha, oa, sizeof(oa), oh, sizeof(oh), ok, sizeof(ok), err, sizeof(err)), "store");
    CHECK(!aotx_w72a_cache_lookup(cdir, khex, psha, oa, sizeof(oa), oh, sizeof(oh), err, sizeof(err)), "hit");
    int tfd = open(oa, O_RDWR | O_CLOEXEC); uint8_t b = 0; CHECK(tfd >= 0 && pread(tfd, &b, 1, 64) == 1, "pread");
    b ^= 1u; CHECK(pwrite(tfd, &b, 1, 64) == 1, "pwrite"); close(tfd);
    CHECK(aotx_w72a_cache_lookup(cdir, khex, psha, oa, sizeof(oa), oh, sizeof(oh), err, sizeof(err)) < 0 && strstr(err, "aot_sha256"), "tamper");
    CHECK(!write_hwcap(ihwc, khex, psha, asha, "lrcpc2", 0u, rhw | (1ULL << 62), 0ULL) && aotx_w72a_verify_aot_sidecar(aot, ihwc, psha, NULL, err, sizeof(err)) == -EACCES, "incompat hwcap");
    CHECK(aotx_w72a_cache_clear("/tmp/../etc") == -EINVAL && !aotx_w72a_cache_clear(cdir) && aotx_w72a_cache_size_bytes(cdir) == 0, "clear");

    char fd[512], cd[512], nd[512], p[600], tchk[600];
    snprintf(fd, sizeof(fd), "%s/files", root); snprintf(cd, sizeof(cd), "%s/c2", root); snprintf(nd, sizeof(nd), "%s/nat", root);
    CHECK(!mkdir(fd, 0700) && !mkdir(cd, 0700) && !mkdir(nd, 0700), "mkdir env");
    const char *libs[] = { "libwine_bin.so", "libwine_preloader.so", "libwine_wineserver.so", "libwine_unix_ntdll.so", "libaotx64ec.so", "libaotx_hodll64.so" };
    for (size_t i = 0; i < 6; ++i) { snprintf(p, sizeof(p), "%s/%s", nd, libs[i]); CHECK(!write_file(p, "ELF", 3), "lib"); }
    CHECK(!aotx_w72a_init_env(fd, cd, nd) && !aotx_w72b_set_upscaler_config(AOTX_UPSCALE_SGSR1, 0.5f, AOTX_RENDER_720P), "init+up");
    CHECK(!aotx_w72b_configure_vulkan_driver(AOTX_VK_DRV_AUTO, NULL) && !aotx_w72b_run_driver_fallback_selftest(fd), "drv");
    CHECK(!aotx_w72b_set_input_preset(AOTX_PRESET_PC_FPS, AOTX_MOUSE_FPS_RAW, 1.5f, 1.5f, 1.0f, false), "inp cfg");
    CHECK(!aotx_w72b_send_mouse_event(AOTX_MOUSE_FPS_RAW, 8.0f, -4.0f, 1, 0, true) && !aotx_w72b_send_key_event(0x57, 0x11, true) && !aotx_w72b_send_gamepad_state(0, true, 0x1000, 0, 255, 0, 0, 0, 0, false), "inp events");

    struct mock_pres mp = {0}; aotx_w72a_set_test_present_cb(mock_cb, &mp);
    int w1 = 1, w2 = 2; uint8_t *f1 = calloc(64u * 48u, 4u), *f2 = calloc(80u * 54u, 4u); CHECK(f1 && f2, "alloc");
    CHECK(!aotx_w72a_set_surface_handle(&w1, 640, 480) && !aotx_w72a_surface_changed_handle(&w1, 640, 480), "surf");
    memset(&g_reinit_probe, 0, sizeof(g_reinit_probe));
    aotx_w72b_set_test_upscaler_bind_cb(fake_upscaler_bind);
    CHECK(!aotx_w72b_run_driver_fallback_selftest(fd), "driver window reinit selftest");
    aotx_w72b_set_test_upscaler_bind_cb(NULL);
    CHECK(g_reinit_probe.calls == 2 && g_reinit_probe.saw_turnip && g_reinit_probe.saw_system, "turnip fail -> system reinit");
    uint64_t ts = 1000000000ULL;
    for (int i = 0; i < 6; ++i) { ts += 16666667ULL; CHECK(!aotx_w72a_submit_frame_rgba(f1, 64u, 48u, 256u, ts), "f1"); }
    struct rctx rc = { false, 0, 0 }; pthread_t th[3];
    for (int i = 0; i < 3; ++i) CHECK(!pthread_create(&th[i], NULL, reader_fn, &rc), "readers");
    CHECK(!aotx_w72a_surface_changed_handle(&w1, 800, 540), "resize");
    for (int i = 0; i < 16; ++i) { ts += 8333333ULL; CHECK(!aotx_w72a_submit_frame_rgba(f2, 80u, 54u, 320u, ts), "f2"); }
    aotx_w72a_on_pause(); uint64_t c0 = atomic_load(&mp.calls); aotx_w72a_surface_destroyed();
    ts += 16666667ULL; CHECK(!aotx_w72a_submit_frame_rgba(f2, 80u, 54u, 320u, ts) && atomic_load(&mp.calls) == c0, "paused");
    aotx_w72a_on_resume(); CHECK(!aotx_w72a_set_surface_handle(&w2, 1280, 720) && atomic_load(&mp.calls) > c0, "resumed");
    atomic_store_explicit(&rc.stop, true, memory_order_release); for (int i = 0; i < 3; ++i) pthread_join(th[i], NULL);
    CHECK(atomic_load(&rc.ok) >= 120ULL && atomic_load(&rc.ok) == atomic_load(&rc.tot), "tsan readers");
    CHECK(aotx_w72a_get_telemetry_json(telem, tcap) > 0 && strstr(telem, "\"resize_buffers_ok\":true") && strstr(telem, "\"maps_scan_ok\":true") &&
          strstr(telem, "\"aotx_wx_count\":0") && strstr(telem, "\"total_wx_count\":0") && strstr(telem, "\"low_1pct_fps\":") &&
          strstr(telem, "\"thermal_headroom\":") && strstr(telem, "\"w7_2b_driver_fallback_ok\":true") &&
          strstr(telem, "\"w7_2b_driver_window_reinit_ok\":true") && strstr(telem, "\"upscaler_mode\":1"), "telem");

    aotx_w72a_on_pause(); aotx_w72a_surface_destroyed(); aotx_w72a_stop_session();
    snprintf(p, sizeof(p), "%s/games", fd); CHECK(!mkdir(p, 0700), "games");
    snprintf(p, sizeof(p), "%s/games/game.exe", fd); CHECK(!write_file(p, "MZ", 2), "game");
    CHECK(aotx_w72a_start_session("/bin/true", NULL, false,false,false,false,false,0,0) < 0, "reject external");
    char child[4096]; ssize_t len = readlink("/proc/self/exe", child, sizeof(child)-1);
    CHECK(len > 0, "host bridge executable"); child[len] = 0;
    snprintf(tchk, sizeof(tchk), "%s/libwine_bin.so", nd);
    CHECK(!unlink(tchk) && !symlink(child, tchk), "host bridge as Wine child");
    snprintf(tchk, sizeof(tchk), "%s/libwine_wineserver.so", nd); CHECK(!write_file(tchk, "#!/bin/sh\nexit 0\n", 17) && !chmod(tchk, 0700), "stub ws");
    int before = fd_count();
    CHECK(!aotx_w72a_set_surface_handle(&w1, 640, 480) && !aotx_w72a_start_session(p, NULL, false,false,false,false,false,0,0), "relaunch");
    CHECK(!aotx_w72b_ipc_selftest(), "active session input drain");
    char ipc[8192];
    CHECK(aotx_w72a_get_telemetry_json(ipc, sizeof(ipc)) > 0 && strstr(ipc, "\"w7_2b_input_drain_ok\":true") &&
          strstr(ipc, "\"w7_2b_audio_shm_pcm_ok\":true"), "child delivery");
    snprintf(telem, tcap, "%s", ipc);
    c0 = atomic_load(&mp.calls); CHECK(!aotx_w72a_submit_frame_rgba(f1, 64u, 48u, 256u, ts + 10000000ULL) && atomic_load(&mp.calls) > c0, "frame post-relaunch");
    aotx_w72a_surface_destroyed(); aotx_w72a_stop_session(); CHECK(fd_count() == before, "no leaked session fd");
    aotx_w72a_set_test_present_cb(NULL, NULL); free(f1); free(f2);
    return 0;
}

extern int aotx_host_bridge(void);
int main(void) {
    if (getenv("AOTX_SURFACE_SOCK")) return aotx_host_bridge();
    char tmpl[] = "/tmp/aotx_w72b_host_XXXXXX", *root = mkdtemp(tmpl), telem[8192] = {0};
    CHECK(root != NULL, "mkdtemp");
    int rc = test_audio_ring();
    if (!rc) rc = test_vk_faults();
    if (!rc) rc = test_snapshot();
    if (!rc) rc = test_driver_and_upscaler(root);
    if (!rc) rc = test_input_subsystem();
    if (!rc) rc = test_metrics_subsystem();
    if (!rc) rc = test_w72a_regressions(root, telem, sizeof(telem));
    char cmd[512]; snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root); int r = system(cmd); (void)r;
    if (rc != 0) return 1;
    printf("{\"w7_2b_host_test\":\"PASS\",\"w7_2b_audio_ring_ok\":true,\"w7_2b_driver_fallback_ok\":true,"
           "\"w7_2b_input_drain_ok\":true,\"w7_2b_input_shm_seqlock_ok\":true,"
           "\"w7_2b_audio_shm_pcm_ok\":true,\"w7_2b_audio_reconnect_ok\":true,"
           "\"w7_2b_upscaler_fence_guard_ok\":true,\"w7_2b_upscaler_swapchain_recovery_ok\":true,"
           "\"w7_2b_driver_window_reinit_ok\":true,"
           "\"w7_2b_input_ok\":true,\"w7_2b_metrics_ok\":true,\"w7_2a_cache_ok\":true,"
           "\"w7_2a_hwcap_sha256_mismatch_ok\":true,\"w7_2a_surface_lifecycle_ok\":true,"
           "\"relaunch_ok\":true,\"private_paths_ok\":true,\"telemetry\":%s}\n", telem);
    return 0;
}
