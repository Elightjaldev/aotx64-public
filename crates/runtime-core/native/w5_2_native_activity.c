/* NativeActivity owns the window reference. The render thread is its only
 * borrower, and is always joined before the framework can destroy the window. */
#define _POSIX_C_SOURCE 200809L
#include "w5_2_wsi.h"
#include <android/log.h>
#include <android/native_activity.h>
#include <android/native_window.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>

#define TAG "AOTX_W5_2A"
#define BOOL(x) ((x) ? "true" : "false")

typedef struct {
    ANativeActivity *activity;
    void *lib;
    void (*acquire)(ANativeWindow *);
    void (*release)(ANativeWindow *);
    int32_t (*width)(ANativeWindow *);
    int32_t (*height)(ANativeWindow *);
    aotx_hwnd_table_t windows;
    uint64_t hwnd;
    pthread_t worker;
    atomic_bool stop, resized;
    bool started, joined;
} app_t;

static bool load_window(app_t *app) {
    const char *names[] = {"libnativewindow.so", "libandroid.so"};
    for (unsigned i = 0; i < 2; ++i) {
        app->lib = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        if (!app->lib) continue;
        app->acquire = dlsym(app->lib, "ANativeWindow_acquire");
        app->release = dlsym(app->lib, "ANativeWindow_release");
        app->width = dlsym(app->lib, "ANativeWindow_getWidth");
        app->height = dlsym(app->lib, "ANativeWindow_getHeight");
        if (app->acquire && app->release && app->width && app->height) return true;
        dlclose(app->lib);
        app->lib = NULL;
    }
    return false;
}

static VkExtent2D dimensions(app_t *app, ANativeWindow *window) {
    int32_t width = app->width(window), height = app->height(window);
    return (VkExtent2D){width > 0 ? (uint32_t)width : 0, height > 0 ? (uint32_t)height : 0};
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1000000.0;
}

static void *render(void *opaque) {
    app_t *app = opaque;
    ANativeWindow *window = aotx_hwnd_lookup(&app->windows, app->hwnd);
    aotx_frames_t frames = {0};
    aotx_stats_t stats = {0};
    aotx_wsi_t w = {0};
    aotx_icd_t vk = {0};
    uint32_t forced_at = 0;
    VkResult r = window && aotx_icd_open(&vk, AOTX_ICD_SYSTEM, NULL, false, true)
                     ? VK_SUCCESS : VK_ERROR_INITIALIZATION_FAILED;
    double start = now_ms();
    while (r == VK_SUCCESS && frames.measured_frames < AOTX_MEASURED && !atomic_load(&app->stop)) {
        if (now_ms() - start > 20000.0) {
            r = VK_TIMEOUT;
            break;
        }
        /* Measure the CPU wall interval for a successful present, including
         * fence/acquire waits. No synthetic sleeps or failed frames in samples. */
        double begin = now_ms();
        bool resized = atomic_exchange(&app->resized, false);
        VkExtent2D size = dimensions(app, window);
        bool force = !forced_at && frames.measured_frames == AOTX_MEASURED / 2;
        if (!w.surface) {
            r = aotx_wsi_open(&w, &vk, &app->windows, app->hwnd, size);
        } else if (force || resized) {
            uint32_t previous = w.recreate_count;
            r = aotx_wsi_recreate(&w, size);
            if (force && w.recreate_count == previous + 1) forced_at = frames.measured_frames;
        }
        bool presented = false;
        float phase = (float)(frames.warmup_discarded + frames.measured_frames) * 0.06f;
        if (r == VK_SUCCESS) r = aotx_wsi_draw(&w, size, phase, &presented);
        if (r == VK_ERROR_OUT_OF_DATE_KHR) {
            /* Resize can race vkCreateSwapchainKHR itself, including on the
             * first frame. Re-query dimensions, bounded by the run deadline. */
            atomic_store(&app->resized, true);
            nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
            r = VK_SUCCESS;
            continue;
        }
        if (r == VK_TIMEOUT || r == VK_NOT_READY) {
            r = VK_SUCCESS;
            continue;
        }
        if (r == VK_SUCCESS && presented) aotx_frames_push(&frames, now_ms() - begin);
    }
    aotx_maps_t maps;
    bool read_ok = aotx_read_maps(&maps);
    bool measured = aotx_frames_stats(&frames, &stats);
    VkExtent2D extent = w.extent;
    uint32_t images = w.image_count, recreates = w.recreate_count;
    /* On a transient failure of BOTH idle calls ownership stays on this
     * worker; do not free an in-flight object or dlclose beneath it. */
    while (w.surface) {
        VkResult close = aotx_wsi_close(&w);
        if (close != VK_SUCCESS && r == VK_SUCCESS) r = close;
        if (w.surface) nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    aotx_icd_close(&vk);
    char gpu[2 * VK_MAX_PHYSICAL_DEVICE_NAME_SIZE], error[512];
    aotx_json_escape(gpu, sizeof(gpu), vk.caps.gpu_name);
    aotx_json_escape(error, sizeof(error), vk.error);
    bool ok = r == VK_SUCCESS && measured && frames.measured_frames == AOTX_MEASURED;
    __android_log_print(ANDROID_LOG_INFO, TAG,
        "{\"anativewindow_present_ok\":%s,\"swapchain_recreate_ok\":%s,\"recreate_count\":%u,\"forced_recreate_at_measured\":%u,"
        "\"gpu_name\":\"%s\",\"vk_result\":%d,\"icd_error\":\"%s\",\"surface_width\":%u,\"surface_height\":%u,"
        "\"swapchain_image_count\":%u,\"max_frames_in_flight\":%u,\"frame_ms_warmup_discarded\":%u,"
        "\"measured_frames\":%u,\"frame_ms_p50\":%.6f,\"frame_ms_p99\":%.6f,\"frame_ms_avg\":%.6f,"
        "\"rss_mb\":%.3f,\"maps_read_ok\":%s,\"aotx_rwxp_count\":%u,\"total_rwxp_count\":%u,"
        "\"total_rwxs_count\":%u,\"total_wx_count\":%u,\"rwxp_maps_diag\":\"%s\",\"teardown_ok\":%s}",
        BOOL(ok), BOOL(forced_at && ok), recreates, forced_at, gpu, r, error, extent.width, extent.height,
        images, MAX_FRAMES_IN_FLIGHT, frames.warmup_discarded, frames.measured_frames,
        stats.frame_ms_p50, stats.frame_ms_p99, stats.frame_ms_avg, maps.rss_mb, BOOL(read_ok),
        maps.aotx_rwxp_count, maps.total_rwxp_count, maps.total_rwxs_count, maps.total_wx_count, maps.rwxp_maps_diag,
        BOOL(!w.surface && !w.chain && !vk.lib && !vk.device));
    ANativeActivity_finish(app->activity);
    return NULL;
}

static void finish_error(ANativeActivity *activity, const char *error) {
    __android_log_print(ANDROID_LOG_ERROR, TAG,
        "{\"anativewindow_present_ok\":false,\"error\":\"%s\"}", error);
    ANativeActivity_finish(activity);
}

static void on_created(ANativeActivity *activity, ANativeWindow *window) {
    app_t *app = activity->instance;
    if (app->started) return;
    app->hwnd = aotx_hwnd_add(&app->windows, window);
    if (!app->hwnd) {
        finish_error(activity, "hwnd");
        return;
    }
    app->acquire(window);
    if (pthread_create(&app->worker, NULL, render, app)) {
        aotx_hwnd_remove(&app->windows, app->hwnd);
        app->release(window);
        finish_error(activity, "pthread_create");
        return;
    }
    app->started = true;
}

static void on_resized(ANativeActivity *activity, ANativeWindow *window) {
    app_t *app = activity->instance;
    if (window == aotx_hwnd_lookup(&app->windows, app->hwnd)) atomic_store(&app->resized, true);
}

static void on_window_destroyed(ANativeActivity *activity, ANativeWindow *window) {
    app_t *app = activity->instance;
    if (!app->started || app->joined || window != aotx_hwnd_lookup(&app->windows, app->hwnd)) return;
    atomic_store(&app->stop, true);
    pthread_join(app->worker, NULL); /* waits for idle -> swapchain -> surface -> ICD */
    app->joined = true;
    aotx_hwnd_remove(&app->windows, app->hwnd);
    app->release(window);
}

static void on_destroy(ANativeActivity *activity) {
    app_t *app = activity->instance;
    on_window_destroyed(activity, aotx_hwnd_lookup(&app->windows, app->hwnd));
    dlclose(app->lib);
    free(app);
    activity->instance = NULL;
}

__attribute__((visibility("default")))
void ANativeActivity_onCreate(ANativeActivity *activity, void *saved, size_t size) {
    (void)saved;
    (void)size;
    app_t *app = calloc(1, sizeof(*app));
    if (!app || !load_window(app)) {
        free(app);
        finish_error(activity, "nativewindow_symbols");
        return;
    }
    app->activity = activity;
    atomic_init(&app->stop, false);
    atomic_init(&app->resized, false);
    activity->instance = app;
    activity->callbacks->onNativeWindowCreated = on_created;
    activity->callbacks->onNativeWindowResized = on_resized;
    activity->callbacks->onNativeWindowDestroyed = on_window_destroyed;
    activity->callbacks->onDestroy = on_destroy;
}
