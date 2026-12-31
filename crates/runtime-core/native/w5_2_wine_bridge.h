#ifndef AOTX_W5_2_WINE_BRIDGE_H
#define AOTX_W5_2_WINE_BRIDGE_H

#include "w5_2_hodll64.h"
#include "w5_2_wsi.h"

#define WB_API __attribute__((visibility("default")))
/* Unix-side ABI, not a PE DLL. The Wine driver owns process/thread lifetimes
 * and must detach all users before closing. Do not mix Vulkan loaders. */
#define WB_HODLL_API(X) X(version) X(process_init) X(process_shutdown) X(thread_attach) \
    X(thread_detach) X(register_module) X(enter_x64) X(exit_thunk) X(notify_memory_protect) \
    X(notify_memory_unmap) X(notify_code_write) X(register_veh) X(unregister_veh) \
    X(dispatch_fault) X(get_stats)
struct wb_hodll {
#define WB_SYMBOL(name) __typeof__(&aotx_hodll64_##name) name;
    WB_HODLL_API(WB_SYMBOL)
#undef WB_SYMBOL
};

/* The Android Wine driver loads AOTX_WINE_BRIDGE and calls open_env once
 * (AOTX_HODLL64, AOTX_ICD_PROFILE=system|turnip, AOTX_TURNIP_SO). For aotx64
 * use the hodll() table to register the flat image with AOTX_AOT_PATH before
 * binding imports; then enter_x64 with the driver's own exit table. Other
 * AOTX_ENGINE values use Wine's reference HODLL64 instead. Create the native
 * instance via icd()->fn.GetInstanceProcAddr with KHR_android_surface.
 * This is a driver interface, not a way to turn unmodified Wine into an
 * Android window provider by setting environment variables alone. */
struct wb_session;
struct wb_options {
    const char *hodll64;
    aotx_icd_profile_t profile;
    const char *icd_path;
    bool validation, require_wsi;
};
WB_API struct wb_session *aotx_wine_open(const struct wb_options *opts);
WB_API struct wb_session *aotx_wine_open_env(void);
WB_API const struct wb_hodll *aotx_wine_hodll(const struct wb_session *s);
WB_API const aotx_icd_t *aotx_wine_icd(const struct wb_session *s);
WB_API bool aotx_wine_close(struct wb_session *s);

/* The Unix window driver serializes these operations. It must keep its
 * ANativeWindow reference until unbind. A generation cookie, not an HWND
 * cast, connects a win32u window to the correct Android buffer queue.
 * Supply the unwrapped VkInstance of winevulkan. DXVK alone creates and
 * presents its swapchain. Destroy that chain before dropping the surface. */
WB_API uint64_t aotx_wine_bind(struct wb_session *s, uint64_t hwnd, struct ANativeWindow *window);
WB_API bool aotx_wine_unbind(struct wb_session *s, uint64_t hwnd, uint64_t cookie);
WB_API VkResult aotx_wine_surface(struct wb_session *s, uint64_t hwnd, uint64_t cookie,
                                  VkInstance instance, VkSurfaceKHR *surface);
WB_API bool aotx_wine_drop_surface(struct wb_session *s, uint64_t cookie, VkSurfaceKHR surface);
WB_API bool aotx_wine_snapshot(aotx_maps_t *maps);
/* Call on the presenting guest thread. Evidence includes mapped paths for
 * AOTX_DXGI/D3D11, the chosen engine and (for the custom profile) Turnip. */
WB_API bool aotx_wine_sample(struct wb_session *s, uint64_t cookie);

enum wb_shader { WB_PIXEL = 0, WB_VERTEX = 1 };
WB_API bool aotx_wine_dxbc(const void *blob, size_t n, enum wb_shader stage);
/* File checks never load candidate code. Architecture eligibility alone is
 * not proof of working exports, ABI compatibility or an Android Wine driver. */
struct wb_binary {
    uint16_t machine;
    bool elf, bionic, glibc, pe64, dll, chpe, arm64ec;
};
WB_API struct wb_binary aotx_wine_classify(const void *file, size_t size);
#undef WB_API
#endif
