/* Android and host use the same loader, including the custom ICD failure path. */
#define _POSIX_C_SOURCE 200809L
#include "w5_2_icd.h"
#include "w5_maps.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void aotx_json_escape(char *out, size_t size, const char *text) {
    if (!size) return;
    size_t n = 0;
    for (; *text && n + 1 < size; ++text) {
        unsigned char c = (unsigned char)*text;
        if (c == '"' || c == '\\') {
            if (n + 2 >= size) break;
            out[n++] = '\\';
        }
        out[n++] = c < 32 || c >= 127 ? '?' : (char)c;
    }
    out[n] = 0;
}

static bool icd_owns_mapping(uint64_t lo, uint64_t hi, const char perms[5],
                             const char *line, void *user) {
    (void)lo; (void)hi; (void)perms; (void)user;
    const char *name = strrchr(line, '/');
    return (name && (!strncmp(name, "/w5_2_runner", 12) ||
                     !strncmp(name, "/libaotx_w5_2_app.so", 20) ||
                     !strncmp(name, "/memfd:aotx", 11) ||
                     (!strncmp(name, "/base.apk", 9) && strstr(line, "/org.aotx.w52a-")))) ||
           strstr(line, "[anon:aotx") != NULL;
}

bool aotx_read_maps(aotx_maps_t *out) {
    *out = (aotx_maps_t){0};
    struct aotx_wx_scan scan;
    if (!aotx_scan_maps_path("/proc/self/maps", icd_owns_mapping, NULL, NULL, &scan))
        return false;
    out->aotx_rwxp_count = scan.aotx_rwxp_count;
    out->aotx_wx_count = scan.aotx_wx_count;
    out->total_rwxp_count = scan.total_rwxp_count;
    out->total_rwxs_count = scan.total_rwxs_count;
    out->total_wx_count = scan.total_wx_count;
    memcpy(out->rwxp_maps_diag, scan.diag, sizeof(out->rwxp_maps_diag));
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return false;
    char line[4096];
    unsigned long kb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "VmRSS: %lu kB", &kb) == 1) break;
    }
    bool ok = !ferror(f) && kb > 0;
    fclose(f);
    out->rss_mb = (double)kb / 1024.0;
    return ok;
}

static bool has(const VkExtensionProperties *extensions, uint32_t n, const char *name) {
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(extensions[i].extensionName, name)) return true;
    return false;
}

static bool layer_available(PFN_vkGetInstanceProcAddr gipa, const char *name) {
    PFN_vkEnumerateInstanceLayerProperties enumerate = (PFN_vkEnumerateInstanceLayerProperties)
        gipa(VK_NULL_HANDLE, "vkEnumerateInstanceLayerProperties");
    uint32_t n = 0;
    if (!enumerate || enumerate(&n, NULL) != VK_SUCCESS || !n) return false;
    VkLayerProperties *layers = calloc(n, sizeof(*layers));
    bool found = false;
    if (layers && enumerate(&n, layers) == VK_SUCCESS) {
        for (uint32_t i = 0; i < n; i++) found |= !strcmp(layers[i].layerName, name);
    }
    free(layers);
    return found;
}

static bool instance_extensions(aotx_icd_t *vk) {
    uint32_t n = 0;
    PFN_vkEnumerateInstanceExtensionProperties enumerate = vk->fn.EnumerateInstanceExtensionProperties;
    if (enumerate(NULL, &n, NULL) != VK_SUCCESS) return false;
    if (!n) return !vk->wsi;
    VkExtensionProperties *list = calloc(n, sizeof(*list));
    bool ok = list && enumerate(NULL, &n, list) == VK_SUCCESS;
    if (ok) {
        vk->caps.surface = has(list, n, VK_KHR_SURFACE_EXTENSION_NAME);
        vk->caps.android_surface = has(list, n, VK_KHR_ANDROID_SURFACE_EXTENSION_NAME);
    }
    free(list);
    return ok && (!vk->wsi || (vk->caps.surface && vk->caps.android_surface));
}

static bool select_graphics(aotx_icd_t *vk) {
    uint32_t n = 0;
    if (vk->fn.EnumeratePhysicalDevices(vk->instance, &n, NULL) != VK_SUCCESS || !n) return false;
    VkPhysicalDevice *devices = calloc(n, sizeof(*devices));
    if (!devices) return false;
    if (vk->fn.EnumeratePhysicalDevices(vk->instance, &n, devices) != VK_SUCCESS) n = 0;
    for (uint32_t i = 0; i < n && !vk->physical; i++) {
        uint32_t count = 0;
        vk->fn.GetPhysicalDeviceQueueFamilyProperties(devices[i], &count, NULL);
        if (!count) continue;
        VkQueueFamilyProperties *q = calloc(count, sizeof(*q));
        if (!q) break;
        vk->fn.GetPhysicalDeviceQueueFamilyProperties(devices[i], &count, q);
        for (uint32_t j = 0; j < count; ++j) {
            if (q[j].queueCount && (q[j].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
                vk->physical = devices[i];
                vk->queue_family = j;
                break;
            }
        }
        free(q);
    }
    free(devices);
    return vk->physical != VK_NULL_HANDLE;
}

static bool query_caps(aotx_icd_t *vk, uint32_t api) {
    VkPhysicalDeviceProperties p;
    vk->fn.GetPhysicalDeviceProperties(vk->physical, &p);
    aotx_vk_caps_t *c = &vk->caps;
    snprintf(c->gpu_name, sizeof(c->gpu_name), "%s", p.deviceName);
    c->vendor_id = p.vendorID;
    c->device_id = p.deviceID;
    c->vk_api_version = p.apiVersion;
    c->driver_version = p.driverVersion;
    c->max_vertex_input_binding_stride = p.limits.maxVertexInputBindingStride;
    if (api > p.apiVersion) api = p.apiVersion;
    c->api_1_3 = api >= VK_API_VERSION_1_3;
    uint32_t n = 0;
    PFN_vkEnumerateDeviceExtensionProperties enumerate = vk->fn.EnumerateDeviceExtensionProperties;
    if (enumerate(vk->physical, NULL, &n, NULL) != VK_SUCCESS) return false;
    VkExtensionProperties *ext = n ? calloc(n, sizeof(*ext)) : NULL;
    if (n && (!ext || enumerate(vk->physical, NULL, &n, ext) != VK_SUCCESS)) {
        free(ext);
        return false;
    }
#define EXT(name) has(ext, n, VK_##name##_EXTENSION_NAME)
    c->swapchain = EXT(KHR_SWAPCHAIN);
    c->external_memory_ahb = EXT(ANDROID_EXTERNAL_MEMORY_ANDROID_HARDWARE_BUFFER);
    c->queue_family_foreign = EXT(EXT_QUEUE_FAMILY_FOREIGN);
    c->khr_dynamic_rendering = EXT(KHR_DYNAMIC_RENDERING);
    c->robustness2 = EXT(EXT_ROBUSTNESS_2);
    c->extended_dynamic_state = EXT(EXT_EXTENDED_DYNAMIC_STATE);
    c->push_descriptor = EXT(KHR_PUSH_DESCRIPTOR);
    c->transform_feedback = EXT(EXT_TRANSFORM_FEEDBACK);
    bool indexing_ext = EXT(EXT_DESCRIPTOR_INDEXING);
    c->sampler_mirror_clamp_to_edge = EXT(KHR_SAMPLER_MIRROR_CLAMP_TO_EDGE);
    c->shader_draw_parameters = EXT(KHR_SHADER_DRAW_PARAMETERS);
#undef EXT
    free(ext);
    if (vk->wsi && !c->swapchain) return false;
    if (api < VK_API_VERSION_1_1) return true;

    /* Query, do not enable, optional features. Never chain promoted structs
     * together with their aggregate Vulkan 1.2 feature block. */
    VkPhysicalDeviceDynamicRenderingFeatures dyn = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES};
    VkPhysicalDeviceShaderDrawParametersFeatures draw = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES,
        .pNext = (c->api_1_3 || c->khr_dynamic_rendering) ? &dyn : NULL};
    VkPhysicalDeviceVulkan12Features v12 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, .pNext = &draw};
    VkPhysicalDeviceDescriptorIndexingFeatures idx = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_FEATURES, .pNext = &draw};
    bool core12 = api >= VK_API_VERSION_1_2;
    VkPhysicalDeviceFeatures2 f = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
        .pNext = core12 ? (void *)&v12 : indexing_ext ? (void *)&idx : (void *)&draw};
    vk->fn.GetPhysicalDeviceFeatures2(vk->physical, &f);
    c->dynamic_rendering = dyn.dynamicRendering;
    c->shader_draw_parameters = draw.shaderDrawParameters;
    c->descriptor_indexing = core12 ? v12.descriptorIndexing : indexing_ext;
    if (core12) c->sampler_mirror_clamp_to_edge = v12.samplerMirrorClampToEdge;
#define UAB(type) (core12 ? v12.descriptorBinding##type##UpdateAfterBind : idx.descriptorBinding##type##UpdateAfterBind)
    c->sampled_image_update_after_bind = UAB(SampledImage);
    c->storage_image_update_after_bind = UAB(StorageImage);
    c->uniform_buffer_update_after_bind = UAB(UniformBuffer);
    c->storage_buffer_update_after_bind = UAB(StorageBuffer);
#undef UAB
    if (core12 || indexing_ext) {
        VkPhysicalDeviceDescriptorIndexingProperties limits = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_PROPERTIES};
        VkPhysicalDeviceProperties2 props = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, .pNext = &limits};
        vk->fn.GetPhysicalDeviceProperties2(vk->physical, &props);
        c->update_after_bind_all_pools = limits.maxUpdateAfterBindDescriptorsInAllPools;
        c->per_stage_update_after_bind_resources = limits.maxPerStageUpdateAfterBindResources;
        c->set_uab_samplers = limits.maxDescriptorSetUpdateAfterBindSamplers;
        c->set_uab_sampled_images = limits.maxDescriptorSetUpdateAfterBindSampledImages;
        c->set_uab_storage_images = limits.maxDescriptorSetUpdateAfterBindStorageImages;
        c->set_uab_uniform_buffers = limits.maxDescriptorSetUpdateAfterBindUniformBuffers;
        c->set_uab_storage_buffers = limits.maxDescriptorSetUpdateAfterBindStorageBuffers;
    }
    return true;
}

#if defined(__ANDROID__) && defined(__LP64__)
/* The public NDK does not ship hardware/hwvulkan.h. Minimal LP64 Android
 * hardware.h / hwvulkan.h 0.1 ABI, only for non-WSI probes of an explicit
 * vendor module. Never pass a loader surface to an Android HAL device. */
struct aotx_hal_module;
typedef struct {
    int (*open)(const struct aotx_hal_module *, const char *, struct aotx_hal_device **);
} hal_methods_t;
struct aotx_hal_module {
    uint32_t tag;
    uint16_t module_api, hal_api;
    const char *id, *name, *author;
    hal_methods_t *methods;
    void *dso;
    uint64_t reserved[25];
};
struct aotx_hal_device {
    uint32_t tag, version;
    struct aotx_hal_module *module;
    uint64_t reserved[12];
    int (*close)(struct aotx_hal_device *);
};
typedef struct {
    struct aotx_hal_device common;
    PFN_vkEnumerateInstanceExtensionProperties enumerate;
    PFN_vkCreateInstance create;
    PFN_vkGetInstanceProcAddr gipa;
} hal_vulkan_t;
_Static_assert(sizeof(struct aotx_hal_module) == 248 && sizeof(struct aotx_hal_device) == 120,
               "Android LP64 hardware ABI");

static PFN_vkGetInstanceProcAddr open_hal(aotx_icd_t *vk) {
    const struct aotx_hal_module *module = dlsym(vk->lib, "HMI");
    if (!module) return NULL;
    if (module->tag != 0x48574d54u || module->module_api != 1 ||
        !module->id || strcmp(module->id, "vulkan") || !module->methods || !module->methods->open) {
        snprintf(vk->error, sizeof(vk->error), "HMI module tag=%x api=%x hal=%x",
                 module->tag, module->module_api, module->hal_api);
        return NULL;
    }
    struct aotx_hal_device *device = NULL;
    int rc = module->methods->open(module, "vk0", &device);
    if (rc || !device) {
        snprintf(vk->error, sizeof(vk->error), "HMI open vk0: %d", rc);
        return NULL;
    }
    vk->hal = device;
    if (device->tag != 0x48574454u || device->version != 0x00010000u || !device->close) {
        snprintf(vk->error, sizeof(vk->error), "HMI device tag=%x version=%x close=%d",
                 device->tag, device->version, device->close != NULL);
        return NULL;
    }
    const hal_vulkan_t *driver = (const hal_vulkan_t *)device;
    if (!driver->enumerate || !driver->create || !driver->gipa) {
        snprintf(vk->error, sizeof(vk->error), "HMI incomplete dispatch");
        return NULL;
    }
    vk->entry = "HMI.vk0.GetInstanceProcAddr";
    return driver->gipa;
}
#endif

void aotx_icd_close(aotx_icd_t *vk) {
    if (vk->device && vk->fn.DestroyDevice) vk->fn.DestroyDevice(vk->device, NULL);
    if (vk->instance && vk->fn.DestroyInstance) vk->fn.DestroyInstance(vk->instance, NULL);
#if defined(__ANDROID__) && defined(__LP64__)
    if (vk->hal && vk->hal->close) vk->hal->close(vk->hal);
    vk->hal = NULL;
#endif
    if (vk->lib) dlclose(vk->lib);
    vk->lib = NULL;
    vk->instance = VK_NULL_HANDLE;
    vk->physical = VK_NULL_HANDLE;
    vk->device = VK_NULL_HANDLE;
    vk->queue = VK_NULL_HANDLE;
    vk->fn = (aotx_vk_dispatch_t){0};
}

bool aotx_icd_open(aotx_icd_t *vk, aotx_icd_profile_t profile, const char *path,
                   bool validation, bool wsi) {
    *vk = (aotx_icd_t){.wsi = wsi, .entry = "none", .validation = "disabled"};
#define FAIL(...) do { snprintf(vk->error, sizeof(vk->error), __VA_ARGS__); goto fail; } while (0)
    bool custom = profile == AOTX_ICD_CUSTOM_PATH;
    if ((!custom && profile != AOTX_ICD_SYSTEM) || (custom && (!path || !*path)))
        FAIL("invalid ICD profile or path");
    vk->lib = dlopen(custom ? path : "libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!vk->lib) FAIL("dlopen: %s", dlerror());
    PFN_vkGetInstanceProcAddr gipa = NULL;
    if (custom) {
        gipa = (PFN_vkGetInstanceProcAddr)dlsym(vk->lib, "vk_icdGetInstanceProcAddr");
        if (gipa) vk->entry = "vk_icdGetInstanceProcAddr";
    }
    if (!gipa) {
        gipa = (PFN_vkGetInstanceProcAddr)dlsym(vk->lib, "vkGetInstanceProcAddr");
        if (gipa) vk->entry = "vkGetInstanceProcAddr";
    }
#if defined(__ANDROID__) && defined(__LP64__)
    if (!gipa && custom && !wsi) gipa = open_hal(vk);
#endif
    if (!gipa && vk->error[0]) goto fail;
    if (!gipa) FAIL("no Vulkan GIPA");
    vk->fn.GetInstanceProcAddr = gipa;
#define LOAD_I(name) do { \
    PFN_vk##name p = (PFN_vk##name)gipa(vk->instance, "vk" #name); \
    if (!p) FAIL("missing vk" #name); \
    vk->fn.name = p; \
} while (0);
    AOTX_VK_GLOBAL(LOAD_I)
    if (!instance_extensions(vk)) FAIL("instance extensions");
    uint32_t api = VK_API_VERSION_1_0;
    PFN_vkEnumerateInstanceVersion version = (PFN_vkEnumerateInstanceVersion)
        gipa(VK_NULL_HANDLE, "vkEnumerateInstanceVersion");
    if (version && version(&api) != VK_SUCCESS) FAIL("vkEnumerateInstanceVersion");
    if (api > VK_API_VERSION_1_3) api = VK_API_VERSION_1_3;
    const char *layer = "VK_LAYER_KHRONOS_validation";
    bool enable = validation && layer_available(gipa, layer);
    if (validation) vk->validation = enable ? "enabled" : "SKIP (validation_layer_unavailable)";
    const char *ext[] = {VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_ANDROID_SURFACE_EXTENSION_NAME};
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "aotx_w5_2", .apiVersion = api};
    VkInstanceCreateInfo ci = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app, .enabledExtensionCount = wsi ? 2 : 0, .ppEnabledExtensionNames = ext,
        .enabledLayerCount = enable, .ppEnabledLayerNames = &layer};
    VkInstance instance = VK_NULL_HANDLE;
    VkResult r = vk->fn.CreateInstance(&ci, NULL, &instance);
    if (r == VK_ERROR_LAYER_NOT_PRESENT && enable) {
        /* An advertised layer may no longer be loadable at creation time. */
        vk->validation = "SKIP (validation_layer_unavailable)";
        ci.enabledLayerCount = 0;
        instance = VK_NULL_HANDLE;
        r = vk->fn.CreateInstance(&ci, NULL, &instance);
    }
    if (r != VK_SUCCESS || !instance) FAIL("vkCreateInstance: %d", r);
    vk->instance = instance;
    /* Keep an exported destructor for rollback if dispatch resolution fails. */
    vk->fn.DestroyInstance = (PFN_vkDestroyInstance)dlsym(vk->lib, "vkDestroyInstance");
    AOTX_VK_INSTANCE(LOAD_I)
    if (api >= VK_API_VERSION_1_1) { AOTX_VK_11(LOAD_I) }
    if (wsi) { AOTX_VK_SURFACE(LOAD_I) }
    /* Reserve the instance trampoline before creating a device. */
    LOAD_I(DestroyDevice)
#undef LOAD_I
    if (!select_graphics(vk) || !query_caps(vk, api)) FAIL("physical device or capabilities");
    float priority = 1.0f;
    const char *swapchain = VK_KHR_SWAPCHAIN_EXTENSION_NAME;
    VkDeviceQueueCreateInfo q = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = vk->queue_family, .queueCount = 1, .pQueuePriorities = &priority};
    VkDeviceCreateInfo dc = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &q, .enabledExtensionCount = wsi,
        .ppEnabledExtensionNames = &swapchain};
    VkDevice device = VK_NULL_HANDLE;
    r = vk->fn.CreateDevice(vk->physical, &dc, NULL, &device);
    if (r != VK_SUCCESS || !device) FAIL("vkCreateDevice: %d", r);
    vk->device = device;
#define LOAD_D(name) do { \
    PFN_vk##name p = (PFN_vk##name)vk->fn.GetDeviceProcAddr(device, "vk" #name); \
    if (!p) FAIL("missing vk" #name); \
    vk->fn.name = p; \
} while (0);
    AOTX_VK_DEVICE(LOAD_D)
    if (wsi) { AOTX_VK_RENDER(LOAD_D) }
#undef LOAD_D
    vk->fn.GetDeviceQueue(device, vk->queue_family, 0, &vk->queue);
    if (!vk->queue) FAIL("vkGetDeviceQueue");
    return true;
fail:
    aotx_icd_close(vk);
    return false;
#undef FAIL
}
