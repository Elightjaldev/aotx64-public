#ifndef AOTX_W5_2_ICD_H
#define AOTX_W5_2_ICD_H

#define VK_NO_PROTOTYPES 1
#define VK_USE_PLATFORM_ANDROID_KHR 1
#include <vulkan/vulkan.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { AOTX_ICD_SYSTEM, AOTX_ICD_CUSTOM_PATH } aotx_icd_profile_t;

typedef struct {
    char gpu_name[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    uint32_t vendor_id, device_id, vk_api_version, driver_version;
    uint32_t max_vertex_input_binding_stride;
    bool surface, android_surface, swapchain;
    bool external_memory_ahb, queue_family_foreign;
    /* Extension advertisements and queried features are distinct. */
    bool api_1_3, khr_dynamic_rendering, dynamic_rendering, robustness2;
    bool extended_dynamic_state, push_descriptor, transform_feedback;
    bool descriptor_indexing, sampler_mirror_clamp_to_edge, shader_draw_parameters;
    bool sampled_image_update_after_bind, storage_image_update_after_bind;
    bool uniform_buffer_update_after_bind, storage_buffer_update_after_bind;
    uint32_t update_after_bind_all_pools, per_stage_update_after_bind_resources;
    uint32_t set_uab_samplers, set_uab_sampled_images, set_uab_storage_images;
    uint32_t set_uab_uniform_buffers, set_uab_storage_buffers;
} aotx_vk_caps_t;

/* Single source for the dispatch fields and required-symbol checks. No implicit
 * Vulkan prototypes, including on the host. A probe-only ICD need not have WSI. */
#define AOTX_VK_GLOBAL(X) X(CreateInstance) X(EnumerateInstanceExtensionProperties)
#define AOTX_VK_INSTANCE(X) \
    X(DestroyInstance) X(EnumeratePhysicalDevices) X(GetPhysicalDeviceProperties) \
    X(GetPhysicalDeviceQueueFamilyProperties) X(EnumerateDeviceExtensionProperties) \
    X(CreateDevice) X(GetDeviceProcAddr)
#define AOTX_VK_11(X) X(GetPhysicalDeviceFeatures2) X(GetPhysicalDeviceProperties2)
#define AOTX_VK_SURFACE(X) \
    X(CreateAndroidSurfaceKHR) X(DestroySurfaceKHR) X(GetPhysicalDeviceSurfaceSupportKHR) \
    X(GetPhysicalDeviceSurfaceCapabilitiesKHR) X(GetPhysicalDeviceSurfaceFormatsKHR) \
    X(GetPhysicalDeviceSurfacePresentModesKHR)
#define AOTX_VK_DEVICE(X) \
    X(DestroyDevice) X(GetDeviceQueue) X(DeviceWaitIdle) X(QueueWaitIdle)
#define AOTX_VK_RENDER(X) \
    X(CreateSwapchainKHR) X(DestroySwapchainKHR) X(GetSwapchainImagesKHR) \
    X(AcquireNextImageKHR) X(QueuePresentKHR) X(QueueSubmit) \
    X(CreateImageView) X(DestroyImageView) X(CreateRenderPass) X(DestroyRenderPass) \
    X(CreateFramebuffer) X(DestroyFramebuffer) X(CreateShaderModule) X(DestroyShaderModule) \
    X(CreatePipelineLayout) X(DestroyPipelineLayout) X(CreateGraphicsPipelines) X(DestroyPipeline) \
    X(CreateCommandPool) X(DestroyCommandPool) X(AllocateCommandBuffers) X(ResetCommandBuffer) \
    X(BeginCommandBuffer) X(EndCommandBuffer) X(CmdBeginRenderPass) X(CmdBindPipeline) \
    X(CmdPushConstants) X(CmdDraw) X(CmdEndRenderPass) \
    X(CreateSemaphore) X(DestroySemaphore) X(CreateFence) X(DestroyFence) \
    X(WaitForFences) X(ResetFences)

typedef struct {
    PFN_vkGetInstanceProcAddr GetInstanceProcAddr;
#define DECLARE(name) PFN_vk##name name;
    AOTX_VK_GLOBAL(DECLARE)
    AOTX_VK_INSTANCE(DECLARE)
    AOTX_VK_11(DECLARE)
    AOTX_VK_SURFACE(DECLARE)
    AOTX_VK_DEVICE(DECLARE)
    AOTX_VK_RENDER(DECLARE)
#undef DECLARE
} aotx_vk_dispatch_t;

typedef struct {
    void *lib;
    struct aotx_hal_device *hal;
    aotx_vk_dispatch_t fn;
    VkInstance instance;
    VkPhysicalDevice physical;
    VkDevice device;
    VkQueue queue;
    uint32_t queue_family;
    aotx_vk_caps_t caps;
    bool wsi;
    const char *entry, *validation;
    char error[256];
} aotx_icd_t;

/* Open an empty object. Close all attached WSI objects before closing the ICD. */
bool aotx_icd_open(aotx_icd_t *vk, aotx_icd_profile_t profile, const char *path,
                   bool validation, bool wsi);
void aotx_icd_close(aotx_icd_t *vk);

typedef struct {
    uint32_t aotx_rwxp_count, aotx_wx_count, total_rwxp_count, total_rwxs_count, total_wx_count;
    char rwxp_maps_diag[768];
    double rss_mb;
} aotx_maps_t;

/* A failed read is not a clean audit. The diagnostic is JSON-escaped. */
bool aotx_read_maps(aotx_maps_t *out);
void aotx_json_escape(char *out, size_t size, const char *text);

#endif
