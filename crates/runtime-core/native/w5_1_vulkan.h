#ifndef AOTX_W5_1_VULKAN_H
#define AOTX_W5_1_VULKAN_H

#define VK_NO_PROTOTYPES 1
#define VK_USE_PLATFORM_ANDROID_KHR 1

#include <android/hardware_buffer.h>
#include <android/native_window.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

/* Vertex layout written by guest d3d11_probe.exe via zero-copy Map/Unmap. */
struct aotx_w5_1_vertex {
    float x;
    float y;
    float r;
    float g;
    float b;
};

struct aotx_w5_1_vk_viewport {
    float x;
    float y;
    float width;
    float height;
    float min_depth;
    float max_depth;
};

struct aotx_w5_1_vk_buffer {
    VkBuffer buffer;
    VkDeviceMemory memory;
    uint64_t size;
    void *mapped_ptr;
    int is_mapped;
    uint32_t map_count;
    uint32_t unmap_count;
};

struct aotx_w5_1_vk_shader {
    VkShaderModule module;
    int is_vertex;
    uint64_t id;
};

#define AOTX_W5_1_MAX_DEFERRED_RESOURCES 128u
struct aotx_w5_1_deferred_buf {
    VkBuffer buffer;
    VkDeviceMemory memory;
    int is_mapped;
};

struct aotx_w5_1_vk_info {
    char gpu_name[256];
    uint32_t vendor_id;
    uint32_t device_id;
    uint32_t api_version;
    uint32_t driver_version;
    int ahb_ext_supported;
    int android_surface_ext_supported;
    int swapchain_ext_supported;
    int foreign_queue_ext_supported;
    int ahb_zero_copy;
    char ahb_zero_copy_status[64];
    int vk_android_surface_sym_ok;
    char anativewindow_present_status[64];
    uint32_t ahb_stride_pixels;
    const char *ahb_qfot_barrier_mode;
    uint32_t qfot_releases, qfot_acquires;
    uint32_t pipeline_builds;
    double device_init_ms;
    double pipeline_create_ms;
    double avg_frame_ms;
    uint32_t present_frames;
    uint32_t measured_frames;
};

/* Dynamic function pointers for libnativewindow.so (Android API 26+ via dlopen/dlsym). */
typedef int (*aotx_pfn_ahb_allocate)(const AHardwareBuffer_Desc *desc,
                                     AHardwareBuffer **out_buf);
typedef void (*aotx_pfn_ahb_release)(AHardwareBuffer *buf);
typedef void (*aotx_pfn_ahb_describe)(const AHardwareBuffer *buf,
                                      AHardwareBuffer_Desc *out_desc);
typedef int (*aotx_pfn_ahb_lock)(AHardwareBuffer *buf, uint64_t usage,
                                 int32_t fence, const ARect *rect,
                                 void **out_va);
typedef int (*aotx_pfn_ahb_unlock)(AHardwareBuffer *buf, int32_t *fence);

struct aotx_w5_1_vk {
    void *vk_lib;
    void *nw_lib;

    /* Global / instance Vulkan entrypoints loaded via dlopen + vkGetInstanceProcAddr. */
    PFN_vkGetInstanceProcAddr p_GetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr p_GetDeviceProcAddr;
    PFN_vkEnumerateInstanceExtensionProperties p_EnumerateInstanceExtensionProperties;
    PFN_vkCreateInstance p_CreateInstance;
    PFN_vkDestroyInstance p_DestroyInstance;
    PFN_vkEnumeratePhysicalDevices p_EnumeratePhysicalDevices;
    PFN_vkGetPhysicalDeviceProperties p_GetPhysicalDeviceProperties;
    PFN_vkGetPhysicalDeviceMemoryProperties p_GetPhysicalDeviceMemoryProperties;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties p_GetPhysicalDeviceQueueFamilyProperties;
    PFN_vkEnumerateDeviceExtensionProperties p_EnumerateDeviceExtensionProperties;
    PFN_vkCreateDevice p_CreateDevice;
    PFN_vkCreateAndroidSurfaceKHR p_CreateAndroidSurfaceKHR;
    PFN_vkDestroySurfaceKHR p_DestroySurfaceKHR;
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR p_GetPhysicalDeviceSurfaceSupportKHR;
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR p_GetPhysicalDeviceSurfaceCapabilitiesKHR;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR p_GetPhysicalDeviceSurfaceFormatsKHR;

    /* Device Vulkan entrypoints loaded via vkGetDeviceProcAddr. */
    PFN_vkDestroyDevice p_DestroyDevice;
    PFN_vkGetDeviceQueue p_GetDeviceQueue;
    PFN_vkQueueSubmit p_QueueSubmit;
    PFN_vkQueueWaitIdle p_QueueWaitIdle;
    PFN_vkDeviceWaitIdle p_DeviceWaitIdle;
    PFN_vkAllocateMemory p_AllocateMemory;
    PFN_vkFreeMemory p_FreeMemory;
    PFN_vkMapMemory p_MapMemory;
    PFN_vkUnmapMemory p_UnmapMemory;
    PFN_vkCreateBuffer p_CreateBuffer;
    PFN_vkDestroyBuffer p_DestroyBuffer;
    PFN_vkGetBufferMemoryRequirements p_GetBufferMemoryRequirements;
    PFN_vkBindBufferMemory p_BindBufferMemory;
    PFN_vkCreateImage p_CreateImage;
    PFN_vkDestroyImage p_DestroyImage;
    PFN_vkGetImageMemoryRequirements p_GetImageMemoryRequirements;
    PFN_vkBindImageMemory p_BindImageMemory;
    PFN_vkCreateImageView p_CreateImageView;
    PFN_vkDestroyImageView p_DestroyImageView;
    PFN_vkCreateShaderModule p_CreateShaderModule;
    PFN_vkDestroyShaderModule p_DestroyShaderModule;
    PFN_vkCreateRenderPass p_CreateRenderPass;
    PFN_vkDestroyRenderPass p_DestroyRenderPass;
    PFN_vkCreateFramebuffer p_CreateFramebuffer;
    PFN_vkDestroyFramebuffer p_DestroyFramebuffer;
    PFN_vkCreatePipelineLayout p_CreatePipelineLayout;
    PFN_vkDestroyPipelineLayout p_DestroyPipelineLayout;
    PFN_vkCreateGraphicsPipelines p_CreateGraphicsPipelines;
    PFN_vkDestroyPipeline p_DestroyPipeline;
    PFN_vkCreateCommandPool p_CreateCommandPool;
    PFN_vkDestroyCommandPool p_DestroyCommandPool;
    PFN_vkAllocateCommandBuffers p_AllocateCommandBuffers;
    PFN_vkResetCommandBuffer p_ResetCommandBuffer;
    PFN_vkBeginCommandBuffer p_BeginCommandBuffer;
    PFN_vkEndCommandBuffer p_EndCommandBuffer;
    PFN_vkCmdBeginRenderPass p_CmdBeginRenderPass;
    PFN_vkCmdEndRenderPass p_CmdEndRenderPass;
    PFN_vkCmdBindPipeline p_CmdBindPipeline;
    PFN_vkCmdSetViewport p_CmdSetViewport;
    PFN_vkCmdSetScissor p_CmdSetScissor;
    PFN_vkCmdBindVertexBuffers p_CmdBindVertexBuffers;
    PFN_vkCmdDraw p_CmdDraw;
    PFN_vkCmdPipelineBarrier p_CmdPipelineBarrier;
    PFN_vkCmdCopyImageToBuffer p_CmdCopyImageToBuffer;
    PFN_vkCreateFence p_CreateFence;
    PFN_vkDestroyFence p_DestroyFence;
    PFN_vkWaitForFences p_WaitForFences;
    PFN_vkResetFences p_ResetFences;
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID p_GetAndroidHardwareBufferPropertiesANDROID;
    PFN_vkCreateSwapchainKHR p_CreateSwapchainKHR;
    PFN_vkDestroySwapchainKHR p_DestroySwapchainKHR;

    /* libnativewindow.so AHardwareBuffer entrypoints. */
    aotx_pfn_ahb_allocate p_ahb_allocate;
    aotx_pfn_ahb_release p_ahb_release;
    aotx_pfn_ahb_describe p_ahb_describe;
    aotx_pfn_ahb_lock p_ahb_lock;
    aotx_pfn_ahb_unlock p_ahb_unlock;

    /* Core Vulkan state. */
    VkInstance instance;
    VkPhysicalDevice phys_dev;
    VkDevice device;
    VkQueue queue;
    uint32_t queue_family;
    VkPhysicalDeviceMemoryProperties mem_props;
    VkCommandPool cmd_pool;
    VkCommandBuffer cmd_buf;
    VkFence frame_fence;

    /* 256x256 RGBA8 render target (AHardwareBuffer zero-copy or staging fallback). */
    uint32_t width;
    uint32_t height;
    AHardwareBuffer *ahb;
    VkImage rt_image;
    VkFormat color_format;
    int ahb_released;
    int submission_failed;
    int gpu_quiesce_unconfirmed;
    int device_lost;
    uint32_t deferred_in_flight_destroys;
    uint32_t deferred_overflow_count;
    uint32_t deferred_buf_count;
    struct aotx_w5_1_deferred_buf deferred_bufs[AOTX_W5_1_MAX_DEFERRED_RESOURCES];
    uint32_t deferred_shader_count;
    VkShaderModule deferred_shaders[AOTX_W5_1_MAX_DEFERRED_RESOURCES];
    VkDeviceMemory rt_memory;
    VkImageView rt_view;
    VkBuffer staging_buf;
    VkDeviceMemory staging_mem;
    VkRenderPass render_pass;
    VkFramebuffer framebuffer;

    /* Graphics pipeline & D3D11 immediate-context bound state. */
    VkPipelineLayout pipe_layout;
    VkPipeline pipeline;
    VkShaderModule bound_vs;
    VkShaderModule bound_ps;
    uint64_t next_shader_id, bound_vs_id, bound_ps_id;
    uint64_t active_vs_id, active_ps_id;
    uint32_t active_stride;
    struct aotx_w5_1_vk_buffer *bound_vb;
    uint32_t max_vertex_input_binding_stride;
    uint32_t max_viewport_dims[2];
    float viewport_bounds_range[2];
    uint32_t bound_vb_stride;
    uint32_t bound_vb_offset;
    float clear_rgba[4];
    struct aotx_w5_1_vk_viewport viewport;
    int has_viewport;
    int has_draw;
    uint32_t draw_vertex_count;
    uint32_t draw_first_vertex;
    float min_lod_test_val;

    /* Optional ANativeWindow surface/swapchain handles (when an Android Surface is provided). */
    VkSurfaceKHR surface;
    VkSwapchainKHR swapchain;

    /* Timing & diagnostics. */
    double present_measured_total_ms;
    struct aotx_w5_1_vk_info info;
};

int aotx_w5_1_vk_init(struct aotx_w5_1_vk *vk, uint32_t width, uint32_t height);
int aotx_w5_1_vk_confirm_idle(struct aotx_w5_1_vk *vk);
int aotx_w5_1_vk_destroy(struct aotx_w5_1_vk *vk);

/* Prepare/bind an Android ANativeWindow via VK_KHR_android_surface + VK_KHR_swapchain.
 * With win == NULL (headless CLI adb mode), records SKIP (no_android_surface_in_cli)
 * while preserving vk_android_surface_sym_ok telemetry. */
int aotx_w5_1_vk_bind_surface(struct aotx_w5_1_vk *vk, struct ANativeWindow *win);

/* Host-visible GPU vertex buffer for zero-copy ID3D11DeviceContext::Map/Unmap. */
int aotx_w5_1_vk_valid_vb(const struct aotx_w5_1_vk *vk, const struct aotx_w5_1_vk_buffer *vb,
                           uint32_t stride, uint32_t offset, uint32_t first, uint32_t count);
int aotx_w5_1_vk_valid_viewport(const struct aotx_w5_1_vk *vk,
                                const struct aotx_w5_1_vk_viewport *vp);
int aotx_w5_1_vk_create_buffer(struct aotx_w5_1_vk *vk, uint64_t size,
                               struct aotx_w5_1_vk_buffer *out);
int aotx_w5_1_vk_destroy_buffer(struct aotx_w5_1_vk *vk,
                                struct aotx_w5_1_vk_buffer *buf);
int aotx_w5_1_vk_map_buffer(struct aotx_w5_1_vk *vk,
                            struct aotx_w5_1_vk_buffer *buf, void **ptr_out);
void aotx_w5_1_vk_unmap_buffer(struct aotx_w5_1_vk *vk,
                               struct aotx_w5_1_vk_buffer *buf);

/* Create SPIR-V shader modules directly from bytecode passed via D3D11 COM calls. */
int aotx_w5_1_vk_create_shader(struct aotx_w5_1_vk *vk, const void *spv,
                               size_t spv_bytes, int is_vertex,
                               struct aotx_w5_1_vk_shader *out);
int aotx_w5_1_vk_destroy_shader(struct aotx_w5_1_vk *vk,
                                struct aotx_w5_1_vk_shader *sh);

/* Record & execute one real GPU frame (Clear + Draw + barrier + wait) on RMX5051. */
int aotx_w5_1_vk_present_frame(struct aotx_w5_1_vk *vk);

/* Read rendered RGBA8 pixel directly from AHardwareBuffer_lock (zero-copy) or staging fallback. */
int aotx_w5_1_vk_read_pixels(struct aotx_w5_1_vk *vk, uint32_t x0, uint32_t y0,
                             uint8_t rgba0[4], uint32_t x1, uint32_t y1,
                             uint8_t rgba1[4]);

#endif
