/* W7-2b Block 2: Vulkan 5-Mode Fullscreen Presenter / Upscaler.
 * Loaded strictly via dlopen("libvulkan.so") + vkGetInstanceProcAddr (zero -lvulkan).
 * DT_NEEDED <= {libc.so, libdl.so}, 0 x18/w18, 0 __emutls_get_address, 0 W+X. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "w7_2b_upscaler.h"
#include "w8_2c_pixels.h"

#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__ANDROID__) || defined(AOTX_TEST_VK)
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_ANDROID_KHR
#include <vulkan/vulkan.h>
#include "w7_2b_shaders_spv.h"
#endif

#define W72B_PASS_RING 128u

typedef struct w72b_push_const {
    float src_w, src_h, dst_w, dst_h, rcp_src_w, rcp_src_h, sharpness;
    uint32_t flags;
} w72b_push_const_t;
_Static_assert(sizeof(w72b_push_const_t) == 32u, "push_constant must be exact 32 bytes");

#if defined(__ANDROID__) || defined(AOTX_TEST_VK)
#define VK_INST_PROCS(X) \
    X(DestroyInstance) X(EnumeratePhysicalDevices) X(GetPhysicalDeviceQueueFamilyProperties) \
    X(GetPhysicalDeviceMemoryProperties) X(CreateDevice) X(GetDeviceProcAddr) X(CreateAndroidSurfaceKHR) \
    X(DestroySurfaceKHR) X(GetPhysicalDeviceSurfaceSupportKHR) X(GetPhysicalDeviceSurfaceCapabilitiesKHR) \
    X(GetPhysicalDeviceSurfaceFormatsKHR) X(GetPhysicalDeviceSurfacePresentModesKHR)
#define VK_DEV_PROCS(X) \
    X(DestroyDevice) X(DeviceWaitIdle) X(GetDeviceQueue) X(CreateSwapchainKHR) X(DestroySwapchainKHR) \
    X(GetSwapchainImagesKHR) X(AcquireNextImageKHR) X(QueuePresentKHR) X(CreateImageView) X(DestroyImageView) \
    X(CreateRenderPass) X(DestroyRenderPass) X(CreateFramebuffer) X(DestroyFramebuffer) X(CreateShaderModule) \
    X(DestroyShaderModule) X(CreateDescriptorSetLayout) X(DestroyDescriptorSetLayout) X(CreateDescriptorPool) \
    X(DestroyDescriptorPool) X(AllocateDescriptorSets) X(UpdateDescriptorSets) X(CreatePipelineLayout) \
    X(DestroyPipelineLayout) X(CreateGraphicsPipelines) X(DestroyPipeline) X(CreateSampler) X(DestroySampler) \
    X(CreateCommandPool) X(DestroyCommandPool) X(AllocateCommandBuffers) X(ResetCommandBuffer) \
    X(BeginCommandBuffer) X(EndCommandBuffer) X(CreateSemaphore) X(DestroySemaphore) X(CreateFence) \
    X(DestroyFence) X(WaitForFences) X(ResetFences) X(QueueSubmit) X(CreateBuffer) X(DestroyBuffer) \
    X(GetBufferMemoryRequirements) X(BindBufferMemory) X(CreateImage) X(DestroyImage) \
    X(GetImageMemoryRequirements) X(BindImageMemory) X(AllocateMemory) X(FreeMemory) X(MapMemory) \
    X(UnmapMemory) X(CmdPipelineBarrier) X(CmdCopyBufferToImage) X(CmdBeginRenderPass) X(CmdEndRenderPass) \
    X(CmdSetViewport) X(CmdSetScissor) X(CmdBindPipeline) X(CmdBindDescriptorSets) X(CmdPushConstants) X(CmdDraw)

#define VK_DECL_FIELD(fn) PFN_vk##fn fn;
typedef struct vk_disp {
    PFN_vkGetInstanceProcAddr GetInstanceProcAddr; PFN_vkCreateInstance CreateInstance;
    VK_INST_PROCS(VK_DECL_FIELD) VK_DEV_PROCS(VK_DECL_FIELD)
} vk_disp_t;
#undef VK_DECL_FIELD
#endif

struct aotx_w72b_upscaler {
    pthread_mutex_t cfg_lock;
    uint32_t active_mode, render_preset, active_aspect, dst_width, dst_height, pipeline_count, pass_head, pass_count;
    float sharpness; bool vulkan_active, pipelines_ready;
    uint64_t frames_presented, swapchain_recreates, fence_timeout_count;
    bool reset_required, swapchain_valid, game;
    char present_info[80];
    double last_pass_ms, pass_ring[W72B_PASS_RING];
    char active_driver[16], last_error[192], vk_lib_path[512];
#if defined(__ANDROID__) || defined(AOTX_TEST_VK)
    void *vk_lib, *native_window; vk_disp_t vk;
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID ahb_props;
    PFN_vkGetSemaphoreFdKHR export_fd;
    VkInstance inst; VkPhysicalDevice phys; VkDevice dev; VkQueue queue; uint32_t q_family;
    VkSurfaceKHR surface; VkSwapchainKHR swapchain; VkFormat sc_format; VkExtent2D extent;
    uint32_t sc_count; VkImageView *sc_views; VkFramebuffer *fbs; VkSemaphore *render_done;
    VkRenderPass render_pass, overwrite_pass; VkSampler sampler; VkDescriptorSetLayout desc_layout;
    VkDescriptorPool desc_pool; VkPipelineLayout pipe_layout;
    VkPipeline pipelines[AOTX_UPSCALE_MODE_COUNT];
    VkCommandPool cmd_pool;
    unsigned next_frame, depth;
    struct upload_slot {
        bool idle;
        VkSemaphore release;
        uint64_t ahb_id;
        VkDescriptorSet desc_set;
        VkCommandBuffer cmd_buf; VkSemaphore img_avail; VkFence fence;
        uint32_t src_w, src_h;
        VkBuffer stg_buf; VkDeviceMemory stg_mem; uint8_t *stg_ptr;
        VkImage src_img; VkDeviceMemory src_mem; VkImageView src_view;
    } frames[3];
#endif
};

static void set_err(aotx_w72b_upscaler_t *u, const char *msg) {
    pthread_mutex_lock(&u->cfg_lock);
    snprintf(u->last_error, sizeof(u->last_error), "%s", msg ? msg : "");
    pthread_mutex_unlock(&u->cfg_lock);
}

static int cmp_dbl(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
void aotx_w72b_game_present(aotx_w72b_upscaler_t *u, bool game) { u->game=game; }
const char *aotx_w72b_present_info(aotx_w72b_upscaler_t *u) { return u->present_info; }
void aotx_w72b_upscaler_preset_dims(aotx_render_preset_t preset, int32_t *w_out, int32_t *h_out) {
    static const int32_t k_dims[AOTX_RENDER_PRESET_COUNT][2] = { {0,0}, {960,540}, {1280,720}, {1600,900}, {1920,1080} };
    uint32_t idx = (uint32_t)preset < AOTX_RENDER_PRESET_COUNT ? (uint32_t)preset : 0u;
    if (w_out) *w_out = k_dims[idx][0];
    if (h_out) *h_out = k_dims[idx][1];
}
void aotx_w72b_upscaler_compute_viewport(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h,
                                         aotx_aspect_mode_t mode, int32_t *vx, int32_t *vy,
                                         uint32_t *vw, uint32_t *vh) {
    if (!dst_w) dst_w = 1u;
    if (!dst_h) dst_h = 1u;
    if (!src_w) src_w = dst_w;
    if (!src_h) src_h = dst_h;
    uint32_t ow = dst_w, oh = dst_h;
    if (mode == AOTX_ASPECT_FILL) {
        ow = dst_w; oh = dst_h;
    } else if (mode == AOTX_ASPECT_NATIVE && src_w <= dst_w && src_h <= dst_h) {
        ow = src_w; oh = src_h;
    } else {
        uint64_t num = src_w, den = src_h;
        if (mode == AOTX_ASPECT_16_9)       { num = 16u; den = 9u; }
        else if (mode == AOTX_ASPECT_16_10) { num = 16u; den = 10u; }
        else if (mode == AOTX_ASPECT_4_3)   { num = 4u;  den = 3u; }
        if ((uint64_t)dst_w * den >= (uint64_t)dst_h * num) {
            oh = dst_h;
            ow = (uint32_t)(((uint64_t)dst_h * num + den / 2u) / den);
        } else {
            ow = dst_w;
            oh = (uint32_t)(((uint64_t)dst_w * den + num / 2u) / num);
        }
    }
    if (ow < 1u) ow = 1u;
    if (ow > dst_w) ow = dst_w;
    if (oh < 1u) oh = 1u;
    if (oh > dst_h) oh = dst_h;
    if (vx) *vx = (int32_t)((dst_w - ow) / 2u);
    if (vy) *vy = (int32_t)((dst_h - oh) / 2u);
    if (vw) *vw = ow;
    if (vh) *vh = oh;
}
aotx_w72b_upscaler_t *aotx_w72b_upscaler_create(void) {
    aotx_w72b_upscaler_t *u = calloc(1, sizeof(*u));
    if (!u) return NULL;
    pthread_mutex_init(&u->cfg_lock, NULL);
    u->active_mode = AOTX_UPSCALE_OFF; u->render_preset = AOTX_RENDER_NATIVE;
    u->active_aspect = AOTX_ASPECT_FIT; u->sharpness = 0.5f;
    snprintf(u->active_driver, sizeof(u->active_driver), "none");
    return u;
}
void aotx_w72b_upscaler_destroy(aotx_w72b_upscaler_t *u) {
    if (!u) return;
    aotx_w72b_upscaler_detach_window(u);
    pthread_mutex_destroy(&u->cfg_lock);
    free(u);
}
int aotx_w72b_upscaler_set_config(aotx_w72b_upscaler_t *u, aotx_upscale_mode_t mode,
                                  float sharpness, aotx_render_preset_t preset) {
    if (!u || (uint32_t)mode >= AOTX_UPSCALE_MODE_COUNT || (uint32_t)preset >= AOTX_RENDER_PRESET_COUNT) return -EINVAL;
    float s = (sharpness != sharpness) ? 0.5f : (sharpness < 0.0f ? 0.0f : (sharpness > 1.0f ? 1.0f : sharpness));
    pthread_mutex_lock(&u->cfg_lock);
    if (u->active_mode != (uint32_t)mode) { u->pass_head = 0; u->pass_count = 0; u->last_pass_ms = 0.0; }
    u->active_mode = (uint32_t)mode; u->render_preset = (uint32_t)preset; u->sharpness = s;
    pthread_mutex_unlock(&u->cfg_lock);
    return 0;
}
int aotx_w72b_upscaler_set_aspect(aotx_w72b_upscaler_t *u, aotx_aspect_mode_t aspect) {
    if (!u || (uint32_t)aspect >= AOTX_ASPECT_MODE_COUNT) return -EINVAL;
    pthread_mutex_lock(&u->cfg_lock);
    u->active_aspect = (uint32_t)aspect;
    pthread_mutex_unlock(&u->cfg_lock);
    return 0;
}
void aotx_w72b_upscaler_reset_mode_stats(aotx_w72b_upscaler_t *u) {
    if (!u) return;
    pthread_mutex_lock(&u->cfg_lock);
    u->pass_head = 0; u->pass_count = 0; u->last_pass_ms = 0.0;
    pthread_mutex_unlock(&u->cfg_lock);
}
void aotx_w72b_upscaler_get_stats(aotx_w72b_upscaler_t *u, aotx_upscaler_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!u) return;
    double ring[W72B_PASS_RING]; uint32_t n = 0;
    pthread_mutex_lock(&u->cfg_lock);
    out->vulkan_active = u->vulkan_active; out->pipelines_ready = u->pipelines_ready;
    out->pipeline_count = u->pipeline_count; out->active_mode = u->active_mode;
    out->render_preset = u->render_preset; out->active_aspect = u->active_aspect;
    out->dst_width = u->dst_width; out->dst_height = u->dst_height;
    out->sharpness = u->sharpness; out->frames_presented = u->frames_presented;
    out->fence_timeout_count = u->fence_timeout_count;
    out->swapchain_recreates = u->swapchain_recreates; out->last_pass_ms = u->last_pass_ms;
    snprintf(out->active_driver, sizeof(out->active_driver), "%s", u->active_driver);
    snprintf(out->last_error, sizeof(out->last_error), "%s", u->last_error);
    n = u->pass_count <= W72B_PASS_RING ? u->pass_count : W72B_PASS_RING;
    if (n) memcpy(ring, u->pass_ring, n * sizeof(double));
    pthread_mutex_unlock(&u->cfg_lock);
    if (n) { qsort(ring, n, sizeof(double), cmp_dbl); out->p50_pass_ms = ring[(50u * n - 1u) / 100u]; out->p99_pass_ms = ring[(99u * n - 1u) / 100u]; }
}

#if !defined(__ANDROID__) && !defined(AOTX_TEST_VK)
int aotx_w72b_upscaler_set_window(aotx_w72b_upscaler_t *u, void *native_window, int32_t width,
                                  int32_t height, const char *vk_lib_path) {
    (void)width; (void)height; (void)vk_lib_path;
    if (!u) return -EINVAL;
    if (!native_window) { aotx_w72b_upscaler_detach_window(u); return 0; }
    set_err(u, "Vulkan ANativeWindow upscaler requires Android");
    return -ENOSYS;
}
void aotx_w72b_upscaler_detach_window(aotx_w72b_upscaler_t *u) {
    if (!u) return;
    pthread_mutex_lock(&u->cfg_lock);
    u->vulkan_active = false; u->pipelines_ready = false; u->pipeline_count = 0; u->dst_width = 0; u->dst_height = 0;
    pthread_mutex_unlock(&u->cfg_lock);
}
int w82c_present_rgba(aotx_w72b_upscaler_t *u, const uint8_t *rgba, uint32_t src_w,
                      uint32_t src_h, uint32_t src_stride, struct w82c_upload *probe) {
    if (!u || !rgba || !src_w || !src_h || src_stride < src_w * 4u) return -EINVAL;
    (void)probe;
    return -ENOSYS;
}
#else /* __ANDROID__ */

#define VK_KILL(fn, h) do { if (h) { u->vk.fn(u->dev, (h), NULL); (h) = VK_NULL_HANDLE; } } while (0)

static uint64_t mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static uint32_t clamp_u32(uint32_t v, uint32_t lo, uint32_t hi) { return v < lo ? lo : (v > hi ? hi : v); }

static int alloc_vk_mem(aotx_w72b_upscaler_t *u, VkMemoryRequirements req, VkMemoryPropertyFlags prop,
                        VkDeviceMemory *out) {
    VkPhysicalDeviceMemoryProperties mp;
    u->vk.GetPhysicalDeviceMemoryProperties(u->phys, &mp);
    int idx = -1;
    for (uint32_t i = 0; i < mp.memoryTypeCount && idx < 0; ++i)
        if ((req.memoryTypeBits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & prop) == prop) idx = (int)i;
    for (uint32_t i = 0; i < mp.memoryTypeCount && idx < 0; ++i)
        if (req.memoryTypeBits & (1u << i)) idx = (int)i;
    if (idx < 0) return -ENOMEM;
    VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, req.size, (uint32_t)idx };
    return u->vk.AllocateMemory(u->dev, &ai, NULL, out) == VK_SUCCESS ? 0 : -EIO;
}

static void destroy_src_resources(aotx_w72b_upscaler_t *u, struct upload_slot *f) {
    if (!u->dev) return;
    VK_KILL(DestroyImageView, f->src_view); VK_KILL(DestroyImage, f->src_img); VK_KILL(FreeMemory, f->src_mem);
    if (f->stg_ptr && f->stg_mem) { u->vk.UnmapMemory(u->dev, f->stg_mem); f->stg_ptr = NULL; }
    VK_KILL(DestroyBuffer, f->stg_buf); VK_KILL(FreeMemory, f->stg_mem);
    VK_KILL(DestroySemaphore, f->release);
    f->ahb_id = 0;
    f->src_w = 0; f->src_h = 0;
}

static void destroy_pipelines_and_rp(aotx_w72b_upscaler_t *u) {
    if (!u->dev) return;
    for (uint32_t i = 0; i < AOTX_UPSCALE_MODE_COUNT; ++i) VK_KILL(DestroyPipeline, u->pipelines[i]);
    VK_KILL(DestroyRenderPass, u->render_pass); VK_KILL(DestroyRenderPass, u->overwrite_pass);
    pthread_mutex_lock(&u->cfg_lock); u->pipelines_ready = false; u->pipeline_count = 0; pthread_mutex_unlock(&u->cfg_lock);
}

static void destroy_swapchain_views(aotx_w72b_upscaler_t *u) {
    if (!u->dev) return;
    for (uint32_t i = 0; i < u->sc_count; ++i) {
        if (u->fbs && u->fbs[i]) u->vk.DestroyFramebuffer(u->dev, u->fbs[i], NULL);
        if (u->sc_views && u->sc_views[i]) u->vk.DestroyImageView(u->dev, u->sc_views[i], NULL);
        if (u->render_done && u->render_done[i]) u->vk.DestroySemaphore(u->dev, u->render_done[i], NULL);
    }
    free(u->fbs); free(u->sc_views); free(u->render_done);
    u->fbs = NULL; u->sc_views = NULL; u->render_done = NULL; u->sc_count = 0;
}

static int load_procs(aotx_w72b_upscaler_t *u, bool dev_lvl) {
    if (!dev_lvl) {
#define LI(f) do { u->vk.f = (PFN_vk##f)u->vk.GetInstanceProcAddr(u->inst, "vk" #f); if (!u->vk.f) return -ENOSYS; } while (0);
        VK_INST_PROCS(LI)
#undef LI
    } else {
#define LD(f) do { u->vk.f = (PFN_vk##f)u->vk.GetDeviceProcAddr(u->dev, "vk" #f); if (!u->vk.f) return -ENOSYS; } while (0);
        VK_DEV_PROCS(LD)
#undef LD
    }
    return 0;
}

static int create_pipelines(aotx_w72b_upscaler_t *u, VkFormat fmt) {
    destroy_pipelines_and_rp(u);
    VkAttachmentDescription att = { 0, fmt, VK_SAMPLE_COUNT_1_BIT, VK_ATTACHMENT_LOAD_OP_CLEAR,
        VK_ATTACHMENT_STORE_OP_STORE, VK_ATTACHMENT_LOAD_OP_DONT_CARE, VK_ATTACHMENT_STORE_OP_DONT_CARE,
        VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR };
    VkAttachmentReference ref = { 0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
    VkSubpassDescription sub = { .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS, .colorAttachmentCount = 1, .pColorAttachments = &ref };
    VkSubpassDependency dep = { VK_SUBPASS_EXTERNAL, 0, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, 0, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, 0 };
    VkRenderPassCreateInfo rpi = { VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, NULL, 0, 1, &att, 1, &sub, 1, &dep };
    VkShaderModule vert = VK_NULL_HANDLE;
    VkShaderModuleCreateInfo vci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof(k_w72b_spv_vert), k_w72b_spv_vert };
    /* Load ops do not affect render-pass compatibility. Clear letterboxes only. */
    if (u->vk.CreateRenderPass(u->dev, &rpi, NULL, &u->render_pass) != VK_SUCCESS) return -EIO;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    if (u->vk.CreateRenderPass(u->dev, &rpi, NULL, &u->overwrite_pass) != VK_SUCCESS ||
        u->vk.CreateShaderModule(u->dev, &vci, NULL, &vert) != VK_SUCCESS) { destroy_pipelines_and_rp(u); return -EIO; }

    static const struct { const uint32_t *code; size_t bytes; } k_frags[AOTX_UPSCALE_MODE_COUNT] = {
        { k_w72b_spv_bilinear, sizeof(k_w72b_spv_bilinear) }, { k_w72b_spv_sgsr1, sizeof(k_w72b_spv_sgsr1) },
        { k_w72b_spv_sgsr1_hq, sizeof(k_w72b_spv_sgsr1_hq) }, { k_w72b_spv_nis, sizeof(k_w72b_spv_nis) },
        { k_w72b_spv_integer, sizeof(k_w72b_spv_integer) }
    };
    VkPipelineVertexInputStateCreateInfo vi = { .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO };
    VkPipelineInputAssemblyStateCreateInfo ia = { .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST };
    VkPipelineViewportStateCreateInfo vp = { .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, .viewportCount = 1, .scissorCount = 1 };
    VkDynamicState dyn_st[2] = { VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR };
    VkPipelineDynamicStateCreateInfo dyn = { VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO, NULL, 0, 2, dyn_st };
    VkPipelineRasterizationStateCreateInfo rs = { .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE, .lineWidth = 1.0f };
    VkPipelineMultisampleStateCreateInfo ms = { .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO, .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT };
    VkPipelineColorBlendAttachmentState cba = { .colorWriteMask = 0xfu };
    VkPipelineColorBlendStateCreateInfo cb = { .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO, .attachmentCount = 1, .pAttachments = &cba };

    int rc = 0;
    for (uint32_t m = 0; m < AOTX_UPSCALE_MODE_COUNT; ++m) {
        VkShaderModule frag = VK_NULL_HANDLE;
        VkShaderModuleCreateInfo fci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, k_frags[m].bytes, k_frags[m].code };
        if (u->vk.CreateShaderModule(u->dev, &fci, NULL, &frag) != VK_SUCCESS) { rc = -EIO; break; }
        VkPipelineShaderStageCreateInfo stages[2] = {
            { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, vert, "main", NULL },
            { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_FRAGMENT_BIT, frag, "main", NULL }
        };
        VkGraphicsPipelineCreateInfo gpci = { .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
            .stageCount = 2, .pStages = stages, .pVertexInputState = &vi, .pInputAssemblyState = &ia,
            .pViewportState = &vp, .pRasterizationState = &rs, .pMultisampleState = &ms, .pColorBlendState = &cb,
            .pDynamicState = &dyn, .layout = u->pipe_layout, .renderPass = u->render_pass, .basePipelineIndex = -1 };
        VkResult vr = u->vk.CreateGraphicsPipelines(u->dev, VK_NULL_HANDLE, 1, &gpci, NULL, &u->pipelines[m]);
        u->vk.DestroyShaderModule(u->dev, frag, NULL);
        if (vr != VK_SUCCESS) { rc = -EIO; break; }
    }
    u->vk.DestroyShaderModule(u->dev, vert, NULL);
    if (rc != 0) { destroy_pipelines_and_rp(u); return rc; }
    pthread_mutex_lock(&u->cfg_lock); u->pipelines_ready = true; u->pipeline_count = AOTX_UPSCALE_MODE_COUNT; pthread_mutex_unlock(&u->cfg_lock);
    return 0;
}

static int create_swapchain(aotx_w72b_upscaler_t *u, uint32_t req_w, uint32_t req_h) {
    VkSurfaceCapabilitiesKHR caps; uint32_t nf = 0;
    if (u->vk.GetPhysicalDeviceSurfaceCapabilitiesKHR(u->phys, u->surface, &caps) != VK_SUCCESS ||
        u->vk.GetPhysicalDeviceSurfaceFormatsKHR(u->phys, u->surface, &nf, NULL) != VK_SUCCESS || !nf) return -EIO;
    VkSurfaceFormatKHR *fmts = calloc(nf, sizeof(*fmts));
    if (!fmts) return -ENOMEM;
    if (u->vk.GetPhysicalDeviceSurfaceFormatsKHR(u->phys, u->surface, &nf, fmts) != VK_SUCCESS || !nf) { free(fmts); return -EIO; }
    VkSurfaceFormatKHR chosen = fmts[0];
    if (nf == 1 && chosen.format == VK_FORMAT_UNDEFINED) chosen.format = VK_FORMAT_R8G8B8A8_UNORM;
    for (uint32_t i = 0; i < nf; ++i)
        if (fmts[i].format == VK_FORMAT_R8G8B8A8_UNORM || fmts[i].format == VK_FORMAT_B8G8R8A8_UNORM) { chosen = fmts[i]; break; }
    free(fmts);

    VkExtent2D ext = caps.currentExtent;
    if (ext.width == UINT32_MAX) {
        ext.width = clamp_u32(req_w ? req_w : 1280u, caps.minImageExtent.width, caps.maxImageExtent.width);
        ext.height = clamp_u32(req_h ? req_h : 720u, caps.minImageExtent.height, caps.maxImageExtent.height);
    }
    if (!ext.width || !ext.height) return -EAGAIN;
    uint32_t img_cnt = caps.minImageCount + 1u;
    if (u->game && img_cnt < 3) img_cnt = 3;
    if (caps.maxImageCount && img_cnt > caps.maxImageCount) img_cnt = caps.maxImageCount;
    VkCompositeAlphaFlagsKHR ab = caps.supportedCompositeAlpha;
    VkCompositeAlphaFlagBitsKHR alpha = (ab & VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR)
        ? VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR : (VkCompositeAlphaFlagBitsKHR)(ab & (0u - ab));
    VkSurfaceTransformFlagBitsKHR xform = (caps.supportedTransforms & VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR)
        ? VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR : caps.currentTransform;

    VkPresentModeKHR modes[16], present = VK_PRESENT_MODE_FIFO_KHR;
    uint32_t nm = 16;
    VkResult mr = u->vk.GetPhysicalDeviceSurfacePresentModesKHR ?
        u->vk.GetPhysicalDeviceSurfacePresentModesKHR(u->phys, u->surface, &nm, modes) : VK_ERROR_EXTENSION_NOT_PRESENT;
    if (mr == VK_SUCCESS || mr == VK_INCOMPLETE)
        for (uint32_t i = 0; i < nm; ++i) {
            if (modes[i] == VK_PRESENT_MODE_MAILBOX_KHR) { present = modes[i]; break; }
            if (u->game && modes[i] == VK_PRESENT_MODE_IMMEDIATE_KHR) present = modes[i];
        }
    VkSwapchainKHR old_sc = u->swapchain, new_sc = VK_NULL_HANDLE;
    VkSwapchainCreateInfoKHR sci = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = u->surface,
        .minImageCount = img_cnt, .imageFormat = chosen.format, .imageColorSpace = chosen.colorSpace,
        .imageExtent = ext, .imageArrayLayers = 1, .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE, .preTransform = xform, .compositeAlpha = alpha,
        .presentMode = present, .clipped = VK_TRUE, .oldSwapchain = old_sc };
    VkResult vr = u->vk.CreateSwapchainKHR(u->dev, &sci, NULL, &new_sc);
    if (old_sc) u->vk.DestroySwapchainKHR(u->dev, old_sc, NULL);
    u->swapchain = (vr == VK_SUCCESS) ? new_sc : VK_NULL_HANDLE;
    if (vr != VK_SUCCESS) return -EIO;
    if (!u->render_pass || u->sc_format != chosen.format) {
        if (create_pipelines(u, chosen.format) != 0) return -EIO;
        u->sc_format = chosen.format;
    }
    uint32_t cnt = 0;
    if (u->vk.GetSwapchainImagesKHR(u->dev, u->swapchain, &cnt, NULL) != VK_SUCCESS || !cnt) return -EIO;
    VkImage *imgs = calloc(cnt, sizeof(*imgs));
    u->sc_views = calloc(cnt, sizeof(*u->sc_views)); u->fbs = calloc(cnt, sizeof(*u->fbs));
    u->render_done = calloc(cnt, sizeof(*u->render_done));
    if (!imgs || !u->sc_views || !u->fbs || !u->render_done) { free(imgs); return -ENOMEM; }
    u->sc_count = cnt;
    snprintf(u->present_info,sizeof(u->present_info),"mode=%s images=%u slots=%u",
             present == VK_PRESENT_MODE_MAILBOX_KHR ? "MAILBOX" : present == VK_PRESENT_MODE_IMMEDIATE_KHR ? "IMMEDIATE" : "FIFO", cnt, u->depth);
    if (u->vk.GetSwapchainImagesKHR(u->dev, u->swapchain, &cnt, imgs) != VK_SUCCESS || cnt != u->sc_count) { free(imgs); return -EIO; }
    VkSemaphoreCreateInfo smi = { .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    for (uint32_t i = 0; i < cnt; ++i) {
        VkImageViewCreateInfo iv = { .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = imgs[i],
            .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = chosen.format,
            .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
        VkFramebufferCreateInfo fbi = { VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, NULL, 0, u->render_pass,
            1, &u->sc_views[i], ext.width, ext.height, 1 };
        if (u->vk.CreateImageView(u->dev, &iv, NULL, &u->sc_views[i]) != VK_SUCCESS ||
            u->vk.CreateSemaphore(u->dev, &smi, NULL, &u->render_done[i]) != VK_SUCCESS ||
            u->vk.CreateFramebuffer(u->dev, &fbi, NULL, &u->fbs[i]) != VK_SUCCESS) {
            free(imgs); return -EIO;
        }
    }
    free(imgs);
    u->extent = ext;
    pthread_mutex_lock(&u->cfg_lock); u->dst_width = ext.width; u->dst_height = ext.height; pthread_mutex_unlock(&u->cfg_lock);
    return 0;
}

static int gpu_error(aotx_w72b_upscaler_t *u, const char *why) {
    u->reset_required = true; set_err(u, why); return -EIO;
}
static int build_swapchain(aotx_w72b_upscaler_t *u, uint32_t w, uint32_t h) {
    u->swapchain_valid = false;
    if (u->vk.DeviceWaitIdle(u->dev) != VK_SUCCESS) return gpu_error(u, "swapchain idle");
    destroy_swapchain_views(u);
    int rc = create_swapchain(u, w, h);
    if (rc) {
        destroy_swapchain_views(u); VK_KILL(DestroySwapchainKHR, u->swapchain);
        u->extent = (VkExtent2D){w,h};
        pthread_mutex_lock(&u->cfg_lock); u->dst_width = u->dst_height = 0; pthread_mutex_unlock(&u->cfg_lock);
    } else {
        u->swapchain_valid = true;
        if (u->vulkan_active) {
            pthread_mutex_lock(&u->cfg_lock); ++u->swapchain_recreates; pthread_mutex_unlock(&u->cfg_lock);
        }
    }
    return rc;
}
static int wait_frame(aotx_w72b_upscaler_t *u, struct upload_slot *f) {
    if (f->idle) return 0;
    VkResult r = u->vk.WaitForFences(u->dev, 1, &f->fence, VK_TRUE, 2000000000ULL);
    if (r == VK_SUCCESS) { f->idle = true; return 0; }
    if (r != VK_TIMEOUT) return gpu_error(u, r == VK_ERROR_DEVICE_LOST ? "device lost" : "fence wait");
    pthread_mutex_lock(&u->cfg_lock); ++u->fence_timeout_count; pthread_mutex_unlock(&u->cfg_lock);
    return -EAGAIN;
}
static int ensure_src_resources(aotx_w72b_upscaler_t *u, struct upload_slot *f, uint32_t w, uint32_t h) {
    if (f->src_w == w && f->src_h == h && f->src_view && f->stg_ptr) return 0;
    destroy_src_resources(u, f); /* this slot is idle; the other slot may still be sampling */
    VkDeviceSize bytes = (VkDeviceSize)w * (VkDeviceSize)h * 4u;
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, bytes, VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VkMemoryRequirements breq, ireq;
    if (u->vk.CreateBuffer(u->dev, &bci, NULL, &f->stg_buf) != VK_SUCCESS) goto fail;
    u->vk.GetBufferMemoryRequirements(u->dev, f->stg_buf, &breq);
    if (alloc_vk_mem(u, breq, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, &f->stg_mem) != 0 ||
        u->vk.BindBufferMemory(u->dev, f->stg_buf, f->stg_mem, 0) != VK_SUCCESS ||
        u->vk.MapMemory(u->dev, f->stg_mem, 0, bytes, 0, (void **)&f->stg_ptr) != VK_SUCCESS) goto fail;
    VkImageCreateInfo ici = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, NULL, 0, VK_IMAGE_TYPE_2D, VK_FORMAT_R8G8B8A8_UNORM,
        { w, h, 1 }, 1, 1, VK_SAMPLE_COUNT_1_BIT, VK_IMAGE_TILING_OPTIMAL,
        VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_SAMPLED_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL, VK_IMAGE_LAYOUT_UNDEFINED };
    if (u->vk.CreateImage(u->dev, &ici, NULL, &f->src_img) != VK_SUCCESS) goto fail;
    u->vk.GetImageMemoryRequirements(u->dev, f->src_img, &ireq);
    VkImageViewCreateInfo iv = { .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = f->src_img,
        .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = VK_FORMAT_R8G8B8A8_UNORM,
        .subresourceRange = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
    if (alloc_vk_mem(u, ireq, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, &f->src_mem) != 0 ||
        u->vk.BindImageMemory(u->dev, f->src_img, f->src_mem, 0) != VK_SUCCESS ||
        u->vk.CreateImageView(u->dev, &iv, NULL, &f->src_view) != VK_SUCCESS) goto fail;
    VkDescriptorImageInfo dii = { u->sampler, f->src_view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL };
    VkWriteDescriptorSet wds = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, f->desc_set, 0, 0, 1,
        VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, &dii, NULL, NULL };
    u->vk.UpdateDescriptorSets(u->dev, 1, &wds, 0, NULL);
    f->src_w = w; f->src_h = h; return 0;
fail:
    destroy_src_resources(u, f); return -EIO;
}

/* An imported AHB is retained by its dedicated allocation. Reuse that
 * allocation only for the same system-wide buffer ID, on an idle slot. */
static int import_ahb(aotx_w72b_upscaler_t *u, struct upload_slot *f,
                      struct AHardwareBuffer *ahb, uint64_t id, uint32_t w, uint32_t h) {
    if (!u->ahb_props || !u->export_fd) return -ENOTSUP;
    if (id && f->ahb_id==id && f->src_w==w && f->src_h==h && f->release) return 0;
    VkAndroidHardwareBufferFormatPropertiesANDROID fmt = {
        .sType=VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID };
    VkAndroidHardwareBufferPropertiesANDROID props = {
        .sType=VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID, .pNext=&fmt };
    VkFormatFeatureFlags need = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT;
    if (u->ahb_props(u->dev,ahb,&props)!=VK_SUCCESS || !props.memoryTypeBits ||
        (fmt.format!=VK_FORMAT_R8G8B8A8_UNORM && fmt.format!=VK_FORMAT_B8G8R8A8_UNORM) ||
        (fmt.formatFeatures & need)!=need) return -ENOTSUP;
    destroy_src_resources(u,f);
    VkExternalMemoryImageCreateInfo ext = { VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
        NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID };
    VkImageCreateInfo ci = { .sType=VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .pNext=&ext,
        .imageType=VK_IMAGE_TYPE_2D, .format=fmt.format, .extent={w,h,1}, .mipLevels=1, .arrayLayers=1,
        .samples=VK_SAMPLE_COUNT_1_BIT, .tiling=VK_IMAGE_TILING_OPTIMAL, .usage=VK_IMAGE_USAGE_SAMPLED_BIT };
    if (u->vk.CreateImage(u->dev,&ci,NULL,&f->src_img)!=VK_SUCCESS) goto fail;
    VkMemoryDedicatedAllocateInfo dedicated = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
        NULL, f->src_img, VK_NULL_HANDLE };
    VkImportAndroidHardwareBufferInfoANDROID imp = { VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID,
        &dedicated, ahb };
    VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &imp, props.allocationSize,
        (uint32_t)__builtin_ctz(props.memoryTypeBits) };
    VkImageViewCreateInfo iv = { .sType=VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image=f->src_img,
        .viewType=VK_IMAGE_VIEW_TYPE_2D, .format=fmt.format, .subresourceRange={VK_IMAGE_ASPECT_COLOR_BIT,0,1,0,1} };
    if (u->vk.AllocateMemory(u->dev,&ai,NULL,&f->src_mem)!=VK_SUCCESS ||
        u->vk.BindImageMemory(u->dev,f->src_img,f->src_mem,0)!=VK_SUCCESS ||
        u->vk.CreateImageView(u->dev,&iv,NULL,&f->src_view)!=VK_SUCCESS) goto fail;
    VkExportSemaphoreCreateInfo es = { VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO, NULL,
        VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT };
    VkSemaphoreCreateInfo sc = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &es, 0 };
    if (u->vk.CreateSemaphore(u->dev,&sc,NULL,&f->release)!=VK_SUCCESS) goto fail;
    VkDescriptorImageInfo image = { u->sampler, f->src_view, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL };
    VkWriteDescriptorSet wr = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, f->desc_set, 0, 0, 1,
        VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, &image, NULL, NULL };
    u->vk.UpdateDescriptorSets(u->dev,1,&wr,0,NULL);
    f->src_w=w; f->src_h=h; f->ahb_id=id;
    return 0;
fail:
    destroy_src_resources(u,f); return -EIO;
}

/* The synchronous reader acquisition already waited for the producer.
 * FOREIGN ownership, not a transfer copy, preserves the Android contents. */
static void foreign_barrier(aotx_w72b_upscaler_t *u, struct upload_slot *f, bool acquire) {
    VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL,
        acquire ? 0 : VK_ACCESS_SHADER_READ_BIT, acquire ? VK_ACCESS_SHADER_READ_BIT : 0,
        acquire ? VK_IMAGE_LAYOUT_UNDEFINED : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
        acquire ? VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL : VK_IMAGE_LAYOUT_GENERAL,
        acquire ? VK_QUEUE_FAMILY_FOREIGN_EXT : u->q_family,
        acquire ? u->q_family : VK_QUEUE_FAMILY_FOREIGN_EXT,
        f->src_img, {VK_IMAGE_ASPECT_COLOR_BIT,0,1,0,1} };
    u->vk.CmdPipelineBarrier(f->cmd_buf,
        acquire ? VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT : VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
        acquire ? VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT : VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
        0,0,NULL,0,NULL,1,&b);
}

static void barrier_src(aotx_w72b_upscaler_t *u, struct upload_slot *f, VkImageLayout old_l, VkImageLayout new_l,
                        VkAccessFlags src_a, VkAccessFlags dst_a,
                        VkPipelineStageFlags src_s, VkPipelineStageFlags dst_s) {
    VkImageMemoryBarrier b = { VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, NULL, src_a, dst_a, old_l, new_l,
        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, f->src_img, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
    u->vk.CmdPipelineBarrier(f->cmd_buf, src_s, dst_s, 0, 0, NULL, 0, NULL, 1, &b);
}

void aotx_w72b_upscaler_detach_window(aotx_w72b_upscaler_t *u) {
    if (!u) return;
    if (u->dev) {
        /* A partially loaded dispatch has issued no work. Lost devices permit destruction. */
        if (u->vk.DeviceWaitIdle) {
            VkResult idle = u->vk.DeviceWaitIdle(u->dev);
            if (idle != VK_SUCCESS && idle != VK_ERROR_DEVICE_LOST) { gpu_error(u, "detach idle"); return; }
        }
        for (unsigned i = 0; i < u->depth; ++i) {
            struct upload_slot *f = &u->frames[i];
            destroy_src_resources(u, f);
            VK_KILL(DestroySemaphore, f->img_avail); VK_KILL(DestroyFence, f->fence);
        }
        destroy_swapchain_views(u);
        VK_KILL(DestroySwapchainKHR, u->swapchain); destroy_pipelines_and_rp(u);
        VK_KILL(DestroyPipelineLayout, u->pipe_layout); VK_KILL(DestroyDescriptorPool, u->desc_pool);
        VK_KILL(DestroyDescriptorSetLayout, u->desc_layout); VK_KILL(DestroySampler, u->sampler);
        VK_KILL(DestroyCommandPool, u->cmd_pool);
        if (u->vk.DestroyDevice) u->vk.DestroyDevice(u->dev, NULL);
        u->dev = VK_NULL_HANDLE; u->queue = VK_NULL_HANDLE; memset(u->frames, 0, sizeof(u->frames)); u->next_frame = 0;
    }
    if (u->surface && u->inst && u->vk.DestroySurfaceKHR) { u->vk.DestroySurfaceKHR(u->inst, u->surface, NULL); u->surface = VK_NULL_HANDLE; }
    if (u->inst && u->vk.DestroyInstance) { u->vk.DestroyInstance(u->inst, NULL); u->inst = VK_NULL_HANDLE; }
    if (u->vk_lib) { dlclose(u->vk_lib); u->vk_lib = NULL; }
    memset(&u->vk, 0, sizeof(u->vk));
    u->reset_required = u->swapchain_valid = false;
    u->native_window = NULL; u->phys = VK_NULL_HANDLE; u->sc_format = VK_FORMAT_UNDEFINED;
    pthread_mutex_lock(&u->cfg_lock);
    u->vulkan_active = false; u->pipelines_ready = false; u->pipeline_count = 0; u->dst_width = 0; u->dst_height = 0;
    pthread_mutex_unlock(&u->cfg_lock);
}

int aotx_w72b_upscaler_set_window(aotx_w72b_upscaler_t *u, void *native_window, int32_t width,
                                  int32_t height, const char *vk_lib_path) {
    if (!u) return -EINVAL;
    if (!native_window) { aotx_w72b_upscaler_detach_window(u); return 0; }
    const char *lib = (vk_lib_path && vk_lib_path[0]) ? vk_lib_path : "libvulkan.so";
    if (!u->reset_required && u->vulkan_active && u->native_window == native_window && strcmp(u->vk_lib_path, lib) == 0) {
        int rc = build_swapchain(u, width > 0 ? (uint32_t)width : 0u, height > 0 ? (uint32_t)height : 0u);
        if (rc == 0) { pthread_mutex_lock(&u->cfg_lock); u->swapchain_recreates++; pthread_mutex_unlock(&u->cfg_lock); }
        return rc;
    }
    aotx_w72b_upscaler_detach_window(u);

    if (u->dev) return -EBUSY;
    u->vk_lib = dlopen(lib, RTLD_NOW | RTLD_LOCAL);
    if (!u->vk_lib) { set_err(u, "dlopen libvulkan failed"); return -ENOENT; }
    *(void **)(&u->vk.GetInstanceProcAddr) = dlsym(u->vk_lib, "vkGetInstanceProcAddr");
    if (!u->vk.GetInstanceProcAddr) *(void **)(&u->vk.GetInstanceProcAddr) = dlsym(u->vk_lib, "vk_icdGetInstanceProcAddr");
    if (!u->vk.GetInstanceProcAddr ||
        !(u->vk.CreateInstance = (PFN_vkCreateInstance)u->vk.GetInstanceProcAddr(NULL, "vkCreateInstance"))) {
        set_err(u, "missing vkGetInstanceProcAddr/vkCreateInstance"); goto fail;
    }
    static const char *const k_iext[2] = { VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_ANDROID_SURFACE_EXTENSION_NAME };
    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "aotx64_upscaler", .apiVersion = VK_API_VERSION_1_0 };
    PFN_vkEnumerateInstanceVersion version = (PFN_vkEnumerateInstanceVersion)
        u->vk.GetInstanceProcAddr(NULL,"vkEnumerateInstanceVersion");
    uint32_t api=0;
    if (version && version(&api)==VK_SUCCESS && api>=VK_API_VERSION_1_1) app.apiVersion=VK_API_VERSION_1_1;
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
        .enabledExtensionCount = 2, .ppEnabledExtensionNames = k_iext };
    VkAndroidSurfaceCreateInfoKHR asci = { .sType = VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR,
        .window = (struct ANativeWindow *)native_window };
    if (u->vk.CreateInstance(&ici, NULL, &u->inst) != VK_SUCCESS || load_procs(u, false) != 0 ||
        u->vk.CreateAndroidSurfaceKHR(u->inst, &asci, NULL, &u->surface) != VK_SUCCESS) {
        set_err(u, "instance/surface init failed"); goto fail;
    }

    uint32_t nd = 0;
    if (u->vk.EnumeratePhysicalDevices(u->inst, &nd, NULL) != VK_SUCCESS || !nd) { set_err(u, "no Vulkan GPU"); goto fail; }
    VkPhysicalDevice devs[8]; uint32_t n = nd > 8u ? 8u : nd;
    u->vk.EnumeratePhysicalDevices(u->inst, &n, devs);
    bool found = false;
    for (uint32_t d = 0; d < n && !found; ++d) {
        uint32_t qn = 0; u->vk.GetPhysicalDeviceQueueFamilyProperties(devs[d], &qn, NULL);
        VkQueueFamilyProperties *qp = qn ? calloc(qn, sizeof(*qp)) : NULL;
        if (!qp) continue;
        u->vk.GetPhysicalDeviceQueueFamilyProperties(devs[d], &qn, qp);
        for (uint32_t q = 0; q < qn; ++q) {
            VkBool32 sup = VK_FALSE; u->vk.GetPhysicalDeviceSurfaceSupportKHR(devs[d], q, u->surface, &sup);
            if ((qp[q].queueFlags & VK_QUEUE_GRAPHICS_BIT) && sup == VK_TRUE) { u->phys = devs[d]; u->q_family = q; found = true; break; }
        }
        free(qp);
    }
    if (!found) { set_err(u, "no graphics+present queue"); goto fail; }

    float prio = 1.0f; static const char *const k_dext[] = { VK_KHR_SWAPCHAIN_EXTENSION_NAME,
        VK_ANDROID_EXTERNAL_MEMORY_ANDROID_HARDWARE_BUFFER_EXTENSION_NAME,
        VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME, VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME };
    VkDeviceQueueCreateInfo dqci = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = u->q_family, .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &dqci, .enabledExtensionCount = 1, .ppEnabledExtensionNames = k_dext };
    u->ahb_props = NULL; u->export_fd = NULL;
    bool external = false;
#ifdef __ANDROID__
    if (app.apiVersion>=VK_API_VERSION_1_1) {
        dci.enabledExtensionCount=sizeof(k_dext)/sizeof(*k_dext);
        external = u->vk.CreateDevice(u->phys,&dci,NULL,&u->dev)==VK_SUCCESS;
        dci.enabledExtensionCount=1;
    }
#endif
    if ((!external && u->vk.CreateDevice(u->phys, &dci, NULL, &u->dev) != VK_SUCCESS) || load_procs(u, true) != 0) {
        set_err(u, "device init failed"); goto fail;
    }
    if (external) {
        u->ahb_props=(PFN_vkGetAndroidHardwareBufferPropertiesANDROID)
            u->vk.GetDeviceProcAddr(u->dev,"vkGetAndroidHardwareBufferPropertiesANDROID");
        u->export_fd=(PFN_vkGetSemaphoreFdKHR)u->vk.GetDeviceProcAddr(u->dev,"vkGetSemaphoreFdKHR");
    }
    u->vk.GetDeviceQueue(u->dev, u->q_family, 0, &u->queue);

    VkCommandPoolCreateInfo cpci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, u->q_family };
    VkSemaphoreCreateInfo smi = { .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO };
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, VK_FENCE_CREATE_SIGNALED_BIT };
    VkSamplerCreateInfo sci = { .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO, .magFilter = VK_FILTER_LINEAR,
        .minFilter = VK_FILTER_LINEAR, .mipmapMode = VK_SAMPLER_MIPMAP_MODE_NEAREST,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE, .addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE };
    VkDescriptorSetLayoutBinding dsb = { 0, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL };
    VkDescriptorSetLayoutCreateInfo dslci = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 1, &dsb };
    u->depth = u->game ? 3 : 2;
    VkDescriptorPoolSize dps = { VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, u->depth };
    VkDescriptorPoolCreateInfo dpci = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, u->depth, 1, &dps };
    if (u->vk.CreateCommandPool(u->dev, &cpci, NULL, &u->cmd_pool) != VK_SUCCESS) { set_err(u, "cmd pool"); goto fail; }
    VkCommandBufferAllocateInfo cbai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, u->cmd_pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    if (u->vk.CreateSampler(u->dev, &sci, NULL, &u->sampler) != VK_SUCCESS ||
        u->vk.CreateDescriptorSetLayout(u->dev, &dslci, NULL, &u->desc_layout) != VK_SUCCESS ||
        u->vk.CreateDescriptorPool(u->dev, &dpci, NULL, &u->desc_pool) != VK_SUCCESS) { set_err(u, "device resources failed"); goto fail; }
    VkDescriptorSetAllocateInfo dsai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, u->desc_pool, 1, &u->desc_layout };
    VkPushConstantRange pcr = { VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(w72b_push_const_t) };
    VkPipelineLayoutCreateInfo plci = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &u->desc_layout, 1, &pcr };
    for (unsigned i = 0; i < u->depth; ++i) {
        struct upload_slot *f = &u->frames[i];
        if (u->vk.AllocateCommandBuffers(u->dev, &cbai, &f->cmd_buf) != VK_SUCCESS ||
            u->vk.CreateSemaphore(u->dev, &smi, NULL, &f->img_avail) != VK_SUCCESS ||
            u->vk.CreateFence(u->dev, &fci, NULL, &f->fence) != VK_SUCCESS ||
            u->vk.AllocateDescriptorSets(u->dev, &dsai, &f->desc_set) != VK_SUCCESS) {
            set_err(u, "upload slot"); goto fail;
        }
        f->idle = true; /* new fence starts signalled */
    }
    if (u->vk.CreatePipelineLayout(u->dev, &plci, NULL, &u->pipe_layout) != VK_SUCCESS ||
        build_swapchain(u, width > 0 ? (uint32_t)width : 0u, height > 0 ? (uint32_t)height : 0u) != 0) { set_err(u, "layout/swapchain init failed"); goto fail; }
    u->native_window = native_window; snprintf(u->vk_lib_path, sizeof(u->vk_lib_path), "%s", lib);
    pthread_mutex_lock(&u->cfg_lock);
    u->vulkan_active = true; u->last_error[0] = '\0';
    snprintf(u->active_driver, sizeof(u->active_driver), "%s", strcmp(lib, "libvulkan.so") == 0 ? "system" : "turnip");
    pthread_mutex_unlock(&u->cfg_lock);
    return 0;
fail:
    aotx_w72b_upscaler_detach_window(u); return -EIO;
}

static void drain_ahb_release_on_err(aotx_w72b_upscaler_t *u, int *release_fd) {
    VkResult wr = u->vk.DeviceWaitIdle(u->dev);
    if (wr == VK_SUCCESS) {
        for (unsigned i = 0; i < u->depth; ++i) u->frames[i].idle = true;
    }
    if (release_fd && *release_fd >= 0) {
        if (wr != VK_SUCCESS) {
            struct pollfd pfd = { *release_fd, POLLIN, 0 };
            int pr;
            do { pr = poll(&pfd, 1, 2000); } while (pr < 0 && errno == EINTR);
        }
        close(*release_fd);
        *release_fd = -1;
    }
}

static int present_source(aotx_w72b_upscaler_t *u, const uint8_t *rgba, uint32_t src_w,
                          uint32_t src_h, uint32_t src_stride, struct w82c_upload *probe,
                          struct AHardwareBuffer *ahb, uint64_t id, int *release_fd) {
    if (!u || (!rgba && !ahb) || !src_w || !src_h || src_stride < src_w * 4u) return -EINVAL;
    if (!u->vulkan_active || !u->dev) return -ENODEV;
    if (u->reset_required) {
        char lib[sizeof(u->vk_lib_path)]; memcpy(lib, u->vk_lib_path, sizeof(lib));
        int rc = aotx_w72b_upscaler_set_window(u, u->native_window, u->extent.width, u->extent.height, lib);
        if (rc) return rc;
    }
    /* Acquire semaphores belong to slots; present semaphores to swapchain images. */
    struct upload_slot *f = &u->frames[u->next_frame];
    uint64_t t0 = mono_ns();
    int wait = wait_frame(u, f); if (wait) return wait;
    if (!u->swapchain_valid && build_swapchain(u, u->extent.width, u->extent.height)) return -EIO;

    pthread_mutex_lock(&u->cfg_lock);
    uint32_t mode = u->active_mode < AOTX_UPSCALE_MODE_COUNT ? u->active_mode : 0u;
    uint32_t aspect = u->active_aspect < AOTX_ASPECT_MODE_COUNT ? u->active_aspect : 0u;
    float sharp = u->sharpness;
    pthread_mutex_unlock(&u->cfg_lock);

    if (ahb) {
        int rc = import_ahb(u,f,ahb,id,src_w,src_h);
        if (rc) return rc;
    } else if (ensure_src_resources(u, f, src_w, src_h) != 0) { set_err(u, "src alloc failed"); return -EIO; }

    uint32_t img_idx = 0;
    VkResult ar = u->vk.AcquireNextImageKHR(u->dev, u->swapchain, 1000000000ULL, f->img_avail, VK_NULL_HANDLE, &img_idx);
    if (ar == VK_ERROR_OUT_OF_DATE_KHR) {
        if (build_swapchain(u, u->extent.width, u->extent.height) != 0) return -EIO;
        ar = u->vk.AcquireNextImageKHR(u->dev, u->swapchain, 1000000000ULL, f->img_avail, VK_NULL_HANDLE, &img_idx);
    }
    if ((ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) || img_idx >= u->sc_count) return gpu_error(u, "acquire failed");

    if (!ahb) {
        size_t row_bytes = (size_t)src_w * 4u;
        if (src_stride == row_bytes) memcpy(f->stg_ptr, rgba, row_bytes * src_h);
        else for (uint32_t y = 0; y < src_h; ++y) memcpy(f->stg_ptr + (size_t)y * row_bytes, rgba + (size_t)y * src_stride, row_bytes);

        /* Measure the actual coherent staging bytes, after SHM copy, before GPU upload. */
        if (probe) {
            probe->rgb = w82c_pixels(f->stg_ptr, src_w, src_h, row_bytes, 4);
            probe->aspect = aspect; probe->mode = mode; probe->staged = true;
        }
    }
    if (u->vk.ResetCommandBuffer(f->cmd_buf, 0) != VK_SUCCESS) return gpu_error(u, "cmd reset");
    VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, NULL };
    if (u->vk.BeginCommandBuffer(f->cmd_buf, &bi) != VK_SUCCESS) return gpu_error(u, "cmd begin");
    if (ahb) foreign_barrier(u,f,true);
    else {
        barrier_src(u, f, VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 0, VK_ACCESS_TRANSFER_WRITE_BIT,
                    VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
        VkBufferImageCopy reg = { .imageSubresource = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1 }, .imageExtent = { src_w, src_h, 1 } };
        u->vk.CmdCopyBufferToImage(f->cmd_buf, f->stg_buf, f->src_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);
        barrier_src(u, f, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                    VK_ACCESS_TRANSFER_WRITE_BIT, VK_ACCESS_SHADER_READ_BIT,
                    VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT);

    }
    VkClearValue clr = { .color = { .float32 = { 0.0f, 0.0f, 0.0f, 1.0f } } };
    VkRenderPassBeginInfo rbi = { VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, NULL, u->render_pass, u->fbs[img_idx], { {0, 0}, u->extent }, 1, &clr };
    int32_t vx = 0, vy = 0; uint32_t vw = u->extent.width, vh = u->extent.height;
    aotx_w72b_upscaler_compute_viewport(src_w, src_h, u->extent.width, u->extent.height,
                                        (aotx_aspect_mode_t)aspect, &vx, &vy, &vw, &vh);
    if (vw == u->extent.width && vh == u->extent.height) rbi.renderPass = u->overwrite_pass;
    u->vk.CmdBeginRenderPass(f->cmd_buf, &rbi, VK_SUBPASS_CONTENTS_INLINE);
    VkViewport vp = { (float)vx, (float)vy, (float)vw, (float)vh, 0.0f, 1.0f };
    VkRect2D sc = { { vx, vy }, { vw, vh } };
    u->vk.CmdSetViewport(f->cmd_buf, 0, 1, &vp); u->vk.CmdSetScissor(f->cmd_buf, 0, 1, &sc);
    u->vk.CmdBindPipeline(f->cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, u->pipelines[mode]);
    u->vk.CmdBindDescriptorSets(f->cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, u->pipe_layout, 0, 1, &f->desc_set, 0, NULL);
    w72b_push_const_t pc = { (float)src_w, (float)src_h, (float)vw, (float)vh,
        1.0f / (float)src_w, 1.0f / (float)src_h, sharp, mode };
    u->vk.CmdPushConstants(f->cmd_buf, u->pipe_layout, VK_SHADER_STAGE_FRAGMENT_BIT, 0, sizeof(pc), &pc);
    u->vk.CmdDraw(f->cmd_buf, 3, 1, 0, 0); u->vk.CmdEndRenderPass(f->cmd_buf);
    if (ahb) foreign_barrier(u,f,false);
    if (u->vk.EndCommandBuffer(f->cmd_buf) != VK_SUCCESS) return gpu_error(u, "cmd end");

    VkPipelineStageFlags ws = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    VkSemaphore done[2] = { u->render_done[img_idx], f->release };
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, 1, &f->img_avail, &ws, 1, &f->cmd_buf, ahb ? 2u : 1u, done };
    if (u->vk.ResetFences(u->dev, 1, &f->fence) != VK_SUCCESS ||
        u->vk.QueueSubmit(u->queue, 1, &si, f->fence) != VK_SUCCESS) return gpu_error(u, "submit failed");
    f->idle = false;
    if (ahb) {
        VkSemaphoreGetFdInfoKHR get = { VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR,
            NULL, f->release, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT };
        int exp_fd = -1;
        VkResult er = u->export_fd(u->dev, &get, &exp_fd);
        if (er != VK_SUCCESS) {
            /* Failed export is exceptional. Close any fd from non-conforming ICD
             * and drain before allowing buffer reuse. */
            if (exp_fd >= 0) close(exp_fd);
            VkResult wr = u->vk.DeviceWaitIdle(u->dev);
            if (release_fd) *release_fd = -1;
            if (wr == VK_SUCCESS) {
                for (unsigned i = 0; i < u->depth; ++i) u->frames[i].idle = true;
                f->idle = true;
            }
            if (er == VK_ERROR_DEVICE_LOST || wr != VK_SUCCESS) {
                u->ahb_props = NULL;
                return gpu_error(u, "AHB release export");
            }
            if (er == VK_ERROR_EXTENSION_NOT_PRESENT || er == VK_ERROR_FEATURE_NOT_PRESENT) {
                u->ahb_props = NULL;
                return -ENOTSUP;
            }
            u->swapchain_valid = false;
            set_err(u, "AHB release export transient");
            return -EAGAIN;
        }
        /* A valid sync_file of -1 means already signalled. */
        if (release_fd) *release_fd = exp_fd < 0 ? -2 : exp_fd;
        else if (exp_fd >= 0) close(exp_fd);
    }
    u->next_frame = (u->next_frame + 1) % u->depth;
    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, NULL, 1, &u->render_done[img_idx], 1, &u->swapchain, &img_idx, NULL };
    VkResult pr = u->vk.QueuePresentKHR(u->queue, &pi);
    if (pr != VK_SUCCESS && pr != VK_SUBOPTIMAL_KHR && pr != VK_ERROR_OUT_OF_DATE_KHR) {
        if (ahb) drain_ahb_release_on_err(u, release_fd);
        return gpu_error(u, "present failed");
    }
    if (pr == VK_ERROR_OUT_OF_DATE_KHR) u->swapchain_valid = false;
    bool need_recreate = (pr == VK_ERROR_OUT_OF_DATE_KHR);
    if (!need_recreate && (pr == VK_SUBOPTIMAL_KHR || ar == VK_SUBOPTIMAL_KHR)) {
        VkSurfaceCapabilitiesKHR caps;
        if (u->vk.GetPhysicalDeviceSurfaceCapabilitiesKHR(u->phys, u->surface, &caps) == VK_SUCCESS &&
            caps.currentExtent.width != UINT32_MAX && caps.currentExtent.width > 0 && caps.currentExtent.height > 0 &&
            (caps.currentExtent.width != u->extent.width || caps.currentExtent.height != u->extent.height))
            need_recreate = true;
    }
    if (need_recreate) u->swapchain_valid = false; /* rebuild on next acquire, not before ACK */
    if (pr == VK_ERROR_OUT_OF_DATE_KHR) {
        if (ahb) drain_ahb_release_on_err(u, release_fd);
        return -EAGAIN;
    }
    double dt_ms = (double)(mono_ns() - t0) / 1000000.0;
    pthread_mutex_lock(&u->cfg_lock);
    u->frames_presented++; u->last_pass_ms = dt_ms; u->pass_ring[u->pass_head] = dt_ms;
    u->pass_head = (u->pass_head + 1u) % W72B_PASS_RING;
    if (u->pass_count < W72B_PASS_RING) u->pass_count++;
    pthread_mutex_unlock(&u->cfg_lock);

    return 0;
}

int w82c_present_rgba(aotx_w72b_upscaler_t *u, const uint8_t *rgba, uint32_t w,
                      uint32_t h, uint32_t stride, struct w82c_upload *probe) {
    return present_source(u,rgba,w,h,stride,probe,NULL,0,NULL);
}
#ifdef __ANDROID__
int w72_present_ahb(aotx_w72b_upscaler_t *u, struct AHardwareBuffer *buf, uint64_t id,
                    uint32_t w, uint32_t h, int *release_fd) {
    return present_source(u,NULL,w,h,w*4,NULL,buf,id,release_fd);
}
#endif

#endif

int aotx_w72b_upscaler_present_rgba(aotx_w72b_upscaler_t *u, const uint8_t *rgba,
                                    uint32_t src_w, uint32_t src_h, uint32_t src_stride) {
    return w82c_present_rgba(u, rgba, src_w, src_h, src_stride, NULL);
}

/* g_present_lock serializes snapshot, upload and detach. Coherent staging is
 * read-only for the GPU; the IPC producer may already have reused its SHM. */
const uint8_t *w72b_last_upload(aotx_w72b_upscaler_t *u, uint32_t w, uint32_t h) {
#if defined(__ANDROID__) || defined(AOTX_TEST_VK)
    if (u && u->vulkan_active) {
        const struct upload_slot *f = &u->frames[u->next_frame ? u->next_frame - 1 : u->depth - 1];
        if (f->src_w == w && f->src_h == h) return f->stg_ptr;
    }
#else
    (void)u; (void)w; (void)h;
#endif
    return NULL;
}
