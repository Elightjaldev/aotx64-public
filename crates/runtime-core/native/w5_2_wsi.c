#include "w5_2_wsi.h"
#include "w5_2_shaders_spv.h"
#include <stdlib.h>
#include <string.h>

uint64_t aotx_hwnd_add(aotx_hwnd_table_t *t, struct ANativeWindow *window) {
    if (!window) return 0;
    for (unsigned i = 0; i < AOTX_WINDOWS; ++i)
        if (t->windows[i] == window) return 0;
    for (unsigned i = 0; i < AOTX_WINDOWS; ++i) {
        /* Retire exhausted slots rather than ever alias a stale generation. */
        if (t->windows[i] || t->generations[i] == UINT32_MAX) continue;
        t->windows[i] = window;
        return ((uint64_t)++t->generations[i] << 32) | (i + 1);
    }
    return 0;
}

struct ANativeWindow *aotx_hwnd_lookup(const aotx_hwnd_table_t *t, uint64_t hwnd) {
    uint32_t i = (uint32_t)hwnd - 1;
    if (i >= AOTX_WINDOWS || t->generations[i] != (uint32_t)(hwnd >> 32)) return NULL;
    return t->windows[i];
}

bool aotx_hwnd_remove(aotx_hwnd_table_t *t, uint64_t hwnd) {
    if (!aotx_hwnd_lookup(t, hwnd)) return false;
    t->windows[(uint32_t)hwnd - 1] = NULL;
    return true;
}

void aotx_frames_push(aotx_frames_t *f, double ms) {
    if (f->warmup_discarded < AOTX_WARMUP) ++f->warmup_discarded;
    else if (f->measured_frames < AOTX_MEASURED) f->samples[f->measured_frames++] = ms;
}

static int compare_ms(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

bool aotx_frames_stats(const aotx_frames_t *f, aotx_stats_t *s) {
    double sorted[AOTX_MEASURED], sum = 0;
    uint32_t n = f->measured_frames;
    if (!n || n > AOTX_MEASURED) return false;
    for (uint32_t i = 0; i < n; ++i) sum += (sorted[i] = f->samples[i]);
    qsort(sorted, n, sizeof(double), compare_ms);
    /* Nearest rank: ceil(p*n/100), one-based. */
    s->frame_ms_p50 = sorted[(50 * n - 1) / 100];
    s->frame_ms_p99 = sorted[(99 * n - 1) / 100];
    s->frame_ms_avg = sum / n;
    return true;
}

typedef struct {
    VkCommandBuffer cmd;
    VkSemaphore image_available;
    VkFence in_flight;
    bool pending;
} frame_t;

typedef struct {
    VkImageView view;
    VkFramebuffer framebuffer;
    /* A submit fence alone does NOT prove that presentation consumed its
     * wait semaphore. Reuse this semaphore only upon reacquiring this image. */
    VkSemaphore render_finished;
} image_t;

typedef struct aotx_chain {
    VkSwapchainKHR handle;
    VkRenderPass pass;
    VkPipelineLayout layout;
    VkPipeline pipeline;
    VkCommandPool pool;
    VkExtent2D extent;
    uint32_t count, frame;
    image_t *images;
    frame_t frames[MAX_FRAMES_IN_FLIGHT];
    bool unusable;
} chain_t;

static void destroy_chain(aotx_icd_t *vk, chain_t *c) {
    if (!c) return;
    VkDevice d = vk->device;
    const aotx_vk_dispatch_t *fn = &vk->fn;
    if (c->pool) fn->DestroyCommandPool(d, c->pool, NULL);
    for (unsigned i = 0; i < MAX_FRAMES_IN_FLIGHT; ++i) {
        frame_t *f = &c->frames[i];
        if (f->image_available) fn->DestroySemaphore(d, f->image_available, NULL);
        if (f->in_flight) fn->DestroyFence(d, f->in_flight, NULL);
    }
    for (uint32_t i = 0; c->images && i < c->count; ++i) {
        image_t *im = &c->images[i];
        if (im->render_finished) fn->DestroySemaphore(d, im->render_finished, NULL);
        if (im->framebuffer) fn->DestroyFramebuffer(d, im->framebuffer, NULL);
        if (im->view) fn->DestroyImageView(d, im->view, NULL);
    }
    free(c->images);
    if (c->pipeline) fn->DestroyPipeline(d, c->pipeline, NULL);
    if (c->layout) fn->DestroyPipelineLayout(d, c->layout, NULL);
    if (c->pass) fn->DestroyRenderPass(d, c->pass, NULL);
    if (c->handle) fn->DestroySwapchainKHR(d, c->handle, NULL);
    free(c);
}

static uint32_t clamp(uint32_t n, uint32_t lo, uint32_t hi) {
    return n < lo ? lo : n > hi ? hi : n;
}

static VkResult surface_format(aotx_wsi_t *w, VkSurfaceFormatKHR *out) {
    aotx_icd_t *vk = w->vk;
    PFN_vkGetPhysicalDeviceSurfaceFormatsKHR get = vk->fn.GetPhysicalDeviceSurfaceFormatsKHR;
    uint32_t n = 0;
    VkResult r = get(vk->physical, w->surface, &n, NULL);
    if (r != VK_SUCCESS) return r;
    if (!n) return VK_ERROR_FORMAT_NOT_SUPPORTED;
    VkSurfaceFormatKHR *list = calloc(n, sizeof(*list));
    if (!list) return VK_ERROR_OUT_OF_HOST_MEMORY;
    r = get(vk->physical, w->surface, &n, list);
    if (r == VK_SUCCESS && !n) r = VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (r == VK_SUCCESS) {
        *out = list[0];
        if (n == 1 && out->format == VK_FORMAT_UNDEFINED) out->format = VK_FORMAT_R8G8B8A8_UNORM;
        for (uint32_t i = 0; i < n; ++i) {
            if (list[i].format == VK_FORMAT_R8G8B8A8_UNORM || list[i].format == VK_FORMAT_B8G8R8A8_UNORM) {
                *out = list[i];
                break;
            }
        }
        if (out->format == VK_FORMAT_UNDEFINED) r = VK_ERROR_FORMAT_NOT_SUPPORTED;
    }
    free(list);
    return r;
}

static VkResult present_mode(aotx_wsi_t *w, VkPresentModeKHR *out) {
    aotx_icd_t *vk = w->vk;
    PFN_vkGetPhysicalDeviceSurfacePresentModesKHR get = vk->fn.GetPhysicalDeviceSurfacePresentModesKHR;
    uint32_t n = 0;
    VkResult r = get(vk->physical, w->surface, &n, NULL);
    if (r != VK_SUCCESS) return r;
    if (!n) return VK_ERROR_INITIALIZATION_FAILED;
    VkPresentModeKHR *list = calloc(n, sizeof(*list));
    if (!list) return VK_ERROR_OUT_OF_HOST_MEMORY;
    r = get(vk->physical, w->surface, &n, list);
    if (r == VK_SUCCESS && !n) r = VK_ERROR_INITIALIZATION_FAILED;
    if (r == VK_SUCCESS) {
        *out = list[0];
        for (uint32_t i = 0; i < n; ++i) {
            if (list[i] == VK_PRESENT_MODE_MAILBOX_KHR) *out = list[i];
            if (list[i] == VK_PRESENT_MODE_FIFO_KHR) {
                *out = list[i];
                break;
            }
        }
    }
    free(list);
    return r;
}

#define TRY(call) do { VkResult result_ = (call); if (result_ != VK_SUCCESS) return result_; } while (0)

static VkResult choose_swapchain(aotx_wsi_t *w, VkExtent2D size, VkSwapchainCreateInfoKHR *info) {
    VkSurfaceCapabilitiesKHR caps;
    TRY(w->vk->fn.GetPhysicalDeviceSurfaceCapabilitiesKHR(w->vk->physical, w->surface, &caps));
    if (!(caps.supportedUsageFlags & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) ||
        !caps.supportedCompositeAlpha || !caps.minImageCount ||
        (caps.maxImageCount && caps.maxImageCount < caps.minImageCount))
        return VK_ERROR_INITIALIZATION_FAILED;
    VkSurfaceFormatKHR format;
    VkPresentModeKHR mode;
    TRY(surface_format(w, &format));
    TRY(present_mode(w, &mode));
    VkExtent2D extent = caps.currentExtent;
    if (extent.width == UINT32_MAX) {
        extent.width = clamp(size.width, caps.minImageExtent.width, caps.maxImageExtent.width);
        extent.height = clamp(size.height, caps.minImageExtent.height, caps.maxImageExtent.height);
    }
    if (!extent.width || !extent.height) return VK_ERROR_OUT_OF_DATE_KHR;
    uint32_t count = caps.minImageCount;
    if (count < UINT32_MAX && (!caps.maxImageCount || count < caps.maxImageCount)) ++count;
    VkCompositeAlphaFlagsKHR bits = caps.supportedCompositeAlpha;
    /* Lowest supported bit, preferring OPAQUE only if actually supported. */
    VkCompositeAlphaFlagBitsKHR alpha = (VkCompositeAlphaFlagBitsKHR)(bits & (0u - bits));
    *info = (VkSwapchainCreateInfoKHR){.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR,
        .surface = w->surface, .minImageCount = count, .imageFormat = format.format,
        .imageColorSpace = format.colorSpace, .imageExtent = extent, .imageArrayLayers = 1,
        .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .preTransform = caps.currentTransform, .compositeAlpha = alpha, .presentMode = mode,
        .clipped = VK_TRUE, .oldSwapchain = w->chain ? w->chain->handle : VK_NULL_HANDLE};
    return VK_SUCCESS;
}

/* A failed vkCreate* may leave an undefined output. Commit only success. */
#define CREATE(type, info, target) do { \
    Vk##type tmp_ = VK_NULL_HANDLE; \
    TRY(vk->fn.Create##type(vk->device, &(info), NULL, &tmp_)); \
    (target) = tmp_; \
} while (0)

static VkResult render_pass(aotx_icd_t *vk, chain_t *c, VkFormat format) {
    VkAttachmentDescription color = {.format = format, .samples = VK_SAMPLE_COUNT_1_BIT,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE, .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED, .finalLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR};
    VkAttachmentReference ref = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub = {.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
        .colorAttachmentCount = 1, .pColorAttachments = &ref};
    VkSubpassDependency dep = {.srcSubpass = VK_SUBPASS_EXTERNAL, .dstSubpass = 0,
        .srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        .dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT};
    VkRenderPassCreateInfo info = {.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &color, .subpassCount = 1, .pSubpasses = &sub,
        .dependencyCount = 1, .pDependencies = &dep};
    CREATE(RenderPass, info, c->pass);
    return VK_SUCCESS;
}

static VkResult shader(aotx_icd_t *vk, const uint32_t *code, size_t bytes, VkShaderModule *module) {
    VkShaderModuleCreateInfo info = {.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = bytes, .pCode = code};
    CREATE(ShaderModule, info, *module);
    return VK_SUCCESS;
}

static VkResult graphics_pipeline(aotx_icd_t *vk, chain_t *c) {
    VkPushConstantRange range = {VK_SHADER_STAGE_VERTEX_BIT, 0, sizeof(float)};
    VkPipelineLayoutCreateInfo layout = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .pushConstantRangeCount = 1, .pPushConstantRanges = &range};
    CREATE(PipelineLayout, layout, c->layout);
    VkPipelineShaderStageCreateInfo stages[] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_VERTEX_BIT, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .pName = "main"}};
    VkPipelineVertexInputStateCreateInfo vertex = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
    VkPipelineInputAssemblyStateCreateInfo assembly = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST};
    VkViewport viewport = {0, 0, (float)c->extent.width, (float)c->extent.height, 0, 1};
    VkRect2D scissor = {{0, 0}, c->extent};
    VkPipelineViewportStateCreateInfo vp = {.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1, .pViewports = &viewport, .scissorCount = 1, .pScissors = &scissor};
    VkPipelineRasterizationStateCreateInfo raster = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
        .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE, .lineWidth = 1};
    VkPipelineMultisampleStateCreateInfo samples = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT};
    VkPipelineColorBlendAttachmentState attachment = {.colorWriteMask = 0xf};
    VkPipelineColorBlendStateCreateInfo blend = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &attachment};
    VkGraphicsPipelineCreateInfo info = {.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
        .stageCount = 2, .pStages = stages, .pVertexInputState = &vertex,
        .pInputAssemblyState = &assembly, .pViewportState = &vp, .pRasterizationState = &raster,
        .pMultisampleState = &samples, .pColorBlendState = &blend, .layout = c->layout,
        .renderPass = c->pass, .basePipelineIndex = -1};
    TRY(shader(vk, W5_2_VERT, sizeof(W5_2_VERT), &stages[0].module));
    VkResult r = shader(vk, W5_2_FRAG, sizeof(W5_2_FRAG), &stages[1].module);
    if (r == VK_SUCCESS) {
        /* Pipeline creation, unlike scalar create calls, can return partial results. */
        r = vk->fn.CreateGraphicsPipelines(vk->device, VK_NULL_HANDLE, 1, &info, NULL, &c->pipeline);
        vk->fn.DestroyShaderModule(vk->device, stages[1].module, NULL);
    }
    vk->fn.DestroyShaderModule(vk->device, stages[0].module, NULL);
    return r;
}

static VkResult image_targets(aotx_icd_t *vk, chain_t *c, VkFormat format, const VkImage *images) {
    c->images = calloc(c->count, sizeof(*c->images));
    if (!c->images) return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < c->count; ++i) {
        image_t *im = &c->images[i];
        VkImageViewCreateInfo view = {.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
            .image = images[i], .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = format,
            .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        CREATE(ImageView, view, im->view);
        VkFramebufferCreateInfo fb = {.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO,
            .renderPass = c->pass, .attachmentCount = 1, .pAttachments = &im->view,
            .width = c->extent.width, .height = c->extent.height, .layers = 1};
        CREATE(Framebuffer, fb, im->framebuffer);
        VkSemaphoreCreateInfo sem = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
        CREATE(Semaphore, sem, im->render_finished);
    }
    return VK_SUCCESS;
}

static VkResult build_chain(aotx_icd_t *vk, chain_t *c, const VkSwapchainCreateInfoKHR *info) {
    CREATE(SwapchainKHR, *info, c->handle);
    c->extent = info->imageExtent;
    TRY(render_pass(vk, c, info->imageFormat));
    TRY(graphics_pipeline(vk, c));
    TRY(vk->fn.GetSwapchainImagesKHR(vk->device, c->handle, &c->count, NULL));
    if (!c->count) return VK_ERROR_INITIALIZATION_FAILED;
    VkImage *images = calloc(c->count, sizeof(*images));
    if (!images) return VK_ERROR_OUT_OF_HOST_MEMORY;
    VkResult r = vk->fn.GetSwapchainImagesKHR(vk->device, c->handle, &c->count, images);
    if (r == VK_SUCCESS && c->count < info->minImageCount) r = VK_ERROR_INITIALIZATION_FAILED;
    if (r == VK_SUCCESS) r = image_targets(vk, c, info->imageFormat, images);
    free(images);
    if (r != VK_SUCCESS) return r;
    VkCommandPoolCreateInfo pool = {.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, .queueFamilyIndex = vk->queue_family};
    CREATE(CommandPool, pool, c->pool);
    VkCommandBufferAllocateInfo alloc = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = c->pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = MAX_FRAMES_IN_FLIGHT};
    VkCommandBuffer cmds[MAX_FRAMES_IN_FLIGHT];
    TRY(vk->fn.AllocateCommandBuffers(vk->device, &alloc, cmds));
    for (unsigned i = 0; i < MAX_FRAMES_IN_FLIGHT; ++i) {
        frame_t *f = &c->frames[i];
        f->cmd = cmds[i];
        VkSemaphoreCreateInfo sem = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
        CREATE(Semaphore, sem, f->image_available);
        VkFenceCreateInfo fence = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
            .flags = VK_FENCE_CREATE_SIGNALED_BIT};
        CREATE(Fence, fence, f->in_flight);
    }
    return VK_SUCCESS;
}
#undef CREATE

static VkResult wait_frame(aotx_wsi_t *w, frame_t *f) {
    if (!f->pending) return VK_SUCCESS;
    VkResult r = w->vk->fn.WaitForFences(w->vk->device, 1, &f->in_flight, VK_TRUE, UINT64_MAX);
    if (r == VK_SUCCESS) f->pending = false;
    if (r == VK_ERROR_DEVICE_LOST) w->lost = true;
    return r;
}

VkResult aotx_wsi_recreate(aotx_wsi_t *w, VkExtent2D size) {
    if (w->lost) return VK_ERROR_DEVICE_LOST;
    if (!w->surface) return VK_ERROR_SURFACE_LOST_KHR;
    if (!size.width || !size.height) return VK_ERROR_OUT_OF_DATE_KHR;
    aotx_icd_t *vk = w->vk;
    chain_t *old = w->chain;
    VkSwapchainCreateInfoKHR info;
    TRY(choose_swapchain(w, size, &info));
    /* W5-1b-A4: before the retirement boundary there is exactly one owner.
     * A failed wait cannot detach, destroy or overwrite either old handle. */
    if (old) {
        for (unsigned i = 0; i < MAX_FRAMES_IN_FLIGHT; ++i) TRY(wait_frame(w, &old->frames[i]));
        VkResult idle = vk->fn.DeviceWaitIdle(vk->device);
        if (idle == VK_ERROR_DEVICE_LOST) w->lost = true;
        if (idle != VK_SUCCESS) return idle;
    }
    chain_t *next = calloc(1, sizeof(*next));
    if (!next) return VK_ERROR_OUT_OF_HOST_MEMORY;
    /* vkCreateSwapchainKHR retires oldSwapchain even on failure. Never
     * roll back to a retired handle. All old work is already quiescent. */
    VkResult r = build_chain(vk, next, &info);
    if (r != VK_SUCCESS) {
        destroy_chain(vk, next);
        w->chain = NULL;
        w->image_count = 0;
        w->extent = (VkExtent2D){0};
        if (r == VK_ERROR_DEVICE_LOST) w->lost = true;
    } else {
        w->chain = next;
        w->image_count = next->count;
        w->extent = next->extent;
        /* A failed creation may have retired the previous handle already. */
        if (w->requested.width) ++w->recreate_count;
        w->requested = size;
    }
    destroy_chain(vk, old);
    return r;
}

VkResult aotx_wsi_open(aotx_wsi_t *w, aotx_icd_t *vk, const aotx_hwnd_table_t *windows,
                       uint64_t hwnd, VkExtent2D size) {
    if (w->surface || w->chain || !vk->wsi || !vk->device) return VK_ERROR_INITIALIZATION_FAILED;
    struct ANativeWindow *window = aotx_hwnd_lookup(windows, hwnd);
    if (!window) return VK_ERROR_SURFACE_LOST_KHR;
    VkAndroidSurfaceCreateInfoKHR ci = {.sType = VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR,
        .window = window};
    VkSurfaceKHR surface;
    TRY(vk->fn.CreateAndroidSurfaceKHR(vk->instance, &ci, NULL, &surface));
    *w = (aotx_wsi_t){.vk = vk, .surface = surface};
    VkBool32 supported = VK_FALSE;
    VkResult r = vk->fn.GetPhysicalDeviceSurfaceSupportKHR(vk->physical, vk->queue_family,
                                                           surface, &supported);
    if (r == VK_SUCCESS && !supported) r = VK_ERROR_FEATURE_NOT_PRESENT;
    if (r == VK_SUCCESS) r = aotx_wsi_recreate(w, size);
    if (r != VK_SUCCESS) {
        /* Nothing submitted on the initial build path. */
        vk->fn.DestroySurfaceKHR(vk->instance, surface, NULL);
        *w = (aotx_wsi_t){0};
    }
    return r;
}

VkResult aotx_wsi_close(aotx_wsi_t *w) {
    if (!w->surface) return VK_SUCCESS;
    aotx_icd_t *vk = w->vk;
    VkResult r = vk->fn.DeviceWaitIdle(vk->device);
    if (r != VK_SUCCESS && r != VK_ERROR_DEVICE_LOST) {
        /* All submissions including presentation use this one queue. */
        r = vk->fn.QueueWaitIdle(vk->queue);
        if (r != VK_SUCCESS && r != VK_ERROR_DEVICE_LOST) return r;
    }
    /* VK_ERROR_DEVICE_LOST is terminal, equivalent to completion for
     * deciding whether pending resources may be freed (Vulkan device loss). */
    destroy_chain(vk, w->chain);
    vk->fn.DestroySurfaceKHR(vk->instance, w->surface, NULL);
    *w = (aotx_wsi_t){0};
    return r;
}

static VkResult submit(aotx_icd_t *vk, chain_t *c, frame_t *f, image_t *im, float phase) {
    const aotx_vk_dispatch_t *fn = &vk->fn;
    TRY(fn->ResetCommandBuffer(f->cmd, 0));
    VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT};
    TRY(fn->BeginCommandBuffer(f->cmd, &begin));
    VkClearValue clear = {.color = {.float32 = {0.016f, 0.045f, 0.15f, 1.0f}}};
    VkRenderPassBeginInfo pass = {.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
        .renderPass = c->pass, .framebuffer = im->framebuffer, .renderArea = {{0, 0}, c->extent},
        .clearValueCount = 1, .pClearValues = &clear};
    fn->CmdBeginRenderPass(f->cmd, &pass, VK_SUBPASS_CONTENTS_INLINE);
    fn->CmdBindPipeline(f->cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, c->pipeline);
    fn->CmdPushConstants(f->cmd, c->layout, VK_SHADER_STAGE_VERTEX_BIT, 0, sizeof(phase), &phase);
    fn->CmdDraw(f->cmd, 3, 1, 0, 0);
    fn->CmdEndRenderPass(f->cmd);
    TRY(fn->EndCommandBuffer(f->cmd));
    VkPipelineStageFlags stage = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    VkSubmitInfo info = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .waitSemaphoreCount = 1, .pWaitSemaphores = &f->image_available, .pWaitDstStageMask = &stage,
        .commandBufferCount = 1, .pCommandBuffers = &f->cmd,
        .signalSemaphoreCount = 1, .pSignalSemaphores = &im->render_finished};
    /* Never reset a fence before an acquire that can return OUT_OF_DATE. */
    TRY(fn->ResetFences(vk->device, 1, &f->in_flight));
    TRY(fn->QueueSubmit(vk->queue, 1, &info, f->in_flight));
    f->pending = true;
    return VK_SUCCESS;
}

static VkResult draw_frame(aotx_wsi_t *w, VkExtent2D size, float phase, bool *presented) {
    *presented = false;
    if (w->lost) return VK_ERROR_DEVICE_LOST;
    if (!w->surface) return VK_ERROR_SURFACE_LOST_KHR;
    if (!w->chain || w->chain->unusable || size.width != w->requested.width ||
        size.height != w->requested.height)
        TRY(aotx_wsi_recreate(w, size));
    chain_t *c = w->chain;
    aotx_icd_t *vk = w->vk;
    frame_t *f = &c->frames[c->frame];
    TRY(wait_frame(w, f));
    uint32_t i = 0;
    VkResult r = vk->fn.AcquireNextImageKHR(vk->device, c->handle, 1000000000ull,
                                             f->image_available, VK_NULL_HANDLE, &i);
    if (r == VK_ERROR_OUT_OF_DATE_KHR) {
        c->unusable = true;
        return aotx_wsi_recreate(w, size);
    }
    bool suboptimal = r == VK_SUBOPTIMAL_KHR;
    if (r != VK_SUCCESS && !suboptimal) return r;
    /* A signalled acquire semaphore cannot be used for another acquire if
     * recording/submission fails. Only re-creation or teardown may follow. */
    c->unusable = true;
    if (i >= c->count) return VK_ERROR_INITIALIZATION_FAILED;
    image_t *im = &c->images[i];
    TRY(submit(vk, c, f, im, phase));
    VkPresentInfoKHR info = {.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR,
        .waitSemaphoreCount = 1, .pWaitSemaphores = &im->render_finished,
        .swapchainCount = 1, .pSwapchains = &c->handle, .pImageIndices = &i};
    r = vk->fn.QueuePresentKHR(vk->queue, &info);
    *presented = r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR;
    if (!*presented && r != VK_ERROR_OUT_OF_DATE_KHR) return r;
    c->frame = (c->frame + 1) % MAX_FRAMES_IN_FLIGHT;
    if (suboptimal || r != VK_SUCCESS) return aotx_wsi_recreate(w, size);
    c->unusable = false;
    return VK_SUCCESS;
}
#undef TRY

VkResult aotx_wsi_draw(aotx_wsi_t *w, VkExtent2D size, float phase, bool *presented) {
    VkResult r = draw_frame(w, size, phase, presented);
    if (r == VK_ERROR_DEVICE_LOST) w->lost = true;
    return r;
}
