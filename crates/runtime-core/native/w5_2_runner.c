/* The two host DSOs and the host/device runner share this translation unit.
 * Mock Vulkan handles are opaque tokens, never native window identifiers. */
#define _POSIX_C_SOURCE 200809L
#include "w5_2_wsi.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNUSED __attribute__((unused))
#define ALLOC const VkAllocationCallbacks *allocator UNUSED

#ifdef W5_2_MOCK_ICD
/* Load these through real dlopen/dlsym. Destructor checks detect missed
 * rollbacks even if the missing dispatch entry is DestroyDevice itself. */
static int instances, devices;
static VkResult mock_CreateInstance(const VkInstanceCreateInfo *ci, ALLOC, VkInstance *out) {
    assert(!ci->enabledLayerCount && !ci->enabledExtensionCount);
    ++instances;
    *out = (VkInstance)&instances;
    return VK_SUCCESS;
}
void vkDestroyInstance(VkInstance i, ALLOC) {
    assert(i && instances == 1 && !devices);
    --instances;
}
static VkResult mock_EnumerateInstanceExtensionProperties(const char *layer UNUSED, uint32_t *n,
                                                           VkExtensionProperties *p UNUSED) {
    *n = 0;
    return VK_SUCCESS;
}
static VkResult mock_EnumeratePhysicalDevices(VkInstance i, uint32_t *n, VkPhysicalDevice *out) {
    *n = 1;
    if (out) *out = (VkPhysicalDevice)i;
    return VK_SUCCESS;
}
static void mock_GetPhysicalDeviceProperties(VkPhysicalDevice p UNUSED, VkPhysicalDeviceProperties *out) {
    *out = (VkPhysicalDeviceProperties){.apiVersion = VK_API_VERSION_1_0, .vendorID = 42};
}
static void mock_GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice p UNUSED, uint32_t *n,
                                                        VkQueueFamilyProperties *out) {
    *n = 1;
    if (out) *out = (VkQueueFamilyProperties){.queueCount = 1, .queueFlags = VK_QUEUE_GRAPHICS_BIT};
}
static VkResult mock_EnumerateDeviceExtensionProperties(VkPhysicalDevice p UNUSED, const char *layer,
                                                        uint32_t *n, VkExtensionProperties *out) {
    return mock_EnumerateInstanceExtensionProperties(layer, n, out);
}
static VkResult mock_CreateDevice(VkPhysicalDevice p UNUSED, const VkDeviceCreateInfo *ci UNUSED,
                                  ALLOC, VkDevice *out) {
    ++devices;
    *out = (VkDevice)&devices;
    return VK_SUCCESS;
}
static void mock_DestroyDevice(VkDevice d, ALLOC) {
    assert(d && devices == 1);
    --devices;
}
static void mock_GetDeviceQueue(VkDevice d, uint32_t family UNUSED, uint32_t i UNUSED, VkQueue *out) {
    *out = (VkQueue)d;
}
static VkResult mock_DeviceWaitIdle(VkDevice d UNUSED) { return VK_SUCCESS; }
static VkResult mock_QueueWaitIdle(VkQueue q UNUSED) { return VK_SUCCESS; }
#define MOCK_SYMBOL(sym) if (!strcmp(name, "vk" #sym)) return (PFN_vkVoidFunction)mock_##sym;
static PFN_vkVoidFunction mock_GetDeviceProcAddr(VkDevice d UNUSED, const char *name) {
    const char *missing = getenv("AOTX_MOCK_MISSING_DEVICE");
    if (missing && !strcmp(name, missing)) return NULL;
    AOTX_VK_DEVICE(MOCK_SYMBOL)
    return NULL;
}
#ifdef W5_2_FALLBACK
#define MOCK_ENTRY vkGetInstanceProcAddr
#else
#define MOCK_ENTRY vk_icdGetInstanceProcAddr
#endif
#define mock_DestroyInstance vkDestroyInstance
PFN_vkVoidFunction MOCK_ENTRY(VkInstance i UNUSED, const char *name) {
    const char *missing = getenv("AOTX_MOCK_MISSING_INSTANCE");
    if (missing && !strcmp(name, missing)) return NULL;
    AOTX_VK_GLOBAL(MOCK_SYMBOL)
    AOTX_VK_INSTANCE(MOCK_SYMBOL)
    MOCK_SYMBOL(DestroyDevice)
    return NULL;
}
__attribute__((destructor)) static void mock_unload(void) { assert(!instances && !devices); }
#else

/* WSI simulator: all allocation/destruction and frame logic is the production
 * code. Only Vulkan PFNs below are replaced. Track single ownership per handle. */
typedef struct { const char *kind; bool live, signalled; } token_t;
static struct {
    token_t tokens[1024];
    unsigned next, live, retirements, draws, created, destroyed, next_image;
    VkSwapchainKHR current;
    VkSemaphore presenting[3];
    VkCompositeAlphaFlagsKHR alpha;
    VkResult acquire, present, wait, idle, queue_idle, create, submit;
    int formats, modes;
    bool fail_framebuffer;
} mock;
static int fake_window;
static struct ANativeWindow *const window = (struct ANativeWindow *)&fake_window;

static void *new_token(const char *kind) {
    assert(mock.next < sizeof(mock.tokens) / sizeof(*mock.tokens));
    token_t *t = &mock.tokens[mock.next++];
    *t = (token_t){.kind = kind, .live = true};
    ++mock.live;
    return t;
}
static token_t *token(void *handle, const char *kind) {
    token_t *t = handle;
    assert(t && t->live && !strcmp(t->kind, kind));
    return t;
}
static void release(void *handle, const char *kind) {
    token(handle, kind)->live = false;
    --mock.live;
}
#define DEVICE VkDevice device UNUSED
#define PHYS VkPhysicalDevice physical UNUSED
#define SURFACE PHYS, VkSurfaceKHR surface UNUSED
#define CMD VkCommandBuffer cmd UNUSED
#define FAKE_DESTROY(type) \
    static void fake_Destroy##type(DEVICE, Vk##type obj, ALLOC) { release(obj, #type); }
#define FAKE_CREATE(type) \
    static VkResult fake_Create##type(DEVICE, const Vk##type##CreateInfo *ci UNUSED, ALLOC, Vk##type *out) { \
        *out = new_token(#type); return VK_SUCCESS; \
    } \
    FAKE_DESTROY(type)
FAKE_CREATE(ImageView)
FAKE_CREATE(RenderPass)
FAKE_CREATE(ShaderModule)
FAKE_CREATE(PipelineLayout)
FAKE_CREATE(CommandPool)
FAKE_CREATE(Semaphore)
FAKE_DESTROY(Framebuffer)
FAKE_DESTROY(Pipeline)
FAKE_DESTROY(Fence)

static VkResult fake_CreateAndroidSurfaceKHR(VkInstance i UNUSED, const VkAndroidSurfaceCreateInfoKHR *ci,
                                             ALLOC, VkSurfaceKHR *out) {
    assert(ci->window == window);
    *out = new_token("Surface");
    return VK_SUCCESS;
}
static void fake_DestroySurfaceKHR(VkInstance i UNUSED, VkSurfaceKHR surface, ALLOC) {
    assert(mock.live == 1 && !mock.current);
    release(surface, "Surface");
}
static VkResult fake_GetPhysicalDeviceSurfaceSupportKHR(PHYS, uint32_t family UNUSED,
                                                        VkSurfaceKHR s UNUSED, VkBool32 *out) {
    *out = VK_TRUE;
    return VK_SUCCESS;
}
static VkResult fake_GetPhysicalDeviceSurfaceCapabilitiesKHR(SURFACE, VkSurfaceCapabilitiesKHR *caps) {
    *caps = (VkSurfaceCapabilitiesKHR){.minImageCount = 3, .maxImageCount = 3,
        .currentExtent = {UINT32_MAX, UINT32_MAX}, .minImageExtent = {32, 32}, .maxImageExtent = {800, 600},
        .currentTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR, .supportedCompositeAlpha = mock.alpha,
        .supportedUsageFlags = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT};
    return VK_SUCCESS;
}
/* 1,2: empty first/second call. 3,4: failed first/second call. */
static VkResult list_status(int fault, uint32_t *n, bool fill) {
    *n = fault == 1 + fill ? 0 : 2;
    return fault == 3 + fill ? VK_ERROR_SURFACE_LOST_KHR : VK_SUCCESS;
}
static VkResult fake_GetPhysicalDeviceSurfaceFormatsKHR(SURFACE, uint32_t *n, VkSurfaceFormatKHR *out) {
    VkResult r = list_status(mock.formats, n, out != NULL);
    if (out && *n && !r) {
        out[0].format = VK_FORMAT_R5G6B5_UNORM_PACK16;
        out[1].format = VK_FORMAT_B8G8R8A8_UNORM;
    }
    return r;
}
static VkResult fake_GetPhysicalDeviceSurfacePresentModesKHR(SURFACE, uint32_t *n, VkPresentModeKHR *out) {
    VkResult r = list_status(mock.modes, n, out != NULL);
    if (out && *n && !r) {
        out[0] = VK_PRESENT_MODE_MAILBOX_KHR;
        out[1] = VK_PRESENT_MODE_FIFO_KHR;
    }
    return r;
}
static VkResult fake_CreateSwapchainKHR(DEVICE, const VkSwapchainCreateInfoKHR *ci,
                                        ALLOC, VkSwapchainKHR *out) {
    assert(ci->oldSwapchain == mock.current);
    assert(ci->minImageCount == 3 && ci->imageFormat == VK_FORMAT_B8G8R8A8_UNORM);
    assert(ci->presentMode == VK_PRESENT_MODE_FIFO_KHR);
    assert((ci->compositeAlpha & mock.alpha) && !(ci->compositeAlpha & (ci->compositeAlpha - 1)));
    if (ci->oldSwapchain) {
        token(ci->oldSwapchain, "Swapchain");
        ++mock.retirements;
    }
    if (mock.create) return mock.create;
    ++mock.created;
    mock.current = *out = new_token("Swapchain");
    return VK_SUCCESS;
}
static void fake_DestroySwapchainKHR(DEVICE, VkSwapchainKHR chain, ALLOC) {
    release(chain, "Swapchain");
    if (chain == mock.current) mock.current = VK_NULL_HANDLE;
    ++mock.destroyed;
}
static VkResult fake_GetSwapchainImagesKHR(DEVICE, VkSwapchainKHR chain, uint32_t *n, VkImage *images) {
    *n = 3;
    if (images) for (unsigned i = 0; i < *n; ++i) images[i] = (VkImage)chain;
    return VK_SUCCESS;
}
static VkResult fake_CreateFramebuffer(DEVICE, const VkFramebufferCreateInfo *ci UNUSED,
                                       ALLOC, VkFramebuffer *out) {
    if (mock.fail_framebuffer) {
        *out = (VkFramebuffer)&mock; /* undefined output on failure: must not be destroyed */
        return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }
    *out = new_token("Framebuffer");
    return VK_SUCCESS;
}
static VkResult fake_CreateGraphicsPipelines(DEVICE, VkPipelineCache cache UNUSED, uint32_t n,
                                             const VkGraphicsPipelineCreateInfo *ci,
                                             ALLOC, VkPipeline *out) {
    assert(n == 1 && ci->stageCount == 2);
    *out = new_token("Pipeline");
    return VK_SUCCESS;
}
static VkResult fake_AllocateCommandBuffers(DEVICE, const VkCommandBufferAllocateInfo *ci,
                                            VkCommandBuffer *out) {
    assert(ci->commandBufferCount == MAX_FRAMES_IN_FLIGHT);
    for (unsigned i = 0; i < ci->commandBufferCount; ++i) out[i] = (VkCommandBuffer)ci->commandPool;
    return VK_SUCCESS;
}
static VkResult fake_ResetCommandBuffer(CMD, VkCommandBufferResetFlags flags UNUSED) { return VK_SUCCESS; }
static VkResult fake_BeginCommandBuffer(CMD, const VkCommandBufferBeginInfo *ci UNUSED) { return VK_SUCCESS; }
static VkResult fake_EndCommandBuffer(CMD) { return VK_SUCCESS; }
static void fake_CmdBeginRenderPass(CMD, const VkRenderPassBeginInfo *ci, VkSubpassContents sub UNUSED) {
    token(ci->framebuffer, "Framebuffer");
}
static void fake_CmdBindPipeline(CMD, VkPipelineBindPoint point UNUSED, VkPipeline pipe) {
    token(pipe, "Pipeline");
}
static void fake_CmdPushConstants(CMD, VkPipelineLayout layout, VkShaderStageFlags stages UNUSED,
                                   uint32_t offset UNUSED, uint32_t size, const void *value) {
    assert(size == sizeof(float) && value);
    token(layout, "PipelineLayout");
}
static void fake_CmdDraw(CMD, uint32_t vertices, uint32_t instances,
                          uint32_t first UNUSED, uint32_t base UNUSED) {
    assert(vertices == 3 && instances == 1);
    ++mock.draws;
}
static void fake_CmdEndRenderPass(CMD) {}
static VkResult fake_CreateFence(DEVICE, const VkFenceCreateInfo *ci, ALLOC, VkFence *out) {
    *out = new_token("Fence");
    token(*out, "Fence")->signalled = ci->flags & VK_FENCE_CREATE_SIGNALED_BIT;
    return VK_SUCCESS;
}
static VkResult fake_WaitForFences(DEVICE, uint32_t n, const VkFence *fences,
                                    VkBool32 all UNUSED, uint64_t timeout UNUSED) {
    assert(n == 1 && token(*fences, "Fence")->signalled);
    return mock.wait;
}
static VkResult fake_ResetFences(DEVICE, uint32_t n, const VkFence *fences) {
    assert(n == 1 && token(*fences, "Fence")->signalled);
    token(*fences, "Fence")->signalled = false;
    return VK_SUCCESS;
}
static VkResult fake_AcquireNextImageKHR(DEVICE, VkSwapchainKHR chain, uint64_t timeout UNUSED,
                                         VkSemaphore sem, VkFence fence UNUSED, uint32_t *index) {
    assert(chain == mock.current && !token(sem, "Semaphore")->signalled);
    if (!mock.acquire || mock.acquire == VK_SUBOPTIMAL_KHR) {
        *index = mock.next_image++ % 3;
        mock.presenting[*index] = VK_NULL_HANDLE;
        token(sem, "Semaphore")->signalled = true;
    }
    return mock.acquire;
}
static VkResult fake_QueueSubmit(VkQueue q UNUSED, uint32_t n, const VkSubmitInfo *info, VkFence f) {
    assert(n == 1 && !token(f, "Fence")->signalled);
    token_t *acquired = token(*info->pWaitSemaphores, "Semaphore");
    token_t *finished = token(*info->pSignalSemaphores, "Semaphore");
    assert(acquired->signalled && !finished->signalled);
    /* Completion of the submit does not complete the presentation wait. */
    for (unsigned i = 0; i < 3; ++i) assert(mock.presenting[i] != *info->pSignalSemaphores);
    if (mock.submit) return mock.submit;
    acquired->signalled = false;
    finished->signalled = true;
    token(f, "Fence")->signalled = true;
    return VK_SUCCESS;
}
static VkResult fake_QueuePresentKHR(VkQueue q UNUSED, const VkPresentInfoKHR *info) {
    assert(*info->pSwapchains == mock.current && *info->pImageIndices < 3);
    token_t *finished = token(*info->pWaitSemaphores, "Semaphore");
    assert(finished->signalled);
    finished->signalled = false;
    mock.presenting[*info->pImageIndices] = *info->pWaitSemaphores;
    return mock.present;
}
static VkResult finish_present(VkResult result) {
    if (result == VK_SUCCESS || result == VK_ERROR_DEVICE_LOST)
        memset(mock.presenting, 0, sizeof(mock.presenting));
    return result;
}
static VkResult fake_DeviceWaitIdle(DEVICE) { return finish_present(mock.idle); }
static VkResult fake_QueueWaitIdle(VkQueue queue UNUSED) { return finish_present(mock.queue_idle); }

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "check failed at %d: %s\n", __LINE__, #expr); return false; \
} } while (0)

static bool check_hwnd(void) {
    aotx_hwnd_table_t table = {0};
    CHECK(!aotx_hwnd_add(&table, NULL) && !aotx_hwnd_lookup(&table, 0));
    uint64_t first = aotx_hwnd_add(&table, window);
    CHECK(first && !aotx_hwnd_add(&table, window) && aotx_hwnd_lookup(&table, first) == window);
    CHECK(!aotx_hwnd_lookup(&table, UINT64_MAX) && !aotx_hwnd_lookup(&table, first + 1));
    CHECK(aotx_hwnd_remove(&table, first) && !aotx_hwnd_remove(&table, first));
    uint64_t second = aotx_hwnd_add(&table, window);
    CHECK(second && second != first && !aotx_hwnd_lookup(&table, first));
    CHECK(!aotx_hwnd_remove(&table, first) && aotx_hwnd_remove(&table, second));
    return true;
}

static bool check_stats(void) {
    aotx_frames_t f = {0};
    aotx_stats_t s;
    for (unsigned i = 0; i < AOTX_WARMUP; ++i) aotx_frames_push(&f, 9000);
    CHECK(f.warmup_discarded == 30 && !aotx_frames_stats(&f, &s));
    for (int i = 180; i > 0; --i) aotx_frames_push(&f, i);
    aotx_frames_push(&f, 100000);
    CHECK(f.measured_frames == 180 && aotx_frames_stats(&f, &s));
    CHECK(s.frame_ms_p50 == 90 && s.frame_ms_p99 == 179 && s.frame_ms_avg == 90.5);
    return true;
}

static bool check_wsi(bool *a4_ok, uint32_t *recreated) {
    aotx_icd_t vk = {.device = (VkDevice)&mock, .wsi = true};
#define INSTALL(name) vk.fn.name = fake_##name;
    AOTX_VK_SURFACE(INSTALL)
    AOTX_VK_RENDER(INSTALL)
    INSTALL(DeviceWaitIdle)
    INSTALL(QueueWaitIdle)
#undef INSTALL
    aotx_hwnd_table_t table = {0};
    aotx_wsi_t w = {0};
    VkExtent2D size = {640, 480};
    uint64_t id = aotx_hwnd_add(&table, window);
    CHECK(aotx_wsi_open(&w, &vk, &table, id + 1, size) == VK_ERROR_SURFACE_LOST_KHR);
    CHECK(aotx_wsi_open(&w, &vk, &table, id, size) != VK_SUCCESS && !mock.live); /* alpha=0 */
    mock.alpha = VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR;
    for (int i = 1; i <= 4; ++i) {
        mock.formats = i;
        CHECK(aotx_wsi_open(&w, &vk, &table, id, size) != VK_SUCCESS && !mock.live && !w.surface);
        mock.formats = 0;
        mock.modes = i;
        CHECK(aotx_wsi_open(&w, &vk, &table, id, size) != VK_SUCCESS && !mock.live && !w.surface);
        mock.modes = 0;
    }
    CHECK(aotx_wsi_open(&w, &vk, &table, id, size) == VK_SUCCESS);
    bool shown;
    for (unsigned i = 0; i < 7; ++i) CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown);
    CHECK(mock.draws == 7);
    mock.acquire = VK_ERROR_OUT_OF_DATE_KHR;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && !shown && w.recreate_count == 1);
    mock.acquire = VK_SUBOPTIMAL_KHR;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown && w.recreate_count == 2);
    mock.acquire = VK_SUCCESS;
    mock.present = VK_SUBOPTIMAL_KHR;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown && w.recreate_count == 3);
    mock.present = VK_ERROR_OUT_OF_DATE_KHR;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && !shown && w.recreate_count == 4);
    mock.present = VK_SUCCESS;
    mock.alpha = VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR | VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR;
    size.width = 900;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown && w.extent.width == 800);
    CHECK(w.recreate_count == 5 && mock.retirements == 5);
    *recreated = w.recreate_count;

    /* A4: neither wait error crosses the retirement boundary. The original
     * owner can retry; after retirement only a clean rebuild is allowed. */
    VkSurfaceKHR surface = w.surface;
    VkSwapchainKHR handle = mock.current;
    struct aotx_chain *chain = w.chain;
    unsigned live = mock.live;
    mock.wait = VK_TIMEOUT;
    CHECK(aotx_wsi_recreate(&w, size) == VK_TIMEOUT);
    CHECK(w.surface == surface && w.chain == chain && mock.current == handle && live == mock.live);
    mock.wait = VK_SUCCESS;
    mock.idle = VK_ERROR_OUT_OF_HOST_MEMORY;
    CHECK(aotx_wsi_recreate(&w, size) == mock.idle && mock.retirements == 5);
    CHECK(w.surface == surface && w.chain == chain && mock.current == handle && live == mock.live);
    mock.queue_idle = VK_ERROR_OUT_OF_HOST_MEMORY;
    CHECK(aotx_wsi_close(&w) == mock.queue_idle && w.chain == chain && w.surface == surface);
    mock.idle = mock.queue_idle = VK_SUCCESS;
    CHECK(!aotx_wsi_recreate(&w, size) && w.recreate_count == 6 && mock.live == live);
    mock.create = VK_ERROR_OUT_OF_DATE_KHR;
    CHECK(aotx_wsi_recreate(&w, size) == mock.create && !w.chain && w.surface == surface);
    CHECK(mock.live == 1 && mock.destroyed == mock.created);
    mock.create = VK_SUCCESS;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown && w.recreate_count == 7);
    mock.fail_framebuffer = true;
    CHECK(aotx_wsi_recreate(&w, size) == VK_ERROR_OUT_OF_DEVICE_MEMORY && !w.chain);
    CHECK(mock.live == 1 && mock.destroyed == mock.created);
    mock.fail_framebuffer = false;
    CHECK(!aotx_wsi_recreate(&w, size));
    mock.submit = VK_ERROR_OUT_OF_HOST_MEMORY;
    CHECK(aotx_wsi_draw(&w, size, 0, &shown) == mock.submit && !shown);
    mock.submit = VK_SUCCESS;
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown);
    mock.idle = VK_ERROR_DEVICE_LOST;
    CHECK(aotx_wsi_recreate(&w, size) == VK_ERROR_DEVICE_LOST && w.lost && w.chain);
    CHECK(aotx_wsi_close(&w) == VK_ERROR_DEVICE_LOST && !w.chain && !w.surface);
    CHECK(!aotx_wsi_close(&w) && !mock.live && mock.destroyed == mock.created);
    mock.idle = VK_ERROR_OUT_OF_HOST_MEMORY;
    CHECK(!aotx_wsi_open(&w, &vk, &table, id, size));
    CHECK(!aotx_wsi_draw(&w, size, 0, &shown) && shown);
    CHECK(!aotx_wsi_close(&w) && !w.surface && !mock.live); /* queue-idle fallback */
    CHECK(aotx_hwnd_remove(&table, id));
    CHECK(aotx_wsi_open(&w, &vk, &table, id, size) == VK_ERROR_SURFACE_LOST_KHR);
    *a4_ok = true;
    return true;
}

static bool check_mock_icd(const char *primary, const char *fallback) {
    aotx_icd_t vk;
    const char *paths[] = {primary, fallback};
    for (int i = 0; i < 2; ++i) {
        CHECK(aotx_icd_open(&vk, AOTX_ICD_CUSTOM_PATH, paths[i], true, false));
        CHECK(!strcmp(vk.entry, i ? "vkGetInstanceProcAddr" : "vk_icdGetInstanceProcAddr"));
        CHECK(vk.caps.vendor_id == 42 && !strncmp(vk.validation, "SKIP", 4));
        aotx_icd_close(&vk);
        aotx_icd_close(&vk);
    }
    const char *missing[] = {"vkDestroyInstance", "vkCreateDevice", "vkDestroyDevice", "vkGetDeviceQueue"};
    for (int i = 0; i < 4; ++i) {
        const char *var = i < 2 ? "AOTX_MOCK_MISSING_INSTANCE" : "AOTX_MOCK_MISSING_DEVICE";
        CHECK(!setenv(var, missing[i], 1));
        CHECK(!aotx_icd_open(&vk, AOTX_ICD_CUSTOM_PATH, primary, false, false));
        CHECK(!vk.lib && !vk.instance && !vk.device && strstr(vk.error, missing[i]));
        CHECK(!unsetenv(var));
    }
    return true;
}

static const char *boolean(bool b) { return b ? "true" : "false"; }

static void print_caps(const aotx_vk_caps_t *c) {
    char name[2 * VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    aotx_json_escape(name, sizeof(name), c->gpu_name);
    printf("{\"gpu_name\":\"%s\",\"vendor_id\":%u,\"device_id\":%u,\"vk_api_version\":%u,"
           "\"api\":\"%u.%u.%u\",\"driver_version\":%u,\"max_vertex_input_binding_stride\":%u,",
           name, c->vendor_id, c->device_id, c->vk_api_version, VK_API_VERSION_MAJOR(c->vk_api_version),
           VK_API_VERSION_MINOR(c->vk_api_version), VK_API_VERSION_PATCH(c->vk_api_version),
           c->driver_version, c->max_vertex_input_binding_stride);
    printf("\"VK_KHR_surface\":%s,\"VK_KHR_android_surface\":%s,\"VK_KHR_swapchain\":%s,"
           "\"VK_ANDROID_external_memory_android_hardware_buffer\":%s,\"VK_EXT_queue_family_foreign\":%s,",
           boolean(c->surface), boolean(c->android_surface), boolean(c->swapchain),
           boolean(c->external_memory_ahb), boolean(c->queue_family_foreign));
    printf("\"dxvk_arm64ec_v3.2.1\":{\"api_ge_1_3\":%s,\"VK_KHR_dynamic_rendering\":%s,"
           "\"dynamicRendering\":%s,\"VK_EXT_robustness2\":%s,\"VK_EXT_extended_dynamic_state\":%s,"
           "\"VK_KHR_push_descriptor\":%s,\"VK_EXT_transform_feedback\":%s},",
           boolean(c->api_1_3), boolean(c->khr_dynamic_rendering), boolean(c->dynamic_rendering),
           boolean(c->robustness2), boolean(c->extended_dynamic_state), boolean(c->push_descriptor),
           boolean(c->transform_feedback));
    printf("\"vkd3d_proton_v3.2\":{\"descriptorIndexing\":%s,\"samplerMirrorClampToEdge\":%s,"
           "\"shaderDrawParameters\":%s,\"descriptorBindingSampledImageUpdateAfterBind\":%s,"
           "\"descriptorBindingStorageImageUpdateAfterBind\":%s,\"descriptorBindingUniformBufferUpdateAfterBind\":%s,"
           "\"descriptorBindingStorageBufferUpdateAfterBind\":%s,\"maxUpdateAfterBindDescriptorsInAllPools\":%u,"
           "\"maxPerStageUpdateAfterBindResources\":%u,\"maxDescriptorSetUpdateAfterBindSamplers\":%u,"
           "\"maxDescriptorSetUpdateAfterBindSampledImages\":%u,\"maxDescriptorSetUpdateAfterBindStorageImages\":%u,"
           "\"maxDescriptorSetUpdateAfterBindUniformBuffers\":%u,\"maxDescriptorSetUpdateAfterBindStorageBuffers\":%u}}",
           boolean(c->descriptor_indexing), boolean(c->sampler_mirror_clamp_to_edge),
           boolean(c->shader_draw_parameters), boolean(c->sampled_image_update_after_bind),
           boolean(c->storage_image_update_after_bind), boolean(c->uniform_buffer_update_after_bind),
           boolean(c->storage_buffer_update_after_bind), c->update_after_bind_all_pools,
           c->per_stage_update_after_bind_resources, c->set_uab_samplers, c->set_uab_sampled_images,
           c->set_uab_storage_images, c->set_uab_uniform_buffers, c->set_uab_storage_buffers);
}

int main(int argc, char **argv) {
    bool host = argc == 4 && !strcmp(argv[1], "--host-asan");
    const char *path = NULL;
    bool validation = false;
    if (!host) {
        if (argc < 2 || strcmp(argv[1], "--live")) return 2;
        for (int i = 2; i < argc; ++i) {
            if (!strcmp(argv[i], "--validation")) validation = true;
            else if (!strcmp(argv[i], "--custom-icd") && i + 1 < argc) path = argv[++i];
            else return 2;
        }
    }
    aotx_icd_t bad;
    bool invalid = !aotx_icd_open(&bad, AOTX_ICD_CUSTOM_PATH, "/nonexistent/aotx_bad_icd.so", false, false)
                   && !bad.lib && !bad.device && !bad.instance && !strncmp(bad.error, "dlopen:", 7);
    aotx_icd_close(&bad);
    uint32_t recreates = 0;
    bool hwnd = check_hwnd(), a4 = false, wsi = check_wsi(&a4, &recreates), stats = check_stats();
    bool ok = invalid && hwnd && a4 && wsi && stats;
    printf("{\"invalid_custom_icd_rejected\":%s,\"hwnd_table_ok\":%s,\"mock_wsi_recreate_ok\":%s,"
           "\"recreate_count\":%u,\"mock_w5_1b_a4_ok\":%s,\"quantiles_ok\":%s,",
           boolean(invalid), boolean(hwnd), boolean(wsi), recreates, boolean(a4), boolean(stats));
    if (host) {
        bool icd = check_mock_icd(argv[2], argv[3]);
        printf("\"mock_icd_ok\":%s,\"mock_live_handles\":%u}\n", boolean(icd), mock.live);
        return ok && icd && !mock.live ? 0 : 1;
    }
    aotx_icd_t sys, custom = {0};
    bool loaded = aotx_icd_open(&sys, AOTX_ICD_SYSTEM, NULL, validation, true);
    char error[512];
    aotx_json_escape(error, sizeof(error), sys.error);
    printf("\"icd_load_ok\":%s,\"icd_error\":\"%s\",\"validation_layers\":\"%s\",\"aotx_vk_caps_t\":",
           boolean(loaded), error, sys.validation);
    print_caps(&sys.caps);
    if (!path) printf(",\"turnip_icd_probe\":\"SKIP (no_local_icd)\"");
    else if (aotx_icd_open(&custom, AOTX_ICD_CUSTOM_PATH, path, false, false)) {
        printf(",\"turnip_icd_probe\":\"PASS\",\"turnip_entry\":\"%s\",\"turnip_caps\":", custom.entry);
        print_caps(&custom.caps);
    } else {
        ok = false; /* an explicitly requested driver is not an implicit SKIP */
        aotx_json_escape(error, sizeof(error), custom.error);
        printf(",\"turnip_icd_probe\":\"%s (%s)\"", strstr(custom.error, "HMI") ? "UNSUPPORTED" : "FAIL", error);
    }
    aotx_maps_t maps;
    bool read_ok = aotx_read_maps(&maps);
    printf(",\"maps_read_ok\":%s,\"aotx_rwxp_count\":%u,\"total_rwxp_count\":%u,\"total_rwxs_count\":%u,\"total_wx_count\":%u,"
           "\"rwxp_maps_diag\":\"%s\",\"rss_mb\":%.3f}\n", boolean(read_ok), maps.aotx_rwxp_count,
           maps.total_rwxp_count, maps.total_rwxs_count, maps.total_wx_count, maps.rwxp_maps_diag, maps.rss_mb);
    aotx_icd_close(&custom);
    aotx_icd_close(&sys);
    return ok && loaded && read_ok && !maps.aotx_rwxp_count && !maps.total_rwxp_count &&
           !maps.total_wx_count ? 0 : 1;
}
#endif
