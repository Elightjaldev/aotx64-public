/* W5-1: Dynamically loaded native Vulkan + AHardwareBuffer zero-copy /
 * ANativeWindow-ready rendering backend for RMX5051 (Android API 21 target,
 * -ffixed-x18; zero static -lvulkan/-lnativewindow linkage). */
#define _POSIX_C_SOURCE 200809L
#include "w5_1_vulkan.h"
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static int32_t find_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                uint32_t type_bits,
                                VkMemoryPropertyFlags required) {
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if ((type_bits & (1u << i)) != 0u &&
            (mp->memoryTypes[i].propertyFlags & required) == required) {
            return (int32_t)i;
        }
    }
    return -1;
}

static int has_ext_name(const VkExtensionProperties *exts, uint32_t count,
                        const char *name) {
    for (uint32_t i = 0; i < count; i++) {
        if (strcmp(exts[i].extensionName, name) == 0)
            return 1;
    }
    return 0;
}

#define LOAD_INST_FN(vk, name) \
    ((vk)->p_##name = (PFN_vk##name)(vk)->p_GetInstanceProcAddr((vk)->instance, "vk" #name))
#define LOAD_DEV_FN(vk, name) \
    do { \
        (vk)->p_##name = (PFN_vk##name)(vk)->p_GetDeviceProcAddr((vk)->device, "vk" #name); \
        if (!(vk)->p_##name) goto fail; \
    } while (0)

static int load_nativewindow_symbols(struct aotx_w5_1_vk *vk) {
    vk->nw_lib = dlopen("libnativewindow.so", RTLD_NOW | RTLD_LOCAL);
    if (!vk->nw_lib)
        vk->nw_lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    if (!vk->nw_lib)
        return -1;
    vk->p_ahb_allocate = (aotx_pfn_ahb_allocate)dlsym(vk->nw_lib, "AHardwareBuffer_allocate");
    vk->p_ahb_release = (aotx_pfn_ahb_release)dlsym(vk->nw_lib, "AHardwareBuffer_release");
    vk->p_ahb_describe = (aotx_pfn_ahb_describe)dlsym(vk->nw_lib, "AHardwareBuffer_describe");
    vk->p_ahb_lock = (aotx_pfn_ahb_lock)dlsym(vk->nw_lib, "AHardwareBuffer_lock");
    vk->p_ahb_unlock = (aotx_pfn_ahb_unlock)dlsym(vk->nw_lib, "AHardwareBuffer_unlock");
    return (vk->p_ahb_allocate && vk->p_ahb_release && vk->p_ahb_describe &&
            vk->p_ahb_lock && vk->p_ahb_unlock) ? 0 : -1;
}

static int create_ahb_render_target(struct aotx_w5_1_vk *vk) {
    if (!vk->info.ahb_ext_supported ||
        !vk->p_GetAndroidHardwareBufferPropertiesANDROID ||
        load_nativewindow_symbols(vk) != 0) {
        snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status),
                 "SKIP (ext_missing)");
        return -1;
    }

    AHardwareBuffer_Desc ahb_desc = {
        .width = vk->width, .height = vk->height, .layers = 1,
        .format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM,
        .usage = AHARDWAREBUFFER_USAGE_GPU_FRAMEBUFFER |
                 AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN,
    };
    if (vk->p_ahb_allocate(&ahb_desc, &vk->ahb) != 0 || !vk->ahb) {
        snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status),
                 "SKIP (ahb_alloc_failed)");
        return -1;
    }

    AHardwareBuffer_Desc actual = {0};
    vk->p_ahb_describe(vk->ahb, &actual);
    vk->info.ahb_stride_pixels = actual.stride ? actual.stride : vk->width;

    VkAndroidHardwareBufferFormatPropertiesANDROID fmt_props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID,
    };
    VkAndroidHardwareBufferPropertiesANDROID ahb_props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID,
        .pNext = &fmt_props,
    };
    if (vk->p_GetAndroidHardwareBufferPropertiesANDROID(vk->device, vk->ahb, &ahb_props) != VK_SUCCESS ||
        fmt_props.format == VK_FORMAT_UNDEFINED) {
        vk->p_ahb_release(vk->ahb);
        vk->ahb = NULL;
        snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status),
                 "SKIP (ahb_props_failed)");
        return -1;
    }

    vk->color_format = fmt_props.format;
    VkExternalMemoryImageCreateInfo ext_img = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
        .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID,
    };
    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .pNext = &ext_img,
        .imageType = VK_IMAGE_TYPE_2D,
        .format = vk->color_format,
        .extent = {vk->width, vk->height, 1}, .mipLevels = 1, .arrayLayers = 1,
        .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE, .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    if (vk->p_CreateImage(vk->device, &ici, NULL, &vk->rt_image) != VK_SUCCESS) {
        vk->p_ahb_release(vk->ahb);
        vk->ahb = NULL;
        snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status),
                 "SKIP (ahb_image_failed)");
        return -1;
    }

    int32_t mem_idx = find_memory_type(&vk->mem_props, ahb_props.memoryTypeBits, 0);
    VkMemoryDedicatedAllocateInfo ded = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, .image = vk->rt_image,
    };
    VkImportAndroidHardwareBufferInfoANDROID imp = {
        .sType = VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID,
        .pNext = &ded, .buffer = vk->ahb,
    };
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .pNext = &imp,
        .allocationSize = ahb_props.allocationSize,
        .memoryTypeIndex = (uint32_t)(mem_idx >= 0 ? mem_idx : 0),
    };
    if (mem_idx < 0 ||
        vk->p_AllocateMemory(vk->device, &mai, NULL, &vk->rt_memory) != VK_SUCCESS ||
        vk->p_BindImageMemory(vk->device, vk->rt_image, vk->rt_memory, 0) != VK_SUCCESS) {
        if (vk->rt_memory != VK_NULL_HANDLE) {
            vk->p_FreeMemory(vk->device, vk->rt_memory, NULL);
            vk->rt_memory = VK_NULL_HANDLE;
        }
        vk->p_DestroyImage(vk->device, vk->rt_image, NULL);
        vk->rt_image = VK_NULL_HANDLE;
        vk->p_ahb_release(vk->ahb);
        vk->ahb = NULL;
        snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status),
                 "SKIP (ahb_import_failed)");
        return -1;
    }

    vk->info.ahb_zero_copy = 1;
    vk->info.ahb_qfot_barrier_mode = vk->info.foreign_queue_ext_supported
        ? "VK_QUEUE_FAMILY_FOREIGN_EXT" : "VK_QUEUE_FAMILY_EXTERNAL";
    snprintf(vk->info.ahb_zero_copy_status, sizeof(vk->info.ahb_zero_copy_status), "ok");
    return 0;
}

static int create_staging_fallback_target(struct aotx_w5_1_vk *vk) {
    vk->color_format = VK_FORMAT_R8G8B8A8_UNORM;
    vk->info.ahb_qfot_barrier_mode = "staging";
    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .imageType = VK_IMAGE_TYPE_2D,
        .format = vk->color_format, .extent = {vk->width, vk->height, 1},
        .mipLevels = 1, .arrayLayers = 1, .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE, .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    if (vk->p_CreateImage(vk->device, &ici, NULL, &vk->rt_image) != VK_SUCCESS)
        return -1;
    VkMemoryRequirements req;
    vk->p_GetImageMemoryRequirements(vk->device, vk->rt_image, &req);
    int32_t m_idx = find_memory_type(&vk->mem_props, req.memoryTypeBits,
                                     VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (m_idx < 0)
        m_idx = find_memory_type(&vk->mem_props, req.memoryTypeBits, 0);
    if (m_idx < 0)
        return -1;
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = (uint32_t)m_idx,
    };
    if (vk->p_AllocateMemory(vk->device, &mai, NULL, &vk->rt_memory) != VK_SUCCESS ||
        vk->p_BindImageMemory(vk->device, vk->rt_image, vk->rt_memory, 0) != VK_SUCCESS)
        return -1;

    VkBufferCreateInfo bci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = (VkDeviceSize)vk->width * (VkDeviceSize)vk->height * 4u,
        .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    if (vk->p_CreateBuffer(vk->device, &bci, NULL, &vk->staging_buf) != VK_SUCCESS)
        return -1;
    VkMemoryRequirements breq;
    vk->p_GetBufferMemoryRequirements(vk->device, vk->staging_buf, &breq);
    int32_t sm_idx = find_memory_type(&vk->mem_props, breq.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (sm_idx < 0)
        return -1;
    VkMemoryAllocateInfo smai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = breq.size, .memoryTypeIndex = (uint32_t)sm_idx,
    };
    if (vk->p_AllocateMemory(vk->device, &smai, NULL, &vk->staging_mem) != VK_SUCCESS ||
        vk->p_BindBufferMemory(vk->device, vk->staging_buf, vk->staging_mem, 0) != VK_SUCCESS)
        return -1;
    vk->info.ahb_zero_copy = 0;
    return 0;
}

int aotx_w5_1_vk_init(struct aotx_w5_1_vk *vk, uint32_t width, uint32_t height) {
    if (!vk || !width || !height)
        return -1;
    memset(vk, 0, sizeof(*vk));
    vk->width = width;
    vk->height = height;
    snprintf(vk->info.anativewindow_present_status,
             sizeof(vk->info.anativewindow_present_status),
             "SKIP (no_android_surface_in_cli)");
    double t0 = now_ms();

    vk->vk_lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!vk->vk_lib)
        vk->vk_lib = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!vk->vk_lib)
        return -1;
    vk->p_GetInstanceProcAddr =
        (PFN_vkGetInstanceProcAddr)dlsym(vk->vk_lib, "vkGetInstanceProcAddr");
    if (!vk->p_GetInstanceProcAddr)
        goto fail;

    void *sym_surf = dlsym(vk->vk_lib, "vkCreateAndroidSurfaceKHR");
    vk->p_EnumerateInstanceExtensionProperties =
        (PFN_vkEnumerateInstanceExtensionProperties)vk->p_GetInstanceProcAddr(
            VK_NULL_HANDLE, "vkEnumerateInstanceExtensionProperties");
    vk->p_CreateInstance = (PFN_vkCreateInstance)vk->p_GetInstanceProcAddr(
        VK_NULL_HANDLE, "vkCreateInstance");
    if (!vk->p_CreateInstance)
        goto fail;

    const char *inst_exts[4];
    uint32_t inst_ext_cnt = 0;
    if (vk->p_EnumerateInstanceExtensionProperties) {
        uint32_t cnt = 0;
        if (vk->p_EnumerateInstanceExtensionProperties(NULL, &cnt, NULL) == VK_SUCCESS && cnt > 0) {
            VkExtensionProperties *exts = (VkExtensionProperties *)calloc(cnt, sizeof(*exts));
            if (exts) {
                if (vk->p_EnumerateInstanceExtensionProperties(NULL, &cnt, exts) == VK_SUCCESS) {
                    if (has_ext_name(exts, cnt, VK_KHR_SURFACE_EXTENSION_NAME) &&
                        has_ext_name(exts, cnt, VK_KHR_ANDROID_SURFACE_EXTENSION_NAME)) {
                        inst_exts[inst_ext_cnt++] = VK_KHR_SURFACE_EXTENSION_NAME;
                        inst_exts[inst_ext_cnt++] = VK_KHR_ANDROID_SURFACE_EXTENSION_NAME;
                        vk->info.android_surface_ext_supported = 1;
                    }
                    if (has_ext_name(exts, cnt, VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME))
                        inst_exts[inst_ext_cnt++] = VK_KHR_GET_PHYSICAL_DEVICE_PROPERTIES_2_EXTENSION_NAME;
                    if (has_ext_name(exts, cnt, VK_KHR_EXTERNAL_MEMORY_CAPABILITIES_EXTENSION_NAME))
                        inst_exts[inst_ext_cnt++] = VK_KHR_EXTERNAL_MEMORY_CAPABILITIES_EXTENSION_NAME;
                }
                free(exts);
            }
        }
    }

    VkApplicationInfo app = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "aotx64_w5_1",
        .applicationVersion = 1, .pEngineName = "aotx64", .engineVersion = 1,
        .apiVersion = VK_API_VERSION_1_1,
    };
    VkInstanceCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app,
        .enabledExtensionCount = inst_ext_cnt,
        .ppEnabledExtensionNames = inst_ext_cnt ? inst_exts : NULL,
    };
    if (vk->p_CreateInstance(&ici, NULL, &vk->instance) != VK_SUCCESS) {
        app.apiVersion = VK_API_VERSION_1_0;
        if (vk->p_CreateInstance(&ici, NULL, &vk->instance) != VK_SUCCESS)
            goto fail;
    }

    LOAD_INST_FN(vk, GetDeviceProcAddr);
    LOAD_INST_FN(vk, DestroyInstance);
    LOAD_INST_FN(vk, EnumeratePhysicalDevices);
    LOAD_INST_FN(vk, GetPhysicalDeviceProperties);
    LOAD_INST_FN(vk, GetPhysicalDeviceMemoryProperties);
    LOAD_INST_FN(vk, GetPhysicalDeviceQueueFamilyProperties);
    LOAD_INST_FN(vk, EnumerateDeviceExtensionProperties);
    LOAD_INST_FN(vk, CreateDevice);
    LOAD_INST_FN(vk, CreateAndroidSurfaceKHR);
    LOAD_INST_FN(vk, DestroySurfaceKHR);
    LOAD_INST_FN(vk, GetPhysicalDeviceSurfaceSupportKHR);
    LOAD_INST_FN(vk, GetPhysicalDeviceSurfaceCapabilitiesKHR);
    LOAD_INST_FN(vk, GetPhysicalDeviceSurfaceFormatsKHR);
    vk->info.vk_android_surface_sym_ok =
        (vk->p_CreateAndroidSurfaceKHR != NULL || sym_surf != NULL) ? 1 : 0;

    if (!vk->p_GetDeviceProcAddr || !vk->p_DestroyInstance || !vk->p_EnumeratePhysicalDevices ||
        !vk->p_GetPhysicalDeviceProperties || !vk->p_GetPhysicalDeviceMemoryProperties ||
        !vk->p_GetPhysicalDeviceQueueFamilyProperties ||
        !vk->p_EnumerateDeviceExtensionProperties || !vk->p_CreateDevice)
        goto fail;

    uint32_t pd_cnt = 0;
    if (vk->p_EnumeratePhysicalDevices(vk->instance, &pd_cnt, NULL) != VK_SUCCESS || pd_cnt == 0)
        goto fail;
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(pd_cnt, sizeof(*pds));
    if (!pds)
        goto fail;
    if (vk->p_EnumeratePhysicalDevices(vk->instance, &pd_cnt, pds) != VK_SUCCESS) {
        free(pds);
        goto fail;
    }
    VkPhysicalDevice chosen = pds[0];
    VkPhysicalDeviceProperties chosen_props = {0};
    vk->p_GetPhysicalDeviceProperties(chosen, &chosen_props);
    for (uint32_t i = 0; i < pd_cnt; i++) {
        VkPhysicalDeviceProperties pp = {0};
        vk->p_GetPhysicalDeviceProperties(pds[i], &pp);
        if (pp.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU ||
            pp.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) {
            chosen = pds[i];
            chosen_props = pp;
            break;
        }
    }
    free(pds);

    vk->phys_dev = chosen;
    snprintf(vk->info.gpu_name, sizeof(vk->info.gpu_name), "%s", chosen_props.deviceName);
    vk->info.vendor_id = chosen_props.vendorID;
    vk->info.device_id = chosen_props.deviceID;
    vk->info.api_version = chosen_props.apiVersion;
    vk->info.driver_version = chosen_props.driverVersion;
    vk->max_vertex_input_binding_stride = chosen_props.limits.maxVertexInputBindingStride;
    vk->max_viewport_dims[0] = chosen_props.limits.maxViewportDimensions[0];
    vk->max_viewport_dims[1] = chosen_props.limits.maxViewportDimensions[1];
    vk->viewport_bounds_range[0] = chosen_props.limits.viewportBoundsRange[0];
    vk->viewport_bounds_range[1] = chosen_props.limits.viewportBoundsRange[1];
    vk->p_GetPhysicalDeviceMemoryProperties(vk->phys_dev, &vk->mem_props);

    uint32_t qf_cnt = 0;
    vk->p_GetPhysicalDeviceQueueFamilyProperties(vk->phys_dev, &qf_cnt, NULL);
    VkQueueFamilyProperties *qfs = qf_cnt ? (VkQueueFamilyProperties *)calloc(qf_cnt, sizeof(*qfs)) : NULL;
    if (!qfs)
        goto fail;
    vk->p_GetPhysicalDeviceQueueFamilyProperties(vk->phys_dev, &qf_cnt, qfs);
    int found_qf = 0;
    for (uint32_t i = 0; i < qf_cnt; i++) {
        if ((qfs[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0u) {
            vk->queue_family = i;
            found_qf = 1;
            break;
        }
    }
    free(qfs);
    if (!found_qf)
        goto fail;

    static const char *const WANT_DEV_EXTS[] = {
        VK_ANDROID_EXTERNAL_MEMORY_ANDROID_HARDWARE_BUFFER_EXTENSION_NAME,
        VK_KHR_SWAPCHAIN_EXTENSION_NAME,
        VK_EXT_QUEUE_FAMILY_FOREIGN_EXTENSION_NAME,
        VK_KHR_EXTERNAL_MEMORY_EXTENSION_NAME,
        VK_KHR_DEDICATED_ALLOCATION_EXTENSION_NAME,
        VK_KHR_GET_MEMORY_REQUIREMENTS_2_EXTENSION_NAME,
        VK_KHR_BIND_MEMORY_2_EXTENSION_NAME,
        VK_KHR_SAMPLER_YCBCR_CONVERSION_EXTENSION_NAME,
        VK_KHR_MAINTENANCE1_EXTENSION_NAME,
    };
    const char *dev_exts[12];
    uint32_t dev_ext_cnt = 0, dext_total = 0;
    if (vk->p_EnumerateDeviceExtensionProperties(vk->phys_dev, NULL, &dext_total, NULL) == VK_SUCCESS && dext_total > 0) {
        VkExtensionProperties *dexts = (VkExtensionProperties *)calloc(dext_total, sizeof(*dexts));
        if (dexts) {
            if (vk->p_EnumerateDeviceExtensionProperties(vk->phys_dev, NULL, &dext_total, dexts) == VK_SUCCESS) {
                for (size_t i = 0; i < sizeof(WANT_DEV_EXTS) / sizeof(WANT_DEV_EXTS[0]); i++) {
                    if (has_ext_name(dexts, dext_total, WANT_DEV_EXTS[i])) {
                        dev_exts[dev_ext_cnt++] = WANT_DEV_EXTS[i];
                        if (i == 0) vk->info.ahb_ext_supported = 1;
                        else if (i == 1) vk->info.swapchain_ext_supported = 1;
                        else if (i == 2) vk->info.foreign_queue_ext_supported = 1;
                    }
                }
            }
            free(dexts);
        }
    }

    float q_prio = 1.0f;
    VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = vk->queue_family, .queueCount = 1, .pQueuePriorities = &q_prio,
    };
    VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &qci,
        .enabledExtensionCount = dev_ext_cnt,
        .ppEnabledExtensionNames = dev_ext_cnt ? dev_exts : NULL,
    };
    if (vk->p_CreateDevice(vk->phys_dev, &dci, NULL, &vk->device) != VK_SUCCESS)
        goto fail;

    LOAD_DEV_FN(vk, DestroyDevice); LOAD_DEV_FN(vk, GetDeviceQueue);
    LOAD_DEV_FN(vk, QueueSubmit); LOAD_DEV_FN(vk, QueueWaitIdle);
    LOAD_DEV_FN(vk, DeviceWaitIdle); LOAD_DEV_FN(vk, AllocateMemory);
    LOAD_DEV_FN(vk, FreeMemory); LOAD_DEV_FN(vk, MapMemory);
    LOAD_DEV_FN(vk, UnmapMemory); LOAD_DEV_FN(vk, CreateBuffer);
    LOAD_DEV_FN(vk, DestroyBuffer); LOAD_DEV_FN(vk, GetBufferMemoryRequirements);
    LOAD_DEV_FN(vk, BindBufferMemory); LOAD_DEV_FN(vk, CreateImage);
    LOAD_DEV_FN(vk, DestroyImage); LOAD_DEV_FN(vk, GetImageMemoryRequirements);
    LOAD_DEV_FN(vk, BindImageMemory); LOAD_DEV_FN(vk, CreateImageView);
    LOAD_DEV_FN(vk, DestroyImageView); LOAD_DEV_FN(vk, CreateShaderModule);
    LOAD_DEV_FN(vk, DestroyShaderModule); LOAD_DEV_FN(vk, CreateRenderPass);
    LOAD_DEV_FN(vk, DestroyRenderPass); LOAD_DEV_FN(vk, CreateFramebuffer);
    LOAD_DEV_FN(vk, DestroyFramebuffer); LOAD_DEV_FN(vk, CreatePipelineLayout);
    LOAD_DEV_FN(vk, DestroyPipelineLayout); LOAD_DEV_FN(vk, CreateGraphicsPipelines);
    LOAD_DEV_FN(vk, DestroyPipeline); LOAD_DEV_FN(vk, CreateCommandPool);
    LOAD_DEV_FN(vk, DestroyCommandPool); LOAD_DEV_FN(vk, AllocateCommandBuffers);
    LOAD_DEV_FN(vk, ResetCommandBuffer); LOAD_DEV_FN(vk, BeginCommandBuffer);
    LOAD_DEV_FN(vk, EndCommandBuffer); LOAD_DEV_FN(vk, CmdBeginRenderPass);
    LOAD_DEV_FN(vk, CmdEndRenderPass); LOAD_DEV_FN(vk, CmdBindPipeline);
    LOAD_DEV_FN(vk, CmdSetViewport); LOAD_DEV_FN(vk, CmdSetScissor);
    LOAD_DEV_FN(vk, CmdBindVertexBuffers); LOAD_DEV_FN(vk, CmdDraw);
    LOAD_DEV_FN(vk, CmdPipelineBarrier); LOAD_DEV_FN(vk, CmdCopyImageToBuffer);
    LOAD_DEV_FN(vk, CreateFence); LOAD_DEV_FN(vk, DestroyFence);
    LOAD_DEV_FN(vk, WaitForFences); LOAD_DEV_FN(vk, ResetFences);
    if (vk->info.ahb_ext_supported)
        LOAD_DEV_FN(vk, GetAndroidHardwareBufferPropertiesANDROID);
    if (vk->info.swapchain_ext_supported) {
        LOAD_DEV_FN(vk, CreateSwapchainKHR);
        LOAD_DEV_FN(vk, DestroySwapchainKHR);
    }

    vk->p_GetDeviceQueue(vk->device, vk->queue_family, 0, &vk->queue);

    VkCommandPoolCreateInfo cpci = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        .queueFamilyIndex = vk->queue_family,
    };
    if (vk->p_CreateCommandPool(vk->device, &cpci, NULL, &vk->cmd_pool) != VK_SUCCESS)
        goto fail;
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = vk->cmd_pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1,
    };
    if (vk->p_AllocateCommandBuffers(vk->device, &cbai, &vk->cmd_buf) != VK_SUCCESS)
        goto fail;
    VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    if (vk->p_CreateFence(vk->device, &fci, NULL, &vk->frame_fence) != VK_SUCCESS)
        goto fail;

    if (create_ahb_render_target(vk) != 0 && create_staging_fallback_target(vk) != 0)
        goto fail;

    VkImageViewCreateInfo ivci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = vk->rt_image,
        .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = vk->color_format,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
    };
    if (vk->p_CreateImageView(vk->device, &ivci, NULL, &vk->rt_view) != VK_SUCCESS)
        goto fail;

    VkAttachmentDescription color_att = {
        .format = vk->color_format, .samples = VK_SAMPLE_COUNT_1_BIT,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
        .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .initialLayout = vk->info.ahb_zero_copy ? VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                                               : VK_IMAGE_LAYOUT_UNDEFINED,
        .finalLayout = vk->info.ahb_zero_copy ? VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                                              : VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
    };
    VkAttachmentReference color_ref = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription subpass = {
        .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
        .colorAttachmentCount = 1, .pColorAttachments = &color_ref,
    };
    VkSubpassDependency deps[2] = {
        {.srcSubpass = VK_SUBPASS_EXTERNAL, .dstSubpass = 0,
         .srcStageMask = VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
         .dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
         .dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT},
        {.srcSubpass = 0, .dstSubpass = VK_SUBPASS_EXTERNAL,
         .srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
         .srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
         .dstStageMask = VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
         .dstAccessMask = VK_ACCESS_HOST_READ_BIT | VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_MEMORY_READ_BIT},
    };
    VkRenderPassCreateInfo rpci = {
        .sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &color_att,
        .subpassCount = 1, .pSubpasses = &subpass,
        .dependencyCount = 2, .pDependencies = deps,
    };
    if (vk->p_CreateRenderPass(vk->device, &rpci, NULL, &vk->render_pass) != VK_SUCCESS)
        goto fail;

    VkFramebufferCreateInfo fbci = {
        .sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, .renderPass = vk->render_pass,
        .attachmentCount = 1, .pAttachments = &vk->rt_view,
        .width = vk->width, .height = vk->height, .layers = 1,
    };
    if (vk->p_CreateFramebuffer(vk->device, &fbci, NULL, &vk->framebuffer) != VK_SUCCESS)
        goto fail;

    VkPipelineLayoutCreateInfo plci = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    if (vk->p_CreatePipelineLayout(vk->device, &plci, NULL, &vk->pipe_layout) != VK_SUCCESS)
        goto fail;

    vk->viewport = (struct aotx_w5_1_vk_viewport){0.0f, 0.0f, (float)width, (float)height, 0.0f, 1.0f};
    vk->info.device_init_ms = now_ms() - t0;
    return 0;

fail:
    aotx_w5_1_vk_destroy(vk);
    return -1;
}

static void drain_deferred_resources(struct aotx_w5_1_vk *vk) {
    if (!vk || vk->device == VK_NULL_HANDLE || vk->gpu_quiesce_unconfirmed)
        return;
    for (uint32_t i = 0; i < vk->deferred_buf_count; ++i) {
        struct aotx_w5_1_deferred_buf *d = &vk->deferred_bufs[i];
        if (d->is_mapped && d->memory != VK_NULL_HANDLE && vk->p_UnmapMemory)
            vk->p_UnmapMemory(vk->device, d->memory);
        if (d->buffer != VK_NULL_HANDLE && vk->p_DestroyBuffer)
            vk->p_DestroyBuffer(vk->device, d->buffer, NULL);
        if (d->memory != VK_NULL_HANDLE && vk->p_FreeMemory)
            vk->p_FreeMemory(vk->device, d->memory, NULL);
    }
    vk->deferred_buf_count = 0;
    for (uint32_t i = 0; i < vk->deferred_shader_count; ++i) {
        if (vk->deferred_shaders[i] != VK_NULL_HANDLE && vk->p_DestroyShaderModule)
            vk->p_DestroyShaderModule(vk->device, vk->deferred_shaders[i], NULL);
    }
    vk->deferred_shader_count = 0;
}

int aotx_w5_1_vk_confirm_idle(struct aotx_w5_1_vk *vk) {
    if (!vk || vk->device == VK_NULL_HANDLE)
        return 0;
    if (!vk->gpu_quiesce_unconfirmed || vk->device_lost) {
        drain_deferred_resources(vk);
        return 0;
    }
    if (vk->p_DeviceWaitIdle) {
        VkResult r = vk->p_DeviceWaitIdle(vk->device);
        if (r == VK_SUCCESS) {
            vk->gpu_quiesce_unconfirmed = 0;
            drain_deferred_resources(vk);
            return 0;
        }
        if (r == VK_ERROR_DEVICE_LOST) {
            vk->device_lost = 1;
            vk->gpu_quiesce_unconfirmed = 0;
            drain_deferred_resources(vk);
            return 0;
        }
    }
    return -1;
}

int aotx_w5_1_vk_destroy(struct aotx_w5_1_vk *vk) {
    if (!vk)
        return 0;
    if (vk->device != VK_NULL_HANDLE) {
        if (vk->gpu_quiesce_unconfirmed) {
            if (aotx_w5_1_vk_confirm_idle(vk) != 0) {
                vk->deferred_in_flight_destroys++;
                return -1;
            }
        } else if (!vk->device_lost && vk->p_DeviceWaitIdle) {
            VkResult r = vk->p_DeviceWaitIdle(vk->device);
            if (r == VK_ERROR_DEVICE_LOST) {
                vk->device_lost = 1;
            } else if (r != VK_SUCCESS && (vk->submission_failed || vk->deferred_buf_count ||
                                           vk->deferred_shader_count || vk->deferred_overflow_count)) {
                vk->gpu_quiesce_unconfirmed = 1;
                vk->deferred_in_flight_destroys++;
                return -1;
            }
        }
        drain_deferred_resources(vk);
        if (vk->deferred_overflow_count > 0u) {
            /* W5-3-N2: Untracked deferred child handles remain alive; forbid
             * vkDestroyDevice (VUID-vkDestroyDevice-device-00378) & instance teardown. */
            vk->deferred_in_flight_destroys++;
            return -1;
        }
        if (vk->swapchain != VK_NULL_HANDLE && vk->p_DestroySwapchainKHR)
            vk->p_DestroySwapchainKHR(vk->device, vk->swapchain, NULL);
        if (vk->pipeline != VK_NULL_HANDLE && vk->p_DestroyPipeline)
            vk->p_DestroyPipeline(vk->device, vk->pipeline, NULL);
        if (vk->pipe_layout != VK_NULL_HANDLE && vk->p_DestroyPipelineLayout)
            vk->p_DestroyPipelineLayout(vk->device, vk->pipe_layout, NULL);
        if (vk->framebuffer != VK_NULL_HANDLE && vk->p_DestroyFramebuffer)
            vk->p_DestroyFramebuffer(vk->device, vk->framebuffer, NULL);
        if (vk->render_pass != VK_NULL_HANDLE && vk->p_DestroyRenderPass)
            vk->p_DestroyRenderPass(vk->device, vk->render_pass, NULL);
        if (vk->rt_view != VK_NULL_HANDLE && vk->p_DestroyImageView)
            vk->p_DestroyImageView(vk->device, vk->rt_view, NULL);
        if (vk->staging_buf != VK_NULL_HANDLE && vk->p_DestroyBuffer)
            vk->p_DestroyBuffer(vk->device, vk->staging_buf, NULL);
        if (vk->staging_mem != VK_NULL_HANDLE && vk->p_FreeMemory)
            vk->p_FreeMemory(vk->device, vk->staging_mem, NULL);
        if (vk->rt_image != VK_NULL_HANDLE && vk->p_DestroyImage)
            vk->p_DestroyImage(vk->device, vk->rt_image, NULL);
        if (vk->rt_memory != VK_NULL_HANDLE && vk->p_FreeMemory)
            vk->p_FreeMemory(vk->device, vk->rt_memory, NULL);
        if (vk->frame_fence != VK_NULL_HANDLE && vk->p_DestroyFence)
            vk->p_DestroyFence(vk->device, vk->frame_fence, NULL);
        if (vk->cmd_pool != VK_NULL_HANDLE && vk->p_DestroyCommandPool)
            vk->p_DestroyCommandPool(vk->device, vk->cmd_pool, NULL);
        if (vk->p_DestroyDevice) vk->p_DestroyDevice(vk->device, NULL);
    }
    if (vk->ahb && vk->p_ahb_release) vk->p_ahb_release(vk->ahb);
    if (vk->surface != VK_NULL_HANDLE && vk->instance != VK_NULL_HANDLE && vk->p_DestroySurfaceKHR)
        vk->p_DestroySurfaceKHR(vk->instance, vk->surface, NULL);
    if (vk->instance != VK_NULL_HANDLE && vk->p_DestroyInstance)
        vk->p_DestroyInstance(vk->instance, NULL);
    if (vk->nw_lib) dlclose(vk->nw_lib);
    if (vk->vk_lib) dlclose(vk->vk_lib);
    memset(vk, 0, sizeof(*vk));
    return 0;
}

int aotx_w5_1_vk_bind_surface(struct aotx_w5_1_vk *vk, struct ANativeWindow *win) {
    if (!vk)
        return -1;
    /* Rebind in destruction order. No stale surface on failure or detach. */
    if (vk->swapchain) {
        if (!vk->p_DestroySwapchainKHR || !vk->p_DeviceWaitIdle ||
            vk->p_DeviceWaitIdle(vk->device) != VK_SUCCESS) return -1;
        vk->p_DestroySwapchainKHR(vk->device, vk->swapchain, NULL);
        vk->swapchain = VK_NULL_HANDLE;
    }
    if (vk->surface) {
        if (!vk->p_DestroySurfaceKHR) return -1;
        vk->p_DestroySurfaceKHR(vk->instance, vk->surface, NULL);
        vk->surface = VK_NULL_HANDLE;
    }
    if (!win) {
        snprintf(vk->info.anativewindow_present_status,
                 sizeof(vk->info.anativewindow_present_status),
                 "SKIP (no_android_surface_in_cli)");
        return 0;
    }
    if (!vk->p_CreateAndroidSurfaceKHR || !vk->p_CreateSwapchainKHR ||
        !vk->p_DestroySurfaceKHR || !vk->p_DestroySwapchainKHR ||
        !vk->p_GetPhysicalDeviceSurfaceSupportKHR ||
        !vk->p_GetPhysicalDeviceSurfaceCapabilitiesKHR ||
        !vk->p_GetPhysicalDeviceSurfaceFormatsKHR) {
        snprintf(vk->info.anativewindow_present_status,
                 sizeof(vk->info.anativewindow_present_status),
                 "SKIP (surface_ext_missing)");
        return -1;
    }
    VkAndroidSurfaceCreateInfoKHR sci = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR, .window = win,
    };
    VkSurfaceKHR surface = VK_NULL_HANDLE;
    if (vk->p_CreateAndroidSurfaceKHR(vk->instance, &sci, NULL, &surface) != VK_SUCCESS)
        return -1;
    vk->surface = surface;
    VkBool32 supported = VK_FALSE;
    VkSurfaceCapabilitiesKHR caps = {0};
    VkSurfaceFormatKHR *formats = NULL;
    uint32_t count = 0;
    if (vk->p_GetPhysicalDeviceSurfaceSupportKHR(vk->phys_dev, vk->queue_family, surface,
                                                &supported) != VK_SUCCESS || !supported ||
        vk->p_GetPhysicalDeviceSurfaceCapabilitiesKHR(vk->phys_dev, surface, &caps) != VK_SUCCESS ||
        !caps.supportedCompositeAlpha || !(caps.supportedUsageFlags & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) ||
        vk->p_GetPhysicalDeviceSurfaceFormatsKHR(vk->phys_dev, surface, &count, NULL) != VK_SUCCESS ||
        !count) goto fail;
    formats = calloc(count, sizeof(*formats));
    if (!formats || vk->p_GetPhysicalDeviceSurfaceFormatsKHR(vk->phys_dev, surface, &count,
                                                             formats) != VK_SUCCESS || !count)
        goto fail;
    VkSurfaceFormatKHR fmt = formats[0];
    if (fmt.format == VK_FORMAT_UNDEFINED) {
        if (count != 1 || vk->color_format == VK_FORMAT_UNDEFINED) goto fail;
        fmt.format = vk->color_format;
    }
    VkCompositeAlphaFlagsKHR alpha = caps.supportedCompositeAlpha;
    VkExtent2D extent = caps.currentExtent;
    if (extent.width == UINT32_MAX) {
        extent = (VkExtent2D){vk->width, vk->height};
        if (extent.width < caps.minImageExtent.width) extent.width = caps.minImageExtent.width;
        if (extent.height < caps.minImageExtent.height) extent.height = caps.minImageExtent.height;
        if (extent.width > caps.maxImageExtent.width) extent.width = caps.maxImageExtent.width;
        if (extent.height > caps.maxImageExtent.height) extent.height = caps.maxImageExtent.height;
    }
    if (!extent.width || !extent.height) goto fail;
    uint32_t min_img = caps.minImageCount > 2 ? caps.minImageCount : 2;
    if (caps.maxImageCount > 0 && min_img > caps.maxImageCount)
        min_img = caps.maxImageCount;
    VkSwapchainCreateInfoKHR swci = {
        .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = vk->surface,
        .minImageCount = min_img, .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace,
        .imageExtent = extent,
        .imageArrayLayers = 1, .imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT,
        .imageSharingMode = VK_SHARING_MODE_EXCLUSIVE, .preTransform = caps.currentTransform,
        .compositeAlpha = (VkCompositeAlphaFlagBitsKHR)(alpha & (0u - alpha)),
        .presentMode = VK_PRESENT_MODE_FIFO_KHR, .clipped = VK_TRUE,
    };
    VkSwapchainKHR swapchain = VK_NULL_HANDLE;
    if (vk->p_CreateSwapchainKHR(vk->device, &swci, NULL, &swapchain) != VK_SUCCESS)
        goto fail;
    vk->swapchain = swapchain;
    free(formats);
    snprintf(vk->info.anativewindow_present_status, sizeof(vk->info.anativewindow_present_status), "ok");
    return 0;
fail:
    free(formats);
    vk->p_DestroySurfaceKHR(vk->instance, vk->surface, NULL);
    vk->surface = VK_NULL_HANDLE;
    snprintf(vk->info.anativewindow_present_status, sizeof(vk->info.anativewindow_present_status), "failed");
    return -1;
}

int aotx_w5_1_vk_create_buffer(struct aotx_w5_1_vk *vk, uint64_t size,
                               struct aotx_w5_1_vk_buffer *out) {
    if (!vk || !out || size == 0)
        return -1;
    memset(out, 0, sizeof(*out));
    VkBufferCreateInfo bci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = size,
        .usage = VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    if (vk->p_CreateBuffer(vk->device, &bci, NULL, &out->buffer) != VK_SUCCESS)
        return -1;
    VkMemoryRequirements req;
    vk->p_GetBufferMemoryRequirements(vk->device, out->buffer, &req);
    int32_t m_idx = find_memory_type(&vk->mem_props, req.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = (uint32_t)(m_idx >= 0 ? m_idx : 0),
    };
    if (m_idx < 0 ||
        vk->p_AllocateMemory(vk->device, &mai, NULL, &out->memory) != VK_SUCCESS ||
        vk->p_BindBufferMemory(vk->device, out->buffer, out->memory, 0) != VK_SUCCESS) {
        if (out->memory != VK_NULL_HANDLE) vk->p_FreeMemory(vk->device, out->memory, NULL);
        vk->p_DestroyBuffer(vk->device, out->buffer, NULL);
        memset(out, 0, sizeof(*out));
        return -1;
    }
    out->size = size;
    return 0;
}

int aotx_w5_1_vk_destroy_buffer(struct aotx_w5_1_vk *vk, struct aotx_w5_1_vk_buffer *buf) {
    if (!vk || !buf)
        return 0;
    if (vk->bound_vb == buf)
        vk->bound_vb = NULL;
    if (vk->device != VK_NULL_HANDLE &&
        (buf->buffer != VK_NULL_HANDLE || buf->memory != VK_NULL_HANDLE)) {
        if (vk->gpu_quiesce_unconfirmed && aotx_w5_1_vk_confirm_idle(vk) != 0) {
            VkBuffer push_buf = buf->buffer;
            VkDeviceMemory push_mem = buf->memory;
            int push_mapped = buf->is_mapped;
            for (uint32_t i = 0; i < vk->deferred_buf_count; ++i) {
                struct aotx_w5_1_deferred_buf *d = &vk->deferred_bufs[i];
                if (push_buf != VK_NULL_HANDLE && d->buffer == push_buf)
                    push_buf = VK_NULL_HANDLE;
                if (push_mem != VK_NULL_HANDLE && d->memory == push_mem) {
                    if (push_mapped)
                        d->is_mapped = 1;
                    push_mem = VK_NULL_HANDLE;
                    push_mapped = 0;
                }
            }
            if (push_buf != VK_NULL_HANDLE || push_mem != VK_NULL_HANDLE) {
                if (vk->deferred_buf_count < AOTX_W5_1_MAX_DEFERRED_RESOURCES) {
                    vk->deferred_bufs[vk->deferred_buf_count++] =
                        (struct aotx_w5_1_deferred_buf){push_buf, push_mem, push_mapped};
                } else {
                    vk->deferred_overflow_count++;
                }
            }
            vk->deferred_in_flight_destroys++;
            memset(buf, 0, sizeof(*buf));
            return -1;
        }
        if (buf->is_mapped && buf->memory != VK_NULL_HANDLE && vk->p_UnmapMemory)
            vk->p_UnmapMemory(vk->device, buf->memory);
        if (buf->buffer != VK_NULL_HANDLE && vk->p_DestroyBuffer)
            vk->p_DestroyBuffer(vk->device, buf->buffer, NULL);
        if (buf->memory != VK_NULL_HANDLE && vk->p_FreeMemory)
            vk->p_FreeMemory(vk->device, buf->memory, NULL);
    }
    memset(buf, 0, sizeof(*buf));
    return 0;
}

int aotx_w5_1_vk_map_buffer(struct aotx_w5_1_vk *vk, struct aotx_w5_1_vk_buffer *buf, void **ptr_out) {
    if (!vk || !buf || !ptr_out || buf->memory == VK_NULL_HANDLE)
        return -1;
    if (buf->is_mapped) return -1;
    void *mapped = NULL;
    if (vk->p_MapMemory(vk->device, buf->memory, 0, buf->size, 0, &mapped) != VK_SUCCESS || !mapped)
        return -1;
    buf->mapped_ptr = mapped;
    buf->is_mapped = 1;
    buf->map_count++;
    *ptr_out = buf->mapped_ptr;
    return 0;
}

void aotx_w5_1_vk_unmap_buffer(struct aotx_w5_1_vk *vk, struct aotx_w5_1_vk_buffer *buf) {
    if (!vk || !buf || !buf->is_mapped)
        return;
    vk->p_UnmapMemory(vk->device, buf->memory);
    buf->mapped_ptr = NULL;
    buf->is_mapped = 0;
    buf->unmap_count++;
}

int aotx_w5_1_vk_create_shader(struct aotx_w5_1_vk *vk, const void *spv,
                               size_t spv_bytes, int is_vertex,
                               struct aotx_w5_1_vk_shader *out) {
    if (!vk || !out || !spv || spv_bytes < 20u || (spv_bytes % 4u) != 0u)
        return -1;
    uint32_t magic = 0;
    memcpy(&magic, spv, 4);
    if (magic != 0x07230203u)
        return -1;
    memset(out, 0, sizeof(*out));
    VkShaderModuleCreateInfo smci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = spv_bytes, .pCode = (const uint32_t *)spv,
    };
    if (vk->p_CreateShaderModule(vk->device, &smci, NULL, &out->module) != VK_SUCCESS)
        return -1;
    out->is_vertex = is_vertex;
    out->id = ++vk->next_shader_id; /* driver handles can be recycled */
    return 0;
}

int aotx_w5_1_vk_destroy_shader(struct aotx_w5_1_vk *vk, struct aotx_w5_1_vk_shader *sh) {
    if (!vk || !sh)
        return 0;
    if (vk->device != VK_NULL_HANDLE && sh->module != VK_NULL_HANDLE && vk->p_DestroyShaderModule) {
        if (vk->bound_vs == sh->module) vk->bound_vs = VK_NULL_HANDLE;
        if (vk->bound_ps == sh->module) vk->bound_ps = VK_NULL_HANDLE;
        if (vk->gpu_quiesce_unconfirmed && aotx_w5_1_vk_confirm_idle(vk) != 0) {
            int dup = 0;
            for (uint32_t i = 0; i < vk->deferred_shader_count; ++i) {
                if (vk->deferred_shaders[i] == sh->module) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                if (vk->deferred_shader_count < AOTX_W5_1_MAX_DEFERRED_RESOURCES)
                    vk->deferred_shaders[vk->deferred_shader_count++] = sh->module;
                else
                    vk->deferred_overflow_count++;
            }
            vk->deferred_in_flight_destroys++;
            memset(sh, 0, sizeof(*sh));
            return -1;
        }
        vk->p_DestroyShaderModule(vk->device, sh->module, NULL);
    }
    memset(sh, 0, sizeof(*sh));
    return 0;
}

/* W5-F5: Enforce VUID-VkViewport-width-01770, finite bounds, limits and depth [0, 1]. */
int aotx_w5_1_vk_valid_viewport(const struct aotx_w5_1_vk *vk,
                                const struct aotx_w5_1_vk_viewport *vp) {
    if (!vk || !vp) return 0;
    if (!isfinite(vp->x) || !isfinite(vp->y) ||
        !isfinite(vp->width) || !isfinite(vp->height) ||
        !isfinite(vp->min_depth) || !isfinite(vp->max_depth))
        return 0;
    if (!(vp->width > 0.0f) || !(vp->height > 0.0f))
        return 0;
    if (vk->max_viewport_dims[0] && vp->width > (float)vk->max_viewport_dims[0])
        return 0;
    if (vk->max_viewport_dims[1] && vp->height > (float)vk->max_viewport_dims[1])
        return 0;
    if (vp->min_depth < 0.0f || vp->min_depth > 1.0f ||
        vp->max_depth < 0.0f || vp->max_depth > 1.0f)
        return 0;
    if (vk->viewport_bounds_range[1] > vk->viewport_bounds_range[0]) {
        double x1 = (double)vp->x + (double)vp->width;
        double y1 = (double)vp->y + (double)vp->height;
        if (vp->x < vk->viewport_bounds_range[0] || x1 > (double)vk->viewport_bounds_range[1] ||
            vp->y < vk->viewport_bounds_range[0] || y1 > (double)vk->viewport_bounds_range[1])
            return 0;
    }
    return 1;
}

/* VUIDs 00619 / 00626. The probe uses interleaved float2 + float3, not
 * a zero-stride constant attribute. Check the last fetch without multiplying. */
int aotx_w5_1_vk_valid_vb(const struct aotx_w5_1_vk *vk, const struct aotx_w5_1_vk_buffer *vb,
                           uint32_t stride, uint32_t offset, uint32_t first, uint32_t count) {
    if (!vk || !vb || !vb->buffer || !stride || stride > vk->max_vertex_input_binding_stride ||
        offset >= vb->size) return 0;
    if (!count) return 1;
    uint64_t remaining = vb->size - offset;
    const uint64_t width = sizeof(struct aotx_w5_1_vertex);
    uint64_t last = (uint64_t)first + count - 1u;
    return remaining >= width && last <= (remaining - width) / stride;
}

static int ensure_graphics_pipeline(struct aotx_w5_1_vk *vk) {
    if (vk->bound_vs == VK_NULL_HANDLE || vk->bound_ps == VK_NULL_HANDLE)
        return -1;
    uint32_t stride = vk->bound_vb_stride;
    if (!vk->bound_vb && !stride) stride = sizeof(struct aotx_w5_1_vertex);
    if (!stride || stride > vk->max_vertex_input_binding_stride) return -1;
    if (vk->pipeline && vk->active_vs_id == vk->bound_vs_id &&
        vk->active_ps_id == vk->bound_ps_id && vk->active_stride == stride)
        return 0;
    double t0 = now_ms();

    VkPipelineShaderStageCreateInfo stages[2] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_VERTEX_BIT, .module = vk->bound_vs, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .module = vk->bound_ps, .pName = "main"},
    };
    VkVertexInputBindingDescription vbind = {
        0, stride,
        VK_VERTEX_INPUT_RATE_VERTEX,
    };
    VkVertexInputAttributeDescription vattrs[2] = {
        {0, 0, VK_FORMAT_R32G32_SFLOAT, 0},
        {1, 0, VK_FORMAT_R32G32B32_SFLOAT, 8},
    };
    VkPipelineVertexInputStateCreateInfo vi = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO,
        .vertexBindingDescriptionCount = 1, .pVertexBindingDescriptions = &vbind,
        .vertexAttributeDescriptionCount = 2, .pVertexAttributeDescriptions = vattrs,
    };
    VkPipelineInputAssemblyStateCreateInfo ia = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST,
    };
    VkPipelineViewportStateCreateInfo vp = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1, .scissorCount = 1,
    };
    VkPipelineRasterizationStateCreateInfo rs = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
        .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE,
        .frontFace = VK_FRONT_FACE_CLOCKWISE, .lineWidth = 1.0f,
    };
    VkPipelineMultisampleStateCreateInfo ms = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT,
    };
    VkPipelineColorBlendAttachmentState cba = {
        .colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                          VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT,
    };
    VkPipelineColorBlendStateCreateInfo cb = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &cba,
    };
    const VkDynamicState dyn_states[2] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};
    VkPipelineDynamicStateCreateInfo dyn = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO,
        .dynamicStateCount = 2, .pDynamicStates = dyn_states,
    };
    VkGraphicsPipelineCreateInfo gpci = {
        .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
        .stageCount = 2, .pStages = stages, .pVertexInputState = &vi,
        .pInputAssemblyState = &ia, .pViewportState = &vp, .pRasterizationState = &rs,
        .pMultisampleState = &ms, .pColorBlendState = &cb, .pDynamicState = &dyn,
        .layout = vk->pipe_layout, .renderPass = vk->render_pass, .subpass = 0,
    };
    /* Present waits for its fence. Replace the idle pipeline only on success. */
    VkPipeline next = VK_NULL_HANDLE;
    if (vk->p_CreateGraphicsPipelines(vk->device, VK_NULL_HANDLE, 1, &gpci, NULL, &next) != VK_SUCCESS)
        return -1;
    if (vk->pipeline) vk->p_DestroyPipeline(vk->device, vk->pipeline, NULL);
    vk->pipeline = next;
    vk->active_vs_id = vk->bound_vs_id;
    vk->active_ps_id = vk->bound_ps_id;
    vk->active_stride = stride;
    vk->info.pipeline_builds++;
    vk->info.pipeline_create_ms = now_ms() - t0;
    return 0;
}

/* CPU lock sees GENERAL only after a completed release. The first clear discards
 * all contents, so it only needs an initial layout transition, not an acquire. */
static void ahb_image_barrier(struct aotx_w5_1_vk *vk, int release) {
    uint32_t external = vk->info.foreign_queue_ext_supported ? VK_QUEUE_FAMILY_FOREIGN_EXT
                                                            : VK_QUEUE_FAMILY_EXTERNAL;
    const VkImageLayout color = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
    VkImageMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = release ? VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT : 0,
        .dstAccessMask = release ? 0 : VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
        .oldLayout = release ? color : VK_IMAGE_LAYOUT_GENERAL,
        .newLayout = release ? VK_IMAGE_LAYOUT_GENERAL : color,
        .srcQueueFamilyIndex = release ? vk->queue_family : external,
        .dstQueueFamilyIndex = release ? external : vk->queue_family,
        .image = vk->rt_image,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
    };
    if (!release && !vk->ahb_released) {
        barrier.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        barrier.srcQueueFamilyIndex = barrier.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    }
    vk->p_CmdPipelineBarrier(vk->cmd_buf,
        release ? VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT : VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
        release ? VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT : VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        0, 0, NULL, 0, NULL, 1, &barrier);
}

int aotx_w5_1_vk_present_frame(struct aotx_w5_1_vk *vk) {
    if (!vk || !vk->device || vk->submission_failed) return -1;
    /* Snapshot and validate before pipeline creation or recording any commands.
     * Bind exactly these values, including on a pipeline cache hit. */
    const struct aotx_w5_1_vk_buffer *vb = vk->bound_vb;
    uint32_t offset = vk->bound_vb_offset, first = vk->draw_first_vertex;
    uint32_t count = vk->has_draw ? vk->draw_vertex_count : 0;
    if ((vb || vk->has_draw) &&
        !aotx_w5_1_vk_valid_vb(vk, vb, vk->bound_vb_stride, offset, first, count)) return -1;
    if (!aotx_w5_1_vk_valid_viewport(vk, &vk->viewport)) return -1;
    if (ensure_graphics_pipeline(vk) != 0) return -1;
    double t0 = now_ms();

    if (vk->p_ResetFences(vk->device, 1, &vk->frame_fence) != VK_SUCCESS ||
        vk->p_ResetCommandBuffer(vk->cmd_buf, 0) != VK_SUCCESS)
        return -1;
    VkCommandBufferBeginInfo cbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vk->p_BeginCommandBuffer(vk->cmd_buf, &cbi) != VK_SUCCESS)
        return -1;

    VkClearValue clear_val = {.color = {.float32 = {
        vk->clear_rgba[0], vk->clear_rgba[1], vk->clear_rgba[2], vk->clear_rgba[3],
    }}};
    VkRenderPassBeginInfo rpbi = {
        .sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO,
        .renderPass = vk->render_pass, .framebuffer = vk->framebuffer,
        .renderArea = {{0, 0}, {vk->width, vk->height}},
        .clearValueCount = 1, .pClearValues = &clear_val,
    };
    if (vk->info.ahb_zero_copy) ahb_image_barrier(vk, 0);
    vk->p_CmdBeginRenderPass(vk->cmd_buf, &rpbi, VK_SUBPASS_CONTENTS_INLINE);
    vk->p_CmdBindPipeline(vk->cmd_buf, VK_PIPELINE_BIND_POINT_GRAPHICS, vk->pipeline);
    VkViewport vvp = {vk->viewport.x, vk->viewport.y, vk->viewport.width,
                      vk->viewport.height, vk->viewport.min_depth, vk->viewport.max_depth};
    VkRect2D scissor = {{0, 0}, {vk->width, vk->height}};
    vk->p_CmdSetViewport(vk->cmd_buf, 0, 1, &vvp);
    vk->p_CmdSetScissor(vk->cmd_buf, 0, 1, &scissor);

    if (count) {
        VkDeviceSize off = offset;
        vk->p_CmdBindVertexBuffers(vk->cmd_buf, 0, 1, &vb->buffer, &off);
        vk->p_CmdDraw(vk->cmd_buf, count, 1, first, 0);
    }
    vk->p_CmdEndRenderPass(vk->cmd_buf);
    if (vk->info.ahb_zero_copy) ahb_image_barrier(vk, 1);

    if (!vk->info.ahb_zero_copy && vk->staging_buf != VK_NULL_HANDLE) {
        VkBufferImageCopy reg = {
            .imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1},
            .imageExtent = {vk->width, vk->height, 1},
        };
        vk->p_CmdCopyImageToBuffer(vk->cmd_buf, vk->rt_image,
                                   VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                   vk->staging_buf, 1, &reg);
    }
    if (vk->p_EndCommandBuffer(vk->cmd_buf) != VK_SUCCESS)
        return -1;

    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1, .pCommandBuffers = &vk->cmd_buf,
    };
    if (vk->p_QueueSubmit(vk->queue, 1, &si, vk->frame_fence) != VK_SUCCESS)
        return -1;
    vk->gpu_quiesce_unconfirmed = 1;
    int acquired = vk->ahb_released;
    vk->ahb_released = 0;
    VkResult wait_rc = vk->p_WaitForFences(vk->device, 1, &vk->frame_fence, VK_TRUE, 5000000000ULL);
    if (wait_rc != VK_SUCCESS) {
        /* W5-F2: Do not destroy resources or device until quiesce or terminal device loss. */
        vk->submission_failed = 1;
        if (wait_rc == VK_ERROR_DEVICE_LOST) {
            vk->device_lost = 1;
            vk->gpu_quiesce_unconfirmed = 0;
        } else {
            (void)aotx_w5_1_vk_confirm_idle(vk);
        }
        return -1;
    }
    vk->gpu_quiesce_unconfirmed = 0;
    if (vk->info.ahb_zero_copy) {
        vk->info.qfot_acquires += acquired;
        vk->info.qfot_releases++;
        vk->ahb_released = 1;
    }

    double elapsed = now_ms() - t0;
    vk->info.present_frames++;
    if (vk->info.present_frames > 4u) {
        vk->present_measured_total_ms += elapsed;
        vk->info.measured_frames++;
        vk->info.avg_frame_ms = vk->present_measured_total_ms / (double)vk->info.measured_frames;
    }
    return 0;
}

int aotx_w5_1_vk_read_pixels(struct aotx_w5_1_vk *vk, uint32_t x0, uint32_t y0,
                             uint8_t rgba0[4], uint32_t x1, uint32_t y1,
                             uint8_t rgba1[4]) {
    if (!vk || !rgba0 || !rgba1 || x0 >= vk->width || y0 >= vk->height ||
        x1 >= vk->width || y1 >= vk->height)
        return -1;
    if (vk->p_QueueWaitIdle(vk->queue) != VK_SUCCESS) return -1;

    if (vk->info.ahb_zero_copy && vk->ahb) {
        if (!vk->ahb_released) return -1;
        void *cpu_ptr = NULL;
        if (vk->p_ahb_lock(vk->ahb, AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN, -1, NULL, &cpu_ptr) != 0 || !cpu_ptr)
            return -1;
        uint32_t stride = vk->info.ahb_stride_pixels ? vk->info.ahb_stride_pixels : vk->width;
        const uint8_t *base = (const uint8_t *)cpu_ptr;
        memcpy(rgba0, base + ((size_t)y0 * stride + x0) * 4u, 4);
        memcpy(rgba1, base + ((size_t)y1 * stride + x1) * 4u, 4);
        return vk->p_ahb_unlock(vk->ahb, NULL) == 0 ? 0 : -1;
    }
    if (vk->staging_mem != VK_NULL_HANDLE) {
        void *cpu_ptr = NULL;
        VkDeviceSize sz = (VkDeviceSize)vk->width * (VkDeviceSize)vk->height * 4u;
        if (vk->p_MapMemory(vk->device, vk->staging_mem, 0, sz, 0, &cpu_ptr) != VK_SUCCESS || !cpu_ptr)
            return -1;
        const uint8_t *base = (const uint8_t *)cpu_ptr;
        memcpy(rgba0, base + ((size_t)y0 * vk->width + x0) * 4u, 4);
        memcpy(rgba1, base + ((size_t)y1 * vk->width + x1) * 4u, 4);
        vk->p_UnmapMemory(vk->device, vk->staging_mem);
        return 0;
    }
    return -1;
}
