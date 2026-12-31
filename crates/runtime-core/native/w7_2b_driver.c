/* W7-2b Block 3: Vulkan Driver Manager (System Vulkan + Adreno 8xx classification + Turnip fallback).
 * DT_NEEDED <= {libc.so, libdl.so}, 0 x18/w18, 0 __emutls_get_address, 0 W+X. */
#define _GNU_SOURCE
#include "w7_2b_driver.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__ANDROID__)
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#else
#if defined(__SANITIZE_ADDRESS__)
#define AOTX_W72B_HOST_LSAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define AOTX_W72B_HOST_LSAN 1
#endif
#endif
#ifdef AOTX_W72B_HOST_LSAN
#include <sanitizer/lsan_interface.h>
#endif
/* Minimal Vulkan 1.0 C ABI for host Linux without <vulkan/vulkan.h>. */
typedef int32_t VkResult, VkStructureType; typedef uint32_t VkFlags;
typedef struct VkInstance_T *VkInstance; typedef struct VkPhysicalDevice_T *VkPhysicalDevice;
typedef void (*PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (*PFN_vkGetInstanceProcAddr)(VkInstance, const char *);
#define VK_SUCCESS 0
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_API_VERSION_1_0 (1u << 22)
typedef struct VkApplicationInfo {
    VkStructureType sType; const void *pNext; const char *pApplicationName;
    uint32_t applicationVersion; const char *pEngineName; uint32_t engineVersion, apiVersion;
} VkApplicationInfo;
typedef struct VkInstanceCreateInfo {
    VkStructureType sType; const void *pNext; VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;
typedef struct VkPhysicalDeviceProperties {
    uint32_t apiVersion, driverVersion, vendorID, deviceID, deviceType;
    char deviceName[256]; uint8_t pipelineCacheUUID[16]; uint64_t _limits_pad[256];
} VkPhysicalDeviceProperties;
typedef VkResult (*PFN_vkCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *);
typedef void (*PFN_vkDestroyInstance)(VkInstance, const void *);
typedef VkResult (*PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (*PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, VkPhysicalDeviceProperties *);
#endif

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap) snprintf(dst, cap, "%s", src ? src : "");
}

void aotx_w72b_driver_classify_gpu(aotx_vk_driver_info_t *info) {
    if (!info) return;
    info->adreno_8xx_detected = false;
    info->turnip_compatible_gpu = false;
    if (info->vendor_id != 0x5143u) return; /* Qualcomm Technologies */
    uint32_t gen = info->device_id >> 24;
    if (gen == 0x44u || strstr(info->device_name, "810") || strstr(info->device_name, "830")) {
        info->adreno_8xx_detected = true;
    } else if (gen == 0x06u || gen == 0x07u || gen == 0x43u) {
        info->turnip_compatible_gpu = true;
    }
}

bool aotx_w72b_driver_validate_path(const char *files_dir, const char *path) {
    char base[PATH_MAX], resolved[PATH_MAX], prefix[PATH_MAX];
    struct stat st;
    if (!files_dir || files_dir[0] != '/' || strstr(files_dir, "..") ||
        !path || path[0] != '/' || strstr(path, "..") ||
        !realpath(files_dir, base) || !realpath(path, resolved) ||
        strcmp(path, resolved) != 0 || stat(path, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_size <= 0) {
        return false;
    }
    int n = snprintf(prefix, sizeof(prefix), "%s/drivers/", base);
    size_t len = strlen(path);
    return n > 0 && n < (int)sizeof(prefix) && len > (size_t)n + 3u &&
           strncmp(path, prefix, (size_t)n) == 0 && strchr(path + n, '/') == NULL &&
           strcasecmp(path + len - 3u, ".so") == 0;
}

static int probe_vk_library(const char *lib_path, bool is_icd, aotx_vk_driver_info_t *out,
                            char *err_buf, size_t err_cap) {
    int rc = -EIO;
    void *h = NULL;
    VkInstance inst = NULL;
    PFN_vkDestroyInstance destroy_inst = NULL;
#ifdef AOTX_W72B_HOST_LSAN
    /* Guard external host system Vulkan ICD/libdbus caches; custom Turnip path stays LSan-checked. */
    bool lsan_guard = !is_icd;
    if (lsan_guard) __lsan_disable();
#endif
    (void)dlerror();
    h = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *de = dlerror();
        snprintf(err_buf, err_cap, "dlopen failed: %s", de ? de : "unknown");
        rc = -ENOENT;
        goto cleanup;
    }
    PFN_vkGetInstanceProcAddr get_ipa = NULL;
    if (is_icd) *(void **)(&get_ipa) = dlsym(h, "vk_icdGetInstanceProcAddr");
    if (!get_ipa) *(void **)(&get_ipa) = dlsym(h, "vkGetInstanceProcAddr");
    if (!get_ipa) { snprintf(err_buf, err_cap, "missing vkGetInstanceProcAddr"); rc = -ENOSYS; goto cleanup; }
    PFN_vkCreateInstance create_inst = (PFN_vkCreateInstance)get_ipa(NULL, "vkCreateInstance");
    if (!create_inst) { snprintf(err_buf, err_cap, "missing vkCreateInstance"); rc = -ENOSYS; goto cleanup; }

    VkApplicationInfo app = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                              .pApplicationName = "aotx64_probe", .apiVersion = VK_API_VERSION_1_0 };
    VkInstanceCreateInfo ci = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app };
    VkResult vr = create_inst(&ci, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) { snprintf(err_buf, err_cap, "vkCreateInstance (%d)", (int)vr); goto cleanup; }

    destroy_inst = (PFN_vkDestroyInstance)get_ipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices enum_devs = (PFN_vkEnumeratePhysicalDevices)get_ipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties get_props = (PFN_vkGetPhysicalDeviceProperties)get_ipa(inst, "vkGetPhysicalDeviceProperties");
    if (!enum_devs || !get_props) { snprintf(err_buf, err_cap, "missing physical device procs"); goto cleanup; }

    uint32_t count = 0;
    vr = enum_devs(inst, &count, NULL);
    if (vr != VK_SUCCESS || count == 0) { snprintf(err_buf, err_cap, "no physical devices (%d)", (int)vr); goto cleanup; }
    VkPhysicalDevice devs[16];
    uint32_t n = count > 16u ? 16u : count;
    vr = enum_devs(inst, &n, devs);
    if ((vr != VK_SUCCESS && vr != 5 /* VK_INCOMPLETE */) || n == 0) {
        snprintf(err_buf, err_cap, "enumerate devices failed (%d)", (int)vr);
        goto cleanup;
    }
    VkPhysicalDeviceProperties props;
    memset(&props, 0, sizeof(props));
    get_props(devs[0], &props);
    out->vendor_id = props.vendorID; out->device_id = props.deviceID;
    out->driver_version = props.driverVersion; out->api_version = props.apiVersion;
    copy_str(out->device_name, sizeof(out->device_name), props.deviceName);
    out->vulkan_available = true;
    aotx_w72b_driver_classify_gpu(out);
    rc = 0;

cleanup:
    if (inst && destroy_inst) destroy_inst(inst, NULL);
    if (h) dlclose(h);
#ifdef AOTX_W72B_HOST_LSAN
    if (lsan_guard) __lsan_enable();
#endif
    return rc;
}

int aotx_w72b_driver_probe_system(aotx_vk_driver_info_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->policy = AOTX_VK_DRV_SYSTEM;
    copy_str(out->active_driver, sizeof(out->active_driver), "system");
    copy_str(out->selected_lib_path, sizeof(out->selected_lib_path), "libvulkan.so");
    char err[192] = {0};
    int rc = probe_vk_library("libvulkan.so", false, out, err, sizeof(err));
    if (rc != 0) copy_str(out->fallback_reason, sizeof(out->fallback_reason), err);
    return rc;
}

int aotx_w72b_driver_select(const char *files_dir, aotx_vk_driver_policy_t policy,
                            const char *custom_so_path, aotx_vk_driver_info_t *out) {
    if (!out || policy < AOTX_VK_DRV_AUTO || policy > AOTX_VK_DRV_TURNIP_PREFERRED) return -EINVAL;
    (void)aotx_w72b_driver_probe_system(out);
    out->policy = policy; out->using_turnip = false; out->fallback_triggered = false;
    out->fallback_reason[0] = '\0';
    copy_str(out->active_driver, sizeof(out->active_driver), "system");
    copy_str(out->selected_lib_path, sizeof(out->selected_lib_path), "libvulkan.so");
    bool want_turnip = (policy == AOTX_VK_DRV_TURNIP_PREFERRED) ||
                       (policy == AOTX_VK_DRV_AUTO && out->turnip_compatible_gpu &&
                        !out->adreno_8xx_detected && custom_so_path && custom_so_path[0]);
    if (!want_turnip) return 0;
    if (!custom_so_path || !custom_so_path[0]) {
        out->fallback_triggered = true;
        copy_str(out->fallback_reason, sizeof(out->fallback_reason), "custom Turnip path not configured");
        return 0;
    }
    if (!aotx_w72b_driver_validate_path(files_dir, custom_so_path)) {
        out->fallback_triggered = true;
        copy_str(out->fallback_reason, sizeof(out->fallback_reason), "custom driver path rejected");
        return 0;
    }
    aotx_vk_driver_info_t cand; memset(&cand, 0, sizeof(cand));
    char err[192] = {0};
    if (probe_vk_library(custom_so_path, true, &cand, err, sizeof(err)) == 0) {
        *out = cand; out->policy = policy; out->using_turnip = true;
        copy_str(out->active_driver, sizeof(out->active_driver), "turnip");
        copy_str(out->selected_lib_path, sizeof(out->selected_lib_path), custom_so_path);
        return 0;
    }
    out->fallback_triggered = true;
    snprintf(out->fallback_reason, sizeof(out->fallback_reason), "turnip probe failed: %s", err);
    return 0;
}

int aotx_w72b_driver_fallback_selftest(const char *files_dir, aotx_vk_driver_info_t *out) {
    if (!files_dir || files_dir[0] != '/' || strstr(files_dir, "..")) return -EINVAL;
    char base[PATH_MAX], drv_dir[PATH_MAX], bad_path[PATH_MAX];
    if (!realpath(files_dir, base)) return -EINVAL;
    int dn = snprintf(drv_dir, sizeof(drv_dir), "%s/drivers", base);
    if (dn <= 0 || dn >= (int)sizeof(drv_dir)) return -ENAMETOOLONG;
    if (mkdir(drv_dir, 0700) != 0 && errno != EEXIST) return -errno;
    int pn = snprintf(bad_path, sizeof(bad_path), "%s/bad_turnip.so", drv_dir);
    if (pn <= 0 || pn >= (int)sizeof(bad_path)) return -ENAMETOOLONG;

    int fd = open(bad_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -errno;
    static const char k_bad[] = "\x7f" "ELF_AOTX_INVALID_TURNIP_SELFTEST\n";
    ssize_t wr = write(fd, k_bad, sizeof(k_bad) - 1u);
    close(fd);
    if (wr != (ssize_t)(sizeof(k_bad) - 1u)) { unlink(bad_path); return -EIO; }

    aotx_vk_driver_info_t local_info;
    aotx_vk_driver_info_t *res = out ? out : &local_info;
    int rc = aotx_w72b_driver_select(base, AOTX_VK_DRV_TURNIP_PREFERRED, bad_path, res);
    unlink(bad_path);
    if (rc != 0 || res->using_turnip || !res->fallback_triggered || res->fallback_reason[0] == '\0' ||
        strcmp(res->active_driver, "system") != 0 || strcmp(res->selected_lib_path, "libvulkan.so") != 0) {
        return rc != 0 ? rc : -EIO;
    }
    return 0;
}
