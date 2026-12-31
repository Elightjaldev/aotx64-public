/* W7-2b Block 3: Vulkan Driver Manager (System Vulkan + safe Turnip fallback).
 * Loaded strictly via dlopen("libvulkan.so") + dlsym, zero -lvulkan DT_NEEDED. */
#ifndef AOTX_W7_2B_DRIVER_H
#define AOTX_W7_2B_DRIVER_H

#include <stdbool.h>
#include <stdint.h>

typedef enum aotx_vk_driver_policy {
    AOTX_VK_DRV_AUTO = 0,
    AOTX_VK_DRV_SYSTEM = 1,
    AOTX_VK_DRV_TURNIP_PREFERRED = 2
} aotx_vk_driver_policy_t;

typedef struct aotx_vk_driver_info {
    uint32_t vendor_id, device_id, driver_version, api_version;
    char device_name[128];
    aotx_vk_driver_policy_t policy;
    bool vulkan_available, using_turnip, fallback_triggered, adreno_8xx_detected, turnip_compatible_gpu;
    char active_driver[16];      /* "system" or "turnip" */
    char selected_lib_path[512]; /* "libvulkan.so" or validated custom path */
    char fallback_reason[192];
} aotx_vk_driver_info_t;

void aotx_w72b_driver_classify_gpu(aotx_vk_driver_info_t *info);
bool aotx_w72b_driver_validate_path(const char *files_dir, const char *path);
int  aotx_w72b_driver_probe_system(aotx_vk_driver_info_t *out);
int  aotx_w72b_driver_select(const char *files_dir, aotx_vk_driver_policy_t policy,
                             const char *custom_so_path, aotx_vk_driver_info_t *out);
int  aotx_w72b_driver_fallback_selftest(const char *files_dir, aotx_vk_driver_info_t *out);

#endif /* AOTX_W7_2B_DRIVER_H */
