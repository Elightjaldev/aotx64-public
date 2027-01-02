/*
 * Regression MRE for Bug 1 (LIVE-TLD-FAST-D3D11):
 *   win32u_vkCreateDevice -> instance->p_vkCreateDevice returning -8
 *   (VK_ERROR_FEATURE_NOT_PRESENT) on Adreno 810 (Driver 0.800.36) when
 *   winevulkan's thunk64_vkCreateDevice allocates VkDeviceCreateInfo and its
 *   pNext feature structs from uninitialized stack memory
 *   (struct conversion_context.buffer[2048] in winevulkan/vulkan_private.h:66,
 *   vulkan_thunks.c:56699,56706), leaving non-zero padding words (observed
 *   pad_nz=12 across ci + 10 DXVK pNext structs on RMX5051, diffs=0, r_zpad=0).
 *
 * Pre-fix: FAILS because padding words remain 0xA5A5A5A5 -> strict validator
 *          rejects device creation with VK_ERROR_FEATURE_NOT_PRESENT (-8).
 * Post-fix: PASSES because aotx_vk_sanitize_device_create_info() zeroes all
 *           padding words in VkDeviceCreateInfo (+4,+36,+52) and every pNext
 *           node (+4 header pad + trailing pad on odd-VkBool32 structs) while
 *           preserving every feature bit, and w8_1_win32u.patch calls it
 *           before instance->p_vkCreateDevice().
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AOTX_WIN32U_VK_HELPER 1
#include "w8_1_win32u.h"

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    const void *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} test_vk_device_ci_t;

typedef struct {
    uint32_t sType;
    void *pNext;
    uint32_t words[60];
} test_vk_node_t;

typedef struct {
    uint32_t stype;
    unsigned nwords;
    size_t   total_sz;
} node_spec_t;

static const node_spec_t k_dxvk_chain[] = {
    { 49u,         12u, 16u + 12u * 4u },         /* VkPhysicalDeviceVulkan11Features */
    { 51u,         47u, 16u + 47u * 4u + 4u },    /* VkPhysicalDeviceVulkan12Features */
    { 53u,         15u, 16u + 15u * 4u + 4u },    /* VkPhysicalDeviceVulkan13Features */
    { 1000287002u,  2u, 16u +  2u * 4u },         /* CustomBorderColor */
    { 1000102000u,  1u, 16u +  1u * 4u + 4u },    /* DepthClipEnable */
    { 1000259000u,  6u, 16u +  6u * 4u },         /* LineRasterization */
    { 1000286000u,  3u, 16u +  3u * 4u + 4u },    /* Robustness2 */
    { 1000462000u,  1u, 16u +  1u * 4u + 4u },    /* ShaderModuleIdentifier */
    { 1000028000u,  2u, 16u +  2u * 4u },         /* TransformFeedback */
    { 1000190002u,  2u, 16u +  2u * 4u },         /* VertexAttributeDivisor */
    { 1000999999u,  2u, 16u +  2u * 4u },         /* Unknown future sType (header pad only) */
};

static unsigned count_nonzero_padding(const test_vk_device_ci_t *ci,
                                      const unsigned char *buf,
                                      const size_t *offs, size_t n) {
    unsigned nz = 0;
    uint32_t v = 0;
    memcpy(&v, (const unsigned char *)ci + 4, 4);  if (v) ++nz;
    memcpy(&v, (const unsigned char *)ci + 36, 4); if (v) ++nz;
    memcpy(&v, (const unsigned char *)ci + 52, 4); if (v) ++nz;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char *p = buf + offs[i];
        memcpy(&v, p + 4, 4); if (v) ++nz;
        if (k_dxvk_chain[i].total_sz > 16u + k_dxvk_chain[i].nwords * 4u) {
            memcpy(&v, p + 16u + k_dxvk_chain[i].nwords * 4u, 4);
            if (v) ++nz;
        }
    }
    return nz;
}

static int check_patch_wiring(void) {
    FILE *fp = fopen("crates/runtime-core/native/w8_1_win32u.patch", "rb");
    if (!fp) { fprintf(stderr, "FAIL: cannot open w8_1_win32u.patch\n"); return 1; }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *txt = (char *)calloc(1, (size_t)sz + 1);
    if (!txt || fread(txt, 1, (size_t)sz, fp) != (size_t)sz) {
        fclose(fp); free(txt); return 1;
    }
    fclose(fp);
    const char *san = strstr(txt, "+        aotx_vk_sanitize_device_create_info");
    const char *zstk = strstr(txt, "+        aotx_vk_zero_stack");
    const char *call = strstr(txt, "+        res = instance->p_vkCreateDevice");
    int ok = (san != NULL && zstk != NULL && call != NULL && san < call && zstk < call);
    if (!ok) {
        fprintf(stderr, "FAIL: w8_1_win32u.patch does not call aotx_vk_sanitize_device_create_info + aotx_vk_zero_stack before p_vkCreateDevice\n");
    }
    free(txt);
    return ok ? 0 : 1;
}

int main(void) {
    /* Simulate winevulkan thunk64_vkCreateDevice uninitialized stack buffer (0xA5). */
    test_vk_device_ci_t ci;
    unsigned char pool[2048];
    size_t offs[sizeof(k_dxvk_chain) / sizeof(k_dxvk_chain[0])];
    size_t used = 0;
    const size_t n = sizeof(k_dxvk_chain) / sizeof(k_dxvk_chain[0]);

    memset(&ci, 0xA5, sizeof(ci));
    memset(pool, 0xA5, sizeof(pool));

    /* Assign ONLY named fields, matching convert_VkDeviceCreateInfo_win64_to_host. */
    ci.sType = 3u;
    ci.pNext = NULL;
    ci.flags = 0u;
    ci.queueCreateInfoCount = 1u;
    ci.pQueueCreateInfos = NULL;
    ci.enabledLayerCount = 0u;
    ci.ppEnabledLayerNames = NULL;
    ci.enabledExtensionCount = 15u;
    ci.ppEnabledExtensionNames = NULL;
    ci.pEnabledFeatures = NULL;

    void **tail_pnext = (void **)&ci.pNext;
    for (size_t i = 0; i < n; ++i) {
        offs[i] = used;
        unsigned char *node = pool + used;
        used += (k_dxvk_chain[i].total_sz + 7u) & ~(size_t)7u;
        uint32_t st = k_dxvk_chain[i].stype;
        void *nullp = NULL;
        memcpy(node, &st, 4);
        memcpy(node + 8, &nullp, 8);
        for (unsigned w = 0; w < k_dxvk_chain[i].nwords; ++w) {
            uint32_t val = (w & 1u) ? 1u : 0u;
            memcpy(node + 16u + w * 4u, &val, 4);
        }
        *tail_pnext = node;
        tail_pnext = (void **)(node + 8);
    }

    unsigned before_nz = count_nonzero_padding(&ci, pool, offs, n);
    if (before_nz != 19u) {
        fprintf(stderr, "FAIL: unexpected pre-sanitize padding count=%u (expected 19)\n", before_nz);
        return 1;
    }

#ifdef AOTX_WIN32U_VK_SANITIZER_V1
    unsigned cleared = aotx_vk_sanitize_device_create_info(&ci);
    aotx_vk_zero_stack();
    (void)cleared;
#else
    fprintf(stderr, "FAIL: AOTX_WIN32U_VK_SANITIZER_V1 missing; %u uninitialized padding words left (res=-8)\n", before_nz);
    return 1;
#endif

    unsigned after_nz = count_nonzero_padding(&ci, pool, offs, n);
    if (after_nz != 0u) {
        fprintf(stderr, "FAIL: %u non-zero padding words remain after sanitize\n", after_nz);
        return 1;
    }

    /* Verify every named feature word and sType/pNext link was preserved intact. */
    const unsigned char *cur = (const unsigned char *)ci.pNext;
    for (size_t i = 0; i < n; ++i) {
        if (cur != pool + offs[i]) {
            fprintf(stderr, "FAIL: pNext chain corrupted at node %zu\n", i);
            return 1;
        }
        uint32_t st = 0;
        memcpy(&st, cur, 4);
        if (st != k_dxvk_chain[i].stype) {
            fprintf(stderr, "FAIL: sType corrupted at node %zu\n", i);
            return 1;
        }
        for (unsigned w = 0; w < k_dxvk_chain[i].nwords; ++w) {
            uint32_t got = 0, want = (w & 1u) ? 1u : 0u;
            memcpy(&got, cur + 16u + w * 4u, 4);
            if (got != want) {
                fprintf(stderr, "FAIL: feature word %u corrupted at node %zu (got=%u want=%u)\n", w, i, got, want);
                return 1;
            }
        }
        memcpy(&cur, cur + 8, 8);
    }
    if (cur != NULL) {
        fprintf(stderr, "FAIL: pNext chain did not terminate with NULL\n");
        return 1;
    }

#ifdef AOTX_WIN32U_VK_SANITIZER_V1
    /* Edge cases: NULL ci and empty pNext must not crash. */
    if (aotx_vk_sanitize_device_create_info(NULL) != 0u) return 1;
    test_vk_device_ci_t empty_ci;
    memset(&empty_ci, 0xCC, sizeof(empty_ci));
    empty_ci.sType = 3u;
    empty_ci.pNext = NULL;
    if (aotx_vk_sanitize_device_create_info(&empty_ci) != 3u) return 1;
#endif

    if (check_patch_wiring() != 0) return 1;

    printf("PASS fix_vk_device_create_pad: cleared %u->0 padding words across VkDeviceCreateInfo + %zu pNext structs, patch wired ok\n",
           before_nz, n);
    return 0;
}
