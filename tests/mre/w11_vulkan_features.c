/* Native driver capability probe, not a VKD3D-Proton execution test. */
#include <vulkan/vulkan.h>
#include <stdio.h>

int main(void) {
    VkApplicationInfo app = {.sType=VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion=VK_API_VERSION_1_2};
    VkInstanceCreateInfo ci = {.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo=&app};
    VkInstance instance;
    if (vkCreateInstance(&ci, NULL, &instance) != VK_SUCCESS) return 1;
    VkPhysicalDevice gpu;
    uint32_t count = 1;
    if (vkEnumeratePhysicalDevices(instance, &count, &gpu) != VK_SUCCESS || !count) {
        vkDestroyInstance(instance, NULL);
        return 2;
    }
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(gpu, &props);
    VkPhysicalDeviceRobustness2FeaturesEXT robust = {
        .sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT};
    VkPhysicalDeviceTransformFeedbackFeaturesEXT tf = {
        .sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TRANSFORM_FEEDBACK_FEATURES_EXT, .pNext=&robust};
    VkPhysicalDeviceVulkan12Features v12 = {
        .sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES, .pNext=&tf};
    VkPhysicalDeviceFeatures2 features = {.sType=VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, .pNext=&v12};
    vkGetPhysicalDeviceFeatures2(gpu, &features);
    printf("%s descriptorIndexing=%u timelineSemaphore=%u bufferDeviceAddress=%u transformFeedback=%u "
           "robustBufferAccess2=%u robustImageAccess2=%u nullDescriptor=%u\n",
           props.deviceName, v12.descriptorIndexing, v12.timelineSemaphore, v12.bufferDeviceAddress,
           tf.transformFeedback, robust.robustBufferAccess2, robust.robustImageAccess2, robust.nullDescriptor);
    vkDestroyInstance(instance, NULL);
    return 0;
}
