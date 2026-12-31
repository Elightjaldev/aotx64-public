#ifndef AOTX_W7_1_PLATFORM_H
#define AOTX_W7_1_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AOTX_MAX_CPUS 64U

/* Verified Linux AArch64 AT_HWCAP / AT_HWCAP2 bit positions (<asm/hwcap.h>). */
#define AOTX_HWCAP_FP       (1ULL << 0)
#define AOTX_HWCAP_ASIMD    (1ULL << 1)
#define AOTX_HWCAP_ATOMICS  (1ULL << 8)
#define AOTX_HWCAP_LRCPC    (1ULL << 15)
#define AOTX_HWCAP_ILRCPC   (1ULL << 26)
#define AOTX_HWCAP_FLAGM    (1ULL << 27)
#define AOTX_HWCAP2_FLAGM2  (1ULL << 7)

/* Dynamic CPU topology discovered from /sys/devices/system/cpu (zero SoC hardcoding). */
typedef struct aotx_cpu_topology {
    uint32_t online_count;
    uint32_t tier_count; /* 1..3 */
    uint32_t max_cpu_id;
    uint64_t online_mask;
    uint64_t prime_mask;
    uint64_t perf_mask;
    uint64_t eff_mask;
    uint32_t cpu_capacity[AOTX_MAX_CPUS];
    uint32_t cpu_max_freq_khz[AOTX_MAX_CPUS];
    int32_t  cpu_package_id[AOTX_MAX_CPUS];
    int      sysfs_used;
} aotx_cpu_topology_t;

typedef enum aotx_thread_role {
    AOTX_ROLE_MAIN_GAME  = 0,
    AOTX_ROLE_RENDER     = 1,
    AOTX_ROLE_BG_PGO     = 2,
    AOTX_ROLE_WINESERVER = 3,
    AOTX_ROLE_IO         = 4
} aotx_thread_role_t;

int      aotx_topology_detect(aotx_cpu_topology_t *out);
uint64_t aotx_topology_mask_for_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role);
int      aotx_pin_thread_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role,
                              uint64_t *applied_mask_out);
int      aotx_pin_thread_cpu(uint32_t cpu_id);

/* Runtime host page size & alignment helpers (4-KiB / 16-KiB / 64-KiB safe). */
size_t    aotx_host_page_size(void);
size_t    aotx_align_up_host_page(size_t val, size_t host_page_size);
uintptr_t aotx_align_down_host_page(uintptr_t val, size_t host_page_size);

/* Opaque Android NDK ADPF types (loaded strictly via dlopen/dlsym, zero DT_NEEDED). */
struct APerformanceHintManager;
struct APerformanceHintSession;
struct AWorkDuration;

typedef struct aotx_adpf {
    void *lib_handle;
    struct APerformanceHintManager *(*fn_get_manager)(void);
    struct APerformanceHintSession *(*fn_create_session)(
        struct APerformanceHintManager *manager,
        const int32_t *thread_ids, size_t size,
        int64_t initial_target_work_duration_nanos);
    int (*fn_update_target)(struct APerformanceHintSession *session,
                            int64_t target_duration_nanos);
    int (*fn_report_actual)(struct APerformanceHintSession *session,
                            int64_t actual_duration_nanos);
    void (*fn_close_session)(struct APerformanceHintSession *session);
    int (*fn_set_threads)(struct APerformanceHintSession *session,
                          const int32_t *thread_ids, size_t size);
    int (*fn_report_actual2)(struct APerformanceHintSession *session,
                             struct AWorkDuration *work_duration);
    struct APerformanceHintManager *manager;
    struct APerformanceHintSession *session;
    bool     dlopen_ok;
    bool     symbols_ok;
    bool     adpf_available;
    bool     session_active;
    int64_t  target_ns;
    uint64_t reports_sent;
    char     diag[192];
} aotx_adpf_t;

int  aotx_adpf_init(aotx_adpf_t *adpf, int64_t target_duration_ns,
                    const int32_t *tids, size_t tid_count);
int  aotx_adpf_update_target(aotx_adpf_t *adpf, int64_t target_duration_ns);
int  aotx_adpf_report_actual(aotx_adpf_t *adpf, int64_t actual_duration_ns);
void aotx_adpf_close(aotx_adpf_t *adpf);
/* Destructor-safe variant: closes session without calling dlclose(). */
void aotx_adpf_close_session_only(aotx_adpf_t *adpf);

/* AT_HWCAP / AT_HWCAP2 host query and AOTX_HWCAP_META_V1 sidecar compatibility gate. */
typedef struct aotx_hwcap_info {
    uint64_t hwcap;
    uint64_t hwcap2;
    int      from_auxval;
} aotx_hwcap_info_t;

typedef struct aotx_hwcap_meta {
    char     cache_key_sha256[65];
    char     pe_sha256[65];
    char     aot_sha256[65];
    char     tso_mode[16];
    uint32_t fast_fp;
    uint32_t pdata_stack_opt;
    uint64_t required_hwcap;
    uint64_t required_hwcap2;
    uint32_t target_page_size;
    int      valid;
} aotx_hwcap_meta_t;

void aotx_hwcap_query(aotx_hwcap_info_t *out);
int  aotx_hwcap_meta_load(const char *path, aotx_hwcap_meta_t *out);
int  aotx_hwcap_check_compat(const aotx_hwcap_info_t *host, const aotx_hwcap_meta_t *meta);

#endif /* AOTX_W7_1_PLATFORM_H */
