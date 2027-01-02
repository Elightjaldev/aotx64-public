#define _GNU_SOURCE
#include "w7_1_platform.h"
#include "w10_va.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#endif

#define AOTX_HWCAP_META_MAX_BYTES 16384U

static int read_small_text(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2u) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    size_t pos = 0;
    while (pos + 1u < cap) {
        ssize_t n = read(fd, buf + pos, cap - 1u - pos);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; close(fd); return -e;
        }
        if (n == 0) break;
        pos += (size_t)n;
    }
    close(fd);
    buf[pos] = '\0';
    return (int)pos;
}

static bool parse_u64_strict(const char *s, int base, uint64_t *out) {
    if (!s || !*s || !out) return false;
    if (base == 16) {
        if (s[0] != '0' || (s[1] != 'x' && s[1] != 'X') || !s[2]) return false;
        s += 2;
        size_t len = 0;
        for (const char *p = s; *p; ++p, ++len) if (!isxdigit((unsigned char)*p)) return false;
        if (len == 0u || len > 16u) return false;
    } else if (base == 10) {
        for (const char *p = s; *p; ++p) if (!isdigit((unsigned char)*p)) return false;
    }
    errno = 0; char *end = NULL;
    unsigned long long v = strtoull(s, &end, base);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static int read_sysfs_trimmed(const char *path, char buf[64]) {
    int n = read_small_text(path, buf, 64);
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ' || buf[n-1] == '\t'))
        buf[--n] = '\0';
    return n;
}

static bool parse_sysfs_u32(const char *path, uint32_t *out) {
    char buf[64]; uint64_t v = 0;
    if (read_sysfs_trimmed(path, buf) <= 0 || !parse_u64_strict(buf, 10, &v) || v > UINT32_MAX) return false;
    *out = (uint32_t)v; return true;
}

static bool parse_sysfs_i32(const char *path, int32_t *out) {
    char buf[64];
    if (read_sysfs_trimmed(path, buf) <= 0 || !buf[0]) return false;
    errno = 0; char *end = NULL; long v = strtol(buf, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < INT32_MIN || v > INT32_MAX) return false;
    *out = (int32_t)v; return true;
}

static bool is_lower_sha256_hex(const char *s) {
    if (!s) return false;
    size_t n = 0;
    for (; s[n]; ++n)
        if (!((s[n] >= '0' && s[n] <= '9') || (s[n] >= 'a' && s[n] <= 'f'))) return false;
    return n == 64u;
}

static bool parse_cpu_dirname(const char *name, uint32_t *id_out) {
    uint64_t v = 0;
    if (!name || strncmp(name, "cpu", 3) != 0 || !isdigit((unsigned char)name[3]) ||
        !parse_u64_strict(name + 3, 10, &v) || v >= AOTX_MAX_CPUS) return false;
    *id_out = (uint32_t)v; return true;
}

static uint64_t cpuset_to_u64(const cpu_set_t *set) {
    uint64_t mask = 0;
    for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c)
        if (CPU_ISSET((int)c, set)) mask |= (1ULL << c);
    return mask;
}

/* ---- Host Page Size & Alignment Helpers ---- */

size_t aotx_host_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0 && (((size_t)ps & ((size_t)ps - 1u)) == 0u) && (size_t)ps >= 4096u) return (size_t)ps;
    return 4096u;
}

size_t aotx_align_up_host_page(size_t val, size_t host_page_size) {
    size_t ps = host_page_size ? host_page_size : aotx_host_page_size();
    if (!ps || val > SIZE_MAX - (ps - 1u)) return 0u;
    return ((ps & (ps - 1u)) == 0u) ? ((val + (ps - 1u)) & ~(ps - 1u)) : (((val + (ps - 1u)) / ps) * ps);
}

uintptr_t aotx_align_down_host_page(uintptr_t val, size_t host_page_size) {
    size_t ps = host_page_size ? host_page_size : aotx_host_page_size();
    if (!ps) return val;
    return ((ps & (ps - 1u)) == 0u) ? (val & ~(uintptr_t)(ps - 1u)) : ((val / (uintptr_t)ps) * (uintptr_t)ps);
}

/* ---- Dynamic CPU Topology & Role Pinning ---- */

static int cmp_u32_desc(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (y > x) - (y < x);
}

int aotx_topology_detect(aotx_cpu_topology_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0; i < AOTX_MAX_CPUS; ++i) out->cpu_package_id[i] = -1;

    DIR *dir = opendir("/sys/devices/system/cpu");
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            uint32_t id = 0, online = 1u, val = 0; int32_t pkg = -1;
            if (!parse_cpu_dirname(de->d_name, &id)) continue;
            char path[256], sib[64];
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/online", id);
            if (parse_sysfs_u32(path, &online) && online == 0u) continue;

            out->online_mask |= (1ULL << id);
            out->online_count++;
            if (id > out->max_cpu_id) out->max_cpu_id = id;
            out->sysfs_used = 1;

            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpu_capacity", id);
            if (parse_sysfs_u32(path, &val)) out->cpu_capacity[id] = val;
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpufreq/cpuinfo_max_freq", id);
            if (parse_sysfs_u32(path, &val)) out->cpu_max_freq_khz[id] = val;
            else {
                snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/cpufreq/scaling_max_freq", id);
                if (parse_sysfs_u32(path, &val)) out->cpu_max_freq_khz[id] = val;
            }
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/topology/physical_package_id", id);
            if (parse_sysfs_i32(path, &pkg)) out->cpu_package_id[id] = pkg;
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%u/topology/core_siblings_list", id);
            (void)read_small_text(path, sib, sizeof(sib));
        }
        closedir(dir);
    }

    if (out->online_count == 0u) {
        cpu_set_t set; CPU_ZERO(&set);
        if (sched_getaffinity(0, sizeof(set), &set) == 0) {
            out->online_mask = cpuset_to_u64(&set);
            for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c)
                if ((out->online_mask >> c) & 1ULL) { out->online_count++; out->max_cpu_id = c; }
        }
    }
    if (out->online_count == 0u) {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        uint32_t cnt = (n > 0 && n <= (long)AOTX_MAX_CPUS) ? (uint32_t)n : 1u;
        out->online_count = cnt; out->max_cpu_id = cnt - 1u;
        out->online_mask = (cnt == 64u) ? UINT64_MAX : ((1ULL << cnt) - 1ULL);
    }

    bool all_cap = true, all_freq = true;
    for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c) {
        if (!((out->online_mask >> c) & 1ULL)) continue;
        if (out->cpu_capacity[c] == 0u) all_cap = false;
        if (out->cpu_max_freq_khz[c] == 0u) all_freq = false;
    }

    uint32_t score[AOTX_MAX_CPUS] = {0}, uniq[AOTX_MAX_CPUS] = {0}, nuniq = 0;
    for (int pass = 0; pass < 2 && nuniq <= 1u; ++pass) {
        bool use_cap = (pass == 0) && all_cap, use_freq = (pass == 1) && all_freq;
        if (!use_cap && !use_freq) continue;
        nuniq = 0;
        for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c) {
            if (!((out->online_mask >> c) & 1ULL)) continue;
            uint32_t s = use_cap ? out->cpu_capacity[c] : out->cpu_max_freq_khz[c];
            score[c] = s;
            bool seen = false;
            for (uint32_t k = 0; k < nuniq; ++k) if (uniq[k] == s) { seen = true; break; }
            if (!seen) uniq[nuniq++] = s;
        }
    }

    if (nuniq <= 1u) {
        out->tier_count = 1u; out->perf_mask = out->online_mask;
        return 0;
    }
    qsort(uniq, nuniq, sizeof(uniq[0]), cmp_u32_desc);
    uint32_t hi = uniq[0], lo = uniq[nuniq - 1u];
    out->tier_count = (nuniq == 2u) ? 2u : 3u;
    for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c) {
        if (!((out->online_mask >> c) & 1ULL)) continue;
        if (score[c] == hi) out->prime_mask |= (1ULL << c);
        else if (score[c] == lo) out->eff_mask |= (1ULL << c);
        else out->perf_mask |= (1ULL << c);
    }
    return 0;
}

uint64_t aotx_topology_mask_for_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role) {
    if (!topo) return 0u;
    if (role == AOTX_ROLE_MAIN_GAME || role == AOTX_ROLE_RENDER) {
        uint64_t m = topo->prime_mask | topo->perf_mask;
        return m ? m : topo->online_mask;
    }
    if (role == AOTX_ROLE_BG_PGO || role == AOTX_ROLE_WINESERVER || role == AOTX_ROLE_IO)
        return topo->eff_mask ? topo->eff_mask : topo->online_mask;
    return topo->online_mask;
}

int aotx_pin_thread_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role, uint64_t *applied_mask_out) {
    if (applied_mask_out) *applied_mask_out = 0u;
    if (!topo) return -EINVAL;
    uint64_t mask = aotx_topology_mask_for_role(topo, role);
    if (!mask) return -EINVAL;
    cpu_set_t want; CPU_ZERO(&want);
    for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c) if ((mask >> c) & 1ULL) CPU_SET((int)c, &want);
    if (sched_setaffinity(0, sizeof(want), &want) != 0) {
        int e = errno;
        if (e == EINVAL && topo->online_mask && topo->online_mask != mask) {
            CPU_ZERO(&want);
            for (uint32_t c = 0; c < AOTX_MAX_CPUS; ++c)
                if ((topo->online_mask >> c) & 1ULL) CPU_SET((int)c, &want);
            if (sched_setaffinity(0, sizeof(want), &want) != 0) return -errno;
        } else return -e;
    }
    if (applied_mask_out) {
        cpu_set_t got; CPU_ZERO(&got);
        *applied_mask_out = (sched_getaffinity(0, sizeof(got), &got) == 0) ? cpuset_to_u64(&got) : mask;
    }
    return 0;
}

int aotx_pin_thread_cpu(uint32_t cpu_id) {
    if (cpu_id >= AOTX_MAX_CPUS) return -EINVAL;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET((int)cpu_id, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : -errno;
}

/* ---- Android ADPF (100% dynamic dlopen/dlsym, zero DT_NEEDED) ---- */

static int cmp_i32_asc(const void *a, const void *b) {
    int32_t x = *(const int32_t *)a;
    int32_t y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

static int adpf_filter_tids(const int32_t *tids, size_t tid_count,
                            int32_t stack_buf[64], int32_t **out_buf, size_t *out_cnt) {
    *out_buf = stack_buf;
    *out_cnt = 0u;
    if (!tids || tid_count == 0u) return 0;
    int32_t *dst = stack_buf;
    if (tid_count > 64u) {
        if (tid_count > SIZE_MAX / sizeof(int32_t)) return -EINVAL;
        dst = malloc(tid_count * sizeof(int32_t));
        if (!dst) return -ENOMEM;
    }
    size_t n = 0u;
    for (size_t i = 0; i < tid_count; ++i) {
        if (tids[i] > 0) dst[n++] = tids[i];
    }
    if (n > 1u) {
        qsort(dst, n, sizeof(int32_t), cmp_i32_asc);
        size_t u = 1u;
        for (size_t i = 1u; i < n; ++i) {
            if (dst[i] != dst[u - 1u]) dst[u++] = dst[i];
        }
        n = u;
    }
    *out_buf = dst;
    *out_cnt = n;
    return 0;
}

int aotx_adpf_init(aotx_adpf_t *adpf, int64_t target_duration_ns, const int32_t *tids, size_t tid_count) {
    if (!adpf) return -EINVAL;
    memset(adpf, 0, sizeof(*adpf));
    int64_t tgt = target_duration_ns > 0 ? target_duration_ns : 16666667LL;
    __atomic_store_n(&adpf->target_ns, tgt, __ATOMIC_RELAXED);

    adpf->lib_handle = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    if (!adpf->lib_handle) {
        snprintf(adpf->diag, sizeof(adpf->diag), "libandroid.so unavailable");
        return 0;
    }
    adpf->dlopen_ok = true;
    *(void **)(&adpf->fn_get_manager)    = dlsym(adpf->lib_handle, "APerformanceHint_getManager");
    *(void **)(&adpf->fn_create_session) = dlsym(adpf->lib_handle, "APerformanceHint_createSession");
    *(void **)(&adpf->fn_update_target)  = dlsym(adpf->lib_handle, "APerformanceHint_updateTargetWorkDuration");
    *(void **)(&adpf->fn_report_actual)  = dlsym(adpf->lib_handle, "APerformanceHint_reportActualWorkDuration");
    *(void **)(&adpf->fn_close_session)  = dlsym(adpf->lib_handle, "APerformanceHint_closeSession");
    *(void **)(&adpf->fn_set_threads)    = dlsym(adpf->lib_handle, "APerformanceHint_setThreads");
    *(void **)(&adpf->fn_report_actual2) = dlsym(adpf->lib_handle, "APerformanceHint_reportActualWorkDuration2");

    if (!adpf->fn_get_manager || !adpf->fn_create_session ||
        !adpf->fn_update_target || !adpf->fn_report_actual || !adpf->fn_close_session) {
        snprintf(adpf->diag, sizeof(adpf->diag), "ADPF symbols missing (Android API < 33)");
        dlclose(adpf->lib_handle); adpf->lib_handle = NULL;
        return 0;
    }
    adpf->symbols_ok = true;
    adpf->manager = adpf->fn_get_manager();
    if (!adpf->manager) {
        snprintf(adpf->diag, sizeof(adpf->diag), "APerformanceHint_getManager returned NULL");
        dlclose(adpf->lib_handle); adpf->lib_handle = NULL;
        return 0;
    }
    adpf->adpf_available = true;
    int32_t self_tid = (int32_t)syscall(SYS_gettid);
    int32_t stack_tids[64];
    int32_t *filtered = stack_tids;
    size_t use_cnt = 0u;
    int frc = adpf_filter_tids(tids, tid_count, stack_tids, &filtered, &use_cnt);
    if (frc != 0) {
        adpf->manager = NULL; dlclose(adpf->lib_handle); adpf->lib_handle = NULL;
        return frc;
    }
    if (use_cnt == 0u) {
        filtered[0] = self_tid;
        use_cnt = 1u;
    }

    adpf->session = adpf->fn_create_session(adpf->manager, filtered, use_cnt, tgt);
    if (filtered != stack_tids) free(filtered);
    if (!adpf->session) {
        snprintf(adpf->diag, sizeof(adpf->diag), "APerformanceHint_createSession returned NULL (headless/binder)");
        adpf->manager = NULL; dlclose(adpf->lib_handle); adpf->lib_handle = NULL;
        return 0;
    }
    adpf->session_active = true;
    snprintf(adpf->diag, sizeof(adpf->diag), "session_active(target_ns=%" PRId64 ",tids=%zu,api35=%s)",
             tgt, use_cnt, (adpf->fn_set_threads && adpf->fn_report_actual2) ? "yes" : "no");
    return 0;
}

int aotx_adpf_update_target(aotx_adpf_t *adpf, int64_t target_duration_ns) {
    if (!adpf || target_duration_ns <= 0) return -EINVAL;
    __atomic_store_n(&adpf->target_ns, target_duration_ns, __ATOMIC_RELAXED);
    if (!adpf->session_active || !adpf->session || !adpf->fn_update_target) return 0;
    int rc = adpf->fn_update_target(adpf->session, target_duration_ns);
    return rc > 0 ? -rc : rc;
}

int aotx_adpf_report_actual(aotx_adpf_t *adpf, int64_t actual_duration_ns) {
    if (!adpf || actual_duration_ns <= 0) return -EINVAL;
    if (!adpf->session_active || !adpf->session || !adpf->fn_report_actual) return 0;
    int rc = adpf->fn_report_actual(adpf->session, actual_duration_ns);
    if (rc == 0) adpf->reports_sent++;
    return rc > 0 ? -rc : rc;
}

int aotx_adpf_set_threads(aotx_adpf_t *adpf, const int32_t *tids, size_t tid_count) {
    if (!adpf || !tids || tid_count == 0u) return -EINVAL;
    int32_t stack_tids[64];
    int32_t *filtered = stack_tids;
    size_t use_cnt = 0u;
    int frc = adpf_filter_tids(tids, tid_count, stack_tids, &filtered, &use_cnt);
    if (frc != 0) return frc;
    if (use_cnt == 0u) {
        if (filtered != stack_tids) free(filtered);
        return -EINVAL;
    }
    int ret = 0;
    if (adpf->session_active && adpf->session) {
        if (!adpf->fn_set_threads) {
            ret = -ENOSYS;
        } else {
            int rc = adpf->fn_set_threads(adpf->session, filtered, use_cnt);
            ret = rc > 0 ? -rc : rc;
        }
    }
    if (filtered != stack_tids) free(filtered);
    return ret;
}

void aotx_adpf_close_session_only(aotx_adpf_t *adpf) {
    if (!adpf) return;
    if (adpf->session && adpf->fn_close_session) adpf->fn_close_session(adpf->session);
    adpf->session = NULL; adpf->session_active = false; adpf->manager = NULL;
}

void aotx_adpf_close(aotx_adpf_t *adpf) {
    if (!adpf) return;
    aotx_adpf_close_session_only(adpf);
    if (adpf->lib_handle) { dlclose(adpf->lib_handle); adpf->lib_handle = NULL; }
}

/* ---- AT_HWCAP / AT_HWCAP2 Query & AOTX_HWCAP_META_V1 Strict Parser ---- */

static bool parse_env_u64(const char *name, uint64_t *out) {
    const char *v = getenv(name);
    if (!v || !*v) return false;
    return parse_u64_strict(v, (v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) ? 16 : 10, out);
}

void aotx_hwcap_query(aotx_hwcap_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
#if defined(__aarch64__)
    out->hwcap = (uint64_t)getauxval(AT_HWCAP);
    out->hwcap2 = (uint64_t)getauxval(AT_HWCAP2);
    out->from_auxval = 1;
#else
    out->hwcap = AOTX_HWCAP_FP | AOTX_HWCAP_ASIMD;
    out->hwcap2 = 0ULL; out->from_auxval = 0;
#endif
    uint64_t ov = 0;
    if (parse_env_u64("AOTX_TEST_HWCAP", &ov)) { out->hwcap = ov; out->from_auxval = 0; }
    if (parse_env_u64("AOTX_TEST_HWCAP2", &ov)) { out->hwcap2 = ov; out->from_auxval = 0; }
}

enum hwcap_meta_key_bit {
    MK_CACHE_VER = 1u<<0, MK_CACHE_SHA = 1u<<1, MK_PE_SHA = 1u<<2, MK_AOT_SHA = 1u<<3,
    MK_COMP_VER  = 1u<<4, MK_TSO_MODE  = 1u<<5, MK_FAST_FP = 1u<<6, MK_PDATA_OPT = 1u<<7,
    MK_REQ_HWCAP = 1u<<8, MK_REQ_HWCAP2 = 1u<<9, MK_PAGE_SIZE = 1u<<10, MK_PGO_SHA = 1u<<11
};
#define MK_REQUIRED_MASK ((1u << 11) - 1u)

int aotx_hwcap_meta_load(const char *path, aotx_hwcap_meta_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!path || !*path) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > AOTX_HWCAP_META_MAX_BYTES) { close(fd); return -EINVAL; }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1u);
    if (!buf) { close(fd); return -ENOMEM; }
    for (size_t pos = 0; pos < sz;) {
        ssize_t n = read(fd, buf + pos, sz - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { free(buf); close(fd); return -EIO; }
        pos += (size_t)n;
    }
    close(fd);
    buf[sz] = '\0';
    for (size_t i = 0; i < sz; ++i)
        if (buf[i] == '\0' || buf[i] == '\r') { free(buf); return -EINVAL; }

    int rc = -EINVAL; uint32_t seen = 0;
    aotx_hwcap_meta_t tmp; memset(&tmp, 0, sizeof(tmp));
    char *p = buf, *nl = strchr(p, '\n');
    if (!nl) goto fail;
    *nl = '\0';
    if (strcmp(p, "AOTX_HWCAP_META_V1") != 0) goto fail;
    p = nl + 1;

    while (*p) {
        nl = strchr(p, '\n');
        char *next = nl ? (nl + 1) : (p + strlen(p));
        if (nl) *nl = '\0';
        char *eq = strchr(p, '=');
        if (!*p || !eq || eq == p || !eq[1]) goto fail;
        *eq = '\0';
        const char *k = p, *v = eq + 1;
        uint32_t bit = 0;
        if (strcmp(k, "cache_key_version") == 0) {
            bit = MK_CACHE_VER; if (strcmp(v, "AOTX_CACHE_KEY_V1") != 0) goto fail;
        } else if (strcmp(k, "cache_key_sha256") == 0) {
            bit = MK_CACHE_SHA; if (!is_lower_sha256_hex(v)) goto fail;
            memcpy(tmp.cache_key_sha256, v, 65u);
        } else if (strcmp(k, "pe_sha256") == 0) {
            bit = MK_PE_SHA; if (!is_lower_sha256_hex(v)) goto fail;
            memcpy(tmp.pe_sha256, v, 65u);
        } else if (strcmp(k, "aot_sha256") == 0) {
            bit = MK_AOT_SHA; if (!is_lower_sha256_hex(v)) goto fail;
            memcpy(tmp.aot_sha256, v, 65u);
        } else if (strcmp(k, "compiler_version") == 0) {
            bit = MK_COMP_VER;
            for (const char *c = v; *c; ++c)
                if ((unsigned char)*c < 0x21u || (unsigned char)*c > 0x7Eu) goto fail;
        } else if (strcmp(k, "tso_mode") == 0) {
            bit = MK_TSO_MODE;
            if (strcmp(v, "off") != 0 && strcmp(v, "barrier") != 0 && strcmp(v, "lrcpc2") != 0) goto fail;
            snprintf(tmp.tso_mode, sizeof(tmp.tso_mode), "%s", v);
        } else if (strcmp(k, "fast_fp") == 0) {
            bit = MK_FAST_FP;
            if (strcmp(v, "0") == 0) tmp.fast_fp = 0u;
            else if (strcmp(v, "1") == 0) tmp.fast_fp = 1u;
            else goto fail;
        } else if (strcmp(k, "pgo_sha256") == 0) {
            bit = MK_PGO_SHA;
            if (strcmp(v, "none") != 0 && !is_lower_sha256_hex(v)) goto fail;
        } else if (strcmp(k, "pdata_stack_opt") == 0) {
            bit = MK_PDATA_OPT;
            if (strcmp(v, "0") == 0) tmp.pdata_stack_opt = 0u;
            else if (strcmp(v, "1") == 0) tmp.pdata_stack_opt = 1u;
            else goto fail;
        } else if (strcmp(k, "required_hwcap") == 0) {
            bit = MK_REQ_HWCAP;
            if (!parse_u64_strict(v, 16, &tmp.required_hwcap)) goto fail;
        } else if (strcmp(k, "required_hwcap2") == 0) {
            bit = MK_REQ_HWCAP2;
            if (!parse_u64_strict(v, 16, &tmp.required_hwcap2)) goto fail;
        } else if (strcmp(k, "target_page_size") == 0) {
            bit = MK_PAGE_SIZE; uint64_t ps = 0;
            if (!parse_u64_strict(v, 10, &ps) || ps < 4096u || ps > UINT32_MAX || (ps & (ps - 1u)) != 0u) goto fail;
            tmp.target_page_size = (uint32_t)ps;
        } else goto fail;
        if (seen & bit) goto fail;
        seen |= bit; p = next;
    }
    if ((seen & MK_REQUIRED_MASK) != MK_REQUIRED_MASK) goto fail;
    tmp.valid = 1; *out = tmp; rc = 0;
fail:
    free(buf);
    return rc;
}

int aotx_hwcap_check_compat(const aotx_hwcap_info_t *host, const aotx_hwcap_meta_t *meta) {
    if (!host || !meta || !meta->valid) return 0;
    return ((host->hwcap & meta->required_hwcap) == meta->required_hwcap &&
            (host->hwcap2 & meta->required_hwcap2) == meta->required_hwcap2) ? 1 : 0;
}

/* ---- Self-contained SHA-256 (FIPS 180-4) ---- */

static const uint32_t g_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t sha256_rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t sha256_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static void sha256_compress(aotx_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16u; ++i) w[i] = sha256_be32(block + i * 4u);
    for (unsigned i = 16u; i < 64u; ++i) {
        uint32_t s0 = sha256_rotr(w[i - 15u], 7u) ^ sha256_rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = sha256_rotr(w[i - 2u], 17u) ^ sha256_rotr(w[i - 2u], 19u)  ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (unsigned i = 0; i < 64u; ++i) {
        uint32_t S1 = sha256_rotr(e, 6u) ^ sha256_rotr(e, 11u) ^ sha256_rotr(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + g_sha256_k[i] + w[i];
        uint32_t S0 = sha256_rotr(a, 2u) ^ sha256_rotr(a, 13u) ^ sha256_rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void aotx_sha256_init(aotx_sha256_ctx_t *ctx) {
    if (!ctx) return;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->buflen = 0u;
}

void aotx_sha256_update(aotx_sha256_ctx_t *ctx, const void *data, size_t len) {
    if (!ctx || !data || len == 0u) return;
    const uint8_t *p = (const uint8_t *)data;
    ctx->bitlen += (uint64_t)len * 8u;
    while (len > 0u) {
        size_t take = 64u - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
        if (ctx->buflen == 64u) {
            sha256_compress(ctx, ctx->buf);
            ctx->buflen = 0u;
        }
    }
}

void aotx_sha256_final(aotx_sha256_ctx_t *ctx, uint8_t out[32]) {
    if (!ctx || !out) return;
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56u) {
        while (ctx->buflen < 64u) ctx->buf[ctx->buflen++] = 0u;
        sha256_compress(ctx, ctx->buf);
        ctx->buflen = 0u;
    }
    while (ctx->buflen < 56u) ctx->buf[ctx->buflen++] = 0u;
    for (unsigned i = 0; i < 8u; ++i)
        ctx->buf[56u + i] = (uint8_t)(ctx->bitlen >> (56u - i * 8u));
    sha256_compress(ctx, ctx->buf);
    for (unsigned i = 0; i < 8u; ++i) {
        out[i * 4u + 0u] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4u + 3u] = (uint8_t)(ctx->state[i]);
    }
    memset(ctx, 0, sizeof(*ctx));
}

int aotx_sha256_buf(const void *data, size_t len, uint8_t out[32]) {
    if (!out || (len > 0u && !data)) return -EINVAL;
    aotx_sha256_ctx_t ctx;
    aotx_sha256_init(&ctx);
    if (len > 0u) aotx_sha256_update(&ctx, data, len);
    aotx_sha256_final(&ctx, out);
    return 0;
}

int aotx_sha256_file(const char *path, uint8_t out[32]) {
    if (!path || !*path || !out) return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); return -e; }
    if (!S_ISREG(st.st_mode)) { close(fd); return -EINVAL; }

    size_t cap = 65536u;
    uint8_t *heap = malloc(cap);
    uint8_t stack_buf[4096];
    uint8_t *buf = heap ? heap : stack_buf;
    if (!heap) cap = sizeof(stack_buf);

    aotx_sha256_ctx_t ctx;
    aotx_sha256_init(&ctx);
    int rc = 0;
    for (;;) {
        ssize_t n = read(fd, buf, cap);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (n == 0) break;
        aotx_sha256_update(&ctx, buf, (size_t)n);
    }
    free(heap);
    close(fd);
    if (rc == 0) aotx_sha256_final(&ctx, out);
    else memset(out, 0, 32u);
    return rc;
}

void aotx_sha256_hex(const uint8_t digest[32], char hex_out[65]) {
    static const char k_hex[] = "0123456789abcdef";
    if (!digest || !hex_out) return;
    for (unsigned i = 0; i < 32u; ++i) {
        hex_out[i * 2u + 0u] = k_hex[(digest[i] >> 4) & 0xFu];
        hex_out[i * 2u + 1u] = k_hex[digest[i] & 0xFu];
    }
    hex_out[64] = '\0';
}

/* ---- Block 8: Hybrid Disk Code Cache (deferred PGO-AOT, strict W^X=0) ---- */

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error "aotx_dcache requires a little-endian target"
#endif

_Static_assert(sizeof(aotx_dcache_key_t) == 72u, "aotx_dcache_key_t size mismatch");
_Static_assert(sizeof(aotx_dcache_header_t) == 176u, "aotx_dcache_header_t size mismatch");
_Static_assert(offsetof(aotx_dcache_header_t, build_hash) == 160u, "build_hash offset mismatch");
_Static_assert(offsetof(aotx_dcache_header_t, reserved) == 164u, "reserved offset mismatch");
_Static_assert(offsetof(aotx_dcache_header_t, reserved_pad) == 168u, "reserved_pad offset mismatch");
_Static_assert(offsetof(aotx_dcache_header_t, header_crc32) == 172u, "header_crc32 must be last");
_Static_assert(sizeof(aotx_dcache_entry_t) == 40u, "aotx_dcache_entry_t size mismatch");
_Static_assert(offsetof(aotx_dcache_entry_t, guard) == 32u, "entry guard offset mismatch");
_Static_assert(offsetof(aotx_dcache_entry_t, reserved) == 36u, "entry reserved offset mismatch");
_Static_assert(sizeof(aotx_dcache_reloc_t) == 16u, "aotx_dcache_reloc_t size mismatch");

static _Atomic uint64_t g_dcache_tmp_seq = 1u;
static pthread_mutex_t g_dcache_io_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static int dcache_lock_acquire(const char *cache_dir, int *lock_fd_out) {
    if (!lock_fd_out) return -EINVAL;
    *lock_fd_out = -1;
    if (!cache_dir || !*cache_dir) return -EINVAL;

    size_t dlen = strlen(cache_dir);
    while (dlen > 1u && cache_dir[dlen - 1u] == '/') dlen--;
    char lock_path[PATH_MAX];
    int n = (dlen == 1u && cache_dir[0] == '/')
            ? snprintf(lock_path, sizeof(lock_path), "/.dcache.lock")
            : snprintf(lock_path, sizeof(lock_path), "%.*s/.dcache.lock", (int)dlen, cache_dir);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) return -ENAMETOOLONG;

    pthread_mutex_lock(&g_dcache_io_lock);
    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        int e = errno;
        pthread_mutex_unlock(&g_dcache_io_lock);
        return -e;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        pthread_mutex_unlock(&g_dcache_io_lock);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        pthread_mutex_unlock(&g_dcache_io_lock);
        return -EINVAL;
    }
    while (flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR) continue;
        int e = errno;
        close(fd);
        pthread_mutex_unlock(&g_dcache_io_lock);
        return -e;
    }
    *lock_fd_out = fd;
    return 0;
}

static void dcache_lock_release(int lock_fd) {
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    pthread_mutex_unlock(&g_dcache_io_lock);
}

static int dcache_evict_lru_locked(const char *cache_dir, uint64_t max_bytes,
                                   const char *keep_path, uint32_t *evicted_out);

static bool is_valid_page_size(uint32_t ps) {
    return ps >= 4096u && ps <= (1u << 20) && (ps & (ps - 1u)) == 0u;
}

static bool align_up_u64(uint64_t val, uint64_t align, uint64_t *out) {
    if (!align || !out || val > UINT64_MAX - (align - 1u)) return false;
    *out = (val + (align - 1u)) & ~(align - 1u);
    return true;
}

static bool digest_eq_ct(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0u;
    for (unsigned i = 0; i < 32u; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned b = 0; b < 8u; ++b)
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

uint32_t aotx_dcache_header_crc32(const aotx_dcache_header_t *hdr) {
    if (!hdr) return 0u;
    return crc32_ieee((const uint8_t *)hdr, offsetof(aotx_dcache_header_t, header_crc32));
}

uint32_t aotx_dcache_default_build_hash(void) {
    static const uint8_t tag[] = "AOTXDC_BUILD_V2";
    uint32_t vals[6];
    vals[0] = AOTX_DCACHE_FORMAT_VER;
    vals[1] = (uint32_t)sizeof(aotx_dcache_header_t);
    vals[2] = (uint32_t)sizeof(aotx_dcache_entry_t);
    vals[3] = (uint32_t)sizeof(aotx_dcache_reloc_t);
    vals[4] = (uint32_t)sizeof(aotx_dcache_key_t);
#if defined(__aarch64__)
    vals[5] = 1U;
#elif defined(__x86_64__)
    vals[5] = 2U;
#elif defined(__arm__)
    vals[5] = 3U;
#elif defined(__i386__)
    vals[5] = 4U;
#else
    vals[5] = 0U;
#endif
    aotx_sha256_ctx_t ctx;
    uint8_t digest[32];
    aotx_sha256_init(&ctx);
    aotx_sha256_update(&ctx, tag, sizeof(tag) - 1u);
    aotx_sha256_update(&ctx, vals, sizeof(vals));
    aotx_sha256_final(&ctx, digest);
    uint32_t h = (uint32_t)digest[0] | ((uint32_t)digest[1] << 8) |
                 ((uint32_t)digest[2] << 16) | ((uint32_t)digest[3] << 24);
    return h ? h : 1U;
}

void aotx_dcache_key_set_build_hash(aotx_dcache_key_t *key, uint32_t build_hash) {
    if (!key) return;
    key->build_hash = build_hash;
    key->reserved_pad = 0U;
}

int aotx_dcache_make_key(const uint8_t pe_sha256[32], uint32_t jit_version,
                         uint32_t jit_mode, uint32_t flags, aotx_dcache_key_t *out) {
    if (!pe_sha256 || !out) return -EINVAL;
    aotx_hwcap_info_t hw;
    aotx_hwcap_query(&hw);
    memset(out, 0, sizeof(*out));
    memcpy(out->pe_sha256, pe_sha256, 32u);
    out->hwcap = hw.hwcap;
    out->hwcap2 = hw.hwcap2;
    out->jit_version = jit_version;
    out->jit_mode = jit_mode;
    out->page_size = (uint32_t)aotx_host_page_size();
    out->flags = flags;
    out->build_hash = aotx_dcache_default_build_hash();
    out->reserved_pad = 0U;
    return 0;
}

bool aotx_dcache_key_equal(const aotx_dcache_key_t *a, const aotx_dcache_key_t *b) {
    if (!a || !b) return false;
    uint32_t host_ps = (uint32_t)aotx_host_page_size();
    uint32_t aps = a->page_size ? a->page_size : host_ps;
    uint32_t bps = b->page_size ? b->page_size : host_ps;
    return digest_eq_ct(a->pe_sha256, b->pe_sha256) &&
           a->hwcap == b->hwcap &&
           a->hwcap2 == b->hwcap2 &&
           a->jit_version == b->jit_version &&
           a->jit_mode == b->jit_mode &&
           aps == bps &&
           a->flags == b->flags &&
           a->build_hash == b->build_hash;
}

int aotx_dcache_filename(const aotx_dcache_key_t *key, char out[AOTX_DCACHE_FILENAME_CAP]) {
    if (!key || !out) return -EINVAL;
    uint32_t ps = key->page_size ? key->page_size : (uint32_t)aotx_host_page_size();
    if (!is_valid_page_size(ps)) return -EINVAL;

    aotx_sha256_ctx_t ctx;
    aotx_sha256_init(&ctx);
    aotx_sha256_update(&ctx, AOTX_DCACHE_MAGIC, 8u);
    aotx_sha256_update(&ctx, key->pe_sha256, 32u);
    aotx_sha256_update(&ctx, &key->hwcap, sizeof(key->hwcap));
    aotx_sha256_update(&ctx, &key->hwcap2, sizeof(key->hwcap2));
    aotx_sha256_update(&ctx, &key->jit_version, sizeof(key->jit_version));
    aotx_sha256_update(&ctx, &key->jit_mode, sizeof(key->jit_mode));
    aotx_sha256_update(&ctx, &ps, sizeof(ps));
    aotx_sha256_update(&ctx, &key->flags, sizeof(key->flags));
    aotx_sha256_update(&ctx, &key->build_hash, sizeof(key->build_hash));
    uint8_t digest[32];
    aotx_sha256_final(&ctx, digest);

    char hex[65];
    aotx_sha256_hex(digest, hex);
    int n = snprintf(out, AOTX_DCACHE_FILENAME_CAP, "%s%s", hex, AOTX_DCACHE_EXT);
    if (n < 0 || (size_t)n >= AOTX_DCACHE_FILENAME_CAP) return -ENAMETOOLONG;
    return 0;
}

int aotx_dcache_path(const char *cache_dir, const aotx_dcache_key_t *key,
                     char *out, size_t out_cap) {
    if (!cache_dir || !*cache_dir || !key || !out || out_cap == 0u) return -EINVAL;
    char fname[AOTX_DCACHE_FILENAME_CAP];
    int rc = aotx_dcache_filename(key, fname);
    if (rc != 0) return rc;
    size_t dlen = strlen(cache_dir);
    while (dlen > 1u && cache_dir[dlen - 1u] == '/') dlen--;
    int n = (dlen == 1u && cache_dir[0] == '/')
            ? snprintf(out, out_cap, "/%s", fname)
            : snprintf(out, out_cap, "%.*s/%s", (int)dlen, cache_dir, fname);
    if (n < 0 || (size_t)n >= out_cap) return -ENAMETOOLONG;
    return 0;
}

int aotx_dcache_ensure_dir(const char *cache_dir) {
    if (!cache_dir || !*cache_dir) return -EINVAL;
    size_t len = strlen(cache_dir);
    if (len >= PATH_MAX) return -ENAMETOOLONG;
    char buf[PATH_MAX];
    memcpy(buf, cache_dir, len + 1u);
    while (len > 1u && buf[len - 1u] == '/') buf[--len] = '\0';

    struct stat st;
    if (lstat(buf, &st) == 0) {
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
        if (access(buf, R_OK | W_OK | X_OK) != 0) return -errno;
        return 0;
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
        if (errno != ENOENT) return -errno;
        for (char *p = buf + 1; *p; ++p) {
            if (*p == '/') {
                *p = '\0';
                struct stat pst;
                if (!(stat(buf, &pst) == 0 && S_ISDIR(pst.st_mode))) {
                    if (mkdir(buf, 0700) != 0 &&
                        errno != EEXIST && errno != EROFS &&
                        errno != EACCES && errno != EPERM && errno != EISDIR) {
                        return -errno;
                    }
                }
                *p = '/';
            }
        }
        if (mkdir(buf, 0700) != 0 && errno != EEXIST) return -errno;
    }
    if (lstat(buf, &st) != 0) return -errno;
    if (S_ISLNK(st.st_mode)) return -ELOOP;
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    if (access(buf, R_OK | W_OK | X_OK) != 0) return -errno;
    return 0;
}

int aotx_dcache_check_host_hwcap(const aotx_dcache_header_t *hdr) {
    if (!hdr) return -EINVAL;
    aotx_hwcap_info_t host;
    aotx_hwcap_query(&host);
    aotx_hwcap_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    meta.required_hwcap = hdr->hwcap;
    meta.required_hwcap2 = hdr->hwcap2;
    meta.target_page_size = hdr->page_size;
    meta.valid = 1;
    return aotx_hwcap_check_compat(&host, &meta) ? 0 : -ENOTSUP;
}

int aotx_dcache_validate_header(const aotx_dcache_header_t *hdr,
                                const aotx_dcache_key_t *expected_key,
                                uint64_t file_size) {
    if (!hdr) return -EINVAL;
    if (memcmp(hdr->magic, AOTX_DCACHE_MAGIC, 8u) != 0) return -EINVAL;
    if (hdr->format_ver != AOTX_DCACHE_FORMAT_VER) return -EINVAL;
    if (hdr->header_size != sizeof(*hdr)) return -EINVAL;
    if (hdr->reserved != 0u || hdr->reserved_pad != 0u) return -EINVAL;
    if (aotx_dcache_header_crc32(hdr) != hdr->header_crc32) return -EINVAL;
    if (!is_valid_page_size(hdr->page_size)) return -EINVAL;
    if (hdr->entry_count == 0u || hdr->entry_count > AOTX_DCACHE_MAX_ENTRIES) return -EINVAL;
    if (hdr->reloc_count > AOTX_DCACHE_MAX_RELOCS) return -EINVAL;
    if (hdr->code_size == 0u || hdr->code_size > AOTX_DCACHE_MAX_CODE_BYTES) return -EINVAL;

    uint64_t entries_bytes = (uint64_t)hdr->entry_count * sizeof(aotx_dcache_entry_t);
    uint64_t relocs_bytes  = (uint64_t)hdr->reloc_count * sizeof(aotx_dcache_reloc_t);
    uint64_t entries_off = sizeof(*hdr);
    uint64_t relocs_off = 0u, code_off = 0u, code_map_len = 0u;
    if (!align_up_u64(entries_off + entries_bytes, 8u, &relocs_off)) return -EINVAL;
    if (!align_up_u64(relocs_off + relocs_bytes, (uint64_t)hdr->page_size, &code_off)) return -EINVAL;
    if (!align_up_u64(hdr->code_size, (uint64_t)hdr->page_size, &code_map_len)) return -EINVAL;
    if (code_off > UINT64_MAX - code_map_len) return -EINVAL;
    uint64_t total_size = code_off + code_map_len;

    if (hdr->entries_off != entries_off ||
        hdr->relocs_off != relocs_off ||
        hdr->code_off != code_off ||
        hdr->total_size != total_size) return -EINVAL;
    if (file_size != 0u && file_size != total_size) return -EINVAL;

    if (expected_key) {
        uint32_t expected_ps = expected_key->page_size
                               ? expected_key->page_size
                               : (uint32_t)aotx_host_page_size();
        if (!digest_eq_ct(hdr->pe_sha256, expected_key->pe_sha256) ||
            hdr->hwcap != expected_key->hwcap ||
            hdr->hwcap2 != expected_key->hwcap2 ||
            hdr->jit_version != expected_key->jit_version ||
            hdr->jit_mode != expected_key->jit_mode ||
            hdr->page_size != expected_ps ||
            hdr->flags != expected_key->flags ||
            hdr->build_hash != expected_key->build_hash) return -EINVAL;
    }
    return 0;
}

static int cmp_u64_asc(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int validate_entries_and_relocs(const aotx_dcache_entry_t *entries, uint32_t entry_count,
                                       const aotx_dcache_reloc_t *relocs, uint32_t reloc_count,
                                       uint64_t code_size, int *sorted_out) {
    if (!entries || entry_count == 0u || code_size == 0u) return -EINVAL;
    if (reloc_count > 0u && !relocs) return -EINVAL;
    int sorted = 1;
    for (uint32_t i = 0; i < entry_count; ++i) {
        const aotx_dcache_entry_t *e = &entries[i];
        if ((e->code_off & 3u) != 0u || (e->code_bytes & 3u) != 0u || e->code_bytes == 0u)
            return -EINVAL;
        if (e->x86_bytes == 0u) return -EINVAL;
        if (e->reserved != 0u) return -EINVAL;
        if (e->guard != 0u && e->guard < e->insn_count) return -EINVAL;
        if ((uint64_t)e->code_off > code_size ||
            (uint64_t)e->code_bytes > code_size - (uint64_t)e->code_off)
            return -EINVAL;
        if (e->reloc_base > reloc_count) return -EINVAL;
        if (i > 0u && e->rva <= entries[i - 1u].rva) sorted = 0;
    }
    if (!sorted && entry_count > 1u) {
        if ((size_t)entry_count > SIZE_MAX / sizeof(uint64_t)) return -ENOMEM;
        uint64_t *rvas = malloc((size_t)entry_count * sizeof(*rvas));
        if (!rvas) return -ENOMEM;
        for (uint32_t i = 0; i < entry_count; ++i) rvas[i] = entries[i].rva;
        qsort(rvas, entry_count, sizeof(*rvas), cmp_u64_asc);
        for (uint32_t i = 1u; i < entry_count; ++i) {
            if (rvas[i] == rvas[i - 1u]) {
                free(rvas);
                return -EINVAL;
            }
        }
        free(rvas);
    }
    for (uint32_t i = 0; i < reloc_count; ++i) {
        const aotx_dcache_reloc_t *r = &relocs[i];
        if ((r->code_off & 3u) != 0u || code_size < 4u ||
            (uint64_t)r->code_off > code_size - 4u)
            return -EINVAL;
        switch (r->reloc_kind) {
        case AOTX_DCACHE_RELOC_BRANCH26: {
            if ((r->target_or_sym & 3ULL) != 0ULL || r->target_or_sym >= code_size)
                return -EINVAL;
            int64_t diff = (int64_t)r->target_or_sym - (int64_t)r->code_off;
            if (diff < -(1LL << 27) || diff > ((1LL << 27) - 4LL))
                return -EINVAL;
            break;
        }
        case AOTX_DCACHE_RELOC_HELPER_SYM:
            if (code_size < 16u || (uint64_t)r->code_off > code_size - 16u)
                return -EINVAL;
            if (r->target_or_sym < (uint64_t)AOTX_DCACHE_SYM_W62_LEAF ||
                r->target_or_sym > (uint64_t)AOTX_DCACHE_SYM_W62_FP_BRIDGE)
                return -EINVAL;
            break;
        case AOTX_DCACHE_RELOC_GUEST_RVA:
            if (code_size < 16u || (uint64_t)r->code_off > code_size - 16u)
                return -EINVAL;
            break;
        case AOTX_DCACHE_RELOC_DISPATCH:
            if ((r->target_or_sym & ~1ULL) != 0ULL)
                return -EINVAL;
            break;
        case AOTX_DCACHE_RELOC_DATA_OFF:
        case AOTX_DCACHE_RELOC_EXT_PC_REL:
            /* 4-byte code_off bound verified above; loader rejects unsupported kinds with -ENOTSUP. */
            break;
        default:
            return -EINVAL;
        }
    }
    if (sorted_out) *sorted_out = sorted;
    return 0;
}

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0u) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int write_zeros(int fd, uint64_t count) {
    uint8_t zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    while (count > 0u) {
        size_t chunk = (count > sizeof(zeros)) ? sizeof(zeros) : (size_t)count;
        int rc = write_all(fd, zeros, chunk);
        if (rc != 0) return rc;
        count -= chunk;
    }
    return 0;
}

static int pread_all(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0u) {
        ssize_t n = pread(fd, p, len, (off_t)off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        p += (size_t)n;
        len -= (size_t)n;
        off += (uint64_t)n;
    }
    return 0;
}

static void sha256_update_zeros(aotx_sha256_ctx_t *ctx, uint64_t count) {
    static const uint8_t zeros[4096] = {0};
    while (count > 0u) {
        size_t chunk = (count > sizeof(zeros)) ? sizeof(zeros) : (size_t)count;
        aotx_sha256_update(ctx, zeros, chunk);
        count -= chunk;
    }
}

static int hash_and_verify_zeros(int fd, uint64_t off, uint64_t len,
                                 uint8_t *buf, size_t bcap,
                                 aotx_sha256_ctx_t *sctx) {
    while (len > 0u) {
        size_t take = (len > bcap) ? bcap : (size_t)len;
        int rc = pread_all(fd, buf, take, off);
        if (rc != 0) return rc;
        uint8_t acc = 0u;
        for (size_t i = 0u; i < take; ++i) acc |= buf[i];
        if (acc != 0u) return -EINVAL;
        aotx_sha256_update(sctx, buf, take);
        off += take;
        len -= take;
    }
    return 0;
}

static void fsync_parent_dir(const char *path) {
    const char *slash = strrchr(path, '/');
    char dir[PATH_MAX];
    if (!slash) {
        dir[0] = '.'; dir[1] = '\0';
    } else if (slash == path) {
        dir[0] = '/'; dir[1] = '\0';
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir)) return;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

int aotx_dcache_save_file(const char *path, const aotx_dcache_key_t *key,
                          const aotx_dcache_entry_t *entries, uint32_t entry_count,
                          const aotx_dcache_reloc_t *relocs, uint32_t reloc_count,
                          const void *code_buf, size_t code_size) {
    if (!path || !*path || !key || !entries || entry_count == 0u ||
        !code_buf || code_size == 0u) return -EINVAL;
    if (strlen(path) >= PATH_MAX) return -ENAMETOOLONG;
    if (entry_count > AOTX_DCACHE_MAX_ENTRIES ||
        reloc_count > AOTX_DCACHE_MAX_RELOCS ||
        (uint64_t)code_size > AOTX_DCACHE_MAX_CODE_BYTES) return -EINVAL;
    if (reloc_count > 0u && !relocs) return -EINVAL;

    uint32_t page_size = key->page_size ? key->page_size : (uint32_t)aotx_host_page_size();
    if (!is_valid_page_size(page_size)) return -EINVAL;
    int rc = validate_entries_and_relocs(entries, entry_count, relocs, reloc_count,
                                         (uint64_t)code_size, NULL);
    if (rc != 0) return rc;

    uint64_t entries_bytes = (uint64_t)entry_count * sizeof(aotx_dcache_entry_t);
    uint64_t relocs_bytes  = (uint64_t)reloc_count * sizeof(aotx_dcache_reloc_t);
    uint64_t entries_off = sizeof(aotx_dcache_header_t);
    uint64_t relocs_off = 0u, code_off = 0u, code_map_len = 0u;
    if (!align_up_u64(entries_off + entries_bytes, 8u, &relocs_off)) return -EINVAL;
    if (!align_up_u64(relocs_off + relocs_bytes, (uint64_t)page_size, &code_off)) return -EINVAL;
    if (!align_up_u64((uint64_t)code_size, (uint64_t)page_size, &code_map_len)) return -EINVAL;
    if (code_off > UINT64_MAX - code_map_len) return -EINVAL;
    uint64_t total_size = code_off + code_map_len;
    uint64_t pad1_len = relocs_off - (entries_off + entries_bytes);
    uint64_t pad2_len = code_off - (relocs_off + relocs_bytes);
    uint64_t tail_pad_len = code_map_len - (uint64_t)code_size;

    aotx_dcache_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, AOTX_DCACHE_MAGIC, 8u);
    hdr.format_ver = AOTX_DCACHE_FORMAT_VER;
    hdr.header_size = (uint32_t)sizeof(hdr);
    hdr.jit_version = key->jit_version;
    hdr.jit_mode = key->jit_mode;
    memcpy(hdr.pe_sha256, key->pe_sha256, 32u);
    hdr.hwcap = key->hwcap;
    hdr.hwcap2 = key->hwcap2;
    hdr.page_size = page_size;
    hdr.flags = key->flags;
    hdr.entry_count = entry_count;
    hdr.reloc_count = reloc_count;
    hdr.entries_off = entries_off;
    hdr.relocs_off = relocs_off;
    hdr.code_off = code_off;
    hdr.code_size = (uint64_t)code_size;
    hdr.total_size = total_size;

    aotx_sha256_ctx_t sctx;
    aotx_sha256_init(&sctx);
    aotx_sha256_update(&sctx, entries, (size_t)entries_bytes);
    if (pad1_len > 0u) sha256_update_zeros(&sctx, pad1_len);
    if (reloc_count > 0u) aotx_sha256_update(&sctx, relocs, (size_t)relocs_bytes);
    if (pad2_len > 0u) sha256_update_zeros(&sctx, pad2_len);
    aotx_sha256_update(&sctx, code_buf, code_size);
    if (tail_pad_len > 0u) sha256_update_zeros(&sctx, tail_pad_len);
    aotx_sha256_final(&sctx, hdr.payload_sha256);
    hdr.build_hash = key->build_hash;
    hdr.reserved = 0u;
    hdr.reserved_pad = 0u;
    hdr.header_crc32 = aotx_dcache_header_crc32(&hdr);

    /* Atomic temp file in same directory; suffix .part avoids colliding with *.aotxdc scans. */
    char dir_prefix[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (!slash) {
        int n = snprintf(dir_prefix, sizeof(dir_prefix), ".");
        if (n < 0 || (size_t)n >= sizeof(dir_prefix)) return -ENAMETOOLONG;
    } else if (slash == path) {
        dir_prefix[0] = '\0';
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_prefix)) return -ENAMETOOLONG;
        memcpy(dir_prefix, path, dlen);
        dir_prefix[dlen] = '\0';
    }

    char tmp_path[PATH_MAX + 128];
    int fd = -1;
    for (unsigned attempt = 0; attempt < 8u; ++attempt) {
        uint64_t seq = atomic_fetch_add_explicit(&g_dcache_tmp_seq, 1u, memory_order_relaxed);
        int n = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp.%u.%" PRIu64 ".part",
                         dir_prefix, (unsigned)getpid(), seq);
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) return -ENAMETOOLONG;
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) return -errno;
    }
    if (fd < 0) return -EEXIST;

    rc = write_all(fd, &hdr, sizeof(hdr));
    if (rc == 0) rc = write_all(fd, entries, (size_t)entries_bytes);
    if (rc == 0 && pad1_len > 0u) rc = write_zeros(fd, pad1_len);
    if (rc == 0 && reloc_count > 0u) rc = write_all(fd, relocs, (size_t)relocs_bytes);
    if (rc == 0 && pad2_len > 0u) rc = write_zeros(fd, pad2_len);
    if (rc == 0) rc = write_all(fd, code_buf, code_size);
    if (rc == 0 && tail_pad_len > 0u) rc = write_zeros(fd, tail_pad_len);
    if (rc == 0 && fsync(fd) != 0) rc = -errno;
    if (close(fd) != 0 && rc == 0) rc = -errno;
    if (rc != 0) {
        unlink(tmp_path);
        return rc;
    }
    if (rename(tmp_path, path) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    fsync_parent_dir(path);
    return 0;
}

int aotx_dcache_save(const char *cache_dir, const aotx_dcache_key_t *key,
                     const aotx_dcache_entry_t *entries, uint32_t entry_count,
                     const aotx_dcache_reloc_t *relocs, uint32_t reloc_count,
                     const void *code_buf, size_t code_size, uint64_t quota_bytes) {
    if (!cache_dir || !*cache_dir || !key) return -EINVAL;
    int rc = aotx_dcache_ensure_dir(cache_dir);
    if (rc != 0) return rc;
    char path[PATH_MAX];
    rc = aotx_dcache_path(cache_dir, key, path, sizeof(path));
    if (rc != 0) return rc;

    int lock_fd = -1;
    rc = dcache_lock_acquire(cache_dir, &lock_fd);
    if (rc != 0) return rc;

    uint64_t limit = (quota_bytes == UINT64_MAX)
                     ? UINT64_MAX
                     : (quota_bytes ? quota_bytes : AOTX_DCACHE_DEFAULT_QUOTA_BYTES);

    rc = aotx_dcache_save_file(path, key, entries, entry_count,
                               relocs, reloc_count, code_buf, code_size);
    if (rc == -ENOSPC) {
        uint64_t target = (limit == UINT64_MAX)
                          ? (AOTX_DCACHE_DEFAULT_QUOTA_BYTES / 2u)
                          : (limit / 2u);
        (void)dcache_evict_lru_locked(cache_dir, target, NULL, NULL);
        rc = aotx_dcache_save_file(path, key, entries, entry_count,
                                   relocs, reloc_count, code_buf, code_size);
    }
    if (rc == 0 && limit != UINT64_MAX) {
        (void)dcache_evict_lru_locked(cache_dir, limit, path, NULL);
    }
    dcache_lock_release(lock_fd);
    return rc;
}

int aotx_dcache_load_file(const char *path, const aotx_dcache_key_t *expected_key,
                          aotx_dcache_loaded_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!path || !*path) return -EINVAL;
    if (strlen(path) >= sizeof(out->path)) return -ENAMETOOLONG;

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;

    struct stat st;
    int rc = 0;
    aotx_dcache_entry_t *entries = NULL;
    aotx_dcache_reloc_t *relocs = NULL;
    uint8_t *scratch = NULL;
    void *mapped = MAP_FAILED;
    size_t code_map_len = 0u;

    if (fstat(fd, &st) != 0) { rc = -errno; goto fail; }
    if (!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(aotx_dcache_header_t)) {
        rc = -EINVAL; goto fail;
    }

    aotx_dcache_header_t hdr;
    rc = pread_all(fd, &hdr, sizeof(hdr), 0u);
    if (rc != 0) goto fail;

    rc = aotx_dcache_validate_header(&hdr, expected_key, (uint64_t)st.st_size);
    if (rc != 0) goto fail;

    size_t host_ps = aotx_host_page_size();
    uint64_t map_len64 = hdr.total_size - hdr.code_off;
    if ((hdr.code_off % (uint64_t)host_ps) != 0u ||
        (map_len64 % (uint64_t)host_ps) != 0u ||
        map_len64 == 0u || map_len64 > (uint64_t)SIZE_MAX) {
        rc = -EINVAL; goto fail;
    }
    code_map_len = (size_t)map_len64;

    rc = aotx_dcache_check_host_hwcap(&hdr);
    if (rc != 0) goto fail;

    size_t entries_bytes = (size_t)hdr.entry_count * sizeof(aotx_dcache_entry_t);
    size_t relocs_bytes  = (size_t)hdr.reloc_count * sizeof(aotx_dcache_reloc_t);
    entries = malloc(entries_bytes);
    if (!entries) { rc = -ENOMEM; goto fail; }
    rc = pread_all(fd, entries, entries_bytes, hdr.entries_off);
    if (rc != 0) goto fail;

    if (hdr.reloc_count > 0u) {
        relocs = malloc(relocs_bytes);
        if (!relocs) { rc = -ENOMEM; goto fail; }
        rc = pread_all(fd, relocs, relocs_bytes, hdr.relocs_off);
        if (rc != 0) goto fail;
    }

    int sorted = 0;
    rc = validate_entries_and_relocs(entries, hdr.entry_count, relocs, hdr.reloc_count,
                                     hdr.code_size, &sorted);
    if (rc != 0) goto fail;

    /* Verify payload SHA-256 and strict zero alignment padding over
     * entries || pad1 || relocs || pad2 || code[0..code_size) || tail_pad via fd. */
    uint64_t pad1_len = hdr.relocs_off - (hdr.entries_off + (uint64_t)entries_bytes);
    uint64_t pad2_len = hdr.code_off - (hdr.relocs_off + (uint64_t)relocs_bytes);
    uint64_t tail_pad_len = map_len64 - hdr.code_size;

    aotx_sha256_ctx_t sctx;
    aotx_sha256_init(&sctx);
    aotx_sha256_update(&sctx, entries, entries_bytes);

    size_t scap = 65536u;
    scratch = malloc(scap);
    uint8_t stack_buf[4096];
    uint8_t *buf = scratch ? scratch : stack_buf;
    if (!scratch) scap = sizeof(stack_buf);

    if (pad1_len > 0u) {
        rc = hash_and_verify_zeros(fd, hdr.entries_off + (uint64_t)entries_bytes,
                                   pad1_len, buf, scap, &sctx);
        if (rc != 0) goto fail;
    }
    if (hdr.reloc_count > 0u) aotx_sha256_update(&sctx, relocs, relocs_bytes);
    if (pad2_len > 0u) {
        rc = hash_and_verify_zeros(fd, hdr.relocs_off + (uint64_t)relocs_bytes,
                                   pad2_len, buf, scap, &sctx);
        if (rc != 0) goto fail;
    }

    uint64_t rem = hdr.code_size;
    uint64_t off = hdr.code_off;
    while (rem > 0u) {
        size_t take = (rem > scap) ? scap : (size_t)rem;
        rc = pread_all(fd, buf, take, off);
        if (rc != 0) goto fail;
        aotx_sha256_update(&sctx, buf, take);
        off += take;
        rem -= take;
    }
    if (tail_pad_len > 0u) {
        rc = hash_and_verify_zeros(fd, hdr.code_off + hdr.code_size,
                                   tail_pad_len, buf, scap, &sctx);
        if (rc != 0) goto fail;
    }
    free(scratch);
    scratch = NULL;

    uint8_t calc_sha[32];
    aotx_sha256_final(&sctx, calc_sha);
    if (!digest_eq_ct(calc_sha, hdr.payload_sha256)) {
        rc = -EINVAL; goto fail;
    }

    /* SG-03 / INV-5: Map raw file code section STRICTLY PROT_READ at high VA (>= 4 GiB).
     * Never execute unpatched file-backed bytes; caller relocates into a separate RX arena. */
    mapped = w10_map_off("dcache.raw", code_map_len, PROT_READ, MAP_PRIVATE, fd, (off_t)hdr.code_off);
    if (mapped == MAP_FAILED) {
        rc = -errno;
        goto fail;
    }

    /* Best-effort LRU timestamp refresh on cache hit. */
    (void)futimens(fd, NULL);
    close(fd);

    int pn = snprintf(out->path, sizeof(out->path), "%s", path);
    if (pn < 0 || (size_t)pn >= sizeof(out->path)) {
        munmap(mapped, code_map_len);
        free(entries);
        free(relocs);
        memset(out, 0, sizeof(*out));
        return -ENAMETOOLONG;
    }

    out->header = hdr;
    out->entries = entries;
    out->relocs = relocs;
    out->code_raw = (const uint8_t *)mapped;
    out->code_rx = NULL;
    out->code_map_len = code_map_len;
    out->entries_sorted = sorted;
    out->valid = 1;
    return 0;

fail:
    if (mapped != MAP_FAILED) munmap(mapped, code_map_len);
    free(scratch);
    free(entries);
    free(relocs);
    close(fd);
    memset(out, 0, sizeof(*out));
    return rc ? rc : -EINVAL;
}

int aotx_dcache_load(const char *cache_dir, const aotx_dcache_key_t *key,
                     aotx_dcache_loaded_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!cache_dir || !*cache_dir || !key) return -EINVAL;
    char path[PATH_MAX];
    int rc = aotx_dcache_path(cache_dir, key, path, sizeof(path));
    if (rc != 0) return rc;
    return aotx_dcache_load_file(path, key, out);
}

void aotx_dcache_unload(aotx_dcache_loaded_t *loaded) {
    if (!loaded) return;
    if (loaded->code_raw && loaded->code_map_len > 0u)
        munmap((void *)(uintptr_t)loaded->code_raw, loaded->code_map_len);
    /* code_rx is owned by caller (e.g. w62_jit_dcache_mod), never unmapped here. */
    free(loaded->entries);
    free(loaded->relocs);
    memset(loaded, 0, sizeof(*loaded));
}

const aotx_dcache_entry_t *aotx_dcache_find_entry(const aotx_dcache_loaded_t *loaded,
                                                  uint64_t rva) {
    if (!loaded || !loaded->valid || !loaded->entries || loaded->header.entry_count == 0u)
        return NULL;
    uint32_t n = loaded->header.entry_count;
    if (loaded->entries_sorted) {
        uint32_t lo = 0u, hi = n;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;
            uint64_t mrva = loaded->entries[mid].rva;
            if (mrva == rva) return &loaded->entries[mid];
            if (mrva < rva) lo = mid + 1u;
            else hi = mid;
        }
        return NULL;
    }
    for (uint32_t i = 0; i < n; ++i)
        if (loaded->entries[i].rva == rva) return &loaded->entries[i];
    return NULL;
}

int aotx_dcache_invalidate_file(const char *cache_dir, const aotx_dcache_key_t *key) {
    if (!cache_dir || !*cache_dir || !key) return -EINVAL;
    char path[PATH_MAX];
    int rc = aotx_dcache_path(cache_dir, key, path, sizeof(path));
    if (rc != 0) return rc;
    int lock_fd = -1;
    rc = dcache_lock_acquire(cache_dir, &lock_fd);
    if (rc != 0) return rc;
    if (unlink(path) != 0) rc = -errno;
    dcache_lock_release(lock_fd);
    return rc;
}

int aotx_dcache_invalidate_loaded(aotx_dcache_loaded_t *loaded, bool unlink_file) {
    if (!loaded) return -EINVAL;
    char path_copy[PATH_MAX];
    path_copy[0] = '\0';
    if (unlink_file && loaded->path[0]) {
        size_t plen = strnlen(loaded->path, sizeof(loaded->path));
        if (plen >= sizeof(path_copy)) return -ENAMETOOLONG;
        memcpy(path_copy, loaded->path, plen);
        path_copy[plen] = '\0';
    }
    aotx_dcache_unload(loaded);
    if (path_copy[0]) {
        if (unlink(path_copy) != 0 && errno != ENOENT) return -errno;
    }
    return 0;
}

static bool has_dcache_ext(const char *name) {
    if (!name) return false;
    size_t nlen = strlen(name);
    size_t elen = sizeof(AOTX_DCACHE_EXT) - 1u;
    if (nlen <= elen) return false;
    return strcmp(name + nlen - elen, AOTX_DCACHE_EXT) == 0;
}

static bool is_dcache_part_file(const char *name) {
    if (!name) return false;
    static const char k_prefix[] = ".tmp.";
    static const char k_suffix[] = ".part";
    size_t plen = sizeof(k_prefix) - 1u;
    size_t slen = sizeof(k_suffix) - 1u;
    size_t nlen = strlen(name);
    if (nlen <= plen + slen) return false;
    return strncmp(name, k_prefix, plen) == 0 &&
           strcmp(name + nlen - slen, k_suffix) == 0;
}

static bool dcache_part_pid_is_dead(const char *name) {
    /* Strictly matches .tmp.<pid>.<seq>.part */
    if (!is_dcache_part_file(name)) return false;
    const char *p = name + 5;
    if (!isdigit((unsigned char)*p)) return false;
    errno = 0;
    char *end = NULL;
    unsigned long long pid_v = strtoull(p, &end, 10);
    if (errno != 0 || !end || *end != '.' || pid_v == 0ULL || pid_v > (unsigned long long)INT_MAX)
        return false;
    const char *q = end + 1;
    if (!isdigit((unsigned char)*q)) return false;
    while (isdigit((unsigned char)*q)) q++;
    if (strcmp(q, ".part") != 0) return false;

    pid_t pid = (pid_t)pid_v;
    if (pid == getpid()) return false;
    return kill(pid, 0) == -1 && errno == ESRCH;
}

static bool dcache_is_part_expired(const struct timespec *now_ts, const struct timespec *mtim) {
    if (!now_ts || !mtim || now_ts->tv_sec <= mtim->tv_sec) return false;
    uint64_t age = (uint64_t)now_ts->tv_sec - (uint64_t)mtim->tv_sec;
    return age >= (uint64_t)AOTX_DCACHE_PART_GRACE_SEC;
}

static const char *path_basename_ptr(const char *path) {
    if (!path || !*path) return NULL;
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

typedef struct dcache_lru_item {
    char     name[256];
    uint64_t size;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
} dcache_lru_item_t;

static int cmp_lru_oldest_first(const void *a, const void *b) {
    const dcache_lru_item_t *x = (const dcache_lru_item_t *)a;
    const dcache_lru_item_t *y = (const dcache_lru_item_t *)b;
    if (x->mtime_sec != y->mtime_sec) return (x->mtime_sec > y->mtime_sec) - (x->mtime_sec < y->mtime_sec);
    if (x->mtime_nsec != y->mtime_nsec) return (x->mtime_nsec > y->mtime_nsec) - (x->mtime_nsec < y->mtime_nsec);
    return strcmp(x->name, y->name);
}

int aotx_dcache_dir_stats(const char *cache_dir, uint64_t *total_bytes_out,
                          uint32_t *file_count_out) {
    if (total_bytes_out) *total_bytes_out = 0u;
    if (file_count_out) *file_count_out = 0u;
    if (!cache_dir || !*cache_dir) return -EINVAL;

    DIR *dir = opendir(cache_dir);
    if (!dir) return -errno;
    int dfd = dirfd(dir);
    if (dfd < 0) {
        int e = errno ? errno : EBADF;
        closedir(dir);
        return -e;
    }
    uint64_t total = 0u;
    uint32_t count = 0u;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".dcache.lock") == 0) continue;
        bool is_dc = has_dcache_ext(de->d_name);
        bool is_part = !is_dc && is_dcache_part_file(de->d_name);
        if (!is_dc && !is_part) continue;
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (st.st_size > 0) total = sat_add_u64(total, (uint64_t)st.st_size);
        if (is_dc) count++;
    }
    closedir(dir);
    if (total_bytes_out) *total_bytes_out = total;
    if (file_count_out) *file_count_out = count;
    return 0;
}

static int dcache_evict_lru_locked(const char *cache_dir, uint64_t max_bytes,
                                   const char *keep_path, uint32_t *evicted_out) {
    if (evicted_out) *evicted_out = 0u;
    if (!cache_dir || !*cache_dir) return -EINVAL;

    DIR *dir = opendir(cache_dir);
    if (!dir) return -errno;
    int dfd = dirfd(dir);
    if (dfd < 0) {
        int e = errno ? errno : EBADF;
        closedir(dir);
        return -e;
    }

    struct timespec now_ts;
    bool have_now = (clock_gettime(CLOCK_REALTIME, &now_ts) == 0);

    dcache_lru_item_t *items = NULL;
    size_t count = 0u, cap = 0u;
    uint64_t total = 0u;
    uint32_t evicted = 0u;
    int rc = 0;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".dcache.lock") == 0) continue;
        if (is_dcache_part_file(de->d_name)) {
            struct stat st;
            if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
                continue;
            bool stale_age = have_now && dcache_is_part_expired(&now_ts, &st.st_mtim);
            if (stale_age || dcache_part_pid_is_dead(de->d_name)) {
                if (unlinkat(dfd, de->d_name, 0) == 0) {
                    evicted++;
                    continue;
                }
                if (errno == ENOENT) continue;
            }
            if (st.st_size > 0) total = sat_add_u64(total, (uint64_t)st.st_size);
            continue;
        }
        if (!has_dcache_ext(de->d_name)) continue;
        if (strlen(de->d_name) >= sizeof(items[0].name)) continue;
        struct stat st;
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (count == cap) {
            size_t ncap = cap ? (cap * 2u) : 64u;
            dcache_lru_item_t *nitems = realloc(items, ncap * sizeof(*nitems));
            if (!nitems) { rc = -ENOMEM; break; }
            items = nitems;
            cap = ncap;
        }
        dcache_lru_item_t *it = &items[count++];
        snprintf(it->name, sizeof(it->name), "%s", de->d_name);
        it->size = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
        it->mtime_sec = (int64_t)st.st_mtim.tv_sec;
        it->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
        total = sat_add_u64(total, it->size);
    }

    if (rc == 0 && total > max_bytes && count > 0u) {
        qsort(items, count, sizeof(*items), cmp_lru_oldest_first);
        const char *keep_base = path_basename_ptr(keep_path);
        for (size_t i = 0; i < count && total > max_bytes; ++i) {
            if (keep_base && strcmp(items[i].name, keep_base) == 0) continue;
            if (unlinkat(dfd, items[i].name, 0) == 0 || errno == ENOENT) {
                total = (total >= items[i].size) ? (total - items[i].size) : 0u;
                evicted++;
            }
        }
    }

    free(items);
    closedir(dir);
    if (evicted_out) *evicted_out = evicted;
    return rc;
}

int aotx_dcache_evict_lru(const char *cache_dir, uint64_t max_bytes,
                          const char *keep_path, uint32_t *evicted_out) {
    if (evicted_out) *evicted_out = 0u;
    if (!cache_dir || !*cache_dir) return -EINVAL;
    int lock_fd = -1;
    int rc = dcache_lock_acquire(cache_dir, &lock_fd);
    if (rc != 0) return rc;
    rc = dcache_evict_lru_locked(cache_dir, max_bytes, keep_path, evicted_out);
    dcache_lock_release(lock_fd);
    return rc;
}

/* ---- W14-PERF-JIT+OS: PE32+ Volatile Metadata Parser ---- */

static uint16_t pe_read_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t pe_read_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t pe_read_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static const uint8_t *pe_rva_to_ptr(const uint8_t *buf, size_t buf_len,
                                    bool is_mapped_image,
                                    uint32_t size_of_image,
                                    uint32_t size_of_headers,
                                    const uint8_t *sec_table, uint16_t num_sections,
                                    uint32_t rva, size_t need_len) {
    if (!buf || need_len > buf_len) return NULL;
    if (is_mapped_image) {
        size_t limit = (size_of_image > 0u && (size_t)size_of_image < buf_len)
                       ? (size_t)size_of_image : buf_len;
        if ((size_t)rva >= limit || need_len > limit - (size_t)rva) return NULL;
        return buf + (size_t)rva;
    }
    size_t hdr_lim = ((size_t)size_of_headers < buf_len) ? (size_t)size_of_headers : buf_len;
    if ((size_t)rva < hdr_lim && need_len <= hdr_lim - (size_t)rva)
        return buf + (size_t)rva;

    for (uint16_t i = 0u; i < num_sections; ++i) {
        const uint8_t *sec = sec_table + (size_t)i * 40u;
        uint32_t virt_addr = pe_read_u32(sec + 12u);
        uint32_t raw_size  = pe_read_u32(sec + 16u);
        uint32_t raw_ptr   = pe_read_u32(sec + 20u);
        if (raw_size == 0u || rva < virt_addr) continue;
        uint32_t delta = rva - virt_addr;
        if (delta >= raw_size || need_len > (size_t)(raw_size - delta)) continue;
        if ((size_t)raw_ptr > buf_len || (size_t)delta > buf_len - (size_t)raw_ptr) return NULL;
        size_t off = (size_t)raw_ptr + (size_t)delta;
        if (need_len > buf_len - off) return NULL;
        return buf + off;
    }
    return NULL;
}

static int cmp_pe_u32_asc(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static int cmp_pe_range_asc(const void *a, const void *b) {
    const aotx_pe_volatile_range_t *x = (const aotx_pe_volatile_range_t *)a;
    const aotx_pe_volatile_range_t *y = (const aotx_pe_volatile_range_t *)b;
    if (x->rva != y->rva) return (x->rva > y->rva) - (x->rva < y->rva);
    return (x->size > y->size) - (x->size < y->size);
}

static int parse_pe_volatile_common(const uint8_t *buf, size_t len,
                                    bool is_mapped_image,
                                    aotx_pe_volatile_meta_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!buf || len < 64u) return -EINVAL;

    if (pe_read_u16(buf + 0u) != 0x5A4Du /* "MZ" */) return -EINVAL;
    uint32_t lfanew = pe_read_u32(buf + 0x3Cu);
    if (lfanew < 64u || (size_t)lfanew > len - 24u) return -EINVAL;

    const uint8_t *pe = buf + (size_t)lfanew;
    if (pe_read_u32(pe + 0u) != 0x00004550u /* "PE\0\0" */) return -EINVAL;

    uint16_t num_sections = pe_read_u16(pe + 6u);
    uint16_t opt_size     = pe_read_u16(pe + 20u);
    size_t opt_off = (size_t)lfanew + 24u;
    if (opt_size < 2u || opt_size > len - opt_off) return -EINVAL;
    size_t sec_off = opt_off + (size_t)opt_size;
    size_t sec_bytes = (size_t)num_sections * 40u;
    if (sec_bytes > len - sec_off) return -EINVAL;

    const uint8_t *opt = buf + opt_off;
    const uint8_t *sec_table = buf + sec_off;
    uint16_t magic = pe_read_u16(opt + 0u);
    if (magic == 0x010Bu /* PE32 */) {
        out->valid = true;
        out->is_pe32_plus = false;
        out->has_metadata = false;
        return 0;
    }
    if (magic != 0x020Bu /* PE32+ */) return -EINVAL;
    if (opt_size < 0x70u) return -EINVAL;

    uint64_t image_base      = pe_read_u64(opt + 0x18u);
    uint32_t size_of_image   = pe_read_u32(opt + 0x38u);
    uint32_t size_of_headers = pe_read_u32(opt + 0x3Cu);
    uint32_t num_dirs        = pe_read_u32(opt + 0x6Cu);

    out->valid = true;
    out->is_pe32_plus = true;
    out->image_base = image_base;
    out->size_of_image = size_of_image;

    /* IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG == 10 (offset 0x70 + 10*8 = 0xC0). */
    if (num_dirs <= 10u || opt_size < 0xC8u) return 0;
    uint32_t lc_rva  = pe_read_u32(opt + 0xC0u);
    uint32_t lc_dlen = pe_read_u32(opt + 0xC4u);
    if (lc_rva == 0u || lc_dlen == 0u) return 0;
    if (lc_dlen < 4u) return -EINVAL;

    const uint8_t *lc_hdr = pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                                          size_of_headers, sec_table, num_sections, lc_rva, 4u);
    if (!lc_hdr) return -EINVAL;
    uint32_t lc_size = pe_read_u32(lc_hdr);
    /* Valid LoadConfig64 predating VolatileMetadataPointer (offset 0x100, end 0x108). */
    if (lc_size < 0x108u) return 0;

    const uint8_t *lc = pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                                      size_of_headers, sec_table, num_sections, lc_rva, 0x108u);
    if (!lc) return -EINVAL;

    uint64_t vol_va = pe_read_u64(lc + 0x100u);
    if (vol_va == 0u) return 0;
    if (vol_va < image_base || (vol_va - image_base) > (uint64_t)UINT32_MAX) {
        memset(out, 0, sizeof(*out));
        return -EINVAL;
    }
    uint32_t vol_rva = (uint32_t)(vol_va - image_base);

    const uint8_t *vm = pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                                      size_of_headers, sec_table, num_sections, vol_rva, 0x18u);
    if (!vm) { memset(out, 0, sizeof(*out)); return -EINVAL; }

    uint32_t vm_size       = pe_read_u32(vm + 0x00u);
    uint32_t vm_ver        = pe_read_u32(vm + 0x04u);
    uint32_t acc_rva       = pe_read_u32(vm + 0x08u);
    uint32_t acc_bytes     = pe_read_u32(vm + 0x0Cu);
    uint32_t rng_rva       = pe_read_u32(vm + 0x10u);
    uint32_t rng_bytes     = pe_read_u32(vm + 0x14u);

    if (vm_size < 0x18u ||
        !pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                       size_of_headers, sec_table, num_sections, vol_rva, (size_t)vm_size)) {
        memset(out, 0, sizeof(*out));
        return -EINVAL;
    }
    if ((acc_bytes & 3u) != 0u || (rng_bytes & 7u) != 0u) {
        memset(out, 0, sizeof(*out));
        return -EINVAL;
    }
    size_t n_acc = (size_t)(acc_bytes / 4u);
    size_t n_rng = (size_t)(rng_bytes / 8u);
    if (n_acc > AOTX_PE_VOLATILE_MAX_ACCESS || n_rng > AOTX_PE_VOLATILE_MAX_RANGES) {
        memset(out, 0, sizeof(*out));
        return -EINVAL;
    }

    uint32_t *access_rvas = NULL;
    size_t access_out_cnt = 0u;
    if (n_acc > 0u) {
        if (acc_rva == 0u) { memset(out, 0, sizeof(*out)); return -EINVAL; }
        const uint8_t *acc_ptr = pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                                               size_of_headers, sec_table, num_sections,
                                               acc_rva, (size_t)acc_bytes);
        if (!acc_ptr) { memset(out, 0, sizeof(*out)); return -EINVAL; }
        access_rvas = malloc(n_acc * sizeof(*access_rvas));
        if (!access_rvas) { memset(out, 0, sizeof(*out)); return -ENOMEM; }
        for (size_t i = 0u; i < n_acc; ++i)
            access_rvas[i] = pe_read_u32(acc_ptr + i * 4u);
        qsort(access_rvas, n_acc, sizeof(*access_rvas), cmp_pe_u32_asc);
        size_t w = 0u;
        for (size_t i = 0u; i < n_acc; ++i) {
            if (w == 0u || access_rvas[i] != access_rvas[w - 1u])
                access_rvas[w++] = access_rvas[i];
        }
        access_out_cnt = w;
    }

    aotx_pe_volatile_range_t *ranges = NULL;
    size_t range_out_cnt = 0u;
    if (n_rng > 0u) {
        if (rng_rva == 0u) { free(access_rvas); memset(out, 0, sizeof(*out)); return -EINVAL; }
        const uint8_t *rng_ptr = pe_rva_to_ptr(buf, len, is_mapped_image, size_of_image,
                                               size_of_headers, sec_table, num_sections,
                                               rng_rva, (size_t)rng_bytes);
        if (!rng_ptr) { free(access_rvas); memset(out, 0, sizeof(*out)); return -EINVAL; }
        ranges = malloc(n_rng * sizeof(*ranges));
        if (!ranges) { free(access_rvas); memset(out, 0, sizeof(*out)); return -ENOMEM; }
        size_t valid_rng = 0u;
        for (size_t i = 0u; i < n_rng; ++i) {
            uint32_t rrva = pe_read_u32(rng_ptr + i * 8u);
            uint32_t rsz  = pe_read_u32(rng_ptr + i * 8u + 4u);
            if (rrva > UINT32_MAX - rsz) {
                free(ranges); free(access_rvas); memset(out, 0, sizeof(*out));
                return -EINVAL;
            }
            if (rsz == 0u) continue;
            ranges[valid_rng].rva = rrva;
            ranges[valid_rng].size = rsz;
            valid_rng++;
        }
        if (valid_rng > 0u) {
            qsort(ranges, valid_rng, sizeof(*ranges), cmp_pe_range_asc);
            size_t w = 1u;
            for (size_t i = 1u; i < valid_rng; ++i) {
                uint64_t cur_end = (uint64_t)ranges[w - 1u].rva + (uint64_t)ranges[w - 1u].size;
                uint64_t nxt_beg = (uint64_t)ranges[i].rva;
                uint64_t nxt_end = nxt_beg + (uint64_t)ranges[i].size;
                if (nxt_beg <= cur_end) {
                    if (nxt_end > cur_end)
                        ranges[w - 1u].size = (uint32_t)(nxt_end - (uint64_t)ranges[w - 1u].rva);
                } else {
                    ranges[w++] = ranges[i];
                }
            }
            range_out_cnt = w;
        } else {
            free(ranges);
            ranges = NULL;
        }
    }

    out->access_rvas = access_rvas;
    out->access_count = access_out_cnt;
    out->ranges = ranges;
    out->range_count = range_out_cnt;
    out->metadata_version = vm_ver;
    out->has_metadata = true;
    return 0;
}

int aotx_pe_volatile_parse_buf(const void *buf, size_t len, aotx_pe_volatile_meta_t *out) {
    return parse_pe_volatile_common((const uint8_t *)buf, len, false, out);
}

int aotx_pe_volatile_parse_image(const void *image_base, size_t image_size,
                                 aotx_pe_volatile_meta_t *out) {
    return parse_pe_volatile_common((const uint8_t *)image_base, image_size, true, out);
}

int aotx_pe_volatile_parse_file(const char *path, aotx_pe_volatile_meta_t *out) {
    if (!out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (!path || !*path) return -EINVAL;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) { int e = errno; close(fd); return -e; }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > AOTX_PE_VOLATILE_MAX_FILE_BYTES) {
        close(fd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    void *mapped = w10_map("pe.volatile", sz, PROT_READ, MAP_PRIVATE, fd);
    close(fd);
    if (mapped == MAP_FAILED) return -errno;
    int rc = parse_pe_volatile_common((const uint8_t *)mapped, sz, false, out);
    munmap(mapped, sz);
    return rc;
}

bool aotx_pe_volatile_overlaps(const aotx_pe_volatile_meta_t *meta, uint32_t rva, uint32_t len) {
    if (!meta || !meta->has_metadata || len == 0u) return false;
    uint64_t beg = (uint64_t)rva;
    uint64_t end = beg + (uint64_t)len;

    if (meta->access_rvas && meta->access_count > 0u) {
        size_t lo = 0u, hi = meta->access_count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2u;
            if (meta->access_rvas[mid] < rva) lo = mid + 1u;
            else hi = mid;
        }
        if (lo < meta->access_count && (uint64_t)meta->access_rvas[lo] < end)
            return true;
    }
    if (meta->ranges && meta->range_count > 0u) {
        size_t lo = 0u, hi = meta->range_count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2u;
            uint64_t rend = (uint64_t)meta->ranges[mid].rva + (uint64_t)meta->ranges[mid].size;
            if (rend <= beg) lo = mid + 1u;
            else hi = mid;
        }
        if (lo < meta->range_count && (uint64_t)meta->ranges[lo].rva < end)
            return true;
    }
    return false;
}

bool aotx_pe_volatile_is_rva(const aotx_pe_volatile_meta_t *meta, uint32_t rva) {
    return aotx_pe_volatile_overlaps(meta, rva, 1u);
}

void aotx_pe_volatile_free(aotx_pe_volatile_meta_t *meta) {
    if (!meta) return;
    free(meta->access_rvas);
    free(meta->ranges);
    memset(meta, 0, sizeof(*meta));
}
