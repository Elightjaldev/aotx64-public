#define _GNU_SOURCE
#include "w7_1_platform.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

int aotx_adpf_init(aotx_adpf_t *adpf, int64_t target_duration_ns, const int32_t *tids, size_t tid_count) {
    if (!adpf) return -EINVAL;
    memset(adpf, 0, sizeof(*adpf));
    adpf->target_ns = target_duration_ns > 0 ? target_duration_ns : 16666667LL;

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
    const int32_t *use_tids = (tids && tid_count > 0u) ? tids : &self_tid;
    size_t use_cnt = (tids && tid_count > 0u) ? tid_count : 1u;

    adpf->session = adpf->fn_create_session(adpf->manager, use_tids, use_cnt, adpf->target_ns);
    if (!adpf->session) {
        snprintf(adpf->diag, sizeof(adpf->diag), "APerformanceHint_createSession returned NULL (headless/binder)");
        adpf->manager = NULL; dlclose(adpf->lib_handle); adpf->lib_handle = NULL;
        return 0;
    }
    adpf->session_active = true;
    snprintf(adpf->diag, sizeof(adpf->diag), "session_active(target_ns=%" PRId64 ",tids=%zu,api35=%s)",
             adpf->target_ns, use_cnt, (adpf->fn_set_threads && adpf->fn_report_actual2) ? "yes" : "no");
    return 0;
}

int aotx_adpf_update_target(aotx_adpf_t *adpf, int64_t target_duration_ns) {
    if (!adpf || target_duration_ns <= 0) return -EINVAL;
    adpf->target_ns = target_duration_ns;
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
