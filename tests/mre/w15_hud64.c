/* W15-HUD-LUDASHI Regression MRE (HUD64):
 * Verifies 64-bit counters > INT32_MAX (including LM.log:3908 jit_hits=31162439291),
 * UINT64_MAX -> INT64_MAX saturation (no negative sign wrap), torn-read rejection,
 * CSV formatting without truncation, telemetry JSON size/content, PRO fields,
 * session reset, and concurrent TSan safety. */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        return 1; \
    } \
} while (0)

static int write_text(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, s + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return -EIO; }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -errno;
}

static int mock_present(void *win, const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t st, void *u) {
    (void)u;
    return (win && rgba && w && h && st >= w * 4u) ? 0 : -EINVAL;
}

struct reader_ctx {
    _Atomic bool stop;
    _Atomic int ok;
    _Atomic int fail;
};

static void *snapshot64_reader(void *arg) {
    struct reader_ctx *ctx = (struct reader_ctx *)arg;
    float f[AOTX_MET_F_LEN_64];
    int32_t iv[AOTX_MET_I_LEN_64];
    int64_t lv[AOTX_MET_L_LEN];
    char csv[1024];
    while (!atomic_load_explicit(&ctx->stop, memory_order_acquire)) {
        memset(f, 0, sizeof(f));
        memset(iv, 0, sizeof(iv));
        memset(lv, 0, sizeof(lv));
        if (aotx_w72b_get_metrics_snapshot64(f, AOTX_MET_F_LEN_64, iv, AOTX_MET_I_LEN_64, lv, AOTX_MET_L_LEN) != 0) {
            atomic_fetch_add_explicit(&ctx->fail, 1, memory_order_relaxed);
            continue;
        }
        bool nonneg = true;
        for (size_t i = 0; i < AOTX_MET_L_LEN; ++i) {
            if (lv[i] < 0) nonneg = false;
        }
        int cn = aotx_w72b_format_metrics_csv_row64(csv, sizeof(csv), 123456LL, f, AOTX_MET_F_LEN_64,
                                                    iv, AOTX_MET_I_LEN_64, lv, AOTX_MET_L_LEN, 6.5f, 40.0f);
        if (nonneg && cn > 0) atomic_fetch_add_explicit(&ctx->ok, 1, memory_order_relaxed);
        else atomic_fetch_add_explicit(&ctx->fail, 1, memory_order_relaxed);
    }
    return NULL;
}

int main(void) {
    char tmpl[] = "/tmp/aotx_w15_hud64_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp");

    char fd[512], cd[512], nd[512], exe[640], p[640], stub[1536], telem[4096], csv[1024];
    snprintf(fd, sizeof(fd), "%s/files", root);
    snprintf(cd, sizeof(cd), "%s/cache", root);
    snprintf(nd, sizeof(nd), "%s/nat", root);
    CHECK(mkdir(fd, 0700) == 0 && mkdir(cd, 0700) == 0 && mkdir(nd, 0700) == 0, "mkdir base");
    snprintf(p, sizeof(p), "%s/games", fd);
    CHECK(mkdir(p, 0700) == 0, "mkdir games");
    snprintf(exe, sizeof(exe), "%s/games/hud64.exe", fd);
    CHECK(write_text(exe, "MZ") == 0, "write exe");
    snprintf(p, sizeof(p), "%s/libwine_wineserver.so", nd);
    CHECK(write_text(p, "#!/bin/sh\nexit 0\n") == 0 && chmod(p, 0700) == 0, "write wineserver stub");
    snprintf(p, sizeof(p), "%s/libwine_bin.so", nd);
    snprintf(stub, sizeof(stub),
        "#!/bin/sh\n"
        "cat > \"$AOTX_W62_TELEMETRY_PATH\" <<'EOF'\n"
        "{\"aot_hits\":2500000000,\"stage1_steps\":10000000000,"
        "\"jit_hits\":31162439291,\"jit_blocks_compiled\":2600000000,"
        "\"dcache_hits\":4200000000,\"dcache_load_hits\":2200000000,"
        "\"ec_exit_calls\":3000000000,\"btcpu_simulate_calls\":5000000000,"
        "\"maps_scan_ok\":true,\"aotx_wx_count\":0,\"total_wx_count\":0}\n"
        "EOF\n"
        "exit 0\n");
    CHECK(write_text(p, stub) == 0 && chmod(p, 0700) == 0, "write wine stub");
    CHECK(aotx_w72a_init_env(fd, cd, nd) == 0, "init_env");

    /* Invalid parameter checks. */
    float mf[AOTX_MET_F_LEN_64] = {0};
    int32_t mi[AOTX_MET_I_LEN_64] = {0};
    int64_t ml[AOTX_MET_L_LEN] = {0};
    CHECK(aotx_w72b_get_metrics_snapshot64(NULL, 16, mi, 90, ml, 13) == -EINVAL, "null floats");
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, 7, mi, 90, ml, 13) == -EINVAL, "short floats");
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, 16, mi, 71, ml, 13) == -EINVAL, "short ints");
    CHECK(aotx_w72b_format_metrics_csv_row64(NULL, 128, 0, mf, 16, mi, 90, ml, 13, 0, 0) == -EINVAL, "null csv");
    CHECK(aotx_w72b_format_metrics_csv_row64(csv, 16, 0, mf, 16, mi, 90, ml, 13, 0, 0) == -EINVAL, "short csv");

    /* Case 1: values > INT32_MAX including LM.log:3908 jit_hits=31162439291. */
    aotx_w72c_session_opts_t o = {
        .launch_mode = AOTX_LAUNCH_MODE_GAME,
        .exe_path = exe,
        .enable_fast_fp = true,
    };
    CHECK(aotx_w72c_start_session_ex(&o) == 0, "start_session_ex game fast");
    usleep(200000);
    aotx_w72a_stop_session();

    struct reader_ctx rc;
    atomic_init(&rc.stop, false);
    atomic_init(&rc.ok, 0);
    atomic_init(&rc.fail, 0);
    pthread_t rt;
    CHECK(pthread_create(&rt, NULL, snapshot64_reader, &rc) == 0, "spawn reader");

    CHECK(aotx_w72b_get_metrics_snapshot64(mf, AOTX_MET_F_LEN_64, mi, AOTX_MET_I_LEN_64, ml, AOTX_MET_L_LEN) == 0, "snapshot64");
    CHECK(ml[AOTX_MET_L_AOT_HITS] == 2500000000LL, "aot_hits exact 64-bit");
    CHECK(ml[AOTX_MET_L_STAGE1_STEPS] == 10000000000LL, "stage1_steps exact 64-bit");
    CHECK(ml[AOTX_MET_L_JIT_HITS] == 31162439291LL, "jit_hits exact 64-bit");
    CHECK(ml[AOTX_MET_L_JIT_BLOCKS] == 2600000000LL, "jit_blocks exact 64-bit");
    CHECK(ml[AOTX_MET_L_DCACHE_HITS] == 4200000000LL, "dcache_hits exact 64-bit");
    CHECK(ml[AOTX_MET_L_DCACHE_LOAD_HITS] == 2200000000LL, "dcache_load_hits exact 64-bit");
    CHECK(ml[AOTX_MET_L_EC_EXITS] == 3000000000LL, "ec_exit_calls exact 64-bit");
    CHECK(ml[AOTX_MET_L_BTCPU_SIM_CALLS] == 5000000000LL, "btcpu_sim_calls exact 64-bit");
    CHECK(ml[AOTX_MET_L_AAUDIO_XRUNS] == 0LL, "aaudio_xruns nonneg");
    CHECK(ml[AOTX_MET_L_AHB_STAGED] == 0LL && ml[AOTX_MET_L_AHB_FRAMES] == 0LL, "ahb counters init 0");
    CHECK(mi[86] == AOTX_MET_ENGINE_AOTX64, "engine kind aotx64");
    CHECK(mi[87] == AOTX_MET_BACKEND_DXVK, "render backend dxvk");
    CHECK(mi[88] == 0, "ahb_active 0");
    CHECK(mi[89] == 1, "jit_fast 1");
    CHECK(mf[14] == -1.0f, "cpu_frame_ms unavailable before presenter frame");
    CHECK(mf[15] == -1.0f, "gpu_frame_ms honestly unavailable");

    /* Partial lcap copy works cleanly. */
    int64_t partial_l[5] = {-1, -1, -1, -1, -1};
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, 8, mi, 72, partial_l, 5) == 0, "partial snapshot64");
    CHECK(partial_l[AOTX_MET_L_AOT_HITS] == 2500000000LL &&
          partial_l[AOTX_MET_L_STAGE1_STEPS] == 10000000000LL &&
          partial_l[AOTX_MET_L_JIT_HITS] == 31162439291LL, "partial long[] populated");

    /* Legacy 32-bit API stays backwards-compatible (clamped to INT32_MAX, never negative). */
    int32_t leg_i[86] = {0};
    float leg_f[14] = {0};
    CHECK(aotx_w72b_get_metrics_snapshot(leg_f, 14, leg_i, 86) == 0, "legacy snapshot");
    CHECK(leg_i[76] == INT32_MAX && leg_i[77] == INT32_MAX &&
          leg_i[84] == INT32_MAX && leg_i[85] == INT32_MAX, "legacy clamps safely to INT32_MAX");

    /* CSV formatting check: full 64-bit decimal, zero saturation, zero negative wrap. */
    int cn = aotx_w72b_format_metrics_csv_row64(csv, sizeof(csv), 1700000000123LL,
                                                mf, AOTX_MET_F_LEN_64, mi, AOTX_MET_I_LEN_64,
                                                ml, AOTX_MET_L_LEN, 6.50f, 40.2f);
    CHECK(cn > 0, "csv format ok");
    CHECK(strstr(csv, "1700000000123,") == csv, "csv ts_ms");
    CHECK(strstr(csv, ",2500000000,") != NULL, "csv aot_hits");
    CHECK(strstr(csv, ",10000000000,") != NULL, "csv stage1_steps");
    CHECK(strstr(csv, ",31162439291,") != NULL, "csv jit_hits");
    CHECK(strstr(csv, ",2600000000,") != NULL, "csv jit_blocks");
    CHECK(strstr(csv, ",4200000000,") != NULL, "csv dcache_hits");
    CHECK(strstr(csv, ",2200000000,") != NULL, "csv dcache_load_hits");
    CHECK(strstr(csv, ",3000000000,") != NULL, "csv ec_exit_calls");
    CHECK(strstr(csv, ",5000000000,") != NULL, "csv btcpu_sim_calls");
    CHECK(strstr(csv, "2147483647") == NULL, "csv has zero INT32_MAX saturation");

    /* Telemetry JSON check (fits in 4096B legacy buffer too). */
    int tn = aotx_w72a_get_telemetry_json(telem, sizeof(telem));
    CHECK(tn > 0 && tn < (int)sizeof(telem), "telemetry fits 4096B");
    CHECK(strstr(telem, "\"aot_hits\":2500000000") != NULL, "json aot_hits");
    CHECK(strstr(telem, "\"stage1_steps\":10000000000") != NULL, "json stage1_steps");
    CHECK(strstr(telem, "\"jit_hits\":31162439291") != NULL, "json jit_hits");
    CHECK(strstr(telem, "\"jit_blocks_compiled\":2600000000") != NULL, "json jit_blocks");
    CHECK(strstr(telem, "\"dcache_hits\":4200000000") != NULL, "json dcache_hits");
    CHECK(strstr(telem, "\"dcache_load_hits\":2200000000") != NULL, "json dcache_load_hits");
    CHECK(strstr(telem, "\"ec_exit_calls\":3000000000") != NULL, "json ec_exit_calls");
    CHECK(strstr(telem, "\"render_backend\":1") != NULL && strstr(telem, "\"jit_fast\":true") != NULL, "json pro fields");

    /* Case 2: Torn/truncated telemetry read must NOT clobber valid > INT32_MAX counters. */
    char tpath[640];
    snprintf(tpath, sizeof(tpath), "%s/tmp/aotx64ec_telemetry.json", cd);
    CHECK(access(tpath, F_OK) == 0, "telemetry file exists");
    CHECK(write_text(tpath, "{\"aot_hits\":2500000000,\"jit_hits\":100") == 0, "write torn json");
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, AOTX_MET_F_LEN_64, mi, AOTX_MET_I_LEN_64, ml, AOTX_MET_L_LEN) == 0, "snapshot after torn");
    CHECK(ml[AOTX_MET_L_JIT_HITS] == 31162439291LL &&
          ml[AOTX_MET_L_DCACHE_HITS] == 4200000000LL &&
          ml[AOTX_MET_L_EC_EXITS] == 3000000000LL, "torn read rejected cleanly");

    atomic_store_explicit(&rc.stop, true, memory_order_release);
    pthread_join(rt, NULL);
    CHECK(atomic_load(&rc.ok) > 0 && atomic_load(&rc.fail) == 0, "tsan reader ok");

    /* Case 3: UINT64_MAX saturates cleanly to INT64_MAX (never wraps negative). */
    snprintf(p, sizeof(p), "%s/libwine_bin.so", nd);
    snprintf(stub, sizeof(stub),
        "#!/bin/sh\n"
        "cat > \"$AOTX_W62_TELEMETRY_PATH\" <<'EOF'\n"
        "{\"aot_hits\":18446744073709551615,\"stage1_steps\":9223372036854775808,"
        "\"jit_hits\":18446744073709551615,\"jit_blocks_compiled\":9223372036854775807,"
        "\"dcache_hits\":18446744073709551615,\"ec_exit_calls\":18446744073709551615,"
        "\"btcpu_simulate_calls\":9223372036854775807,\"maps_scan_ok\":true,"
        "\"aotx_wx_count\":0,\"total_wx_count\":0}\n"
        "EOF\n"
        "exit 0\n");
    CHECK(write_text(p, stub) == 0 && chmod(p, 0700) == 0, "write max wine stub");
    o.enable_fast_fp = false;
    CHECK(aotx_w72c_start_session_ex(&o) == 0, "start_session_ex strict max");
    usleep(200000);
    aotx_w72a_stop_session();
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, AOTX_MET_F_LEN_64, mi, AOTX_MET_I_LEN_64, ml, AOTX_MET_L_LEN) == 0, "snapshot64 max");
    CHECK(ml[AOTX_MET_L_AOT_HITS] == INT64_MAX &&
          ml[AOTX_MET_L_STAGE1_STEPS] == INT64_MAX &&
          ml[AOTX_MET_L_JIT_HITS] == INT64_MAX &&
          ml[AOTX_MET_L_JIT_BLOCKS] == INT64_MAX &&
          ml[AOTX_MET_L_DCACHE_HITS] == INT64_MAX &&
          ml[AOTX_MET_L_EC_EXITS] == INT64_MAX &&
          mi[89] == 0, "UINT64_MAX -> INT64_MAX, jit_fast=0");
    float nan_f[AOTX_MET_F_LEN_64] = {0};
    nan_f[0] = 0.0f / 0.0f;
    CHECK(aotx_w72b_format_metrics_csv_row64(csv, sizeof(csv), 1LL, nan_f, AOTX_MET_F_LEN_64,
                                             mi, AOTX_MET_I_LEN_64, ml, AOTX_MET_L_LEN, 0.0f / 0.0f, 0.0f / 0.0f) > 0, "csv max+nan");
    CHECK(strstr(csv, ",9223372036854775807,") != NULL && strstr(csv, ",-9223372036854775808,") == NULL, "csv INT64_MAX no wrap");

    /* Case 4: New session resets counters cleanly & sets explorer backend=VK. */
    snprintf(p, sizeof(p), "%s/libwine_bin.so", nd);
    CHECK(write_text(p, "#!/bin/sh\nexit 0\n") == 0 && chmod(p, 0700) == 0, "write empty wine stub");
    aotx_w72a_set_test_present_cb(mock_present, NULL);
    aotx_w72c_session_opts_t oe = { .launch_mode = AOTX_LAUNCH_MODE_EXPLORER };
    CHECK(aotx_w72c_start_session_ex(&oe) == 0, "start explorer");
    usleep(120000);
    aotx_w72a_stop_session();
    CHECK(aotx_w72b_get_metrics_snapshot64(mf, AOTX_MET_F_LEN_64, mi, AOTX_MET_I_LEN_64, ml, AOTX_MET_L_LEN) == 0, "snapshot64 reset");
    CHECK(ml[AOTX_MET_L_JIT_HITS] == 0LL && ml[AOTX_MET_L_DCACHE_HITS] == 0LL &&
          ml[AOTX_MET_L_EC_EXITS] == 0LL && mi[87] == AOTX_MET_BACKEND_VK, "session reset + backend VK");
    aotx_w72a_set_test_present_cb(NULL, NULL);

    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    (void)system(cmd);

    printf("{\"w15_hud64\":\"PASS\",\"jit_hits_64\":31162439291,\"aot_hits_64\":2500000000,"
           "\"stage1_steps_64\":10000000000,\"dcache_hits_64\":4200000000,\"ec_exit_calls_64\":3000000000,"
           "\"uint64_max_sat\":\"INT64_MAX\",\"torn_read_ok\":true,\"csv_64_ok\":true,\"telem_bytes\":%d,"
           "\"tsan_reader_ok\":%d}\n", tn, atomic_load(&rc.ok));
    return 0;
}
