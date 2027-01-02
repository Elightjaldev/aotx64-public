/* Step 2.1 Regression MRE: Disk Code Cache v3 native wiring (launcher JNI + unixlib).
 * Verifies:
 *  1) aotx_w72a_init_env() creates <filesDir>/dcache with mode 0700.
 *  2) aotx_w72c_set_dcache_exec() + aotx_w72c_start_session_ex() exports:
 *     - AOTX_DISK_CACHE_DIR=<filesDir>/dcache
 *     - AOTX_DCACHE_EXEC=1 iff Game Fast (enable_fast_fp=true) AND dcache_exec=true
 *     - AOTX_DCACHE_EXEC=0 when Game Fast AND dcache_exec=false
 *     - AOTX_DCACHE_EXEC=0 in Strict mode even when dcache_exec=true
 *  3) End-to-end unixlib (aotx64ec.so) Cold -> Warm dcache roundtrip + gating:
 *     - Game Fast + AOTX_DCACHE_EXEC=1 Cold: saves .aotxdc (dcache_save_ok >= 1), W^X = 0
 *     - Game Fast + AOTX_DCACHE_EXEC=1 Warm (distinct ASLR VA): loads & executes from dcache
 *       (dcache_load_hits >= 1, dcache_hits > 0, exact register result, W^X = 0)
 *     - Game Fast + AOTX_DCACHE_EXEC=0 Warm: dcache_enabled=false, dcache_load_hits=0, dcache_hits=0
 *     - Strict (AOTX_GAME_FAST=0) + AOTX_DCACHE_EXEC=1 Warm: strictly disabled
 *       (dcache_enabled=false, dcache_load_hits=0, dcache_hits=0)
 */
#define _GNU_SOURCE
#include "../../crates/runtime-core/native/w6_2_unixlib.h"
#include "../../crates/runtime-core/native/w7_2a_launcher_jni.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static int write_text(const char *path, const char *s) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0700);
    if (fd < 0) return -errno;
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    int rc = (w == (ssize_t)n) ? 0 : -EIO;
    close(fd);
    return rc;
}

static ssize_t read_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -errno;
    buf[n] = '\0';
    return n;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                char sub[1024];
                if (snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) < (int)sizeof(sub))
                    rm_tree(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static bool json_u64_field(const char *json, const char *key, uint64_t *out) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    char *ep = NULL;
    unsigned long long v = strtoull(p, &ep, 10);
    if (!ep || ep == p) return false;
    *out = (uint64_t)v;
    return true;
}

static bool json_bool_field(const char *json, const char *key, bool *out) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    if (!strncmp(p, "true", 4)) { *out = true; return true; }
    if (!strncmp(p, "false", 5)) { *out = false; return true; }
    return false;
}

static void test_launcher_jni_dcache_env(const char *root) {
    char fd[512], cd[512], nd[512], dcd[512], dump[512], p[640], stub[1024], buf[4096];
    snprintf(fd, sizeof(fd), "%s/files", root);
    snprintf(cd, sizeof(cd), "%s/cache", root);
    snprintf(nd, sizeof(nd), "%s/nat", root);
    snprintf(dcd, sizeof(dcd), "%s/dcache", fd);
    snprintf(dump, sizeof(dump), "%s/env_dump.txt", root);

    CHECK(mkdir(fd, 0700) == 0 && mkdir(cd, 0700) == 0 && mkdir(nd, 0700) == 0);
    snprintf(p, sizeof(p), "%s/games", fd);
    CHECK(mkdir(p, 0700) == 0);
    snprintf(p, sizeof(p), "%s/libwine_wineserver.so", nd);
    CHECK(write_text(p, "#!/bin/sh\nexit 0\n") == 0);

    CHECK(aotx_w72a_init_env(fd, cd, nd) == 0);

    /* 1) <filesDir>/dcache must exist with 0700 permissions. */
    struct stat st;
    CHECK(stat(dcd, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK((st.st_mode & 0777) == 0700);

    /* Stub wine binary dumps AOTX_DISK_CACHE_DIR, AOTX_DCACHE_EXEC, AOTX_GAME_FAST. */
    snprintf(p, sizeof(p), "%s/libwine_bin.so", nd);
    snprintf(stub, sizeof(stub),
        "#!/bin/sh\n"
        "{ echo \"DC_DIR=$AOTX_DISK_CACHE_DIR\"; echo \"DC_EXEC=$AOTX_DCACHE_EXEC\"; "
        "echo \"GAME_FAST=$AOTX_GAME_FAST\"; } > '%s'\nexit 0\n", dump);
    CHECK(write_text(p, stub) == 0);

    char want_dir[640];
    snprintf(want_dir, sizeof(want_dir), "DC_DIR=%s\n", dcd);

    /* 2a) Game Fast + dcache_exec=true -> AOTX_DCACHE_EXEC=1 */
    CHECK(aotx_w72c_set_dcache_exec(true) == 0);
    aotx_w72c_session_opts_t o = {
        .launch_mode = AOTX_LAUNCH_MODE_EXPLORER,
        .enable_fast_fp = true,
        .tso_mode = 1,
        .render_width = 960,
        .render_height = 540,
        .audio_buf_mult = 2,
    };
    (void)unlink(dump);
    CHECK(aotx_w72c_start_session_ex(&o) == 0);
    usleep(120000);
    aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, want_dir) != NULL);
    CHECK(strstr(buf, "GAME_FAST=1\n") != NULL);
    CHECK(strstr(buf, "DC_EXEC=1\n") != NULL);

    /* 2b) Game Fast + dcache_exec=false -> AOTX_DCACHE_EXEC=0 */
    CHECK(aotx_w72c_set_dcache_exec(false) == 0);
    (void)unlink(dump);
    CHECK(aotx_w72c_start_session_ex(&o) == 0);
    usleep(120000);
    aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, want_dir) != NULL);
    CHECK(strstr(buf, "GAME_FAST=1\n") != NULL);
    CHECK(strstr(buf, "DC_EXEC=0\n") != NULL);

    /* 2c) Strict mode + dcache_exec=true -> AOTX_DCACHE_EXEC MUST be 0! */
    CHECK(aotx_w72c_set_dcache_exec(true) == 0);
    o.enable_fast_fp = false;
    o.tso_mode = 2;
    (void)unlink(dump);
    CHECK(aotx_w72c_start_session_ex(&o) == 0);
    usleep(120000);
    aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, want_dir) != NULL);
    CHECK(strstr(buf, "GAME_FAST=0\n") != NULL);
    CHECK(strstr(buf, "DC_EXEC=0\n") != NULL);

    printf("PASS launcher_jni: dcache(0700), AOTX_DISK_CACHE_DIR, AOTX_DCACHE_EXEC gating ok\n");
}

static void run_unixlib_case(const aotx_unixlib_entry_t *uc, const char *hodll_path,
                             const char *tel_path, const char *dcache_dir,
                             const char *game_fast, const char *dcache_exec,
                             uint8_t *code_page, size_t code_sz,
                             int run_iters, char *tel_out, size_t tel_cap) {
    setenv("AOTX_GAME_FAST", game_fast, 1);
    setenv("AOTX_FAST_FP", "0", 1);
    setenv("AOTX_DISK_CACHE", "1", 1);
    setenv("AOTX_DISK_CACHE_DIR", dcache_dir, 1);
    setenv("AOTX_DCACHE_EXEC", dcache_exec, 1);
    (void)unlink(tel_path);

    struct aotx_uc_process_init_args init = {
        .flags = AOTX_W62_INIT_ALLOW_ARENA_FALLBACK,
        .hodll64_path_ptr = (uintptr_t)hodll_path,
        .telemetry_path_ptr = (uintptr_t)tel_path,
    };
    CHECK(uc[AOTX_UC_PROCESS_INIT](&init) == AOTX_NTSTATUS_SUCCESS);

    int teb_tag = 0;
    struct aotx_uc_thread_init_args ti = { .teb = (uintptr_t)&teb_tag, .jit_slots = 16u };
    CHECK(uc[AOTX_UC_THREAD_INIT](&ti) == AOTX_NTSTATUS_SUCCESS);

    struct aotx_uc_register_module_args rm = {
        .image_base = (uintptr_t)code_page,
        .image_size = code_sz,
    };
    CHECK(uc[AOTX_UC_REGISTER_MODULE](&rm) == AOTX_NTSTATUS_SUCCESS);

    uint8_t stack[256];
    memset(stack, 0, sizeof(stack));
    uint64_t stop_rip = (uint64_t)(uintptr_t)(code_page + code_sz + 0x1000u);
    for (int it = 0; it < run_iters; ++it) {
        memcpy(stack + 128, &stop_rip, 8);
        struct aotx_w62_win64_ctx wctx;
        memset(&wctx, 0, sizeof(wctx));
        wctx.ContextFlags = AOTX_W62_CTX_FULL;
        wctx.EFlags = 0x202u;
        wctx.MxCsr = 0x1f80u;
        wctx.FltMxCsr = 0x1f80u;
        wctx.Rax = 10;
        wctx.Rcx = 5;
        wctx.Rsp = (uint64_t)(uintptr_t)(stack + 128);
        wctx.Rip = (uint64_t)(uintptr_t)(code_page + 0x100u);

        struct aotx_uc_simulate_args sim = {
            .win_ctx_ptr = (uintptr_t)&wctx,
            .stop_rip = stop_rip,
            .max_steps = 128u,
        };
        CHECK(uc[AOTX_UC_SIMULATE](&sim) == AOTX_NTSTATUS_SUCCESS);
        CHECK(wctx.Rax == 15 && wctx.Rcx == 0 && wctx.Rip == stop_rip);
    }

    struct aotx_w62_telemetry t;
    memset(&t, 0, sizeof(t));
    struct aotx_uc_telemetry_args ta = {
        .out_ptr = (uintptr_t)&t,
        .write_json_path_ptr = (uintptr_t)tel_path,
        .do_maps_scan = 1u,
        .process_exit = 0u,
    };
    CHECK(uc[AOTX_UC_GET_TELEMETRY](&ta) == AOTX_NTSTATUS_SUCCESS);
    CHECK(t.maps_scan_ok == 1u && t.aotx_wx_count == 0u && t.total_wx_count == 0u);

    struct aotx_uc_thread_term_args tt = { .teb = (uintptr_t)&teb_tag };
    CHECK(uc[AOTX_UC_THREAD_TERM](&tt) == AOTX_NTSTATUS_SUCCESS);
    struct aotx_uc_process_term_args pt = { .flush_telemetry = 1u };
    CHECK(uc[AOTX_UC_PROCESS_TERM](&pt) == AOTX_NTSTATUS_SUCCESS);
    CHECK(pt.maps_scan_ok == 1u && pt.aotx_wx_count == 0u && pt.total_wx_count == 0u);

    CHECK(read_text(tel_path, tel_out, tel_cap) > 0);
}

static void test_unixlib_dcache_wiring(const char *root, const char *unixlib_path, const char *hodll_path) {
    char dcd[512], tel[512], json[8192];
    snprintf(dcd, sizeof(dcd), "%s/files/dcache", root);
    snprintf(tel, sizeof(tel), "%s/unixlib_tel.json", root);

    void *lib = dlopen(unixlib_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) { fprintf(stderr, "dlopen(%s): %s\n", unixlib_path, dlerror()); exit(1); }
    const aotx_unixlib_entry_t *uc = (const aotx_unixlib_entry_t *)dlsym(lib, "__wine_unix_call_funcs");
    CHECK(uc != NULL);

    /* Guest loop @ +0x100: add rax, 1; sub rcx, 1; jne -10; ret */
    const uint8_t code[] = { 0x48, 0x83, 0xC0, 0x01, 0x48, 0x83, 0xE9, 0x01, 0x75, 0xF6, 0xC3 };
    size_t sz = 0x4000u;
    uint8_t *base1 = (uint8_t *)mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *base2 = (uint8_t *)mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base1 != MAP_FAILED && base2 != MAP_FAILED && base1 != base2);
    memset(base1, 0x90, sz); memcpy(base1 + 0x100, code, sizeof(code));
    memset(base2, 0x90, sz); memcpy(base2 + 0x100, code, sizeof(code));

    /* 1) Cold Game Fast + AOTX_DCACHE_EXEC=1: compiles & saves .aotxdc at process exit. */
    run_unixlib_case(uc, hodll_path, tel, dcd, "1", "1", base1, sz, 6, json, sizeof(json));
    uint64_t save_ok = 0, load_hits = 0, dc_hits = 0;
    bool dc_en = false;
    CHECK(json_u64_field(json, "dcache_save_ok", &save_ok) && save_ok >= 1u);

    /* 2) Warm Game Fast + AOTX_DCACHE_EXEC=1 at distinct ASLR base2: loads & executes from dcache! */
    run_unixlib_case(uc, hodll_path, tel, dcd, "1", "1", base2, sz, 1, json, sizeof(json));
    CHECK(json_bool_field(json, "dcache_enabled", &dc_en) && dc_en);
    CHECK(json_u64_field(json, "dcache_load_hits", &load_hits) && load_hits >= 1u);
    CHECK(json_u64_field(json, "dcache_hits", &dc_hits) && dc_hits >= 1u);
    uint64_t prev_load_hits = load_hits;

    /* 3) Warm Game Fast + AOTX_DCACHE_EXEC=0: dcache disabled (0 new load hits, 0 exec hits). */
    run_unixlib_case(uc, hodll_path, tel, dcd, "1", "0", base2, sz, 1, json, sizeof(json));
    CHECK(json_bool_field(json, "dcache_enabled", &dc_en) && !dc_en);
    CHECK(json_u64_field(json, "dcache_load_hits", &load_hits) && load_hits == prev_load_hits);
    CHECK(json_u64_field(json, "dcache_hits", &dc_hits) && dc_hits == 0u);

    /* 4) Warm Strict + AOTX_DCACHE_EXEC=1: MUST stay strictly disabled! */
    run_unixlib_case(uc, hodll_path, tel, dcd, "0", "1", base2, sz, 1, json, sizeof(json));
    CHECK(json_bool_field(json, "dcache_enabled", &dc_en) && !dc_en);
    CHECK(json_u64_field(json, "dcache_load_hits", &load_hits) && load_hits == prev_load_hits);
    CHECK(json_u64_field(json, "dcache_hits", &dc_hits) && dc_hits == 0u);

    munmap(base2, sz);
    munmap(base1, sz);
    CHECK(dlclose(lib) == 0);
    printf("PASS unixlib_dcache: cold_save=%" PRIu64 " warm_aslr_exec_ok strict_forced_off wx=0\n", save_ok);
}

int main(int argc, char **argv) {
    char tmpl[] = "/tmp/aotx_dcache_wiring_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);

    test_launcher_jni_dcache_env(root);
    if (argc == 3) {
        test_unixlib_dcache_wiring(root, argv[1], argv[2]);
    }

    rm_tree(root);
    printf("PASS fix_dcache_wiring: all checks ok\n");
    return 0;
}
