/* W7-2c Host ASan + UBSan + LSan + TSan Verification Suite. */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"
#include "w7_2b_audio.h"
#include "w7_2b_driver.h"
#include "w7_2b_upscaler.h"
#include "w7_2b_input.h"
#include "w7_2b_metrics.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, m); return 1; } } while (0)
extern int aotx_host_bridge_connect(void); extern void aotx_host_bridge_disconnect(void);

static int write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600); if (fd < 0) return -errno;
    for (size_t off = 0; off < len;) { ssize_t n = write(fd, (const uint8_t *)data + off, len - off); if (n < 0 && errno == EINTR) continue; if (n <= 0) { close(fd); return -EIO; } off += (size_t)n; }
    return close(fd) == 0 ? 0 : -errno;
}
static int read_text(const char *p, char *b, size_t cap) { int fd = open(p, O_RDONLY | O_CLOEXEC); if (fd < 0) return -errno; ssize_t n = read(fd, b, cap - 1u); close(fd); if (n < 0) return -errno; b[n] = '\0'; return (int)n; }
static int fd_count(void) { DIR *d = opendir("/proc/self/fd"); int n = 0; if (!d) return -1; while (readdir(d)) ++n; closedir(d); return n; }
static int write_hwcap(const char *p, const char *key, const char *pe, const char *aot, uint64_t hw) {
    char b[1024]; int n = snprintf(b, sizeof(b), "AOTX_HWCAP_META_V1\ncache_key_version=AOTX_CACHE_KEY_V1\ncache_key_sha256=%s\n"
        "pe_sha256=%s\naot_sha256=%s\ncompiler_version=0.1.0\ntso_mode=off\nfast_fp=0\npgo_sha256=none\npdata_stack_opt=0\n"
        "required_hwcap=0x%016" PRIx64 "\nrequired_hwcap2=0x0000000000000000\ntarget_page_size=16384\n", key, pe, aot, hw);
    return (n > 0 && (size_t)n < sizeof(b)) ? write_file(p, b, (size_t)n) : -EINVAL;
}

static int test_aspect_and_env(void) {
    struct { uint32_t sw, sh, dw, dh; aotx_aspect_mode_t m; int32_t ex, ey; uint32_t ew, eh; } tc[] = {
        {1280,720,2400,1080,AOTX_ASPECT_FIT,240,0,1920,1080}, {1280,720,2400,1080,AOTX_ASPECT_FILL,0,0,2400,1080},
        {1280,720,2400,1080,AOTX_ASPECT_16_9,240,0,1920,1080}, {1280,720,2400,1080,AOTX_ASPECT_16_10,336,0,1728,1080},
        {1280,720,2400,1080,AOTX_ASPECT_4_3,480,0,1440,1080}, {1280,720,2400,1080,AOTX_ASPECT_NATIVE,560,180,1280,720},
        {2560,1440,1920,1080,AOTX_ASPECT_NATIVE,0,0,1920,1080}, {1280,720,1080,2400,AOTX_ASPECT_FIT,0,896,1080,608},
    };
    for (size_t i = 0; i < sizeof(tc)/sizeof(tc[0]); ++i) {
        int32_t vx = -1, vy = -1; uint32_t vw = 0, vh = 0;
        aotx_w72b_upscaler_compute_viewport(tc[i].sw, tc[i].sh, tc[i].dw, tc[i].dh, tc[i].m, &vx, &vy, &vw, &vh);
        CHECK(vx == tc[i].ex && vy == tc[i].ey && vw == tc[i].ew && vh == tc[i].eh && vw >= 1u && vh >= 1u && (uint32_t)vx + vw <= tc[i].dw && (uint32_t)vy + vh <= tc[i].dh, "aspect viewport");
    }
    aotx_w72b_upscaler_t *u = aotx_w72b_upscaler_create(); CHECK(u != NULL, "upscaler create");
    for (int m = 0; m < AOTX_ASPECT_MODE_COUNT; ++m) {
        aotx_upscaler_stats_t s; CHECK(!aotx_w72b_upscaler_set_aspect(u, (aotx_aspect_mode_t)m), "set_aspect");
        aotx_w72b_upscaler_get_stats(u, &s); CHECK(s.active_aspect == (uint32_t)m && !s.swapchain_recreates, "aspect 0 recreates");
    }
    CHECK(aotx_w72b_upscaler_set_aspect(u, AOTX_ASPECT_MODE_COUNT) == -EINVAL, "bad aspect");
    aotx_w72b_upscaler_destroy(u);

    char k[65], v[256];
    static const char *deny[] = {
        "LD_PRELOAD=/evil.so","LD_LIBRARY_PATH=/x","LD_AUDIT=/x","DYLD_INSERT_LIBRARIES=/x","WINEPREFIX=/tmp","WINESERVER=/bin/sh",
        "WINELOADER=/bin/sh","WINEDLLPATH=/x","WINEDLLOVERRIDES=x","HODLL64=x","AOTX_HODLL64=/x","AOTX_SURFACE_SOCK=x","PATH=/x",
        "HOME=/x","TMPDIR=/x","TEMP=/x","TMP=/x","XDG_RUNTIME_DIR=/x","SHELL=/bin/sh","IFS=:","ENV=x","BASH_ENV=x","GCONV_PATH=x",
        "HOSTALIASES=x","LOCALDOMAIN=x","RES_OPTIONS=x","MALLOC_CHECK_=1","VK_ICD_FILENAMES=x","VK_DRIVER_FILES=x","VK_LAYER_PATH=x","ANDROID_ROOT=/x","VK_RANDOM=x","vk_instance_layers=x","WINEDEBUG=x","WineServer=x"
    };
    for (size_t i = 0; i < sizeof(deny)/sizeof(deny[0]); ++i) CHECK(aotx_w72c_validate_env_line(deny[i], k, sizeof(k), v, sizeof(v)) == -EACCES, deny[i]);
    CHECK(aotx_w72c_validate_env_line("", k, sizeof(k), v, sizeof(v)) == -EINVAL && aotx_w72c_validate_env_line("NOEQ", k, sizeof(k), v, sizeof(v)) == -EINVAL &&
          aotx_w72c_validate_env_line("1BAD=x", k, sizeof(k), v, sizeof(v)) == -EINVAL && aotx_w72c_validate_env_line("OK=bad\x01val", k, sizeof(k), v, sizeof(v)) == -EINVAL, "bad env");
    const char *profiles[] = { "W13_DLL=d3dx9_43=n,b;msvcp140=b", "W13_GPU=4096", "W13_GPU=8192" };
    const char *malformed[] = { "W13_DLL=ntdll=n,b", "W13_DLL=msvcp140=b;msvcp140=b", "W13_DLL=xaudio2_7=b;",
                                "W13_DLL=xaudio2_7=b,", "W13_GPU=0", "W13_GPU=4096; dxvk.numCompilerThreads=12" };
    for (size_t i = 0; i < sizeof(profiles)/sizeof(*profiles); ++i)
        CHECK(!aotx_w72c_validate_env_line(profiles[i], k, sizeof(k), v, sizeof(v)), profiles[i]);
    for (size_t i = 0; i < sizeof(malformed)/sizeof(*malformed); ++i)
        CHECK(aotx_w72c_validate_env_line(malformed[i], k, sizeof(k), v, sizeof(v)) == -EINVAL, malformed[i]);
    CHECK(!aotx_w72c_validate_env_line("DXVK_ASYNC=1", k, sizeof(k), v, sizeof(v)) && !strcmp(k,"DXVK_ASYNC") && !strcmp(v,"1"), "DXVK_ASYNC");
    CHECK(!aotx_w72c_validate_env_line("GAME_OPT=a=b=c\r", k, sizeof(k), v, sizeof(v)) && !strcmp(k,"GAME_OPT") && !strcmp(v,"a=b=c"), "val=");
    return 0;
}

static int g_mock_perf, g_mock_buf;
typedef int32_t (*aa_dcb_t)(void *, void *, void *, int32_t);
typedef void (*aa_ecb_t)(void *, void *, int32_t);
static int32_t m_create(void **b) { *b = (void *)1; return 0; } static void m_set_noop(void *b, int32_t v) { (void)b; (void)v; }
static void m_set_perf(void *b, int32_t v) { (void)b; g_mock_perf = v; } static void m_set_dcb(void *b, aa_dcb_t f, void *u) { (void)b; (void)f; (void)u; }
static void m_set_ecb(void *b, aa_ecb_t f, void *u) { (void)b; (void)f; (void)u; } static int32_t m_open(void *b, void **s) { (void)b; *s = (void *)2; return 0; }
static int32_t m_ok1(void *p) { (void)p; return 0; } static int32_t m_gperf(void *s) { (void)s; return g_mock_perf; }
static int32_t m_grate(void *s) { (void)s; return 48000; } static int32_t m_gburst(void *s) { (void)s; return 192; }
static int32_t m_setbuf(void *s, int32_t n) { (void)s; g_mock_buf = n; return n; }

static int test_audio_options(void) {
    aotx_w72b_audio_t a; CHECK(!aotx_w72b_audio_init(&a), "audio_init");
    void *syms[17] = { (void *)(uintptr_t)m_create, (void *)(uintptr_t)m_set_noop, (void *)(uintptr_t)m_set_noop, (void *)(uintptr_t)m_set_noop,
        (void *)(uintptr_t)m_set_perf, (void *)(uintptr_t)m_set_noop, (void *)(uintptr_t)m_set_dcb, (void *)(uintptr_t)m_set_ecb, (void *)(uintptr_t)m_open,
        (void *)(uintptr_t)m_ok1, (void *)(uintptr_t)m_ok1, (void *)(uintptr_t)m_ok1, (void *)(uintptr_t)m_ok1, (void *)(uintptr_t)m_ok1,
        (void *)(uintptr_t)m_gperf, (void *)(uintptr_t)m_grate, (void *)(uintptr_t)m_gburst };
    memcpy(a.aa_syms, syms, sizeof(syms)); a.fn_set_buf_size = (void *)(uintptr_t)m_setbuf; atomic_store(&a.lib_loaded, true);
    aotx_audio_status_t st;
    static aotx_pcm_shm_t pcm;
    a.pcm = &pcm;
    CHECK(!aotx_w72b_audio_start(&a, 48000, 2, AOTX_AUDIO_FMT_F32, false), "arm PCM");
    CHECK(!aotx_w72b_audio_pause(&a) && !aotx_w72b_audio_set_options(&a, true, 2) &&
          !aotx_w72b_audio_resume(&a), "idle resume");
    usleep(100000);
    aotx_w72b_audio_get_status(&a, &st);
    CHECK(!st.stream_active && !st.callbacks && !st.underrun_count && !g_mock_buf, "idle PCM opened AAudio");
    pcm.samples[0][0] = 0.5f;
    atomic_store(&pcm.write_idx, 1);
    for (int i = 0; i < 100 && !atomic_load(&a.stream_active); ++i) usleep(10000);
    CHECK(atomic_load(&a.stream_active) && g_mock_buf == 384, "first PCM did not start AAudio");
    aotx_w72b_audio_stop(&a); a.pcm = NULL;
    CHECK(!aotx_w72b_audio_set_options(&a, false, 1) && !aotx_w72b_audio_start(&a, 48000, 2, AOTX_AUDIO_FMT_F32, false), "ll 1x");
    aotx_w72b_audio_get_status(&a, &st); CHECK(!st.safe_mode && st.buffer_mult == 1 && st.low_latency_active && g_mock_perf == 12 && g_mock_buf == 192, "1x");
    CHECK(!aotx_w72b_audio_set_options(&a, true, 2), "safe 2x"); aotx_w72b_audio_get_status(&a, &st);
    CHECK(st.safe_mode && st.buffer_mult == 2 && !st.low_latency_active && g_mock_perf == 10 && g_mock_buf == 384, "2x");
    CHECK(!aotx_w72b_audio_set_options(&a, true, 9), "4x"); aotx_w72b_audio_get_status(&a, &st); CHECK(st.buffer_mult == 4 && g_mock_buf == 768, "4x chk");
    aotx_w72b_audio_destroy(&a); return 0;
}

static int mock_pres_cb(void *w, const uint8_t *rgba, uint32_t rw, uint32_t rh, uint32_t st, void *u) { (void)u; return (w && rgba && rw && rh && st >= rw * 4u) ? 0 : -EINVAL; }
struct rctx { _Atomic bool stop; _Atomic int ok; };
static void *met_reader(void *arg) {
    struct rctx *r = arg; float f[14]; int32_t iv[84];
    while (!atomic_load_explicit(&r->stop, memory_order_acquire))
        if (!aotx_w72b_get_metrics_snapshot(f, 14, iv, 84) && !aotx_w72b_get_metrics_snapshot(f, 8, iv, 72)) atomic_fetch_add_explicit(&r->ok, 1, memory_order_relaxed);
    return NULL;
}

static int test_sessions_and_bridge(const char *root, char *telem, size_t tcap) {
    char fd[512], cd[512], nd[512], extg[512], subg[512], dump[512], p[640], lp[640], buf[4096];
    snprintf(fd, sizeof(fd), "%s/files", root); snprintf(cd, sizeof(cd), "%s/cache", root); snprintf(nd, sizeof(nd), "%s/nat", root);
    snprintf(extg, sizeof(extg), "%s/Android/data/dev.aotx64.launcher/files/games", root);
    CHECK(!mkdir(fd,0700) && !mkdir(cd,0700) && !mkdir(nd,0700), "dirs");
    snprintf(p, sizeof(p), "%s/games", fd); CHECK(!mkdir(p,0700), "games"); snprintf(subg, sizeof(subg), "%s/games/rpg", fd); CHECK(!mkdir(subg,0700), "subg");
    snprintf(p, sizeof(p), "%s/drivers", fd); CHECK(!mkdir(p,0700), "drivers"); snprintf(p, sizeof(p), "mkdir -p '%s/nested'", extg); CHECK(system(p) == 0, "extg");
    snprintf(p, sizeof(p), "%s/libwine_wineserver.so", nd); CHECK(!write_file(p, "#!/bin/sh\nexit 0\n", 17) && !chmod(p,0700) && !aotx_w72a_init_env(fd, cd, nd), "init_env");
    {
        const char *u = getenv("USER"); if (!u || !*u) u = "wine";
        static const char *const udirs[] = { "AppData/Local", "AppData/LocalLow", "AppData/Roaming", "Documents" };
        for (size_t i = 0; i < sizeof(udirs) / sizeof(udirs[0]); ++i) {
            snprintf(p, sizeof(p), "%s/prefix/drive_c/users/%s/%s", fd, u, udirs[i]);
            struct stat ust; CHECK(stat(p, &ust) == 0 && S_ISDIR(ust.st_mode) && access(p, R_OK | W_OK | X_OK) == 0, udirs[i]);
            snprintf(p, sizeof(p), "%s/prefix/drive_c/users/xuser/%s", fd, udirs[i]);
            CHECK(stat(p, &ust) == 0 && S_ISDIR(ust.st_mode) && access(p, R_OK | W_OK | X_OK) == 0, "xuser dir");
        }
        snprintf(p, sizeof(p), "%s/prefix/user.reg", fd);
        CHECK(read_text(p, buf, sizeof(buf)) > 0 &&
              strstr(buf, "[Software\\\\Wine]") && strstr(buf, "\"Version\"=\"win10\"") &&
              strstr(buf, "Explorer\\\\Shell Folders]") && strstr(buf, "AppData\\\\LocalLow") &&
              strstr(buf, "Explorer\\\\User Shell Folders]"), "user.reg seeded");
        size_t len1 = strlen(buf);
        CHECK(!aotx_w72a_init_env(fd, cd, nd) && read_text(p, buf, sizeof(buf)) == (ssize_t)len1, "init_env user.reg idempotent");
    }
    snprintf(p, sizeof(p), "%s/drivers/.import-1.tmp", fd); snprintf(lp, sizeof(lp), "%s/drivers", fd);
    CHECK(!write_file(p, "ELF1", 4) && aotx_finish_import_ext(lp, ".import-1.tmp", "bad.txt", 4, ".so") < 0 && !write_file(p, "ELF1", 4) && !aotx_finish_import_ext(lp, ".import-1.tmp", "turnip.so", 4, ".so"), "import .so");
    snprintf(lp, sizeof(lp), "%s/prefix/dosdevices/d:", fd); ssize_t rl = readlink(lp, buf, sizeof(buf) - 1u); CHECK(rl > 0, "d:"); buf[rl] = '\0'; CHECK(!strcmp(buf, "../../games"), "d: def");
    CHECK(aotx_w82_shared_root(AOTX_SHARED_GAMES, true) && !aotx_w82_shared_root(AOTX_SHARED_GAMES, false)
          && !aotx_w82_shared_root(AOTX_SHARED_GAMES "2", true) && !aotx_w82_shared_root(AOTX_SHARED_GAMES "/../games", true), "grant and exact root");
    CHECK(!aotx_w82_mount_games(extg, false), "mount fallback");
    snprintf(p, sizeof(p), "%s/games", fd);
    rl = readlink(lp, buf, sizeof(buf)-1); CHECK(rl>0, "d: fallback"); buf[rl]=0;
    CHECK(!strcmp(buf, p), "private D: even with app external available");
    char psha[65], asha[65], k1[65]; uint8_t blob[64] = {1,2,3,4}; aotx_w72a_sha256_bytes_hex(blob, 64, psha); aotx_w72a_sha256_bytes_hex(blob, 64, asha);
    aotx_hwcap_info_t hwc; aotx_hwcap_query(&hwc); uint64_t rhw = hwc.hwcap & (AOTX_HWCAP_FP | AOTX_HWCAP_ASIMD);
    aotx_cache_key_params_t kp = { psha, "0.1.0", "off", "none", 0, 0, 16384, rhw, 0 }; CHECK(!aotx_w72a_cache_key_v1(&kp, k1), "k1");
    snprintf(p, sizeof(p), "%s/aot_cache/good.aot", cd); CHECK(!write_file(p, blob, 64), "g.aot"); snprintf(p, sizeof(p), "%s/aot_cache/good.aot.hwcap", cd); CHECK(!write_hwcap(p, k1, psha, asha, rhw), "g.hwc");
    snprintf(p, sizeof(p), "%s/aot_cache/old.aot", cd); CHECK(!write_file(p, blob, 64), "o.aot"); snprintf(p, sizeof(p), "%s/aot_cache/old.aot.hwcap", cd); CHECK(!write_hwcap(p, k1, psha, asha, rhw | (1ULL<<62)), "o.hwc");
    snprintf(p, sizeof(p), "%s/aot_cache/raw.aot", cd); CHECK(!write_file(p, blob, 12), "r.aot"); snprintf(p, sizeof(p), "%s/aot_cache/prof.pgo", cd); CHECK(!write_file(p, blob, 20), "p.pgo");
    CHECK(aotx_w72c_list_aot_cache_json(cd, buf, sizeof(buf)) > 0 && strstr(buf, "\"compatible\"") && strstr(buf, "\"stale\"") && strstr(buf, "\"unknown\"") && strstr(buf, "\"pgo\""), "cache json");

    snprintf(dump, sizeof(dump), "%s/dump.txt", root); snprintf(p, sizeof(p), "%s/libwine_bin.so", nd); char stub[1024];
    snprintf(stub, sizeof(stub), "#!/bin/sh\n{ echo \"PWD=$(pwd)\"; echo \"FPS=$DXVK_FRAME_RATE\"; echo \"TSO=$AOTX_TSO_MODE\"; echo \"PDATA=$AOTX_PDATA_STACK_OPT\"; echo \"EAGER=$AOTX_BRIDGE_EAGER_PROC\"; echo \"SAFE=$DXVK_ASYNC\"; echo \"PRELOAD=$LD_PRELOAD\"; echo \"AOT=$AOTX_AOT_PATH\"; echo \"MAP=$AOTX_MODULE_AOT_MAP\"; for a in \"$@\"; do echo \"ARG=$a\"; done; } > '%s'\necho 'W72C_STDERR_LINE_1' >&2\nexit 0\n", dump);
    CHECK(!write_file(p, stub, strlen(stub)) && !chmod(p, 0700), "stub wine");
    aotx_w72c_session_opts_t o = { .launch_mode = AOTX_LAUNCH_MODE_EXPLORER, .render_width = 1280, .render_height = 720, .aspect_mode = AOTX_ASPECT_16_9, .audio_buf_mult = 2 };
    CHECK(!aotx_w72c_start_session_ex(&o), "explorer"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "ARG=explorer.exe") && strstr(buf, "ARG=/desktop=aotx,1280x720") && strstr(buf, "EAGER=explorer.exe"), "explorer argv");
    o.launch_mode = AOTX_LAUNCH_MODE_WINECFG; CHECK(!aotx_w72c_start_session_ex(&o), "winecfg"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "ARG=winecfg.exe"), "winecfg argv");
    o.launch_mode = AOTX_LAUNCH_MODE_TASKMGR; CHECK(!aotx_w72c_start_session_ex(&o), "taskmgr"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "ARG=taskmgr.exe"), "taskmgr argv");

    char exe2[600], cwd2[600]; snprintf(cwd2, sizeof(cwd2), "%s/nested", extg); snprintf(exe2, sizeof(exe2), "%s/app2.exe", cwd2); CHECK(!write_file(exe2, "MZ", 2), "exe2");
    o = (aotx_w72c_session_opts_t){ .launch_mode = AOTX_LAUNCH_MODE_GAME, .exe_path = exe2, .cwd = subg, .args = "-win --title \"Hello World\" 'arg3'",
        .env_kv = "LD_PRELOAD=/evil.so\nWINEPREFIX=/evil\nDXVK_ASYNC=1\n", .tso_mode = 2, .pdata_stack_opt = true, .enable_pgo = true, .enable_fast_fp = true,
        .fps_limit = 60, .aspect_mode = AOTX_ASPECT_4_3, .audio_safe = true, .audio_buf_mult = 4 };
    snprintf(p, sizeof(p), "%s/games/alias.exe", fd);
    CHECK(!symlink(exe2, p), "alias");
    o.exe_path = p;
    CHECK(aotx_w72c_start_session_ex(&o) == -EACCES, "symlink exe");
    snprintf(p, sizeof(p), "%s/nested/../nested/app2.exe", extg);
    CHECK(aotx_w72c_start_session_ex(&o) == -EACCES, "traversal");
    o.exe_path = exe2;
    CHECK(!aotx_w82_mount_games(NULL, false) && aotx_w72c_start_session_ex(&o) == -EACCES, "stale root");
    CHECK(!aotx_w82_mount_games(extg, false), "restore app root");
    CHECK(!aotx_w72c_start_session_ex(&o), "game ex"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "FPS=60") && strstr(buf, "TSO=barrier") && strstr(buf, "PDATA=1") && strstr(buf, "SAFE=1") && !strstr(buf, "/evil.so") && strstr(buf, "ARG=Hello World") && strstr(buf, subg), "game dump");
    CHECK(aotx_w72c_get_stderr_tail(buf, sizeof(buf), 8) > 0 && strstr(buf, "W72C_STDERR_LINE_1"), "stderr tail");
    o.fps_limit = 0; o.cwd = "/etc"; CHECK(aotx_w72c_start_session_ex(&o) == -EACCES, "bad cwd");
    o.cwd = NULL; CHECK(!aotx_w72c_start_session_ex(&o), "fps=0"); usleep(120000); aotx_w72a_stop_session(); CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "FPS=\n") && strstr(buf, "AOT=\n"), "fps unset & no matching aot");
    /* Optional .aot cache loading for 3rd-party game binary with strict AT_HWCAP + SHA-256 verification. */
    char e2sha[65], k2[65]; aotx_w72a_sha256_bytes_hex((const uint8_t *)"MZ", 2u, e2sha);
    aotx_cache_key_params_t kp2 = { e2sha, "0.1.0", "off", "none", 0, 0, 16384, rhw, 0 }; CHECK(!aotx_w72a_cache_key_v1(&kp2, k2), "k2");
    snprintf(p, sizeof(p), "%s/aot_cache/app2_bad.aot", cd); CHECK(!write_file(p, blob, 64), "bad.aot");
    snprintf(p, sizeof(p), "%s/aot_cache/app2_bad.aot.hwcap", cd); CHECK(!write_hwcap(p, k2, e2sha, asha, rhw | (1ULL<<62)), "bad.hwc");
    CHECK(!aotx_w72c_start_session_ex(&o), "reject bad hwcap aot"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "AOT=\n"), "bad hwcap rejected -> fallback");
    snprintf(p, sizeof(p), "%s/aot_cache/app2_ok.aot", cd); CHECK(!write_file(p, blob, 64), "ok.aot");
    snprintf(p, sizeof(p), "%s/aot_cache/app2_ok.aot.hwcap", cd); CHECK(!write_hwcap(p, k2, e2sha, asha, rhw), "ok.hwc");
    CHECK(!aotx_w72c_start_session_ex(&o), "load verified 3rd-party cached aot"); usleep(120000); aotx_w72a_stop_session();
    CHECK(read_text(dump, buf, sizeof(buf)) > 0 && strstr(buf, "AOT=") && strstr(buf, "app2_ok.aot") && strstr(buf, "MAP=app2.exe="), "verified cached aot loaded");
    snprintf(p, sizeof(p), "%s/aot_cache/app2_ok.aot", cd); (void)unlink(p);
    snprintf(p, sizeof(p), "%s/aot_cache/app2_ok.aot.hwcap", cd); (void)unlink(p);

    char self[4096], child_chk[512], env_c[600]; ssize_t sl = readlink("/proc/self/exe", self, sizeof(self) - 1u); CHECK(sl > 0, "self"); self[sl] = '\0';
    snprintf(child_chk, sizeof(child_chk), "%s/child_ctx_ok", root); snprintf(env_c, sizeof(env_c), "W72C_CTX_OUT=%s\n", child_chk);
    snprintf(p, sizeof(p), "%s/libwine_bin.so", nd); CHECK(!unlink(p) && !symlink(self, p), "link child");
    aotx_w72a_set_test_present_cb(mock_pres_cb, NULL); int win = 1; CHECK(!aotx_w72a_set_surface_handle(&win, 1280, 720), "surf");
    int before = fd_count();
    o = (aotx_w72c_session_opts_t){ .launch_mode = AOTX_LAUNCH_MODE_GAME, .exe_path = exe2, .env_kv = env_c, .tso_mode = 1, .enable_pgo = true, .enable_fast_fp = true, .pdata_stack_opt = true, .aspect_mode = AOTX_ASPECT_16_10, .audio_safe = false, .audio_buf_mult = 2 };
    CHECK(!aotx_w72c_start_session_ex(&o), "bridge child");
    struct rctx r = { false, 0 }; pthread_t rt; CHECK(!pthread_create(&rt, NULL, met_reader, &r), "met reader");
    CHECK(!aotx_w72b_ipc_selftest(), "ipc_selftest > 1024");
    uint8_t *frm = calloc(64u * 48u, 4u); CHECK(frm != NULL, "frm");
    CHECK(!aotx_w72a_submit_frame_rgba(frm, 64, 48, 256, 1000000000ULL) && !aotx_w72c_set_aspect_mode(AOTX_ASPECT_4_3) && !aotx_w72a_submit_frame_rgba(frm, 64, 48, 256, 1016666667ULL), "frames+aspect");
    atomic_store_explicit(&r.stop, true, memory_order_release); pthread_join(rt, NULL); CHECK(atomic_load(&r.ok) > 0, "tsan readers");
    float mf[14] = {0}; int32_t mi[86] = {0}; CHECK(!aotx_w72b_get_metrics_snapshot(mf, 14, mi, 86), "metrics 14/86");
    CHECK(mf[8] > 0.0f && mf[11] == 64.0f && mf[12] == 48.0f && mi[73] == AOTX_ASPECT_4_3 && mi[74] == 0 && (mi[75] & 0x67) == 0x67 && mi[78] == 1 && mi[80] >= 2 && mi[81] == 0 && mi[82] == 2 && mi[83] == 0 && mi[84] >= 0 && mi[85] >= 0, "ext metrics");
    CHECK(aotx_w72a_get_telemetry_json(telem, tcap) > 0 && strstr(telem, "\"w7_2b_input_drain_ok\":true") && strstr(telem, "\"w7_2b_audio_shm_pcm_ok\":true") && strstr(telem, "\"input_dropped\":0") && strstr(telem, "\"upscaler_aspect_mode\":4") && strstr(telem, "\"upscaler_swapchain_recreates\":0") && strstr(telem, "\"drive_d_mounted\":true") && strstr(telem, "\"drive_d_symlink\":\"") && strstr(telem, "\"audio_buffer_mult\":2") && strstr(telem, "\"jit_hits\":") && strstr(telem, "\"jit_blocks_compiled\":"), "telemetry");
    for (int i = 0; i < 100 && access(child_chk, F_OK) != 0; ++i) usleep(10000);
    CHECK(read_text(child_chk, buf, sizeof(buf)) > 0 && strstr(buf, "CTX_OK"), "bridge ctx verified");
    aotx_w72a_surface_destroyed(); aotx_w72a_stop_session(); CHECK(fd_count() == before, "no leaked fd");
    aotx_w72a_set_test_present_cb(NULL, NULL); free(frm); return 0;
}

int main(void) {
    if (getenv("AOTX_SURFACE_SOCK")) {
        if (aotx_host_bridge_connect() != 0) return 1;
        const aotx_sb_input_ctx_t *ctx = aotx_sb_get_input_ctx(); const char *outp = getenv("W72C_CTX_OUT");
        for (int i = 0; i < 400; ++i, usleep(10000))
            if (atomic_load(&ctx->events_total) >= 1536u && atomic_load(&ctx->mouse_events) >= 512u && atomic_load(&ctx->key_events) >= 512u && atomic_load(&ctx->gamepad_events) >= 512u) { if (outp) (void)write_file(outp, "CTX_OK\n", 7u); break; }
        sleep(10); aotx_host_bridge_disconnect(); return 0;
    }
    char tmpl[] = "/tmp/aotx_w72c_host_XXXXXX", *root = mkdtemp(tmpl), telem[8192] = {0}; CHECK(root != NULL, "mkdtemp");
    int rc = test_aspect_and_env(); if (!rc) rc = test_audio_options(); if (!rc) rc = test_sessions_and_bridge(root, telem, sizeof(telem));
    char cmd[512]; snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root); int r = system(cmd); (void)r;
    if (rc != 0) return 1;
    printf("{\"w7_2c_host_test\":\"PASS\",\"aspect_6_modes_ok\":true,\"env_filter_ok\":true,\"audio_safe_mult_ok\":true,\"drive_d_canonical_ok\":true,\"launch_modes_ok\":true,\"bridge_input_ctx_ok\":true,\"metrics_ex_ok\":true,\"aot_cache_list_ok\":true,\"telemetry\":%s}\n", telem);
    return 0;
}
