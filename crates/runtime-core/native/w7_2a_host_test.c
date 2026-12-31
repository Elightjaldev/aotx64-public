/* W7-2a Host ASan + UBSan + LSan + TSan Verification Suite. */
#define _GNU_SOURCE
#include "w7_2a_launcher_jni.h"

#include <errno.h>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond, msg) do { if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); return 1; } } while (0)

static int write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t off = 0; off < len;) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return -EIO; }
        off += (size_t)n;
    }
    return close(fd) == 0 ? 0 : -errno;
}

static int write_hwcap(const char *path, const char *key, const char *pe, const char *aot,
                       const char *tso, uint32_t ffp, uint64_t hw, uint64_t hw2) {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf),
        "AOTX_HWCAP_META_V1\ncache_key_version=AOTX_CACHE_KEY_V1\ncache_key_sha256=%s\n"
        "pe_sha256=%s\naot_sha256=%s\ncompiler_version=0.1.0\ntso_mode=%s\nfast_fp=%u\n"
        "pgo_sha256=none\npdata_stack_opt=0\nrequired_hwcap=0x%016" PRIx64 "\n"
        "required_hwcap2=0x%016" PRIx64 "\ntarget_page_size=16384\n",
        key, pe, aot, tso, ffp, hw, hw2);
    return (n > 0 && (size_t)n < sizeof(buf)) ? write_file(path, buf, (size_t)n) : -EINVAL;
}

static int test_cache_and_tamper(const char *root) {
    /* 1. Exact golden match against Rust crates/aot-compiler/src/hwcap_meta.rs */
    aotx_cache_key_params_t g = {
        "9ac9b64d702f9ab0e5a90ccba24c0677730f387ae23c32159efddd535132e7aa", "0.1.0", "lrcpc2", "none",
        0u, 0u, 16384u, 0x0000000004008003ULL, 0ULL
    };
    char gkey[65];
    CHECK(aotx_w72a_cache_key_v1(&g, gkey) == 0, "golden cache_key compute");
    CHECK(!strcmp(gkey, "3678c181ee986441ebdd1235064e8f34bfbaa21396b1565b259579715c502700"), "golden cache_key match");

    char cdir[512], pe[512], aot[512], hwc[512], baot[512], bhwc[512], ihwc[512];
    snprintf(cdir, sizeof(cdir), "%s/cache", root); snprintf(pe, sizeof(pe), "%s/p.exe", root);
    snprintf(aot, sizeof(aot), "%s/p.aot", root);   snprintf(hwc, sizeof(hwc), "%s/p.aot.hwcap", root);
    snprintf(baot, sizeof(baot), "%s/bad.aot", root); snprintf(bhwc, sizeof(bhwc), "%s/bad.hwcap", root);
    snprintf(ihwc, sizeof(ihwc), "%s/inc.hwcap", root);
    CHECK(mkdir(cdir, 0700) == 0, "mkdir cache");

    uint8_t peb[512], aotb[1024];
    for (size_t i = 0; i < sizeof(peb); ++i)  peb[i]  = (uint8_t)(i * 13u + 7u);
    for (size_t i = 0; i < sizeof(aotb); ++i) aotb[i] = (uint8_t)(i * 29u + 3u);
    CHECK(write_file(pe, peb, sizeof(peb)) == 0 && write_file(aot, aotb, sizeof(aotb)) == 0, "write pe/aot");

    char psha[65], asha[65], khex[65];
    CHECK(aotx_w72a_sha256_file_hex(pe, 1 << 20, psha) == 0 && aotx_w72a_sha256_file_hex(aot, 1 << 20, asha) == 0, "sha256");
    aotx_hwcap_info_t host; aotx_hwcap_query(&host);
    uint64_t rhw = host.hwcap & (AOTX_HWCAP_FP | AOTX_HWCAP_ASIMD);
    aotx_cache_key_params_t kp = { psha, "0.1.0", "off", "none", 0u, 0u, 16384u, rhw, 0ULL };
    CHECK(aotx_w72a_cache_key_v1(&kp, khex) == 0 && write_hwcap(hwc, khex, psha, asha, "off", 0u, rhw, 0ULL) == 0, "write hwc");

    char oa[512], oh[512], ok[65], err[256], ha[512], hh[512];
    CHECK(aotx_w72a_cache_size_bytes(cdir) == 0, "empty cache == 0");
    CHECK(aotx_w72a_cache_lookup(cdir, khex, psha, oa, sizeof(oa), oh, sizeof(oh), err, sizeof(err)) == -ENOENT, "initial miss");
    CHECK(aotx_w72a_cache_store(cdir, aot, hwc, psha, oa, sizeof(oa), oh, sizeof(oh), ok, sizeof(ok), err, sizeof(err)) == 0, "store ok");
    CHECK(!strcmp(ok, khex), "key match");
    struct stat sa, sh; CHECK(stat(aot, &sa) == 0 && stat(hwc, &sh) == 0, "stat");
    CHECK(aotx_w72a_cache_size_bytes(cdir) == (int64_t)(sa.st_size + sh.st_size), "exact cache bytes");
    CHECK(aotx_w72a_cache_lookup(cdir, khex, psha, ha, sizeof(ha), hh, sizeof(hh), err, sizeof(err)) == 0, "cache hit");

    /* W7-1-N3: 1-byte tamper in cached .aot on disk -> lookup MUST reject */
    int fd = open(ha, O_RDWR | O_CLOEXEC); CHECK(fd >= 0, "open cached aot");
    uint8_t b = 0; CHECK(pread(fd, &b, 1, 128) == 1, "pread");
    b ^= 1u; CHECK(pwrite(fd, &b, 1, 128) == 1, "pwrite"); close(fd);
    CHECK(aotx_w72a_cache_lookup(cdir, khex, psha, ha, sizeof(ha), hh, sizeof(hh), err, sizeof(err)) < 0 && strstr(err, "aot_sha256"), "cached tamper rejected");

    /* W7-1-N3: 1-char tamper in meta.aot_sha256 + 1-byte tamper in src .aot + bad hwcap + bad pe_sha256 */
    char bsha[65]; memcpy(bsha, asha, 65); bsha[0] = (bsha[0] == 'a') ? 'b' : 'a';
    CHECK(write_hwcap(bhwc, khex, psha, bsha, "off", 0u, rhw, 0ULL) == 0, "write bad hwc");
    CHECK(aotx_w72a_verify_aot_sidecar(aot, bhwc, psha, NULL, err, sizeof(err)) < 0, "bad meta.aot_sha256 rejected");
    CHECK(aotx_w72a_cache_store(cdir, aot, bhwc, psha, oa, sizeof(oa), oh, sizeof(oh), ok, sizeof(ok), err, sizeof(err)) < 0, "store bad hwc rejected");
    aotb[511] ^= 0x80u; CHECK(write_file(baot, aotb, sizeof(aotb)) == 0, "write bad aot");
    CHECK(aotx_w72a_verify_aot_sidecar(baot, hwc, psha, NULL, err, sizeof(err)) < 0, "tampered src aot rejected");
    CHECK(write_hwcap(ihwc, khex, psha, asha, "lrcpc2", 0u, rhw | (1ULL << 62), 0ULL) == 0, "write incompat hwc");
    CHECK(aotx_w72a_verify_aot_sidecar(aot, ihwc, psha, NULL, err, sizeof(err)) == -EACCES, "incompat hwcap rejected");
    char wpe[65]; memcpy(wpe, psha, 65); wpe[63] = (wpe[63] == '0') ? '1' : '0';
    CHECK(aotx_w72a_verify_aot_sidecar(aot, hwc, wpe, NULL, err, sizeof(err)) < 0, "wrong pe_sha256 rejected");

    /* Safe clear + traversal rejection */
    CHECK(aotx_w72a_cache_clear("/tmp/../etc") == -EINVAL, "reject ..");
    CHECK(aotx_w72a_cache_clear(cdir) == 0 && aotx_w72a_cache_size_bytes(cdir) == 0, "clear ok");
    CHECK(aotx_w72a_cache_lookup(cdir, khex, psha, ha, sizeof(ha), hh, sizeof(hh), err, sizeof(err)) == -ENOENT, "miss after clear");
    char linked[600]; snprintf(linked,sizeof(linked),"%s/aot_cache",cdir);
    CHECK(!rmdir(linked) && !symlink(root,linked), "linked cache root");
    CHECK(aotx_w72a_cache_store(cdir,aot,hwc,psha,oa,sizeof(oa),oh,sizeof(oh),ok,sizeof(ok),err,sizeof(err)) < 0,
          "cache must not follow symlink");
    return 0;
}

struct mock_pres { _Atomic uint64_t calls; _Atomic uint32_t lw, lh; };
static int mock_cb(void *win, const uint8_t *rgba, uint32_t w, uint32_t h, uint32_t st, void *u) {
    struct mock_pres *m = (struct mock_pres *)u;
    if (!win || !rgba || !w || !h || st < w * 4u) return -EINVAL;
    atomic_store_explicit(&m->lw, w, memory_order_relaxed);
    atomic_store_explicit(&m->lh, h, memory_order_relaxed);
    atomic_fetch_add_explicit(&m->calls, 1ULL, memory_order_relaxed);
    return 0;
}
struct rctx { _Atomic bool stop; _Atomic uint64_t ok, tot; };
static void *reader_fn(void *arg) {
    struct rctx *r = (struct rctx *)arg; char j[4096], ri[1024];
    for (int i = 0; i < 50 || !atomic_load_explicit(&r->stop, memory_order_acquire); ++i) {
        int tn = aotx_w72a_get_telemetry_json(j, sizeof(j)), rn = aotx_w72a_get_runtime_info_json(ri, sizeof(ri));
        atomic_fetch_add_explicit(&r->tot, 1ULL, memory_order_relaxed);
        if (tn > 0 && strstr(j, "\"maps_scan_ok\":true") && strstr(j, "\"aotx_wx_count\":0") &&
            strstr(j, "\"total_wx_count\":0") && rn > 0 && strstr(ri, "\"abi_version\":1"))
            atomic_fetch_add_explicit(&r->ok, 1ULL, memory_order_relaxed);
        if (i >= 2000) break;
    }
    return NULL;
}

static int fd_count(void) {
    DIR *d = opendir("/proc/self/fd"); if (!d) return -1;
    int n = 0; while (readdir(d)) ++n;
    closedir(d); return n;
}
static int test_short_hello(void) {
    int pair[2]; CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair), "socketpair");
    int before = fd_count(); char byte = 0; struct iovec vec = { &byte, 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl = {0};
    struct msghdr m = {.msg_iov=&vec, .msg_iovlen=1, .msg_control=ctrl.buf, .msg_controllen=sizeof(ctrl.buf)};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level=SOL_SOCKET; cm->cmsg_type=SCM_RIGHTS; cm->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), pair, sizeof(int));
    CHECK(sendmsg(pair[0], &m, 0)==1, "short hello");
    shutdown(pair[0], SHUT_WR);
    aotx_surf_hello_t h;
    CHECK(aotx_recv_hello(pair[1], &h)<0 && fd_count()==before, "short hello releases rights");
    close(pair[0]); close(pair[1]); return 0;
}
static int launch(const char *exe, const char *aot) {
    return aotx_w72a_start_session(exe,aot,false,false,false,false,false,0,0);
}
static int test_import(const char *dir, const char *dst) {
    char tmp[640]; snprintf(tmp,sizeof(tmp),"%s/.import-1.tmp",dir);
    CHECK(!write_file(tmp,"X",1), "partial");
    CHECK(aotx_finish_import(dir,".import-1.tmp","game.exe",2)<0 && access(tmp,F_OK), "discard partial");
    struct stat st; CHECK(!stat(dst,&st) && st.st_size==2, "preserve previous exe");
    CHECK(!write_file(tmp,"MZ1",3) && aotx_finish_import(dir,".import-1.tmp","../game.exe",3)<0, "bad name");
    CHECK(!write_file(tmp,"MZ1",3) && !aotx_finish_import(dir,".import-1.tmp","game.exe",3), "atomic commit");
    CHECK(!stat(dst,&st) && st.st_size==3 && access(tmp,F_OK), "committed");
    return 0;
}

static int test_lifecycle_and_env(const char *root, char *telem, size_t tcap) {
    char fd[512], cd[512], nd[512], p[600], lchk[600], tchk[600];
    snprintf(fd, sizeof(fd), "%s/files", root); snprintf(cd, sizeof(cd), "%s/c2", root); snprintf(nd, sizeof(nd), "%s/nat", root);
    CHECK(!mkdir(fd, 0700) && !mkdir(cd, 0700) && !mkdir(nd, 0700), "mkdir env");
    const char *libs[] = { "libwine_bin.so", "libwine_preloader.so", "libwine_wineserver.so",
                           "libwine_unix_ntdll.so", "libwine_unix_win32u.so", "libaotx64ec.so", "libaotx_hodll64.so" };
    for (size_t i = 0; i < sizeof(libs) / sizeof(libs[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s", nd, libs[i]); CHECK(write_file(p, "ELF", 3) == 0, "write lib");
    }
    CHECK(aotx_w72a_init_env(fd, cd, nd) == 0, "init_env ok");
    snprintf(lchk, sizeof(lchk), "%s/wine/lib/wine/aarch64-unix/ntdll.so", fd);
    ssize_t rl = readlink(lchk, tchk, sizeof(tchk) - 1u); CHECK(rl > 0, "ntdll symlink");
    tchk[rl] = '\0'; CHECK(strstr(tchk, "libwine_unix_ntdll.so") != NULL, "ntdll target");

    struct mock_pres mp = {0}; aotx_w72a_set_test_present_cb(mock_cb, &mp);
    int w1 = 1, w2 = 2;
    CHECK(aotx_w72a_set_surface_handle(&w1, 640, 480) == 0 && aotx_w72a_surface_changed_handle(&w1, 640, 480) == 0, "init surf");
    uint8_t *f1 = calloc(64u * 48u, 4u), *f2 = calloc(80u * 54u, 4u); CHECK(f1 && f2, "alloc frames");
    uint64_t ts = 1000000000ULL;
    for (int i = 0; i < 5; ++i) { ts += 16666667ULL; CHECK(aotx_w72a_submit_frame_rgba(f1, 64u, 48u, 256u, ts) == 0, "f1"); }
    CHECK(atomic_load(&mp.calls) == 5ULL && atomic_load(&mp.lw) == 64u, "5 initial frames");

    struct rctx rc; atomic_init(&rc.stop, false); atomic_init(&rc.ok, 0ULL); atomic_init(&rc.tot, 0ULL);
    pthread_t th[4]; for (int i = 0; i < 4; ++i) CHECK(pthread_create(&th[i], NULL, reader_fn, &rc) == 0, "spawn");

    CHECK(aotx_w72a_surface_changed_handle(&w1, 800, 540) == 0, "resize");
    for (int i = 0; i < 20; ++i) { ts += 8333333ULL; CHECK(aotx_w72a_submit_frame_rgba(f2, 80u, 54u, 320u, ts) == 0, "f2"); }
    CHECK(atomic_load(&mp.lw) == 80u && atomic_load(&mp.lh) == 54u, "resized dims");

    aotx_w72a_on_pause(); uint64_t c0 = atomic_load(&mp.calls); aotx_w72a_surface_destroyed();
    ts += 16666667ULL; CHECK(aotx_w72a_submit_frame_rgba(f2, 80u, 54u, 320u, ts) == 0 && atomic_load(&mp.calls) == c0, "paused");
    aotx_w72a_on_resume(); CHECK(aotx_w72a_set_surface_handle(&w2, 1280, 720) == 0 && atomic_load(&mp.calls) > c0, "resumed");
    for (int i = 0; i < 10; ++i) { ts += 8333333ULL; CHECK(aotx_w72a_submit_frame_rgba(f2, 80u, 54u, 320u, ts) == 0, "post"); }

    atomic_store_explicit(&rc.stop, true, memory_order_release);
    for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);
    CHECK(atomic_load(&rc.ok) >= 200ULL && atomic_load(&rc.ok) == atomic_load(&rc.tot), "tsan readers ok");

    CHECK(aotx_w72a_get_telemetry_json(telem, tcap) > 0, "telemetry json");
    CHECK(strstr(telem, "\"resize_buffers_ok\":true") && strstr(telem, "\"pause_count\":1") &&
          strstr(telem, "\"resume_count\":1") && strstr(telem, "\"maps_scan_ok\":true") &&
          strstr(telem, "\"aotx_wx_count\":0") && strstr(telem, "\"total_wx_count\":0"), "telemetry assertions");

    aotx_w72a_on_pause(); aotx_w72a_surface_destroyed(); aotx_w72a_stop_session();
    snprintf(p, sizeof(p), "%s/games", fd); CHECK(!mkdir(p,0700), "games");
    snprintf(p, sizeof(p), "%s/games/game.exe", fd); CHECK(!write_file(p, "MZ", 2), "game");
    snprintf(tchk,sizeof(tchk),"%s/games",fd); CHECK(!test_import(tchk,p), "SAF");
    snprintf(tchk,sizeof(tchk),"%s/games/../games/game.exe",fd);
    CHECK(launch("/bin/true", NULL)<0 && launch(tchk,NULL)<0 && launch(p,"/tmp/external.aot")<0, "private paths");
    snprintf(tchk,sizeof(tchk),"%s/games/link.exe",fd);
    CHECK(!symlink("/bin/true",tchk) && launch(tchk,NULL)<0, "reject symlink");
    int before=fd_count(); struct rlimit lim, low;
    CHECK(!getrlimit(RLIMIT_NOFILE,&lim), "rlimit"); low=lim; low.rlim_cur=(rlim_t)(before-1);
    CHECK(!setrlimit(RLIMIT_NOFILE,&low), "limit fds to two free slots");
    int failed=launch(p,NULL); CHECK(!setrlimit(RLIMIT_NOFILE,&lim), "restore rlimit");
    CHECK(failed == -EMFILE && fd_count()==before, "IPC rollback");
    snprintf(tchk,sizeof(tchk),"%s/libwine_bin.so",nd);
    const char stub[]="#!/bin/sh\ntrap '' TERM\necho $$ > pid\nexec sleep 15\n";
    CHECK(!write_file(tchk,stub,sizeof(stub)-1) && !chmod(tchk,0700), "stub Wine");
    CHECK(aotx_w72a_set_surface_handle(NULL, 640, 480)<0, "invalid surface");
    snprintf(tchk,sizeof(tchk),"%s/libwine_wineserver.so",nd);
    const char server[]="#!/bin/sh\ntest \"$1\" = -k || exit 1\necho $$ > \"$WINEPREFIX/kill.pid\"\nexec sleep 15\n";
    CHECK(!write_file(tchk,server,sizeof(server)-1) && !chmod(tchk,0700), "stub wineserver");
    CHECK(!aotx_w72a_set_surface_handle(&w1, 640, 480), "recreate");
    CHECK(!aotx_w72a_start_session(p, NULL, false,false,false,false,false,0,0), "relaunch");
    c0 = atomic_load(&mp.calls);
    CHECK(!aotx_w72a_submit_frame_rgba(f1,64,48,256,ts+1) && atomic_load(&mp.calls)>c0, "first frame after relaunch");
    char fresh[4096]; CHECK(aotx_w72a_get_telemetry_json(fresh,sizeof(fresh))>0 &&
        strstr(fresh,"\"paused\":false") && strstr(fresh,"\"resume_count\":0"), "fresh unpaused state");
    snprintf(tchk,sizeof(tchk),"%s/games/pid",fd); int writer=-1;
    for (int i=0; i<200 && writer<0; ++i) {
        usleep(10000); FILE *fp=fopen(tchk,"r"); if (!fp) continue;
        int pid; if (fscanf(fp,"%d",&pid)==1) {
            snprintf(lchk,sizeof(lchk),"/proc/%d/fd/1",pid); writer=open(lchk,O_WRONLY|O_NONBLOCK);
        }
        fclose(fp);
    }
    CHECK(writer>=0,"inherited writer");
    alarm(5); aotx_w72a_surface_destroyed(); aotx_w72a_stop_session(); alarm(0);
    snprintf(tchk,sizeof(tchk),"%s/prefix/kill.pid",fd);
    FILE *marker=fopen(tchk,"r"); int helper;
    CHECK(marker && fscanf(marker,"%d",&helper)==1 && helper>0,"wineserver -k invoked");
    fclose(marker); CHECK(kill(helper,0)<0 && errno==ESRCH, "hung wineserver helper reaped");
    close(writer); aotx_w72a_stop_session(); CHECK(fd_count()==before, "no leaked session fd");
    CHECK(aotx_w72a_get_telemetry_json(fresh,sizeof(fresh))>0 && strstr(fresh,"\"exit_code\":137"), "reaped on escalation");
    aotx_w72a_set_test_present_cb(NULL, NULL); free(f1); free(f2);
    return 0;
}

int main(void) {
    char tmpl[] = "/tmp/aotx_w72a_host_XXXXXX", *root = mkdtemp(tmpl), telem[4096] = {0};
    CHECK(root != NULL, "mkdtemp");
    int rc = test_short_hello();
    if (!rc) rc = test_cache_and_tamper(root);
    if (rc == 0) rc = test_lifecycle_and_env(root, telem, sizeof(telem));
    char cmd[512]; snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root); int r = system(cmd); (void)r;
    if (rc != 0) return 1;
    printf("{\"w7_2a_host_test\":\"PASS\",\"w7_2a_cache_ok\":true,"
           "\"w7_2a_hwcap_sha256_mismatch_ok\":true,\"w7_2a_surface_lifecycle_ok\":true,"
           "\"relaunch_ok\":true,\"private_paths_ok\":true,\"ipc_rollback_ok\":true,"
           "\"short_hello_ok\":true,\"stop_with_writer_ok\":true,\"import_commit_ok\":true,"
           "\"telemetry\":%s}\n", telem);
    return 0;
}
