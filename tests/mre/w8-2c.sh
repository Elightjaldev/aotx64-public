#!/bin/bash
# Exercise the real bridge with a late first ACK and input before USER registers.
set -eu
cd "$(dirname "$0")/../.."
n=crates/runtime-core/native
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
clang -std=gnu11 -O1 -g -fsanitize=address,undefined -pthread -I"$n" "$n/w8_1_host_test.c" \
    "$n"/w7_2{a_surface_bridge,b_input}.c -ldl -lm -o "$out/test"
AOTX_TEST_SLOW_ACK=1 "$out/test"
# Missing or invalid ICD must not call adrenotools or replace the system handle.
cat > "$out/gpu.c" <<'C'
#include "w7_2a_surface_bridge.c"
#include <assert.h>
int main(void) {
    char file[] = "/tmp/aotx-icd-XXXXXX";
    int fd = mkstemp(file); assert(fd >= 0);
    Elf64_Ehdr h = {.e_ident = {0x7f,'E','L','F',ELFCLASS64,ELFDATA2LSB}, .e_type = ET_DYN,
        .e_machine = EM_AARCH64, .e_phoff = sizeof(h), .e_phnum = 1, .e_phentsize = sizeof(Elf64_Phdr)};
    Elf64_Phdr p = {.p_type = PT_LOAD, .p_filesz = 1, .p_memsz = 1, .p_flags = PF_R|PF_X, .p_align = 4096};
    assert(write(fd, &h, sizeof(h)) == sizeof(h) && write(fd, &p, sizeof(p)) == sizeof(p));
    assert(!sb_turnip_elf(file));
    p.p_align = 16384;
    assert(pwrite(fd, &p, sizeof(p), sizeof(h)) == sizeof(p) && sb_turnip_elf(file));
    p.p_flags |= PF_W;
    assert(pwrite(fd, &p, sizeof(p), sizeof(h)) == sizeof(p) && !sb_turnip_elf(file));
    close(fd); unlink(file);
    assert(!sb_turnip_elf("no-driver"));
    assert(!sb_turnip_elf("/proc/self/exe"));
    assert(!sb_custom_vulkan("system", "."));
    assert(!sb_custom_vulkan("custom_turnip", "."));
}
C
clang -I"$n" -fsanitize=address,undefined -pthread "$out/gpu.c" -ldl -o "$out/gpu"
"$out/gpu"
# Exercise Wine's protection mapping without creating an executable mapping.
root=${AOTX_W62_STAGING_DIR:-$HOME/aotx64_staging/w62}
cp "$root/src/wine/dlls/ntdll/unix/virtual.c" "$out/"
if [[ -f $n/w8_2c_ntdll.patch ]]; then patch --batch --fuzz=0 -d "$out" -p0 < "$n/w8_2c_ntdll.patch"; fi
{
    echo '#include <sys/mman.h>'
    echo 'typedef unsigned char BYTE;'
    sed -n '/^#define VPROT_/p; /^static int get_unix_prot( BYTE vprot )$/,/^}$/p' "$out/virtual.c"
    cat <<'C'
int main(void) {
    for (unsigned v = 0; v <= 255; ++v) {
        int p = get_unix_prot(v);
        if ((p & PROT_WRITE) && (p & PROT_EXEC)) return 1;
    }
    return get_unix_prot(VPROT_COMMITTED | VPROT_EXEC) != (PROT_READ | PROT_EXEC) ||
           get_unix_prot(VPROT_COMMITTED | VPROT_WRITE | VPROT_EXEC) != (PROT_READ | PROT_WRITE);
}
C
} >"$out/prot.c"
clang -Werror "$out/prot.c" -o "$out/prot"
"$out/prot"
# Android reader is RGBA_8888, not packed 10-bit or BGRA.
cp "$root/src/wine/dlls/win32u/"{dce,driver,sysparams,vulkan,rawinput}.c "$out/"
patch --batch --fuzz=0 -d "$out" -p0 < "$n/w8_1_win32u.patch"
{
    echo '#include <stdbool.h>'
    echo 'typedef enum { VK_FORMAT_R8G8B8A8_UNORM, VK_FORMAT_R8G8B8A8_SRGB, VK_FORMAT_A2B10G10R10_UNORM_PACK32 } VkFormat;'
    sed -n '/^static bool aotx_reader_format(/,/^}$/p' "$out/vulkan.c"
    echo 'int main(void) { return !aotx_reader_format(VK_FORMAT_R8G8B8A8_UNORM) || aotx_reader_format(VK_FORMAT_A2B10G10R10_UNORM_PACK32); }'
} >"$out/format.c"
clang -Werror "$out/format.c" -o "$out/format"
"$out/format"
# The second valid hello must retire the old client and ACK only the new stream.
cat > "$out/handover.c" <<'C'
#include "w7_2a_launcher_jni.c"
#include <assert.h>
static int client(void) {
    struct sockaddr_un a = {.sun_family=AF_UNIX};
    socklen_t len = sizeof(a);
    assert(!getsockname(g_st.listen_fd, (struct sockaddr *)&a, &len));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0 && !connect(fd, (struct sockaddr *)&a, len));
    aotx_surf_hello_t h;
    int shm = aotx_recv_hello(fd, &h);
    assert(shm >= 0);
    close(shm);
    return fd;
}
static void frame(int fd, unsigned seq, unsigned flags) {
    aotx_surf_frame_msg_t m = {.magic=AOTX_SURF_MAGIC, .seq=seq, .width=2, .height=2, .stride_bytes=8, .flags=flags};
    aotx_surf_ack_msg_t ack;
    assert(sock_io_all(fd, &m, sizeof(m), true));
    assert(sock_io_all(fd, &ack, sizeof(ack), false) && ack.magic == m.magic && ack.ack_seq == seq);
}
int main(void) {
    /* The ephemeral TLD preset is the only command line the driver profile owns. */
    const char *stock = "-force-d3d11 -screen-fullscreen 0 -screen-width 1280 -screen-height 720";
    int w = 1280, h = 720;
    const char *custom_args = "-force-d3d11 -screen-fullscreen 0 -screen-width 1280 -screen-height 720 -logFile a";
    assert(tld_profile(false, "_tld", stock, &w, &h) == stock);
    assert(tld_profile(true, "_lushfoil", stock, &w, &h) == stock);
    assert(tld_profile(true, "", stock, &w, &h) == stock);
    assert(tld_profile(true, "_tld", custom_args, &w, &h) == custom_args);
    assert(!tld_profile(true, "_tld", NULL, &w, &h));
    assert(w == 1280 && h == 720);
    w = 1920; h = 1080;
    assert(tld_profile(true, "_tld", stock, &w, &h) == stock && w == 1920 && h == 1080);
    w = 1280; h = 720;
    const char *effective = tld_profile(true, "_tld", stock, &w, &h);
    assert(!strcmp(effective, "-force-d3d11 -screen-fullscreen 0 -screen-width 960 -screen-height 540"));
    assert(w == 960 && h == 540);
    assert(gpu_scaler("") == AOTX_UPSCALE_OFF && gpu_scaler("bilinear") == AOTX_UPSCALE_OFF);
    assert(gpu_scaler("sgsr_hq") == AOTX_UPSCALE_SGSR1_HQ);
    assert(!gpu_conf("stock") && !gpu_conf("../dxvk.conf"));
    assert(strstr(gpu_conf("tune1"), "dxgi.maxFrameLatency = 1\n"));
    assert(strstr(gpu_conf("tune2"), "dxgi.maxFrameLatency = 2\n"));
    /* The Lushfoil profile may seed a private empty config, never replace one. */
    int dir = open(".", O_RDONLY | O_DIRECTORY);
    assert(dir >= 0 && !mkdir("prefix", 0700));
    assert(!symlink("..", "prefix/drive_c"));
    assert(gpu_write_conf("prefix", gpu_conf("tune1")) < 0 && access("gpu_max.conf", F_OK));
    assert(lushfoil_profile("prefix") < 0 && access("users", F_OK));
    assert(!unlink("prefix/drive_c") && !lushfoil_profile("prefix"));
    assert(!gpu_write_conf("prefix", gpu_conf("tune1")));
    assert(!gpu_write_conf("prefix", gpu_conf("tune2")));
    int cfg = open("prefix/drive_c/gpu_max.conf", O_RDONLY);
    char text[512] = {0};
    assert(cfg >= 0 && read(cfg, text, sizeof(text)-1) > 0 && !strcmp(text, gpu_conf("tune2")));
    close(cfg);
    assert(!symlink("escape", "Engine.ini"));
    assert(lushfoil_ini(dir) < 0 && access("escape", F_OK));
    assert(!unlink("Engine.ini"));
    int fd = open("Engine.ini", O_CREAT | O_RDWR, 0600);
    assert(fd >= 0 && !link("Engine.ini", "alias"));
    assert(lushfoil_ini(dir) < 0 && !unlink("alias"));
    assert(!lushfoil_ini(dir) && !lushfoil_ini(dir));
    char buf[1024] = {0};
    assert(read(fd, buf, sizeof(buf)-1) > 0);
    assert(strstr(buf, "[SystemSettings]\r\nr.AmbientOcclusionLevels=0\r\n"));
    const char custom[] = "[SystemSettings]\nr.AmbientOcclusionLevels=1\n";
    assert(!ftruncate(fd, 0) && pwrite(fd, custom, sizeof(custom)-1, 0) == sizeof(custom)-1);
    assert(lushfoil_ini(dir) == -EEXIST);
    assert(pread(fd, buf, sizeof(buf), 0) == sizeof(custom)-1 && !memcmp(buf, custom, sizeof(custom)-1));
    close(fd);
    close(dir);
    pthread_t presenter;
    alarm(5);
    assert(!setup_surface_ipc_locked());
    assert(!pthread_create(&presenter, NULL, presenter_thread_main, NULL));
    int old = client();
    frame(old, 1, 1);
    int active = client();
    char c;
    assert(read(old, &c, 1) == 0);
    frame(active, 42, 0);
    close(old); close(active);
    pthread_mutex_lock(&g_state_lock);
    g_st.stop_requested = true;
    pthread_mutex_unlock(&g_state_lock);
    assert(!pthread_join(presenter, NULL));
    cleanup_surface_ipc_locked();
}
C
clang -std=gnu11 -O1 -g -fsanitize=address,undefined -pthread -I"$n" "$out/handover.c" \
    "$n"/w7_{1_platform,2a_surface_bridge,2b_{audio,driver,upscaler,input,metrics}}.c -ldl -lm -o "$out/handover"
(cd "$out" && ./handover)
# Padding and alpha must not trigger first RGB. The last row need not have padding.
cat >"$out/pixels.c" <<'C'
#include "w8_2c_pixels.h"
#include <assert.h>
int main(void) {
    unsigned char plane[21] = { [3]=255, [8]=255, [10]=255, [11]=255, [20]=255 };
    struct w82c_rgb p = w82c_pixels(plane, 2, 2, 12, 5);
    assert(!p.nonzero && !p.max_rgb);
    plane[1]=7; plane[2]=8; plane[17]=201;
    p = w82c_pixels(plane, 2, 2, 12, 5);
    assert(p.nonzero == 2 && p.max_rgb == 201);
    assert(w82c_probe_due(10, true) && !w82c_probe_due(11, true));
    assert(w82c_probe_due(12, false) && w82c_probe_due(30, true));
}
C
clang -fsanitize=address,undefined -Wall -Werror -I"$n" "$out/pixels.c" -o "$out/pixels"
"$out/pixels"
# First RGB can arrive between two HUD samples: never tag it with the older FPS.
python3 - "$n/w8_2b_live.sh" "$out/rgb" <<'PY'
import json, pathlib, re, sys
base = pathlib.Path(sys.argv[2])
src = pathlib.Path(sys.argv[1]).read_text()
log_txt = 'Started Wine pid=7\n'
for count in [1, 3, 5]:
    if count == 3: log_txt += 'upscaler frame_idx=2 staged=1 max_rgb=235 submit=0\n'
    log_txt += json.dumps(dict(session=1, child_pid=7, frames_presented=count, maps_scan_ok=True)) + '\n'
target_pid = 0
exec(src[src.index('started = re.search('):src.index('last = tels[')])
assert json.loads(base.with_name('rgb_first_rgb.telemetry').read_text())['frames_presented'] == 3
PY
# ADPF covers only the owner. A short EC return is not a whole work period.
cat > "$out/hints.c" <<'C'
#include "w6_2_unixlib.c"
#include <assert.h>
static long wall_ns, cpu_ns, reported;
static int reports;
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    *ts = (struct timespec){1, id == CLOCK_THREAD_CPUTIME_ID ? cpu_ns : wall_ns};
    return 0;
}
int __wrap_aotx_adpf_init(aotx_adpf_t *a, int64_t target, const int32_t *ids, size_t count) {
    assert(count == 1 && *ids == w62_gettid());
    a->target_ns = target;
    a->session_active = true;
    return 0;
}
int __wrap_aotx_adpf_report_actual(aotx_adpf_t *a, int64_t ns) {
    assert(a->session_active);
    ++reports;
    reported = ns;
    return 0;
}
static void simulate(void) {
    struct aotx_w62_win64_ctx ctx = {.Rip=1};
    struct aotx_uc_simulate_args args = {.win_ctx_ptr=(uintptr_t)&ctx, .stop_rip=1};
    for (int i=0; i<256; ++i) assert(!uc_simulate(&args));
}
static void *worker(void *unused) {
    assert(!uc_thread_init(&(struct aotx_uc_thread_init_args){0}));
    simulate();
    assert(!uc_thread_term(NULL));
    return NULL;
}
int main(void) {
    setenv("AOTX_ENABLE_ADPF", "1", 1);
    setenv("AOTX_ADPF_TARGET_NS", "20000000", 1);
    assert(!uc_process_init(&(struct aotx_uc_process_init_args){0}));
    assert(!uc_thread_init(&(struct aotx_uc_thread_init_args){0}));
    simulate();
    assert(!reports);
    wall_ns = 20000000; cpu_ns = 14000000;
    pthread_t tid;
    assert(!pthread_create(&tid, NULL, worker, NULL) && !pthread_join(tid, NULL));
    assert(!reports);
    simulate();
    assert(reports == 1 && reported == cpu_ns);
    wall_ns += 500000000; cpu_ns += 1000000;
    simulate();
    assert(reports == 1);
    assert(!uc_thread_term(NULL));
    assert(!uc_process_term(NULL));
}
C
clang -std=gnu11 -O1 -g -fsanitize=address,undefined -pthread -I"$n" "$out/hints.c" \
    "$n"/w6_2_jit.c "$n"/w7_1_platform.c -Wl,--wrap=clock_gettime,--wrap=aotx_adpf_init,--wrap=aotx_adpf_report_actual \
    -ldl -lm -o "$out/hints"
"$out/hints"

# Opt-in RMX5051 integration MRE: no readv on hot JIT hits; preserve failure
# on inaccessible memory, exact lengths and unaligned cross-page reads.
if [[ ${1:-} == --jit-live ]]; then
    : "${ANDROID_SERIAL:?set serial for --jit-live}"
    cat > "$out/reads.c" <<'C'
#include "w6_2_jit.c"
#include <assert.h>
#include <sys/resource.h>
static int reads;
ssize_t __real_process_vm_readv(pid_t, const struct iovec *, unsigned long, const struct iovec *,
                                unsigned long, unsigned long);
ssize_t __wrap_process_vm_readv(pid_t p, const struct iovec *l, unsigned long n, const struct iovec *r,
                                unsigned long m, unsigned long f) {
    reads++;
    return __real_process_vm_readv(p, l, n, r, m, f);
}
static volatile unsigned hash;
int main(void) {
    assert(w62_jit_init(1u << 20, 2) == 0);
    atomic_store(&g_jit.has_prev_segv, 1);
    extern void tso13_access(void);
    tso13_access();
    int sz = getpagesize();
    unsigned char *p = mmap(NULL, sz * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(p != MAP_FAILED);
    for (int i = 0; i < sz * 2; i++)
        p[i] = (unsigned char)(i * 19);
    unsigned char out[1026];
    for (int j = 1; j <= 512; j++)
        for (int k = 0; k < 16; k++) {
            memset(out, 0x55, sizeof out);
            assert(w62_jit_read((uintptr_t)(p + sz - k), out + 1, j));
            assert(!memcmp(out + 1, p + sz - k, j) && out[0] == 0x55 && out[j + 1] == 0x55);
        }
    assert(!mprotect(p + sz, sz, PROT_NONE));
    for (int j = 1; j <= 128; j++) {
        assert(w62_jit_read((uintptr_t)(p + sz - j), out, j));
        assert(!w62_jit_read((uintptr_t)(p + sz - j), out, j + 1));
    }
    assert(!munmap(p + sz, sz));
    assert(!w62_jit_read((uintptr_t)(p + sz), out, 8));
    struct rusage a, b;
    reads = 0;
    getrusage(RUSAGE_SELF, &a);
    for (int i = 0; i < 500000; i++) {
        assert(w62_jit_read((uintptr_t)(p + (i & 15)), out, 8));
        hash += out[3];
        assert(w62_jit_read((uintptr_t)(p + (i & 15)), out, 39));
        hash += out[30];
    }
    getrusage(RUSAGE_SELF, &b);
#define US(t) ((t).tv_sec * 1000000L + (t).tv_usec)
    printf("1M reads: utime_us=%ld stime_us=%ld readv_calls=%d hash=%u\n", US(b.ru_utime) - US(a.ru_utime),
           US(b.ru_stime) - US(a.ru_stime), reads, hash);
    fflush(stdout);
    w62_jit_shutdown();
    return reads != 0;
}
C
    cat > "$out/access.c" <<'C'
#include "w6_2_unixlib.c"
#include <assert.h>
void tso13_access(void) {
    __asm__ volatile("mrs %0,cntfrq_el0" : "=r"(counter_hz));
    assert(counter_hz);
    struct timespec t0,t1;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t0));
    uint64_t start=w62_mono_ns(), prev=start;
    for (unsigned i=0;i<100000;i++) {
        uint64_t now=w62_mono_ns();
        assert(now>=prev); prev=now;
    }
    usleep(30000);
    uint64_t elapsed=w62_mono_ns()-start;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t1));
    int64_t ns=(t1.tv_sec-t0.tv_sec)*1000000000LL+t1.tv_nsec-t0.tv_nsec;
    assert(llabs(ns-(int64_t)elapsed)<1000000);
    printf("counter_hz=%llu delta_ns=%lld\n",(unsigned long long)counter_hz,(long long)(ns-elapsed));
    size_t sz = getpagesize();
    unsigned char *p = mmap(NULL, 2*sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(p != MAP_FAILED);
    unsigned char data[16], before[32];
    memset(data, 0x5a, sizeof data);
    memset(before, 0xcc, sizeof before);
    for (int prot = 0; prot <= 1; ++prot) {
        memcpy(p+sz-16, before, sizeof before);
        assert(!mprotect(p+sz, sz, prot ? PROT_READ : PROT_NONE));
        for (int n=0; n<16; n++) {
            uintptr_t a=(uintptr_t)(p+sz-n);
            assert(!s1_probe_writable(a,16));
            assert(!s1_copy_raw(a,data,16,true));
            assert(!memcmp(p+sz-16,before,16));
            assert(s1_copy_raw(a,data,16,false)==prot);
            for (int i=0;i<16;++i) assert(data[i]==(prot?0xcc:0x5a));
            memset(data, 0x5a, sizeof data);
        }
        assert(!mprotect(p+sz,sz,PROT_READ|PROT_WRITE));
        assert(!memcmp(p+sz-16,before,32));
        assert(s1_probe_writable((uintptr_t)(p+sz-5),16));
        assert(s1_copy_raw((uintptr_t)(p+sz-5),data,16,true));
        assert(!memcmp(data,p+sz-5,16));
    }
    assert(!munmap(p,2*sz));
}
C
    ndk=${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/26.3.11579264}
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang" \
        -ffunction-sections -fdata-sections -Wl,--gc-sections -O2 -ffixed-x18 -I"$n" \
        -Wl,--wrap=process_vm_readv "$out/reads.c" "$out/access.c" "$n/w7_1_platform.c" -ldl -o "$out/reads"
    remote=$(adb shell 'mktemp /data/local/tmp/w82-XXXXXXXX')
    [[ $remote == /data/local/tmp/w82-???????? ]]
    trap 'adb shell rm "$remote"; rm -rf "$out"' EXIT
    adb push "$out/reads" "$remote"
    adb shell "chmod 700 $remote && $remote"
fi

# With no PnP devices, Wine must still enumerate the bridge's two Raw Input
# handles (see server/queue.c). Exercise the patched list, not a local model.
{
    cat <<'C'
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include "windef.h"
#include "winbase.h"
#include "winuser.h"
#include "wine/list.h"
#define TRACE(...)
#define NtGetTickCount() 5000
#define NtClose(h) assert(h)
#define RtlSetLastWin32Error(e) ((void)0)
#define enumerate_devices(t,g) ((void)0)
C
    sed -n '/^#define WINE_MOUSE_HANDLE/,/^#define WINE_KEYBOARD_HANDLE/p; /^struct device$/,/^static pthread_mutex_t rawinput_mutex/p; /^static void aotx_raw_device(/,/^}$/p; /^static void rawinput_update_device_list(/,/^}$/p; /^UINT WINAPI NtUserGetRawInputDeviceList(/,/^}$/p' "$out/rawinput.c"
    cat <<'C'
int main(void) {
    RAWINPUTDEVICELIST list[2]; UINT count = 2;
    unsetenv("AOTX_SURFACE_SOCK");
    assert(!NtUserGetRawInputDeviceList(list, &count, sizeof(*list)));
    setenv("AOTX_SURFACE_SOCK", "@test", 1);
    for (int i = 0; i < 2; ++i) {
        rawinput_update_device_list(TRUE);
        assert(NtUserGetRawInputDeviceList(list, &count, sizeof(*list)) == 2);
        assert(list[0].hDevice == WINE_MOUSE_HANDLE && list[0].dwType == RIM_TYPEMOUSE);
        assert(list[1].hDevice == WINE_KEYBOARD_HANDLE && list[1].dwType == RIM_TYPEKEYBOARD);
    }
    unsetenv("AOTX_SURFACE_SOCK");
    rawinput_update_device_list(TRUE);
    assert(!NtUserGetRawInputDeviceList(list, &count, sizeof(*list)));
}
C
} >"$out/raw.c"
clang -fshort-wchar -I"$root/src/wine/include" -fsanitize=address,undefined -pthread "$out/raw.c" -o "$out/raw"
"$out/raw"
