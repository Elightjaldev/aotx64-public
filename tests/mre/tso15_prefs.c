/* Include the production helper, not a second registry parser. Section GC
 * removes unrelated launcher entry points. Run only inside a new test dir. */
#include "w7_2a_launcher_jni.c"
#include <assert.h>

#define HEADER "WINE REGISTRY Version 2\n\n[Software\\\\Hinterland\\\\TheLongDark] 1704067200\n"
#define QUALITY "\"UnityGraphicsQuality_h1669003810\"=dword:"
#define TAIL "\"Brightness\"=dword:00000064\n\n[Software\\\\Other]\n" QUALITY "00000004\n"
#define EXPECTED HEADER QUALITY "00000000\n" TAIL

static void check(const char *original, int expected) {
    char buf[sizeof(EXPECTED)];
    int fd = open("user.reg", O_RDWR | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    assert(fd >= 0 && write(fd, original, strlen(original)) == (ssize_t)strlen(original));
    close(fd);
    assert(tld_low_prefs(".") == expected);
    assert(!tld_low_prefs("."));
    fd = open("user.reg", O_RDONLY | O_NOFOLLOW);
    assert(fd >= 0 && read(fd, buf, sizeof(buf)) == sizeof(EXPECTED) - 1);
    assert(!memcmp(buf, EXPECTED, sizeof(EXPECTED) - 1));
    close(fd);
}
int main(void) {
    assert(!mkdir("private-prefix", 0700) && !chdir("private-prefix"));
    check(HEADER QUALITY "00000005\n" TAIL, 2);
    check(HEADER TAIL, 1);
    check(EXPECTED, 0);
    assert(!rename("user.reg", "backup") && !symlink("backup", "user.reg"));
    assert(tld_low_prefs(".") < 0);
    puts("PASS: TLD replace, scoped insert, idempotent read, preserved calibration, symlink rejection");
}

/* The process destructor is rooted even with GC. No launcher subsystem
 * should be initialized by a registry operation. */
void aotx_w72b_audio_destroy(aotx_w72b_audio_t *a) { abort(); }
void aotx_w72b_upscaler_destroy(aotx_w72b_upscaler_t *u) { abort(); }
void aotx_w72b_metrics_destroy(aotx_w72b_metrics_t *m) { abort(); }
