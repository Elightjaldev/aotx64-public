/*
 * Regression MRE for Android 15 EROFS bug in aotx_dcache_ensure_dir()
 * (crates/runtime-core/native/w7_1_platform.c:921):
 *   On Android 15, `/` is mounted read-only and `/data/data` is SELinux-restricted,
 *   so calling mkdir("/data", 0700) returns EROFS (-30) or EACCES (-13) instead
 *   of EEXIST even when /data/data/<pkg>/files/dcache already exists or its
 *   immediate parent is writable.
 *
 * Link with: -Wl,--wrap=mkdir
 * Pre-fix: FAILS with rc=-30 (-EROFS).
 * Post-fix: PASSES all 4 cases (existing dir, new leaf dir, nested new dir,
 *           and symlink/non-dir rejection preserved).
 */
#define _GNU_SOURCE
#include "w7_1_platform.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern int __real_mkdir(const char *pathname, mode_t mode);

static char g_erofs_prefix[512];
static char g_eacces_prefix[512];

int __wrap_mkdir(const char *pathname, mode_t mode) {
    if (g_erofs_prefix[0] && strcmp(pathname, g_erofs_prefix) == 0) {
        errno = EROFS;
        return -1;
    }
    if (g_eacces_prefix[0] && strcmp(pathname, g_eacces_prefix) == 0) {
        errno = EACCES;
        return -1;
    }
    return __real_mkdir(pathname, mode);
}

int main(void) {
    char base[] = "/tmp/aotx_dcache_erofs_XXXXXX";
    if (!mkdtemp(base)) { perror("mkdtemp"); return 1; }

    char d_data[512], d_pkg[512], d_files[512], d_existing[512], d_new[512], d_nested[512];
    char d_sym[512], d_reg[512];
    snprintf(d_data,     sizeof(d_data),     "%s/data", base);
    snprintf(d_pkg,      sizeof(d_pkg),      "%s/data/pkg", base);
    snprintf(d_files,    sizeof(d_files),    "%s/data/pkg/files", base);
    snprintf(d_existing, sizeof(d_existing), "%s/data/pkg/files/dcache", base);
    snprintf(d_new,      sizeof(d_new),      "%s/data/pkg/files/dcache_new", base);
    snprintf(d_nested,   sizeof(d_nested),   "%s/data/pkg/files/sub/dcache_nested", base);
    snprintf(d_sym,      sizeof(d_sym),      "%s/data/pkg/files/dcache_sym", base);
    snprintf(d_reg,      sizeof(d_reg),      "%s/data/pkg/files/dcache_reg", base);

    if (__real_mkdir(d_data, 0700) != 0 ||
        __real_mkdir(d_pkg, 0700) != 0 ||
        __real_mkdir(d_files, 0700) != 0 ||
        __real_mkdir(d_existing, 0700) != 0 ||
        symlink(d_existing, d_sym) != 0) {
        perror("setup");
        return 1;
    }
    int fd = open(d_reg, O_CREAT | O_WRONLY, 0600);
    if (fd < 0) { perror("open reg"); return 1; }
    close(fd);

    /* Simulate Android 15: mkdir on parent '/data' fails EROFS, '/data/pkg' fails EACCES. */
    snprintf(g_erofs_prefix, sizeof(g_erofs_prefix), "%s", d_data);
    snprintf(g_eacces_prefix, sizeof(g_eacces_prefix), "%s", d_pkg);

    int rc = aotx_dcache_ensure_dir(d_existing);
    if (rc != 0) {
        fprintf(stderr, "FAIL case1 (existing dcache under EROFS parent): rc=%d\n", rc);
        return 1;
    }
    rc = aotx_dcache_ensure_dir(d_new);
    if (rc != 0) {
        fprintf(stderr, "FAIL case2 (new leaf dcache under EROFS parent): rc=%d\n", rc);
        return 1;
    }
    rc = aotx_dcache_ensure_dir(d_nested);
    if (rc != 0) {
        fprintf(stderr, "FAIL case3 (nested new dcache under EROFS/EACCES parent): rc=%d\n", rc);
        return 1;
    }
    rc = aotx_dcache_ensure_dir(d_sym);
    if (rc != -ELOOP) {
        fprintf(stderr, "FAIL case4a (symlink must return -ELOOP): rc=%d\n", rc);
        return 1;
    }
    rc = aotx_dcache_ensure_dir(d_reg);
    if (rc != -ENOTDIR) {
        fprintf(stderr, "FAIL case4b (regular file must return -ENOTDIR): rc=%d\n", rc);
        return 1;
    }

    /* Cleanup */
    char sub[512];
    snprintf(sub, sizeof(sub), "%s/data/pkg/files/sub", base);
    unlink(d_reg); unlink(d_sym);
    rmdir(d_nested); rmdir(sub); rmdir(d_new); rmdir(d_existing);
    rmdir(d_files); rmdir(d_pkg); rmdir(d_data); rmdir(base);

    printf("PASS fix_dcache_erofs: existing + leaf + nested under EROFS/EACCES + symlink/nondir ok\n");
    return 0;
}
