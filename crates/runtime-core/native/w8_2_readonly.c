/* Guard Wine Unix loader/server filesystem calls while D: is shared. Only
 * private destinations may change. Not a sandbox for arbitrary native code.
 * Check even descriptor-based metadata changes on read-only handles. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static bool under(const char *path, const char *root) {
    return root && root[0] == '/' && !strncmp(path, root, strlen(root)) &&
           (!path[strlen(root)] || path[strlen(root)] == '/');
}
static bool writable(int fd, const char *name) {
    const char *files = getenv("AOTX_PRIVATE_FILES");
    if (!files)
        return true;
    if (!name || !*name)
        return false;
    if (!strcmp(name, "/dev/null") || !strcmp(name, "/dev/ashmem") || !strcmp(name, "/dev/kgsl-3d0"))
        return true;
    char path[PATH_MAX], resolved[PATH_MAX];
    int n = (*name == '/' || fd == AT_FDCWD) ? snprintf(path, sizeof(path), "%s", name)
                                             : snprintf(path, sizeof(path), "/proc/self/fd/%d/%s", fd, name);
    if (n <= 0 || n >= PATH_MAX)
        return false;
    if (!realpath(path, resolved)) {
        struct stat st;
        size_t plen = strlen(path);
        while (plen > 1u && path[plen - 1u] == '/') path[--plen] = '\0';
        if (errno != ENOENT || lstat(path, &st) == 0 || errno != ENOENT)
            return false;
        char *slash = strrchr(path, '/');
        if (slash)
            *slash = 0;
        if (!realpath(slash ? (path[0] ? path : "/") : ".", resolved))
            return false;
    }
    return under(resolved, files) || under(resolved, getenv("AOTX_PRIVATE_CACHE"));
}

#ifdef W82_HOST_TEST
int main(void) {
    char root[] = "/tmp/w82-XXXXXX", dest[] = "/tmp/w82-ext-XXXXXX";
    assert(mkdtemp(root) && mkdtemp(dest));
    int fd = open(root, O_RDONLY | O_DIRECTORY);
    assert(fd >= 0 && !setenv("AOTX_PRIVATE_FILES", root, 1));
    assert(!symlinkat(dest, fd, "alias") && !symlinkat("/missing", fd, "broken"));
    assert(writable(fd, "new") && !writable(fd, "../new") && !writable(fd, "alias/game") &&
           !writable(fd, "broken"));
    assert(!writable(AT_FDCWD, dest) && !writable(fd, "/storage/emulated/0/games") &&
           !under("/tmp/game2", "/tmp/game"));
    assert(!unlinkat(fd, "alias", 0) && !unlinkat(fd, "broken", 0) && !close(fd));
    assert(!rmdir(dest) && !rmdir(root));
    puts("PASS W82 private writes, traversal, dangling and escaping symlinks");
}
#else
#include <stdatomic.h>
static _Atomic unsigned ro_deny_logs;
static void ro_log_deny(const char *op, int fd, const char *p) {
    if (p && !strncmp(p, "/proc/", 6)) return;
    if (atomic_fetch_add_explicit(&ro_deny_logs, 1u, memory_order_relaxed) < 24u) {
        char cwd[256] = {0};
        if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), "?");
        fprintf(stderr, "w82_ro: EROFS op=%s fd=%d path=%s cwd=%s\n", op, fd, p ? p : "(null)", cwd);
    }
}
#define PUBLIC __attribute__((visibility("default")))
#define CHECK_WRITE(ok, err, op, fd, p)                                                                      \
    do {                                                                                                     \
        if (!(ok)) {                                                                                         \
            ro_log_deny((op), (fd), (p));                                                                    \
            errno = EROFS;                                                                                   \
            return err;                                                                                      \
        }                                                                                                    \
    } while (0)
#define NEXT_SYMBOLS(X) X(openat) X(fopen) X(unlink) X(rmdir) X(mkdir) X(rename) X(link) X(symlink) \
                        X(fchmod) X(futimens) X(fsetxattr) X(fremovexattr)
#ifdef W82_PREINIT_TEST
/* Exercise interposition before the ordinary constructor, as in Bionic. */
__attribute__((constructor(101))) static void early_open_test(void) {
    int fd = open("/proc/self/status", O_RDONLY);
    assert(fd >= 0 && !close(fd));
    FILE *f = fopen("/proc/self/status", "r");
    assert(f && !fclose(f));
}
#endif
/* Bionic's __libc_preinit can open /proc before our constructor runs.
 * Populate just that slot early, then eagerly resolve the remaining slots. */
#define REAL(fn) next_##fn()
#define DECLARE(fn)                                                               \
    static inline __typeof__(&fn) next_##fn(void) {                              \
        static _Atomic(__typeof__(&fn)) slot;                                     \
        __typeof__(&fn) p = atomic_load_explicit(&slot, memory_order_relaxed);    \
        if (__builtin_expect(!p, 0)) {                                            \
            p = (__typeof__(&fn))dlsym(RTLD_NEXT, #fn);                           \
            if (!p) abort();                                                      \
            atomic_store_explicit(&slot, p, memory_order_relaxed);                \
        }                                                                         \
        return p;                                                                 \
    }
NEXT_SYMBOLS(DECLARE)
#undef DECLARE
__attribute__((constructor)) static void resolve_libc(void) {
#define RESOLVE(fn) (void)REAL(fn);
    NEXT_SYMBOLS(RESOLVE)
#undef RESOLVE
}
#undef NEXT_SYMBOLS
#define CHECK_NAME(op, p) CHECK_WRITE(writable(AT_FDCWD, p), -1, op, AT_FDCWD, p)
static bool writable_fd(int fd) {
    char path[64];
    struct stat st;
    if (!getenv("AOTX_PRIVATE_FILES"))
        return true;
    if (fstat(fd, &st))
        return false;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
        return true;
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    return writable(AT_FDCWD, path);
}
PUBLIC int openat(int fd, const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
        CHECK_WRITE(writable(fd, p), -1, "openat", fd, p);
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return REAL(openat)(fd, p, flags, mode);
}
PUBLIC int open(const char *p, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return openat(AT_FDCWD, p, flags, mode);
}
PUBLIC FILE *fopen(const char *p, const char *mode) {
    if (*mode != 'r' || strchr(mode, '+'))
        CHECK_WRITE(writable(AT_FDCWD, p), NULL, "fopen", AT_FDCWD, p);
    return REAL(fopen)(p, mode);
}
PUBLIC int unlink(const char *p) {
    CHECK_NAME("unlink", p);
    return REAL(unlink)(p);
}
PUBLIC int rmdir(const char *p) {
    CHECK_NAME("rmdir", p);
    return REAL(rmdir)(p);
}
PUBLIC int mkdir(const char *p, mode_t m) {
    CHECK_NAME("mkdir", p);
    return REAL(mkdir)(p, m);
}
PUBLIC int rename(const char *a, const char *b) {
    CHECK_NAME("rename_a", a);
    CHECK_NAME("rename_b", b);
    return REAL(rename)(a, b);
}
PUBLIC int link(const char *a, const char *b) {
    CHECK_NAME("link_a", a);
    CHECK_NAME("link_b", b);
    return REAL(link)(a, b);
}
PUBLIC int symlink(const char *a, const char *b) {
    CHECK_NAME("symlink", b);
    return REAL(symlink)(a, b);
}
PUBLIC int fchmod(int fd, mode_t m) {
    CHECK_WRITE(writable_fd(fd), -1, "fchmod", fd, NULL);
    return REAL(fchmod)(fd, m);
}
PUBLIC int futimens(int fd, const struct timespec t[2]) {
    CHECK_WRITE(writable_fd(fd), -1, "futimens", fd, NULL);
    return REAL(futimens)(fd, t);
}
PUBLIC int fsetxattr(int fd, const char *n, const void *v, size_t len, int f) {
    CHECK_WRITE(writable_fd(fd), -1, "fsetxattr", fd, n);
    return REAL(fsetxattr)(fd, n, v, len, f);
}
PUBLIC int fremovexattr(int fd, const char *n) {
    CHECK_WRITE(writable_fd(fd), -1, "fremovexattr", fd, n);
    return REAL(fremovexattr)(fd, n);
}
#endif
