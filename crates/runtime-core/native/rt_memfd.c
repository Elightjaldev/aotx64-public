#include "rt_memfd.h"
#include <errno.h>
#include <linux/memfd.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

void aotx_wx_arena_destroy(struct aotx_wx_arena *arena) {
    if (!arena) return;
    if (arena->size != 0) {
        if (arena->rx_base != MAP_FAILED) munmap((void *)arena->rx_base, arena->size);
        if (arena->rw_base != MAP_FAILED) munmap(arena->rw_base, arena->size);
        if (arena->fd >= 0) close(arena->fd);
    }
    *arena = (struct aotx_wx_arena){.fd = -1};
}

int aotx_wx_arena_create(struct aotx_wx_arena *out, size_t min_bytes) {
    if (!out) return -EINVAL;
    *out = (struct aotx_wx_arena){.fd = -1};
    if (!min_bytes) return -EINVAL;
    errno = 0;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return errno ? -errno : -EINVAL;
    size_t pad = ((size_t)page - min_bytes % page) % page;
    if (min_bytes > INT64_MAX - pad) return -EOVERFLOW;
    size_t size = min_bytes + pad;
    int fd = (int)syscall(__NR_memfd_create, "aotx-code", MFD_CLOEXEC);
    if (fd < 0) return -errno;
    struct aotx_wx_arena arena = {fd, size, MAP_FAILED, MAP_FAILED};
    if (ftruncate(fd, (off_t)size) < 0) goto fail;
    arena.rw_base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (arena.rw_base == MAP_FAILED) goto fail;
    arena.rx_base = mmap(NULL, size, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    if (arena.rx_base == MAP_FAILED) goto fail;
    *out = arena;
    return 0;
fail: {
        int err = errno;
        aotx_wx_arena_destroy(&arena);
        return -err;
    }
}

static inline uint64_t read_ctr(void) {
    uint64_t value;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(value));
    return value;
}

static void clean_data(uintptr_t start, size_t len, uint64_t ctr) {
    if (ctr & (1ULL << 28)) return; /* IDC */
    size_t line = 4UL << ((ctr >> 16) & 15);
    uintptr_t last = (start + len - 1) & ~(line - 1);
    for (uintptr_t p = start & ~(line - 1);; p += line) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        if (p == last) break;
    }
}

int aotx_wx_write(struct aotx_wx_arena *arena, size_t off, const void *src, size_t len) {
    if (!arena || !src || !len || off > arena->size || len > arena->size - off)
        return -EINVAL;
    unsigned char *dst = (unsigned char *)arena->rw_base + off;
    memcpy(dst, src, len);
    clean_data((uintptr_t)dst, len, read_ctr());
    return 0;
}

void aotx_icache_flush(const void *rx_addr, size_t len) {
    uintptr_t start = (uintptr_t)rx_addr;
    if (!len || start > UINTPTR_MAX - (len - 1)) return;
    uint64_t ctr = read_ctr();
    clean_data(start, len, ctr);
    __asm__ volatile("dsb ish" ::: "memory");
    if (!(ctr & (1ULL << 29))) { /* DIC */
        size_t line = 4UL << (ctr & 15);
        uintptr_t last = (start + len - 1) & ~(line - 1);
        for (uintptr_t p = start & ~(line - 1);; p += line) {
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
            if (p == last) break;
        }
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

int aotx_check_no_rwx_maps(void) {
    FILE *maps = fopen("/proc/self/maps", "re");
    if (!maps) return -errno;
    int count = 0;
    char line[512];
    while (fgets(line, sizeof(line), maps)) {
        char perms[5];
        if (sscanf(line, "%*[0-9a-f]-%*[0-9a-f] %4s", perms) != 1) {
            count = -EIO;
            break;
        }
        if (!strcmp(perms, "rwxp")) ++count;
        if (!strcmp(perms, "rwxs")) { count = -EACCES; break; }
        /* Skip a long pathname, not the next mapping. */
        if (!strchr(line, '\n')) {
            int c;
            do { c = fgetc(maps); } while (c != EOF && c != '\n');
        }
    }
    if (ferror(maps)) count = -EIO;
    fclose(maps);
    return count;
}
