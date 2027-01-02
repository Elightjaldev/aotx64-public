#ifndef AOTX_W10_VA_H
#define AOTX_W10_VA_H
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/mman.h>

/* Keep normal ASLR and the kernel's choice of page alignment on the first
 * pass. A hint is never a guarantee. Never use MAP_FIXED or reserve guest VA. */
#define W10_VA_MIN UINT64_C(0x100000000)
/* AArch64 TBI/MTE: compare the address, but never strip a pointer's tag for
 * dereference or free. Use the same rule for injected Android VAs on host. */
static inline int w10_high_va(const void *p) {
    return ((uintptr_t)p & UINT64_C(0x00ffffffffffffff)) >= W10_VA_MIN;
}
static inline void *w10_map_off(const char *label, size_t size, int prot, int flags, int fd, off_t offset) {
    const int has_w = (prot & PROT_WRITE) != 0;
    const int has_x = (prot & PROT_EXEC) != 0;
    if (!size || offset < 0 || (flags & MAP_FIXED) || (has_w && has_x)) {
        errno = EINVAL; return MAP_FAILED;
    }
    const uintptr_t hints[] = {0, 8*W10_VA_MIN, 32*W10_VA_MIN, 2*W10_VA_MIN};
    for (unsigned i=0; i<sizeof(hints)/sizeof(hints[0]); ++i) {
        void *p=mmap((void *)hints[i], size, prot, flags, fd, offset);
        if (p==MAP_FAILED) {
            if (errno!=ENOMEM) return MAP_FAILED;
            continue;
        }
        if (w10_high_va(p)) {
            if (label && getenv("AOTX_VA_TRACE"))
                fprintf(stderr,"W10.va %s %zu %p pass=%u\n",label,size,p,i);
            return p;
        }
        if (munmap(p,size)) return MAP_FAILED;
    }
    errno=ENOMEM; return MAP_FAILED;
}
static inline void *w10_map(const char *label, size_t size, int prot, int flags, int fd) {
    return w10_map_off(label, size, prot, flags, fd, 0);
}
static inline void *w10_buffer(const char *name, size_t bytes) {
    void *p=w10_map(name,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1);
    return p==MAP_FAILED ? NULL : p;
}
static inline void w10_release(void *p, size_t bytes) {
    if (p) munmap(p,bytes);
}
/* Retain malloc/free ownership for variable-size transient files and tables.
 * Do not use realloc: its successful low return would lose the old allocation. */
static inline void *w10_checked_heap(void *p) {
    if (p && !w10_high_va(p)) { free(p); errno=ENOMEM; return NULL; }
    return p;
}
static inline void *w10_heap(size_t bytes) {
    return w10_checked_heap(malloc(bytes));
}
static inline void *w10_calloc(size_t count, size_t bytes) {
    return w10_checked_heap(calloc(count,bytes));
}
#endif
