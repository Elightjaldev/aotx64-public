#ifndef AOTX_RT_MEMFD_H
#define AOTX_RT_MEMFD_H
#include <stddef.h>

struct aotx_wx_arena {
    int fd;
    size_t size;
    void *rw_base;
    const void *rx_base;
};

int aotx_wx_arena_create(struct aotx_wx_arena *out, size_t min_bytes);
void aotx_wx_arena_destroy(struct aotx_wx_arena *arena);
/* Clean dirty lines through the writer alias before publishing at the RX VA. */
int aotx_wx_write(struct aotx_wx_arena *arena, size_t off, const void *src, size_t len);
void aotx_icache_flush(const void *rx_addr, size_t len);
int aotx_check_no_rwx_maps(void);
#endif
