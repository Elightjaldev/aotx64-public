/* Local differential tests only, not a loader for untrusted native code.
 * Same packet layout as w1_host_x64.c. w20 returns the dynamic AF/OF mask. */
#include "rt_abi.h"
#include "rt_memfd.h"
#include <stdio.h>
#include <unistd.h>

extern uint32_t execute_a64(struct aotx_thread_context *, const void *);
#define STR1(n) #n
#define STR(n) STR1(n)
#define PAIR(op, n, m, off) #op " x" #n ",x" #m ",[x28,#" STR(AOTX_SPILL_GPR) "+" #off "]\n"
#define GPRS(op) PAIR(op,0,1,0) PAIR(op,2,3,16) PAIR(op,4,5,32) PAIR(op,6,7,48) \
                 PAIR(op,8,9,64) PAIR(op,10,11,80) PAIR(op,12,13,96) PAIR(op,14,15,112)
__asm__(
    ".text\n.globl execute_a64\n.type execute_a64,%function\nexecute_a64:\n"
    "stp x29,x30,[sp,#-96]!\nmov x29,sp\n"
    "stp x19,x20,[sp,#16]\nstp x21,x22,[sp,#32]\nstp x23,x24,[sp,#48]\n"
    "stp x25,x26,[sp,#64]\nstp x27,x28,[sp,#80]\n"
    "mov x28,x0\nmov x16,x1\n"
    GPRS(ldp)
    "blr x16\n"
    GPRS(stp)
    "mov w0,w20\n"
    "ldp x19,x20,[sp,#16]\nldp x21,x22,[sp,#32]\nldp x23,x24,[sp,#48]\n"
    "ldp x25,x26,[sp,#64]\nldp x27,x28,[sp,#80]\nldp x29,x30,[sp],#96\nret\n"
    ".size execute_a64,.-execute_a64\n");

static int run(FILE *input, struct aotx_wx_arena *arena) {
    uint32_t count, words[16384];
    if (fread(&count, 4, 1, input) != 1 || count > 100000) return 2;
    if (aotx_check_no_rwx_maps() != 0) return 3;
    const uint64_t header = 0;
    if (fwrite(&header, 8, 1, stdout) != 1) return 4;
    for (uint32_t i = 0; i < count; ++i) {
        struct aotx_thread_context ctx = {.magic=AOTX_CTX_MAGIC, .abi_version=AOTX_ABI_VERSION,
                                          .cf_style=AOTX_CF_DIRTY};
        uint32_t size;
        if (fread(&size, 4, 1, input) != 1 || !size || size % 4 || size > sizeof(words) ||
            fread(&ctx.eflags_mat, 4, 1, input) != 1 ||
            fread(ctx.spill_gpr, sizeof(ctx.spill_gpr), 1, input) != 1 ||
            fread(words, size, 1, input) != 1 || words[size/4-1] != 0xd65f03c0) return 5;
        if (aotx_wx_write(arena, 0, words, size)) return 6;
        aotx_icache_flush(arena->rx_base, size);
        uint32_t mask = execute_a64(&ctx, arena->rx_base);
        uint32_t meta[2] = {ctx.eflags_mat, mask};
        if (fwrite(ctx.spill_gpr, sizeof(ctx.spill_gpr), 1, stdout) != 1 ||
            fwrite(meta, sizeof(meta), 1, stdout) != 1) return 7;
    }
    return fflush(stdout) || aotx_check_no_rwx_maps() != 0;
}

int main(int argc, char **argv) {
    alarm(60);
    FILE *input = argc == 2 ? fopen(argv[1], "rb") : stdin;
    if (!input) return 8;
    struct aotx_wx_arena arena;
    if (aotx_wx_arena_create(&arena, 65536)) return 9;
    int rc = run(input, &arena);
    aotx_wx_arena_destroy(&arena);
    fclose(input);
    return rc;
}
