#ifndef AOTX_W10_WOW64_H
#define AOTX_W10_WOW64_H
#include "w6_2_unixlib.h"
#include "w10_fp.h"
/* Append-only unixlib entry. No native CONTEXT or host pointers cross this ABI. */
enum { W62_MODE_X86_32 = 0x014c };
enum w10_op { W10_PROCESS, W10_THREAD, W10_SIM, W10_FLUSH, W10_RESET, W10_TERM, W10_SYSCALL, W10_SIM_TRACE, W10_RUN, W10_DETACH, W10_RECOVER };
struct w10_call {
    uint32_t mode, op, eip, esp, fs_base, bop, eax, args;
    uint64_t wow64_init, wow64_sim_enter, wow64_syscall_exit;
};
_Static_assert(sizeof(struct w10_call)==56,"WoW64 CPU call ABI");
/* Only W10_SIM_TRACE carries this suffix; older operations keep their ABI. */
struct w10_trace { struct w10_call call; uint8_t bytes[16]; };
/* Native-independent, no PE pointers. XMM0..7 use FXSAVE offset 160. */
enum { W10_NT_CONTINUE=0x43, W10_NT_CONTINUE_EX=0x75, W10_NT_TERMINATE_PROCESS=0x2c };
struct w10_run {
    struct w10_call call;
    uint32_t g[8], flags, mxcsr, fault, access, interpreter;
    uint16_t seg[6];
    struct w10_fp fp;
    uint8_t xmm[8][16];
    uint64_t blocks, steps;
};
#endif
