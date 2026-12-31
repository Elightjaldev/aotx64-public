#ifndef AOTX_RT_SIG_H
#define AOTX_RT_SIG_H
#include <stdint.h>

struct aotx_signal_result {
    int caught, signo, ran_on_altstack, has_fpsimd, neon_ok, has_esr;
    uint64_t fault_addr, pc, pstate, sp, esr;
};

/* Single-threaded smoke binary only. Temporarily installs process-wide actions. */
int aotx_signal_probe(struct aotx_signal_result *out);
#endif
