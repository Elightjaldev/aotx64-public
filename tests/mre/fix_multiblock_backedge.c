/* Regression MRE for TLD Game Fast steam_api64.dll UPX unpacker crash (Step 1 Bug 2):
 *   Root cause: crates/runtime-core/native/w6_2_jit.c:3507 (w62_jit_dfe_analyze) and :4020
 *   (w62_jit_compile_ir) assumed instruction k starts at info[k-1].end_pos.
 *   When multiblock=true and a forward JMP (or if/else JMP) skips over a byte range
 *   [info[k-1].end_pos, actual_start_pos(k)), a later backward Jcc targeting the skipped
 *   range (e.g. UPX `jmp .entry; .lit: inc rsi; mov [rdi],dl; inc rdi; .entry: ...; jb .lit`)
 *   falsely matched info[k-1].end_pos == info[n].back and emitted a broken internal back-edge
 *   to .entry instead of exiting to .lit — skipping literal copy & corrupting the bitstream.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w6_2_jit.c"

bool w62_jit_rmw_exec(struct aotx_thread_context *c, struct w62_jit_rmw d, uint64_t *e) {
    (void)c; (void)d; (void)e;
    return false;
}
bool w62_jit_begin_compile(void *t, uint64_t r) { (void)t; (void)r; return false; }
void w62_jit_end_compile(void) {}

static int fail(const char *msg) {
    fprintf(stderr, "FAIL fix_multiblock_backedge: %s\n", msg);
    return 1;
}

int main(void) {
    w62_jit_game(true);
    w62_jit_multiblock(true);
    w62_jit_peephole(false);
    w62_jit_callret(0);
    w62_jit_flagm(0);

    /* Case 1: Exact steam_api64.dll UPX unpacker bytes from RVA 0x2d8089..0x2d80a7:
     *   +0x00: 41 5b             pop r11
     *   +0x02: eb 08             jmp +8          (end_pos=0x04, forward=0x0c)
     *   +0x04: 48 ff c6          inc rsi         (SKIPPED by jmp +8!)
     *   +0x07: 88 17             mov [rdi], dl
     *   +0x09: 48 ff c7          inc rdi
     *   +0x0c: 8a 16             mov dl, [rsi]   (actual start_pos=0x0c, NOT 0x04!)
     *   +0x0e: 01 db             add ebx, ebx
     *   +0x10: 75 0a             jne +10         (local diamond -> +0x1c)
     *   +0x12: 8b 1e             mov ebx, [rsi]
     *   +0x14: 48 83 ee fc       sub rsi, -4
     *   +0x18: 11 db             adc ebx, ebx
     *   +0x1a: 8a 16             mov dl, [rsi]
     *   +0x1c: 72 e6             jb -26          (target = 0x1e - 26 = 0x04 == skipped .lit!)
     */
    static const uint8_t upx_code[] = {
        0x41, 0x5b,
        0xeb, 0x08,
        0x48, 0xff, 0xc6,
        0x88, 0x17,
        0x48, 0xff, 0xc7,
        0x8a, 0x16,
        0x01, 0xdb,
        0x75, 0x0a,
        0x8b, 0x1e,
        0x48, 0x83, 0xee, 0xfc,
        0x11, 0xdb,
        0x8a, 0x16,
        0x72, 0xe6,
        0x90, 0x90
    };
    const uint64_t rip = 0x5ff3e08089ULL;
    const uint64_t exec_lo = 0x5ff3e08000ULL, exec_hi = 0x5ff3e09000ULL;

    struct dfe_insn info[W62_JIT_MAX_INSNS];
    uint8_t skip[W62_JIT_MAX_INSNS], fuse[W62_JIT_MAX_INSNS];
    int entry_kills = 0;
    uint32_t last_merge = 0, joins = 0;
    uint32_t n = w62_jit_dfe_analyze(rip, upx_code, sizeof(upx_code), info, skip, fuse,
                                     &entry_kills, true, true, true, NULL, 0,
                                     &last_merge, &joins);
    if (n == 0) return fail("case1: dfe_analyze returned 0");
    if (info[n - 1].has_back && info[n - 1].has_target) {
        fprintf(stderr, "case1: BOGUS back-edge linked! jb target=0x%x matched insn k=%u (end_pos=0x%x)\n",
                (unsigned)info[n - 1].back, (unsigned)info[n - 1].target,
                (unsigned)info[info[n - 1].target].end_pos);
        return fail("case1: backward Jcc into skipped JMP hole falsely linked to post-JMP insn");
    }

    struct jbuf jb;
    uint32_t guest_len = 0, dfe_elided = 0;
    uint8_t self_loop = 0, n_exits = 0;
    struct jexit_rec exits[2];
    struct w62_jit_host_memop host_ops[W62_JIT_MAX_INSNS];
    uint32_t insns = w62_jit_compile_ir(rip, exec_lo, exec_hi, upx_code, sizeof(upx_code),
                                        0, false, NULL, 0, &jb, &guest_len, &self_loop,
                                        exits, &n_exits, &dfe_elided, host_ops);
    if (!insns) return fail("case1: compile_ir returned 0");
    if (jb.back_edges_linked != 0)
        return fail("case1: compile_ir emitted bogus internal back-edge");
    bool found_lit_exit = false;
    for (uint8_t e = 0; e < n_exits; ++e) {
        if (exits[e].target_rip == rip + 0x04ULL) found_lit_exit = true;
    }
    if (!found_lit_exit)
        return fail("case1: missing external exit to rip+0x04 (.lit)");

    /* Case 2: True backward loop AFTER a forward JMP join MUST still link to the real loop head:
     *   +0x00: eb 03          jmp +3          (end_pos=0x02, forward=0x05)
     *   +0x02: 90 90 90       nop; nop; nop   (dead hole)
     *   +0x05: 83 c0 01       add eax, 1      (actual start_pos=0x05!)
     *   +0x08: 83 e9 01       sub ecx, 1
     *   +0x0b: 75 f8          jne -8          (target = 0x0d - 8 = 0x05 == real loop head!)
     */
    static const uint8_t real_loop[] = {
        0xeb, 0x03,
        0x90, 0x90, 0x90,
        0x83, 0xc0, 0x01,
        0x83, 0xe9, 0x01,
        0x75, 0xf8,
        0xc3
    };
    const uint64_t rip2 = 0x5ff3e08100ULL;
    n = w62_jit_dfe_analyze(rip2, real_loop, sizeof(real_loop), info, skip, fuse,
                            &entry_kills, true, true, true, NULL, 0, &last_merge, &joins);
    if (n < 4) return fail("case2: dfe_analyze returned too few insns");
    if (!info[n - 1].has_back || !info[n - 1].has_target || info[n - 1].target != 1u) {
        fprintf(stderr, "case2: expected loop head k=1, got has_back=%u has_target=%u target=%u\n",
                (unsigned)info[n - 1].has_back, (unsigned)info[n - 1].has_target,
                (unsigned)info[n - 1].target);
        return fail("case2: real backward loop after forward JMP failed to link to true loop head");
    }

    insns = w62_jit_compile_ir(rip2, exec_lo, exec_hi, real_loop, sizeof(real_loop),
                               0, false, NULL, 0, &jb, &guest_len, &self_loop,
                               exits, &n_exits, &dfe_elided, host_ops);
    if (!insns || jb.back_edges_linked != 1u)
        return fail("case2: compile_ir did not emit internal back-edge for true loop after forward JMP");

    printf("PASS fix_multiblock_backedge: case1(upx_hole_no_false_loop) + case2(real_loop_after_jmp) ok\n");
    return 0;
}
