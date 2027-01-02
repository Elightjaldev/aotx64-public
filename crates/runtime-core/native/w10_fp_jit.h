/* Included in the translator, not its x64 output. D16/D17 are scratch;
 * X20/X21 index st(0)/st(i), X27 addresses the per-thread file, X22/X24
 * retain the exact RIP and EA until all potentially faulting accesses retire. */
#define FJ(ins) jb_emit(b, ins)
#define FJ_MEM(op, r, field, size)                                                                           \
    FJ((op) | ((offsetof(struct w10_fp, field) / (size)) << 10) | (27 << 5) | (r))
#define FH(r, field) FJ_MEM(0x79400000u, r, field, 2)
#define SH(r, field) FJ_MEM(0x79000000u, r, field, 2)
#define FB(r, field) FJ_MEM(0x39400000u, r, field, 1)
#define SB(r, field) FJ_MEM(0x39000000u, r, field, 1)
/* W14-PERF-JIT+OS: X87_NO80BITS gate (Game Fast only; default false preserves Strict exact FCW). */
static _Atomic bool g_w10_fp_no80bits = false;
static _Atomic uint64_t g_w10_fp_no80bits_elided = 0u;
static inline void w10_fp_jit_no80bits(bool enable) {
    atomic_store_explicit(&g_w10_fp_no80bits, enable, memory_order_release);
}
static inline bool w10_fp_jit_get_no80bits(void) {
    return atomic_load_explicit(&g_w10_fp_no80bits, memory_order_acquire);
}
static inline uint64_t w10_fp_jit_no80bits_elided(void) {
    return atomic_load_explicit(&g_w10_fp_no80bits_elided, memory_order_relaxed);
}
static void em_fp_base(struct jbuf *b) {
    _Static_assert(W62_FP32_OFFSET < 4096, "context offset");
    FJ(0x91000000u | (W62_FP32_OFFSET << 10) | (JR_CTX << 5) | 27);
}
static void em_fp_top(struct jbuf *b) {
    SB(20, top);
    FH(16, sw);
    FJ(0x33150a90u /* bfi w16,w20,#11,#3 */);
    SH(16, sw);
}
static int em_mm32(struct jbuf *b, struct xcur *c, unsigned seg, uint64_t off) {
    uint8_t op;
    struct xrm m;
    if (xc_u8(c, &op))
        return 0;
    if (op == 0x77) {
        em_fp_base(b);
        em_imm64(b, 16, 65535);
        SH(16, tw);
        return 1;
    }
    unsigned neon = 0;
    switch (op) {
    case 0x6e:
    case 0x7e:
    case 0x6f:
    case 0x7f:
        break;
    case 0xfc:
    case 0xfd:
    case 0xfe:
        neon = 0x0e318610u /* add v16.8b,v16.8b,v17.8b */ | ((op & 3) << 22);
        break;
    case 0xf8:
    case 0xf9:
    case 0xfa:
        neon = 0x2e318610u /* sub v16.8b,v16.8b,v17.8b */ | ((op & 3) << 22);
        break;
    case 0xd4:
        neon = 0x5ef18610u /* add d16,d16,d17 */;
        break;
    case 0xfb:
        neon = 0x7ef18610u /* sub d16,d16,d17 */;
        break;
    case 0xdb:
        neon = 0x0e311e10u /* and v16.8b,v16.8b,v17.8b */;
        break;
    case 0xeb:
        neon = 0x0eb11e10u /* orr v16.8b,v16.8b,v17.8b */;
        break;
    case 0xef:
        neon = 0x2e311e10u /* eor v16.8b,v16.8b,v17.8b */;
        break;
    default:
        return 0;
    }
    if (xdec_rm(c, 0, seg, &m))
        return 0;
    struct jmem jm = {0};
    unsigned dst = m.reg, bytes = (op == 0x6e || op == 0x7e) ? 4 : 8;
    if (m.is_mem) {
        em_cur_rip(b, off);
        em_addr_tso(b, &m, xc_rip(c), &jm);
    }
    em_fp_base(b);
    if (op == 0x7e || op == 0x7f) {
        FJ(0xf9400370u | (m.reg << 10));
        if (m.is_mem)
            em_store_m(b, 16, bytes, jm);
        else if (op == 0x7e)
            em_movr(b, 0, m.rm, 16);
        else {
            dst = m.rm;
            FJ(0xf9000370u | (dst << 10));
        }
        if (op == 0x7e || m.is_mem)
            dst = 8;
    } else {
        if (m.is_mem) {
            em_load_m(b, 16, bytes, jm);
            FJ(0x9e670211u /* fmov d17,x16 */);
        } else if (op == 0x6e)
            FJ(0x1e270011u | (m.rm << 5)); /* fmov s17,wN */
        else
            FJ(0xfd400371u | (m.rm << 10));
        if (neon) {
            FJ(0xfd400370u | (dst << 10));
            FJ(neon);
        }
        FJ(0xfd000370u | (dst << 10) | (!neon));
    }
    if (dst < 8) {
        FB(16, raw);
        em_imm64(b, 17, 1u << dst);
        FJ(0x2a110210u /* orr w16,w16,w17 */);
        SB(16, raw);
    }
    em_movr(b, 0, 20, 31);
    em_fp_top(b);
    SH(31, tw);
    return 1;
}
#define GUARD(cond)                                                                                          \
    do {                                                                                                     \
        slow[n++] = b->len;                                                                                  \
        FJ(cond);                                                                                            \
    } while (0)
static int em_x8732(struct jbuf *b, struct xcur *c, unsigned op, unsigned seg, uint64_t off,
                    struct jexit_rec exits[2], uint8_t *nx) {
    struct xrm m;
    struct jmem jm = {0};
    uint8_t mod;
    struct xcur peek = *c;
    if (xc_u8(&peek, &mod) || xdec_rm(c, 0, seg, &m))
        return 0;
    if (op == 0xdf && mod == 0xe0) {
        em_fp_base(b);
        FH(16, sw);
        em_wr16(b, 0, 16);
        return 1;
    }
    unsigned sub = m.reg, mem = m.is_mem, i = m.rm;
    int integer = op == 0xdf || op == 0xdb;
    int load = (mem && (op == 0xd9 || op == 0xdd || integer) && !sub) || (mem && op == 0xdf && sub == 5) ||
               (!mem && op == 0xd9 && !sub);
    int store = (mem && (op == 0xd9 || op == 0xdd) && (sub == 2 || sub == 3)) ||
                (mem && integer && (sub == 3 || (op == 0xdf && sub == 7))) ||
                (!mem && op == 0xdd && (sub == 2 || sub == 3));
    int arith = (op == 0xd8 || op == 0xdc || (!mem && op == 0xde)) && sub != 2 && sub != 3;
    int swap = !mem && op == 0xd9 && sub == 1;
    int cmp = !mem && integer && (sub == 5 || sub == 6);
    int unary = op == 0xd9 && (mod == 0xe0 || mod == 0xe1 || mod == 0xfa);
    if (!(load || store || arith || swap || cmp || unary))
        return 0;
    int pop = (store && sub != 2) || (arith && op == 0xde) || (cmp && op == 0xdf);
    unsigned bytes = op == 0xdf ? (sub >= 5 ? 8 : 2) : op == 0xdd || op == 0xdc ? 8 : 4;
    unsigned slow[12], n = 0;
    em_cur_rip(b, off);
    if (mem)
        em_addr_tso(b, &m, xc_rip(c), &jm);
    em_fp_base(b);
    FB(20, top);
    FB(16, raw);
    GUARD(0x35000010u); /* MMX still aliased */
    // Guard normal operands, never speculate through an empty or special tag.
    if (!load) {
        FH(16, tw);
        FJ(0x531f7a91u /* lsl w17,w20,#1 */);
        FJ(0x1ad12610u /* lsr w16,w16,w17 */);
        FJ(0x7200061fu /* tst w16,#3 */);
        GUARD(0x54000001u);
        FJ(0xfc747b70u /* ldr d16,[x27,x20,lsl #3] */);
    }
    if (!mem && !unary) {
        FJ(0x11000295u /* add w21,w20,#0 */ | (i << 10));
        FJ(0x12000ab5u /* and w21,w21,#7 */);
        if (!store) {
            FH(16, tw);
            FJ(0x531f7ab1u /* lsl w17,w21,#1 */);
            FJ(0x1ad12610u /* lsr w16,w16,w17 */);
            FJ(0x7200061fu /* tst w16,#3 */);
            GUARD(0x54000001u);
            FJ(0xfc757b71u /* ldr d17,[x27,x21,lsl #3] */);
        }
    }
    if (load) {
        FJ(0x51000694u /* sub w20,w20,#1 */);
        FJ(0x12000a94u /* and w20,w20,#7 */);
        FH(16, tw);
        FJ(0x531f7a91u /* lsl w17,w20,#1 */);
        FJ(0x1ad12610u /* lsr w16,w16,w17 */);
        FJ(0x12000610u /* and w16,w16,#3 */);
        FJ(0x71000e1fu /* cmp w16,#3 */);
        GUARD(0x54000001u);
    }
    if (mem && !store) {
        em_load_m(b, 16, bytes, jm);
        if (integer) {
            if (bytes == 2)
                FJ(0x13003e10u /* sxth w16,w16 */);
            FJ(bytes == 8 ? 0x9e620211u /* scvtf d17,x16 */ : 0x1e620211u /* scvtf d17,w16 */);
        } else if (bytes == 4) {
            FJ(0x1e270211u /* fmov s17,w16 */);
            FJ(0x1e22c231u /* fcvt d17,s17 */);
        } else
            FJ(0x9e670211u /* fmov d17,x16 */);
        if (arith) {
            FJ(0x9e660230u /* fmov x16,d17 */);
            FJ(0xd374fa10u /* ubfx x16,x16,#52,#11 */);
            FJ(0x51000610u /* sub w16,w16,#1 */);
            FJ(0x711ffa1fu /* cmp w16,#2046 */);
            GUARD(0x54000002u);
        }
    }
    if (mem && store) {
        if (integer) { /* CVT only when the rounded value fits. Other RCs replay in Strict. */
            if (!b->game || !w10_fp_jit_get_no80bits()) {
                FH(16, cw);
                FJ(0x7216061fu /* tst w16,#0xc00 */);
                GUARD(0x54000001u);
            } else {
                atomic_fetch_add_explicit(&g_w10_fp_no80bits_elided, 1u, memory_order_relaxed);
            }
            FJ(0x9e660210u /* fmov x16,d16 */);
            FJ(0xd374fa10u /* ubfx x16,x16,#52,#11 */);
            FJ(0x7100021fu /* cmp w16,#0 */ | ((1023 + 8 * bytes - 2) << 10));
            GUARD(0x54000002u);
            FJ(0x9e600210u /* fcvtns x16,d16 */);
        } else if (bytes == 4) {
            FJ(0x1e624211u /* fcvt s17,d16 */);
            FJ(0x1e260230u /* fmov w16,s17 */);
        } else
            FJ(0x9e660210u /* fmov x16,d16 */);
        em_store_m(b, 16, bytes, jm);
    } else if (cmp) {
        FJ(0x1e712200u /* fcmp d16,d17 */);
        FJ(0x1a9f57f0u /* cset w16,mi */);
        FJ(0x1a9f17f1u /* cset w17,eq */);
        FJ(0x2a111a10u /* orr w16,w16,w17,lsl #6 */);
        em_imm64(b, 17, 0x8d5);
        FJ(0x0a310273u /* bic w19,w19,w17 */);
        FJ(0x2a100273u /* orr w19,w19,w16 */);
    } else if (swap) {
        FJ(0xfc357b70u /* str d16,[x27,x21,lsl #3] */);
        FJ(0xfc347b71u /* str d17,[x27,x20,lsl #3] */);
    } else {
        if (load)
            FJ(0x1e604230u /* fmov d16,d17 */);
        if (unary)
            FJ(mod == 0xe0   ? 0x1e614210u /* fneg d16,d16 */
               : mod == 0xe1 ? 0x1e60c210u /* fabs d16,d16 */
                             : 0x1e61c210u /* fsqrt d16,d16 */);
        if (arith) {
            static const uint32_t alu[] = {0x1e712a10u /* fadd d16,d16,d17 */,
                                           0x1e710a10u /* fmul d16,d16,d17 */,
                                           0,
                                           0,
                                           0x1e713a10u /* fsub d16,d16,d17 */,
                                           0x1e703a30u /* fsub d16,d17,d16 */,
                                           0x1e711a10u /* fdiv d16,d16,d17 */,
                                           0x1e701a30u /* fdiv d16,d17,d16 */};
            FJ(alu[sub]);
        }
        /* Results requiring non-valid tags go back through S1A. */
        FJ(0x9e660210u /* fmov x16,d16 */);
        FJ(0xd374fa10u /* ubfx x16,x16,#52,#11 */);
        FJ(0x51000610u /* sub w16,w16,#1 */);
        FJ(0x711ffa1fu /* cmp w16,#2046 */);
        GUARD(0x54000002u);
        int other = !mem && (store || (arith && op != 0xd8));
        FJ(other ? 0xfc357b70u /* str d16,[x27,x21,lsl #3] */ : 0xfc347b70u /* str d16,[x27,x20,lsl #3] */);
        if (load || store) {
            FJ(other ? 0x531f7ab0u /* lsl w16,w21,#1 */ : 0x531f7a90u /* lsl w16,w20,#1 */);
            em_imm64(b, 17, 3);
            FJ(0x1ad02231u /* lsl w17,w17,w16 */);
            FH(16, tw);
            FJ(0x0a310210u /* bic w16,w16,w17 */);
            SH(16, tw);
        }
    }
    if (pop) {
        FJ(0x531f7a90u /* lsl w16,w20,#1 */);
        em_imm64(b, 17, 3);
        FJ(0x1ad02231u /* lsl w17,w17,w16 */);
        FH(16, tw);
        FJ(0x2a110210u /* orr w16,w16,w17 */);
        SH(16, tw);
        FJ(0x11000694u /* add w20,w20,#1 */);
        FJ(0x12000a94u /* and w20,w20,#7 */);
    }
    if (load || cmp) {
        FH(16, sw);
        FJ(0x12167a10u /* bic w16,w16,#0x200 */);
        SH(16, sw);
    }
    if (load || pop)
        em_fp_top(b);
    em_imm64(b, 16, ((op & 7) << 8) | mod);
    SH(16, op);
    FJ_MEM(0xb9000000u, 22, fip, 4);
    FJ(0x79400370u | (((sizeof(struct w10_fp) + 2) / 2) << 10));
    SH(16, cs);
    if (mem) {
        FJ_MEM(0xb9000000u, 24, fdp, 4);
        FJ(0x79400370u | ((sizeof(struct w10_fp) / 2 + (seg == 0x64 ? 4 : seg == 0x65 ? 5 : 3)) << 10));
        SH(16, ds);
    }
    em_exit_chain(b, xc_rip(c), exits, nx);
    for (unsigned k = 0; k < n; k++)
        jb_patch19(b, slow[k], b->len - slow[k]);
    FJ(0x91000739u /* add x25,x25,#1 */);
    em_movr(b, 1, JR_NEXT, JR_CUR_RIP);
    em_movr(b, 1, JR_L0, JR_ZR);
    em_imm64(b, JR_T1, 2);
    em_dispatch(b, false);
    return 2;
}
#undef GUARD
#undef FJ
#undef FJ_MEM
#undef FH
#undef SH
#undef FB
#undef SB
