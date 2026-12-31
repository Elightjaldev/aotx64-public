/* Stage 1B: Deterministic ARM64 Baseline JIT basic-block emitter over rt_memfd
 * dual-map RW+RX (INV-1 zero x18/w18, INV-2 x4 vs sp, INV-5 W^X, INV-6 I-Cache
 * flush, INV-8 deterministic position-independent codegen & epoch eviction). */
#include "w4_1_stage1.h"
#include <string.h>

#define JIT_MAX_BLOCK_WORDS 512U
#define JIT_MAX_BLOCK_INSNS 32U

/* Reserved scratch ARM64 registers (NEVER x18!). */
enum {
    R_T0    = 16,
    R_T1    = 17,
    R_FLAGS = 19,
    R_NEXT  = 20,
    R_L0    = 21,
    R_L1    = 22,
    R_L2    = 23,
    R_ADDR  = 24,
    R_LOOP  = 25,
    R_CTX   = 28,
    R_ZR    = 31,
};

struct jit_buf {
    uint32_t words[JIT_MAX_BLOCK_WORDS];
    uint32_t len;
    int err;
};

static inline void check_not_x18(struct jit_buf *b, uint8_t r) {
    if (r == 18u)
        b->err = 1;
}

static void emit(struct jit_buf *b, uint32_t w) {
    if (b->err || b->len >= JIT_MAX_BLOCK_WORDS) {
        b->err = 1;
        return;
    }
    b->words[b->len++] = w;
}

static void patch_branch_word(struct jit_buf *b, uint32_t idx, uint32_t mask) {
    if (!b->err && idx < JIT_MAX_BLOCK_WORDS)
        b->words[idx] |= mask;
    else
        b->err = 1;
}

/* Emit deterministic 64-bit constant into rd (1..4 instructions, never x18). */
static void emit_mov_imm64(struct jit_buf *b, uint8_t rd, uint64_t val) {
    check_not_x18(b, rd);
    emit(b, 0xD2800000U | (((uint32_t)(val & 0xFFFFU)) << 5) | rd);
    for (uint32_t hw = 1; hw < 4; hw++) {
        uint32_t part = (uint32_t)((val >> (hw * 16u)) & 0xFFFFU);
        if (part != 0u)
            emit(b, 0xF2800000U | (hw << 21) | (part << 5) | rd);
    }
}

static void emit_mov_reg(struct jit_buf *b, int is64, uint8_t rd, uint8_t rm) {
    check_not_x18(b, rd);
    check_not_x18(b, rm);
    uint32_t sf = is64 ? 0x80000000U : 0U;
    emit(b, sf | 0x2A0003E0U | ((uint32_t)rm << 16) | rd);
}

static void emit_alu_rr(struct jit_buf *b, int is64, uint32_t base_op,
                        uint8_t rd, uint8_t rn, uint8_t rm) {
    check_not_x18(b, rd);
    check_not_x18(b, rn);
    check_not_x18(b, rm);
    uint32_t sf = is64 ? 0x80000000U : 0U;
    emit(b, sf | base_op | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | rd);
}

static void emit_ubfx64(struct jit_buf *b, uint8_t rd, uint8_t rn,
                        uint32_t lsb, uint32_t width) {
    check_not_x18(b, rd);
    check_not_x18(b, rn);
    uint32_t imms = lsb + width - 1u;
    emit(b, 0xD3400000U | (lsb << 16) | (imms << 10) | ((uint32_t)rn << 5) | rd);
}

/* Materialize ARM64 NZCV into w19 (SF/ZF/OF/CF + bit 1) without altering NZCV.
 * mode: 0 = ADD (CF=C), 1 = SUB/CMP (CF=!C), 2 = LOGIC (CF=0, OF=0),
 *       3 = INC/DEC (preserve old CF from w19, update SF/ZF/OF). */
static void emit_mat_flags(struct jit_buf *b, int mode) {
    if (mode == 3) {
        emit_ubfx64(b, R_L1, R_FLAGS, 0, 1); /* old CF -> x22 */
    }
    emit(b, 0xD53B4200U | R_T0);                    /* mrs x16, nzcv */
    emit(b, 0x52800040U | R_FLAGS);                 /* movz w19, #2 */
    emit_ubfx64(b, R_T1, R_T0, 31, 1);              /* N -> x17 */
    emit(b, 0x2A001C00U | ((uint32_t)R_T1 << 16) | ((uint32_t)R_FLAGS << 5) |
                R_FLAGS);                           /* orr w19, w19, w17, lsl #7 */
    emit_ubfx64(b, R_T1, R_T0, 30, 1);              /* Z -> x17 */
    emit(b, 0x2A001800U | ((uint32_t)R_T1 << 16) | ((uint32_t)R_FLAGS << 5) |
                R_FLAGS);                           /* orr w19, w19, w17, lsl #6 */
    if (mode != 2) {
        emit_ubfx64(b, R_T1, R_T0, 28, 1);          /* V -> x17 */
        emit(b, 0x2A002C00U | ((uint32_t)R_T1 << 16) |
                    ((uint32_t)R_FLAGS << 5) | R_FLAGS); /* orr w19, w19, w17, lsl #11 */
    }
    if (mode == 0 || mode == 1) {
        emit_ubfx64(b, R_T1, R_T0, 29, 1);          /* C -> x17 */
        if (mode == 1) {
            emit(b, 0x52800020U | R_L0);            /* movz w21, #1 */
            emit_alu_rr(b, 0, 0x4A000000U, R_T1, R_T1, R_L0); /* eor w17, w17, w21 */
        }
        emit_alu_rr(b, 0, 0x2A000000U, R_FLAGS, R_FLAGS, R_T1);
    } else if (mode == 3) {
        emit_alu_rr(b, 0, 0x2A000000U, R_FLAGS, R_FLAGS, R_L1);
    }
}

/* Extended Stage 1 retains the full arithmetic flags. The older NZCV-only
 * profile has a frozen byte stream. Save a^b before an aliased write, and
 * keep the CMP result in scratch instead of discarding it into ZR. */
static void emit_low_flags(struct jit_buf *b, uint8_t result, int arithmetic) {
    if (arithmetic) {
        emit_alu_rr(b, 0, 0x4A000000U, R_T0, R_L2, result);
        emit_ubfx64(b, R_T0, R_T0, 4, 1);
        emit_alu_rr(b, 0, 0x2A001000U, R_FLAGS, R_FLAGS, R_T0);
    }
    /* Even parity of the low byte. Higher bits cannot reach bit zero. */
    emit_alu_rr(b, 0, 0x4A401000U, R_T0, result, result); /* eor ... lsr #4 */
    emit_alu_rr(b, 0, 0x4A400800U, R_T0, R_T0, R_T0);
    emit_alu_rr(b, 0, 0x4A400400U, R_T0, R_T0, R_T0);
    emit_alu_rr(b, 0, 0x2A200000U, R_T0, R_ZR, R_T0); /* mvn */
    emit_ubfx64(b, R_T0, R_T0, 0, 1);
    emit_alu_rr(b, 0, 0x2A000800U, R_FLAGS, R_FLAGS, R_T0);
    /* Preserve DF (bit 10) from ctx->df_flag (+0x64) across flag-setting ALU ops. */
    emit(b, 0xB9406790U); /* ldr w16, [x28, #0x64] */
    emit(b, 0x2A102A73U); /* orr w19, w19, w16, lsl #10 */
}

/* Evaluate x86 condition code cc from w19 into w16 (0 or 1). */
static void emit_eval_cc(struct jit_buf *b, uint8_t cc) {
    switch (cc >> 1) {
    case 0: /* O: OF */
        emit_ubfx64(b, R_T0, R_FLAGS, 11, 1);
        break;
    case 1: /* B/C: CF */
        emit_ubfx64(b, R_T0, R_FLAGS, 0, 1);
        break;
    case 2: /* E/Z: ZF */
        emit_ubfx64(b, R_T0, R_FLAGS, 6, 1);
        break;
    case 3: /* BE: CF | ZF */
        emit_ubfx64(b, R_T0, R_FLAGS, 0, 1);
        emit_ubfx64(b, R_T1, R_FLAGS, 6, 1);
        emit_alu_rr(b, 0, 0x2A000000U, R_T0, R_T0, R_T1);
        break;
    case 4: /* S: SF */
        emit_ubfx64(b, R_T0, R_FLAGS, 7, 1);
        break;
    case 5: /* P: PF */
        emit_ubfx64(b, R_T0, R_FLAGS, 2, 1);
        break;
    case 6: /* L: SF ^ OF */
        emit_ubfx64(b, R_T0, R_FLAGS, 7, 1);
        emit_ubfx64(b, R_T1, R_FLAGS, 11, 1);
        emit_alu_rr(b, 0, 0x4A000000U, R_T0, R_T0, R_T1);
        break;
    case 7: /* LE: ZF | (SF ^ OF) */
        emit_ubfx64(b, R_T0, R_FLAGS, 7, 1);
        emit_ubfx64(b, R_T1, R_FLAGS, 11, 1);
        emit_alu_rr(b, 0, 0x4A000000U, R_T0, R_T0, R_T1);
        emit_ubfx64(b, R_T1, R_FLAGS, 6, 1);
        emit_alu_rr(b, 0, 0x2A000000U, R_T0, R_T0, R_T1);
        break;
    }
    if (cc & 1u) {
        emit(b, 0x52800020U | R_T1);                          /* movz w17, #1 */
        emit_alu_rr(b, 0, 0x4A000000U, R_T0, R_T0, R_T1);     /* eor w16, w16, #1 */
    }
}

static void emit_exit_to(struct jit_buf *b, uint64_t next_rip) {
    emit_mov_imm64(b, R_NEXT, next_rip);
    emit(b, 0xD65F03C0U); /* ret */
}

/* W5-F1: When eng->jit_enforce_data_bounds is enabled (HODLL64), verify that
 * [addr, addr + width) stays inside [jit_data_base, jit_data_base + jit_data_size)
 * before any load, store, or guest RSP update (INV-3). On out-of-bounds, exit
 * cleanly with next_rip = 0 (unmapped sentinel) so Stage 1 returns -EFAULT. */
static void emit_check_data_bounds(struct jit_buf *b,
                                   const struct aotx_s1_engine *eng,
                                   uint8_t addr_reg, uint64_t width) {
    if (!eng->jit_enforce_data_bounds)
        return;
    if (width == 0 || width > eng->jit_data_size) {
        emit_exit_to(b, 0ULL);
        return;
    }
    uint64_t max_off = eng->jit_data_size - width;
    emit_mov_imm64(b, R_T0, eng->jit_data_base);
    emit_alu_rr(b, 1, 0x4B000000U, R_T0, addr_reg, R_T0); /* sub x16, addr_reg, x16 */
    emit_mov_imm64(b, R_T1, max_off);
    emit_alu_rr(b, 1, 0x6B000000U, R_ZR, R_T0, R_T1);     /* cmp x16, x17 */
    uint32_t br_ok = b->len;
    emit(b, 0x54000009U);                                 /* b.ls +ok (unsigned <=) */
    emit_exit_to(b, 0ULL);
    int32_t fwd = (int32_t)b->len - (int32_t)br_ok;
    patch_branch_word(b, br_ok, ((uint32_t)fwd & 0x7FFFFU) << 5);
    /* A multi-region envelope may have holes. Tighten the existing window
     * check to the union of complete RW spans; never cross a region edge. */
    if (eng->ymm_ext && eng->region_count > 2 && !eng->jit_alias_size) {
        uint32_t hit[AOTX_S1_MAX_REGIONS], count = 0;
        for (unsigned i = 0; i < eng->region_count; ++i) {
            const struct aotx_s1_region *r = eng->regions + i;
            unsigned rw = AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE;
            if ((r->perms & rw) != rw || r->size < width) continue;
            emit_mov_imm64(b, R_T0, r->base);
            emit_alu_rr(b, 1, 0x4B000000U, R_T0, addr_reg, R_T0);
            emit_mov_imm64(b, R_T1, r->size - width);
            emit_alu_rr(b, 1, 0x6B000000U, R_ZR, R_T0, R_T1);
            hit[count++] = b->len;
            emit(b, 0x54000009U);
        }
        emit_exit_to(b, 0ULL);
        for (unsigned i = 0; i < count; ++i)
            patch_branch_word(b, hit[i], (b->len - hit[i]) << 5);
    }
}

/* ---- Bounded guest fetch & ModRM decoder for JIT ---- */

static int jit_check_exec(const struct aotx_s1_engine *eng, uint64_t addr,
                          size_t len) {
    for (uint32_t i = 0; i < eng->region_count; i++) {
        const struct aotx_s1_region *r = &eng->regions[i];
        if ((r->perms & AOTX_S1_MEM_EXEC) != AOTX_S1_MEM_EXEC)
            continue;
        if (addr >= r->base && len <= r->size && (addr - r->base) <= r->size - len)
            return 1;
    }
    return 0;
}

struct jcur {
    const struct aotx_s1_engine *eng;
    uint64_t rip;
    uint8_t n;
};

static int jc_u8(struct jcur *c, uint8_t *out) {
    if (c->n >= 15u || !jit_check_exec(c->eng, c->rip, 1))
        return -1;
    memcpy(out, (const void *)(uintptr_t)c->rip, 1);
    c->rip += 1ULL;
    c->n++;
    return 0;
}

static int jc_u32(struct jcur *c, uint32_t *out) {
    uint8_t b[4];
    for (int i = 0; i < 4; i++) {
        if (jc_u8(c, &b[i]) != 0)
            return -1;
    }
    *out = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
    return 0;
}

static int jc_u64(struct jcur *c, uint64_t *out) {
    uint32_t lo = 0, hi = 0;
    if (jc_u32(c, &lo) != 0 || jc_u32(c, &hi) != 0)
        return -1;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return 0;
}

struct jmodrm {
    uint8_t mod, reg, rm;
    int is_mem, rip_rel, has_base, has_index;
    uint8_t base_reg, index_reg, scale;
    int32_t disp;
};

static int jit_decode_modrm(struct jcur *c, uint8_t rex, struct jmodrm *m) {
    memset(m, 0, sizeof(*m));
    uint8_t b = 0;
    if (jc_u8(c, &b) != 0)
        return -1;
    m->mod = b >> 6;
    m->reg = ((b >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
    uint8_t rm_low = b & 7u;
    m->rm = rm_low | ((rex & 1u) ? 8u : 0u);
    if (m->mod == 3u)
        return 0;

    m->is_mem = 1;
    int disp_bytes = 0;
    if (rm_low == 4u) {
        uint8_t sib = 0;
        if (jc_u8(c, &sib) != 0)
            return -1;
        m->scale = sib >> 6;
        uint8_t idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u);
        uint8_t bl = sib & 7u;
        if (idx != 4u) {
            m->has_index = 1;
            m->index_reg = idx;
        }
        if (m->mod == 0u && bl == 5u) {
            disp_bytes = 4;
        } else {
            m->has_base = 1;
            m->base_reg = bl | ((rex & 1u) ? 8u : 0u);
        }
    } else if (m->mod == 0u && rm_low == 5u) {
        m->rip_rel = 1;
        disp_bytes = 4;
    } else {
        m->has_base = 1;
        m->base_reg = m->rm;
    }
    if (m->mod == 1u)
        disp_bytes = 1;
    else if (m->mod == 2u)
        disp_bytes = 4;
    if (disp_bytes == 1) {
        uint8_t d8 = 0;
        if (jc_u8(c, &d8) != 0) return -1;
        m->disp = (int8_t)d8;
    } else if (disp_bytes == 4) {
        uint32_t d32 = 0;
        if (jc_u32(c, &d32) != 0) return -1;
        m->disp = (int32_t)d32;
    }
    return 0;
}

/* Compute effective guest memory address into R_ADDR (x24). */
static void emit_addr(struct jit_buf *b, const struct jmodrm *m,
                      uint64_t next_rip) {
    uint64_t base_imm = (uint64_t)(int64_t)m->disp;
    if (m->rip_rel)
        base_imm += next_rip;
    emit_mov_imm64(b, R_ADDR, base_imm);
    if (m->has_base)
        emit_alu_rr(b, 1, 0x0B000000U, R_ADDR, R_ADDR, m->base_reg);
    if (m->has_index) {
        check_not_x18(b, m->index_reg);
        emit(b, 0x8B000000U | ((uint32_t)m->index_reg << 16) |
                    ((uint32_t)m->scale << 10) | ((uint32_t)R_ADDR << 5) | R_ADDR);
    }
}

/* ---- JIT Cache Management (rt_memfd dual-map RW+RX, INV-5 / INV-6 / INV-8) ---- */

int aotx_s1_jit_init(struct aotx_s1_jit_cache *cache, size_t arena_bytes,
                     uint32_t max_slots, uint8_t *dump_buf, size_t dump_cap) {
    if (!cache || !arena_bytes || !max_slots || max_slots > AOTX_S1_MAX_JIT_SLOTS)
        return -1;
    memset(cache, 0, sizeof(*cache));
    if (aotx_wx_arena_create(&cache->arena, arena_bytes) != 0)
        return -1;
    cache->max_slots = max_slots;
    cache->cache_epoch = 1ULL;
    cache->dump_buf = dump_buf;
    cache->dump_cap = dump_cap;
    cache->enabled = 1;
    return 0;
}

void aotx_s1_jit_destroy(struct aotx_s1_jit_cache *cache) {
    if (!cache)
        return;
    aotx_wx_arena_destroy(&cache->arena);
    cache->enabled = 0;
}

void aotx_s1_jit_reset_stats(struct aotx_s1_jit_cache *cache) {
    if (!cache)
        return;
    cache->compiles = 0;
    cache->hits = 0;
    cache->evictions = 0;
    cache->dump_len = 0;
}

const void *aotx_s1_jit_lookup(const struct aotx_s1_jit_cache *cache,
                               uint64_t guest_rip) {
    if (!cache || !cache->enabled)
        return NULL;
    for (uint32_t i = 0; i < cache->slot_count; i++) {
        if (cache->slots[i].guest_rip == guest_rip &&
            cache->slots[i].epoch == cache->cache_epoch) {
            return (const uint8_t *)cache->arena.rx_base + cache->slots[i].arena_off;
        }
    }
    return NULL;
}

static int jit_vex(struct jit_buf *, struct jcur *, unsigned, uint64_t);

/* Compile one basic block (with fast self-loop support!) from start_rip into ARM64. */
const void *aotx_s1_jit_compile_block(struct aotx_s1_jit_cache *cache,
                                      const struct aotx_s1_engine *eng,
                                      struct aotx_thread_context *ctx,
                                      uint64_t start_rip) {
    if (!cache || !cache->enabled || !eng)
        return NULL;

    struct jit_buf jb;
    memset(&jb, 0, sizeof(jb));

    /* Reserve 1 instruction at word 0 for loop iteration bound (MOVZ x25, #4096). */
    emit(&jb, 0xD2820000U | R_LOOP); /* movz x25, #4096 */
    uint32_t loop_top = jb.len;

    uint64_t cur_rip = start_rip;
    uint64_t logical_bias = 0ULL;
    if (eng->jit_enforce_data_bounds && eng->jit_alias_size &&
        start_rip >= eng->jit_alias_base &&
        start_rip - eng->jit_alias_base < eng->jit_alias_size) {
        logical_bias = eng->jit_guest_base - eng->jit_alias_base;
    }
    uint32_t compiled_insns = 0;
    int terminated = 0;

    while (compiled_insns < JIT_MAX_BLOCK_INSNS && !jb.err) {
        struct jcur jc = {eng, cur_rip, 0};
        uint8_t op = 0, rex = 0;
        int op16 = 0, unsupported = 0;
        for (;;) {
            if (jc_u8(&jc, &op) != 0) {
                unsupported = 1;
                break;
            }
            if (op == 0x66u) {
                op16 = 1;
            } else if ((op & 0xF0u) == 0x40u) {
                rex = op;
                if (jc_u8(&jc, &op) != 0) {
                    unsupported = 1;
                    break;
                }
                break;
            } else {
                break;
            }
        }
        if (unsupported || op16)
            break;

        int is64 = (rex & 8u) != 0;
        struct jmodrm m;

        if (!rex && (op == 0xc4 || op == 0xc5 || op == 0xf3)) {
            if (!jit_vex(&jb, &jc, op, logical_bias)) break;
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* 0x90 NOP */
        if (op == 0x90u && !(rex & 1u)) {
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* Two-byte: BSWAP (0F C8..CF), MOVZX byte/word (0F B6/B7), Jcc rel32 (0F 80..8F) */
        if (op == 0x0Fu) {
            uint8_t op2 = 0;
            if (jc_u8(&jc, &op2) != 0)
                break;
            if (op2 >= 0xC8u && op2 <= 0xCFu) {
                uint8_t r = (op2 - 0xC8u) | ((rex & 1u) ? 8u : 0u);
                check_not_x18(&jb, r);
                emit(&jb, (is64 ? 0xDAC00C00U : 0x5AC00800U) |
                              ((uint32_t)r << 5) | r);
                cur_rip = jc.rip;
                compiled_insns++;
                continue;
            }
            if (op2 == 0xB6u || op2 == 0xB7u) {
                if (jit_decode_modrm(&jc, rex, &m) != 0 || !m.is_mem)
                    break;
                emit_addr(&jb, &m, jc.rip + logical_bias);
                emit_check_data_bounds(&jb, eng, R_ADDR, op2 == 0xB6u ? 1ULL : 2ULL);
                check_not_x18(&jb, m.reg);
                emit(&jb, (op2 == 0xB6u ? 0x39400000U : 0x79400000U) |
                              ((uint32_t)R_ADDR << 5) | m.reg);
                cur_rip = jc.rip;
                compiled_insns++;
                continue;
            }
            if (op2 >= 0x80u && op2 <= 0x8Fu) {
                uint32_t rel = 0;
                if (jc_u32(&jc, &rel) != 0)
                    break;
                uint64_t target = jc.rip + (uint64_t)(int64_t)(int32_t)rel;
                emit_eval_cc(&jb, op2 & 0x0fu);
                if (target == start_rip) {
                    /* Hot self-loop! If cond==0 -> exit fallthrough; else dec x25 & loop. */
                    uint32_t br_not_taken = jb.len;
                    emit(&jb, 0x34000000U | R_T0); /* cbz w16, +fallthrough */
                    emit(&jb, 0xD1000400U | ((uint32_t)R_LOOP << 5) | R_LOOP); /* sub x25,x25,#1 */
                    int32_t back = (int32_t)loop_top - (int32_t)jb.len;
                    emit(&jb, 0xB5000000U | (((uint32_t)back & 0x7FFFFU) << 5) | R_LOOP);
                    emit_exit_to(&jb, start_rip + logical_bias); /* loop budget hit: yield cleanly */
                    int32_t fwd = (int32_t)jb.len - (int32_t)br_not_taken;
                    patch_branch_word(&jb, br_not_taken, ((uint32_t)fwd & 0x7FFFFU) << 5);
                    emit_exit_to(&jb, jc.rip + logical_bias);
                } else {
                    uint32_t br_not_taken = jb.len;
                    emit(&jb, 0x34000000U | R_T0); /* cbz w16, +fallthrough */
                    emit_exit_to(&jb, target + logical_bias);
                    int32_t fwd = (int32_t)jb.len - (int32_t)br_not_taken;
                    patch_branch_word(&jb, br_not_taken, ((uint32_t)fwd & 0x7FFFFU) << 5);
                    emit_exit_to(&jb, jc.rip + logical_bias);
                }
                compiled_insns++;
                terminated = 1;
                break;
            }
            break;
        }

        /* MOV r, imm32/64 (B8..BF) */
        if (op >= 0xB8u && op <= 0xBFu) {
            uint8_t r = (op - 0xB8u) | ((rex & 1u) ? 8u : 0u);
            uint64_t imm = 0;
            if (is64) {
                if (jc_u64(&jc, &imm) != 0) break;
            } else {
                uint32_t v = 0;
                if (jc_u32(&jc, &v) != 0) break;
                imm = v;
            }
            emit_mov_imm64(&jb, r, imm);
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* MOV r/m, r (89), MOV r, r/m (8B), LEA (8D) */
        if (op == 0x89u || op == 0x8Bu || op == 0x8Du) {
            if (jit_decode_modrm(&jc, rex, &m) != 0)
                break;
            if (op == 0x8Du) {
                if (!m.is_mem) break;
                emit_addr(&jb, &m, jc.rip + logical_bias);
                emit_mov_reg(&jb, is64, m.reg, R_ADDR);
            } else if (!m.is_mem) {
                if (op == 0x89u)
                    emit_mov_reg(&jb, is64, m.rm, m.reg);
                else
                    emit_mov_reg(&jb, is64, m.reg, m.rm);
            } else {
                emit_addr(&jb, &m, jc.rip + logical_bias);
                emit_check_data_bounds(&jb, eng, R_ADDR, is64 ? 8ULL : 4ULL);
                check_not_x18(&jb, m.reg);
                if (op == 0x89u) {
                    emit(&jb, (is64 ? 0xF9000000U : 0xB9000000U) |
                                  ((uint32_t)R_ADDR << 5) | m.reg);
                } else {
                    emit(&jb, (is64 ? 0xF9400000U : 0xB9400000U) |
                                  ((uint32_t)R_ADDR << 5) | m.reg);
                }
            }
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* ALU r/m, r (01/09/21/29/31/39) and r, r/m (03/0B/23/2B/33/3B) */
        if (op == 0x01u || op == 0x03u || op == 0x09u || op == 0x0Bu ||
            op == 0x21u || op == 0x23u || op == 0x29u || op == 0x2Bu ||
            op == 0x31u || op == 0x33u || op == 0x39u || op == 0x3Bu) {
            if (jit_decode_modrm(&jc, rex, &m) != 0)
                break;
            uint8_t alu = op >> 3; /* 0=ADD,1=OR,4=AND,5=SUB,6=XOR,7=CMP */
            int reg_dst = (op & 2u) != 0;
            if (m.is_mem && !reg_dst && alu != 7u)
                break; /* keep mem-RMW in interp */
            uint8_t lhs = reg_dst ? m.reg : m.rm;
            uint8_t rhs = reg_dst ? m.rm : m.reg;
            if (m.is_mem) {
                emit_addr(&jb, &m, jc.rip + logical_bias);
                emit_check_data_bounds(&jb, eng, R_ADDR, is64 ? 8ULL : 4ULL);
                emit(&jb, (is64 ? 0xF9400000U : 0xB9400000U) |
                              ((uint32_t)R_ADDR << 5) | R_L0);
                if (reg_dst) rhs = R_L0;
                else lhs = R_L0;
            }
            int arithmetic = alu == 0 || alu == 5 || alu == 7;
            uint8_t result = alu == 7 ? (eng->ymm_ext ? R_ADDR : R_ZR) : lhs;
            if (eng->ymm_ext && arithmetic) emit_alu_rr(&jb, 0, 0x4A000000U, R_L2, lhs, rhs);
            if (alu == 0u) {
                emit_alu_rr(&jb, is64, 0x2B000000U, lhs, lhs, rhs); /* ADDS */
                emit_mat_flags(&jb, 0);
            } else if (alu == 5u) {
                emit_alu_rr(&jb, is64, 0x6B000000U, lhs, lhs, rhs); /* SUBS */
                emit_mat_flags(&jb, 1);
            } else if (alu == 7u) {
                emit_alu_rr(&jb, is64, 0x6B000000U, result, lhs, rhs); /* CMP */
                emit_mat_flags(&jb, 1);
            } else {
                uint32_t lop = (alu == 1u) ? 0x2A000000U
                               : (alu == 4u) ? 0x0A000000U
                                             : 0x4A000000U;
                emit_alu_rr(&jb, is64, lop, lhs, lhs, rhs);
                emit_alu_rr(&jb, is64, 0x6A000000U, R_ZR, lhs, lhs); /* TST for N/Z */
                emit_mat_flags(&jb, 2);
            }
            if (eng->ymm_ext) emit_low_flags(&jb, result, arithmetic);
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* Group 1 ALU r, imm8/imm32 (81/83) */
        if (op == 0x81u || op == 0x83u) {
            if (jit_decode_modrm(&jc, rex, &m) != 0 || m.is_mem)
                break;
            uint64_t imm = 0;
            if (op == 0x83u) {
                uint8_t v = 0;
                if (jc_u8(&jc, &v) != 0) break;
                imm = (uint64_t)(int64_t)(int8_t)v;
            } else {
                uint32_t v = 0;
                if (jc_u32(&jc, &v) != 0) break;
                imm = (uint64_t)(int64_t)(int32_t)v;
            }
            uint8_t alu = m.reg & 7u;
            if (alu == 2u || alu == 3u)
                break; /* ADC/SBB -> interp */
            emit_mov_imm64(&jb, R_L0, imm);
            int arithmetic = alu == 0 || alu == 5 || alu == 7;
            uint8_t result = alu == 7 ? (eng->ymm_ext ? R_ADDR : R_ZR) : m.rm;
            if (eng->ymm_ext && arithmetic) emit_alu_rr(&jb, 0, 0x4A000000U, R_L2, m.rm, R_L0);
            if (alu == 0u) {
                emit_alu_rr(&jb, is64, 0x2B000000U, m.rm, m.rm, R_L0);
                emit_mat_flags(&jb, 0);
            } else if (alu == 5u) {
                emit_alu_rr(&jb, is64, 0x6B000000U, m.rm, m.rm, R_L0);
                emit_mat_flags(&jb, 1);
            } else if (alu == 7u) {
                emit_alu_rr(&jb, is64, 0x6B000000U, result, m.rm, R_L0);
                emit_mat_flags(&jb, 1);
            } else {
                uint32_t lop = (alu == 1u) ? 0x2A000000U
                               : (alu == 4u) ? 0x0A000000U
                                             : 0x4A000000U;
                emit_alu_rr(&jb, is64, lop, m.rm, m.rm, R_L0);
                emit_alu_rr(&jb, is64, 0x6A000000U, R_ZR, m.rm, m.rm);
                emit_mat_flags(&jb, 2);
            }
            if (eng->ymm_ext) emit_low_flags(&jb, result, arithmetic);
            cur_rip = jc.rip;
            compiled_insns++;
            continue;
        }

        /* Group 2 ROL/ROR/SHL/SHR r, imm8 (C1) */
        if (op == 0xC1u) {
            /* This legacy fast path does not materialize shift flags. */
            if (eng->ymm_ext) break;
            if (jit_decode_modrm(&jc, rex, &m) != 0 || m.is_mem)
                break;
            uint8_t cnt = 0;
            if (jc_u8(&jc, &cnt) != 0)
                break;
            uint8_t sub = m.reg & 7u;
            unsigned bits = is64 ? 64u : 32u;
            unsigned c = cnt & (bits - 1u);
            if (sub == 0u || sub == 1u || sub == 4u || sub == 5u) {
                if (c != 0u) {
                    if (sub == 0u) { /* ROL -> ROR by (bits - c) */
                        emit_mov_imm64(&jb, R_L0, bits - c);
                        emit_alu_rr(&jb, is64, 0x1AC02C00U, m.rm, m.rm, R_L0);
                    } else if (sub == 1u) { /* ROR */
                        emit_mov_imm64(&jb, R_L0, c);
                        emit_alu_rr(&jb, is64, 0x1AC02C00U, m.rm, m.rm, R_L0);
                    } else if (sub == 4u) { /* SHL */
                        emit_mov_imm64(&jb, R_L0, c);
                        emit_alu_rr(&jb, is64, 0x1AC02000U, m.rm, m.rm, R_L0);
                    } else { /* SHR */
                        emit_mov_imm64(&jb, R_L0, c);
                        emit_alu_rr(&jb, is64, 0x1AC02400U, m.rm, m.rm, R_L0);
                    }
                } else if (!is64) {
                    emit_mov_reg(&jb, 0, m.rm, m.rm);
                }
                cur_rip = jc.rip;
                compiled_insns++;
                continue;
            }
            break;
        }

        /* Group 5 INC/DEC r (FF /0, /1) */
        if (op == 0xFFu) {
            if (jit_decode_modrm(&jc, rex, &m) != 0 || m.is_mem)
                break;
            uint8_t sub = m.reg & 7u;
            if (sub == 0u || sub == 1u) {
                emit_mov_imm64(&jb, R_L0, 1ULL);
                if (eng->ymm_ext) emit_alu_rr(&jb, 0, 0x4A000000U, R_L2, m.rm, R_L0);
                emit_alu_rr(&jb, is64, sub == 0u ? 0x2B000000U : 0x6B000000U,
                            m.rm, m.rm, R_L0);
                emit_mat_flags(&jb, 3);
                if (eng->ymm_ext) emit_low_flags(&jb, m.rm, 1);
                cur_rip = jc.rip;
                compiled_insns++;
                continue;
            }
            break;
        }

        /* Jcc rel8 (70..7F) */
        if (op >= 0x70u && op <= 0x7Fu) {
            uint8_t rel8 = 0;
            if (jc_u8(&jc, &rel8) != 0)
                break;
            uint64_t target = jc.rip + (uint64_t)(int64_t)(int8_t)rel8;
            emit_eval_cc(&jb, op & 0x0fu);
            if (target == start_rip) {
                uint32_t br_not_taken = jb.len;
                emit(&jb, 0x34000000U | R_T0); /* cbz w16, +fallthrough */
                emit(&jb, 0xD1000400U | ((uint32_t)R_LOOP << 5) | R_LOOP);
                int32_t back = (int32_t)loop_top - (int32_t)jb.len;
                emit(&jb, 0xB5000000U | (((uint32_t)back & 0x7FFFFU) << 5) | R_LOOP);
                emit_exit_to(&jb, start_rip + logical_bias);
                int32_t fwd = (int32_t)jb.len - (int32_t)br_not_taken;
                patch_branch_word(&jb, br_not_taken, ((uint32_t)fwd & 0x7FFFFU) << 5);
                emit_exit_to(&jb, jc.rip + logical_bias);
            } else {
                uint32_t br_not_taken = jb.len;
                emit(&jb, 0x34000000U | R_T0);
                emit_exit_to(&jb, target + logical_bias);
                int32_t fwd = (int32_t)jb.len - (int32_t)br_not_taken;
                patch_branch_word(&jb, br_not_taken, ((uint32_t)fwd & 0x7FFFFU) << 5);
                emit_exit_to(&jb, jc.rip + logical_bias);
            }
            compiled_insns++;
            terminated = 1;
            break;
        }

        /* JMP rel8 (EB) / JMP rel32 (E9) */
        if (op == 0xEBu || op == 0xE9u) {
            int64_t rel = 0;
            if (op == 0xEBu) {
                uint8_t r8 = 0;
                if (jc_u8(&jc, &r8) != 0) break;
                rel = (int8_t)r8;
            } else {
                uint32_t r32 = 0;
                if (jc_u32(&jc, &r32) != 0) break;
                rel = (int32_t)r32;
            }
            emit_exit_to(&jb, jc.rip + logical_bias + (uint64_t)rel);
            compiled_insns++;
            terminated = 1;
            break;
        }

        /* CALL rel32 (E8) -> push next_rip to guest x4, exit to target */
        if (op == 0xE8u) {
            uint32_t r32 = 0;
            if (jc_u32(&jc, &r32) != 0)
                break;
            if (eng->jit_enforce_data_bounds) {
                emit(&jb, 0xD1002080U | R_ADDR); /* sub x24, x4, #8 */
                emit_check_data_bounds(&jb, eng, R_ADDR, 8ULL);
            }
            emit_mov_imm64(&jb, R_L0, jc.rip + logical_bias);
            emit(&jb, 0xF81F8080U | R_L0); /* stur x21, [x4, #-8] */
            emit(&jb, 0xD1002084U);        /* sub x4, x4, #8 */
            emit_exit_to(&jb, jc.rip + logical_bias + (uint64_t)(int64_t)(int32_t)r32);
            compiled_insns++;
            terminated = 1;
            break;
        }

        /* RET (C3) -> pop [x4] into x20, x4 += 8, ret */
        if (op == 0xC3u) {
            if (eng->jit_enforce_data_bounds)
                emit_check_data_bounds(&jb, eng, 4, 8ULL);
            emit(&jb, 0xF9400080U | R_NEXT); /* ldr x20, [x4] */
            emit(&jb, 0x91002084U);          /* add x4, x4, #8 */
            emit(&jb, 0xD65F03C0U);          /* ret */
            compiled_insns++;
            terminated = 1;
            break;
        }

        /* Any other instruction stops the JIT basic block cleanly. */
        break;
    }

    if (compiled_insns == 0u || jb.err)
        return NULL;

    if (!terminated) {
        emit_exit_to(&jb, cur_rip + logical_bias);
    }
    if (jb.err)
        return NULL;

    size_t code_bytes = (size_t)jb.len * 4u;
    size_t aligned_bytes = (code_bytes + 15u) & ~15u;
    if (aligned_bytes > cache->arena.size)
        return NULL;

    /* Deterministic whole-arena epoch eviction when slots or bytes fill up! */
    if (cache->slot_count >= cache->max_slots ||
        cache->write_cursor + aligned_bytes > cache->arena.size) {
        cache->evictions++;
        cache->cache_epoch++;
        cache->slot_count = 0;
        cache->write_cursor = 0;
        if (ctx)
            ctx->smc_epoch = cache->cache_epoch;
    }

    size_t off = cache->write_cursor;
    if (aotx_wx_write(&cache->arena, off, jb.words, code_bytes) != 0)
        return NULL;
    const void *rx_pc = (const uint8_t *)cache->arena.rx_base + off;
    aotx_icache_flush(rx_pc, code_bytes); /* INV-6 */

    cache->write_cursor = off + aligned_bytes;
    cache->slots[cache->slot_count++] =
        (struct aotx_s1_jit_slot){start_rip, off, code_bytes, cache->cache_epoch};
    cache->compiles++;

    if (cache->dump_buf && cache->dump_len + code_bytes <= cache->dump_cap) {
        memcpy(cache->dump_buf + cache->dump_len, jb.words, code_bytes);
        cache->dump_len += code_bytes;
    }
    return rx_pc;
}

/* Extended leaf blocks: no calls, no guest state committed before the last
 * possible fault. R_LOOP remains live across all operations in a self loop. */
static void jit_bmi(struct jit_buf *b, struct vx x, const struct jmodrm *m) {
    enum vx_kind k = x.op->kind;
    unsigned w = x.w, bits = x.unit * 8, dst = m->reg;
    if (m->is_mem)
        emit(b, (w ? 0xf9400000u : 0xb9400000u) | (R_ADDR << 5) | R_L1);
    else
        emit_mov_reg(b, w, R_L1, m->rm);
    emit_mov_reg(b, w, R_L0, x.v);
    int flags = k == VX_Andn || k == VX_Bls || k == VX_Tzcnt || k == VX_Bextr || k == VX_Bzhi;
    if (flags) emit_mov_reg(b, 0, R_NEXT, R_ZR);
    switch (k) {
    case VX_Andn: emit_alu_rr(b, w, 0x0a200000, R_L2, R_L1, R_L0); break;
    case VX_Tzcnt:
    case VX_Bls:
        emit_alu_rr(b, w, 0x6b000000, R_ZR, R_L1, R_ZR);
        emit(b, 0x1a9f07e0 | ((k != VX_Bls || dst != 3) << 12) | R_NEXT); /* cset eq/ne */
        if (k == VX_Tzcnt) {
            emit(b, (w ? 0xdac00000u : 0x5ac00000u) | (R_L1 << 5) | R_L2);
            emit(b, (w ? 0xdac01000u : 0x5ac01000u) | (R_L2 << 5) | R_L2);
        } else {
            if (dst == 3)
                emit_alu_rr(b, w, 0x4b000000, R_T0, R_ZR, R_L1);
            else {
                emit_mov_imm64(b, R_T0, 1);
                emit_alu_rr(b, w, 0x4b000000, R_T0, R_L1, R_T0);
            }
            emit_alu_rr(b, w, dst == 2 ? 0x4a000000 : 0x0a000000, R_L2, R_L1, R_T0);
            dst = x.v;
        }
        break;
    case VX_Bzhi:
    case VX_Bextr:
        emit_ubfx64(b, R_T0, R_L0, 0, 8);
        emit_mov_imm64(b, R_T1, bits);
        emit_alu_rr(b, 0, 0x6b000000, R_ZR, R_T0, R_T1);
        if (k == VX_Bzhi)
            emit(b, 0x1a9f37e0 | R_NEXT); /* cset hs */
        else {
            emit_alu_rr(b, w, 0x1ac02400, R_L1, R_L1, R_T0);
            emit_alu_rr(b, w, 0x1a803000, R_L1, R_L1, R_ZR);
            emit_ubfx64(b, R_T0, R_L0, 8, 8);
            emit_alu_rr(b, 0, 0x6b000000, R_ZR, R_T0, R_T1);
        }
        emit_mov_imm64(b, R_T1, UINT64_MAX);
        emit_alu_rr(b, w, 0x1ac02000, R_T1, R_T1, R_T0);
        emit_alu_rr(b, w, 0x1a803000, R_T1, R_T1, R_ZR);
        emit_alu_rr(b, w, 0x0a200000, R_L2, R_L1, R_T1);
        break;
    case VX_Mulx:
        emit_alu_rr(b, 1, w ? 0x1b007c00 : 0x1ba07c00, R_T0, 2, R_L1);
        if (w)
            emit_alu_rr(b, 1, 0x1bc07c00, R_L2, 2, R_L1);
        else
            emit_ubfx64(b, R_L2, R_T0, 32, 32);
        emit_mov_reg(b, w, x.v, R_T0);
        break;
    default:
        if (k == VX_Rorx) emit_mov_imm64(b, R_L0, x.imm);
        emit_alu_rr(b, w,
                    k == VX_Sarx   ? 0x1ac02800
                    : k == VX_Shlx ? 0x1ac02000
                    : k == VX_Shrx ? 0x1ac02400
                                   : 0x1ac02c00,
                    R_L2, R_L1, R_L0);
    }
    if (flags) {
        emit_mov_imm64(b, R_T0, 0x8d5);
        emit_alu_rr(b, 0, 0x0a200000, R_FLAGS, R_FLAGS, R_T0);
        emit_alu_rr(b, 0, 0x2a000000, R_FLAGS, R_FLAGS, R_NEXT);
        emit_alu_rr(b, w, 0x6b000000, R_ZR, R_L2, R_ZR);
        emit(b, 0x1a9f17e0 | R_T0);
        emit_alu_rr(b, 0, 0x2a000000 | (6 << 10), R_FLAGS, R_FLAGS, R_T0);
        if (k != VX_Bextr) {
            emit(b, 0x1a9f57e0 | R_T0);
            emit_alu_rr(b, 0, 0x2a000000 | (7 << 10), R_FLAGS, R_FLAGS, R_T0);
        }
    }
    emit_mov_reg(b, w, dst, R_L2);
}
static void jvec(struct jit_buf *b, uint32_t op, unsigned d, unsigned n, unsigned m) {
    emit(b, op | d | (n << 5) | (m << 16));
}
static void jcopy(struct jit_buf *b, unsigned d, unsigned s) {
    jvec(b, 0x4ea01c00, d, s, s);
}
static void jzero(struct jit_buf *b, unsigned d) {
    jvec(b, 0x6e201c00, d, d, d);
}
static void jins(struct jit_buf *b, unsigned d, unsigned i, unsigned s, unsigned j, unsigned u) {
    jvec(b, 0x6e000400 | (j * u << 11), d, s, u * (2 * i + 1));
}
static void jhi(struct jit_buf *b, int load, unsigned q, unsigned reg) {
    /* Trusted v1 register spill, not a guest memory access. */
    unsigned off = offsetof(aotx_thread_ctx_t, spill_ymm_hi) / 16 + reg;
    emit(b, (load ? 0x3dc00000u : 0x3d800000u) | (off << 10) | (R_CTX << 5) | q);
}
static void jpair(struct jit_buf *b, unsigned tmp, unsigned reg) {
    jcopy(b, tmp, reg);
    jhi(b, 1, tmp + 1, reg);
}
static void jaccess(struct jit_buf *b, int store, unsigned q, unsigned size) {
    unsigned op = size == 32   ? 0xad000000u | ((q + 1) << 10)
                  : size == 16 ? 0x3d800000u
                  : size == 8  ? 0xfd000000u
                               : 0xbd000000u;
    emit(b, op | (!store << 22) | (R_ADDR << 5) | q);
}
static int jit_vex(struct jit_buf *b, struct jcur *c, unsigned lead, uint64_t bias) {
    uint8_t prefix, ctl, op;
    if (jc_u8(c, &prefix)) return 0;
    unsigned map = 1, rex = (prefix ^ 255) >> 5;
    if (lead == 0xf3) {
        unsigned legacy = 0;
        if ((prefix & 0xf0) == 0x40) {
            legacy = prefix;
            if (jc_u8(c, &prefix)) return 0;
        }
        if (prefix != 15) return 0;
        rex = legacy & 7;
        map = 4;
        ctl = 0x7a | ((legacy & 8) << 4);
    } else if (lead == 0xc4) {
        map = prefix & 31;
        if (map < 1 || map > 3 || jc_u8(c, &ctl)) return 0;
    } else {
        rex &= 4;
        ctl = prefix & 127;
    }
    struct vx x;
    if (jc_u8(c, &op) || !vx_decode(&x, map, rex, ctl, op)) return 0;
    enum vx_kind k = x.op->kind;
    if (k == VX_Zero) {
        jzero(b, 23);
        for (unsigned i = 0; i < 16; i++) {
            if (x.len == 32) jzero(b, i);
            jhi(b, 0, 23, i);
        }
        return 1;
    }
    if (k == VX_Pdep || k == VX_Pext) return 0;
    if (!vx_has(&x, 'b') && !x.op->neon && k != VX_Fma && k != VX_Move && k != VX_Gmov && k != VX_Qmov &&
        k != VX_Dup && k != VX_Half && k != VX_Mask && k != VX_Min && k != VX_Max)
        return 0;
    struct jmodrm m;
    if (jit_decode_modrm(c, rex, &m) || !vx_valid(&x, m.reg, m.is_mem)) return 0;
    if (vx_has(&x, 'i') && jc_u8(c, &x.imm)) return 0;
    unsigned width = vx_size(&x), u = x.unit;
    int store = vx_has(&x, 's');
    if (m.is_mem) {
        emit_addr(b, &m, c->rip + bias);
        emit_check_data_bounds(b, c->eng, R_ADDR, width);
        if (vx_has(&x, 'a')) {
            emit_ubfx64(b, R_T0, R_ADDR, 0, x.len == 32 ? 5 : 4);
            uint32_t ok = b->len;
            emit(b, 0x34000000 | R_T0);
            emit_exit_to(b, 0);
            patch_branch_word(b, ok, (b->len - ok) << 5);
        }
    }
    if (vx_has(&x, 'b')) {
        jit_bmi(b, x, &m);
        return 1;
    }
    jpair(b, 16, x.v);
    jpair(b, 21, m.reg);
    if (!store) {
        if (m.is_mem)
            jaccess(b, 0, 19, width);
        else if (k == VX_Gmov)
            emit(b, (x.w ? 0x9e670000u : 0x1e270000u) | (m.rm << 5) | 19);
        else
            jpair(b, 19, m.rm);
    }
    if (k == VX_Gmov && store && !m.is_mem) {
        emit(b, (x.w ? 0x9e660000u : 0x1e260000u) | (21 << 5) | m.rm);
        return 1;
    }
    if (k == VX_Mask) {
        emit_mov_imm64(b, R_T1, 0);
        for (unsigned i = 0; i < x.len / u; i++) {
            unsigned j = i % (16 / u), q = 19 + i * u / 16;
            jvec(b, u == 8 ? 0x4e003c00 : 0x0e003c00, R_T0, q, u * (2 * j + 1));
            emit_ubfx64(b, R_T0, R_T0, 8 * u - 1, 1);
            emit_alu_rr(b, 0, 0x2a000000 | (i << 10), R_T1, R_T1, R_T0);
        }
        emit_mov_reg(b, 0, m.reg, R_T1);
        return 1;
    }
    for (unsigned h = 0; h < x.len / 16; h++) {
        unsigned a = 16 + h, r = 19 + h, d = 21 + h, o = 23 + h, fp = u == 8 ? 1u << 22 : 0;
        if (k == VX_Move || k == VX_Gmov || k == VX_Qmov) {
            unsigned src = store ? d : r;
            if (u == 16)
                jcopy(b, o, src);
            else {
                if (vx_has(&x, 'c') && !m.is_mem)
                    jcopy(b, o, a);
                else
                    jzero(b, o);
                jins(b, o, 0, src, 0, u);
            }
        } else if (k == VX_Half) {
            jcopy(b, o, a);
            if (store)
                jins(b, o, 0, d, op == 0x17, 8);
            else
                jins(b, o, op == 0x16, r, op == 0x12 && !m.is_mem, 8);
        } else if (k == VX_Dup) {
            for (unsigned i = 0; i < 16 / u; i++) jins(b, o, i, r, (i & ~1u) + (op == 0x16), u);
        } else {
            if (k == VX_Fma) {
                unsigned family = op >> 4, variant = op & 15;
                unsigned mul = family == 9 ? d : a, by = family == 10 ? d : r;
                unsigned acc = family == 9 ? a : family == 10 ? r : d;
                jcopy(b, o, acc);
                if (variant < 8) {
                    jvec(b, 0x6ea0f800 | fp, 27, acc, 0);
                    for (unsigned i = variant & 1; i < 16 / u; i += 2) jins(b, o, i, 27, i, u);
                } else if (variant & 2)
                    jvec(b, 0x6ea0f800 | fp, o, acc, 0);
                unsigned fused = vx_has(&x, 'c') ? (variant >= 12 ? 0x5f805000 : 0x5f801000)
                                                 : (variant >= 12 ? 0x4ea0cc00 : 0x4e20cc00);
                jvec(b, fused | fp, o, mul, by);
            } else if (k == VX_Min || k == VX_Max) {
                jvec(b, 0x6ea0e400 | fp, o, k == VX_Min ? r : a, k == VX_Min ? a : r);
                jvec(b, 0x6e601c00, o, a, r);
            } else if (k == VX_Sqrt)
                jvec(b, x.op->neon, o, r, 0);
            else if (k == VX_AndnV)
                jvec(b, x.op->neon, o, r, a);
            else
                jvec(b, x.op->neon, o, a, r);
            if (vx_has(&x, 'c')) {
                unsigned keep = k == VX_Fma ? d : a;
                jins(b, keep, 0, o, 0, u);
                jcopy(b, o, keep);
            }
        }
    }
    if (store && m.is_mem)
        jaccess(b, 1, 23, width);
    else {
        unsigned dst = store ? m.rm : m.reg;
        jcopy(b, dst, 23);
        if (x.len == 16) jzero(b, 24);
        jhi(b, 0, 24, dst);
    }
    return 1;
}
