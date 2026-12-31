/* Stage 1A: Deterministic, bounds-checked x86-64 interpreter (pure C, zero ARM64
 * inline asm so it compiles & runs under host ASan/UBSan as well as Android ARM64).
 * Covers core ALU/control/stack/SSE plus rare AOT-deopt instructions:
 * CPUID, RDTSC, BSWAP, ROL/ROR, BT/BTS/BTR/BTC, REP MOVSB/STOSB, XCHG, UD2. */
#include "w4_1_stage1.h"
#include <string.h>

#define EFLAGS_CF  0x0001U
#define EFLAGS_PF  0x0004U
#define EFLAGS_AF  0x0010U
#define EFLAGS_ZF  0x0040U
#define EFLAGS_SF  0x0080U
#define EFLAGS_DF  0x0400U
#define EFLAGS_OF  0x0800U
#define EFLAGS_FIX 0x0002U

#define STATUS_ILLEGAL_INSTRUCTION 0xC000001DU
#define STATUS_ACCESS_VIOLATION    0xC0000005U
#define STATUS_DIV_ZERO            0xC0000094U

/* ---- Deterministic SHA-256 (FIPS 180-4) for INV-8 JIT determinism ---- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
    0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
    0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
    0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_compress(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void aotx_s1_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                     0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    size_t pos = 0;
    while (pos + 64u <= len) {
        sha256_compress(h, data + pos);
        pos += 64u;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0 && data)
        memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    size_t padded = (rem < 56u) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++)
        tail[padded - 1u - (size_t)i] = (uint8_t)(bit_len >> (i * 8));
    sha256_compress(h, tail);
    if (padded == 128u)
        sha256_compress(h, tail + 64u);
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

void aotx_s1_sha256_hex(const uint8_t digest[32], char out_hex[65]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2 + 0] = hex[digest[i] >> 4];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0fu];
    }
    out_hex[64] = '\0';
}

/* ---- Engine initialization & bounds-checked memory access (INV-3) ---- */

void aotx_s1_engine_init(struct aotx_s1_engine *eng, uint32_t hot_threshold,
                         uint64_t max_steps) {
    memset(eng, 0, sizeof(*eng));
    eng->hot_threshold = hot_threshold ? hot_threshold : AOTX_S1_DEFAULT_HOT;
    eng->max_steps = max_steps ? max_steps : AOTX_S1_DEFAULT_STEPS;
    eng->rdtsc_counter = 0x0000000100000000ULL;
}

int aotx_s1_add_region(struct aotx_s1_engine *eng, uint64_t base, uint64_t size,
                       uint32_t perms) {
    if (!eng || !size || eng->region_count >= AOTX_S1_MAX_REGIONS)
        return -1;
    if (base > UINT64_MAX - size)
        return -1;
    eng->regions[eng->region_count++] =
        (struct aotx_s1_region){base, size, perms, 0};
    return 0;
}

void aotx_s1_reset_run_stats(struct aotx_s1_engine *eng) {
    if (!eng)
        return;
    eng->hot_count = 0;
    eng->steps_executed = 0;
    eng->interp_blocks = 0;
    eng->jit_hits = 0;
    eng->returned_to_aot_calls = 0;
    eng->last_rip = 0;
    eng->last_ntstatus = 0;
    eng->last_status = AOTX_S1_OK;
    eng->accum_sp_delta = 0;
}

static int check_mem(const struct aotx_s1_engine *eng, uint64_t addr,
                     uint64_t len, uint32_t perms) {
    if (len == 0)
        return 1;
    for (uint32_t i = 0; i < eng->region_count; i++) {
        const struct aotx_s1_region *r = &eng->regions[i];
        if ((r->perms & perms) != perms)
            continue;
        if (addr >= r->base && len <= r->size && (addr - r->base) <= r->size - len)
            return 1;
    }
    return 0;
}

static int mem_read(const struct aotx_s1_engine *eng, uint64_t addr, void *dst,
                    size_t len) {
    if (!check_mem(eng, addr, len, AOTX_S1_MEM_READ))
        return -1;
    memcpy(dst, (const void *)(uintptr_t)addr, len);
    return 0;
}

static int mem_write(const struct aotx_s1_engine *eng, uint64_t addr,
                     const void *src, size_t len) {
    if (!check_mem(eng, addr, len, AOTX_S1_MEM_WRITE))
        return -1;
    memcpy((void *)(uintptr_t)addr, src, len);
    return 0;
}

static int fetch_bytes(const struct aotx_s1_engine *eng, uint64_t addr,
                       void *dst, size_t len) {
    if (!check_mem(eng, addr, len, AOTX_S1_MEM_EXEC))
        return -1;
    memcpy(dst, (const void *)(uintptr_t)addr, len);
    return 0;
}

/* ---- Register & EFLAGS helpers ---- */

static inline uint32_t parity_bit(uint8_t low) {
    uint8_t x = low;
    x ^= (uint8_t)(x >> 4);
    x ^= (uint8_t)(x >> 2);
    x ^= (uint8_t)(x >> 1);
    return (uint32_t)((~x) & 1u) << 2;
}

static inline uint64_t width_mask(unsigned bits) {
    if (bits == 64u)
        return ~0ULL;
    return (1ULL << bits) - 1ULL;
}

static inline uint64_t sign_extend(uint64_t v, unsigned bits) {
    if (bits == 64u)
        return v;
    uint64_t sign = 1ULL << (bits - 1u);
    v &= width_mask(bits);
    return (v ^ sign) - sign;
}

static uint64_t get_gpr(const struct aotx_thread_context *ctx, uint8_t reg,
                        unsigned bits, int has_rex) {
    if (bits == 8u && !has_rex && reg >= 4u && reg <= 7u) {
        return (ctx->spill_gpr[reg - 4u] >> 8) & 0xffULL;
    }
    return ctx->spill_gpr[reg & 15u] & width_mask(bits);
}

static void set_gpr(struct aotx_thread_context *ctx, uint8_t reg, unsigned bits,
                    int has_rex, uint64_t val) {
    if (bits == 8u && !has_rex && reg >= 4u && reg <= 7u) {
        uint64_t cur = ctx->spill_gpr[reg - 4u];
        ctx->spill_gpr[reg - 4u] = (cur & ~0xff00ULL) | ((val & 0xffULL) << 8);
        return;
    }
    uint8_t r = reg & 15u;
    if (bits == 64u) {
        ctx->spill_gpr[r] = val;
    } else if (bits == 32u) {
        ctx->spill_gpr[r] = (uint32_t)val;
    } else {
        uint64_t m = width_mask(bits);
        ctx->spill_gpr[r] = (ctx->spill_gpr[r] & ~m) | (val & m);
    }
}

static inline uint32_t get_eflags(const struct aotx_thread_context *ctx) {
    uint32_t df = ctx->df_flag ? EFLAGS_DF : 0u;
    return ((ctx->eflags_mat & ~EFLAGS_DF) | df | EFLAGS_FIX) & 0x00000cd7u;
}

static inline void set_eflags(struct aotx_thread_context *ctx, uint32_t f) {
    ctx->df_flag = (f & EFLAGS_DF) ? 1u : 0u;
    ctx->eflags_mat = (f & 0x00000cd5u) | EFLAGS_FIX;
    ctx->cf_style = AOTX_CF_DIRTY;
}

static void update_flags_logic(struct aotx_thread_context *ctx, uint64_t res,
                               unsigned bits) {
    uint64_t r = res & width_mask(bits);
    uint32_t f = (get_eflags(ctx) & EFLAGS_DF) | EFLAGS_FIX;
    f |= parity_bit((uint8_t)r);
    if (r == 0)
        f |= EFLAGS_ZF;
    if ((r >> (bits - 1u)) & 1ULL)
        f |= EFLAGS_SF;
    set_eflags(ctx, f);
}

static uint64_t alu_add_sub(struct aotx_thread_context *ctx, uint64_t a,
                            uint64_t b, uint64_t cin, int is_sub, unsigned bits,
                            int keep_cf) {
    uint64_t m = width_mask(bits);
    a &= m;
    b &= m;
    uint64_t r = is_sub ? ((a - b - cin) & m) : ((a + b + cin) & m);
    uint32_t old_cf = get_eflags(ctx) & EFLAGS_CF;
    uint32_t f = (get_eflags(ctx) & EFLAGS_DF) | EFLAGS_FIX;
    f |= parity_bit((uint8_t)r);
    if (r == 0)
        f |= EFLAGS_ZF;
    if ((r >> (bits - 1u)) & 1ULL)
        f |= EFLAGS_SF;
    if (((a ^ b ^ r) >> 4) & 1ULL)
        f |= EFLAGS_AF;
    if (is_sub) {
        int borrow = (a < b) || (cin && a == b);
        if (keep_cf ? (old_cf != 0) : borrow)
            f |= EFLAGS_CF;
        if ((((a ^ b) & (a ^ r)) >> (bits - 1u)) & 1ULL)
            f |= EFLAGS_OF;
    } else {
        uint64_t sum1 = (a + b) & m;
        int carry = (sum1 < a) || (cin && ((sum1 + cin) & m) < sum1);
        if (keep_cf ? (old_cf != 0) : carry)
            f |= EFLAGS_CF;
        if ((((~(a ^ b)) & (a ^ r)) >> (bits - 1u)) & 1ULL)
            f |= EFLAGS_OF;
    }
    set_eflags(ctx, f);
    return r;
}

static int eval_cc(uint32_t f, uint8_t cc) {
    int cf = (f & EFLAGS_CF) != 0;
    int pf = (f & EFLAGS_PF) != 0;
    int zf = (f & EFLAGS_ZF) != 0;
    int sf = (f & EFLAGS_SF) != 0;
    int of = (f & EFLAGS_OF) != 0;
    int cond = 0;
    switch (cc >> 1) {
    case 0: cond = of; break;
    case 1: cond = cf; break;
    case 2: cond = zf; break;
    case 3: cond = cf || zf; break;
    case 4: cond = sf; break;
    case 5: cond = pf; break;
    case 6: cond = (sf != of); break;
    case 7: cond = zf || (sf != of); break;
    }
    return (cc & 1u) ? !cond : cond;
}

/* ---- Instruction fetch cursor & ModRM decoder ---- */

struct fetch_cur {
    struct aotx_s1_engine *eng;
    uint64_t start_rip;
    uint64_t cur;
    uint8_t bytes[15];
    uint8_t len;
};

static int fc_u8(struct fetch_cur *fc, uint8_t *out) {
    if (fc->len >= 15u)
        return -1;
    uint8_t b = 0;
    uint64_t fetch_rip = fc->cur + fc->eng->fetch_bias;
    if (fetch_bytes(fc->eng, fetch_rip, &b, 1) != 0) {
        fc->eng->fetch_fault_rip = fc->cur;
        return -1;
    }
    fc->bytes[fc->len++] = b;
    fc->cur += 1ULL;
    *out = b;
    return 0;
}

static int fc_u16(struct fetch_cur *fc, uint16_t *out) {
    uint8_t lo = 0, hi = 0;
    if (fc_u8(fc, &lo) != 0 || fc_u8(fc, &hi) != 0)
        return -1;
    *out = (uint16_t)lo | ((uint16_t)hi << 8);
    return 0;
}

static int fc_u32(struct fetch_cur *fc, uint32_t *out) {
    uint16_t lo = 0, hi = 0;
    if (fc_u16(fc, &lo) != 0 || fc_u16(fc, &hi) != 0)
        return -1;
    *out = (uint32_t)lo | ((uint32_t)hi << 16);
    return 0;
}

static int fc_u64(struct fetch_cur *fc, uint64_t *out) {
    uint32_t lo = 0, hi = 0;
    if (fc_u32(fc, &lo) != 0 || fc_u32(fc, &hi) != 0)
        return -1;
    *out = (uint64_t)lo | ((uint64_t)hi << 32);
    return 0;
}

struct modrm_dec {
    uint8_t mod;
    uint8_t reg;
    uint8_t rm;
    int is_mem;
    int rip_rel;
    int32_t disp;
    uint64_t ea_no_rip; /* base + index*scale + disp + gs_base */
};

static int decode_modrm(struct fetch_cur *fc,
                        const struct aotx_thread_context *ctx, uint8_t rex,
                        int seg_gs, struct modrm_dec *out) {
    memset(out, 0, sizeof(*out));
    uint8_t m = 0;
    if (fc_u8(fc, &m) != 0)
        return -1;
    out->mod = m >> 6;
    out->reg = ((m >> 3) & 7u) | ((rex & 4u) ? 8u : 0u);
    uint8_t rm_low = m & 7u;
    out->rm = rm_low | ((rex & 1u) ? 8u : 0u);
    if (out->mod == 3u)
        return 0;

    out->is_mem = 1;
    uint64_t ea = 0;
    int disp_bytes = 0;
    if (rm_low == 4u) {
        uint8_t sib = 0;
        if (fc_u8(fc, &sib) != 0)
            return -1;
        uint8_t scale = sib >> 6;
        uint8_t idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u);
        uint8_t base_low = sib & 7u;
        if (idx != 4u)
            ea += ctx->spill_gpr[idx] << scale;
        if (out->mod == 0u && base_low == 5u) {
            disp_bytes = 4;
        } else {
            uint8_t base = base_low | ((rex & 1u) ? 8u : 0u);
            ea += ctx->spill_gpr[base];
        }
    } else if (out->mod == 0u && rm_low == 5u) {
        out->rip_rel = 1;
        disp_bytes = 4;
    } else {
        ea += ctx->spill_gpr[out->rm];
    }

    if (out->mod == 1u)
        disp_bytes = 1;
    else if (out->mod == 2u)
        disp_bytes = 4;

    if (disp_bytes == 1) {
        uint8_t d8 = 0;
        if (fc_u8(fc, &d8) != 0)
            return -1;
        out->disp = (int8_t)d8;
    } else if (disp_bytes == 4) {
        uint32_t d32 = 0;
        if (fc_u32(fc, &d32) != 0)
            return -1;
        out->disp = (int32_t)d32;
    }
    ea += (uint64_t)(int64_t)out->disp;
    if (seg_gs) {
        if (ctx->gs_base == 0)
            return -2;
        ea += ctx->gs_base;
    }
    out->ea_no_rip = ea;
    return 0;
}

static inline uint64_t finalize_ea(const struct modrm_dec *m, uint64_t next_rip) {
    return m->rip_rel ? (next_rip + m->ea_no_rip) : m->ea_no_rip;
}

static int read_rm(const struct aotx_s1_engine *eng,
                   const struct aotx_thread_context *ctx,
                   const struct modrm_dec *m, uint64_t next_rip, unsigned bits,
                   int has_rex, uint64_t *out) {
    if (!m->is_mem) {
        *out = get_gpr(ctx, m->rm, bits, has_rex);
        return 0;
    }
    uint64_t ea = finalize_ea(m, next_rip);
    uint64_t tmp = 0;
    if (mem_read(eng, ea, &tmp, bits / 8u) != 0)
        return -1;
    *out = tmp & width_mask(bits);
    return 0;
}

static int write_rm(const struct aotx_s1_engine *eng,
                    struct aotx_thread_context *ctx, const struct modrm_dec *m,
                    uint64_t next_rip, unsigned bits, int has_rex,
                    uint64_t val) {
    if (!m->is_mem) {
        set_gpr(ctx, m->rm, bits, has_rex, val);
        return 0;
    }
    uint64_t ea = finalize_ea(m, next_rip);
    return mem_write(eng, ea, &val, bits / 8u);
}

/* ---- Single-instruction Stage 1A interpreter step ---- */

static enum aotx_s1_status exec_alu_op(struct aotx_thread_context *ctx,
                                       uint8_t alu_kind, uint64_t dst,
                                       uint64_t src, unsigned bits,
                                       uint64_t *res_out, int *write_back) {
    *write_back = 1;
    uint32_t cf_in = (get_eflags(ctx) & EFLAGS_CF) ? 1u : 0u;
    switch (alu_kind & 7u) {
    case 0: *res_out = alu_add_sub(ctx, dst, src, 0, 0, bits, 0); break;
    case 1:
        *res_out = (dst | src) & width_mask(bits);
        update_flags_logic(ctx, *res_out, bits);
        break;
    case 2: *res_out = alu_add_sub(ctx, dst, src, cf_in, 0, bits, 0); break;
    case 3: *res_out = alu_add_sub(ctx, dst, src, cf_in, 1, bits, 0); break;
    case 4:
        *res_out = (dst & src) & width_mask(bits);
        update_flags_logic(ctx, *res_out, bits);
        break;
    case 5: *res_out = alu_add_sub(ctx, dst, src, 0, 1, bits, 0); break;
    case 6:
        *res_out = (dst ^ src) & width_mask(bits);
        update_flags_logic(ctx, *res_out, bits);
        break;
    case 7:
        (void)alu_add_sub(ctx, dst, src, 0, 1, bits, 0);
        *res_out = dst;
        *write_back = 0;
        break;
    }
    return AOTX_S1_OK;
}

static enum aotx_s1_status exec_shift_rot(struct aotx_thread_context *ctx,
                                          uint8_t op, uint64_t val,
                                          uint8_t raw_cnt, unsigned bits,
                                          uint64_t *res_out) {
    unsigned cmask = (bits == 64u) ? 63u : 31u;
    unsigned cnt = raw_cnt & cmask;
    uint64_t m = width_mask(bits);
    val &= m;
    if (cnt == 0u) {
        *res_out = val;
        return AOTX_S1_OK;
    }
    uint32_t f = get_eflags(ctx);
    uint64_t res = val;
    if (op == 2 || op == 3) { /* RCL/RCR: include CF in the rotation. */
        unsigned n = cnt % (bits + 1);
        uint64_t carry = f & EFLAGS_CF;
        for (unsigned j = 0; j < n; j++) {
            uint64_t out = op == 2 ? res >> (bits - 1) : res & 1;
            res = op == 2 ? ((res << 1) | carry) & m : (res >> 1) | (carry << (bits - 1));
            carry = out;
        }
        f = (f & ~EFLAGS_CF) | (uint32_t)carry;
        if (cnt == 1) {
            unsigned rhs = op == 2 ? carry : (res >> (bits - 2)) & 1;
            f = (f & ~EFLAGS_OF) | (((res >> (bits - 1)) ^ rhs) ? EFLAGS_OF : 0);
        }
        set_eflags(ctx, f);
    } else if (op == 0u) { /* ROL */
        unsigned eff = cnt % bits;
        if (eff != 0u)
            res = ((val << eff) | (val >> (bits - eff))) & m;
        uint32_t cf = (uint32_t)(res & 1ULL);
        f = (f & ~EFLAGS_CF) | cf;
        if (cnt == 1u) {
            uint32_t msb = (uint32_t)((res >> (bits - 1u)) & 1ULL);
            f = (f & ~EFLAGS_OF) | ((msb ^ cf) ? EFLAGS_OF : 0u);
        }
        set_eflags(ctx, f);
    } else if (op == 1u) { /* ROR */
        unsigned eff = cnt % bits;
        if (eff != 0u)
            res = ((val >> eff) | (val << (bits - eff))) & m;
        uint32_t cf = (uint32_t)((res >> (bits - 1u)) & 1ULL);
        f = (f & ~EFLAGS_CF) | cf;
        if (cnt == 1u) {
            uint32_t msb = cf;
            uint32_t msb1 = (uint32_t)((res >> (bits - 2u)) & 1ULL);
            f = (f & ~EFLAGS_OF) | ((msb ^ msb1) ? EFLAGS_OF : 0u);
        }
        set_eflags(ctx, f);
    } else if (op == 4u) { /* SHL */
        uint32_t cf = (cnt <= bits) ? (uint32_t)((val >> (bits - cnt)) & 1ULL) : 0u;
        res = (cnt < bits) ? ((val << cnt) & m) : 0ULL;
        uint32_t nf = (f & EFLAGS_DF) | EFLAGS_FIX | cf | parity_bit((uint8_t)res);
        if (res == 0) nf |= EFLAGS_ZF;
        if ((res >> (bits - 1u)) & 1ULL) nf |= EFLAGS_SF;
        if (((res >> (bits - 1u)) & 1ULL) ^ cf) nf |= EFLAGS_OF;
        set_eflags(ctx, nf);
    } else if (op == 5u) { /* SHR */
        uint32_t cf = (cnt <= bits) ? (uint32_t)((val >> (cnt - 1u)) & 1ULL) : 0u;
        res = (cnt < bits) ? (val >> cnt) : 0ULL;
        uint32_t nf = (f & EFLAGS_DF) | EFLAGS_FIX | cf | parity_bit((uint8_t)res);
        if (res == 0) nf |= EFLAGS_ZF;
        if ((res >> (bits - 1u)) & 1ULL) nf |= EFLAGS_SF;
        if ((val >> (bits - 1u)) & 1ULL) nf |= EFLAGS_OF;
        set_eflags(ctx, nf);
    } else if (op == 7u) { /* SAR */
        int64_t sval = (int64_t)sign_extend(val, bits);
        uint32_t cf = (cnt <= bits)
                          ? (uint32_t)(((uint64_t)sval >> (cnt - 1u)) & 1ULL)
                          : (uint32_t)(((uint64_t)sval >> 63) & 1ULL);
        if (cnt < bits) {
            uint64_t u = (uint64_t)sval;
            res = (sval < 0) ? (((u >> cnt) | (~0ULL << (64u - cnt))) & m)
                             : ((u >> cnt) & m);
        } else {
            res = (sval < 0) ? m : 0ULL;
        }
        uint32_t nf = (f & EFLAGS_DF) | EFLAGS_FIX | cf | parity_bit((uint8_t)res);
        if (res == 0) nf |= EFLAGS_ZF;
        if ((res >> (bits - 1u)) & 1ULL) nf |= EFLAGS_SF;
        set_eflags(ctx, nf);
    } else {
        return AOTX_S1_ERR_UNSUPPORTED;
    }
    *res_out = res;
    return AOTX_S1_OK;
}

static enum aotx_s1_status exec_bt_op(const struct aotx_s1_engine *eng,
                                      struct aotx_thread_context *ctx,
                                      const struct modrm_dec *m,
                                      uint64_t next_rip, uint8_t kind,
                                      int64_t bit_idx, int is_imm,
                                      unsigned bits, int has_rex) {
    /* kind: 0=BT, 1=BTS, 2=BTR, 3=BTC */
    uint32_t bit_pos = 0;
    uint64_t val = 0;
    uint64_t mem_ea = 0;
    if (!m->is_mem) {
        bit_pos = (uint32_t)((uint64_t)bit_idx & (bits - 1u));
        val = get_gpr(ctx, m->rm, bits, has_rex);
    } else {
        mem_ea = finalize_ea(m, next_rip);
        if (!is_imm) {
            int64_t sb = (bits == 64u) ? bit_idx : (int64_t)(int32_t)bit_idx;
            int64_t b = (int64_t)bits;
            int64_t q = (sb >= 0) ? (sb / b) : -(((-sb - 1) / b) + 1);
            mem_ea += (uint64_t)(q * (int64_t)(bits / 8u));
            bit_pos = (uint32_t)((uint64_t)sb & (bits - 1u));
        } else {
            bit_pos = (uint32_t)((uint64_t)bit_idx & (bits - 1u));
        }
        uint32_t req = (kind == 0u) ? AOTX_S1_MEM_READ
                                    : (AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE);
        if (!check_mem(eng, mem_ea, bits / 8u, req))
            return AOTX_S1_ERR_BOUNDS;
        if (mem_read(eng, mem_ea, &val, bits / 8u) != 0)
            return AOTX_S1_ERR_BOUNDS;
        val &= width_mask(bits);
    }

    uint64_t bit_mask = 1ULL << bit_pos;
    uint32_t old_bit = (val & bit_mask) ? 1u : 0u;
    uint64_t new_val = val;
    if (kind == 1u)
        new_val = val | bit_mask;
    else if (kind == 2u)
        new_val = val & ~bit_mask;
    else if (kind == 3u)
        new_val = val ^ bit_mask;

    if (kind != 0u) {
        if (!m->is_mem) {
            set_gpr(ctx, m->rm, bits, has_rex, new_val);
        } else if (mem_write(eng, mem_ea, &new_val, bits / 8u) != 0) {
            return AOTX_S1_ERR_BOUNDS;
        }
    }
    uint32_t f = (get_eflags(ctx) & ~EFLAGS_CF) | old_bit;
    set_eflags(ctx, f);
    return AOTX_S1_OK;
}

static enum aotx_s1_status vector_op(struct fetch_cur *, aotx_thread_ctx_t *, struct vx, int, int);
static enum aotx_s1_status vx_step(struct fetch_cur *, aotx_thread_ctx_t *, unsigned, unsigned, int);
static enum aotx_s1_status exec_ext_simd(struct fetch_cur *, aotx_thread_ctx_t *,
                                         unsigned map, unsigned pp, unsigned byte,
                                         unsigned rex, unsigned vreg, unsigned len,
                                         unsigned wbit, int gs, int legacy);
static enum aotx_s1_status step_inner(struct aotx_s1_engine *eng,
                                        struct aotx_thread_context *ctx,
                                        uint64_t *rip_io) {
    if (!eng || !ctx || !rip_io)
        return AOTX_S1_ERR_INTERNAL;
    if (eng->steps_executed >= eng->max_steps) {
        eng->last_rip = *rip_io;
        eng->last_status = AOTX_S1_ERR_STEP_LIMIT;
        return AOTX_S1_ERR_STEP_LIMIT;
    }

    struct fetch_cur fc;
    memset(&fc, 0, sizeof(fc));
    eng->fetch_fault_rip = 0;
    fc.eng = eng;
    fc.start_rip = *rip_io;
    fc.cur = *rip_io;

    int locked = 0, op16 = 0, addr32 = 0, rep_f3 = 0, rep_f2 = 0, seg_gs = 0, has_rex = 0;
    uint8_t rex = 0, op = 0;
    for (;;) {
        if (fc_u8(&fc, &op) != 0)
            return AOTX_S1_ERR_BOUNDS;
        if (op == 0x66u) {
            op16 = 1; has_rex = 0; rex = 0;
        } else if (op == 0x67u) {
            addr32 = 1; has_rex = 0; rex = 0;
        } else if (op == 0xF3u) {
            rep_f3 = 1; has_rex = 0; rex = 0;
        } else if (op == 0xF2u) {
            rep_f2 = 1; has_rex = 0; rex = 0;
        } else if (op == 0x65u) {
            seg_gs = 1; has_rex = 0; rex = 0;
        } else if (op == 0xF0u || op == 0x26u || op == 0x2Eu || op == 0x36u || op == 0x3Eu || op == 0x64u) {
            locked |= op == 0xf0u;
            has_rex = 0; rex = 0;
        } else if ((op & 0xF0u) == 0x40u) {
            has_rex = 1;
            rex = op;
        } else {
            break;
        }
    }

    unsigned op_bits = (rex & 8u) ? 64u : (op16 ? 16u : 32u);
    struct modrm_dec m;

    if (op==0xc4 || op==0xc5) {
        if (locked || has_rex || op16 || rep_f3 || rep_f2) return AOTX_S1_ERR_UD2;
        enum aotx_s1_status rc=vx_step(&fc,ctx,op,0,seg_gs);
        if (!rc) {
            *rip_io = fc.cur;
            eng->steps_executed++;
        }
        return rc;
    }
    /* ---- Two-byte 0x0F opcodes ---- */
    if (op == 0x0Fu) {
        uint8_t op2 = 0;
        if (fc_u8(&fc, &op2) != 0) return AOTX_S1_ERR_BOUNDS;

        /* UD2 (0F 0B) -> STATUS_ILLEGAL_INSTRUCTION with exact guest_rip! */
        if (op2 == 0x0Bu) {
            eng->last_rip = fc.start_rip;
            eng->last_ntstatus = STATUS_ILLEGAL_INSTRUCTION;
            eng->last_status = AOTX_S1_ERR_UD2;
            return AOTX_S1_ERR_UD2;
        }

        if (op2 == 0xBCu && rep_f3 && !rep_f2 && !locked) {
            if (op16) {
                if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                uint64_t v = 0;
                if (read_rm(eng, ctx, &m, fc.cur, 16u, has_rex, &v) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                uint64_t out = v ? (unsigned)__builtin_ctz((unsigned)v) : 16u;
                set_gpr(ctx, m.reg, 16u, has_rex, out);
                uint32_t f = (get_eflags(ctx) & ~0x8d5u) | EFLAGS_FIX | (v == 0 ? EFLAGS_CF : 0u) | (out == 0 ? EFLAGS_ZF : 0u);
                set_eflags(ctx, f);
                *rip_io = fc.cur;
                eng->steps_executed++;
                return AOTX_S1_OK;
            }
            fc.cur--; fc.len--;
            enum aotx_s1_status rc = vx_step(&fc, ctx, 0xf3, rex, seg_gs);
            if (!rc) {
                *rip_io = fc.cur;
                eng->steps_executed++;
            }
            return rc;
        }
        /* LZCNT (F3 0F BD). */
        if (op2 == 0xBDu && rep_f3 && !rep_f2 && !locked) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t out = v ? (uint64_t)((unsigned)__builtin_clzll(v) - (64u - op_bits)) : (uint64_t)op_bits;
            set_gpr(ctx, m.reg, op_bits, has_rex, out);
            uint32_t f = (get_eflags(ctx) & ~0x8d5u) | EFLAGS_FIX | (v == 0 ? EFLAGS_CF : 0u) | (out == 0 ? EFLAGS_ZF : 0u);
            set_eflags(ctx, f);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* BSF (0F BC) / BSR (0F BD) — 16/32/64-bit (F2 ignored). */
        if ((op2 == 0xBCu || op2 == 0xBDu) && !locked) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint32_t f = get_eflags(ctx) & ~EFLAGS_ZF;
            if (v == 0) {
                f |= EFLAGS_ZF;
            } else {
                uint64_t idx = (op2 == 0xBCu)
                                   ? (uint64_t)__builtin_ctzll(v)
                                   : (uint64_t)(63u - (unsigned)__builtin_clzll(v));
                set_gpr(ctx, m.reg, op_bits, has_rex, idx);
            }
            set_eflags(ctx, f);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* POPCNT (F3 0F B8). */
        if (op2 == 0xB8u && rep_f3 && !rep_f2 && !locked) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t cnt = (uint64_t)__builtin_popcountll(v & width_mask(op_bits));
            set_gpr(ctx, m.reg, op_bits, has_rex, cnt);
            uint32_t f = (get_eflags(ctx) & EFLAGS_DF) | EFLAGS_FIX | (v == 0 ? EFLAGS_ZF : 0u);
            set_eflags(ctx, f);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* SHLD (0F A4/A5) & SHRD (0F AC/AD). */
        if (op2 == 0xA4u || op2 == 0xA5u || op2 == 0xACu || op2 == 0xADu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint8_t raw_cnt = (uint8_t)ctx->spill_gpr[1];
            if (op2 == 0xA4u || op2 == 0xACu) {
                if (fc_u8(&fc, &raw_cnt) != 0)
                    return AOTX_S1_ERR_BOUNDS;
            }
            if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), op_bits / 8u,
                                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint64_t dst = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &dst) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t src = get_gpr(ctx, m.reg, op_bits, has_rex);
            unsigned cnt = raw_cnt & (op_bits == 64u ? 63u : 31u);
            if (cnt != 0u) {
                uint64_t mask = width_mask(op_bits);
                int is_left = (op2 == 0xA4u || op2 == 0xA5u);
                uint64_t res = 0;
                uint32_t cf = 0;
                if (cnt <= op_bits) {
                    if (is_left) {
                        cf = (uint32_t)((dst >> (op_bits - cnt)) & 1ULL);
                        res = ((cnt < op_bits ? (dst << cnt) : 0ULL) |
                               (cnt < op_bits ? (src >> (op_bits - cnt)) : src)) & mask;
                    } else {
                        cf = (uint32_t)((dst >> (cnt - 1u)) & 1ULL);
                        res = ((cnt < op_bits ? (dst >> cnt) : 0ULL) |
                               (cnt < op_bits ? (src << (op_bits - cnt)) : src)) & mask;
                    }
                } else {
                    unsigned k = cnt - op_bits; /* only possible for 16-bit */
                    if (is_left) {
                        cf = (uint32_t)((src >> (op_bits - k)) & 1ULL);
                        res = ((src << k) | (dst >> (op_bits - k))) & mask;
                    } else {
                        cf = (uint32_t)((src >> (k - 1u)) & 1ULL);
                        res = ((src >> k) | (dst << (op_bits - k))) & mask;
                    }
                }
                if (write_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, res) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                uint32_t nf = (get_eflags(ctx) & EFLAGS_DF) | EFLAGS_FIX | cf | parity_bit((uint8_t)res);
                if (res == 0) nf |= EFLAGS_ZF;
                if ((res >> (op_bits - 1u)) & 1ULL) nf |= EFLAGS_SF;
                if (((res ^ dst) >> (op_bits - 1u)) & 1ULL) nf |= EFLAGS_OF;
                set_eflags(ctx, nf);
            } else if (op_bits == 32u && !m.is_mem) {
                set_gpr(ctx, m.rm, 32u, has_rex, dst);
            }
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* CMPXCHG (0F B0/B1). */
        if (op2 == 0xB0u || op2 == 0xB1u) {
            unsigned bits = (op2 == 0xB0u) ? 8u : op_bits;
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint64_t rmv = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &rmv) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t acc = get_gpr(ctx, 0, bits, has_rex);
            uint64_t rv = get_gpr(ctx, m.reg, bits, has_rex);
            (void)alu_add_sub(ctx, acc, rmv, 0, 1, bits, 0);
            if (acc == rmv) {
                if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, rv) != 0)
                    return AOTX_S1_ERR_BOUNDS;
            } else {
                set_gpr(ctx, 0, bits, has_rex, rmv);
            }
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* XADD (0F C0/C1). */
        if (op2 == 0xC0u || op2 == 0xC1u) {
            unsigned bits = (op2 == 0xC0u) ? 8u : op_bits;
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint64_t rmv = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &rmv) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t rv = get_gpr(ctx, m.reg, bits, has_rex);
            uint64_t sum = alu_add_sub(ctx, rmv, rv, 0, 0, bits, 0);
            set_gpr(ctx, m.reg, bits, has_rex, rmv);
            if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, sum) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* MOVNTI (0F C3). */
        if (op2 == 0xC3u && !locked) {
            unsigned bits = (rex & 8u) ? 64u : 32u;
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0 || !m.is_mem)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = get_gpr(ctx, m.reg, bits, has_rex);
            if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* CMPXCHG8B / CMPXCHG16B (0F C7 /1). */
        if (op2 == 0xC7u) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if ((m.reg & 7u) != 1u || !m.is_mem)
                return AOTX_S1_ERR_UNSUPPORTED;
            uint64_t ea = finalize_ea(&m, fc.cur);
            unsigned wide = (rex & 8u) ? 1u : 0u;
            size_t sz = wide ? 16u : 8u;
            if (!check_mem(eng, ea, sz, AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint32_t f = get_eflags(ctx) & ~EFLAGS_ZF;
            if (!wide) {
                uint32_t lo = 0, hi = 0;
                if (mem_read(eng, ea, &lo, 4) != 0 || mem_read(eng, ea + 4, &hi, 4) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                if (lo == (uint32_t)ctx->spill_gpr[0] && hi == (uint32_t)ctx->spill_gpr[2]) {
                    uint32_t nlo = (uint32_t)ctx->spill_gpr[3], nhi = (uint32_t)ctx->spill_gpr[1];
                    if (mem_write(eng, ea, &nlo, 4) != 0 || mem_write(eng, ea + 4, &nhi, 4) != 0)
                        return AOTX_S1_ERR_BOUNDS;
                    f |= EFLAGS_ZF;
                } else {
                    ctx->spill_gpr[0] = lo;
                    ctx->spill_gpr[2] = hi;
                }
            } else {
                uint64_t lo = 0, hi = 0;
                if (mem_read(eng, ea, &lo, 8) != 0 || mem_read(eng, ea + 8, &hi, 8) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                if (lo == ctx->spill_gpr[0] && hi == ctx->spill_gpr[2]) {
                    uint64_t nlo = ctx->spill_gpr[3], nhi = ctx->spill_gpr[1];
                    if (mem_write(eng, ea, &nlo, 8) != 0 || mem_write(eng, ea + 8, &nhi, 8) != 0)
                        return AOTX_S1_ERR_BOUNDS;
                    f |= EFLAGS_ZF;
                } else {
                    ctx->spill_gpr[0] = lo;
                    ctx->spill_gpr[2] = hi;
                }
            }
            set_eflags(ctx, f);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* PREFETCH/PREFETCHW (0F 0D, 0F 18) and multi-byte hint NOPs (0F 19..1F). */
        if (op2 == 0x0Du || (op2 >= 0x18u && op2 <= 0x1Fu)) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        if (op2 == 0xAEu && !op16 && !rep_f2 && !rep_f3 && !locked) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint8_t sub = m.reg & 7u;
            if (!m.is_mem && (sub == 5u || sub == 6u || sub == 7u)) {
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
            } else if (m.is_mem && sub == 2u) {
                uint32_t v = 0;
                if (mem_read(eng, finalize_ea(&m, fc.cur), &v, 4) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                if (v & ~0xFFFFu)
                    return AOTX_S1_ERR_UD2;
                ctx->mxcsr = v;
            } else if (m.is_mem && sub == 3u) {
                uint32_t v = ctx->mxcsr;
                if (mem_write(eng, finalize_ea(&m, fc.cur), &v, 4) != 0)
                    return AOTX_S1_ERR_BOUNDS;
            } else if (m.is_mem && sub == 7u) {
                if (!check_mem(eng, finalize_ea(&m, fc.cur), 1, AOTX_S1_MEM_READ))
                    return AOTX_S1_ERR_BOUNDS;
            } else {
                return AOTX_S1_ERR_UNSUPPORTED;
            }
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        if (op2 == 1) {
            uint8_t mod;
            if (fc_u8(&fc, &mod)) return AOTX_S1_ERR_BOUNDS;
            if (mod != 0xd0 || locked || (uint32_t)ctx->spill_gpr[1]) return AOTX_S1_ERR_UD2;
            uint64_t value = eng->ymm_ext ? eng->ymm_ext->xcr0 : AOTX_YMM_XCR0;
            ctx->spill_gpr[0] = (uint32_t)value;
            ctx->spill_gpr[2] = value >> 32;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }
        /* CPUID (0F A2): deterministic leaf table (INV-8). */
        if (op2 == 0xA2u) {
            uint32_t leaf = (uint32_t)ctx->spill_gpr[0];
            uint32_t sub = (uint32_t)ctx->spill_gpr[1];
            uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
            if (leaf == 0u) {
                eax = eng->ymm_ext ? 13u : 7u;
                ebx = 0x756e6547U; /* "Genu" */
                edx = 0x49656e69U; /* "ineI" */
                ecx = 0x6c65746eU; /* "ntel" */
            } else if (leaf == 1u) {
                eax = 0x000806E9U;
                ebx = 0x00010800U;
                ecx = eng->ymm_ext ? 0x9c981201u : 0x80200201U;
                edx = 0x078BFBFFU;
            } else if (leaf == 7u && sub == 0u) {
                ebx = eng->ymm_ext ? 0x128 : 0;
            } else if (leaf==13 && eng->ymm_ext) {
                if (!sub) {eax=7; ebx=832; ecx=832;}
                if (sub==2) {eax=256; ebx=576;}
            } else if (leaf == 0x80000000U) {
                eax = 0x80000001U;
            } else if (leaf == 0x80000001U) {
                ecx = eng->ymm_ext ? 0x121 : 1;
                edx = 0x20100800U;
            }
            ctx->spill_gpr[0] = eax;
            ctx->spill_gpr[3] = ebx;
            ctx->spill_gpr[1] = ecx;
            ctx->spill_gpr[2] = edx;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* RDTSC (0F 31): deterministic monotonic 64-bit counter. */
        if (op2 == 0x31u) {
            uint64_t t = eng->rdtsc_counter;
            eng->rdtsc_counter += 100ULL;
            ctx->spill_gpr[0] = (uint32_t)t;
            ctx->spill_gpr[2] = (uint32_t)(t >> 32);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* BSWAP r32/r64 (0F C8..CF). */
        if (op2 >= 0xC8u && op2 <= 0xCFu) {
            uint8_t r = (op2 - 0xC8u) | ((rex & 1u) ? 8u : 0u);
            if (rex & 8u) {
                ctx->spill_gpr[r] = __builtin_bswap64(ctx->spill_gpr[r]);
            } else {
                ctx->spill_gpr[r] =
                    (uint64_t)__builtin_bswap32((uint32_t)ctx->spill_gpr[r]);
            }
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* Jcc rel32 (0F 80..8F). */
        if (op2 >= 0x80u && op2 <= 0x8Fu) {
            uint32_t rel = 0;
            if (fc_u32(&fc, &rel) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = eval_cc(get_eflags(ctx), op2 & 0x0fu)
                          ? (fc.cur + (uint64_t)(int64_t)(int32_t)rel)
                          : fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* SETcc r/m8 (0F 90..9F). */
        if (op2 >= 0x90u && op2 <= 0x9Fu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = eval_cc(get_eflags(ctx), op2 & 0x0fu) ? 1ULL : 0ULL;
            if (write_rm(eng, ctx, &m, fc.cur, 8u, has_rex, v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* CMOVcc r, r/m (0F 40..4F). */
        if (op2 >= 0x40u && op2 <= 0x4Fu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t src = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &src) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (eval_cc(get_eflags(ctx), op2 & 0x0fu)) {
                set_gpr(ctx, m.reg, op_bits, has_rex, src);
            } else if (op_bits == 32u) {
                /* x86-64: 32-bit CMOVcc still zeroes upper 32 bits even when false. */
                set_gpr(ctx, m.reg, 32u, has_rex,
                        get_gpr(ctx, m.reg, 32u, has_rex));
            }
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* MOVZX (0F B6/B7) & MOVSX (0F BE/BF). */
        if (op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            unsigned sbits = (op2 == 0xB6u || op2 == 0xBEu) ? 8u : 16u;
            uint64_t src = 0;
            if (read_rm(eng, ctx, &m, fc.cur, sbits, has_rex, &src) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (op2 == 0xBEu || op2 == 0xBFu)
                src = sign_extend(src, sbits);
            set_gpr(ctx, m.reg, op_bits, has_rex, src);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* BT/BTS/BTR/BTC r/m, r (0F A3/AB/B3/BB). */
        if (op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint8_t kind = (op2 == 0xA3u) ? 0u
                           : (op2 == 0xABu) ? 1u
                           : (op2 == 0xB3u) ? 2u
                                            : 3u;
            int64_t bidx = (int64_t)sign_extend(
                get_gpr(ctx, m.reg, op_bits, has_rex), op_bits);
            enum aotx_s1_status st =
                exec_bt_op(eng, ctx, &m, fc.cur, kind, bidx, 0, op_bits, has_rex);
            if (st != AOTX_S1_OK)
                return st;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* BT/BTS/BTR/BTC r/m, imm8 (0F BA /4../7). */
        if (op2 == 0xBAu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint8_t imm = 0;
            if (fc_u8(&fc, &imm) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint8_t sub = m.reg & 7u;
            if (sub < 4u || sub > 7u)
                return AOTX_S1_ERR_UNSUPPORTED;
            enum aotx_s1_status st = exec_bt_op(
                eng, ctx, &m, fc.cur, sub - 4u, (int64_t)imm, 1, op_bits, has_rex);
            if (st != AOTX_S1_OK)
                return st;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        /* IMUL r, r/m (0F AF). */
        if (op2 == 0xAFu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t b = 0;
            if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &b) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t a = get_gpr(ctx, m.reg, op_bits, has_rex);
            __int128 prod = (__int128)(int64_t)sign_extend(a, op_bits) *
                            (__int128)(int64_t)sign_extend(b, op_bits);
            uint64_t trunc = (uint64_t)prod & width_mask(op_bits);
            set_gpr(ctx, m.reg, op_bits, has_rex, trunc);
            int ovf = (prod != (__int128)(int64_t)sign_extend(trunc, op_bits));
            uint32_t f = (get_eflags(ctx) & ~(EFLAGS_CF | EFLAGS_OF)) |
                         (ovf ? (EFLAGS_CF | EFLAGS_OF) : 0u);
            set_eflags(ctx, f);
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        if (op2 == 0x38 && !locked && (rep_f2 || op16 || rep_f3)) {
            struct fetch_cur saved_fc = fc;
            uint8_t opcode = 0;
            if (fc_u8(&fc, &opcode)) return AOTX_S1_ERR_BOUNDS;
            if (rep_f2 && !rep_f3 && (opcode == 0xf0u || opcode == 0xf1u)) {
                unsigned width = opcode == 0xf0u ? 8u : op_bits;
                uint64_t v = 0;
                if (decode_modrm(&fc, ctx, rex, seg_gs, &m) || read_rm(eng, ctx, &m, fc.cur, width, has_rex, &v))
                    return AOTX_S1_ERR_BOUNDS;
                uint32_t crc = (uint32_t)ctx->spill_gpr[m.reg];
                for (unsigned j = 0; j < width; j++, v >>= 1)
                    crc = (crc >> 1) ^ (((crc ^ v) & 1) ? 0x82f63b78u : 0);
                ctx->spill_gpr[m.reg] = crc;
                *rip_io = fc.cur;
                eng->steps_executed++;
                return AOTX_S1_OK;
            }
            if (opcode == 0xf6u && (op16 != rep_f3) && !rep_f2) { /* ADCX / ADOX */
                unsigned bits = (rex & 8u) ? 64u : 32u;
                uint64_t v = 0;
                if (decode_modrm(&fc, ctx, rex, seg_gs, &m) || read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v))
                    return AOTX_S1_ERR_BOUNDS;
                uint32_t f = get_eflags(ctx);
                uint32_t bit = op16 ? EFLAGS_CF : EFLAGS_OF;
                uint64_t a = get_gpr(ctx, m.reg, bits, has_rex);
                unsigned __int128 sum = (unsigned __int128)a + v + ((f & bit) ? 1u : 0u);
                set_gpr(ctx, m.reg, bits, has_rex, (uint64_t)sum);
                f = (f & ~bit) | ((sum >> bits) ? bit : 0u);
                set_eflags(ctx, f);
                *rip_io = fc.cur;
                eng->steps_executed++;
                return AOTX_S1_OK;
            }
            fc = saved_fc;
        }

        /* Legacy SSE: reuse matching two-operand forms, not VEX upper-lane
         * zeroing. Never reinterpret MMX, BMI or VEX-only encodings. */
        if (!locked && op16 + rep_f2 + rep_f3 <= 1) {
            unsigned pp = op16 ? 1 : rep_f3 ? 2 : rep_f2 ? 3 : 0;
            unsigned map = op2 == 0x38 ? 2 : op2 == 0x3a ? 3 : 1;
            uint8_t byte = op2;
            if (map != 1 && fc_u8(&fc, &byte)) return AOTX_S1_ERR_BOUNDS;
            int legacy = (map == 1 && byte != 0x77) ||
                         (map == 2 && op16 && (byte == 0 || (byte >= 0x20 && byte <= 0x25) ||
                          (byte >= 0x28 && byte <= 0x2b) || (byte >= 0x30 && byte <= 0x35) ||
                          byte == 0x37 || byte == 0x40)) ||
                         (map == 3 && op16 && byte >= 0x0c && byte <= 0x0f);
            struct vx x;
            if (legacy && vx_decode(&x, map, rex & 7, 0x78 | pp | ((rex & 8) << 4), byte)) {
                enum aotx_s1_status rc = vector_op(&fc, ctx, x, seg_gs, 1);
                if (!rc) {
                    *rip_io = fc.cur;
                    eng->steps_executed++;
                }
                return rc;
            }
            enum aotx_s1_status erc = exec_ext_simd(&fc, ctx, map, pp, byte, rex & 7, 0, 16,
                                                    (rex & 8u) ? 1u : 0u, seg_gs, 1);
            if (erc != AOTX_S1_ERR_UNSUPPORTED) {
                if (!erc) {
                    *rip_io = fc.cur;
                    eng->steps_executed++;
                }
                return erc;
            }
        }

        /* Multi-byte NOP (0F 1F /0). */
        if (op2 == 0x1Fu) {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
            eng->steps_executed++;
            return AOTX_S1_OK;
        }

        return AOTX_S1_ERR_UNSUPPORTED;
    }

    /* ---- Single-byte opcodes ---- */

    if (op == 0x98 || op == 0x99) {
        unsigned width = op == 0x98 ? op_bits / 2 : op_bits;
        uint64_t val = sign_extend(ctx->spill_gpr[0], width);
        if (op == 0x99) val = 0u - (val >> 63);
        set_gpr(ctx, op == 0x98 ? 0 : 2, op_bits, 1, val);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    if (op == 0x69 || op == 0x6b) {
        uint64_t v;
        unsigned n = op == 0x6b ? 8 : op_bits == 16 ? 16 : 32;
        uint32_t imm = 0;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m)) return AOTX_S1_ERR_BOUNDS;
        for (unsigned j = 0; j < n; j += 8) {
            uint8_t b;
            if (fc_u8(&fc, &b)) return AOTX_S1_ERR_BOUNDS;
            imm |= (uint32_t)b << j;
        }
        if (read_rm(eng, ctx, &m, fc.cur, op_bits, has_rex, &v)) return AOTX_S1_ERR_BOUNDS;
        __int128 full = (__int128)(int64_t)sign_extend(v, op_bits) * (int64_t)sign_extend(imm, n);
        uint32_t mask = EFLAGS_CF | EFLAGS_OF;
        int overflow = full != (int64_t)sign_extend((uint64_t)full, op_bits);
        set_gpr(ctx, m.reg, op_bits, has_rex, (uint64_t)full);
        set_eflags(ctx, (get_eflags(ctx) & ~mask) | (overflow ? mask : 0));
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* NOP / XCHG rAX, r (90..97). */
    if (op >= 0x90u && op <= 0x97u) {
        uint8_t r = (op - 0x90u) | ((rex & 1u) ? 8u : 0u);
        if (r != 0u) {
            uint64_t a = get_gpr(ctx, 0, op_bits, has_rex);
            uint64_t b = get_gpr(ctx, r, op_bits, has_rex);
            set_gpr(ctx, 0, op_bits, has_rex, b);
            set_gpr(ctx, r, op_bits, has_rex, a);
        }
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* XCHG r/m, r (86/87). */
    if (op == 0x86u || op == 0x87u) {
        unsigned bits = (op == 0x86u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        if (m.is_mem &&
            !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
            return AOTX_S1_ERR_BOUNDS;
        uint64_t rmv = 0;
        if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &rmv) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint64_t rv = get_gpr(ctx, m.reg, bits, has_rex);
        if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, rv) != 0)
            return AOTX_S1_ERR_BOUNDS;
        set_gpr(ctx, m.reg, bits, has_rex, rmv);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* CMPSB/W/D/Q (A6/A7) and SCASB/W/D/Q (AE/AF) with optional REPE/REPNE. */
    if (op == 0xA6u || op == 0xA7u || op == 0xAEu || op == 0xAFu) {
        unsigned width = (op & 1u) ? (op_bits / 8u) : 1u;
        int is_scas = (op == 0xAEu || op == 0xAFu);
        int repeat = rep_f2 || rep_f3;
        uint64_t count = repeat ? ctx->spill_gpr[1] : 1ULL;
        int down = (get_eflags(ctx) & EFLAGS_DF) != 0;
        uint64_t stride = down ? -(uint64_t)width : (uint64_t)width;
        uint64_t rsi = ctx->spill_gpr[6], rdi = ctx->spill_gpr[7], done = 0;
        uint64_t acc = get_gpr(ctx, 0, width * 8u, 1);
        while (done < count) {
            if (eng->steps_executed + done >= eng->max_steps)
                return AOTX_S1_ERR_STEP_LIMIT;
            uint64_t lhs = acc, rhs = 0;
            if (!is_scas && mem_read(eng, rsi, &lhs, width) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (mem_read(eng, rdi, &rhs, width) != 0)
                return AOTX_S1_ERR_BOUNDS;
            (void)alu_add_sub(ctx, lhs, rhs, 0, 1, width * 8u, 0);
            if (!is_scas) rsi += stride;
            rdi += stride;
            done++;
            if (repeat) {
                int zf = (get_eflags(ctx) & EFLAGS_ZF) != 0;
                if ((rep_f3 && !zf) || (rep_f2 && zf))
                    break;
            }
        }
        ctx->spill_gpr[6] = rsi;
        ctx->spill_gpr[7] = rdi;
        if (repeat) ctx->spill_gpr[1] = count - done;
        *rip_io = fc.cur;
        eng->steps_executed += done ? done : 1ULL;
        return AOTX_S1_OK;
    }

    /* PUSH imm8 (6A) / PUSH imm32 (68). */
    if (op == 0x68u || op == 0x6Au) {
        unsigned width = op16 ? 2u : 8u;
        uint64_t val = 0;
        if (op == 0x6Au) {
            uint8_t v = 0;
            if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            val = (uint64_t)(int64_t)(int8_t)v;
        } else if (op16) {
            uint16_t v = 0;
            if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            val = v;
        } else {
            uint32_t v = 0;
            if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            val = (uint64_t)(int64_t)(int32_t)v;
        }
        uint64_t nrsp = ctx->spill_gpr[4] - width;
        if (mem_write(eng, nrsp, &val, width) != 0) return AOTX_S1_ERR_BOUNDS;
        ctx->spill_gpr[4] = nrsp;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* ENTER imm16, imm8 (C8) / LEAVE (C9) — supports op16 (2-byte) and default 64-bit (8-byte). */
    if (op == 0xC8u) {
        uint16_t alloc = 0;
        uint8_t level = 0;
        if (fc_u16(&fc, &alloc) != 0 || fc_u8(&fc, &level) != 0) return AOTX_S1_ERR_BOUNDS;
        level &= 31u;
        unsigned width = op16 ? 2u : 8u;
        uint64_t sp = ctx->spill_gpr[4] - width;
        uint64_t bp = ctx->spill_gpr[5];
        if (mem_write(eng, sp, &bp, width) != 0) return AOTX_S1_ERR_BOUNDS;
        uint64_t frame = sp;
        if (level > 0u) {
            for (unsigned i = 1u; i < level; i++) {
                bp -= width;
                uint64_t ptr = 0;
                if (mem_read(eng, bp, &ptr, width) != 0) return AOTX_S1_ERR_BOUNDS;
                sp -= width;
                if (mem_write(eng, sp, &ptr, width) != 0) return AOTX_S1_ERR_BOUNDS;
            }
            sp -= width;
            if (mem_write(eng, sp, &frame, width) != 0) return AOTX_S1_ERR_BOUNDS;
        }
        set_gpr(ctx, 5, width * 8u, 1, frame);
        ctx->spill_gpr[4] = sp - (uint64_t)alloc;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }
    if (op == 0xC9u) {
        unsigned width = op16 ? 2u : 8u;
        uint64_t bp = 0, sp = ctx->spill_gpr[5];
        if (mem_read(eng, sp, &bp, width) != 0) return AOTX_S1_ERR_BOUNDS;
        set_gpr(ctx, 5, width * 8u, 1, bp);
        ctx->spill_gpr[4] = sp + width;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* LOOPNE (E0), LOOPE (E1), LOOP (E2), JRCXZ/JECXZ (E3). */
    if (op >= 0xE0u && op <= 0xE3u) {
        uint8_t rel8 = 0;
        if (fc_u8(&fc, &rel8) != 0) return AOTX_S1_ERR_BOUNDS;
        int take = 0;
        if (op == 0xE3u) {
            uint64_t cval = addr32 ? (uint64_t)(uint32_t)ctx->spill_gpr[1] : ctx->spill_gpr[1];
            take = (cval == 0ULL);
        } else {
            uint64_t cnt = addr32 ? (uint64_t)(uint32_t)(ctx->spill_gpr[1] - 1ULL) : (ctx->spill_gpr[1] - 1ULL);
            if (addr32) ctx->spill_gpr[1] = (ctx->spill_gpr[1] & ~0xffffffffULL) | cnt;
            else ctx->spill_gpr[1] = cnt;
            int zf = (get_eflags(ctx) & EFLAGS_ZF) != 0;
            take = (cnt != 0ULL) && (op == 0xE2u || (op == 0xE1u ? zf : !zf));
        }
        *rip_io = take ? (fc.cur + (uint64_t)(int64_t)(int8_t)rel8) : fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Both F2 and F3 repeat unconditional string operations. Check every
     * span before writing, but copy in architectural order for overlaps. */
    if (op == 0xa4 || op == 0xa5 || op == 0xaa || op == 0xab || op == 0xac || op == 0xad) {
        unsigned width = (op & 1) ? op_bits / 8 : 1;
        int repeat = rep_f2 || rep_f3, src = (op & ~1) != 0xaa, dst = (op & ~1) != 0xac;
        uint64_t count = repeat ? ctx->spill_gpr[1] : 1;
        if (count > eng->max_steps - eng->steps_executed || count > SIZE_MAX / width)
            return AOTX_S1_ERR_STEP_LIMIT;
        int down = get_eflags(ctx) & EFLAGS_DF;
        uint64_t stride = down ? -(uint64_t)width : width;
        uint64_t from = ctx->spill_gpr[6], to = ctx->spill_gpr[7];
        uint64_t size = count * width, back = down && count ? size - width : 0;
        if (count && src && (from < back || !check_mem(eng, from - back, size, AOTX_S1_MEM_READ)))
            return AOTX_S1_ERR_BOUNDS;
        if (count && dst && (to < back || !check_mem(eng, to - back, size, AOTX_S1_MEM_WRITE)))
            return AOTX_S1_ERR_BOUNDS;
        uint64_t tmp = ctx->spill_gpr[0];
        for (uint64_t j = 0; j < count; j++) {
            if (src) {
                memcpy(&tmp, (void *)(uintptr_t)from, width);
                from += stride;
            }
            if (dst) {
                memcpy((void *)(uintptr_t)to, &tmp, width);
                to += stride;
            }
        }
        if (count && !dst) set_gpr(ctx, 0, width * 8, 1, tmp);
        ctx->spill_gpr[6] = from;
        ctx->spill_gpr[7] = to;
        if (repeat) ctx->spill_gpr[1] = 0;
        *rip_io = fc.cur;
        eng->steps_executed += count ? count : 1;
        return AOTX_S1_OK;
    }

    if (op == 0x9f || op == 0x9e) { /* LAHF / SAHF: bit 1 fixed; no OF or DF write. */
        const uint32_t mask = EFLAGS_SF | EFLAGS_ZF | EFLAGS_AF | EFLAGS_PF | EFLAGS_CF;
        uint32_t flags = get_eflags(ctx);
        if (op == 0x9f) set_gpr(ctx, 4, 8, 0, (flags & mask) | EFLAGS_FIX);
        else set_eflags(ctx, (flags & ~mask) | (get_gpr(ctx, 4, 8, 0) & mask));
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Flag instructions: CLC/STC/CMC/CLD/STD. */
    if (op == 0xF8u || op == 0xF9u || op == 0xF5u || op == 0xFCu || op == 0xFDu) {
        uint32_t f = get_eflags(ctx);
        if (op == 0xF8u) f &= ~EFLAGS_CF;
        else if (op == 0xF9u) f |= EFLAGS_CF;
        else if (op == 0xF5u) f ^= EFLAGS_CF;
        else if (op == 0xFCu) f &= ~EFLAGS_DF;
        else f |= EFLAGS_DF;
        set_eflags(ctx, f);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* In long mode only 66 overrides the default 8-byte stack slot. */
    if ((op >= 0x50 && op <= 0x5f) || op == 0x9c || op == 0x9d) {
        unsigned width = op16 ? 2 : 8;
        uint8_t reg = (op & 7) | ((rex & 1) << 3);
        uint64_t sp = ctx->spill_gpr[4], val = 0;
        if (op == 0x9c || op < 0x58) {
            /* CPL3, user-mode IF reads as set and cannot be changed by POPF. */
            val = op == 0x9c ? (get_eflags(ctx) | 0x200u) : ctx->spill_gpr[reg];
            if (mem_write(eng, sp - width, &val, width)) return AOTX_S1_ERR_BOUNDS;
            ctx->spill_gpr[4] = sp - width;
        } else {
            if (mem_read(eng, sp, &val, width)) return AOTX_S1_ERR_BOUNDS;
            ctx->spill_gpr[4] = sp + width;
            if (op == 0x9d) set_eflags(ctx, (uint32_t)val);
            else set_gpr(ctx, reg, width * 8, 1, val);
        }
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* MOV r8, imm8 (B0..B7) / MOV r, imm32/64 (B8..BF). */
    if (op >= 0xB0u && op <= 0xB7u) {
        uint8_t r = (op - 0xB0u) | ((rex & 1u) ? 8u : 0u);
        uint8_t imm = 0;
        if (fc_u8(&fc, &imm) != 0)
            return AOTX_S1_ERR_BOUNDS;
        set_gpr(ctx, r, 8u, has_rex, imm);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }
    if (op >= 0xB8u && op <= 0xBFu) {
        uint8_t r = (op - 0xB8u) | ((rex & 1u) ? 8u : 0u);
        uint64_t imm = 0;
        if (op_bits == 64u) {
            if (fc_u64(&fc, &imm) != 0) return AOTX_S1_ERR_BOUNDS;
        } else if (op_bits == 16u) {
            uint16_t v = 0;
            if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else {
            uint32_t v = 0;
            if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        }
        set_gpr(ctx, r, op_bits, has_rex, imm);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* MOV r/m, r (88/89), MOV r, r/m (8A/8B), LEA (8D), MOVSXD (63). */
    if (op == 0x88u || op == 0x89u || op == 0x8Au || op == 0x8Bu ||
        op == 0x8Du || op == 0x63u) {
        unsigned bits = (op == 0x88u || op == 0x8Au) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        if (op == 0x8Du) {
            if (!m.is_mem)
                return AOTX_S1_ERR_UNSUPPORTED;
            set_gpr(ctx, m.reg, op_bits, has_rex, finalize_ea(&m, fc.cur));
        } else if (op == 0x63u) {
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, 32u, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            set_gpr(ctx, m.reg, op_bits, has_rex, sign_extend(v, 32u));
        } else if (op == 0x88u || op == 0x89u) {
            uint64_t v = get_gpr(ctx, m.reg, bits, has_rex);
            if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, v) != 0)
                return AOTX_S1_ERR_BOUNDS;
        } else {
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            set_gpr(ctx, m.reg, bits, has_rex, v);
        }
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* MOV r/m, imm (C6/C7). */
    if (op == 0xC6u || op == 0xC7u) {
        unsigned bits = (op == 0xC6u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint64_t imm = 0;
        if (bits == 8u) {
            uint8_t v = 0;
            if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else if (bits == 16u) {
            uint16_t v = 0;
            if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else {
            uint32_t v = 0;
            if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = (uint64_t)(int64_t)(int32_t)v;
        }
        if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, imm) != 0)
            return AOTX_S1_ERR_BOUNDS;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Standard ALU 00..3D (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP). */
    if (op < 0x40u && (op & 7u) <= 5u) {
        uint8_t alu_kind = op >> 3;
        uint8_t form = op & 7u;
        unsigned bits = (form == 0u || form == 2u || form == 4u) ? 8u : op_bits;
        uint64_t res = 0;
        int wb = 1;
        if (form == 4u || form == 5u) {
            uint64_t imm = 0;
            if (bits == 8u) {
                uint8_t v = 0;
                if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = v;
            } else if (bits == 16u) {
                uint16_t v = 0;
                if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = v;
            } else {
                uint32_t v = 0;
                if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = (uint64_t)(int64_t)(int32_t)v;
            }
            exec_alu_op(ctx, alu_kind, get_gpr(ctx, 0, bits, has_rex), imm,
                        bits, &res, &wb);
            if (wb)
                set_gpr(ctx, 0, bits, has_rex, res);
        } else {
            if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (form == 0u || form == 1u) {
                if (m.is_mem && alu_kind != 7u &&
                    !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                               AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                    return AOTX_S1_ERR_BOUNDS;
                uint64_t d = 0;
                if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &d) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                exec_alu_op(ctx, alu_kind, d,
                            get_gpr(ctx, m.reg, bits, has_rex), bits, &res, &wb);
                if (wb && write_rm(eng, ctx, &m, fc.cur, bits, has_rex, res) != 0)
                    return AOTX_S1_ERR_BOUNDS;
            } else {
                uint64_t s = 0;
                if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &s) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                exec_alu_op(ctx, alu_kind, get_gpr(ctx, m.reg, bits, has_rex),
                            s, bits, &res, &wb);
                if (wb)
                    set_gpr(ctx, m.reg, bits, has_rex, res);
            }
        }
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Group 1 ALU r/m, imm (80, 81, 83). */
    if (op == 0x80u || op == 0x81u || op == 0x83u) {
        unsigned bits = (op == 0x80u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint64_t imm = 0;
        if (op == 0x80u || op == 0x83u) {
            uint8_t v = 0;
            if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = (op == 0x83u) ? (uint64_t)(int64_t)(int8_t)v : (uint64_t)v;
        } else if (bits == 16u) {
            uint16_t v = 0;
            if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else {
            uint32_t v = 0;
            if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = (uint64_t)(int64_t)(int32_t)v;
        }
        uint8_t alu_kind = m.reg & 7u;
        if (m.is_mem && alu_kind != 7u &&
            !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
            return AOTX_S1_ERR_BOUNDS;
        uint64_t d = 0, res = 0;
        int wb = 1;
        if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &d) != 0)
            return AOTX_S1_ERR_BOUNDS;
        exec_alu_op(ctx, alu_kind, d, imm, bits, &res, &wb);
        if (wb && write_rm(eng, ctx, &m, fc.cur, bits, has_rex, res) != 0)
            return AOTX_S1_ERR_BOUNDS;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* TEST r/m, r (84/85) & TEST rAX, imm (A8/A9). */
    if (op == 0x84u || op == 0x85u) {
        unsigned bits = (op == 0x84u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint64_t a = 0;
        if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &a) != 0)
            return AOTX_S1_ERR_BOUNDS;
        update_flags_logic(ctx, a & get_gpr(ctx, m.reg, bits, has_rex), bits);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }
    if (op == 0xA8u || op == 0xA9u) {
        unsigned bits = (op == 0xA8u) ? 8u : op_bits;
        uint64_t imm = 0;
        if (bits == 8u) {
            uint8_t v = 0;
            if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else if (bits == 16u) {
            uint16_t v = 0;
            if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = v;
        } else {
            uint32_t v = 0;
            if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
            imm = (uint64_t)(int64_t)(int32_t)v;
        }
        update_flags_logic(ctx, get_gpr(ctx, 0, bits, has_rex) & imm, bits);
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Shift / Rotate group (C0, C1, D0, D1, D2, D3). */
    if (op == 0xC0u || op == 0xC1u || op == 0xD0u || op == 0xD1u ||
        op == 0xD2u || op == 0xD3u) {
        unsigned bits = (op == 0xC0u || op == 0xD0u || op == 0xD2u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint8_t cnt = 1u;
        if (op == 0xC0u || op == 0xC1u) {
            if (fc_u8(&fc, &cnt) != 0) return AOTX_S1_ERR_BOUNDS;
        } else if (op == 0xD2u || op == 0xD3u) {
            cnt = (uint8_t)ctx->spill_gpr[1]; /* CL */
        }
        if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                                   AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
            return AOTX_S1_ERR_BOUNDS;
        uint64_t v = 0, res = 0;
        if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v) != 0)
            return AOTX_S1_ERR_BOUNDS;
        enum aotx_s1_status st =
            exec_shift_rot(ctx, m.reg & 7u, v, cnt, bits, &res);
        if (st != AOTX_S1_OK)
            return st;
        if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, res) != 0)
            return AOTX_S1_ERR_BOUNDS;
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Group 3 F6/F7: TEST (/0), NOT (/2), NEG (/3). */
    if (op == 0xF6u || op == 0xF7u) {
        unsigned bits = (op == 0xF6u) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint8_t sub = m.reg & 7u;
        if (sub == 0u || sub == 1u) {
            uint64_t imm = 0;
            if (bits == 8u) {
                uint8_t v = 0;
                if (fc_u8(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = v;
            } else if (bits == 16u) {
                uint16_t v = 0;
                if (fc_u16(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = v;
            } else {
                uint32_t v = 0;
                if (fc_u32(&fc, &v) != 0) return AOTX_S1_ERR_BOUNDS;
                imm = (uint64_t)(int64_t)(int32_t)v;
            }
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            update_flags_logic(ctx, v & imm, bits);
        } else if (sub == 2u || sub == 3u) {
            if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t r = (sub == 2u) ? ((~v) & width_mask(bits))
                                     : alu_add_sub(ctx, 0, v, 0, 1, bits, 0);
            if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, r) != 0)
                return AOTX_S1_ERR_BOUNDS;
        } else if (sub == 4 || sub == 5) {
            /* Read before either implicit destination changes (including RDX aliases). */
            uint64_t b;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &b)) return AOTX_S1_ERR_BOUNDS;
            uint64_t a = get_gpr(ctx, 0, bits, has_rex);
            unsigned __int128 prod = (unsigned __int128)a * b;
            int overflow = (prod >> bits) != 0;
            if (sub == 5) {
                __int128 signed_prod = (__int128)(int64_t)sign_extend(a, bits) * (int64_t)sign_extend(b, bits);
                prod = (unsigned __int128)signed_prod;
                overflow = signed_prod != (int64_t)sign_extend((uint64_t)prod & width_mask(bits), bits);
            }
            set_gpr(ctx, 0, bits == 8 ? 16 : bits, has_rex, (uint64_t)prod);
            if (bits != 8) set_gpr(ctx, 2, bits, has_rex, (uint64_t)(prod >> bits));
            uint32_t mask = EFLAGS_CF | EFLAGS_OF;
            set_eflags(ctx, (get_eflags(ctx) & ~mask) | (overflow ? mask : 0));
        } else { /* DIV / IDIV: unsigned magnitudes avoid MIN/-1 UB. */
            uint64_t divisor;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &divisor)) return AOTX_S1_ERR_BOUNDS;
            if (!divisor) return AOTX_S1_ERR_DIV_ZERO;
            uint64_t mask = width_mask(bits);
            uint64_t hi = bits == 8 ? (ctx->spill_gpr[0] >> 8) & mask : ctx->spill_gpr[2] & mask;
            unsigned __int128 full = ((unsigned __int128)hi << bits) | (ctx->spill_gpr[0] & mask);
            int neg = sub == 7 && (hi >> (bits - 1));
            int neg_b = sub == 7 && (divisor >> (bits - 1));
            if (neg) full = -full & (((unsigned __int128)mask << bits) | mask);
            if (neg_b) divisor = -divisor & mask;
            unsigned __int128 q = full / divisor;
            uint64_t rem = full % divisor;
            int neg_q = neg ^ neg_b;
            if (q > (sub == 6 ? mask : (mask >> 1) + neg_q)) return AOTX_S1_ERR_DIV_ZERO; /* #DE */
            set_gpr(ctx, 0, bits, 1, neg_q ? -(uint64_t)q : (uint64_t)q);
            set_gpr(ctx, bits == 8 ? 4 : 2, bits, 0, neg ? -rem : rem);
        }
        *rip_io = fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Group 5 FE/FF: INC (/0), DEC (/1), CALL r/m64 (/2), JMP r/m64 (/4), PUSH r/m64 (/6). */
    if (op == 0xFEu || op == 0xFFu) {
        unsigned bits = (op == 0xFEu) ? 8u : op_bits;
        if (decode_modrm(&fc, ctx, rex, seg_gs, &m) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint8_t sub = m.reg & 7u;
        if (sub == 0u || sub == 1u) {
            if (m.is_mem && !check_mem(eng, finalize_ea(&m, fc.cur), bits / 8u,
                                       AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE))
                return AOTX_S1_ERR_BOUNDS;
            uint64_t v = 0;
            if (read_rm(eng, ctx, &m, fc.cur, bits, has_rex, &v) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t r = alu_add_sub(ctx, v, 1, 0, sub == 1u, bits, 1);
            if (write_rm(eng, ctx, &m, fc.cur, bits, has_rex, r) != 0)
                return AOTX_S1_ERR_BOUNDS;
            *rip_io = fc.cur;
        } else if (op == 0xFFu && (sub == 2u || sub == 4u)) {
            uint64_t target = 0;
            if (read_rm(eng, ctx, &m, fc.cur, 64u, 1, &target) != 0)
                return AOTX_S1_ERR_BOUNDS;
            if (sub == 2u) {
                uint64_t nrsp = ctx->spill_gpr[4] - 8ULL;
                if (mem_write(eng, nrsp, &fc.cur, 8) != 0)
                    return AOTX_S1_ERR_BOUNDS;
                ctx->spill_gpr[4] = nrsp;
            }
            *rip_io = target;
        } else if (op == 0xFFu && sub == 6u) {
            unsigned width = op16 ? 2 : 8;
            uint64_t val = 0;
            if (read_rm(eng, ctx, &m, fc.cur, width * 8, 1, &val) != 0)
                return AOTX_S1_ERR_BOUNDS;
            uint64_t nrsp = ctx->spill_gpr[4] - width;
            if (mem_write(eng, nrsp, &val, width) != 0)
                return AOTX_S1_ERR_BOUNDS;
            ctx->spill_gpr[4] = nrsp;
            *rip_io = fc.cur;
        } else {
            return AOTX_S1_ERR_UNSUPPORTED;
        }
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* Jcc rel8 (70..7F). */
    if (op >= 0x70u && op <= 0x7Fu) {
        uint8_t rel8 = 0;
        if (fc_u8(&fc, &rel8) != 0)
            return AOTX_S1_ERR_BOUNDS;
        *rip_io = eval_cc(get_eflags(ctx), op & 0x0fu)
                      ? (fc.cur + (uint64_t)(int64_t)(int8_t)rel8)
                      : fc.cur;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* JMP rel8 (EB) / JMP rel32 (E9) / CALL rel32 (E8). */
    if (op == 0xEBu) {
        uint8_t rel8 = 0;
        if (fc_u8(&fc, &rel8) != 0)
            return AOTX_S1_ERR_BOUNDS;
        *rip_io = fc.cur + (uint64_t)(int64_t)(int8_t)rel8;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }
    if (op == 0xE9u || op == 0xE8u) {
        uint32_t rel32 = 0;
        if (fc_u32(&fc, &rel32) != 0)
            return AOTX_S1_ERR_BOUNDS;
        if (op == 0xE8u) {
            uint64_t nrsp = ctx->spill_gpr[4] - 8ULL;
            if (mem_write(eng, nrsp, &fc.cur, 8) != 0)
                return AOTX_S1_ERR_BOUNDS;
            ctx->spill_gpr[4] = nrsp;
        }
        *rip_io = fc.cur + (uint64_t)(int64_t)(int32_t)rel32;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    /* RET (C3) / RET imm16 (C2). */
    if (op == 0xC3u || op == 0xC2u) {
        uint16_t adj = 0;
        if (op == 0xC2u && fc_u16(&fc, &adj) != 0)
            return AOTX_S1_ERR_BOUNDS;
        uint64_t ret_va = 0;
        if (mem_read(eng, ctx->spill_gpr[4], &ret_va, 8) != 0)
            return AOTX_S1_ERR_BOUNDS;
        ctx->spill_gpr[4] += 8ULL + (uint64_t)adj;
        *rip_io = ret_va;
        eng->steps_executed++;
        return AOTX_S1_OK;
    }

    return AOTX_S1_ERR_UNSUPPORTED;
}

enum aotx_s1_status aotx_s1_step_interp(struct aotx_s1_engine *eng, aotx_thread_ctx_t *ctx, uint64_t *rip) {
    if (!eng || !ctx || !rip) return AOTX_S1_ERR_INTERNAL;
    aotx_ymm_ext_t *ext = eng->ymm_ext;
    if (!aotx_ymm_valid(ext)) return AOTX_S1_ERR_INTERNAL;
    aotx_ymm_resume(ctx, ext);
    enum aotx_s1_status rc = step_inner(eng, ctx, rip);
    aotx_ymm_suspend(ctx, ext);
    if (rc == AOTX_S1_ERR_UD2) {
        eng->last_rip = *rip;
        eng->last_ntstatus = STATUS_ILLEGAL_INSTRUCTION;
        eng->last_status = rc;
    }
    return rc;
}

/* ---- Two-tier Stage 1 execution loop (Stage 1A interp + 1B JIT + .aot handoff) ---- */

static struct aotx_s1_hot_entry *find_or_add_hot(struct aotx_s1_engine *eng,
                                                 uint64_t rip) {
    for (uint32_t i = 0; i < eng->hot_count; i++) {
        if (eng->hot[i].rip == rip)
            return &eng->hot[i];
    }
    if (eng->hot_count < 64u) {
        struct aotx_s1_hot_entry *e = &eng->hot[eng->hot_count++];
        e->rip = rip;
        e->hits = 0;
        e->uncompilable = 0;
        return e;
    }
    return NULL;
}

enum aotx_s1_status aotx_s1_run(struct aotx_s1_engine *eng,
                                struct aotx_thread_context *ctx,
                                uint64_t start_rip) {
    if (!eng || !ctx || !aotx_ymm_valid(eng->ymm_ext))
        return AOTX_S1_ERR_INTERNAL;
    uint64_t rip = start_rip;
    int first_step = 1;

    while (rip != eng->root_ret_va) {
        if (eng->steps_executed >= eng->max_steps) {
            eng->last_rip = rip;
            eng->last_status = AOTX_S1_ERR_STEP_LIMIT;
            return AOTX_S1_ERR_STEP_LIMIT;
        }

        /* 1. Handoff back into lifted .aot function whenever entering a known entry
         *    (skip on first_step to avoid ping-ponging if entry itself deopted at +0). */
        if (!first_step && eng->aot_lookup && eng->aot_call) {
            const void *aot_pc = eng->aot_lookup(rip, eng->aot_user);
            if (aot_pc) {
                uint64_t expected_ret = 0;
                if (mem_read(eng, ctx->spill_gpr[4], &expected_ret, 8) != 0) {
                    eng->last_rip = rip;
                    eng->last_status = AOTX_S1_ERR_BOUNDS;
                    return AOTX_S1_ERR_BOUNDS;
                }
                int64_t sd = 0;
                aotx_ymm_resume(ctx,eng->ymm_ext);
                int arc = eng->aot_call(ctx, aot_pc, expected_ret, &sd,
                                        eng->aot_user);
                aotx_ymm_suspend(ctx,eng->ymm_ext);
                eng->accum_sp_delta += sd;
                eng->returned_to_aot_calls++;
                if (arc != 0) {
                    eng->last_rip = rip;
                    eng->last_status = AOTX_S1_ERR_INTERNAL;
                    return AOTX_S1_ERR_INTERNAL;
                }
                rip = expected_ret;
                continue;
            }
        }
        first_step = 0;

        /* 2. Stage 1B Baseline JIT lookup & hot-threshold promotion (ARM64). */
#if defined(__aarch64__)
        if (eng->jit && eng->jit->enabled) {
            const void *rx_pc = aotx_s1_jit_lookup(eng->jit, rip);
            if (!rx_pc) {
                struct aotx_s1_hot_entry *h = find_or_add_hot(eng, rip);
                if (h && !h->uncompilable) {
                    h->hits++;
                    if (h->hits >= eng->hot_threshold) {
                        rx_pc = aotx_s1_jit_compile_block(eng->jit, eng, ctx, rip);
                        if (!rx_pc)
                            h->uncompilable = 1;
                    }
                }
            }
            if (rx_pc) {
                int64_t sd = 0;
                aotx_ymm_resume(ctx,eng->ymm_ext);
                rip = aotx_w4_1_run_jit_block(ctx, rx_pc, &sd);
                aotx_ymm_suspend(ctx,eng->ymm_ext);
                eng->accum_sp_delta += sd;
                eng->jit->hits++;
                eng->jit_hits++;
                eng->steps_executed++;
                continue;
            }
        }
#else
        (void)find_or_add_hot;
#endif

        /* 3. Stage 1A interpreter single step. */
        eng->interp_blocks++;
        enum aotx_s1_status st = aotx_s1_step_interp(eng, ctx, &rip);
        if (st != AOTX_S1_OK) {
            eng->last_rip = rip;
            if (st == AOTX_S1_ERR_BOUNDS)
                eng->last_ntstatus = STATUS_ACCESS_VIOLATION;
            else if (st == AOTX_S1_ERR_DIV_ZERO)
                eng->last_ntstatus = STATUS_DIV_ZERO;
            eng->last_status = st;
            return st;
        }
    }

    eng->last_rip = rip;
    eng->last_status = AOTX_S1_OK;
    return AOTX_S1_OK;
}

/* W6-3a. All memory checks precede any architectural updates. A VSIB index is
 * a vector (including register 4), not the ordinary SIB no-index sentinel. */
typedef union {
    uint8_t bytes[32];
    uint32_t d[8];
    uint64_t q[4];
    float f[8];
    double g[4];
} vx_vec;
static vx_vec vx_get(const aotx_thread_ctx_t *c, unsigned r) {
    vx_vec v;
    memcpy(v.bytes, c->spill_xmm[r], 16);
    memcpy(v.bytes + 16, c->spill_ymm_hi[r], 16);
    return v;
}
static void vx_put(aotx_thread_ctx_t *c, unsigned r, vx_vec v, unsigned len) {
    memcpy(c->spill_xmm[r], v.bytes, 16);
    if (len == 32)
        memcpy(c->spill_ymm_hi[r], v.bytes + 16, 16);
    else
        memset(c->spill_ymm_hi[r], 0, 16);
}
static uint64_t vx_lane(const vx_vec *v, unsigned i, unsigned u) {
    uint64_t n = 0;
    memcpy(&n, v->bytes + i * u, u);
    return n;
}
static int vx_access(const struct aotx_s1_engine *e, uint64_t a, unsigned n, int store) {
    if (e->jit_enforce_data_bounds &&
        (n > e->jit_data_size || a < e->jit_data_base || a - e->jit_data_base > e->jit_data_size - n))
        return 0;
    return check_mem(e, a, n, store ? AOTX_S1_MEM_WRITE : AOTX_S1_MEM_READ);
}
static enum aotx_s1_status vx_masked(struct fetch_cur *fc, aotx_thread_ctx_t *c, struct vx x, unsigned reg,
                                     uint64_t ea, unsigned sib) {
    int gather = x.op->kind == VX_Gather, store = vx_has(&x, 's');
    unsigned u = x.unit, iu = 4u << (x.op->code & 1), idx = (sib >> 3 & 7) | ((x.rex & 2) << 2);
    if (gather && (reg == idx || reg == x.v || x.v == idx)) return AOTX_S1_ERR_UD2;
    unsigned lanes = x.len / (gather && iu > u ? iu : u);
    vx_vec mask = vx_get(c, x.v), indices = vx_get(c, idx), d = vx_get(c, reg), out = {0};
    uint64_t addr[8];
    unsigned active = 0;
    for (unsigned i = 0; i < lanes; i++) {
        if (gather) memcpy(out.bytes + i * u, d.bytes + i * u, u);
        if (!(vx_lane(&mask, i, u) >> (u * 8 - 1))) continue;
        active |= 1u << i;
        addr[i] = gather ? ea : ea + i * u;
        if (gather) addr[i] += sign_extend(vx_lane(&indices, i, iu), 8 * iu) << (sib >> 6);
        if (!vx_access(fc->eng, addr[i], u, store)) return AOTX_S1_ERR_BOUNDS;
    }
    for (unsigned i = 0; i < lanes; i++)
        if (active & (1u << i)) {
            if (store)
                memcpy((void *)(uintptr_t)addr[i], d.bytes + i * u, u);
            else
                memcpy(out.bytes + i * u, (void *)(uintptr_t)addr[i], u);
        }
    if (!store) vx_put(c, reg, out, lanes * u > 16 ? 32 : 16);
    if (gather) vx_put(c, x.v, (vx_vec){0}, 16);
    return AOTX_S1_OK;
}
static void vx_bmi(aotx_thread_ctx_t *c, struct vx x, unsigned r, uint64_t b) {
    unsigned bits = 8 * x.unit;
    uint64_t mask = width_mask(bits), a = c->spill_gpr[x.v] & mask, out = 0;
    unsigned n = a & (bits - 1), start = a & 255, length = a >> 8 & 255, cf = 0;
    int flags = 1;
    b &= mask;
    switch (x.op->kind) {
    case VX_Andn: out = ~a & b; break;
    case VX_Bextr:
        if (start < bits) out = (b >> start) & (length >= bits ? mask : (1ULL << length) - 1);
        break;
    case VX_Bls:
        cf = r == 3 ? b != 0 : b == 0;
        out = r == 1 ? b & (b - 1) : r == 2 ? b ^ (b - 1) : b & -b;
        r = x.v;
        break;
    case VX_Tzcnt:
        cf = b == 0;
        out = b ? (unsigned)__builtin_ctzll(b) : bits;
        break;
    case VX_Bzhi:
        cf = start >= bits;
        out = cf ? b : b & ((1ULL << start) - 1);
        break;
    default:
        flags = 0;
        switch (x.op->kind) {
        case VX_Mulx: {
            __uint128_t prod = (__uint128_t)(c->spill_gpr[2] & mask) * b;
            c->spill_gpr[x.v] = (uint64_t)prod & mask;
            out = (uint64_t)(prod >> bits); /* high wins for coincident destinations */
            break;
        }
        case VX_Rorx:
            n = x.imm & (bits - 1);
            out = n ? (b >> n) | (b << (bits - n)) : b;
            break;
        case VX_Sarx: out = (int64_t)sign_extend(b, bits) >> n; break;
        case VX_Shlx: out = b << n; break;
        case VX_Shrx: out = b >> n; break;
        default:
            for (uint64_t bit = 1; b; bit <<= 1, b &= b - 1) {
                uint64_t pos = b & -b;
                if (x.op->kind == VX_Pdep)
                    out |= (a & bit) ? pos : 0;
                else
                    out |= (a & pos) ? bit : 0;
            }
        }
    }
    out &= mask;
    c->spill_gpr[r] = out;
    if (flags) {
        uint32_t f = (c->eflags_mat & ~0x8d5u) | 2 | cf;
        if (!out) f |= EFLAGS_ZF;
        if ((out >> (bits - 1)) && x.op->kind != VX_Bextr) f |= EFLAGS_SF;
        c->eflags_mat = f;
        c->cf_style = AOTX_CF_DIRTY;
        c->lazy_op = 0;
    }
}

/* Host regression builds do not link libm. Use single-rounding instructions,
 * never contract an ordinary multiply followed by an add. */
#if defined(__x86_64__)
#define VX_FP __attribute__((target("fma,sse4.1")))
#else
#define VX_FP
#endif
static VX_FP float vx_round_f32(float v, unsigned mode) {
#if defined(__aarch64__)
    switch (mode & 3u) {
    case 0: __asm__("frintn %s0, %s1" : "=w"(v) : "w"(v)); break;
    case 1: __asm__("frintm %s0, %s1" : "=w"(v) : "w"(v)); break;
    case 2: __asm__("frintp %s0, %s1" : "=w"(v) : "w"(v)); break;
    default: __asm__("frintz %s0, %s1" : "=w"(v) : "w"(v)); break;
    }
#else
    switch (mode & 3u) {
    case 0: __asm__("roundss $8, %1, %0" : "=x"(v) : "x"(v)); break;
    case 1: __asm__("roundss $9, %1, %0" : "=x"(v) : "x"(v)); break;
    case 2: __asm__("roundss $10, %1, %0" : "=x"(v) : "x"(v)); break;
    default: __asm__("roundss $11, %1, %0" : "=x"(v) : "x"(v)); break;
    }
#endif
    return v;
}
static VX_FP double vx_round_f64(double v, unsigned mode) {
#if defined(__aarch64__)
    switch (mode & 3u) {
    case 0: __asm__("frintn %d0, %d1" : "=w"(v) : "w"(v)); break;
    case 1: __asm__("frintm %d0, %d1" : "=w"(v) : "w"(v)); break;
    case 2: __asm__("frintp %d0, %d1" : "=w"(v) : "w"(v)); break;
    default: __asm__("frintz %d0, %d1" : "=w"(v) : "w"(v)); break;
    }
#else
    switch (mode & 3u) {
    case 0: __asm__("roundsd $8, %1, %0" : "=x"(v) : "x"(v)); break;
    case 1: __asm__("roundsd $9, %1, %0" : "=x"(v) : "x"(v)); break;
    case 2: __asm__("roundsd $10, %1, %0" : "=x"(v) : "x"(v)); break;
    default: __asm__("roundsd $11, %1, %0" : "=x"(v) : "x"(v)); break;
    }
#endif
    return v;
}
static VX_FP uint64_t vx_int(double v, unsigned width, unsigned rc) {
    v = vx_round_f64(v, rc);
    if (width == 4) return v >= -0x1p31 && v < 0x1p31 ? (uint32_t)(int32_t)v : 0x80000000u;
    return v >= -0x1p63 && v < 0x1p63 ? (uint64_t)(int64_t)v : 1ULL << 63;
}
static double vx_sqrt(double v) {
#if defined(__aarch64__)
    __asm__("fsqrt %d0, %d1" : "=w"(v) : "w"(v));
#else
    __asm__("sqrtsd %1, %0" : "=x"(v) : "x"(v));
#endif
    return v;
}
static int vx_cmp(double a, double b, unsigned p) {
    int un = a != a || b != b;
    /* Bits: less, equal, greater, unordered; signalling variants have the
     * same boolean truth table as the corresponding quiet comparison. */
    static const uint8_t pred[] = {2, 1, 3, 8, 13, 14, 12, 7, 10, 9, 11, 0, 5, 6, 4, 15};
    return (pred[p & 15] & (un ? 8 : a < b ? 1 : a == b ? 2 : 4)) != 0;
}
static VX_FP void vx_fp(struct vx x, vx_vec a, vx_vec b, vx_vec d, vx_vec *out) {
    unsigned u = x.unit, count = vx_has(&x, 'c') ? 1 : x.len / u, op = x.op->code;
    if (vx_has(&x, 'c')) *out = x.op->kind == VX_Fma ? d : a;
    for (unsigned i = 0; i < count; i++) {
        double lhs = u == 4 ? a.f[i] : a.g[i], rhs = u == 4 ? b.f[i] : b.g[i], val;
        switch (x.op->kind) {
        case VX_Add: val = lhs + rhs; break;
        case VX_Sub: val = lhs - rhs; break;
        case VX_Mul: val = lhs * rhs; break;
        case VX_Div: val = u == 4 ? a.f[i] / b.f[i] : lhs / rhs; break;
        case VX_Sqrt: val = vx_sqrt(rhs); break;
        case VX_Min:
        case VX_Max:
            memcpy(out->bytes + i * u,
                   ((x.op->kind == VX_Min ? lhs < rhs : lhs > rhs) ? a.bytes : b.bytes) + i * u, u);
            continue;
        case VX_Cmp: memset(out->bytes + i * u, -vx_cmp(lhs, rhs, x.imm), u); continue;
        case VX_Hadd:
        case VX_Hsub: {
            unsigned half = 8 / u, j = (i / half & ~1u) * half + 2 * (i % half);
            vx_vec *src = (i & half) ? &b : &a;
            lhs = u == 4 ? src->f[j] : src->g[j];
            rhs = u == 4 ? src->f[j + 1] : src->g[j + 1];
            val = x.op->kind == VX_Hadd ? lhs + rhs : lhs - rhs;
            break;
        }
        default: { /* FMA: 132=d*b+a, 213=a*d+b, 231=a*b+d */
            unsigned family = op >> 4 & 15, variant = op & 15;
            double dst = u == 4 ? d.f[i] : d.g[i];
            double m = family == 9 ? dst : lhs, n = family == 10 ? dst : rhs;
            double add = family == 9 ? lhs : family == 10 ? rhs : dst;
            if (variant >= 12) m = -m;
            if (variant < 8 ? !((i ^ variant) & 1) : (variant & 2) != 0) add = -add;
            val = u == 4 ? __builtin_fmaf((float)m, (float)n, (float)add) : __builtin_fma(m, n, add);
        }
        }
        if (u == 4)
            out->f[i] = (float)val;
        else
            out->g[i] = val;
    }
}

static vx_vec vx_integer(struct vx x, unsigned reg, vx_vec a, vx_vec b, vx_vec blend) {
    vx_vec out = {0};
    unsigned u = x.unit, op = x.op->code, imm = x.imm;
    enum vx_kind k = x.op->kind;
    if (k == VX_ShiftImm && (reg == 3 || reg == 7)) {
        for (unsigned i = 0; i < x.len; i++) {
            int j = (int)i + (reg == 3 ? (int)imm : -(int)imm);
            if (j >= 0 && (unsigned)j / 16 == i / 16) out.bytes[i] = b.bytes[j];
        }
        return out;
    }
    if (k == VX_Umul || k == VX_Smul) {
        for (unsigned i = 0; i < x.len / 8; i++) {
            uint32_t m = a.d[2 * i], n = b.d[2 * i];
            out.q[i] = k == VX_Umul ? (uint64_t)m * n : (uint64_t)((int64_t)(int32_t)m * (int32_t)n);
        }
        return out;
    }
    if (u == 16) u = 1; /* bitwise */
    unsigned bits = 8 * u, lanes = 16 / u;
    uint64_t mask = width_mask(bits);
    for (unsigned i = 0; i < x.len / u; i++) {
        unsigned j = i % lanes, base = i - j;
        uint64_t m = vx_lane(&a, i, u), n = vx_lane(&b, i, u), z = 0;
        int64_t sm = (int64_t)sign_extend(m, bits), sn = (int64_t)sign_extend(n, bits);
        switch (k) {
        case VX_And: z = m & n; break;
        case VX_AndnV: z = ~m & n; break;
        case VX_Or: z = m | n; break;
        case VX_Xor: z = m ^ n; break;
        case VX_Iadd: z = m + n; break;
        case VX_Isub: z = m - n; break;
        case VX_Imul: z = m * n; break;
        case VX_Uadd: z = m + n > mask ? mask : m + n; break;
        case VX_Usub: z = m < n ? 0 : m - n; break;
        case VX_Sadd:
        case VX_Ssub:
        case VX_PackU:
        case VX_PackS: {
            int pack = k == VX_PackS || k == VX_PackU;
            int64_t val =
                pack ? (int64_t)sign_extend(
                           vx_lane(j < lanes / 2 ? &a : &b, base / 2 + j % (lanes / 2), 2 * u), bits * 2)
                : k == VX_Sadd ? sm + sn
                               : sm - sn;
            int64_t hi = k == VX_PackU ? mask : mask / 2, lo = k == VX_PackU ? 0 : -hi - 1;
            z = val < lo ? lo : val > hi ? hi : val;
            break;
        }
        case VX_Gt: z = -(sm > sn); break;
        case VX_Eq: z = -(m == n); break;
        case VX_ZipLo:
        case VX_ZipHi: z = vx_lane(j & 1 ? &b : &a, base + j / 2 + (k == VX_ZipHi ? lanes / 2 : 0), u); break;
        case VX_Sx:
        case VX_Zx: {
            unsigned size = vx_src_unit(&x);
            z = vx_lane(&b, i, size);
            if (k == VX_Sx) z = sign_extend(z, size * 8);
            break;
        }
        case VX_ShiftImm:
        case VX_Sll:
        case VX_Srl:
        case VX_Sra:
        case VX_Sllv:
        case VX_Srlv:
        case VX_Srav: {
            uint64_t cnt = k == VX_ShiftImm ? imm : k == VX_Sll || k == VX_Srl || k == VX_Sra ? b.q[0] : n;
            if (k == VX_ShiftImm) m = n;
            if (k == VX_Sra || k == VX_Srav || (k == VX_ShiftImm && reg == 4))
                z = (int64_t)sign_extend(m, bits) >> (cnt < bits ? cnt : bits - 1);
            else if (cnt < bits)
                z = k == VX_Sll || k == VX_Sllv || (k == VX_ShiftImm && reg == 6) ? m << cnt : m >> cnt;
            break;
        }
        case VX_ShufB: z = n & 128 ? 0 : a.bytes[base + (n & 15)]; break;
        case VX_ShufI: {
            unsigned group = j & 4, sel = (imm >> (2 * (j & 3))) & 3;
            z = vx_lane(&b, (x.op->pp == 1 || (x.op->pp == 2) == (group != 0)) ? base + group + sel : i, u);
            break;
        }
        case VX_Align:
            z = j + imm < 16 ? b.bytes[base + j + imm] : j + imm < 32 ? a.bytes[base + j + imm - 16] : 0;
            break;
        case VX_Blend: z = (imm >> (i & 7) & 1) ? n : m; break;
        case VX_BlendV: z = (vx_lane(&blend, i, u) >> (bits - 1)) ? n : m; break;
        case VX_PermD: z = b.d[m & 7]; break;
        case VX_PermQ: z = b.q[imm >> (i * 2) & 3]; break;
        case VX_Permil:
            if (op >> 8 == 2)
                z = vx_lane(&a, base + (u == 4 ? n & 3 : n >> 1 & 1), u);
            else
                z = vx_lane(&b, base + (u == 4 ? (imm >> (2 * j)) & 3 : (imm >> i) & 1), u);
            break;
        case VX_Shuf:
            z = vx_lane(j < lanes / 2 ? &a : &b, base + (u == 4 ? (imm >> (2 * j)) & 3 : (imm >> i) & 1), u);
            break;
        default: break;
        }
        memcpy(out.bytes + i * u, &z, u);
    }
    return out;
}
static enum aotx_s1_status vx_step(struct fetch_cur *fc, aotx_thread_ctx_t *c, unsigned lead, unsigned rex,
                                   int gs) {
    uint8_t prefix = 0, ctl = 0, byte = 0;
    unsigned map = 4;
    if (lead == 0xf3) {
        ctl = 0x7a | ((rex & 8) << 4);
        rex &= 7;
    } else {
        if (fc_u8(fc, &prefix)) return AOTX_S1_ERR_BOUNDS;
        if (lead == 0xc4) {
            map = prefix & 31;
            if (!map || map > 3) return AOTX_S1_ERR_UD2;
            rex = (prefix ^ 255) >> 5;
            if (fc_u8(fc, &ctl)) return AOTX_S1_ERR_BOUNDS;
        } else {
            map = 1;
            rex = (prefix ^ 255) >> 5 & 4;
            ctl = prefix & 127;
        }
    }
    struct vx x;
    if (fc_u8(fc, &byte)) return AOTX_S1_ERR_BOUNDS;
    if (vx_decode(&x, map, rex, ctl, byte))
        return vector_op(fc, c, x, gs, 0);
    if (lead != 0xf3) {
        enum aotx_s1_status erc = exec_ext_simd(fc, c, map, ctl & 3u, byte, rex,
                                                ((ctl >> 3) & 15u) ^ 15u,
                                                (ctl & 4u) ? 32u : 16u, ctl >> 7, gs, 0);
        if (erc != AOTX_S1_ERR_UNSUPPORTED)
            return erc;
    }
    return AOTX_S1_ERR_UD2;
}

static enum aotx_s1_status vector_op(struct fetch_cur *fc, aotx_thread_ctx_t *c, struct vx x,
                                      int gs, int legacy) {
    unsigned byte = x.op->code & 255, rex = x.rex;
    enum vx_kind k = x.op->kind;
    if (k == VX_Zero) {
        if (x.len == 32) memset(c->spill_xmm, 0, 256);
        memset(c->spill_ymm_hi, 0, 256);
        return AOTX_S1_OK;
    }
    struct modrm_dec m;
    unsigned at = fc->len;
    if (decode_modrm(fc, c, x.rex, gs, &m)) return AOTX_S1_ERR_BOUNDS;
    unsigned reg = m.reg, rm = m.rm, len = x.len, u = x.unit, size = vx_size(&x);
    if (!vx_valid(&x, reg, m.is_mem)) return AOTX_S1_ERR_UD2;
    if (vx_has(&x, 'i') && fc_u8(fc, &x.imm)) return AOTX_S1_ERR_BOUNDS;
    if (legacy) {
        if (k == VX_Cmp) x.imm &= 7;
        x.v = vx_has(&x, 's') || vx_has(&x, 'n') ? rm : reg;
    }
    uint64_t ea = finalize_ea(&m, fc->cur);
    if (k == VX_Gather || k == VX_MaskMov) {
        unsigned sib = 0;
        if (k == VX_Gather) {
            if ((fc->bytes[at] & 7) != 4) return AOTX_S1_ERR_UD2;
            sib = fc->bytes[at + 1];
            unsigned idx = (sib >> 3 & 7) | ((rex & 2) << 2);
            if (idx != 4) ea -= c->spill_gpr[idx] << (sib >> 6); /* undo ordinary SIB */
        }
        return vx_masked(fc, c, x, reg, ea, sib);
    }
    int store = vx_has(&x, 's'), scalar = vx_has(&x, 'c');
    vx_vec d = vx_get(c, reg), a = vx_get(c, x.v), b = {0}, out = {0};
    if (m.is_mem) {
        if ((vx_has(&x, 'a') && ea % size) || !vx_access(fc->eng, ea, size, store)) return AOTX_S1_ERR_BOUNDS;
        if (!store) memcpy(b.bytes, (const void *)(uintptr_t)ea, size);
    } else if (vx_has(&x, 'h') || vx_has(&x, 'b'))
        b.q[0] = c->spill_gpr[rm];
    else
        b = vx_get(c, rm);
    if (vx_has(&x, 'b')) {
        vx_bmi(c, x, reg, b.q[0]);
        return AOTX_S1_OK;
    }
    unsigned dst = store ? rm : vx_has(&x, 'n') ? x.v : reg;
    switch (k) {
    case VX_Move:
    case VX_Qmov:
    case VX_Gmov:
        if (scalar && !m.is_mem) out = a;
        memcpy(out.bytes, store ? d.bytes : b.bytes, size);
        break;
    case VX_Half:
        if (store)
            out.q[0] = d.q[byte == 0x17];
        else {
            out = a;
            out.q[byte == 0x16] = b.q[byte == 0x12 && !m.is_mem];
        }
        break;
    case VX_Dup:
        for (unsigned i = 0; i < len / u; i++)
            memcpy(out.bytes + u * i, b.bytes + u * ((i & ~1u) + (byte == 0x16)), u);
        break;
    case VX_Mask: {
        uint32_t mask = 0;
        for (unsigned i = 0; i < len / u; i++) mask |= (uint32_t)(b.bytes[i * u + u - 1] >> 7) << i;
        c->spill_gpr[reg] = mask;
        return AOTX_S1_OK;
    }
    case VX_Add:
    case VX_Sub:
    case VX_Mul:
    case VX_Div:
    case VX_Min:
    case VX_Max:
    case VX_Sqrt:
    case VX_Cmp:
    case VX_Hadd:
    case VX_Hsub:
    case VX_Fma: vx_fp(x, a, b, d, &out); break;
    case VX_Fconv:
    case VX_DqFp:
    case VX_FpDq:
        if (scalar) out = a;
        for (unsigned i = 0; i < (scalar ? 1 : len / (k == VX_Fconv ? 8 : u)); i++) {
            if (k == VX_Fconv) {
                if (u == 4)
                    out.g[i] = b.f[i];
                else
                    out.f[i] = (float)b.g[i];
            }
            if (k == VX_DqFp) {
                if (u == 8)
                    out.g[i] = (int32_t)b.d[i];
                else
                    out.f[i] = (float)(int32_t)b.d[i];
            }
            if (k == VX_FpDq) {
                unsigned trunc = (u == 4 ? x.op->pp == 2 : x.op->pp == 1);
                out.d[i] = (uint32_t)vx_int(u == 4 ? b.f[i] : b.g[i], 4,
                                            trunc ? 3u : ((c->mxcsr >> 13) & 3u));
            }
        }
        if (u == 8 && k != VX_DqFp) len = 16;
        break;
    case VX_FromInt: {
        int64_t value = x.w ? (int64_t)b.q[0] : (int32_t)b.d[0];
        out = a;
        if (u == 4)
            out.f[0] = (float)value;
        else
            out.g[0] = (double)value;
        break;
    }
    case VX_ToInt:
        c->spill_gpr[reg] = vx_int(u == 4 ? b.f[0] : b.g[0], 4u << x.w,
                                   byte == 0x2c ? 3u : ((c->mxcsr >> 13) & 3u));
        return AOTX_S1_OK;
    case VX_Broadcast:
        for (unsigned i = 0; i < len; i += u) memcpy(out.bytes + i, b.bytes, u);
        break;
    case VX_Insert:
        out = a;
        memcpy(out.bytes + (x.imm & 1) * 16, b.bytes, 16);
        break;
    case VX_Extract:
        len = 16;
        memcpy(out.bytes, d.bytes + (x.imm & 1) * 16, 16);
        break;
    case VX_Perm2:
        for (unsigned i = 0; i < 2; i++) {
            unsigned sel = x.imm >> (4 * i);
            if (!(sel & 8)) memcpy(out.bytes + 16 * i, (sel & 2 ? b.bytes : a.bytes) + 16 * (sel & 1), 16);
        }
        break;
    default: out = vx_integer(x, reg, a, b, vx_get(c, x.imm >> 4));
    }
    if (store && m.is_mem)
        memcpy((void *)(uintptr_t)ea, out.bytes, size);
    else if (store && k == VX_Gmov)
        c->spill_gpr[dst] = out.q[0];
    else if (legacy)
        memcpy(c->spill_xmm[dst], out.bytes, 16);
    else
        vx_put(c, dst, out, len);
    return AOTX_S1_OK;
}

/* Extended SSE..SSE4.2 / AVX / AVX2 Stage 1A interpreter support (W6-3b). */
static inline int16_t sat_i16(int32_t v) {
    return (int16_t)(v < -32768 ? -32768 : v > 32767 ? 32767 : v);
}
static void ext_put(aotx_thread_ctx_t *c, unsigned dst, vx_vec out, unsigned len, int legacy) {
    if (legacy) memcpy(c->spill_xmm[dst], out.bytes, 16);
    else vx_put(c, dst, out, len);
}
static void ext_pcmpstr(aotx_thread_ctx_t *c, vx_vec a, vx_vec b, uint8_t imm,
                        unsigned byte, unsigned wbit, int legacy) {
    int is_exp = (byte == 0x60u || byte == 0x61u);
    int is_idx = (byte == 0x61u || byte == 0x63u);
    unsigned word = imm & 1u, sgn = (imm >> 1) & 1u;
    unsigned agg = (imm >> 2) & 3u, pol = (imm >> 4) & 3u, outsel = (imm >> 6) & 1u;
    unsigned nl = word ? 8u : 16u;
    unsigned la = nl, lb = nl;
    int zf = 0, sf = 0;
    if (is_exp) {
        int64_t sa = wbit ? (int64_t)c->spill_gpr[0] : (int64_t)(int32_t)c->spill_gpr[0];
        int64_t sb = wbit ? (int64_t)c->spill_gpr[2] : (int64_t)(int32_t)c->spill_gpr[2];
        uint64_t ma = sa < 0 ? (0ULL - (uint64_t)sa) : (uint64_t)sa;
        uint64_t mb = sb < 0 ? (0ULL - (uint64_t)sb) : (uint64_t)sb;
        la = ma < nl ? (unsigned)ma : nl;
        lb = mb < nl ? (unsigned)mb : nl;
        sf = ma < nl;
        zf = mb < nl;
    } else {
        for (unsigned i = 0; i < nl; i++) {
            uint16_t va = word ? (uint16_t)(a.bytes[2 * i] | ((uint16_t)a.bytes[2 * i + 1] << 8)) : a.bytes[i];
            if (!va) { la = i; sf = 1; break; }
        }
        for (unsigned i = 0; i < nl; i++) {
            uint16_t vb = word ? (uint16_t)(b.bytes[2 * i] | ((uint16_t)b.bytes[2 * i + 1] << 8)) : b.bytes[i];
            if (!vb) { lb = i; zf = 1; break; }
        }
    }
    int32_t ea[16], eb[16];
    for (unsigned i = 0; i < nl; i++) {
        uint16_t va = word ? (uint16_t)(a.bytes[2 * i] | ((uint16_t)a.bytes[2 * i + 1] << 8)) : a.bytes[i];
        uint16_t vb = word ? (uint16_t)(b.bytes[2 * i] | ((uint16_t)b.bytes[2 * i + 1] << 8)) : b.bytes[i];
        ea[i] = sgn ? (word ? (int16_t)va : (int8_t)va) : (int32_t)va;
        eb[i] = sgn ? (word ? (int16_t)vb : (int8_t)vb) : (int32_t)vb;
    }
    uint32_t res1 = 0;
    if (agg == 0u) { /* Equal Any */
        for (unsigned j = 0; j < lb; j++)
            for (unsigned i = 0; i < la; i++)
                if (ea[i] == eb[j]) { res1 |= 1u << j; break; }
    } else if (agg == 1u) { /* Ranges */
        for (unsigned j = 0; j < lb; j++)
            for (unsigned i = 0; i + 1u < la; i += 2u)
                if (eb[j] >= ea[i] && eb[j] <= ea[i + 1u]) { res1 |= 1u << j; break; }
    } else if (agg == 2u) { /* Equal Each */
        for (unsigned i = 0; i < nl; i++) {
            int va_ok = i < la, vb_ok = i < lb;
            if ((!va_ok && !vb_ok) || (va_ok && vb_ok && ea[i] == eb[i]))
                res1 |= 1u << i;
        }
    } else { /* Equal Ordered */
        for (unsigned j = 0; j < nl; j++) {
            int match = 1;
            for (unsigned i = 0; i < la && j + i < nl; i++) {
                if (j + i >= lb || ea[i] != eb[j + i]) { match = 0; break; }
            }
            if (match) res1 |= 1u << j;
        }
    }
    uint32_t full = (1u << nl) - 1u;
    uint32_t res2 = res1;
    if (pol == 1u) {
        res2 = (~res1) & full;
    } else if (pol == 3u) {
        uint32_t valid_b = lb ? ((1u << lb) - 1u) : 0u;
        res2 = (res1 & ~valid_b) | ((~res1) & valid_b);
    }
    if (is_idx) {
        unsigned idx = nl;
        if (res2) idx = outsel ? (31u - (unsigned)__builtin_clz(res2)) : (unsigned)__builtin_ctz(res2);
        c->spill_gpr[1] = idx;
    } else {
        vx_vec out = {0};
        if (!outsel) {
            out.bytes[0] = (uint8_t)(res2 & 0xffu);
            out.bytes[1] = (uint8_t)((res2 >> 8) & 0xffu);
        } else {
            for (unsigned i = 0; i < nl; i++) {
                uint8_t fill = (res2 & (1u << i)) ? 0xffu : 0x00u;
                if (word) { out.bytes[2 * i] = fill; out.bytes[2 * i + 1] = fill; }
                else out.bytes[i] = fill;
            }
        }
        ext_put(c, 0, out, 16, legacy);
    }
    uint32_t f = (get_eflags(c) & EFLAGS_DF) | EFLAGS_FIX;
    if (res2 != 0u) f |= EFLAGS_CF;
    if (zf) f |= EFLAGS_ZF;
    if (sf) f |= EFLAGS_SF;
    if (res2 & 1u) f |= EFLAGS_OF;
    set_eflags(c, f);
}

static enum aotx_s1_status exec_ext_simd(struct fetch_cur *fc, aotx_thread_ctx_t *c,
                                         unsigned map, unsigned pp, unsigned byte,
                                         unsigned rex, unsigned vreg, unsigned len,
                                         unsigned wbit, int gs, int legacy) {
    /* Quick filter so unsupported opcodes return before consuming ModRM. */
    int ok = 0;
    if (map == 1u) {
        ok = (!legacy && pp == 0u && byte == 0xAEu) ||
             (pp <= 1u && (byte == 0x12u || byte == 0x13u || byte == 0x14u || byte == 0x15u ||
                           byte == 0x16u || byte == 0x17u || byte == 0x2Bu || byte == 0x2Eu || byte == 0x2Fu)) ||
             ((pp == 0u || pp == 2u) && (byte == 0x52u || byte == 0x53u)) ||
             (pp == 3u && (byte == 0xD0u || byte == 0xF0u)) ||
             (pp == 1u && (byte == 0xC4u || byte == 0xC5u || byte == 0xD0u || byte == 0xDAu ||
                           byte == 0xDEu || byte == 0xE0u || byte == 0xE3u || byte == 0xE4u ||
                           byte == 0xE5u || byte == 0xE7u || byte == 0xEAu || byte == 0xEEu ||
                           byte == 0xF5u || byte == 0xF6u || byte == 0xF7u));
    } else if (map == 2u && pp == 1u) {
        ok = (byte >= 0x01u && byte <= 0x0Bu) || byte == 0x17u || byte == 0x2Au || byte == 0x41u ||
             (!legacy && (byte == 0x0Eu || byte == 0x0Fu)) ||
             (legacy && (byte == 0x10u || byte == 0x14u || byte == 0x15u)) ||
             (byte >= 0x1Cu && byte <= 0x1Eu) || (byte >= 0x38u && byte <= 0x3Fu);
    } else if (map == 3u && pp == 1u) {
        ok = (byte >= 0x08u && byte <= 0x0Bu) || (byte >= 0x14u && byte <= 0x17u) ||
             (byte >= 0x20u && byte <= 0x22u) || (byte >= 0x40u && byte <= 0x42u) ||
             (byte >= 0x60u && byte <= 0x63u);
    }
    if (!ok) return AOTX_S1_ERR_UNSUPPORTED;

    struct modrm_dec m;
    if (decode_modrm(fc, c, rex, gs, &m) != 0) return AOTX_S1_ERR_BOUNDS;
    unsigned reg = m.reg, rm = m.rm;
    if (legacy) vreg = reg;

    /* VLDMXCSR / VSTMXCSR (VEX.LZ.0F AE /2, /3). */
    if (map == 1u && byte == 0xAEu) {
        uint8_t sub = reg & 7u;
        if (!m.is_mem || len != 16u || (sub != 2u && sub != 3u)) return AOTX_S1_ERR_UD2;
        uint64_t ea = finalize_ea(&m, fc->cur);
        if (sub == 2u) {
            uint32_t v = 0;
            if (mem_read(fc->eng, ea, &v, 4) != 0) return AOTX_S1_ERR_BOUNDS;
            if (v & ~0xFFFFu) return AOTX_S1_ERR_UD2;
            c->mxcsr = v;
        } else {
            uint32_t v = c->mxcsr;
            if (mem_write(fc->eng, ea, &v, 4) != 0) return AOTX_S1_ERR_BOUNDS;
        }
        return AOTX_S1_OK;
    }

    int has_imm = (map == 1u && (byte == 0xC4u || byte == 0xC5u)) || (map == 3u);
    uint8_t imm = 0;
    if (has_imm && fc_u8(fc, &imm) != 0) return AOTX_S1_ERR_BOUNDS;
    uint64_t ea = finalize_ea(&m, fc->cur);

    /* Special GPR/partial-memory instructions. */
    if (map == 1u && (byte == 0x12u || byte == 0x13u || byte == 0x16u || byte == 0x17u)) {
        if (len != 16u) return AOTX_S1_ERR_UD2;
        int is_store = (byte == 0x13u || byte == 0x17u);
        int is_hi = (byte == 0x16u || byte == 0x17u);
        if (is_store) {
            if (!m.is_mem) return AOTX_S1_ERR_UD2;
            vx_vec d = vx_get(c, reg);
            if (!vx_access(fc->eng, ea, 8, 1)) return AOTX_S1_ERR_BOUNDS;
            memcpy((void *)(uintptr_t)ea, &d.q[is_hi], 8);
            return AOTX_S1_OK;
        }
        vx_vec a = vx_get(c, vreg), out = a;
        if (m.is_mem) {
            if (!vx_access(fc->eng, ea, 8, 0)) return AOTX_S1_ERR_BOUNDS;
            memcpy(&out.q[is_hi], (const void *)(uintptr_t)ea, 8);
        } else {
            if (pp == 1u) return AOTX_S1_ERR_UD2;
            vx_vec b = vx_get(c, rm);
            out.q[is_hi] = b.q[byte == 0x12u ? 1 : 0];
        }
        ext_put(c, reg, out, 16, legacy);
        return AOTX_S1_OK;
    }
    if (map == 1u && byte == 0xC4u) { /* (V)PINSRW */
        if (len != 16u) return AOTX_S1_ERR_UD2;
        uint16_t val = 0;
        if (m.is_mem) {
            if (mem_read(fc->eng, ea, &val, 2) != 0) return AOTX_S1_ERR_BOUNDS;
        } else {
            val = (uint16_t)c->spill_gpr[rm];
        }
        vx_vec out = vx_get(c, vreg);
        memcpy(out.bytes + 2u * (imm & 7u), &val, 2);
        ext_put(c, reg, out, 16, legacy);
        return AOTX_S1_OK;
    }
    if (map == 1u && byte == 0xC5u) { /* (V)PEXTRW r, xmm, imm8 */
        if (len != 16u || m.is_mem) return AOTX_S1_ERR_UD2;
        vx_vec b = vx_get(c, rm);
        uint16_t val = 0;
        memcpy(&val, b.bytes + 2u * (imm & 7u), 2);
        c->spill_gpr[reg] = val;
        return AOTX_S1_OK;
    }
    if (map == 1u && byte == 0xF7u) { /* (V)MASKMOVDQU */
        if (len != 16u || m.is_mem) return AOTX_S1_ERR_UD2;
        vx_vec d = vx_get(c, reg), mask = vx_get(c, rm);
        uint64_t base = c->spill_gpr[7];
        for (unsigned i = 0; i < 16u; i++)
            if ((mask.bytes[i] & 0x80u) && !vx_access(fc->eng, base + i, 1, 1))
                return AOTX_S1_ERR_BOUNDS;
        for (unsigned i = 0; i < 16u; i++)
            if (mask.bytes[i] & 0x80u)
                memcpy((void *)(uintptr_t)(base + i), &d.bytes[i], 1);
        return AOTX_S1_OK;
    }
    if (map == 3u && byte >= 0x14u && byte <= 0x17u) { /* (V)PEXTRB/W/D/Q, (V)EXTRACTPS */
        if (len != 16u) return AOTX_S1_ERR_UD2;
        unsigned sz = byte == 0x14u ? 1u : byte == 0x15u ? 2u : (byte == 0x16u && wbit) ? 8u : 4u;
        unsigned idx = imm & (16u / sz - 1u);
        vx_vec d = vx_get(c, reg);
        uint64_t val = 0;
        memcpy(&val, d.bytes + idx * sz, sz);
        if (m.is_mem) {
            if (!vx_access(fc->eng, ea, sz, 1)) return AOTX_S1_ERR_BOUNDS;
            memcpy((void *)(uintptr_t)ea, &val, sz);
        } else {
            c->spill_gpr[rm] = val;
        }
        return AOTX_S1_OK;
    }
    if (map == 3u && (byte == 0x20u || byte == 0x22u)) { /* (V)PINSRB/D/Q */
        if (len != 16u) return AOTX_S1_ERR_UD2;
        unsigned sz = byte == 0x20u ? 1u : (wbit ? 8u : 4u);
        unsigned idx = imm & (16u / sz - 1u);
        uint64_t val = 0;
        if (m.is_mem) {
            if (!vx_access(fc->eng, ea, sz, 0)) return AOTX_S1_ERR_BOUNDS;
            memcpy(&val, (const void *)(uintptr_t)ea, sz);
        } else {
            val = c->spill_gpr[rm];
        }
        vx_vec out = vx_get(c, vreg);
        memcpy(out.bytes + idx * sz, &val, sz);
        ext_put(c, reg, out, 16, legacy);
        return AOTX_S1_OK;
    }
    if (map == 3u && byte == 0x21u) { /* (V)INSERTPS */
        if (len != 16u) return AOTX_S1_ERR_UD2;
        uint32_t src_val = 0;
        if (m.is_mem) {
            if (!vx_access(fc->eng, ea, 4, 0)) return AOTX_S1_ERR_BOUNDS;
            memcpy(&src_val, (const void *)(uintptr_t)ea, 4);
        } else {
            vx_vec b = vx_get(c, rm);
            src_val = b.d[(imm >> 6) & 3u];
        }
        vx_vec out = vx_get(c, vreg);
        out.d[(imm >> 4) & 3u] = src_val;
        for (unsigned i = 0; i < 4u; i++)
            if (imm & (1u << i)) out.d[i] = 0u;
        ext_put(c, reg, out, 16, legacy);
        return AOTX_S1_OK;
    }
    if (map == 1u && (byte == 0x2Bu || byte == 0xE7u)) { /* (V)MOVNTPS/PD/DQ */
        if (!m.is_mem) return AOTX_S1_ERR_UD2;
        if ((ea % len) != 0 || !vx_access(fc->eng, ea, len, 1)) return AOTX_S1_ERR_BOUNDS;
        vx_vec d = vx_get(c, reg);
        memcpy((void *)(uintptr_t)ea, d.bytes, len);
        return AOTX_S1_OK;
    }

    /* Scalar/packed memory load size for remaining instructions. */
    unsigned mem_sz = len;
    int aligned = 0;
    if (map == 1u && (byte == 0x2Eu || byte == 0x2Fu)) mem_sz = pp ? 8u : 4u;
    else if (map == 1u && pp == 2u && (byte == 0x52u || byte == 0x53u)) mem_sz = 4u;
    else if (map == 3u && (byte == 0x0Au || byte == 0x0Bu)) mem_sz = (byte == 0x0Au) ? 4u : 8u;
    else if (map == 2u && byte == 0x2Au) aligned = 1;
    else if (legacy && !(map == 1u && byte == 0xF0u)) aligned = 1;

    vx_vec a = vx_get(c, vreg), b = {0}, out = {0};
    if (m.is_mem) {
        if ((aligned && (ea % mem_sz) != 0) || !vx_access(fc->eng, ea, mem_sz, 0))
            return AOTX_S1_ERR_BOUNDS;
        memcpy(b.bytes, (const void *)(uintptr_t)ea, mem_sz);
    } else {
        b = vx_get(c, rm);
    }

    if (map == 1u) {
        if (byte == 0xF0u) { /* (V)LDDQU */
            ext_put(c, reg, b, len, legacy);
            return AOTX_S1_OK;
        }
        if (byte == 0x2Eu || byte == 0x2Fu) { /* (V)(U)COMISS/SD */
            vx_vec d = vx_get(c, reg);
            double x = pp ? d.g[0] : (double)d.f[0];
            double y = pp ? b.g[0] : (double)b.f[0];
            uint32_t f = (get_eflags(c) & EFLAGS_DF) | EFLAGS_FIX;
            if (x != x || y != y) f |= EFLAGS_ZF | EFLAGS_PF | EFLAGS_CF;
            else if (x < y) f |= EFLAGS_CF;
            else if (x == y) f |= EFLAGS_ZF;
            set_eflags(c, f);
            return AOTX_S1_OK;
        }
        if (byte == 0x14u || byte == 0x15u) { /* (V)UNPCKL/H PS/PD */
            unsigned lanes = len / 16u;
            for (unsigned l = 0; l < lanes; l++) {
                if (pp == 0u) {
                    unsigned base = l * 4u, off = (byte == 0x15u) ? 2u : 0u;
                    out.d[base + 0] = a.d[base + off + 0];
                    out.d[base + 1] = b.d[base + off + 0];
                    out.d[base + 2] = a.d[base + off + 1];
                    out.d[base + 3] = b.d[base + off + 1];
                } else {
                    unsigned base = l * 2u, off = (byte == 0x15u) ? 1u : 0u;
                    out.q[base + 0] = a.q[base + off];
                    out.q[base + 1] = b.q[base + off];
                }
            }
        } else if (byte == 0x52u || byte == 0x53u) { /* (V)RSQRT/RCP PS/SS */
            if (pp == 2u) {
                out = a;
                out.f[0] = (byte == 0x53u) ? (1.0f / b.f[0]) : (1.0f / (float)vx_sqrt((double)b.f[0]));
            } else {
                for (unsigned i = 0; i < len / 4u; i++)
                    out.f[i] = (byte == 0x53u) ? (1.0f / b.f[i]) : (1.0f / (float)vx_sqrt((double)b.f[i]));
            }
        } else if (byte == 0xD0u) { /* (V)ADDSUBPS/PD */
            if (pp == 3u) {
                for (unsigned i = 0; i < len / 4u; i++)
                    out.f[i] = (i & 1u) ? (a.f[i] + b.f[i]) : (a.f[i] - b.f[i]);
            } else {
                for (unsigned i = 0; i < len / 8u; i++)
                    out.g[i] = (i & 1u) ? (a.g[i] + b.g[i]) : (a.g[i] - b.g[i]);
            }
        } else if (byte == 0xDAu || byte == 0xDEu || byte == 0xE0u) {
            for (unsigned i = 0; i < len; i++) {
                uint8_t x = a.bytes[i], y = b.bytes[i];
                out.bytes[i] = byte == 0xDAu ? (x < y ? x : y)
                               : byte == 0xDEu ? (x > y ? x : y)
                                               : (uint8_t)((x + y + 1u) >> 1);
            }
        } else if (byte == 0xE3u || byte == 0xE4u || byte == 0xE5u || byte == 0xEAu || byte == 0xEEu) {
            for (unsigned i = 0; i < len / 2u; i++) {
                uint16_t ux, uy, ur;
                memcpy(&ux, a.bytes + 2 * i, 2);
                memcpy(&uy, b.bytes + 2 * i, 2);
                int16_t sx = (int16_t)ux, sy = (int16_t)uy;
                if (byte == 0xE3u) ur = (uint16_t)(((uint32_t)ux + uy + 1u) >> 1);
                else if (byte == 0xE4u) ur = (uint16_t)(((uint32_t)ux * uy) >> 16);
                else if (byte == 0xE5u) ur = (uint16_t)((uint32_t)((int32_t)sx * sy) >> 16);
                else if (byte == 0xEAu) ur = (uint16_t)(sx < sy ? sx : sy);
                else ur = (uint16_t)(sx > sy ? sx : sy);
                memcpy(out.bytes + 2 * i, &ur, 2);
            }
        } else if (byte == 0xF5u) { /* (V)PMADDWD */
            for (unsigned i = 0; i < len / 4u; i++) {
                int16_t a0, a1, b0, b1;
                memcpy(&a0, a.bytes + 4 * i, 2); memcpy(&a1, a.bytes + 4 * i + 2, 2);
                memcpy(&b0, b.bytes + 4 * i, 2); memcpy(&b1, b.bytes + 4 * i + 2, 2);
                int32_t r = (int32_t)a0 * b0 + (int32_t)a1 * b1;
                out.d[i] = (uint32_t)r;
            }
        } else if (byte == 0xF6u) { /* (V)PSADBW */
            for (unsigned i = 0; i < len / 8u; i++) {
                uint32_t sum = 0;
                for (unsigned j = 0; j < 8u; j++) {
                    int diff = (int)a.bytes[i * 8 + j] - (int)b.bytes[i * 8 + j];
                    sum += (uint32_t)(diff < 0 ? -diff : diff);
                }
                out.q[i] = sum;
            }
        }
        ext_put(c, reg, out, len, legacy);
        return AOTX_S1_OK;
    }

    if (map == 2u) {
        if (byte == 0x2Au) { /* (V)MOVNTDQA */
            ext_put(c, reg, b, len, legacy);
            return AOTX_S1_OK;
        }
        if (byte == 0x17u || byte == 0x0Eu || byte == 0x0Fu) { /* (V)PTEST, VTESTPS/PD */
            vx_vec d = vx_get(c, reg);
            int zf = 1, cf = 1;
            if (byte == 0x17u) {
                for (unsigned i = 0; i < len; i++) {
                    if ((d.bytes[i] & b.bytes[i]) != 0) zf = 0;
                    if (((uint8_t)(~d.bytes[i]) & b.bytes[i]) != 0) cf = 0;
                }
            } else {
                unsigned u = (byte == 0x0Eu) ? 4u : 8u;
                for (unsigned i = 0; i < len / u; i++) {
                    uint8_t sa = d.bytes[i * u + u - 1u] >> 7;
                    uint8_t sb = b.bytes[i * u + u - 1u] >> 7;
                    if (sa & sb) zf = 0;
                    if ((!sa) & sb) cf = 0;
                }
            }
            uint32_t f = (get_eflags(c) & EFLAGS_DF) | EFLAGS_FIX;
            if (zf) f |= EFLAGS_ZF;
            if (cf) f |= EFLAGS_CF;
            set_eflags(c, f);
            return AOTX_S1_OK;
        }
        if (byte == 0x10u || byte == 0x14u || byte == 0x15u) { /* Legacy PBLENDVB/BLENDVPS/PD */
            vx_vec mask = vx_get(c, 0);
            unsigned u = byte == 0x10u ? 1u : byte == 0x14u ? 4u : 8u;
            for (unsigned i = 0; i < 16u / u; i++) {
                int sel = (mask.bytes[i * u + u - 1u] & 0x80u) != 0;
                memcpy(out.bytes + i * u, (sel ? b.bytes : a.bytes) + i * u, u);
            }
        } else if (byte == 0x01u || byte == 0x03u || byte == 0x05u || byte == 0x07u) {
            int sub = (byte == 0x05u || byte == 0x07u), sat = (byte == 0x03u || byte == 0x07u);
            for (unsigned l = 0; l < len / 16u; l++) {
                for (unsigned i = 0; i < 8u; i++) {
                    const uint8_t *src = (i < 4u ? a.bytes : b.bytes) + l * 16u;
                    unsigned k = (i & 3u) * 4u;
                    int16_t x, y;
                    memcpy(&x, src + k, 2); memcpy(&y, src + k + 2, 2);
                    int32_t r = sub ? ((int32_t)x - y) : ((int32_t)x + y);
                    int16_t w = sat ? sat_i16(r) : (int16_t)r;
                    memcpy(out.bytes + l * 16u + i * 2u, &w, 2);
                }
            }
        } else if (byte == 0x02u || byte == 0x06u) {
            int sub = (byte == 0x06u);
            for (unsigned l = 0; l < len / 16u; l++) {
                for (unsigned i = 0; i < 4u; i++) {
                    const vx_vec *src = (i < 2u) ? &a : &b;
                    unsigned k = l * 4u + (i & 1u) * 2u;
                    out.d[l * 4u + i] = sub ? (src->d[k] - src->d[k + 1]) : (src->d[k] + src->d[k + 1]);
                }
            }
        } else if (byte == 0x04u) { /* (V)PMADDUBSW */
            for (unsigned i = 0; i < len / 2u; i++) {
                int32_t r = (int32_t)a.bytes[2 * i] * (int8_t)b.bytes[2 * i] +
                            (int32_t)a.bytes[2 * i + 1] * (int8_t)b.bytes[2 * i + 1];
                int16_t w = sat_i16(r);
                memcpy(out.bytes + 2 * i, &w, 2);
            }
        } else if (byte == 0x0Bu) { /* (V)PMULHRSW */
            for (unsigned i = 0; i < len / 2u; i++) {
                int16_t x, y;
                memcpy(&x, a.bytes + 2 * i, 2); memcpy(&y, b.bytes + 2 * i, 2);
                int16_t w = (int16_t)((((int32_t)x * y) + 0x4000) >> 15);
                memcpy(out.bytes + 2 * i, &w, 2);
            }
        } else if (byte >= 0x08u && byte <= 0x0Au) { /* (V)PSIGNB/W/D */
            unsigned u = 1u << (byte - 0x08u);
            for (unsigned i = 0; i < len / u; i++) {
                uint32_t va = (uint32_t)vx_lane(&a, i, u), vb = (uint32_t)vx_lane(&b, i, u);
                int32_t sb = (int32_t)sign_extend(vb, u * 8u);
                uint32_t r = sb < 0 ? (0u - va) : sb == 0 ? 0u : va;
                memcpy(out.bytes + i * u, &r, u);
            }
        } else if (byte >= 0x1Cu && byte <= 0x1Eu) { /* (V)PABSB/W/D */
            unsigned u = 1u << (byte - 0x1Cu);
            for (unsigned i = 0; i < len / u; i++) {
                uint32_t vb = (uint32_t)vx_lane(&b, i, u);
                int32_t sb = (int32_t)sign_extend(vb, u * 8u);
                uint32_t r = sb < 0 ? (0u - vb) : vb;
                memcpy(out.bytes + i * u, &r, u);
            }
        } else if (byte >= 0x38u && byte <= 0x3Fu) { /* (V)PMIN/MAX SB/SD/UW/UD */
            int is_max = byte >= 0x3Cu;
            unsigned sub = byte & 3u;
            unsigned u = (sub == 0u) ? 1u : (sub == 2u) ? 2u : 4u;
            int is_signed = (sub < 2u);
            for (unsigned i = 0; i < len / u; i++) {
                uint64_t va = vx_lane(&a, i, u), vb = vx_lane(&b, i, u);
                int take_a;
                if (is_signed) {
                    int64_t sa = (int64_t)sign_extend(va, u * 8u);
                    int64_t sb = (int64_t)sign_extend(vb, u * 8u);
                    take_a = is_max ? (sa > sb) : (sa < sb);
                } else {
                    take_a = is_max ? (va > vb) : (va < vb);
                }
                uint64_t r = take_a ? va : vb;
                memcpy(out.bytes + i * u, &r, u);
            }
        } else if (byte == 0x41u) { /* (V)PHMINPOSUW */
            uint16_t best = 0xffffu, idx = 0;
            for (unsigned i = 0; i < 8u; i++) {
                uint16_t v;
                memcpy(&v, b.bytes + 2 * i, 2);
                if (i == 0 || v < best) { best = v; idx = (uint16_t)i; }
            }
            memcpy(out.bytes, &best, 2);
            memcpy(out.bytes + 2, &idx, 2);
        }
        ext_put(c, reg, out, len, legacy);
        return AOTX_S1_OK;
    }

    /* map == 3u */
    if (byte >= 0x08u && byte <= 0x0Bu) { /* (V)ROUNDPS/PD/SS/SD */
        unsigned mode = (imm & 4u) ? ((c->mxcsr >> 13) & 3u) : (imm & 3u);
        if (byte == 0x0Au) {
            out = a;
            out.f[0] = vx_round_f32(b.f[0], mode);
        } else if (byte == 0x0Bu) {
            out = a;
            out.g[0] = vx_round_f64(b.g[0], mode);
        } else if (byte == 0x08u) {
            for (unsigned i = 0; i < len / 4u; i++) out.f[i] = vx_round_f32(b.f[i], mode);
        } else {
            for (unsigned i = 0; i < len / 8u; i++) out.g[i] = vx_round_f64(b.g[i], mode);
        }
        ext_put(c, reg, out, len, legacy);
        return AOTX_S1_OK;
    }
    if (byte == 0x40u || byte == 0x41u) { /* (V)DPPS / (V)DPPD: Intel pairwise tree sum */
        for (unsigned l = 0; l < len / 16u; l++) {
            if (byte == 0x40u) {
                float p0 = (imm & 0x10u) ? a.f[l * 4u + 0] * b.f[l * 4u + 0] : 0.0f;
                float p1 = (imm & 0x20u) ? a.f[l * 4u + 1] * b.f[l * 4u + 1] : 0.0f;
                float p2 = (imm & 0x40u) ? a.f[l * 4u + 2] * b.f[l * 4u + 2] : 0.0f;
                float p3 = (imm & 0x80u) ? a.f[l * 4u + 3] * b.f[l * 4u + 3] : 0.0f;
                float sum = (p0 + p1) + (p2 + p3);
                for (unsigned i = 0; i < 4u; i++)
                    out.f[l * 4u + i] = (imm & (1u << i)) ? sum : 0.0f;
            } else {
                double p0 = (imm & 0x10u) ? a.g[l * 2u + 0] * b.g[l * 2u + 0] : 0.0;
                double p1 = (imm & 0x20u) ? a.g[l * 2u + 1] * b.g[l * 2u + 1] : 0.0;
                double sum = p0 + p1;
                for (unsigned i = 0; i < 2u; i++)
                    out.g[l * 2u + i] = (imm & (1u << i)) ? sum : 0.0;
            }
        }
        ext_put(c, reg, out, len, legacy);
        return AOTX_S1_OK;
    }
    if (byte == 0x42u) { /* (V)MPSADBW */
        for (unsigned l = 0; l < len / 16u; l++) {
            unsigned src_off = ((l ? (imm >> 3) : imm) & 3u) * 4u;
            unsigned dst_off = ((l ? (imm >> 5) : (imm >> 2)) & 1u) * 4u;
            for (unsigned i = 0; i < 8u; i++) {
                uint16_t sum = 0;
                for (unsigned j = 0; j < 4u; j++) {
                    int diff = (int)a.bytes[l * 16u + dst_off + i + j] -
                               (int)b.bytes[l * 16u + src_off + j];
                    sum += (uint16_t)(diff < 0 ? -diff : diff);
                }
                memcpy(out.bytes + l * 16u + 2u * i, &sum, 2);
            }
        }
        ext_put(c, reg, out, len, legacy);
        return AOTX_S1_OK;
    }
    if (byte >= 0x60u && byte <= 0x63u) { /* (V)PCMPESTRM/I, (V)PCMPISTRM/I */
        if (len != 16u) return AOTX_S1_ERR_UD2;
        ext_pcmpstr(c, vx_get(c, reg), b, imm, byte, wbit, legacy);
        return AOTX_S1_OK;
    }
    return AOTX_S1_ERR_UNSUPPORTED;
}
