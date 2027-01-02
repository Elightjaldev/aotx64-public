#ifndef AOTX_W10_FP_H
#define AOTX_W10_FP_H
#include <stdint.h>
/* Shared by the native PE, interpreter and JIT. Tags are physical, saved
 * register images logical. MMX owns the raw significand, not a double cast. */
union w10_slot {
    double d;
    uint64_t u;
};
struct w10_fp {
    union w10_slot st[8];
    uint16_t cw, sw, tw, op;
    uint32_t fip, fdp;
    uint16_t cs, ds;
    uint8_t top, raw;
};
#define FP_COPY(dst, src, n) __builtin_memcpy((dst), (src), (n))
static inline unsigned fp_tag(double x) {
    uint64_t u = ((union w10_slot){.d = x}).u << 1;
    return !u ? 1 : (!(u >> 53) || (u >> 53) == 2047) ? 2 : 0;
}
static inline void fp_settop(struct w10_fp *f, unsigned t) {
    f->top = t & 7;
    f->sw = (f->sw & ~0x3800) | (f->top << 11);
}
static inline void fp_tagset(struct w10_fp *f, unsigned p, unsigned tag) {
    f->tw = (f->tw & ~(3u << (2 * p))) | (tag << (2 * p));
}
static inline void fp_reset(struct w10_fp *f) { *f = (struct w10_fp){.cw = 0x37f, .tw = 0xffff}; }
/* Integer conversion also works in a PE without CRT, under host FTZ, and
 * avoids double rounding at the smallest normal and overflow thresholds. */
static inline void fp_ext(uint8_t *out, union w10_slot x, int raw) {
    uint64_t v = x.u, m = v << 12;
    unsigned e = (v >> 52) & 2047;
    uint16_t se = (v >> 48) & 0x8000;
    if (raw) {
        m = v;
        se = 0xffff;
    } else if (e) {
        se |= e == 2047 ? 32767 : e + 15360;
        m = (m >> 1) | (UINT64_C(1) << 63);
    } else if (m) {
        unsigned z = __builtin_clzll(m);
        m <<= z;
        se |= 15360 - z;
    }
    FP_COPY(out, &m, 8);
    FP_COPY(out + 8, &se, 2);
}
static inline union w10_slot fp_double(const uint8_t *in) {
    uint64_t m, v;
    uint16_t se;
    FP_COPY(&m, in, 8);
    FP_COPY(&se, in + 8, 2);
    v = (uint64_t)(se >> 15) << 63;
    int e = (se & 32767) - 15360;
    const uint64_t inf = UINT64_C(0x7ff0000000000000);
    if ((se & 32767) && !(m >> 63))
        v = UINT64_C(0xfff8000000000000);
    else if (e == 17407) {
        uint64_t payload = (m << 1) >> 12;
        v |= inf | payload | (!payload && (m << 1) ? UINT64_C(1) << 51 : 0);
    } else if (e >= 2047)
        v |= inf;
    else if (e >= -52) {
        unsigned shift = e > 0 ? 11 : 12 - e;
        uint64_t q = shift == 64 ? 0 : m >> shift, half = UINT64_C(1) << (shift - 1);
        if ((m & half) && ((m & (half - 1)) || (q & 1)))
            ++q;
        v |= q + (e > 0 ? (uint64_t)(e - 1) << 52 : 0);
    }
    return (union w10_slot){.u = v};
}
static inline void fp_env(struct w10_fp *f, uint8_t *b, int load, int small) {
    unsigned n = small ? 2 : 4;
#define FP_FIELD(field, off, size)                                                                           \
    do {                                                                                                     \
        if (load)                                                                                            \
            FP_COPY(&f->field, b + (off), size);                                                             \
        else                                                                                                 \
            FP_COPY(b + (off), &f->field, size);                                                             \
    } while (0)
    if (!load)
        __builtin_memset(b, 0xff, n * 7);
    if (load && small)
        f->fip = f->fdp = f->op = 0;
    FP_FIELD(cw, 0, 2);
    FP_FIELD(sw, n, 2);
    FP_FIELD(tw, 2 * n, 2);
    FP_FIELD(fip, 3 * n, n);
    FP_FIELD(cs, 4 * n, 2);
    if (!small)
        FP_FIELD(op, 18, 2);
    FP_FIELD(fdp, 5 * n, n);
    FP_FIELD(ds, 6 * n, 2);
    if (load)
        fp_settop(f, f->sw >> 11);
}
static inline void fp_image(struct w10_fp *f, uint8_t *b, int load, int fx, int small) {
    if (fx) {
        FP_FIELD(cw, 0, 2);
        FP_FIELD(sw, 2, 2);
        FP_FIELD(op, 6, 2);
        FP_FIELD(fip, 8, 4);
        FP_FIELD(cs, 12, 2);
        FP_FIELD(fdp, 16, 4);
        FP_FIELD(ds, 20, 2);
        if (load) {
            fp_settop(f, f->sw >> 11);
            f->tw = 0xffff;
        } else
            b[4] = b[5] = 0;
    } else
        fp_env(f, b, load, small);
#undef FP_FIELD
    if (load)
        f->raw = 0;
    for (unsigned i = 0; i < 8; i++) {
        unsigned p = (i + f->top) & 7;
        uint8_t *a = b + (fx ? 32 + 16 * i : (small ? 14 : 28) + 10 * i);
        if (load) {
            if (a[8] == 255 && a[9] == 255 && (!f->top && (fx ? b[4] == 255 : !f->tw))) {
                FP_COPY(&f->st[p].u, a, 8);
                f->raw |= 1u << p;
            } else
                f->st[p] = fp_double(a);
            if (fx && (b[4] & (1u << p)))
                fp_tagset(f, p, (f->raw >> p) & 1 ? 0 : fp_tag(f->st[p].d));
        } else {
            fp_ext(a, f->st[p], (f->raw >> p) & 1);
            if (fx && ((f->tw >> (2 * p)) & 3) != 3)
                b[4] |= 1u << p;
        }
    }
}
#endif
