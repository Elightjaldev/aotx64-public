/* Legacy-only decoder. Stage the whole x87 transaction: no pop, TOP or
 * last-instruction update becomes visible on a failing load/store. */
#include <math.h>
static double fp_round(double v, unsigned rc) {
    switch (rc & 3) {
    case 1:
        return floor(v);
    case 2:
        return ceil(v);
    case 3:
        return trunc(v);
    }
    if (!isfinite(v) || fabs(v) >= 0x1p52)
        return v;
    double a = trunc(v), d = fabs(v - a);
    return d > 0.5 || (d == 0.5 && ((int64_t)a & 1)) ? a + copysign(1, v) : a;
}
static double fp_read(struct w10_fp *f, unsigned i) {
    unsigned p = (f->top + i) & 7;
    if (((f->tw >> (2 * p)) & 3) == 3) {
        f->sw = (f->sw & ~0x200) | 0x41;
        return -NAN;
    }
    return f->st[p].d;
}
static void fp_put(struct w10_fp *f, unsigned i, double x) {
    unsigned p = (f->top + i) & 7;
    fp_tagset(f, p, fp_tag(x));
    f->raw &= ~(1u << p);
    f->st[p].d = x;
}
static void fp_push(struct w10_fp *f, double v) {
    fp_settop(f, f->top + 7);
    if (((f->tw >> (2 * f->top)) & 3) != 3) {
        f->sw |= 0x241;
        v = -NAN;
    } else
        f->sw &= ~0x200;
    fp_put(f, 0, v);
}
static void fp_pop(struct w10_fp *f) {
    fp_tagset(f, f->top, 3);
    fp_settop(f, f->top + 1);
}
static void fp_cmp(struct w10_fp *f, struct aotx_thread_context *ctx, double x, double y, int quiet) {
    int un = isnan(x) || isnan(y);
    if (un && !quiet)
        f->sw |= 1;
    f->sw &= ~0x200;
    if (ctx)
        s1_sf(ctx, (s1_gf(ctx) & ~0x8d5u) | (un ? 0x45 : x < y ? 1 : x == y ? 64 : 0));
    else
        f->sw = (f->sw & ~0x4500) | (un ? 0x4500 : x < y ? 0x100 : x == y ? 0x4000 : 0);
}
static int fp_block(struct w62_thread *t, uint32_t va, uint8_t *b, unsigned n, int store) {
    uint64_t end = (uint64_t)va + n - 1;
    if (end <= UINT32_MAX && (!store || (s1_probe_writable(va, 1) && s1_probe_writable(end, 1))) &&
        s1_copy_raw(va, b, n, store))
        return 1;
    t->fault_va = va;
    t->write32 = store;
    uint8_t tmp;
    if ((va >> 12) != (end >> 12) && (store ? s1_probe_writable(va, 1) : s1_copy_raw(va, &tmp, 1, false)))
        t->fault_va = (va | 4095u) + 1;
    return 0;
}
static int fp_state(struct w62_thread *t, unsigned kind, int load, int small, uint32_t va,
                    aotx_ntstatus_t *nt_out) {
    struct w10_fp f = t->fp32;
    uint8_t b[512] = {0};
    unsigned n = kind == 2 ? 512 : (small ? 14 : 28) + kind * 80;
    if (kind == 2 && (va & 15)) {
        t->fault_va = va;
        t->write32 = !load;
        return s1_access_fault(nt_out);
    }
    if (load && !fp_block(t, va, b, n, 0))
        return s1_access_fault(nt_out);
    if (kind)
        fp_image(&f, b, load, kind == 2, small);
    else
        fp_env(&f, b, load, small);
    if (kind == 2) {
        uint32_t mx = t->ctx.mxcsr, mask = 0xffff;
        if (load) {
            memcpy(&mx, b + 24, 4);
            if (mx & ~mask) {
                t->fault_va = va;
                return s1_access_fault(nt_out);
            }
            t->ctx.mxcsr = mx;
            memcpy(t->ctx.spill_xmm, b + 160, 128);
        } else {
            memcpy(b + 24, &mx, 4);
            memcpy(b + 28, &mask, 4);
            memcpy(b + 160, t->ctx.spill_xmm, 128);
        }
    }
    if (!load) {
        if (!fp_block(t, va, b, n, 1))
            return s1_access_fault(nt_out);
        if (kind == 1)
            fp_reset(&f);
        else if (!kind)
            f.cw |= 63;
    }
    t->fp32 = f;
    return 0;
}
static int fp_math(struct w10_fp *f, unsigned op) {
    double x = fp_read(f, 0), y, z;
    if (op == 0xf2 || op == 0xfb || op >= 0xfe) {
        if (fabs(x) >= 0x1p63) {
            f->sw |= 0x400;
            return 0;
        }
        f->sw &= ~0x400;
    }
    switch (op) {
    case 0xf0:
        z = expm1(x * 0x1.62e42fefa39efp-1);
        break;
    case 0xf1:
    case 0xf3:
    case 0xf9:
        y = fp_read(f, 1);
        z = op == 0xf3 ? atan2(y, x) : y * (op == 0xf1 ? log2(x) : log1p(x) * 0x1.71547652b82fep0);
        fp_pop(f);
        break;
    case 0xf2:
        fp_put(f, 0, tan(x));
        fp_push(f, 1);
        return 0;
    case 0xf4: {
        int e = 0;
        z = frexp(x, &e) * 2;
        fp_put(f, 0, !x ? -INFINITY : isinf(x) ? INFINITY : isnan(x) ? x : e - 1);
        fp_push(f, z);
        return 0;
    }
    case 0xf5:
    case 0xf8: {
        y = fp_read(f, 1);
        int q = 0;
        if (isfinite(x) && isfinite(y) && y && x && ilogb(x) - ilogb(y) >= 64) {
            z = fmod(x, scalbn(y, ilogb(x) - ilogb(y) - 32));
            f->sw |= 0x400;
            break;
        }
        z = remquo(x, y, &q);
        if (op == 0xf8) {
            double r = fmod(x, y);
            if (isfinite(r) && r != z)
                q += signbit(x) == signbit(y) ? -1 : 1;
            z = r;
        }
        unsigned a = q < 0 ? 0u - (unsigned)q : (unsigned)q;
        f->sw = (f->sw & ~0x4700) | ((a & 4) << 6) | ((a & 2) << 13) | ((a & 1) << 9);
        break;
    }
    case 0xfa:
        z = sqrt(x);
        break;
    case 0xfb:
        fp_put(f, 0, sin(x));
        fp_push(f, cos(x));
        return 0;
    case 0xfc:
        z = fp_round(x, f->cw >> 10);
        break;
    case 0xfd:
        y = fp_read(f, 1);
        z = isnan(y) ? y : scalbn(x, y >= 2048 ? 2048 : y <= -2048 ? -2048 : (int)y);
        break;
    case 0xfe:
        z = sin(x);
        break;
    case 0xff:
        z = cos(x);
        break;
    default:
        return -1;
    }
    fp_put(f, 0, z);
    return 0;
}
static int fp_step(struct w62_thread *t, struct s1_cur c, unsigned op, int seg, int small, uint64_t *rip_io,
                   aotx_ntstatus_t *nt_out) {
    struct s1_modrm m;
    struct aotx_thread_context *ctx = &t->ctx;
    unsigned mod = *c.p;
    s1_dec_rm(&c, ctx, 0, seg, &m);
    unsigned sub = m.reg, i = m.rm, mem = m.is_mem;
    uint32_t va = s1_ea(&m, c.rip);
    struct w10_fp f = t->fp32;
    double x, y, z;
    uint8_t raw[10] = {0};
    int state = op == 0xae ? 2 : op == 0xdd ? 1 : 0;
    if (op == 0xae || (mem && (op == 0xd9 || op == 0xdd) && (sub == 4 || sub == 6))) {
        if (op == 0xae && (!mem || sub > 1))
            return 2;
        int rc = fp_state(t, state, op == 0xae ? sub == 1 : sub == 4, small, va, nt_out);
        if (!rc)
            *rip_io = c.rip;
        return rc;
    }
    if (mem && ((op == 0xd9 && (sub == 5 || sub == 7)) || (op == 0xdd && sub == 7))) {
        uint16_t w = op == 0xdd ? f.sw : f.cw;
        S1_TRANSFER(va, &w, 2, sub == 7);
        if (sub == 5)
            f.cw = w;
    } else if (!mem && op == 0xdb && mod >= 0xe0 && mod <= 0xe4) {
        if (mod == 0xe2)
            f.sw &= ~0x80ff;
        if (mod == 0xe3)
            fp_reset(&f);
    } else if (!mem && op == 0xdf && mod == 0xe0)
        s1_sr(ctx, 0, 16, 0, f.sw);
    else {
        f.fip = *rip_io;
        f.cs = t->seg32[1];
        f.op = ((op & 7) << 8) | mod;
        if (mem) {
            f.fdp = va;
            f.ds = t->seg32[(seg & 255) == 0x64 ? 4 : (seg & 255) == 0x65 ? 5 : 3];
        }
        if (!(op & 1) && (mem || op == 0xd8 || op == 0xdc || op == 0xde)) {
            unsigned dst = !mem && op != 0xd8 ? i : 0;
            x = fp_read(&f, 0);
            if (!mem)
                y = fp_read(&f, i);
            else if (op == 0xd8) {
                float a;
                S1_TRANSFER(va, &a, 4, 0);
                y = a;
            } else if (op == 0xdc) {
                S1_TRANSFER(va, &y, 8, 0);
            } else if (op == 0xda)
                y = (int32_t)s1_load_scalar(va, 4);
            else
                y = (int16_t)s1_load_scalar(va, 2);
            if (sub == 2 || sub == 3) {
                fp_cmp(&f, NULL, x, y, 0);
                if (sub == 3 || (!mem && op == 0xde))
                    fp_pop(&f);
                if (!mem && op == 0xde && mod == 0xd9)
                    fp_pop(&f);
            } else {
                if (sub == 5 || sub == 7) {
                    z = x;
                    x = y;
                    y = z;
                }
                if (sub >= 6 && y == 0 && isfinite(x))
                    f.sw |= x ? 4 : 1;
                z = sub == 0 ? x + y : sub == 1 ? x * y : sub < 6 ? x - y : x / y;
                if (isnan(z) && !isnan(x) && !isnan(y))
                    f.sw |= 1;
                fp_put(&f, dst, z);
                if (!mem && op == 0xde)
                    fp_pop(&f);
            }
        } else if (mem) {
            if (op == 0xdb && (sub == 5 || sub == 7)) {
                if (sub == 5) {
                    S1_TRANSFER(va, raw, 10, 0);
                    fp_push(&f, fp_double(raw).d);
                } else {
                    fp_ext(raw, (union w10_slot){.d = fp_read(&f, 0)}, 0);
                    S1_TRANSFER(va, raw, 10, 1);
                    fp_pop(&f);
                }
            } else if (op == 0xdf && (sub == 4 || sub == 6)) {
                if (sub == 4) {
                    S1_TRANSFER(va, raw, 10, 0);
                    uint64_t v = 0;
                    for (int k = 8; k >= 0; k--)
                        v = v * 100 + 10 * (raw[k] >> 4) + (raw[k] & 15);
                    fp_push(&f, raw[9] & 128 ? -(double)v : (double)v);
                } else {
                    x = fp_round(fp_read(&f, 0), f.cw >> 10);
                    if (!(fabs(x) < 1e18)) {
                        raw[9] = raw[8] = 255;
                        raw[7] = 192;
                        f.sw |= 1;
                    } else {
                        uint64_t v = (uint64_t)fabs(x);
                        raw[9] = signbit(x) ? 128 : 0;
                        for (int k = 0; k < 9; k++) {
                            raw[k] = (v % 10) | ((v / 10 % 10) << 4);
                            v /= 100;
                        }
                    }
                    S1_TRANSFER(va, raw, 10, 1);
                    fp_pop(&f);
                }
            } else if ((op == 0xd9 || op == 0xdd) && sub != 1 && sub <= 3) {
                if (!sub) {
                    if (op == 0xd9) {
                        float a;
                        S1_TRANSFER(va, &a, 4, 0);
                        x = a;
                    } else
                        S1_TRANSFER(va, &x, 8, 0);
                    fp_push(&f, x);
                } else {
                    x = fp_read(&f, 0);
                    if (op == 0xd9) {
                        float a = (float)x;
                        S1_TRANSFER(va, &a, 4, 1);
                    } else
                        S1_TRANSFER(va, &x, 8, 1);
                    if (sub == 3)
                        fp_pop(&f);
                }
            } else if (op == 0xdf || (op == 0xdb && sub <= 3) || (op == 0xdd && sub == 1)) {
                unsigned n = op == 0xdb ? 4 : op == 0xdf && sub < 4 ? 2 : 8;
                if (!sub || sub == 5) {
                    int64_t a = s1_sxt(s1_load_scalar(va, n), n * 8);
                    fp_push(&f, (double)a);
                } else {
                    x = fp_round(fp_read(&f, 0), sub == 1 ? 3 : f.cw >> 10);
                    double lim = n == 8 ? 0x1p63 : n == 4 ? 0x1p31 : 0x1p15;
                    if (!(x >= -lim && x < lim)) {
                        x = -lim;
                        f.sw |= 1;
                    }
                    int64_t v = (int64_t)x;
                    S1_TRANSFER(va, &v, n, 1);
                    if (sub != 2)
                        fp_pop(&f);
                }
            } else
                return -1;
        } else if (op == 0xd9 && sub == 0) {
            x = fp_read(&f, i);
            fp_push(&f, x);
        } else if ((op == 0xd9 || op == 0xdd || op == 0xdf) && sub == 1) {
            x = fp_read(&f, 0);
            y = fp_read(&f, i);
            fp_put(&f, 0, y);
            fp_put(&f, i, x);
        } else if ((op == 0xdd || op == 0xdf) && sub == 0) {
            fp_tagset(&f, (f.top + i) & 7, 3);
            if (op == 0xdf)
                fp_pop(&f);
        } else if ((op == 0xdd && (sub == 2 || sub == 3)) || (op == 0xd9 && sub == 3) ||
                   (op == 0xdf && (sub == 2 || sub == 3))) {
            x = fp_read(&f, 0);
            fp_put(&f, i, x);
            if (sub == 3 || op == 0xdf)
                fp_pop(&f);
        } else if ((op == 0xda || op == 0xdb) && sub < 4) {
            unsigned mask = (unsigned[]){1, 64, 65, 4}[sub];
            if (!!(s1_gf(ctx) & mask) == (op == 0xda)) {
                x = fp_read(&f, i);
                fp_put(&f, 0, x);
            }
        } else if ((op == 0xda && mod == 0xe9) || (op == 0xdd && (sub == 4 || sub == 5)) ||
                   ((op == 0xdb || op == 0xdf) && (sub == 5 || sub == 6))) {
            x = fp_read(&f, 0);
            y = fp_read(&f, i);
            fp_cmp(&f, (op & 1) && op != 0xdd ? ctx : NULL, x, y, sub != 6);
            if (op == 0xda || op == 0xdf || (op == 0xdd && sub == 5))
                fp_pop(&f);
            if (op == 0xda)
                fp_pop(&f);
        } else if (op == 0xd9) {
            static const double constants[] = {1,
                                               0x1.a934f0979a371p1,
                                               0x1.71547652b82fep0,
                                               0x1.921fb54442d18p1,
                                               0x1.34413509f79ffp-2,
                                               0x1.62e42fefa39efp-1,
                                               0};
            if (mod >= 0xe8 && mod <= 0xee)
                fp_push(&f, constants[i]);
            else if (mod == 0xf6 || mod == 0xf7) {
                fp_settop(&f, f.top + (mod == 0xf6 ? 7 : 1));
                f.sw &= ~0x200;
            } else if (mod == 0xe0 || mod == 0xe1) {
                x = fp_read(&f, 0);
                fp_put(&f, 0, mod == 0xe0 ? -x : fabs(x));
            } else if (mod == 0xe4) {
                x = fp_read(&f, 0);
                fp_cmp(&f, NULL, x, 0, 0);
            } else if (mod == 0xe5) {
                x = f.st[f.top].d;
                unsigned cls = ((f.tw >> (2 * f.top)) & 3) == 3 ? 0x4100
                               : isnan(x)                       ? 0x100
                               : isinf(x)                       ? 0x500
                               : x == 0                         ? 0x4000
                               : isnormal(x)                    ? 0x400
                                                                : 0x4400;
                f.sw = (f.sw & ~0x4700) | cls | (signbit(x) ? 0x200 : 0);
            } else if (mod != 0xd0 && fp_math(&f, mod))
                return -1;
        } else
            return -1;
    }
    t->fp32 = f;
    *rip_io = c.rip;
    return 0;
}
static uint64_t mm_lane(uint64_t a, unsigned i, unsigned n) { return (a >> (i * n)) & s1_msk(n); }
static int64_t mm_signed(uint64_t a, unsigned i, unsigned n) { return (int64_t)s1_sxt(mm_lane(a, i, n), n); }
static int64_t mm_clip(int64_t v, int64_t lo, int64_t hi) { return v < lo ? lo : v > hi ? hi : v; }
static int mm_calc(unsigned op, uint64_t a, uint64_t b, unsigned imm, uint64_t *out) {
    uint64_t r = 0;
    unsigned n;
    switch (op) {
    case 0xdb:
        r = a & b;
        break;
    case 0xdf:
        r = ~a & b;
        break;
    case 0xeb:
        r = a | b;
        break;
    case 0xef:
        r = a ^ b;
        break;
    case 0xd4:
        r = a + b;
        break;
    case 0xfb:
        r = a - b;
        break;
    case 0x70:
        for (unsigned i = 0; i < 4; i++)
            r |= mm_lane(b, (imm >> (i * 2)) & 3, 16) << (i * 16);
        break;
    case 0x60:
    case 0x61:
    case 0x62:
    case 0x68:
    case 0x69:
    case 0x6a:
        n = 8u << (op & 3);
        for (unsigned i = 0; i < 64 / n; i++)
            r |= mm_lane(i & 1 ? b : a, (op & 8 ? 32 / n : 0) + i / 2, n) << (i * n);
        break;
    case 0x63:
    case 0x67:
    case 0x6b:
        n = op == 0x6b ? 16 : 8;
        for (unsigned i = 0; i < 64 / n; i++) {
            int64_t v = mm_signed(i < 32 / n ? a : b, i % (32 / n), 2 * n);
            v = op == 0x67 ? mm_clip(v, 0, 255) : mm_clip(v, -(1 << (n - 1)), (1 << (n - 1)) - 1);
            r |= ((uint64_t)v & s1_msk(n)) << (i * n);
        }
        break;
    case 0xf5:
        for (unsigned i = 0; i < 4; i += 2) {
            int64_t s =
                mm_signed(a, i, 16) * mm_signed(b, i, 16) + mm_signed(a, i + 1, 16) * mm_signed(b, i + 1, 16);
            r |= (uint64_t)(uint32_t)s << (i * 16);
        }
        break;
    case 0xf6:
        for (unsigned i = 0; i < 8; i++) {
            int v = (int)mm_lane(a, i, 8) - (int)mm_lane(b, i, 8);
            r += v < 0 ? -v : v;
        }
        break;
    case 0xd1:
    case 0xd2:
    case 0xd3:
    case 0xe1:
    case 0xe2:
    case 0xf1:
    case 0xf2:
    case 0xf3:
        n = 8u << (op & 3);
        for (unsigned i = 0; i < 64 / n; i++) {
            uint64_t v = mm_lane(a, i, n);
            if ((op >> 4) == 14)
                v = mm_signed(a, i, n) >> (b >= n ? n - 1 : b);
            else
                v = b >= n ? 0 : op >= 0xf0 ? v << b : v >> b;
            r |= (v & s1_msk(n)) << (i * n);
        }
        break;
    default:
        switch (op) {
        case 0x64:
        case 0x65:
        case 0x66:
        case 0x74:
        case 0x75:
        case 0x76:
        case 0xf8:
        case 0xf9:
        case 0xfa:
        case 0xfc:
        case 0xfd:
        case 0xfe:
            n = 8u << (op & 3);
            break;
        case 0xe0:
        case 0xda:
        case 0xde:
        case 0xd8:
        case 0xdc:
        case 0xe8:
        case 0xec:
            n = 8;
            break;
        case 0xd5:
        case 0xe4:
        case 0xe5:
        case 0xe3:
        case 0xea:
        case 0xee:
        case 0xd9:
        case 0xdd:
        case 0xe9:
        case 0xed:
            n = 16;
            break;
        default:
            return -1;
        }
        for (unsigned i = 0; i < 64 / n; i++) {
            int64_t x = mm_signed(a, i, n), y = mm_signed(b, i, n), u = mm_lane(a, i, n),
                    v = mm_lane(b, i, n), z;
            if (op < 0x70)
                z = -(x > y);
            else if (op < 0x80)
                z = -(x == y);
            else if (op >= 0xfc)
                z = u + v;
            else if (op >= 0xf8)
                z = u - v;
            else if (op == 0xd5)
                z = x * y;
            else if (op == 0xe4)
                z = (u * v) >> 16;
            else if (op == 0xe5)
                z = (x * y) >> 16;
            else if (op == 0xe0 || op == 0xe3)
                z = (u + v + 1) / 2;
            else if (op == 0xda || op == 0xde)
                z = (u < v) == (op == 0xda) ? u : v;
            else if (op == 0xea || op == 0xee)
                z = (x < y) == (op == 0xea) ? x : y;
            else if (op < 0xe0)
                z = mm_clip(op & 4 ? u + v : u - v, 0, s1_msk(n));
            else
                z = mm_clip(op & 4 ? x + y : x - y, -(1 << (n - 1)), (1 << (n - 1)) - 1);
            r |= ((uint64_t)z & s1_msk(n)) << (i * n);
        }
    }
    *out = r;
    return 0;
}
static int mm_step(struct w62_thread *t, struct s1_cur c, unsigned op, int seg, uint64_t *rip_io,
                   aotx_ntstatus_t *nt_out) {
    struct w10_fp *f = &t->fp32;
    struct aotx_thread_context *ctx = &t->ctx;
    if (op == 0x77) {
        f->tw = 0xffff;
        *rip_io = c.rip;
        return 0;
    }
    struct s1_modrm m;
    s1_dec_rm(&c, ctx, 0, seg, &m);
    unsigned imm = op >= 0x70 && op <= 0x73 ? c_u8(&c) : 0, d = m.reg;
    uint64_t a = f->st[d].u, b = f->st[m.rm].u, v = 0;
    if (op == 0x6e)
        v = s1_rd_rm(ctx, &m, c.rip, 32, 0);
    else if (op == 0x7e) {
        uint32_t entry_flags = s1_gf(ctx);
        s1_wr_rm(ctx, &m, c.rip, 32, 0, a);
        d = 8;
    } else if (op == 0x7f || op == 0xe7) {
        if (m.is_mem) {
            S1_TRANSFER(s1_ea(&m, c.rip), &a, 8, 1);
            d = 8;
        } else if (op == 0x7f) {
            d = m.rm;
            v = a;
        } else
            return -1;
    } else if (op == 0xd7) {
        if (m.is_mem)
            return -1;
        for (int k = 0; k < 8; k++)
            v |= ((b >> (k * 8 + 7)) & 1) << k;
        ctx->spill_gpr[d] = v;
        d = 8;
    } else if (op >= 0x71 && op <= 0x73) {
        if (m.is_mem || (d != 2 && d != 4 && d != 6) || (op == 0x73 && d == 4))
            return -1;
        if (mm_calc(0xc0 + d * 8 + (op & 3), b, imm, 0, &v))
            return -1;
        d = m.rm;
    } else {
        if (m.is_mem)
            b = s1_load_scalar(s1_ea(&m, c.rip), op >= 0x60 && op <= 0x62 ? 4 : 8);
        if (op == 0x6f)
            v = b;
        else if (mm_calc(op, a, b, imm, &v))
            return -1;
    }
    fp_settop(f, 0);
    f->tw = 0;
    if (d < 8) {
        f->st[d].u = v;
        f->raw |= 1u << d;
    }
    *rip_io = c.rip;
    return 0;
}
