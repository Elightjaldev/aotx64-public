#ifndef AOTX_W6_3A_YMM_H
#define AOTX_W6_3A_YMM_H
#include "rt_abi.h"
#include <string.h>

#define AOTX_YMM_EXT_MAGIC 0x594d4d31u
#define AOTX_YMM_XCR0 7u
typedef struct aotx_thread_context aotx_thread_ctx_t;
typedef struct {
    uint32_t magic, version;
    uint64_t xcr0;
    _Alignas(16) uint8_t ymm_hi[16][16];
} aotx_ymm_ext_t;
typedef struct {
    aotx_thread_ctx_t ctx;
    aotx_ymm_ext_t ext;
} aotx_exec_frame_t;
_Static_assert(sizeof(aotx_thread_ctx_t) == 0x340, "v1 ThreadContext");
_Static_assert(offsetof(aotx_exec_frame_t, ctx) == 0 && offsetof(aotx_exec_frame_t, ext) == 0x340, "frame");
_Static_assert(_Alignof(aotx_ymm_ext_t) == 16 && sizeof(aotx_ymm_ext_t) == 272, "sidecar");
_Static_assert(offsetof(aotx_ymm_ext_t, ymm_hi) == 16, "upper bank");
_Static_assert(offsetof(aotx_thread_ctx_t, spill_ymm_hi) == 0x240, "v1 exchange bank");

static inline aotx_ymm_ext_t aotx_ymm_init(void) {
    return (aotx_ymm_ext_t){.magic = AOTX_YMM_EXT_MAGIC, .version = 1, .xcr0 = AOTX_YMM_XCR0};
}
static inline int aotx_ymm_valid(const aotx_ymm_ext_t *ext) {
    return !ext || (ext->magic == AOTX_YMM_EXT_MAGIC && ext->version == 1 && ext->xcr0 == AOTX_YMM_XCR0);
}

/* The external bank owns suspended state. Only the ABI spill bank is live in
 * translated code. Never derive an extension address from a bare ctx pointer. */
static inline void aotx_ymm_resume(aotx_thread_ctx_t *ctx, const aotx_ymm_ext_t *ext) {
    if (ext) memcpy(ctx->spill_ymm_hi, ext->ymm_hi, sizeof(ext->ymm_hi));
}
static inline void aotx_ymm_suspend(const aotx_thread_ctx_t *ctx, aotx_ymm_ext_t *ext) {
    if (ext) memcpy(ext->ymm_hi, ctx->spill_ymm_hi, sizeof(ext->ymm_hi));
}

/* Private decoding metadata, not part of the frozen ABI. */
enum vx_kind {
    VX_Andn,
    VX_Bextr,
    VX_Bls,
    VX_Tzcnt,
    VX_Bzhi,
    VX_Mulx,
    VX_Rorx,
    VX_Sarx,
    VX_Shlx,
    VX_Shrx,
    VX_Pdep,
    VX_Pext,
    VX_Zero,
    VX_Move,
    VX_Gmov,
    VX_Qmov,
    VX_Dup,
    VX_Half,
    VX_Mask,
    VX_Add,
    VX_Mul,
    VX_Sub,
    VX_Div,
    VX_Sqrt,
    VX_Min,
    VX_Max,
    VX_Cmp,
    VX_Fconv,
    VX_And,
    VX_AndnV,
    VX_Or,
    VX_Xor,
    VX_Hadd,
    VX_Hsub,
    VX_Blend,
    VX_BlendV,
    VX_Shuf,
    VX_FromInt,
    VX_ToInt,
    VX_DqFp,
    VX_FpDq,
    VX_Iadd,
    VX_Isub,
    VX_Eq,
    VX_Gt,
    VX_ZipLo,
    VX_ZipHi,
    VX_Sadd,
    VX_Uadd,
    VX_Ssub,
    VX_Usub,
    VX_Broadcast,
    VX_Sll,
    VX_Srl,
    VX_Sra,
    VX_ShiftImm,
    VX_Imul,
    VX_Umul,
    VX_Smul,
    VX_ShufB,
    VX_PackS,
    VX_PackU,
    VX_Srlv,
    VX_Srav,
    VX_Sllv,
    VX_ShufI,
    VX_Align,
    VX_Sx,
    VX_Zx,
    VX_Insert,
    VX_Extract,
    VX_Perm2,
    VX_PermD,
    VX_PermQ,
    VX_Permil,
    VX_MaskMov,
    VX_Gather,
    VX_Fma,
};
struct vx_op {
    unsigned code, pp, w, l;
    enum vx_kind kind;
    unsigned unit, neon;
    const char *form;
};
struct vx {
    const struct vx_op *op;
    unsigned v, w, len, unit, rex;
    uint8_t imm;
};
static inline int vx_has(const struct vx *x, char flag) {
    return strchr(x->op->form, flag) != NULL;
}
static inline int vx_decode(struct vx *x, unsigned map, unsigned ext, unsigned ctl, unsigned byte) {
#define V(key, p, w, l, k, u, a, f) {0x##key, p, w, l, VX_##k, u, 0x##a, #f},
    static const struct vx_op table[] = {
#include "../../guest-ir/src/vex.inc"
    };
#undef V
    unsigned w = ctl >> 7, l = (ctl >> 2) & 1;
    for (unsigned i = 0; i < sizeof(table) / sizeof(*table); ++i) {
        const struct vx_op *op = table + i;
        if (op->code != (map << 8 | byte) || op->pp != (ctl & 3) || (op->w != 2 && op->w != w) ||
            (op->l != 2 && op->l != l))
            continue;
        *x = (struct vx){op, (~ctl >> 3) & 15, w, 16u << l, op->unit ? op->unit : 4u << w, ext, 0};
        return !x->v || vx_has(x, 'v') || vx_has(x, 'n');
    }
    return 0;
}
static inline int vx_valid(const struct vx *x, unsigned reg, int mem) {
    if (mem ? vx_has(x, 'r') : vx_has(x, 'm')) return 0;
    switch (x->op->kind) {
    case VX_Move: return !mem || !x->v;
    case VX_Bls: return reg >= 1 && reg <= 3;
    case VX_ShiftImm: return reg == 2 || reg == 6 || (x->unit == 8 ? reg == 3 || reg == 7 : reg == 4);
    default: return 1;
    }
}
static inline unsigned vx_src_unit(const struct vx *x) {
    static const unsigned sizes[] = {1, 1, 1, 2, 2, 4};
    return sizes[x->op->code & 7]; /* only VPMOVSX/ZX */
}
static inline unsigned vx_size(const struct vx *x) {
    switch (x->op->kind) {
    case VX_Gmov:
    case VX_FromInt: return 4u << x->w;
    case VX_Broadcast:
    case VX_Half:
    case VX_Qmov:
    case VX_Insert:
    case VX_Extract: return x->unit;
    case VX_Sll:
    case VX_Srl:
    case VX_Sra: return 16;
    case VX_Dup:
        if (x->len == 16 && x->unit == 8) return 8;
        break;
    case VX_Sx:
    case VX_Zx: return x->len / x->unit * vx_src_unit(x);
    case VX_Fconv:
        if (x->unit == 4 && !vx_has(x, 'c')) return x->len / 2;
        break;
    case VX_DqFp:
        if (x->unit == 8) return x->len / 2;
        break;
    default: break;
    }
    return vx_has(x, 'c') || vx_has(x, 'b') ? x->unit : x->len;
}
#endif
