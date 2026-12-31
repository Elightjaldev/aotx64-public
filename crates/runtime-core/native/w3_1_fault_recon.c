/* Async-signal-safe GuestState/EFLAGS/MXCSR reconstructor for .aotmap v1.0/v1.1.
 * Strictly zero heap allocations, stdio, locks, or longjmp on the signal path. */
#define _POSIX_C_SOURCE 200809L
#include "w3_1_fault_recon.h"
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

_Static_assert(offsetof(struct aotx_fault_snapshot, gpr) == AOTX_SNAP_OFF_GPR,
               "snap.gpr offset");
_Static_assert(offsetof(struct aotx_fault_snapshot, xmm) == AOTX_SNAP_OFF_XMM,
               "snap.xmm offset");
_Static_assert(offsetof(struct aotx_fault_snapshot, eflags) ==
                   AOTX_SNAP_OFF_EFLAGS,
               "snap.eflags offset");
_Static_assert(offsetof(struct aotx_fault_snapshot, mxcsr) ==
                   AOTX_SNAP_OFF_MXCSR,
               "snap.mxcsr offset");
_Static_assert(offsetof(struct aotx_fault_snapshot, resume) ==
                   AOTX_SNAP_OFF_RESUME,
               "snap.resume offset");
_Static_assert(offsetof(struct aotx_native_resume_frame, saved_pstate) == 0x80,
               "resume.saved_pstate offset");

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)le16(p) | ((uint32_t)le16(p + 2) << 16);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static uint32_t header_crc32c(const uint8_t *p) {
    uint32_t crc = ~0u;
    for (size_t i = 0; i < 256; i++) {
        if (i < 0xa0 || i >= 0xa4)
            crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static int check_range(uint64_t off, uint64_t len, size_t total) {
    return off <= (uint64_t)total && len <= (uint64_t)total - off;
}

int aotx_w3_1_init_view(struct aotx_aot_view *v, const uint8_t *file_base,
                        size_t file_size, const uint8_t *rx_base) {
    if (!v || !file_base || !rx_base || file_size < 256)
        return -1;
    memset(v, 0, sizeof(*v));
    if (memcmp(file_base, "AOTX64\0\1", 8) != 0)
        return -2;
    if (le32(file_base + 0x08) != AOTX_ABI_VERSION)
        return -3;
    if (header_crc32c(file_base) != le32(file_base + 0xa0))
        return -4;
    uint32_t ff = le32(file_base + 0x0c);
    if ((ff & ~0x1fu) != 0 || (ff & AOTX_FEATURE_PAGE16K_SAFE) == 0)
        return -5;
    if (le32(file_base + 0x5c) != 0 || le32(file_base + 0xa4) != 0)
        return -6;
    for (size_t i = 0xa8; i < 0x100; i++) {
        if (file_base[i] != 0)
            return -6;
    }

    uint64_t code_off = le64(file_base + 0x40);
    uint64_t code_size = le64(file_base + 0x48);
    uint64_t dir_off = le64(file_base + 0x50);
    uint32_t dir_count = le32(file_base + 0x58);
    uint64_t sp_off = le64(file_base + 0x60);
    uint64_t sp_sz = le64(file_base + 0x68);
    uint64_t loc_off = le64(file_base + 0x70);
    uint64_t loc_sz = le64(file_base + 0x78);
    uint64_t flg_off = le64(file_base + 0x80);
    uint64_t flg_sz = le64(file_base + 0x88);
    uint64_t unw_off = le64(file_base + 0x90);
    uint64_t unw_sz = le64(file_base + 0x98);

    if (!code_off || !code_size || (code_off & 16383ULL) ||
        (code_size & 16383ULL) || !check_range(code_off, code_size, file_size))
        return -7;
    if (!check_range(dir_off, (uint64_t)dir_count * 32ULL, file_size) ||
        !check_range(sp_off, sp_sz, file_size) ||
        !check_range(loc_off, loc_sz, file_size) ||
        !check_range(flg_off, flg_sz, file_size) ||
        !check_range(unw_off, unw_sz, file_size))
        return -8;

    v->file_base = file_base;
    v->file_size = file_size;
    v->rx_base = rx_base;
    v->code_off = code_off;
    v->code_size = code_size;
    v->guest_image_base = le64(file_base + 0x30);
    v->guest_image_size = le64(file_base + 0x38);
    v->fn_dir = file_base + dir_off;
    v->fn_dir_count = dir_count;
    v->feature_flags = ff;
    v->is_v1_1 = (ff & AOTX_FEATURE_COMPACT_V1_1) ? 1u : 0u;
    v->safepoint_pool = file_base + sp_off;
    v->safepoint_pool_size = sp_sz;
    v->loc_pool = file_base + loc_off;
    v->loc_pool_size = loc_sz;
    v->flags_pool = file_base + flg_off;
    v->flags_pool_size = flg_sz;
    v->unwind_pool = file_base + unw_off;
    v->unwind_pool_size = unw_sz;

    uint64_t prev_end = 0;
    for (uint32_t i = 0; i < dir_count; i++) {
        const uint8_t *row = v->fn_dir + (size_t)i * 32u;
        uint32_t arm_off = le32(row + 0x00);
        uint32_t arm_sz = le32(row + 0x04);
        uint16_t eflags = le16(row + 0x16);
        uint32_t rsv = le32(row + 0x1c);
        if ((arm_off & 3u) != 0 || (arm_sz & 3u) != 0 || rsv != 0)
            return -9;
        if (!v->is_v1_1 && eflags != 0)
            return -9;
        if (v->is_v1_1 && (eflags & ~3u) != 0)
            return -9;
        if ((uint64_t)arm_off < prev_end ||
            (uint64_t)arm_off + arm_sz > code_size)
            return -9;
        prev_end = (uint64_t)arm_off + arm_sz;
    }
    return 0;
}

/* Bounds-checked canonical ULEB128 / SLEB128 cursor (async-signal-safe). */
struct leb_cursor {
    const uint8_t *p;
    size_t rem;
};

static int read_u8(struct leb_cursor *c, uint8_t *out) {
    if (c->rem == 0)
        return -1;
    *out = *c->p++;
    c->rem--;
    return 0;
}

static int read_uleb(struct leb_cursor *c, uint64_t *out) {
    uint64_t v = 0;
    for (unsigned shift = 0; shift < 70; shift += 7) {
        uint8_t b = 0;
        if (read_u8(c, &b) != 0)
            return -1;
        if (shift == 63 && b > 1)
            return -1;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            if (shift != 0 && b == 0)
                return -1; /* non-canonical */
            *out = v;
            return 0;
        }
    }
    return -1;
}

static int read_sleb(struct leb_cursor *c, int64_t *out) {
    uint64_t v = 0;
    uint8_t prev = 0;
    for (unsigned shift = 0; shift < 70; shift += 7) {
        uint8_t b = 0;
        if (read_u8(c, &b) != 0)
            return -1;
        if (shift == 63) {
            if (b != 0x00u && b != 0x7fu)
                return -1;
        }
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            if (shift != 0 &&
                ((b == 0x00u && (prev & 0x40u) == 0) ||
                 (b == 0x7fu && (prev & 0x40u) != 0)))
                return -1; /* non-canonical */
            if (shift + 7 < 64 && (b & 0x40u) != 0)
                v |= (~0ULL) << (shift + 7);
            *out = (int64_t)v;
            return 0;
        }
        prev = b;
    }
    return -1;
}

/* Bidirectional RD/RU rounding-mode swap (W3-0-F2, matches sse.rs:241-244). */
uint32_t aotx_w3_1_mxcsr_rc_to_fpcr_rmode(uint32_t mxcsr) {
    uint32_t rc0 = (mxcsr >> 13) & 1u;
    uint32_t rc1 = (mxcsr >> 14) & 1u;
    return (rc0 << 1) | rc1;
}

uint32_t aotx_w3_1_fpcr_rmode_to_mxcsr_rc(uint32_t fpcr) {
    uint32_t rm0 = (fpcr >> 22) & 1u;
    uint32_t rm1 = (fpcr >> 23) & 1u;
    return (rm0 << 1) | rm1;
}

uint32_t aotx_w3_1_reconstruct_mxcsr(uint32_t base_mxcsr, uint32_t fpcr,
                                     uint32_t fpsr, int in_active_fp_region,
                                     int sync_rmode_from_fpcr,
                                     uint32_t *used_fpsr_out) {
    uint32_t mx = base_mxcsr;
    if (sync_rmode_from_fpcr) {
        uint32_t rc = aotx_w3_1_fpcr_rmode_to_mxcsr_rc(fpcr);
        mx = (mx & ~(3u << 13)) | (rc << 13);
    }
    if (used_fpsr_out)
        *used_fpsr_out = 0;
    /* W3-0-F2: NEVER merge FPSR on pre-fp_begin memory traps! */
    if (in_active_fp_region) {
        uint32_t ie = fpsr & 1u;
        uint32_t ze_to_pe = (fpsr >> 1) & 0xfu;
        mx |= ie | (ze_to_pe << 2);
        if (used_fpsr_out)
            *used_fpsr_out = 1;
    }
    return mx;
}

static uint32_t parity_flag(uint8_t low) {
    uint8_t x = low;
    x ^= (uint8_t)(x >> 4);
    x ^= (uint8_t)(x >> 2);
    x ^= (uint8_t)(x >> 1);
    return (uint32_t)((~x) & 1u) << 2;
}

uint32_t aotx_w3_1_reconstruct_eflags_nzcv(uint64_t pstate, uint32_t cf_style) {
    uint32_t n = (uint32_t)((pstate >> 31) & 1u);
    uint32_t z = (uint32_t)((pstate >> 30) & 1u);
    uint32_t c = (uint32_t)((pstate >> 29) & 1u);
    uint32_t v = (uint32_t)((pstate >> 28) & 1u);
    uint32_t cf = (cf_style == AOTX_CF_SUB)   ? (c ^ 1u)
                  : (cf_style == AOTX_CF_ZERO) ? 0u
                                               : c;
    return cf | (z << 6) | (n << 7) | (v << 11);
}

uint32_t aotx_w3_1_reconstruct_eflags_lazy(uint64_t op, uint64_t lhs,
                                           uint64_t rhs, uint64_t res,
                                           uint64_t prev_cf,
                                           uint32_t cf_style) {
    (void)cf_style;
    int w32 = (op == AOTX_LAZY_OP_ADD32 || op == AOTX_LAZY_OP_SUB32 ||
               op == AOTX_LAZY_OP_INC32 || op == AOTX_LAZY_OP_DEC32);
    uint64_t mask = w32 ? 0xffffffffULL : ~0ULL;
    unsigned msb = w32 ? 31u : 63u;
    uint64_t a = lhs & mask;
    uint64_t b = rhs & mask;
    uint64_t r = res & mask;

    uint32_t pf = parity_flag((uint8_t)r);
    uint32_t zf = (r == 0) ? (1u << 6) : 0u;
    uint32_t sf = (uint32_t)((r >> msb) & 1u) << 7;
    uint32_t cf = 0, af = 0, of = 0;

    switch (op) {
    case AOTX_LAZY_OP_ADD64:
    case AOTX_LAZY_OP_ADD32:
        cf = (r < a) ? 1u : 0u;
        af = (uint32_t)(((a ^ b ^ r) >> 4) & 1u) << 4;
        of = (uint32_t)((((~(a ^ b)) & (a ^ r)) >> msb) & 1u) << 11;
        break;
    case AOTX_LAZY_OP_SUB64:
    case AOTX_LAZY_OP_SUB32:
        cf = (a < b) ? 1u : 0u;
        af = (uint32_t)(((a ^ b ^ r) >> 4) & 1u) << 4;
        of = (uint32_t)((((a ^ b) & (a ^ r)) >> msb) & 1u) << 11;
        break;
    case AOTX_LAZY_OP_INC32:
        cf = (uint32_t)(prev_cf & 1u);
        af = (uint32_t)(((a ^ 1ULL ^ r) >> 4) & 1u) << 4;
        of = (uint32_t)((((~(a ^ 1ULL)) & (a ^ r)) >> msb) & 1u) << 11;
        break;
    case AOTX_LAZY_OP_DEC32:
        cf = (uint32_t)(prev_cf & 1u);
        af = (uint32_t)(((a ^ 1ULL ^ r) >> 4) & 1u) << 4;
        of = (uint32_t)((((a ^ 1ULL) & (a ^ r)) >> msb) & 1u) << 11;
        break;
    case AOTX_LAZY_OP_LOGIC64:
    default:
        cf = 0;
        of = 0;
        af = 0;
        break;
    }
    return cf | pf | af | zf | sf | of;
}

uint32_t aotx_w3_1_finalize_eflags(uint32_t raw_flags, uint32_t df_flag,
                                   int for_windows_context) {
    uint32_t df = (df_flag != 0) ? (1u << 10) : 0u;
    uint32_t base = ((raw_flags & 0x000008d5u) | df) & 0x00000cd5u;
    return base | (for_windows_context ? 0x00000202u : 0x00000002u);
}

struct loc_slot {
    uint8_t tag;
    uint8_t reg;
    uint64_t imm;
    int64_t simm;
};

static uint64_t slot_byte_width(uint8_t slot) {
    if (slot < 16)
        return 8;
    if (slot < 32)
        return 16;
    return 4;
}

static int decode_loc_record(struct leb_cursor *c, int allow_patch,
                             uint64_t width, struct loc_slot *dst) {
    uint8_t tag = 0;
    if (read_u8(c, &tag) != 0)
        return -1;
    if (tag == 0) {
        uint8_t reg = 0;
        if (read_u8(c, &reg) != 0)
            return -1;
        if (reg == 18 || reg == 31 || reg > 63)
            return -1;
        dst->tag = 0;
        dst->reg = reg;
        dst->imm = 0;
        dst->simm = 0;
        return 0;
    }
    if (tag == 1) {
        int64_t off = 0;
        if (read_sleb(c, &off) != 0)
            return -1;
        dst->tag = 1;
        dst->simm = off;
        return 0;
    }
    if (tag == 2) {
        uint64_t off = 0;
        if (read_uleb(c, &off) != 0)
            return -1;
        if (off > sizeof(struct aotx_thread_context) - width)
            return -1;
        dst->tag = 2;
        dst->imm = off;
        return 0;
    }
    if (tag == 3) {
        uint64_t val = 0;
        if (read_uleb(c, &val) != 0)
            return -1;
        dst->tag = 3;
        dst->imm = val;
        return 0;
    }
    if (tag == 4) {
        uint8_t reg = 0;
        int64_t delta = 0;
        if (read_u8(c, &reg) != 0 || read_sleb(c, &delta) != 0)
            return -1;
        if (reg == 18 || reg == 31 || reg > 63)
            return -1;
        dst->tag = 4;
        dst->reg = reg;
        dst->simm = delta;
        return 0;
    }
    if (tag == 5 && allow_patch) {
        return 0; /* inherit previous slot untouched */
    }
    return -1;
}

static int unfold_loc_state(const struct aotx_aot_view *v, uint64_t target_id,
                            struct loc_slot out[33]) {
    struct leb_cursor c = {v->loc_pool, (size_t)v->loc_pool_size};
    for (uint64_t s = 0; s <= target_id; s++) {
        if (v->is_v1_1) {
            uint8_t hdr = 0;
            if (read_u8(&c, &hdr) != 0)
                return -1;
            if (hdr == 0) {
                for (uint8_t i = 0; i < 33; i++) {
                    if (decode_loc_record(&c, s != 0, slot_byte_width(i),
                                          &out[i]) != 0)
                        return -1;
                }
            } else if (hdr == 1) {
                if (s == 0)
                    return -1;
                uint64_t cnt = 0;
                if (read_uleb(&c, &cnt) != 0 || cnt == 0 || cnt > 33)
                    return -1;
                int prev_slot = -1;
                for (uint64_t k = 0; k < cnt; k++) {
                    uint8_t slot = 0;
                    if (read_u8(&c, &slot) != 0 || slot >= 33 ||
                        (int)slot <= prev_slot)
                        return -1;
                    prev_slot = (int)slot;
                    if (decode_loc_record(&c, 0, slot_byte_width(slot),
                                          &out[slot]) != 0)
                        return -1;
                }
            } else {
                return -1;
            }
        } else {
            for (uint8_t i = 0; i < 33; i++) {
                if (decode_loc_record(&c, s != 0, slot_byte_width(i),
                                      &out[i]) != 0)
                    return -1;
            }
        }
    }
    return 0;
}

struct decoded_flag_desc {
    uint8_t tag;
    uint8_t param; /* cf_style or reg */
    uint32_t undef_mask;
};

static int decode_flag_entry(const struct aotx_aot_view *v, uint64_t target_id,
                             struct decoded_flag_desc *out) {
    struct leb_cursor c = {v->flags_pool, (size_t)v->flags_pool_size};
    for (uint64_t id = 0; id <= target_id; id++) {
        uint8_t tag = 0;
        if (read_u8(&c, &tag) != 0)
            return -1;
        uint8_t max_tag = v->is_v1_1 ? 4u : 2u;
        if (tag > max_tag)
            return -1;
        struct decoded_flag_desc cur = {tag, 0, 0};
        if (tag == 1 || tag == 2) {
            if (read_u8(&c, &cur.param) != 0 || cur.param > 3)
                return -1;
            if (tag == 1 && cur.param == 3)
                return -1;
        } else if (tag == 3) {
            uint64_t m = 0;
            if (read_u8(&c, &cur.param) != 0 || read_uleb(&c, &m) != 0)
                return -1;
            if (cur.param == 18 || cur.param >= 31 || m > 0xffffffffULL)
                return -1;
            cur.undef_mask = (uint32_t)m;
        } else if (tag == 4) {
            uint64_t m = 0;
            if (read_u8(&c, &cur.param) != 0 || read_uleb(&c, &m) != 0)
                return -1;
            if (cur.param >= 3 || m > 0xffffffffULL)
                return -1;
            cur.undef_mask = (uint32_t)m;
        }
        if (id == target_id) {
            *out = cur;
            return 0;
        }
    }
    return -1;
}

struct fn_row {
    uint32_t arm64_start_off;
    uint32_t code_size;
    uint32_t guest_start_rva;
    uint32_t guest_size;
    uint32_t safepoint_off;
    uint16_t safepoint_count;
    uint16_t entry_flags;
    uint32_t unwind_id;
};

static void read_fn_row(const struct aotx_aot_view *v, uint32_t idx,
                        struct fn_row *out) {
    const uint8_t *p = v->fn_dir + (size_t)idx * 32u;
    out->arm64_start_off = le32(p + 0x00);
    out->code_size = le32(p + 0x04);
    out->guest_start_rva = le32(p + 0x08);
    out->guest_size = le32(p + 0x0c);
    out->safepoint_off = le32(p + 0x10);
    out->safepoint_count = le16(p + 0x14);
    out->entry_flags = le16(p + 0x16);
    out->unwind_id = le32(p + 0x18);
}

static int find_fn_by_pc(const struct aotx_aot_view *v, uint64_t rel_off,
                         struct fn_row *out) {
    uint32_t lo = 0, hi = v->fn_dir_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        struct fn_row row;
        read_fn_row(v, mid, &row);
        if (rel_off < row.arm64_start_off) {
            hi = mid;
        } else if (rel_off >= (uint64_t)row.arm64_start_off + row.code_size) {
            lo = mid + 1u;
        } else {
            *out = row;
            return 0;
        }
    }
    return -1;
}

struct found_sp {
    int64_t rip_delta;
    uint64_t kind_and_flags;
    uint64_t flags_id;
    uint64_t state_id;
};

static int find_safepoint(const struct aotx_aot_view *v,
                          const struct fn_row *fn, uint64_t target_word,
                          struct found_sp *out) {
    if (fn->safepoint_off > v->safepoint_pool_size)
        return -1;
    struct leb_cursor c = {
        v->safepoint_pool + fn->safepoint_off,
        (size_t)(v->safepoint_pool_size - fn->safepoint_off),
    };
    uint64_t prev_word = 0;
    for (uint16_t i = 0; i < fn->safepoint_count; i++) {
        uint64_t raw_pc = 0, kf = 0, fid = 0, sid = 0;
        int64_t rip_delta = 0;
        if (read_uleb(&c, &raw_pc) != 0 || read_sleb(&c, &rip_delta) != 0 ||
            read_uleb(&c, &kf) != 0 || read_uleb(&c, &fid) != 0 ||
            read_uleb(&c, &sid) != 0)
            return -1;
        uint64_t word = 0;
        if (v->is_v1_1) {
            if (i == 0) {
                word = raw_pc;
            } else {
                if (raw_pc > UINT64_MAX - prev_word - 1ULL)
                    return -1;
                word = prev_word + 1ULL + raw_pc;
            }
            prev_word = word;
        } else {
            word = raw_pc;
        }
        if (word == target_word) {
            out->rip_delta = rip_delta;
            out->kind_and_flags = kf;
            out->flags_id = fid;
            out->state_id = sid;
            return 0;
        }
        if (word > target_word)
            return -1;
    }
    return -1;
}

static void parse_aarch64_extensions(const uint8_t *buf, size_t remaining,
                                     uint8_t vregs_out[32][16],
                                     uint32_t *fpcr_out, uint32_t *fpsr_out,
                                     uint32_t *has_fpsimd, uint64_t *esr_out,
                                     uint32_t *has_esr) {
    *has_fpsimd = 0;
    *has_esr = 0;
    *fpcr_out = 0;
    *fpsr_out = 0;
    *esr_out = 0;
    while (remaining >= sizeof(struct _aarch64_ctx)) {
        struct _aarch64_ctx hdr;
        __builtin_memcpy(&hdr, buf, sizeof(hdr));
        size_t sz = hdr.size;
        if (!hdr.magic || sz < sizeof(hdr) || sz > remaining || (sz & 15u))
            break;
        if (hdr.magic == FPSIMD_MAGIC && sz >= sizeof(struct fpsimd_context)) {
            *has_fpsimd = 1;
            __builtin_memcpy(fpsr_out, buf + offsetof(struct fpsimd_context, fpsr), 4);
            __builtin_memcpy(fpcr_out, buf + offsetof(struct fpsimd_context, fpcr), 4);
            __builtin_memcpy(vregs_out, buf + offsetof(struct fpsimd_context, vregs),
                             32u * 16u);
        } else if (hdr.magic == ESR_MAGIC && sz >= sizeof(struct esr_context)) {
            *has_esr = 1;
            __builtin_memcpy(esr_out, buf + offsetof(struct esr_context, esr), 8);
        }
        buf += sz;
        remaining -= sz;
    }
}

static uint64_t read_host_gpr_slot(const struct loc_slot *s,
                                   const uint64_t regs[31], uint64_t host_sp,
                                   const uint8_t *ctx_bytes) {
    switch (s->tag) {
    case 0:
        return (s->reg < 31) ? regs[s->reg] : 0;
    case 1: {
        uint64_t v = 0;
        const uint8_t *addr =
            (const uint8_t *)(uintptr_t)(host_sp + (uint64_t)s->simm);
        __builtin_memcpy(&v, addr, 8);
        return v;
    }
    case 2: {
        uint64_t v = 0;
        __builtin_memcpy(&v, ctx_bytes + s->imm, 8);
        return v;
    }
    case 3:
        return s->imm;
    case 4:
        return (s->reg < 31) ? (regs[s->reg] + (uint64_t)s->simm) : 0;
    default:
        return 0;
    }
}

int aotx_w3_1_reconstruct_from_sig(const struct aotx_aot_view *view,
                                   const struct aotx_thread_context *ctx,
                                   int signo, const siginfo_t *info,
                                   const ucontext_t *uc, int on_altstack,
                                   struct aotx_fault_snapshot *out) {
    if (!view || !ctx || !info || !uc || !out)
        return -1;
    __builtin_memset(out, 0, sizeof(*out));
    out->map_version = view->is_v1_1 ? 11u : 10u;
    out->ran_on_altstack = on_altstack ? 1u : 0u;

    const mcontext_t *mc = &uc->uc_mcontext;
    uint64_t pc = mc->pc;
    uint64_t rx_lo = (uint64_t)(uintptr_t)view->rx_base;
    if (pc < rx_lo || pc - rx_lo >= view->code_size || ((pc - rx_lo) & 3ULL))
        return -2;
    uint64_t rel_off = pc - rx_lo;

    struct fn_row fn;
    if (find_fn_by_pc(view, rel_off, &fn) != 0)
        return -3;
    uint64_t word = (rel_off - fn.arm64_start_off) >> 2;
    struct found_sp sp;
    if (find_safepoint(view, &fn, word, &sp) != 0)
        return -4;

    out->found_safepoint = 1;
    out->safepoint_kind = (uint32_t)(sp.kind_and_flags & 0xfu);
    out->entry_flags = fn.entry_flags;
    out->guest_rip =
        view->guest_image_base + (uint64_t)fn.guest_start_rva + (uint64_t)sp.rip_delta;

    /* Parse FPSIMD and ESR extensions from ucontext.__reserved. */
    uint8_t vregs[32][16];
    __builtin_memset(vregs, 0, sizeof(vregs));
    uint32_t fpcr = 0, fpsr = 0;
    parse_aarch64_extensions(mc->__reserved, sizeof(mc->__reserved), vregs,
                             &fpcr, &fpsr, &out->has_fpsimd, &out->esr,
                             &out->has_esr);

    /* Save faulting native resume frame BEFORE redirect (W3-0-F1 / W3-0-N1). */
    out->resume.fault_arm64_pc = pc;
    out->resume.fault_native_sp = mc->sp;
    out->resume.saved_x19 = mc->regs[19];
    out->resume.saved_x20 = mc->regs[20];
    out->resume.saved_x21 = mc->regs[21];
    out->resume.saved_x22 = mc->regs[22];
    out->resume.saved_x23 = mc->regs[23];
    out->resume.saved_x24 = mc->regs[24];
    out->resume.saved_x25 = mc->regs[25];
    out->resume.saved_x26 = mc->regs[26];
    out->resume.saved_x27 = mc->regs[27];
    out->resume.saved_x28 = mc->regs[28];
    out->resume.saved_x29 = mc->regs[29];
    out->resume.saved_x30 = mc->regs[30];
    out->resume.saved_fpcr = fpcr;
    out->resume.saved_fpsr = fpsr;
    out->resume.saved_pstate = mc->pstate;

    /* Unfold loc_pool state into fixed stack array (zero malloc!). */
    struct loc_slot slots[33];
    __builtin_memset(slots, 0, sizeof(slots));
    if (unfold_loc_state(view, sp.state_id, slots) != 0)
        return -5;

    uint64_t host_regs[31];
    for (uint8_t i = 0; i < 31; i++)
        host_regs[i] = (uint64_t)mc->regs[i];

    const uint8_t *ctx_bytes = (const uint8_t *)ctx;
    for (uint8_t i = 0; i < 16; i++) {
        out->gpr[i] = read_host_gpr_slot(&slots[i], host_regs, (uint64_t)mc->sp,
                                         ctx_bytes);
    }
    for (uint8_t i = 0; i < 16; i++) {
        const struct loc_slot *xs = &slots[16u + i];
        if (xs->tag == 0 && xs->reg >= 32 && xs->reg < 64) {
            __builtin_memcpy(out->xmm[i], vregs[xs->reg - 32u], 16);
        } else if (xs->tag == 2) {
            __builtin_memcpy(out->xmm[i], ctx_bytes + xs->imm, 16);
        } else if (xs->tag == 1) {
            const uint8_t *addr =
                (const uint8_t *)(uintptr_t)((uint64_t)mc->sp + (uint64_t)xs->simm);
            __builtin_memcpy(out->xmm[i], addr, 16);
        }
    }

    /* MXCSR reconstruction (W3-0-F2): pre-fp_begin memory traps MUST NOT merge FPSR! */
    uint32_t base_mxcsr = ctx->mxcsr;
    if (slots[32].tag == 2) {
        __builtin_memcpy(&base_mxcsr, ctx_bytes + slots[32].imm, 4);
    } else if (slots[32].tag == 3) {
        base_mxcsr = (uint32_t)slots[32].imm;
    }
    out->mxcsr = aotx_w3_1_reconstruct_mxcsr(base_mxcsr, fpcr, fpsr, 0, 0,
                                             &out->used_fpsr);

    /* EFLAGS reconstruction from flags_pool. */
    struct decoded_flag_desc fdesc;
    if (decode_flag_entry(view, sp.flags_id, &fdesc) != 0)
        return -6;
    out->flags_tag = fdesc.tag;
    out->undefined_flags_mask = fdesc.undef_mask;

    uint32_t raw_flags = 0;
    if (fdesc.tag == AOTX_FLAG_TAG_MATERIALIZED) {
        out->cf_style = ctx->cf_style;
        raw_flags = ctx->eflags_mat;
    } else if (fdesc.tag == AOTX_FLAG_TAG_MATERIALIZED_REG) {
        out->cf_style = AOTX_CF_DIRTY;
        raw_flags = (uint32_t)mc->regs[fdesc.param];
    } else if (fdesc.tag == AOTX_FLAG_TAG_NZCV_ONLY ||
               fdesc.tag == AOTX_FLAG_TAG_NZCV_WITH_MASK) {
        out->cf_style = fdesc.param;
        raw_flags = aotx_w3_1_reconstruct_eflags_nzcv(mc->pstate, fdesc.param);
    } else if (fdesc.tag == AOTX_FLAG_TAG_LAZY_TUPLE) {
        out->cf_style = fdesc.param;
        raw_flags = aotx_w3_1_reconstruct_eflags_lazy(
            ctx->lazy_op, ctx->lazy_lhs, ctx->lazy_rhs, ctx->lazy_res,
            ctx->lazy_prev_cf, fdesc.param);
    } else {
        return -7;
    }
    out->eflags = aotx_w3_1_finalize_eflags(raw_flags, ctx->df_flag, 0);
    out->context_eflags = aotx_w3_1_finalize_eflags(raw_flags, ctx->df_flag, 1);

    /* Fault classification per spec/seh_v1.md Section 1. */
    if (signo == SIGBUS && info->si_code == BUS_ADRALN) {
        out->ntstatus = AOTX_STATUS_DATATYPE_MISALIGNMENT;
        out->num_params = 0;
    } else {
        uint64_t access_type = 0;
        if (out->has_esr) {
            uint64_t ec = (out->esr >> 26) & 0x3fu;
            if (ec == 0x20u) {
                access_type = 8; /* DEP/execute Inst Abort from EL0 */
            } else {
                access_type = (out->esr >> 6) & 1u; /* WnR bit 6 */
            }
        } else {
            /* Fallback when ESR_MAGIC absent: 0/3/5 -> read(0), 1/2/4 -> write(1). */
            uint32_t k = out->safepoint_kind;
            access_type = (k == 1 || k == 2 || k == 4) ? 1u : 0u;
        }
        out->ntstatus = AOTX_STATUS_ACCESS_VIOLATION;
        out->num_params = 2;
        out->exception_info[0] = access_type;
        out->exception_info[1] = (uint64_t)(uintptr_t)info->si_addr;
    }
    out->valid = 1;
    return 0;
}

int aotx_w3_1_reconstruct_soft_trap(const struct aotx_aot_view *view,
                                    const struct aotx_thread_context *ctx,
                                    uint64_t guest_rip, uint32_t reason,
                                    uint64_t x24_addr,
                                    struct aotx_fault_snapshot *out) {
    if (!view || !ctx || !out)
        return -1;
    __builtin_memset(out, 0, sizeof(*out));
    out->valid = 1;
    out->soft_trap = 1;
    out->found_safepoint = 1;
    out->map_version = view->is_v1_1 ? 11u : 10u;
    out->guest_rip = guest_rip;
    __builtin_memcpy(out->gpr, ctx->spill_gpr, sizeof(out->gpr));
    __builtin_memcpy(out->xmm, ctx->spill_xmm, sizeof(out->xmm));
    out->mxcsr = ctx->mxcsr;
    out->eflags = aotx_w3_1_finalize_eflags(ctx->eflags_mat, ctx->df_flag, 0);
    out->context_eflags =
        aotx_w3_1_finalize_eflags(ctx->eflags_mat, ctx->df_flag, 1);
    out->cf_style = ctx->cf_style;
    out->flags_tag = AOTX_FLAG_TAG_MATERIALIZED;

    switch (reason) {
    case 4: /* ALIGN_FAULT */
        out->ntstatus = AOTX_STATUS_DATATYPE_MISALIGNMENT;
        out->num_params = 0;
        out->safepoint_kind = 10;
        break;
    case 5: /* DIV_ZERO */
        out->ntstatus = AOTX_STATUS_INTEGER_DIVIDE_BY_ZERO;
        out->num_params = 0;
        out->safepoint_kind = 7;
        break;
    case 6: /* DIV_OVERFLOW */
        out->ntstatus = AOTX_STATUS_INTEGER_OVERFLOW;
        out->num_params = 0;
        out->safepoint_kind = 8;
        break;
    case 7: /* GS_BASE_NULL (W3-0-F5: ExceptionInformation[1] == x24) */
        out->ntstatus = AOTX_STATUS_ACCESS_VIOLATION;
        out->num_params = 2;
        out->exception_info[0] = 0;
        out->exception_info[1] = x24_addr;
        out->safepoint_kind = 15;
        break;
    case 1: /* UNSUPPORTED_OPCODE / UD2 / INVALID_MXCSR */
    default:
        out->ntstatus = AOTX_STATUS_ILLEGAL_INSTRUCTION;
        out->num_params = 0;
        out->safepoint_kind = 12;
        break;
    }
    return 0;
}

/* Signal registration state (single-threaded W3-1 probe; lock-free atomics). */
static const struct aotx_aot_view *g_sig_view;
static struct aotx_thread_context *g_sig_ctx;
static struct aotx_fault_snapshot *g_sig_snap;
static uintptr_t g_alt_lo, g_alt_sz;
static struct sigaction g_old_segv, g_old_bus;
static stack_t g_old_altstack;
static int g_sig_installed;

static void w3_1_sig_handler(int signo, siginfo_t *info, void *raw) {
    ucontext_t *uc = (ucontext_t *)raw;
    const struct aotx_aot_view *view = g_sig_view;
    struct aotx_thread_context *ctx = g_sig_ctx;
    struct aotx_fault_snapshot *snap = g_sig_snap;
    if (!view || !ctx || !snap || !info || !uc || info->si_code <= 0) {
        _exit(128 + signo);
    }
    uintptr_t cur_sp = 0;
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
    int on_alt = (cur_sp >= g_alt_lo && (cur_sp - g_alt_lo) < g_alt_sz);

    int rc = aotx_w3_1_reconstruct_from_sig(view, ctx, signo, info, uc, on_alt,
                                            snap);
    if (rc != 0) {
        _exit(128 + signo); /* Fail-fast on UNMAPPED_PC / host bug. */
    }
    /* Sync reconstructed guest state into ThreadContext and pending_exc_ptr. */
    __builtin_memcpy(ctx->spill_gpr, snap->gpr, sizeof(ctx->spill_gpr));
    __builtin_memcpy(ctx->spill_xmm, snap->xmm, sizeof(ctx->spill_xmm));
    ctx->eflags_mat = snap->eflags;
    ctx->mxcsr = snap->mxcsr;
    ctx->cf_style = AOTX_CF_DIRTY;
    ctx->pending_exc_ptr = (uint64_t)(uintptr_t)snap;

    /* Redirect uc_mcontext to safe-mode trampoline on host_tramp_sp (INV-2). */
    uc->uc_mcontext.sp = ctx->host_tramp_sp;
    uc->uc_mcontext.regs[0] = (uint64_t)(uintptr_t)ctx;
    uc->uc_mcontext.pc = (uint64_t)(uintptr_t)aotx_w3_1_safe_trap_trampoline;
}

int aotx_w3_1_install_sig_handlers(const struct aotx_aot_view *view,
                                   struct aotx_thread_context *ctx,
                                   struct aotx_fault_snapshot *snap,
                                   void *altstack_base, size_t altstack_size) {
    if (!view || !ctx || !snap || !altstack_base || altstack_size < 16384)
        return -EINVAL;
    g_sig_view = view;
    g_sig_ctx = ctx;
    g_sig_snap = snap;
    g_alt_lo = (uintptr_t)altstack_base;
    g_alt_sz = altstack_size;
    ctx->alt_stack_top = (uint64_t)(g_alt_lo + g_alt_sz);

    stack_t st = {.ss_sp = altstack_base, .ss_size = altstack_size, .ss_flags = 0};
    if (sigaltstack(&st, &g_old_altstack) != 0)
        return -errno;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = w3_1_sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGSEGV);
    sigaddset(&sa.sa_mask, SIGBUS);
    if (sigaction(SIGSEGV, &sa, &g_old_segv) != 0) {
        sigaltstack(&g_old_altstack, NULL);
        return -errno;
    }
    if (sigaction(SIGBUS, &sa, &g_old_bus) != 0) {
        sigaction(SIGSEGV, &g_old_segv, NULL);
        sigaltstack(&g_old_altstack, NULL);
        return -errno;
    }
    g_sig_installed = 1;
    return 0;
}

void aotx_w3_1_uninstall_sig_handlers(void) {
    if (!g_sig_installed)
        return;
    sigaction(SIGBUS, &g_old_bus, NULL);
    sigaction(SIGSEGV, &g_old_segv, NULL);
    sigaltstack(&g_old_altstack, NULL);
    g_sig_installed = 0;
}
