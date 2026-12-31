/* W3-2 native Windows x64 VEH -> table-based SEH (.pdata/.xdata) -> RtlUnwindEx
 * -> NtContinue exception dispatcher on top of W3-1's aotx_fault_snapshot.
 * Note: single-threaded runtime state for W3-2 probe; multi-threaded TLS VEH/SEH
 * synchronization is deferred to W4. */
#define _POSIX_C_SOURCE 200809L
#include "w3_2_seh.h"
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define HMOD_KERNEL32   0x7FFF00010000ULL
#define HMOD_KERNELBASE 0x7FFF00020000ULL
#define HMOD_UCRTBASE   0x7FFF00030000ULL
#define HMOD_MSVCRT     0x7FFF00040000ULL
#define HMOD_NTDLL      0x7FFF00050000ULL

#define PAGE_NOACCESS          0x01U
#define PAGE_READONLY          0x02U
#define PAGE_READWRITE         0x04U
#define PAGE_EXECUTE_READ      0x20U

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)le16(p) | ((uint32_t)le16(p + 2) << 16);
}

/* Per-depth pre-allocated exception slots (zero heap allocation in signal path). */
struct aotx_exc_slot {
    struct aotx_fault_snapshot snap;
    _Alignas(16) struct aotx_win64_context win_ctx;
    struct aotx_exception_record exc_rec;
    struct aotx_exception_pointers exc_ptrs;
    struct aotx_dispatcher_context disp_ctx;
    struct aotx_w3_2_transfer transfer;
    uint64_t orig_gpr[16];
    uint64_t saved_x16;
    uint32_t rev_depth_at_fault;
    uint32_t from_raise_exception;
    struct aotx_w3_2_thunk_frame *raise_thunk_frame;
};

struct aotx_veh_node {
    uint64_t handle;
    uint64_t handler_va;
};

static struct aotx_w3_2_runtime *g_rt;
static struct aotx_exc_slot g_exc_slots[AOTX_W3_2_MAX_EXC_DEPTH];
static uint32_t g_exc_depth;
static struct aotx_veh_node g_veh_list[AOTX_W3_2_MAX_VEH_HANDLERS];
static uint32_t g_veh_count;
static uint64_t g_veh_next_handle = 1;

static uintptr_t g_alt_lo, g_alt_sz;
static struct sigaction g_old_segv, g_old_bus;
static stack_t g_old_altstack;
static int g_sig_installed;

static uint64_t tramp_sp_for_depth(const struct aotx_w3_2_runtime *rt,
                                   uint32_t depth) {
    if (depth >= AOTX_W3_2_MAX_EXC_DEPTH)
        depth = AOTX_W3_2_MAX_EXC_DEPTH - 1u;
    uintptr_t top = (uintptr_t)rt->tramp_stacks_base +
                    ((uintptr_t)(depth + 1u) * rt->tramp_slice_size);
    return (uint64_t)(top & ~15ULL);
}

static void sync_host_tramp_sp(void) {
    if (g_rt && g_rt->ctx) {
        g_rt->ctx->host_tramp_sp = tramp_sp_for_depth(g_rt, g_exc_depth);
    }
}

/* ---- Lookup helpers ---- */

static int cmp_l1_slot(const void *a, const void *b) {
    const struct aotx_w3_2_l1_slot *x = a, *y = b;
    return (x->va > y->va) - (x->va < y->va);
}

const void *aotx_w3_2_lookup_code(uint64_t va) {
    if (!g_rt || !g_rt->fn_by_va || g_rt->fn_count == 0)
        return NULL;
    struct aotx_w3_2_l1_slot key = {va, NULL};
    const struct aotx_w3_2_l1_slot *hit =
        bsearch(&key, g_rt->fn_by_va, g_rt->fn_count,
                sizeof(struct aotx_w3_2_l1_slot), cmp_l1_slot);
    return hit ? hit->pc : NULL;
}

static uint64_t thunk_id_to_va(uint32_t id) {
    return id ? (AOTX_W3_2_THUNK_VA_BASE + (uint64_t)id * AOTX_W3_2_THUNK_VA_STRIDE)
              : 0;
}

static uint32_t va_to_thunk_id(uint64_t va) {
    if (va < AOTX_W3_2_THUNK_VA_BASE + AOTX_W3_2_THUNK_VA_STRIDE)
        return 0;
    uint64_t d = va - AOTX_W3_2_THUNK_VA_BASE;
    if ((d % AOTX_W3_2_THUNK_VA_STRIDE) != 0)
        return 0;
    uint64_t id = d / AOTX_W3_2_THUNK_VA_STRIDE;
    return (id >= 1 && id <= 255) ? (uint32_t)id : 0;
}

uint64_t aotx_w3_2_find_pe_export(const uint8_t *pe_image, uint64_t image_base,
                                  uint64_t image_size, const char *name) {
    if (!pe_image || !name || image_size < 0x100)
        return 0;
    uint32_t nt = le32(pe_image + 60);
    if ((uint64_t)nt + 0x90 > image_size)
        return 0;
    uint32_t exp_rva = le32(pe_image + nt + 0x88);
    uint32_t exp_sz = le32(pe_image + nt + 0x8c);
    if (!exp_rva || exp_sz < 40 || (uint64_t)exp_rva + exp_sz > image_size)
        return 0;
    const uint8_t *exp = pe_image + exp_rva;
    uint32_t num_funcs = le32(exp + 20);
    uint32_t num_names = le32(exp + 24);
    uint32_t funcs_rva = le32(exp + 28);
    uint32_t names_rva = le32(exp + 32);
    uint32_t ords_rva = le32(exp + 36);
    if ((uint64_t)funcs_rva + (uint64_t)num_funcs * 4ULL > image_size ||
        (uint64_t)names_rva + (uint64_t)num_names * 4ULL > image_size ||
        (uint64_t)ords_rva + (uint64_t)num_names * 2ULL > image_size)
        return 0;
    for (uint32_t i = 0; i < num_names; i++) {
        uint32_t nrva = le32(pe_image + names_rva + 4ULL * i);
        if (nrva >= image_size)
            continue;
        const char *ename = (const char *)(pe_image + nrva);
        size_t max_len = (size_t)(image_size - nrva);
        size_t nlen = strlen(name);
        if (nlen < max_len && memcmp(ename, name, nlen + 1) == 0) {
            uint16_t idx = le16(pe_image + ords_rva + 2ULL * i);
            if (idx < num_funcs) {
                uint32_t frva = le32(pe_image + funcs_rva + 4ULL * idx);
                return image_base + frva;
            }
        }
    }
    return 0;
}

const void *aotx_w3_2_l1_lookup(struct aotx_thread_context *ctx, uint64_t va) {
    (void)ctx;
    if (!g_rt)
        return NULL;
    if (g_rt->rev_stack && g_rt->rev_stack->depth > 0) {
        uint32_t top = g_rt->rev_stack->depth - 1u;
        if (va == g_rt->rev_stack->frames[top].sentinel_ret_va) {
            return (const void *)aotx_w3_2_rev_sentinel_return;
        }
    }
    if (va_to_thunk_id(va) != 0) {
        g_rt->l1_table[va & 1023u] =
            (struct aotx_w3_2_l1_slot){va, (const void *)aotx_w3_2_call_thunk};
        return (const void *)aotx_w3_2_call_thunk;
    }
    const void *pc = aotx_w3_2_lookup_code(va);
    if (pc) {
        g_rt->l1_table[va & 1023u] = (struct aotx_w3_2_l1_slot){va, pc};
    }
    return pc;
}

/* ---- unwind_pool decoder (ARM64 native frame bytes per AOT function) ---- */

static int read_uleb_slice(const uint8_t **p, size_t *rem, uint64_t *out) {
    uint64_t v = 0;
    for (unsigned shift = 0; shift < 70; shift += 7) {
        if (*rem == 0)
            return -1;
        uint8_t b = *(*p)++;
        (*rem)--;
        if (shift == 63 && b > 1)
            return -1;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            if (shift != 0 && b == 0)
                return -1;
            *out = v;
            return 0;
        }
    }
    return -1;
}

static uint32_t lookup_aot_unwind_frame_bytes(const struct aotx_aot_view *view,
                                              uint64_t guest_va) {
    if (!view || guest_va < view->guest_image_base)
        return 16u;
    uint64_t rva = guest_va - view->guest_image_base;
    uint32_t unwind_id = 0;
    int found = 0;
    for (uint32_t i = 0; i < view->fn_dir_count; i++) {
        const uint8_t *row = view->fn_dir + (size_t)i * 32u;
        uint32_t start = le32(row + 0x08);
        uint32_t gsz = le32(row + 0x0c);
        if (rva >= start && rva < (uint64_t)start + gsz) {
            unwind_id = le32(row + 0x18);
            found = 1;
            break;
        }
    }
    if (!found)
        return 16u;
    const uint8_t *p = view->unwind_pool;
    size_t rem = (size_t)view->unwind_pool_size;
    for (uint32_t id = 0; id <= unwind_id; id++) {
        uint64_t pw = 0, fb = 0, mask = 0;
        if (read_uleb_slice(&p, &rem, &pw) != 0 ||
            read_uleb_slice(&p, &rem, &fb) != 0 ||
            read_uleb_slice(&p, &rem, &mask) != 0)
            return 16u;
        if (id == unwind_id && fb >= 16u && (fb & 15u) == 0)
            return (uint32_t)fb;
    }
    return 16u;
}

/* ---- PE32+ .pdata / .xdata parsing & virtual unwinder ---- */

static int pe_exception_dir(const uint8_t *image, uint64_t image_size,
                            uint32_t *rva_out, uint32_t *size_out) {
    if (!image || image_size < 0x100)
        return -1;
    uint32_t nt = le32(image + 60);
    if ((uint64_t)nt + 0xA8 > image_size)
        return -1;
    /* DataDirectory[3] (EXCEPTION) is at OptionalHeader + 0x88 = nt + 0x18 + 0x88 = nt + 0xA0. */
    uint32_t rva = le32(image + nt + 0xA0);
    uint32_t sz = le32(image + nt + 0xA4);
    if (sz == 0) {
        *rva_out = 0;
        *size_out = 0;
        return 0;
    }
    if ((sz % 12u) != 0 || (uint64_t)rva + sz > image_size)
        return -1;
    *rva_out = rva;
    *size_out = sz;
    return 0;
}

static const struct aotx_runtime_function *
lookup_runtime_function(const uint8_t *image, uint64_t image_base,
                        uint64_t image_size, uint64_t control_pc) {
    if (!image || control_pc < image_base || control_pc >= image_base + image_size)
        return NULL;
    uint32_t dir_rva = 0, dir_sz = 0;
    if (pe_exception_dir(image, image_size, &dir_rva, &dir_sz) != 0 || dir_sz == 0)
        return NULL;
    uint32_t rel_pc = (uint32_t)(control_pc - image_base);
    uint32_t count = dir_sz / 12u;
    const uint8_t *base = image + dir_rva;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *row = base + (size_t)i * 12u;
        uint32_t b = le32(row + 0);
        uint32_t e = le32(row + 4);
        if (b < e && e <= image_size && rel_pc >= b && rel_pc < e) {
            return (const struct aotx_runtime_function *)row;
        }
    }
    return NULL;
}

int aotx_w3_2_validate_unwind_chain(const uint8_t *image, uint64_t image_size,
                                    uint32_t unwind_rva,
                                    uint32_t *chain_depth_out) {
    uint32_t visited[AOTX_MAX_UNWIND_CHAIN_DEPTH];
    uint32_t depth = 0;
    uint32_t cur = unwind_rva;
    for (;;) {
        for (uint32_t i = 0; i < depth; i++) {
            if (visited[i] == cur)
                return AOTX_UNWIND_ERR_LOOP;
        }
        if (depth >= AOTX_MAX_UNWIND_CHAIN_DEPTH)
            return AOTX_UNWIND_ERR_TOO_DEEP;
        visited[depth++] = cur;
        if ((uint64_t)cur + 4ULL > image_size)
            return AOTX_UNWIND_ERR_INVALID;
        const uint8_t *u = image + cur;
        uint8_t ver = u[0] & 7u;
        uint8_t flags = u[0] >> 3;
        uint8_t count = u[2];
        if ((ver != 1u && ver != 2u) || flags > AOTX_UNW_FLAG_CHAININFO)
            return AOTX_UNWIND_ERR_INVALID;
        uint32_t slots = ((uint32_t)count + 1u) & ~1u;
        uint64_t after = 4ULL + (uint64_t)slots * 2ULL;
        if ((uint64_t)cur + after > image_size)
            return AOTX_UNWIND_ERR_INVALID;
        if ((flags & (AOTX_UNW_FLAG_EHANDLER | AOTX_UNW_FLAG_UHANDLER)) != 0) {
            if ((uint64_t)cur + after + 4ULL > image_size)
                return AOTX_UNWIND_ERR_INVALID;
        }
        if (flags == AOTX_UNW_FLAG_CHAININFO) {
            if ((uint64_t)cur + after + 12ULL > image_size)
                return AOTX_UNWIND_ERR_INVALID;
            cur = le32(u + after + 8);
            continue;
        }
        if (chain_depth_out)
            *chain_depth_out = depth;
        return AOTX_UNWIND_OK;
    }
}

static int read_guest_u64(uint64_t addr, uint64_t stack_lo, uint64_t stack_hi,
                          uint64_t *out) {
    if (addr < stack_lo || addr > stack_hi || stack_hi - addr < 8ULL)
        return -1;
    memcpy(out, (const void *)(uintptr_t)addr, 8);
    return 0;
}

static int read_guest_xmm(uint64_t addr, uint64_t stack_lo, uint64_t stack_hi,
                          uint8_t out[16]) {
    if (addr < stack_lo || addr > stack_hi || stack_hi - addr < 16ULL)
        return -1;
    memcpy(out, (const void *)(uintptr_t)addr, 16);
    return 0;
}

static uint64_t *win64_gpr_ptr(struct aotx_win64_context *c, uint8_t reg) {
    return (&c->Rax) + (reg & 15u);
}

int aotx_w3_2_virtual_unwind(const uint8_t *image, uint64_t image_base,
                             uint64_t image_size, uint64_t stack_lo,
                             uint64_t stack_hi,
                             struct aotx_win64_context *ctx,
                             uint64_t *establisher_out,
                             uint64_t *handler_va_out,
                             uint64_t *handler_data_out,
                             uint32_t *handler_flags_out,
                             const struct aotx_runtime_function **rf_out,
                             int *is_mach_frame_out) {
    if (handler_va_out)
        *handler_va_out = 0;
    if (handler_data_out)
        *handler_data_out = 0;
    if (handler_flags_out)
        *handler_flags_out = 0;
    if (rf_out)
        *rf_out = NULL;
    if (is_mach_frame_out)
        *is_mach_frame_out = 0;

    const struct aotx_runtime_function *rf =
        lookup_runtime_function(image, image_base, image_size, ctx->Rip);
    if (!rf) {
        /* Leaf function: EstablisherFrame = RSP, pop return address. */
        if (establisher_out)
            *establisher_out = ctx->Rsp;
        uint64_t ret_va = 0;
        if (read_guest_u64(ctx->Rsp, stack_lo, stack_hi, &ret_va) != 0)
            return AOTX_UNWIND_ERR_STACK;
        ctx->Rip = ret_va;
        ctx->Rsp += 8ULL;
        return AOTX_UNWIND_OK;
    }
    if (rf_out)
        *rf_out = rf;

    int vrc = aotx_w3_2_validate_unwind_chain(image, image_size, rf->UnwindData,
                                              NULL);
    if (vrc != AOTX_UNWIND_OK)
        return vrc;

    uint32_t cur_rva = rf->UnwindData;
    uint32_t prolog_off = (uint32_t)((ctx->Rip - image_base) - rf->BeginAddress);
    int found_handler = 0;
    int has_establisher = 0;
    int mach_frame = 0;
    uint64_t establisher = ctx->Rsp;

    for (uint32_t depth = 0; depth < AOTX_MAX_UNWIND_CHAIN_DEPTH; depth++) {
        const uint8_t *u = image + cur_rva;
        uint8_t flags = u[0] >> 3;
        uint8_t count = u[2];
        uint8_t frame_reg = u[3] & 0x0fu;
        uint8_t frame_off = u[3] >> 4;
        uint32_t slots = ((uint32_t)count + 1u) & ~1u;
        uint64_t after = 4ULL + (uint64_t)slots * 2ULL;

        if (!has_establisher) {
            if (frame_reg != 0) {
                establisher = *win64_gpr_ptr(ctx, frame_reg) -
                              16ULL * (uint64_t)frame_off;
                has_establisher = 1;
            } else if (flags != AOTX_UNW_FLAG_CHAININFO) {
                establisher = ctx->Rsp;
                has_establisher = 1;
            }
        }
        /* W3-2-F3: follow UNW_FLAG_CHAININFO to extract handler from chained primary UNWIND_INFO. */
        if (!found_handler &&
            (flags & (AOTX_UNW_FLAG_EHANDLER | AOTX_UNW_FLAG_UHANDLER)) != 0) {
            uint32_t hrva = le32(u + after);
            if (handler_va_out)
                *handler_va_out = hrva ? (image_base + hrva) : 0;
            if (handler_data_out)
                *handler_data_out = image_base + cur_rva + after + 4ULL;
            if (handler_flags_out)
                *handler_flags_out = flags;
            found_handler = 1;
        }

        uint32_t i = 0;
        while (i < count) {
            const uint8_t *code = u + 4 + (size_t)i * 2u;
            uint8_t code_off = code[0];
            uint8_t op = code[1] & 0x0fu;
            uint8_t info = code[1] >> 4;
            uint32_t step = 1u;
            if (op == 1u) {
                step = (info == 0u) ? 2u : 3u;
            } else if (op == 4u || op == 7u || op == 8u) {
                step = 2u;
            } else if (op == 5u || op == 9u) {
                step = 3u;
            }
            if (i + step > count)
                return AOTX_UNWIND_ERR_INVALID;

            if (code_off <= prolog_off) {
                switch (op) {
                case 0u: { /* UWOP_PUSH_NONVOL */
                    uint64_t val = 0;
                    if (read_guest_u64(ctx->Rsp, stack_lo, stack_hi, &val) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    *win64_gpr_ptr(ctx, info) = val;
                    ctx->Rsp += 8ULL;
                    break;
                }
                case 1u: { /* UWOP_ALLOC_LARGE */
                    uint64_t sz = 0;
                    if (info == 0u) {
                        sz = (uint64_t)le16(code + 2) * 8ULL;
                    } else {
                        sz = (uint64_t)le32(code + 2);
                    }
                    ctx->Rsp += sz;
                    break;
                }
                case 2u: /* UWOP_ALLOC_SMALL */
                    ctx->Rsp += ((uint64_t)info + 1ULL) * 8ULL;
                    break;
                case 3u: /* UWOP_SET_FPREG */
                    if (frame_reg != 0) {
                        ctx->Rsp = *win64_gpr_ptr(ctx, frame_reg) -
                                   16ULL * (uint64_t)frame_off;
                    }
                    break;
                case 4u: { /* UWOP_SAVE_NONVOL */
                    uint64_t off = (uint64_t)le16(code + 2) * 8ULL;
                    uint64_t val = 0;
                    if (read_guest_u64(ctx->Rsp + off, stack_lo, stack_hi, &val) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    *win64_gpr_ptr(ctx, info) = val;
                    break;
                }
                case 5u: { /* UWOP_SAVE_NONVOL_FAR */
                    uint64_t off = (uint64_t)le32(code + 2);
                    uint64_t val = 0;
                    if (read_guest_u64(ctx->Rsp + off, stack_lo, stack_hi, &val) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    *win64_gpr_ptr(ctx, info) = val;
                    break;
                }
                case 6u: /* UWOP_EPILOG (v2) */
                case 7u: /* UWOP_SPARE_CODE */
                    break;
                case 8u: { /* UWOP_SAVE_XMM128 */
                    uint64_t off = (uint64_t)le16(code + 2) * 16ULL;
                    if (read_guest_xmm(ctx->Rsp + off, stack_lo, stack_hi,
                                       ctx->Xmm[info & 15u]) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    break;
                }
                case 9u: { /* UWOP_SAVE_XMM128_FAR */
                    uint64_t off = (uint64_t)le32(code + 2);
                    if (read_guest_xmm(ctx->Rsp + off, stack_lo, stack_hi,
                                       ctx->Xmm[info & 15u]) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    break;
                }
                case 10u: { /* UWOP_PUSH_MACHFRAME */
                    uint64_t base_sp = ctx->Rsp + (info ? 8ULL : 0ULL);
                    uint64_t rip = 0, rsp = 0;
                    if (read_guest_u64(base_sp, stack_lo, stack_hi, &rip) != 0 ||
                        read_guest_u64(base_sp + 24ULL, stack_lo, stack_hi, &rsp) != 0)
                        return AOTX_UNWIND_ERR_STACK;
                    ctx->Rip = rip;
                    ctx->Rsp = rsp;
                    mach_frame = 1;
                    break;
                }
                default:
                    return AOTX_UNWIND_ERR_INVALID;
                }
            }
            i += step;
        }

        if (flags == AOTX_UNW_FLAG_CHAININFO) {
            cur_rva = le32(u + after + 8);
            prolog_off = 0xffffffffU;
            continue;
        }
        break;
    }

    if (establisher_out)
        *establisher_out = establisher;
    if (is_mach_frame_out)
        *is_mach_frame_out = mach_frame;

    if (!mach_frame) {
        uint64_t ret_va = 0;
        if (read_guest_u64(ctx->Rsp, stack_lo, stack_hi, &ret_va) != 0)
            return AOTX_UNWIND_ERR_STACK;
        ctx->Rip = ret_va;
        ctx->Rsp += 8ULL;
    }
    return AOTX_UNWIND_OK;
}

/* ---- Snapshot <-> Windows x64 CONTEXT conversion ---- */

static void snapshot_to_win64(const struct aotx_fault_snapshot *snap,
                              struct aotx_win64_context *wc,
                              struct aotx_exception_record *er) {
    memset(wc, 0, sizeof(*wc));
    wc->ContextFlags = AOTX_CONTEXT_FULL;
    wc->MxCsr = snap->mxcsr;
    memcpy(wc->FltHeader + 0x18, &snap->mxcsr, 4);
    wc->EFlags = snap->context_eflags;
    for (uint8_t i = 0; i < 16; i++) {
        *win64_gpr_ptr(wc, i) = snap->gpr[i];
        memcpy(wc->Xmm[i], snap->xmm[i], 16);
    }
    wc->Rip = snap->guest_rip;

    memset(er, 0, sizeof(*er));
    er->ExceptionCode = snap->ntstatus;
    er->ExceptionFlags = 0;
    er->ExceptionAddress = snap->guest_rip;
    er->NumberParameters = snap->num_params <= 15 ? snap->num_params : 15;
    for (uint32_t i = 0; i < er->NumberParameters && i < 2; i++) {
        er->ExceptionInformation[i] = snap->exception_info[i];
    }
}

static uint64_t eflags_to_pstate_nzcv(uint32_t eflags, uint32_t cf_style) {
    uint64_t n = (eflags >> 7) & 1ULL;
    uint64_t z = (eflags >> 6) & 1ULL;
    uint64_t cf = eflags & 1ULL;
    uint64_t c = (cf_style == AOTX_CF_SUB) ? (cf ^ 1ULL) : cf;
    uint64_t v = (eflags >> 11) & 1ULL;
    return (n << 31) | (z << 30) | (c << 29) | (v << 28);
}

static uint64_t sync_fpcr_from_mxcsr(uint64_t old_fpcr, uint32_t mxcsr) {
    uint32_t rm = aotx_w3_1_mxcsr_rc_to_fpcr_rmode(mxcsr);
    return (old_fpcr & ~(3ULL << 22)) | ((uint64_t)rm << 22);
}

/* ---- W3-0-N1 x86-64 memory operand decoder for stale-x24 protection ---- */

struct x64_mem_info {
    int valid;
    int seg_gs;
    int rip_rel;
    int has_base;
    uint8_t base_reg;
    int has_index;
    uint8_t index_reg;
    uint8_t scale;
    int32_t disp;
    uint8_t inst_len;
    int is_reg_store;
    int store_src_byte;
    int store_src_high8;
    uint8_t store_src_reg;
    int has_lhs_reg;
    uint8_t lhs_reg;
    uint8_t lhs_width;
    int require_align16;
    uint16_t addr_gpr_mask;
    uint16_t full_gpr_mask;
};

static int decode_x64_mem_bytes(const uint8_t *b, size_t max,
                                struct x64_mem_info *out) {
    memset(out, 0, sizeof(*out));
    if (!b || max == 0)
        return -1;
    if (max > 15u)
        max = 15u;
    size_t pos = 0;
    uint8_t rex = 0;
    int has_66 = 0, has_f2_f3 = 0;

    while (pos < max) {
        uint8_t p = b[pos];
        if (p == 0x65) {
            out->seg_gs = 1;
            pos++;
        } else if (p == 0x66) {
            has_66 = 1;
            pos++;
        } else if (p == 0xF2 || p == 0xF3) {
            has_f2_f3 = 1;
            pos++;
        } else if (p == 0xF0) {
            pos++;
        } else if ((p & 0xF0u) == 0x40u) {
            rex = p;
            pos++;
            break;
        } else {
            break;
        }
    }
    if (pos >= max)
        return -1;

    uint8_t op = b[pos++];
    uint8_t op2 = 0;
    int is_load_or_store = 0;
    int check_reg_zero = 0;
    int imm_bytes = 0;

    if (op == 0x0F) {
        if (pos >= max)
            return -1;
        op2 = b[pos++];
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF ||
            op2 == 0x10 || op2 == 0x11) {
            is_load_or_store = 1;
        } else if (op2 == 0x28 || op2 == 0x29) {
            is_load_or_store = 1;
            out->require_align16 = 1;
        } else if (op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5E) {
            is_load_or_store = 1;
            if (!has_f2_f3)
                out->require_align16 = 1;
        }
    } else if (op == 0x8B || op == 0x8A || op == 0x63 ||
               op == 0x85 || op == 0x01 || op == 0x29 || op == 0x39) {
        is_load_or_store = 1;
    } else if (op == 0x03 || op == 0x2B || op == 0x3B) {
        /* W3-2-F2: memory.rs loads reg (dst) into x21 (Lhs) before ldr x22,[x24]. */
        is_load_or_store = 1;
        out->has_lhs_reg = 1;
        out->lhs_width = (rex & 8u) ? 64u : (has_66 ? 16u : 32u);
    } else if (op == 0x89) {
        is_load_or_store = 1;
        out->is_reg_store = 1;
    } else if (op == 0x88) {
        is_load_or_store = 1;
        out->is_reg_store = 1;
        out->store_src_byte = 1;
    } else if (op == 0xC7) {
        /* W3-2-F6: 0x66 0xC7 (non-REX.W) has imm16 (2 bytes) and requires /0. */
        is_load_or_store = 1;
        check_reg_zero = 1;
        imm_bytes = (has_66 && !(rex & 8u)) ? 2 : 4;
    }
    if (!is_load_or_store || pos >= max)
        return -1;

    uint8_t modrm = b[pos++];
    uint8_t mod = modrm >> 6;
    uint8_t reg_low = (modrm >> 3) & 7u;
    uint8_t reg = reg_low | ((rex & 4u) ? 8u : 0u);
    uint8_t rm_low = modrm & 7u;
    uint8_t rm = rm_low | ((rex & 1u) ? 8u : 0u);
    if (mod == 3u)
        return -1; /* not memory */
    if (check_reg_zero && reg_low != 0u)
        return -1;

    if (out->store_src_byte && rex == 0u && reg_low >= 4u) {
        /* W3-2-F2: AH/CH/DH/BH map to bits [15:8] of RAX..RBX (0..3), NOT RSP..RDI. */
        out->store_src_high8 = 1;
        out->store_src_reg = reg_low - 4u;
    } else {
        out->store_src_reg = reg;
    }
    if (out->has_lhs_reg)
        out->lhs_reg = reg;

    int disp_bytes = 0;
    if (rm_low == 4u) {
        if (pos >= max)
            return -1;
        uint8_t sib = b[pos++];
        out->scale = sib >> 6;
        uint8_t idx = ((sib >> 3) & 7u) | ((rex & 2u) ? 8u : 0u);
        uint8_t base_low = sib & 7u;
        if (idx != 4u) {
            out->has_index = 1;
            out->index_reg = idx;
        }
        if (mod == 0u && base_low == 5u) {
            disp_bytes = 4;
        } else {
            out->has_base = 1;
            out->base_reg = base_low | ((rex & 1u) ? 8u : 0u);
        }
    } else if (mod == 0u && rm_low == 5u) {
        out->rip_rel = 1;
        disp_bytes = 4;
    } else {
        out->has_base = 1;
        out->base_reg = rm;
    }

    if (mod == 1u)
        disp_bytes = 1;
    else if (mod == 2u)
        disp_bytes = 4;

    if (pos + (size_t)disp_bytes + (size_t)imm_bytes > max)
        return -1;
    if (disp_bytes == 1) {
        out->disp = (int8_t)b[pos];
        pos += 1;
    } else if (disp_bytes == 4) {
        out->disp = (int32_t)le32(b + pos);
        pos += 4;
    }
    pos += (size_t)imm_bytes;
    out->inst_len = (uint8_t)pos;
    if (out->has_base)
        out->addr_gpr_mask |= (uint16_t)(1u << out->base_reg);
    if (out->has_index)
        out->addr_gpr_mask |= (uint16_t)(1u << out->index_reg);
    out->full_gpr_mask = out->addr_gpr_mask;
    if (out->is_reg_store)
        out->full_gpr_mask |= (uint16_t)(1u << out->store_src_reg);
    if (out->has_lhs_reg)
        out->full_gpr_mask |= (uint16_t)(1u << out->lhs_reg);
    out->valid = 1;
    return 0;
}

static int decode_x64_mem_operand(const uint8_t *pe, uint64_t image_base,
                                  uint64_t image_size, uint64_t rip,
                                  struct x64_mem_info *out) {
    memset(out, 0, sizeof(*out));
    if (!pe || rip < image_base || rip >= image_base + image_size)
        return -1;
    uint64_t off = rip - image_base;
    size_t max = (size_t)((image_size - off) < 15ULL ? (image_size - off) : 15ULL);
    return decode_x64_mem_bytes(pe + off, max, out);
}

int aotx_w3_2_decode_mem_for_test(const uint8_t *code, size_t len,
                                  uint8_t *inst_len_out, int *align16_out) {
    struct x64_mem_info mi;
    int rc = decode_x64_mem_bytes(code, len, &mi);
    if (rc == 0) {
        if (inst_len_out)
            *inst_len_out = mi.inst_len;
        if (align16_out)
            *align16_out = mi.require_align16;
    }
    return rc;
}

/* ---- Native stack ENTER frame unwinder (syncs native sp with guest RSP) ---- */

static int unwind_native_frames_to_ret_va(const struct aotx_aot_view *view,
                                          uint64_t start_native_sp,
                                          uint64_t ceiling_x29,
                                          uint64_t expected_ret_va,
                                          uint32_t min_frames,
                                          uint64_t *caller_sp_out,
                                          uint64_t *saved_x23_out,
                                          uint64_t *saved_lr_out,
                                          uint32_t *unwound_count_out) {
    /* W3-2-F1: reject expected_ret_va==0 and strictly bound walk below ceiling_x29
     * so we never read into enter_aot/enter_rev_cb save frames or native C frames. */
    if (expected_ret_va == 0 || ceiling_x29 == 0 ||
        start_native_sp >= ceiling_x29 ||
        (start_native_sp & 15u) != 0 || (ceiling_x29 & 15u) != 0)
        return -1;

    uint64_t sp = start_native_sp;
    uint32_t step_bytes = lookup_aot_unwind_frame_bytes(view, expected_ret_va);
    if (step_bytes < 16u || (step_bytes & 15u) != 0)
        step_bytes = 16u;

    for (uint32_t n = 0; n < 64u && sp + step_bytes <= ceiling_x29; n++) {
        uint64_t pair[2];
        memcpy(pair, (const void *)(uintptr_t)sp, 16);
        if (n >= min_frames && pair[0] == expected_ret_va) {
            *saved_x23_out = pair[0];
            *saved_lr_out = pair[1];
            *caller_sp_out = sp + step_bytes;
            if (unwound_count_out)
                *unwound_count_out = n;
            return 0;
        }
        sp += step_bytes;
    }
    return -1;
}

/* ---- Continue Execution / Transfer helpers (W3-0-F1 + W3-0-N1) ---- */

static void apply_win64_to_thread_ctx(struct aotx_thread_context *ctx,
                                      const struct aotx_win64_context *wc) {
    for (uint8_t i = 0; i < 16; i++) {
        ctx->spill_gpr[i] = *win64_gpr_ptr((struct aotx_win64_context *)wc, i);
        memcpy(ctx->spill_xmm[i], wc->Xmm[i], 16);
    }
    ctx->mxcsr = wc->MxCsr;
    ctx->df_flag = (wc->EFlags >> 10) & 1u;
    ctx->eflags_mat = aotx_w3_1_finalize_eflags(wc->EFlags, ctx->df_flag, 0);
    ctx->cf_style = AOTX_CF_DIRTY;
}

static void finish_continue_execution(struct aotx_exc_slot *slot,
                                      uint32_t depth) {
    struct aotx_w3_2_runtime *rt = g_rt;
    struct aotx_win64_context *wc = &slot->win_ctx;

    /* W3-2-F7: reject EXCEPTION_CONTINUE_EXECUTION on noncontinuable exceptions. */
    if ((slot->exc_rec.ExceptionFlags & AOTX_EXCEPTION_NONCONTINUABLE) != 0) {
        rt->stats.unhandled = 1;
        rt->stats.unhandled_code = AOTX_STATUS_NONCONTINUABLE_EXCEPTION;
        rt->stats.unhandled_rip = slot->snap.guest_rip;
        rt->rev_stack->depth = slot->rev_depth_at_fault;
        g_exc_depth = depth;
        sync_host_tramp_sp();
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
    }

    apply_win64_to_thread_ctx(rt->ctx, wc);

    /* Case A: RaiseException continuable return back to caller via normal thunk return. */
    if (slot->from_raise_exception && wc->Rip == slot->snap.guest_rip &&
        slot->raise_thunk_frame != NULL) {
        struct aotx_w3_2_thunk_frame *tf = slot->raise_thunk_frame;
        for (uint8_t i = 0; i < 16; i++) {
            if (i != 4)
                tf->gpr[i] = *win64_gpr_ptr(wc, i);
            memcpy(tf->xmm[i], wc->Xmm[i], 16);
        }
        tf->eflags_x19 = rt->ctx->eflags_mat;
        tf->fpcr = sync_fpcr_from_mxcsr(tf->fpcr, wc->MxCsr);
        rt->stats.direct_resume_count++;
        g_exc_depth = depth;
        sync_host_tramp_sp();
        return; /* returns to RaiseException thunk -> clean return to guest */
    }

    /* Case B: CONTEXT.Rip == fault_guest_rip (W3-0-F1 + W3-0-N1 + W3-2-F2/F5/F6). */
    if (wc->Rip == slot->snap.guest_rip && !slot->snap.soft_trap) {
        uint16_t changed_mask = 0;
        for (uint8_t i = 0; i < 16; i++) {
            uint64_t nv = *win64_gpr_ptr(wc, i);
            if (nv != slot->orig_gpr[i])
                changed_mask |= (uint16_t)(1u << i);
            slot->snap.gpr[i] = nv;
            memcpy(slot->snap.xmm[i], wc->Xmm[i], 16);
        }

        /* W3-0-N1 + W3-2-F2/F6: protect x24, x21, x23, and aligned SSE on GPR edits. */
        if (changed_mask != 0) {
            if (slot->snap.safepoint_kind == 2u) {
                /* TrapKind::Rmw holds precomputed ResultReg (x23): route to Stage 1! */
                rt->stats.w3_0_n1_blocked_fallback++;
                rt->stats.stage1_target_rip = slot->snap.guest_rip;
                rt->rev_stack->depth = slot->rev_depth_at_fault;
                g_exc_depth = depth;
                sync_host_tramp_sp();
                aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
            }
            struct x64_mem_info mi;
            if (decode_x64_mem_operand(rt->pe_image, rt->image_base,
                                       rt->image_size, slot->snap.guest_rip,
                                       &mi) != 0) {
                /* Cannot safely verify/recompute x24: refuse stale x24! */
                rt->stats.w3_0_n1_blocked_fallback++;
                rt->stats.stage1_target_rip = slot->snap.guest_rip;
                rt->rev_stack->depth = slot->rev_depth_at_fault;
                g_exc_depth = depth;
                sync_host_tramp_sp();
                aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
            }
            if ((changed_mask & mi.full_gpr_mask) != 0) {
                if ((changed_mask & mi.addr_gpr_mask) != 0) {
                    uint64_t ea = (uint64_t)(int64_t)mi.disp;
                    if (mi.has_base)
                        ea += slot->snap.gpr[mi.base_reg];
                    if (mi.has_index)
                        ea += slot->snap.gpr[mi.index_reg] << mi.scale;
                    if (mi.rip_rel)
                        ea += slot->snap.guest_rip + mi.inst_len;
                    if (mi.seg_gs) {
                        if (rt->ctx->gs_base == 0) {
                            rt->stats.w3_0_n1_blocked_fallback++;
                            rt->rev_stack->depth = slot->rev_depth_at_fault;
                            g_exc_depth = depth;
                            sync_host_tramp_sp();
                            aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
                        }
                        ea += rt->ctx->gs_base;
                    }
                    if (mi.require_align16 && (ea & 15ULL) != 0) {
                        /* W3-2-F6: refuse aligned SSE resume on unaligned remapped EA! */
                        rt->stats.w3_0_n1_blocked_fallback++;
                        rt->stats.unhandled_code = AOTX_STATUS_DATATYPE_MISALIGNMENT;
                        rt->stats.stage1_target_rip = slot->snap.guest_rip;
                        rt->rev_stack->depth = slot->rev_depth_at_fault;
                        g_exc_depth = depth;
                        sync_host_tramp_sp();
                        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
                    }
                    slot->snap.resume.saved_x24 = ea;
                    rt->stats.w3_0_n1_x24_recomputed++;
                }
                if (mi.is_reg_store &&
                    (changed_mask & (uint16_t)(1u << mi.store_src_reg)) != 0) {
                    uint64_t sv = slot->snap.gpr[mi.store_src_reg];
                    if (mi.store_src_high8)
                        sv = (sv >> 8) & 0xffULL;
                    else if (mi.store_src_byte)
                        sv &= 0xffULL;
                    slot->snap.resume.saved_x21 = sv;
                }
                if (mi.has_lhs_reg &&
                    (changed_mask & (uint16_t)(1u << mi.lhs_reg)) != 0) {
                    uint64_t lv = slot->snap.gpr[mi.lhs_reg];
                    if (mi.lhs_width == 32u)
                        lv = (uint32_t)lv;
                    else if (mi.lhs_width == 16u)
                        lv &= 0xffffULL;
                    slot->snap.resume.saved_x21 = lv;
                }
            }
        }

        /* W3-0-F2: sync FPCR.RMode from MXCSR + EFLAGS/NZCV into resume frame. */
        slot->snap.resume.saved_fpcr =
            sync_fpcr_from_mxcsr(slot->snap.resume.saved_fpcr, wc->MxCsr);
        slot->snap.resume.saved_x19 = rt->ctx->eflags_mat;
        if (slot->snap.flags_tag == AOTX_FLAG_TAG_NZCV_ONLY ||
            slot->snap.flags_tag == AOTX_FLAG_TAG_NZCV_WITH_MASK) {
            slot->snap.resume.saved_pstate =
                eflags_to_pstate_nzcv(wc->EFlags, slot->snap.cf_style);
        }

        rt->stats.direct_resume_count++;
        rt->rev_stack->depth = slot->rev_depth_at_fault;
        g_exc_depth = depth;
        sync_host_tramp_sp();
        aotx_w3_2_resume_fault_pc(&slot->snap, slot->saved_x16);
    }

    /* Case C: CONTEXT.Rip != fault_guest_rip (redirect to another target). */
    const void *target_pc = aotx_w3_2_lookup_code(wc->Rip);
    if (!target_pc) {
        /* Mid-function target not in fn_dir -> controlled Stage 1 fallback marker. */
        rt->stats.stage1_midfunc_fallback++;
        rt->stats.stage1_target_rip = wc->Rip;
        rt->rev_stack->depth = slot->rev_depth_at_fault;
        g_exc_depth = depth;
        sync_host_tramp_sp();
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
    }

    uint64_t expected_ret_va = 0;
    uint64_t caller_sp = 0, saved_x23 = 0, saved_lr = 0;
    uint32_t unwound = 0;
    if (read_guest_u64(wc->Rsp, rt->guest_stack_lo, rt->guest_stack_hi,
                       &expected_ret_va) != 0 ||
        unwind_native_frames_to_ret_va(rt->view,
                                       slot->snap.resume.fault_native_sp,
                                       slot->snap.resume.saved_x29,
                                       expected_ret_va, 0, &caller_sp,
                                       &saved_x23, &saved_lr, &unwound) != 0) {
        rt->stats.ceiling_rejects++;
        if (slot->rev_depth_at_fault > 0 && rt->rev_stack) {
            uint32_t top = slot->rev_depth_at_fault - 1u;
            uint64_t native_ret_sp = rt->rev_stack->frames[top].native_return_sp;
            rt->ctx->spill_gpr[4] = rt->rev_stack->frames[top].saved_guest_rsp;
            rt->rev_stack->depth = top;
            rt->stats.rev_boundary_stops++;
            g_exc_depth = depth;
            sync_host_tramp_sp();
            aotx_w3_2_rev_abort_return(native_ret_sp);
        }
        g_exc_depth = depth;
        sync_host_tramp_sp();
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
    }

    struct aotx_w3_2_transfer *tr = &slot->transfer;
    memset(tr, 0, sizeof(*tr));
    tr->target_arm64_pc = (uint64_t)(uintptr_t)target_pc;
    tr->target_native_sp = caller_sp;
    tr->target_x23 = saved_x23;
    tr->target_lr = saved_lr;
    tr->ctx_ptr = (uint64_t)(uintptr_t)rt->ctx;
    tr->l1_ptr = rt->ctx->l1_icache_ptr;
    tr->arena_base = rt->ctx->arena_base;
    tr->eflags_x19 = rt->ctx->eflags_mat;
    tr->fpcr_val = sync_fpcr_from_mxcsr(slot->snap.resume.saved_fpcr, wc->MxCsr);
    tr->fpsr_val = slot->snap.resume.saved_fpsr;
    tr->pstate_nzcv = eflags_to_pstate_nzcv(wc->EFlags, AOTX_CF_ADD);
    tr->target_x29 = slot->snap.resume.saved_x29;
    for (uint8_t i = 0; i < 16; i++) {
        tr->gpr[i] = *win64_gpr_ptr(wc, i);
        memcpy(tr->xmm[i], wc->Xmm[i], 16);
    }

    rt->stats.rip_redirect_count++;
    rt->stats.native_frames_unwound += unwound;
    rt->rev_stack->depth = slot->rev_depth_at_fault;
    g_exc_depth = depth;
    sync_host_tramp_sp();
    aotx_w3_2_transfer_to_entry(tr);
}

/* ---- Reverse thunk callback invocation ---- */

int aotx_w3_2_invoke_guest_cb(uint64_t cb_guest_va, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              uint64_t *ret_out) {
    if (!g_rt || !g_rt->rev_stack)
        return -1;
    struct aotx_w3_2_rev_stack *rs = g_rt->rev_stack;
    if (rs->depth >= rs->max_depth)
        return -1;
    const void *cb_pc = aotx_w3_2_lookup_code(cb_guest_va);
    if (!cb_pc)
        return -1;

    uint32_t d = rs->depth;
    uint64_t sentinel = AOTX_W3_2_REV_SENTINEL_BASE + (uint64_t)d * 16ULL;

    /* Carve an isolated 16B-aligned 8 KiB guest callback stack slice per depth
     * below the 16 KiB main guest stack region (zero overlap across depths 0..15). */
    uint64_t slice_top =
        g_rt->guest_stack_hi - 16384ULL - (uint64_t)d * 8192ULL;
    /* Win64 callee entry invariant: (cb_rsp % 16) == 8, [cb_rsp] = sentinel_ret_va,
     * [cb_rsp + 8..39] = 32B shadow space, [cb_rsp + 0x28] = 5th arg. */
    uint64_t cb_rsp = ((slice_top - 64ULL) & ~15ULL) - 8ULL;
    if (cb_rsp < g_rt->guest_stack_lo + 256ULL)
        return -1;

    *(uint64_t *)(uintptr_t)cb_rsp = sentinel;
    *(uint64_t *)(uintptr_t)(cb_rsp + 0x28ULL) = a5;

    rs->frames[d].sentinel_ret_va = sentinel;
    rs->frames[d].saved_guest_rsp = g_rt->ctx->spill_gpr[4];
    rs->frames[d].callback_guest_va = cb_guest_va;
    rs->frames[d].native_return_sp = 0;
    rs->depth = d + 1u;
    if (rs->depth > rs->peak_depth)
        rs->peak_depth = rs->depth;
    rs->total_calls++;

    struct aotx_w3_2_rev_args io;
    memset(&io, 0, sizeof(io));
    io.gpr_args[0] = a1;
    io.gpr_args[1] = a2;
    io.gpr_args[2] = a3;
    io.gpr_args[3] = a4;
    io.arg5 = a5;

    int rc = aotx_w3_2_enter_rev_cb(g_rt->ctx, cb_pc, cb_rsp, sentinel, &io,
                                    &rs->frames[d].native_return_sp);
    if (rc == AOTX_W3_2_REV_NORMAL) {
        if (rs->depth > d)
            rs->depth = d;
        if (ret_out)
            *ret_out = io.ret_rax;
    } else {
        /* Clean boundary unwind stop: rev_stack.depth already decremented to d. */
        if (rs->depth > d)
            rs->depth = d;
        if (ret_out)
            *ret_out = AOTX_STATUS_UNWIND_CONSOLIDATE;
    }
    return rc;
}

/* ---- VEH registration API ---- */

uint64_t aotx_w3_2_add_veh(uint32_t first, uint64_t handler_va) {
    if (!handler_va || g_veh_count >= AOTX_W3_2_MAX_VEH_HANDLERS)
        return 0;
    uint64_t h = g_veh_next_handle++;
    if (first && g_veh_count > 0) {
        memmove(&g_veh_list[1], &g_veh_list[0],
                g_veh_count * sizeof(struct aotx_veh_node));
        g_veh_list[0].handle = h;
        g_veh_list[0].handler_va = handler_va;
    } else {
        g_veh_list[g_veh_count].handle = h;
        g_veh_list[g_veh_count].handler_va = handler_va;
    }
    g_veh_count++;
    return h;
}

uint32_t aotx_w3_2_remove_veh(uint64_t handle) {
    for (uint32_t i = 0; i < g_veh_count; i++) {
        if (g_veh_list[i].handle == handle) {
            if (i + 1u < g_veh_count) {
                memmove(&g_veh_list[i], &g_veh_list[i + 1u],
                        (g_veh_count - i - 1u) * sizeof(struct aotx_veh_node));
            }
            g_veh_count--;
            return 1u;
        }
    }
    return 0u;
}

void aotx_w3_2_clear_veh(void) {
    g_veh_count = 0;
    g_veh_next_handle = 1;
}

/* ---- Phase 2 Unwind (RtlUnwindEx) & Reverse-Thunk Boundary Stop ---- */

static int is_rev_sentinel(const struct aotx_w3_2_rev_stack *rs,
                           uint32_t max_depth, uint64_t rip,
                           uint32_t *frame_idx_out) {
    if (!rs || max_depth == 0)
        return 0;
    uint32_t top = max_depth - 1u;
    if (rip == rs->frames[top].sentinel_ret_va) {
        if (frame_idx_out)
            *frame_idx_out = top;
        return 1;
    }
    return 0;
}

/* Run termination handlers (UNW_FLAG_UHANDLER / __finally) up to target_frame
 * (or until sentinel_ret_va if stop_at_sentinel != 0). */
static void execute_rtl_unwind_ex(struct aotx_exc_slot *slot, uint32_t depth,
                                  uint64_t target_frame, uint64_t target_ip,
                                  const struct aotx_exception_record *exc_in,
                                  uint64_t return_value, int stop_at_sentinel) {
    struct aotx_w3_2_runtime *rt = g_rt;
    struct aotx_win64_context cur_ctx = slot->win_ctx;
    struct aotx_exception_record unw_rec = exc_in ? *exc_in : slot->exc_rec;
    unw_rec.ExceptionFlags |= AOTX_EXCEPTION_UNWINDING;

    uint32_t unwound_frames = 0;
    uint32_t hit_rev_idx = 0;
    int hit_rev_boundary = 0;
    int is_return_pc = slot->from_raise_exception ? 1 : 0;
    uint32_t collided_count = 0;

    for (uint32_t step = 0; step < 64u; step++) {
        if (is_rev_sentinel(rt->rev_stack, slot->rev_depth_at_fault,
                            cur_ctx.Rip, &hit_rev_idx)) {
            hit_rev_boundary = 1;
            break;
        }
        if (cur_ctx.Rip == 0 || cur_ctx.Rip == AOTX_W3_2_ROOT_RET_VA)
            break;

        struct aotx_win64_context next_ctx = cur_ctx;
        uint64_t lookup_pc = (is_return_pc && cur_ctx.Rip > rt->image_base)
                                 ? (cur_ctx.Rip - 1ULL)
                                 : cur_ctx.Rip;
        next_ctx.Rip = lookup_pc;
        uint64_t est = 0, handler_va = 0, handler_data = 0;
        uint32_t hflags = 0;
        const struct aotx_runtime_function *rf = NULL;
        int mach_frame = 0;

        int urc = aotx_w3_2_virtual_unwind(
            rt->pe_image, rt->image_base, rt->image_size, rt->guest_stack_lo,
            rt->guest_stack_hi, &next_ctx, &est, &handler_va, &handler_data,
            &hflags, &rf, &mach_frame);
        if (urc != AOTX_UNWIND_OK)
            break;

        if (!stop_at_sentinel && est == target_frame) {
            /* Reached TargetFrame! cur_ctx holds TargetFrame's exact restored
             * callee-saved state, and next_ctx.Rip is TargetFrame's caller ret VA. */
            const void *target_pc = aotx_w3_2_lookup_code(target_ip);
            if (!target_pc) {
                rt->stats.stage1_midfunc_fallback++;
                rt->stats.stage1_target_rip = target_ip;
                rt->rev_stack->depth = slot->rev_depth_at_fault;
                g_exc_depth = depth;
                sync_host_tramp_sp();
                aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
            }

            uint64_t caller_sp = 0, saved_x23 = 0, saved_lr = 0;
            uint32_t native_unwound = 0;
            if (unwind_native_frames_to_ret_va(
                    rt->view, slot->snap.resume.fault_native_sp,
                    slot->snap.resume.saved_x29, next_ctx.Rip,
                    unwound_frames, &caller_sp, &saved_x23, &saved_lr,
                    &native_unwound) != 0) {
                rt->stats.ceiling_rejects++;
                rt->rev_stack->depth = slot->rev_depth_at_fault;
                g_exc_depth = depth;
                sync_host_tramp_sp();
                aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
            }

            cur_ctx.Rip = target_ip;
            cur_ctx.Rax = return_value;
            apply_win64_to_thread_ctx(rt->ctx, &cur_ctx);

            struct aotx_w3_2_transfer *tr = &slot->transfer;
            memset(tr, 0, sizeof(*tr));
            tr->target_arm64_pc = (uint64_t)(uintptr_t)target_pc;
            tr->target_native_sp = caller_sp;
            tr->target_x23 = saved_x23;
            tr->target_lr = saved_lr;
            tr->ctx_ptr = (uint64_t)(uintptr_t)rt->ctx;
            tr->l1_ptr = rt->ctx->l1_icache_ptr;
            tr->arena_base = rt->ctx->arena_base;
            tr->eflags_x19 = rt->ctx->eflags_mat;
            tr->fpcr_val =
                sync_fpcr_from_mxcsr(slot->snap.resume.saved_fpcr, cur_ctx.MxCsr);
            tr->fpsr_val = slot->snap.resume.saved_fpsr;
            tr->pstate_nzcv = eflags_to_pstate_nzcv(cur_ctx.EFlags, AOTX_CF_ADD);
            tr->target_x29 = slot->snap.resume.saved_x29;
            for (uint8_t i = 0; i < 16; i++) {
                tr->gpr[i] = *win64_gpr_ptr(&cur_ctx, i);
                memcpy(tr->xmm[i], cur_ctx.Xmm[i], 16);
            }

            rt->stats.native_frames_unwound += native_unwound;
            rt->rev_stack->depth = slot->rev_depth_at_fault;
            g_exc_depth = depth;
            sync_host_tramp_sp();
            aotx_w3_2_transfer_to_entry(tr);
        }

        /* Invoke UHANDLER (__finally termination handler) with EXCEPTION_UNWINDING. */
        if (handler_va != 0 && (hflags & AOTX_UNW_FLAG_UHANDLER) != 0) {
            struct aotx_dispatcher_context udisp;
            memset(&udisp, 0, sizeof(udisp));
            udisp.ControlPc = lookup_pc;
            udisp.ImageBase = rt->image_base;
            udisp.FunctionEntry = (uint64_t)(uintptr_t)rf;
            udisp.EstablisherFrame = est;
            udisp.TargetIp = target_ip;
            udisp.ContextRecord = (uint64_t)(uintptr_t)&cur_ctx;
            udisp.LanguageHandler = handler_va;
            udisp.HandlerData = handler_data;

            rt->stats.seh_uhandler_calls++;
            uint64_t disp_ret = AOTX_DISP_CONTINUE_SEARCH;
            int ucb_rc = aotx_w3_2_invoke_guest_cb(
                handler_va, (uint64_t)(uintptr_t)&unw_rec, est,
                (uint64_t)(uintptr_t)&cur_ctx, (uint64_t)(uintptr_t)&udisp, 0,
                &disp_ret);
            if (ucb_rc == AOTX_W3_2_REV_NORMAL &&
                (uint32_t)disp_ret == AOTX_DISP_COLLIDED_UNWIND) {
                rt->stats.collided_unwinds++;
                if (++collided_count > 16u)
                    break;
                if (udisp.ContextRecord != 0 &&
                    udisp.ContextRecord != (uint64_t)(uintptr_t)&cur_ctx) {
                    memcpy(&cur_ctx, (const void *)(uintptr_t)udisp.ContextRecord,
                           sizeof(cur_ctx));
                } else {
                    cur_ctx = next_ctx;
                }
                if (udisp.ControlPc != 0 && udisp.ControlPc != lookup_pc) {
                    cur_ctx.Rip = udisp.ControlPc;
                    is_return_pc = 0;
                } else {
                    is_return_pc = mach_frame ? 0 : 1;
                }
                unwound_frames++;
                continue;
            }
        }

        cur_ctx = next_ctx;
        is_return_pc = mach_frame ? 0 : 1;
        unwound_frames++;
    }

    if (hit_rev_boundary) {
        /* Stop cleanly at reverse-thunk boundary (spec/seh_v1.md Section 4):
         * restore saved native sp + callee-saved of enter_rev_cb and decrement depth! */
        uint64_t native_ret_sp = rt->rev_stack->frames[hit_rev_idx].native_return_sp;
        rt->ctx->spill_gpr[4] = rt->rev_stack->frames[hit_rev_idx].saved_guest_rsp;
        rt->rev_stack->depth = hit_rev_idx;
        rt->stats.rev_boundary_stops++;
        rt->stats.rev_boundary_exc_code = unw_rec.ExceptionCode;
        g_exc_depth = depth;
        sync_host_tramp_sp();
        aotx_w3_2_rev_abort_return(native_ret_sp);
    }

    /* Fallback if TargetFrame was never reached. */
    rt->stats.unhandled = 1;
    rt->stats.unhandled_code = unw_rec.ExceptionCode;
    rt->stats.unhandled_rip = slot->snap.guest_rip;
    rt->rev_stack->depth = slot->rev_depth_at_fault;
    g_exc_depth = depth;
    sync_host_tramp_sp();
    aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
}

/* ---- Core VEH -> Table-Based SEH Dispatcher (runs outside signal context) ---- */

static void dispatch_prepared_slot(struct aotx_exc_slot *slot, uint32_t depth) {
    struct aotx_w3_2_runtime *rt = g_rt;
    if (depth + 1u > rt->stats.peak_exc_depth)
        rt->stats.peak_exc_depth = depth + 1u;

    slot->exc_ptrs.ExceptionRecord = (uint64_t)(uintptr_t)&slot->exc_rec;
    slot->exc_ptrs.ContextRecord = (uint64_t)(uintptr_t)&slot->win_ctx;
    rt->ctx->pending_exc_ptr = (uint64_t)(uintptr_t)&slot->exc_rec;
    rt->ctx->pending_ctx_ptr = (uint64_t)(uintptr_t)&slot->win_ctx;

    /* Phase 1: VEH (FirstHandler -> LastHandler). */
    struct aotx_veh_node veh_snap[AOTX_W3_2_MAX_VEH_HANDLERS];
    uint32_t veh_n = g_veh_count;
    if (veh_n > 0)
        memcpy(veh_snap, g_veh_list, veh_n * sizeof(struct aotx_veh_node));

    for (uint32_t i = 0; i < veh_n; i++) {
        rt->stats.veh_calls++;
        uint64_t raw_ret = 0;
        int rc = aotx_w3_2_invoke_guest_cb(
            veh_snap[i].handler_va, (uint64_t)(uintptr_t)&slot->exc_ptrs, 0, 0,
            0, 0, &raw_ret);
        if (rc == AOTX_W3_2_REV_NORMAL &&
            (int32_t)(uint32_t)raw_ret == AOTX_VEH_CONTINUE_EXECUTION) {
            finish_continue_execution(slot, depth);
            return;
        }
    }

    /* Phase 2: Table-based SEH (.pdata/.xdata). */
    struct aotx_win64_context walk_ctx = slot->win_ctx;
    uint32_t hit_rev_idx = 0;
    int hit_rev_boundary = 0;
    int is_return_pc = slot->from_raise_exception ? 1 : 0;
    uint32_t collided_count = 0;

    for (uint32_t frame = 0; frame < 64u; frame++) {
        if (is_rev_sentinel(rt->rev_stack, slot->rev_depth_at_fault,
                            walk_ctx.Rip, &hit_rev_idx)) {
            hit_rev_boundary = 1;
            break;
        }
        if (walk_ctx.Rip == 0 || walk_ctx.Rip == AOTX_W3_2_ROOT_RET_VA)
            break;

        struct aotx_win64_context next_ctx = walk_ctx;
        uint64_t lookup_pc = (is_return_pc && walk_ctx.Rip > rt->image_base)
                                 ? (walk_ctx.Rip - 1ULL)
                                 : walk_ctx.Rip;
        next_ctx.Rip = lookup_pc;
        uint64_t est = 0, handler_va = 0, handler_data = 0;
        uint32_t hflags = 0;
        const struct aotx_runtime_function *rf = NULL;
        int mach_frame = 0;

        int urc = aotx_w3_2_virtual_unwind(
            rt->pe_image, rt->image_base, rt->image_size, rt->guest_stack_lo,
            rt->guest_stack_hi, &next_ctx, &est, &handler_va, &handler_data,
            &hflags, &rf, &mach_frame);
        if (urc != AOTX_UNWIND_OK)
            break;

        if (handler_va != 0 && (hflags & AOTX_UNW_FLAG_EHANDLER) != 0) {
            struct aotx_dispatcher_context *dc = &slot->disp_ctx;
            memset(dc, 0, sizeof(*dc));
            dc->ControlPc = lookup_pc;
            dc->ImageBase = rt->image_base;
            dc->FunctionEntry = (uint64_t)(uintptr_t)rf;
            dc->EstablisherFrame = est;
            dc->ContextRecord = (uint64_t)(uintptr_t)&slot->win_ctx;
            dc->LanguageHandler = handler_va;
            dc->HandlerData = handler_data;

            rt->stats.seh_ehandler_calls++;
            uint64_t disp_ret = AOTX_DISP_CONTINUE_SEARCH;
            int rc = aotx_w3_2_invoke_guest_cb(
                handler_va, (uint64_t)(uintptr_t)&slot->exc_rec, est,
                (uint64_t)(uintptr_t)&slot->win_ctx, (uint64_t)(uintptr_t)dc, 0,
                &disp_ret);
            if (rc == AOTX_W3_2_REV_NORMAL) {
                uint32_t disp = (uint32_t)disp_ret;
                if (disp == AOTX_DISP_CONTINUE_EXECUTION) {
                    finish_continue_execution(slot, depth);
                    return;
                }
                if (disp == AOTX_DISP_COLLIDED_UNWIND) {
                    /* W3-2-F7: re-read updated DISPATCHER_CONTEXT with loop cap. */
                    rt->stats.collided_unwinds++;
                    if (++collided_count > 16u)
                        break;
                    if (dc->ContextRecord != 0 &&
                        dc->ContextRecord != (uint64_t)(uintptr_t)&slot->win_ctx) {
                        memcpy(&walk_ctx, (const void *)(uintptr_t)dc->ContextRecord,
                               sizeof(walk_ctx));
                    } else {
                        walk_ctx = next_ctx;
                    }
                    if (dc->ControlPc != 0 && dc->ControlPc != lookup_pc) {
                        walk_ctx.Rip = dc->ControlPc;
                        is_return_pc = 0;
                    } else {
                        is_return_pc = mach_frame ? 0 : 1;
                    }
                    continue;
                }
            }
        }
        walk_ctx = next_ctx;
        is_return_pc = mach_frame ? 0 : 1;
    }

    if (hit_rev_boundary) {
        /* Uncaught exception inside a reverse callback: run its __finallys and stop
         * cleanly at sentinel_ret_va without jumping across native C frames! */
        execute_rtl_unwind_ex(slot, depth, 0, 0, &slot->exc_rec,
                              AOTX_STATUS_UNWIND_CONSOLIDATE, 1);
    }

    /* Phase 3: Unhandled exception -> report cleanly to host runner. */
    rt->stats.unhandled = 1;
    rt->stats.unhandled_code = slot->exc_rec.ExceptionCode;
    rt->stats.unhandled_rip = slot->snap.guest_rip;
    rt->rev_stack->depth = slot->rev_depth_at_fault;
    g_exc_depth = depth;
    sync_host_tramp_sp();
    aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
}

static void dispatch_exception(struct aotx_exc_slot *slot, uint32_t depth) {
    memcpy(slot->orig_gpr, slot->snap.gpr, sizeof(slot->orig_gpr));
    snapshot_to_win64(&slot->snap, &slot->win_ctx, &slot->exc_rec);
    dispatch_prepared_slot(slot, depth);
}

/* ---- Signal & Soft-Trap Entrypoints ---- */

static void w3_2_sig_handler(int signo, siginfo_t *info, void *raw) {
    ucontext_t *uc = (ucontext_t *)raw;
    if (!g_rt || !g_rt->view || !g_rt->ctx || !info || !uc ||
        info->si_code <= 0) {
        _exit(128 + signo);
    }
    uint32_t depth = g_exc_depth;
    if (depth >= AOTX_W3_2_MAX_EXC_DEPTH) {
        g_rt->stats.exc_depth_overflow = 1;
        uc->uc_mcontext.sp = tramp_sp_for_depth(g_rt, AOTX_W3_2_MAX_EXC_DEPTH - 1u);
        uc->uc_mcontext.regs[0] = (uint64_t)(uintptr_t)g_rt->ctx;
        uc->uc_mcontext.regs[1] = depth;
        uc->uc_mcontext.pc = (uint64_t)(uintptr_t)aotx_w3_2_safe_trap_trampoline;
        return;
    }

    uintptr_t cur_sp = 0;
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
    int on_alt = (cur_sp >= g_alt_lo && (cur_sp - g_alt_lo) < g_alt_sz);

    struct aotx_exc_slot *slot = &g_exc_slots[depth];
    int rc = aotx_w3_1_reconstruct_from_sig(g_rt->view, g_rt->ctx, signo, info,
                                            uc, on_alt, &slot->snap);
    if (rc != 0) {
        _exit(128 + signo);
    }
    slot->saved_x16 = (uint64_t)uc->uc_mcontext.regs[16];
    slot->rev_depth_at_fault = g_rt->rev_stack ? g_rt->rev_stack->depth : 0;
    slot->from_raise_exception = 0;
    slot->raise_thunk_frame = NULL;

    __builtin_memcpy(g_rt->ctx->spill_gpr, slot->snap.gpr,
                     sizeof(g_rt->ctx->spill_gpr));
    __builtin_memcpy(g_rt->ctx->spill_xmm, slot->snap.xmm,
                     sizeof(g_rt->ctx->spill_xmm));
    g_rt->ctx->eflags_mat = slot->snap.eflags;
    g_rt->ctx->mxcsr = slot->snap.mxcsr;
    g_rt->ctx->cf_style = AOTX_CF_DIRTY;

    g_exc_depth = depth + 1u;
    g_rt->ctx->host_tramp_sp = tramp_sp_for_depth(g_rt, g_exc_depth);

    /* Redirect uc_mcontext to per-depth trampoline stack (INV-2). */
    uc->uc_mcontext.sp = tramp_sp_for_depth(g_rt, depth);
    uc->uc_mcontext.regs[0] = (uint64_t)(uintptr_t)g_rt->ctx;
    uc->uc_mcontext.regs[1] = depth;
    uc->uc_mcontext.pc = (uint64_t)(uintptr_t)aotx_w3_2_safe_trap_trampoline;
}

void aotx_w3_2_safe_trap_entry(struct aotx_thread_context *ctx, uint32_t depth) {
    (void)ctx;
    if (!g_rt)
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
    if (depth >= AOTX_W3_2_MAX_EXC_DEPTH) {
        g_rt->stats.exc_depth_overflow = 1;
        g_exc_depth = 0;
        if (g_rt->rev_stack)
            g_rt->rev_stack->depth = 0;
        sync_host_tramp_sp();
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_EXC_OVERFLOW);
    }
    dispatch_exception(&g_exc_slots[depth], depth);
}

void aotx_w3_2_soft_trap_entry(struct aotx_thread_context *ctx,
                               uint64_t guest_rip, uint32_t reason,
                               uint64_t x24_addr, uint64_t caller_sp,
                               uint64_t caller_x23, uint64_t caller_x29,
                               uint64_t caller_lr) {
    if (!g_rt)
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
    uint32_t depth = g_exc_depth;
    if (depth >= AOTX_W3_2_MAX_EXC_DEPTH) {
        g_rt->stats.exc_depth_overflow = 1;
        g_exc_depth = 0;
        if (g_rt->rev_stack)
            g_rt->rev_stack->depth = 0;
        sync_host_tramp_sp();
        aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_EXC_OVERFLOW);
    }
    struct aotx_exc_slot *slot = &g_exc_slots[depth];
    (void)aotx_w3_1_reconstruct_soft_trap(g_rt->view, ctx, guest_rip, reason,
                                          x24_addr, &slot->snap);
    slot->snap.resume.fault_native_sp = caller_sp;
    slot->snap.resume.saved_x23 = caller_x23;
    slot->snap.resume.saved_x29 = caller_x29;
    slot->snap.resume.saved_x30 = caller_lr;
    slot->saved_x16 = 0;
    slot->rev_depth_at_fault = g_rt->rev_stack ? g_rt->rev_stack->depth : 0;
    slot->from_raise_exception = 0;
    slot->raise_thunk_frame = NULL;

    g_exc_depth = depth + 1u;
    sync_host_tramp_sp();
    dispatch_exception(slot, depth);
}

/* ---- Forward WinAPI / SEH Thunk Dispatcher ---- */

static int ascii_eq_ci_dll(const char *a, const char *canon) {
    char buf[64];
    size_t n = 0;
    while (a[n] && n + 5 < sizeof(buf)) {
        buf[n] = (char)tolower((unsigned char)a[n]);
        n++;
    }
    if (a[n])
        return 0;
    buf[n] = '\0';
    if (n < 4 || strcmp(buf + n - 4, ".dll") != 0)
        strcat(buf, ".dll");
    return strcmp(buf, canon) == 0;
}

static uint32_t lookup_w3_2_thunk_id(const char *sym) {
    if (!sym)
        return 0;
    if (strcmp(sym, "ExitProcess") == 0)
        return AOTX_THUNK_EXIT_PROCESS;
    if (strcmp(sym, "GetModuleHandleA") == 0)
        return AOTX_THUNK_GET_MODULE_HANDLE_A;
    if (strcmp(sym, "GetProcAddress") == 0)
        return AOTX_THUNK_GET_PROC_ADDRESS;
    if (strcmp(sym, "RunCallbackDemo") == 0)
        return AOTX_THUNK_RUN_CALLBACK_DEMO;
    if (strcmp(sym, "AddVectoredExceptionHandler") == 0)
        return AOTX_THUNK_ADD_VEH;
    if (strcmp(sym, "RemoveVectoredExceptionHandler") == 0)
        return AOTX_THUNK_REMOVE_VEH;
    if (strcmp(sym, "RaiseException") == 0)
        return AOTX_THUNK_RAISE_EXCEPTION;
    if (strcmp(sym, "RtlUnwindEx") == 0)
        return AOTX_THUNK_RTL_UNWIND_EX;
    if (strcmp(sym, "NtContinue") == 0)
        return AOTX_THUNK_NT_CONTINUE;
    if (strcmp(sym, "VirtualProtect") == 0)
        return AOTX_THUNK_VIRTUAL_PROTECT;
    if (strcmp(sym, "RtlCaptureContext") == 0)
        return AOTX_THUNK_CAPTURE_CONTEXT;
    return 0;
}

int aotx_w3_2_thunk_dispatch(struct aotx_thread_context *ctx, uint64_t thunk_va,
                             struct aotx_w3_2_thunk_frame *frame) {
    if (!g_rt || !frame)
        return -1;
    uint32_t id = va_to_thunk_id(thunk_va);
    if (!id)
        return -1;

    uint64_t a1 = frame->gpr[1]; /* RCX */
    uint64_t a2 = frame->gpr[2]; /* RDX */
    uint64_t a3 = frame->gpr[8]; /* R8  */
    uint64_t a4 = frame->gpr[9]; /* R9  */
    uint64_t rsp = frame->gpr[4];
    uint64_t a5 = 0, a6 = 0;
    (void)read_guest_u64(rsp + 0x28ULL, g_rt->guest_stack_lo,
                         g_rt->guest_stack_hi, &a5);
    (void)read_guest_u64(rsp + 0x30ULL, g_rt->guest_stack_lo,
                         g_rt->guest_stack_hi, &a6);

    switch (id) {
    case AOTX_THUNK_EXIT_PROCESS:
        g_rt->stats.guest_exited = 1;
        g_rt->stats.guest_exit_code = (uint32_t)a1;
        return 1;

    case AOTX_THUNK_GET_MODULE_HANDLE_A:
        if (a1 == 0) {
            frame->gpr[0] = g_rt->image_base;
        } else {
            const char *name = (const char *)(uintptr_t)a1;
            if (ascii_eq_ci_dll(name, "kernel32.dll"))
                frame->gpr[0] = HMOD_KERNEL32;
            else if (ascii_eq_ci_dll(name, "kernelbase.dll"))
                frame->gpr[0] = HMOD_KERNELBASE;
            else if (ascii_eq_ci_dll(name, "ntdll.dll"))
                frame->gpr[0] = HMOD_NTDLL;
            else if (ascii_eq_ci_dll(name, "ucrtbase.dll"))
                frame->gpr[0] = HMOD_UCRTBASE;
            else if (ascii_eq_ci_dll(name, "msvcrt.dll"))
                frame->gpr[0] = HMOD_MSVCRT;
            else
                frame->gpr[0] = 0;
        }
        return 0;

    case AOTX_THUNK_GET_PROC_ADDRESS: {
        const char *sym = (const char *)(uintptr_t)a2;
        if (a1 == g_rt->image_base) {
            frame->gpr[0] = aotx_w3_2_find_pe_export(
                g_rt->pe_image, g_rt->image_base, g_rt->image_size, sym);
        } else if (a1 == HMOD_KERNEL32 || a1 == HMOD_KERNELBASE ||
                   a1 == HMOD_NTDLL || a1 == HMOD_UCRTBASE ||
                   a1 == HMOD_MSVCRT) {
            frame->gpr[0] = thunk_id_to_va(lookup_w3_2_thunk_id(sym));
        } else {
            frame->gpr[0] = 0;
        }
        return 0;
    }

    case AOTX_THUNK_ADD_VEH:
        frame->gpr[0] = aotx_w3_2_add_veh((uint32_t)a1, a2);
        return 0;

    case AOTX_THUNK_REMOVE_VEH:
        frame->gpr[0] = aotx_w3_2_remove_veh(a1);
        return 0;

    case AOTX_THUNK_VIRTUAL_PROTECT: {
        /* Strict W^X (INV-5): reject PAGE_EXECUTE_READWRITE / WRITECOPY! */
        uint32_t prot_win = (uint32_t)a3;
        int prot_posix = -1;
        if (prot_win == PAGE_NOACCESS)
            prot_posix = PROT_NONE;
        else if (prot_win == PAGE_READONLY)
            prot_posix = PROT_READ;
        else if (prot_win == PAGE_READWRITE)
            prot_posix = PROT_READ | PROT_WRITE;
        else if (prot_win == PAGE_EXECUTE_READ)
            prot_posix = PROT_READ | PROT_EXEC;
        if (prot_posix < 0 || a1 == 0 || a2 == 0) {
            frame->gpr[0] = 0;
            return 0;
        }
        size_t ps = g_rt->page_size ? g_rt->page_size : 4096u;
        uintptr_t base = ((uintptr_t)a1) & ~(ps - 1u);
        size_t len = (size_t)(((uintptr_t)a1 - base) + (size_t)a2);
        len = (len + ps - 1u) & ~(ps - 1u);
        if (mprotect((void *)base, len, prot_posix) != 0) {
            frame->gpr[0] = 0;
            return 0;
        }
        if (a4 != 0) {
            uint32_t old_val = PAGE_READONLY;
            memcpy((void *)(uintptr_t)a4, &old_val, 4);
        }
        frame->gpr[0] = 1;
        return 0;
    }

    case AOTX_THUNK_RUN_CALLBACK_DEMO: {
        /* Sync active guest RSP into ctx before nested callback carves its stack. */
        uint64_t saved_rsp = ctx->spill_gpr[4];
        ctx->spill_gpr[4] = rsp;
        uint64_t cb_ret = 0;
        int rc = aotx_w3_2_invoke_guest_cb(a1, a2, a3, a4, a5, a6, &cb_ret);
        ctx->spill_gpr[4] = saved_rsp;
        if (rc == AOTX_W3_2_REV_NORMAL) {
            frame->gpr[0] = cb_ret;
        } else {
            /* Reverse-thunk boundary stop: native C survived cleanly with zero stack loss. */
            frame->gpr[0] = AOTX_STATUS_UNWIND_CONSOLIDATE;
        }
        return 0;
    }

    case AOTX_THUNK_RAISE_EXCEPTION: {
        /* RaiseException(dwCode, dwFlags, nArgs, lpArgs) */
        g_rt->stats.raise_exception_calls++;
        uint32_t depth = g_exc_depth;
        if (depth >= AOTX_W3_2_MAX_EXC_DEPTH) {
            g_rt->stats.exc_depth_overflow = 1;
            g_exc_depth = 0;
            if (g_rt->rev_stack)
                g_rt->rev_stack->depth = 0;
            sync_host_tramp_sp();
            aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_EXC_OVERFLOW);
        }
        uint64_t caller_rip = 0;
        (void)read_guest_u64(rsp, g_rt->guest_stack_lo, g_rt->guest_stack_hi,
                             &caller_rip);

        struct aotx_exc_slot *slot = &g_exc_slots[depth];
        memset(&slot->snap, 0, sizeof(slot->snap));
        slot->snap.valid = 1;
        slot->snap.soft_trap = 1;
        slot->snap.found_safepoint = 1;
        slot->snap.ntstatus = (uint32_t)a1;
        slot->snap.guest_rip = caller_rip;
        slot->snap.num_params = (uint32_t)(a3 <= 15ULL ? a3 : 15ULL);
        for (uint8_t i = 0; i < 16; i++) {
            slot->snap.gpr[i] = frame->gpr[i];
            memcpy(slot->snap.xmm[i], frame->xmm[i], 16);
        }
        slot->snap.gpr[4] = rsp + 8ULL; /* caller RSP after ret */
        slot->snap.mxcsr = ctx->mxcsr;
        slot->snap.eflags =
            aotx_w3_1_finalize_eflags(frame->eflags_x19, ctx->df_flag, 0);
        slot->snap.context_eflags =
            aotx_w3_1_finalize_eflags(frame->eflags_x19, ctx->df_flag, 1);
        slot->snap.resume.fault_arm64_pc = frame->caller_lr;
        slot->snap.resume.fault_native_sp = frame->caller_native_sp;
        slot->snap.resume.saved_x23 = frame->caller_x23;
        slot->snap.resume.saved_x29 = frame->caller_x29;
        slot->snap.resume.saved_x30 = frame->caller_lr;
        slot->snap.resume.saved_fpcr = frame->fpcr;
        slot->snap.resume.saved_fpsr = frame->fpsr;

        slot->saved_x16 = 0;
        slot->rev_depth_at_fault = g_rt->rev_stack ? g_rt->rev_stack->depth : 0;
        slot->from_raise_exception = 1;
        slot->raise_thunk_frame = frame;

        /* Pre-fill extended ExceptionInformation[] and flags after snapshot_to_win64. */
        g_exc_depth = depth + 1u;
        sync_host_tramp_sp();

        /* Manually populate all up to 15 arguments if provided. */
        uint64_t ext_args[15];
        memset(ext_args, 0, sizeof(ext_args));
        uint32_t nargs = (uint32_t)(a3 <= 15ULL ? a3 : 15ULL);
        if (nargs > 0 && a4 != 0) {
            memcpy(ext_args, (const void *)(uintptr_t)a4, nargs * 8u);
        }
        if (nargs >= 1)
            slot->snap.exception_info[0] = ext_args[0];
        if (nargs >= 2)
            slot->snap.exception_info[1] = ext_args[1];
        /* Stash extra flags/params onto exc_rec right inside dispatch via helper?
         * Even cleaner: copy remaining args[2..14] directly right after snapshot_to_win64
         * by calling dispatch with full record support. */
        memcpy(slot->orig_gpr, slot->snap.gpr, sizeof(slot->orig_gpr));
        snapshot_to_win64(&slot->snap, &slot->win_ctx, &slot->exc_rec);
        slot->exc_rec.ExceptionFlags = (uint32_t)a2;
        slot->exc_rec.NumberParameters = nargs;
        for (uint32_t i = 0; i < nargs; i++)
            slot->exc_rec.ExceptionInformation[i] = ext_args[i];

        dispatch_prepared_slot(slot, depth);
        return 0;
    }

    case AOTX_THUNK_RTL_UNWIND_EX: {
        /* RtlUnwindEx(TargetFrame=a1, TargetIp=a2, ExceptionRecord=a3,
         *             ReturnValue=a4, OriginalContext=a5, HistoryTable=a6) */
        g_rt->stats.rtl_unwind_ex_calls++;
        if (g_exc_depth == 0) {
            aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
        }
        uint32_t cur_depth = g_exc_depth - 1u;
        struct aotx_exc_slot *slot = &g_exc_slots[cur_depth];
        const struct aotx_exception_record *er =
            a3 ? (const struct aotx_exception_record *)(uintptr_t)a3 : &slot->exc_rec;
        execute_rtl_unwind_ex(slot, cur_depth, a1, a2, er, a4, 0);
        return 0;
    }

    case AOTX_THUNK_NT_CONTINUE: {
        /* NtContinue(ContextRecord=a1, TestAlert=a2) */
        g_rt->stats.nt_continue_calls++;
        if (a1 == 0)
            return -1;
        const struct aotx_win64_context *wc =
            (const struct aotx_win64_context *)(uintptr_t)a1;
        const void *target_pc = aotx_w3_2_lookup_code(wc->Rip);
        if (!target_pc) {
            g_rt->stats.stage1_midfunc_fallback++;
            g_rt->stats.stage1_target_rip = wc->Rip;
            aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_STAGE1_FALLBACK);
        }
        uint64_t expected_ret_va = 0;
        uint64_t caller_sp = 0, saved_x23 = 0, saved_lr = 0;
        uint32_t unwound = 0;
        if (read_guest_u64(wc->Rsp, g_rt->guest_stack_lo, g_rt->guest_stack_hi,
                           &expected_ret_va) != 0 ||
            unwind_native_frames_to_ret_va(
                g_rt->view, frame->caller_native_sp, frame->caller_x29,
                expected_ret_va, 0, &caller_sp, &saved_x23, &saved_lr,
                &unwound) != 0) {
            g_rt->stats.ceiling_rejects++;
            if (g_rt->rev_stack && g_rt->rev_stack->depth > 0) {
                uint32_t top = g_rt->rev_stack->depth - 1u;
                uint64_t native_ret_sp =
                    g_rt->rev_stack->frames[top].native_return_sp;
                ctx->spill_gpr[4] =
                    g_rt->rev_stack->frames[top].saved_guest_rsp;
                g_rt->rev_stack->depth = top;
                g_rt->stats.rev_boundary_stops++;
                aotx_w3_2_rev_abort_return(native_ret_sp);
            }
            aotx_w3_2_abort_to_root(AOTX_W3_2_EXIT_UNHANDLED);
        }
        apply_win64_to_thread_ctx(ctx, wc);

        static struct aotx_w3_2_transfer nt_tr;
        memset(&nt_tr, 0, sizeof(nt_tr));
        nt_tr.target_arm64_pc = (uint64_t)(uintptr_t)target_pc;
        nt_tr.target_native_sp = caller_sp;
        nt_tr.target_x23 = saved_x23;
        nt_tr.target_lr = saved_lr;
        nt_tr.ctx_ptr = (uint64_t)(uintptr_t)ctx;
        nt_tr.l1_ptr = ctx->l1_icache_ptr;
        nt_tr.arena_base = ctx->arena_base;
        nt_tr.eflags_x19 = ctx->eflags_mat;
        nt_tr.fpcr_val = sync_fpcr_from_mxcsr(frame->fpcr, wc->MxCsr);
        nt_tr.fpsr_val = frame->fpsr;
        nt_tr.pstate_nzcv = eflags_to_pstate_nzcv(wc->EFlags, AOTX_CF_ADD);
        nt_tr.target_x29 = frame->caller_x29;
        for (uint8_t i = 0; i < 16; i++) {
            nt_tr.gpr[i] = *win64_gpr_ptr((struct aotx_win64_context *)wc, i);
            memcpy(nt_tr.xmm[i], wc->Xmm[i], 16);
        }
        g_rt->stats.native_frames_unwound += unwound;
        aotx_w3_2_transfer_to_entry(&nt_tr);
        return 0;
    }

    case AOTX_THUNK_CAPTURE_CONTEXT: {
        /* RtlCaptureContext(ContextRecord=a1) */
        if (a1 == 0)
            return -1;
        struct aotx_win64_context *wc =
            (struct aotx_win64_context *)(uintptr_t)a1;
        memset(wc, 0, sizeof(*wc));
        wc->ContextFlags = AOTX_CONTEXT_FULL;
        wc->MxCsr = ctx->mxcsr;
        wc->EFlags =
            aotx_w3_1_finalize_eflags(frame->eflags_x19, ctx->df_flag, 1);
        for (uint8_t i = 0; i < 16; i++) {
            *win64_gpr_ptr(wc, i) = frame->gpr[i];
            memcpy(wc->Xmm[i], frame->xmm[i], 16);
        }
        uint64_t caller_rip = 0;
        (void)read_guest_u64(rsp, g_rt->guest_stack_lo, g_rt->guest_stack_hi,
                             &caller_rip);
        wc->Rip = caller_rip;
        wc->Rsp = rsp + 8ULL;
        return 0;
    }

    default:
        return -1;
    }
}

/* ---- Runtime init / shutdown ---- */

void aotx_w3_2_reset_stats(struct aotx_w3_2_runtime *rt) {
    if (!rt)
        return;
    memset(&rt->stats, 0, sizeof(rt->stats));
    g_exc_depth = 0;
    if (rt->rev_stack) {
        rt->rev_stack->depth = 0;
        rt->rev_stack->peak_depth = 0;
        rt->rev_stack->total_calls = 0;
    }
    sync_host_tramp_sp();
}

int aotx_w3_2_init(struct aotx_w3_2_runtime *rt, void *altstack_base,
                   size_t altstack_size) {
    if (!rt || !rt->view || !rt->ctx || !rt->tramp_stacks_base ||
        rt->tramp_slice_size < 16384u || !altstack_base ||
        altstack_size < 16384u)
        return -EINVAL;
    g_rt = rt;
    g_exc_depth = 0;
    aotx_w3_2_clear_veh();
    aotx_w3_2_reset_stats(rt);

    g_alt_lo = (uintptr_t)altstack_base;
    g_alt_sz = altstack_size;
    rt->ctx->alt_stack_top = (uint64_t)(g_alt_lo + g_alt_sz);
    rt->ctx->host_tramp_sp = tramp_sp_for_depth(rt, 0);

    stack_t st = {.ss_sp = altstack_base, .ss_size = altstack_size, .ss_flags = 0};
    if (sigaltstack(&st, &g_old_altstack) != 0)
        return -errno;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = w3_2_sig_handler;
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

void aotx_w3_2_shutdown(void) {
    if (!g_sig_installed)
        return;
    sigaction(SIGSEGV, &g_old_segv, NULL);
    sigaction(SIGBUS, &g_old_bus, NULL);
    sigaltstack(&g_old_altstack, NULL);
    g_sig_installed = 0;
    g_rt = NULL;
}
