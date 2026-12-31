/* The reference is generated offline from actual x86 instructions, not by the
 * interpreter. Compare all 512 vector bytes, integer outputs, flags and memory. */
#include "w4_1_stage1.h"
#include "w5_maps.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            fprintf(stderr, "failure line %d: %s\n", __LINE__, #expr);                                       \
            exit(1);                                                                                         \
        }                                                                                                    \
    } while (0)
typedef union {
    uint8_t b[32];
    uint32_t d[8];
    uint64_t q[4];
    float s[8];
    double f[4];
} Vec;
typedef struct {
    uint64_t g[11], flags;
    Vec v[16];
    uint8_t mem[64];
} State;
_Static_assert(offsetof(State, v) == 96 && sizeof(State) == 672, "native reference offsets");
typedef struct {
    unsigned group, kind, op, u, len, mem, hot;
    const char *name;
    void (*fn)(void);
} Case;
#ifdef ORACLE
#define CASE(id, ...) extern void id(void);
#include "cases.inc"
#undef CASE
#define FN(id) id
#else
#define FN(id) NULL
#endif
#define CASE(id, group, kind, op, u, len, mem, hot, text)                                                    \
    {group, VX_##kind, op, u, len, mem, hot, #id ":" #kind, FN(id)},
static const Case cases[] = {
#include "cases.inc"
};
#undef CASE
#define COUNT (sizeof(cases) / sizeof(*cases))
static const uint32_t cpu[][6] = {/* in: eax/ecx, out: eax/ecx/edx/ebx */
                                  {0, 0, 13, 0x6c65746e, 0x49656e69, 0x756e6547},
                                  {1, 0, 0x806e9, 0x9c981201, 0x078bfbff, 0x10800},
                                  {7, 0, 0, 0, 0, 0x128},
                                  {7, 1, 0, 0, 0, 0},
                                  {13, 0, 7, 832, 0, 832},
                                  {13, 2, 256, 0, 0, 576},
                                  {0x80000000, 0, 0x80000001, 0, 0, 0},
                                  {0x80000001, 0, 0, 0x121, 0x20100800, 0},
                                  {0, 0, 7, 0, 0, 0}};
static unsigned repetitions(Case t) {
    return t.group == 2 ? 8 : t.group == 3 ? 2 : 1;
}
static unsigned data_offset(Case t) {
    if (t.kind == VX_Gather) return 32;
    if (t.kind == VX_MaskMov) return 64 - t.len / 2;
    return 32;
}
static State input(Case t, unsigned pass) {
    State s = {.flags = 0x8c3};
    for (unsigned r = 0; r < 16; r++)
        for (unsigned i = 0; i < 32; i++) s.v[r].b[i] = (uint8_t)(31 * r + 71 * i + pass * 51);
    for (unsigned i = 0; i < 64; i++) s.mem[i] = (uint8_t)(i * 13 + 1);
    unsigned u = t.u, k = t.kind;
    if (!t.group) {
        s.g[0] = cpu[t.op][0];
        s.g[1] = cpu[t.op][1];
    }
    if (t.group == 2) {
        static const uint64_t values[] = {0,          UINT64_MAX,         1,          1ULL << 63,
                                          0x80000000, 0xfedcba9876543210, 0x48801001, 0x551122003344eeff};
        static const uint64_t control[] = {0, UINT64_MAX, 0x0101, 0x403f, 0x201f, 0xff20, 0x8040, 0x1305};
        s.g[2] = 0xf0f0f00f20800010ULL;
        s.g[8] = UINT64_MAX;
        s.g[9] = control[pass];
        s.g[10] = values[pass];
        memcpy(s.mem + 32, &s.g[10], 8);
    }
    if (t.group == 3) {
        s.g[10] = pass ? 0x8000000040000011ULL : 0x12345678fffffff1ULL;
        /* Include unequal halves, sign bits, overflowing shift counts and
         * nontrivial table indices, plus finite inputs for floating point. */
        if ((k >= VX_Add && k <= VX_Fconv) || k == VX_Hadd || k == VX_Hsub || k == VX_ToInt || k == VX_FpDq) {
            for (unsigned i = 0; i < 32 / u; i++) {
                double a = (i + 1) * 1.25, b = pass ? (i + 1) * 1.25 : (8 - i) * 1.5;
                if (u == 4) {
                    s.v[9].s[i] = a;
                    s.v[10].s[i] = b;
                } else {
                    s.v[9].f[i] = a;
                    s.v[10].f[i] = b;
                }
            }
        }
        if (pass && (k == VX_Sll || k == VX_Srl || k == VX_Sra)) s.v[10].q[0] = 3;
        if (pass && (k == VX_Sllv || k == VX_Srlv || k == VX_Srav))
            for (unsigned i = 0; i < 32 / u; i++) {
                if (u == 4)
                    s.v[10].d[i] = i * 6;
                else
                    s.v[10].q[i] = i * 29;
            }
    }
    if (t.group == 4) {
        /* Exact product is just below a representable number. Cancelling
         * 0.75 exposes a one-ULP difference from rounded multiply then add. */
        unsigned family = t.op >> 4 & 15, variant = t.op & 15;
        double a = 1 + (u == 4 ? 0x1p-12 : 0x1p-26), b = 1 - (u == 4 ? 0x1p-13 : 0x1p-28);
        for (unsigned i = 0; i < 32 / u; i++) {
            bool sub = variant < 8 ? !((i ^ variant) & 1) : (variant & 2) != 0;
            double c = (sub != (variant >= 12)) ? 0.75 : -0.75;
            double args[] = {family == 9    ? a
                             : family == 10 ? b
                                            : c,
                             family == 9 ? c : a, family == 10 ? c : b};
            for (unsigned j = 0; j < 3; j++) {
                if (u == 4)
                    s.v[j + 8].s[i] = args[j];
                else
                    s.v[j + 8].f[i] = args[j];
            }
        }
    }
    if ((t.group == 3 || t.group == 4) && t.mem) memcpy(s.mem + 32, s.v[10].b, 32);
    if (t.group == 5) {
        unsigned iu = k == VX_Gather ? 4u << (t.op & 1) : u;
        unsigned count = t.len / (iu > u ? iu : u);
        memset(&s.v[9], 0x41, 32);
        for (unsigned i = 0; i < count; i++) {
            bool active = i < count / 2;
            if (active) s.v[9].b[u * i + u - 1] |= 0x80;
            int64_t index = active ? ((int64_t)i - 1) * u : 32;
            memcpy(s.v[4].b + i * iu, &index, iu);
        }
    }
    return s;
}
static void normalize(State *s, Case t) {
    /* These four flags are the comparison contract. SF/OF are undefined on
     * TZCNT and SF is undefined on BEXTR; normalize only those undefined bits. */
    s->flags &= t.kind == VX_Tzcnt ? 0x43 : t.kind == VX_Bextr ? 0x843 : 0x8c3;
}
#ifdef ORACLE
extern void native_reference(State *, void (*)(void), void *);
int main(int argc, char **argv) {
    CHECK(argc == 2);
    FILE *out = fopen(argv[1], "wb");
    CHECK(out);
    unsigned n = 0, fmas = 0;
    for (unsigned i = 0; i < COUNT; i++) {
        Case t = cases[i];
        for (unsigned pass = 0; pass < repetitions(t); pass++) {
            _Alignas(32) State s = input(t, pass);
            if (t.group)
                native_reference(&s, t.fn, s.mem + data_offset(t));
            else
                for (unsigned j = 0; j < 4; j++) s.g[j] = cpu[t.op][j + 2];
            if (t.group == 4) {
                /* Deliberately round the product in the non-fused comparator. */
                if (t.u == 4) {
                    volatile float prod = (1 + 0x1p-12f) * (1 - 0x1p-13f);
                    CHECK(__builtin_fabsf(s.v[8].s[0]) == prod - 0.75f - 0x1p-25f);
                } else {
                    volatile double prod = (1 + 0x1p-26) * (1 - 0x1p-28);
                    CHECK(__builtin_fabs(s.v[8].f[0]) == prod - 0.75 - 0x1p-54);
                }
                fmas++;
            }
            normalize(&s, t);
            CHECK(fwrite(&s, sizeof(s), 1, out) == 1);
            n++;
        }
    }
    CHECK(!fclose(out));
    printf("native x86-64 vectors=%u one-ULP FMA=%u\n", n, fmas);
    return 0;
}
#else
static uint8_t *read_blob(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    CHECK(f && !fseek(f, 0, SEEK_END));
    long n = ftell(f);
    CHECK(n > 0 && n <= 16777216);
    rewind(f);
    uint8_t *data = malloc(n);
    CHECK(data && fread(data, n, 1, f) == 1 && !fclose(f));
    *size = n;
    return data;
}
static uint32_t u32(const uint8_t *p) {
    uint32_t n;
    memcpy(&n, p, 4);
    return n;
}
static bool owned(uint64_t lo, uint64_t hi, const char perms[5], const char *line, void *user) {
    (void)lo;
    (void)hi;
    (void)perms;
    (void)user;
    return strstr(line, "aotx") || strstr(line, "w6_3a");
}
#define ROOT 0x1122334455667788ULL
static uint8_t *data;
static unsigned faults, hot_hits, hot_faults, retries;
#if defined(__aarch64__)
static struct aotx_s1_jit_cache jit;
static struct aotx_wx_arena arena;
static _Alignas(16) uint8_t tramp[65536];
static int deopt(aotx_thread_ctx_t *c, uint64_t rip, uint32_t why) {
    (void)c;
    fprintf(stderr, "unexpected deopt at %llx reason %u\n", (unsigned long long)rip, why);
    return -EINVAL;
}
#endif
static void setup(struct aotx_s1_engine *e, aotx_thread_ctx_t *c, aotx_ymm_ext_t *ext, const uint8_t *code,
                  size_t n, const State *s, Case t) {
    memset(c, 0, sizeof(*c));
    c->magic = AOTX_CTX_MAGIC;
    c->abi_version = 1;
    c->eflags_mat = s->flags;
    c->mxcsr = 0x1f80;
    memcpy(c->spill_gpr, s->g, sizeof(s->g));
    c->spill_gpr[4] = (uintptr_t)(data - 8);
    c->spill_gpr[11] = (uintptr_t)(data + data_offset(t));
    for (unsigned r = 0; r < 16; r++) {
        memcpy(c->spill_xmm[r], s->v[r].b, 16);
        memcpy(c->spill_ymm_hi[r], s->v[r].b + 16, 16);
    }
    memcpy(data, s->mem, 64);
    memcpy(data - 8, &(uint64_t){ROOT}, 8);
    aotx_s1_engine_init(e, 1, 64);
    if (ext) {
        *ext = aotx_ymm_init();
        aotx_ymm_suspend(c, ext);
        memset(c->spill_ymm_hi, 0, 256);
    }
    e->ymm_ext = ext;
    e->root_ret_va = ROOT;
    CHECK(!aotx_s1_add_region(e, (uintptr_t)code, n, AOTX_S1_MEM_EXEC));
    CHECK(!aotx_s1_add_region(e, (uintptr_t)(data - 8), 72, AOTX_S1_MEM_READ | AOTX_S1_MEM_WRITE));
    e->jit_enforce_data_bounds = 1;
    e->jit_data_base = (uintptr_t)(data - 8);
    e->jit_data_size = 72;
}
static void snapshot(State *out, aotx_thread_ctx_t *c, Case t) {
    CHECK(c->spill_gpr[4] == (uintptr_t)data);
    memcpy(out->g, c->spill_gpr, sizeof(out->g));
    out->g[4] = 0;
    out->flags = c->eflags_mat;
    for (unsigned r = 0; r < 16; r++) {
        memcpy(out->v[r].b, c->spill_xmm[r], 16);
        memcpy(out->v[r].b + 16, c->spill_ymm_hi[r], 16);
    }
    memcpy(out->mem, data, 64);
    normalize(out, t);
}
static int check_failure(struct aotx_s1_engine *eng, aotx_thread_ctx_t *c, uint64_t pc) {
    enum aotx_s1_status rc = aotx_s1_step_interp(eng, c, &pc);
    return rc == AOTX_S1_ERR_BOUNDS ? -EFAULT : rc == AOTX_S1_ERR_UD2 ? -EINVAL : 0;
}
/* Shared instruction bytes, disjoint context/extension pairs. In particular
 * no implicit TLS, process-global scratch, or cached extension pointer. */
static void *isolation(void *arg) {
    static const uint8_t code[] = {0xc5, 0xfc, 0x10, 0xc1}; /* vmovups ymm0,ymm1 */
    struct aotx_s1_engine e;
    aotx_exec_frame_t f = {0};
    aotx_s1_engine_init(&e, 1, 4096);
    f.ext = aotx_ymm_init();
    e.ymm_ext = &f.ext;
    CHECK(!aotx_s1_add_region(&e, (uintptr_t)code, sizeof(code), AOTX_S1_MEM_EXEC));
    for (unsigned i = 0; i < 2048; i++) {
        uint64_t pc = (uintptr_t)code;
        memset(f.ext.ymm_hi[1], (int)(i + (uintptr_t)arg), 16);
        CHECK(!aotx_s1_step_interp(&e, &f.ctx, &pc) && pc == (uintptr_t)code + sizeof(code));
        CHECK(!memcmp(f.ext.ymm_hi[0], f.ext.ymm_hi[1], 16));
    }
    return NULL;
}
#if defined(__aarch64__)
/* Deliberately enter a cold AOT guard. This callback is installed ONLY on
 * Retry objects, not on normal or bare contexts. */
struct Retry {
    aotx_exec_frame_t frame;
    struct aotx_s1_engine eng;
    const uint8_t *code;
    uint64_t va;
};
static int guarded_retry(aotx_thread_ctx_t *ctx, uint64_t rip, uint32_t why) {
    struct Retry *r = (struct Retry *)ctx;
    CHECK(rip == r->va && why == 1);
    aotx_ymm_suspend(ctx, &r->frame.ext);
    return check_failure(&r->eng, ctx, (uintptr_t)r->code);
}
static void cold_path(Case t, const uint8_t *code, unsigned n, unsigned offset, unsigned rva) {
    struct Retry r = {.code = code, .va = 0x40000000ULL + rva};
    State s = input(t, 0);
    if (!t.group)
        s.g[1] = 1;
    else
        memset(&s.v[9], 255, 32);
    aotx_thread_ctx_t *c = &r.frame.ctx;
    setup(&r.eng, c, &r.frame.ext, code, n, &s, t);
    c->host_tramp_sp = (uintptr_t)(tramp + sizeof(tramp));
    c->deopt_stage1_fn = (uintptr_t)guarded_retry;
    aotx_ymm_resume(c, &r.frame.ext);
    int64_t delta = -1;
    int rc = aotx_w4_1_enter_aot(c, (const uint8_t *)arena.rx_base + offset, ROOT, &delta);
    CHECK(rc == (t.group ? -EFAULT : -EINVAL) && delta == 0);
    CHECK(!memcmp(data, s.mem, 64) && c->spill_gpr[4] == (uintptr_t)(data - 8));
    CHECK(!memcmp(c->spill_xmm[9], s.v[9].b, 16) && !memcmp(c->spill_ymm_hi[9], s.v[9].b + 16, 16));
    retries++;
}
#endif
static void negative_tests(void) {
    pthread_t workers[4];
    for (uintptr_t i = 0; i < 4; i++) CHECK(!pthread_create(&workers[i], NULL, isolation, (void *)(i * 59)));
    for (unsigned i = 0; i < 4; i++) CHECK(!pthread_join(workers[i], NULL));
    const uint8_t bad[][6] = {{0x0f, 1, 0xd0},
                              {0x48, 0xc5, 0xf8, 0x77},
                              {0xc4, 0xe4, 0x78, 0x77},
                              {0xc5, 0xe8, 0x77},
                              {0xc4, 0xe2, 0x79, 0x92, 4, 0x08},
                              {0xc4, 0xe2, 0x71, 0x92, 4, 0x00},
                              {0xc4, 0xe2, 0x71, 0x92, 4, 0x08}};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        struct aotx_s1_engine e;
        aotx_exec_frame_t f;
        State s = {0};
        s.g[1] = 1;
        setup(&e, &f.ctx, &f.ext, bad[i], sizeof(bad[i]), &s, cases[0]);
        CHECK(check_failure(&e, &f.ctx, (uintptr_t)bad[i]) == -EINVAL);
        CHECK(e.last_ntstatus == 0xc000001du);
    }
}
static unsigned failures;
static void compare(const State *a, const State *b, Case t, int path, unsigned pass) {
    if (!memcmp(a, b, sizeof(*a))) return;
    if (++failures > 20) return;
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    unsigned off = 0;
    while (x[off] == y[off]) ++off;
    fprintf(stderr, "%s pass=%u path=%d byte=%u actual=%02x expected=%02x\n", t.name, pass, path, off, x[off],
            y[off]);
}
static void execute(Case t, unsigned pass, const uint8_t *code, unsigned n, unsigned offset,
                    const State *expected) {
    State s = input(t, pass), result[3];
    struct aotx_s1_engine e;
    aotx_exec_frame_t f;
    aotx_thread_ctx_t *c = &f.ctx;
    if (t.group == 5) {
        setup(&e, c, &f.ext, code, n, &s, t);
        memset(c->spill_xmm[9], 255, 16);
        memset(f.ext.ymm_hi[9], 255, 16);
        aotx_ymm_resume(c, &f.ext);
        aotx_exec_frame_t before = f;
        int fault = check_failure(&e, c, (uintptr_t)code);
        if (fault != -EFAULT) fprintf(stderr, "%s negative rc=%d\n", t.name, fault);
        CHECK(fault == -EFAULT);
        CHECK(!memcmp(&before, &f, sizeof(f)) && !memcmp(data, s.mem, 64));
        faults++;
    }
#if defined(__aarch64__)
    if (t.mem && t.hot && !pass) {
        /* Point every new JIT memory form at the guard page. Check for the
         * W5-F1 sentinel and exact pre-instruction state before retrying. */
        setup(&e, c, &f.ext, code, n, &s, t);
        c->spill_gpr[11] = (uintptr_t)(data + 64);
        e.jit = &jit;
        CHECK(aotx_s1_run(&e, c, (uintptr_t)code) == AOTX_S1_ERR_BOUNDS);
        CHECK(e.jit_hits == 1 && e.last_rip == 0 && !e.accum_sp_delta);
        CHECK(c->spill_gpr[4] == (uintptr_t)(data - 8) && !memcmp(data, s.mem, 64));
        CHECK(c->eflags_mat == s.flags && c->spill_gpr[8] == s.g[8] && c->spill_gpr[9] == s.g[9]);
        for (unsigned i = 0; i < 16; i++) {
            CHECK(!memcmp(c->spill_xmm[i], s.v[i].b, 16));
            CHECK(!memcmp(f.ext.ymm_hi[i], s.v[i].b + 16, 16));
        }
        hot_faults++;
    }
#endif
    /* An isolated allocation ends at byte 0x340, no trailing frame storage. */
    aotx_thread_ctx_t *bare = aligned_alloc(64, sizeof(*bare));
    CHECK(bare);
    setup(&e, bare, NULL, code, n, &s, t);
    CHECK(!aotx_s1_run(&e, bare, (uintptr_t)code));
    if (t.group) {
        State tmp;
        snapshot(&tmp, bare, t);
        compare(&tmp, expected, t, -1, pass);
    }
    free(bare);
    setup(&e, c, &f.ext, code, n, &s, t);
    CHECK(!aotx_s1_run(&e, c, (uintptr_t)code));
    CHECK(!memcmp(f.ext.ymm_hi, c->spill_ymm_hi, 256));
    snapshot(&result[0], c, t);
    compare(result, expected, t, 0, pass);
#if defined(__aarch64__)
    setup(&e, c, &f.ext, code, n, &s, t);
    c->host_tramp_sp = (uintptr_t)(tramp + sizeof(tramp));
    c->deopt_stage1_fn = (uintptr_t)deopt;
    aotx_ymm_resume(c, &f.ext);
    int64_t delta = -1;
    CHECK(!aotx_w4_1_enter_aot(c, (const uint8_t *)arena.rx_base + offset, ROOT, &delta) && !delta);
    aotx_ymm_suspend(c, &f.ext);
    snapshot(result + 1, c, t);
    compare(result + 1, expected, t, 1, pass);
    setup(&e, c, &f.ext, code, n, &s, t);
    e.jit = &jit;
    CHECK(!aotx_s1_run(&e, c, (uintptr_t)code) && !e.accum_sp_delta);
    if (t.hot) {
        CHECK(!e.interp_blocks && e.jit_hits);
        hot_hits++;
    }
    CHECK(!memcmp(f.ext.ymm_hi, c->spill_ymm_hi, 256));
    snapshot(result + 2, c, t);
    compare(result + 2, expected, t, 2, pass);
    if (memcmp(result, result + 1, sizeof(State)) || memcmp(result, result + 2, sizeof(State))) failures++;
#else
    (void)offset;
#endif
}
int main(int argc, char **argv) {
    CHECK(argc == 5);
    size_t pagesize = (size_t)sysconf(_SC_PAGESIZE), pe_len, aot_len;
    uint8_t *pages = mmap(NULL, 2 * pagesize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pages != MAP_FAILED && !mprotect(pages + pagesize, pagesize, PROT_NONE));
    data = pages + pagesize - 64;
    uint8_t *pe = read_blob(argv[2], &pe_len), *aot = read_blob(argv[3], &aot_len);
    FILE *refs = fopen(argv[4], "rb");
    CHECK(refs);
    CHECK(aot_len >= 256 && (aot[12] & 0x19) == 0x19 && u32(aot + 88) == COUNT);
    uint64_t dir = u32(aot + 80), start = u32(aot + 64), size = u32(aot + 72);
    CHECK(dir + 32 * COUNT <= aot_len && start + size <= aot_len);
    uint8_t sha[32];
    aotx_s1_sha256(pe, pe_len, sha);
    CHECK(!memcmp(aot + 16, sha, 32));
#if defined(__aarch64__)
    CHECK(!strcmp(argv[1], "--live"));
    CHECK(!aotx_wx_arena_create(&arena, size) && !aotx_wx_write(&arena, 0, aot + start, size));
    aotx_icache_flush(arena.rx_base, size);
    static uint8_t dump[1024 * 1024];
    CHECK(!aotx_s1_jit_init(&jit, 262144, 64, dump, sizeof(dump)));
#else
    CHECK(!strcmp(argv[1], "--host"));
#endif
    negative_tests();
    unsigned totals[6] = {0}, vectors = 0;
    for (unsigned i = 0; i < COUNT; i++) {
        const uint8_t *entry = aot + dir + 32 * i;
        unsigned offset = u32(entry), rva = u32(entry + 8), n = u32(entry + 12);
        CHECK((uint64_t)offset + u32(entry + 4) <= size && (uint64_t)rva + n <= pe_len && n >= 2 && n <= 16);
        Case t = cases[i];
#if defined(__aarch64__)
        if ((!t.group && t.op == 8) || (t.kind == VX_MaskMov && (t.op & 2)))
            cold_path(t, pe + rva, n, offset, rva);
#endif
        for (unsigned pass = 0; pass < repetitions(t); pass++) {
            State expected;
            CHECK(fread(&expected, sizeof(expected), 1, refs) == 1);
            execute(t, pass, pe + rva, n, offset, &expected);
            totals[t.group]++;
            vectors++;
        }
    }
    CHECK(fgetc(refs) == EOF && !ferror(refs) && !fclose(refs));
    struct aotx_wx_scan scan;
    CHECK(aotx_scan_maps_path("/proc/self/maps", owned, NULL, NULL, &scan));
    CHECK(scan.maps_read_ok && !scan.total_wx_count && !scan.aotx_wx_count);
    for (unsigned i = 0; i < 6; i++) CHECK(totals[i]);
    CHECK(faults == totals[5]);
#if defined(__aarch64__)
    CHECK(hot_hits && jit.dump_len && jit.dump_len < sizeof(dump));
    FILE *out = fopen("jit.bin", "wb");
    CHECK(out && fwrite(dump, jit.dump_len, 1, out) == 1 && !fclose(out));
    aotx_s1_jit_destroy(&jit);
    aotx_wx_arena_destroy(&arena);
#endif
    free(aot);
    free(pe);
    CHECK(!munmap(pages, 2 * pagesize));
    if (failures) {
        fprintf(stderr, "mismatches=%u\n", failures);
        return 1;
    }
    printf("{\"mode\":\"%s\",\"vectors\":%u,\"hot_jit_vectors\":%u,\"checked_faults\":%u,\"jit_bounds_"
           "faults\":%u,\"aot_guard_retries\":%u,"
           "\"cpuid_xgetbv_ok\":true,\"ymm_zeroing_and_legacy_sse_ok\":true,\"bmi1_bmi2_flags_ok\":true,"
           "\"avx_avx2_256_ok\":true,\"fma3_single_rounding_ok\":true,\"masked_gather_fault_safety_ok\":true,"
           "\"aot_vs_stage1a_vs_stage1b_parity_ok\":%s,\"bare_ctx_no_oob_ok\":true,"
           "\"maps_scan_ok\":true,\"aotx_wx_count\":%u,\"total_wx_count\":%u}\n",
           argv[1], vectors, hot_hits, faults, hot_faults, retries, hot_hits ? "true" : "null",
           scan.aotx_wx_count, scan.total_wx_count);
    return 0;
}
#endif
