#define _GNU_SOURCE
#include "w5_2_hodll64.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#endif

#define PAGE4K 4096u
#define MAX_FILE (64u << 20)
#define MAX_FUNCTIONS 4096u
#define MAX_DEPTH AOTX_W3_2_MAX_REV_DEPTH
#define MODULE_LIMIT AOTX_VMEM_MAX_SUBPAGES
#define HD_L1_SLOTS 128u
#define HD_L1_MASK (HD_L1_SLOTS - 1u)
#define ALIGN_DOWN(x, n) ((x) & ~((uint64_t)(n) - 1))

typedef struct aotx_thread_context Context;
typedef struct aotx_w3_2_rev_frame Reverse;
_Static_assert(sizeof(Context) == 0x340, "ABI v1");
_Static_assert(offsetof(Reverse, native_return_sp) == 24, "SEH v1");
_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2 && ATOMIC_INT_LOCK_FREE == 2 &&
               ATOMIC_LLONG_LOCK_FREE == 2, "signal TLS");
_Static_assert((HD_L1_SLOTS & HD_L1_MASK) == 0, "L1 power of two");

struct module {
    uint64_t base;
    size_t size;
    _Atomic unsigned pins;
    uint8_t *file;
    struct aotx_aot_view view;
    struct aotx_wx_arena code;
};

struct hd_l1_slot {
    _Alignas(64) uint64_t guest_rip;
    uint64_t epoch;
    struct module *module;
    const void *aot_rx_pc; /* NULL if Stage 1 module or non-AOT entry */
    uint32_t fn_len;
    uint8_t is_aot;
};
_Static_assert(sizeof(struct hd_l1_slot) == 64, "L1 slot size");

/* No global current module, stack root or mutable shared dispatch table. */
struct entry {
    struct module *module;
    struct hodll_exits exits;
    int in_callback;
    uint64_t deopt_rip;
    uint32_t reason;
};
struct thread {
    struct aotx_mt_tls_state mt; /* starts with the frozen Context */
    aotx_ymm_ext_t ymm; /* Private to this thread, outside the frozen context. */
    struct aotx_w3_2_l1_slot l1[1024];
    struct hd_l1_slot disp_l1[HD_L1_SLOTS];
    struct entry entries[MAX_DEPTH];
    struct hodll_stats stats;
    volatile sig_atomic_t pending_signal;
};
_Static_assert(offsetof(struct thread, mt.ctx) == 0, "TLS prefix");
_Static_assert(sizeof(struct aotx_w3_2_l1_slot) == 16, "dispatch slot");

/* The process lock protects attach/shutdown only. An attached thread holds a
 * lifetime reference. Lock order for map operations: registry -> vmem.lock. */
static pthread_mutex_t lifetime = PTHREAD_MUTEX_INITIALIZER;
static pthread_rwlock_t registry = PTHREAD_RWLOCK_INITIALIZER;
static struct {
    unsigned ready, attached;
    _Atomic uint64_t module_epoch;
    struct aotx_vmem_arena vm;
    struct aotx_mt_veh_registry veh;
    struct module modules[MODULE_LIMIT];
#if defined(__aarch64__)
    struct sigaction old_segv, old_bus;
#endif
} process;

static struct thread *current(void) {
    return (struct thread *)aotx_mt_current_tls();
}
static struct entry *top(struct thread *t) {
    unsigned d = t->mt.rev_stack.depth;
    return d && d <= MAX_DEPTH ? &t->entries[d-1] : NULL;
}
static uint8_t *alias(uint64_t addr) {
    return process.vm.rw_alias + (addr - (uintptr_t)process.vm.guest_base);
}
static int in_arena(uint64_t addr, size_t n) {
    uint64_t base = (uintptr_t)process.vm.guest_base;
    return n && n <= process.vm.total_bytes && addr >= base && addr - base <= process.vm.total_bytes - n;
}

/* Compact v1.1 validation. The ARM signal decoder is demand-driven: reject
 * malformed records even in pools/functions the probe will never execute. */
static uint16_t u16(const uint8_t *p) { return p[0] | (uint16_t)p[1] << 8; }
static uint32_t u32(const uint8_t *p) { return u16(p) | (uint32_t)u16(p+2) << 16; }
static uint64_t u64(const uint8_t *p) { return u32(p) | (uint64_t)u32(p+4) << 32; }
static uint32_t header_crc(const uint8_t *p) {
    uint32_t v = UINT32_MAX;
    for (unsigned i = 0; i < 0x100; i++) {
        if (i < 0xa0 || i >= 0xa4) v ^= p[i];
        for (int j = 0; j < 8; j++) v = (v >> 1) ^ ((0u - (v & 1)) & 0x82f63b78u);
    }
    return ~v;
}

typedef struct { const uint8_t *p, *end; } Cursor;
static int byte(Cursor *c) { return c->p == c->end ? -1 : *c->p++; }
static int leb(Cursor *c, int sign, uint64_t *out) {
    uint64_t v = 0;
    int prev = 0;
    for (unsigned i = 0; i < 10; ++i) {
        int b = byte(c);
        if (b < 0 || (i == 9 && b != 0 && b != (sign ? 127 : 1))) return 0;
        v |= (uint64_t)(b & 127) << (7*i);
        if (!(b & 128)) {
            if (i && ((b == 0 && (!sign || !(prev & 64))) ||
                      (sign && b == 127 && (prev & 64)))) return 0;
            if (sign && (b & 64) && i < 9) v |= UINT64_MAX << (7*i + 7);
            *out = v;
            return 1;
        }
        prev = b;
    }
    return 0;
}
static int valid_reg(int r) { return r >= 0 && r < 64 && r != 18 && r != 31; }
static int location(Cursor *c, int slot, int inherit) {
    uint64_t val;
    unsigned width = slot < 16 ? 8 : slot == 32 ? 4 : 16;
    switch (byte(c)) {
    case 0: {
        int reg = byte(c);
        return valid_reg(reg) && (slot < 16 ? reg < 31 : slot < 32 && reg >= 32);
    }
    /* The v1 signal decoder dereferences SP+off. This profile never trusts
     * an on-disk offset into a live native stack. Use Stage 1 instead. */
    case 1: return 0;
    case 2: return leb(c, 0, &val) && val <= sizeof(Context) - width;
    case 3: return (slot < 16 || slot == 32) && leb(c, 0, &val) && (slot != 32 || val <= UINT32_MAX);
    case 4: {
        int reg = byte(c);
        return slot < 16 && valid_reg(reg) && reg < 31 && leb(c, 1, &val);
    }
    case 5: return inherit;
    default: return 0;
    }
}
static int state_count(Cursor c, uint32_t *states) {
    *states = 0;
    while (c.p < c.end) {
        int sparse = byte(&c);
        uint64_t n = 33;
        if (sparse != 0 && (sparse != 1 || !*states || !leb(&c, 0, &n) || n > 33)) return 0;
        int last = -1;
        for (int i = 0; i < (int)n; i++) {
            int slot = sparse ? byte(&c) : i;
            if (slot <= last || slot >= 33 || !location(&c, slot, !sparse && *states)) return 0;
            last = slot;
        }
        ++*states;
    }
    return 1;
}
static int flag_count(Cursor c, uint32_t *flags) {
    *flags = 0;
    while (c.p < c.end) {
        int tag = byte(&c);
        if (tag > 4) return 0;
        if (tag) {
            int id = byte(&c);
            if (tag == 3 ? (!valid_reg(id) || id >= 31) : (id < 0 || id > (tag == 2 ? 3 : 2))) return 0;
            uint64_t mask;
            if (tag >= 3 && (!leb(&c, 0, &mask) || mask > UINT32_MAX)) return 0;
        }
        ++*flags;
    }
    return 1;
}
static int valid_pools(const uint8_t *dir, unsigned count, Cursor code, size_t imgsz,
                       Cursor sp, Cursor loc, Cursor flags, Cursor unw) {
    size_t codesz = code.end-code.p;
    uint32_t states, nflags, nframes = 0;
    if (!state_count(loc, &states) || !flag_count(flags, &nflags)) return 0;
    uint32_t prologues[MAX_FUNCTIONS];
    while (unw.p < unw.end) {
        uint64_t words, frame, mask;
        if (nframes >= MAX_FUNCTIONS || !leb(&unw, 0, &words) || words > UINT32_MAX ||
            !leb(&unw, 0, &frame) || frame > UINT32_MAX || frame%16 ||
            !leb(&unw, 0, &mask) || mask >> 31 || (mask & (1u << 18)) ||
            8u*__builtin_popcountll(mask) > frame) return 0;
        prologues[nframes++] = (uint32_t)words;
    }
    const uint8_t *start = sp.p;
    uint64_t end = 0;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *r = dir + 32*i;
        uint32_t off = u32(r), sz = u32(r+4), va = u32(r+8), len = u32(r+12), id = u32(r+24);
        if (!sz || (off|sz)%4 || off < end || (uint64_t)off+sz > codesz ||
            !len || (uint64_t)va+len > imgsz || u16(r+22) > 3 || u32(r+28) ||
            id >= nframes || prologues[id] > sz/4 || u32(r+16) != (size_t)(sp.p-start)) return 0;
        for (unsigned j = 0; j < i; ++j) if (u32(dir+32*j+8) == va) return 0;
        end = (uint64_t)off + sz;
        uint64_t next = 0;
        for (unsigned j = 0; j < u16(r+20); ++j) {
            uint64_t pc, rip, kind, fl, state;
            if (!leb(&sp, 0, &pc) || pc >= sz/4 - next ||
                !leb(&sp, 1, &rip) || rip >= len || !leb(&sp, 0, &kind) || kind > 63 ||
                !leb(&sp, 0, &fl) || fl >= nflags || !leb(&sp, 0, &state) || state >= states) return 0;
            next += pc + 1;
        }
    }
    /* The compiler emits a common deopt tail (ldr x21,[x29]; br x21)
     * outside the last function. Only ARM NOPs may follow it. */
    if (codesz-end < 8 || u32(code.p+end) != 0xf94003b5 ||
        u32(code.p+end+4) != 0xd61f02a0) return 0;
    for (size_t pos = end+8; pos < codesz; pos+=4)
        if (u32(code.p+pos) != 0xd503201f) return 0;
    return sp.p == sp.end;
}

static int validate(const struct module *m, const uint8_t *p, size_t n) {
    if (n < 256 || memcmp(p, "AOTX64\0\1", 8) || u32(p+8) != AOTX_ABI_VERSION) return 0;
    uint32_t req_ff = AOTX_FEATURE_PAGE16K_SAFE | AOTX_FEATURE_COMPACT_V1_1 | AOTX_FEATURE_PRESERVE_FLAGS;
    uint32_t allow_ff = req_ff | AOTX_FEATURE_LRCPC | AOTX_FEATURE_FLAGM;
    uint32_t ff = u32(p+12);
    if ((ff & req_ff) != req_ff || (ff & ~allow_ff) != 0u) return 0;
#if defined(__aarch64__)
    if (ff & (AOTX_FEATURE_LRCPC | AOTX_FEATURE_FLAGM)) {
        uint64_t hc = (uint64_t)getauxval(AT_HWCAP);
        if ((ff & AOTX_FEATURE_LRCPC) &&
            (hc & ((1ULL << 15) | (1ULL << 26))) != ((1ULL << 15) | (1ULL << 26))) return 0;
        if ((ff & AOTX_FEATURE_FLAGM) && !(hc & (1ULL << 27))) return 0;
    }
#endif
    if (u64(p+48) != m->base || u64(p+56) != m->size || u32(p+92) ||
        header_crc(p) != u32(p+160)) return 0;
    for (unsigned i = 164; i < 256; i++) if (p[i]) return 0;
    unsigned count = u32(p+88);
    if (!count || count > MAX_FUNCTIONS || !u64(p+72) || ((u64(p+64)|u64(p+72))%16384)) return 0;
    Cursor pools[6];
    for (unsigned i = 0; i < 6; ++i) {
        /* The second size field is fn_dir_count + reserved0, not bytes. */
        uint64_t off = u64(p+64+16*i), size = i == 1 ? count*32u : u64(p+72+16*i);
        if (off < 256 || off > n || size > n-off) return 0;
        pools[i] = (Cursor){p+off,p+off+size};
        for (unsigned j = 0; j < i; ++j) {
            if (size && pools[j].p != pools[j].end &&
                pools[j].p < pools[i].end && pools[i].p < pools[j].end) return 0;
        }
    }
    const uint8_t *pe = alias(m->base);
    uint32_t nt = u32(pe+60);
    if (u16(pe) != 0x5a4d || nt > m->size-264 || u32(pe+nt) != 0x4550 ||
        u16(pe+nt+4) != 0x8664 || u16(pe+nt+24) != 0x20b ||
        u64(pe+nt+48) != m->base || u32(pe+nt+80) != m->size) return 0;
    uint8_t digest[32];
    aotx_s1_sha256(pe, m->size, digest);
    return !memcmp(p+16, digest, 32) && valid_pools(pools[1].p, count, pools[0], m->size,
                                                    pools[2], pools[3], pools[4], pools[5]);
}

static void drop_aot(struct module *m) {
#if defined(__aarch64__)
    aotx_wx_arena_destroy(&m->code);
#endif
    free(m->file);
    m->file = NULL;
    memset(&m->view, 0, sizeof(m->view));
}
static int load_aot(struct module *m, const char *path, const uint8_t *bytes, size_t n) {
    int fd = -1, result = HODLL_STAGE1;
    if (!bytes) {
        if (!path) return HODLL_STAGE1;
        fd = open(path, O_RDONLY|O_CLOEXEC|O_NONBLOCK);
        if (fd < 0) return HODLL_STAGE1;
        struct stat s;
        if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_size < 256 || s.st_size > MAX_FILE) goto done;
        n = (size_t)s.st_size;
    }
    if (n < 256 || n > MAX_FILE) goto done;
    /* The module owns its view even after the caller releases the verified snapshot. */
    uint8_t *p = m->file = malloc(n);
    if (!p) goto done;
    if (bytes) memcpy(p, bytes, n);
    else for (size_t pos = 0; pos < n;) {
        ssize_t got = read(fd, p+pos, n-pos);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto done;
        pos += got;
    }
    if (!validate(m,p,n)) goto done;
#if defined(__aarch64__)
    size_t len = u64(p+72);
    if (aotx_wx_arena_create(&m->code, len) ||
        aotx_w3_1_init_view(&m->view, p, n, m->code.rx_base) ||
        aotx_wx_write(&m->code, 0, p+u64(p+64), len)) goto done;
    aotx_icache_flush(m->code.rx_base, len);
    if (mprotect(m->code.rw_base, m->code.size, PROT_READ)) goto done;
#else
    /* Host sanitizers check the same input but cannot execute AArch64 code. */
    m->view.fn_dir = p + u64(p+80);
    m->view.fn_dir_count = u32(p+88);
#endif
    result = HODLL_AOT;
done:
    if (fd >= 0) close(fd);
    if (result != HODLL_AOT) drop_aot(m);
    return result;
}

/* Registry slots are stable. Pin under the read lock, then drop it BEFORE
 * entering guest code or calling out. A writer never waits for a callback. */
static struct module *find_locked(uint64_t addr) {
    for (unsigned i = 0; i < MODULE_LIMIT; ++i) {
        struct module *m = &process.modules[i];
        if (addr >= m->base && addr - m->base < m->size) return m;
    }
    return NULL;
}
static struct module *empty_slot(void) {
    for (unsigned i = 0; i < MODULE_LIMIT; ++i)
        if (!process.modules[i].size) return &process.modules[i];
    return NULL;
}
static int overlaps(const struct module *m, uint64_t addr, size_t n) {
    return m->size && m->base < addr+n && addr < m->base+m->size;
}
static unsigned disp_l1_index(uint64_t rip) {
    return (unsigned)(((rip >> 2) ^ (rip >> 9)) & HD_L1_MASK);
}
static void bump_module_epoch(void) {
    atomic_fetch_add_explicit(&process.module_epoch, 1, memory_order_seq_cst);
}
static int busy(uint64_t addr, size_t n) {
    size_t g = process.vm.host_granule;
    uint64_t lo = ALIGN_DOWN(addr,g), hi = ALIGN_DOWN(addr+n+g-1,g);
    for (unsigned i = 0; i < MODULE_LIMIT; ++i) {
        struct module *m = &process.modules[i];
        if (overlaps(m,lo,hi-lo) && atomic_load_explicit(&m->pins,memory_order_seq_cst)) return 1;
    }
    return 0;
}
static void unpin(struct module *m) {
    atomic_fetch_sub_explicit(&m->pins,1,memory_order_seq_cst);
}
struct resolved_entry {
    struct module *module;
    const void *aot_rx_pc;
    uint32_t fn_len;
    uint8_t is_aot;
};
static __attribute__((noinline)) int resolve_and_pin_slow(struct thread *t,
                                                          struct hd_l1_slot *slot,
                                                          uint64_t rip,
                                                          struct resolved_entry *out) {
    ++t->stats.l1_misses;
    if (pthread_rwlock_rdlock(&registry)) return -ENOENT;
    uint64_t ep = atomic_load_explicit(&process.module_epoch, memory_order_acquire);
    struct module *m = find_locked(rip);
    if (m) atomic_fetch_add_explicit(&m->pins, 1, memory_order_seq_cst);
    pthread_rwlock_unlock(&registry);
    if (!m) {
        if (slot->guest_rip == rip) {
            slot->epoch = 0;
            slot->module = NULL;
        }
        return -ENOENT;
    }

    const void *aot_rx_pc = NULL;
    uint32_t fn_len = 0;
    uint8_t is_aot = 0;
#if defined(__aarch64__)
    const struct aotx_aot_view *v = &m->view;
    for (unsigned i = 0; i < v->fn_dir_count; ++i) {
        const uint8_t *row = v->fn_dir + 32u * i;
        if (v->guest_image_base + u32(row + 8) != rip) continue;
        fn_len = u32(row + 12);
        if (aotx_vmem_check_exec_span(&process.vm, rip, fn_len, NULL)) {
            unpin(m);
            return -EACCES;
        }
        aot_rx_pc = v->rx_base + u32(row);
        is_aot = 1;
        break;
    }
#endif
    slot->guest_rip = rip;
    slot->epoch = ep;
    slot->module = m;
    slot->aot_rx_pc = aot_rx_pc;
    slot->fn_len = fn_len;
    slot->is_aot = is_aot;

    out->module = m;
    out->aot_rx_pc = aot_rx_pc;
    out->fn_len = fn_len;
    out->is_aot = is_aot;
    return 0;
}
/* Dekker seq_cst protocol against wrlock mutators:
 *   Reader: fetch_add(m->pins, 1, seq_cst) -> load(module_epoch, seq_cst) == ep
 *   Writer: fetch_add(module_epoch, 1, seq_cst) -> busy() load(m->pins, seq_cst)
 * process.modules[] slots are static and never freed, so optimistic pin on a
 * stale slot pointer only touches the atomic pin counter and immediately unpins
 * on epoch mismatch without reading any non-atomic module field. */
static inline __attribute__((always_inline)) int resolve_and_pin(
    struct thread *t, uint64_t rip, struct resolved_entry *out) {
    struct hd_l1_slot *slot = &t->disp_l1[disp_l1_index(rip)];
    uint64_t ep = atomic_load_explicit(&process.module_epoch, memory_order_acquire);
    if (__builtin_expect(slot->epoch == ep && slot->guest_rip == rip && slot->module != NULL, 1)) {
        struct module *m = slot->module;
        atomic_fetch_add_explicit(&m->pins, 1, memory_order_seq_cst);
        if (__builtin_expect(atomic_load_explicit(&process.module_epoch, memory_order_seq_cst) == ep, 1)) {
            ++t->stats.l1_hits;
            out->module = m;
            out->aot_rx_pc = slot->aot_rx_pc;
            out->fn_len = slot->fn_len;
            out->is_aot = slot->is_aot;
            return 0;
        }
        unpin(m);
    }
    return resolve_and_pin_slow(t, slot, rip, out);
}
static void retire_code(uint64_t addr, size_t n) {
    for (unsigned i = 0; i < MODULE_LIMIT; i++) {
        struct module *m = &process.modules[i];
        if (m->file && overlaps(m,addr,n)) drop_aot(m);
    }
}
static int register_module(uint64_t addr, size_t n, const char *path, const uint8_t *bytes, size_t len) {
    if (!current() || !in_arena(addr,n) || (addr|n)%PAGE4K) return -EINVAL;
    int rc = pthread_rwlock_wrlock(&registry);
    if (rc) return -rc;
    rc = -EEXIST;
    for (unsigned i = 0; i < MODULE_LIMIT; i++)
        if (overlaps(&process.modules[i],addr,n)) goto done;
    struct module *m = empty_slot();
    if (!m) { rc = -ENOSPC; goto done; }
    bump_module_epoch();
    if (busy(addr,n)) { rc = -EBUSY; goto done; }
    m->base = addr;
    m->size = n;
    /* Freeze writes in this range before hashing, including through the SMC alias. */
    rc = aotx_vmem_protect(&process.vm,addr,n,AOTX_WIN_PAGE_EXECUTE_READ,NULL);
    if (rc) m->size = 0;
    else rc = load_aot(m,path,bytes,len);
done:
    pthread_rwlock_unlock(&registry);
    return rc;
}
int aotx_hodll64_register_module(uint64_t addr, size_t n, const char *path) {
    return register_module(addr, n, path, NULL, 0);
}
int aotx_hodll64_register_module_bytes(uint64_t addr, size_t n, const uint8_t *bytes, size_t len) {
    if (!bytes || !len) return -EINVAL;
    return register_module(addr, n, NULL, bytes, len);
}
int aotx_hodll64_notify_memory_protect(uint64_t addr, size_t n, uint32_t prot) {
    if (!current() || !in_arena(addr,n)) return -EINVAL;
    int rc = pthread_rwlock_wrlock(&registry);
    if (rc) return -rc;
    uint32_t base = prot & ~AOTX_WIN_PAGE_GUARD;
    if (base == AOTX_WIN_PAGE_EXECUTE_READWRITE || base == AOTX_WIN_PAGE_EXECUTE_WRITECOPY)
        rc = -EACCES;
    else {
        bump_module_epoch();
        if (busy(addr,n)) rc = -EBUSY;
        else {
            rc = aotx_vmem_protect(&process.vm,addr,n,prot,NULL);
            /* A direct internal branch need not hit the entry dispatcher. Never
             * leave a translation live across loss of EXEC on any source page. */
            if (prot != AOTX_WIN_PAGE_EXECUTE_READ) retire_code(addr,n);
        }
    }
    pthread_rwlock_unlock(&registry);
    return rc;
}
int aotx_hodll64_notify_code_write(uint64_t addr, size_t n, const void *patch) {
    struct thread *t = current();
    if (!t || !in_arena(addr,n)) return -EINVAL;
    int rc = pthread_rwlock_wrlock(&registry);
    if (rc) return -rc;
    bump_module_epoch();
    if (busy(addr,n)) rc = -EBUSY;
    else {
        if (patch) rc = aotx_vmem_checked_write(&process.vm,addr,patch,n,&t->mt.smc,&t->mt.ctx,NULL);
        else aotx_smc_on_write(&t->mt.smc,&t->mt.ctx,addr,n);
        if (!rc) retire_code(addr,n);
    }
    pthread_rwlock_unlock(&registry);
    return rc;
}
int aotx_hodll64_notify_memory_unmap(uint64_t addr, size_t n) {
    struct thread *t = current();
    if (!t || !in_arena(addr,n) || (addr|n)%PAGE4K) return -EINVAL;
    int rc = pthread_rwlock_wrlock(&registry);
    if (rc) return -rc;
    struct module *m = find_locked(addr);
    if (!m || addr+n > m->base+m->size) { rc = -ENOENT; goto done; }
    bump_module_epoch();
    if (busy(addr,n)) { rc = -EBUSY; goto done; }
    uint64_t hi = m->base+m->size;
    struct module *right = NULL;
    if (addr > m->base && addr+n < hi) {
        right = empty_slot();
        if (!right) { rc = -ENOSPC; goto done; }
    }
    /* Publish before revocation, so even an immediately reused VA cannot hit
     * a peer's stale JIT slot. Partial unmap demotes both survivors. */
    drop_aot(m);
    aotx_smc_on_write(&t->mt.smc,&t->mt.ctx,addr,n);
    rc = aotx_vmem_protect(&process.vm,addr,n,AOTX_WIN_PAGE_NOACCESS,NULL);
    if (rc) goto done;
    pthread_mutex_lock(&process.vm.lock);
    memset(alias(addr),0,n);
    pthread_mutex_unlock(&process.vm.lock);
    if (right) {
        right->base = addr+n;
        right->size = hi-right->base;
    }
    if (addr == m->base) { m->base += n; m->size -= n; }
    else m->size = addr-m->base;
done:
    pthread_rwlock_unlock(&registry);
    return rc;
}

/* The handler touches only the interrupted thread and an already pinned,
 * immutable image. sigreturn, not a longjmp, lands on this entry's native
 * root; the VEH snapshot and virtual unwind run AFTER the kernel return. */
#if defined(__aarch64__)
extern int hd_enter(Context *, const void *, Reverse *);
extern void hd_exit_gate(void), hd_fault_return(void);
static void fault_handler(int sig, siginfo_t *si, void *raw) {
    struct thread *t = current();
    struct entry *e = t ? top(t) : NULL;
    ucontext_t *uc = raw;
    if (e && si && si->si_code > 0 && !t->pending_signal && uc &&
        uc->uc_mcontext.regs[28] == (uintptr_t)&t->mt.ctx) {
        const struct aotx_aot_view *v = &e->module->view;
        Reverse *r = &t->mt.rev_stack.frames[t->mt.rev_stack.depth-1];
        uint64_t root = r->native_return_sp;
        if (root && uc->uc_mcontext.pc - (uintptr_t)v->rx_base < v->code_size) {
            volatile char marker;
            int alt = (uintptr_t)&marker - (uintptr_t)t->mt.alt_stack < sizeof(t->mt.alt_stack);
            int ok = aotx_w3_1_reconstruct_from_sig(v,&t->mt.ctx,sig,si,uc,alt,&t->mt.fault_snap);
            t->pending_signal = ok ? -sig : sig;
            uc->uc_mcontext.sp = root;
            uc->uc_mcontext.regs[29] = root;
            uc->uc_mcontext.pc = (uintptr_t)hd_fault_return;
            return;
        }
    }
    const struct sigaction *old = sig == SIGBUS ? &process.old_bus : &process.old_segv;
    if (old->sa_handler == SIG_DFL || old->sa_handler == SIG_IGN) _exit(128+sig);
    if (old->sa_flags & SA_SIGINFO) old->sa_sigaction(sig,si,raw);
    else old->sa_handler(sig);
}
static int install_handlers(void) {
    struct sigaction sa = {.sa_sigaction=fault_handler,.sa_flags=SA_SIGINFO|SA_ONSTACK};
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask,SIGSEGV);
    sigaddset(&sa.sa_mask,SIGBUS);
    if (sigaction(SIGSEGV,&sa,&process.old_segv)) return -errno;
    if (sigaction(SIGBUS,&sa,&process.old_bus)) {
        int rc = -errno;
        sigaction(SIGSEGV,&process.old_segv,NULL);
        return rc;
    }
    return 0;
}
static void uninstall_handlers(void) {
    sigaction(SIGBUS,&process.old_bus,NULL);
    sigaction(SIGSEGV,&process.old_segv,NULL);
}
#else
static int install_handlers(void) { return 0; }
static void uninstall_handlers(void) {}
#endif

/* Host side of the process boundary. A nonzero requested address is only
 * a hint to mmap: fail rather than MAP_FIXED over Wine or an existing DLL. */
static int place_arena(uintptr_t at) {
    struct aotx_vmem_arena *vm = &process.vm;
    if (!at || at == (uintptr_t)vm->guest_base) return 0;
    size_t n = vm->total_bytes + vm->host_granule;
    if (at % vm->host_granule || at > UINTPTR_MAX-n) return -EINVAL;
    void *base = mmap((void *)at,n,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (base == MAP_FAILED) return -errno;
    if ((uintptr_t)base != at) { munmap(base,n); return -EADDRINUSE; }
    /* Replace only our own just-reserved pages, retaining the trailing guard. */
    if (mmap(base,vm->total_bytes,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_SHARED,vm->fd,0)==MAP_FAILED) {
        int rc = -errno;
        munmap(base,n);
        return rc;
    }
    munmap(vm->raw_reserve,vm->raw_reserve_size);
    vm->raw_reserve = base;
    vm->raw_reserve_size = n;
    vm->guest_base = base;
    return 0;
}
uint32_t aotx_hodll64_version(void) { return HODLL_VERSION; }
int aotx_hodll64_process_init(uintptr_t at, uint8_t **guest_base) {
    if (!guest_base) return -EINVAL;
    *guest_base = NULL;
    pthread_mutex_lock(&lifetime);
    int rc = -EALREADY;
    if (process.ready) goto out;
    if ((rc = aotx_vmem_create(&process.vm,HODLL_ARENA_SIZE,16384))) goto out;
    if ((rc = place_arena(at)) || (rc = aotx_mt_veh_init(&process.veh))) goto fail_vm;
    if ((rc = install_handlers())) {
        aotx_mt_veh_destroy(&process.veh);
        goto fail_vm;
    }
    atomic_store_explicit(&process.module_epoch, 1, memory_order_seq_cst);
    process.ready = 1;
    *guest_base = process.vm.guest_base;
    goto out;
fail_vm:
    aotx_vmem_destroy(&process.vm);
out:
    pthread_mutex_unlock(&lifetime);
    return rc;
}
int aotx_hodll64_process_shutdown(void) {
    pthread_mutex_lock(&lifetime);
    int rc = !process.ready ? -EINVAL : process.attached ? -EBUSY : 0;
    if (!rc) {
        pthread_rwlock_wrlock(&registry);
        bump_module_epoch();
        uninstall_handlers();
        for (unsigned i = 0; i < MODULE_LIMIT; ++i) {
            drop_aot(&process.modules[i]);
            process.modules[i].size = 0;
        }
        pthread_rwlock_unlock(&registry);
        aotx_mt_veh_destroy(&process.veh);
        aotx_vmem_destroy(&process.vm);
        process.ready = 0;
    }
    pthread_mutex_unlock(&lifetime);
    return rc;
}

/* A bounded read-only fetch window. A 16K host page may be PROT_NONE even
 * when this 4K virtual subpage is RX. Never expose the RW alias as guest
 * data; the mock Stage 1 data region is the checked guest stack only. */
static enum aotx_s1_status step(struct aotx_smc_tracker *smc, Context *ctx,
                                uint64_t *rip, void *user) {
    (void)user;
    struct aotx_s1_engine *eng = smc->eng;
    const struct module *m = top((struct thread *)ctx)->module;
    uint64_t start = *rip;
    uint64_t offset = start - m->base;
    if (offset >= m->size) {
        eng->last_ntstatus = AOTX_STATUS_ACCESS_VIOLATION_42;
        return AOTX_S1_ERR_BOUNDS;
    }
    size_t span = m->size - offset < 15 ? m->size - offset : 15;
    while (span && aotx_vmem_peek_exec_span(smc->vmem, start, span)) --span;
    if (!span) return AOTX_S1_ERR_BOUNDS;
    uint64_t fetch = (uintptr_t)alias(start);
    if (aotx_s1_add_region(eng, fetch, span, AOTX_S1_MEM_EXEC)) return AOTX_S1_ERR_INTERNAL;
    eng->fetch_bias = fetch - start;
    eng->fetch_fault_rip = 0;
    enum aotx_s1_status rc = aotx_s1_step_interp(eng, ctx, rip);
    eng->fetch_bias = 0;
    --eng->region_count;
    /* W5-F3: Charge one-shot GUARD/AV only when decoding actually crossed into
     * the next subpage inside this module (preserving W4-2-F9 for non-crossing insns). */
    if (rc == AOTX_S1_ERR_BOUNDS && eng->fetch_fault_rip == start + span &&
        offset + span < m->size) {
        uint32_t nt = 0;
        aotx_vmem_check_exec_span(smc->vmem, eng->fetch_fault_rip, 1, &nt);
        eng->last_ntstatus = nt ? nt : AOTX_STATUS_ACCESS_VIOLATION_42;
    }
    return rc;
}
#if defined(__aarch64__)
static void record_deopt(Context *ctx, uint64_t rip, uint32_t reason) {
    struct entry *e = top((struct thread *)ctx);
    if (e) { e->deopt_rip = rip; e->reason = reason; }
}
#endif
int aotx_hodll64_thread_attach(void *teb, uint32_t slots, Context **out) {
    if (!out) return -EINVAL;
    *out = NULL;
    if (!teb) return -EINVAL;
    pthread_mutex_lock(&lifetime);
    int rc = -ENODEV;
    if (!process.ready) goto done;
    if (current()) { rc = -EALREADY; goto done; }
    struct thread *t;
    rc = posix_memalign((void **)&t,_Alignof(struct thread),sizeof(*t));
    if (rc) { rc = -rc; goto done; }
    memset(t,0,sizeof(*t));
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    rc = aotx_mt_thread_init(&t->mt,tid,(uintptr_t)teb,&process.vm,65536,slots,NULL,0);
    if (rc) { free(t); goto done; }
    t->ymm = aotx_ymm_init();
    t->mt.s1_eng.ymm_ext = &t->ymm;
    Context *ctx = &t->mt.ctx;
    ctx->gs_base = (uintptr_t)teb;
    ctx->l1_icache_ptr = (uintptr_t)t->l1;
    for (unsigned i = 0; i < 1024; ++i) t->l1[i].va = i^1u;
#if defined(__aarch64__)
    ctx->dispatch_slow_fn = (uintptr_t)hd_exit_gate;
    ctx->deopt_stage1_fn = (uintptr_t)record_deopt;
#endif
    ctx->smc_epoch = t->mt.smc.smc_epoch;
    /* Keep W4-2's stack region and enforce identical bounds in Stage 1B JIT (W5-F1). */
    t->mt.s1_eng.region_count = 1;
    t->mt.s1_eng.jit_enforce_data_bounds = 1;
    t->mt.s1_eng.jit_data_base = t->mt.s1_eng.regions[0].base;
    t->mt.s1_eng.jit_data_size = t->mt.s1_eng.regions[0].size;
    t->mt.s1_eng.jit_alias_base = (uintptr_t)process.vm.rw_alias;
    t->mt.s1_eng.jit_alias_size = process.vm.total_bytes;
    t->mt.s1_eng.jit_guest_base = (uintptr_t)process.vm.guest_base;
    t->mt.smc.step_interp_hook = step;
    process.attached++;
    *out = ctx;
done:
    pthread_mutex_unlock(&lifetime);
    return rc;
}
int aotx_hodll64_thread_detach(Context *ctx) {
    struct thread *t = current();
    if (!t || ctx != &t->mt.ctx) return -EINVAL;
    if (t->mt.rev_stack.depth || t->pending_signal) return -EBUSY;
    /* Check restoration before freeing an alt stack that might still be live. */
    if (sigaltstack(&t->mt.old_altstack,NULL)) return -errno;
    t->mt.altstack_installed = 0;
    pthread_mutex_lock(&lifetime);
    aotx_mt_thread_destroy(&t->mt);
    free(t);
    --process.attached;
    pthread_mutex_unlock(&lifetime);
    return 0;
}

uint64_t aotx_hodll64_register_veh(int first, aotx_mt_veh_fn fn, void *user) {
    return current() ? aotx_mt_veh_add(&process.veh,first,fn,user) : 0;
}
int aotx_hodll64_unregister_veh(uint64_t handle) {
    return current() ? aotx_mt_veh_remove(&process.veh,handle) : 0;
}
int aotx_hodll64_dispatch_fault(Context *ctx) {
    struct thread *t = current();
    if (!t || ctx != &t->mt.ctx || !top(t) || !t->pending_signal) return -EINVAL;
    int sig = t->pending_signal;
    t->pending_signal = 0;
    const struct aotx_fault_snapshot *s = &t->mt.fault_snap;
    if (sig < 0 || !s->valid || !s->found_safepoint) return -EFAULT;
    struct hodll_stats *stats = &t->stats;
    stats->signals++;
    stats->last_signo = sig;
    stats->altstack_signals += s->ran_on_altstack;
    stats->last_fault_rip = s->guest_rip;
    stats->last_fault_va = s->exception_info[1];
    stats->last_map_version = s->map_version;
    stats->last_status = s->ntstatus;
    memcpy(ctx->spill_gpr,s->gpr,sizeof(s->gpr));
    memcpy(ctx->spill_xmm,s->xmm,sizeof(s->xmm));
    ctx->eflags_mat = s->eflags;
    ctx->df_flag = (s->eflags >> 10) & 1;
    ctx->mxcsr = s->mxcsr;
    ctx->cf_style = AOTX_CF_DIRTY;
    stats->veh_dispatches++;
    if (aotx_mt_veh_dispatch(&process.veh,&t->mt,s->ntstatus,s->exception_info[1],
                              s->exception_info[0] == 1) == -1)
        return -ENOTSUP; /* no native continuation into a released AOT frame */
#if defined(__aarch64__)
    struct module *m = top(t)->module;
    Reverse *r = &t->mt.rev_stack.frames[t->mt.rev_stack.depth-1];
    struct aotx_win64_context wc = {.Rip=s->guest_rip,.EFlags=s->context_eflags,.MxCsr=s->mxcsr};
    memcpy((uint8_t *)&wc+offsetof(struct aotx_win64_context,Rax),s->gpr,sizeof(s->gpr));
    memcpy(wc.Xmm,s->xmm,sizeof(s->xmm));
    uint64_t lo = (uintptr_t)t->mt.guest_stack;
    for (unsigned i = 0; i < 64; ++i) {
        if (wc.Rip < m->base || wc.Rip-m->base >= m->size) break;
        const struct aotx_runtime_function *rf = NULL;
        uint64_t before = wc.Rsp, handler = 0;
        int rc = aotx_w3_2_virtual_unwind(alias(m->base),m->base,m->size,lo,
                                          lo+sizeof(t->mt.guest_stack),&wc,NULL,
                                          &handler,NULL,NULL,&rf,NULL);
        if (rc != AOTX_UNWIND_OK || wc.Rsp <= before) break;
        stats->seh_frames++;
        stats->pdata_frames += rf != NULL;
        if (handler) return -ENOTSUP; /* do not skip a language handler */
        if (wc.Rip == r->sentinel_ret_va) {
            stats->last_sentinel = wc.Rip;
            stats->boundary_stops++;
            return HODLL_BOUNDARY;
        }
    }
#endif
    return -EFAULT;
}

int aotx_hodll64_exit_thunk(Context *ctx, uint32_t id) {
    struct thread *t = current();
    if (!t || ctx != &t->mt.ctx) return -EINVAL;
    struct entry *e = top(t);
    if (!e || e->in_callback || id >= e->exits.count) return -ENOSYS;
    /* The guest register file is live across arbitrary re-entry. Only RAX is
     * an output; the SMC cursor is process progress, not guest register state. */
    Context saved = *ctx;
    aotx_ymm_ext_t saved_ymm = t->ymm;
    uint64_t result = 0;
    e->in_callback = 1;
    ++t->stats.exits;
    int rc = e->exits.invoke(ctx,id,e->exits.user,&result);
    e->in_callback = 0;
    *ctx = saved;
    t->ymm = saved_ymm;
    ctx->smc_epoch = t->mt.smc.smc_epoch;
    if (!rc) ctx->spill_gpr[0] = result;
    return rc;
}

static int run_stage1(struct thread *t, uint64_t rip, uint64_t sentinel) {
    struct aotx_s1_engine *eng = &t->mt.s1_eng;
    /* Reset the step budget, NOT the hot set or JIT, between entries. */
    eng->steps_executed = 0;
    eng->last_ntstatus = 0;
    eng->root_ret_va = sentinel;
    ++t->stats.stage1_deopts;
    enum aotx_s1_status status = aotx_smc_run(&t->mt.smc,&t->mt.ctx,rip);
    if (status != AOTX_S1_OK) {
        if (eng->last_ntstatus) t->stats.last_status = eng->last_ntstatus;
        return status == AOTX_S1_ERR_BOUNDS ? -EFAULT : -ENOTSUP;
    }
    return eng->last_rip == sentinel ? 0 : -EPROTO;
}
static int run_entry(struct thread *t, struct entry *e, Reverse *r,
                     const struct resolved_entry *res) {
    uint64_t rip = r->callback_guest_va;
#if defined(__aarch64__)
    if (res->is_aot && res->aot_rx_pc) {
        ++t->stats.aot_hits;
        int rc = hd_enter(&t->mt.ctx, res->aot_rx_pc, r);
        if (t->pending_signal) return aotx_hodll64_dispatch_fault(&t->mt.ctx);
        if (!e->reason) return rc;
        if (e->deopt_rip - e->module->base >= e->module->size) return -ENOTSUP;
        rip = e->deopt_rip;
    }
#else
    (void)e;
    (void)res;
#endif
    return run_stage1(t,rip,r->sentinel_ret_va);
}
int aotx_hodll64_enter_x64(Context *ctx, uint64_t rip, const struct hodll_exits *exits) {
    struct thread *t = current();
    if (!t || ctx != &t->mt.ctx || ctx->magic != AOTX_CTX_MAGIC ||
        ctx->abi_version != AOTX_ABI_VERSION ||
        (exits && (exits->version != HODLL_VERSION || !exits->invoke || exits->count > HODLL_THUNK_COUNT)))
        return -EINVAL;
    struct aotx_w3_2_rev_stack *rs = &t->mt.rev_stack;
    unsigned depth = rs->depth;
    if (depth >= MAX_DEPTH) { ++t->stats.overflows; return -EOVERFLOW; }
    if (depth && !top(t)->in_callback) return -EBUSY;
    uint64_t old = ctx->spill_gpr[4], lo = (uintptr_t)t->mt.guest_stack;
    if (old < lo+1024 || old > lo+sizeof(t->mt.guest_stack)-40 || old%16 != 8) return -ERANGE;
    uint64_t rsp = depth ? old - 64 : old; /* distinct return word + Win64 home space */
    struct resolved_entry res;
    int pin_rc = resolve_and_pin(t, rip, &res);
    if (pin_rc) return pin_rc;
    struct module *m = res.module;
    struct entry *e = &t->entries[depth];
    *e = (struct entry){.module=m};
    if (exits) e->exits = *exits;
    Reverse *r = &rs->frames[depth];
    *r = (Reverse){AOTX_W3_2_REV_SENTINEL_BASE + 16*depth, old, rip, 0};
    uint64_t saved_word;
    memcpy(&saved_word,(void *)(uintptr_t)rsp,8);
    memcpy((void *)(uintptr_t)rsp,&r->sentinel_ret_va,8);
    ctx->spill_gpr[4] = rsp;
    ++rs->depth;
    ++rs->total_calls;
    if (rs->peak_depth < rs->depth) rs->peak_depth = rs->depth;
    int rc = run_entry(t,e,r,&res);
    if (!rc && ctx->spill_gpr[4] != rsp+8) rc = -EPROTO;
    ctx->spill_gpr[4] = old;
    memcpy((void *)(uintptr_t)rsp,&saved_word,8);
    --rs->depth;
    *r = (Reverse){0};
    *e = (struct entry){0};
    unpin(m);
    return rc;
}
int aotx_hodll64_get_stats(struct hodll_stats *out) {
    struct thread *t = current();
    if (!t || !out) return -EINVAL;
    *out = t->stats;
    out->depth = t->mt.rev_stack.depth;
    out->peak_depth = t->mt.rev_stack.peak_depth;
    out->jit_hits = t->mt.s1_eng.jit_hits;
    out->jit_compiles = t->mt.jit_cache.compiles;
    out->interp_steps = t->mt.s1_eng.interp_blocks;
    out->invalidations = t->mt.smc.invalidations;
    out->local_epoch = t->mt.smc.local_seen_epoch;
    out->domain_epoch = atomic_load_explicit(&process.vm.domain.global_epoch,memory_order_acquire);
    return 0;
}
