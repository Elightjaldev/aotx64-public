#define _GNU_SOURCE
#include "w5_2_wine_bridge.h"
#include "w5_maps.h"
#include <dlfcn.h>
#include <elf.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Both supported targets are little endian. Do not dereference unaligned
 * typed pointers in PE, ELF or DXBC data. */
static uint32_t rd32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static void put32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, sizeof(v));
}

/* DXBC uses the MD5 compression function (RFC 1321), but NOT the ordinary
 * MD5 padding or message length. This is a legacy file-format checksum. */
static void md5_block(uint32_t h[4], const uint8_t *p) {
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    static const uint8_t rotate[] = {7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21};
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t x, index;
        if (i < 16) {
            x = (b & c) | (~b & d);
            index = i;
        } else if (i < 32) {
            x = (b & d) | (c & ~d);
            index = 5 * i + 1;
        } else if (i < 48) {
            x = b ^ c ^ d;
            index = 3 * i + 5;
        } else {
            x = c ^ (b | ~d);
            index = 7 * i;
        }
        x += a + k[i] + rd32(p + 4 * (index & 15));
        unsigned r = rotate[(i / 16) * 4 + i % 4];
        a = d;
        d = c;
        c = b;
        b += (x << r) | (x >> (32 - r));
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}
static void dxbc_digest(const uint8_t *data, size_t n, uint32_t out[4]) {
    uint32_t h[] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
    uint32_t bits = (uint32_t)(n * 8);
    while (n >= 64) {
        md5_block(h, data);
        data += 64;
        n -= 64;
    }
    uint8_t block[64] = {0};
    if (n >= 56) {
        memcpy(block, data, n);
        block[n] = 0x80;
        md5_block(h, block);
        memset(block, 0, sizeof(block));
    } else {
        memcpy(block + 4, data, n);
        block[4 + n] = 0x80;
    }
    put32(block, bits);
    put32(block + 60, (bits >> 2) | 1);
    md5_block(h, block);
    memcpy(out, h, sizeof(h));
}

#ifndef W52C_RUNNER
static uint16_t rd16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint64_t rd64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static bool span(size_t n, uint64_t off, uint64_t len) {
    return off <= n && len <= n - off;
}
static bool signature(const uint8_t *p, size_t len) {
    if (len < 8 || rd32(p + 4) != 8) return false;
    size_t count = rd32(p);
    if (!count || count > (len - 8) / 24) return false;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *item = p + 8 + i * 24;
        size_t name = rd32(item);
        if (name < 8 + count * 24 || name >= len || !p[name] || !memchr(p + name, 0, len - name) ||
            !item[20] || item[20] > 15)
            return false;
    }
    return true;
}
/* Strict profile of the two SM4.0 shaders. The token walk checks instruction
 * boundaries; actual opcode semantics are checked by Create*Shader, not here. */
bool aotx_wine_dxbc(const void *blob, size_t n, enum wb_shader stage) {
    const uint8_t *p = blob;
    if (!p || n < 32 || n > UINT32_MAX / 8 || n % 4 || memcmp(p, "DXBC", 4) || rd32(p + 20) != 1 ||
        rd32(p + 24) != n || (stage != WB_VERTEX && stage != WB_PIXEL))
        return false;
    unsigned chunks = rd32(p + 28), seen = 0;
    if (!chunks || chunks > 32 || 32 + 4 * chunks > n) return false;
    size_t off = 32 + 4 * chunks;
    for (unsigned i = 0; i < chunks; ++i) {
        if (rd32(p + 32 + 4 * i) != off || !span(n, off, 8)) return false;
        const uint8_t *tag = p + off, *body = tag + 8;
        size_t len = rd32(tag + 4);
        if (!len || len % 4 || !span(n, off + 8, len)) return false;
        unsigned bit;
        if (!memcmp(tag, "SHDR", 4)) {
            bit = 1;
            if (len < 12 || rd32(body) != (((uint32_t)stage << 16) | 0x40) || rd32(body + 4) != len / 4)
                return false;
            for (size_t pos = 8; pos < len;) {
                unsigned size = ((rd32(body + pos) >> 24) & 127) * 4;
                if (!size || size > len - pos) return false;
                pos += size;
            }
            if (rd32(body + len - 4) != 0x0100003e) return false; /* ret */
        } else if (!memcmp(tag, "ISGN", 4) || !memcmp(tag, "OSGN", 4)) {
            bit = tag[0] == 'I' ? 2 : 4;
            if (!signature(body, len)) return false;
        } else if (!memcmp(tag, "RDEF", 4)) {
            bit = 8;
            if (len < 28 || rd32(body + 16) != (stage == WB_PIXEL ? 0xffff0400u : 0xfffe0400u))
                return false;
        } else if (!memcmp(tag, "STAT", 4))
            bit = 16;
        else
            return false;
        if (seen & bit) return false;
        seen |= bit;
        off += 8 + len;
    }
    uint32_t hash[4];
    dxbc_digest(p + 20, n - 20, hash);
    return off == n && (seen & 7) == 7 && !memcmp(hash, p + 4, sizeof(hash));
}

/* ELF: resolve DT_STRTAB through a file-backed PT_LOAD. A string search
 * cannot distinguish DT_NEEDED from debug data or a decoy in .rodata. */
static void classify_elf(struct wb_binary *r, const uint8_t *p, size_t n) {
    if (n < 64 || p[EI_CLASS] != ELFCLASS64 || p[EI_DATA] != ELFDATA2LSB || p[EI_VERSION] != 1 ||
        (rd16(p + 16) != ET_DYN && rd16(p + 16) != ET_EXEC))
        return;
    r->elf = true;
    r->machine = rd16(p + 18);
    uint64_t ph = rd64(p + 32), dyn = 0, size = 0, str = 0, bytes = 0;
    unsigned count = rd16(p + 56);
    if (rd16(p + 54) != 56 || count > 1024 || !span(n, ph, 56 * count)) return;
    bool linker = false, libc = false, executable = false;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *seg = p + ph + i * 56;
        uint64_t off = rd64(seg + 8), len = rd64(seg + 32);
        if (!span(n, off, len)) return;
        switch (rd32(seg)) {
        case PT_LOAD:
            if ((rd32(seg + 4) & PF_X) && len) executable = true;
            break;
        case PT_INTERP:
            if (!len || p[off + len - 1]) return;
            if (strstr((const char *)p + off, "ld-linux"))
                r->glibc = true;
            else if (!strcmp((const char *)p + off, "/system/bin/linker64") ||
                     !strcmp((const char *)p + off, "/apex/com.android.runtime/bin/linker64"))
                linker = true;
            else
                return;
            break;
        case PT_DYNAMIC:
            if (size || len % 16) return;
            dyn = off;
            size = len;
            break;
        }
    }
    uint64_t end = dyn;
    for (; end < dyn + size && rd64(p + end) != DT_NULL; end += 16) {
        if (rd64(p + end) == DT_STRTAB) str = rd64(p + end + 8);
        if (rd64(p + end) == DT_STRSZ) bytes = rd64(p + end + 8);
    }
    if (end == dyn + size || !str || !bytes) return;
    const uint8_t *strings = NULL;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *seg = p + ph + i * 56;
        uint64_t va = rd64(seg + 16);
        if (rd32(seg) == PT_LOAD && str >= va && span(rd64(seg + 32), str - va, bytes)) {
            strings = p + rd64(seg + 8) + (str - va);
            break;
        }
    }
    if (!strings) return;
    for (uint64_t off = dyn; off < end; off += 16) {
        if (rd64(p + off) != DT_NEEDED) continue;
        uint64_t idx = rd64(p + off + 8);
        if (idx >= bytes || !memchr(strings + idx, 0, bytes - idx)) return;
        const char *name = (const char *)strings + idx;
        if (!strcmp(name, "libc.so")) libc = true;
        if (!strcmp(name, "libc.so.6") || !strcmp(name, "libdl.so.2") ||
            !strcmp(name, "libpthread.so.0") || !strcmp(name, "libm.so.6"))
            r->glibc = true;
    }
    r->bionic = executable && (libc || linker) && !r->glibc;
}

struct pe_sections {
    const uint8_t *file, *table;
    unsigned count;
};
static const uint8_t *rva(const struct pe_sections *s, uint32_t va, size_t bytes, bool code) {
    for (unsigned i = 0; i < s->count; ++i) {
        const uint8_t *sec = s->table + 40 * i;
        uint32_t base = rd32(sec + 12);
        if (va < base || !span(rd32(sec + 16), va - base, bytes) ||
            !span(rd32(sec + 8), va - base, bytes))
            continue;
        if (code && !(rd32(sec + 36) & 0x20000000u)) return NULL;
        return s->file + rd32(sec + 20) + (va - base);
    }
    return NULL;
}
/* Final ARM64EC DLLs can use IMAGE_FILE_MACHINE_AMD64. Only accept that
 * envelope with an in-image load-config VA and an actual ARM64EC code range.
 * A bare 8664, a CHPE string or an arbitrary nonzero pointer never suffice. */
static bool arm64ec_map(const struct pe_sections *s, const uint8_t *opt, size_t opt_size) {
    if (opt_size < 200 || rd32(opt + 108) <= 10 || rd32(opt + 196) < 208) return false;
    const uint8_t *cfg = rva(s, rd32(opt + 192), 208, false);
    if (!cfg || rd32(cfg) < 208 || rd32(cfg) > rd32(opt + 196)) return false;
    uint64_t ptr = rd64(cfg + 200), base = rd64(opt + 24);
    if (!base || ptr <= base || ptr - base > UINT32_MAX) return false;
    const uint8_t *meta = rva(s, (uint32_t)(ptr - base), 80, false);
    if (!meta || !rd32(meta) || rd32(meta) > 2 ||
        (rd32(meta) == 2 && !rva(s, (uint32_t)(ptr - base), 92, false)))
        return false;
    uint32_t regions = rd32(meta + 8);
    if (!regions || regions > 65536) return false;
    const uint8_t *ranges = rva(s, rd32(meta + 4), regions * 8, false);
    if (!ranges) return false;
    bool ec = false;
    for (unsigned i = 0; i < regions; ++i) {
        uint32_t start = rd32(ranges + 8 * i), len = rd32(ranges + 8 * i + 4);
        unsigned type = start & 3;
        if (type == 3 || !len || !rva(s, start & ~3u, len, true)) return false;
        if (type == 1 && !(len % 4)) ec = true; /* ARM64EC, not AMD64 or pure ARM64 */
    }
    return ec;
}
struct wb_binary aotx_wine_classify(const void *file, size_t n) {
    struct wb_binary r = {0};
    const uint8_t *p = file;
    if (!p || n < 64) return r;
    if (!memcmp(p, ELFMAG, SELFMAG)) {
        classify_elf(&r, p, n);
        return r;
    }
    uint32_t nt = rd32(p + 60);
    if (rd16(p) != 0x5a4d || nt < 64 || !span(n, nt, 24) || rd32(p + nt) != 0x4550) return r;
    const uint8_t *h = p + nt;
    r.machine = rd16(h + 4);
    unsigned count = rd16(h + 6), opt_size = rd16(h + 20);
    const uint8_t *opt = h + 24;
    if (!count || count > 96 || opt_size < 112 || !span(n, nt, 24 + opt_size + 40 * count) ||
        rd16(opt) != 0x20b)
        return r;
    r.pe64 = true;
    r.dll = (rd16(h + 22) & 0x2002) == 0x2002;
    struct pe_sections s = {p, opt + opt_size, count};
    bool code = false;
    for (unsigned i = 0; i < count; ++i) {
        const uint8_t *sec = s.table + 40 * i;
        if (!span(n, rd32(sec + 20), rd32(sec + 16)) ||
            !span(rd32(opt + 56), rd32(sec + 12), rd32(sec + 8)))
            return r;
        if ((rd32(sec + 36) & 0x20000000u) && rd32(sec + 16) >= 4 && rd32(sec + 8) >= 4) code = true;
    }
    r.chpe = arm64ec_map(&s, opt, opt_size);
    r.arm64ec = r.dll && code &&
                (r.machine == 0xa641 ||
                 ((r.machine == 0x8664 || r.machine == 0xaa64 || r.machine == 0xa64e) && r.chpe));
    return r;
}

struct wb_window {
    uint64_t hwnd, cookie;
    VkInstance instance;
    VkSurfaceKHR surface;
    PFN_vkDestroySurfaceKHR destroy;
};
struct wb_session {
    void *lib;
    struct wb_hodll hd;
    aotx_icd_t icd;
    aotx_hwnd_table_t table;
    struct wb_window slots[AOTX_WINDOWS];
    unsigned samples;
    const char *profile;
    char engine[8];
};
const struct wb_hodll *aotx_wine_hodll(const struct wb_session *s) {
    return s && s->lib ? &s->hd : NULL;
}
const aotx_icd_t *aotx_wine_icd(const struct wb_session *s) {
    return s ? &s->icd : NULL;
}

bool aotx_wine_close(struct wb_session *s) {
    if (!s) return true;
    for (unsigned i = 0; i < AOTX_WINDOWS; ++i)
        if (s->slots[i].cookie) return false;
    aotx_icd_close(&s->icd);
    if (s->lib) dlclose(s->lib);
    free(s);
    return true;
}
struct wb_session *aotx_wine_open(const struct wb_options *o) {
    if (!o || (o->profile != AOTX_ICD_SYSTEM && o->profile != AOTX_ICD_CUSTOM_PATH)) return NULL;
    struct wb_session *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->profile = o->profile == AOTX_ICD_SYSTEM ? "system" : "custom";
    if (o->hodll64) {
        strcpy(s->engine, "aotx64");
        if (!*o->hodll64 || !(s->lib = dlopen(o->hodll64, RTLD_NOW | RTLD_LOCAL))) goto fail;
#define LOAD(name)                                                                                     \
    do {                                                                                               \
        s->hd.name = (__typeof__(s->hd.name))dlsym(s->lib, "aotx_hodll64_" #name);                     \
        if (!s->hd.name) goto fail;                                                                    \
    } while (0);
        WB_HODLL_API(LOAD)
#undef LOAD
        if (s->hd.version() != HODLL_VERSION) goto fail;
    }
    if (!aotx_icd_open(&s->icd, o->profile, o->icd_path, o->validation, o->require_wsi)) goto fail;
    return s;
fail:
    aotx_wine_close(s);
    return NULL;
}
struct wb_session *aotx_wine_open_env(void) {
    const char *profile = getenv("AOTX_ICD_PROFILE"), *engine = getenv("AOTX_ENGINE");
    struct wb_options o = {.require_wsi = true, .profile = AOTX_ICD_SYSTEM};
    if (!engine || !strcmp(engine, "aotx64")) {
        o.hodll64 = getenv("AOTX_HODLL64");
        if (!o.hodll64) return NULL;
    } else if (strcmp(engine, "fex") && strcmp(engine, "box64") && strcmp(engine, "armor"))
        return NULL;
    if (profile && !strcmp(profile, "turnip")) {
        o.profile = AOTX_ICD_CUSTOM_PATH;
        o.icd_path = getenv("AOTX_TURNIP_SO");
    } else if (profile && strcmp(profile, "system"))
        return NULL;
    struct wb_session *s = aotx_wine_open(&o);
    if (s && engine) strcpy(s->engine, engine); /* only the four tokens above */
    if (s && o.profile == AOTX_ICD_CUSTOM_PATH) s->profile = "turnip";
    return s;
}

uint64_t aotx_wine_bind(struct wb_session *s, uint64_t hwnd, struct ANativeWindow *window) {
    if (!s || !hwnd || !window) return 0;
    for (unsigned i = 0; i < AOTX_WINDOWS; ++i)
        if (s->slots[i].hwnd == hwnd) return 0;
    uint64_t cookie = aotx_hwnd_add(&s->table, window);
    if (cookie) s->slots[(uint32_t)cookie - 1] = (struct wb_window){.hwnd = hwnd, .cookie = cookie};
    return cookie;
}
static struct wb_window *lookup(struct wb_session *s, uint64_t cookie) {
    if (!s || !aotx_hwnd_lookup(&s->table, cookie)) return NULL;
    return &s->slots[(uint32_t)cookie - 1];
}
bool aotx_wine_unbind(struct wb_session *s, uint64_t hwnd, uint64_t cookie) {
    struct wb_window *w = lookup(s, cookie);
    if (!w || w->hwnd != hwnd || w->surface || !aotx_hwnd_remove(&s->table, cookie)) return false;
    *w = (struct wb_window){0};
    return true;
}
VkResult aotx_wine_surface(struct wb_session *s, uint64_t hwnd, uint64_t cookie, VkInstance instance,
                           VkSurfaceKHR *surface) {
    if (!surface) return VK_ERROR_INITIALIZATION_FAILED;
    *surface = VK_NULL_HANDLE;
    struct wb_window *w = lookup(s, cookie);
    if (!w || w->hwnd != hwnd) return VK_ERROR_SURFACE_LOST_KHR;
    if (w->surface) return VK_ERROR_NATIVE_WINDOW_IN_USE_KHR;
    if (!s->icd.wsi || !instance || !s->icd.fn.GetInstanceProcAddr)
        return VK_ERROR_INITIALIZATION_FAILED;
    PFN_vkGetInstanceProcAddr gipa = s->icd.fn.GetInstanceProcAddr;
    PFN_vkCreateAndroidSurfaceKHR create =
        (PFN_vkCreateAndroidSurfaceKHR)gipa(instance, "vkCreateAndroidSurfaceKHR");
    PFN_vkDestroySurfaceKHR destroy = (PFN_vkDestroySurfaceKHR)gipa(instance, "vkDestroySurfaceKHR");
    if (!create || !destroy) return VK_ERROR_EXTENSION_NOT_PRESENT;
    VkAndroidSurfaceCreateInfoKHR ci = {.sType = VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR,
                                        .window = aotx_hwnd_lookup(&s->table, cookie)};
    VkSurfaceKHR result = VK_NULL_HANDLE;
    VkResult rc = create(instance, &ci, NULL, &result);
    if (rc != VK_SUCCESS) return rc;
    if (!result) return VK_ERROR_INITIALIZATION_FAILED;
    w->instance = instance;
    w->destroy = destroy;
    *surface = w->surface = result;
    return VK_SUCCESS;
}
bool aotx_wine_drop_surface(struct wb_session *s, uint64_t cookie, VkSurfaceKHR surface) {
    struct wb_window *w = lookup(s, cookie);
    if (!w || !surface || w->surface != surface) return false;
    w->destroy(w->instance, surface, NULL);
    w->instance = VK_NULL_HANDLE;
    w->surface = VK_NULL_HANDLE;
    w->destroy = NULL;
    return true;
}
/* For external acceptance, require executable mappings of the exact native
 * files transferred to the run directory, not just a successful wine exit.
 * Do not infer the driver from a GPU model or an environment variable. */
struct evidence {
    bool dxgi, d3d11, engine, turnip;
};
static bool mapped(const char *line, const char *env) {
    const char *path = strchr(line, '/'), *expected = getenv(env);
    return path && expected && !strcmp(path, expected);
}
static bool bridge_owns_mapping(uint64_t lo, uint64_t hi, const char perms[5],
                                const char *line, void *user) {
    (void)lo; (void)hi; (void)perms; (void)user;
    const char *name = strrchr(line, '/');
    return strstr(line, "[anon:aotx") != NULL || strstr(line, "/memfd:aotx") != NULL ||
           (name && (!strncmp(name, "/libaotx_", 9) || !strncmp(name, "/w5_2c_", 7) ||
                     !strncmp(name, "/dx11_window_probe.", 19)));
}
static bool bridge_collect_ev(uint64_t lo, uint64_t hi, const char perms[5],
                              const char *line, void *user) {
    (void)lo; (void)hi;
    struct evidence *ev = user;
    if (ev && perms[2] == 'x') {
        ev->dxgi |= mapped(line, "AOTX_DXGI");
        ev->d3d11 |= mapped(line, "AOTX_D3D11");
        ev->engine |= mapped(line, "AOTX_HODLL64");
        ev->turnip |= mapped(line, "AOTX_TURNIP_SO");
    }
    return false;
}
static bool snapshot(aotx_maps_t *m, struct evidence *ev) {
    if (!m) return false;
    *m = (aotx_maps_t){0};
    struct aotx_wx_scan scan;
    /* W5-F7: Single-pass fail-closed scan counting ALL own & total W+X (rwxp/rwxs/-wxp/-wxs). */
    if (!aotx_scan_maps_path("/proc/self/maps", bridge_owns_mapping,
                             ev ? bridge_collect_ev : NULL, ev, &scan))
        return false;
    m->aotx_rwxp_count = scan.aotx_rwxp_count;
    m->aotx_wx_count = scan.aotx_wx_count;
    m->total_rwxp_count = scan.total_rwxp_count;
    m->total_rwxs_count = scan.total_rwxs_count;
    m->total_wx_count = scan.total_wx_count;
    memcpy(m->rwxp_maps_diag, scan.diag, sizeof(m->rwxp_maps_diag));
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return false;
    char line[4096];
    unsigned long kb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "VmRSS: %lu kB", &kb) == 1) break;
    }
    bool ok = !ferror(f) && kb > 0;
    fclose(f);
    m->rss_mb = (double)kb / 1024.0;
    return ok;
}
bool aotx_wine_snapshot(aotx_maps_t *m) {
    return snapshot(m, NULL);
}
bool aotx_wine_sample(struct wb_session *s, uint64_t cookie) {
    struct wb_window *w = lookup(s, cookie);
    if (!w || !w->surface) return false;
    aotx_maps_t m;
    struct evidence ev = {0};
    if (!snapshot(&m, &ev)) return false;
    bool loaded = ev.engine && ev.dxgi && ev.d3d11 && (strcmp(s->profile, "turnip") || ev.turnip);
    struct hodll_stats stats = {0};
    if (s->lib && s->hd.get_stats(&stats)) return false;
    int rc = printf(
        "{\"probe\":\"wine_bridge\",\"pid\":%d,\"sample\":%u,\"aot_hits\":%" PRIu64
        ",\"engine\":\"%s\",\"icd\":\"%s\",\"native_dlls\":%s,\"maps_scan_ok\":true"
        ",\"rss_mb\":%.3f,\"aotx_rwxp_count\":%u,\"aotx_wx_count\":%u"
        ",\"total_rwxp_count\":%u,\"total_rwxs_count\":%u,\"total_wx_count\":%u"
        ",\"rwxp_maps_diag\":\"%s\"}\n",
        (int)getpid(), ++s->samples, stats.aot_hits, s->engine, s->profile, loaded ? "true" : "false",
        m.rss_mb, m.aotx_rwxp_count, m.aotx_wx_count,
        m.total_rwxp_count, m.total_rwxs_count, m.total_wx_count, m.rwxp_maps_diag);
    return rc > 0 && !fflush(stdout) && !m.aotx_wx_count && !m.total_wx_count;
}

#else /* W52C_RUNNER: separate ELF; all public operations call the linked .so */
#include "w5_2_dx11_dxbc.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#ifdef __ANDROID__
#include <media/NdkImageReader.h>
#endif
#define CHECK(expr)                                                                                    \
    do {                                                                                               \
        if (!(expr)) {                                                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #expr);                            \
            exit(1);                                                                                   \
        }                                                                                              \
    } while (0)
#define BOOL(x) ((x) ? "true" : "false")

static const uint8_t *map_file(const char *path, size_t *n) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0);
    *n = (size_t)st.st_size;
    void *p = mmap(NULL, *n, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(!close(fd) && p != MAP_FAILED);
    return p;
}
static void check_image(const uint8_t *pe, size_t n) {
    struct wb_binary b = aotx_wine_classify(pe, n);
    CHECK(b.pe64 && !b.dll && b.machine == 0x8664 && !b.arm64ec);
    const void *vs = memmem(pe, n, probe_vs, sizeof(probe_vs));
    const void *ps = memmem(pe, n, probe_ps, sizeof(probe_ps));
    CHECK(vs && ps && aotx_wine_dxbc(vs, sizeof(probe_vs), WB_VERTEX) &&
          aotx_wine_dxbc(ps, sizeof(probe_ps), WB_PIXEL));
}
static void inspect(const char *path) {
    size_t n;
    const uint8_t *file = map_file(path, &n);
    struct wb_binary b = aotx_wine_classify(file, n);
    CHECK(!munmap((void *)file, n));
    printf("{\"machine\":\"0x%04x\",\"elf\":%s,\"bionic\":%s,\"glibc\":%s,\"pe64\":%s,"
           "\"dll\":%s,\"chpe_arm64ec\":%s,\"arm64ec\":%s}\n",
           b.machine, BOOL(b.elf), BOOL(b.bionic), BOOL(b.glibc), BOOL(b.pe64), BOOL(b.dll),
           BOOL(b.chpe), BOOL(b.arm64ec));
}
static void check_shader(const uint32_t *p, size_t n, enum wb_shader stage) {
    CHECK(aotx_wine_dxbc(p, n, stage));
    CHECK(!aotx_wine_dxbc(p, n, stage == WB_PIXEL ? WB_VERTEX : WB_PIXEL));
    for (size_t i = 0; i < n; ++i) CHECK(!aotx_wine_dxbc(p, i, stage));
    uint8_t *copy = malloc(n + 1);
    CHECK(copy);
    uint8_t *q = copy + 1; /* intentionally unaligned */
    memcpy(q, p, n);
    CHECK(aotx_wine_dxbc(q, n, stage));
    for (size_t i = 0; i < n; ++i) {
        q[i] ^= 1;
        CHECK(!aotx_wine_dxbc(q, n, stage));
        q[i] ^= 1;
    }
    /* Valid checksums over invalid lengths, overlaps, signatures, stage,
     * zero-length instructions and a truncated SHDR token stream. */
    size_t sh = rd32(q + 44) + 8;
    size_t offsets[] = {24, 28, 32, 36, rd32(q + 32) + 4, rd32(q + 32) + 16, sh, sh + 4, sh + 8};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        memcpy(q, p, n);
        put32(q + offsets[i], i == 3 ? rd32(q + 32) : i == 8 ? 0 : UINT32_MAX);
        uint32_t hash[4];
        dxbc_digest(q + 20, n - 20, hash);
        memcpy(q + 4, hash, 16);
        CHECK(!aotx_wine_dxbc(q, n, stage));
    }
    free(copy);
}
static void put16(uint8_t *p, uint16_t v) {
    memcpy(p, &v, 2);
}
static void put64(uint8_t *p, uint64_t v) {
    memcpy(p, &v, 8);
}
static void test_staging(void) {
    /* Synthetic PE32+ DLL: a single, fully file-backed executable section. */
    uint8_t pe[1024] = {0};
    put16(pe, 0x5a4d);
    put32(pe + 60, 64);
    uint8_t *h = pe + 64, *opt = h + 24, *sec = opt + 240;
    put32(h, 0x4550);
    put16(h + 4, 0x8664);
    put16(h + 6, 1);
    put16(h + 20, 240);
    put16(h + 22, 0x2002);
    put16(opt, 0x20b);
    put64(opt + 24, 0x180000000ull);
    put32(opt + 56, 8192);
    put32(opt + 108, 16);
    put32(sec + 8, 512);
    put32(sec + 12, 4096);
    put32(sec + 16, 512);
    put32(sec + 20, 512);
    put32(sec + 36, 0x60000020);
#define PE() aotx_wine_classify(pe, sizeof(pe))
    CHECK(PE().dll && !PE().arm64ec);
    put16(h + 4, 0xaa64);
    CHECK(!PE().arm64ec);
    put16(h + 4, 0xa641);
    CHECK(PE().arm64ec);
    put16(h + 22, 2);
    CHECK(!PE().arm64ec);
    put16(h + 22, 0x2002);
    put16(h + 4, 0x8664);
    put32(opt + 192, 4096);
    put32(opt + 196, 208);
    put32(pe + 512, 208);
    put64(pe + 512 + 200, 0x180001100ull);
    CHECK(!PE().arm64ec);
    put32(pe + 768, 2);
    put32(pe + 772, 0x1160);
    put32(pe + 776, 1);
    put32(pe + 864, 0x1182);
    put32(pe + 868, 32);
    CHECK(!PE().arm64ec);
    put32(pe + 864, 0x1181);
    CHECK(PE().arm64ec && PE().chpe);
    for (size_t i = 0; i < sizeof(pe); ++i) CHECK(!aotx_wine_classify(pe, i).arm64ec);
    put32(pe + 776, UINT32_MAX);
    CHECK(!PE().arm64ec);
    put32(pe + 60, UINT32_MAX);
    CHECK(!PE().pe64);
#undef PE
    uint8_t elf[512] = {0};
    memcpy(elf, "\177ELF\2\1\1", 7);
    put16(elf + 16, ET_DYN);
    put16(elf + 18, EM_AARCH64);
    put64(elf + 32, 64);
    put16(elf + 54, 56);
    put16(elf + 56, 2);
    uint8_t *ph = elf + 64, *dyn = elf + 256;
    put32(ph, PT_LOAD);
    put32(ph + 4, PF_X | PF_R);
    put64(ph + 16, 0x1000);
    put64(ph + 32, sizeof(elf));
    put64(ph + 40, sizeof(elf));
    put32(ph + 56, PT_DYNAMIC);
    put64(ph + 64, 256);
    put64(ph + 88, 64);
    put64(dyn, DT_STRTAB);
    put64(dyn + 8, 0x1180);
    put64(dyn + 16, DT_STRSZ);
    put64(dyn + 24, 64);
    put64(dyn + 32, DT_NEEDED);
    put64(dyn + 40, 1);
    memcpy(elf + 385, "libc.so\0libc.so.6", 18);
#define ELF() aotx_wine_classify(elf, sizeof(elf))
    CHECK(ELF().bionic && !ELF().glibc && ELF().machine == EM_AARCH64);
    for (size_t i = 0; i < sizeof(elf); ++i) CHECK(!aotx_wine_classify(elf, i).bionic);
    put64(dyn + 40, 9);
    CHECK(ELF().glibc && !ELF().bionic);
    put64(dyn + 40, UINT64_MAX);
    CHECK(!ELF().bionic);
    put64(dyn + 40, 1);
    put64(dyn + 8, UINT64_MAX);
    CHECK(!ELF().bionic);
#undef ELF
}

static bool runner_owns_mapping(uint64_t lo, uint64_t hi, const char perms[5],
                                const char *line, void *user) {
    (void)lo; (void)hi; (void)perms; (void)user;
    const char *name = strrchr(line, '/');
    return strstr(line, "[anon:aotx") != NULL || strstr(line, "/memfd:aotx") != NULL ||
           (name && (!strncmp(name, "/libaotx_", 9) || !strncmp(name, "/w5_2c_", 7) ||
                     !strncmp(name, "/dx11_window_probe.", 19)));
}

static bool scan_synthetic_maps(const char *text, struct aotx_wx_scan *out) {
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    size_t len = strlen(text);
    ssize_t wr = len ? write(pfd[1], text, len) : 0;
    close(pfd[1]);
    FILE *f = fdopen(pfd[0], "r");
    if (!f) { close(pfd[0]); return false; }
    bool ok = (wr == (ssize_t)len) && aotx_scan_maps_stream(f, runner_owns_mapping, NULL, NULL, out);
    fclose(f);
    return ok;
}

/* W5-F7: Verify parser detects rwxp, rwxs, -wxp, -wxs (both own and external) and fails closed. */
static void test_shared_wx_parser(void) {
    static const char sample[] =
        "1000-2000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
        "2000-3000 rwxp 00000000 00:00 0 /memfd:aotx-priv (deleted)\n"
        "3000-4000 rwxs 00000000 00:00 0 /memfd:aotx-shared (deleted)\n"
        "4000-5000 -wxp 00000000 00:00 0 [anon:aotx-wx]\n"
        "5000-6000 -wxs 00000000 00:00 0 /data/local/tmp/libaotx_w5_2_wine_bridge.so\n"
        "6000-7000 rwxs 00000000 00:00 0 /dev/shm/external_driver_buf\n";
    struct aotx_wx_scan scan;
    CHECK(scan_synthetic_maps(sample, &scan));
    CHECK(scan.maps_read_ok && scan.aotx_rwxp_count == 1 && scan.aotx_wx_count == 4 &&
          scan.total_rwxp_count == 1 && scan.total_rwxs_count == 2 && scan.total_wx_count == 5);
    /* Fail-closed on missing path, empty stream, truncated line, malformed line. */
    CHECK(!aotx_scan_maps_path("/proc/self/nonexistent_w5_f7_maps", runner_owns_mapping, NULL, NULL, &scan) &&
          !scan.maps_read_ok);
    CHECK(!scan_synthetic_maps("", &scan) && !scan.maps_read_ok);
    CHECK(!scan_synthetic_maps("1000-2000 r-xp 00000000 00:00 0 /truncated", &scan) && !scan.maps_read_ok);
    CHECK(!scan_synthetic_maps("not-a-valid-maps-line\n", &scan) && !scan.maps_read_ok);
}

static void check_cookies(struct wb_session *s) {
    int token[2]; /* Opaque host-only identifiers; never passed to Vulkan. */
    struct ANativeWindow *a = (void *)&token[0], *b = (void *)&token[1];
    uint64_t id = aotx_wine_bind(s, 123, a);
    CHECK(id && !aotx_wine_bind(s, 123, b) && !aotx_wine_bind(s, 456, a));
    CHECK(!aotx_wine_close(s) && !aotx_wine_unbind(s, 456, id));
    CHECK(aotx_wine_unbind(s, 123, id));
    uint64_t next = aotx_wine_bind(s, 123, b);
    CHECK(next && next != id && !aotx_wine_unbind(s, 123, id));
    VkSurfaceKHR surface;
    CHECK(aotx_wine_surface(s, 123, id, VK_NULL_HANDLE, &surface) == VK_ERROR_SURFACE_LOST_KHR);
    CHECK(!surface && aotx_wine_unbind(s, 123, next));
}
#ifdef __ANDROID__
static void android_window(struct wb_session *s, aotx_maps_t *maps) {
    /* A real Android BufferQueue consumer, not a desktop window or a DXGI
     * Present. API 24+ is resolved dynamically, keeping the ELF at API 21. */
    void *media = dlopen("libmediandk.so", RTLD_NOW | RTLD_LOCAL);
    CHECK(media);
    media_status_t (*create)(int32_t, int32_t, int32_t, int32_t, AImageReader **) =
        dlsym(media, "AImageReader_new");
    media_status_t (*get)(AImageReader *, ANativeWindow **) = dlsym(media, "AImageReader_getWindow");
    void (*drop)(AImageReader *) = dlsym(media, "AImageReader_delete");
    CHECK(create && get && drop);
    AImageReader *reader = NULL;
    ANativeWindow *window = NULL;
    CHECK(!create(320, 240, AIMAGE_FORMAT_RGBA_8888, 3, &reader) && reader);
    CHECK(!get(reader, &window) && window);
    const aotx_icd_t *vk = aotx_wine_icd(s);
    uint64_t key = aotx_wine_bind(s, 42, window);
    CHECK(key);
    VkSurfaceKHR surface, dupe;
    CHECK(aotx_wine_surface(s, 42, key, vk->instance, &surface) == VK_SUCCESS && surface);
    CHECK(aotx_wine_surface(s, 42, key, vk->instance, &dupe) == VK_ERROR_NATIVE_WINDOW_IN_USE_KHR &&
          !dupe);
    VkBool32 supported = VK_FALSE;
    CHECK(vk->fn.GetPhysicalDeviceSurfaceSupportKHR(vk->physical, vk->queue_family, surface,
                                                    &supported) == VK_SUCCESS &&
          supported);
    VkSurfaceCapabilitiesKHR caps;
    CHECK(vk->fn.GetPhysicalDeviceSurfaceCapabilitiesKHR(vk->physical, surface, &caps) == VK_SUCCESS);
    CHECK(aotx_wine_snapshot(maps) && !maps->aotx_rwxp_count && !maps->aotx_wx_count &&
          !maps->total_wx_count && maps->rss_mb > 0);
    CHECK(!aotx_wine_unbind(s, 42, key));
    CHECK(aotx_wine_drop_surface(s, key, surface) && !aotx_wine_drop_surface(s, key, surface));
    CHECK(aotx_wine_unbind(s, 42, key));
    drop(reader);
    CHECK(!dlclose(media));
}
struct guest_result {
    char gpu[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    struct hodll_stats stats;
    uint64_t value;
    uint32_t version;
};
static void guest_test(struct wb_session *s, aotx_maps_t *maps, struct guest_result *result) {
    const struct wb_hodll *hd = aotx_wine_hodll(s);
    const aotx_icd_t *vk = aotx_wine_icd(s);
    CHECK(hd && hd->version() == 1 && vk && vk->wsi && vk->caps.swapchain);
    CHECK(!strpbrk(vk->caps.gpu_name, "\"\\\r\n"));
    strcpy(result->gpu, vk->caps.gpu_name);
    result->version = hd->version();
    size_t size;
    const uint8_t *pe = map_file("dx11_window_probe.exe", &size);
    CHECK(size <= HODLL_ARENA_SIZE && size > 4096 && !(size % 4096));
    check_image(pe, size);
    uintptr_t base = 0x40000000;
    uint8_t *mem;
    struct aotx_thread_context *ctx;
    uint64_t teb[64] = {0};
    CHECK(!hd->process_init(base, &mem) && (uintptr_t)mem == base);
    CHECK(!hd->thread_attach(teb, 16, &ctx));
    CHECK(!hd->notify_memory_protect(base, size, AOTX_WIN_PAGE_READWRITE));
    CHECK(!hd->notify_code_write(base, size, pe));
    CHECK(hd->register_module(base, size, "dx11_window_probe.aot") == HODLL_AOT);
    /* The build verifies the export and the AOT directory RVA. Never jump
     * to the application's unbound IAT in this offline check. */
    CHECK(!hd->enter_x64(ctx, base + 0x1000, NULL) && ctx->spill_gpr[0] == 330);
    result->value = ctx->spill_gpr[0];
    CHECK(!hd->get_stats(&result->stats) && result->stats.aot_hits == 1 &&
          !result->stats.stage1_deopts);
    android_window(s, maps);
    CHECK(!hd->notify_memory_unmap(base, size));
    CHECK(!hd->thread_detach(ctx) && !hd->process_shutdown());
    CHECK(!munmap((void *)pe, size));
}
#endif

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--inspect")) {
        inspect(argv[2]);
        return 0;
    }
    check_shader(probe_vs, sizeof(probe_vs), WB_VERTEX);
    check_shader(probe_ps, sizeof(probe_ps), WB_PIXEL);
    test_staging();
    test_shared_wx_parser();
#ifdef __ANDROID__
    CHECK(argc == 2 && !strcmp(argv[1], "--live"));
    const struct wb_options o = {
        .hodll64 = "./libaotx_hodll64.so", .profile = AOTX_ICD_SYSTEM, .require_wsi = true};
#else
    CHECK(argc == 5 && !strcmp(argv[1], "--host-asan"));
    size_t pe_size;
    const uint8_t *pe = map_file(argv[4], &pe_size);
    check_image(pe, pe_size);
    CHECK(!munmap((void *)pe, pe_size));
    const struct wb_options o = {
        .hodll64 = argv[2], .profile = AOTX_ICD_CUSTOM_PATH, .icd_path = argv[3]};
#endif
    struct wb_options invalid = o;
    invalid.hodll64 = "./missing-hodll64.so";
    CHECK(!aotx_wine_open(&invalid));
    invalid = o;
    invalid.profile = AOTX_ICD_CUSTOM_PATH;
    invalid.icd_path = "./missing-icd.so";
    CHECK(!aotx_wine_open(&invalid));
#ifdef __ANDROID__
    CHECK(!setenv("AOTX_HODLL64", o.hodll64, 1) && !setenv("AOTX_ENGINE", "aotx64", 1));
    CHECK(!setenv("AOTX_ICD_PROFILE", "invalid", 1) && !aotx_wine_open_env());
    CHECK(!setenv("AOTX_ICD_PROFILE", "system", 1));
    struct wb_session *s = aotx_wine_open_env();
#else
    struct wb_session *s = aotx_wine_open(&o);
#endif
    CHECK(s);
    check_cookies(s);
#ifdef __ANDROID__
    aotx_maps_t maps, after;
    struct guest_result result;
    guest_test(s, &maps, &result);
    CHECK(aotx_wine_close(s));
    CHECK(aotx_wine_snapshot(&after) && !after.aotx_rwxp_count && !after.aotx_wx_count &&
          !after.total_wx_count);
    printf("{\"mode\":\"offline_bridge\",\"dxbc_vs_4_0_ok\":true,\"dxbc_ps_4_0_ok\":true,"
           "\"staging_validator_ok\":true,\"w5_f7_shared_wx_detected_ok\":true,\"maps_scan_ok\":true,"
           "\"hodll64_version\":%u,\"aot_export\":\"probe_frame_budget\","
           "\"aot_result\":%" PRIu64 ",\"aot_hits\":%" PRIu64 ",\"stage1_deopts\":%" PRIu64
           ",\"icd\":\"system\",\"gpu\":\"%s\","
           "\"hwnd_generation_ok\":true,\"anativewindow\":\"AImageReader\",\"vk_surface_ok\":true,"
           "\"rss_mb\":%.3f,\"aotx_rwxp_count\":%u,\"aotx_wx_count\":%u,\"total_rwxp_count\":%u,"
           "\"total_rwxs_count\":%u,\"total_wx_count\":%u,\"rwxp_maps_diag\":\"%s\","
           "\"teardown_maps_scan_ok\":true,\"teardown_aotx_wx_count\":%u,"
           "\"teardown_total_rwxp_count\":%u,\"teardown_total_wx_count\":%u,\"dx11_present_tested\":false}\n",
           result.version, result.value, result.stats.aot_hits, result.stats.stage1_deopts, result.gpu,
           maps.rss_mb, maps.aotx_rwxp_count, maps.aotx_wx_count, maps.total_rwxp_count,
           maps.total_rwxs_count, maps.total_wx_count, maps.rwxp_maps_diag,
           after.aotx_wx_count, after.total_rwxp_count, after.total_wx_count);
#else
    const struct wb_hodll *hd = aotx_wine_hodll(s);
    CHECK(hd && hd->version() == HODLL_VERSION && aotx_wine_icd(s)->caps.vendor_id == 42);
    uint8_t *guest;
    CHECK(!hd->process_init(0, &guest) && guest);
    CHECK(!hd->process_shutdown());
    CHECK(aotx_wine_close(s));
    invalid = o;
    invalid.hodll64 = argv[3]; /* a loadable DSO without the HODLL64 API */
    CHECK(!aotx_wine_open(&invalid));
    invalid = o;
    invalid.require_wsi = true;
    CHECK(!aotx_wine_open(&invalid)); /* no ANDROID_surface in mock ICD */
    puts("PASS host: DXBC SM4.0, truncation/mutation, checksummed malformed chunks, PE/CHPE, ELF, "
         "HODLL64, ICD, HWND");
#endif
    return 0;
}
#endif
