#ifndef AOTX_W10_PREFIX_H
#define AOTX_W10_PREFIX_H
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
/* Called only after canonical_in_dir / private-file validation. */
static inline bool w10_i386(const char *path) {
    unsigned char dos[64],pe[26];
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return false;
    bool ok=pread(fd,dos,sizeof dos,0)==sizeof dos && dos[0]=='M' && dos[1]=='Z';
    if (ok) {
        uint32_t off=dos[60] | dos[61]<<8 | dos[62]<<16 | (uint32_t)dos[63]<<24;
        ok=off>=64 && pread(fd,pe,sizeof pe,off)==sizeof pe && pe[0]=='P' && pe[1]=='E' &&
            !pe[2] && !pe[3] && pe[4]==0x4c && pe[5]==1 && pe[24]==0x0b && pe[25]==1;
    }
    close(fd); return ok;
}
/* Seed a NEW private HKLM hive only. The arm64 INF default is NOCLOBBER.
 * Never parse/rewrite Wine's live registry or follow a prefix symlink. */
static inline int w11_seed_system(const char *pf, int cpu32) {
    static const char header[]="WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n\n#arch=win64\n\n"
        "[Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion]\n"
        "\"CurrentBuildNumber\"=\"19045\"\n\"CurrentBuild\"=\"19045\"\n\n";
    static const char wow[]=
        "[Software\\\\Microsoft\\\\Wow64\\\\x86]\n@=\"aotx_wow64cpu.dll\"\n";
    int dir=open(pf,O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (dir<0) return -errno;
    struct stat st;
    int rc=0;
    if (!fstatat(dir,"system.reg",&st,AT_SYMLINK_NOFOLLOW)) {
        if (!S_ISREG(st.st_mode) || !st.st_size) rc=-EINVAL;
    } else if (errno!=ENOENT) rc=-errno;
    else {
        const char *tmp=".w10-seed";
        int fd=openat(dir,tmp,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if (fd<0) rc=-errno;
        else {
            if (write(fd,header,sizeof header-1)!=sizeof header-1 ||
                (cpu32 && write(fd,wow,sizeof wow-1)!=sizeof wow-1) || fsync(fd)) rc=-EIO;
            if (close(fd) && !rc) rc=-errno;
            if (!rc && syscall(SYS_renameat2,dir,tmp,dir,"system.reg",RENAME_NOREPLACE)) rc=-errno;
            unlinkat(dir,tmp,0);
        }
    }
    close(dir); return rc;
}
static inline int w10_seed_x86(const char *pf) { return w11_seed_system(pf,1); }

/* ---- W16-HODLL-PRO: Pluggable compat_packs/cpu/ Validator & Wow64 Registry ---- */
#define W16_CPU_MAX_DLL_BYTES     (128U << 20)
#define W16_CPU_MAX_SHAFILE_BYTES 65536U
#define W16_CPU_MAX_REG_BYTES     (16U << 20)

#define W16_PE_MACHINE_ARM64  0xAA64U
#define W16_PE_MACHINE_ARM64EC 0xA641U
#define W16_PE_MACHINE_ARM64X 0xA64EU
#define W16_PE32PLUS_MAGIC    0x020BU

typedef struct w16_cpu_mod {
    char name[32];
    char arch[16];
    char path[768];
    char sha256_hex[65];
} w16_cpu_mod_t;

typedef struct w16_cpu_resolved {
    bool use_external;
    char engine_id[32];
    char dll_name[32];
    char arch[16];
    char src_path[768];
    char sha256_hex[65];
    char fallback_reason[96];
} w16_cpu_resolved_t;

static inline uint32_t w16_ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

typedef struct w16_sha256_ctx {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t blen;
} w16_sha256_ctx_t;

static inline void w16_sha256_block(w16_sha256_ctx_t *c, const uint8_t b[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; ++i)
        w[i] = w[i-16] + (w16_ror32(w[i-15],7)^w16_ror32(w[i-15],18)^(w[i-15]>>3)) +
               w[i-7]  + (w16_ror32(w[i-2],17)^w16_ror32(w[i-2],19)^(w[i-2]>>10));
    uint32_t a=c->h[0],bb=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],hh=c->h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = hh + (w16_ror32(e,6)^w16_ror32(e,11)^w16_ror32(e,25)) + ((e&f)^((~e)&g)) + k[i] + w[i];
        uint32_t t2 = (w16_ror32(a,2)^w16_ror32(a,13)^w16_ror32(a,22)) + ((a&bb)^(a&cc)^(bb&cc));
        hh=g; g=f; f=e; e=d+t1; d=cc; cc=bb; bb=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=bb; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=hh;
}

static inline int w16_sha256_fd_hex(int fd, size_t max_bytes, char out_hex[65]) {
    static const uint32_t iv[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    static const char lut[] = "0123456789abcdef";
    w16_sha256_ctx_t c;
    memcpy(c.h, iv, sizeof(iv));
    c.total = 0; c.blen = 0;
    if (lseek(fd, 0, SEEK_SET) != 0) return -errno;
    uint8_t buf[16384];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -errno;
        if (n == 0) break;
        total += (size_t)n;
        if (max_bytes && total > max_bytes) return -EFBIG;
        c.total += (uint64_t)n;
        size_t off = 0;
        if (c.blen) {
            size_t take = 64u - c.blen;
            if (take > (size_t)n) take = (size_t)n;
            memcpy(c.buf + c.blen, buf, take);
            c.blen += take; off += take;
            if (c.blen == 64u) { w16_sha256_block(&c, c.buf); c.blen = 0; }
        }
        for (; off + 64u <= (size_t)n; off += 64u) w16_sha256_block(&c, buf + off);
        if (off < (size_t)n) { c.blen = (size_t)n - off; memcpy(c.buf, buf + off, c.blen); }
    }
    uint64_t bits = c.total * 8ULL;
    c.buf[c.blen++] = 0x80u;
    if (c.blen > 56u) {
        memset(c.buf + c.blen, 0, 64u - c.blen);
        w16_sha256_block(&c, c.buf);
        c.blen = 0;
    }
    memset(c.buf + c.blen, 0, 56u - c.blen);
    for (int i = 0; i < 8; ++i) c.buf[63 - i] = (uint8_t)(bits >> (i * 8));
    w16_sha256_block(&c, c.buf);
    for (int i = 0; i < 8; ++i) {
        uint8_t v[4] = { (uint8_t)(c.h[i]>>24), (uint8_t)(c.h[i]>>16), (uint8_t)(c.h[i]>>8), (uint8_t)c.h[i] };
        for (int j = 0; j < 4; ++j) {
            out_hex[(i*4+j)*2]     = lut[v[j]>>4];
            out_hex[(i*4+j)*2 + 1] = lut[v[j]&15u];
        }
    }
    out_hex[64] = '\0';
    return 0;
}

static inline bool w16_hex64_eq_ct(const char *a, const char *b) {
    unsigned char diff = 0;
    for (size_t i = 0; i < 64u; ++i) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (!isxdigit(ca) || !isxdigit(cb)) return false;
        diff |= (unsigned char)(tolower(ca) ^ tolower(cb));
    }
    return a[64] == '\0' && b[64] == '\0' && diff == 0u;
}

static inline bool w16_cpu_is_safe_basename(const char *name) {
    if (!name || !name[0]) return false;
    size_t len = strlen(name);
    if (len == 0u || len >= 32u) return false;
    if (strstr(name, "..") != NULL) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (ch < 0x20u || ch == 0x7fu || ch == '/' || ch == '\\' || ch == ':') return false;
    }
    return true;
}

/* Strict allowlist of external CPU emulator DLLs. Stock DLLs are never allowed. */
static inline bool w16_cpu_is_allowed_name(const char *name, const char **out_arch) {
    static const struct { const char *name; const char *arch; } k_allow[] = {
        { "libarm64ecfex.dll", "arm64ec" },
        { "libwow64fex.dll",   "wow64"   },
        { "box64ec.dll",       "arm64ec" },
        { "wowbox64.dll",      "wow64"   },
    };
    if (!w16_cpu_is_safe_basename(name)) return false;
    for (size_t i = 0; i < sizeof(k_allow)/sizeof(k_allow[0]); ++i) {
        if (strcmp(name, k_allow[i].name) == 0) {
            if (out_arch) *out_arch = k_allow[i].arch;
            return true;
        }
    }
    return false;
}

static inline void w16_set_err(char *out, size_t cap, const char *msg) {
    if (out && cap) snprintf(out, cap, "%s", msg ? msg : "");
}

/* Parse enabled.sha256 from an open directory fd; matches exact filename. */
static inline int w16_cpu_lookup_sha256(int dfd, const char *name, char out_hex[65]) {
    int sfd = openat(dfd, "enabled.sha256", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (sfd < 0) return -errno;
    struct stat st;
    if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > (uint64_t)W16_CPU_MAX_SHAFILE_BYTES) {
        close(sfd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) { close(sfd); return -ENOMEM; }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(sfd, buf + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(sfd);
            return -e;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(sfd);
    if (got != sz) {
        free(buf);
        return -EIO;
    }
    buf[got] = '\0';

    bool found = false;
    char found_hex[65] = {0};
    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        size_t l = strlen(p);
        while (l > 0u && (p[l - 1u] == '\r' || p[l - 1u] == ' ' || p[l - 1u] == '\t')) p[--l] = '\0';
        while (*p == ' ' || *p == '\t') ++p;
        if (*p && *p != '#') {
            if (strlen(p) > 66u) {
                bool hex_ok = true;
                for (size_t i = 0; i < 64u; ++i) {
                    if (!isxdigit((unsigned char)p[i])) { hex_ok = false; break; }
                }
                if (hex_ok && p[64] == ' ' && (p[65] == ' ' || p[65] == '*')) {
                    const char *fn = p + 66;
                    if (strcmp(fn, name) == 0) {
                        char cur_hex[65];
                        for (size_t i = 0; i < 64u; ++i) cur_hex[i] = (char)tolower((unsigned char)p[i]);
                        cur_hex[64] = '\0';
                        if (found && !w16_hex64_eq_ct(found_hex, cur_hex)) {
                            free(buf);
                            return -EINVAL; /* conflicting duplicate entry */
                        }
                        memcpy(found_hex, cur_hex, 65u);
                        found = true;
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(buf);
    if (!found) return -ENOENT;
    memcpy(out_hex, found_hex, 65u);
    return 0;
}

static inline uint16_t w16_rd16(const unsigned char *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static inline uint32_t w16_rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t w16_rd64(const unsigned char *p) {
    return (uint64_t)w16_rd32(p) | ((uint64_t)w16_rd32(p + 4) << 32);
}

/* Convert PE RVA to raw file offset using section headers (bounds-checked). */
static inline bool w16_pe_rva_to_off(int fd, uint64_t file_size, uint64_t sec_off,
                                     uint16_t nsec, uint32_t rva, uint32_t need,
                                     uint64_t *out_off) {
    if (need == 0u || nsec == 0u || nsec > 128u) return false;
    if (sec_off > file_size || (uint64_t)nsec * 40ULL > file_size - sec_off) return false;
    for (uint16_t i = 0; i < nsec; ++i) {
        unsigned char sh[40];
        if (pread(fd, sh, sizeof(sh), (off_t)(sec_off + (uint64_t)i * 40ULL)) != (ssize_t)sizeof(sh))
            return false;
        uint32_t vaddr = w16_rd32(sh + 12);
        uint32_t rsz   = w16_rd32(sh + 16);
        uint32_t rptr  = w16_rd32(sh + 20);
        if (rva >= vaddr && rva - vaddr < rsz) {
            uint32_t delta = rva - vaddr;
            if (need > rsz - delta) return false;
            uint64_t foff = (uint64_t)rptr + (uint64_t)delta;
            if (foff > file_size || (uint64_t)need > file_size - foff) return false;
            *out_off = foff;
            return true;
        }
    }
    return false;
}

/* Validate ARM64EC CHPEMetadataPointer in LoadConfig64 for Machine==0x8664 DLLs. */
static inline bool w16_pe_is_arm64ec_chpe(int fd, uint64_t file_size, uint64_t opt_off,
                                          uint16_t opt_sz, uint16_t nsec) {
    /* PE32+ LoadConfig data directory entry [10] sits at opt_off + 0xC0 (needs >= 0xC8 bytes). */
    if (opt_sz < 0xC8u || opt_off > file_size || (uint64_t)opt_sz > file_size - opt_off) return false;
    unsigned char opt[0xC8];
    if (pread(fd, opt, sizeof(opt), (off_t)opt_off) != (ssize_t)sizeof(opt)) return false;
    uint32_t nrvas = w16_rd32(opt + 0x6C);
    if (nrvas <= 10u) return false;
    uint32_t lc_rva = w16_rd32(opt + 0xC0);
    uint32_t lc_sz  = w16_rd32(opt + 0xC4);
    if (lc_rva == 0u || lc_sz < 0xD0u) return false;
    uint64_t img_base = w16_rd64(opt + 0x18);
    uint32_t img_size = w16_rd32(opt + 0x38);
    uint64_t sec_off = opt_off + (uint64_t)opt_sz;
    uint64_t lc_off = 0;
    if (!w16_pe_rva_to_off(fd, file_size, sec_off, nsec, lc_rva, 0xD0u, &lc_off)) return false;
    unsigned char lc[0xD0];
    if (pread(fd, lc, sizeof(lc), (off_t)lc_off) != (ssize_t)sizeof(lc)) return false;
    uint32_t struct_sz = w16_rd32(lc + 0x00);
    uint64_t chpe_va   = w16_rd64(lc + 0xC8);
    if (struct_sz < 0xD0u || chpe_va == 0u || chpe_va < img_base) return false;
    uint64_t chpe_rva64 = chpe_va - img_base;
    if (chpe_rva64 == 0u || chpe_rva64 >= img_size || chpe_rva64 > UINT32_MAX) return false;
    uint64_t chpe_off = 0;
    if (!w16_pe_rva_to_off(fd, file_size, sec_off, nsec, (uint32_t)chpe_rva64, 4u, &chpe_off)) return false;
    unsigned char ver_buf[4];
    if (pread(fd, ver_buf, sizeof(ver_buf), (off_t)chpe_off) != (ssize_t)sizeof(ver_buf)) return false;
    return w16_rd32(ver_buf) >= 1u;
}

static inline bool w16_cpu_check_pe_fd(int fd, uint64_t file_size, uint16_t *out_machine) {
    if (file_size < 90u) return false;
    unsigned char dos[64], pe[26];
    if (pread(fd, dos, sizeof(dos), 0) != (ssize_t)sizeof(dos)) return false;
    if (dos[0] != 'M' || dos[1] != 'Z') return false;
    uint32_t off = w16_rd32(dos + 60);
    if (off < 64u || (uint64_t)off + sizeof(pe) > file_size) return false;
    if (pread(fd, pe, sizeof(pe), (off_t)off) != (ssize_t)sizeof(pe)) return false;
    if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) return false;
    uint16_t machine = w16_rd16(pe + 4);
    uint16_t nsec    = w16_rd16(pe + 6);
    uint16_t opt_sz  = w16_rd16(pe + 20);
    uint16_t magic   = w16_rd16(pe + 24);
    if (out_machine) *out_machine = machine;
    if (magic != W16_PE32PLUS_MAGIC) return false;
    if (machine == W16_PE_MACHINE_ARM64 ||
        machine == W16_PE_MACHINE_ARM64EC ||
        machine == W16_PE_MACHINE_ARM64X) {
        return true;
    }
    /* Real llvm-mingw/MSVC ARM64EC DLLs use Machine=0x8664 + valid CHPEMetadataPointer. */
    if (machine == 0x8664U) {
        return w16_pe_is_arm64ec_chpe(fd, file_size, (uint64_t)off + 24ULL, opt_sz, nsec);
    }
    return false;
}

static inline int w16_cpu_validate_module(const char *cpu_dir, const char *name,
                                          char *out_path, size_t out_cap,
                                          char out_sha256[65], char *out_err, size_t err_cap) {
    w16_set_err(out_err, err_cap, "");
    if (!cpu_dir || !cpu_dir[0] || !w16_cpu_is_allowed_name(name, NULL)) {
        w16_set_err(out_err, err_cap, "disallowed_or_bad_name");
        return -EACCES;
    }
    int dfd = open(cpu_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) {
        int e = errno;
        w16_set_err(out_err, err_cap, (e == ELOOP) ? "cpu_dir_symlink" : "cpu_dir_missing");
        return -e;
    }
    char expected_hex[65] = {0};
    int rc = w16_cpu_lookup_sha256(dfd, name, expected_hex);
    if (rc != 0) {
        close(dfd);
        w16_set_err(out_err, err_cap, (rc == -ENOENT) ? "sha256_missing" : "sha256_manifest_invalid");
        return rc;
    }
    int ffd = openat(dfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (ffd < 0) {
        int e = errno;
        close(dfd);
        w16_set_err(out_err, err_cap, (e == ELOOP) ? "dll_symlink_rejected" : "dll_missing");
        return -e;
    }
    close(dfd);
    struct stat st;
    if (fstat(ffd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(ffd);
        w16_set_err(out_err, err_cap, "dll_not_regular");
        return -EINVAL;
    }
    if (st.st_size < 90 || (uint64_t)st.st_size > (uint64_t)W16_CPU_MAX_DLL_BYTES) {
        close(ffd);
        w16_set_err(out_err, err_cap, (st.st_size < 90) ? "dll_too_small" : "dll_too_large");
        return (st.st_size < 90) ? -EBADMSG : -EFBIG;
    }
    uint16_t machine = 0;
    if (!w16_cpu_check_pe_fd(ffd, (uint64_t)st.st_size, &machine)) {
        close(ffd);
        w16_set_err(out_err, err_cap, "pe_header_or_machine_invalid");
        return -EBADMSG;
    }
    char actual_hex[65] = {0};
    rc = w16_sha256_fd_hex(ffd, W16_CPU_MAX_DLL_BYTES, actual_hex);
    close(ffd);
    if (rc != 0) {
        w16_set_err(out_err, err_cap, "sha256_read_failed");
        return rc;
    }
    if (!w16_hex64_eq_ct(actual_hex, expected_hex)) {
        w16_set_err(out_err, err_cap, "sha256_mismatch");
        return -EINVAL;
    }
    if (out_path && out_cap) {
        int n = snprintf(out_path, out_cap, "%s/%s", cpu_dir, name);
        if (n < 0 || (size_t)n >= out_cap) {
            w16_set_err(out_err, err_cap, "path_too_long");
            return -ENAMETOOLONG;
        }
    }
    if (out_sha256) memcpy(out_sha256, actual_hex, 65u);
    return 0;
}

/* Copy a verified compat_packs/cpu module without TOCTOU: open with O_NOFOLLOW,
 * re-verify PE + SHA-256 on the open fd, copy to a unique 0600 temp file,
 * re-verify SHA-256 on the written temp fd, fsync, and atomically rename. */
static inline int w16_cpu_copy_verified_atomic(const char *cpu_dir, const char *name,
                                               const char *expected_sha256,
                                               const char *dst, size_t max_bytes) {
    if (!cpu_dir || !cpu_dir[0] || !dst || !dst[0] || !expected_sha256 ||
        !w16_cpu_is_allowed_name(name, NULL)) {
        return -EACCES;
    }
    int dfd = open(cpu_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) return -errno;
    int ifd = openat(dfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int open_err = errno;
    close(dfd);
    if (ifd < 0) return -open_err;

    struct stat st;
    size_t limit = max_bytes && max_bytes < W16_CPU_MAX_DLL_BYTES ? max_bytes : W16_CPU_MAX_DLL_BYTES;
    if (fstat(ifd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 90 ||
        (uint64_t)st.st_size > (uint64_t)limit) {
        close(ifd);
        return -EINVAL;
    }
    uint16_t machine = 0;
    if (!w16_cpu_check_pe_fd(ifd, (uint64_t)st.st_size, &machine)) {
        close(ifd);
        return -EBADMSG;
    }
    char src_hex[65] = {0};
    int rc = w16_sha256_fd_hex(ifd, limit, src_hex);
    if (rc != 0) { close(ifd); return rc; }
    if (!w16_hex64_eq_ct(src_hex, expected_sha256)) { close(ifd); return -EINVAL; }
    if (lseek(ifd, 0, SEEK_SET) != 0) { rc = -errno; close(ifd); return rc; }

    char tmp[PATH_MAX + 32];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", dst);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) { close(ifd); return -ENAMETOOLONG; }
    int ofd = mkstemp(tmp);
    if (ofd < 0) { rc = -errno; close(ifd); return rc; }

    uint8_t buf[16384];
    size_t total = 0;
    for (;;) {
        ssize_t r = read(ifd, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { rc = -errno; break; }
        if (r == 0) break;
        total += (size_t)r;
        if (total > limit) { rc = -EFBIG; break; }
        for (size_t off = 0; off < (size_t)r;) {
            ssize_t w = write(ofd, buf + off, (size_t)r - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { rc = w < 0 ? -errno : -EIO; break; }
            off += (size_t)w;
        }
        if (rc) break;
    }
    close(ifd);
    if (!rc && total != (size_t)st.st_size) rc = -EIO;
    if (!rc) {
        char dst_hex[65] = {0};
        rc = w16_sha256_fd_hex(ofd, limit, dst_hex);
        if (!rc && !w16_hex64_eq_ct(dst_hex, expected_sha256)) rc = -EINVAL;
    }
    if (!rc && fchmod(ofd, 0600) != 0) rc = -errno;
    if (!rc && fsync(ofd) != 0) rc = -errno;
    if (close(ofd) != 0 && !rc) rc = -errno;
    if (rc || rename(tmp, dst) != 0) {
        if (!rc) rc = -errno;
        (void)unlink(tmp);
        return rc;
    }
    return 0;
}

static inline size_t w16_cpu_list_verified(const char *cpu_dir, w16_cpu_mod_t *out, size_t max_out) {
    static const char *const k_names[] = {
        "libarm64ecfex.dll", "libwow64fex.dll", "box64ec.dll", "wowbox64.dll"
    };
    if (!cpu_dir || !cpu_dir[0] || !out || !max_out) return 0;
    size_t count = 0;
    for (size_t i = 0; i < sizeof(k_names)/sizeof(k_names[0]) && count < max_out; ++i) {
        const char *arch = "";
        char path[sizeof(out[0].path)], sha[65], err[64];
        if (w16_cpu_is_allowed_name(k_names[i], &arch) &&
            w16_cpu_validate_module(cpu_dir, k_names[i], path, sizeof(path), sha, err, sizeof(err)) == 0) {
            snprintf(out[count].name, sizeof(out[count].name), "%s", k_names[i]);
            snprintf(out[count].arch, sizeof(out[count].arch), "%s", arch);
            snprintf(out[count].path, sizeof(out[count].path), "%s", path);
            memcpy(out[count].sha256_hex, sha, 65u);
            ++count;
        }
    }
    return count;
}

static inline void w16_cpu_resolve_engine(const char *cpu_dir, const char *requested,
                                          bool cpu32, w16_cpu_resolved_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    snprintf(out->engine_id, sizeof(out->engine_id), "aotx64");
    snprintf(out->dll_name, sizeof(out->dll_name), "%s", cpu32 ? "aotx_wow64cpu.dll" : "aotx64ec.dll");
    snprintf(out->arch, sizeof(out->arch), "%s", cpu32 ? "wow64" : "arm64ec");
    if (!requested || !requested[0] || strcmp(requested, "aotx64") == 0) return;

    const char *req_arch = NULL;
    if (!w16_cpu_is_allowed_name(requested, &req_arch)) {
        snprintf(out->fallback_reason, sizeof(out->fallback_reason), "disallowed_engine");
        return;
    }
    if (cpu32 && strcmp(req_arch, "wow64") != 0) {
        snprintf(out->fallback_reason, sizeof(out->fallback_reason), "arch_mismatch_need_wow64");
        return;
    }
    if (!cpu32 && strcmp(req_arch, "arm64ec") != 0) {
        snprintf(out->fallback_reason, sizeof(out->fallback_reason), "arch_mismatch_need_arm64ec");
        return;
    }
    char path[sizeof(out->src_path)], sha[65], err[sizeof(out->fallback_reason)];
    if (w16_cpu_validate_module(cpu_dir, requested, path, sizeof(path), sha, err, sizeof(err)) != 0) {
        snprintf(out->fallback_reason, sizeof(out->fallback_reason), "%s", err[0] ? err : "validation_failed");
        return;
    }
    out->use_external = true;
    snprintf(out->engine_id, sizeof(out->engine_id), "%s", requested);
    snprintf(out->dll_name, sizeof(out->dll_name), "%s", requested);
    snprintf(out->src_path, sizeof(out->src_path), "%s", path);
    memcpy(out->sha256_hex, sha, 65u);
}

static inline bool w16_wow64_dll_allowed(const char *subkey, const char *dll_name) {
    if (!subkey || !dll_name) return false;
    if (strcmp(subkey, "x86") == 0) {
        return strcmp(dll_name, "aotx_wow64cpu.dll") == 0 ||
               strcmp(dll_name, "libwow64fex.dll") == 0 ||
               strcmp(dll_name, "wowbox64.dll") == 0;
    }
    if (strcmp(subkey, "amd64") == 0) {
        return strcmp(dll_name, "aotx64ec.dll") == 0 ||
               strcmp(dll_name, "libarm64ecfex.dll") == 0 ||
               strcmp(dll_name, "box64ec.dll") == 0;
    }
    return false;
}

static inline int w16_wow64_reg_snippet(const char *subkey, const char *dll_name, char *out, size_t cap) {
    if (!out || !cap || !w16_wow64_dll_allowed(subkey, dll_name)) return -EINVAL;
    int n = snprintf(out, cap, "[Software\\\\Microsoft\\\\Wow64\\\\%s]\n@=\"%s\"\n", subkey, dll_name);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOBUFS;
}

static inline int w16_write_all_fd(int fd, const char *data, size_t len) {
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -errno;
        off += (size_t)w;
    }
    return 0;
}

/* Atomically update/insert HKLM\Software\Microsoft\Wow64\<subkey> default REG_SZ value in system.reg. */
static inline int w16_set_wow64_reg_key(const char *prefix, const char *subkey, const char *dll_name) {
    if (!prefix || !prefix[0] || !w16_wow64_dll_allowed(subkey, dll_name)) return -EINVAL;
    char hdr[96], line_out[96];
    int hn = snprintf(hdr, sizeof(hdr), "[Software\\\\Microsoft\\\\Wow64\\\\%s]", subkey);
    int ln = snprintf(line_out, sizeof(line_out), "@=\"%s\"\n", dll_name);
    if (hn <= 0 || (size_t)hn >= sizeof(hdr) || ln <= 0 || (size_t)ln >= sizeof(line_out)) return -ENOBUFS;

    int dir = open(prefix, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return -errno;
    struct stat st;
    int rc = 0;
    int rfd = openat(dir, "system.reg", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (rfd < 0) {
        if (errno != ENOENT) { rc = -errno; close(dir); return rc; }
        close(dir);
        if ((rc = w11_seed_system(prefix, 0)) != 0) return rc;
        dir = open(prefix, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (dir < 0) return -errno;
        rfd = openat(dir, "system.reg", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (rfd < 0) { rc = -errno; close(dir); return rc; }
    }
    if (fstat(rfd, &st) != 0) { rc = -errno; close(rfd); close(dir); return rc; }
    if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > (uint64_t)W16_CPU_MAX_REG_BYTES) {
        close(rfd);
        close(dir);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) { close(rfd); close(dir); return -ENOMEM; }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(rfd, buf + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            free(buf);
            close(rfd);
            close(dir);
            return rc;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(rfd);
    if (got != sz) {
        free(buf);
        close(dir);
        return -EIO;
    }
    buf[got] = '\0';

    static uint64_t w16_sysreg_seq = 0;
    char tmp[64];
    int wfd = -1;
    long tid = (long)syscall(SYS_gettid);
    pid_t pid = getpid();
    for (unsigned attempt = 0; attempt < 32u; ++attempt) {
        uint64_t seq = __atomic_fetch_add(&w16_sysreg_seq, 1u, __ATOMIC_RELAXED);
        int tn = snprintf(tmp, sizeof(tmp), ".w16-sysreg-%ld-%ld-%llu",
                          (long)pid, tid, (unsigned long long)seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp)) { free(buf); close(dir); return -ENAMETOOLONG; }
        wfd = openat(dir, tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (wfd >= 0) break;
        if (errno != EEXIST) { rc = -errno; free(buf); close(dir); return rc; }
    }
    if (wfd < 0) { free(buf); close(dir); return -EEXIST; }

    bool found_sec = false, in_sec = false, wrote_val = false;
    const char *p = buf, *end = buf + got;
    while (p < end && rc == 0) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *l_end = nl ? nl + 1 : end;
        size_t l_len = (size_t)(l_end - p);
        size_t trim = l_len;
        while (trim > 0u && (p[trim - 1u] == '\n' || p[trim - 1u] == '\r')) --trim;

        if (trim > 0u && p[0] == '[') {
            if (in_sec && !wrote_val) {
                rc = w16_write_all_fd(wfd, line_out, (size_t)ln);
                wrote_val = true;
                if (rc != 0) break;
            }
            bool match = (trim >= (size_t)hn && strncasecmp(p, hdr, (size_t)hn) == 0 &&
                          (trim == (size_t)hn || p[hn] == ' ' || p[hn] == '\t'));
            in_sec = match;
            if (match) found_sec = true;
            rc = w16_write_all_fd(wfd, p, l_len);
        } else if (in_sec && trim >= 2u && p[0] == '@' && p[1] == '=') {
            if (!wrote_val) {
                rc = w16_write_all_fd(wfd, line_out, (size_t)ln);
                wrote_val = true;
            }
        } else {
            rc = w16_write_all_fd(wfd, p, l_len);
        }
        p = l_end;
    }
    if (!rc && in_sec && !wrote_val) rc = w16_write_all_fd(wfd, line_out, (size_t)ln);
    if (!rc && !found_sec) {
        char sec[200];
        int sn = snprintf(sec, sizeof(sec), "%s%s\n%s", (got > 0u && buf[got - 1u] != '\n') ? "\n\n" : "\n", hdr, line_out);
        if (sn <= 0 || (size_t)sn >= sizeof(sec)) rc = -ENOBUFS;
        else rc = w16_write_all_fd(wfd, sec, (size_t)sn);
    }
    free(buf);
    if (!rc && fsync(wfd) != 0) rc = -errno;
    if (close(wfd) != 0 && !rc) rc = -errno;
    if (!rc && renameat(dir, tmp, dir, "system.reg") != 0) rc = -errno;
    if (rc) (void)unlinkat(dir, tmp, 0);
    close(dir);
    return rc;
}

static inline int w16_set_wow64_reg(const char *prefix, const char *dll_name) {
    return w16_set_wow64_reg_key(prefix, "x86", dll_name);
}
#endif
