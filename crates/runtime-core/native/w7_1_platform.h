#ifndef AOTX_W7_1_PLATFORM_H
#define AOTX_W7_1_PLATFORM_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define AOTX_MAX_CPUS 64U

/* Verified Linux AArch64 AT_HWCAP / AT_HWCAP2 bit positions (<asm/hwcap.h>). */
#define AOTX_HWCAP_FP       (1ULL << 0)
#define AOTX_HWCAP_ASIMD    (1ULL << 1)
#define AOTX_HWCAP_ATOMICS  (1ULL << 8)
#define AOTX_HWCAP_LRCPC    (1ULL << 15)
#define AOTX_HWCAP_ILRCPC   (1ULL << 26)
#define AOTX_HWCAP_FLAGM    (1ULL << 27)
#define AOTX_HWCAP2_FLAGM2  (1ULL << 7)

/* Dynamic CPU topology discovered from /sys/devices/system/cpu (zero SoC hardcoding). */
typedef struct aotx_cpu_topology {
    uint32_t online_count;
    uint32_t tier_count; /* 1..3 */
    uint32_t max_cpu_id;
    uint64_t online_mask;
    uint64_t prime_mask;
    uint64_t perf_mask;
    uint64_t eff_mask;
    uint32_t cpu_capacity[AOTX_MAX_CPUS];
    uint32_t cpu_max_freq_khz[AOTX_MAX_CPUS];
    int32_t  cpu_package_id[AOTX_MAX_CPUS];
    int      sysfs_used;
} aotx_cpu_topology_t;

typedef enum aotx_thread_role {
    AOTX_ROLE_MAIN_GAME  = 0,
    AOTX_ROLE_RENDER     = 1,
    AOTX_ROLE_BG_PGO     = 2,
    AOTX_ROLE_WINESERVER = 3,
    AOTX_ROLE_IO         = 4
} aotx_thread_role_t;

int      aotx_topology_detect(aotx_cpu_topology_t *out);
uint64_t aotx_topology_mask_for_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role);
int      aotx_pin_thread_role(const aotx_cpu_topology_t *topo, aotx_thread_role_t role,
                              uint64_t *applied_mask_out);
int      aotx_pin_thread_cpu(uint32_t cpu_id);

/* Runtime host page size & alignment helpers (4-KiB / 16-KiB / 64-KiB safe). */
size_t    aotx_host_page_size(void);
size_t    aotx_align_up_host_page(size_t val, size_t host_page_size);
uintptr_t aotx_align_down_host_page(uintptr_t val, size_t host_page_size);

/* Opaque Android NDK ADPF types (loaded strictly via dlopen/dlsym, zero DT_NEEDED). */
struct APerformanceHintManager;
struct APerformanceHintSession;
struct AWorkDuration;

typedef struct aotx_adpf {
    void *lib_handle;
    struct APerformanceHintManager *(*fn_get_manager)(void);
    struct APerformanceHintSession *(*fn_create_session)(
        struct APerformanceHintManager *manager,
        const int32_t *thread_ids, size_t size,
        int64_t initial_target_work_duration_nanos);
    int (*fn_update_target)(struct APerformanceHintSession *session,
                            int64_t target_duration_nanos);
    int (*fn_report_actual)(struct APerformanceHintSession *session,
                            int64_t actual_duration_nanos);
    void (*fn_close_session)(struct APerformanceHintSession *session);
    int (*fn_set_threads)(struct APerformanceHintSession *session,
                          const int32_t *thread_ids, size_t size);
    int (*fn_report_actual2)(struct APerformanceHintSession *session,
                             struct AWorkDuration *work_duration);
    struct APerformanceHintManager *manager;
    struct APerformanceHintSession *session;
    bool     dlopen_ok;
    bool     symbols_ok;
    bool     adpf_available;
    bool     session_active;
    int64_t  target_ns; /* accessed via __atomic_load_n/__atomic_store_n (relaxed) */
    uint64_t reports_sent;
    char     diag[192];
} aotx_adpf_t;

int  aotx_adpf_init(aotx_adpf_t *adpf, int64_t target_duration_ns,
                    const int32_t *tids, size_t tid_count);
int  aotx_adpf_update_target(aotx_adpf_t *adpf, int64_t target_duration_ns);
int  aotx_adpf_report_actual(aotx_adpf_t *adpf, int64_t actual_duration_ns);
int  aotx_adpf_set_threads(aotx_adpf_t *adpf, const int32_t *tids, size_t tid_count);
void aotx_adpf_close(aotx_adpf_t *adpf);
/* Destructor-safe variant: closes session without calling dlclose(). */
void aotx_adpf_close_session_only(aotx_adpf_t *adpf);

/* AT_HWCAP / AT_HWCAP2 host query and AOTX_HWCAP_META_V1 sidecar compatibility gate. */
typedef struct aotx_hwcap_info {
    uint64_t hwcap;
    uint64_t hwcap2;
    int      from_auxval;
} aotx_hwcap_info_t;

typedef struct aotx_hwcap_meta {
    char     cache_key_sha256[65];
    char     pe_sha256[65];
    char     aot_sha256[65];
    char     tso_mode[16];
    uint32_t fast_fp;
    uint32_t pdata_stack_opt;
    uint64_t required_hwcap;
    uint64_t required_hwcap2;
    uint32_t target_page_size;
    int      valid;
} aotx_hwcap_meta_t;

void aotx_hwcap_query(aotx_hwcap_info_t *out);
int  aotx_hwcap_meta_load(const char *path, aotx_hwcap_meta_t *out);
int  aotx_hwcap_check_compat(const aotx_hwcap_info_t *host, const aotx_hwcap_meta_t *meta);

/* ---- Self-contained SHA-256 (FIPS 180-4, zero external dependencies) ---- */

typedef struct aotx_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} aotx_sha256_ctx_t;

void aotx_sha256_init(aotx_sha256_ctx_t *ctx);
void aotx_sha256_update(aotx_sha256_ctx_t *ctx, const void *data, size_t len);
void aotx_sha256_final(aotx_sha256_ctx_t *ctx, uint8_t out[32]);
int  aotx_sha256_buf(const void *data, size_t len, uint8_t out[32]);
int  aotx_sha256_file(const char *path, uint8_t out[32]);
void aotx_sha256_hex(const uint8_t digest[32], char hex_out[65]);

/* ---- Block 8: Hybrid Disk Code Cache (deferred PGO-AOT, strict W^X=0) ---- */

#define AOTX_DCACHE_MAGIC               "AOTXDC01"
#define AOTX_DCACHE_FORMAT_VER          3U
#define AOTX_DCACHE_DEFAULT_QUOTA_BYTES (1024ULL * 1024ULL * 1024ULL) /* 1 GiB */
#define AOTX_DCACHE_MAX_ENTRIES         (1U << 20)
#define AOTX_DCACHE_MAX_RELOCS          (1U << 22)
#define AOTX_DCACHE_MAX_CODE_BYTES      (256ULL * 1024ULL * 1024ULL)
#define AOTX_DCACHE_EXT                 ".aotxdc"
#define AOTX_DCACHE_FILENAME_CAP        96U
#define AOTX_DCACHE_PART_GRACE_SEC      600 /* 10 min orphan grace for .tmp.*.part */

/* Key / header mode flags */
#define AOTX_DCACHE_FLAG_NONE           0U
#define AOTX_DCACHE_FLAG_I386           (1U << 0)
#define AOTX_DCACHE_FLAG_GAME_FAST      (1U << 1)
#define AOTX_DCACHE_FLAG_BIGBLOCK       (1U << 2)
#define AOTX_DCACHE_FLAG_CALLRET2       (1U << 3)
#define AOTX_DCACHE_FLAG_FLAGM          (1U << 4)
#define AOTX_DCACHE_FLAG_PIC_CODE       (1U << 5)
#define AOTX_DCACHE_FLAG_RELAXED_TSO    (1U << 6)
#define AOTX_DCACHE_FLAG_FAST_FP        (1U << 7)
#define AOTX_DCACHE_FLAG_FASTNAN        (1U << 8)
#define AOTX_DCACHE_FLAG_FASTROUND      (1U << 9)
#define AOTX_DCACHE_FLAG_VOLATILE_META  (1U << 10)
#define AOTX_DCACHE_FLAG_PEEPHOLE       (1U << 11)
#define AOTX_DCACHE_FLAG_CALLRET1       (1U << 12)
#define AOTX_DCACHE_FLAG_FLAGM2         (1U << 13)
#define AOTX_DCACHE_FLAG_STACK_TSO_OFF  (1U << 14)
#define AOTX_DCACHE_FLAG_HOTPAGE_SMC    (1U << 15)
#define AOTX_DCACHE_FLAG_X87_NO80BITS   (1U << 16)

/* RVA entry flags */
#define AOTX_DCACHE_ENTRY_SUPERBLOCK    (1U << 0)
#define AOTX_DCACHE_ENTRY_HAS_LOOP      (1U << 1)
#define AOTX_DCACHE_ENTRY_XMM_RES       (1U << 2)
#define AOTX_DCACHE_ENTRY_CALLRET2      (1U << 3)
#define AOTX_DCACHE_ENTRY_FLAGM         (1U << 4)

typedef enum aotx_dcache_reloc_kind {
    AOTX_DCACHE_RELOC_NONE       = 0U,
    AOTX_DCACHE_RELOC_BRANCH26   = 1U, /* internal ARM64 B/BL rel26 within code blob */
    AOTX_DCACHE_RELOC_HELPER_SYM = 2U, /* runtime helper symbol ID in target_or_sym */
    AOTX_DCACHE_RELOC_GUEST_RVA  = 3U, /* guest module RVA relative to module base */
    AOTX_DCACHE_RELOC_DISPATCH   = 4U, /* dispatch / exit trampoline ID */
    AOTX_DCACHE_RELOC_DATA_OFF   = 5U, /* literal / data pool offset */
    AOTX_DCACHE_RELOC_EXT_PC_REL = 6U, /* ADRP/ADD or PC-relative patch */
    AOTX_DCACHE_RELOC_USER_BASE  = 0x100U
} aotx_dcache_reloc_kind_t;

typedef enum aotx_dcache_helper_sym {
    AOTX_DCACHE_SYM_NONE          = 0U,
    AOTX_DCACHE_SYM_W62_LEAF      = 1U,
    AOTX_DCACHE_SYM_W62_RMW_OWNER = 2U,
    AOTX_DCACHE_SYM_W62_FP_BRIDGE = 3U
} aotx_dcache_helper_sym_t;

typedef struct aotx_dcache_key {
    uint8_t  pe_sha256[32];
    uint64_t hwcap;
    uint64_t hwcap2;
    uint32_t jit_version;
    uint32_t jit_mode;
    uint32_t page_size;    /* 0 -> auto-filled with aotx_host_page_size() */
    uint32_t flags;        /* AOTX_DCACHE_FLAG_* */
    uint32_t build_hash;   /* deterministic format/ABI/arch build fingerprint */
    uint32_t reserved_pad; /* must be 0 */
} aotx_dcache_key_t;

typedef struct aotx_dcache_header {
    uint8_t  magic[8];           /* "AOTXDC01" */
    uint32_t format_ver;         /* AOTX_DCACHE_FORMAT_VER */
    uint32_t header_size;        /* sizeof(aotx_dcache_header_t) */
    uint32_t jit_version;
    uint32_t jit_mode;
    uint8_t  pe_sha256[32];
    uint64_t hwcap;
    uint64_t hwcap2;
    uint32_t page_size;          /* power of 2 >= 4096 */
    uint32_t flags;              /* AOTX_DCACHE_FLAG_* */
    uint32_t entry_count;
    uint32_t reloc_count;
    uint64_t entries_off;        /* byte offset of RVA entry table */
    uint64_t relocs_off;         /* byte offset of relocation table */
    uint64_t code_off;           /* page-aligned byte offset of ARM64 code blob */
    uint64_t code_size;          /* unpadded byte length of code blob */
    uint64_t total_size;         /* code_off + align_up(code_size, page_size) */
    uint8_t  payload_sha256[32]; /* SHA-256 of entries||pad1||relocs||pad2||code||tail_pad */
    uint32_t build_hash;         /* deterministic format/ABI/arch build fingerprint */
    uint32_t reserved;           /* must be 0 */
    uint32_t reserved_pad;       /* must be 0 (keeps header_crc32 last without struct padding) */
    uint32_t header_crc32;       /* IEEE CRC32 over bytes [0..offsetof(header_crc32)) */
} aotx_dcache_header_t;

typedef struct aotx_dcache_entry {
    uint64_t rva;        /* guest module RVA */
    uint32_t code_off;   /* byte offset within code blob (4-byte aligned) */
    uint32_t code_bytes; /* byte length of ARM64 code (4-byte aligned) */
    uint32_t x86_bytes;  /* byte length of original x86/x64 guest bytes */
    uint32_t insn_count; /* guest instruction count */
    uint32_t flags;      /* AOTX_DCACHE_ENTRY_* */
    uint32_t reloc_base; /* optional first reloc index (0 if unused) */
    uint32_t guard;      /* minimum entry budget reserved by emitter (0 -> insn_count) */
    uint32_t reserved;   /* must be 0 */
} aotx_dcache_entry_t;

typedef struct aotx_dcache_reloc {
    uint32_t code_off;      /* byte offset within code blob (4-byte aligned) */
    uint32_t reloc_kind;    /* aotx_dcache_reloc_kind_t */
    uint64_t target_or_sym; /* blob offset, guest RVA, or helper symbol ID (never raw host ptr) */
} aotx_dcache_reloc_t;

typedef struct aotx_dcache_loaded {
    aotx_dcache_header_t  header;
    aotx_dcache_entry_t  *entries;        /* heap copy, entry_count items */
    aotx_dcache_reloc_t  *relocs;         /* heap copy, reloc_count items */
    const uint8_t        *code_raw;       /* high-VA mmap STRICTLY PROT_READ (owned here) */
    const uint8_t        *code_rx;        /* relocated RX arena (owned by w62_jit_dcache_mod; NULL on load_file) */
    size_t                code_map_len;   /* page-aligned length for code_raw mmap/munmap */
    uint64_t              module_base;    /* optional runtime module base set by caller */
    int                   entries_sorted; /* 1 if entries[] strictly ascending by rva */
    int                   valid;          /* 1 while loaded and ready */
    char                  path[PATH_MAX]; /* resolved cache file path */
} aotx_dcache_loaded_t;

/* Key & path helpers */
uint32_t aotx_dcache_default_build_hash(void);
void     aotx_dcache_key_set_build_hash(aotx_dcache_key_t *key, uint32_t build_hash);
int      aotx_dcache_make_key(const uint8_t pe_sha256[32], uint32_t jit_version,
                              uint32_t jit_mode, uint32_t flags, aotx_dcache_key_t *out);
bool aotx_dcache_key_equal(const aotx_dcache_key_t *a, const aotx_dcache_key_t *b);
int  aotx_dcache_filename(const aotx_dcache_key_t *key, char out[AOTX_DCACHE_FILENAME_CAP]);
int  aotx_dcache_path(const char *cache_dir, const aotx_dcache_key_t *key,
                      char *out, size_t out_cap);
int  aotx_dcache_ensure_dir(const char *cache_dir);

/* Header & HWCAP validation */
uint32_t aotx_dcache_header_crc32(const aotx_dcache_header_t *hdr);
int      aotx_dcache_check_host_hwcap(const aotx_dcache_header_t *hdr);
int      aotx_dcache_validate_header(const aotx_dcache_header_t *hdr,
                                     const aotx_dcache_key_t *expected_key,
                                     uint64_t file_size);

/* Atomic save (file write + fsync + rename; NEVER PROT_WRITE|PROT_EXEC).
 * Returns 0 on success or negative -errno. quota_bytes==0 -> 1 GiB default; UINT64_MAX -> skip LRU. */
int aotx_dcache_save_file(const char *path, const aotx_dcache_key_t *key,
                          const aotx_dcache_entry_t *entries, uint32_t entry_count,
                          const aotx_dcache_reloc_t *relocs, uint32_t reloc_count,
                          const void *code_buf, size_t code_size);
int aotx_dcache_save(const char *cache_dir, const aotx_dcache_key_t *key,
                     const aotx_dcache_entry_t *entries, uint32_t entry_count,
                     const aotx_dcache_reloc_t *relocs, uint32_t reloc_count,
                     const void *code_buf, size_t code_size, uint64_t quota_bytes);

/* Strict validated load + high-VA w10_map_off(PROT_READ, MAP_PRIVATE) into code_raw.
 * Leaves code_rx NULL so callers cannot execute unpatched file-backed bytes; caller must
 * relocate code_raw into a separate high-VA dual-mapped RX arena owned by w62_jit_dcache_mod.
 * Returns 0 on success, -ENOENT on miss, -EINVAL/-ENOTSUP/-EIO/-ENOMEM/-EACCES/-ENAMETOOLONG on rejection. */
int aotx_dcache_load_file(const char *path, const aotx_dcache_key_t *expected_key,
                          aotx_dcache_loaded_t *out);
int aotx_dcache_load(const char *cache_dir, const aotx_dcache_key_t *key,
                     aotx_dcache_loaded_t *out);
void aotx_dcache_unload(aotx_dcache_loaded_t *loaded);

/* Lookup & invalidation helpers (SMC / shutdown) */
const aotx_dcache_entry_t *aotx_dcache_find_entry(const aotx_dcache_loaded_t *loaded,
                                                  uint64_t rva);
int aotx_dcache_invalidate_file(const char *cache_dir, const aotx_dcache_key_t *key);
int aotx_dcache_invalidate_loaded(aotx_dcache_loaded_t *loaded, bool unlink_file);

/* Disk quota & LRU eviction (operates strictly on regular *.aotxdc files in cache_dir) */
int aotx_dcache_dir_stats(const char *cache_dir, uint64_t *total_bytes_out,
                          uint32_t *file_count_out);
int aotx_dcache_evict_lru(const char *cache_dir, uint64_t max_bytes,
                          const char *keep_path, uint32_t *evicted_out);

/* ---- W14-PERF-JIT+OS: PE32+ Volatile Metadata Parser ---- */

#define AOTX_PE_VOLATILE_MAX_ACCESS     (1U << 22) /* 4M RVA entries (16 MiB) */
#define AOTX_PE_VOLATILE_MAX_RANGES     (1U << 20) /* 1M range entries (8 MiB) */
#define AOTX_PE_VOLATILE_MAX_FILE_BYTES (512ULL * 1024ULL * 1024ULL)

typedef struct aotx_pe_volatile_range {
    uint32_t rva;
    uint32_t size;
} aotx_pe_volatile_range_t;

typedef struct aotx_pe_volatile_meta {
    uint32_t                 *access_rvas;      /* sorted, deduplicated RVA offsets */
    size_t                    access_count;
    aotx_pe_volatile_range_t *ranges;           /* sorted by rva, merged non-overlapping */
    size_t                    range_count;
    uint32_t                  metadata_version;
    uint32_t                  size_of_image;
    uint64_t                  image_base;
    bool                      valid;            /* true if valid PE/PE32+ header parsed */
    bool                      is_pe32_plus;     /* true if OptionalHeader.Magic == 0x020B */
    bool                      has_metadata;     /* true if VolatileMetadata table present */
} aotx_pe_volatile_meta_t;

/* Parses PE32+ IMAGE_LOAD_CONFIG_DIRECTORY64 -> VolatileMetadataPointer.
 * Returns 0 on success (including valid PE without volatile metadata: has_metadata=false),
 * or negative -errno (-EINVAL for malformed/OOB/truncated PE, -ENOENT, -ENOMEM, -EIO). */
int  aotx_pe_volatile_parse_buf(const void *buf, size_t len, aotx_pe_volatile_meta_t *out);
int  aotx_pe_volatile_parse_image(const void *image_base, size_t image_size,
                                  aotx_pe_volatile_meta_t *out);
int  aotx_pe_volatile_parse_file(const char *path, aotx_pe_volatile_meta_t *out);
bool aotx_pe_volatile_is_rva(const aotx_pe_volatile_meta_t *meta, uint32_t rva);
bool aotx_pe_volatile_overlaps(const aotx_pe_volatile_meta_t *meta, uint32_t rva, uint32_t len);
void aotx_pe_volatile_free(aotx_pe_volatile_meta_t *meta);

#endif /* AOTX_W7_1_PLATFORM_H */
