/* W2-1 device integration probe, not a sandbox. Only run trusted, locally
 * compiled probe images after host verify-map. CRC32C is not authentication. */
#include "rt_abi.h"
#include "rt_memfd.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "probe:%d: %s (errno=%d)\n", __LINE__, #x, errno);       \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)
typedef struct aotx_thread_context Context;
typedef struct {
  uint64_t va;
  const void *pc;
} Slot;
_Static_assert(sizeof(Slot) == 16, "L1 entry");
extern void aotx_w2_enter_aot(Context *, const void *);
extern void aotx_w2_dispatch_slow_trampoline(void);
static _Thread_local Slot l1[1024];
static _Thread_local uint32_t slow_calls;
static Slot *index_by_va;
static size_t count;
static uint64_t base, image_size;
static Context ctx, snapshot;
static uint64_t fault_rip;
static unsigned fault_reason, stage_calls;
static _Alignas(16) unsigned char host_stack[65536];
static _Alignas(16) uint64_t guest_stack[8192];
static uint64_t initial_rsp;

static uint16_t le16(const unsigned char *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static uint32_t le32(const unsigned char *p) {
  return le16(p) | ((uint32_t)le16(p + 2) << 16);
}
static uint64_t le64(const unsigned char *p) {
  return le32(p) | ((uint64_t)le32(p + 4) << 32);
}
static uint32_t header_crc(const unsigned char *p) {
  uint32_t crc = ~0u;
  for (size_t i = 0; i < 256; i++) {
    if (i < 0xa0 || i >= 0xa4)
      crc ^= p[i];
    for (int bit = 0; bit < 8; bit++)
      crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
  }
  return ~crc;
}
static int compare(const void *a, const void *b) {
  const Slot *x = a, *y = b;
  return (x->va > y->va) - (x->va < y->va);
}
static const Slot *find(uint64_t va) {
  Slot key = {va, NULL};
  return bsearch(&key, index_by_va, count, sizeof(Slot), compare);
}
const void *aotx_w2_lookup(uint64_t va) {
  ++slow_calls;
  const Slot *hit = find(va);
  if (!hit)
    return NULL;
  l1[va & 1023] = *hit;
  return hit->pc;
}
static int open_file(const char *path, uint64_t *size) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  struct stat st;
  CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= 256);
  *size = (uint64_t)st.st_size;
  return fd;
}
static void load_code(const char *path) {
  uint64_t size;
  int fd = open_file(path, &size);
  unsigned char h[256];
  CHECK(pread(fd, h, sizeof(h), 0) == sizeof(h));
  CHECK(!memcmp(h, "AOTX64\0\1", 8) && le32(h + 8) == AOTX_ABI_VERSION &&
        header_crc(h) == le32(h + 0xa0));
  CHECK(!(le32(h + 12) & ~15u) && (le32(h + 12) & 8));
  base = le64(h + 0x30);
  image_size = le64(h + 0x38);
  CHECK(base == 0x140000000ULL && image_size > 0x1160 &&
        image_size <= (1 << 24));
  uint64_t off = le64(h + 0x40), length = le64(h + 0x48), dir = le64(h + 0x50);
  count = le32(h + 0x58);
  CHECK(off && length && !(off % 16384) && !(length % 16384) && off <= size &&
        length <= size - off);
  CHECK(count && count <= 65536 && dir >= 256 && dir <= size &&
        count <= (size - dir) / 32);
  CHECK(dir + 32 * count <= off || dir >= off + length);
  const unsigned char *rx =
      mmap(NULL, length, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, off);
  CHECK(rx != MAP_FAILED && aotx_check_no_rwx_maps() == 0);
  index_by_va = calloc(count, sizeof(Slot));
  CHECK(index_by_va);
  uint64_t last = 0;
  for (size_t i = 0; i < count; i++) {
    unsigned char row[32];
    CHECK(pread(fd, row, sizeof(row), dir + 32 * i) == sizeof(row));
    uint64_t start = le32(row), bytes = le32(row + 4), rva = le32(row + 8),
             span = le32(row + 12);
    CHECK(start >= last && !(start % 4) && bytes && !(bytes % 4) &&
          start + bytes <= length);
    CHECK(span && rva + span <= image_size);
    index_by_va[i] = (Slot){base + rva, rx + start};
    last = start + bytes;
  }
  CHECK(close(fd) == 0);
  qsort(index_by_va, count, sizeof(Slot), compare);
  for (size_t i = 1; i < count; i++)
    CHECK(index_by_va[i - 1].va < index_by_va[i].va);
  // Empty tags never alias even VA=0: their low ten bits are not their slot.
  for (size_t i = 0; i < 1024; i++)
    l1[i].va = i ^ 1;
}
// The two fixtures only read image data. At the preferred VA, copy sections
// as data, then seal read-only. Guest x86 bytes are NEVER executed natively.
static void load_image(const char *path) {
  uint64_t size;
  int fd = open_file(path, &size);
  CHECK(size <= 1 << 24);
  const unsigned char *p = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
  CHECK(p != MAP_FAILED);
  CHECK(close(fd) == 0 && !memcmp(p, "MZ", 2));
  uint64_t nt = le32(p + 60);
  CHECK(nt <= size - 88 && !memcmp(p + nt, "PE\0\0", 4));
  CHECK(le16(p + nt + 4) == 0x8664 && le16(p + nt + 24) == 0x20b &&
        le64(p + nt + 48) == base && le32(p + nt + 80) == image_size);
  uint64_t table = nt + 24 + le16(p + nt + 20), n = le16(p + nt + 6);
  CHECK(table <= size && n <= (size - table) / 40);
  unsigned char *guest =
      mmap((void *)base, image_size, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  CHECK(guest == (void *)base);
  for (size_t i = 0; i < n; i++) {
    const unsigned char *s = p + table + i * 40;
    uint64_t va = le32(s + 12), len = le32(s + 16), raw = le32(s + 20);
    CHECK(raw + len <= size && va + len <= image_size);
    memcpy(guest + va, p + raw, len);
  }
  CHECK(mprotect(guest, image_size, PROT_READ) == 0 &&
        munmap((void *)p, size) == 0);
}
static void stage1(Context *c, uint64_t rip, uint32_t reason) {
  uintptr_t local = (uintptr_t)&c;
  CHECK(local >= (uintptr_t)host_stack && local < ctx.host_tramp_sp &&
        c == &ctx);
  fault_rip = rip;
  fault_reason = reason;
  snapshot = *c;
  stage_calls++;
}
static void reset(void) {
  stage_calls = 0;
  fault_reason = 0;
  fault_rip = 0;
  memset(&ctx, 0, sizeof(ctx));
  ctx.magic = AOTX_CTX_MAGIC;
  ctx.abi_version = AOTX_ABI_VERSION;
  ctx.cf_style = AOTX_CF_DIRTY;
  ctx.l1_icache_ptr = (uintptr_t)l1;
  ctx.dispatch_slow_fn = (uintptr_t)aotx_w2_dispatch_slow_trampoline;
  ctx.deopt_stage1_fn = (uintptr_t)stage1;
  ctx.host_tramp_sp = (uintptr_t)(host_stack + sizeof(host_stack));
  ctx.mxcsr = 0x1f80;
  ctx.eflags_mat = 0x8d7; // all arithmetic flags set on entry
  for (unsigned i = 0; i < 16; i++) {
    ctx.spill_gpr[i] = 0x1234000056780000ULL + i;
    for (unsigned j = 0; j < 16; j++)
      ctx.spill_xmm[i][j] = (i * 16 + j) ^ 0xa5;
  }
  double a = 1.5, b = 2.25;
  memcpy(ctx.spill_xmm[0], &a, 8);
  memcpy(ctx.spill_xmm[1], &b, 8);
  initial_rsp = (uintptr_t)&guest_stack[8183];
  ctx.spill_gpr[4] = initial_rsp;
  *(uint64_t *)initial_rsp = 0;
}
static void run(unsigned id) {
  const Slot *slot = find(base + 0x1000 + 32 * id);
  CHECK(slot);
  aotx_w2_enter_aot(&ctx, slot->pc);
}
static void trap(unsigned reason, uint64_t rip) {
  CHECK(stage_calls == 1 && fault_rip == rip && fault_reason == reason);
}
int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: w2_1_aot_loader trusted.aot matching.exe\n");
    return 2;
  }
  load_code(argv[1]);
  load_image(argv[2]);
  reset();
  run(0);
  double result = 3.75;
  CHECK(!stage_calls && ctx.spill_gpr[0] == 42 &&
        !memcmp(ctx.spill_xmm[0], &result, 8));
  CHECK(ctx.spill_gpr[10] == base + 0x100a &&
        ctx.spill_gpr[4] == initial_rsp + 8 && !slow_calls);
  reset();
  ctx.spill_gpr[2] = 0;
  Context before_lookup = ctx;
  run(2);
  CHECK(!memcmp(ctx.spill_xmm, before_lookup.spill_xmm, sizeof(ctx.spill_xmm)));
  CHECK(!stage_calls && ctx.spill_gpr[2] == 4 &&
        ctx.spill_gpr[4] == initial_rsp + 8 && slow_calls == 2);
  unsigned cold = slow_calls;
  reset();
  ctx.spill_gpr[2] = 0;
  run(2);
  CHECK(!stage_calls && ctx.spill_gpr[2] == 4 && slow_calls == cold);
  reset();
  ctx.spill_gpr[2] = 0;
  run(10);
  CHECK(!stage_calls && ctx.spill_gpr[2] == 1 && slow_calls == cold);
  reset();
  ctx.spill_gpr[0] = 37;
  run(11);
  CHECK(!stage_calls && ctx.spill_gpr[0] == 42);
  reset();
  Context expected = ctx;
  expected.spill_gpr[0] = 42;
  expected.spill_gpr[3] = 23;
  memcpy(expected.spill_xmm[0], &result, 8);
  run(5);
  trap(1, base + 0x10b1);
  uint64_t ud2 = fault_rip;
  CHECK(!memcmp(snapshot.spill_gpr, expected.spill_gpr,
                sizeof(expected.spill_gpr)));
  CHECK(!memcmp(snapshot.spill_xmm, expected.spill_xmm,
                sizeof(expected.spill_xmm)));
  CHECK(snapshot.eflags_mat == 2 && snapshot.mxcsr == expected.mxcsr &&
        snapshot.cf_style == AOTX_CF_DIRTY);
  reset();
  run(6);
  trap(1, base + 0x10c0);
  reset();
  ctx.spill_gpr[1] = 0;
  run(8);
  trap(5, base + 0x1100);
  reset();
  ctx.spill_gpr[1] = 1;
  ctx.spill_gpr[2] = 2;
  run(8);
  trap(6, base + 0x1100);
  reset();
  ctx.spill_gpr[0] = base + 1;
  run(9);
  trap(4, base + 0x1120);
  reset();
  ctx.spill_gpr[0] = 0;
  run(7);
  trap(2, 0);
  CHECK(slow_calls == cold + 1);
  CHECK(count == 12 || count == 14);
  if (count == 14) {
    reset();
    run(12);
    trap(3, base + 0x1180);
    CHECK(snapshot.spill_gpr[4] == initial_rsp);
    reset();
    run(13);
    trap(1, ud2);
    CHECK(snapshot.spill_gpr[4] == initial_rsp - 8 &&
          *(uint64_t *)(initial_rsp - 8) == base + 0x11a5);
  }
  int rwx = aotx_check_no_rwx_maps();
  CHECK(rwx == 0);
  printf(
      "{\"direct_call\":true,\"rax\":42,\"xmm0\":3.75,\"indirect_l1_hit\":true,"
      "\"dispatch_slow_calls\":%u,\"warm_extra_calls\":0,\"including_"
      "unresolved\":%u,"
      "\"deopt_rip\":\"0x%" PRIx64
      "\",\"reason\":\"UNSUPPORTED_OPCODE\",\"deopt_regs_ok\":true,"
      "\"div_zero\":true,\"div_overflow\":true,\"align_fault\":true,\"indirect_"
      "miss\":true,\"iat_and_nested_checked\":%s,\"rwxp_count\":%d}\n",
      cold, slow_calls, ud2, count == 14 ? "true" : "false", rwx);
  free(index_by_va);
  return 0;
}
