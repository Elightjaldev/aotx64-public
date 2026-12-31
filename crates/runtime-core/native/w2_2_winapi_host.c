/* W2-2 native WinAPI bridge & CLI PE32+ runner for RMX5051 (trusted local
 * probe images only; CRC32C is structural verification, not authentication). */
#define _POSIX_C_SOURCE 200809L
#include "rt_abi.h"
#include "rt_memfd.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "w2_2:%d: %s (errno=%d)\n", __LINE__, #x, errno);        \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

typedef struct aotx_thread_context Context;

/* Synthetic thunk VA space & IDs matching crates/thunk-abi/src/lib.rs. */
#define THUNK_VA_BASE 0x7FFFF0000000ULL
#define THUNK_VA_STRIDE 16ULL
#define MAX_THUNK_ID 21U
#define REV_SENTINEL_BASE 0xDEAD000000001000ULL
#define MAX_REV_DEPTH 16U

#define HMOD_KERNEL32 0x7FFF00010000ULL
#define HMOD_KERNELBASE 0x7FFF00020000ULL
#define HMOD_UCRTBASE 0x7FFF00030000ULL
#define HMOD_MSVCRT 0x7FFF00040000ULL
#define HMOD_NTDLL 0x7FFF00050000ULL

#define HANDLE_STDIN 0x1000ULL
#define HANDLE_STDOUT 0x1001ULL
#define HANDLE_STDERR 0x1002ULL
#define HANDLE_HEAP 0x2001ULL

#define ERROR_SUCCESS 0U
#define ERROR_ACCESS_DENIED 5U
#define ERROR_INVALID_PARAMETER 87U
#define ERROR_MOD_NOT_FOUND 126U
#define ERROR_PROC_NOT_FOUND 127U

enum {
  THUNK_EXIT_PROCESS = 1,
  THUNK_GET_STD_HANDLE = 2,
  THUNK_WRITE_FILE = 3,
  THUNK_GET_PROCESS_HEAP = 4,
  THUNK_HEAP_ALLOC = 5,
  THUNK_HEAP_FREE = 6,
  THUNK_VIRTUAL_ALLOC = 7,
  THUNK_VIRTUAL_FREE = 8,
  THUNK_TLS_ALLOC = 9,
  THUNK_TLS_GET_VALUE = 10,
  THUNK_TLS_SET_VALUE = 11,
  THUNK_GET_LAST_ERROR = 12,
  THUNK_SET_LAST_ERROR = 13,
  THUNK_GET_TICK_COUNT64 = 14,
  THUNK_QUERY_PERFORMANCE_COUNTER = 15,
  THUNK_QUERY_PERFORMANCE_FREQUENCY = 16,
  THUNK_GET_MODULE_HANDLE_A = 17,
  THUNK_GET_PROC_ADDRESS = 18,
  THUNK_TLS_FREE = 19,
  THUNK_RUN_CALLBACK_DEMO = 20,
  THUNK_SUM_MIXED_DEMO = 21,
};

typedef struct {
  uint64_t va;
  const void *pc;
} L1Slot;
_Static_assert(sizeof(L1Slot) == 16, "L1Slot size");

/* Per-call guest register snapshot placed on native stack by call_thunk. */
struct aotx_thunk_call_frame {
  uint64_t gpr[16];
  uint8_t xmm[16][16];
};
_Static_assert(offsetof(struct aotx_thunk_call_frame, gpr) == 0, "gpr off");
_Static_assert(offsetof(struct aotx_thunk_call_frame, xmm) == 128, "xmm off");

struct aotx_rev_cb_args {
  uint64_t gpr_args[4];
  double fp_args[4];
  uint64_t arg5;
  uint64_t arg6;
  uint32_t fp_mask;
  uint32_t _pad;
  uint64_t ret_rax;
  double ret_xmm0;
};
_Static_assert(offsetof(struct aotx_rev_cb_args, gpr_args) == 0, "gpr_args");
_Static_assert(offsetof(struct aotx_rev_cb_args, fp_args) == 32, "fp_args");
_Static_assert(offsetof(struct aotx_rev_cb_args, ret_rax) == 88, "ret_rax");
_Static_assert(offsetof(struct aotx_rev_cb_args, ret_xmm0) == 96, "ret_xmm0");

struct aotx_rev_thunk_frame {
  uint64_t sentinel_ret_va;
  uint64_t saved_guest_rsp;
  uint64_t callback_guest_va;
  uint64_t native_return_sp;
};
_Static_assert(sizeof(struct aotx_rev_thunk_frame) == 32, "rev frame size");
_Static_assert(offsetof(struct aotx_rev_thunk_frame, native_return_sp) == 24,
               "native_return_sp");

struct aotx_rev_thunk_stack {
  uint32_t depth;
  uint32_t max_depth;
  uint32_t peak_depth;
  uint32_t total_calls;
  struct aotx_rev_thunk_frame frames[MAX_REV_DEPTH];
};
_Static_assert(offsetof(struct aotx_rev_thunk_stack, depth) == 0, "depth");
_Static_assert(offsetof(struct aotx_rev_thunk_stack, frames) == 16, "frames");

/* Real Windows x64 TEB & PEB layouts accessed directly by guest gs:[disp32]. */
struct win64_peb {
  uint8_t reserved0[0x10];
  uint64_t image_base_address; /* +0x10 */
  uint8_t reserved1[0x100];
};
_Static_assert(offsetof(struct win64_peb, image_base_address) == 0x10,
               "PEB.ImageBaseAddress");

struct win64_teb {
  uint64_t exception_list;   /* +0x00 */
  uint64_t stack_base;       /* +0x08 */
  uint64_t stack_limit;      /* +0x10 */
  uint64_t sub_system_tib;   /* +0x18 */
  uint64_t fiber_data;       /* +0x20 */
  uint64_t arbitrary_user;   /* +0x28 */
  uint64_t self;             /* +0x30 */
  uint8_t pad38[0x20];       /* +0x38..0x57 */
  uint64_t tls_array_ptr;    /* +0x58 */
  uint64_t peb_ptr;          /* +0x60 */
  uint32_t last_error_value; /* +0x68 */
  uint8_t pad6c[0x1480 - 0x6c];
  uint64_t tls_slots[64]; /* +0x1480..0x167F */
  uint8_t tail[0x180];
};
_Static_assert(offsetof(struct win64_teb, stack_base) == 0x08, "TEB.StackBase");
_Static_assert(offsetof(struct win64_teb, stack_limit) == 0x10,
               "TEB.StackLimit");
_Static_assert(offsetof(struct win64_teb, self) == 0x30, "TEB.Self");
_Static_assert(offsetof(struct win64_teb, tls_array_ptr) == 0x58,
               "TEB.TlsArray");
_Static_assert(offsetof(struct win64_teb, peb_ptr) == 0x60, "TEB.PEB");
_Static_assert(offsetof(struct win64_teb, last_error_value) == 0x68,
               "TEB.LastErrorValue");
_Static_assert(offsetof(struct win64_teb, tls_slots) == 0x1480,
               "TEB.TlsSlots");

extern void aotx_w2_2_enter_aot(Context *ctx, const void *pc,
                                uint64_t *out_nzcv);
extern void aotx_w2_2_dispatch_slow_trampoline(void);
extern void aotx_w2_2_call_thunk(void);
extern void aotx_w2_2_enter_rev_cb(Context *ctx, const void *cb_pc,
                                   uint64_t cb_rsp, uint64_t sentinel_ret_va,
                                   struct aotx_rev_cb_args *io,
                                   uint64_t *native_sp_slot);
extern void aotx_w2_2_rev_sentinel_return(void);
extern void aotx_w2_2_clobber_aapcs64_volatile(void);

static _Thread_local L1Slot l1[1024];
static _Thread_local uint32_t slow_calls;
static L1Slot *index_by_va;
static size_t fn_count;
static uint64_t image_base, image_size, entry_va;
static unsigned char *guest_image;
static Context ctx, fault_snapshot;
static uint64_t fault_rip;
static uint32_t fault_reason, stage_calls;
static _Alignas(16) unsigned char host_stack[131072];
static _Alignas(16) unsigned char guest_stack[131072];
static _Alignas(64) struct win64_teb teb;
static _Alignas(64) struct win64_peb peb;
static struct aotx_rev_thunk_stack rev_stack;
static uint64_t tls_alloc_mask;

/* Track VirtualAlloc mappings for exact page-aligned VirtualFree. */
#define MAX_VALLOCS 64
struct valloc_rec {
  void *ptr;
  size_t len;
};
static struct valloc_rec vallocs[MAX_VALLOCS];

/* Runtime telemetry & captured stdout buffer. */
static char captured_stdout[8192];
static size_t captured_stdout_len;
static int guest_exited;
static uint32_t guest_exit_code = 0xFFFFFFFFU;
static uint32_t thunk_calls;
static uint32_t bound_iat_count;
static uint32_t valloc_rwx_rejected;
static uint32_t gpa_native_hits, gpa_guest_hits, gpa_missing_hits;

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

static int ascii_eq_ci_dll(const char *a, const char *canon_dll) {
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
  return strcmp(buf, canon_dll) == 0;
}

struct thunk_name_rec {
  const char *dll;
  const char *name;
  uint32_t id;
};

static const struct thunk_name_rec THUNK_TABLE[] = {
    {"kernel32.dll", "ExitProcess", THUNK_EXIT_PROCESS},
    {"kernel32.dll", "GetStdHandle", THUNK_GET_STD_HANDLE},
    {"kernel32.dll", "WriteFile", THUNK_WRITE_FILE},
    {"kernel32.dll", "GetProcessHeap", THUNK_GET_PROCESS_HEAP},
    {"kernel32.dll", "HeapAlloc", THUNK_HEAP_ALLOC},
    {"kernel32.dll", "HeapFree", THUNK_HEAP_FREE},
    {"kernel32.dll", "VirtualAlloc", THUNK_VIRTUAL_ALLOC},
    {"kernel32.dll", "VirtualFree", THUNK_VIRTUAL_FREE},
    {"kernel32.dll", "TlsAlloc", THUNK_TLS_ALLOC},
    {"kernel32.dll", "TlsGetValue", THUNK_TLS_GET_VALUE},
    {"kernel32.dll", "TlsSetValue", THUNK_TLS_SET_VALUE},
    {"kernel32.dll", "GetLastError", THUNK_GET_LAST_ERROR},
    {"kernel32.dll", "SetLastError", THUNK_SET_LAST_ERROR},
    {"kernel32.dll", "GetTickCount64", THUNK_GET_TICK_COUNT64},
    {"kernel32.dll", "QueryPerformanceCounter", THUNK_QUERY_PERFORMANCE_COUNTER},
    {"kernel32.dll", "QueryPerformanceFrequency",
     THUNK_QUERY_PERFORMANCE_FREQUENCY},
    {"kernel32.dll", "GetModuleHandleA", THUNK_GET_MODULE_HANDLE_A},
    {"kernel32.dll", "GetProcAddress", THUNK_GET_PROC_ADDRESS},
    {"kernel32.dll", "TlsFree", THUNK_TLS_FREE},
    {"ucrtbase.dll", "RunCallbackDemo", THUNK_RUN_CALLBACK_DEMO},
    {"ucrtbase.dll", "SumMixedDemo", THUNK_SUM_MIXED_DEMO},
};

static uint32_t lookup_thunk_id(const char *dll, const char *sym) {
  if (!dll || !sym)
    return 0;
  int is_k32 =
      ascii_eq_ci_dll(dll, "kernel32.dll") || ascii_eq_ci_dll(dll, "kernelbase.dll");
  int is_ucrt =
      ascii_eq_ci_dll(dll, "ucrtbase.dll") || ascii_eq_ci_dll(dll, "msvcrt.dll");
  for (size_t i = 0; i < sizeof(THUNK_TABLE) / sizeof(THUNK_TABLE[0]); i++) {
    int dll_match = (is_k32 && strcmp(THUNK_TABLE[i].dll, "kernel32.dll") == 0) ||
                    (is_ucrt && strcmp(THUNK_TABLE[i].dll, "ucrtbase.dll") == 0);
    if (dll_match && strcmp(THUNK_TABLE[i].name, sym) == 0)
      return THUNK_TABLE[i].id;
  }
  return 0;
}

static uint64_t thunk_id_to_va(uint32_t id) {
  return id ? (THUNK_VA_BASE + (uint64_t)id * THUNK_VA_STRIDE) : 0;
}

static uint32_t va_to_thunk_id(uint64_t va) {
  if (va < THUNK_VA_BASE + THUNK_VA_STRIDE)
    return 0;
  uint64_t d = va - THUNK_VA_BASE;
  if (d % THUNK_VA_STRIDE != 0)
    return 0;
  uint64_t id = d / THUNK_VA_STRIDE;
  return (id >= 1 && id <= MAX_THUNK_ID) ? (uint32_t)id : 0;
}

static int compare_slot(const void *a, const void *b) {
  const L1Slot *x = a, *y = b;
  return (x->va > y->va) - (x->va < y->va);
}

static const L1Slot *find_code(uint64_t va) {
  L1Slot key = {va, NULL};
  return bsearch(&key, index_by_va, fn_count, sizeof(L1Slot), compare_slot);
}

/* Lookup a guest PE export by name or ordinal from the loaded PE image. */
static uint64_t find_guest_export(const char *name_or_ord) {
  if (!guest_image || image_size < 0x200)
    return 0;
  uint32_t nt = le32(guest_image + 60);
  if (nt + 0x88 > image_size)
    return 0;
  uint32_t exp_rva = le32(guest_image + nt + 0x88);
  uint32_t exp_size = le32(guest_image + nt + 0x8c);
  if (!exp_rva || exp_size < 40 || (uint64_t)exp_rva + exp_size > image_size)
    return 0;
  const unsigned char *exp = guest_image + exp_rva;
  uint32_t ord_base = le32(exp + 16);
  uint32_t num_funcs = le32(exp + 20);
  uint32_t num_names = le32(exp + 24);
  uint32_t funcs_rva = le32(exp + 28);
  uint32_t names_rva = le32(exp + 32);
  uint32_t ords_rva = le32(exp + 36);
  if ((uint64_t)funcs_rva + 4ULL * num_funcs > image_size)
    return 0;
  uintptr_t raw = (uintptr_t)name_or_ord;
  if (raw < 0x10000U) {
    if (raw < ord_base || raw - ord_base >= num_funcs)
      return 0;
    uint32_t fn_rva = le32(guest_image + funcs_rva + 4 * (raw - ord_base));
    return (fn_rva && fn_rva < image_size) ? (image_base + fn_rva) : 0;
  }
  if ((uint64_t)names_rva + 4ULL * num_names > image_size ||
      (uint64_t)ords_rva + 2ULL * num_names > image_size)
    return 0;
  for (uint32_t i = 0; i < num_names; i++) {
    uint32_t nrva = le32(guest_image + names_rva + 4 * i);
    if (!nrva || nrva >= image_size)
      continue;
    const char *ename = (const char *)(guest_image + nrva);
    if (strcmp(ename, name_or_ord) == 0) {
      uint16_t ord_idx = le16(guest_image + ords_rva + 2 * i);
      if (ord_idx >= num_funcs)
        return 0;
      uint32_t fn_rva = le32(guest_image + funcs_rva + 4 * ord_idx);
      if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_size)
        return 0; /* forwarder not routed here */
      return (fn_rva && fn_rva < image_size) ? (image_base + fn_rva) : 0;
    }
  }
  return 0;
}

const void *aotx_w2_2_lookup(Context *c, uint64_t va) {
  (void)c;
  ++slow_calls;
  if (rev_stack.depth > 0 &&
      rev_stack.frames[rev_stack.depth - 1].sentinel_ret_va == va) {
    return (const void *)aotx_w2_2_rev_sentinel_return;
  }
  if (va_to_thunk_id(va) != 0) {
    l1[va & 1023] = (L1Slot){va, (const void *)aotx_w2_2_call_thunk};
    return (const void *)aotx_w2_2_call_thunk;
  }
  const L1Slot *hit = find_code(va);
  if (!hit)
    return NULL;
  l1[va & 1023] = *hit;
  return hit->pc;
}

/* Invoke a compiled guest x86-64 callback from native ARM64 C code. */
int aotx_w2_2_invoke_guest_cb(Context *c, uint64_t guest_cb_va,
                              uint64_t caller_guest_rsp,
                              struct aotx_rev_cb_args *io) {
  if (!c || c->rev_thunk_frames_ptr != (uintptr_t)&rev_stack)
    return -1;
  if (rev_stack.depth >= rev_stack.max_depth)
    return -2;
  const L1Slot *slot = find_code(guest_cb_va);
  if (!slot)
    return -3;

  uint64_t sentinel = REV_SENTINEL_BASE + ((uint64_t)rev_stack.depth << 4);
  /* Align down to 16 bytes, reserve 32B shadow + 16B stack args (48B, mult 16),
   * then push 8-byte sentinel return VA => cb_rsp % 16 == 8 (Win64 ABI!). */
  uint64_t frame_top = (caller_guest_rsp - 16ULL) & ~15ULL;
  uint64_t cb_rsp = frame_top - 48ULL - 8ULL;
  if (cb_rsp < teb.stack_limit + 64ULL || frame_top > teb.stack_base)
    return -4;

  *(uint64_t *)(uintptr_t)(cb_rsp + 0x00) = sentinel;
  memset((void *)(uintptr_t)(cb_rsp + 0x08), 0, 32);
  *(uint64_t *)(uintptr_t)(cb_rsp + 0x28) = io->arg5;
  *(uint64_t *)(uintptr_t)(cb_rsp + 0x30) = io->arg6;

  struct aotx_rev_thunk_frame *f = &rev_stack.frames[rev_stack.depth];
  f->sentinel_ret_va = sentinel;
  f->saved_guest_rsp = caller_guest_rsp;
  f->callback_guest_va = guest_cb_va;
  f->native_return_sp = 0;
  rev_stack.depth++;
  if (rev_stack.depth > rev_stack.peak_depth)
    rev_stack.peak_depth = rev_stack.depth;
  rev_stack.total_calls++;

  aotx_w2_2_enter_rev_cb(c, slot->pc, cb_rsp, sentinel, io,
                         &f->native_return_sp);
  rev_stack.depth--;
  return 0;
}

/* Native AAPCS64 target for Win64 mixed int/double positional-slot test. */
__attribute__((noinline)) static double
sum_mixed_aapcs64(int32_t a, double b, int32_t c, double d, int32_t e,
                  double f) {
  double res = (double)a * 1.0 + b * 10.0 + (double)c * 100.0 + d * 1000.0 +
               (double)e * 10000.0 + f * 100000.0;
  /* Clobber all AAPCS64 volatile registers + upper 64 bits of v8..v15 to prove
   * aotx_w2_2_call_thunk preserves Win64 callee-saved RDI/RSI/XMM6..XMM15. */
  aotx_w2_2_clobber_aapcs64_volatile();
  return res;
}

static uint64_t guest_stack_arg(const struct aotx_thunk_call_frame *f,
                                size_t slot_from_5) {
  uint64_t addr = f->gpr[4] + 0x28ULL + (uint64_t)slot_from_5 * 8ULL;
  if (addr < teb.stack_limit || addr + 8ULL > teb.stack_base)
    return 0;
  return *(const uint64_t *)(uintptr_t)addr;
}

static void record_stdout(const void *buf, size_t n) {
  if (!buf || !n)
    return;
  size_t avail = sizeof(captured_stdout) - 1 - captured_stdout_len;
  size_t copy = n < avail ? n : avail;
  if (copy) {
    memcpy(captured_stdout + captured_stdout_len, buf, copy);
    captured_stdout_len += copy;
    captured_stdout[captured_stdout_len] = '\0';
  }
}

/* Main forward thunk dispatcher called from aotx_w2_2_call_thunk.
 * Returns: 0 = resume guest, 1 = ExitProcess clean exit, <0 = IAT_STUB error. */
int aotx_w2_2_thunk_dispatch(Context *c, uint64_t thunk_va,
                             struct aotx_thunk_call_frame *f) {
  uint32_t id = va_to_thunk_id(thunk_va);
  if (!id)
    return -1;
  thunk_calls++;

  /* Win64 positional GPR args: RCX=gpr[1], RDX=gpr[2], R8=gpr[8], R9=gpr[9]. */
  uint64_t rcx = f->gpr[1];
  uint64_t rdx = f->gpr[2];
  uint64_t r8 = f->gpr[8];
  uint64_t r9 = f->gpr[9];

  switch (id) {
  case THUNK_EXIT_PROCESS:
    guest_exit_code = (uint32_t)rcx;
    guest_exited = 1;
    return 1;

  case THUNK_GET_STD_HANDLE: {
    int32_t kind = (int32_t)(uint32_t)rcx;
    if (kind == -11)
      f->gpr[0] = HANDLE_STDOUT;
    else if (kind == -12)
      f->gpr[0] = HANDLE_STDERR;
    else if (kind == -10)
      f->gpr[0] = HANDLE_STDIN;
    else
      f->gpr[0] = UINT64_MAX;
    return 0;
  }

  case THUNK_WRITE_FILE: {
    const void *buf = (const void *)(uintptr_t)rdx;
    uint32_t len = (uint32_t)r8;
    uint32_t *written = (uint32_t *)(uintptr_t)r9;
    int fd = (rcx == HANDLE_STDOUT)   ? STDOUT_FILENO
             : (rcx == HANDLE_STDERR) ? STDERR_FILENO
                                      : -1;
    if (fd < 0 || (!buf && len > 0)) {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
      return 0;
    }
    ssize_t done = len ? write(fd, buf, len) : 0;
    if (done < 0) {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
      return 0;
    }
    if (rcx == HANDLE_STDOUT)
      record_stdout(buf, (size_t)done);
    if (written)
      *written = (uint32_t)done;
    f->gpr[0] = 1;
    return 0;
  }

  case THUNK_GET_PROCESS_HEAP:
    f->gpr[0] = HANDLE_HEAP;
    return 0;

  case THUNK_HEAP_ALLOC: {
    uint32_t flags = (uint32_t)rdx;
    size_t sz = (size_t)r8;
    if (sz == 0)
      sz = 16;
    void *p = (flags & 0x8U) ? calloc(1, sz) : malloc(sz);
    f->gpr[0] = (uintptr_t)p;
    return 0;
  }

  case THUNK_HEAP_FREE: {
    void *p = (void *)(uintptr_t)r8;
    free(p);
    f->gpr[0] = 1;
    return 0;
  }

  case THUNK_VIRTUAL_ALLOC: {
    size_t sz = (size_t)rdx;
    uint32_t protect = (uint32_t)r9;
    long ps = sysconf(_SC_PAGESIZE);
    size_t page = ps > 0 ? (size_t)ps : 4096;
    if (sz == 0)
      sz = page;
    size_t aligned = (sz + page - 1) & ~(page - 1);
    /* INV-5 strict W^X: reject PAGE_EXECUTE_READWRITE (0x40) & WRITECOPY (0x80). */
    if (protect == 0x40U || protect == 0x80U) {
      valloc_rwx_rejected++;
      teb.last_error_value = ERROR_ACCESS_DENIED;
      f->gpr[0] = 0;
      return 0;
    }
    int prot = PROT_NONE;
    if (protect == 0x04U) {
      prot = PROT_READ | PROT_WRITE;
    } else if (protect == 0x02U) {
      prot = PROT_READ;
    } else if (protect == 0x20U) {
      prot = PROT_READ | PROT_EXEC;
    } else if (protect == 0x01U) {
      prot = PROT_NONE;
    } else {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
      return 0;
    }
    void *p = mmap(NULL, aligned, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
      f->gpr[0] = 0;
      return 0;
    }
    for (size_t i = 0; i < MAX_VALLOCS; i++) {
      if (!vallocs[i].ptr) {
        vallocs[i].ptr = p;
        vallocs[i].len = aligned;
        break;
      }
    }
    f->gpr[0] = (uintptr_t)p;
    return 0;
  }

  case THUNK_VIRTUAL_FREE: {
    void *p = (void *)(uintptr_t)rcx;
    for (size_t i = 0; i < MAX_VALLOCS; i++) {
      if (vallocs[i].ptr == p) {
        int ok = munmap(vallocs[i].ptr, vallocs[i].len) == 0;
        vallocs[i].ptr = NULL;
        vallocs[i].len = 0;
        f->gpr[0] = ok ? 1 : 0;
        return 0;
      }
    }
    teb.last_error_value = ERROR_INVALID_PARAMETER;
    f->gpr[0] = 0;
    return 0;
  }

  case THUNK_TLS_ALLOC: {
    for (uint32_t i = 0; i < 64; i++) {
      if (!(tls_alloc_mask & (1ULL << i))) {
        tls_alloc_mask |= (1ULL << i);
        teb.tls_slots[i] = 0;
        f->gpr[0] = i;
        return 0;
      }
    }
    f->gpr[0] = 0xFFFFFFFFU;
    return 0;
  }

  case THUNK_TLS_GET_VALUE: {
    uint32_t idx = (uint32_t)rcx;
    if (idx < 64 && (tls_alloc_mask & (1ULL << idx))) {
      teb.last_error_value = ERROR_SUCCESS;
      f->gpr[0] = teb.tls_slots[idx];
    } else {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
    }
    return 0;
  }

  case THUNK_TLS_SET_VALUE: {
    uint32_t idx = (uint32_t)rcx;
    if (idx < 64 && (tls_alloc_mask & (1ULL << idx))) {
      teb.tls_slots[idx] = rdx;
      f->gpr[0] = 1;
    } else {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
    }
    return 0;
  }

  case THUNK_TLS_FREE: {
    uint32_t idx = (uint32_t)rcx;
    if (idx < 64 && (tls_alloc_mask & (1ULL << idx))) {
      tls_alloc_mask &= ~(1ULL << idx);
      teb.tls_slots[idx] = 0;
      f->gpr[0] = 1;
    } else {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
    }
    return 0;
  }

  case THUNK_GET_LAST_ERROR:
    f->gpr[0] = teb.last_error_value;
    return 0;

  case THUNK_SET_LAST_ERROR:
    teb.last_error_value = (uint32_t)rcx;
    return 0;

  case THUNK_GET_TICK_COUNT64: {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    f->gpr[0] = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    return 0;
  }

  case THUNK_QUERY_PERFORMANCE_COUNTER: {
    int64_t *out = (int64_t *)(uintptr_t)rcx;
    if (!out) {
      f->gpr[0] = 0;
      return 0;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    *out = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    f->gpr[0] = 1;
    return 0;
  }

  case THUNK_QUERY_PERFORMANCE_FREQUENCY: {
    int64_t *out = (int64_t *)(uintptr_t)rcx;
    if (!out) {
      f->gpr[0] = 0;
      return 0;
    }
    *out = 1000000000LL;
    f->gpr[0] = 1;
    return 0;
  }

  case THUNK_GET_MODULE_HANDLE_A: {
    const char *name = (const char *)(uintptr_t)rcx;
    if (!name) {
      f->gpr[0] = image_base;
      return 0;
    }
    if (ascii_eq_ci_dll(name, "kernel32.dll")) {
      f->gpr[0] = HMOD_KERNEL32;
    } else if (ascii_eq_ci_dll(name, "kernelbase.dll")) {
      f->gpr[0] = HMOD_KERNELBASE;
    } else if (ascii_eq_ci_dll(name, "ucrtbase.dll")) {
      f->gpr[0] = HMOD_UCRTBASE;
    } else if (ascii_eq_ci_dll(name, "msvcrt.dll")) {
      f->gpr[0] = HMOD_MSVCRT;
    } else if (ascii_eq_ci_dll(name, "ntdll.dll")) {
      f->gpr[0] = HMOD_NTDLL;
    } else {
      teb.last_error_value = ERROR_MOD_NOT_FOUND;
      f->gpr[0] = 0;
    }
    return 0;
  }

  case THUNK_GET_PROC_ADDRESS: {
    uint64_t hmod = rcx;
    const char *sym = (const char *)(uintptr_t)rdx;
    if (!sym) {
      teb.last_error_value = ERROR_PROC_NOT_FOUND;
      gpa_missing_hits++;
      f->gpr[0] = 0;
      return 0;
    }
    const char *native_dll = NULL;
    if (hmod == HMOD_KERNEL32)
      native_dll = "kernel32.dll";
    else if (hmod == HMOD_KERNELBASE)
      native_dll = "kernelbase.dll";
    else if (hmod == HMOD_UCRTBASE)
      native_dll = "ucrtbase.dll";
    else if (hmod == HMOD_MSVCRT)
      native_dll = "msvcrt.dll";
    else if (hmod == HMOD_NTDLL)
      native_dll = "ntdll.dll";

    if (native_dll) {
      uint32_t tid = ((uintptr_t)sym >= 0x10000U)
                         ? lookup_thunk_id(native_dll, sym)
                         : 0;
      if (tid) {
        gpa_native_hits++;
        f->gpr[0] = thunk_id_to_va(tid);
        return 0;
      }
      teb.last_error_value = ERROR_PROC_NOT_FOUND;
      gpa_missing_hits++;
      f->gpr[0] = 0;
      return 0;
    }
    if (hmod == image_base) {
      uint64_t gva = find_guest_export(sym);
      if (gva) {
        gpa_guest_hits++;
        f->gpr[0] = gva;
        return 0;
      }
    }
    teb.last_error_value = ERROR_PROC_NOT_FOUND;
    gpa_missing_hits++;
    f->gpr[0] = 0;
    return 0;
  }

  case THUNK_RUN_CALLBACK_DEMO: {
    uint64_t cb_va = rcx;
    struct aotx_rev_cb_args io;
    memset(&io, 0, sizeof(io));
    io.gpr_args[0] = rdx; /* a1 -> RCX */
    io.gpr_args[1] = r8;  /* a2 -> RDX */
    io.gpr_args[2] = r9;  /* a3 -> R8 */
    io.gpr_args[3] = guest_stack_arg(f, 0); /* a4 -> R9 */
    io.arg5 = guest_stack_arg(f, 1);        /* a5 -> [RSP+0x28] */
    int rc = aotx_w2_2_invoke_guest_cb(c, cb_va, f->gpr[4], &io);
    if (rc != 0) {
      teb.last_error_value = ERROR_INVALID_PARAMETER;
      f->gpr[0] = 0;
      return 0;
    }
    f->gpr[0] = io.ret_rax;
    return 0;
  }

  case THUNK_SUM_MIXED_DEMO: {
    /* Win64 positional slots:
     * arg0 (int a):    RCX
     * arg1 (double b): XMM1 (NOT XMM0!)
     * arg2 (int c):    R8   (NOT RDX!)
     * arg3 (double d): XMM3 (NOT XMM1!)
     * arg4 (int e):    [RSP+0x28]
     * arg5 (double f): [RSP+0x30] */
    int32_t a = (int32_t)(uint32_t)rcx;
    double b = 0.0, d = 0.0, f6 = 0.0;
    memcpy(&b, f->xmm[1], sizeof(double));
    int32_t c3 = (int32_t)(uint32_t)r8;
    memcpy(&d, f->xmm[3], sizeof(double));
    int32_t e = (int32_t)(uint32_t)guest_stack_arg(f, 0);
    uint64_t raw_f6 = guest_stack_arg(f, 1);
    memcpy(&f6, &raw_f6, sizeof(double));

    double result = sum_mixed_aapcs64(a, b, c3, d, e, f6);
    memset(f->xmm[0], 0, 16);
    memcpy(f->xmm[0], &result, sizeof(double));
    return 0;
  }

  default:
    return -1;
  }
}

static int open_file(const char *path, uint64_t *size) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  struct stat st;
  CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= 256);
  *size = (uint64_t)st.st_size;
  return fd;
}

static void load_aot(const char *path) {
  uint64_t size;
  int fd = open_file(path, &size);
  unsigned char h[256];
  CHECK(pread(fd, h, sizeof(h), 0) == sizeof(h));
  CHECK(!memcmp(h, "AOTX64\0\1", 8) && le32(h + 8) == AOTX_ABI_VERSION &&
        header_crc(h) == le32(h + 0xa0));
  CHECK(!(le32(h + 12) & ~15u) && (le32(h + 12) & 8));
  image_base = le64(h + 0x30);
  image_size = le64(h + 0x38);
  CHECK(image_base >= 0x10000ULL && image_size > 0 && image_size <= (1U << 25));
  uint64_t off = le64(h + 0x40), length = le64(h + 0x48), dir = le64(h + 0x50);
  fn_count = le32(h + 0x58);
  CHECK(off && length && !(off % 16384) && !(length % 16384) && off <= size &&
        length <= size - off);
  CHECK(fn_count && fn_count <= 65536 && dir >= 256 && dir <= size &&
        fn_count <= (size - dir) / 32);
  const unsigned char *rx =
      mmap(NULL, length, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, off);
  CHECK(rx != MAP_FAILED && aotx_check_no_rwx_maps() == 0);

  index_by_va = calloc(fn_count, sizeof(L1Slot));
  CHECK(index_by_va);
  for (size_t i = 0; i < fn_count; i++) {
    unsigned char row[32];
    CHECK(pread(fd, row, sizeof(row), dir + 32 * i) == sizeof(row));
    uint64_t start = le32(row), bytes = le32(row + 4), rva = le32(row + 8),
             span = le32(row + 12);
    CHECK(!(start % 4) && bytes && !(bytes % 4) && start + bytes <= length);
    CHECK(span && rva + span <= image_size);
    index_by_va[i] = (L1Slot){image_base + rva, rx + start};
  }
  CHECK(close(fd) == 0);
  qsort(index_by_va, fn_count, sizeof(L1Slot), compare_slot);
  for (size_t i = 1; i < fn_count; i++)
    CHECK(index_by_va[i - 1].va < index_by_va[i].va);
  for (size_t i = 0; i < 1024; i++)
    l1[i].va = i ^ 1;
}

static void bind_pe_imports(unsigned char *img) {
  uint32_t nt = le32(img + 60);
  uint32_t imp_rva = le32(img + nt + 0x90);
  uint32_t imp_size = le32(img + nt + 0x94);
  if (!imp_rva || !imp_size || (uint64_t)imp_rva + 20 > image_size)
    return;
  for (uint32_t off = imp_rva; off + 20 <= image_size; off += 20) {
    uint32_t orig_thunk = le32(img + off + 0);
    uint32_t name_rva = le32(img + off + 12);
    uint32_t first_thunk = le32(img + off + 16);
    if (!orig_thunk && !name_rva && !first_thunk)
      break;
    CHECK(name_rva < image_size && first_thunk < image_size);
    const char *dll = (const char *)(img + name_rva);
    uint32_t lookup_rva = orig_thunk ? orig_thunk : first_thunk;
    for (uint32_t idx = 0;
         (uint64_t)lookup_rva + 8ULL * idx + 8 <= image_size &&
         (uint64_t)first_thunk + 8ULL * idx + 8 <= image_size;
         idx++) {
      uint64_t val = le64(img + lookup_rva + 8 * idx);
      if (!val)
        break;
      uint64_t bound = 0;
      if (!(val & (1ULL << 63))) {
        uint32_t hn_rva = (uint32_t)val;
        if (hn_rva + 2 < image_size) {
          const char *sym = (const char *)(img + hn_rva + 2);
          uint32_t tid = lookup_thunk_id(dll, sym);
          if (tid) {
            bound = thunk_id_to_va(tid);
            bound_iat_count++;
          }
        }
      }
      uint64_t *iat_slot = (uint64_t *)(void *)(img + first_thunk + 8 * idx);
      *iat_slot = bound;
    }
  }
}

static void load_pe_image(const char *path) {
  uint64_t size;
  int fd = open_file(path, &size);
  CHECK(size <= (1U << 25));
  const unsigned char *p = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
  CHECK(p != MAP_FAILED && close(fd) == 0 && !memcmp(p, "MZ", 2));
  uint32_t nt = le32(p + 60);
  CHECK(nt + 0x108 <= size && !memcmp(p + nt, "PE\0\0", 4));
  CHECK(le16(p + nt + 4) == 0x8664 && le16(p + nt + 24) == 0x20b);
  CHECK(le64(p + nt + 48) == image_base && le32(p + nt + 80) == image_size);
  entry_va = image_base + le32(p + nt + 40);
  uint32_t headers_size = le32(p + nt + 84);
  uint32_t table = nt + 24 + le16(p + nt + 20), nsec = le16(p + nt + 6);
  CHECK(table <= size && nsec <= (size - table) / 40);

  guest_image =
      mmap((void *)(uintptr_t)image_base, image_size, PROT_READ | PROT_WRITE,
           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  CHECK(guest_image == (void *)(uintptr_t)image_base);
  CHECK(headers_size <= size && headers_size <= image_size);
  memcpy(guest_image, p, headers_size);
  for (uint32_t i = 0; i < nsec; i++) {
    const unsigned char *s = p + table + i * 40;
    uint32_t va = le32(s + 12), rlen = le32(s + 16), raw = le32(s + 20);
    if (rlen) {
      CHECK((uint64_t)raw + rlen <= size && (uint64_t)va + rlen <= image_size);
      memcpy(guest_image + va, p + raw, rlen);
    }
  }
  CHECK(munmap((void *)p, size) == 0);
  bind_pe_imports(guest_image);
  /* Guest PE memory is data-only (never PROT_EXEC -> INV-5). */
}

static void stage1_handler(Context *c, uint64_t rip, uint32_t reason) {
  uintptr_t local = (uintptr_t)&c;
  CHECK(local >= (uintptr_t)host_stack && local < ctx.host_tramp_sp &&
        c == &ctx);
  fault_rip = rip;
  fault_reason = reason;
  fault_snapshot = *c;
  stage_calls++;
}

static void init_context(bool with_teb) {
  stage_calls = 0;
  fault_rip = 0;
  fault_reason = 0;
  guest_exited = 0;
  guest_exit_code = 0xFFFFFFFFU;
  memset(&ctx, 0, sizeof(ctx));
  memset(&rev_stack, 0, sizeof(rev_stack));
  rev_stack.max_depth = MAX_REV_DEPTH;

  memset(&peb, 0, sizeof(peb));
  peb.image_base_address = image_base;

  memset(&teb, 0, sizeof(teb));
  teb.stack_base = (uintptr_t)(guest_stack + sizeof(guest_stack));
  teb.stack_limit = (uintptr_t)guest_stack;
  teb.self = (uintptr_t)&teb;
  teb.tls_array_ptr = (uintptr_t)&teb.tls_slots[0];
  teb.peb_ptr = (uintptr_t)&peb;
  teb.last_error_value = 0;
  tls_alloc_mask = 0;

  ctx.magic = AOTX_CTX_MAGIC;
  ctx.abi_version = AOTX_ABI_VERSION;
  ctx.cf_style = AOTX_CF_DIRTY;
  ctx.gs_base = with_teb ? (uintptr_t)&teb : 0;
  ctx.l1_icache_ptr = (uintptr_t)l1;
  ctx.dispatch_slow_fn = (uintptr_t)aotx_w2_2_dispatch_slow_trampoline;
  ctx.deopt_stage1_fn = (uintptr_t)stage1_handler;
  ctx.host_tramp_sp = (uintptr_t)(host_stack + sizeof(host_stack));
  ctx.rev_thunk_frames_ptr = (uintptr_t)&rev_stack;
  ctx.mxcsr = 0x1f80;
  ctx.eflags_mat = 0x2;

  /* Win64 entry RSP: aligned to 16 before call, minus 8 for return VA -> %16==8. */
  uint64_t rsp = ((uintptr_t)(guest_stack + sizeof(guest_stack) - 64) & ~15ULL) - 8ULL;
  *(uint64_t *)(uintptr_t)rsp = 0;
  ctx.spill_gpr[4] = rsp;
}

static bool has_line(const char *needle) {
  return strstr(captured_stdout, needle) != NULL;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: w2_2_winapi_runner cli_probe.aot cli_probe.exe\n");
    return 2;
  }
  load_aot(argv[1]);
  load_pe_image(argv[2]);

  /* 1) Hardware verification of NZCV preservation across warm L1 indirect jmp. */
  bool nzcv_preserved = false;
  uint64_t nzcv_probe_va = find_guest_export("nzcv_l1_probe");
  uint64_t nzcv_hw_add = 0, nzcv_hw_sub = 0;
  uint32_t nzcv_warm_delta = 999;
  if (nzcv_probe_va) {
    const L1Slot *slot = find_code(nzcv_probe_va);
    CHECK(slot);
    /* First run warms the L1 slot for nzcv_l1_target. */
    init_context(true);
    ctx.spill_gpr[1] = 0; /* mode 0: ADD overflow (N=1, Z=0, C=0, V=1 -> 0x90000000) */
    aotx_w2_2_enter_aot(&ctx, slot->pc, &nzcv_hw_add);
    CHECK(!stage_calls && ctx.spill_gpr[0] == 0xCULL);

    uint32_t before_warm = slow_calls;
    init_context(true);
    ctx.spill_gpr[1] = 0;
    aotx_w2_2_enter_aot(&ctx, slot->pc, &nzcv_hw_add);
    nzcv_warm_delta = slow_calls - before_warm;
    bool add_ok = (!stage_calls && nzcv_warm_delta == 0 &&
                   ctx.spill_gpr[0] == 0xCULL && nzcv_hw_add == 0x90000000ULL);

    before_warm = slow_calls;
    init_context(true);
    ctx.spill_gpr[1] = 1; /* mode 1: SUB borrow (CF=1, SF=1 -> ARM NZCV N=1,Z=0,C=0,V=0 = 0x80000000) */
    aotx_w2_2_enter_aot(&ctx, slot->pc, &nzcv_hw_sub);
    uint32_t sub_delta = slow_calls - before_warm;
    bool sub_ok = (!stage_calls && sub_delta == 0 &&
                   ctx.spill_gpr[0] == 0x5ULL && nzcv_hw_sub == 0x80000000ULL);
    nzcv_preserved = add_ok && sub_ok;
  }

  /* 2) INV-3 verification: gs_base == 0 traps before modifying destination GPR. */
  bool gs_null_inv3_ok = false;
  uint64_t gs_null_va = find_guest_export("gs_null_probe");
  if (gs_null_va) {
    const L1Slot *slot = find_code(gs_null_va);
    CHECK(slot);
    init_context(false); /* gs_base == 0 */
    aotx_w2_2_enter_aot(&ctx, slot->pc, NULL);
    gs_null_inv3_ok = (stage_calls == 1 && fault_reason == 7 &&
                       fault_snapshot.spill_gpr[0] == 0x1122334455667788ULL);
  }

  /* 3) Full CLI PE32+ run from PE entry point -> real stdout & ExitProcess(0). */
  init_context(true);
  const L1Slot *entry_slot = find_code(entry_va);
  CHECK(entry_slot);
  aotx_w2_2_enter_aot(&ctx, entry_slot->pc, NULL);
  CHECK(stage_calls == 0);
  CHECK(guest_exited == 1);
  CHECK(rev_stack.depth == 0);

  int rwx = aotx_check_no_rwx_maps();
  CHECK(rwx == 0);

  bool stdout_ok = has_line("Hello from Windows x86-64 PE32+ on RMX5051!");
  bool teb_self_ok = has_line("[OK] teb_self");
  bool peb_ok = has_line("[OK] peb");
  bool last_error_ok = has_line("[OK] last_error");
  bool tls_ok = has_line("[OK] tls");
  bool heap_ok = has_line("[OK] heap");
  bool virtual_alloc_ok =
      has_line("[OK] virtual_alloc") && valloc_rwx_rejected >= 1;
  bool time_ok = has_line("[OK] time");
  bool gpa_native_ok =
      has_line("[OK] gpa_native") && gpa_native_hits >= 1;
  bool gpa_guest_ok =
      has_line("[OK] gpa_guest") && gpa_guest_hits >= 1;
  bool gpa_missing_ok =
      has_line("[OK] gpa_missing") && gpa_missing_hits >= 1;
  bool win64_mixed_args_ok = has_line("[OK] win64_mixed_args");
  bool callee_saved_ok = has_line("[OK] callee_saved_rdi_rsi_xmm6_15");
  bool nested_reverse_cb_ok =
      has_line("[OK] nested_reverse_cb") && rev_stack.peak_depth >= 2;

  printf("W2_2_JSON:"
         "{\"exit_code\":%u,\"stdout_ok\":%s,\"teb_self_ok\":%s,\"peb_ok\":%s,"
         "\"last_error_ok\":%s,\"tls_ok\":%s,\"heap_ok\":%s,"
         "\"virtual_alloc_ok\":%s,\"valloc_rwx_rejected\":%u,\"time_ok\":%s,"
         "\"gpa_native_ok\":%s,\"gpa_guest_ok\":%s,\"gpa_missing_ok\":%s,"
         "\"win64_mixed_args_ok\":%s,\"callee_saved_rdi_rsi_xmm6_15_ok\":%s,"
         "\"indirect_jmp_nzcv_preserved\":%s,\"nzcv_hw_add\":\"0x%" PRIx64
         "\",\"nzcv_hw_sub\":\"0x%" PRIx64
         "\",\"nzcv_warm_slow_delta\":%u,\"gs_null_inv3_ok\":%s,"
         "\"nested_reverse_cb_ok\":%s,\"rev_peak_depth\":%u,"
         "\"rev_total_calls\":%u,\"thunk_calls\":%u,\"bound_iat\":%u,"
         "\"rwxp_count\":%d}\n",
         guest_exit_code, stdout_ok ? "true" : "false",
         teb_self_ok ? "true" : "false", peb_ok ? "true" : "false",
         last_error_ok ? "true" : "false", tls_ok ? "true" : "false",
         heap_ok ? "true" : "false", virtual_alloc_ok ? "true" : "false",
         valloc_rwx_rejected, time_ok ? "true" : "false",
         gpa_native_ok ? "true" : "false", gpa_guest_ok ? "true" : "false",
         gpa_missing_ok ? "true" : "false",
         win64_mixed_args_ok ? "true" : "false",
         callee_saved_ok ? "true" : "false",
         nzcv_preserved ? "true" : "false", nzcv_hw_add, nzcv_hw_sub,
         nzcv_warm_delta, gs_null_inv3_ok ? "true" : "false",
         nested_reverse_cb_ok ? "true" : "false", rev_stack.peak_depth,
         rev_stack.total_calls, thunk_calls, bound_iat_count, rwx);

  bool all_ok = (guest_exit_code == 0 && stdout_ok && teb_self_ok && peb_ok &&
                 last_error_ok && tls_ok && heap_ok && virtual_alloc_ok &&
                 time_ok && gpa_native_ok && gpa_guest_ok && gpa_missing_ok &&
                 win64_mixed_args_ok && callee_saved_ok && nzcv_preserved &&
                 gs_null_inv3_ok && nested_reverse_cb_ok && rwx == 0);
  free(index_by_va);
  return all_ok ? 0 : 1;
}
