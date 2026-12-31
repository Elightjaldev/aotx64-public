#ifndef AOTX_W5_1_DXGI_D3D11_H
#define AOTX_W5_1_DXGI_D3D11_H

/* Shared COM fast-path layout constants (verified by _Static_assert below). */
#define W5_1_MAX_LIVE               128
#define W5_1_MAX_IDENTITIES         4096
#define W5_1_MAX_WINDOWS            16
#define AOTX_W5_1_RT_OFF_SLOTS      0x0000
#define AOTX_W5_1_RT_OFF_IDENTITIES 0x1000
#define AOTX_W5_1_RT_OFF_COM_CALLS  0x11000
#define AOTX_W5_1_ID_SIZE           16
#define AOTX_W5_1_ID_ARRAY_BYTES    0x10000
#define AOTX_W5_1_ID_OFF_SLOT       8
#define AOTX_W5_1_ID_OFF_GEN        12
#define AOTX_W5_1_SLOT_SIZE         32
#define AOTX_W5_1_SLOT_SHIFT        5
#define AOTX_W5_1_SLOT_OFF_ACTIVE   0
#define AOTX_W5_1_SLOT_OFF_GUEST    8
#define AOTX_W5_1_SLOT_OFF_GEN      16
#define AOTX_W5_1_SLOT_OFF_REFCOUNT 20
#define AOTX_W5_1_SLOT_OFF_IFACE    24

#ifndef __ASSEMBLER__
#include "rt_abi.h"
#include "w5_1_vulkan.h"
#include <stddef.h>
#include <stdint.h>

_Static_assert(AOTX_W5_1_MAX_DEFERRED_RESOURCES >= W5_1_MAX_LIVE,
               "deferred Vulkan queue capacity must cover W5_1_MAX_LIVE");

/* Synthetic thunk VA space matching crates/thunk-abi/src/lib.rs & com.rs. */
#define AOTX_W5_1_THUNK_VA_BASE   0x7FFFF0000000ULL
#define AOTX_W5_1_THUNK_VA_STRIDE 16ULL
#define AOTX_W5_1_COM_THUNK_BASE  0x1000U

#define AOTX_W5_1_HMOD_KERNEL32   0x7FFF00010000ULL
#define AOTX_W5_1_HMOD_KERNELBASE 0x7FFF00020000ULL
#define AOTX_W5_1_HMOD_UCRTBASE   0x7FFF00030000ULL
#define AOTX_W5_1_HMOD_MSVCRT     0x7FFF00040000ULL
#define AOTX_W5_1_HMOD_NTDLL      0x7FFF00050000ULL
#define AOTX_W5_1_HMOD_D3D11      0x7FFF00060000ULL
#define AOTX_W5_1_HMOD_DXGI       0x7FFF00070000ULL

/* Standard WinAPI thunk IDs matching crates/thunk-abi/src/lib.rs. */
enum {
    W5_1_THUNK_EXIT_PROCESS = 1,
    W5_1_THUNK_GET_STD_HANDLE = 2,
    W5_1_THUNK_WRITE_FILE = 3,
    W5_1_THUNK_GET_LAST_ERROR = 12,
    W5_1_THUNK_SET_LAST_ERROR = 13,
    W5_1_THUNK_GET_TICK_COUNT64 = 14,
    W5_1_THUNK_QUERY_PERFORMANCE_COUNTER = 15,
    W5_1_THUNK_QUERY_PERFORMANCE_FREQUENCY = 16,
    W5_1_THUNK_GET_MODULE_HANDLE_A = 17,
    W5_1_THUNK_GET_PROC_ADDRESS = 18,
    W5_1_THUNK_D3D11_CREATE_DEV_AND_SC = 22,
    W5_1_THUNK_CREATE_DXGI_FACTORY1 = 23,
};

/* COM interface IDs matching crates/thunk-abi/src/com.rs::com_iface_ids. */
enum {
    W5_1_IFACE_IUNKNOWN = 1,
    W5_1_IFACE_IDXGI_SWAP_CHAIN = 2,
    W5_1_IFACE_ID3D11_DEVICE = 3,
    W5_1_IFACE_ID3D11_DEVICE_CONTEXT = 4,
    W5_1_IFACE_ID3D11_TEXTURE2D = 5,
    W5_1_IFACE_ID3D11_BUFFER = 6,
    W5_1_IFACE_ID3D11_RTV = 7,
    W5_1_IFACE_ID3D11_VERTEX_SHADER = 8,
    W5_1_IFACE_ID3D11_PIXEL_SHADER = 9,
    W5_1_IFACE_IDXGI_FACTORY1 = 10,
};

/* Canonical HRESULT values. */
#define W5_1_S_OK          ((uint32_t)0x00000000U)
#define W5_1_E_NOTIMPL     ((uint32_t)0x80004001U)
#define W5_1_E_NOINTERFACE ((uint32_t)0x80004002U)
#define W5_1_E_POINTER     ((uint32_t)0x80004003U)
#define W5_1_E_FAIL        ((uint32_t)0x80004005U)
#define W5_1_E_INVALIDARG  ((uint32_t)0x80070057U)
#define W5_1_E_OUTOFMEMORY ((uint32_t)0x8007000EU)

/* Windows GUID layout (16 bytes). */
struct win64_guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
};
_Static_assert(sizeof(struct win64_guid) == 16, "GUID size");

/* Win64 DXGI/D3D11 ABI structs matching Microsoft Windows SDK x64 layout. */
struct dxgi_rational {
    uint32_t numerator;
    uint32_t denominator;
};

struct dxgi_mode_desc {
    uint32_t width;
    uint32_t height;
    struct dxgi_rational refresh_rate;
    uint32_t format;
    uint32_t scanline_ordering;
    uint32_t scaling;
};

struct dxgi_sample_desc {
    uint32_t count;
    uint32_t quality;
};

struct dxgi_swap_chain_desc {
    struct dxgi_mode_desc buffer_desc;
    struct dxgi_sample_desc sample_desc;
    uint32_t buffer_usage;
    uint32_t buffer_count;
    uint64_t output_window; /* HWND */
    int32_t windowed;
    uint32_t swap_effect;
    uint32_t flags;
};

struct d3d11_buffer_desc {
    uint32_t byte_width;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
    uint32_t structure_byte_stride;
};

struct d3d11_texture2d_desc {
    uint32_t width;
    uint32_t height;
    uint32_t mip_levels;
    uint32_t array_size;
    uint32_t format;
    struct dxgi_sample_desc sample_desc;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
};

struct d3d11_subresource_data {
    uint64_t p_sys_mem;
    uint32_t sys_mem_pitch;
    uint32_t sys_mem_slice_pitch;
};

struct d3d11_mapped_subresource {
    uint64_t p_data;
    uint32_t row_pitch;
    uint32_t depth_pitch;
};

struct d3d11_viewport {
    float top_left_x;
    float top_left_y;
    float width;
    float height;
    float min_depth;
    float max_depth;
};

/* Guest register frame saved by aotx_w5_1_call_thunk on native stack. */
struct aotx_w5_1_thunk_frame {
    uint64_t gpr[16];
    uint8_t xmm[16][16];
};
_Static_assert(offsetof(struct aotx_w5_1_thunk_frame, gpr) == 0, "gpr off");
_Static_assert(offsetof(struct aotx_w5_1_thunk_frame, xmm) == 128, "xmm off");

struct aotx_w5_1_com_obj;

/* Win64 `this` points here, not at a host allocation. Never recycle guest
 * addresses during a runtime's lifetime: a stale pointer cannot alias a new slot. */
struct w5_1_com_identity {
    const uint64_t *lp_vtbl;
    uint32_t slot, generation;
};
/* Hot COM slot metadata packed into a 32-byte (power-of-two) entry so
 * check_slot/AddRef/Release validate & update refcount without heap chasing. */
struct w5_1_com_slot {
    struct aotx_w5_1_com_obj *active;
    struct w5_1_com_identity *guest;
    uint32_t generation;
    uint32_t refcount;
    uint8_t iface_id;
    uint8_t pad[7];
};
struct w5_1_window {
    uint64_t hwnd;
    struct ANativeWindow *window;
};

struct aotx_w5_1_dxgi_runtime {
    /* Hot COM lookup tables + call counter at fixed offsets from rt. */
    struct w5_1_com_slot slots[W5_1_MAX_LIVE];
    struct w5_1_com_identity identities[W5_1_MAX_IDENTITIES];
    uint64_t com_total_calls;

    struct aotx_w5_1_vk vk;
    int vk_ready;

    uint64_t guest_image_base;
    uint64_t guest_stack_limit;
    uint64_t guest_stack_base;
    uint32_t *teb_last_error_ptr;

    /* Serialized by the immediate-context owner. */
    struct w5_1_window windows[W5_1_MAX_WINDOWS];
    uint32_t forced_cleanup_count;

    /* COM object lifecycle & call telemetry. */
    struct aotx_w5_1_com_obj *immediate_ctx;
    struct aotx_w5_1_com_obj *primary_device;
    struct aotx_w5_1_com_obj *primary_swapchain;
    struct aotx_w5_1_com_obj *bound_vb_obj;
    struct aotx_w5_1_com_obj *bound_vs_obj;
    struct aotx_w5_1_com_obj *bound_ps_obj;
    struct aotx_w5_1_com_obj *bound_rtv_obj;
    uint32_t com_total_created;
    uint32_t com_total_destroyed;
    int32_t com_live_objects;
    uint32_t qi_ok_count;
    uint32_t qi_noiface_count;
    uint32_t map_calls;
    uint32_t unmap_calls;
    uint64_t first_mapped_vk_ptr;
    uint64_t last_mapped_vk_ptr;
    int32_t viewport_set_ok;
    int32_t min_lod_roundtrip_ok;

    /* Process exit & stdout capture. */
    int guest_exited;
    uint32_t guest_exit_code;
    char stdout_buf[4096];
    size_t stdout_len;
};

_Static_assert(sizeof(struct w5_1_com_identity) == AOTX_W5_1_ID_SIZE, "identity size");
_Static_assert(offsetof(struct w5_1_com_identity, slot) == AOTX_W5_1_ID_OFF_SLOT, "id slot off");
_Static_assert(offsetof(struct w5_1_com_identity, generation) == AOTX_W5_1_ID_OFF_GEN, "id gen off");
_Static_assert(sizeof(struct w5_1_com_slot) == AOTX_W5_1_SLOT_SIZE, "slot stride");
_Static_assert(offsetof(struct w5_1_com_slot, active) == AOTX_W5_1_SLOT_OFF_ACTIVE, "slot active off");
_Static_assert(offsetof(struct w5_1_com_slot, guest) == AOTX_W5_1_SLOT_OFF_GUEST, "slot guest off");
_Static_assert(offsetof(struct w5_1_com_slot, generation) == AOTX_W5_1_SLOT_OFF_GEN, "slot gen off");
_Static_assert(offsetof(struct w5_1_com_slot, refcount) == AOTX_W5_1_SLOT_OFF_REFCOUNT, "slot ref off");
_Static_assert(offsetof(struct w5_1_com_slot, iface_id) == AOTX_W5_1_SLOT_OFF_IFACE, "slot iface off");
_Static_assert(offsetof(struct aotx_w5_1_dxgi_runtime, identities) == AOTX_W5_1_RT_OFF_IDENTITIES, "rt ids off");
_Static_assert(sizeof(((struct aotx_w5_1_dxgi_runtime *)0)->identities) == AOTX_W5_1_ID_ARRAY_BYTES, "rt ids sz");
_Static_assert(offsetof(struct aotx_w5_1_dxgi_runtime, slots) == AOTX_W5_1_RT_OFF_SLOTS, "rt slots off");
_Static_assert(offsetof(struct aotx_w5_1_dxgi_runtime, com_total_calls) == AOTX_W5_1_RT_OFF_COM_CALLS, "rt calls off");

void aotx_w5_1_dxgi_init(struct aotx_w5_1_dxgi_runtime *rt,
                         uint64_t guest_image_base, uint64_t guest_stack_limit,
                         uint64_t guest_stack_base, uint32_t *teb_last_error);
/* The host retains the window until detach/destroy. NULL unregisters hwnd. */
int aotx_w5_1_register_window(struct aotx_w5_1_dxgi_runtime *rt, uint64_t hwnd,
                              struct ANativeWindow *window);
int aotx_w5_1_dxgi_destroy(struct aotx_w5_1_dxgi_runtime *rt);

uint32_t aotx_w5_1_lookup_import_thunk(const char *dll, const char *sym);
uint64_t aotx_w5_1_thunk_id_to_va(uint32_t id);
uint32_t aotx_w5_1_va_to_thunk_id(uint64_t va);
int aotx_w5_1_is_valid_thunk_va(uint64_t va);

/* Main forward thunk & COM vtable dispatcher invoked from w5_1_trampoline.S.
 * Returns: 0 = resume guest, 1 = ExitProcess clean exit, <0 = error. */
int aotx_w5_1_thunk_dispatch(struct aotx_w5_1_dxgi_runtime *rt,
                             uint64_t thunk_va,
                             struct aotx_w5_1_thunk_frame *f);

extern void aotx_w5_1_clobber_aapcs64_volatile(void);

#endif /* __ASSEMBLER__ */
#endif
