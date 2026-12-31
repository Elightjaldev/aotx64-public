#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."

native=crates/runtime-core/native
arm=target/native-arm64
work=target/w51
mkdir -p "$work" "$arm"

find_ndk_root() {
    local revision=26.3.11579264 ndk
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/$revision" \
        "${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}/ndk/$revision" "$HOME/Android/Sdk/ndk/$revision"; do
        [[ -x $ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang ]] || continue
        grep -Fxq "Pkg.Revision = $revision" "$ndk/source.properties" || continue
        echo "$ndk"
        return 0
    done
    echo "Android NDK $revision required" >&2
    return 1
}

# Compile minimal GLSL vertex + fragment shaders to deterministic SPIR-V using NDK glslc.
build_shaders_spv() {
    local ndk glslc
    ndk=$(find_ndk_root)
    glslc="$ndk/shader-tools/linux-x86_64/glslc"
    [[ -x $glslc ]] || { echo "NDK glslc required at $glslc" >&2; exit 1; }

    cat > "$work/w5_1_tri.vert" <<'GLSL'
#version 450
layout(location = 0) in vec2 inPos;
layout(location = 1) in vec3 inColor;
layout(location = 0) out vec3 fragColor;
void main() {
    gl_Position = vec4(inPos, 0.0, 1.0);
    fragColor = inColor;
}
GLSL

    cat > "$work/w5_1_tri.frag" <<'GLSL'
#version 450
layout(location = 0) in vec3 fragColor;
layout(location = 0) out vec4 outColor;
void main() {
    outColor = vec4(fragColor, 1.0);
}
GLSL

    "$glslc" -O --target-env=vulkan1.0 "$work/w5_1_tri.vert" -o "$work/tri_vert.spv"
    "$glslc" -O --target-env=vulkan1.0 "$work/w5_1_tri.frag" -o "$work/tri_frag.spv"

    python3 - "$work/tri_vert.spv" "$work/tri_frag.spv" "$work/w5_1_shaders_spv.h" <<'PY'
import pathlib, struct, sys

def emit_arr(name, path):
    data = pathlib.Path(path).read_bytes()
    assert len(data) >= 20 and len(data) % 4 == 0
    words = [w for (w,) in struct.iter_unpack('<I', data)]
    assert words[0] == 0x07230203
    lines = [f'static const uint32_t {name}[] = {{']
    for i in range(0, len(words), 6):
        chunk = ', '.join(f'0x{w:08x}u' for w in words[i:i+6])
        lines.append(f'    {chunk},')
    lines.append('};')
    return '\n'.join(lines)

out = ['#ifndef W5_1_SHADERS_SPV_H', '#define W5_1_SHADERS_SPV_H', '#include <stdint.h>']
out.append(emit_arr('W5_1_VERT_SPV', sys.argv[1]))
out.append(emit_arr('W5_1_FRAG_SPV', sys.argv[2]))
out.append('#endif\n')
pathlib.Path(sys.argv[3]).write_text('\n'.join(out), encoding='utf-8')
PY
}

# Build real Windows x86-64 PE32+ D3D11/DXGI probe executable (d3d11_probe.exe).
build_d3d11_probe_pe() {
    build_shaders_spv

    cat > "$work/kernel32.def" <<'DEF'
LIBRARY KERNEL32.dll
EXPORTS
ExitProcess
GetStdHandle
WriteFile
QueryPerformanceCounter
QueryPerformanceFrequency
GetModuleHandleA
GetProcAddress
DEF

    cat > "$work/d3d11.def" <<'DEF'
LIBRARY d3d11.dll
EXPORTS
D3D11CreateDeviceAndSwapChain
DEF

    cat > "$work/dxgi.def" <<'DEF'
LIBRARY dxgi.dll
EXPORTS
CreateDXGIFactory1
DEF

    lld-link /lib /machine:x64 /def:"$work/kernel32.def" /out:"$work/kernel32.lib"
    lld-link /lib /machine:x64 /def:"$work/d3d11.def" /out:"$work/d3d11.lib"
    lld-link /lib /machine:x64 /def:"$work/dxgi.def" /out:"$work/dxgi.lib"

    # Assembly probe proving Win64 callee-saved GPRs (RBX,RBP,RSI,RDI,R12..R15)
    # and full 128-bit XMM6..XMM15 survive across real COM vtable calls
    # (Map -> Unmap -> Present) even with adversarial AAPCS64 volatile clobbering.
    cat > "$work/d3d11_probe_asm.s" <<'ASM'
.intel_syntax noprefix
.text

/* int check_com_callee_saved(void *ctx, void *vb, void *mapped, void *swapchain)
 * RCX = ID3D11DeviceContext*, RDX = ID3D11Buffer*, R8 = D3D11_MAPPED_SUBRESOURCE*, R9 = IDXGISwapChain* */
.globl check_com_callee_saved
.seh_proc check_com_callee_saved
check_com_callee_saved:
    push rbx
    .seh_pushreg rbx
    push rbp
    .seh_pushreg rbp
    push rsi
    .seh_pushreg rsi
    push rdi
    .seh_pushreg rdi
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, 264 /* 8*8 pushes + 8 ret = 72 (mod16=8); 264 -> mod16=0! */
    .seh_stackalloc 264
    movaps [rsp + 80],  xmm6
    movaps [rsp + 96],  xmm7
    movaps [rsp + 112], xmm8
    movaps [rsp + 128], xmm9
    movaps [rsp + 144], xmm10
    movaps [rsp + 160], xmm11
    movaps [rsp + 176], xmm12
    movaps [rsp + 192], xmm13
    movaps [rsp + 208], xmm14
    movaps [rsp + 224], xmm15
.seh_endprologue

    /* Stash arguments into local stack frame (below saved XMMs) so callee-saved
     * GPRs hold fixed canary values across all three COM vtable calls. */
    mov [rsp + 48], rcx /* ctx */
    mov [rsp + 56], rdx /* vb */
    mov [rsp + 64], r8  /* mapped */
    mov [rsp + 72], r9  /* swapchain */

    movabs rbx, 0x5111222233334444
    movabs rbp, 0x5222333344445555
    movabs rsi, 0x5666777788889999
    movabs rdi, 0x577788889999aaaa
    movabs r12, 0x5ccccccc11112222
    movabs r13, 0x5ddddddd33334444
    movabs r14, 0x5eeeeeee55556666
    movabs r15, 0x5fffffff77778888

    lea r10, [rip + com_xmm_patterns]
    movaps xmm6,  [r10 + 0]
    movaps xmm7,  [r10 + 16]
    movaps xmm8,  [r10 + 32]
    movaps xmm9,  [r10 + 48]
    movaps xmm10, [r10 + 64]
    movaps xmm11, [r10 + 80]
    movaps xmm12, [r10 + 96]
    movaps xmm13, [r10 + 112]
    movaps xmm14, [r10 + 128]
    movaps xmm15, [r10 + 144]

    /* 1) ctx->lpVtbl->Map(ctx, vb, 0, D3D11_MAP_WRITE_DISCARD=4, 0, mapped) [slot 14 = 112] */
    mov rcx, [rsp + 48]
    mov rdx, [rsp + 56]
    xor r8d, r8d
    mov r9d, 4
    mov qword ptr [rsp + 0x20], 0
    mov rax, [rsp + 64]
    mov [rsp + 0x28], rax
    mov rax, [rcx]
    call qword ptr [rax + 14 * 8]
    test eax, eax
    jnz .Lcom_fail

    /* 2) ctx->lpVtbl->Unmap(ctx, vb, 0) [slot 15 = 120] */
    mov rcx, [rsp + 48]
    mov rdx, [rsp + 56]
    xor r8d, r8d
    mov rax, [rcx]
    call qword ptr [rax + 15 * 8]

    /* 3) swapchain->lpVtbl->Present(swapchain, 0, 0) [slot 8 = 64] */
    mov rcx, [rsp + 72]
    xor edx, edx
    xor r8d, r8d
    mov rax, [rcx]
    call qword ptr [rax + 8 * 8]
    test eax, eax
    jnz .Lcom_fail

    /* Verify all 8 Win64 callee-saved GPRs survived untouched. */
    movabs rax, 0x5111222233334444
    cmp rbx, rax
    jne .Lcom_fail
    movabs rax, 0x5222333344445555
    cmp rbp, rax
    jne .Lcom_fail
    movabs rax, 0x5666777788889999
    cmp rsi, rax
    jne .Lcom_fail
    movabs rax, 0x577788889999aaaa
    cmp rdi, rax
    jne .Lcom_fail
    movabs rax, 0x5ccccccc11112222
    cmp r12, rax
    jne .Lcom_fail
    movabs rax, 0x5ddddddd33334444
    cmp r13, rax
    jne .Lcom_fail
    movabs rax, 0x5eeeeeee55556666
    cmp r14, rax
    jne .Lcom_fail
    movabs rax, 0x5fffffff77778888
    cmp r15, rax
    jne .Lcom_fail

    /* Verify ALL 128 bits of XMM6..XMM15 survived untouched. */
    lea r10, [rip + com_xmm_patterns]
    movaps xmm0, xmm6
    pxor xmm0, [r10 + 0]
    movaps xmm1, xmm7
    pxor xmm1, [r10 + 16]
    por xmm0, xmm1
    movaps xmm1, xmm8
    pxor xmm1, [r10 + 32]
    por xmm0, xmm1
    movaps xmm1, xmm9
    pxor xmm1, [r10 + 48]
    por xmm0, xmm1
    movaps xmm1, xmm10
    pxor xmm1, [r10 + 64]
    por xmm0, xmm1
    movaps xmm1, xmm11
    pxor xmm1, [r10 + 80]
    por xmm0, xmm1
    movaps xmm1, xmm12
    pxor xmm1, [r10 + 96]
    por xmm0, xmm1
    movaps xmm1, xmm13
    pxor xmm1, [r10 + 112]
    por xmm0, xmm1
    movaps xmm1, xmm14
    pxor xmm1, [r10 + 128]
    por xmm0, xmm1
    movaps xmm1, xmm15
    pxor xmm1, [r10 + 144]
    por xmm0, xmm1

    pxor xmm2, xmm2
    pcmpeqb xmm0, xmm2
    pmovmskb eax, xmm0
    cmp eax, 0xffff
    jne .Lcom_fail
    mov eax, 1
    jmp .Lcom_done

.Lcom_fail:
    xor eax, eax

.Lcom_done:
    movaps xmm6,  [rsp + 80]
    movaps xmm7,  [rsp + 96]
    movaps xmm8,  [rsp + 112]
    movaps xmm9,  [rsp + 128]
    movaps xmm10, [rsp + 144]
    movaps xmm11, [rsp + 160]
    movaps xmm12, [rsp + 176]
    movaps xmm13, [rsp + 192]
    movaps xmm14, [rsp + 208]
    movaps xmm15, [rsp + 224]
    add rsp, 264
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 4
com_xmm_patterns:
    .quad 0x1606060606060601, 0xb6a6a6a6a6a6a601
    .quad 0x1707070707070702, 0xb7a7a7a7a7a7a702
    .quad 0x1808080808080803, 0xb8a8a8a8a8a8a803
    .quad 0x1909090909090904, 0xb9a9a9a9a9a9a904
    .quad 0x1a0a0a0a0a0a0a05, 0xbaaaaaaaaaaaaaaa
    .quad 0x1b0b0b0b0b0b0b06, 0xbbabababababab06
    .quad 0x1c0c0c0c0c0c0c07, 0xbcacacacacacac07
    .quad 0x1d0d0d0d0d0d0d08, 0xbdadadadadadad08
    .quad 0x1e0e0e0e0e0e0e09, 0xbeaeaeaeaeaeae09
    .quad 0x1f0f0f0f0f0f0f0a, 0xbfafafafafafaf0a
ASM

    cat > "$work/d3d11_probe.c" <<'C'
#include <stdint.h>
#include "w5_1_shaders_spv.h"

int _fltused = 0;

#define DLLIMPORT __declspec(dllimport)
#define DLLEXPORT __declspec(dllexport)

typedef int32_t HRESULT;
typedef uint32_t ULONG;
typedef uint32_t UINT;
typedef uint32_t DWORD;

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} GUID;

typedef struct {
    UINT Numerator;
    UINT Denominator;
} DXGI_RATIONAL;

typedef struct {
    UINT Width;
    UINT Height;
    DXGI_RATIONAL RefreshRate;
    UINT Format;
    UINT ScanlineOrdering;
    UINT Scaling;
} DXGI_MODE_DESC;

typedef struct {
    UINT Count;
    UINT Quality;
} DXGI_SAMPLE_DESC;

typedef struct {
    DXGI_MODE_DESC BufferDesc;
    DXGI_SAMPLE_DESC SampleDesc;
    UINT BufferUsage;
    UINT BufferCount;
    void *OutputWindow;
    int32_t Windowed;
    UINT SwapEffect;
    UINT Flags;
} DXGI_SWAP_CHAIN_DESC;

typedef struct {
    UINT ByteWidth;
    UINT Usage;
    UINT BindFlags;
    UINT CPUAccessFlags;
    UINT MiscFlags;
    UINT StructureByteStride;
} D3D11_BUFFER_DESC;

typedef struct {
    void *pData;
    UINT RowPitch;
    UINT DepthPitch;
} D3D11_MAPPED_SUBRESOURCE;

typedef struct {
    float TopLeftX;
    float TopLeftY;
    float Width;
    float Height;
    float MinDepth;
    float MaxDepth;
} D3D11_VIEWPORT;

typedef struct {
    float x, y;
    float r, g, b;
} TriVertex;

/* Canonical Microsoft COM vtable layouts with exact slot indices. */
typedef struct IUnknown IUnknown;
typedef struct IUnknownVtbl {
    HRESULT (*QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG (*AddRef)(void *self);
    ULONG (*Release)(void *self);
} IUnknownVtbl;
struct IUnknown { const IUnknownVtbl *lpVtbl; };

typedef struct IDXGISwapChain IDXGISwapChain;
typedef struct IDXGISwapChainVtbl {
    HRESULT (*QueryInterface)(IDXGISwapChain *, const GUID *, void **);
    ULONG (*AddRef)(IDXGISwapChain *);
    ULONG (*Release)(IDXGISwapChain *);
    void *pad3[5];
    HRESULT (*Present)(IDXGISwapChain *, UINT SyncInterval, UINT Flags);       /* [8] */
    HRESULT (*GetBuffer)(IDXGISwapChain *, UINT Buffer, const GUID *, void **);/* [9] */
    void *pad10[2];
    HRESULT (*GetDesc)(IDXGISwapChain *, DXGI_SWAP_CHAIN_DESC *);              /* [12] */
    HRESULT (*ResizeBuffers)(IDXGISwapChain *, UINT, UINT, UINT, UINT, UINT);  /* [13] */
} IDXGISwapChainVtbl;
struct IDXGISwapChain { const IDXGISwapChainVtbl *lpVtbl; };

typedef struct ID3D11Device ID3D11Device;
typedef struct ID3D11DeviceContext ID3D11DeviceContext;
typedef struct ID3D11DeviceVtbl {
    HRESULT (*QueryInterface)(ID3D11Device *, const GUID *, void **);          /* [0] */
    ULONG (*AddRef)(ID3D11Device *);                                           /* [1] */
    ULONG (*Release)(ID3D11Device *);                                          /* [2] */
    HRESULT (*CreateBuffer)(ID3D11Device *, const D3D11_BUFFER_DESC *,
                            const void *, void **);                            /* [3] */
    void *pad4;
    HRESULT (*CreateTexture2D)(ID3D11Device *, const void *, const void *,
                               void **);                                       /* [5] */
    void *pad6[3];
    HRESULT (*CreateRenderTargetView)(ID3D11Device *, void *, const void *,
                                      void **);                                /* [9] */
    void *pad10[2];
    HRESULT (*CreateVertexShader)(ID3D11Device *, const void *, uint64_t,
                                  void *, void **);                            /* [12] */
    void *pad13[2];
    HRESULT (*CreatePixelShader)(ID3D11Device *, const void *, uint64_t,
                                 void *, void **);                             /* [15] */
    void *pad16[24];
    void (*GetImmediateContext)(ID3D11Device *, ID3D11DeviceContext **);       /* [40] */
} ID3D11DeviceVtbl;
struct ID3D11Device { const ID3D11DeviceVtbl *lpVtbl; };

typedef struct ID3D11DeviceContextVtbl {
    HRESULT (*QueryInterface)(ID3D11DeviceContext *, const GUID *, void **);   /* [0] */
    ULONG (*AddRef)(ID3D11DeviceContext *);                                    /* [1] */
    ULONG (*Release)(ID3D11DeviceContext *);                                   /* [2] */
    void *pad3[6];
    void (*PSSetShader)(ID3D11DeviceContext *, void *, void **, UINT);         /* [9] */
    void *pad10;
    void (*VSSetShader)(ID3D11DeviceContext *, void *, void **, UINT);         /* [11] */
    void *pad12;
    void (*Draw)(ID3D11DeviceContext *, UINT VertexCount, UINT StartVertex);   /* [13] */
    HRESULT (*Map)(ID3D11DeviceContext *, void *pRes, UINT Sub, UINT MapType,
                   UINT Flags, D3D11_MAPPED_SUBRESOURCE *pMapped);             /* [14] */
    void (*Unmap)(ID3D11DeviceContext *, void *pRes, UINT Sub);                /* [15] */
    void *pad16[2];
    void (*IASetVertexBuffers)(ID3D11DeviceContext *, UINT Start, UINT Num,
                               void *const *ppVBs, const UINT *pStrides,
                               const UINT *pOffsets);                          /* [18] */
    void *pad19[5];
    void (*IASetPrimitiveTopology)(ID3D11DeviceContext *, UINT Topology);      /* [24] */
    void *pad25[8];
    void (*OMSetRenderTargets)(ID3D11DeviceContext *, UINT Num,
                               void *const *ppRTVs, void *pDSV);               /* [33] */
    void *pad34[10];
    void (*RSSetViewports)(ID3D11DeviceContext *, UINT Num,
                           const D3D11_VIEWPORT *pViewports);                  /* [44] */
    void *pad45[5];
    void (*ClearRenderTargetView)(ID3D11DeviceContext *, void *pRTV,
                                  const float ColorRGBA[4]);                   /* [50] */
    void *pad51[4];
    void (*SetResourceMinLOD)(ID3D11DeviceContext *, void *pRes, float MinLOD);/* [55] */
    float (*GetResourceMinLOD)(ID3D11DeviceContext *, void *pRes);             /* [56] */
} ID3D11DeviceContextVtbl;
struct ID3D11DeviceContext { const ID3D11DeviceContextVtbl *lpVtbl; };

DLLIMPORT void ExitProcess(DWORD code);
DLLIMPORT int QueryPerformanceCounter(int64_t *out);
DLLIMPORT void *GetModuleHandleA(const char *name);
DLLIMPORT void *GetProcAddress(void *hmod, const char *sym);
DLLIMPORT HRESULT D3D11CreateDeviceAndSwapChain(
    void *pAdapter, UINT DriverType, void *Software, UINT Flags,
    const UINT *pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
    const DXGI_SWAP_CHAIN_DESC *pSwapChainDesc,
    IDXGISwapChain **ppSwapChain, ID3D11Device **ppDevice,
    UINT *pFeatureLevel, ID3D11DeviceContext **ppImmediateContext);
DLLIMPORT HRESULT CreateDXGIFactory1(const GUID *riid, void **ppFactory);

extern int check_com_callee_saved(void *ctx, void *vb, void *mapped,
                                  void *swapchain);

typedef struct {
    uint32_t magic;
    uint32_t com_qi_addref_release_ok;
    uint32_t com_zero_copy_map_ok;
    uint32_t com_callee_saved_ok;
    uint32_t com_float_lod_ok;
    uint32_t present_frames_called;
    uint64_t mapped_ptr_seen;
    uint64_t bench_calls;
    uint64_t bench_elapsed_ns;
} ProbeTelemetry;

DLLEXPORT ProbeTelemetry g_w5_1_probe_tel;

static const GUID kIID_ID3D11Device = {
    0xDB6F6DDBu, 0xAC77u, 0x4E88u, {0x82, 0x53, 0x81, 0x9D, 0xF9, 0xBB, 0xF1, 0x40}};
static const GUID kIID_ID3D11Texture2D = {
    0x6F15AAF2u, 0xD208u, 0x4E89u, {0x9A, 0xB4, 0x48, 0x95, 0x35, 0xD3, 0x4F, 0x9C}};
static const GUID kIID_IDXGIFactory1 = {
    0x770AAE78u, 0xF26Fu, 0x4DBAu, {0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87}};
static const GUID kIID_UnknownFake = {
    0xDEADBEEFu, 0x1234u, 0x5678u, {0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44}};

void mainCRTStartup(void) {
    uint32_t fail = 0;
    g_w5_1_probe_tel.magic = 0x57353154u;

    /* 0. Verify CreateDXGIFactory1 + Release via dxgi.dll import. */
    IUnknown *fac = (IUnknown *)0;
    if (CreateDXGIFactory1(&kIID_IDXGIFactory1, (void **)&fac) != 0 || !fac) {
        fail |= (1u << 0);
    } else {
        if (fac->lpVtbl->Release(fac) != 0)
            fail |= (1u << 0);
    }

    /* 1. Verify GetProcAddress("d3d11.dll", "D3D11CreateDeviceAndSwapChain") + IAT call. */
    void *h_d3d11 = GetModuleHandleA("d3d11.dll");
    void *gpa_fn = GetProcAddress(h_d3d11, "D3D11CreateDeviceAndSwapChain");
    if (!h_d3d11 || !gpa_fn)
        fail |= (1u << 1);

    DXGI_SWAP_CHAIN_DESC scd;
    uint8_t *scdp = (uint8_t *)&scd;
    for (uint32_t i = 0; i < (uint32_t)sizeof(scd); i++)
        scdp[i] = 0;
    scd.BufferDesc.Width = 256u;
    scd.BufferDesc.Height = 256u;
    scd.BufferDesc.Format = 28u; /* DXGI_FORMAT_R8G8B8A8_UNORM */
    scd.SampleDesc.Count = 1u;
    scd.BufferUsage = 0x20u;     /* DXGI_USAGE_RENDER_TARGET_OUTPUT */
    scd.BufferCount = 1u;
    scd.Windowed = 1;

    IDXGISwapChain *sc = (IDXGISwapChain *)0;
    ID3D11Device *dev = (ID3D11Device *)0;
    ID3D11DeviceContext *ctx = (ID3D11DeviceContext *)0;
    UINT fl = 0;

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        (void *)0, 1u, (void *)0, 0u, (const UINT *)0, 0u, 7u, &scd, &sc, &dev,
        &fl, &ctx);
    if (hr != 0 || !sc || !dev || !ctx || fl != 0xB000u)
        ExitProcess(10u);

    /* 2. IUnknown check: QueryInterface (supported -> S_OK, unknown -> E_NOINTERFACE)
     * + balanced AddRef/Release + GetImmediateContext AddRef/Release. */
    void *qi_dev = (void *)0;
    void *qi_bad = (void *)0x1234;
    HRESULT hr_ok = dev->lpVtbl->QueryInterface(dev, &kIID_ID3D11Device, &qi_dev);
    HRESULT hr_no = dev->lpVtbl->QueryInterface(dev, &kIID_UnknownFake, &qi_bad);
    ULONG rc_add = dev->lpVtbl->AddRef(dev);
    ULONG rc_rel1 = dev->lpVtbl->Release(dev);
    ULONG rc_rel2 = dev->lpVtbl->Release((ID3D11Device *)qi_dev);
    ID3D11DeviceContext *ctx2 = (ID3D11DeviceContext *)0;
    dev->lpVtbl->GetImmediateContext(dev, &ctx2);
    ULONG ctx_rel = ctx2 ? ctx2->lpVtbl->Release(ctx2) : 99u;
    if (hr_ok == 0 && qi_dev == (void *)dev &&
        hr_no == (HRESULT)0x80004002u && qi_bad == (void *)0 &&
        rc_add == 3u && rc_rel1 == 2u && rc_rel2 == 1u &&
        ctx2 == ctx && ctx_rel == 1u) {
        g_w5_1_probe_tel.com_qi_addref_release_ok = 1u;
    } else {
        fail |= (1u << 2);
    }

    /* 3. Backbuffer + RenderTargetView via IDXGISwapChain::GetBuffer(0, ...). */
    IUnknown *backbuf = (IUnknown *)0;
    IUnknown *rtv = (IUnknown *)0;
    if (sc->lpVtbl->GetBuffer(sc, 0u, &kIID_ID3D11Texture2D, (void **)&backbuf) != 0 ||
        !backbuf) {
        fail |= (1u << 3);
    }
    if (backbuf &&
        dev->lpVtbl->CreateRenderTargetView(dev, backbuf, (const void *)0,
                                            (void **)&rtv) != 0) {
        fail |= (1u << 3);
    }

    /* 4. Vertex buffer + zero-copy Map(..., D3D11_MAP_WRITE_DISCARD=4, ...) -> write 3 vertices -> Unmap! */
    D3D11_BUFFER_DESC bd;
    bd.ByteWidth = (UINT)(3u * sizeof(TriVertex));
    bd.Usage = 2u;          /* D3D11_USAGE_DYNAMIC */
    bd.BindFlags = 1u;      /* D3D11_BIND_VERTEX_BUFFER */
    bd.CPUAccessFlags = 0x10000u; /* D3D11_CPU_ACCESS_WRITE */
    bd.MiscFlags = 0u;
    bd.StructureByteStride = (UINT)sizeof(TriVertex);

    IUnknown *vb = (IUnknown *)0;
    if (dev->lpVtbl->CreateBuffer(dev, &bd, (const void *)0, (void **)&vb) != 0 ||
        !vb) {
        fail |= (1u << 4);
    }

    D3D11_MAPPED_SUBRESOURCE mapped;
    mapped.pData = (void *)0;
    mapped.RowPitch = 0u;
    mapped.DepthPitch = 0u;
    if (vb && ctx->lpVtbl->Map(ctx, vb, 0u, 4u, 0u, &mapped) == 0 &&
        mapped.pData != (void *)0 && mapped.RowPitch == bd.ByteWidth) {
        volatile TriVertex *verts = (volatile TriVertex *)mapped.pData;
        /* Vivid red-orange triangle covering center (128, 128) = NDC (0, 0),
         * leaving corner (4, 4) = NDC (-0.97, -0.97) on dark-blue clear color. */
        verts[0].x = 0.0f;   verts[0].y = -0.75f;
        verts[0].r = 1.0f;   verts[0].g = 0.20f;  verts[0].b = 0.10f;
        verts[1].x = 0.75f;  verts[1].y = 0.75f;
        verts[1].r = 0.95f;  verts[1].g = 0.35f;  verts[1].b = 0.10f;
        verts[2].x = -0.75f; verts[2].y = 0.75f;
        verts[2].r = 0.95f;  verts[2].g = 0.25f;  verts[2].b = 0.15f;
        g_w5_1_probe_tel.mapped_ptr_seen = (uint64_t)mapped.pData;
        g_w5_1_probe_tel.com_zero_copy_map_ok = 1u;
        ctx->lpVtbl->Unmap(ctx, vb, 0u);
    } else {
        fail |= (1u << 4);
    }

    /* 5. Shaders + pipeline setup + float XMM positional arg (SetResourceMinLOD) + viewport. */
    IUnknown *vs = (IUnknown *)0;
    IUnknown *ps = (IUnknown *)0;
    if (dev->lpVtbl->CreateVertexShader(dev, W5_1_VERT_SPV, sizeof(W5_1_VERT_SPV),
                                        (void *)0, (void **)&vs) != 0 || !vs) {
        fail |= (1u << 5);
    }
    if (dev->lpVtbl->CreatePixelShader(dev, W5_1_FRAG_SPV, sizeof(W5_1_FRAG_SPV),
                                       (void *)0, (void **)&ps) != 0 || !ps) {
        fail |= (1u << 5);
    }

    ctx->lpVtbl->VSSetShader(ctx, vs, (void **)0, 0u);
    ctx->lpVtbl->PSSetShader(ctx, ps, (void **)0, 0u);
    void *vb_arr[1] = {vb};
    UINT strides[1] = {(UINT)sizeof(TriVertex)};
    UINT offsets[1] = {0u};
    ctx->lpVtbl->IASetVertexBuffers(ctx, 0u, 1u, vb_arr, strides, offsets);
    ctx->lpVtbl->IASetPrimitiveTopology(ctx, 4u); /* D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST */
    void *rtv_arr[1] = {rtv};
    ctx->lpVtbl->OMSetRenderTargets(ctx, 1u, rtv_arr, (void *)0);

    D3D11_VIEWPORT vp;
    vp.TopLeftX = 0.0f;
    vp.TopLeftY = 0.0f;
    vp.Width = 256.0f;
    vp.Height = 256.0f;
    vp.MinDepth = 0.0f;
    vp.MaxDepth = 1.0f;
    ctx->lpVtbl->RSSetViewports(ctx, 1u, &vp);

    /* Positional float in Win64 XMM2 (slot 2) + float return in XMM0! */
    ctx->lpVtbl->SetResourceMinLOD(ctx, vb, 1.25f);
    float got_lod = ctx->lpVtbl->GetResourceMinLOD(ctx, vb);
    if (got_lod == 1.25f)
        g_w5_1_probe_tel.com_float_lod_ok = 1u;
    else
        fail |= (1u << 6);

    float clear_color[4];
    clear_color[0] = 0.05f;
    clear_color[1] = 0.10f;
    clear_color[2] = 0.35f;
    clear_color[3] = 1.00f;

    /* 6. Render 4 warmup + 60 measured frames via ClearRenderTargetView + Draw(3, 0) + Present(0, 0). */
    for (uint32_t frame = 0; frame < 64u; frame++) {
        ctx->lpVtbl->ClearRenderTargetView(ctx, rtv, clear_color);
        ctx->lpVtbl->Draw(ctx, 3u, 0u);
        if (sc->lpVtbl->Present(sc, 0u, 0u) != 0) {
            fail |= (1u << 7);
            break;
        }
        g_w5_1_probe_tel.present_frames_called++;
    }

    /* 7. Verify Win64 callee-saved RDI/RSI/RBX/RBP/R12..R15 & 128-bit XMM6..XMM15
     * across Map -> Unmap -> Present (which also runs 1 final verified Present). */
    D3D11_MAPPED_SUBRESOURCE mapped2;
    mapped2.pData = (void *)0;
    mapped2.RowPitch = 0u;
    mapped2.DepthPitch = 0u;
    if (check_com_callee_saved(ctx, vb, &mapped2, sc) == 1) {
        g_w5_1_probe_tel.com_callee_saved_ok = 1u;
    } else {
        fail |= (1u << 8);
    }

    /* 8. Benchmark COM AddRef/Release roundtrip cost (4000 real COM vtable calls). */
    int64_t t0 = 0, t1 = 0;
    QueryPerformanceCounter(&t0);
    for (uint32_t i = 0; i < 2000u; i++) {
        dev->lpVtbl->AddRef(dev);
        dev->lpVtbl->Release(dev);
    }
    QueryPerformanceCounter(&t1);
    g_w5_1_probe_tel.bench_calls = 4000ULL;
    g_w5_1_probe_tel.bench_elapsed_ns = (t1 > t0) ? (uint64_t)(t1 - t0) : 0ULL;

    /* 9. Release every COM object cleanly (0 refcount leaks!). */
    if (ps) ps->lpVtbl->Release(ps);
    if (vs) vs->lpVtbl->Release(vs);
    if (vb) vb->lpVtbl->Release(vb);
    if (rtv) rtv->lpVtbl->Release(rtv);
    if (backbuf) backbuf->lpVtbl->Release(backbuf);
    ctx->lpVtbl->Release(ctx);
    sc->lpVtbl->Release(sc);
    dev->lpVtbl->Release(dev);

    ExitProcess(fail);
}
C

    clang --target=x86_64-pc-windows-msvc -O1 -fno-builtin -mno-sse3 -mno-avx \
        -I"$work" -c "$work/d3d11_probe.c" -o "$work/d3d11_probe.obj"
    clang --target=x86_64-pc-windows-msvc -c "$work/d3d11_probe_asm.s" \
        -o "$work/d3d11_probe_asm.obj"
    lld-link /entry:mainCRTStartup /nodefaultlib /subsystem:console /machine:x64 \
        /timestamp:0 /base:0x140000000 /fixed /incremental:no \
        /export:g_w5_1_probe_tel \
        /out:"$work/d3d11_probe.exe" \
        "$work/d3d11_probe.obj" "$work/d3d11_probe_asm.obj" \
        "$work/kernel32.lib" "$work/d3d11.lib" "$work/dxgi.lib"
}

if [[ ${1:-} == --shaders ]]; then
    build_shaders_spv
    echo "BUILT $work/tri_vert.spv ($(wc -c < "$work/tri_vert.spv") B) + $work/tri_frag.spv ($(wc -c < "$work/tri_frag.spv") B)"
    exit 0
fi

if [[ ${1:-} == --pe ]]; then
    build_d3d11_probe_pe
    echo "BUILT $work/d3d11_probe.exe ($(wc -c < "$work/d3d11_probe.exe") bytes)"
    exit 0
fi

if [[ ${1:-} == --emitted ]]; then
    [[ $# == 2 ]] || exit 2
    ndk=$(find_ndk_root)
    cc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
    target/debug/recomp-cli verify-map "$2"
    python3 - "$2" > "$arm/w5_1_emitted_check.S" <<'PY'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
off, size = struct.unpack_from('<QQ', data, 0x40)
print('.text')
for word, in struct.iter_unpack('<I', data[off:off+size]):
    print('.inst 0x%08x' % word)
PY
    "$cc" --target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 \
        -c "$arm/w5_1_emitted_check.S" -o "$arm/w5_1_emitted_check.o"
    exit 0
fi

if [[ ${1:-} == --host-asan ]]; then
    ndk=$(find_ndk_root)
    sysinc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include"
    build_shaders_spv
    mkdir -p "$work/host_inc/android"
    ln -sfn "$sysinc/vulkan" "$work/host_inc/vulkan"
    ln -sfn "$sysinc/vk_video" "$work/host_inc/vk_video"
    for h in hardware_buffer.h native_window.h rect.h data_space.h; do
        ln -sfn "$sysinc/android/$h" "$work/host_inc/android/$h"
    done
    clang -std=c11 -Wall -Wextra -Werror -O1 -g -fno-omit-frame-pointer \
        -fsanitize=address,undefined -fno-sanitize-recover=all \
        -D__INTRODUCED_IN\(x\)= -D__BEGIN_DECLS= -D__END_DECLS= \
        -I"$native" -I"$work" -I"$work/host_inc" \
        "$native/w5_1_vulkan.c" "$native/w5_1_dxgi_d3d11.c" "$native/w5_1_runner.c" \
        -ldl -pthread -o "$work/w5_1_host_asan"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$work/w5_1_host_asan"
    exit 0
fi

if [[ ${1:-} == --live ]]; then
    [[ $# == 3 ]] || exit 2
    target/debug/recomp-cli verify-map "$2" >&2
    python3 - "$2" "$3" <<'PY'
import hashlib, pathlib, sys
with open(sys.argv[1], 'rb') as f:
    header = f.read(256)
if hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).digest() != header[16:48]:
    sys.exit('guest_image_sha256 mismatch')
PY
    dev=(adb)
    [[ -z ${ANDROID_SERIAL:-} ]] || dev+=(-s "$ANDROID_SERIAL")
    [[ $("${dev[@]}" shell getprop ro.product.model | tr -d '\r') == RMX5051 ]]
    dir=$("${dev[@]}" shell 'mktemp -d /data/local/tmp/aotx51.XXXXXXXX' | tr -d '\r')
    [[ $dir =~ ^/data/local/tmp/aotx51\.[a-zA-Z0-9]+$ ]]
    cleanup() { "${dev[@]}" shell "rm -rf $dir && test ! -e $dir" || exit 1; }
    trap cleanup EXIT
    "${dev[@]}" push "$arm/w5_1_runner" "$dir/runner" >&2
    "${dev[@]}" push "$2" "$dir/d3d11_probe.aot" >&2
    "${dev[@]}" push "$3" "$dir/d3d11_probe.exe" >&2
    "${dev[@]}" shell "cd $dir && chmod 700 runner && ./runner d3d11_probe.aot d3d11_probe.exe"
    exit 0
fi

# Default: build native ARM64 runner binary (API 21, -ffixed-x18, dlopen Vulkan/AHB).
ndk=$(find_ndk_root)
cc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
build_shaders_spv
flags=(--target=aarch64-linux-android21 -ffixed-x18 -Wall -Wextra -Werror -O2 -I"$work")
bash "$native/build_native.sh"
for src in w5_1_vulkan.c w5_1_dxgi_d3d11.c w5_1_trampoline.S w5_1_runner.c; do
    "$cc" "${flags[@]}" -c "$native/$src" -o "$arm/${src%.*}.o"
done
"$cc" "${flags[@]}" -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack \
    "$arm"/{w5_1_vulkan.o,w5_1_dxgi_d3d11.o,w5_1_trampoline.o,w5_1_runner.o,libaotx_rt.a} \
    -ldl -o "$arm/w5_1_runner"
