/* Freestanding Win64 application: no CRT, no shader compiler at run time. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include "w5_2_dx11_dxbc.h"

const int _fltused = 0;
enum { WARMUP = 30, SAMPLES = 300 };
/* This small exported leaf is also callable by the offline HODLL64 test.
 * It runs out of the exact same image as the application's frame loop. */
__declspec(dllexport) __declspec(noinline) UINT probe_frame_budget(void) {
    return WARMUP + SAMPLES;
}

static const WCHAR name[] = L"AOTX DX11 W5-2c";
static const GUID texture2d = {
    0x6f15aaf2, 0xd208, 0x4e89, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}};
static struct {
    UINT width, height, minimized, dirty, resize_count;
    UINT64 ticks[SAMPLES];
} window = {.dirty = 1};

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_SIZE:
        window.minimized = w == SIZE_MINIMIZED || !LOWORD(l) || !HIWORD(l);
        if (!window.minimized) {
            window.width = LOWORD(l);
            window.height = HIWORD(l);
            window.dirty = 1;
        }
        return 0;
    case WM_CLOSE:
        PostQuitMessage(1);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

struct scene {
    ID3D11Device *dev;
    ID3D11DeviceContext *ctx;
    IDXGISwapChain *swap;
    ID3D11RenderTargetView *target;
    ID3D11VertexShader *vs;
    ID3D11PixelShader *ps;
    ID3D11InputLayout *layout;
    ID3D11Buffer *vb;
};
struct vertex {
    float p[4], color[4];
};
#define DROP(x)                                                                                        \
    do {                                                                                               \
        if (x) {                                                                                       \
            (x)->lpVtbl->Release(x);                                                                   \
            (x) = NULL;                                                                                \
        }                                                                                              \
    } while (0)

static void shutdown(struct scene *s) {
    if (s->ctx) ID3D11DeviceContext_ClearState(s->ctx);
    DROP(s->target);
    DROP(s->vb);
    DROP(s->layout);
    DROP(s->vs);
    DROP(s->ps);
    DROP(s->swap);
    DROP(s->ctx);
    DROP(s->dev);
}

static BOOL target(struct scene *s, BOOL resize) {
    if (!window.width || !window.height) return FALSE;
    if (resize) {
        ID3D11DeviceContext_OMSetRenderTargets(s->ctx, 0, NULL, NULL);
        DROP(s->target);
        if (FAILED(IDXGISwapChain_ResizeBuffers(s->swap, 0, window.width, window.height,
                                                DXGI_FORMAT_UNKNOWN, 0)))
            return FALSE;
        ++window.resize_count;
    }
    ID3D11Texture2D *bb = NULL;
    HRESULT r = IDXGISwapChain_GetBuffer(s->swap, 0, &texture2d, (void **)&bb);
    if (SUCCEEDED(r))
        r = ID3D11Device_CreateRenderTargetView(s->dev, (ID3D11Resource *)bb, NULL, &s->target);
    DROP(bb);
    if (FAILED(r)) return FALSE;
    D3D11_VIEWPORT vp = {0, 0, (float)window.width, (float)window.height, 0, 1};
    ID3D11DeviceContext_RSSetViewports(s->ctx, 1, &vp);
    window.dirty = 0;
    return TRUE;
}

static BOOL setup(struct scene *s, HWND h) {
    DXGI_SWAP_CHAIN_DESC desc = {.BufferDesc = {.Format = DXGI_FORMAT_R8G8B8A8_UNORM},
                                 .SampleDesc = {1, 0},
                                 .BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT,
                                 .BufferCount = 2,
                                 .OutputWindow = h,
                                 .Windowed = TRUE,
                                 .SwapEffect = DXGI_SWAP_EFFECT_DISCARD};
    D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1,
                                  D3D_FEATURE_LEVEL_10_0};
    HRESULT hr =
        D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, levels, 3,
                                      D3D11_SDK_VERSION, &desc, &s->swap, &s->dev, NULL, &s->ctx);
    if (FAILED(hr) || !target(s, FALSE)) return FALSE;
    static const D3D11_INPUT_ELEMENT_DESC elements[] = {
        {"POSITION", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 0, D3D11_INPUT_PER_VERTEX_DATA, 0},
        {"COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 16, D3D11_INPUT_PER_VERTEX_DATA, 0}};
    D3D11_BUFFER_DESC vb = {3 * sizeof(struct vertex),
                            D3D11_USAGE_DYNAMIC,
                            D3D11_BIND_VERTEX_BUFFER,
                            D3D11_CPU_ACCESS_WRITE,
                            0,
                            0};
    return SUCCEEDED(
               ID3D11Device_CreateVertexShader(s->dev, probe_vs, sizeof(probe_vs), NULL, &s->vs)) &&
           SUCCEEDED(
               ID3D11Device_CreatePixelShader(s->dev, probe_ps, sizeof(probe_ps), NULL, &s->ps)) &&
           SUCCEEDED(ID3D11Device_CreateInputLayout(s->dev, elements, 2, probe_vs, sizeof(probe_vs),
                                                    &s->layout)) &&
           SUCCEEDED(ID3D11Device_CreateBuffer(s->dev, &vb, NULL, &s->vb));
}

static BOOL draw(struct scene *s, UINT frame) {
    ID3D11DeviceContext *c = s->ctx;
    D3D11_MAPPED_SUBRESOURCE map;
    ID3D11Resource *res = (ID3D11Resource *)s->vb;
    if (FAILED(ID3D11DeviceContext_Map(c, res, 0, D3D11_MAP_WRITE_DISCARD, 0, &map))) return FALSE;
    float dx = ((int)(frame % 120) - 60) * 0.002f;
    struct vertex *v = map.pData;
    v[0] = (struct vertex){{dx, 0.78f, 0, 1}, {1, 0.12f, 0.1f, 1}};
    v[1] = (struct vertex){{dx + 0.72f, -0.6f, 0, 1}, {0.1f, 1, 0.3f, 1}};
    v[2] = (struct vertex){{dx - 0.72f, -0.6f, 0, 1}, {0.15f, 0.48f, 1, 1}};
    ID3D11DeviceContext_Unmap(c, res, 0);
    UINT stride = sizeof(*v), offset = 0;
    static const float navy[] = {0.01f, 0.03f, 0.12f, 1};
    ID3D11DeviceContext_OMSetRenderTargets(c, 1, &s->target, NULL);
    ID3D11DeviceContext_ClearRenderTargetView(c, s->target, navy);
    ID3D11DeviceContext_IASetInputLayout(c, s->layout);
    ID3D11DeviceContext_IASetVertexBuffers(c, 0, 1, &s->vb, &stride, &offset);
    ID3D11DeviceContext_IASetPrimitiveTopology(c, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ID3D11DeviceContext_VSSetShader(c, s->vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(c, s->ps, NULL, 0);
    ID3D11DeviceContext_Draw(c, 3, 0);
    return IDXGISwapChain_Present(s->swap, 1, 0) == S_OK;
}

static char *text(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}
static char *decimal(char *p, UINT64 x) {
    if (x >= 10) p = decimal(p, x / 10);
    *p++ = '0' + x % 10;
    return p;
}
static char *milliseconds(char *p, UINT64 ticks, UINT64 freq) {
    UINT64 us = (ticks * 1000000 + freq / 2) / freq;
    p = decimal(p, us / 1000);
    *p++ = '.';
    *p++ = '0' + us / 100 % 10;
    *p++ = '0' + us / 10 % 10;
    *p++ = '0' + us % 10;
    return p;
}
static BOOL report(UINT64 freq) {
    UINT64 *a = window.ticks, sum = 0;
    for (UINT i = 0; i < SAMPLES; ++i) {
        UINT64 t = a[i];
        sum += t;
        UINT j = i;
        while (j && a[j - 1] > t) {
            a[j] = a[j - 1];
            --j;
        }
        a[j] = t;
    }
    char buf[512],
        *p = text(buf, "{\"probe\":\"dx11_window\",\"resize_buffers_ok\":true,\"resize_count\":");
    p = decimal(p, window.resize_count);
    p = decimal(text(p, ",\"warmup_discarded\":"), WARMUP);
    p = decimal(text(p, ",\"measured_frames\":"), SAMPLES);
    p = milliseconds(text(p, ",\"frame_ms_p50\":"), a[(50 * SAMPLES - 1) / 100], freq);
    p = milliseconds(text(p, ",\"frame_ms_p99\":"), a[(99 * SAMPLES - 1) / 100], freq);
    p = milliseconds(text(p, ",\"frame_ms_avg\":"), sum, freq * SAMPLES);
    p = text(p, "}\n");
    DWORD n;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buf, (DWORD)(p - buf), &n, NULL) &&
           n == (DWORD)(p - buf);
}

static UINT run(struct scene *s, HWND h) {
    LARGE_INTEGER freq, begin, end;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 || !setup(s, h)) return 3;
    UINT (*volatile query)(void) = probe_frame_budget;
    UINT budget = query();
    if (budget != WARMUP + SAMPLES) return 4;
    for (UINT frame = 0; frame < budget;) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 5;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (window.minimized) {
            WaitMessage();
            continue;
        }
        if (!QueryPerformanceCounter(&begin)) return 6;
        if (window.dirty && !target(s, TRUE)) return 7;
        if (!draw(s, frame)) return 8;
        if (!QueryPerformanceCounter(&end) || end.QuadPart < begin.QuadPart) return 9;
        if (frame >= WARMUP) window.ticks[frame - WARMUP] = end.QuadPart - begin.QuadPart;
        /* Trigger an actual WM_SIZE during warmup; no fake resize success. */
        if (++frame == WARMUP / 2 && !SetWindowPos(h, NULL, 0, 0, 800, 540, SWP_NOMOVE | SWP_NOZORDER))
            return 10;
    }
    return window.resize_count && report(freq.QuadPart) ? 0 : 11;
}

void mainCRTStartup(void) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc = {
        .cbSize = sizeof(wc), .lpfnWndProc = wndproc, .hInstance = inst, .lpszClassName = name};
    if (!RegisterClassExW(&wc)) ExitProcess(1);
    HWND h = CreateWindowExW(0, name, name, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 640, 480,
                             NULL, NULL, inst, NULL);
    UINT rc = 2;
    if (h) {
        ShowWindow(h, SW_SHOWNORMAL);
        struct scene s = {0};
        rc = run(&s, h);
        shutdown(&s);
        DestroyWindow(h);
    }
    UnregisterClassW(name, inst);
    ExitProcess(rc);
}
