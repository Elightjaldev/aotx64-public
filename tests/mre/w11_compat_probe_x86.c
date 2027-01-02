/* Freestanding: no CRT, no compiler-generated x87. Report each boundary, do
 * not turn loader success alone into success of a functional probe. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <xinput.h>
#include <wtsapi32.h>
#include <d3d9.h>
#include <d3dcompiler.h>
#include <xaudio2.h>
#include <mfapi.h>
#define SAY(s) say("W11 " s "\n")
#define TRY(n,s,x) do { SAY("begin " s); if (x) { SAY("ok " s); } else { SAY("fail " s); failures|=1u<<(n); } } while (0)
#define PROC(lib,s) ((void *)GetProcAddress(LoadLibraryA(lib),s))
static void say(const char *msg) {
    int (__cdecl *out)(const char *)=(void*)GetProcAddress(GetModuleHandleA("ntdll.dll"),"__wine_dbg_output");
    if(out) out(msg);
}
static const GUID locator={0x4590f811,0x1d3a,0x11d0,{0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24}};
static const GUID unknown={0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static int xinput(void){
    DWORD (WINAPI *get)(DWORD,XINPUT_STATE*)=PROC("xinput1_3.dll","XInputGetState");
    XINPUT_STATE state; DWORD rc=get?get(0,&state):ERROR_PROC_NOT_FOUND;
    return rc==ERROR_SUCCESS || rc==ERROR_DEVICE_NOT_CONNECTED;
}
static int audio(void){
    HRESULT (WINAPI *create)(IXAudio2**,UINT32,XAUDIO2_PROCESSOR)=PROC("xaudio2_8.dll","XAudio2Create");
    IXAudio2 *xa=0; IXAudio2MasteringVoice *voice=0;
    if (!create || FAILED(create(&xa,0,XAUDIO2_DEFAULT_PROCESSOR)) || !xa) return 0;
    SAY("ok XAudio2Create");
    HRESULT hr=xa->lpVtbl->CreateMasteringVoice(xa,&voice,2,48000,0,0,0,AudioCategory_GameEffects);
    if (voice) voice->lpVtbl->DestroyVoice(voice);
    xa->lpVtbl->Release(xa); return SUCCEEDED(hr) && voice;
}
static int media(void){
    HRESULT (WINAPI *start)(ULONG,DWORD)=PROC("mfplat.dll","MFStartup");
    HRESULT (WINAPI *stop)(void)=PROC("mfplat.dll","MFShutdown");
    return start && stop && SUCCEEDED(start(MF_VERSION,MFSTARTUP_LITE)) && SUCCEEDED(stop());
}
static int compiler(void){
#ifdef _WIN64
#define COMPILER "d3dcompiler_47.dll"
#else
#define COMPILER "d3dcompiler_43.dll"
#endif
    HRESULT (WINAPI *blob)(SIZE_T,ID3DBlob**)=PROC(COMPILER,"D3DCreateBlob");
    ID3DBlob *b=0;
    if(!blob || FAILED(blob(32,&b)) || !b) return 0;
    b->lpVtbl->Release(b); return 1;
}
void entry(void){
    DWORD failures=0;
    TRY(0,"COM",SUCCEEDED(CoInitializeEx(0,COINIT_MULTITHREADED)));
#ifdef _WIN64
    TRY(1,"ISA",isa());
    TRY(2,"DXGI",PROC("dxgi.dll","CreateDXGIFactory"));
    TRY(3,"D3D10Core",PROC("d3d10core.dll","D3D10CoreCreateDevice"));
    TRY(4,"D3D11",PROC("d3d11.dll","D3D11CreateDevice"));
    TRY(5,"VC140",LoadLibraryA("vcruntime140.dll") && LoadLibraryA("msvcp140.dll"));
#endif
    TRY(6,"XInput",xinput());
    DWORD sid=0; TRY(7,"WTSAPI32",ProcessIdToSessionId(GetCurrentProcessId(),&sid) && LoadLibraryA("wtsapi32.dll") && WTSGetActiveConsoleSessionId()!=0xffffffffu);
    TRY(8,"MFStartup",media());
    IUnknown *wmi=0;
    TRY(9,"WMI",LoadLibraryA("wbemprox.dll") && SUCCEEDED(CoCreateInstance(&locator,0,CLSCTX_INPROC_SERVER,&unknown,(void**)&wmi)) && wmi);
    if (wmi) wmi->lpVtbl->Release(wmi);
    TRY(10,"compiler",compiler());
    BOOL (WINAPI *check)(UINT,UINT)=PROC("d3dx9_42.dll","D3DXCheckVersion");
    TRY(11,"D3DX9",check && check(32,42));
    TRY(12,"FAudio",audio());
    IDirect3D9 *(WINAPI *create9)(UINT)=PROC("d3d9.dll","Direct3DCreate9");
    IDirect3D9 *d=0;
    TRY(13,"D3D9",create9 && (d=create9(D3D_SDK_VERSION)));
    if(d) d->lpVtbl->Release(d);
    if(!(failures&1)) CoUninitialize();
    if(!failures) SAY("PASS");
    ExitProcess(failures ? 1 : 0);
}
