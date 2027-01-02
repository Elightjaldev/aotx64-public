/* ARM64X PE front end. Wine dispatches the same ordinals as its HID driver. */
#include <stdarg.h>
#include <string.h>
#include "windef.h"
#include "winbase.h"
#include "winerror.h"
#include "winternl.h"
#include "xinput.h"
#include "wine/unixlib.h"

static LONG disabled;
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void *reserved)
{
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(module);
    return !__wine_init_unix_call();
}
static DWORD query(DWORD slot, XINPUT_STATE *state, DWORD caps)
{
    struct { DWORD slot, caps; XINPUT_STATE state; } p = {slot,caps};
    if (slot>=4 || !state) return ERROR_BAD_ARGUMENTS;
    if (WINE_UNIX_CALL(0,&p)) return ERROR_DEVICE_NOT_CONNECTED;
    if (InterlockedCompareExchange(&disabled,0,0)) memset(&p.state.Gamepad,0,sizeof(p.state.Gamepad));
    *state=p.state;
    return ERROR_SUCCESS;
}
void WINAPI XInputEnable(BOOL enable) { InterlockedExchange(&disabled,!enable); }
DWORD WINAPI XInputGetStateEx(DWORD i,XINPUT_STATE *p) { return query(i,p,0); }
DWORD WINAPI XInputGetState(DWORD i,XINPUT_STATE *p)
{
    DWORD rc=query(i,p,0);
    if (!rc) p->Gamepad.wButtons &= ~0x400;
    return rc;
}
DWORD WINAPI XInputGetCapabilities(DWORD i,DWORD flags,XINPUT_CAPABILITIES *p)
{
    XINPUT_STATE s;
    DWORD rc=query(i,&s,1);
    if (rc) return rc;
    if (!p || (flags & ~XINPUT_FLAG_GAMEPAD)) return ERROR_BAD_ARGUMENTS;
    memset(p,0,sizeof(*p));
    p->Type=XINPUT_DEVTYPE_GAMEPAD; p->SubType=XINPUT_DEVSUBTYPE_GAMEPAD;
    p->Gamepad.wButtons=0xf3ff;
    p->Gamepad.bLeftTrigger=p->Gamepad.bRightTrigger=255;
    p->Gamepad.sThumbLX=p->Gamepad.sThumbLY=p->Gamepad.sThumbRX=p->Gamepad.sThumbRY=32767;
    return 0;
}
DWORD WINAPI XInputGetCapabilitiesEx(DWORD v,DWORD i,DWORD f,XINPUT_CAPABILITIES_EX *p)
{
    if (!p) return ERROR_BAD_ARGUMENTS;
    memset(p,0,sizeof(*p));
    return XInputGetCapabilities(i,f,&p->Capabilities);
}
DWORD WINAPI XInputSetState(DWORD i,XINPUT_VIBRATION *v) { XINPUT_STATE s; return v?query(i,&s,2):ERROR_BAD_ARGUMENTS; }
DWORD WINAPI XInputGetKeystroke(DWORD i,DWORD r,XINPUT_KEYSTROKE *k) { return ERROR_EMPTY; }
DWORD WINAPI XInputGetDSoundAudioDeviceGuids(DWORD i,GUID *r,GUID *c)
{
    XINPUT_STATE s;
    if (r) memset(r,0,sizeof(*r));
    if (c) memset(c,0,sizeof(*c));
    return query(i,&s,2);
}
DWORD WINAPI XInputGetBatteryInformation(DWORD i,BYTE t,XINPUT_BATTERY_INFORMATION *b)
{
    XINPUT_STATE s;
    if (!b) return ERROR_BAD_ARGUMENTS;
    b->BatteryType=BATTERY_TYPE_WIRED; b->BatteryLevel=BATTERY_LEVEL_FULL;
    return query(i,&s,2);
}
