package dev.aotx64.launcher;
final class W11JvmTest {
    static void run() {
        String stats = CompatRadar.describe("aotx_wow64: eip=00010000 S1A ff:238524 a1:47090\n"+
                "0018:warn:module:load_dll openvr_api_dxvk.dll status=c0000135", "x64", "DXVK", 1);
        if (stats.contains("ISA:") || stats.contains("Нет DLL")) throw new AssertionError(stats);
        String summary=CompatRadar.describe("err:module:import_dll Library XINPUT1_3.dll (needed by foo.exe) not found\n"+
                "err:module:import_dll function 'Func' in foo.dll not found\n"+
                "unimplemented function bar.dll.Bar called\nSIGILL S1A\nno-i386-decoder x87", "x86 WoW64","DXVK",1);
        for (String s:new String[]{"XINPUT1_3.dll","foo.dll!Func","bar.dll.Bar","SIGILL","no-i386-decoder","WoW64","DXVK"})
            if (!summary.contains(s)) throw new AssertionError(summary);
        if (!CompatRadar.describe("STATUS_DLL_NOT_FOUND","x64","WineD3D",1).contains("Нет DLL")) throw new AssertionError();
        if (CompatRadar.describe("wine_dbg_stub: D3DCreate", "x64", "DXVK",1).contains("Нет DLL")) throw new AssertionError();
    }
}
