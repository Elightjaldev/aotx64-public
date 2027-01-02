/* No CRT, TLS or console dependencies. */
__declspec(dllimport) __declspec(noreturn) void __stdcall ExitProcess(unsigned code);
void __stdcall entry(void) { ExitProcess(0); }
