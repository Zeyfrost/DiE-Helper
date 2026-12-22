/* A DLL that checks for a debugger while it is being loaded (only scanned, never run; see anti_common.h): in DllMain
   and in a TLS callback, both of which run before the host program's own code. */
#include "anti_common.h"

static void NTAPI anti_tls_callback(PVOID hModule, DWORD nReason, PVOID pReserved)
{
    (void)hModule;
    (void)pReserved;

    if (nReason == DLL_PROCESS_ATTACH) {
#ifdef _WIN64
        BYTE *pPeb = (BYTE *)__readgsqword(0x60);
#else
        BYTE *pPeb = (BYTE *)__readfsdword(0x30);
#endif
        ANTI_REACT("TLS callback", (pPeb[2] != 0) || IsDebuggerPresent());
    }
}

#if ANTI_MSVC
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:anti_tls_entry")
#pragma const_seg(".CRT$XLB")
const PIMAGE_TLS_CALLBACK anti_tls_entry = anti_tls_callback;
#pragma const_seg()
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_anti_tls_entry")
#pragma data_seg(".CRT$XLB")
PIMAGE_TLS_CALLBACK anti_tls_entry = anti_tls_callback;
#pragma data_seg()
#endif
#else
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK anti_tls_entry = anti_tls_callback;
#endif

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD nReason, LPVOID pReserved)
{
    (void)hInstance;
    (void)pReserved;

    if (nReason == DLL_PROCESS_ATTACH) {
        BOOL bRemote = FALSE;
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &bRemote);
        ANTI_REACT("DllMain", bRemote);
    }

    return TRUE;
}

__declspec(dllexport) int anti_add(int a, int b)
{
    return a + b;
}
