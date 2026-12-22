/* Debugger checks in the code, for the Helper's code scan (it is only scanned, never run):
   - PEB.BeingDebugged and PEB.NtGlobalFlag (heap flags 0x70) read directly, also through the TEB
   - NtQueryInformationProcess(ProcessDebugPort) and NtSetInformationThread(ThreadHideFromDebugger)
   - IsDebuggerPresent next to an rdtsc time measurement
   - VirtualProtect making the program's own code writable and executable */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>

#pragma comment(lib, "ntdll.lib")

__declspec(dllimport) LONG NTAPI NtQueryInformationProcess(HANDLE hProcess, ULONG nClass, PVOID pInfo, ULONG nSize, PULONG pnReturned);
__declspec(dllimport) LONG NTAPI NtSetInformationThread(HANDLE hThread, ULONG nClass, PVOID pInfo, ULONG nSize);

static BYTE *peb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x60);
#else
    return (BYTE *)__readfsdword(0x30);
#endif
}

static BYTE *peb_from_teb(void)
{
#ifdef _WIN64
    return *(BYTE **)(__readgsqword(0x30) + 0x60);
#else
    return *(BYTE **)(__readfsdword(0x18) + 0x30);
#endif
}

__declspec(noinline) static int check_being_debugged(void)
{
    return peb()[2] != 0;
}

__declspec(noinline) static int check_global_flag(void)
{
#ifdef _WIN64
    return (*(DWORD *)(peb_from_teb() + 0xBC) & 0x70) != 0;
#else
    return (*(DWORD *)(peb_from_teb() + 0x68) & 0x70) != 0;
#endif
}

__declspec(noinline) static int check_debug_port(void)
{
    ULONG_PTR nPort = 0;
    NtQueryInformationProcess(GetCurrentProcess(), 7 /* ProcessDebugPort */, &nPort, sizeof(nPort), NULL);
    return nPort != 0;
}

__declspec(noinline) static void hide_thread(void)
{
    NtSetInformationThread(GetCurrentThread(), 0x11 /* ThreadHideFromDebugger */, NULL, 0);
}

__declspec(noinline) static int check_timing(void)
{
    unsigned __int64 nStart = __rdtsc();
    volatile int nSum = 0;

    for (int i = 0; i < 1000; i++) {
        nSum += i;
    }

    return IsDebuggerPresent() || ((__rdtsc() - nStart) > 10000000);
}

__declspec(noinline) static int unprotect_self(void)
{
    DWORD nOld = 0;
    return VirtualProtect((LPVOID)&unprotect_self, 16, PAGE_EXECUTE_READWRITE, &nOld);
}

int main(void)
{
    hide_thread();
    int nFound = check_being_debugged() + check_global_flag() + check_debug_port() + check_timing() + unprotect_self();
    printf("%d\n", nFound);
    return 0;
}
