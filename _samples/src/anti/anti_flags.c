/* Debugger checks through flags and queries (only scanned, never run; see anti_common.h):
   IsDebuggerPresent, CheckRemoteDebuggerPresent, PEB.BeingDebugged, PEB.NtGlobalFlag, process heap Flags / ForceFlags,
   NtQueryInformationProcess (ProcessDebugPort, ProcessDebugObjectHandle, ProcessDebugFlags), NtSetInformationThread
   (ThreadHideFromDebugger), NtQuerySystemInformation (SystemKernelDebuggerInformation), KUSER_SHARED_DATA.KdDebuggerEnabled,
   the two Nt functions also looked up by name with GetProcAddress, and two checks mixed into a key check (IsDebuggerPresent
   and the PEB flag, like a crackme). */
#include "anti_common.h"

#pragma comment(lib, "ntdll.lib")

__declspec(dllimport) LONG NTAPI NtQueryInformationProcess(HANDLE hProcess, ULONG nClass, PVOID pInfo, ULONG nSize, PULONG pnReturned);
__declspec(dllimport) LONG NTAPI NtSetInformationThread(HANDLE hThread, ULONG nClass, PVOID pInfo, ULONG nSize);
__declspec(dllimport) LONG NTAPI NtQuerySystemInformation(ULONG nClass, PVOID pInfo, ULONG nSize, PULONG pnReturned);

static BYTE *anti_peb(void)
{
#ifdef _WIN64
    return (BYTE *)__readgsqword(0x60);
#else
    return (BYTE *)__readfsdword(0x30);
#endif
}

static ANTI_NOINLINE int check_api(void)
{
    return IsDebuggerPresent();
}

static ANTI_NOINLINE int check_remote(void)
{
    BOOL bPresent = FALSE;
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &bPresent);
    return bPresent;
}

static ANTI_NOINLINE int check_being_debugged(void)
{
    return anti_peb()[2] != 0;
}

static ANTI_NOINLINE int check_global_flag(void)
{
#ifdef _WIN64
    return (*(DWORD *)(anti_peb() + 0xBC) & 0x70) != 0;
#else
    return (*(DWORD *)(anti_peb() + 0x68) & 0x70) != 0;
#endif
}

static ANTI_NOINLINE int check_heap_flags(void)
{
#ifdef _WIN64
    BYTE *pHeap = *(BYTE **)(anti_peb() + 0x30);
    return ((*(DWORD *)(pHeap + 0x70) & ~HEAP_GROWABLE) != 0) || (*(DWORD *)(pHeap + 0x74) != 0);
#else
    BYTE *pHeap = *(BYTE **)(anti_peb() + 0x18);
    return ((*(DWORD *)(pHeap + 0x40) & ~HEAP_GROWABLE) != 0) || (*(DWORD *)(pHeap + 0x44) != 0);
#endif
}

static ANTI_NOINLINE int check_debug_port(void)
{
    DWORD_PTR nPort = 0;
    NtQueryInformationProcess(GetCurrentProcess(), 7 /* ProcessDebugPort */, &nPort, sizeof(nPort), NULL);
    return nPort != 0;
}

static ANTI_NOINLINE int check_debug_object(void)
{
    HANDLE hObject = NULL;
    LONG nStatus = NtQueryInformationProcess(GetCurrentProcess(), 0x1E /* ProcessDebugObjectHandle */, &hObject, sizeof(hObject), NULL);
    return (nStatus == 0) && (hObject != NULL);
}

static ANTI_NOINLINE int check_debug_flags(void)
{
    DWORD nFlags = 1;
    NtQueryInformationProcess(GetCurrentProcess(), 0x1F /* ProcessDebugFlags */, &nFlags, sizeof(nFlags), NULL);
    return nFlags == 0;
}

static ANTI_NOINLINE void hide_thread(void)
{
    NtSetInformationThread(GetCurrentThread(), 0x11 /* ThreadHideFromDebugger */, NULL, 0);
}

// the same questions with the functions looked up by name, as many protections do (they never appear in the imports)
typedef LONG(NTAPI *NTQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG(NTAPI *NTSIT)(HANDLE, ULONG, PVOID, ULONG);
static NTQIP g_pQueryInformationProcess = NULL;
static NTSIT g_pSetInformationThread = NULL;

static ANTI_NOINLINE void resolve_functions(void)
{
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    g_pQueryInformationProcess = (NTQIP)GetProcAddress(hNtdll, "NtQueryInformationProcess");
    g_pSetInformationThread = (NTSIT)GetProcAddress(hNtdll, "NtSetInformationThread");
}

static ANTI_NOINLINE int check_debug_port_by_name(void)
{
    DWORD_PTR nPort = 0;
    g_pQueryInformationProcess(GetCurrentProcess(), 7 /* ProcessDebugPort */, &nPort, sizeof(nPort), NULL);
    return nPort != 0;
}

static ANTI_NOINLINE void hide_thread_by_name(void)
{
    g_pSetInformationThread(GetCurrentThread(), 0x11 /* ThreadHideFromDebugger */, NULL, 0);
}

static ANTI_NOINLINE int check_kernel_debugger(void)
{
    BYTE abInfo[2] = {0, 1};  // DebuggerEnabled, DebuggerNotPresent
    NtQuerySystemInformation(0x23 /* SystemKernelDebuggerInformation */, abInfo, sizeof(abInfo), NULL);
    return abInfo[0] && !abInfo[1];
}

static ANTI_NOINLINE int check_shared_user_data(void)
{
    return (*(volatile BYTE *)0x7FFE02D4 & 0x03) != 0;  // KUSER_SHARED_DATA.KdDebuggerEnabled
}

int main(int argc, char **argv)
{
    // checks that ordinary programs also make: the reaction decides
    ANTI_REACT("IsDebuggerPresent", check_api());
    ANTI_REACT("CheckRemoteDebuggerPresent", check_remote());
    ANTI_REACT("PEB.BeingDebugged", check_being_debugged());
    ANTI_REACT("heap flags", check_heap_flags());
    ANTI_REACT("ProcessDebugPort", check_debug_port());
    ANTI_REACT("kernel debugger", check_kernel_debugger());
    resolve_functions();
    ANTI_REACT("ProcessDebugPort (looked up by name)", check_debug_port_by_name());

#ifndef ANTI_BENIGN
    // methods with no ordinary use: confirmed whatever follows, so the benign build leaves them out
    hide_thread();
    hide_thread_by_name();
    ANTI_REACT("PEB.NtGlobalFlag", check_global_flag());
    ANTI_REACT("ProcessDebugObjectHandle", check_debug_object());
    ANTI_REACT("ProcessDebugFlags", check_debug_flags());
    ANTI_REACT("KdDebuggerEnabled", check_shared_user_data());
#endif

    // asked twice and mixed into the key check
    int bFound = IsDebuggerPresent() | (anti_peb()[2] != 0);
    printf("%u\n", anti_mix(bFound, (argc > 1) ? argv[1] : "guess"));
    return 0;
}
