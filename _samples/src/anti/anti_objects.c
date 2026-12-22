/* Debugger checks through objects, exceptions and other processes (only scanned, never run; see anti_common.h):
   OutputDebugString + GetLastError, closing an invalid handle under an exception handler, DBG_CONTROL_C, BlockInput twice,
   NtYieldExecution, the parent process (explorer.exe or not), NtQueryObject counting DebugObject objects, and patching
   DbgUiRemoteBreakin so that a debugger cannot attach. */
#include "anti_common.h"

#include <tlhelp32.h>
#include <string.h>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "user32.lib")

__declspec(dllimport) LONG NTAPI NtYieldExecution(void);
__declspec(dllimport) LONG NTAPI NtQueryObject(HANDLE hObject, ULONG nClass, PVOID pInfo, ULONG nSize, PULONG pnReturned);

static ANTI_NOINLINE int check_output_debug_string(void)
{
    SetLastError(0x666);
    OutputDebugStringA("anti");
    return GetLastError() != 0x666;
}

#if ANTI_MSVC
static ANTI_NOINLINE int check_invalid_handle(void)
{
    __try {
        CloseHandle((HANDLE)(ULONG_PTR)0xDEADBEEF);
    } __except (GetExceptionCode() == EXCEPTION_INVALID_HANDLE ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 1;  // only a debugger turns the bad handle into an exception
    }
    return 0;
}

static ANTI_NOINLINE int check_control_c(void)
{
    __try {
        RaiseException(0x40010005 /* DBG_CONTROL_C */, 0, 0, NULL);
    } __except (GetExceptionCode() == 0x40010005 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 0;  // our own handler saw it: no debugger took it
    }
    return 1;
}
#endif

static ANTI_NOINLINE int check_block_input(void)
{
    BOOL bFirst = BlockInput(TRUE);
    BOOL bSecond = BlockInput(TRUE);  // a second call fails normally; a hooked BlockInput says yes twice
    BlockInput(FALSE);
    return bFirst && bSecond;
}

static ANTI_NOINLINE int check_yield(void)
{
    int nYields = 0;

    for (int i = 0; i < 0x20; i++) {
        Sleep(0xF);
        if (NtYieldExecution() != 0x40000024 /* STATUS_NO_YIELD_PERFORMED */) {
            nYields++;
        }
    }

    return nYields < 3;  // a single-stepped program finds other threads to yield to rarely
}

static ANTI_NOINLINE int check_parent(void)
{
    DWORD nParent = 0;
    DWORD nSelf = GetCurrentProcessId();
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W entry = {sizeof(entry)};

    for (BOOL bMore = Process32FirstW(hSnapshot, &entry); bMore; bMore = Process32NextW(hSnapshot, &entry)) {
        if (entry.th32ProcessID == nSelf) {
            nParent = entry.th32ParentProcessID;
        }
    }

    int bExplorer = 0;

    for (BOOL bMore = Process32FirstW(hSnapshot, &entry); bMore; bMore = Process32NextW(hSnapshot, &entry)) {
        if ((entry.th32ProcessID == nParent) && (_wcsicmp(entry.szExeFile, L"explorer.exe") == 0)) {
            bExplorer = 1;
        }
    }

    CloseHandle(hSnapshot);
    return !bExplorer;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} ANTI_UNICODE_STRING;

typedef struct {
    ANTI_UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    BYTE abRest[0x58];
} OBJECT_TYPE_INFO;

static ANTI_NOINLINE int check_debug_objects(void)
{
    ULONG nSize = 0x10000;
    BYTE *pBuffer = (BYTE *)VirtualAlloc(NULL, nSize, MEM_COMMIT, PAGE_READWRITE);
    int bFound = 0;

    if (pBuffer && (NtQueryObject(NULL, 3 /* ObjectAllTypesInformation */, pBuffer, nSize, &nSize) == 0)) {
        ULONG nTypes = *(ULONG *)pBuffer;
        BYTE *p = pBuffer + sizeof(ULONG_PTR);

        for (ULONG i = 0; i < nTypes; i++) {
            OBJECT_TYPE_INFO *pInfo = (OBJECT_TYPE_INFO *)p;

            if ((pInfo->TypeName.Length == 22) && (memcmp(pInfo->TypeName.Buffer, L"DebugObject", 22) == 0)) {
                bFound = pInfo->TotalNumberOfObjects != 0;
            }

            p = (BYTE *)(((ULONG_PTR)pInfo->TypeName.Buffer + pInfo->TypeName.MaximumLength + sizeof(ULONG_PTR) - 1) & ~(sizeof(ULONG_PTR) - 1));
        }
    }

    VirtualFree(pBuffer, 0, MEM_RELEASE);
    return bFound;
}

static ANTI_NOINLINE void patch_remote_breakin(void)
{
    BYTE *pBreakin = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "DbgUiRemoteBreakin");
    DWORD nOld = 0;

    if (pBreakin && VirtualProtect(pBreakin, 1, PAGE_EXECUTE_READWRITE, &nOld)) {
        *pBreakin = 0xC3;  // ret: a debugger that attaches later never gets control
        VirtualProtect(pBreakin, 1, nOld, &nOld);
    }
}

int main(void)
{
    // ordinary programs ask who started them too (a console program that pauses when run from Explorer): the reaction decides
    ANTI_REACT("parent process", check_parent());

#ifndef ANTI_BENIGN
    // no ordinary use: confirmed whatever follows, so the benign build leaves them out. Setting an error just before
    // OutputDebugString, closing a made-up handle, raising DBG_CONTROL_C, BlockInput(TRUE) twice and NtYieldExecution's
    // status are only ever looked at to notice a debugger (the exception ones answer in a handler, out of a scanner's reach)
    ANTI_REACT("OutputDebugString", check_output_debug_string());
#if ANTI_MSVC
    ANTI_REACT("invalid handle", check_invalid_handle());
    ANTI_REACT("DBG_CONTROL_C", check_control_c());
#endif
    ANTI_REACT("BlockInput", check_block_input());
    ANTI_REACT("NtYieldExecution", check_yield());
    ANTI_REACT("DebugObject", check_debug_objects());
    patch_remote_breakin();
#endif
    return 0;
}
