/* Functions looked up by number (only scanned, never run). Hostile: walks kernel32's export names, hashes each and compares
   with a number, so no function name is in the file. Benign (-DANTI_BENIGN): walks the same table but
   compares names, as ordinary loaders and tools do. */
#include "anti_common.h"

#include <string.h>

#ifdef ANTI_BENIGN
static ANTI_NOINLINE void *find_function(BYTE *pModule, const char *pszName)
#else
static ANTI_NOINLINE void *find_function(BYTE *pModule, DWORD nWanted)
#endif
{
    IMAGE_NT_HEADERS *pNt = (IMAGE_NT_HEADERS *)(pModule + ((IMAGE_DOS_HEADER *)pModule)->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *pExports = (IMAGE_EXPORT_DIRECTORY *)(pModule + pNt->OptionalHeader.DataDirectory[0].VirtualAddress);
    DWORD *pNames = (DWORD *)(pModule + pExports->AddressOfNames);
    WORD *pOrdinals = (WORD *)(pModule + pExports->AddressOfNameOrdinals);
    DWORD *pFunctions = (DWORD *)(pModule + pExports->AddressOfFunctions);

    for (DWORD i = 0; i < pExports->NumberOfNames; i++) {
        const char *p = (const char *)(pModule + pNames[i]);
#ifdef ANTI_BENIGN
        if (strcmp(p, pszName) == 0) {
            return pModule + pFunctions[pOrdinals[i]];
        }
#else
        DWORD nHash = 0;

        for (; *p; p++) {
            nHash = ((nHash << 7) | (nHash >> 25)) + (BYTE)*p;
        }

        if (nHash == nWanted) {
            return pModule + pFunctions[pOrdinals[i]];
        }
#endif
    }

    return NULL;
}

int main(void)
{
    BYTE *pKernel = (BYTE *)GetModuleHandleA("kernel32.dll");
    void *volatile p;
#ifdef ANTI_BENIGN
    p = find_function(pKernel, "VirtualAlloc");
    p = find_function(pKernel, "CreateFileW");
    p = find_function(pKernel, "ReadFile");
    p = find_function(pKernel, "Sleep");
#else
    p = find_function(pKernel, 0x929199C0);  // VirtualAlloc
    p = find_function(pKernel, 0xD2FF16FC);  // CreateFileW
    p = find_function(pKernel, 0x49800D73);  // ReadFile
    p = find_function(pKernel, 0x9CA4F7AC);  // WriteProcessMemory
#endif
    printf("%p\n", p);
    return 0;
}
