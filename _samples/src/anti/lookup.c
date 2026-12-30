// Looks functions up at run time with hardly any import. Plain: every name stands in the file as text, nothing is hidden.
// LOOKUP_ENCODED: the names are XOR-ed. LOOKUP_MIXED: one plain, the others XOR-ed. Built without a C runtime.
// Only ever scanned, never run.
#include <windows.h>

typedef void *(WINAPI *ALLOC)(void *, SIZE_T, DWORD, DWORD);
typedef DWORD(WINAPI *TICKS)(void);
typedef long(WINAPI *CLASSOBJECT)(const void *, const void *, void **);

#define K 0x5A
#define X(c) ((c) ^ K)

#if defined(LOOKUP_ENCODED) || defined(LOOKUP_MIXED)
static const volatile unsigned char g_alloc[] = {X('V'), X('i'), X('r'), X('t'), X('u'), X('a'), X('l'), X('A'), X('l'), X('l'), X('o'), X('c'), K};
static const volatile unsigned char g_ticks[] = {X('G'), X('e'), X('t'), X('T'), X('i'), X('c'), X('k'), X('C'), X('o'), X('u'), X('n'), X('t'), K};

static FARPROC find(HMODULE module, const volatile unsigned char *name)
{
    char text[32];
    int i = 0;

    do {
        text[i] = (char)(name[i] ^ K);
    } while (text[i++]);

    return GetProcAddress(module, text);
}
#else
// two names that begin alike, beside each other: "lIni" is also the number some hash gives for another function (exported: stays in)
__declspec(dllexport) const char *const g_names[] = {"RtlInitString", "RtlInitUnicodeString"};
#endif

void __stdcall start(void)
{
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
#if defined(LOOKUP_ENCODED) || defined(LOOKUP_MIXED)
    ALLOC alloc = (ALLOC)find(kernel, g_alloc);
    TICKS ticks = (TICKS)find(kernel, g_ticks);
#else
    ALLOC alloc = (ALLOC)GetProcAddress(kernel, "VirtualAlloc");
    TICKS ticks = (TICKS)GetProcAddress(kernel, "GetTickCount");
#endif
#ifndef LOOKUP_ENCODED
    CLASSOBJECT object = (CLASSOBJECT)GetProcAddress(LoadLibraryExW(L"comsvcs.dll", NULL, 0), "DllGetClassObject");
#else
    CLASSOBJECT object = NULL;
#endif
    DWORD *data = alloc ? (DWORD *)alloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;

    if (data && ticks) {
        data[0] = ticks();
        data[1] = GetCurrentProcessId() ^ GetCurrentThreadId();
    }

    if (GetLastError() == 5) {
        Sleep(data ? data[0] & 7 : 1);
    }

    ExitProcess(object ? 1 : 0);
}
