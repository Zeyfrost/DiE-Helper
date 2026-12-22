/* Breakpoint checks and instructions only a debugger handles (only scanned, never run; see anti_common.h):
   hardware breakpoints (GetThreadContext with CONTEXT_DEBUG_REGISTERS, Dr0-Dr3), software breakpoints (0xCC in our own
   code), a guard page that a debugger's memory breakpoint swallows, the trap flag, int 2Dh and ICEBP (0xF1). */
#include "anti_common.h"

#include <string.h>

static volatile LONG g_nExceptions = 0;

// counts the exceptions the checks raise on purpose and steps over the instruction that raised them
static LONG CALLBACK anti_handler(EXCEPTION_POINTERS *pInfo)
{
    DWORD nCode = pInfo->ExceptionRecord->ExceptionCode;

    if ((nCode == EXCEPTION_BREAKPOINT) || (nCode == EXCEPTION_SINGLE_STEP) || (nCode == STATUS_GUARD_PAGE_VIOLATION)) {
        InterlockedIncrement(&g_nExceptions);
#ifdef _WIN64
        pInfo->ContextRecord->Rip += (nCode == EXCEPTION_BREAKPOINT) ? 1 : 0;
#else
        pInfo->ContextRecord->Eip += (nCode == EXCEPTION_BREAKPOINT) ? 1 : 0;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

static ANTI_NOINLINE int check_hardware_breakpoints(void)
{
    CONTEXT context;
    memset(&context, 0, sizeof(context));
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    GetThreadContext(GetCurrentThread(), &context);
    return (context.Dr0 != 0) || (context.Dr1 != 0) || (context.Dr2 != 0) || (context.Dr3 != 0);
}

static ANTI_NOINLINE int anti_body(int n)
{
    return n * 7 + 3;
}

static ANTI_NOINLINE int check_software_breakpoints(void)
{
    const unsigned char *p = (const unsigned char *)&anti_body;

    for (int i = 0; i < 32; i++) {
        if (p[i] == 0xCC) {
            return 1;  // an int3 the debugger put into our code
        }

        if (p[i] == 0xC3) {
            break;
        }
    }

    return 0;
}

static ANTI_NOINLINE int check_guard_page(void)
{
    BYTE *pPage = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    DWORD nOld = 0;
    LONG nBefore = g_nExceptions;

    pPage[0] = 0xC3;
    VirtualProtect(pPage, 0x1000, PAGE_EXECUTE_READ | PAGE_GUARD, &nOld);
    ((void (*)(void))pPage)();  // our handler sees the guard page; a debugger's memory breakpoint swallows it
    VirtualFree(pPage, 0, MEM_RELEASE);

    return g_nExceptions == nBefore;
}

static ANTI_NOINLINE int check_trap_flag(void)
{
    LONG nBefore = g_nExceptions;
#if ANTI_MSVC && defined(_WIN64)
    __writeeflags(__readeflags() | 0x100);
#elif ANTI_MSVC
    __asm {
        pushfd
        or dword ptr [esp], 0x100
        popfd
        nop
    }
#elif defined(_WIN64)
    __asm__ volatile("pushfq\n\torq $0x100, (%rsp)\n\tpopfq\n\tnop");
#else
    __asm__ volatile("pushfl\n\torl $0x100, (%esp)\n\tpopfl\n\tnop");
#endif
    return g_nExceptions == nBefore;  // a debugger took the single step
}

#if !(ANTI_MSVC && defined(_WIN64))
static ANTI_NOINLINE int check_int2d(void)
{
    LONG nBefore = g_nExceptions;
#if ANTI_MSVC
    __asm {
        xor eax, eax
        int 0x2d
        nop
    }
#else
    __asm__ volatile("xorl %%eax, %%eax\n\tint $0x2d\n\tnop" ::: "eax");
#endif
    return g_nExceptions == nBefore;
}

static ANTI_NOINLINE int check_icebp(void)
{
    LONG nBefore = g_nExceptions;
#if ANTI_MSVC
    __asm _emit 0xF1
#else
    __asm__ volatile(".byte 0xf1");
#endif
    return g_nExceptions == nBefore;
}
#endif

int main(void)
{
    AddVectoredExceptionHandler(1, anti_handler);

    // a program may check its own code for changes: the reaction decides
    ANTI_REACT("software breakpoints", check_software_breakpoints());

#ifndef ANTI_BENIGN
    // no ordinary use: confirmed whatever follows (a guard page holding a "ret" that is then called is only a breakpoint test)
    ANTI_REACT("guard page", check_guard_page());
    ANTI_REACT("hardware breakpoints", check_hardware_breakpoints());
    ANTI_REACT("trap flag", check_trap_flag());
#if !(ANTI_MSVC && defined(_WIN64))
    ANTI_REACT("int 2Dh", check_int2d());
    ANTI_REACT("ICEBP", check_icebp());
#endif
#endif
    printf("%d\n", anti_body(5));
    return 0;
}
