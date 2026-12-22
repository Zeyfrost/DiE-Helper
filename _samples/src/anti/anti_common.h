/* Shared parts of the anti-analysis test programs. They are only SCANNED by DiE-Helper, never run.
   Every check is built twice:
   - hostile (default): what protections do with the answer: quit silently, or mix it into data the program uses later;
   - benign (-DANTI_BENIGN): what debug helpers do: say so and break into the debugger.
   DiE-Helper must confirm the hostile builds and call the benign ones debug helpers. */
#ifndef ANTI_COMMON_H
#define ANTI_COMMON_H

#include <windows.h>
#include <intrin.h>
#include <stdio.h>

#if defined(_MSC_VER) && !defined(__clang__)
#define ANTI_NOINLINE __declspec(noinline)
#define ANTI_MSVC 1
#else
#define ANTI_NOINLINE __attribute__((noinline))
#define ANTI_MSVC 0
#endif

#ifdef ANTI_BENIGN
/* a debug helper: tells the developer and stops in the debugger, then carries on */
#define ANTI_REACT(sName, bFound)                                    \
    do {                                                             \
        if (bFound) {                                                \
            OutputDebugStringA(sName ": a debugger is attached\n"); \
            DebugBreak();                                            \
        }                                                            \
    } while (0)
#else
/* a protection: leaves without a word */
#define ANTI_REACT(sName, bFound) \
    do {                          \
        if (bFound) {             \
            ExitProcess(0x5A);    \
        }                         \
    } while (0)
#endif

/* the answer mixed into data used later (like a key check that quietly goes wrong under a debugger) */
static unsigned char g_abKey[16] = {0x31, 0x7C, 0x05, 0x9E, 0x44, 0x12, 0xA7, 0x3B, 0x66, 0xC1, 0x0D, 0x58, 0xE2, 0x9F, 0x27, 0x80};

static ANTI_NOINLINE unsigned anti_mix(int bFound, const char *pszInput)
{
    unsigned nSum = 0;
#ifdef ANTI_BENIGN
    if (bFound) {
        OutputDebugStringA("key check: a debugger is attached\n");
        DebugBreak();
    }
    for (int i = 0; i < 16 && pszInput[i]; i++) {
        nSum += (unsigned char)(pszInput[i] ^ g_abKey[i]);
    }
#else
    unsigned char nMask = (unsigned char)(-bFound & 0x5A);
    for (int i = 0; i < 16 && pszInput[i]; i++) {
        nSum += (unsigned char)(pszInput[i] ^ g_abKey[i] ^ nMask);
    }
#endif
    return nSum;
}

#endif
