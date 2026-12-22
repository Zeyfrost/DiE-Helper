// DiE Helper (fork addition): debugger checks and memory-protection changes in a program's machine code, found by reading
// the code (x86 / x64), never by running it. Used by the evidence (signs), by the TLS judgement and by the Ghidra / IDA scripts.
//
// A check is reported as anti-debug only when a second, independent fact confirms it (see confirm()): what the code does
// with the answer (quits silently, or mixes it into data it uses later) or a method that has no ordinary use. Ordinary
// programs ask too: Windows' DLLs read PEB.BeingDebugged to break into an attached debugger, runtimes call
// IsDebuggerPresent before reporting a crash, getters combine several questions into one answer. Which features make a well-formed check
// (an API together with its decisive constant, a PEB field at its offset, a timer read twice) follows the logic of
// Mandiant's capa rules (Apache-2.0).
#ifndef HELPERCODECHECKS_H
#define HELPERCODECHECKS_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include "helperelf.h"
#include "xbinary.h"

class XPE;

class HelperCodeChecks {
public:
    enum KIND {
        KIND_DEBUGGER_API = 0,  // a call to IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess...
        KIND_PEB_FLAG,          // reads PEB.BeingDebugged or PEB.NtGlobalFlag itself
        KIND_TIMING,            // the same timer read twice close together (QueryPerformanceCounter, GetTickCount, rdtsc)
        KIND_PROTECT,           // a call to VirtualProtect / VirtualProtectEx / NtProtectVirtualMemory
        KIND_DEBUGGER_TRICK,    // a debugger check by other means: breakpoints, exceptions, objects, the trap flag...
        KIND_VM,                // a virtual machine or sandbox check: cpuid, sidt, the VMware port, VM names
        KIND_TOOL               // a search for analysis tools by process or window name
    };

    // the ways of asking whether a debugger is there; two of them combined at one place is deliberate
    enum WAY {
        WAY_NONE = 0,
        WAY_API,   // IsDebuggerPresent, CheckRemoteDebuggerPresent
        WAY_PEB,   // PEB.BeingDebugged read directly
        WAY_PORT   // NtQueryInformationProcess(ProcessDebugPort)
    };

    // what the code does with the answer of a check
    enum REACTION {
        REACTION_NONE = 0,  // nothing that tells: returned to code that does not decide on it, or not followed
        REACTION_HELPER,    // breaks into the debugger or reports it (DebugBreak, int3, OutputDebugString...): a debug helper
        REACTION_HOSTILE    // quits without a word, or mixes the answer into data the program uses later
    };

    // what a place (checks next to each other) shows
    enum LEVEL {
        LEVEL_NONE = 0,    // nothing worth naming (one IsDebuggerPresent, a time measurement alone)
        LEVEL_UNCONFIRMED, // a debugger question nothing confirms
        LEVEL_HELPER,      // a debug helper: asks, then breaks into the debugger or reports it
        LEVEL_CONFIRMED    // anti-debug: confirmed by the reaction or by the method
    };

    struct SITE {
        KIND kind;
        XADDR nAddress;       // the call (or the PEB read, the first timer read)
        qint64 nOffset;       // its file offset
        QString sWhat;        // "IsDebuggerPresent", "PEB.BeingDebugged", "QueryPerformanceCounter twice", "VirtualProtect"
        WAY way;              // KIND_DEBUGGER_API / KIND_PEB_FLAG
        bool bDistinctive;    // a method with no ordinary use: NtGlobalFlag heap bits, ProcessDebugObjectHandle / DebugFlags, ThreadHideFromDebugger
        REACTION reaction;    // what the code does with the answer
        XADDR nReaction;      // where it does it (the exit call, the mixing instruction, the DebugBreak call), 0 if not known
        QString sReaction;    // "quits (ExitProcess)", "mixes the answer into data", "breaks into the debugger (DebugBreak)"
        qint64 nProtect;      // KIND_PROTECT: the new protection when the code sets it as a constant, -1 otherwise
        bool bRuntime;        // KIND_PROTECT: in MinGW's pseudo-relocation code (the compiler's runtime), not in the program's own code
        XADDR nGroup;         // .NET: the method it is in (0 in machine code)
    };

    struct CONFIRMATION {
        LEVEL level;
        QStringList listConfirmed;  // each confirmed check with its reason: "IsDebuggerPresent -> quits (ExitProcess) at 0x401100"
        QString sHelper;            // LEVEL_HELPER: what the helper does: "IsDebuggerPresent -> breaks into the debugger (DebugBreak)"
    };

    // one executable section: where it is and its bytes
    struct CODE {
        XADDR nAddress;
        qint64 nOffset;
        QByteArray baData;
    };

    // strings that checks use: names of functions looked up with GetProcAddress, of debugger objects, of virtual machines,
    // sandboxes and analysis tools
    enum TEXT {
        TEXT_FUNCTION = 0,  // a function name ("NtQueryInformationProcess"): GetProcAddress makes its result a call target
        TEXT_DEBUG,         // "DebugObject", "DbgUiRemoteBreakin", "DbgBreakPoint"
        TEXT_PARENT,        // "explorer.exe": a program that checks who started it
        TEXT_VM,            // virtual machines and sandboxes: "VirtualBox", "VMware", "SbieDll", "wine_get_unix_file_name"...
        TEXT_TOOL,          // analysis tools: "x64dbg", "OLLYDBG", "procmon"...
        TEXT_LINUX          // Linux: "TracerPid" (in /proc/self/status), "LD_PRELOAD", "gdb", "strace"...
    };

    struct STRING {
        QString sText;  // the name as found in the file
        TEXT text;
        bool bTable;    // an entry of a table of pointers to strings (one name of a list the code goes through)
    };

    struct INPUT {
        bool bIs64;
        XADDR nImageBase;
        QList<CODE> listCode;
        QHash<XADDR, QString> mapImports;  // import slot (virtual address) -> function name (the ones this module knows)
        bool bOpensProcesses;              // imports OpenProcess
        QSet<XADDR> setOwnProcess;         // import slots of GetCurrentProcess / GetCurrentProcessId
        QList<XADDR> listRuntimeTexts;     // addresses of MinGW's pseudo-relocation messages
        QHash<XADDR, STRING> mapStrings;   // a known string (or a table entry pointing to one) -> what it names
        // Linux programs only
        bool bLinux;
        bool bDynamic;                       // uses shared libraries: what it imports is what it uses
        QHash<XADDR, QString> mapFunctions;  // functions and library stubs with their names
        QSet<XADDR> setStubs;                // ... the ones that only jump to a library
        XADDR nMain;                         // main(): returning from it ends the program; 0: not known
        XADDR nGot;                          // 32-bit position independent code addresses its data from here
    };

    // the executable sections and imports of a PE, read once (at most nMaxCode bytes of code)
    static INPUT read(XPE *pPE, qint64 nMaxCode);
    // the same for a Linux program (x86 / x86-64); baFile: the whole file
    static INPUT read(const HelperElf::RESULT &elf, const QByteArray &baFile, qint64 nMaxCode);
    // the known names in a text (virtual machines, tools...), each once
    static QList<STRING> namesIn(const QString &sText);
    // every check with what the code does with its answer
    static QList<SITE> find(const INPUT &input);
    // the instructions reachable from nAddress: its own branches, then the functions it calls directly (nDepth levels)
    static QSet<XADDR> reach(const INPUT &input, XADDR nAddress, qint32 nDepth);
    // the decision for one place (VirtualProtect calls are ignored)
    static CONFIRMATION confirm(const QList<SITE> &listSites);
    // the sites grouped into places: sites at most nGap bytes apart belong together (sites sorted by address)
    static QList<QList<SITE>> places(const QList<SITE> &listSites, qint64 nGap);

    // code made hard to read on purpose
    struct OBFUSCATION {
        qint32 nStates;      // flattened control flow: blocks chosen by random numbers, each block sets the next number
        XADDR nFlattened;    // the first place
        qint32 nDecodedJumps;  // a virtual machine: jumps whose target is read from memory and decoded with a changing key
        XADDR nMachine;      // the first of them
    };

    static OBFUSCATION obfuscation(const INPUT &input);

    static QString protectToString(qint64 nProtect);
};

#endif  // HELPERCODECHECKS_H
