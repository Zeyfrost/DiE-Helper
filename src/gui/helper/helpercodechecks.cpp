// DiE Helper (fork addition): debugger checks and memory-protection changes in a program's machine code (see helpercodechecks.h).
#include "helpercodechecks.h"

#include <algorithm>
#include <cstring>
#include <functional>

#include "xdisasmcore.h"
#include "xpe.h"

static const qint32 N_PAD = 16;                // Capstone reads ahead: every code buffer carries this many zero bytes more
static const qint32 N_MAX_INSTRUCTION = 15;
static const qint32 N_REGISTER_CALLS = 0x400;  // "mov reg, [import]": the calls through reg within this many bytes
static const qint32 N_TIMING_PAIR = 0x200;     // two reads of the same timer at most this far apart: a time measurement
static const qint32 N_RDTSC_PAIR = 0x100;
static const qint32 N_ARGUMENT_WINDOW = 96;    // bytes before a call searched for its constant arguments
static const qint32 N_PEB_WINDOW = 16;         // instructions after a PEB read searched for the flag it reads
static const qint32 N_RUNTIME_NEAR = 0x400;    // a call this close to a reference to MinGW's messages is in its runtime
static const qint32 N_REACH_MAX = 4000;        // instructions followed from one TLS callback
static const qint64 N_MESSAGES_SECTION_MAX = 16 * 1024 * 1024;  // data sections searched for MinGW's runtime messages
static const quint32 N_SCN_CNT_CODE = 0x00000020;               // IMAGE_SCN_CNT_CODE

static const qint32 N_FOLLOW = 400;            // instructions an answer is followed for on one path
static const qint32 N_FOLLOW_TOTAL = 1500;     // ... and on all paths together
static const qint32 N_SIDE = 30;               // instructions of each side of the branch that decides on the answer
static const qint32 N_LOOP_LOOKAHEAD = 64;     // instructions searched for the jump back that closes a loop
static const qint64 N_WRAPPER_MAX = 0x200;     // a function this small that returns the answer is a getter: its callers decide
static const qint32 N_CALLERS_MAX = 32;
static const qint32 N_OUTPUT_READS = 8;        // instructions after a call in which its output variable is read back
static const qint64 N_DISPATCH_SWEEP = 0x600;  // bytes of switch cases searched after a "jmp reg"
static const qint32 N_NAME_STEPS = 40;         // instructions from a name to the call (or compare) that uses it
static const qint32 N_TABLE_BACK = 32;         // entries of a pointer table before a known name that still belong to it
static const qint32 N_TABLE_MAX = 64;          // entries of a pointer table read from where the code points
static const qint32 N_SIDE_CONSTANT = 8;       // instructions after a decision in which a constant set is the answer
static const qint32 N_LOOKUP_STEPS = 16;       // instructions from a function's name to GetProcAddress and its result's store
static const QString ICEBP_NAME = "ICEBP (int1)";  // the two weak ones: see confirm()
static const QString YIELD_NAME = "NtYieldExecution";
static const qint64 N_REACHED_MAX = 0x1000;     // bytes from a function's start to an instruction it is followed to
static const qint64 N_RUNS_INTO = 0x200;        // bytes from a branch to its target checked for falling into it
static const qint32 N_COMPARE_BODY = 40;       // instructions of a function searched for the compare of two texts
static const qint32 N_SEED_BACK = 0x100;        // bytes before a check read for constants its function already set
static const qint32 N_UNROLLED = 4;            // compares with 0xCC close together: an unrolled scan loop
static const qint64 N_TIMER_BODY = 0x30;        // Linux: a function around rdtsc is at most this long
static const qint64 N_TRACE_EXEC = 0x600;       // Linux: bytes from ptrace(PTRACE_TRACEME) to the exec of a debugger's child
static const qint64 N_TRACER_RANGE = 0x200;     // Linux: bytes from "TracerPid" to the call that reads its number
static const qint64 N_STUB_MAX = 0x100;         // Linux: a function around a system call, this small, only passes it on
// flattened code and virtual machines, measured on 1800 ordinary programs
static const qint32 N_FLAT_STATES = 6;
static const qint32 N_FLAT_BLOCK = 60;          // instructions of a block read for the next state
static const qint64 N_FLAT_GAP = 0x1000;        // compares further apart belong to different code
static const qint32 N_MACHINE_BACK = 72;        // bytes before a jump read for where its target comes from
static const qint32 N_MACHINE_MIN = 5;          // fewer happen by accident in data
static const qint32 N_MACHINE_MAX = 64;
static const qint64 N_NEARBY = 0x100;          // bytes around a call searched for what belongs to it (ContextFlags, the ret byte...)

// what the import is used for; for the Nt functions only the call with a debugger class says something.
// ROLE_NO_ARGUMENTS: called while the arguments of another call are being pushed (x86), it takes none of them.
// ROLE_TERMINATE / ROLE_DIAGNOSTIC: what the code does after deciding on an answer
enum ROLE {
    ROLE_NONE = 0,
    ROLE_DEBUGGER,
    ROLE_DEBUGGER_CLASS,
    ROLE_HIDE_THREAD,
    ROLE_TIMER,
    ROLE_PROTECT,
    ROLE_NO_ARGUMENTS,
    ROLE_TERMINATE,
    ROLE_DIAGNOSTIC,
    ROLE_RESOLVE,        // GetProcAddress: a function looked up by name
    ROLE_LAST_ERROR,     // GetLastError (after OutputDebugString: an old debugger check)
    ROLE_CLOSE,          // CloseHandle / NtClose (with a made-up handle: raises an exception only under a debugger)
    ROLE_BLOCK_INPUT,    // BlockInput (twice TRUE: a hooked BlockInput says yes both times)
    ROLE_YIELD,          // NtYieldExecution
    ROLE_KERNEL_QUERY,   // NtQuerySystemInformation (SystemKernelDebuggerInformation)
    ROLE_OBJECT_QUERY,   // NtQueryObject (ObjectAllTypesInformation: counts DebugObject objects)
    ROLE_CONTEXT,        // GetThreadContext (CONTEXT_DEBUG_REGISTERS: the hardware breakpoints)
    ROLE_ALLOC,          // VirtualAlloc (PAGE_GUARD)
    ROLE_WRITE,          // WriteProcessMemory (patching DbgUiRemoteBreakin)
    ROLE_SNAPSHOT,       // CreateToolhelp32Snapshot (the parent process, analysis tools)
    ROLE_FOUND_NONZERO,  // looks a name up, non-zero when found: GetModuleHandle, FindWindow, LoadLibrary
    ROLE_FOUND_ZERO,     // 0 when found: RegOpenKeyEx, strcmp and the like
    ROLE_FOUND_ATTRIBUTES, // GetFileAttributes: -1 when not found
    // Linux
    ROLE_PTRACE,
    ROLE_EXEC,           // starts another program: a debugger's child asks to be traced just before
    ROLE_FORK,
    ROLE_PARENT_ID,      // getppid
    ROLE_NUMBER,         // atoi, strtol: the number after "TracerPid:"
    ROLE_SCAN,           // sscanf: the same, in a variable
    ROLE_PRCTL,
    ROLE_SIGNAL,
    ROLE_MPROTECT,
    ROLE_SYSCALL         // syscall(number, ...): any of them
};

struct FUNCTIONINFO {
    ROLE role;
    qint32 nArgument;  // ROLE_DEBUGGER_CLASS / ROLE_HIDE_THREAD: the class; ROLE_PROTECT: the new protection (0-based)
    bool bLinux = false;  // only looked for in Linux programs
};

static const QHash<QString, FUNCTIONINFO> &_functions()
{
    static const QHash<QString, FUNCTIONINFO> mapResult = {
        {"IsDebuggerPresent", {ROLE_DEBUGGER, -1}},
        {"CheckRemoteDebuggerPresent", {ROLE_DEBUGGER, -1}},
        {"NtQueryInformationProcess", {ROLE_DEBUGGER_CLASS, 1}},
        {"ZwQueryInformationProcess", {ROLE_DEBUGGER_CLASS, 1}},
        {"NtSetInformationThread", {ROLE_HIDE_THREAD, 1}},
        {"ZwSetInformationThread", {ROLE_HIDE_THREAD, 1}},
        {"QueryPerformanceCounter", {ROLE_TIMER, -1}},
        {"GetTickCount", {ROLE_TIMER, -1}},
        {"GetTickCount64", {ROLE_TIMER, -1}},
        {"timeGetTime", {ROLE_TIMER, -1}},
        {"VirtualProtect", {ROLE_PROTECT, 2}},
        {"VirtualProtectEx", {ROLE_PROTECT, 3}},
        {"NtProtectVirtualMemory", {ROLE_PROTECT, 3}},
        {"ZwProtectVirtualMemory", {ROLE_PROTECT, 3}},
        {"GetCurrentProcess", {ROLE_NO_ARGUMENTS, -1}},
        {"GetCurrentThread", {ROLE_NO_ARGUMENTS, -1}},
        {"ExitProcess", {ROLE_TERMINATE, -1}},
        {"TerminateProcess", {ROLE_TERMINATE, -1}},
        {"NtTerminateProcess", {ROLE_TERMINATE, -1}},
        {"ZwTerminateProcess", {ROLE_TERMINATE, -1}},
        {"RtlExitUserProcess", {ROLE_TERMINATE, -1}},
        {"FatalExit", {ROLE_TERMINATE, -1}},
        {"exit", {ROLE_TERMINATE, -1}},
        {"_exit", {ROLE_TERMINATE, -1}},
        {"_Exit", {ROLE_TERMINATE, -1}},
        {"quick_exit", {ROLE_TERMINATE, -1}},
        {"abort", {ROLE_TERMINATE, -1}},
        {"DebugBreak", {ROLE_DIAGNOSTIC, -1}},
        {"DbgBreakPoint", {ROLE_DIAGNOSTIC, -1}},
        {"OutputDebugStringA", {ROLE_DIAGNOSTIC, -1}},
        {"OutputDebugStringW", {ROLE_DIAGNOSTIC, -1}},
        {"DbgPrint", {ROLE_DIAGNOSTIC, -1}},
        {"DbgPrintEx", {ROLE_DIAGNOSTIC, -1}},
        {"RaiseException", {ROLE_DIAGNOSTIC, 0}},
        {"RaiseFailFastException", {ROLE_DIAGNOSTIC, -1}},
        {"GetProcAddress", {ROLE_RESOLVE, 1}},
        {"GetLastError", {ROLE_LAST_ERROR, -1}},
        {"SetLastError", {ROLE_LAST_ERROR, 0}},
        {"CloseHandle", {ROLE_CLOSE, 0}},
        {"NtClose", {ROLE_CLOSE, 0}},
        {"BlockInput", {ROLE_BLOCK_INPUT, 0}},
        {"NtYieldExecution", {ROLE_YIELD, -1}},
        {"ZwYieldExecution", {ROLE_YIELD, -1}},
        {"NtQuerySystemInformation", {ROLE_KERNEL_QUERY, 0}},
        {"ZwQuerySystemInformation", {ROLE_KERNEL_QUERY, 0}},
        {"NtQueryObject", {ROLE_OBJECT_QUERY, 1}},
        {"ZwQueryObject", {ROLE_OBJECT_QUERY, 1}},
        {"GetThreadContext", {ROLE_CONTEXT, -1}},
        {"NtGetContextThread", {ROLE_CONTEXT, -1}},
        {"VirtualAlloc", {ROLE_ALLOC, 3}},
        {"WriteProcessMemory", {ROLE_WRITE, -1}},
        {"CreateToolhelp32Snapshot", {ROLE_SNAPSHOT, -1}},
        {"GetModuleHandleA", {ROLE_FOUND_NONZERO, -1}},
        {"GetModuleHandleW", {ROLE_FOUND_NONZERO, -1}},
        {"LoadLibraryA", {ROLE_FOUND_NONZERO, -1}},
        {"LoadLibraryW", {ROLE_FOUND_NONZERO, -1}},
        {"FindWindowA", {ROLE_FOUND_NONZERO, -1}},
        {"FindWindowW", {ROLE_FOUND_NONZERO, -1}},
        {"FindWindowExA", {ROLE_FOUND_NONZERO, -1}},
        {"FindWindowExW", {ROLE_FOUND_NONZERO, -1}},
        {"RegOpenKeyExA", {ROLE_FOUND_ZERO, -1}},
        {"RegOpenKeyExW", {ROLE_FOUND_ZERO, -1}},
        {"RegOpenKeyA", {ROLE_FOUND_ZERO, -1}},
        {"RegOpenKeyW", {ROLE_FOUND_ZERO, -1}},
        {"strcmp", {ROLE_FOUND_ZERO, -1}},
        {"_stricmp", {ROLE_FOUND_ZERO, -1}},
        {"strncmp", {ROLE_FOUND_ZERO, -1}},
        {"wcscmp", {ROLE_FOUND_ZERO, -1}},
        {"_wcsicmp", {ROLE_FOUND_ZERO, -1}},
        {"wcsncmp", {ROLE_FOUND_ZERO, -1}},
        {"memcmp", {ROLE_FOUND_ZERO, -1}},
        {"lstrcmpA", {ROLE_FOUND_ZERO, -1}},
        {"lstrcmpW", {ROLE_FOUND_ZERO, -1}},
        {"lstrcmpiA", {ROLE_FOUND_ZERO, -1}},
        {"lstrcmpiW", {ROLE_FOUND_ZERO, -1}},
        {"GetFileAttributesA", {ROLE_FOUND_ATTRIBUTES, -1}},
        {"GetFileAttributesW", {ROLE_FOUND_ATTRIBUTES, -1}},
        {"ptrace", {ROLE_PTRACE, 0, true}},
        {"execve", {ROLE_EXEC, -1, true}},
        {"execv", {ROLE_EXEC, -1, true}},
        {"execvp", {ROLE_EXEC, -1, true}},
        {"execvpe", {ROLE_EXEC, -1, true}},
        {"execl", {ROLE_EXEC, -1, true}},
        {"execlp", {ROLE_EXEC, -1, true}},
        {"execle", {ROLE_EXEC, -1, true}},
        {"fexecve", {ROLE_EXEC, -1, true}},
        {"posix_spawn", {ROLE_EXEC, -1, true}},
        {"posix_spawnp", {ROLE_EXEC, -1, true}},
        {"fork", {ROLE_FORK, -1, true}},
        {"vfork", {ROLE_FORK, -1, true}},
        {"clone", {ROLE_FORK, -1, true}},
        {"getppid", {ROLE_PARENT_ID, -1, true}},
        {"atoi", {ROLE_NUMBER, 0, true}},
        {"atol", {ROLE_NUMBER, 0, true}},
        {"atoll", {ROLE_NUMBER, 0, true}},
        {"strtol", {ROLE_NUMBER, 0, true}},
        {"strtoul", {ROLE_NUMBER, 0, true}},
        {"strtoll", {ROLE_NUMBER, 0, true}},
        {"strtoull", {ROLE_NUMBER, 0, true}},
        {"__isoc23_strtol", {ROLE_NUMBER, 0, true}},
        {"__isoc23_strtoul", {ROLE_NUMBER, 0, true}},
        {"__isoc23_strtoll", {ROLE_NUMBER, 0, true}},
        {"__isoc23_strtoull", {ROLE_NUMBER, 0, true}},
        {"sscanf", {ROLE_SCAN, 0, true}},
        {"__isoc99_sscanf", {ROLE_SCAN, 0, true}},
        {"__isoc23_sscanf", {ROLE_SCAN, 0, true}},
        {"prctl", {ROLE_PRCTL, 0, true}},
        {"signal", {ROLE_SIGNAL, 0, true}},
        {"sigaction", {ROLE_SIGNAL, 0, true}},
        {"bsd_signal", {ROLE_SIGNAL, 0, true}},
        {"__sysv_signal", {ROLE_SIGNAL, 0, true}},
        {"sigset", {ROLE_SIGNAL, 0, true}},
        {"mprotect", {ROLE_MPROTECT, 2, true}},
        {"mmap", {ROLE_MPROTECT, 2, true}},
        {"mmap64", {ROLE_MPROTECT, 2, true}},
        {"syscall", {ROLE_SYSCALL, 0, true}},
        {"clock_gettime", {ROLE_TIMER, -1, true}},
        {"gettimeofday", {ROLE_TIMER, -1, true}},
        {"exit_group", {ROLE_TERMINATE, -1, true}},
        {"dlsym", {ROLE_RESOLVE, 1, true}},
        {"getenv", {ROLE_FOUND_NONZERO, -1, true}},
        {"secure_getenv", {ROLE_FOUND_NONZERO, -1, true}},
        {"strstr", {ROLE_FOUND_NONZERO, -1, true}},
        {"strcasestr", {ROLE_FOUND_NONZERO, -1, true}},
        {"memmem", {ROLE_FOUND_NONZERO, -1, true}},
        {"strcasecmp", {ROLE_FOUND_ZERO, -1, true}},
        {"strncasecmp", {ROLE_FOUND_ZERO, -1, true}},
        {"access", {ROLE_FOUND_ZERO, -1, true}},
        {"puts", {ROLE_DIAGNOSTIC, -1, true}},
        {"printf", {ROLE_DIAGNOSTIC, -1, true}},
        {"fprintf", {ROLE_DIAGNOSTIC, -1, true}},
        {"dprintf", {ROLE_DIAGNOSTIC, -1, true}},
        {"perror", {ROLE_DIAGNOSTIC, -1, true}},
        {"fputs", {ROLE_DIAGNOSTIC, -1, true}},
        {"fwrite", {ROLE_DIAGNOSTIC, -1, true}},
        {"putchar", {ROLE_DIAGNOSTIC, -1, true}},
        {"write", {ROLE_DIAGNOSTIC, -1, true}},
        {"__printf_chk", {ROLE_DIAGNOSTIC, -1, true}},
        {"__fprintf_chk", {ROLE_DIAGNOSTIC, -1, true}},
        {"__dprintf_chk", {ROLE_DIAGNOSTIC, -1, true}},
        {"syslog", {ROLE_DIAGNOSTIC, -1, true}},
        {"kill", {ROLE_TERMINATE, -1, true}},
        {"raise", {ROLE_TERMINATE, -1, true}},
    };

    return mapResult;
}

// register family: rax/eax/ax/al/ah -> 0 ... r15 -> 15; -1 for anything else
static qint32 _family(const QString &sName)
{
    static const QHash<QString, qint32> mapFamilies = [] {
        QHash<QString, qint32> mapResult;
        const char *apszBase[] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};

        for (qint32 i = 0; i < 8; i++) {
            const QString sBase = apszBase[i];
            mapResult.insert("r" + sBase, i);
            mapResult.insert("e" + sBase, i);
            mapResult.insert(sBase, i);
        }

        mapResult.insert("al", 0);
        mapResult.insert("ah", 0);
        mapResult.insert("cl", 1);
        mapResult.insert("ch", 1);
        mapResult.insert("dl", 2);
        mapResult.insert("dh", 2);
        mapResult.insert("bl", 3);
        mapResult.insert("bh", 3);
        mapResult.insert("spl", 4);
        mapResult.insert("bpl", 5);
        mapResult.insert("sil", 6);
        mapResult.insert("dil", 7);

        for (qint32 i = 8; i < 16; i++) {
            const QString sBase = QString("r%1").arg(i);
            mapResult.insert(sBase, i);
            mapResult.insert(sBase + "d", i);
            mapResult.insert(sBase + "w", i);
            mapResult.insert(sBase + "b", i);
        }

        return mapResult;
    }();

    return mapFamilies.value(sName.trimmed(), -1);
}

static QString _firstOperand(const XDisasmAbstract::DISASM_RESULT &insn)
{
    const qint32 nComma = insn.sOperands.indexOf(QChar(','));

    return ((nComma >= 0) ? insn.sOperands.left(nComma) : insn.sOperands).trimmed();
}

static QString _secondOperand(const XDisasmAbstract::DISASM_RESULT &insn)
{
    const qint32 nComma = insn.sOperands.indexOf(QChar(','));

    return (nComma >= 0) ? insn.sOperands.mid(nComma + 1).trimmed() : QString();
}

// the base register of the first memory operand ("byte ptr [rdx + 2]" -> rdx), -1 if none or if it has an index
static qint32 _memoryBase(const XDisasmAbstract::DISASM_RESULT &insn)
{
    const qint32 nOpen = insn.sOperands.indexOf(QChar('['));
    const qint32 nClose = insn.sOperands.indexOf(QChar(']'), nOpen + 1);

    if ((nOpen < 0) || (nClose < 0)) {
        return -1;
    }

    const QString sInner = insn.sOperands.mid(nOpen + 1, nClose - nOpen - 1);

    if (sInner.contains(QChar('*'))) {
        return -1;
    }

    return _family(sInner.section(QChar(' '), 0, 0));
}

// the instruction writes the register family nFamily (the first operand, for the instructions that write it)
static bool _writes(const XDisasmAbstract::DISASM_RESULT &insn, qint32 nFamily)
{
    const quint32 nOpcode = insn.nOpcode;

    if ((nOpcode == X86_INS_CMP) || (nOpcode == X86_INS_TEST) || (nOpcode == X86_INS_PUSH) || insn.bIsCall || insn.bIsJmp || insn.bIsCondJmp) {
        return false;
    }

    return _family(_firstOperand(insn)) == nFamily;
}

static qint64 _readSigned(const char *pData, qint32 nSize)
{
    qint64 nResult = 0;

    for (qint32 i = nSize - 1; i >= 0; i--) {
        nResult = (nResult << 8) | (quint8)pData[i];
    }

    if ((nSize > 0) && (nSize < 8) && (nResult & ((qint64)1 << (nSize * 8 - 1)))) {
        nResult -= ((qint64)1 << (nSize * 8));  // sign-extend
    }

    return nResult;
}

static quint32 _readU32(const char *pData)
{
    return (quint32)(quint8)pData[0] | ((quint32)(quint8)pData[1] << 8) | ((quint32)(quint8)pData[2] << 16) | ((quint32)(quint8)pData[3] << 24);
}

namespace {

// decodes the code buffers of an INPUT; every buffer has N_PAD extra zero bytes behind its real size
class DECODER {
public:
    explicit DECODER(const HelperCodeChecks::INPUT &input) : m_input(input)
    {
        m_disasm.setMode(input.bIs64 ? XBinary::DM_X86_64 : XBinary::DM_X86_32);
        m_options.bIsUppercase = false;
        m_options.bNoStrings = true;
    }

    // the instruction at position nPos of buffer nBuffer (bIsValid false past the end)
    XDisasmAbstract::DISASM_RESULT at(qint32 nBuffer, qint64 nPos)
    {
        const HelperCodeChecks::CODE &code = m_input.listCode.at(nBuffer);
        const qint64 nRealSize = code.baData.size() - N_PAD;
        XDisasmAbstract::DISASM_RESULT result = {};

        if ((nPos >= 0) && (nPos < nRealSize)) {
            result = m_disasm.disAsm((char *)code.baData.constData() + nPos, (qint32)qMin<qint64>(N_MAX_INSTRUCTION, nRealSize - nPos), code.nAddress + nPos, m_options);
        }

        if (result.nSize <= 0) {
            result.bIsValid = false;
        }

        return result;
    }

    // the buffer holding the virtual address, -1 if none
    qint32 bufferOf(XADDR nAddress, qint64 *pnPos) const
    {
        for (qint32 i = 0; i < m_input.listCode.count(); i++) {
            const HelperCodeChecks::CODE &code = m_input.listCode.at(i);

            if ((nAddress >= code.nAddress) && (nAddress < code.nAddress + (XADDR)(code.baData.size() - N_PAD))) {
                *pnPos = (qint64)(nAddress - code.nAddress);
                return i;
            }
        }

        return -1;
    }

    // the instructions that end exactly at nPos, decoded from the earliest start point within nBack bytes that lands there
    // (x86 code falls into step after a few instructions, so the result is the real instruction stream before nPos)
    QList<XDisasmAbstract::DISASM_RESULT> before(qint32 nBuffer, qint64 nPos, qint32 nBack)
    {
        for (qint64 nStart = qMax<qint64>(0, nPos - nBack); nStart < nPos; nStart++) {
            QList<XDisasmAbstract::DISASM_RESULT> listResult;
            qint64 nCurrent = nStart;

            while (nCurrent < nPos) {
                XDisasmAbstract::DISASM_RESULT insn = at(nBuffer, nCurrent);

                if (!insn.bIsValid) {
                    break;
                }

                listResult.append(insn);
                nCurrent += insn.nSize;
            }

            if (nCurrent == nPos) {
                return listResult;
            }
        }

        return QList<XDisasmAbstract::DISASM_RESULT>();
    }

    const char *bytes(qint32 nBuffer, qint64 nPos) const
    {
        return m_input.listCode.at(nBuffer).baData.constData() + nPos;
    }

    // the import an instruction calls through its slot ("call [slot]"), empty if none of the known ones
    bool asksForOwnProcess(const XDisasmAbstract::DISASM_RESULT &insn) const
    {
        return (insn.memType != XDisasmAbstract::MEMTYPE_NONE) && m_input.setOwnProcess.contains(insn.nXrefToMemory);
    }

    QString importOf(const XDisasmAbstract::DISASM_RESULT &insn) const
    {
        return (insn.memType != XDisasmAbstract::MEMTYPE_NONE) ? m_input.mapImports.value(insn.nXrefToMemory) : QString();
    }

private:
    const HelperCodeChecks::INPUT &m_input;
    XDisasmCore m_disasm;  // no setOptions(): never pass a null XOptions
    XDisasmAbstract::DISASM_OPTIONS m_options = {};
};

struct CALL {
    QString sFunction;
    qint32 nBuffer;
    qint64 nPos;  // the call instruction
};

// where the answer of a check is right after it
enum ORIGIN {
    ORIGIN_REGISTER = 0,  // in registers (eax after IsDebuggerPresent, the byte read from the PEB, edx:eax after rdtsc)
    ORIGIN_FLAGS,         // in the flags (cmp byte ptr [peb + 2], 0)
    ORIGIN_OUTPUT,        // in a variable the call wrote (CheckRemoteDebuggerPresent, NtQueryInformationProcess, QueryPerformanceCounter)
    ORIGIN_RETURNED,      // handed to the caller at once (a tail call)
    ORIGIN_NAME           // a name was just passed on: the answer is what the next call returns (GetModuleHandle, RegOpenKeyEx,
                          // a string compare), or the flags of the next compare when the code compares by itself
};

struct TRACE {
    HelperCodeChecks::REACTION reaction = HelperCodeChecks::REACTION_NONE;
    XADDR nAt = 0;
    QString sHow;
    bool bQuits = false;       // a side of a branch: it quits sooner or later (also after reporting it)
    bool bOnlyQuits = false;   // a decision: the debugger side quits (also after reporting it), the other side does not
    bool bLeavesMain = false;  // a side of a branch: it returns from main() (Linux)
    qint64 nExitCode = -1;     // ... with this value; -1: not known
    qint32 nCalls = 0;         // ... after this many calls
    bool bReturned = false;    // the answer reached a return in eax: the function is a getter
    qint32 nReturnedMeaning = 1; // what the returned value means: 1 non-zero = debugger, -1 zero = debugger, 0 not known
};

// the kinds of question, for what their answer means
enum ANSWER {
    ANSWER_DEBUGGER = 0,  // non-zero (or the tested flag set) when a debugger is there
    ANSWER_INVERTED,      // zero when a debugger is there (ProcessDebugFlags)
    ANSWER_TIME,          // a time difference: decides only against a threshold
    ANSWER_MINUS_ONE      // -1 when a debugger is there, 0 when not (ptrace(PTRACE_TRACEME))
};

// follows the answer of a check to what the code does with it
class FLOW {
public:
    FLOW(const HelperCodeChecks::INPUT &input, DECODER *pDecoder, const QHash<XADDR, QString> &mapThunks, const QHash<XADDR, QList<QPair<qint32, qint64>>> &mapCallers,
         const QHash<XADDR, QString> &mapCallSites)
        : m_input(input), m_pDecoder(pDecoder), m_mapThunks(mapThunks), m_mapCallers(mapCallers), m_mapCallSites(mapCallSites)
    {
        m_listEntries = mapCallers.keys() + input.mapFunctions.keys();

        if (input.nMain) {
            m_listEntries.append(input.nMain);
        }

        std::sort(m_listEntries.begin(), m_listEntries.end());
    }

    // what the code does with the answer of the check at nSite. A debugger's yes / no mixed into data is a tell; a time
    // measurement mixed into data is a seed, and it decides only against a threshold
    TRACE trace(qint32 nBuffer, qint64 nPos, ORIGIN origin, const QSet<qint32> &setStart, ANSWER answer, XADDR nSite)
    {
        // mixed into data: only a yes / no about a debugger; the result of a name compare or of a compare with a constant is not
        const bool bMix = (answer != ANSWER_TIME) && (origin != ORIGIN_NAME) && !((origin == ORIGIN_FLAGS) && (answer == ANSWER_INVERTED));
        const qint32 nMeaning = (answer == ANSWER_INVERTED) ? -1 : (answer == ANSWER_MINUS_ONE) ? (qint32)POLARITY_MINUS_ONE : 1;
        TRACE result = (origin == ORIGIN_RETURNED) ? TRACE() : _follow(nBuffer, nPos, origin, setStart, bMix, nMeaning, answer == ANSWER_TIME);

        if (origin == ORIGIN_RETURNED) {
            result.bReturned = true;
            result.nReturnedMeaning = nMeaning;
        }

        // a getter: what its callers do with the value it returns (a yes / no, also for a time check that compared already)
        if (result.bReturned && (result.reaction == HelperCodeChecks::REACTION_NONE) && (result.nReturnedMeaning != 0)) {
            _callers(nSite, bMix, result.nReturnedMeaning, &result);
        }

        return result;
    }

    // the code runs to this instruction: followed from the start of the function before it (the target of a call), along its
    // jumps, a decoding path lands exactly on it. Tables behind a function's last return are not reached
    bool reached(qint32 nBuffer, qint64 nPos)
    {
        const XADDR nAddress = _address(nBuffer, nPos);
        QList<XADDR>::const_iterator iter = std::upper_bound(m_listEntries.constBegin(), m_listEntries.constEnd(), nAddress);

        if (iter == m_listEntries.constBegin()) {
            return false;
        }

        --iter;
        qint64 nCurrent = nPos - (qint64)(nAddress - *iter);

        if ((nCurrent < 0) || (nPos - nCurrent > N_REACHED_MAX)) {
            return false;
        }

        // a real start follows padding or a return, or is aligned; a random "E8" in data points anywhere
        const quint8 nBefore = (nCurrent > 0) ? (quint8)*m_pDecoder->bytes(nBuffer, nCurrent - 1) : 0xCC;

        if ((nBefore != 0xCC) && (nBefore != 0x90) && (nBefore != 0xC3) && ((*iter & 0xF) != 0)) {
            return false;
        }

        QSet<qint64> setTargets;
        bool bAlive = true;

        while (nCurrent < nPos) {
            bAlive = setTargets.remove(nCurrent) || bAlive;
            const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, nCurrent);

            if (!insn.bIsValid || (!bAlive && setTargets.isEmpty())) {
                return false;
            }

            const bool bConditional = insn.bIsCondJmp || (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND);

            if (bAlive && (insn.bIsJmp || bConditional) && (insn.relType != XDisasmAbstract::RELTYPE_NONE) && (insn.nXrefToRelative > _address(nBuffer, nCurrent))) {
                setTargets.insert(nCurrent + (qint64)(insn.nXrefToRelative - _address(nBuffer, nCurrent)));
            }

            if (insn.bIsRet || (insn.bIsJmp && !bConditional) || (insn.nOpcode == X86_INS_INT3)) {
                bAlive = false;
            }

            nCurrent += insn.nSize;
        }

        return (nCurrent == nPos) && (bAlive || setTargets.contains(nPos));
    }

    bool insideLoop(qint32 nBuffer, qint64 nPos)
    {
        return _insideLoop(nBuffer, nPos);
    }

private:
    XADDR _address(qint32 nBuffer, qint64 nPos) const
    {
        return m_input.listCode.at(nBuffer).nAddress + nPos;
    }

    // the name of the function a call or jump goes to, when it is one of the known imports
    QString _callee(const XDisasmAbstract::DISASM_RESULT &insn) const
    {
        QString sResult = m_pDecoder->importOf(insn);

        if (sResult.isEmpty() && (insn.relType != XDisasmAbstract::RELTYPE_NONE)) {
            sResult = m_mapThunks.value(insn.nXrefToRelative);
        }

        if (sResult.isEmpty() && (insn.bIsCall || _isSystemCall(insn))) {
            sResult = m_mapCallSites.value(insn.nAddress);
        }

        return sResult;
    }

    // Linux: "syscall", "int 0x80" or "call gs:[0x10]" (the C library's way on 32-bit), a call of the kernel
    bool _isSystemCall(const XDisasmAbstract::DISASM_RESULT &insn) const
    {
        return m_input.bLinux && ((insn.nOpcode == X86_INS_SYSCALL) || ((insn.nOpcode == X86_INS_INT) && (insn.sOperands == QString("0x80"))) || (!m_input.bIs64 && insn.bIsCall && insn.sOperands.contains(QString("gs:[0x10]"))));
    }

    // the registers a call does not keep; Linux passes arguments in rdi and rsi too
    QList<qint32> _volatile() const
    {
        return !m_input.bIs64 ? QList<qint32>({0, 1, 2}) : m_input.bLinux ? QList<qint32>({0, 1, 2, 6, 7, 8, 9, 10, 11}) : QList<qint32>({0, 1, 2, 8, 9, 10, 11});
    }

    // a call of an import: through its slot ("call [slot]"), or into a thunk "jmp [slot]" (GCC, Clang, x86 MSVC)
    bool _isImportCall(const XDisasmAbstract::DISASM_RESULT &insn)
    {
        if (insn.memType != XDisasmAbstract::MEMTYPE_NONE) {
            return true;
        }

        qint64 nPos = 0;
        const qint32 nBuffer = (insn.relType == XDisasmAbstract::RELTYPE_CALL) ? m_pDecoder->bufferOf(insn.nXrefToRelative, &nPos) : -1;

        if (nBuffer == -1) {
            return false;
        }

        if (m_input.bLinux) {
            return m_input.mapFunctions.contains(insn.nXrefToRelative);
        }

        const XDisasmAbstract::DISASM_RESULT target = m_pDecoder->at(nBuffer, nPos);

        return target.bIsValid && target.bIsJmp && (target.memType != XDisasmAbstract::MEMTYPE_NONE);
    }

    // a call of a string or memory compare that is linked into the program (Visual C++ /MT, Zig): zero means equal. Known by
    // its first bytes (the runtime's strcmp and its _stricmp / _wcsicmp), or because it takes a character of each text and
    // subtracts them: what it returns is the difference
    bool _isLinkedCompare(const XDisasmAbstract::DISASM_RESULT &insn)
    {
        qint64 nPos = 0;
        const qint32 nBuffer = (insn.relType == XDisasmAbstract::RELTYPE_CALL) ? m_pDecoder->bufferOf(insn.nXrefToRelative, &nPos) : -1;

        if (nBuffer == -1) {
            return false;
        }

        // -1: any byte
        static const QList<QList<qint32>> listHeads64 = {
            {0x48, 0x2B, 0xD1, 0xF6, 0xC1, 0x07, 0x74},                                                              // strcmp
            {0x83, 0x3D, -1, -1, -1, -1, 0x00, 0x75, -1, 0x48, 0x85, 0xC9, 0x74, -1, 0x48, 0x85, 0xD2, 0x0F, 0x85},  // _stricmp, _wcsicmp
        };
        static const QList<QList<qint32>> listHeads32 = {
            {0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0x3D, -1, -1, -1, -1, 0x00, 0x75, -1, 0x8B, 0x4D, 0x08, 0x8B, 0x45, 0x0C, 0x85, 0xC9, 0x74},
        };
        const char *pData = m_pDecoder->bytes(nBuffer, nPos);
        const qint64 nLeft = m_input.listCode.at(nBuffer).baData.size() - nPos;

        for (const QList<qint32> &listHead : (m_input.bIs64 ? listHeads64 : listHeads32)) {
            bool bSame = (listHead.count() <= nLeft);

            for (qint32 i = 0; bSame && (i < listHead.count()); i++) {
                bSame = (listHead.at(i) == -1) || ((quint8)pData[i] == listHead.at(i));
            }

            if (bSame) {
                return true;
            }
        }

        // movzx a, [text1 + i]; movzx b, [text2 + i]; sub a, b
        qint32 nFirst = -1;
        qint32 nSecond = -1;

        for (qint32 i = 0; i < N_COMPARE_BODY; i++) {
            const XDisasmAbstract::DISASM_RESULT body = m_pDecoder->at(nBuffer, nPos);

            if (!body.bIsValid || body.bIsRet || body.bIsCall) {
                break;
            }

            if ((body.nOpcode == X86_INS_MOVZX) && _secondOperand(body).contains(QChar('['))) {
                nFirst = nSecond;
                nSecond = _family(_firstOperand(body));
            } else if ((body.nOpcode == X86_INS_SUB) && (nFirst != -1) && (nFirst != nSecond) && (_family(_firstOperand(body)) == nFirst) &&
                       (_family(_secondOperand(body)) == nSecond)) {
                return true;
            } else {
                nFirst = -1;
                nSecond = -1;
            }

            nPos += body.nSize;
        }

        return false;
    }

    // a jump back to this instruction or before it follows soon: it is inside a loop
    bool _insideLoop(qint32 nBuffer, qint64 nPos)
    {
        const XADDR nAddress = _address(nBuffer, nPos);
        qint64 nCurrent = nPos;

        for (qint32 i = 0; i < N_LOOP_LOOKAHEAD; i++) {
            const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, nCurrent);

            if (!insn.bIsValid || insn.bIsRet) {
                break;
            }

            if ((insn.relType == XDisasmAbstract::RELTYPE_JMP_COND) || (insn.relType == XDisasmAbstract::RELTYPE_JMP_UNCOND) ||
                (insn.relType == XDisasmAbstract::RELTYPE_JMP)) {
                if ((insn.nXrefToRelative <= nAddress) && (insn.nXrefToRelative + 0x400 >= nAddress)) {
                    return true;
                }
            }

            nCurrent += insn.nSize;
        }

        return false;
    }

    // what one side of a branch does first: quits (hostile when nothing reported it before), breaks into the debugger or
    // reports it (a helper), or nothing that tells
    TRACE _side(qint32 nBuffer, qint64 nPos, qint32 nDepth)
    {
        TRACE result;
        qint64 nCurrent = nPos;
        QSet<qint64> setSeen;
        QHash<QString, qint64> mapValues;  // Linux: constants in registers and variables, for what main() returns
        bool bCanary = false;              // Linux: the stack cookie was read, the next branch checks it

        for (qint32 i = 0; i < N_SIDE; i++) {
            if (setSeen.contains(nCurrent)) {
                break;
            }

            setSeen.insert(nCurrent);
            const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, nCurrent);

            if (insn.bIsValid && insn.bIsRet && (nDepth == 0) && _inMain(_address(nBuffer, nCurrent))) {
                // both sides return from main sooner or later: _decide compares how
                result.bLeavesMain = true;
                result.nExitCode = mapValues.value("eax", -1);
                result.nAt = (result.reaction == HelperCodeChecks::REACTION_NONE) ? _address(nBuffer, nCurrent) : result.nAt;
                break;
            }

            if (!insn.bIsValid || insn.bIsRet) {
                break;
            }

            const XADDR nAddress = _address(nBuffer, nCurrent);
            const quint32 nOpcode = insn.nOpcode;

            if (m_input.bLinux) {
                const QString sInto = _firstOperand(insn);
                const QString sFrom = _secondOperand(insn);

                if ((nOpcode == X86_INS_MOV) && (insn.nImmSize > 0) && (insn.nImmSize <= 8)) {
                    mapValues.insert(sInto, _readSigned(m_pDecoder->bytes(nBuffer, nCurrent + insn.nImmOffset), (qint32)insn.nImmSize));
                } else if ((nOpcode == X86_INS_XOR) && (sInto == sFrom)) {
                    mapValues.insert(sInto, 0);
                } else if ((nOpcode == X86_INS_MOV) && mapValues.contains(sFrom)) {
                    mapValues.insert(sInto, mapValues.value(sFrom));
                } else if (insn.bIsCall) {
                    mapValues.remove("eax");
                    result.nCalls++;
                } else if ((nOpcode != X86_INS_CMP) && (nOpcode != X86_INS_TEST) && (nOpcode != X86_INS_PUSH)) {
                    mapValues.remove(sInto);
                }

                bCanary = bCanary || insn.sOperands.contains(QString("fs:[0x28]")) || insn.sOperands.contains(QString("gs:[0x14]"));

                if (bCanary && (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND)) {
                    qint64 nTarget = 0;
                    bCanary = false;

                    if (insn.sMnemonic != QString("je")) {
                        nCurrent += insn.nSize;
                        continue;
                    } else if (m_pDecoder->bufferOf(insn.nXrefToRelative, &nTarget) == nBuffer) {
                        nCurrent = nTarget;
                        continue;
                    }
                }
            }

            // the first thing that tells decides the side's reaction; after a report the side is still followed to see
            // whether it quits as well (a fatal-error path that reports, then quits, quits on both sides)
            auto quits = [&](const QString &sHow) {
                if (result.reaction == HelperCodeChecks::REACTION_NONE) {
                    result.reaction = HelperCodeChecks::REACTION_HOSTILE;
                    result.nAt = nAddress;
                    result.sHow = sHow;
                }

                result.bQuits = true;
            };

            auto reports = [&](const QString &sHow) {
                if (result.reaction == HelperCodeChecks::REACTION_NONE) {
                    result.reaction = HelperCodeChecks::REACTION_HELPER;
                    result.nAt = nAddress;
                    result.sHow = sHow;
                }
            };

            if (nOpcode == X86_INS_INT3) {
                reports(QString("breaks into the debugger (int3)"));
                break;  // what follows an int3 is often padding
            }

            if ((nOpcode == X86_INS_INT) && (insn.nImmSize == 1) && ((quint8)m_pDecoder->bytes(nBuffer, nCurrent + insn.nImmOffset)[0] == 0x29)) {
                reports(QString("reports a fatal error (int 29h)"));
                result.bQuits = true;  // __fastfail ends the process
                break;
            }

            if (nOpcode == X86_INS_UD2) {
                quits(QString("crashes on purpose (ud2)"));
                break;
            }

            if (insn.bIsCall || insn.bIsJmp || _isSystemCall(insn)) {
                const QString sCallee = _callee(insn);
                const ROLE role = _functions().value(sCallee).role;

                if (role == ROLE_TERMINATE) {
                    quits(QString("quits (%1)").arg(sCallee));
                    break;
                }

                if (role == ROLE_DIAGNOSTIC) {
                    const bool bBreak = sCallee.startsWith("Debug") || sCallee.startsWith("DbgBreak");
                    reports(QString(bBreak ? "breaks into the debugger (%1)" : "reports it (%1)").arg(sCallee));
                }
            }

            if (insn.relType == XDisasmAbstract::RELTYPE_JMP_UNCOND || insn.relType == XDisasmAbstract::RELTYPE_JMP) {
                if (insn.nXrefToRelative == nAddress) {
                    quits(QString("hangs (jumps to itself)"));
                    break;
                }

                qint64 nTarget = 0;

                if (m_pDecoder->bufferOf(insn.nXrefToRelative, &nTarget) != nBuffer) {
                    break;
                }

                nCurrent = nTarget;
                continue;
            }

            // another decision (a second check after a short-circuit ||, a further condition): what follows is not this
            // side's reaction any more; jmp reg / jmp [mem]: where it goes is not known
            if (insn.bIsJmp || insn.bIsCondJmp || (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND)) {
                break;
            }

            // a function of the program called on this side: what it does first counts too (one level)
            if ((insn.relType == XDisasmAbstract::RELTYPE_CALL) && (nDepth < 1) && !m_mapThunks.contains(insn.nXrefToRelative)) {
                qint64 nTarget = 0;
                const qint32 nTargetBuffer = m_pDecoder->bufferOf(insn.nXrefToRelative, &nTarget);

                if (nTargetBuffer != -1) {
                    const TRACE inner = _side(nTargetBuffer, nTarget, nDepth + 1);

                    if (result.reaction == HelperCodeChecks::REACTION_NONE) {
                        result.reaction = inner.reaction;
                        result.nAt = inner.nAt;
                        result.sHow = inner.sHow;
                    }

                    if (inner.bQuits) {
                        result.bQuits = true;
                        break;
                    }
                }
            }

            nCurrent += insn.nSize;
        }

        return result;
    }

    // a conditional jump decides on the answer. nPresent: which side runs when a debugger is there (1 taken, -1 fall-through,
    // 0 not known). Hostile: the debugger side quits and the other side does not. Quitting when NO debugger is there is a
    // crash handler that lets a developer look first (PresentationHost: "if (!IsDebuggerPresent()) TerminateProcess(...)").
    // A debugger side that breaks into it or reports it is a debug helper; without a known side only that is said
    TRACE _decide(qint32 nBuffer, qint64 nPos, const XDisasmAbstract::DISASM_RESULT &jump, qint32 nPresent)
    {
        TRACE result;
        qint64 nTaken = 0;
        const qint32 nTakenBuffer = m_pDecoder->bufferOf(jump.nXrefToRelative, &nTaken);
        const TRACE taken = (nTakenBuffer != -1) ? _side(nTakenBuffer, nTaken, 0) : TRACE();
        const TRACE fall = _side(nBuffer, nPos + jump.nSize, 0);

        if (nPresent == 0) {
            if ((taken.reaction == HelperCodeChecks::REACTION_HELPER) || (fall.reaction == HelperCodeChecks::REACTION_HELPER)) {
                result = (taken.reaction == HelperCodeChecks::REACTION_HELPER) ? taken : fall;
            }

            return result;
        }

        TRACE present = (nPresent > 0) ? taken : fall;
        const TRACE &absent = (nPresent > 0) ? fall : taken;

        // the debugger side leaves main() with an error, or at once, while the other side goes on working
        if (present.bLeavesMain && !present.bQuits) {
            const bool bError = (present.nExitCode != -1) && (present.nExitCode != 0) && !(absent.bLeavesMain && (absent.nExitCode == present.nExitCode));
            const bool bAtOnce = (present.nCalls == 0) && (absent.nCalls > 0);

            if (bError || bAtOnce) {
                present.bQuits = true;

                if (present.reaction == HelperCodeChecks::REACTION_NONE) {
                    present.reaction = HelperCodeChecks::REACTION_HOSTILE;
                    present.sHow = QString("quits (returns from main)");
                }
            }
        }

        // hostile: the debugger side quits without a word first, and the other side never quits
        if (present.reaction == HelperCodeChecks::REACTION_HELPER) {
            result = present;
        } else if ((present.reaction == HelperCodeChecks::REACTION_HOSTILE) && !absent.bQuits &&
                   !((nPresent > 0) && (nTakenBuffer == nBuffer) && _runsInto(nBuffer, nPos + jump.nSize, nTaken))) {
            result = present;
        }

        result.bOnlyQuits = present.bQuits && !absent.bQuits;

        return result;
    }

    // the code after a branch has no other way than into the branch's target: both sides end the same way (an error routine
    // that only asks whether to show a dialog first, then always quits)
    bool _runsInto(qint32 nBuffer, qint64 nFrom, qint64 nTo)
    {
        if ((nFrom >= nTo) || (nTo - nFrom > N_RUNS_INTO)) {
            return false;
        }

        for (qint64 nPos = nFrom; nPos < nTo;) {
            const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, nPos);

            if (!insn.bIsValid || insn.bIsRet || (insn.nOpcode == X86_INS_INT3)) {
                return false;
            }

            if (insn.bIsJmp || insn.bIsCondJmp || (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND)) {
                const qint64 nTarget = nPos + (qint64)(insn.nXrefToRelative - _address(nBuffer, nPos));

                if ((insn.relType == XDisasmAbstract::RELTYPE_NONE) || (nTarget < nFrom) || (nTarget > nTo)) {
                    return false;  // another way out
                }
            }

            nPos += insn.nSize;
        }

        return true;
    }

    // inside main(): from its start to the next function
    bool _inMain(XADDR nAddress) const
    {
        if (!m_input.bLinux || (m_input.nMain == 0) || (nAddress < m_input.nMain)) {
            return false;
        }

        QList<XADDR>::const_iterator iter = std::upper_bound(m_listEntries.constBegin(), m_listEntries.constEnd(), m_input.nMain);

        while ((iter != m_listEntries.constEnd()) && (*iter & 0xF)) {
            ++iter;  // functions are aligned; other "call targets" are bytes that only look like a call
        }

        return (iter == m_listEntries.constEnd()) ? (nAddress - m_input.nMain < 0x1000) : (nAddress < *iter);
    }

    static bool _isStackBase(qint32 nFamily)
    {
        return (nFamily == 4) || (nFamily == 5);  // rsp / rbp (esp / ebp)
    }

    static bool _readsFirstOperand(quint32 nOpcode)
    {
        switch (nOpcode) {
            case X86_INS_MOV:
            case X86_INS_MOVZX:
            case X86_INS_MOVSX:
            case X86_INS_MOVSXD:
            case X86_INS_LEA:
            case X86_INS_POP: return false;
            default: return true;
        }
    }

    // what a value holding the answer means: non-zero when a debugger is there (normal), zero when it is there (inverted:
    // ProcessDebugFlags, "sete" after the question), or not known (a sum, a constant set before a branch)
    // POLARITY_MINUS_ONE: -1 when a debugger is there, 0 when not (ptrace); its sign tells as well
    // POLARITY_NOT_MINUS_ONE: found unless it is -1 (GetFileAttributes); only a compare with -1 or adding 1 reads it
    enum POLARITY { POLARITY_UNKNOWN = 0, POLARITY_NORMAL = 1, POLARITY_INVERTED = -1, POLARITY_NOT_MINUS_ONE = 2, POLARITY_MINUS_ONE = 3 };

    // what the flags hold: the answer tested against zero, or a time difference compared to a threshold
    enum FLAGS { FLAGS_NONE = 0, FLAGS_ZERO_TEST, FLAGS_THRESHOLD, FLAGS_OTHER, FLAGS_SIGN_TEST };  // SIGN_TEST: 0 or -1 tested

    // the state of the answer on one path through the code
    struct PATH {
        qint64 nPos;
        qint32 nSteps;                     // instructions since the check
        QHash<qint32, qint32> mapTracked;  // registers that hold the answer (or a value made from it) -> POLARITY
        QSet<qint32> setConstants;         // registers set to a constant since the flags last came from the answer
        QHash<qint32, qint64> mapValues;   // registers that hold a known constant (mov reg, n / xor reg, reg)
        FLAGS flags;                       // what the flags hold
        qint32 nFlagsPolarity;             // FLAGS_ZERO_TEST: the polarity of the tested value
        bool bReversed;                    // FLAGS_THRESHOLD: "limit - answer" (cmp limit, diff): below means more time
        qint32 nCarry;                     // the carry flag: 1 set when a debugger is there, -1 set when not, 0 not known
        bool bDecided;                     // a branch decided on the answer: a value returned afterwards is the answer as 0 / 1
        bool bWaitingForName;              // ORIGIN_NAME: the call or compare that gives the answer has not come yet
        qint32 nSide;                      // just after a decision: 1 on the debugger side, -1 on the other, 0 not known
        qint32 nSideSteps;                 // instructions since that decision
        bool bCookie;                      // the last instruction prepared the stack cookie check (xor rcx, rsp)
        bool bOutputRead;                  // ORIGIN_OUTPUT: the output variable was read back
        qint64 nOutputDisp;                // where (its stack offset)
        qint32 nNameRegister;              // ORIGIN_NAME: the register the name's address was loaded into (-1: pushed)
        qint32 nPushes;                    // ORIGIN_NAME, x86: values pushed after the name and not taken by a call yet
        QSet<qint32> setSeeded;            // constants set before the check: they can be the answer, never data it is mixed into
        QSet<qint32> setAbsent;            // constants whose meaning comes from the side without a debugger
        QHash<qint64, qint32> mapSaved;    // the answer saved on the stack over a call (base register and offset) -> POLARITY
    };

    // the register got a new value
    static void _forget(PATH *pPath, qint32 nFamily)
    {
        pPath->mapValues.remove(nFamily);
        pPath->setConstants.remove(nFamily);
        pPath->setSeeded.remove(nFamily);
        pPath->setAbsent.remove(nFamily);
    }

    // the constants registers hold when the check is made ("mov edi, 1; ... test eax, eax; je found"), read from the code
    // just before it; a return or a jump away ends what was known
    void _seedConstants(qint32 nBuffer, PATH *pPath)
    {
        const QList<XDisasmAbstract::DISASM_RESULT> listBefore = m_pDecoder->before(nBuffer, pPath->nPos, N_SEED_BACK);
        const QList<qint32> listVolatile = _volatile();
        qint64 nPos = pPath->nPos;

        for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
            nPos -= insn.nSize;
        }

        for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
            const QString sFirst = _firstOperand(insn);
            const qint32 nFirst = sFirst.contains(QChar('[')) ? -1 : _family(sFirst);

            if (insn.bIsRet || (insn.nOpcode == X86_INS_JMP) || (insn.nOpcode == X86_INS_INT3)) {
                pPath->mapValues.clear();
            } else if (insn.bIsCall) {
                for (qint32 nFamily : listVolatile) {
                    pPath->mapValues.remove(nFamily);
                }
            } else if ((nFirst != -1) && _writes(insn, nFirst)) {
                const bool bClear = ((insn.nOpcode == X86_INS_XOR) || (insn.nOpcode == X86_INS_SUB)) && (nFirst == _family(_secondOperand(insn)));

                if (bClear) {
                    pPath->mapValues.insert(nFirst, 0);
                } else if ((insn.nOpcode == X86_INS_MOV) && (insn.nImmSize > 0) && (insn.nImmSize <= 8)) {
                    pPath->mapValues.insert(nFirst, _readSigned(m_pDecoder->bytes(nBuffer, nPos + insn.nImmOffset), (qint32)insn.nImmSize));
                } else if ((insn.nOpcode == X86_INS_LEA) && (insn.nDispSize == 1) && !insn.sOperands.contains(QChar('*')) && (insn.sOperands.count(QChar('+')) == 1) &&
                           pPath->mapValues.contains(_memoryBase(insn))) {
                    pPath->mapValues.insert(nFirst, pPath->mapValues.value(_memoryBase(insn)) + _readSigned(m_pDecoder->bytes(nBuffer, nPos + insn.nDispOffset), 1));  // lea ebp, [edi + 1]
                } else {
                    pPath->mapValues.remove(nFirst);
                }
            }

            nPos += insn.nSize;
        }

        for (qint32 nFamily : pPath->mapValues.keys()) {
            pPath->setConstants.insert(nFamily);
            pPath->setSeeded.insert(nFamily);
        }
    }

    // the arithmetic that sets the flags from its result (mov, lea, pop, not, cmov, xchg... leave them as they are)
    static bool _setsFlags(quint32 nOpcode)
    {
        switch (nOpcode) {
            case X86_INS_ADD:
            case X86_INS_ADC:
            case X86_INS_SUB:
            case X86_INS_SBB:
            case X86_INS_AND:
            case X86_INS_OR:
            case X86_INS_XOR:
            case X86_INS_NEG:
            case X86_INS_INC:
            case X86_INS_DEC:
            case X86_INS_SHL:
            case X86_INS_SHR:
            case X86_INS_SAR:
            case X86_INS_ROL:
            case X86_INS_ROR:
            case X86_INS_IMUL:
            case X86_INS_MUL: return true;
            default: return false;
        }
    }

    // new flags on a path (the constants set so far stay: "xor eax, eax; cmp byte ptr [info], 0; je ret" returns one)
    static void _setFlags(PATH *pPath, FLAGS flags, qint32 nPolarity, bool bReversed, qint32 nCarry)
    {
        pPath->flags = flags;
        pPath->nFlagsPolarity = nPolarity;
        pPath->bReversed = bReversed;
        pPath->nCarry = nCarry;
    }

    // what a condition ("ne", "a", "b", "c"...) means for the flags of a path: 1 true when a debugger is there, -1 true when
    // not, 0 not known. Used for the side of a conditional jump and for the value of a setcc
    static qint32 _condition(const QString &s, const PATH &path)
    {
        if ((s == "c") || (s == "nae")) {
            return path.nCarry;  // jc / setc: the carry itself
        }

        if (s == "nc") {
            return -path.nCarry;
        }

        if (path.flags == FLAGS_ZERO_TEST) {
            // the tested value is non-zero exactly when its polarity says "present"
            if ((s == "ne") || (s == "nz") || (s == "g") || (s == "a")) {
                return path.nFlagsPolarity;
            }

            if ((s == "e") || (s == "z") || (s == "le") || (s == "be")) {
                return -path.nFlagsPolarity;
            }
        } else if (path.flags == FLAGS_SIGN_TEST) {
            if ((s == "ne") || (s == "nz") || (s == "s") || (s == "l")) {
                return 1;
            }

            if ((s == "e") || (s == "z") || (s == "ns") || (s == "ge")) {
                return -1;
            }
        } else if (path.flags == FLAGS_THRESHOLD) {
            // more time than the limit: someone stepped through it ("cmp limit, diff" turns the conditions round)
            const qint32 nSign = path.bReversed ? -1 : 1;

            if ((s == "a") || (s == "ae") || (s == "g") || (s == "ge")) {
                return nSign;
            }

            if ((s == "b") || (s == "be") || (s == "l") || (s == "le")) {
                return -nSign;
            }
        }

        return 0;
    }

    // which side of a conditional jump is the "debugger present" one: 1 taken, -1 fall-through, 0 not known
    static qint32 _presentSide(const QString &sJump, const PATH &path)
    {
        return _condition(sJump.mid(1), path);  // "jne" -> "ne"
    }

    // the polarity of "setcc reg" made from flags that hold the answer
    static qint32 _setPolarity(const QString &sSet, const PATH &path)
    {
        return _condition(sSet.mid(3), path);  // "setne" -> "ne"
    }

    // follows the answer along every path from nPos (both sides of each branch, each instruction once, N_FOLLOW_TOTAL
    // instructions in all). A hostile reaction on any path wins over a debug helper on another.
    // nStartPolarity: what the answer means at the start (inverted for ProcessDebugFlags, whose 0 says "debugger").
    // bTiming: the answer is a time difference; it decides only when it is compared to a threshold
    TRACE _follow(qint32 nBuffer, qint64 nPos, ORIGIN origin, const QSet<qint32> &setStart, bool bMix, qint32 nStartPolarity, bool bTiming)
    {
        TRACE result;
        TRACE helper;
        QSet<qint64> setSeen;
        bool bReturnedExplicit = false;  // a path returned the answer in eax
        qint32 nReturnedExplicit = POLARITY_UNKNOWN;
        bool bReturnedConflict = false;  // paths returned it with opposite meanings
        bool bReturnedGuess = false;     // a path returned after a decision, with no tracked eax
        PATH first = {nPos, 0, {}, {}, {}, (origin == ORIGIN_FLAGS) ? FLAGS_ZERO_TEST : FLAGS_NONE, nStartPolarity, false, 0, false, origin == ORIGIN_NAME, 0, 0, false, false, 0, -1, 0, {}, {}, {}};
        _seedConstants(nBuffer, &first);

        if (origin == ORIGIN_NAME) {
            first.nNameRegister = setStart.isEmpty() ? -1 : *setStart.constBegin();  // where the name is, not the answer
        } else if (origin != ORIGIN_OUTPUT) {
            for (qint32 nFamily : setStart) {
                first.mapTracked.insert(nFamily, nStartPolarity);
                _forget(&first, nFamily);
            }
        }

        QList<PATH> listWork = {first};
        qint32 nTotal = 0;
        const QList<qint32> listVolatile = _volatile();

        while (!listWork.isEmpty() && (nTotal < N_FOLLOW_TOTAL) && (result.reaction == HelperCodeChecks::REACTION_NONE)) {
            PATH path = listWork.takeLast();

            while ((path.nSteps < N_FOLLOW) && (nTotal < N_FOLLOW_TOTAL)) {
                // each instruction once per kind of knowledge: a path that arrives on a decision's side, or with the answer in
                // a register, still learns something where an earlier path that knew nothing passed
                qint32 nKnown = 0;

                for (qint32 nPolarity : path.mapTracked) {
                    nKnown |= (nPolarity > 0) ? 1 : (nPolarity < 0) ? 2 : 0;
                }

                const qint64 nSeen = path.nPos * 64 + nKnown * 16 + (path.nSide + 1) * 4 + (path.mapTracked.isEmpty() ? 0 : 2) + ((path.flags != FLAGS_NONE) ? 1 : 0);

                if (setSeen.contains(nSeen)) {
                    break;
                }

                setSeen.insert(nSeen);
                nTotal++;
                path.nSteps++;

                const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, path.nPos);

                if (!insn.bIsValid) {
                    break;
                }

                // "xor rcx, rsp; call __security_check_cookie" (x86: "xor ecx, ebp"): the stack cookie check keeps eax
                const bool bCookieCall = path.bCookie && insn.bIsCall;
                path.bCookie = (insn.nOpcode == X86_INS_XOR) && ((insn.sOperands == QString("rcx, rsp")) || (insn.sOperands == QString("ecx, ebp")) ||
                                                                  (insn.sOperands == QString("ecx, esp")));

                if (bCookieCall) {
                    path.mapTracked.remove(1);
                    path.mapValues.remove(1);
                    path.nPos += insn.nSize;
                    continue;
                }

                const XADDR nAddress = _address(nBuffer, path.nPos);
                const quint32 nOpcode = insn.nOpcode;
                const QString sFirst = _firstOperand(insn);
                const QString sSecond = _secondOperand(insn);
                const qint32 nFirst = sFirst.contains(QChar('[')) ? -1 : _family(sFirst);
                const qint32 nSecond = sSecond.contains(QChar('[')) ? -1 : _family(sSecond);
                const qint32 nBase = _memoryBase(insn);
                const qint64 nNext = path.nPos + insn.nSize;
                const qint64 nImmediate =
                    ((insn.nImmSize > 0) && (insn.nImmSize <= 8)) ? _readSigned(m_pDecoder->bytes(nBuffer, path.nPos + insn.nImmOffset), (qint32)insn.nImmSize) : 0;

                // the variable the call wrote: the values read back from the stack right after it (a 64-bit value on x86
                // takes two reads, a time difference two more)
                const bool bPendingOutput = (origin == ORIGIN_OUTPUT) && (path.nSteps <= N_OUTPUT_READS);

                if (bPendingOutput && (nBase != -1) && _isStackBase(nBase)) {
                    // the first field read is the answer; another field of the output (SystemKernelDebuggerInformation's
                    // DebuggerNotPresent after DebuggerEnabled) has a meaning of its own. A time is one value read in halves
                    const qint64 nDisp = (insn.nDispSize > 0) ? _readSigned(m_pDecoder->bytes(nBuffer, path.nPos + insn.nDispOffset), (qint32)insn.nDispSize) : 0;

                    if (!path.bOutputRead) {
                        path.bOutputRead = true;
                        path.nOutputDisp = nDisp;
                    }

                    const qint32 nOutputPolarity = (bTiming || (nDisp == path.nOutputDisp)) ? nStartPolarity : POLARITY_UNKNOWN;

                    if (sSecond.contains(QChar('[')) && (nFirst != -1) && !_readsFirstOperand(nOpcode)) {
                        path.mapTracked.insert(nFirst, nOutputPolarity);
                        _forget(&path, nFirst);
                        path.nPos = nNext;
                        continue;
                    }

                    if (sFirst.contains(QChar('[')) && ((nOpcode == X86_INS_CMP) || (nOpcode == X86_INS_TEST))) {
                        if ((nOpcode == X86_INS_TEST) || (nImmediate == 0)) {
                            _setFlags(&path, FLAGS_ZERO_TEST, nOutputPolarity, false, 0);
                        } else {
                            _setFlags(&path, (bTiming && (nImmediate > 0)) ? FLAGS_THRESHOLD : FLAGS_OTHER, 0, false, bTiming ? -1 : 0);
                        }

                        path.nPos = nNext;
                        continue;
                    }
                }

                if (insn.bIsRet) {
                    // the answer in eax (every path that returns it must agree on what it means), or a yes / no the function
                    // chose by branching on it ("return diff > limit;")

                    if (path.mapTracked.contains(0)) {
                        const qint32 nReturned = (path.mapTracked.value(0) == POLARITY_NOT_MINUS_ONE) ? POLARITY_UNKNOWN : path.mapTracked.value(0);

                        // a path whose value means nothing known adds nothing; two opposite meanings cancel out
                        bReturnedExplicit = true;

                        if ((nReturned != POLARITY_UNKNOWN) && !bReturnedConflict) {
                            if (nReturnedExplicit == POLARITY_UNKNOWN) {
                                nReturnedExplicit = nReturned;
                            } else if (nReturnedExplicit != nReturned) {
                                nReturnedExplicit = POLARITY_UNKNOWN;
                                bReturnedConflict = true;
                            }
                        }
                    } else if (path.bDecided) {
                        bReturnedGuess = true;
                    }

                    break;
                }

                if (path.bWaitingForName && (path.nSteps > N_NAME_STEPS)) {
                    path.bWaitingForName = false;
                }

                if ((path.nSide != 0) && (++path.nSideSteps > N_SIDE_CONSTANT)) {
                    path.nSide = 0;
                }

                // the call the name was passed to gives the answer, with its own meaning: GetModuleHandle and FindWindow
                // non-zero when found, RegOpenKeyEx and strcmp 0, GetFileAttributes not -1
                // an import this module does not know (Process32FirstW before the compare of each name): the name is not
                // its argument, the wait goes on. Callee-saved registers keep their values
                if (insn.bIsCall && path.bWaitingForName && _callee(insn).isEmpty() && _isImportCall(insn)) {
                    for (qint32 nFamily : listVolatile) {
                        _forget(&path, nFamily);
                    }

                    path.nPos = nNext;
                    continue;
                }

                if (path.bWaitingForName && !m_input.bIs64) {
                    path.nPushes += (nOpcode == X86_INS_PUSH) ? 1 : 0;

                    // "push name; push module; call GetModuleHandleA; push eax; call GetProcAddress": it takes one argument only
                    if (insn.bIsCall && (path.nNameRegister == -1) && (path.nPushes > 0) &&
                        (_callee(insn).startsWith(QString("GetModuleHandle")) || _callee(insn).startsWith(QString("LoadLibrary")))) {
                        path.nPushes--;

                        for (qint32 nFamily : listVolatile) {
                            _forget(&path, nFamily);
                        }

                        path.nPos = nNext;
                        continue;
                    }
                }

                if (insn.bIsCall && path.bWaitingForName) {
                    const ROLE role = (_callee(insn).isEmpty() && _isLinkedCompare(insn)) ? ROLE_FOUND_ZERO : _functions().value(_callee(insn)).role;
                    qint32 nMeaning = POLARITY_UNKNOWN;

                    if (role == ROLE_FOUND_ZERO) {
                        nMeaning = POLARITY_INVERTED;
                    } else if ((role == ROLE_FOUND_NONZERO) || (role == ROLE_RESOLVE)) {
                        nMeaning = POLARITY_NORMAL;
                    }

                    // found means "debugger" for a debugger's name, "no debugger" for explorer.exe as the parent
                    path.mapTracked.clear();

                    for (qint32 nFamily : listVolatile) {
                        _forget(&path, nFamily);
                    }

                    if ((role == ROLE_FOUND_ATTRIBUTES) && (nStartPolarity == POLARITY_NORMAL)) {
                        path.mapTracked.insert(0, POLARITY_NOT_MINUS_ONE);
                    } else {
                        path.mapTracked.insert(0, nMeaning * nStartPolarity);
                    }
                    path.bWaitingForName = false;
                    _setFlags(&path, FLAGS_NONE, 0, false, 0);
                    path.nPos = nNext;
                    continue;
                }

                // the kernel changes rax, rcx and r11 only
                if (_isSystemCall(insn)) {
                    for (qint32 nFamily : (m_input.bIs64 ? QList<qint32>({0, 1, 11}) : QList<qint32>({0}))) {
                        path.mapTracked.remove(nFamily);
                        _forget(&path, nFamily);
                    }

                    path.nPos = nNext;
                    continue;
                }

                if (insn.bIsCall) {
                    for (qint32 nFamily : listVolatile) {
                        path.mapTracked.remove(nFamily);
                        _forget(&path, nFamily);
                    }

                    _setFlags(&path, FLAGS_NONE, 0, false, 0);

                    // just after a decision the side goes on: "RegCloseKey(hKey); return 1;"
                    if (path.mapTracked.isEmpty() && path.mapSaved.isEmpty() && !bPendingOutput && (path.nSide == 0)) {
                        break;
                    }

                    path.nPos = nNext;
                    continue;
                }

                if ((insn.relType == XDisasmAbstract::RELTYPE_JMP_COND) || insn.bIsCondJmp) {
                    // a time difference decides only against a threshold; the answer itself whenever it is tested
                    const bool bDecides = (path.flags == FLAGS_ZERO_TEST && !bTiming) || (path.flags == FLAGS_THRESHOLD) || (path.flags == FLAGS_SIGN_TEST);

                    if (bDecides) {
                        const TRACE decision = _decide(nBuffer, path.nPos, insn, _presentSide(insn.sMnemonic, path));

                        if (decision.reaction == HelperCodeChecks::REACTION_HOSTILE) {
                            result = decision;
                            break;
                        }

                        if ((decision.reaction == HelperCodeChecks::REACTION_HELPER) && (helper.reaction == HelperCodeChecks::REACTION_NONE)) {
                            helper = decision;
                        }

                        path.bDecided = true;
                    }

                    // the sides of a decision with a known meaning: 1 the debugger side, -1 the other
                    const qint32 nPresent = bDecides ? _presentSide(insn.sMnemonic, path) : 0;
                    const QSet<qint32> setConstants = bDecides ? path.setConstants : QSet<qint32>();
                    qint64 nTarget = 0;

                    // "mov eax, 1; test [heap + 0x70], mask; jne ret": a constant set before the branch is the answer on the side
                    // where it stays; on each side it means what that side means (a side that overwrites it, sets its own)
                    auto sideConstants = [&](PATH *pPath, qint32 nSide) {
                        // another condition: what held "without a debugger" says nothing about where this one leads
                        // ("found = 1; if (a) goto out; if (b) goto out; found = 0;")
                        if (nSide == 0) {
                            for (qint32 nFamily : pPath->setAbsent) {
                                if (pPath->mapTracked.contains(nFamily)) {
                                    pPath->mapTracked.insert(nFamily, POLARITY_UNKNOWN);
                                }
                            }

                            pPath->setAbsent.clear();
                        }

                        for (qint32 nFamily : setConstants) {
                            const bool bKnown = (nSide != 0) && pPath->mapValues.contains(nFamily);

                            if (bKnown) {
                                pPath->mapTracked.insert(nFamily, (pPath->mapValues.value(nFamily) != 0) ? nSide : -nSide);
                                (nSide < 0) ? (void)pPath->setAbsent.insert(nFamily) : (void)pPath->setAbsent.remove(nFamily);
                            } else if (!pPath->setSeeded.contains(nFamily)) {
                                pPath->mapTracked.insert(nFamily, POLARITY_UNKNOWN);
                            }
                        }
                    };

                    if (m_pDecoder->bufferOf(insn.nXrefToRelative, &nTarget) == nBuffer) {
                        PATH taken = path;
                        taken.nPos = nTarget;
                        taken.nSide = nPresent;
                        taken.nSideSteps = 0;
                        sideConstants(&taken, nPresent);
                        listWork.append(taken);
                    }

                    sideConstants(&path, -nPresent);
                    path.nSide = -nPresent;
                    path.nSideSteps = 0;
                    path.nPos = nNext;
                    continue;
                }

                if (insn.bIsJmp) {
                    qint64 nTarget = 0;

                    if (((insn.relType == XDisasmAbstract::RELTYPE_JMP_UNCOND) || (insn.relType == XDisasmAbstract::RELTYPE_JMP)) &&
                        (m_pDecoder->bufferOf(insn.nXrefToRelative, &nTarget) == nBuffer)) {
                        path.nPos = nTarget;
                        continue;
                    }

                    // jmp reg: a switch dispatching to its cases (a check written as a small virtual machine); the cases follow
                    if (bMix && !sFirst.contains(QChar('[')) && (nFirst != -1)) {
                        const TRACE mix = _mixAfterDispatch(nBuffer, nNext, path.mapTracked);

                        if (mix.reaction == HelperCodeChecks::REACTION_HOSTILE) {
                            result = mix;
                            break;
                        }
                    }

                    // a tail call: the answer goes on, with the meaning it has here
                    if (!result.bReturned && path.mapTracked.contains(0)) {
                        result.bReturned = true;
                        result.nReturnedMeaning = (path.mapTracked.value(0) == POLARITY_NOT_MINUS_ONE) ? (qint32)POLARITY_UNKNOWN : path.mapTracked.value(0);
                    }

                    break;
                }

                const bool bReadsSecond = (nSecond != -1) && path.mapTracked.contains(nSecond);
                const bool bReadsFirst = (nFirst != -1) && path.mapTracked.contains(nFirst) && _readsFirstOperand(nOpcode) && !insn.sMnemonic.startsWith(QString("set"));
                const bool bReadsBase = (nOpcode == X86_INS_LEA) && (nBase != -1) && path.mapTracked.contains(nBase);
                const bool bReads = bReadsSecond || bReadsFirst || bReadsBase;
                const qint32 nReadRaw = bReadsFirst ? path.mapTracked.value(nFirst) : bReadsSecond ? path.mapTracked.value(nSecond) : bReadsBase ? path.mapTracked.value(nBase) : 0;
                const qint32 nReadPolarity = ((nReadRaw == POLARITY_NOT_MINUS_ONE) || (nReadRaw == POLARITY_MINUS_ONE)) ? POLARITY_UNKNOWN : nReadRaw;

                // "mov [esp + 0xC], ecx; call ...; mov ecx, [esp + 0xC]": the answer waits on the stack
                const bool bSlotLoad = m_input.bLinux && ((nOpcode == X86_INS_MOVZX) || (nOpcode == X86_INS_MOVSX) || (nOpcode == X86_INS_MOVSXD));

                if ((nBase != -1) && _isStackBase(nBase) && ((nOpcode == X86_INS_MOV) || bSlotLoad)) {
                    const qint64 nDisp = (insn.nDispSize > 0) ? _readSigned(m_pDecoder->bytes(nBuffer, path.nPos + insn.nDispOffset), (qint32)insn.nDispSize) : 0;
                    const qint64 nSlot = nDisp * 16 + nBase;

                    if (sFirst.contains(QChar('['))) {
                        if (bReadsSecond && !path.setAbsent.contains(nSecond)) {
                            path.mapSaved.insert(nSlot, path.mapTracked.value(nSecond));
                        } else if (m_input.bLinux && (path.nSide != 0) && (insn.nImmSize > 0)) {
                            path.mapSaved.insert(nSlot, (nImmediate != 0) ? path.nSide : -path.nSide);  // unoptimised: "found = 1;" in a variable
                        } else {
                            path.mapSaved.remove(nSlot);
                        }
                    } else if ((nFirst != -1) && path.mapSaved.contains(nSlot)) {
                        _forget(&path, nFirst);
                        path.mapTracked.insert(nFirst, path.mapSaved.value(nSlot));
                        path.setSeeded.insert(nFirst);  // good for a decision; a slot may be reused, so it is no proof of mixing
                        path.nPos = nNext;
                        continue;
                    }
                } else if ((nOpcode == X86_INS_PUSH) || (nOpcode == X86_INS_POP)) {
                    path.mapSaved.clear();
                }

                // unoptimised code tests the variable itself: "mov [rbp - 4], eax; cmp dword ptr [rbp - 4], 0"
                if (m_input.bLinux && !bReads && (nBase != -1) && _isStackBase(nBase) && sFirst.contains(QChar('[')) && (insn.nImmSize > 0) &&
                    ((nOpcode == X86_INS_CMP) || (nOpcode == X86_INS_TEST))) {
                    const qint64 nDisp = (insn.nDispSize > 0) ? _readSigned(m_pDecoder->bytes(nBuffer, path.nPos + insn.nDispOffset), (qint32)insn.nDispSize) : 0;
                    const qint64 nSlot = nDisp * 16 + nBase;

                    if (path.mapSaved.contains(nSlot)) {
                        const qint32 nSaved = path.mapSaved.value(nSlot);

                        if (nSaved == POLARITY_MINUS_ONE) {
                            (nImmediate == -1) ? _setFlags(&path, FLAGS_ZERO_TEST, POLARITY_INVERTED, false, 0) : _setFlags(&path, FLAGS_SIGN_TEST, 0, false, 0);
                        } else if ((nOpcode == X86_INS_TEST) || (nImmediate == 0)) {
                            _setFlags(&path, FLAGS_ZERO_TEST, nSaved, false, 0);
                        } else if (bTiming && (nImmediate > 0)) {
                            _setFlags(&path, FLAGS_THRESHOLD, 0, false, -1);
                        } else {
                            _setFlags(&path, FLAGS_OTHER, 0, false, 0);
                        }

                        path.nPos = nNext;
                        continue;
                    }
                }

                // ptrace: -1 or 0. Compared with -1, tested for zero or its sign, or turned into a yes / no
                if (nReadRaw == POLARITY_MINUS_ONE) {
                    const bool bConstantOne = (insn.nImmSize > 0) && (nImmediate == 1);
                    const qint32 nOther = (nSecond != -1) && (nSecond != nFirst) ? (bReadsFirst ? nSecond : nFirst) : -1;
                    const bool bMinusOne = ((insn.nImmSize > 0) && (nImmediate == -1)) || ((insn.nImmSize == 0) && (nOther != -1) && (path.mapValues.value(nOther) == -1));
                    qint32 nInto = POLARITY_UNKNOWN;

                    if (nOpcode == X86_INS_CMP) {
                        bMinusOne ? _setFlags(&path, FLAGS_ZERO_TEST, POLARITY_INVERTED, false, 0) : _setFlags(&path, FLAGS_SIGN_TEST, 0, false, 0);
                        path.nPos = nNext;
                        continue;
                    } else if ((nOpcode == X86_INS_TEST) || ((nOpcode == X86_INS_OR) && (nFirst == nSecond))) {
                        _setFlags(&path, FLAGS_SIGN_TEST, 0, false, 0);
                        path.nPos = nNext;
                        continue;
                    } else if ((nOpcode == X86_INS_NOT) || (nOpcode == X86_INS_INC) || ((nOpcode == X86_INS_ADD) && bConstantOne)) {
                        nInto = POLARITY_INVERTED;
                    } else if ((nOpcode == X86_INS_NEG) || (nOpcode == X86_INS_SHR) || (nOpcode == X86_INS_SAR) || (nOpcode == X86_INS_AND)) {
                        nInto = POLARITY_NORMAL;
                    }

                    // "answer + 0x42": still one value without a debugger and another with one, for data it is mixed into
                    if (((nOpcode == X86_INS_ADD) || (nOpcode == X86_INS_SUB) || (nOpcode == X86_INS_XOR)) && (insn.nImmSize > 0) && (nInto == POLARITY_UNKNOWN) && bReadsFirst) {
                        _forget(&path, nFirst);
                        _setFlags(&path, FLAGS_OTHER, 0, false, 0);
                        path.nPos = nNext;
                        continue;
                    }

                    if ((nInto != POLARITY_UNKNOWN) && bReadsFirst) {
                        path.mapTracked.insert(nFirst, nInto);
                        _forget(&path, nFirst);
                        _setFlags(&path, (nOpcode == X86_INS_NOT) ? FLAGS_NONE : FLAGS_ZERO_TEST, nInto, false, 0);
                        path.nPos = nNext;
                        continue;
                    }
                }

                // GetFileAttributes: -1 when the file is not there. "cmp eax, -1" tests it, "add eax, 1" / "inc eax" turns it
                // into an ordinary yes / no
                if (nReadRaw == POLARITY_NOT_MINUS_ONE) {
                    const bool bPlusOne = ((nOpcode == X86_INS_ADD) && (insn.nImmSize > 0) && (nImmediate == 1)) || (nOpcode == X86_INS_INC);

                    if ((nOpcode == X86_INS_CMP) && (insn.nImmSize > 0) && (nImmediate == -1)) {
                        _setFlags(&path, FLAGS_ZERO_TEST, POLARITY_NORMAL, false, 0);
                        path.nPos = nNext;
                        continue;
                    }

                    if (bPlusOne && (nFirst != -1)) {
                        path.mapTracked.insert(nFirst, POLARITY_NORMAL);
                        _forget(&path, nFirst);
                        _setFlags(&path, FLAGS_ZERO_TEST, POLARITY_NORMAL, false, 0);
                        path.nPos = nNext;
                        continue;
                    }
                }

                // only the second operand holds the answer: "cmp limit, diff" / "sbb 0, diff_high" (limit - diff: a borrow means
                // more time than the limit)
                const bool bOnlySecond = bReadsSecond && !((nFirst != -1) && path.mapTracked.contains(nFirst));

                if ((nOpcode == X86_INS_CMP) || (nOpcode == X86_INS_TEST)) {
                    // what the answer is compared with: an immediate, or a register holding a known constant ("xor eax, eax;
                    // cmp rdx, rax" is a test against zero; "mov ecx, 500; cmp ecx, eax" a limit)
                    const qint32 nOther = bOnlySecond ? _family(sFirst) : nSecond;
                    const bool bKnown = (insn.nImmSize > 0) || path.mapValues.contains(nOther);
                    const qint64 nCompared = (insn.nImmSize > 0) ? nImmediate : path.mapValues.value(nOther, -1);

                    if (path.bWaitingForName && !bReads && (nBase != -1) && (nBase == path.nNameRegister) && (insn.nImmSize == 0)) {
                        // the code compares the name by itself (an inlined strcmp reads it through its register: "mov dl, [eax];
                        // cmp dl, [ecx]; jne different"): different is "not found"
                        _setFlags(&path, FLAGS_ZERO_TEST, -nStartPolarity, false, 0);
                        path.bWaitingForName = false;
                    } else if (!bReads) {
                        _setFlags(&path, FLAGS_NONE, 0, false, 0);
                    } else if ((nOpcode == X86_INS_TEST) || (bKnown && ((nCompared == 0) || (nCompared == -1)))) {
                        // against 0, or against -1 (GetFileAttributes' "not found"): a test of the answer itself
                        _setFlags(&path, FLAGS_ZERO_TEST, nReadPolarity, false, 0);
                    } else if (!bTiming && bKnown && (nCompared == 1) && !bOnlySecond) {
                        // "cmp eax, 1": equal is yes, a borrow is no
                        _setFlags(&path, FLAGS_ZERO_TEST, -nReadPolarity, false, -nReadPolarity);
                    } else if (bTiming && bKnown && (nCompared > 0)) {
                        // cmp diff, limit: a borrow means less time; cmp limit, diff: a borrow means more time
                        _setFlags(&path, FLAGS_THRESHOLD, 0, bOnlySecond, bOnlySecond ? 1 : -1);
                    } else {
                        _setFlags(&path, FLAGS_OTHER, 0, false, 0);
                    }

                    path.nPos = nNext;
                    continue;
                }

                if (insn.sMnemonic.startsWith(QString("set")) && (path.flags != FLAGS_NONE) && (nFirst != -1)) {
                    path.mapTracked.insert(nFirst, _setPolarity(insn.sMnemonic, path));  // the answer as 0 / 1
                    _forget(&path, nFirst);
                    path.nPos = nNext;
                    continue;
                }

                // "cmove r12d, edi" with edi = 1: the constant is the answer when the condition is
                if (insn.sMnemonic.startsWith(QString("cmov")) && (path.flags != FLAGS_NONE) && (nFirst != -1) && (nSecond != -1) && path.mapValues.contains(nSecond)) {
                    const qint32 nCondition = _condition(insn.sMnemonic.mid(4), path);
                    const qint32 nPolarity = (path.mapValues.value(nSecond) != 0) ? nCondition : -nCondition;
                    _forget(&path, nFirst);
                    path.mapTracked.insert(nFirst, nPolarity);
                    path.nPos = nNext;
                    continue;
                }

                // "sbb reg, reg": the carry as 0 / -1 (the compiler's "limit < diff")
                if ((nOpcode == X86_INS_SBB) && (nFirst != -1) && (nFirst == nSecond) && (path.flags != FLAGS_NONE)) {
                    path.mapTracked.insert(nFirst, path.nCarry);
                    _forget(&path, nFirst);
                    _setFlags(&path, FLAGS_ZERO_TEST, path.nCarry, false, path.nCarry);
                    path.nPos = nNext;
                    continue;
                }

                // the answer (or a mask made from it: "-found & 0x5A") mixed into other data inside a loop: a result that
                // quietly goes wrong under a debugger, like a key check
                // (not once the debugger side broke into the debugger: that is a debug helper, whatever is computed later)
                if (bMix && (helper.reaction == HelperCodeChecks::REACTION_NONE) && bReadsSecond && !path.setSeeded.contains(nSecond) && (path.mapTracked.value(nSecond) != POLARITY_UNKNOWN) && ((nOpcode == X86_INS_XOR) || (nOpcode == X86_INS_ADD) || (nOpcode == X86_INS_SUB)) &&
                    !((nFirst != -1) && path.mapTracked.contains(nFirst)) && (nFirst != nSecond) && _insideLoop(nBuffer, path.nPos)) {
                    result = {HelperCodeChecks::REACTION_HOSTILE, nAddress, QString("mixes the answer into data"), false};
                    break;
                }

                if ((nFirst != -1) && _writes(insn, nFirst)) {
                    const bool bSelfClear = ((nOpcode == X86_INS_XOR) || (nOpcode == X86_INS_SUB)) && (nFirst == nSecond);
                    const bool bConstant = (nOpcode == X86_INS_MOV) && (insn.nImmSize > 0) && !sSecond.contains(QChar('['));
                    const bool bCopy = (nOpcode == X86_INS_MOV) || (nOpcode == X86_INS_MOVZX) || (nOpcode == X86_INS_MOVSX) || (nOpcode == X86_INS_MOVSXD) ||
                                       (nOpcode == X86_INS_LEA);

                    if (bReads && !bSelfClear) {
                        // copies, masks and shifts keep what the value means; "xor reg, 1" turns it round; sums lose it
                        qint32 nPolarity = POLARITY_UNKNOWN;

                        if (bCopy) {
                            nPolarity = nReadRaw;  // a copy keeps even the "not -1" meaning
                        } else if ((nOpcode == X86_INS_AND) && bReadsFirst && bReadsSecond) {
                            // "and cl, al": non-zero only when both are, so it keeps the one meaning that is known
                            const qint32 nA = path.mapTracked.value(nFirst);
                            const qint32 nB = path.mapTracked.value(nSecond);
                            nPolarity = (nA == nB) ? nA : (nA == POLARITY_UNKNOWN) ? nB : (nB == POLARITY_UNKNOWN) ? nA : POLARITY_UNKNOWN;
                            nPolarity = ((nPolarity == POLARITY_NOT_MINUS_ONE) || (nPolarity == POLARITY_MINUS_ONE)) ? POLARITY_UNKNOWN : nPolarity;
                        } else if ((nOpcode == X86_INS_NEG) || (nOpcode == X86_INS_AND) || (nOpcode == X86_INS_SBB) || (nOpcode == X86_INS_SHL) ||
                            (nOpcode == X86_INS_ROL)) {
                            nPolarity = nReadPolarity;
                        } else if ((nOpcode == X86_INS_XOR) && (insn.nImmSize > 0) && (nImmediate == 1)) {
                            nPolarity = -nReadPolarity;
                        } else if ((nOpcode == X86_INS_OR) && bReadsFirst && bReadsSecond && (path.mapTracked.value(nFirst) == path.mapTracked.value(nSecond))) {
                            nPolarity = nReadPolarity;
                        } else if ((nOpcode == X86_INS_OR) && !bReadsFirst && bReadsSecond && (nFirst != nSecond) && _insideLoop(nBuffer, path.nPos)) {
                            // "found |= (strcmp(...) == 0)" in a loop over names or processes: any of the same question
                            nPolarity = path.mapTracked.value(nSecond);
                        }

                        path.mapTracked.insert(nFirst, nPolarity);
                    } else {
                        path.mapTracked.remove(nFirst);
                    }

                    path.setSeeded.remove(nFirst);
                    path.setAbsent.remove(nFirst);

                    if (bCopy && (nSecond != -1) && path.setAbsent.contains(nSecond)) {
                        path.setAbsent.insert(nFirst);
                    }

                    if (bConstant || bSelfClear) {
                        path.setConstants.insert(nFirst);
                    } else {
                        path.setConstants.remove(nFirst);
                    }

                    // a known value: a constant, a register cleared, or one of them counted up or down ("xor eax, eax; inc eax")
                    const bool bStep = ((nOpcode == X86_INS_INC) || (nOpcode == X86_INS_DEC)) && path.mapValues.contains(nFirst);
                    const bool bOrConstant = (nOpcode == X86_INS_OR) && (insn.nImmSize > 0) && (nImmediate != 0);  // "sbb eax, eax; or eax, 1": -1 or 1
                    const bool bKnownValue = bConstant || bSelfClear || bStep || bOrConstant;
                    const qint64 nValue = (bConstant || bOrConstant) ? nImmediate : (bStep ? (path.mapValues.value(nFirst) + ((nOpcode == X86_INS_INC) ? 1 : -1)) : 0);

                    if (bKnownValue) {
                        path.mapValues.insert(nFirst, nValue);
                    } else {
                        path.mapValues.remove(nFirst);
                    }

                    // "if (FindWindowA(...)) return 1;": a constant set right after a decision is the answer, with a known meaning
                    if (bKnownValue && (path.nSide != 0)) {
                        path.mapTracked.insert(nFirst, (nValue != 0) ? path.nSide : -path.nSide);

                        if (path.nSide < 0) {
                            path.setAbsent.insert(nFirst);
                        }
                    }

                    // arithmetic sets the flags from its result: "and reg, mask" / "or reg, reg" test it against zero, "neg reg"
                    // also sets the carry when it was not zero, "sub / sbb limit, diff" is a threshold compare
                    if (_setsFlags(nOpcode)) {
                        const qint32 nResult = path.mapTracked.value(nFirst, POLARITY_UNKNOWN);

                        if (m_input.bLinux && bTiming && bReads && (nOpcode == X86_INS_SBB) && (path.flags == FLAGS_THRESHOLD)) {
                            // the upper half of a 64-bit limit: the compare goes on
                        } else if (!bReads || bSelfClear) {
                            _setFlags(&path, FLAGS_NONE, 0, false, 0);
                        } else if ((nOpcode == X86_INS_AND) || (nOpcode == X86_INS_OR)) {
                            _setFlags(&path, FLAGS_ZERO_TEST, nResult, false, 0);
                        } else if (nOpcode == X86_INS_NEG) {
                            _setFlags(&path, FLAGS_ZERO_TEST, nResult, false, nResult);
                        } else if (((nOpcode == X86_INS_SUB) || (nOpcode == X86_INS_SBB)) && bOnlySecond && bTiming) {
                            _setFlags(&path, FLAGS_THRESHOLD, 0, true, 1);
                        } else {
                            _setFlags(&path, FLAGS_OTHER, 0, false, 0);
                        }
                    }
                }

                if (path.mapTracked.isEmpty() && path.mapSaved.isEmpty() && (path.flags == FLAGS_NONE) && !bPendingOutput && !path.bWaitingForName && (path.nSide == 0)) {
                    break;
                }

                path.nPos = nNext;
            }
        }

        if (bReturnedExplicit) {
            result.bReturned = true;
            result.nReturnedMeaning = nReturnedExplicit;
        } else if (bReturnedGuess) {
            result.bReturned = true;
            result.nReturnedMeaning = POLARITY_NORMAL;
        }

        if (result.reaction == HelperCodeChecks::REACTION_NONE) {
            const bool bReturned = result.bReturned;
            const qint32 nReturnedMeaning = result.nReturnedMeaning;
            result = helper;
            result.bReturned = bReturned;
            result.nReturnedMeaning = nReturnedMeaning;
        }

        return result;
    }

    // after a switch's "jmp reg" the cases follow in the code. The answer, kept in a register that survives calls, mixed into
    // other data in one of them inside a loop is the same tell as without the switch (the crackme's key check). A register
    // that is simply overwritten (mov / lea) on the way no longer holds the answer
    TRACE _mixAfterDispatch(qint32 nBuffer, qint64 nPos, const QHash<qint32, qint32> &mapTracked)
    {
        static const QSet<qint32> setSaved64 = {3, 5, 6, 7, 12, 13, 14, 15};  // rbx, rbp, rsi, rdi, r12-r15
        static const QSet<qint32> setSaved32 = {3, 5, 6, 7};                  // ebx, ebp, esi, edi
        static const QSet<qint32> setSavedLinux = {3, 5, 12, 13, 14, 15};
        const QSet<qint32> &setSaved = !m_input.bIs64 ? setSaved32 : m_input.bLinux ? setSavedLinux : setSaved64;
        QSet<qint32> setKept;
        TRACE result;

        for (QHash<qint32, qint32>::const_iterator iter = mapTracked.constBegin(); iter != mapTracked.constEnd(); ++iter) {
            if (setSaved.contains(iter.key())) {
                setKept.insert(iter.key());
            }
        }

        qint64 nCurrent = nPos;

        while (!setKept.isEmpty() && (nCurrent < nPos + N_DISPATCH_SWEEP)) {
            const XDisasmAbstract::DISASM_RESULT insn = m_pDecoder->at(nBuffer, nCurrent);

            if (!insn.bIsValid) {
                break;
            }

            const quint32 nOpcode = insn.nOpcode;
            const QString sSecond = _secondOperand(insn);
            const qint32 nFirst = _firstOperand(insn).contains(QChar('[')) ? -1 : _family(_firstOperand(insn));
            const qint32 nSecond = sSecond.contains(QChar('[')) ? -1 : _family(sSecond);

            if (((nOpcode == X86_INS_XOR) || (nOpcode == X86_INS_ADD) || (nOpcode == X86_INS_SUB)) && setKept.contains(nSecond) && (nFirst != nSecond) &&
                !setKept.contains(nFirst) && _insideLoop(nBuffer, nCurrent)) {
                result = {HelperCodeChecks::REACTION_HOSTILE, _address(nBuffer, nCurrent), QString("mixes the answer into data"), false};
                break;
            }

            if (((nOpcode == X86_INS_MOV) || (nOpcode == X86_INS_LEA) || (nOpcode == X86_INS_MOVZX)) && (nFirst != -1) && !setKept.contains(nSecond)) {
                setKept.remove(nFirst);
            }

            nCurrent += insn.nSize;
        }

        return result;
    }

    // a getter returned the answer: what its callers do with it decides (one level). The function's start is the closest
    // call target before the check; nMeaning: what the returned value means
    void _callers(XADDR nSite, bool bMix, qint32 nMeaning, TRACE *pResult)
    {
        QList<XADDR>::const_iterator iter = std::upper_bound(m_listEntries.constBegin(), m_listEntries.constEnd(), nSite);

        if (iter == m_listEntries.constBegin()) {
            return;
        }

        const XADDR nEntry = *(--iter);

        if (nSite - nEntry > (XADDR)N_WRAPPER_MAX) {
            return;
        }

        const QList<QPair<qint32, qint64>> listCallers = m_mapCallers.value(nEntry);
        TRACE best;

        for (qint32 i = 0; (i < listCallers.count()) && (i < N_CALLERS_MAX); i++) {
            const XDisasmAbstract::DISASM_RESULT call = m_pDecoder->at(listCallers.at(i).first, listCallers.at(i).second);

            if (!call.bIsValid || (call.relType != XDisasmAbstract::RELTYPE_CALL) || (call.nXrefToRelative != nEntry)) {
                continue;
            }

            const TRACE caller = _follow(listCallers.at(i).first, listCallers.at(i).second + call.nSize, ORIGIN_REGISTER, {0}, bMix, nMeaning, false);

            if ((caller.reaction == HelperCodeChecks::REACTION_HOSTILE) ||
                ((caller.reaction == HelperCodeChecks::REACTION_HELPER) && (best.reaction == HelperCodeChecks::REACTION_NONE))) {
                best = caller;
            }
        }

        if (best.reaction != HelperCodeChecks::REACTION_NONE) {
            pResult->reaction = best.reaction;
            pResult->nAt = best.nAt;
            pResult->sHow = best.sHow + QString(" (in the caller)");
            pResult->bOnlyQuits = best.bOnlyQuits;
        }
    }

    const HelperCodeChecks::INPUT &m_input;
    DECODER *m_pDecoder;
    const QHash<XADDR, QString> &m_mapThunks;
    const QHash<XADDR, QList<QPair<qint32, qint64>>> &m_mapCallers;
    const QHash<XADDR, QString> &m_mapCallSites;  // call instruction -> the known function it calls (also "call rbx")
    QList<XADDR> m_listEntries;
};

}  // namespace

// the constant an argument has at the call, -1 when the code does not show one. The instructions before the call are
// followed forward with the register values they make known: mov reg, n / xor reg, reg / mov reg, reg2 / lea reg, [reg2 + n]
// (compilers build small constants from a register that holds zero), and what is pushed or written to [esp + n] (x86)
// listRegisters: Linux, where the arguments are (x86-64: rdi, rsi, rdx, rcx; the kernel's own registers for a system call)
static qint64 _argument(DECODER *pDecoder, bool bIs64, qint32 nBuffer, qint64 nCallPos, qint32 nArgument, const QList<qint32> &listRegisters = QList<qint32>())
{
    static const qint32 anRegisters[4] = {1, 2, 8, 9};  // x64: rcx, rdx, r8, r9
    const bool bLinux = !listRegisters.isEmpty();

    if ((nArgument < 0) || (bIs64 && (nArgument > 3)) || (bLinux && (nArgument >= listRegisters.count()))) {
        return -1;
    }

    const QList<XDisasmAbstract::DISASM_RESULT> listBefore = pDecoder->before(nBuffer, nCallPos, N_ARGUMENT_WINDOW);
    QHash<qint32, qint64> mapKnown;  // register family -> value
    QList<qint64> listPushed;        // x86: pushed values in order (-1: unknown)
    QHash<qint64, qint64> mapStack;  // x86: [esp + n] -> value
    qint64 nPos = nCallPos;

    for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
        nPos -= insn.nSize;
    }

    for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
        const qint64 nImmediate = ((insn.nImmSize > 0) && (insn.nImmSize <= 8)) ? _readSigned(pDecoder->bytes(nBuffer, nPos + insn.nImmOffset), (qint32)insn.nImmSize) : 0;
        const qint64 nDisp = (insn.nDispSize > 0) ? _readSigned(pDecoder->bytes(nBuffer, nPos + insn.nDispOffset), (qint32)insn.nDispSize) : 0;
        const bool bMemory = insn.sOperands.contains(QChar('['));
        nPos += insn.nSize;

        if (insn.bIsRet || (insn.nOpcode == X86_INS_JMP)) {
            // what follows is reached from elsewhere, with other values; only a jump to a place before the call goes on
            const XADDR nTarget = insn.bIsRet ? 0 : insn.nXrefToRelative;
            const XADDR nHere = insn.nAddress + insn.nSize;

            if ((nTarget < nHere) || (nTarget > nHere + (XADDR)(nCallPos - nPos))) {
                mapKnown.clear();
            }
        }

        if (insn.bIsCall || insn.bIsRet || insn.bIsJmp) {
            // a call changes the scratch registers and consumes its arguments (GetCurrentProcess() & co. take none: their
            // result is often the last argument pushed for the call that follows)
            for (qint32 nFamily : ((bIs64 && bLinux) ? QList<qint32>({0, 1, 2, 6, 7, 8, 9, 10, 11}) : bIs64 ? QList<qint32>({0, 1, 2, 8, 9, 10, 11}) : QList<qint32>({0, 1, 2}))) {
                mapKnown.remove(nFamily);
            }

            if (!insn.bIsCall || (_functions().value(pDecoder->importOf(insn)).role != ROLE_NO_ARGUMENTS)) {
                listPushed.clear();
                mapStack.clear();
            }

            continue;
        }

        if (insn.nOpcode == X86_INS_PUSH) {
            const qint32 nSource = _family(insn.sOperands);
            listPushed.append((insn.nImmSize > 0) ? nImmediate : mapKnown.value(nSource, -1));
            mapStack.clear();
            continue;
        }

        if ((insn.nOpcode == X86_INS_MOV) && _firstOperand(insn).contains(QChar('[')) && (_memoryBase(insn) == 4)) {
            const qint32 nSource = _family(_secondOperand(insn));
            mapStack.insert(nDisp, (insn.nImmSize > 0) ? nImmediate : mapKnown.value(nSource, -1));  // mov [esp + n], value
            continue;
        }

        const qint32 nDestination = _family(_firstOperand(insn));

        if ((nDestination == -1) || !_writes(insn, nDestination)) {
            continue;
        }

        const qint32 nSource = _family(_secondOperand(insn));
        qint64 nValue = -1;

        if (bLinux && (insn.nOpcode == X86_INS_POP)) {
            nValue = listPushed.isEmpty() ? -1 : listPushed.takeLast();  // push 101; pop rax
        } else if ((insn.nOpcode == X86_INS_MOV) && !bMemory) {
            nValue = (insn.nImmSize > 0) ? nImmediate : mapKnown.value(nSource, -1);

            // "mov ecx, 0xDEADBEEF": a 32-bit register takes the constant as it is (only "mov rcx, -1" stays not known)
            const QString sDestination = _firstOperand(insn);

            if ((insn.nImmSize == 4) && (nValue < 0) && (sDestination.startsWith(QChar('e')) || sDestination.endsWith(QChar('d')))) {
                nValue &= 0xFFFFFFFF;
            }
        } else if ((insn.nOpcode == X86_INS_XOR) && (nSource == nDestination)) {
            nValue = 0;
        } else if ((insn.nOpcode == X86_INS_LEA) && (_memoryBase(insn) != -1) && mapKnown.contains(_memoryBase(insn))) {
            nValue = mapKnown.value(_memoryBase(insn)) + nDisp;
        }

        if (nValue >= 0) {
            mapKnown.insert(nDestination, nValue & 0xFFFFFFFF);
        } else {
            mapKnown.remove(nDestination);
        }
    }

    if (bLinux) {
        return mapKnown.value(listRegisters.at(nArgument), -1);
    }

    if (bIs64) {
        return mapKnown.value(anRegisters[nArgument], -1);
    }

    // GCC writes [esp + 4*N] (after its prologue's pushes, which are no arguments)
    if (mapStack.contains(4 * nArgument)) {
        return mapStack.value(4 * nArgument);
    }

    // stdcall: pushed last to first, so argument N is the (N+1)-th push from the call
    if (nArgument < listPushed.count()) {
        return listPushed.at(listPushed.count() - 1 - nArgument);
    }

    return -1;
}

// the process handle an NtQueryInformationProcess call asks about is one the program opened, not its own: a debugger check
// protects itself and so asks about the current process (the pseudo-handle -1, from GetCurrentProcess or materialised
// inline). A handle loaded from a local variable is one the program opened (OpenProcess): it asks whether SOME OTHER process is
// debugged - what COM does for a server it activates (rpcss' CProcess::IsBeingDebugged), not anti-debug.
// True only when the handle is positively a stored handle; a handle not known keeps the benefit of the doubt (a real check).
// Unoptimized code stores its own handle too: the caller makes sure the program opens processes at all, and a handle to
// itself anywhere in front of the call means a real check
static bool _queriesOtherProcess(DECODER *pDecoder, bool bIs64, qint32 nBuffer, qint64 nCallPos)
{
    // a global variable can hold the handle to itself, stored long before: only the function's own variables count
    auto isLocal = [](const QString &sOperand) {
        static const QRegularExpression regExpStack("\\[[re](sp|bp)\\b", QRegularExpression::CaseInsensitiveOption);
        return sOperand.contains(regExpStack);
    };

    enum ORG { ORG_UNKNOWN = 0, ORG_MEMORY, ORG_IMMEDIATE, ORG_COPY, ORG_ADDRESS };
    const QList<XDisasmAbstract::DISASM_RESULT> listBefore = pDecoder->before(nBuffer, nCallPos, N_ARGUMENT_WINDOW);
    QHash<qint32, QPair<qint32, qint32>> mapOrigin;  // register family -> (kind, the source family when a copy)
    qint32 nLastPush = ORG_UNKNOWN;                  // x86: the origin of the value pushed last (argument 0: the handle)
    qint64 nPos = nCallPos;

    for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
        nPos -= insn.nSize;
    }

    for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
        const qint64 nImmediate = ((insn.nImmSize > 0) && (insn.nImmSize <= 8)) ? _readSigned(pDecoder->bytes(nBuffer, nPos + insn.nImmOffset), (qint32)insn.nImmSize) : 0;
        const quint32 nOpcode = insn.nOpcode;
        nPos += insn.nSize;

        if (insn.bIsCall) {
            // the scratch registers are lost
            for (qint32 nFamily : (bIs64 ? QList<qint32>({0, 1, 2, 8, 9, 10, 11}) : QList<qint32>({0, 1, 2}))) {
                mapOrigin.remove(nFamily);
            }

            if (pDecoder->asksForOwnProcess(insn)) {
                return false;
            }

            continue;
        }

        if (insn.bIsJmp || insn.bIsRet) {
            mapOrigin.clear();
            continue;
        }

        if ((nOpcode == X86_INS_MOV) && (insn.nImmSize > 0) && (nImmediate == -1)) {
            return false;  // the handle to itself, written out
        }

        if (nOpcode == X86_INS_PUSH) {
            const qint32 nSource = _family(insn.sOperands);
            nLastPush = (insn.nImmSize > 0) ? ORG_IMMEDIATE : (nSource != -1) ? mapOrigin.value(nSource, {ORG_UNKNOWN, 0}).first : isLocal(insn.sOperands) ? ORG_MEMORY : ORG_UNKNOWN;
            continue;
        }

        const QString sFirst = _firstOperand(insn);
        const qint32 nDst = sFirst.contains(QChar('[')) ? -1 : _family(sFirst);

        if ((nDst == -1) || !_writes(insn, nDst)) {
            continue;
        }

        const QString sSecond = _secondOperand(insn);
        const qint32 nSrc = sSecond.contains(QChar('[')) ? -1 : _family(sSecond);

        if ((nOpcode == X86_INS_XOR) && (nSrc == nDst)) {
            mapOrigin.insert(nDst, {ORG_IMMEDIATE, 0});
        } else if (nOpcode == X86_INS_LEA) {
            mapOrigin.insert(nDst, {ORG_ADDRESS, 0});
        } else if ((nOpcode == X86_INS_MOV) && sSecond.contains(QChar('['))) {
            mapOrigin.insert(nDst, {isLocal(sSecond) ? ORG_MEMORY : ORG_UNKNOWN, 0});
        } else if ((nOpcode == X86_INS_MOV) && (insn.nImmSize > 0)) {
            mapOrigin.insert(nDst, {ORG_IMMEDIATE, 0});
        } else if ((nOpcode == X86_INS_MOV) && (nSrc != -1)) {
            mapOrigin.insert(nDst, {ORG_COPY, nSrc});
        } else if ((nOpcode == X86_INS_OR) && (insn.nImmSize > 0) && (nImmediate == -1)) {
            mapOrigin.insert(nDst, {ORG_IMMEDIATE, 0});  // or reg, -1: GetCurrentProcess inlined
        } else {
            mapOrigin.remove(nDst);
        }
    }

    // resolve the handle's origin, following register copies (rcx holds argument 0 on x64; x86 pushes it last)
    qint32 nOrigin = ORG_UNKNOWN;

    if (bIs64) {
        qint32 nFamily = 1;

        for (qint32 i = 0; i < 8; i++) {
            const QPair<qint32, qint32> org = mapOrigin.value(nFamily, {ORG_UNKNOWN, 0});

            if (org.first != ORG_COPY) {
                nOrigin = org.first;
                break;
            }

            nFamily = org.second;
        }
    } else {
        nOrigin = nLastPush;
    }

    return (nOrigin == ORG_MEMORY);
}

// NtGlobalFlag is a debugger check when the code tests the heap-debug flags a debugger sets (FLG_HEAP_ENABLE_TAIL_CHECK,
// FREE_CHECK, VALIDATE_PARAMETERS: mask 0x70). The Universal C runtime reads it too, but shifts out the Application
// Verifier bit (shr 8; and 1): that is no check
static bool _testsHeapFlags(DECODER *pDecoder, qint32 nBuffer, qint64 nPos, const XDisasmAbstract::DISASM_RESULT &read)
{
    auto heapMask = [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nInsnPos) -> bool {
        const qint64 nImmediate = (insn.nImmSize > 0) ? _readSigned(pDecoder->bytes(nBuffer, nInsnPos + insn.nImmOffset), (qint32)insn.nImmSize) : 0;
        return (nImmediate & 0x70) != 0;
    };

    const quint32 nOpcode = read.nOpcode;

    if ((nOpcode == X86_INS_TEST) || (nOpcode == X86_INS_AND) || (nOpcode == X86_INS_CMP)) {
        return heapMask(read, nPos);  // test dword ptr [peb + 0xbc], 0x70
    }

    const qint32 nFamily = _family(_firstOperand(read));
    qint64 nCurrent = nPos + read.nSize;

    for (qint32 i = 0; (i < 6) && (nFamily != -1); i++) {
        const XDisasmAbstract::DISASM_RESULT insn = pDecoder->at(nBuffer, nCurrent);

        if (!insn.bIsValid || insn.bIsRet || insn.bIsCall || insn.bIsJmp) {
            break;
        }

        if (_family(_firstOperand(insn)) == nFamily) {
            const quint32 nNext = insn.nOpcode;

            if ((nNext == X86_INS_TEST) || (nNext == X86_INS_AND) || (nNext == X86_INS_CMP)) {
                return heapMask(insn, nCurrent);
            }

            if (_writes(insn, nFamily)) {
                break;  // shifted, moved over...: some other use of the flags
            }
        }

        nCurrent += insn.nSize;
    }

    return false;
}

// where the kernel takes the arguments of a system call: rdi, rsi, rdx, r10, r8, r9 (x86: ebx, ecx, edx, esi, edi)
static QList<qint32> _kernelRegisters(bool bIs64)
{
    return bIs64 ? QList<qint32>({7, 6, 2, 10, 8, 9}) : QList<qint32>({3, 1, 2, 6, 7});
}

// Linux: calls of the kernel ("syscall", "int 0x80"), by their number. A small function around one is that function itself
// (static programs without symbols), and so is a function that always ends in exit
static void _addSystemCalls(const HelperCodeChecks::INPUT &input, DECODER *pDecoder, QList<CALL> *pListCalls, QHash<XADDR, QString> *pMapThunks,
                            const QHash<XADDR, QList<QPair<qint32, qint64>>> &mapCallers)
{
    static const QHash<qint64, QString> map64 = {{101, "ptrace"}, {60, "_exit"}, {231, "exit_group"}, {157, "prctl"}, {110, "getppid"}, {57, "fork"}, {58, "vfork"}, {56, "clone"},
                                                 {59, "execve"}, {228, "clock_gettime"}, {96, "gettimeofday"}, {10, "mprotect"}, {9, "mmap"}, {62, "kill"}};
    static const QHash<qint64, QString> map32 = {{26, "ptrace"}, {1, "_exit"}, {252, "exit_group"}, {172, "prctl"}, {64, "getppid"}, {2, "fork"}, {190, "vfork"}, {120, "clone"},
                                                 {11, "execve"}, {265, "clock_gettime"}, {78, "gettimeofday"}, {125, "mprotect"}, {192, "mmap"}, {37, "kill"}};
    const QHash<qint64, QString> &mapNumbers = input.bIs64 ? map64 : map32;
    QList<XADDR> listEntries = mapCallers.keys();
    std::sort(listEntries.begin(), listEntries.end());
    QHash<XADDR, QString> mapKernel;  // the instruction -> what it asks for
    QHash<XADDR, QString> mapNamed;

    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const HelperCodeChecks::CODE &code = input.listCode.at(b);
        const char *pData = code.baData.constData();

        for (qint64 n = 1; n + 2 <= code.baData.size() - N_PAD; n++) {
            const bool bCall = input.bIs64 ? (((quint8)pData[n] == 0x0F) && ((quint8)pData[n + 1] == 0x05))
                                            : ((((quint8)pData[n] == 0xCD) && ((quint8)pData[n + 1] == 0x80)) || (memcmp(pData + n, "\x65\xFF\x15\x10\0\0\0", 7) == 0));

            if (!bCall || pDecoder->before(b, n, 32).isEmpty()) {
                continue;
            }

            const QString sName = mapNumbers.value(_argument(pDecoder, input.bIs64, b, n, 0, {0}));

            if (sName.isEmpty()) {
                continue;
            }

            const XADDR nAddress = code.nAddress + n;
            mapKernel.insert(nAddress, sName);
            QList<XADDR>::const_iterator iter = std::upper_bound(listEntries.constBegin(), listEntries.constEnd(), nAddress);
            const XADDR nEntry = (iter != listEntries.constBegin()) ? *(--iter) : 0;
            const bool bPassesOn = nEntry && (nAddress - nEntry <= (XADDR)N_STUB_MAX) &&
                                   (_argument(pDecoder, input.bIs64, b, n, 0, _kernelRegisters(input.bIs64)) == -1);

            if (bPassesOn && !pMapThunks->contains(nEntry)) {
                mapNamed.insert(nEntry, sName);
            } else if (!bPassesOn) {
                pListCalls->append({sName, b, n});
            }
        }
    }

    // functions that never return: straight on to an exit, or to a function that never returns
    for (qint32 nRound = 0; nRound < 3; nRound++) {
        QHash<XADDR, QString> mapFound;

        for (XADDR nEntry : listEntries) {
            qint64 nPos = 0;
            const qint32 nBuffer = (input.bDynamic || mapNamed.contains(nEntry) || pMapThunks->contains(nEntry)) ? -1 : pDecoder->bufferOf(nEntry, &nPos);
            XADDR nFurthest = 0;  // the furthest place a branch leads to

            for (qint32 i = 0; (nBuffer != -1) && (i < N_LOOP_LOOKAHEAD); i++) {
                const XDisasmAbstract::DISASM_RESULT insn = pDecoder->at(nBuffer, nPos);
                const XADDR nAddress = input.listCode.at(nBuffer).nAddress + nPos;

                if (!insn.bIsValid || insn.bIsRet) {
                    break;
                }

                const QString sName = mapKernel.contains(nAddress) ? mapKernel.value(nAddress)
                                      : (insn.relType != XDisasmAbstract::RELTYPE_NONE) && !insn.bIsCondJmp && (insn.relType != XDisasmAbstract::RELTYPE_JMP_COND)
                                          ? mapNamed.value(insn.nXrefToRelative, pMapThunks->value(insn.nXrefToRelative))
                                          : QString();

                if ((nFurthest <= nAddress) && ((sName == QString("exit")) || (sName == QString("_exit")) || (sName == QString("exit_group")))) {
                    mapFound.insert(nEntry, "exit");
                    break;
                }

                if (insn.bIsJmp && !insn.bIsCondJmp && (insn.relType != XDisasmAbstract::RELTYPE_JMP_COND)) {
                    break;
                }

                if ((insn.relType == XDisasmAbstract::RELTYPE_JMP_COND) || insn.bIsCondJmp) {
                    nFurthest = qMax(nFurthest, insn.nXrefToRelative);
                }

                nPos += insn.nSize;
            }
        }

        if (mapFound.isEmpty()) {
            break;
        }

        mapNamed.insert(mapFound);
    }

    for (QHash<XADDR, QString>::const_iterator iter = mapNamed.constBegin(); iter != mapNamed.constEnd(); ++iter) {
        pMapThunks->insert(iter.key(), iter.value());

        for (const QPair<qint32, qint64> &caller : mapCallers.value(iter.key())) {
            pListCalls->append({iter.value(), caller.first, caller.second});
        }
    }
}

namespace {

// a name to look for, lower case, as ANSI and as UTF-16
struct NEEDLE {
    QByteArray baAnsi;
    QByteArray baWide;
    HelperCodeChecks::TEXT text;
    bool bWhole;  // only a whole string counts (function names: "exit" is part of too many texts)
};

}  // namespace

static const QList<NEEDLE> &_needles()
{
    static const QList<NEEDLE> listResult = [] {
        QList<NEEDLE> list;

        auto add = [&](const QString &sName, HelperCodeChecks::TEXT text, bool bWhole) {
            const QString sLower = sName.toLower();
            QByteArray baWide;

            for (QChar c : sLower) {
                baWide.append((char)c.unicode());
                baWide.append('\0');
            }

            list.append({sLower.toLatin1(), baWide, text, bWhole});
        };

        for (const QString &sFunction : _functions().keys()) {
            if (!_functions().value(sFunction).bLinux) {
                add(sFunction, HelperCodeChecks::TEXT_FUNCTION, true);
            }
        }

        add("TracerPid", HelperCodeChecks::TEXT_LINUX, false);

        for (const char *psz : {"LD_PRELOAD", "gdb", "gdbserver", "strace", "ltrace", "lldb", "radare2", "frida-server", "ptrace"}) {
            add(psz, HelperCodeChecks::TEXT_LINUX, true);
        }

        for (const char *psz : {"DebugObject", "DebugObj", "DbgUiRemoteBreakin", "DbgBreakPoint"}) {
            add(psz, HelperCodeChecks::TEXT_DEBUG, false);
        }

        add("explorer.exe", HelperCodeChecks::TEXT_PARENT, false);

        // virtual machines and sandboxes (al-khaser, Check Point's evasion encyclopedia); "Microsoft Hv" is left out:
        // Windows itself asks for Hyper-V
        for (const char *psz : {"VirtualBox", "VBoxGuest", "VBoxMouse", "VBoxService", "VBoxTray", "VBoxSF", "VBoxVideo", "VBOX__", "VBoxMiniRdr",
                                "VMware", "vmtoolsd", "vmhgfs", "vmmouse", "vmci.sys", "vmrawdsk", "VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM",
                                "XenVMMXenVMM", "prl hyperv", "prl_tools", "qemu-ga", "SbieDll", "snxhk.dll", "cmdvrt32", "cmdvrt64",
                                "api_log.dll", "dir_watch.dll", "pstorec.dll", "vmcheck.dll", "wine_get_unix_file_name", "Kernel-VMDetection-Private"}) {
            add(psz, HelperCodeChecks::TEXT_VM, false);
        }

        // analysis tools by process or window name; short or common ones ("ID", "Qt5QWindowIcon", "dbghelp.dll") are left out
        for (const char *psz : {"x64dbg", "x32dbg", "x96dbg", "ollydbg", "ida64", "idaq", "windbg", "WinDbgFrameClass", "ImmunityDebugger", "procmon",
                                "procexp", "wireshark", "ProcessHacker", "fiddler", "HTTPDebugger", "cheatengine", "ObsidianGUI", "Zeta Debugger",
                                "Rock Debugger", "dumpcap", "tcpview", "autoruns", "regmon", "filemon", "ImportREC", "LordPE", "dnSpy", "ILSpy", "de4dot"}) {
            add(psz, HelperCodeChecks::TEXT_TOOL, false);
        }

        return list;
    }();

    return listResult;
}

// the known names in one data section, one pass (a lower-case copy, candidates by their first two bytes). The key is the
// start of the string that holds the name: that is what code points at
static void _collectStrings(const QByteArray &baData, XADDR nAddress, QHash<XADDR, HelperCodeChecks::STRING> *pMapStrings)
{
    static const QHash<quint16, QList<QPair<qint32, bool>>> mapFirst = [] {
        QHash<quint16, QList<QPair<qint32, bool>>> mapResult;  // first two bytes -> (needle, wide)

        for (qint32 i = 0; i < _needles().count(); i++) {
            const NEEDLE &needle = _needles().at(i);
            mapResult[(quint16)((quint8)needle.baAnsi.at(0) | ((quint8)needle.baAnsi.at(1) << 8))].append({i, false});
            mapResult[(quint16)((quint8)needle.baWide.at(0) | ((quint8)needle.baWide.at(1) << 8))].append({i, true});
        }

        return mapResult;
    }();

    // the same first two bytes as a table: most positions are rejected without a hash lookup
    static const QVector<bool> listFirst = [] {
        QVector<bool> listResult(0x10000, false);

        for (QHash<quint16, QList<QPair<qint32, bool>>>::const_iterator iter = mapFirst.constBegin(); iter != mapFirst.constEnd(); ++iter) {
            listResult[iter.key()] = true;
        }

        return listResult;
    }();

    QByteArray baLower = baData;

    for (qint32 i = 0; i < baLower.size(); i++) {
        const char c = baLower.at(i);

        if ((c >= 'A') && (c <= 'Z')) {
            baLower[i] = (char)(c + ('a' - 'A'));
        }
    }

    const char *pLower = baLower.constData();
    const char *pData = baData.constData();
    const qint64 nSize = baLower.size();
    auto printable = [](char c) { return ((quint8)c >= 0x20) && ((quint8)c < 0x7F); };

    for (qint64 n = 0; n + 2 <= nSize; n++) {
        const quint16 nFirst = (quint16)((quint8)pLower[n] | ((quint8)pLower[n + 1] << 8));

        if (!listFirst.at(nFirst)) {
            continue;
        }

        const QHash<quint16, QList<QPair<qint32, bool>>>::const_iterator iter = mapFirst.constFind(nFirst);

        if (iter == mapFirst.constEnd()) {
            continue;
        }

        for (const QPair<qint32, bool> &candidate : iter.value()) {
            const NEEDLE &needle = _needles().at(candidate.first);
            const QByteArray &baNeedle = candidate.second ? needle.baWide : needle.baAnsi;
            const qint64 nLength = baNeedle.size();

            if ((n + nLength > nSize) || (memcmp(pLower + n, baNeedle.constData(), nLength) != 0)) {
                continue;
            }

            const qint32 nStep = candidate.second ? 2 : 1;
            qint64 nStart = n;

            while ((nStart >= nStep) && (n - nStart < 256) && printable(pData[nStart - nStep]) && (!candidate.second || (pData[nStart - 1] == 0))) {
                nStart -= nStep;
            }

            const bool bEnds = (n + nLength + nStep > nSize) || ((pData[n + nLength] == 0) && (!candidate.second || (pData[n + nLength + 1] == 0)));

            if (needle.bWhole && ((nStart != n) || !bEnds)) {
                continue;
            }

            const QByteArray baFound = baData.mid(n, nLength);
            const QString sFound = candidate.second ? QString::fromUtf16((const char16_t *)baFound.constData(), baFound.size() / 2) : QString::fromLatin1(baFound);

            // by the start of the string, and by the name's own place: Clang puts two texts together without a zero between
            for (XADDR nKey : {nAddress + (XADDR)nStart, nAddress + (XADDR)n}) {
                if (!pMapStrings->contains(nKey)) {
                    pMapStrings->insert(nKey, {sFound, needle.text, false});
                }
            }
        }
    }
}

QList<HelperCodeChecks::STRING> HelperCodeChecks::namesIn(const QString &sText)
{
    QList<STRING> listResult;
    const QByteArray baLower = sText.toLower().toLatin1();

    for (const NEEDLE &needle : _needles()) {
        const qint32 nIndex = needle.bWhole ? ((baLower == needle.baAnsi) ? 0 : -1) : (qint32)baLower.indexOf(needle.baAnsi);
        const bool bPart = std::any_of(listResult.constBegin(), listResult.constEnd(), [&](const STRING &string) { return string.sText.toLower().toLatin1().contains(needle.baAnsi); });

        if ((nIndex >= 0) && !bPart) {
            listResult.append({sText.mid(nIndex, needle.baAnsi.size()), needle.text, false});
        }
    }

    return listResult;
}

// tables of pointers to the strings (a list of process names to look for): the code points at the table, often at an
// entry whose name is not one of ours ("notepad.exe", "x64dbg.exe"): the pointers before a known one belong to it too
static void _addTables(const QList<QPair<XADDR, QByteArray>> &listRead, bool bIs64, QHash<XADDR, HelperCodeChecks::STRING> *pMapStrings)
{
    if (pMapStrings->isEmpty()) {
        return;
    }

    const qint32 nPointer = bIs64 ? 8 : 4;
    QHash<XADDR, HelperCodeChecks::STRING> mapEntries;

    auto pointerAt = [&](const char *p) {
        return bIs64 ? (XADDR)((quint64)_readU32(p) | ((quint64)_readU32(p + 4) << 32)) : (XADDR)_readU32(p);
    };

    auto isData = [&](XADDR nValue) {
        for (const QPair<XADDR, QByteArray> &data : listRead) {
            if ((nValue >= data.first) && (nValue < data.first + (XADDR)data.second.size())) {
                return true;
            }
        }

        return false;
    };

    for (const QPair<XADDR, QByteArray> &data : listRead) {
        const char *p = data.second.constData();

        for (qint64 n = 0; n + nPointer <= data.second.size(); n += nPointer) {
            const QHash<XADDR, HelperCodeChecks::STRING>::const_iterator iter = pMapStrings->constFind(pointerAt(p + n));

            if (iter == pMapStrings->constEnd()) {
                continue;
            }

            HelperCodeChecks::STRING entry = iter.value();
            entry.bTable = true;
            mapEntries.insert(data.first + n, entry);

            for (qint64 nBack = n - nPointer; (nBack >= 0) && (n - nBack <= N_TABLE_BACK * nPointer) && isData(pointerAt(p + nBack)); nBack -= nPointer) {
                if (!mapEntries.contains(data.first + nBack)) {
                    mapEntries.insert(data.first + nBack, entry);
                }
            }
        }
    }

    pMapStrings->insert(mapEntries);
}

HelperCodeChecks::INPUT HelperCodeChecks::read(const HelperElf::RESULT &elf, const QByteArray &baFile, qint64 nMaxCode)
{
    INPUT result = {};
    result.bIs64 = elf.bIs64;
    result.bLinux = true;
    result.bDynamic = elf.bDynamic;
    result.nImageBase = elf.nBase;
    result.mapFunctions = elf.mapFunctions;
    result.setStubs = elf.setStubs;
    result.nMain = elf.nMain;
    result.nGot = elf.nGot;

    if (!elf.bIsValid || !elf.bIsX86) {
        return result;
    }

    struct BLOCK {
        XADDR nAddress;
        qint64 nOffset;
        qint64 nSize;
        bool bCode;
        bool bData;
    };

    // the section table when it is honest (the entry point is in one of its code sections), otherwise the segments, where
    // code and texts are not told apart
    QList<BLOCK> listBlocks;
    bool bSections = false;

    for (const HelperElf::SECTION &section : elf.listSections) {
        bSections = bSections || (section.bLoaded && section.bExecute && (elf.nEntry >= section.nAddress) && (elf.nEntry - section.nAddress < (XADDR)section.nFileSize));
        listBlocks.append({section.nAddress, section.nOffset, section.bLoaded ? section.nFileSize : 0, section.bExecute, !section.bExecute});
    }

    if (!bSections && !elf.bLibrary) {
        listBlocks.clear();
    }

    if (listBlocks.isEmpty()) {
        for (const HelperElf::SEGMENT &segment : elf.listSegments) {
            listBlocks.append({segment.nAddress, segment.nOffset, segment.nFileSize, segment.bExecute, true});
        }
    }

    qint64 nTotal = 0;
    qint64 nTotalData = 0;
    QList<QPair<XADDR, QByteArray>> listRead;

    for (const BLOCK &block : listBlocks) {
        const qint64 nCode = block.bCode ? qMin(block.nSize, nMaxCode - nTotal) : 0;

        if (nCode > 0) {
            CODE code = {};
            code.nAddress = block.nAddress;
            code.nOffset = block.nOffset;
            code.baData = baFile.mid(block.nOffset, nCode);
            code.baData.append(N_PAD, '\0');
            nTotal += nCode;
            result.listCode.append(code);
        }

        if (block.bData && (block.nSize > 0) && (nTotalData + block.nSize <= N_MESSAGES_SECTION_MAX)) {
            const QByteArray baData = baFile.mid(block.nOffset, block.nSize);
            _collectStrings(baData, block.nAddress, &result.mapStrings);
            listRead.append({block.nAddress, baData});
            nTotalData += block.nSize;
        }
    }

    // the names that mean something on Linux
    for (QHash<XADDR, STRING>::iterator iter = result.mapStrings.begin(); iter != result.mapStrings.end();) {
        ((iter.value().text == TEXT_LINUX) || (iter.value().text == TEXT_VM)) ? (void)++iter : (void)(iter = result.mapStrings.erase(iter));
    }

    _addTables(listRead, result.bIs64, &result.mapStrings);

    for (QHash<XADDR, QString>::const_iterator iter = elf.mapSlots.constBegin(); iter != elf.mapSlots.constEnd(); ++iter) {
        if (_functions().contains(iter.value())) {
            result.mapImports.insert(iter.key(), iter.value());
        }
    }

    return result;
}

HelperCodeChecks::INPUT HelperCodeChecks::read(XPE *pPE, qint64 nMaxCode)
{
    INPUT result = {};
    result.bIs64 = pPE->is64();

    XBinary::_MEMORY_MAP memoryMap = pPE->getMemoryMap();
    result.nImageBase = memoryMap.nModuleAddress;

    const qint64 nFileSize = pPE->getSize();
    const QList<XPE_DEF::IMAGE_SECTION_HEADER> listHeaders = pPE->getSectionHeaders();
    struct DATASECTION {
        XADDR nAddress;
        qint64 nOffset;
        qint64 nSize;
    };

    qint64 nTotal = 0;
    qint64 nTotalData = 0;
    QList<DATASECTION> listData;  // the other sections: MinGW's runtime messages, the names checks use

    for (const XPE_DEF::IMAGE_SECTION_HEADER &header : listHeaders) {
        qint64 nOffset = header.PointerToRawData;
        qint64 nSize = header.SizeOfRawData;

        if ((nOffset <= 0) || (nOffset >= nFileSize) || (nSize <= 0)) {
            continue;
        }

        nSize = qMin(nSize, nFileSize - nOffset);

        if ((header.Misc.VirtualSize > 0) && ((qint64)header.Misc.VirtualSize < nSize)) {
            nSize = header.Misc.VirtualSize;
        }

        const XADDR nAddress = result.nImageBase + header.VirtualAddress;

        if ((header.Characteristics & XPE_DEF::S_IMAGE_SCN_MEM_EXECUTE) || (header.Characteristics & N_SCN_CNT_CODE)) {
            nSize = qMin(nSize, nMaxCode - nTotal);

            if (nSize > 0) {
                CODE code = {};
                code.nAddress = nAddress;
                code.nOffset = nOffset;
                code.baData = pPE->read_array(nOffset, nSize);
                code.baData.append(N_PAD, '\0');
                nTotal += nSize;
                result.listCode.append(code);
            }
        } else if ((nSize <= N_MESSAGES_SECTION_MAX) && (nTotalData + nSize <= N_MESSAGES_SECTION_MAX)) {
            // resources and relocations hold no strings the code points at
            const QString sName = QString::fromLatin1((const char *)header.Name, strnlen((const char *)header.Name, 8));

            if ((sName != QString(".rsrc")) && (sName != QString(".reloc"))) {
                listData.append({nAddress, nOffset, nSize});
                nTotalData += nSize;
            }
        }
    }

    QList<XPE::IMPORT_HEADER> listImports = pPE->getImports(&memoryMap, nullptr);

    for (const XPE::IMPORT_HEADER &importHeader : listImports) {
        for (const XPE::IMPORT_POSITION &position : importHeader.listPositions) {
            if (_functions().contains(position.sFunction) && !_functions().value(position.sFunction).bLinux) {
                result.mapImports.insert(result.nImageBase + position.nThunkRVA, position.sFunction);
            }

            if ((position.sFunction == QString("GetCurrentProcess")) || (position.sFunction == QString("GetCurrentProcessId"))) {
                result.setOwnProcess.insert(result.nImageBase + position.nThunkRVA);
            } else if ((position.sFunction == QString("OpenProcess")) || (position.sFunction == QString("NtOpenProcess")) || (position.sFunction == QString("ZwOpenProcess"))) {
                result.bOpensProcesses = true;
            }
        }
    }

    // MinGW's pseudo-relocation code (it makes the image writable at start-up to fix addresses) prints these when it fails
    static const QList<QByteArray> listMessages = {"VirtualProtect failed with code 0x%x", "VirtualQuery failed for %d bytes at address %p",
                                                   "Unknown pseudo relocation protocol version %d", "bit pseudo relocation at %p out of range"};
    const bool bProtect = result.mapImports.values().contains("VirtualProtect");
    QList<QPair<XADDR, QByteArray>> listRead;

    for (const DATASECTION &section : listData) {
        const QByteArray baData = pPE->read_array(section.nOffset, section.nSize);

        for (qint32 i = 0; bProtect && (i < listMessages.count()); i++) {
            qint64 nIndex = baData.indexOf(listMessages.at(i));

            if (nIndex < 0) {
                continue;
            }

            // the code points at the start of the string ("  VirtualProtect failed...", "%d bit pseudo...")
            while ((nIndex > 0) && ((quint8)baData.at(nIndex - 1) >= 0x20) && ((quint8)baData.at(nIndex - 1) < 0x7F)) {
                nIndex--;
            }

            result.listRuntimeTexts.append(section.nAddress + nIndex);
        }

        _collectStrings(baData, section.nAddress, &result.mapStrings);
        listRead.append({section.nAddress, baData});
    }

    _addTables(listRead, result.bIs64, &result.mapStrings);

    return result;
}

QList<HelperCodeChecks::SITE> HelperCodeChecks::find(const INPUT &inputGiven)
{
    QList<SITE> listResult;
    INPUT input = inputGiven;  // functions looked up by name are added to its imports below

    if (input.listCode.isEmpty()) {
        return listResult;
    }

    DECODER decoder(input);
    const bool bIs64 = input.bIs64;
    QList<CALL> listCalls;
    QHash<XADDR, QString> mapThunks;  // "jmp [import]" -> the function

    // ---- 1. instructions that read an interesting slot: call [slot], jmp [slot] (a thunk), mov reg, [slot]. The slots are
    // the import table's, and later the variables that GetProcAddress filled
    auto scanSlots = [&](const QHash<XADDR, QString> &mapSlots) {
        // most 4-byte values are no slot at all: a range test first keeps the scan fast on large files
        XADDR nSlotMin = (XADDR)-1;
        XADDR nSlotMax = 0;

        for (QHash<XADDR, QString>::const_iterator iter = mapSlots.constBegin(); iter != mapSlots.constEnd(); ++iter) {
            nSlotMin = qMin(nSlotMin, iter.key());
            nSlotMax = qMax(nSlotMax, iter.key());
        }

        for (qint32 b = 0; (b < input.listCode.count()) && !mapSlots.isEmpty(); b++) {
            const CODE &code = input.listCode.at(b);
            const qint64 nSize = code.baData.size() - N_PAD;
            const char *pData = code.baData.constData();

            for (qint64 n = 2; n + 4 <= nSize; n++) {
                const quint32 nValue = _readU32(pData + n);
                const XADDR nSlot = bIs64 ? (XADDR)((qint64)code.nAddress + n + 4 + (qint32)nValue) : (XADDR)nValue;

                if ((nSlot < nSlotMin) || (nSlot > nSlotMax)) {
                    continue;
                }

                const QHash<XADDR, QString>::const_iterator iter = mapSlots.constFind(nSlot);

                if (iter == mapSlots.constEnd()) {
                    continue;
                }

                // the instruction ends with this field: find where it starts
                for (qint32 nBack = 2; (nBack <= 9) && (n - nBack >= 0); nBack++) {
                    XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, n - nBack);

                    if (!insn.bIsValid || (insn.nSize != nBack + 4) || (insn.nXrefToMemory != nSlot)) {
                        continue;
                    }

                    // a REX prefix before it is part of it: "4C 8B 25 disp" is mov r12, [slot], not "8B 25 disp" (mov esp);
                    // Windows' own DLLs call imports with "48 FF 15 disp"
                    if (bIs64 && (n - nBack - 1 >= 0) && (((quint8)pData[n - nBack - 1] & 0xF0) == 0x40) && !insn.bIsJmp &&
                        (!insn.bIsCall || ((quint8)pData[n - nBack - 1] == 0x48))) {
                        const XDisasmAbstract::DISASM_RESULT rex = decoder.at(b, n - nBack - 1);

                        if (rex.bIsValid && (rex.nSize == insn.nSize + 1) && (rex.nXrefToMemory == nSlot)) {
                            insn = rex;
                            nBack++;
                        }
                    }

                    if (insn.bIsCall) {
                        listCalls.append({iter.value(), b, n - nBack});
                    } else if (insn.bIsJmp) {
                        // after ordinary code: a tail call ("add rsp, 0x28; jmp [slot]"); after padding, a return or another
                        // jump: a stub that the code calls
                        qint64 nStart = n - nBack;

                        if (bIs64 && (nStart > 0) && ((quint8)pData[nStart - 1] == 0x48)) {
                            const XDisasmAbstract::DISASM_RESULT rex = decoder.at(b, nStart - 1);

                            if (rex.bIsValid && rex.bIsJmp && (rex.nSize == insn.nSize + 1) && (rex.nXrefToMemory == nSlot)) {
                                nStart--;  // REX.W jmp [slot]
                            }
                        }

                        const QList<XDisasmAbstract::DISASM_RESULT> listBefore = decoder.before(b, nStart, 16);
                        const bool bTailCall = !listBefore.isEmpty() && !listBefore.last().bIsRet && !listBefore.last().bIsJmp &&
                                               (listBefore.last().nOpcode != X86_INS_INT3) && (listBefore.last().nOpcode != X86_INS_NOP);

                        // Linux: "endbr64; bnd jmp [slot]" is a stub, not a tail call
                        bool bStub = false;

                        for (qint32 i = 0; input.bLinux && (i <= 5); i++) {
                            bStub = bStub || input.mapFunctions.contains(code.nAddress + nStart - i);
                        }

                        if (bTailCall && !bStub) {
                            listCalls.append({iter.value(), b, nStart});
                        } else {
                            mapThunks.insert(code.nAddress + nStart, iter.value());
                        }
                    } else if (insn.nOpcode == X86_INS_MOV) {
                        // the function is called through the register: every "call reg" until the register changes. The
                        // register is followed along forward jumps: an early return in between ("pop esi; ret") ends one way
                        // through the code, not the others
                        const qint32 nFamily = _family(_firstOperand(insn));
                        const qint64 nEnd = n + 4 + N_REGISTER_CALLS;
                        qint64 nPos = n + 4;
                        bool bHolds = (nFamily != -1);
                        QSet<qint64> setTargets;  // positions reached by a jump while the register held the function

                        while (nPos < nEnd) {
                            bHolds = setTargets.remove(nPos) || bHolds;

                            if (!bHolds && setTargets.isEmpty()) {
                                break;
                            }

                            const XDisasmAbstract::DISASM_RESULT next = decoder.at(b, nPos);

                            if (!next.bIsValid) {
                                break;
                            }

                            const bool bConditional = next.bIsCondJmp || (next.relType == XDisasmAbstract::RELTYPE_JMP_COND);

                            if (bHolds && (next.bIsJmp || bConditional) && (next.relType != XDisasmAbstract::RELTYPE_NONE)) {
                                const qint64 nTarget = (qint64)(next.nXrefToRelative - code.nAddress);

                                if ((nTarget > nPos) && (nTarget < nEnd)) {
                                    setTargets.insert(nTarget);
                                }
                            }

                            if (next.bIsRet || (next.bIsJmp && !bConditional)) {
                                bHolds = false;
                            } else if (bHolds && next.bIsCall && (_family(next.sOperands) == nFamily)) {
                                listCalls.append({iter.value(), b, nPos});
                            } else if (bHolds && _writes(next, nFamily)) {
                                bHolds = false;
                            }

                            nPos += next.nSize;
                        }
                    }

                    break;
                }
            }
        }
    };

    for (QHash<XADDR, QString>::const_iterator iter = input.mapFunctions.constBegin(); iter != input.mapFunctions.constEnd(); ++iter) {
        if (_functions().contains(iter.value())) {
            mapThunks.insert(iter.key(), iter.value());  // Linux: library stubs, and functions a static program has symbols for
        }
    }

    scanSlots(input.mapImports);

    // ---- 2. direct calls: into the thunks (calls of imports), and every call target in the code (the callers of a getter
    // that returns an answer; checked by decoding when used)
    QHash<XADDR, QList<QPair<qint32, qint64>>> mapCallers;

    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const CODE &code = input.listCode.at(b);
        const qint64 nSize = code.baData.size() - N_PAD;
        const char *pData = code.baData.constData();

        for (qint64 n = 0; n + 5 <= nSize; n++) {
            if ((quint8)pData[n] != 0xE8) {
                continue;
            }

            const XADDR nTarget = (XADDR)((qint64)code.nAddress + n + 5 + (qint32)_readU32(pData + n + 1));
            const QHash<XADDR, QString>::const_iterator iter = mapThunks.constFind(nTarget);

            if (iter != mapThunks.constEnd()) {
                listCalls.append({iter.value(), b, n});
            } else if (input.bLinux && (nTarget == code.nAddress + (XADDR)n + 5)) {
                continue;  // "call next; pop ebx": 32-bit position independent code asks where it is
            } else if ((nTarget >= code.nAddress) && (nTarget < code.nAddress + (XADDR)nSize)) {
                mapCallers[nTarget].append({b, n});
            }
        }
    }

    if (input.bLinux) {
        _addSystemCalls(input, &decoder, &listCalls, &mapThunks, mapCallers);
    }

    auto makeSite = [&](KIND kind, qint32 nBuffer, qint64 nPos, const QString &sWhat, WAY way, bool bDistinctive) {
        SITE site = {};
        site.kind = kind;
        site.nAddress = input.listCode.at(nBuffer).nAddress + nPos;
        site.nOffset = input.listCode.at(nBuffer).nOffset + nPos;
        site.sWhat = sWhat;
        site.way = way;
        site.bDistinctive = bDistinctive;
        site.nProtect = -1;
        return site;
    };

    // the calls found so far by their address: also those through a register ("mov rbx, [import]; call rbx", GCC)
    QHash<XADDR, QString> mapCallSites;

    auto fillCallSites = [&]() {
        for (const CALL &call : listCalls) {
            mapCallSites.insert(input.listCode.at(call.nBuffer).nAddress + call.nPos, call.sFunction);
        }
    };

    fillCallSites();

    // the known function a call goes to: through its import slot, a thunk or a register
    auto calleeOf = [&](const XDisasmAbstract::DISASM_RESULT &insn) {
        QString sResult = decoder.importOf(insn);

        if (sResult.isEmpty() && (insn.relType == XDisasmAbstract::RELTYPE_CALL)) {
            sResult = mapThunks.value(insn.nXrefToRelative);
        }

        if (sResult.isEmpty() && (insn.bIsCall || input.bLinux)) {
            sResult = mapCallSites.value(insn.nAddress);
        }

        return sResult;
    };

    // ---- 2b. instructions that point at a known string (lea / push / mov reg, offset)
    struct NAMEREF {
        qint32 nBuffer;
        qint64 nPos;  // the instruction
        STRING string;
    };

    QList<NAMEREF> listNames;

    if (!input.mapStrings.isEmpty()) {
        XADDR nTextMin = (XADDR)-1;
        XADDR nTextMax = 0;

        for (QHash<XADDR, STRING>::const_iterator iter = input.mapStrings.constBegin(); iter != input.mapStrings.constEnd(); ++iter) {
            nTextMin = qMin(nTextMin, iter.key());
            nTextMax = qMax(nTextMax, iter.key());
        }

        for (qint32 b = 0; b < input.listCode.count(); b++) {
            const CODE &code = input.listCode.at(b);
            const qint64 nSize = code.baData.size() - N_PAD;
            const char *pData = code.baData.constData();

            for (qint64 n = 1; n + 4 <= nSize; n++) {
                const quint32 nValue = _readU32(pData + n);
                XADDR nTarget = bIs64 ? (XADDR)((qint64)code.nAddress + n + 4 + (qint32)nValue) : (XADDR)nValue;
                bool bAbsolute = !bIs64;  // the value itself is the address

                // Linux: "mov edi, name" in x86-64 programs at a fixed address; "lea eax, [ebx + n]" from the GOT in x86
                if (input.bLinux && !input.mapStrings.contains(nTarget)) {
                    nTarget = bIs64 ? (XADDR)nValue : ((input.nGot + nValue) & 0xFFFFFFFF);
                    bAbsolute = bIs64;
                }

                if ((nTarget < nTextMin) || (nTarget > nTextMax) || !input.mapStrings.contains(nTarget)) {
                    continue;
                }

                // the field is the instruction's address operand (x64 rip-relative, x86 absolute) or its immediate (x86)
                for (qint32 nBack = 1; (nBack <= 8) && (n - nBack >= 0); nBack++) {
                    XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, n - nBack);
                    const bool bDisp = (insn.nDispSize == 4) && ((qint32)insn.nDispOffset == nBack) && (!bIs64 || (insn.nXrefToMemory == nTarget));
                    const bool bImm = bAbsolute && (insn.nImmSize == 4) && ((qint32)insn.nImmOffset == nBack);

                    // a REX prefix before it is part of it ("48 8D 15": lea rdx, "4C 8D 35": lea r14)
                    if (insn.bIsValid && bDisp && bIs64 && (n - nBack - 1 >= 0) && (((quint8)pData[n - nBack - 1] & 0xF0) == 0x40)) {
                        const XDisasmAbstract::DISASM_RESULT rex = decoder.at(b, n - nBack - 1);

                        if (rex.bIsValid && (rex.nSize == insn.nSize + 1) && (rex.nXrefToMemory == nTarget)) {
                            insn = rex;
                            nBack++;
                        }
                    }

                    if (insn.bIsValid && (bDisp || bImm)) {
                        const STRING string = input.mapStrings.value(nTarget);

                        if (!string.bTable) {
                            listNames.append({b, n - nBack, string});
                            break;
                        }

                        // a table: every known name in it, one reference per kind of name ("x64dbg.exe", "procmon.exe"...)
                        QMap<qint32, QStringList> mapNames;

                        for (qint32 i = 0; i < N_TABLE_MAX; i++) {
                            const QHash<XADDR, STRING>::const_iterator iter = input.mapStrings.constFind(nTarget + (XADDR)(i * (bIs64 ? 8 : 4)));

                            if ((iter == input.mapStrings.constEnd()) || !iter.value().bTable) {
                                break;
                            }

                            const QString sQuoted = QString("\"%1\"").arg(iter.value().sText);

                            if (!mapNames[iter.value().text].contains(sQuoted)) {
                                mapNames[iter.value().text].append(sQuoted);
                            }
                        }

                        for (QMap<qint32, QStringList>::const_iterator iter = mapNames.constBegin(); iter != mapNames.constEnd(); ++iter) {
                            listNames.append({b, n - nBack, {iter.value().join(", "), (TEXT)iter.key(), true}});
                        }

                        break;
                    }
                }
            }
        }
    }

    // ---- 2c. functions looked up by name: GetProcAddress(h, "NtQueryInformationProcess") stored in a variable makes every
    // call through that variable a call of the function (al-khaser and much malware never import them)
    {
        QHash<XADDR, QString> mapLookedUp;  // the variable -> the function

        for (const NAMEREF &name : listNames) {
            if (((name.string.text != TEXT_FUNCTION) && (name.string.sText != QString("ptrace"))) || name.string.bTable) {
                continue;
            }

            qint64 nPos = name.nPos;
            bool bResolved = false;

            for (qint32 i = 0; i < N_LOOKUP_STEPS; i++) {
                const XDisasmAbstract::DISASM_RESULT insn = decoder.at(name.nBuffer, nPos);

                if (!insn.bIsValid || insn.bIsRet) {
                    break;
                }

                if (insn.bIsCall) {
                    if (bResolved) {
                        break;
                    }

                    bResolved = (_functions().value(calleeOf(insn)).role == ROLE_RESOLVE);
                } else if (bResolved && (insn.nOpcode == X86_INS_MOV) && _firstOperand(insn).contains(QChar('[')) && (_family(_secondOperand(insn)) == 0) &&
                           (insn.memType != XDisasmAbstract::MEMTYPE_NONE) && insn.nXrefToMemory) {
                    mapLookedUp.insert(insn.nXrefToMemory, name.string.sText);  // mov [variable], eax / rax
                    break;
                }

                nPos += insn.nSize;
            }
        }

        if (!mapLookedUp.isEmpty()) {
            input.mapImports.insert(mapLookedUp);
            scanSlots(mapLookedUp);
        }
    }

    // where each check's answer is, to follow it once every site is known
    struct PENDING {
        qint32 nIndex;  // in listResult
        qint32 nBuffer;
        qint64 nPos;    // the first instruction after the check
        ORIGIN origin;
        QSet<qint32> setStart;
        ANSWER answer;
    };

    QList<PENDING> listPending;

    // the answer of a call: in eax, or in the variable the call wrote; a tail call hands it to the caller
    auto pendingCall = [&](qint32 nIndex, qint32 nBuffer, qint64 nPos, bool bOutput, ANSWER answer) {
        const XDisasmAbstract::DISASM_RESULT call = decoder.at(nBuffer, nPos);

        if (call.bIsValid) {
            const ORIGIN origin = (!call.bIsCall && call.bIsJmp) ? ORIGIN_RETURNED : (bOutput ? ORIGIN_OUTPUT : ORIGIN_REGISTER);
            listPending.append({nIndex, nBuffer, nPos + call.nSize, origin, QSet<qint32>({0}), answer});
        }
    };

    // ---- 3. what each call does
    QHash<QString, QList<QPair<qint32, qint64>>> mapTimers;  // timer function -> its calls
    QList<XADDR> listRuntimeReferences;                      // instructions that point at MinGW's pseudo-relocation messages

    if (!input.listRuntimeTexts.isEmpty()) {
        const QSet<XADDR> setTexts(input.listRuntimeTexts.begin(), input.listRuntimeTexts.end());
        const XADDR nTextMin = *std::min_element(input.listRuntimeTexts.begin(), input.listRuntimeTexts.end());
        const XADDR nTextMax = *std::max_element(input.listRuntimeTexts.begin(), input.listRuntimeTexts.end());

        for (const CODE &code : input.listCode) {
            const qint64 nSize = code.baData.size() - N_PAD;
            const char *pData = code.baData.constData();

            for (qint64 n = 0; n + 4 <= nSize; n++) {
                const quint32 nValue = _readU32(pData + n);
                const XADDR nTarget = bIs64 ? (XADDR)((qint64)code.nAddress + n + 4 + (qint32)nValue) : (XADDR)nValue;

                if ((nTarget >= nTextMin) && (nTarget <= nTextMax) && setTexts.contains(nTarget)) {
                    listRuntimeReferences.append(code.nAddress + n);
                }
            }
        }
    }

    for (const CALL &call : listCalls) {
        const FUNCTIONINFO info = _functions().value(call.sFunction);

        if (info.role == ROLE_DEBUGGER) {
            listResult.append(makeSite(KIND_DEBUGGER_API, call.nBuffer, call.nPos, call.sFunction, WAY_API, false));
            pendingCall(listResult.count() - 1, call.nBuffer, call.nPos, call.sFunction != QString("IsDebuggerPresent"), ANSWER_DEBUGGER);
        } else if ((info.role == ROLE_DEBUGGER_CLASS) || (info.role == ROLE_HIDE_THREAD)) {
            // NtQueryInformationProcess has many ordinary uses: only ProcessDebugPort (7), ProcessDebugObjectHandle (0x1E) and
            // ProcessDebugFlags (0x1F) ask for a debugger; NtSetInformationThread only with ThreadHideFromDebugger (0x11).
            // The debug port has uses in debug helpers and security software; the other three are anti-debug methods
            const qint64 nClass = _argument(&decoder, bIs64, call.nBuffer, call.nPos, info.nArgument);
            QString sClass;

            if (info.role == ROLE_DEBUGGER_CLASS) {
                sClass = (nClass == 7) ? QString("ProcessDebugPort") : (nClass == 0x1E) ? QString("ProcessDebugObjectHandle") : (nClass == 0x1F) ? QString("ProcessDebugFlags") : QString();
            } else if (nClass == 0x11) {
                sClass = "ThreadHideFromDebugger";
            }

            if (!sClass.isEmpty()) {
                const bool bPort = (nClass == 7) && (info.role == ROLE_DEBUGGER_CLASS);
                // a query about another process (a handle the program opened), not about itself, is no self-protection: the
                // method says nothing then, only the reaction can. (Thread handles are the current thread: not looked at)
                const bool bOther = (info.role == ROLE_DEBUGGER_CLASS) && input.bOpensProcesses && _queriesOtherProcess(&decoder, bIs64, call.nBuffer, call.nPos);
                listResult.append(makeSite(KIND_DEBUGGER_API, call.nBuffer, call.nPos, QString("%1(%2)").arg(call.sFunction, sClass), bPort ? WAY_PORT : WAY_NONE, !bPort && !bOther));

                if (info.role == ROLE_DEBUGGER_CLASS) {
                    // ProcessDebugFlags is 0 when a debugger is there; the port and the object handle are non-zero
                    pendingCall(listResult.count() - 1, call.nBuffer, call.nPos, true, (nClass == 0x1F) ? ANSWER_INVERTED : ANSWER_DEBUGGER);
                }
            }
        } else if (info.role == ROLE_TIMER) {
            mapTimers[call.sFunction].append({call.nBuffer, call.nPos});
        } else if (info.role == ROLE_PROTECT) {
            SITE site = makeSite(KIND_PROTECT, call.nBuffer, call.nPos, call.sFunction, WAY_NONE, false);
            site.nProtect = _argument(&decoder, bIs64, call.nBuffer, call.nPos, info.nArgument);

            for (XADDR nReference : listRuntimeReferences) {
                site.bRuntime = site.bRuntime || (qAbs((qint64)nReference - (qint64)site.nAddress) <= N_RUNTIME_NEAR);
            }

            listResult.append(site);
        }
    }

    // ---- 4. a timer read twice close together: a time measurement (with a debugger check nearby, an anti-debug timing check)
    for (QHash<QString, QList<QPair<qint32, qint64>>>::iterator iter = mapTimers.begin(); iter != mapTimers.end(); ++iter) {
        QList<QPair<qint32, qint64>> &listTimer = iter.value();
        std::sort(listTimer.begin(), listTimer.end());

        for (qint32 i = 0; i + 1 < listTimer.count(); i++) {
            if ((listTimer.at(i).first == listTimer.at(i + 1).first) && (listTimer.at(i + 1).second - listTimer.at(i).second <= N_TIMING_PAIR)) {
                listResult.append(makeSite(KIND_TIMING, listTimer.at(i).first, listTimer.at(i).second, QString("%1 twice").arg(iter.key()), WAY_NONE, false));
                // the measurement is complete after the second read (QueryPerformanceCounter writes a variable)
                pendingCall(listResult.count() - 1, listTimer.at(i + 1).first, listTimer.at(i + 1).second, (iter.key() == QString("QueryPerformanceCounter")) || _functions().value(iter.key()).bLinux, ANSWER_TIME);
                i++;
            }
        }
    }

    // Linux: a small function around rdtsc is a timer, its calls are the readings (unoptimised code)
    if (input.bLinux) {
        QList<QPair<qint32, qint64>> listReadings;

        for (QHash<XADDR, QList<QPair<qint32, qint64>>>::const_iterator iter = mapCallers.constBegin(); iter != mapCallers.constEnd(); ++iter) {
            qint64 nPos = 0;
            const qint32 nBuffer = (iter.value().count() >= 2) ? decoder.bufferOf(iter.key(), &nPos) : -1;
            const QByteArray baBody = (nBuffer != -1) ? input.listCode.at(nBuffer).baData.mid(nPos, N_TIMER_BODY) : QByteArray();
            bool bReads = false;

            for (qint32 i = 0; baBody.contains("\x0F\x31") && (i < 16); i++) {
                const XDisasmAbstract::DISASM_RESULT insn = decoder.at(nBuffer, nPos);

                if (!insn.bIsValid || insn.bIsCall || insn.bIsJmp || insn.bIsCondJmp) {
                    break;
                }

                bReads = bReads || (insn.sMnemonic == QString("rdtsc"));

                if (insn.bIsRet) {
                    if (bReads) {
                        listReadings.append(iter.value());
                    }

                    break;
                }

                nPos += insn.nSize;
            }
        }

        std::sort(listReadings.begin(), listReadings.end());

        for (qint32 i = 0; i + 1 < listReadings.count(); i++) {
            if ((listReadings.at(i).first == listReadings.at(i + 1).first) && (listReadings.at(i + 1).second - listReadings.at(i).second <= N_RDTSC_PAIR)) {
                listResult.append(makeSite(KIND_TIMING, listReadings.at(i).first, listReadings.at(i).second, "rdtsc twice", WAY_NONE, false));
                pendingCall(listResult.count() - 1, listReadings.at(i + 1).first, listReadings.at(i + 1).second, false, ANSWER_TIME);
                i++;
            }
        }
    }

    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const CODE &code = input.listCode.at(b);
        const qint64 nSize = code.baData.size() - N_PAD;
        const char *pData = code.baData.constData();
        qint64 nLastRdtsc = -1;

        for (qint64 n = 0; n + 2 <= nSize; n++) {
            if (((quint8)pData[n] != 0x0F) || ((quint8)pData[n + 1] != 0x31)) {
                continue;
            }

            // a real instruction: the code before it decodes into it
            if ((n > 0) && decoder.before(b, n, 32).isEmpty()) {
                continue;
            }

            // a pair measures time only inside one function: no return or padding between the two reads
            if ((nLastRdtsc != -1) && (n - nLastRdtsc <= N_RDTSC_PAIR)) {
                for (qint64 nBetween = nLastRdtsc; nBetween < n;) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, nBetween);

                    if (!insn.bIsValid || insn.bIsRet || (insn.nOpcode == X86_INS_INT3)) {
                        nLastRdtsc = -1;
                        break;
                    }

                    nBetween += insn.nSize;
                }
            }

            if ((nLastRdtsc != -1) && (n - nLastRdtsc <= N_RDTSC_PAIR)) {
                listResult.append(makeSite(KIND_TIMING, b, nLastRdtsc, "rdtsc twice", WAY_NONE, false));
                listPending.append({(qint32)listResult.count() - 1, b, n + 2, ORIGIN_REGISTER, QSet<qint32>({0, 2}), ANSWER_TIME});  // edx:eax
                nLastRdtsc = -1;
            } else {
                nLastRdtsc = n;
            }
        }
    }

    // ---- 5. the PEB read directly: mov reg, gs:[0x60] (x64) / fs:[0x30] (x86), or via the TEB (gs:[0x30] / fs:[0x18]),
    // then a byte at +2 (BeingDebugged) or the dword at +0xBC / +0x68 (NtGlobalFlag)
    const quint32 nPebInTeb = bIs64 ? 0x60 : 0x30;
    const quint32 nTebSelf = bIs64 ? 0x30 : 0x18;
    const qint64 nNtGlobalFlag = bIs64 ? 0xBC : 0x68;
    const qint64 nProcessHeap = bIs64 ? 0x30 : 0x18;  // PEB.ProcessHeap
    const qint64 nHeapFlags = bIs64 ? 0x70 : 0x40;    // the heap's Flags, then ForceFlags (Windows Vista and later)

    for (qint32 b = 0; (b < input.listCode.count()) && !input.bLinux; b++) {
        const CODE &code = input.listCode.at(b);
        const qint64 nSize = code.baData.size() - N_PAD;
        const char *pData = code.baData.constData();

        for (qint64 n = 0; n + 6 <= nSize; n++) {
            quint32 nField = 0;

            if (bIs64 && ((quint8)pData[n] == 0x65) && (n + 9 <= nSize) && (((quint8)pData[n + 1] & 0xFB) == 0x48) && ((quint8)pData[n + 2] == 0x8B) &&
                (((quint8)pData[n + 3] & 0xC7) == 0x04) && ((quint8)pData[n + 4] == 0x25)) {
                nField = _readU32(pData + n + 5);  // mov r64, gs:[disp32]
            } else if (!bIs64 && ((quint8)pData[n] == 0x64) && ((quint8)pData[n + 1] == 0xA1)) {
                nField = _readU32(pData + n + 2);  // mov eax, fs:[disp32]
            } else if (!bIs64 && ((quint8)pData[n] == 0x64) && (n + 7 <= nSize) && ((quint8)pData[n + 1] == 0x8B) && (((quint8)pData[n + 2] & 0xC7) == 0x05)) {
                nField = _readU32(pData + n + 3);  // mov r32, fs:[disp32]
            } else {
                continue;
            }

            if ((nField != nPebInTeb) && (nField != nTebSelf)) {
                continue;
            }

            const XDisasmAbstract::DISASM_RESULT load = decoder.at(b, n);
            const qint32 nLoaded = load.bIsValid ? _family(_firstOperand(load)) : -1;

            if (nLoaded == -1) {
                continue;
            }

            QSet<qint32> setPeb;
            QSet<qint32> setTeb;
            QSet<qint32> setHeap;
            (nField == nPebInTeb) ? setPeb.insert(nLoaded) : setTeb.insert(nLoaded);

            qint64 nPos = n + load.nSize;
            QString sFlag;
            XDisasmAbstract::DISASM_RESULT read = {};  // the instruction that reads the flag

            for (qint32 i = 0; (i < N_PEB_WINDOW) && sFlag.isEmpty() && (!setPeb.isEmpty() || !setTeb.isEmpty() || !setHeap.isEmpty()); i++) {
                const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, nPos);

                if (!insn.bIsValid || insn.bIsRet || insn.bIsCall || (insn.bIsJmp && !insn.bIsCondJmp && (insn.relType != XDisasmAbstract::RELTYPE_JMP_COND))) {
                    break;
                }

                const qint32 nBase = _memoryBase(insn);
                const qint64 nDisp = (insn.nDispSize > 0) ? _readSigned(pData + nPos + insn.nDispOffset, (qint32)insn.nDispSize) : 0;
                const qint32 nDestination = _family(_firstOperand(insn));
                const bool bLea = (insn.nOpcode == X86_INS_LEA);

                if ((nBase != -1) && setPeb.contains(nBase) && !bLea) {
                    if (nDisp == 2) {
                        sFlag = "PEB.BeingDebugged";
                    } else if ((nDisp == nNtGlobalFlag) && _testsHeapFlags(&decoder, b, nPos, insn)) {
                        sFlag = "PEB.NtGlobalFlag";
                    }
                }

                // the process heap's Flags beyond HEAP_GROWABLE, or its ForceFlags: a debugger's start sets them
                if ((nBase != -1) && setHeap.contains(nBase) && !bLea && ((nDisp == nHeapFlags) || (nDisp == nHeapFlags + 4))) {
                    sFlag = "heap flags";
                }

                if (!sFlag.isEmpty()) {
                    read = insn;
                    break;
                }

                if ((nBase != -1) && setTeb.contains(nBase) && (nDisp == nPebInTeb) && (insn.nOpcode == X86_INS_MOV) && (nDestination != -1)) {
                    setTeb.remove(nDestination);
                    setPeb.insert(nDestination);  // mov reg, [teb + 0x60]: the PEB
                } else if ((nBase != -1) && setPeb.contains(nBase) && (nDisp == nProcessHeap) && (insn.nOpcode == X86_INS_MOV) && (nDestination != -1)) {
                    setPeb.remove(nDestination);
                    setHeap.insert(nDestination);  // mov reg, [peb + 0x30]: the process heap
                } else if ((insn.nOpcode == X86_INS_MOV) && (nDestination != -1) && !insn.sOperands.contains(QChar('[')) &&
                           setPeb.contains(_family(_secondOperand(insn)))) {
                    setPeb.insert(nDestination);  // a copy
                } else if (nDestination != -1) {
                    if (_writes(insn, nDestination)) {
                        setPeb.remove(nDestination);
                        setTeb.remove(nDestination);
                        setHeap.remove(nDestination);
                    }
                }

                nPos += insn.nSize;
            }

            if (!sFlag.isEmpty()) {
                // BeingDebugged is what IsDebuggerPresent reads (Windows' own code reads it inline); the NtGlobalFlag heap
                // bits are only ever read to notice a debugger
                const bool bGlobalFlag = (sFlag == QString("PEB.NtGlobalFlag"));
                listResult.append(makeSite(KIND_PEB_FLAG, b, n, sFlag, bGlobalFlag ? WAY_NONE : WAY_PEB, bGlobalFlag));

                // the answer: in the flags (cmp / test on the field) or in the register the field is read into
                const bool bCompares = (read.nOpcode == X86_INS_CMP) || (read.nOpcode == X86_INS_TEST);
                const qint32 nInto = _family(_firstOperand(read));
                listPending.append({(qint32)listResult.count() - 1, b, nPos + read.nSize, bCompares ? ORIGIN_FLAGS : ORIGIN_REGISTER,
                                    (nInto != -1) ? QSet<qint32>({nInto}) : QSet<qint32>(), ANSWER_DEBUGGER});
            }
        }
    }

    // ---- 5b. other ways of noticing a debugger, a virtual machine or analysis tools (Check Point's anti-debug and evasion
    // encyclopedias, al-khaser). A trick with no ordinary use confirms itself; the others need what the code does with them
    auto trick = [&](KIND kind, qint32 nBuffer, qint64 nPos, const QString &sWhat) {
        listResult.append(makeSite(kind, nBuffer, nPos, sWhat, WAY_NONE, true));
    };

    auto check = [&](KIND kind, qint32 nBuffer, qint64 nPos, const QString &sWhat, qint64 nAnswer, ORIGIN origin, const QSet<qint32> &setStart, ANSWER answer) {
        listResult.append(makeSite(kind, nBuffer, nPos, sWhat, WAY_NONE, false));
        listPending.append({(qint32)listResult.count() - 1, nBuffer, nAnswer, origin, setStart, answer});
    };

    QSet<qint32> setOnlyConfirmed;  // sites named only when what follows confirms them
    QSet<qint32> setMethod;         // sites confirmed by the method when what follows does not tell

    fillCallSites();  // with the functions looked up by name
    FLOW flow(input, &decoder, mapThunks, mapCallers, mapCallSites);

    // an instruction within N_NEARBY bytes before or after nPos that satisfies the test (the same function, as far as one goes)
    auto nearby = [&](qint32 nBuffer, qint64 nPos, const std::function<bool(const XDisasmAbstract::DISASM_RESULT &, qint64)> &test) {
        const QList<XDisasmAbstract::DISASM_RESULT> listBefore = decoder.before(nBuffer, nPos, (qint32)N_NEARBY);
        qint64 nStart = nPos;

        for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
            nStart -= insn.nSize;
        }

        for (const XDisasmAbstract::DISASM_RESULT &insn : listBefore) {
            if (test(insn, nStart)) {
                return true;
            }

            nStart += insn.nSize;
        }

        for (qint64 nCurrent = nPos; nCurrent < nPos + N_NEARBY;) {
            const XDisasmAbstract::DISASM_RESULT insn = decoder.at(nBuffer, nCurrent);

            if (!insn.bIsValid || insn.bIsRet) {
                break;
            }

            if (test(insn, nCurrent)) {
                return true;
            }

            nCurrent += insn.nSize;
        }

        return false;
    };

    auto immediateOf = [&](const XDisasmAbstract::DISASM_RESULT &insn, qint32 nBuffer, qint64 nPos) -> qint64 {
        return ((insn.nImmSize > 0) && (insn.nImmSize <= 8)) ? (_readSigned(decoder.bytes(nBuffer, nPos + insn.nImmOffset), (qint32)insn.nImmSize) & 0xFFFFFFFF) : -1;
    };

    // calls whose arguments or neighbours make them a check
    {
        QHash<QString, QList<CALL>> mapCalls;

        for (const CALL &call : listCalls) {
            mapCalls[call.sFunction].append(call);
        }

        // SetLastError(constant), OutputDebugString, GetLastError: an old check (whether a debugger took the string shows in
        // the error). Logging code reads the error before it writes, never sets one just before
        auto shortlyAfter = [](const CALL &a, const CALL &b) { return (a.nBuffer == b.nBuffer) && (b.nPos > a.nPos) && (b.nPos - a.nPos <= 0x40); };

        for (const QString &sFunction : {QString("OutputDebugStringA"), QString("OutputDebugStringW")}) {
            for (const CALL &call : mapCalls.value(sFunction)) {
                bool bSet = false;
                bool bGet = false;

                for (const CALL &set : mapCalls.value("SetLastError")) {
                    bSet = bSet || (shortlyAfter(set, call) && (_argument(&decoder, bIs64, set.nBuffer, set.nPos, 0) > 0));
                }

                for (const CALL &get : mapCalls.value("GetLastError")) {
                    bGet = bGet || shortlyAfter(call, get);
                }

                if (bSet && bGet) {
                    trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "OutputDebugString + GetLastError");
                }
            }
        }

        for (const CALL &call : listCalls) {
            const FUNCTIONINFO info = _functions().value(call.sFunction);

            if ((info.role == ROLE_CLOSE)) {
                // a made-up handle: only a debugger turns it into an exception (real handles are small multiples of 4)
                // (a 32-bit constant: "mov ecx, 0xDEADBEEF" reads back sign-extended; -1 is also "not known", and the pseudo
                // handles of the current process and thread are left out with it)
                const quint64 nHandle = (quint64)_argument(&decoder, bIs64, call.nBuffer, call.nPos, 0) & 0xFFFFFFFF;

                bool bWritten = false;  // at the call itself, not a value that some way through the function might leave there

                for (const XDisasmAbstract::DISASM_RESULT &insn : decoder.before(call.nBuffer, call.nPos, 16)) {
                    bWritten = bWritten || insn.sOperands.endsWith(QString("0x%1").arg(nHandle, 0, 16));
                }

                if (bWritten && (nHandle != 0) && (nHandle < 0xFFFFFFF0) && (((nHandle & 3) != 0) || (nHandle >= 0x10000000))) {
                    trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, QString("%1(invalid handle)").arg(call.sFunction));
                }
            } else if ((call.sFunction == QString("RaiseException")) && (_argument(&decoder, bIs64, call.nBuffer, call.nPos, 0) == 0x40010005)) {
                trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "RaiseException(DBG_CONTROL_C)");
            } else if (info.role == ROLE_YIELD) {
                // NtYieldExecution compared with STATUS_NO_YIELD_PERFORMED: a single-stepped program rarely yields
                qint64 nPos = call.nPos;

                for (qint32 i = 0; i < 10; i++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(call.nBuffer, nPos);

                    if (!insn.bIsValid) {
                        break;
                    }

                    if ((insn.nOpcode == X86_INS_CMP) && (immediateOf(insn, call.nBuffer, nPos) == 0x40000024)) {
                        // drivers and spin locks look at it too: it counts only beside a check confirmed by itself
                        listResult.append(makeSite(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, YIELD_NAME, WAY_NONE, false));
                        break;
                    }

                    nPos += insn.nSize;
                }
            } else if ((info.role == ROLE_KERNEL_QUERY) && (_argument(&decoder, bIs64, call.nBuffer, call.nPos, 0) == 0x23)) {
                // windows' own getters ask this too: what the answer leads to decides
                check(KIND_DEBUGGER_API, call.nBuffer, call.nPos, QString("%1(SystemKernelDebuggerInformation)").arg(call.sFunction),
                      call.nPos + decoder.at(call.nBuffer, call.nPos).nSize, ORIGIN_OUTPUT, QSet<qint32>({0}), ANSWER_DEBUGGER);
            } else if (info.role == ROLE_OBJECT_QUERY) {
                const qint64 nClass = _argument(&decoder, bIs64, call.nBuffer, call.nPos, info.nArgument);
                bool bDebugObject = false;

                // the code around the call uses the name (Windows' own debug library only knows it)
                for (const NAMEREF &name : listNames) {
                    bDebugObject = bDebugObject || ((name.nBuffer == call.nBuffer) && (qAbs(name.nPos - call.nPos) <= 2 * N_NEARBY) &&
                                                    name.string.sText.startsWith(QString("DebugObj"), Qt::CaseInsensitive));
                }

                // or compares it in pieces: L"De" / L"Debu" as a constant (GCC), L"DebugObj" as 16 bytes (Clang, above)
                bDebugObject = bDebugObject || nearby(call.nBuffer, call.nPos, [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nPos) {
                                   return immediateOf(insn, call.nBuffer, nPos) == 0x00650044;
                               });

                if (((nClass == 2) || (nClass == 3)) && bDebugObject) {
                    trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, QString("%1(DebugObject)").arg(call.sFunction));
                }
            } else if (info.role == ROLE_CONTEXT) {
                // ContextFlags = CONTEXT_DEBUG_REGISTERS (x86 0x10010, x64 0x100010): the hardware breakpoints Dr0-Dr3
                const bool bDebugRegisters = nearby(call.nBuffer, call.nPos, [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nPos) {
                    const qint64 nValue = immediateOf(insn, call.nBuffer, nPos);
                    return (nValue == 0x10010) || (nValue == 0x100010);
                });

                if (bDebugRegisters) {
                    trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "debug registers (GetThreadContext)");
                }
            } else if ((info.role == ROLE_ALLOC) || (info.role == ROLE_PROTECT)) {
                // a guard page holding a ret: a debugger's memory breakpoint swallows the exception it should raise
                const qint64 nProtect = _argument(&decoder, bIs64, call.nBuffer, call.nPos, info.nArgument);
                const bool bRet = nearby(call.nBuffer, call.nPos, [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nPos) {
                    return (insn.nOpcode == X86_INS_MOV) && (insn.nImmSize == 1) && _firstOperand(insn).startsWith(QString("byte ptr [")) &&
                           ((immediateOf(insn, call.nBuffer, nPos) & 0xFF) == 0xC3);
                });

                if ((nProtect != -1) && (nProtect & 0x100) && bRet) {
                    trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "PAGE_GUARD page (memory breakpoint check)");
                }
            } else if ((info.role == ROLE_BLOCK_INPUT) && (_argument(&decoder, bIs64, call.nBuffer, call.nPos, 0) == 1)) {
                // BlockInput(TRUE) twice: the second call fails, unless a debugger plug-in hooked it
                for (const CALL &next : mapCalls.value(call.sFunction)) {
                    if ((next.nBuffer == call.nBuffer) && (next.nPos > call.nPos) && (next.nPos - call.nPos <= 0x80) &&
                        (_argument(&decoder, bIs64, next.nBuffer, next.nPos, 0) == 1)) {
                        trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "BlockInput twice");
                        break;
                    }
                }
            }
        }
    }

    // ---- Linux: ptrace and what goes with it
    if (input.bLinux) {
        // an argument of a call: in the registers (or on the stack, x86) of a function call, or in the kernel's registers
        auto argumentOf = [&](const CALL &call, qint32 nArgument) {
            const quint8 n0 = (quint8)decoder.bytes(call.nBuffer, call.nPos)[0];
            const bool bKernel = (n0 == 0x0F) || (n0 == 0xCD);
            const QList<qint32> listRegisters = bKernel ? _kernelRegisters(bIs64) : bIs64 ? QList<qint32>({7, 6, 2, 1, 8, 9}) : QList<qint32>();
            return _argument(&decoder, bIs64, call.nBuffer, call.nPos, nArgument, listRegisters);
        };

        auto after = [&](const CALL &call) { return call.nPos + decoder.at(call.nBuffer, call.nPos).nSize; };

        // a call of that kind within nRange bytes after (or, when nRange is negative, before) this one
        auto callNear = [&](const CALL &from, ROLE role, qint64 nRange) {
            for (const CALL &call : listCalls) {
                const qint64 nDistance = (nRange < 0) ? (from.nPos - call.nPos) : (call.nPos - from.nPos);

                if ((call.nBuffer == from.nBuffer) && (nDistance > 0) && (nDistance <= qAbs(nRange)) && (_functions().value(call.sFunction).role == role)) {
                    return true;
                }
            }

            return false;
        };

        bool bFork = false;
        bool bExec = false;
        bool bTracedChild = false;          // asks to be traced and does not start another program
        const CALL *pChanges = nullptr;     // writes the registers or the memory of the program it debugs

        for (const CALL &call : listCalls) {
            const ROLE role = _functions().value(call.sFunction).role;
            bFork = bFork || (role == ROLE_FORK);
            bExec = bExec || (role == ROLE_EXEC);
        }

        const qint64 nPtraceNumber = bIs64 ? 101 : 26;
        bool bDebugger = false;  // starts other programs and controls them (gdb, strace)

        for (const CALL &call : listCalls) {
            const qint64 nRequest = (bExec && (_functions().value(call.sFunction).role == ROLE_PTRACE)) ? argumentOf(call, 0) : -1;
            bDebugger = bDebugger || ((nRequest >= 4) && (nRequest <= 16)) || (nRequest == 0x4205) || (nRequest == 0x4206);
        }

        for (const CALL &call : listCalls) {
            const ROLE role = _functions().value(call.sFunction).role;
            const bool bThroughSyscall = (role == ROLE_SYSCALL) && (argumentOf(call, 0) == nPtraceNumber);  // syscall(SYS_ptrace, ...)

            if ((role == ROLE_PTRACE) || bThroughSyscall) {
                const qint64 nRequest = argumentOf(call, bThroughSyscall ? 1 : 0);

                if (nRequest == 0) {
                    // a debugger's child asks to be traced, then starts the program to debug
                    if (bDebugger) {
                        listResult.append(makeSite(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "ptrace(PTRACE_TRACEME)", WAY_NONE, false));
                    } else if (!callNear(call, ROLE_EXEC, N_TRACE_EXEC)) {
                        check(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "ptrace(PTRACE_TRACEME)", after(call), ORIGIN_REGISTER, {0}, ANSWER_MINUS_ONE);
                        bTracedChild = true;

                        if (!bFork && !bExec) {
                            setMethod.insert(listResult.count() - 1);  // nobody but itself to be traced: no ordinary use
                        }
                    }
                } else if ((nRequest == 16) || (nRequest == 0x4206)) {
                    bTracedChild = bTracedChild || !bExec;  // its own child: it starts no other program

                    if (callNear(call, ROLE_PARENT_ID, -0x80)) {
                        trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "debugs its own parent (ptrace)");
                    }
                } else if ((nRequest == 4) || (nRequest == 5) || (nRequest == 6) || (nRequest == 13) || (nRequest == 0x4205)) {
                    pChanges = pChanges ? pChanges : &call;
                }
            } else if ((role == ROLE_PRCTL) && (argumentOf(call, 0) == 4) && (argumentOf(call, 1) == 0)) {
                // no debugger can attach any more; programs that hold keys do it too
                listResult.append(makeSite(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "prctl(PR_SET_DUMPABLE, 0)", WAY_NONE, false));
            } else if ((role == ROLE_SIGNAL) && (argumentOf(call, 0) == 5)) {
                // a handler for SIGTRAP and an int3 right after it: a debugger takes the signal, the handler never runs
                qint64 nPos = after(call);

                for (qint32 i = 0; i < 16; i++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(call.nBuffer, nPos);

                    if (!insn.bIsValid || insn.bIsRet || insn.bIsJmp) {
                        break;
                    }

                    if ((insn.nOpcode == X86_INS_INT3) || (insn.bIsCall && (calleeOf(insn) == QString("raise")))) {
                        trick(KIND_DEBUGGER_TRICK, call.nBuffer, call.nPos, "SIGTRAP handler + int3");
                        break;
                    }

                    nPos += insn.nSize;
                }
            } else if (role == ROLE_MPROTECT) {
                SITE site = makeSite(KIND_PROTECT, call.nBuffer, call.nPos, call.sFunction, WAY_NONE, false);
                site.nProtect = argumentOf(call, 2);
                listResult.append(site);
            }
        }

        // the program debugs its own child and answers for its breakpoints: without the parent the child cannot run
        if (bFork && bTracedChild && pChanges) {
            trick(KIND_DEBUGGER_TRICK, pChanges->nBuffer, pChanges->nPos, "nanomites (debugs its own child)");
        }

        // "TracerPid" as a constant: compilers compare short texts in pieces ("TracerPi" at once in x86-64, "Trac" and "erPi")
        for (qint32 b = 0; b < input.listCode.count(); b++) {
            const QByteArray &baData = input.listCode.at(b).baData;

            for (qint64 n = baData.indexOf("Trac"); n != -1; n = baData.indexOf("Trac", n + 4)) {
                if (!baData.mid(qMax<qint64>(0, n - 32), 68).contains("erPi")) {
                    continue;
                }

                for (qint64 nBack = 1; (nBack <= 8) && (nBack <= n); nBack++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, n - nBack);

                    if (insn.bIsValid && (insn.nImmSize >= 4) && ((qint64)insn.nImmOffset == nBack)) {
                        listNames.append({b, n - nBack, {QString("TracerPid"), TEXT_LINUX, false}});
                        break;
                    }
                }
            }
        }
    }

    // names the code points at
    for (const NAMEREF &name : listNames) {
        const XDisasmAbstract::DISASM_RESULT nameInsn = decoder.at(name.nBuffer, name.nPos);
        const qint64 nAfter = name.nPos + nameInsn.nSize;
        const QString sNameInto = _firstOperand(nameInsn);
        const QSet<qint32> setName = (((nameInsn.nOpcode == X86_INS_LEA) || (nameInsn.nOpcode == X86_INS_MOV)) && !sNameInto.contains(QChar('[')) && (_family(sNameInto) != -1))
                                         ? QSet<qint32>({_family(sNameInto)})
                                         : QSet<qint32>();  // the register that holds the name (none when it is pushed)

        if (name.string.text == TEXT_DEBUG) {
            // DbgUiRemoteBreakin / DbgBreakPoint looked up and made writable: patched so that a debugger cannot attach
            const bool bPatch = name.string.sText.startsWith(QString("Dbg"), Qt::CaseInsensitive) &&
                                nearby(name.nBuffer, name.nPos, [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64) {
                                    const ROLE role = _functions().value(calleeOf(insn)).role;
                                    return insn.bIsCall && ((role == ROLE_PROTECT) || (role == ROLE_WRITE));
                                });

            if (bPatch) {
                trick(KIND_DEBUGGER_TRICK, name.nBuffer, name.nPos, QString("patches %1").arg(name.string.sText));
            }
        } else if (name.string.text == TEXT_PARENT) {
            check(KIND_DEBUGGER_TRICK, name.nBuffer, name.nPos, QString("parent process (%1)").arg(name.string.sText), nAfter, ORIGIN_NAME, setName, ANSWER_INVERTED);
        } else if ((name.string.text == TEXT_LINUX) && (name.string.sText.compare(QString("TracerPid"), Qt::CaseInsensitive) == 0)) {
            // the number after "TracerPid:" in /proc/self/status: the debugger's process, 0 without one. It comes from the
            // function the name is passed to, from atoi / sscanf after it, or it is what this function returns
            listResult.append(makeSite(KIND_DEBUGGER_TRICK, name.nBuffer, name.nPos, "TracerPid (/proc/self/status)", WAY_NONE, false));
            const qint32 nIndex = listResult.count() - 1;

            // GLib's fatal error handler stops for a debugger (int3) and aborts without one: made for developers
            const bool bStops = nearby(name.nBuffer, name.nPos, [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nPos) {
                return (insn.nOpcode == X86_INS_INT3) && (nPos > 0) && ((quint8)decoder.bytes(name.nBuffer, nPos - 1)[0] != 0xCC) &&
                       ((quint8)decoder.bytes(name.nBuffer, nPos + 1)[0] != 0xCC);
            });

            if (bStops) {
                listResult[nIndex].reaction = REACTION_HELPER;
                listResult[nIndex].sReaction = QString("breaks into the debugger (int3)");
                continue;
            }

            listPending.append({nIndex, name.nBuffer, nAfter, ORIGIN_RETURNED, {}, ANSWER_DEBUGGER});
            bool bFirst = true;

            for (qint64 nPos = nAfter; nPos < nAfter + N_TRACER_RANGE;) {
                const XDisasmAbstract::DISASM_RESULT insn = decoder.at(name.nBuffer, nPos);

                if (!insn.bIsValid || (insn.nOpcode == X86_INS_INT3)) {
                    break;
                }

                nPos += insn.nSize;

                if (!insn.bIsCall) {
                    continue;
                }

                const ROLE role = _functions().value(calleeOf(insn)).role;
                const bool bOwn = (insn.relType == XDisasmAbstract::RELTYPE_CALL) && calleeOf(insn).isEmpty() && !input.setStubs.contains(insn.nXrefToRelative);

                if ((role == ROLE_NUMBER) || (role == ROLE_SCAN) || (bFirst && bOwn)) {
                    listPending.append({nIndex, name.nBuffer, nPos, (role == ROLE_SCAN) ? ORIGIN_OUTPUT : ORIGIN_REGISTER, {0}, ANSWER_DEBUGGER});
                    break;
                }

                bFirst = false;
            }
        } else if ((name.string.text == TEXT_LINUX) && (name.string.sText != QString("ptrace"))) {
            const bool bPreload = (name.string.sText.compare(QString("LD_PRELOAD"), Qt::CaseInsensitive) == 0);
            bool bParent = false;  // the parent's name is asked for in the same function

            for (const CALL &call : listCalls) {
                bParent = bParent || ((call.nBuffer == name.nBuffer) && (qAbs(call.nPos - name.nPos) <= 4 * N_NEARBY) && (_functions().value(call.sFunction).role == ROLE_PARENT_ID));
            }

            const QString sWhat = bPreload ? QString("LD_PRELOAD") : bParent ? QString("parent process (%1)").arg(name.string.sText) : QString("tool name \"%1\"").arg(name.string.sText);
            check((bPreload || bParent) ? KIND_DEBUGGER_TRICK : KIND_TOOL, name.nBuffer, name.nPos, sWhat, nAfter, ORIGIN_NAME, setName, ANSWER_DEBUGGER);
            setOnlyConfirmed.insert(listResult.count() - 1);
        } else if (name.string.text == TEXT_VM) {
            static const QStringList listVendors = {"VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM", "XenVMMXenVMM", "prl hyperv"};
            const bool bVendor = !name.string.bTable && listVendors.contains(name.string.sText, Qt::CaseInsensitive);
            const QString sWhat = bVendor ? QString("hypervisor vendor (%1)").arg(name.string.sText)
                                          : (name.string.bTable ? QString("VM names %1").arg(name.string.sText) : QString("VM name \"%1\"").arg(name.string.sText));
            check(KIND_VM, name.nBuffer, name.nPos, sWhat, nAfter, ORIGIN_NAME, setName, ANSWER_DEBUGGER);
        } else if (name.string.text == TEXT_TOOL) {
            const QString sWhat = name.string.bTable ? QString("tool names %1").arg(name.string.sText) : QString("tool name \"%1\"").arg(name.string.sText);
            check(KIND_TOOL, name.nBuffer, name.nPos, sWhat, nAfter, ORIGIN_NAME, setName, ANSWER_DEBUGGER);
        }
    }

    // the first compare with a non-zero constant within nCount instructions after nPos: the position after it, -1 if none
    auto matchAfter = [&](qint32 nBuffer, qint64 nPos, qint32 nCount) -> qint64 {
        qint64 nCurrent = nPos + decoder.at(nBuffer, nPos).nSize;

        for (qint32 i = 0; i < nCount; i++) {
            const XDisasmAbstract::DISASM_RESULT insn = decoder.at(nBuffer, nCurrent);

            if (!insn.bIsValid || insn.bIsRet || insn.bIsCall || insn.bIsJmp) {
                break;
            }

            const qint64 nValue = immediateOf(insn, nBuffer, nCurrent);
            nCurrent += insn.nSize;

            if ((insn.nOpcode == X86_INS_CMP) && (nValue != -1) && (nValue != 0)) {
                return nCurrent;
            }
        }

        return -1;
    };

    auto hasBytes = [](const char *pData, qint64 nSize, const char *pNeedle, qint64 nNeedle) {
        for (qint64 i = 0; i + nNeedle <= nSize; i++) {
            if (memcmp(pData + i, pNeedle, nNeedle) == 0) {
                return true;
            }
        }

        return false;
    };

    // instructions only a debugger handles, or that tell a virtual machine
    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const CODE &code = input.listCode.at(b);
        const qint64 nSize = code.baData.size() - N_PAD;
        const char *pData = code.baData.constData();

        // a real instruction, not bytes inside another one (C7 45 F0 0F 00 00 00 holds "sldt"): decoding from points well
        // before it lands on it (x86 code falls into step after a few instructions). Five starts vote; one that runs into
        // bytes that are no instruction (data, padding) has no vote
        auto real = [&](qint64 n) {
            if (n == 0) {
                return true;
            }

            qint32 nLand = 0;
            qint32 nPass = 0;

            for (qint64 nBack : {64, 56, 47, 39, 31}) {
                qint64 nCurrent = qMax<qint64>(0, n - nBack);
                bool bValid = true;

                for (qint32 i = 0; (i < 48) && (nCurrent < n) && bValid; i++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, nCurrent);
                    bValid = insn.bIsValid;
                    nCurrent += bValid ? insn.nSize : 0;
                }

                if (bValid) {
                    (nCurrent == n) ? nLand++ : nPass++;
                }
            }

            return (nLand >= 3) && (nPass <= 1);
        };

        // a one- or two-byte trick inside code, not inside a table of 32-bit offsets that MSVC keeps in .text (BE A9 00 00,
        // BE B5 00 00...): at one alignment most dwords around it end in 00 00. Code has zero bytes too, but not in step
        auto inCode = [&](qint64 n) {
            for (qint64 nAlign = 0; nAlign < 4; nAlign++) {
                qint32 nSmall = 0;
                const qint64 nFirst = ((n - 16) & ~(qint64)3) + nAlign;

                for (qint64 i = nFirst; i < nFirst + 32; i += 4) {
                    nSmall += ((i >= 0) && (i + 4 <= nSize) && (pData[i + 2] == 0) && (pData[i + 3] == 0)) ? 1 : 0;
                }

                if (nSmall >= 6) {
                    return false;
                }
            }

            return real(n);
        };

        for (qint64 n = 0; n + 2 <= nSize; n++) {
            const quint8 n0 = (quint8)pData[n];
            const quint8 n1 = (quint8)pData[n + 1];

            if ((n0 == 0xCD) && (n1 == 0x2D) && !input.bLinux && ((quint8)pData[n + 2] != 0xCC) && inCode(n) && flow.reached(b, n)) {
                // not "int 2Dh; int3": that is how Windows' own DbgPrint and DebugService talk to a kernel debugger
                trick(KIND_DEBUGGER_TRICK, b, n, "int 2Dh");
            } else if ((n0 == 0xF1) && (n > 0) && ((quint8)pData[n - 1] != 0xCC) && inCode(n) && (decoder.at(b, n).sMnemonic == QString("int1")) && flow.reached(b, n)) {
                // one byte is weak evidence (tables, data): it counts only beside a check confirmed by itself (see confirm)
                listResult.append(makeSite(KIND_DEBUGGER_TRICK, b, n, ICEBP_NAME, WAY_NONE, false));
            } else if ((n0 == 0x9D) && (n >= 25) && (hasBytes(pData + n - 24, 24, "\x00\x01\x00\x00", 4) || hasBytes(pData + n - 24, 24, "\x0F\xBA", 2)) &&
                       (real(n) || (bIs64 && ((quint8)pData[n - 1] == 0x48) && real(n - 1)))) {
                // popf after setting bit 8 (0x100) of the saved flags: the trap flag
                bool bTrap = false;

                for (const XDisasmAbstract::DISASM_RESULT &insn : decoder.before(b, real(n) ? n : n - 1, 24)) {
                    bTrap = bTrap || (((insn.nOpcode == X86_INS_OR) || (insn.nOpcode == X86_INS_MOV)) && insn.sOperands.endsWith(QString(", 0x100"))) ||
                            ((insn.nOpcode == X86_INS_BTS) && insn.sOperands.endsWith(QString(", 8")));
                }

                if (bTrap && (flow.reached(b, n) || (bIs64 && flow.reached(b, n - 1)))) {
                    trick(KIND_DEBUGGER_TRICK, b, n, "trap flag (popf)");
                }
            } else if ((n0 == 0x0F) && ((n1 == 0x00) || (n1 == 0x01))) {
                // the descriptor tables and the task register: their addresses differ inside some virtual machines
                const QString sMnemonic = decoder.at(b, n).sMnemonic;

                if (((sMnemonic == QString("sidt")) || (sMnemonic == QString("sgdt")) || (sMnemonic == QString("sldt")) || (sMnemonic == QString("str"))) && real(n) && flow.reached(b, n)) {
                    // the table's address compared with a constant soon after: equal means "a virtual machine"
                    const qint64 nCompare = matchAfter(b, n, 8);

                    if (nCompare != -1) {
                        check(KIND_VM, b, n, sMnemonic.toUpper(), nCompare, ORIGIN_FLAGS, {}, ANSWER_INVERTED);
                    }
                }
            } else if ((n0 == 0xED) && (n >= 32) && (hasBytes(pData + n - 32, 32, "\x68\x58\x4D\x56", 4) || hasBytes(pData + n - 32, 32, "\x58\x56", 2)) && real(n)) {
                // in eax, dx with VMware's magic 'VMXh' or its port 0x5658: the VMware backdoor
                bool bVmware = false;

                for (const XDisasmAbstract::DISASM_RESULT &insn : decoder.before(b, n, 32)) {
                    bVmware = bVmware || insn.sOperands.endsWith(QString("0x564d5868")) || insn.sOperands.endsWith(QString("0x5658"));
                }

                // equal to the magic means VMware; Visual Studio's profiler asks as well, so what follows decides
                const qint64 nCompare = bVmware ? matchAfter(b, n, 8) : -1;

                if (nCompare != -1) {
                    check(KIND_VM, b, n, "VMware backdoor (in eax, dx)", nCompare, ORIGIN_FLAGS, {}, ANSWER_INVERTED);
                }
            } else if ((n0 == 0x0F) && (n1 == 0xA2) && real(n)) {
                // cpuid leaf 1, then bit 31 of ecx (or of its copy): "a hypervisor is running"
                qint64 nLeaf = -1;

                for (const XDisasmAbstract::DISASM_RESULT &insn : decoder.before(b, n, 16)) {
                    if ((_family(_firstOperand(insn)) == 0) && (insn.nOpcode == X86_INS_MOV) && (insn.nImmSize > 0)) {
                        nLeaf = insn.sOperands.section(QChar(','), 1).trimmed().toLongLong(nullptr, 0);
                    }
                }

                // cpuid leaf 0x40000000, the hypervisor's name, compared with a virtual machine's in pieces ("VMwa", "VBox",
                // "KVMK", "XenV"; a compiler's inlined strcmp): by "cmp", or by "xor ...; or ...". The first jump after it
                // decides, equal is zero. Compared as a string, the name check follows it
                if (nLeaf == 0x40000000) {
                    qint64 nCurrent = n + 2;
                    bool bVendor = false;

                    for (qint32 i = 0; i < 40; i++) {
                        const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, nCurrent);

                        if (!insn.bIsValid || insn.bIsRet || insn.bIsCall) {
                            break;
                        }

                        if (bVendor && (insn.bIsCondJmp || (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND))) {
                            check(KIND_VM, b, n, "hypervisor vendor (cpuid 0x40000000)", nCurrent, ORIGIN_FLAGS, {}, ANSWER_INVERTED);
                            break;
                        }

                        const qint64 nValue = immediateOf(insn, b, nCurrent);
                        bVendor = bVendor || (nValue == 0x61774D56) || (nValue == 0x786F4256) || (nValue == 0x4B4D564B) || (nValue == 0x566E6558);
                        nCurrent += insn.nSize;
                    }
                }

                qint64 nPos = n + 2;

                for (qint32 i = 0; (nLeaf == 1) && (i < 14); i++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, nPos);

                    if (!insn.bIsValid || insn.bIsRet || insn.bIsCall) {
                        break;
                    }

                    const qint64 nValue = immediateOf(insn, b, nPos);
                    const qint32 nInto = _family(_firstOperand(insn));

                    if (((insn.nOpcode == X86_INS_SAR) || (insn.nOpcode == X86_INS_SHR)) && (nValue == 0x1F) && (nInto != -1)) {
                        check(KIND_VM, b, n, "hypervisor bit (cpuid)", nPos + insn.nSize, ORIGIN_REGISTER, {nInto}, ANSWER_DEBUGGER);
                        break;
                    }

                    if (((insn.nOpcode == X86_INS_TEST) || (insn.nOpcode == X86_INS_AND)) && (nValue == 0x80000000)) {
                        check(KIND_VM, b, n, "hypervisor bit (cpuid)", nPos + insn.nSize, ORIGIN_FLAGS, {}, ANSWER_DEBUGGER);
                        break;
                    }

                    nPos += insn.nSize;
                }
            } else if (!input.bLinux && (n0 == 0xD4) && (n1 == 0x02) && (n + 4 <= nSize) && ((quint8)pData[n + 2] == 0xFE) && ((quint8)pData[n + 3] == 0x7F)) {
                // KUSER_SHARED_DATA.KdDebuggerEnabled at 0x7FFE02D4: read directly, or through a register set to it
                for (qint32 nBack = 1; (nBack <= 8) && (n - nBack >= 0); nBack++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, n - nBack);

                    if (!insn.bIsValid || ((qint32)insn.nSize < nBack + 4)) {
                        continue;
                    }

                    const qint64 nAt = n - nBack;
                    const qint64 nNext = nAt + insn.nSize;
                    const bool bCompares = (insn.nOpcode == X86_INS_CMP) || (insn.nOpcode == X86_INS_TEST);

                    if ((insn.memType != XDisasmAbstract::MEMTYPE_NONE) && (insn.nXrefToMemory == 0x7FFE02D4)) {
                        check(KIND_DEBUGGER_TRICK, b, nAt, "KUSER_SHARED_DATA.KdDebuggerEnabled", nNext, bCompares ? ORIGIN_FLAGS : ORIGIN_REGISTER,
                              bCompares ? QSet<qint32>() : QSet<qint32>({_family(_firstOperand(insn))}), ANSWER_DEBUGGER);
                        break;
                    }

                    if ((insn.nOpcode == X86_INS_MOV) && (immediateOf(insn, b, nAt) == 0x7FFE02D4)) {
                        const qint32 nPointer = _family(_firstOperand(insn));
                        const XDisasmAbstract::DISASM_RESULT read = decoder.at(b, nNext);
                        const bool bReadCompares = (read.nOpcode == X86_INS_CMP) || (read.nOpcode == X86_INS_TEST);

                        if (read.bIsValid && (_memoryBase(read) == nPointer)) {
                            check(KIND_DEBUGGER_TRICK, b, nAt, "KUSER_SHARED_DATA.KdDebuggerEnabled", nNext + read.nSize, bReadCompares ? ORIGIN_FLAGS : ORIGIN_REGISTER,
                                  bReadCompares ? QSet<qint32>() : QSet<qint32>({_family(_firstOperand(read))}), ANSWER_DEBUGGER);
                        }

                        break;
                    }
                }
            } else if ((n0 == 0xCC) && (n > 0) && ((quint8)pData[n - 1] != 0xCC) && ((quint8)pData[n + 1] != 0xCC)) {
                // cmp ..., 0xCC inside a loop (or a loop the compiler unrolled): a search for the int3 a debugger writes over code
                auto comparesInt3 = [&](const XDisasmAbstract::DISASM_RESULT &insn, qint64 nAt) {
                    return insn.bIsValid && (insn.nOpcode == X86_INS_CMP) && (((insn.nImmSize == 1) && ((quint8)pData[nAt + insn.nImmOffset] == 0xCC)) ||
                                                                              ((insn.nImmSize == 4) && (_readU32(pData + nAt + insn.nImmOffset) == 0xCC)));
                };

                for (qint64 nBack = 1; (nBack <= 7) && (n - nBack >= 0); nBack++) {
                    const XDisasmAbstract::DISASM_RESULT insn = decoder.at(b, n - nBack);

                    if (!comparesInt3(insn, n - nBack) || ((qint64)insn.nImmOffset != nBack) || !real(n - nBack)) {
                        continue;
                    }

                    qint32 nCompares = 0;

                    if (!flow.insideLoop(b, n - nBack)) {
                        nearby(b, n - nBack, [&](const XDisasmAbstract::DISASM_RESULT &other, qint64 nAt) {
                            nCompares += comparesInt3(other, nAt) ? 1 : 0;
                            return nCompares >= N_UNROLLED;
                        });
                    }

                    if ((nCompares == 0) || (nCompares >= N_UNROLLED)) {
                        check(KIND_DEBUGGER_TRICK, b, n - nBack, "0xCC scan (software breakpoints)", n - nBack + insn.nSize, ORIGIN_FLAGS, {}, ANSWER_INVERTED);
                    }

                    break;
                }
            }
        }
    }

    // ---- 6. what the code does with each answer
    for (const PENDING &pending : listPending) {
        SITE &site = listResult[pending.nIndex];
        TRACE trace = flow.trace(pending.nBuffer, pending.nPos, pending.origin, pending.setStart, pending.answer, site.nAddress);

        // Linux programs say it before they quit ("Debugger detected!"). A time limit is left out: ordinary programs give up
        // with a message too
        if (input.bLinux && (trace.reaction == REACTION_HELPER) && trace.bOnlyQuits && (site.kind != KIND_TIMING)) {
            trace.reaction = REACTION_HOSTILE;
            trace.sHow += QString(", then quits");
        }

        if (trace.reaction < site.reaction) {
            continue;  // the answer was found in another place already
        }

        site.reaction = trace.reaction;
        site.nReaction = trace.nAt;
        site.sReaction = trace.sHow;
    }

    for (qint32 nIndex : setMethod) {
        listResult[nIndex].bDistinctive = (listResult.at(nIndex).reaction != REACTION_HOSTILE);
    }

    // Linux: "gdb" or "LD_PRELOAD" alone is in too many ordinary programs to name it
    for (qint32 i = listResult.count() - 1; i >= 0; i--) {
        if (setOnlyConfirmed.contains(i) && (listResult.at(i).reaction != REACTION_HOSTILE)) {
            listResult.removeAt(i);
        }
    }

    std::sort(listResult.begin(), listResult.end(), [](const SITE &a, const SITE &b) { return a.nAddress < b.nAddress; });

    return listResult;
}

HelperCodeChecks::CONFIRMATION HelperCodeChecks::confirm(const QList<SITE> &listSites)
{
    QList<const SITE *> listChecks;

    for (const SITE &site : listSites) {
        if (site.kind != KIND_PROTECT) {
            listChecks.append(&site);
        }
    }

    // each check on its own: confirmed by its method or by what the code does with its answer. Two questions combined do
    // not confirm anything by themselves: ordinary getters combine IsDebuggerPresent, CheckRemoteDebuggerPresent and the
    // kernel-debugger query too
    CONFIRMATION result = {LEVEL_NONE, QStringList(), QString()};

    for (const SITE *pSite : listChecks) {
        QString sReason;

        if (pSite->bDistinctive) {
            result.listConfirmed.append(pSite->sWhat);  // the method says it all
            continue;
        } else if (pSite->reaction == REACTION_HOSTILE) {
            sReason = QString("%1 at 0x%2").arg(pSite->sReaction).arg(pSite->nReaction, 0, 16);
        }

        if (!sReason.isEmpty()) {
            result.listConfirmed.append(QString("%1 -> %2").arg(pSite->sWhat, sReason));
        } else if ((pSite->reaction == REACTION_HELPER) && result.sHelper.isEmpty()) {
            result.sHelper = QString("%1 -> %2").arg(pSite->sWhat, pSite->sReaction);
        }
    }

    if (!result.listConfirmed.isEmpty()) {
        for (const QString &sWeak : {ICEBP_NAME, YIELD_NAME}) {
            for (const SITE *pSite : listChecks) {
                if (pSite->sWhat == sWeak) {
                    result.listConfirmed.append(sWeak);
                    break;
                }
            }
        }

        result.level = LEVEL_CONFIRMED;
    } else if (!result.sHelper.isEmpty()) {
        result.level = LEVEL_HELPER;
    } else {
        // a question worth listing: more than a lone IsDebuggerPresent (every Visual C++ runtime has one) or a time measurement
        for (const SITE *pSite : listChecks) {
            if ((pSite->way == WAY_PEB) || (pSite->way == WAY_PORT) || ((pSite->way == WAY_API) && (pSite->sWhat != QString("IsDebuggerPresent")) && (pSite->sWhat != QString("Debugger.IsAttached"))) ||
                ((pSite->kind == KIND_DEBUGGER_API) && (pSite->way == WAY_NONE)) || (pSite->kind == KIND_DEBUGGER_TRICK) || (pSite->kind == KIND_VM) ||
                (pSite->kind == KIND_TOOL)) {
                result.level = LEVEL_UNCONFIRMED;
            }
        }
    }

    return result;
}

QList<QList<HelperCodeChecks::SITE>> HelperCodeChecks::places(const QList<SITE> &listSites, qint64 nGap)
{
    QList<QList<SITE>> listResult;

    for (const SITE &site : listSites) {
        if (site.kind == KIND_PROTECT) {
            continue;
        }

        if (listResult.isEmpty() || (site.nGroup != listResult.last().last().nGroup) || ((qint64)(site.nAddress - listResult.last().last().nAddress) > nGap)) {
            listResult.append(QList<SITE>());
        }

        listResult.last().append(site);
    }

    return listResult;
}

QSet<XADDR> HelperCodeChecks::reach(const INPUT &input, XADDR nAddress, qint32 nDepth)
{
    QSet<XADDR> setResult;
    DECODER decoder(input);
    QList<QPair<XADDR, qint32>> listWork = {{nAddress, 0}};

    while (!listWork.isEmpty() && (setResult.count() < N_REACH_MAX)) {
        const QPair<XADDR, qint32> work = listWork.takeLast();
        qint64 nPos = 0;
        const qint32 nBuffer = decoder.bufferOf(work.first, &nPos);

        if (nBuffer == -1) {
            continue;
        }

        while (setResult.count() < N_REACH_MAX) {
            const XADDR nCurrent = input.listCode.at(nBuffer).nAddress + nPos;

            if (setResult.contains(nCurrent)) {
                break;
            }

            const XDisasmAbstract::DISASM_RESULT insn = decoder.at(nBuffer, nPos);

            if (!insn.bIsValid || (insn.nOpcode == X86_INS_INT3)) {
                break;
            }

            setResult.insert(nCurrent);

            if (insn.bIsRet) {
                break;
            }

            if (insn.relType == XDisasmAbstract::RELTYPE_CALL) {
                if (work.second < nDepth) {
                    listWork.append({insn.nXrefToRelative, work.second + 1});
                }
            } else if (insn.relType == XDisasmAbstract::RELTYPE_JMP_COND) {
                listWork.append({insn.nXrefToRelative, work.second});
            } else if ((insn.relType == XDisasmAbstract::RELTYPE_JMP_UNCOND) || (insn.relType == XDisasmAbstract::RELTYPE_JMP)) {
                listWork.append({insn.nXrefToRelative, work.second});
                break;
            } else if (insn.bIsJmp) {
                break;  // jmp reg / jmp [mem]: where it goes is not known here
            }

            nPos += insn.nSize;
        }
    }

    return setResult;
}

// the registers inside the brackets of a memory operand
static QList<qint32> _addressRegisters(const QString &sOperand)
{
    QList<qint32> listResult;
    const qint32 nOpen = sOperand.indexOf(QChar('['));

    for (const QString &sPart : sOperand.mid(nOpen + 1, sOperand.indexOf(QChar(']')) - nOpen - 1).split(QChar(' '), Qt::SkipEmptyParts)) {
        const qint32 nFamily = _family(sPart.section(QChar('*'), 0, 0));

        if (nFamily != -1) {
            listResult.append(nFamily);
        }
    }

    return listResult;
}

// Flattened control flow: "cmp state, K1; je block", and the block sets the state to K2, another number of the same group.
// Random numbers: programs that translate error codes or device numbers do the same with numbers that share their upper or
// lower half, and readers of file formats with numbers that are text. nStates: how many numbers lead on to another one
static void _findFlattened(const HelperCodeChecks::INPUT &input, DECODER *pDecoder, HelperCodeChecks::OBFUSCATION *pResult)
{
    struct COMPARE {
        qint64 nPos;
        quint32 nValue;
        qint64 nTarget;  // where the code goes on when the state is this number
    };

    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const HelperCodeChecks::CODE &code = input.listCode.at(b);
        const char *pData = code.baData.constData();
        const qint64 nSize = code.baData.size() - N_PAD;
        QList<COMPARE> listCompares;

        auto judge = [&]() {
            QSet<quint32> setValues;

            for (const COMPARE &compare : listCompares) {
                setValues.insert(compare.nValue);
            }

            if (setValues.count() < N_FLAT_STATES) {
                return;
            }

            QSet<quint32> setFrom;
            QSet<quint32> setTo;  // many different ones: comparing interface ids leads to one error code again and again
            QSet<quint32> setStates;

            for (const COMPARE &compare : listCompares) {
                qint64 nPos = compare.nTarget;
                qint32 nJumps = 0;

                for (qint32 i = 0; i < N_FLAT_BLOCK; i++) {
                    const XDisasmAbstract::DISASM_RESULT insn = pDecoder->at(b, nPos);

                    if (!insn.bIsValid || insn.bIsRet) {
                        break;
                    }

                    if ((insn.nImmSize == 4) && ((insn.nOpcode == X86_INS_MOV) || (insn.nOpcode == X86_INS_CMP))) {
                        const quint32 nValue = _readU32(pData + nPos + insn.nImmOffset);

                        if ((insn.nOpcode == X86_INS_CMP) && setValues.contains(nValue)) {
                            break;  // back at the place that chooses
                        }

                        if ((insn.nOpcode == X86_INS_MOV) && (nValue != compare.nValue) && setValues.contains(nValue)) {
                            setFrom.insert(compare.nValue);
                            setTo.insert(nValue);
                            setStates.insert(compare.nValue);
                            setStates.insert(nValue);
                        }
                    }

                    nPos += insn.nSize;

                    if (insn.bIsJmp && !insn.bIsCondJmp && (insn.relType != XDisasmAbstract::RELTYPE_JMP_COND)) {
                        if ((insn.relType == XDisasmAbstract::RELTYPE_NONE) || (++nJumps > 2)) {
                            break;
                        }

                        nPos = (qint64)(insn.nXrefToRelative - code.nAddress);
                    }
                }
            }

            QSet<quint32> setUpper;
            QSet<quint32> setLower;
            qint32 nText = 0;

            for (quint32 nValue : setStates) {
                setUpper.insert(nValue >> 16);
                setLower.insert(nValue & 0xFFFF);
                bool bText = true;

                for (qint32 i = 0; i < 32; i += 8) {
                    bText = bText && (((nValue >> i) & 0xFF) >= 0x20) && (((nValue >> i) & 0xFF) < 0x7F);
                }

                nText += bText ? 1 : 0;
            }

            const qint32 nStates = setStates.count();

            if ((setFrom.count() >= N_FLAT_STATES) && (setTo.count() * 2 >= setFrom.count()) && (setFrom.count() * 5 >= setValues.count() * 3) && (setUpper.count() * 10 >= nStates * 9) &&
                (setLower.count() * 10 >= nStates * 9) && (nText * 2 < nStates)) {
                pResult->nFlattened = pResult->nStates ? pResult->nFlattened : (code.nAddress + listCompares.first().nPos);
                pResult->nStates += setFrom.count();
            }
        };

        for (qint64 n = 0; n + 16 <= nSize; n++) {
            const quint8 nByte = (quint8)pData[n];
            const quint8 nNext = (quint8)pData[n + 1];

            if ((nByte != 0x3D) && ((nByte != 0x81) || ((nNext & 0x38) != 0x38))) {
                continue;
            }

            const XDisasmAbstract::DISASM_RESULT insn = pDecoder->at(b, n);

            if (!insn.bIsValid || (insn.nOpcode != X86_INS_CMP) || (insn.nImmSize != 4)) {
                continue;
            }

            const quint32 nValue = _readU32(pData + n + insn.nImmOffset);

            // no small numbers, and no simple ones (0x00800080)
            const QSet<quint8> setBytes = {(quint8)nValue, (quint8)(nValue >> 8), (quint8)(nValue >> 16), (quint8)(nValue >> 24)};

            if ((nValue < 0x100000) || (nValue >= 0xFFF00000) || (setBytes.count() < 3)) {
                continue;
            }

            const XDisasmAbstract::DISASM_RESULT jump = pDecoder->at(b, n + insn.nSize);
            const bool bEqual = jump.bIsValid && (jump.nOpcode == X86_INS_JE);

            if (!bEqual && (!jump.bIsValid || (jump.nOpcode != X86_INS_JNE))) {
                continue;
            }

            if (!listCompares.isEmpty() && (n - listCompares.last().nPos >= N_FLAT_GAP)) {
                judge();
                listCompares.clear();
            }

            listCompares.append({n, nValue, bEqual ? (qint64)(jump.nXrefToRelative - code.nAddress) : (n + insn.nSize + jump.nSize)});
        }

        judge();
    }
}

// A virtual machine that hides its own instructions (VMProtect and others): the next instruction is read from memory, decoded
// with a key held in a register, and decides where the code jumps. Ordinary interpreters jump by what they read as it is
static void _findMachine(const HelperCodeChecks::INPUT &input, DECODER *pDecoder, HelperCodeChecks::OBFUSCATION *pResult)
{
    enum VALUE { VALUE_OTHER = 0, VALUE_READ, VALUE_DECODED };
    const qint32 nStack = 4;

    for (qint32 b = 0; b < input.listCode.count(); b++) {
        const HelperCodeChecks::CODE &code = input.listCode.at(b);
        const char *pData = code.baData.constData();
        const qint64 nSize = code.baData.size() - N_PAD;

        for (qint64 n = 1; (n + 8 <= nSize) && (pResult->nDecodedJumps < N_MACHINE_MAX); n++) {
            const quint8 nNext = (quint8)pData[n + 1];

            if (((quint8)pData[n] != 0xFF) || (((nNext & 0xF8) != 0xE0) && (nNext != 0x24))) {
                continue;
            }

            const qint64 nJump = (input.bIs64 && (((quint8)pData[n - 1] & 0xF0) == 0x40)) ? (n - 1) : n;
            const XDisasmAbstract::DISASM_RESULT jump = pDecoder->at(b, nJump);

            if (!jump.bIsValid || !jump.bIsJmp) {
                continue;
            }

            VALUE values[16] = {};
            bool bFixed[16] = {};  // holds a number from the code: no changing key (Rust flips the top bit before a jump table)
            auto best = [&](const QList<qint32> &listRegisters) {
                VALUE result = VALUE_OTHER;

                for (qint32 nRegister : listRegisters) {
                    result = qMax(result, values[nRegister]);
                }

                return result;
            };

            for (const XDisasmAbstract::DISASM_RESULT &insn : pDecoder->before(b, nJump, N_MACHINE_BACK)) {
                if (insn.bIsCall || insn.bIsJmp || insn.bIsCondJmp || insn.bIsRet) {
                    std::fill(std::begin(values), std::end(values), VALUE_OTHER);
                    std::fill(std::begin(bFixed), std::end(bFixed), false);
                    continue;
                }

                const qint32 nTo = _family(_firstOperand(insn));
                const QString sFrom = _secondOperand(insn);
                const qint32 nFrom = _family(sFrom);
                const bool bMemory = sFrom.contains(QChar('['));

                if (nTo == -1) {
                    continue;
                }

                const QList<qint32> listAddress = bMemory ? _addressRegisters(sFrom) : QList<qint32>();
                // read through a register, not from the stack or a fixed place
                const bool bRead = bMemory && !listAddress.isEmpty() && !listAddress.contains(nStack);

                const bool bKeyFixed = (nFrom != -1) && (bFixed[nTo] || bFixed[nFrom]);
                const bool bMove = (insn.nOpcode == X86_INS_MOV) || (insn.nOpcode == X86_INS_MOVABS);
                bFixed[nTo] = bMove && !bMemory && ((nFrom == -1) || bFixed[nFrom]);

                switch (insn.nOpcode) {
                    case X86_INS_MOV:
                    case X86_INS_MOVABS:
                    case X86_INS_MOVZX:
                    case X86_INS_MOVSX:
                    case X86_INS_MOVSXD:
                        values[nTo] = bMemory ? ((best(listAddress) == VALUE_DECODED) ? VALUE_DECODED : (bRead ? VALUE_READ : VALUE_OTHER)) : ((nFrom != -1) ? values[nFrom] : VALUE_OTHER);
                        break;
                    case X86_INS_XOR:
                        if (bMemory) {
                            values[nTo] = bRead ? VALUE_DECODED : VALUE_OTHER;
                        } else if (nFrom != -1) {
                            values[nTo] = ((nFrom != nTo) && (qMax(values[nTo], values[nFrom]) != VALUE_OTHER)) ? (bKeyFixed ? qMax(values[nTo], values[nFrom]) : VALUE_DECODED) : VALUE_OTHER;
                        }
                        break;
                    case X86_INS_LEA: values[nTo] = best(listAddress); break;
                    case X86_INS_ADD:
                    case X86_INS_SUB: values[nTo] = (nFrom != -1) ? qMax(values[nTo], values[nFrom]) : values[nTo]; break;
                    default: break;
                }
            }

            const qint32 nTarget = _family(jump.sOperands);

            if (((nTarget != -1) ? values[nTarget] : best(_addressRegisters(jump.sOperands))) == VALUE_DECODED) {
                pResult->nMachine = pResult->nDecodedJumps ? pResult->nMachine : (code.nAddress + nJump);
                pResult->nDecodedJumps++;
            }
        }
    }
}

HelperCodeChecks::OBFUSCATION HelperCodeChecks::obfuscation(const INPUT &input)
{
    OBFUSCATION result = {};
    DECODER decoder(input);

    _findFlattened(input, &decoder, &result);
    _findMachine(input, &decoder, &result);

    if (result.nDecodedJumps < N_MACHINE_MIN) {
        result.nDecodedJumps = 0;
    }

    return result;
}

QString HelperCodeChecks::protectToString(qint64 nProtect)
{
    switch (nProtect) {
        case 0x01: return "PAGE_NOACCESS";
        case 0x02: return "PAGE_READONLY";
        case 0x04: return "PAGE_READWRITE";
        case 0x08: return "PAGE_WRITECOPY";
        case 0x10: return "PAGE_EXECUTE";
        case 0x20: return "PAGE_EXECUTE_READ";
        case 0x40: return "PAGE_EXECUTE_READWRITE";
        case 0x80: return "PAGE_EXECUTE_WRITECOPY";
        default: return (nProtect >= 0) ? QString("0x%1").arg(nProtect, 0, 16) : QString();
    }
}
