// DiE Helper (fork addition): finds API-hashing constants (ror13, Metasploit block_api ror13+module, crc32, djb2, fnv1a32, sdbm) and dynamic API resolution call sites.
// Static only: code is disassembled (never executed or emulated); the API-name database is built once from the export tables of
// System32 DLLs, which are read as data files, never loaded. No GUI code; safe on a worker thread.
#ifndef HELPERAPIHASH_H
#define HELPERAPIHASH_H

#include <QList>
#include <QString>

#include "helpercodechecks.h"
#include "xbinary.h"

class HelperApiHash {
public:
    struct HIT {
        qint64 nOffset;        // file offset of the instruction (code immediate) or of the dword (data table)
        XADDR nAddress;        // virtual address of the same place, (XADDR)-1 if not mapped
        quint32 nHash;
        QString sAlgorithm;    // "ror13", "ror13+module", "crc32", "djb2", "fnv1a32", "sdbm"
        QString sLibrary;      // "kernel32.dll" (for the module-independent algorithms: the first listed DLL that exports the name)
        QString sFunction;     // "LoadLibraryA"
    };

    struct CALLSITE {
        XADDR nAddress;        // address of the call instruction
        QString sCallee;       // "KERNEL32.dll!GetProcAddress"
        QString sArgument;     // "\"Sleep\"", "\"kernel32.dll\" (stack)", "ordinal 5", "? (computed)", ...
    };

    // functions looked up by number: a function that walks a DLL's export names, hashes them and compares with a number
    struct BYNUMBER {
        XADDR nResolver;       // the first such function, 0 if none
        qint32 nNumbers;       // different numbers passed to it
        QString sFormula;      // "crc32", or a rotate formula found by trying ("upper xor rol24"); empty if none fits
        QList<HIT> listNamed;  // the numbers with a name (nOffset / nAddress: the call), each once
    };

    struct RESULT {
        bool bIsValid;         // false: not a PE or could not be read (see sError)
        QString sError;        // also set (with bIsValid true) when the API-name database could not be built
        QList<HIT> listHits;   // sorted by offset
        QList<CALLSITE> listCallSites;  // calls of GetProcAddress / LoadLibrary* / GetModuleHandle* / Ldr* with their name argument
        qint32 nKnownApis;     // distinct export names in the database
        BYNUMBER byNumber;     // its names are in listHits too
    };

    static RESULT scan(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct = nullptr);
    // the code buffers of HelperCodeChecks::read(); quick when no code reads an export table
    static BYNUMBER lookedUpByNumber(const HelperCodeChecks::INPUT &input);
    // true if a System32 DLL exports this exact name (the export tables are read as data on first use, never loaded)
    static bool isKnownApiName(const QString &sName);
    // the DLL that exports this exact name ("kernel32.dll"; the first of the scanned System32 DLLs), empty if none
    static QString libraryOf(const QString &sName);
};

#endif  // HELPERAPIHASH_H
