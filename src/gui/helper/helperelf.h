// DiE Helper (fork addition): reads the layout of a Linux program or library (ELF) from its bytes: segments, sections,
// libraries, and which address belongs to which function (symbols, library stubs). Works without a section table, which
// packers and small protected programs remove. Every offset and size in the file is checked before it is used.
#ifndef HELPERELF_H
#define HELPERELF_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include "xbinary.h"

class HelperElf {
public:
    struct SEGMENT {  // PT_LOAD only
        qint64 nOffset;
        qint64 nFileSize;  // clamped to the file
        XADDR nAddress;
        qint64 nMemorySize;
        bool bRead;
        bool bWrite;
        bool bExecute;
    };

    struct SECTION {
        QString sName;
        quint32 nType;
        qint64 nOffset;
        qint64 nSize;       // in memory (or in the file when it is not loaded)
        qint64 nFileSize;   // 0 for .bss, clamped to the file
        XADDR nAddress;     // 0 when it is not loaded
        bool bLoaded;
        bool bWrite;
        bool bExecute;
    };

    struct RESULT {
        bool bIsValid;
        QString sError;
        bool bIs64;
        bool bBigEndian;
        quint16 nMachine;
        QString sMachine;            // "x86-64", "x86", "ARM", "MIPS"...
        bool bIsX86;                 // x86 or x86-64: the code can be followed
        bool bLibrary;               // a shared library, not a (position independent) program
        bool bDynamic;               // uses shared libraries
        bool bSymbols;               // has a symbol table (not stripped)
        bool bSectionsMissing;       // no section table
        bool bSectionsBroken;        // a section table that points outside the file
        XADDR nBase;                 // lowest loaded address
        XADDR nEntry;                // 0: none
        XADDR nInit;                 // the init function, 0: none
        XADDR nMain;                 // main(), as the start code passes it on; 0: not found
        qint64 nEnd;                 // where the headers say the file ends
        qint64 nDynamic;             // file offset of the dynamic segment, -1: none
        qint64 nDynamicSize;         // its size in the file
        QList<SEGMENT> listSegments;
        QList<SECTION> listSections;
        QStringList listLibraries;
        QSet<QString> setImports;
        QHash<XADDR, QString> mapSlots;      // import slot (GOT entry) -> function
        QHash<XADDR, QString> mapFunctions;  // function or library stub -> name
        QSet<XADDR> setStubs;                // the library stubs among them
        XADDR nGot;                          // what 32-bit position independent code addresses its data from
    };

    static const quint32 SECTION_NOBITS = 8;

    static bool isElf(const QByteArray &baStart);
    static RESULT parse(const QByteArray &baFile);
    // the file offset of a loaded address, -1 if it is not in the file
    static qint64 toOffset(const RESULT &elf, XADDR nAddress);
    // address -> value for the relative relocations of a program at the addresses its file gives: tables of addresses are
    // zeros in the file. Only RELA; the values of REL and RELR are already in place
    static QHash<XADDR, quint64> relocations(const QByteArray &baFile, const RESULT &elf);
};

#endif  // HELPERELF_H
