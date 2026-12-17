// DiE Helper (fork addition): "hidden imports" - Windows functions a program finds at run time instead of importing
// them (by API hash, or by name through GetProcAddress) become real entries of the import table in a COPY, so
// disassemblers and DiE list them like any import. Static only: the names come from HelperApiHash's scan; the copy's
// original descriptors and IATs stay as they are (copied into the new table), so the program behaves the same.
#ifndef HELPERHIDDENIMPORTS_H
#define HELPERHIDDENIMPORTS_H

#include <QSet>
#include <QStringList>

#include "helperapihash.h"

class HelperHiddenImports {
public:
    struct FUNCTION {
        QString sLibrary;  // "kernel32.dll"
        QString sName;     // "VirtualAlloc"
        QString sSource;   // "ror13 hash at 0x140001234" / "GetProcAddress at 0x1400010A0"
    };

    struct RESULT {
        bool bSuccess;
        QString sError;
        QList<FUNCTION> listAdded;
        QStringList listLog;
    };

    // the hidden functions of a scan that the file does not import yet (exact System32 export names only)
    static QList<FUNCTION> find(const HelperApiHash::RESULT &scan, const QSet<QString> &stImported);
    // scans sInput and writes sOutput with the hidden functions added to its import table; sError when there are none
    static RESULT write(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);
    // the same with a scan already made (the Assistant's decode step)
    static RESULT write(const QString &sInput, const QString &sOutput, const HelperApiHash::RESULT &scan);
};

#endif  // HELPERHIDDENIMPORTS_H
