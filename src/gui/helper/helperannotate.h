// DiE Helper (fork addition): annotation scripts for Ghidra and IDA. What the Helper found statically (library
// functions, recovered strings, API-hash constants, GetProcAddress / LoadLibrary arguments, entry point, TLS
// callbacks, debugger checks, VirtualProtect calls) is written as a Python script that puts names and comments
// into the user's own Ghidra or IDA database. Addresses are RVAs, so the scripts fit any copy with the same layout
// (the work file and its .clean copy). The scripts only label and comment; they never patch bytes. Nothing is
// executed here; no GUI code.
#ifndef HELPERANNOTATE_H
#define HELPERANNOTATE_H

#include <QCoreApplication>
#include <QList>
#include <QStringList>

#include "helperapihash.h"
#include "helpercodechecks.h"
#include "helperlibsigs.h"
#include "helperstrings.h"

class HelperAnnotate {
    Q_DECLARE_TR_FUNCTIONS(HelperAnnotate)

public:
    // What goes into the scripts; the header fields come from the file itself (readHeader)
    struct INPUT {
        QString sFileName;          // the file the addresses belong to
        bool bIs64;
        XADDR nImageBase;
        quint32 nSizeOfImage;
        quint32 nEntryPointRVA;
        quint32 nMainRVA;           // Linux: main(), found from the start code; 0 when not known
        bool bIsElf;
        QByteArray baEntryBytes;    // the first bytes at the entry point: the scripts check them before changing anything
        QList<quint32> listTlsRVAs;
        QList<quint32> listStoppedTlsRVAs;  // callbacks of the original that a TLS step stopped (the code is still there)
        QList<HelperLibSigs::MATCH> listLibraries;
        QList<HelperStrings::RECORD> listStrings;
        QList<HelperApiHash::HIT> listHashes;
        QList<HelperApiHash::CALLSITE> listCallSites;
        QList<HelperCodeChecks::SITE> listCodeChecks;  // debugger checks and VirtualProtect calls (from the file itself)
    };

    struct ANNOTATION {
        quint32 nRVA;
        QString sLabel;      // empty: comment only
        bool bFunction;      // the label names a function start
        QStringList listComments;
    };

    struct RESULT {
        bool bSuccess;
        QString sError;
        QString sGhidraScript;
        QString sIdaScript;
        qint32 nLabels;
        qint32 nComments;
        qint32 nSkipped;     // outside the image
        QStringList listLog;
    };

    // Header facts (image base, size, entry point and its bytes, TLS callbacks) and the code checks; false if neither PE nor ELF
    static bool readHeader(const QString &sFileName, INPUT *pInput, QString *psError);
    // readHeader + strings, API hashes, library functions (for the Tools menu; the Assistant reuses its own results)
    static INPUT collect(const QString &sFileName, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct = nullptr);

    static QList<ANNOTATION> build(const INPUT &input, qint32 *pnSkipped = nullptr);
    // Writes <sBaseName>.ghidra.py and <sBaseName>.ida.py into sFolder
    static RESULT write(const INPUT &input, const QString &sFolder, const QString &sBaseName);

    static QString ghidraScript(const INPUT &input, const QList<ANNOTATION> &listAnnotations);
    static QString idaScript(const INPUT &input, const QList<ANNOTATION> &listAnnotations);

private:
    static QString _pyString(const QString &sText);
    static QString _sanitizeLabel(const QString &sName);
    static QString _data(const INPUT &input, const QList<ANNOTATION> &listAnnotations);
};

#endif  // HELPERANNOTATE_H
