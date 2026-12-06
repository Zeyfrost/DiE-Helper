// DiE Helper (fork addition): library-function signatures. Recognises the functions of known libraries (zlib,
// OpenSSL, the C runtimes...) inside a binary from their bytes, the link-dependent bytes masked, and the functions
// they call. C++ port of Sextant's signatures.py (https://github.com/EGKrb/sextant, Apache-2.0):
// same .sxsig format, same index and matching rules; function starts come from .pdata,
// calls, exports and gaps instead of a full function analysis. Nothing is executed; no GUI code.
#ifndef HELPERLIBSIGS_H
#define HELPERLIBSIGS_H

#include <QCoreApplication>
#include <QList>
#include <QPair>
#include <QSharedPointer>
#include <QStringList>
#include <QVariantMap>

#include "xbinary.h"

class XPE;

class HelperLibSigs {
    Q_DECLARE_TR_FUNCTIONS(HelperLibSigs)

public:
    struct SIGNATURE {
        QString sName;
        QByteArray baPattern;  // the function's bytes (masked ones are 0)
        QByteArray baMask;     // 1 where the byte is significant
        QList<QPair<qint32, QString>> listCalls;  // (offset of the call, callee name)
        QString sAlias;        // signatures of one function under several names share it
        qint32 nFixed;         // significant bytes
        qint32 nLibrary;       // index into SET::listLibraries
    };

    struct SET {
        QString sProcessor;  // "x86:LE:64"
        QStringList listLibraries;     // set names ("zlib-clang64", "msvc-14.44.35207-x64")
        QStringList listDescriptions;  // same order: "zlib; Windows x64, Clang (MSYS2 CLANG64)"
        QList<SIGNATURE> listSignatures;
    };

    struct MATCH {
        quint32 nRVA;
        qint64 nOffset;
        XADDR nAddress;
        QString sName;
        QString sLibrary;      // set name
        qint32 nSize;
        qint32 nConfirmed;     // calls whose callee already had the expected name
    };

    struct LIBRARY {
        QString sKey;          // set name
        QString sDescription;
        qint32 nFunctions;
    };

    struct RESULT {
        bool bIsValid;
        QString sError;
        QStringList listToolchains;  // "msvc", "clang64", "ucrt64", "mingw64", "mingw32"; empty: unknown
        QStringList listSets;        // signature files used
        qint32 nSignatures;
        qint32 nCandidates;          // places tried
        QList<MATCH> listMatches;    // by address
        QList<LIBRARY> listLibraries;  // most functions first
        QString sAdvice;             // how to get (more) signatures, when some are missing
        QStringList listLog;
    };

    // Identifies the library functions of a PE file (x86 / x64). Loads the signature files that fit the file's
    // processor and toolchain; makes the Visual C++ ones first when the file was built with Visual C++ and the
    // local Visual Studio has not been used yet (HelperMsvcSigs).
    static RESULT identify(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct = nullptr);

    // What built the file, as far as it tells: Rich header -> msvc; MinGW: .eh_frame, libgcc / libstdc++,
    // msvcrt.dll vs the UCRT, libc++. pbCertain: the file really says it (Rich header, GCC / Clang traits), rather
    // than the MinGW flavours being only the likely candidates for choosing signature files.
    static QStringList detectToolchains(XPE *pPE, XBinary::_MEMORY_MAP *pMemoryMap, bool *pbCertain = nullptr);
    static QString toolchainsToString(const QStringList &listToolchains);  // "Visual C++", "MinGW-w64 (GCC)"...

    // Folders: <LOCALAPPDATA>/DiE-Helper/sigs (made here: Visual C++), .../sigs/pack (downloaded)
    static QString getSigsFolder();
    static QString getPackFolder();
    static QString getStatusText();  // one line per source, for Options -> Helper
    // Downloads the newest signature pack published with Sextant's releases (asked for by the user)
    static bool downloadPack(QStringList *pListLog, QString *psError, XBinary::PDSTRUCT *pPdStruct = nullptr);

    // .sxsig files: xz / gzip / plain JSON ("sextant-signatures", version 1); a binary cache next to them
    static bool loadSetFile(const QString &sFileName, SET *pSet, QString *psError, XBinary::PDSTRUCT *pPdStruct = nullptr);
    static bool saveSetFile(const QString &sFileName, const QString &sName, const QString &sProcessor, const QList<SIGNATURE> &listSignatures, QString *psError);
    // adds or replaces one entry of a folder's index.json
    static bool writeIndexEntry(const QString &sFolder, const QString &sKey, const QVariantMap &mapEntry);

    static const qint32 N_MAX_SIZE = 4096;  // bytes of a function kept in its signature
    static const qint32 N_MIN_SIZE = 12;    // shorter functions are too common to recognise
    static const qint32 N_MIN_FIXED = 10;   // significant bytes a signature needs

private:
    struct INDEXED;
    static QSharedPointer<INDEXED> _getIndexed(const QString &sProcessor, const QStringList &listToolchains, QStringList *pListSets, QStringList *pListLog,
                                               XBinary::PDSTRUCT *pPdStruct);
};

#endif  // HELPERLIBSIGS_H
