// DiE Helper (fork addition): signatures of Microsoft's C / C++ runtime, made on this machine from the Visual Studio
// (or Build Tools) and Windows SDK installed here. Microsoft's libraries are not redistributable, so their signatures
// are never shipped: they are made once, the first time a Visual C++ program needs them. C++ port of Sextant's
// msvc.py, objfile.py (COFF and archive part) and make_from_objects (https://github.com/EGKrb/sextant, Apache-2.0).
// Static libraries are read as data; nothing is executed except vswhere.exe (to find
// the Visual Studio installations).
#ifndef HELPERMSVCSIGS_H
#define HELPERMSVCSIGS_H

#include <QCoreApplication>
#include <QStringList>

#include "helperlibsigs.h"

class HelperMsvcSigs {
    Q_DECLARE_TR_FUNCTIONS(HelperMsvcSigs)

public:
    struct TOOLSET {
        QString sVersion;   // 14.44.35207
        QString sArch;      // x64, x86
        QString sFolder;    // ...\VC\Tools\MSVC\<version>\lib\<arch>
        QString sUcrt;      // ...\Windows Kits\10\Lib\<sdk>\ucrt\<arch>
        QString sSdk;
        QStringList listLibraries;
    };

    // a function of an object file: its bytes, the bytes the relocations change (mask 0), the functions it calls
    struct OBJFUNCTION {
        QString sName;
        QByteArray baData;
        QByteArray baMask;
        QList<QPair<qint32, QString>> listCalls;
        QString sOrigin;    // member/section/offset: names with the same origin are aliases
    };

    static QList<TOOLSET> getToolsets();
    static bool isVisualStudioPresent();
    static bool hasSignatures(const QString &sProcessor);  // made already for this processor ("x86:LE:64")
    static QString toolsetName(const TOOLSET &toolset);    // msvc-<version>-<arch>
    static QString toolsetProcessor(const TOOLSET &toolset);

    // makes the signatures of every toolset of a processor (empty: all), unless made already (bForce: again)
    static QStringList makeAll(const QString &sProcessor, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct = nullptr, bool bForce = false);
    static bool make(const TOOLSET &toolset, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct = nullptr);

    // COFF objects (also /bigobj) and ar archives (.lib)
    static QList<OBJFUNCTION> coffFunctions(const QByteArray &baData, const QString &sMember, quint16 *pnMachine);
    static QList<QPair<QString, QByteArray>> archiveMembers(const QByteArray &baData);
    static QString undecorateX86(const QString &sName);
};

#endif  // HELPERMSVCSIGS_H
