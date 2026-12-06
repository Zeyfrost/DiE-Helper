// DiE Helper (fork addition): static .NET cleaning, all on copies, nothing is ever loaded or run:
// - probe: what an assembly carries and the signs of .NET packers (single-file bundle, Costura, assemblies inside
//   resources, anti-tamper, invalid metadata streams);
// - unwrap: extract those files (bundle entries, inflated Costura assemblies, resources);
// - rename: a copy with readable names in place of the scrambled ones (new metadata in a section of its own);
// - decompile: a C# project written by ILSpy's command-line tool (ilspycmd), which reads the file only.
// Unwrap and rename are adapted from vmpeel's layers/dotnet.py (MIT by permission of its author).
// No GUI code; safe on a worker thread.
#ifndef HELPERNETCLEAN_H
#define HELPERNETCLEAN_H

#include <QCoreApplication>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>

#include "xbinary.h"

class HelperNetClean {
    Q_DECLARE_TR_FUNCTIONS(HelperNetClean)

public:
    struct SIGN {
        QString sName;      // "Costura.Fody", "Assembly inside a resource", ...
        QString sDetails;   // the evidence
    };

    struct PROBE {
        bool bIsNet;                 // a .NET assembly with readable metadata
        bool bBundle;                // a .NET single-file bundle (native host + appended files)
        QString sBundleVersion;
        qint32 nBundleFiles;
        QString sBundleMain;         // the application's own assembly inside the bundle
        qint32 nResources;
        qint32 nCostura;             // Costura.Fody embedded files
        qint32 nEmbeddedPe;          // resources that are PE files
        QList<SIGN> listSigns;

        bool hasPayload() const { return bBundle || (nCostura > 0) || (nEmbeddedPe > 0); }
    };

    struct EXTRACTED {
        QString sPath;
        QString sWhat;
        qint64 nSize;
        bool bAssembly;              // a PE file (an assembly or a native library)
    };

    struct UNWRAP_RESULT {
        bool bSuccess;
        QString sError;
        QString sFolder;
        QString sMainAssembly;       // bundles: the application's own assembly, extracted
        QList<EXTRACTED> listFiles;
        QStringList listLog;
    };

    struct RENAMED {
        QString sKind;               // "type", "namespace", "method", "field", "property", "event", "parameter", "generic parameter"
        QString sOld;                // escaped like the evidence shows it
        QString sNew;
    };

    struct RENAME_RESULT {
        bool bSuccess;               // true: sOutput written (nTotal > 0)
        QString sError;
        qint32 nTotal;
        QList<QPair<QString, qint32>> listCounts;  // kind -> count
        QList<RENAMED> listRenamed;  // one row per (kind, old name), capped
        QStringList listLog;
    };

    struct DECOMPILE_RESULT {
        bool bSuccess;
        QString sError;
        QString sFolder;
        QString sProject;            // the .csproj
        qint32 nFiles;               // .cs files
        qint64 nLines;
        QStringList listFiles;       // relative paths of the .cs files, largest first, capped
        QStringList listLog;
    };

    static PROBE probe(const QString &sFileName);
    static UNWRAP_RESULT unwrap(const QString &sFileName, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct = nullptr);
    static RENAME_RESULT rename(const QString &sFileName, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);

    // ilspycmd: the path set in Options -> Helper, else the .NET global tool folder, else PATH; empty if not found
    static QString findIlSpyCmd();
    static QString ilSpyInstallAdvice();
    static DECOMPILE_RESULT decompile(const QString &sFileName, const QString &sFolder, const QStringList &listReferenceFolders,
                                      XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPERNETCLEAN_H
