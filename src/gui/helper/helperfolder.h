// DiE Helper (fork addition): a whole folder at once - every file is scanned (evidence, DiE, verdict), and on request
// unpacked by the Unpack Assistant into a folder of its own, with one overview page. Used by the batch window and the
// command line (--assist-folder). Runs off the GUI thread; nothing is ever executed.
#ifndef HELPERFOLDER_H
#define HELPERFOLDER_H

#include <QColor>
#include <QCoreApplication>
#include <QMutex>
#include <QStringList>
#include <atomic>
#include <functional>

#include "helperassistant.h"

class HelperFolder {
    Q_DECLARE_TR_FUNCTIONS(HelperFolder)

public:
    struct SETTINGS {
        QString sFolder;
        QStringList listMasks;
        bool bRecursive;
        bool bUnpack;       // false: only scan
        bool bAll;          // also files with nothing to unpack
        QString sOutput;    // where the results folder is created
        HelperAssistant::OPTIONS options;
        HelperHints hints;
    };

    struct ROW {
        QString sFileName;   // absolute path
        QString sType;       // "PE32 EXE", "PE64 DLL (.NET)", "ZIP", ...
        QString sVerdict;    // HelperVerdict::RESULT::sShort, "n/a" for other files
        QColor colorVerdict; // invalid for "n/a"
        QString sCertainty;
        qint32 nPackingScore;      // -1 = n/a
        qint32 nObfuscationScore;  // -1 = n/a
        QString sDetections;
        QString sTopIndicators;
        HelperAssistant::OUTCOME outcome;
        QString sResult;     // empty = not unpacked
        QString sResultFolder;
        QString sReport;
        QStringList listLeft;
    };

    // Shared with one run: the stop flag and the PDSTRUCT in use
    struct CONTROL {
        std::atomic<bool> bStop{false};
        QMutex mutex;
        XBinary::PDSTRUCT *pCurrentPdStruct = nullptr;
    };

    struct SUMMARY {
        qint32 nTotal;
        qint32 nScanned;
        qint32 nUnpacked;    // files the assistant worked on
        bool bStopped;
        qint64 nElapsedMs;
        QString sError;
        QString sResults;    // folder with all results; empty = nothing was unpacked
        QString sOverview;   // overview.html in it
    };

    static SUMMARY run(const SETTINGS &settings, CONTROL *pControl, const std::function<void(const QString &)> &onProgress, const std::function<void(const ROW &)> &onRow);
    static void stop(CONTROL *pControl);  // any thread

private:
    static void _setCurrentPdStruct(CONTROL *pControl, XBinary::PDSTRUCT *pPdStruct);
    static ROW _scan(const QString &sFileName, XScanEngine *pScanEngine, bool bDatabaseLoaded, const SETTINGS &settings, CONTROL *pControl, HelperEvidence::RESULT *pEvidence,
                     QList<XScanEngine::SCANSTRUCT> *pListRecords);
    static void _unpack(ROW *pRow, const SETTINGS &settings, const QString &sResults, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords,
                        CONTROL *pControl);
    static QString _overview(const SETTINGS &settings, const SUMMARY &summary, const QList<ROW> &listRows);
};

#endif  // HELPERFOLDER_H
