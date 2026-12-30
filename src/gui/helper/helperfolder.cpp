// DiE Helper (fork addition): scans and unpacks a whole folder (see helperfolder.h).
#include "helperfolder.h"

#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QUrl>
#include <new>

#include "die_script.h"
#include "helperevidence.h"
#include "helperfiles.h"
#include "helperreport.h"
#include "helperverdict.h"
#include "xformats.h"

static const qint64 N_SCAN_TIMEOUT_MS = 120000;           // DiE scan budget per file; a stuck file must not stall the rest
static const qint64 N_UNPACK_TIMEOUT_MS = 15 * 60 * 1000;  // all steps of one file
static const qint32 N_TOP_INDICATORS = 3;
static const qint32 N_MAX_LEFT = 3;                       // open points per file in the overview; the rest is in its report
static const qint32 N_MAX_OTHERS = 2000;                  // files left alone, listed in the overview

void HelperFolder::stop(CONTROL *pControl)
{
    pControl->bStop.store(true);

    QMutexLocker locker(&pControl->mutex);

    if (pControl->pCurrentPdStruct) {
        XBinary::setPdStructStopped(pControl->pCurrentPdStruct);
    }
}

void HelperFolder::_setCurrentPdStruct(CONTROL *pControl, XBinary::PDSTRUCT *pPdStruct)
{
    QMutexLocker locker(&pControl->mutex);

    pControl->pCurrentPdStruct = pPdStruct;

    if (pPdStruct && pControl->bStop.load()) {
        XBinary::setPdStructStopped(pPdStruct);
    }
}

HelperFolder::ROW HelperFolder::_scan(const QString &sFileName, XScanEngine *pScanEngine, bool bDatabaseLoaded, const SETTINGS &settings, CONTROL *pControl,
                                      HelperEvidence::RESULT *pEvidence, QList<XScanEngine::SCANSTRUCT> *pListRecords)
{
    ROW result = {};
    result.sFileName = sFileName;
    result.nPackingScore = -1;
    result.nObfuscationScore = -1;

    // One PDSTRUCT per file: a per-file deadline that expires sets bIsStop, which must not stop the next files
    XBinary::PDSTRUCT pdStruct = XBinary::createPdStruct();
    XBinary::setPdStructDeadline(&pdStruct, N_SCAN_TIMEOUT_MS);
    _setCurrentPdStruct(pControl, &pdStruct);

    *pEvidence = HelperEvidence::analyze(sFileName);
    bool bTimedOut = false;

    if (bDatabaseLoaded && !pControl->bStop.load()) {
        XScanEngine::SCAN_OPTIONS scanOptions = settings.options.scanOptions;
        *pListRecords = pScanEngine->scanFile(sFileName, &scanOptions, &pdStruct).listRecords;
        bTimedOut = XBinary::isPdStructDeadlineExpired(&pdStruct);
    }

    if (pEvidence->bIsValid) {
        result.sType = HelperEvidence::formatToString(*pEvidence);

        if (pEvidence->bIsNET) {
            result.sType += QString(" (.NET)");
        }

        HelperVerdict::RESULT verdict = HelperVerdict::compute(*pEvidence, *pListRecords);

        result.sVerdict = verdict.sShort;
        result.colorVerdict = verdict.color;
        result.sCertainty = HelperVerdict::getCertaintyTexts(verdict).join("; ");
        result.nPackingScore = verdict.nPackingScore;
        result.nObfuscationScore = verdict.nObfuscationScore;

        QStringList listTop;

        for (qint32 i = 0; (i < verdict.listIndicators.count()) && (listTop.count() < N_TOP_INDICATORS); i++) {
            if (verdict.listIndicators.at(i).category != HelperEvidence::CATEGORY_INFO) {
                listTop.append(verdict.listIndicators.at(i).sTitle);
            }
        }

        result.sTopIndicators = listTop.join(QString("; "));
    } else {
        XBinary::FT fileType = XFormats::getPrefFileType(sFileName, XBinary::FT_FLAG_FORMATS, &pdStruct);
        result.sType = XBinary::fileTypeIdToString(fileType);
        result.sVerdict = QString("n/a");
    }

    _setCurrentPdStruct(pControl, nullptr);  // before pdStruct goes out of scope

    QStringList listDetections;

    for (const XScanEngine::SCANSTRUCT &record : *pListRecords) {
        if (!record.sName.isEmpty()) {
            QString sTitle = HelperVerdict::getRecordTitle(record);

            if (!listDetections.contains(sTitle)) {
                listDetections.append(sTitle);
            }
        }
    }

    if (!bDatabaseLoaded) {
        listDetections.append(QString("(DiE database not loaded)"));
    } else if (bTimedOut) {
        listDetections.append(QString("(DiE scan timed out)"));
    }

    result.sDetections = listDetections.join(QString("; "));

    return result;
}

void HelperFolder::_unpack(ROW *pRow, const SETTINGS &settings, const QString &sResults, const HelperEvidence::RESULT &evidence,
                           const QList<XScanEngine::SCANSTRUCT> &listRecords, CONTROL *pControl)
{
    HelperAssistant assistant;
    assistant.start(pRow->sFileName, evidence, listRecords, settings.options, settings.hints);

    if (!assistant.hasWork() || (!settings.bAll && !assistant.isUnpackable())) {
        return;
    }

    // the whole name: a.exe and a.dll are often side by side
    const QString sFolder = HelperFiles::newFolder(sResults, QFileInfo(pRow->sFileName).fileName().left(80) + QString(".assistant"));

    if (sFolder.isEmpty()) {
        pRow->sResult = tr("Not done: cannot create a folder");
        return;
    }

    assistant.setWorkFolder(sFolder);

    XBinary::PDSTRUCT pdStruct = XBinary::createPdStruct();
    XBinary::setPdStructDeadline(&pdStruct, N_UNPACK_TIMEOUT_MS);
    _setCurrentPdStruct(pControl, &pdStruct);

    try {
        assistant.runAll(&pdStruct);
    } catch (const std::bad_alloc &) {
        _setCurrentPdStruct(pControl, nullptr);
        pRow->sResult = tr("Not finished: not enough memory");
        pRow->sResultFolder = sFolder;
        return;
    }

    _setCurrentPdStruct(pControl, nullptr);
    QDir().rmdir(sFolder);  // (only when nothing was written)
    pRow->sResultFolder = QFileInfo(sFolder).isDir() ? sFolder : QString();
    pRow->sReport = assistant.getReportFileName();
    pRow->listLeft = assistant.getWhatsLeft();

    if (assistant.isFinished()) {
        pRow->outcome = assistant.getOutcome();
        pRow->sResult = assistant.getOutcomeText();
    } else {
        pRow->sResult = pControl->bStop.load() ? tr("Not finished: stopped") : tr("Not finished: took too long");
    }
}

HelperFolder::SUMMARY HelperFolder::run(const SETTINGS &settings, CONTROL *pControl, const std::function<void(const QString &)> &onProgress,
                                        const std::function<void(const ROW &)> &onRow)
{
    SUMMARY result = {};
    QElapsedTimer timer;
    timer.start();

    // --- 1. collect the files, before anything is written: the results may go into the same folder
    static const QRegularExpression regExpResults("(?:^|/)[^/]+\\.(assistant|unpacked)(_\\d+)?/");
    QStringList listFiles;
    {
        QDirIterator::IteratorFlags iteratorFlags = settings.bRecursive ? QDirIterator::Subdirectories : QDirIterator::NoIteratorFlags;
        QDirIterator it(settings.sFolder, settings.listMasks, QDir::Files | QDir::Hidden | QDir::System | QDir::NoSymLinks, iteratorFlags);

        while (it.hasNext() && !pControl->bStop.load()) {
            const QString sFile = it.next();

            // results of an earlier run are no input
            if (settings.bUnpack && sFile.mid(settings.sFolder.size()).contains(regExpResults)) {
                continue;
            }

            listFiles.append(sFile);

            if ((listFiles.count() % 500) == 0) {
                onProgress(tr("Collecting files... %1").arg(listFiles.count()));
            }
        }
    }

    listFiles.sort(Qt::CaseInsensitive);
    result.nTotal = (qint32)listFiles.count();

    if (settings.bUnpack && result.nTotal && !pControl->bStop.load()) {
        const QString sName = QDir(settings.sFolder).dirName();
        result.sResults = HelperFiles::newFolder(settings.sOutput, (sName.isEmpty() ? QString("folder") : sName) + QString(".unpacked"));

        if (result.sResults.isEmpty()) {
            result.sError = tr("Cannot create a folder in %1").arg(QDir::toNativeSeparators(settings.sOutput));
            return result;
        }
    }

    // --- 2. load the DiE database once
    DiE_Script dieScript;
    bool bDatabaseLoaded = false;

    if (!pControl->bStop.load() && (result.nTotal > 0)) {
        onProgress(tr("Loading the DiE database... (%1 files to scan)").arg(result.nTotal));

        XBinary::PDSTRUCT pdStruct = XBinary::createPdStruct();
        XScanEngine::SCAN_OPTIONS scanOptions = settings.options.scanOptions;
        _setCurrentPdStruct(pControl, &pdStruct);
        bDatabaseLoaded = dieScript.loadDatabase(&scanOptions, &pdStruct);
        _setCurrentPdStruct(pControl, nullptr);
    }

    // --- 3. scan, and unpack
    QList<ROW> listRows;

    for (qint32 i = 0; (i < result.nTotal) && !pControl->bStop.load(); i++) {
        const QString &sFileName = listFiles.at(i);
        const QString sShortName = QFileInfo(sFileName).fileName();
        onProgress(tr("Scanning %1 / %2: %3").arg(i + 1).arg(result.nTotal).arg(sShortName));

        ROW row = {};
        HelperEvidence::RESULT evidence = {};
        QList<XScanEngine::SCANSTRUCT> listRecords;

        try {
            row = _scan(sFileName, &dieScript, bDatabaseLoaded, settings, pControl, &evidence, &listRecords);
        } catch (const std::bad_alloc &) {
            // one damaged file must not end the whole run
            _setCurrentPdStruct(pControl, nullptr);
            evidence = {};
            row = {};
            row.sFileName = sFileName;
            row.sVerdict = QString("n/a (not enough memory)");
            row.nPackingScore = -1;
            row.nObfuscationScore = -1;
        }

        if (pControl->bStop.load()) {
            break;  // the last file may be half-scanned: do not show a partial result
        }

        if (settings.bUnpack && evidence.bIsValid) {
            onProgress(tr("Unpacking %1 / %2: %3").arg(i + 1).arg(result.nTotal).arg(sShortName));

            try {
                _unpack(&row, settings, result.sResults, evidence, listRecords, pControl);
            } catch (const std::bad_alloc &) {
                _setCurrentPdStruct(pControl, nullptr);
                row.sResult = tr("Not finished: not enough memory");
            }

            result.nUnpacked += row.sResult.isEmpty() ? 0 : 1;
        }

        result.nScanned++;
        listRows.append(row);
        onRow(row);
    }

    result.bStopped = pControl->bStop.load();
    result.nElapsedMs = timer.elapsed();

    if (result.nUnpacked) {
        const QString sOverview = QDir(result.sResults).filePath(QString("overview.html"));

        if (HelperReport::save(sOverview, _overview(settings, result, listRows))) {
            result.sOverview = sOverview;
        }
    } else if (!result.sResults.isEmpty()) {
        QDir().rmdir(result.sResults);
        result.sResults.clear();
    }

    return result;
}

QString HelperFolder::_overview(const SETTINGS &settings, const SUMMARY &summary, const QList<ROW> &listRows)
{
    const QDir dirSource(settings.sFolder);
    const QDir dirResults(summary.sResults);
    QMap<HelperAssistant::OUTCOME, qint32> mapOutcomes;
    QString sRows;
    QString sOthers;
    qint32 nOthers = 0;

    auto link = [&](const QString &sPath, const QString &sText) {
        // relative: the folder can be moved
        return QString("<a href=\"%1\">%2</a>").arg(QString::fromLatin1(QUrl::toPercentEncoding(dirResults.relativeFilePath(sPath), "/")), sText.toHtmlEscaped());
    };

    for (const ROW &row : listRows) {
        const QString sName = QDir::toNativeSeparators(dirSource.relativeFilePath(row.sFileName)).toHtmlEscaped();

        if (row.sResult.isEmpty()) {
            if (nOthers++ < N_MAX_OTHERS) {
                sOthers += QString("<tr><td>%1</td><td>%2</td><td>%3</td></tr>\n").arg(sName, row.sType.toHtmlEscaped(), row.sVerdict.toHtmlEscaped());
            }

            continue;
        }

        mapOutcomes[row.outcome]++;
        QStringList listLinks;

        if (!row.sReport.isEmpty()) {
            listLinks.append(link(row.sReport, tr("report")));
        }

        if (!row.sResultFolder.isEmpty()) {
            listLinks.append(link(row.sResultFolder, tr("folder")));
        }

        QStringList listLeft = row.listLeft.mid(0, N_MAX_LEFT);

        if (row.listLeft.count() > N_MAX_LEFT) {
            listLeft.append(tr("(%1 more in the report)").arg(row.listLeft.count() - N_MAX_LEFT));
        }

        sRows += QString("<tr><td>%1</td><td>%2</td><td>%3</td><td style=\"color:%4\">%5</td><td>%6</td><td>%7</td></tr>\n")
                     .arg(sName, row.sType.toHtmlEscaped(), row.sVerdict.toHtmlEscaped(), HelperAssistant::outcomeToColor(row.outcome).name(), row.sResult.toHtmlEscaped(),
                          listLeft.join(QChar('\n')).toHtmlEscaped().replace(QChar('\n'), QString("<br>")), listLinks.join(QString(" &middot; ")));
    }

    QStringList listCounts;

    for (HelperAssistant::OUTCOME outcome : {HelperAssistant::OUTCOME_SOURCE, HelperAssistant::OUTCOME_CLEAN, HelperAssistant::OUTCOME_PARTLY, HelperAssistant::OUTCOME_PACKED}) {
        if (mapOutcomes.value(outcome)) {
            listCounts.append(QString("%1 x %2").arg(mapOutcomes.value(outcome)).arg(HelperAssistant::outcomeToString(outcome).toLower()));
        }
    }

    if (mapOutcomes.value(HelperAssistant::OUTCOME_NONE)) {
        listCounts.append(tr("%1 x not finished").arg(mapOutcomes.value(HelperAssistant::OUTCOME_NONE)));
    }

    const QString sTitle = tr("Unpacked: %1").arg(QDir::toNativeSeparators(settings.sFolder)).toHtmlEscaped();
    QString sHtml = QString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>%1</title>\n<style>\n"
                            "body{font-family:Segoe UI,Arial,sans-serif;font-size:14px;margin:24px;color:#222;background:#fff}\n"
                            "table{border-collapse:collapse;margin:8px 0 24px}\n"
                            "th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}\n"
                            "th{background:#f0f0f0}\ntd:first-child{min-width:200px}\ntd:last-child{white-space:nowrap}\n</style></head><body>\n<h1>%1</h1>\n")
                        .arg(sTitle);
    sHtml += QString("<p>%1<br>%2</p>\n")
                 .arg(tr("%1 file(s) worked on: %2.").arg(summary.nUnpacked).arg(listCounts.join(QString(", "))).toHtmlEscaped(),
                      QDateTime::currentDateTime().toString(QString("yyyy-MM-dd HH:mm")));

    if (summary.bStopped) {
        sHtml += QString("<p><b>%1</b></p>\n").arg(tr("Stopped after %1 of %2 files.").arg(summary.nScanned).arg(summary.nTotal).toHtmlEscaped());
    }

    sHtml += QString("<table>\n<tr><th>%1</th><th>%2</th><th>%3</th><th>%4</th><th>%5</th><th>%6</th></tr>\n%7</table>\n")
                 .arg(tr("File"), tr("Type"), tr("Before"), tr("Result"), tr("What is left"), tr("Open"), sRows);

    if (nOthers) {
        sHtml += QString("<h2>%1</h2>\n<table>\n<tr><th>%2</th><th>%3</th><th>%4</th></tr>\n%5</table>\n")
                     .arg(tr("Nothing to unpack (%1)").arg(nOthers), tr("File"), tr("Type"), tr("Verdict"), sOthers);

        if (nOthers > N_MAX_OTHERS) {
            sHtml += QString("<p>%1</p>\n").arg(tr("(%1 more)").arg(nOthers - N_MAX_OTHERS));
        }
    }

    return sHtml + QString("</body></html>\n");
}
