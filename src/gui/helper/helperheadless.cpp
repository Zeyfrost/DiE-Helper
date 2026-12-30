// DiE Helper (fork addition): the Unpack Assistant without a window (see helperheadless.h).
#include "helperheadless.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <new>

#include "../../global.h"
#include "dieupdater.h"
#include "helperassistant.h"
#include "helperevidence.h"
#include "helperfiles.h"
#include "helperfolder.h"
#include "helperhints.h"
#include "helperscan.h"
#include "helpersettings.h"
#include "xoptions.h"
#include "xscanengineoptionswidget.h"

#ifdef USE_XSIMD
#include "xsimd.h"
#endif
#ifdef USE_YARA
#include "xyara.h"
#endif
#ifdef Q_OS_WIN
#include <windows.h>
#endif

static void _print(const QString &sText)
{
    // a GUI-subsystem program: write to the handle the caller redirected, else to the console it was started from
    QByteArray baText = sText.toUtf8();
#ifdef Q_OS_WIN
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    if ((hOut == nullptr) || (hOut == INVALID_HANDLE_VALUE)) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        }
    }

    if ((hOut != nullptr) && (hOut != INVALID_HANDLE_VALUE)) {
        DWORD nWritten = 0;
        WriteFile(hOut, baText.constData(), (DWORD)baText.size(), &nWritten, nullptr);
    }
#else
    fwrite(baText.constData(), 1, baText.size(), stdout);
    fflush(stdout);
#endif
}

static QString _value(const QStringList &listArguments, const QString &sName)
{
    qint32 nIndex = listArguments.indexOf(sName);

    return ((nIndex >= 0) && (nIndex + 1 < listArguments.count())) ? listArguments.at(nIndex + 1) : QString();
}

static QString _oneLine(const QString &sText)
{
    QString sResult = sText;
    sResult.replace(QChar('\n'), QChar(' ')).replace(QChar('\r'), QChar(' '));

    return sResult.simplified();
}

bool HelperHeadless::isRequested(const QStringList &listArguments)
{
    return listArguments.contains(QString("--assist")) || listArguments.contains(QString("--assist-folder"));
}

// every file of a folder: one line per file, then the summary
static int _runFolder(const QStringList &listArguments, const QString &sFolder, const QString &sRoot, const HelperAssistant::OPTIONS &options)
{
    HelperFolder::SETTINGS settings = {};
    settings.sFolder = QDir(sFolder).absolutePath();
    settings.listMasks = QStringList(QString("*"));
    settings.bRecursive = !listArguments.contains(QString("--no-subfolders"));
    settings.bUnpack = !listArguments.contains(QString("--plan"));
    settings.bAll = listArguments.contains(QString("--all"));
    settings.sOutput = sRoot;
    settings.options = options;
    settings.hints.load(HelperSettings::resolveHintsPath());

    HelperFolder::CONTROL control;
    bool bPacked = false;
    const HelperFolder::SUMMARY summary = HelperFolder::run(settings, &control, [](const QString &) {}, [&](const HelperFolder::ROW &row) {
        bPacked |= (row.outcome == HelperAssistant::OUTCOME_PACKED);
        _print(QString("File: %1 | %2 | %3 | %4 | %5\n")
                   .arg(QDir::toNativeSeparators(QDir(settings.sFolder).relativeFilePath(row.sFileName)), row.sType, row.sVerdict, row.sResult.isEmpty() ? QString("-") : row.sResult,
                        row.sResultFolder.isEmpty() ? QString("-") : QFileInfo(row.sResultFolder).fileName()));
    });

    if (!summary.sError.isEmpty()) {
        _print(QString("Error: %1\n").arg(summary.sError));
        return 1;
    }

    _print(QString("Files: %1 scanned, %2 worked on\nFolder: %3\n")
               .arg(summary.nScanned)
               .arg(summary.nUnpacked)
               .arg(summary.sResults.isEmpty() ? QString("(none)") : QDir::toNativeSeparators(summary.sResults)));

    return bPacked ? 2 : 0;
}

static int _run(const QStringList &listArguments)
{
    QString sFileName = _value(listArguments, QString("--assist"));
    const QString sInputFolder = _value(listArguments, QString("--assist-folder"));
    QString sRoot = _value(listArguments, QString("--out"));
    bool bPlanOnly = listArguments.contains(QString("--plan"));

    if (sRoot.isEmpty()) {
        sRoot = HelperSettings::getOutputFolder();
    }

    QStringList listUnknown;
    const QString sSkip = _value(listArguments, QString("--skip"));
    const QSet<HelperAssistant::KIND> stOff = HelperAssistant::kindsFromIds(sSkip.split(QChar(','), Qt::SkipEmptyParts), &listUnknown);

    if (!listUnknown.isEmpty()) {
        QStringList listKnown;

        for (qint32 i = 0; i <= HelperAssistant::KIND_REPORT; i++) {
            if (HelperAssistant::isOptional((HelperAssistant::KIND)i)) {
                listKnown.append(HelperAssistant::kindToId((HelperAssistant::KIND)i));
            }
        }

        _print(QString("Error: unknown step: %1\nSteps: %2\n").arg(listUnknown.join(", "), listKnown.join(", ")));
        return 1;
    }

    const bool bFolder = !sInputFolder.isEmpty() && QFileInfo(sInputFolder).isDir();

    if ((!bFolder && (sFileName.isEmpty() || !QFileInfo(sFileName).isFile())) || sRoot.isEmpty()) {
        _print(QString("usage: die --assist <file> --out <folder> [--plan] [--no-decode] [--skip step,step] [--tls neutralize|remove|leave]\n"
                       "       die --assist-folder <folder> --out <folder> [--all] [--no-subfolders] [the same options]\n"));
        return 1;
    }

    sFileName = QFileInfo(sFileName).absoluteFilePath();

#ifdef USE_XSIMD
    xsimd_init();  // as DiE's window does before any scan
#endif
#ifdef USE_YARA
    XYara::initialize();
#endif

    // the same scan settings as DiE's window (die.ini; Options -> Scan)
    XOptions xOptions;
    xOptions.setName(X_OPTIONSFILE);
    // the IDs GuiMainWindow registers first: the database defaults below only exist when the DiE engine ID does
    xOptions.addID(XOptions::ID_SCAN_ENGINE_DIE_ENABLED, true);
    xOptions.addID(XOptions::ID_SCAN_ENGINE_NFD_ENABLED, true);
#ifdef USE_PEID
    xOptions.addID(XOptions::ID_SCAN_ENGINE_PEID_ENABLED, true);
#endif
#ifdef USE_YARA
    xOptions.addID(XOptions::ID_SCAN_ENGINE_YARA_ENABLED, true);
#endif
    XScanEngineOptionsWidget::setDefaultValues(&xOptions);
    xOptions.addID(XOptions::ID_SCAN_ENGINE, "auto");
    xOptions.load();

    if (xOptions.isIDPresent(XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH)) {
        QString sCurrent = xOptions.getValue(XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH).toString();
        QString sResolved = DieUpdater::resolveDatabasePath(sCurrent);

        if (sResolved != sCurrent) {
            xOptions.setValue(XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH, sResolved);
        }
    }

    HelperAssistant::OPTIONS options = {};
    QString sTls = _value(listArguments, QString("--tls"));
    options.tlsMode = (sTls == QString("remove")) ? HelperAssistant::TLS_REMOVE
                      : (sTls == QString("leave")) ? HelperAssistant::TLS_LEAVE
                                                   : HelperAssistant::TLS_NEUTRALIZE;
    options.bDecode = !listArguments.contains(QString("--no-decode"));
    options.stOff = stOff;
    options.scanOptions = HelperScan::getScanOptions(&xOptions);
    options.sUpxPath = HelperSettings::getToolPath(HelperSettings::TOOL_UPX);

    if (bFolder) {
        return _runFolder(listArguments, sInputFolder, sRoot, options);
    }

    HelperHints hints;
    hints.load(HelperSettings::resolveHintsPath());

    XBinary::PDSTRUCT pdStruct = XBinary::createPdStruct();
    bool bDatabaseLoaded = false;
    HelperEvidence::RESULT evidence = HelperEvidence::analyze(sFileName);

    // 16-bit NE programs, MS-DOS files, scripts... are not supported
    if (!evidence.bIsValid) {
        _print(QString("File: %1\nError: %2: the Unpack Assistant works on Windows (EXE/DLL) and Linux (ELF) programs only\n")
                   .arg(QDir::toNativeSeparators(sFileName), evidence.sError.isEmpty() ? QString("Cannot read the file") : evidence.sError));
        return 1;
    }

    QList<XScanEngine::SCANSTRUCT> listRecords = HelperScan::scanFile(sFileName, options.scanOptions, &pdStruct, &bDatabaseLoaded);

    HelperAssistant assistant;
    assistant.start(sFileName, evidence, listRecords, options, hints);

    QStringList listLines;
    listLines.append(QString("File: %1").arg(QDir::toNativeSeparators(sFileName)));

    listLines.append(QString("Scan: database %1, custom database %2, %3 DiE detection(s)")
                         .arg(options.scanOptions.sMainDatabasePath, options.scanOptions.bUseCustomDatabase ? options.scanOptions.sCustomDatabasePath : QString("off"))
                         .arg(listRecords.count()));

    if (!bDatabaseLoaded) {
        listLines.append(QString("Warning: DiE's signature database could not be loaded; only the Helper's own evidence was used"));
    }

    if (evidence.wrapper.isValid()) {
        listLines.append(QString("Wrapper: %1 | %2").arg(evidence.wrapper.sName, evidence.wrapper.sLanguage));
    }

    for (const HelperPayload::PAYLOAD &payload : evidence.listPayloads) {
        listLines.append(QString("Payload: %1 | %2 | %3 | %4 bytes at 0x%5")
                             .arg(payload.sWhere, payload.sType, HelperPayload::methodToString(payload))
                             .arg(payload.nSize)
                             .arg(payload.nOffset, 0, 16));
    }

    // why: the signs behind the verdict, strongest first (neutral facts are left out, except the code test and the checks
    // found but not confirmed)
    for (const HelperEvidence::INDICATOR &indicator : assistant.getOriginalState().verdict.listIndicators) {
        if ((indicator.nWeight > 0 && (indicator.category != HelperEvidence::CATEGORY_INFO)) || (indicator.sId == QString("code_test")) ||
            indicator.sId.endsWith(QString("_questions")) || (indicator.sId == QString("exception_handler"))) {
            listLines.append(QString("Sign: %1 | %2 | %3 | %4 | %5")
                                 .arg(HelperEvidence::categoryToString(indicator.category))
                                 .arg(indicator.nWeight)
                                 .arg(indicator.sId, _oneLine(indicator.sTitle), _oneLine(indicator.sDetails)));
        }
    }

    listLines.append(QString("Code: %1").arg(evidence.bCodeUnreadable ? "not readable" : (evidence.bCodeReadable ? "readable" : (evidence.bNoCode ? "none" : "not tested or mixed"))));
    listLines.append(QString("Scores: packing %1, obfuscation %2").arg(assistant.getOriginalState().verdict.nPackingScore).arg(assistant.getOriginalState().verdict.nObfuscationScore));
    listLines.append(QString("Certainty: %1").arg(HelperVerdict::getCertaintyTexts(assistant.getOriginalState().verdict).join("; ")));
    listLines.append(QString("Before: %1").arg(assistant.getOriginalState().verdict.sShort));
    listLines.append(QString("Plan: %1").arg(_oneLine(assistant.getHeadline())));

    QString sFolder;

    if (!bPlanOnly && assistant.hasWork()) {
        sFolder = HelperFiles::newFolder(sRoot, QFileInfo(sFileName).completeBaseName() + QString(".assistant"));

        if (sFolder.isEmpty()) {
            _print(QString("Cannot create a folder in %1\n").arg(QDir::toNativeSeparators(sRoot)));
            return 1;
        }

        assistant.setWorkFolder(sFolder);
        assistant.runAll(&pdStruct);
    }

    QList<HelperAssistant::STEP> listSteps = assistant.getSteps();

    for (qint32 i = 0; i < listSteps.count(); i++) {
        const HelperAssistant::STEP &step = listSteps.at(i);
        listLines.append(QString("%1 %2 %3 :: %4")
                             .arg(i + 1, 2)
                             .arg(HelperAssistant::statusToString(step.status), -7)
                             .arg(_oneLine(step.sTitle), _oneLine(step.sResult.isEmpty() ? step.sWhy : step.sResult)));
    }

    if (!bPlanOnly && assistant.hasWork()) {
        listLines.append(QString("Now: %1").arg(assistant.getCurrentState().verdict.sShort));

        for (const HelperAssistant::INSIDE &inside : assistant.getInside()) {
            listLines.append(QString("Inside: %1 | %2 | %3").arg(_oneLine(inside.sName), inside.sBefore, inside.sOutcome));
        }

        listLines.append(QString("Result: %1").arg(assistant.getOutcomeText()));
        listLines.append(QString("Final: %1").arg(assistant.getFinalFileName().isEmpty() ? QString("(none)") : QDir::toNativeSeparators(assistant.getFinalFileName())));
        listLines.append(QString("Folder: %1").arg(QDir::toNativeSeparators(sFolder)));

        for (const HelperAssistant::OUTPUT &output : assistant.getOutputs()) {
            listLines.append(QString("Output: %1 | %2 | %3").arg(QFileInfo(output.sPath).fileName(), output.sWhat, output.sRuns));
        }

        for (const QString &sLeft : assistant.getWhatsLeft()) {
            listLines.append(QString("Left: %1").arg(_oneLine(sLeft)));
        }
    }

    QString sText = listLines.join(QChar('\n')) + QChar('\n');
    _print(sText);

    if (!sFolder.isEmpty()) {
        QFile file(QDir(sFolder).filePath(QString("assist-summary.txt")));

        if (file.open(QIODevice::WriteOnly)) {
            file.write(sText.toUtf8());
        }
    }

    bool bPacked = bPlanOnly ? assistant.isOriginalPacked() : (assistant.hasWork() && assistant.isStillPacked());

    return bPacked ? 2 : 0;
}

int HelperHeadless::run(const QStringList &listArguments)
{
    try {
        return _run(listArguments);
    } catch (const std::bad_alloc &) {
        _print(QString("Error: not enough memory for this file\n"));
        return 1;
    }
}
