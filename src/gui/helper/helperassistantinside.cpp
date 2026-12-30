// DiE Helper (fork addition): the Unpack Assistant's work on what came out of a file: Python source from byte code, the
// programs that were inside (each gets an assistant of its own, up to three levels deep, all in one report), and the one
// line that says how far the run got.
#include "helperassistant.h"

#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QtEndian>
#include <algorithm>

#include "helperfiles.h"
#include "helperknownfiles.h"
#include "helperpydecompile.h"
#include "helperscan.h"

static const qint32 N_MAX_DEPTH = 3;           // a program inside a program inside a program
static const qint32 N_MAX_PROGRAMS = 30;       // looked into in one run, all levels together
static const qint64 N_MAX_INSIDE_MS = 20 * 60 * 1000;  // no new program is started after that, all levels together
static const qint32 N_MAX_INSIDE_ROWS = 200;   // per table of a program inside, in the shared report
static const qint32 N_MAX_NAMED = 20;

QString HelperAssistant::outcomeToString(OUTCOME outcome)
{
    switch (outcome) {
        case OUTCOME_NONE: return QString();
        case OUTCOME_SOURCE: return tr("Source code");
        case OUTCOME_CLEAN: return tr("Clean program");
        case OUTCOME_PARTLY: return tr("Partly recovered");
        case OUTCOME_PACKED: return tr("Still packed");
    }

    return QString();
}

QColor HelperAssistant::outcomeToColor(OUTCOME outcome)
{
    switch (outcome) {
        case OUTCOME_SOURCE:
        case OUTCOME_CLEAN: return QColor(70, 170, 90);
        case OUTCOME_PARTLY: return QColor(230, 150, 30);
        case OUTCOME_PACKED: return QColor(220, 60, 60);
        case OUTCOME_NONE: break;
    }

    return QColor(130, 130, 130);
}

HelperAssistant::OUTCOME HelperAssistant::_ownOutcome(QString *psDetails) const
{
    const STATE &now = m_data.current;
    const HelperWrapper::PROBE &wrapper = m_original.evidence.wrapper.isValid() ? m_original.evidence.wrapper : now.evidence.wrapper;
    const bool bPacked = _isPacked(now);

    if (wrapper.isValid()) {
        if (m_data.sWrapperFolder.isEmpty()) {
            const bool bOff = std::any_of(m_data.listSteps.cbegin(), m_data.listSteps.cend(), [](const STEP &step) { return (step.kind == KIND_SOURCE) && (step.status == STEP_SKIPPED); });
            *psDetails = bOff ? tr("the program's files were not extracted") : tr("the program's files could not be read");
            return bPacked ? OUTCOME_PACKED : OUTCOME_PARTLY;
        }

        if (wrapper.bInstaller) {
            *psDetails = tr("installer, its files are extracted");
            return OUTCOME_CLEAN;
        }

        if (wrapper.format == HelperWrapper::FORMAT_PYINSTALLER) {
            if (m_data.sPythonFolder.isEmpty()) {
                *psDetails = tr("readable Python byte code, no source");
                return OUTCOME_PARTLY;
            }

            *psDetails = m_data.bSourceComplete ? tr("Python") : tr("Python source, some parts are missing");
            return m_data.bSourceComplete ? OUTCOME_SOURCE : OUTCOME_PARTLY;
        }

        if (wrapper.format == HelperWrapper::FORMAT_NUITKA) {
            *psDetails = tr("names and texts, no Python source");
            return OUTCOME_PARTLY;
        }

        *psDetails = m_data.bSourceComplete ? wrapper.sLanguage : tr("%1, some parts are missing").arg(wrapper.sLanguage);
        return m_data.bSourceComplete ? OUTCOME_SOURCE : OUTCOME_PARTLY;
    }

    if (bPacked) {
        *psDetails = _protectedSummary(now);
        return OUTCOME_PACKED;
    }

    if (now.evidence.bIsNET) {
        const bool bHidden = _isNetObfuscated(now) && (now.net.nCostura == 0);

        if (!m_data.sSourceFolder.isEmpty()) {
            *psDetails = bHidden ? tr("C#, still obfuscated in part") : tr("C#");
            return bHidden ? OUTCOME_PARTLY : OUTCOME_SOURCE;
        }

        *psDetails = bHidden ? tr("still obfuscated") : tr(".NET, not decompiled");
        return bHidden ? OUTCOME_PARTLY : OUTCOME_CLEAN;
    }

    // encoded programs inside raise the obfuscation score; once they are extracted nothing of it is hidden any more
    if (HelperVerdict::isObfuscated(now.verdict) && m_data.sPayloadFolder.isEmpty()) {
        *psDetails = tr("still obfuscated");
        return OUTCOME_PARTLY;
    }

    *psDetails = ((now.sFileName == m_original.sFileName) || !_isPacked(m_original)) ? tr("nothing to unpack") : tr("unpacked");
    return OUTCOME_CLEAN;
}

HelperAssistant::OUTCOME HelperAssistant::getOutcome(QString *psDetails) const
{
    QString sDetails;

    if (!m_bIsValid || (hasWork() && !isStarted())) {
        return OUTCOME_NONE;
    }

    OUTCOME result = _ownOutcome(&sDetails);
    qint32 nPacked = 0;

    for (const INSIDE &inside : m_data.listInside) {
        nPacked += (inside.outcome == OUTCOME_PACKED) ? 1 : 0;
    }

    if (nPacked) {
        // what the program carries is part of the result
        result = ((result == OUTCOME_SOURCE) || (result == OUTCOME_CLEAN)) ? OUTCOME_PARTLY : result;
        sDetails += tr("; %1 program(s) inside still packed").arg(nPacked);
    }

    if (psDetails) {
        *psDetails = sDetails;
    }

    return result;
}

QString HelperAssistant::getOutcomeText() const
{
    QString sDetails;
    const OUTCOME outcome = getOutcome(&sDetails);

    if (outcome == OUTCOME_NONE) {
        return QString();
    }

    return sDetails.isEmpty() ? outcomeToString(outcome) : QString("%1 (%2)").arg(outcomeToString(outcome), sDetails);
}

// ---------------------------------------------------------------------------------------------------------------
// Python source

void HelperAssistant::_runPyDecompile(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    if (m_data.listByteCode.isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: there is no byte code of the program's own.");
        return;
    }

    if (HelperPyDecompile::findTool().isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = HelperPyDecompile::installAdvice();
        m_data.listWhatsLeft.append(pStep->sResult);
        return;
    }

    const QString sFolder = QDir(m_sWorkFolder).filePath(QString("%1.src").arg(QFileInfo(m_original.sFileName).completeBaseName()));

    if (QFileInfo(sFolder).isDir()) {
        QDir(sFolder).removeRecursively();  // this assistant's own output of an earlier try
    }

    QList<HelperPyDecompile::MODULE> listModules;

    for (const HelperWrapper::BYTECODE &code : m_data.listByteCode) {
        // the program's own start first: it matters most when the time runs out
        if (code.bMain) {
            listModules.prepend({code.sPath, code.sModule, true});
        } else {
            listModules.append({code.sPath, code.sModule, false});
        }
    }

    const HelperPyDecompile::RESULT result = HelperPyDecompile::decompile(listModules, sFolder, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        m_data.listWhatsLeft.append(tr("The Python decompiler gave no source (%1). The folder \"readable\" shows the code instruction by instruction.").arg(result.sError));
        return;
    }

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Python source (%1)").arg(QDir::toNativeSeparators(sFolder));
    extra.listHeaders = {tr("File"), tr("Lines"), tr("Complete")};
    qint32 nComplete = 0;
    qint64 nLines = 0;
    QStringList listMain;

    for (const HelperPyDecompile::SOURCE &source : result.listSources) {
        const QString sRelative = QDir(sFolder).relativeFilePath(source.sPath);
        nComplete += source.bComplete ? 1 : 0;
        nLines += source.nLines;
        extra.listRows.append({sRelative, QString::number(source.nLines), source.bComplete ? tr("yes") : (source.listMissing.isEmpty() ? tr("no, in part") : tr("no: %1").arg(QStringList(source.listMissing.mid(0, 5)).join("; ")))});

        if (source.bMain) {
            listMain.append(sRelative);
        }
    }

    m_data.listDecoded.append(extra);
    m_data.sPythonFolder = sFolder;
    m_data.bSourceComplete = (nComplete == listModules.count()) && !listMain.isEmpty() && !m_data.bFilesMissing;
    pStep->status = STEP_DONE;
    pStep->sOutput = sFolder;
    pStep->sResult = tr("Source of %1 of %2 module(s), %3 lines, in %4.").arg(result.listSources.count()).arg(listModules.count()).arg(nLines).arg(QFileInfo(sFolder).fileName());

    if (!listMain.isEmpty()) {
        pStep->sResult += tr(" Start reading at %1.").arg(QStringList(listMain.mid(0, 3)).join(", "));
    }

    if (m_data.bSourceComplete) {
        m_data.listWhatsLeft.append(tr("Decompiled source can still differ from the original in details; the folder \"readable\" shows the byte code itself."));
    }

    if (nComplete < listModules.count()) {
        m_data.listWhatsLeft.append(tr("%1 Python module(s) have no complete source; the folder \"readable\" shows them instruction by instruction.").arg(listModules.count() - nComplete));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The programs inside

namespace {

struct CANDIDATE {
    QString sPath;
    QString sName;     // relative to the folder it was extracted to
    qint32 nRank;      // 0 = hidden on purpose, 1 = program, 2 = library, 3 = translations
    bool bLibrary;     // a DLL or shared object
};

}  // namespace

// EXE/DLL or Linux program, told by its first bytes: names from inside a sample mean nothing
static bool _isProgram(const QString &sFileName, bool *pbLibrary)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    const QByteArray baHeader = file.read(0x40);
    *pbLibrary = false;

    if (baHeader.startsWith("\x7F" "ELF")) {
        const QString sName = QFileInfo(sFileName).fileName();
        *pbLibrary = sName.endsWith(".so") || sName.contains(".so.");
        return true;
    }

    if (!baHeader.startsWith("MZ") || (baHeader.size() < 0x40)) {
        return false;
    }

    const qint64 nOffset = qFromLittleEndian<quint32>(baHeader.constData() + 0x3C);

    if (!file.seek(nOffset)) {
        return false;
    }

    const QByteArray baPe = file.read(24);

    if ((baPe.size() < 24) || !baPe.startsWith(QByteArray("PE\0\0", 4))) {
        return false;
    }

    *pbLibrary = qFromLittleEndian<quint16>(baPe.constData() + 22) & 0x2000;  // IMAGE_FILE_DLL

    return true;
}

static QByteArray _sha256(const QString &sFileName)
{
    QFile file(sFileName);
    QCryptographicHash hash(QCryptographicHash::Sha256);

    return (file.open(QIODevice::ReadOnly) && hash.addData(&file)) ? hash.result() : QByteArray();
}

// a "known library" is not known when it hides something: names and contents can be faked
static bool _hidesNothing(const QString &sFileName)
{
    const HelperEvidence::RESULT evidence = HelperEvidence::analyze(sFileName);
    const HelperVerdict::RESULT verdict = HelperVerdict::compute(evidence, QList<XScanEngine::SCANSTRUCT>());

    return evidence.bIsValid && !HelperVerdict::isPacked(verdict, evidence) && !evidence.bElfUpx && !HelperVerdict::isObfuscated(verdict) && !evidence.wrapper.isValid() &&
           evidence.listPayloads.isEmpty();
}

void HelperAssistant::_addInsideStep()
{
    if (m_nDepth >= N_MAX_DEPTH) {
        return;
    }

    bool bExtracts = false;
    qint32 nReport = -1;

    for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
        const STEP &step = m_data.listSteps.at(i);

        if (step.kind == KIND_INSIDE) {
            return;
        }

        bExtracts |= (step.kind == KIND_SOURCE) || (step.kind == KIND_NET_UNWRAP) || ((step.kind == KIND_PAYLOADS) && (step.status != STEP_SKIPPED));

        if ((step.kind == KIND_REPORT) && (step.status == STEP_TODO)) {
            nReport = i;
        }
    }

    if (bExtracts && (nReport >= 0)) {
        m_data.listSteps.insert(nReport, _makeStep(KIND_INSIDE, 0, tr("Only if the extracted files are programs themselves."), true));
    }
}

void HelperAssistant::_runInside(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    if (m_nDepth == 0) {
        // shared with the assistants of all levels: a program that is there twice is only looked into once
        m_pShared = std::make_shared<SHARED>();
        m_pShared->stHashes.insert(_sha256(m_original.sFileName));
        m_pShared->timer.start();
    }

    QList<CANDIDATE> listCandidates;
    QMap<QString, qint32> mapLibraries;
    qint32 nLibraries = 0;
    QStringList listFolders = {m_data.sPayloadFolder, m_data.sWrapperFolder, m_data.sNetFilesFolder};

    for (qint32 i = 0; i < listFolders.count(); i++) {
        if (listFolders.at(i).isEmpty()) {
            continue;
        }

        QDirIterator it(listFolders.at(i), QDir::Files, QDirIterator::Subdirectories);

        while (it.hasNext() && XBinary::isPdStructNotCanceled(pPdStruct)) {
            const QString sPath = it.next();
            CANDIDATE candidate = {};

            if (m_data.stRead.contains(QFileInfo(sPath).absoluteFilePath()) || !_isProgram(sPath, &candidate.bLibrary)) {
                continue;
            }

            const QString sLibrary = (i == 0) ? QString() : HelperKnownFiles::library(sPath);  // (hidden programs are always looked into)

            if (!sLibrary.isEmpty() && _hidesNothing(sPath)) {
                mapLibraries[sLibrary]++;
                nLibraries++;
                continue;
            }

            candidate.sPath = sPath;
            candidate.sName = QDir(listFolders.at(i)).relativeFilePath(sPath);
            candidate.nRank = (i == 0) ? 0 : (sPath.endsWith(".resources.dll", Qt::CaseInsensitive) ? 3 : (candidate.bLibrary ? 2 : 1));
            listCandidates.append(candidate);
        }
    }

    std::sort(listCandidates.begin(), listCandidates.end(), [](const CANDIDATE &a, const CANDIDATE &b) { return (a.nRank != b.nRank) ? (a.nRank < b.nRank) : (a.sPath < b.sPath); });

    for (auto it = mapLibraries.constBegin(); it != mapLibraries.constEnd(); ++it) {
        pStep->listLog.append(tr("Known library, not looked into: %1 (%2 file(s))").arg(it.key()).arg(it.value()));
    }

    const QString sLibraries = nLibraries ? tr(" %1 known library file(s) left out.").arg(nLibraries) : QString();

    if (listCandidates.isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: no other programs among the files.") + sLibraries;
        return;
    }

    const QString sRoot = QDir(m_sWorkFolder).filePath(QString("inside"));

    if (QFileInfo(sRoot).isDir()) {
        QDir(sRoot).removeRecursively();  // this assistant's own output of an earlier try
    }

    const qint32 nProgressIndex = XBinary::getFreeIndex(pPdStruct);
    XBinary::setPdStructInit(pPdStruct, nProgressIndex, listCandidates.count());
    QMap<OUTCOME, qint32> mapOutcomes;
    QStringList listNotDone;
    qint32 nDone = 0;
    qint32 nSame = 0;

    for (qint32 i = 0; (i < listCandidates.count()) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
        const CANDIDATE &candidate = listCandidates.at(i);
        const QByteArray baHash = _sha256(candidate.sPath);
        XBinary::setPdStructCurrent(pPdStruct, nProgressIndex, i);
        XBinary::setPdStructStatus(pPdStruct, nProgressIndex, candidate.sName);

        if (!baHash.isEmpty() && m_pShared->stHashes.contains(baHash)) {
            nSame++;
            continue;
        }

        if ((m_pShared->nPrograms >= N_MAX_PROGRAMS) || (m_pShared->timer.elapsed() > N_MAX_INSIDE_MS)) {
            listNotDone.append(candidate.sName);
            continue;
        }

        m_pShared->stHashes.insert(baHash);
        const HelperEvidence::RESULT evidence = HelperEvidence::analyze(candidate.sPath);

        if (!evidence.bIsValid) {
            pStep->listLog.append(QString("%1: %2").arg(candidate.sName, evidence.sError));
            continue;
        }

        m_pShared->nPrograms++;
        bool bDatabaseLoaded = false;
        const QList<XScanEngine::SCANSTRUCT> listRecords = HelperScan::scanFile(candidate.sPath, m_options.scanOptions, pPdStruct, &bDatabaseLoaded);
        auto pChild = std::make_unique<HelperAssistant>();
        pChild->m_nDepth = m_nDepth + 1;
        pChild->m_pShared = m_pShared;
        pChild->start(candidate.sPath, evidence, listRecords, m_options, m_hints);

        INSIDE inside = {};
        inside.sName = candidate.sName;
        inside.nLevel = m_nDepth + 1;
        inside.sBefore = pChild->m_original.verdict.sShort;

        // a library that hides nothing: there is nothing to unpack, and its code is rarely what matters
        const bool bPlain = candidate.bLibrary && !evidence.bIsNET && !_isPacked(pChild->m_original) && !evidence.wrapper.isValid() && evidence.listPayloads.isEmpty() &&
                            !HelperVerdict::isObfuscated(pChild->m_original.verdict);

        if (!bPlain && pChild->hasWork()) {
            const QString sFolder = QDir(sRoot).filePath(QString("%1_%2").arg(i + 1, 2, 10, QChar('0')).arg(HelperFiles::safeRelative(QFileInfo(candidate.sPath).completeBaseName()).left(40)));

            if (!QDir().mkpath(sFolder)) {
                pStep->listLog.append(tr("Cannot create %1").arg(QDir::toNativeSeparators(sFolder)));
                listNotDone.append(candidate.sName);
                continue;
            }

            pChild->setWorkFolder(sFolder);
            pChild->runAll(pPdStruct);
            QDir().rmdir(sFolder);  // (only when nothing was written)
            inside.sFolder = QFileInfo(sFolder).isDir() ? sFolder : QString();
        }

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            break;
        }

        inside.outcome = pChild->getOutcome();
        inside.sOutcome = pChild->getOutcomeText();

        if (inside.outcome == OUTCOME_NONE) {
            inside.outcome = OUTCOME_CLEAN;
            inside.sOutcome = QString("%1 (%2)").arg(outcomeToString(OUTCOME_CLEAN), tr("library, nothing to unpack"));
        }

        mapOutcomes[inside.outcome]++;
        nDone++;
        m_data.listInside.append(inside);
        pStep->listLog.append(QString("%1: %2 -> %3").arg(inside.sName, inside.sBefore, inside.sOutcome));

        for (INSIDE deeper : pChild->m_data.listInside) {
            deeper.sName = QString("%1 > %2").arg(inside.sName, deeper.sName);
            m_data.listInside.append(deeper);
        }

        if (!inside.sFolder.isEmpty()) {
            _addInsideReport(inside, *pChild);
        }
    }

    XBinary::setPdStructFinished(pPdStruct, nProgressIndex);

    if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
        return;  // the run is undone (runNext)
    }

    if (nSame) {
        pStep->listLog.append(tr("%1 file(s) are copies of others").arg(nSame));
    }

    if (!listNotDone.isEmpty()) {
        m_data.listWhatsLeft.append(tr("%1 more program(s) inside were not looked into: %2").arg(listNotDone.count()).arg(QStringList(listNotDone.mid(0, N_MAX_NAMED)).join(", ")));
    }

    if (!nDone) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = (listNotDone.isEmpty() ? tr("Not needed: no other programs among the files.") : tr("Not done: the limit of %1 programs or 20 minutes is reached.").arg(N_MAX_PROGRAMS)) + sLibraries;
        return;
    }

    QStringList listCounts;

    for (OUTCOME outcome : {OUTCOME_SOURCE, OUTCOME_CLEAN, OUTCOME_PARTLY, OUTCOME_PACKED}) {
        if (mapOutcomes.value(outcome)) {
            listCounts.append(QString("%1 x %2").arg(mapOutcomes.value(outcome)).arg(outcomeToString(outcome).toLower()));
        }
    }

    if (QFileInfo(sRoot).isDir()) {
        m_data.sInsideFolder = sRoot;
        pStep->sOutput = sRoot;
    }

    pStep->status = STEP_DONE;
    pStep->sResult = tr("Looked into %1 program(s): %2.").arg(nDone).arg(listCounts.join(", ")) + sLibraries;
}

// one program's steps, findings and open points, for the shared report
void HelperAssistant::_addInsideReport(const INSIDE &inside, const HelperAssistant &child)
{
    HelperReport::EXTRA steps = {};
    steps.sTitle = tr("Inside: %1: steps").arg(inside.sName);
    steps.listHeaders = {tr("#"), tr("Step"), tr("Status"), tr("Result")};

    for (qint32 i = 0; i < child.m_data.listSteps.count(); i++) {
        const STEP &step = child.m_data.listSteps.at(i);

        if (step.kind != KIND_REPORT) {
            steps.listRows.append({QString::number(i + 1), step.sTitle, statusToString(step.status), step.sResult});
        }
    }

    for (const QString &sLeft : child.m_data.listWhatsLeft) {
        steps.listRows.append({QString(), tr("What is left"), QString(), sLeft});
    }

    m_data.listInsideReports.append(steps);

    for (HelperReport::EXTRA extra : child.m_data.listDecoded) {
        // the names of library functions are in the program's Ghidra and IDA scripts: here they would bury the rest
        if (extra.listRows.isEmpty() || (extra.sTitle == tr("Library functions"))) {
            continue;
        }

        extra.sTitle = tr("Inside: %1: %2").arg(inside.sName, extra.sTitle);

        if (extra.listRows.count() > N_MAX_INSIDE_ROWS) {
            const qint32 nMore = (qint32)extra.listRows.count() - N_MAX_INSIDE_ROWS;
            extra.listRows = extra.listRows.mid(0, N_MAX_INSIDE_ROWS);
            extra.listRows.append({tr("(%1 more)").arg(nMore)});
        }

        m_data.listInsideReports.append(extra);
    }

    for (HelperReport::EXTRA extra : child.m_data.listInsideReports) {
        extra.sTitle.replace(QRegularExpression("^" + QRegularExpression::escape(tr("Inside: %1").arg(QString()))), tr("Inside: %1").arg(inside.sName + QString(" > ")));
        m_data.listInsideReports.append(extra);
    }
}
