// DiE Helper (fork addition): Python byte code to source text with an installed decompiler (see helperpydecompile.h).
#include "helperpydecompile.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>
#include <memory>
#include <vector>

#include "helperfiles.h"
#include "helperpycheck.h"
#include "helpersettings.h"

static const qint32 N_MODULE_TIMEOUT_MS = 60 * 1000;       // decompilers can loop on odd code
static const qint32 N_TOTAL_TIMEOUT_MS = 15 * 60 * 1000;
static const qint64 N_MAX_SOURCE = 32LL * 1024 * 1024;
static const qint32 N_MAX_LOGGED = 40;

namespace {

struct JOB {
    qint32 nModule;
    std::unique_ptr<QProcess> pProcess;
    QElapsedTimer timer;
    QByteArray baSource;
    QByteArray baMessages;
    bool bStopped;
};

}  // namespace

QString HelperPyDecompile::findTool()
{
    const QString sConfigured = HelperSettings::getToolPath(HelperSettings::TOOL_PYDECOMPILER);

    if (!sConfigured.isEmpty() && QFileInfo(sConfigured).isFile()) {
        return sConfigured;
    }

    for (const QString &sName : {QString("pycdc"), QString("decompyle3"), QString("uncompyle6")}) {
        const QString sFound = QStandardPaths::findExecutable(sName);

        if (!sFound.isEmpty()) {
            return sFound;
        }
    }

    return QString();
}

QString HelperPyDecompile::installAdvice()
{
    return tr("No Python decompiler is set (Options -> Helper), for example pycdc. The folder \"readable\" shows the code meanwhile.");
}

// what the tools write when they give up in the middle: pycdc, uncompyle6 / decompyle3
static bool _isIncomplete(const QByteArray &baSource, const QByteArray &baMessages)
{
    return baSource.contains("WARNING: Decompyle incomplete") || baSource.contains("Parse error at or near") || baSource.contains("Unable to decompile") ||
           baMessages.contains("Unsupported opcode") || baMessages.contains("Unsupported Node type");
}

// a line that is code: not empty and no comment
static bool _hasCode(const QByteArray &baSource)
{
    for (const QByteArray &baLine : baSource.split('\n')) {
        const QByteArray baText = baLine.trimmed();

        if (!baText.isEmpty() && !baText.startsWith('#')) {
            return true;
        }
    }

    return false;
}

static void _readOutput(JOB *pJob)
{
    pJob->baSource.append(pJob->pProcess->readAllStandardOutput());

    if (pJob->baMessages.size() < 0x10000) {
        pJob->baMessages.append(pJob->pProcess->readAllStandardError());
    } else {
        pJob->pProcess->readAllStandardError();
    }
}

HelperPyDecompile::RESULT HelperPyDecompile::decompile(const QList<MODULE> &listModules, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    const QString sTool = findTool();

    if (sTool.isEmpty()) {
        result.sError = installAdvice();
        return result;
    }

    // never through cmd.exe: a script gets its arguments parsed as commands
    if (sTool.endsWith(".cmd", Qt::CaseInsensitive) || sTool.endsWith(".bat", Qt::CaseInsensitive)) {
        result.sError = tr("%1 is a script; set the path of a program (.exe) in Options -> Helper").arg(QDir::toNativeSeparators(sTool));
        return result;
    }

    // Python itself would run the byte code instead of reading it
    static const QRegularExpression regExpPython("^(py|pyw|python[\\d.]*|pythonw[\\d.]*|pypy.*)(\\.exe)?$", QRegularExpression::CaseInsensitiveOption);

    if (regExpPython.match(QFileInfo(sTool).fileName()).hasMatch() || regExpPython.match(QFileInfo(QFileInfo(sTool).canonicalFilePath()).fileName()).hasMatch()) {
        result.sError = tr("%1 would run the byte code, not decompile it; set a decompiler in Options -> Helper").arg(QFileInfo(sTool).fileName());
        return result;
    }

    QTemporaryDir temporaryDir;

    if (!temporaryDir.isValid()) {
        result.sError = tr("Cannot create a temporary folder");
        return result;
    }

    const QString sToolName = QFileInfo(sTool).fileName();
    const qint32 nCount = (qint32)qMin((qsizetype)N_MAX_MODULES, listModules.count());
    const qint32 nMaxJobs = qBound(1, QThread::idealThreadCount() / 2, 4);
    std::vector<JOB> listJobs;
    QSet<QString> stUsed;
    QElapsedTimer timer;
    timer.start();
    qint32 nNext = 0;
    qint32 nIncomplete = 0;
    qint32 nLogged = 0;
    bool bNotStarted = false;

    const qint32 nProgressIndex = XBinary::getFreeIndex(pPdStruct);
    XBinary::setPdStructInit(pPdStruct, nProgressIndex, nCount);

    auto log = [&](const QString &sText) {
        if (nLogged++ < N_MAX_LOGGED) {
            result.listLog.append(sText);
        }
    };

    auto finish = [&](JOB *pJob) {
        const MODULE &module = listModules.at(pJob->nModule);
        const bool bClean = !pJob->bStopped && (pJob->pProcess->exitStatus() == QProcess::NormalExit) && (pJob->pProcess->exitCode() == 0);

        if (pJob->baSource.size() > N_MAX_SOURCE) {
            pJob->baSource.truncate(N_MAX_SOURCE);
        }

        // an empty module (__init__) has no code: that is a complete result too
        if (pJob->baSource.trimmed().isEmpty() || (!bClean && !_hasCode(pJob->baSource))) {
            result.nFailed++;
            log(QString("%1: no source (%2)").arg(module.sName, pJob->bStopped ? QString("took too long") : QString::fromLocal8Bit(pJob->baMessages).trimmed().section('\n', -1).left(200)));
            return;
        }

        SOURCE source = {};
        source.sName = module.sName;
        source.bMain = module.bMain;

        // decompilers also leave parts out without a word: the byte code itself tells
        QFile fileCode(module.sFileName);

        if (fileCode.open(QIODevice::ReadOnly)) {
            source.listMissing = HelperPyCheck::differences(fileCode.readAll(), QString::fromUtf8(pJob->baSource));
        }

        source.bComplete = bClean && !_isIncomplete(pJob->baSource, pJob->baMessages) && source.listMissing.isEmpty();

        if (!source.bComplete) {
            QByteArray baNote = QByteArray("# DiE-Helper: this source is not complete. The folder \"readable\" shows the byte code itself.\n");

            for (const QString &sMissing : source.listMissing) {
                baNote.append("#   " + QString(sMissing).replace('\n', ' ').replace('\r', ' ').toUtf8() + "\n");
            }

            pJob->baSource.prepend(baNote + "\n");
        }

        source.nLines = pJob->baSource.count('\n');
        source.sPath = HelperFiles::uniquePath(QDir(sFolder).filePath(HelperFiles::inertName(HelperFiles::safeRelative(module.sName + QString(".py")))), &stUsed);

        if (!HelperFiles::writeFile(source.sPath, pJob->baSource)) {
            result.nFailed++;
            log(QString("Cannot write the source of %1").arg(module.sName));
            return;
        }

        if (!source.bComplete) {
            nIncomplete++;
            log(QString("%1: only in part%2").arg(module.sName, source.listMissing.isEmpty() ? QString() : QString(" (%1)").arg(QStringList(source.listMissing.mid(0, 3)).join("; "))));
        }

        result.listSources.append(source);
    };

    while ((nNext < nCount) || !listJobs.empty()) {
        const bool bCancelled = !XBinary::isPdStructNotCanceled(pPdStruct);
        const bool bTimeout = timer.elapsed() > N_TOTAL_TIMEOUT_MS;

        if (bCancelled || bTimeout || bNotStarted) {
            for (JOB &job : listJobs) {
                job.pProcess->kill();
                job.pProcess->waitForFinished(5000);
            }

            if (!bNotStarted) {
                result.sError = bCancelled ? tr("Cancelled") : tr("%1 took longer than 15 minutes and was stopped").arg(sToolName);
                result.listLog.append(result.sError);
            }

            result.nFailed += (qint32)listJobs.size() + nCount - nNext;
            listJobs.clear();
            break;
        }

        while ((nNext < nCount) && ((qint32)listJobs.size() < nMaxJobs)) {
            // a plain name of our own: names from inside the program never reach a command line
            const QString sCopy = temporaryDir.filePath(QString("module_%1.pyc").arg(nNext));

            if (!QFile::copy(listModules.at(nNext).sFileName, sCopy)) {
                result.nFailed++;
                log(QString("%1: cannot be read").arg(listModules.at(nNext).sName));
                nNext++;
                continue;
            }

            JOB job = {};
            job.nModule = nNext++;
            job.pProcess = std::make_unique<QProcess>();
            job.pProcess->setWorkingDirectory(temporaryDir.path());
            job.pProcess->setStandardInputFile(QProcess::nullDevice());
            job.pProcess->start(sTool, {QDir::toNativeSeparators(sCopy)});
            job.timer.start();

            if (!job.pProcess->waitForStarted(30000)) {
                result.sError = tr("%1 did not start").arg(QDir::toNativeSeparators(sTool));
                result.nFailed++;
                bNotStarted = true;
                break;
            }

            listJobs.push_back(std::move(job));
        }

        for (size_t i = 0; i < listJobs.size();) {
            JOB &job = listJobs[i];
            const bool bDone = (job.pProcess->state() == QProcess::NotRunning) || job.pProcess->waitForFinished(20);
            _readOutput(&job);

            if (!bDone && ((job.timer.elapsed() > N_MODULE_TIMEOUT_MS) || (job.baSource.size() > N_MAX_SOURCE))) {
                job.bStopped = true;
                job.pProcess->kill();
                job.pProcess->waitForFinished(5000);
                _readOutput(&job);
            } else if (!bDone) {
                i++;
                continue;
            }

            finish(&job);
            QFile::remove(temporaryDir.filePath(QString("module_%1.pyc").arg(job.nModule)));
            listJobs.erase(listJobs.begin() + (qsizetype)i);
            XBinary::setPdStructCurrentIncrement(pPdStruct, nProgressIndex);
        }
    }

    XBinary::setPdStructFinished(pPdStruct, nProgressIndex);

    if (listModules.count() > nCount) {
        result.listLog.append(QString("Only the first %1 of %2 modules were decompiled").arg(nCount).arg(listModules.count()));
        result.nFailed += (qint32)(listModules.count() - nCount);
    }

    result.listLog.prepend(QString("%1: %2 module(s) decompiled, %3 of them in part, %4 not").arg(sToolName).arg(result.listSources.count()).arg(nIncomplete).arg(result.nFailed));
    result.bSuccess = !result.listSources.isEmpty();

    if (!result.bSuccess && result.sError.isEmpty()) {
        result.sError = tr("%1 could not read this program's byte code").arg(sToolName);
    }

    return result;
}
