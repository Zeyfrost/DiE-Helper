// DiE Helper (fork addition): the Packing tab's analysis as JSON, for diec --helper (see helperconsolereport.h).
#include "helperconsolereport.h"

#include <QJsonDocument>

#include "helperevidence.h"
#include "helperhints.h"
#include "helperoepfinder.h"
#include "helperreport.h"
#include "helperverdict.h"

static QString _hex(quint64 nValue)
{
    return QString("0x%1").arg(QString::number(nValue, 16).toUpper());
}

static HelperReport::EXTRA _getOepTable(const QString &sFileName)
{
    HelperReport::EXTRA result;
    result.sTitle = QString("OEP candidates");
    result.listHeaders = QStringList({"Address", "RVA", "Section", "Rule", "Confidence", "Details"});

    const HelperOepFinder::RESULT oep = HelperOepFinder::find(sFileName);

    for (const HelperOepFinder::CANDIDATE &candidate : oep.listCandidates) {
        result.listRows.append(QStringList(
            {_hex(candidate.nAddress), _hex(candidate.nRVA), candidate.sSection, candidate.sRule, QString::number(candidate.nConfidence), candidate.sDetails}));
    }

    return result;
}

// the same choice as the Packing tab's: the best named detection, else the generic approach when the file looks packed
static bool _findHint(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints, HelperHints::HINT *pHint)
{
    const qint32 nIndex = HelperVerdict::getBestDetectionIndex(evidence, listRecords, hints);

    if (nIndex != -1) {
        return hints.lookup(listRecords.at(nIndex).sName, pHint) || hints.getGeneric(pHint);
    }

    return (HelperVerdict::compute(evidence, listRecords).packing != HelperVerdict::CERTAINTY_NONE) && hints.getGeneric(pHint);
}

static HelperReport::EXTRA _getHintTable(const HelperHints::HINT &hint, bool bIsDll)
{
    HelperReport::EXTRA result;
    result.sTitle = QString("Unpacking hint");
    result.listHeaders = QStringList({"Field", "Value"});

    auto add = [&result](const char *pszField, const QStringList &listValues) {
        for (const QString &sValue : listValues) {
            if (!sValue.isEmpty()) {
                result.listRows.append(QStringList({QString(pszField), sValue}));
            }
        }
    };

    add("name", {hint.sName});
    add("what_it_does", {hint.sWhatItDoes});
    add("oep_pattern", {hint.sOepPattern});
    add("try_first", hint.listTryFirst);
    add("tools", hint.listTools);
    add("pitfalls", hint.listPitfalls);
    add("notes", {hint.sNotes});

    if (bIsDll) {
        add("dll_notes", {hint.sDllNotes});
    }

    return result;
}

void HelperConsoleReport::setScanOptions(XScanEngine::SCAN_OPTIONS *pScanOptions)
{
    pScanOptions->bIsRecursiveScan = true;
    pScanOptions->bIsDeepScan = true;
    pScanOptions->bIsHeuristicScan = true;
    pScanOptions->bIsVerbose = true;
}

QJsonObject HelperConsoleReport::build(const QString &sFileName, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints)
{
    const HelperEvidence::RESULT evidence = HelperEvidence::analyze(sFileName);
    QList<HelperReport::EXTRA> listExtras;

    if (evidence.bIsValid) {
        listExtras.append(_getOepTable(sFileName));

        HelperHints::HINT hint = {};

        if (_findHint(evidence, listRecords, hints, &hint)) {
            listExtras.append(_getHintTable(hint, evidence.bIsDll));
        }
    }

    const QString sReport = HelperReport::build(HelperReport::FORMAT_JSON, sFileName, evidence, listRecords, listExtras);

    return QJsonDocument::fromJson(sReport.toUtf8()).object();
}
