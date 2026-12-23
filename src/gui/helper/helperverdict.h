// DiE Helper (fork addition): turns DiE's detections + the file evidence into one ranked indicator list,
// the packing / obfuscation scores and a verdict. Shared by the Packing tab and the batch scan.
#ifndef HELPERVERDICT_H
#define HELPERVERDICT_H

#include <QColor>
#include <QCoreApplication>
#include <QStringList>

#include "helperevidence.h"
#include "xscanengine.h"

class HelperHints;

class HelperVerdict {
    Q_DECLARE_TR_FUNCTIONS(HelperVerdict)

public:
    enum LEVEL {
        LEVEL_CLEAN = 0,     // nothing found
        LEVEL_SUSPICIOUS,    // possibly packed / obfuscation or anti-analysis signs
        LEVEL_PACKED         // named packer/protector/obfuscator or likely packed
    };

    enum CERTAINTY {
        CERTAINTY_NONE = 0,   // nothing found
        CERTAINTY_WEAK,       // one kind of sign only
        CERTAINTY_LIKELY,     // several kinds of signs that do not depend on each other
        CERTAINTY_CONFIRMED   // an exact signature, or proven in the code
    };

    struct RESULT {
        LEVEL level;
        CERTAINTY packing;       // how sure each finding is
        CERTAINTY obfuscation;
        CERTAINTY antiAnalysis;
        QStringList listPackingReasons;  // what speaks for packing: "unreadable code", "section layout"
        QColor color;            // what was found (helpercolors.h)
        QString sHeadlineHtml;   // "PACKED / PROTECTED: UPX 5.30<br>..." (HTML)
        QString sShort;          // plain one-liner for tables/CSV: "Packed: UPX 5.30 + anti-analysis"
        QString sTabTitle;       // "Packing: UPX 5.30"
        qint32 nPackingScore;    // 0..100
        qint32 nObfuscationScore;
        QStringList listNamedPackers;      // non-heuristic packer/protector/cryptor detections ("UPX 5.30")
        QStringList listNamedObfuscators;  // non-heuristic obfuscator detections
        QList<HelperEvidence::INDICATOR> listIndicators;  // DiE detections + evidence, ranked (facts last)
    };

    static RESULT compute(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords);

    // The one place for the rules every part (card, Assistant, Tools, headless run) applies to a verdict:
    static const qint32 N_PACKED_SCORE = 50;      // packing score from which a file counts as packed
    static const qint32 N_SUSPICIOUS_SCORE = 25;  // packing score from which it is "possibly packed"
    static const qint32 N_OBFUSCATED_SCORE = 25;  // obfuscation score from which a file counts as obfuscated
    static const qint32 N_IMPORTS_MISSING = 3;    // this many import functions or fewer: the import table is missing
    // packed: a named packer, or the score; Costura.Fody's compressed libraries alone are not packing
    static bool isPacked(const RESULT &verdict, const HelperEvidence::RESULT &evidence);
    static bool isObfuscated(const RESULT &verdict);  // a named obfuscator, or the score
    static bool isImportTableMissing(const HelperEvidence::RESULT &evidence);
    static QString certaintyToString(CERTAINTY certainty);  // "confirmed", "likely", "weak signs"
    // one text per finding: "packing: likely (unreadable code, section layout)"
    static QStringList getCertaintyTexts(const RESULT &verdict);

    static QList<HelperEvidence::INDICATOR> getDetectionIndicators(const QList<XScanEngine::SCANSTRUCT> &listRecords, bool bIsNet = false);
    static QString getRecordTitle(const XScanEngine::SCANSTRUCT &scanStruct);  // "(Heur) Packer: UPX (5.30)"
    static bool isObfuscatorType(const QString &sType, const QString &sName);
    // how to get past the confirmed debugger, virtual machine and tool checks of this sign, one line each; empty for other signs
    static QStringList getCheckHints(const HelperEvidence::INDICATOR &indicator, const HelperEvidence::RESULT &evidence);
    // a detection the file contradicts (only named like the packer, or readable code)
    static bool isDoubtful(const XScanEngine::SCANSTRUCT &record, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords);
    // the detection the unpacking hint is about; -1: no packer, protector or obfuscator was named
    static qint32 getBestDetectionIndex(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints);
};

#endif  // HELPERVERDICT_H
