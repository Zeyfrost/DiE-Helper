// DiE Helper (fork addition): DiE's YARA packer rules (yara_rules/packer.yar, shipped with DiE) as one more
// signature source for the evidence. The rules are compiled once and shared; each scan reads the file as data.
// Builds without YARA (USE_YARA undefined) return "not available". No GUI code; safe on a worker thread.
#ifndef HELPERYARA_H
#define HELPERYARA_H

#include <QList>
#include <QString>

class HelperYara {
public:
    struct MATCH {
        QString sRule;         // rule identifier
        QString sDescription;  // its "description" meta, if any
        bool bAtEntryPoint;    // the rule's pattern is anchored at the entry point (a PEiD-style signature)
        bool bNotPacker;       // a compiler, installer or file-format rule (NSIS, Inno Setup, .NET, MinGW...)
    };

    struct RESULT {
        bool bIsValid;         // the rules loaded and the scan ran
        QString sError;
        QList<MATCH> listMatches;
    };

    static RESULT scanPackers(const QString &sFileName);
    // readable form of a rule: its description, else the identifier split into words
    // ("UPXV200V290MarkusOberhumer" -> "UPX V200 V290 Markus Oberhumer")
    static QString displayName(const MATCH &match);
};

#endif  // HELPERYARA_H
