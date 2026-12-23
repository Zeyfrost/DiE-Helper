// DiE Helper (fork addition): the Packing tab's analysis of one file as JSON, for diec --helper.
// The JSON report of helperreport.h with two tables in "extras". Programs read them by title and column,
// so keep both as they are:
//   "OEP candidates": Address, RVA, Section, Rule, Confidence (0..100), Details
//   "Unpacking hint": Field, Value (name, what_it_does, oep_pattern, try_first, tools, pitfalls, notes, dll_notes)
// Never runs the file.
#ifndef HELPERCONSOLEREPORT_H
#define HELPERCONSOLEREPORT_H

#include <QJsonObject>
#include <QList>
#include <QString>

#include "xscanengine.h"

class HelperHints;

class HelperConsoleReport {
public:
    // The Packing tab's default scan settings, on top of what the command line asked for
    static void setScanOptions(XScanEngine::SCAN_OPTIONS *pScanOptions);
    static QJsonObject build(const QString &sFileName, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints);
};

#endif  // HELPERCONSOLEREPORT_H
