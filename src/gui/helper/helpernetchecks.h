// DiE Helper (fork addition): debugger, virtual machine and analysis-tool checks in .NET code, found by reading the IL, never by
// running it. The same rule as for machine code (helpercodechecks.h): a question counts only when the program acts on the
// answer without a word (it quits, or mixes the answer into data) or when the method has no ordinary use. For a tool's name a
// message before quitting changes nothing: no developer's helper looks for dnSpy.
// Not seen: calls through delegates or reflection, async methods, virtualised code. No GUI code.
#ifndef HELPERNETCHECKS_H
#define HELPERNETCHECKS_H

#include <QList>
#include <QSet>
#include <QString>

#include "helpercodechecks.h"

class HelperNetChecks {
public:
    struct RESULT {
        QList<HelperCodeChecks::SITE> listSites;  // nAddress: image base + RVA of the instruction; nGroup: its method
        QSet<XADDR> setFirst;                     // sites in the module initializer or a method it calls: they run first
        bool bOrdinaryStreams;                    // only the standard metadata streams (a virtualiser such as KoiVM adds its own)
    };

    static RESULT find(const QString &sFileName, XADDR nImageBase, qint32 nMaxMethods = 50000);
};

#endif  // HELPERNETCHECKS_H
