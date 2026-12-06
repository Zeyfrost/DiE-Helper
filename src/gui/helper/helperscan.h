// DiE Helper (fork addition): DiE signature scans outside the main window - scan options taken from DiE's
// settings (GUI thread) and a one-shot file scan (any thread). Shared by the batch scan and the Unpack Assistant.
#ifndef HELPERSCAN_H
#define HELPERSCAN_H

#include <QList>
#include <QString>

#include "xscanengine.h"

class XOptions;

class HelperScan {
public:
    // Same flags and databases as DiE's own scan (Options -> Scan); call on the GUI thread
    static XScanEngine::SCAN_OPTIONS getScanOptions(XOptions *pOptions);
    // Loads the database and scans one file; empty list if the database cannot be loaded. Never executes the file.
    static QList<XScanEngine::SCANSTRUCT> scanFile(const QString &sFileName, const XScanEngine::SCAN_OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct = nullptr,
                                                    bool *pbDatabaseLoaded = nullptr);
};

#endif  // HELPERSCAN_H
