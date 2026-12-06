// DiE Helper (fork addition): DiE signature scans outside the main window (batch scan, Unpack Assistant).
#include "helperscan.h"

#include "die_script.h"
#include "xoptions.h"

XScanEngine::SCAN_OPTIONS HelperScan::getScanOptions(XOptions *pOptions)
{
    quint64 nFlags = XScanEngine::SF_HEURISTICSCAN | XScanEngine::SF_VERBOSE;
    quint64 nDatabases = XScanEngine::DATABASE_MAIN;
    QString sMainDatabasePath = QString("$data/db");
    QString sCustomDatabasePath = QString("$data/db_custom");

    if (pOptions) {
        nFlags |= XScanEngine::getScanFlagsFromGlobalOptions(pOptions);
        nDatabases = XScanEngine::getDatabasesFromGlobalOptions(pOptions);

        if (pOptions->isIDPresent(XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH)) {
            sMainDatabasePath = pOptions->getValue(XOptions::ID_SCAN_DIE_DATABASE_MAIN_PATH).toString();
        }

        if (pOptions->isIDPresent(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH)) {
            sCustomDatabasePath = pOptions->getValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH).toString();
        }
    }

    XScanEngine::SCAN_OPTIONS result = XScanEngine::getDefaultOptions(nFlags);  // bShowType/Version/Info = true
    XScanEngine::setDatabases(&result, nDatabases);
    result.sMainDatabasePath = sMainDatabasePath;
    result.sCustomDatabasePath = sCustomDatabasePath;

    return result;
}

QList<XScanEngine::SCANSTRUCT> HelperScan::scanFile(const QString &sFileName, const XScanEngine::SCAN_OPTIONS &scanOptions, XBinary::PDSTRUCT *pPdStruct,
                                                     bool *pbDatabaseLoaded)
{
    QList<XScanEngine::SCANSTRUCT> listResult;

    DiE_Script dieScript;
    XScanEngine::SCAN_OPTIONS options = scanOptions;
    bool bLoaded = dieScript.loadDatabase(&options, pPdStruct);

    if (bLoaded) {
        listResult = dieScript.scanFile(sFileName, &options, pPdStruct).listRecords;
    }

    if (pbDatabaseLoaded) {
        *pbDatabaseLoaded = bLoaded;
    }

    return listResult;
}
