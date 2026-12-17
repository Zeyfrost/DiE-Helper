// DiE Helper (fork addition): programs that are not native code but a script program in a wrapper: the EXE only starts
// an interpreter. The program itself sits in an archive:
//   PyInstaller  Python byte code in an archive appended to the EXE
//   Electron     JavaScript in resources\app.asar next to the EXE
// The archives are read with DiE's own parsers (XPyInstallerCArchive, XPYZ, XASAR); nothing is run. Other wrappers DiE
// can read (AutoIt, NSIS, Inno Setup) fit the same table once there is a sample to check them with.
#ifndef HELPERWRAPPER_H
#define HELPERWRAPPER_H

#include <QList>
#include <QStringList>

#include "xbinary.h"

class HelperWrapper {
public:
    enum FORMAT {
        FORMAT_NONE = 0,
        FORMAT_PYINSTALLER,
        FORMAT_ELECTRON
    };

    struct PROBE {
        FORMAT format;
        QString sName;        // "PyInstaller", "Electron"
        QString sLanguage;    // "Python 3.13", "JavaScript"
        QString sArchive;     // the file holding the archive: the EXE itself or app.asar
        qint64 nArchiveEnd;   // PyInstaller: end of the archive in the EXE (a signature can follow)
        qint32 nPythonVersion;  // 27, 38, 313; 0 = unknown

        bool isValid() const { return format != FORMAT_NONE; }
    };

    struct EXTRACTED {
        QString sPath;
        QString sWhat;        // "main script", "module", "data file"
        qint64 nSize;
        bool bMain;           // the program's own start script
    };

    struct EXTRACT_RESULT {
        bool bSuccess;
        QString sError;
        QList<EXTRACTED> listFiles;
        QStringList listLog;
        qint32 nSkipped;      // entries that could not be read or written
    };

    static const qint32 N_MAX_FILES = 50000;

    static PROBE probe(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct = nullptr);
    static EXTRACT_RESULT extract(const QString &sFileName, const PROBE &probe, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPERWRAPPER_H
