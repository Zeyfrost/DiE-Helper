// DiE Helper (fork addition): programs that are not native code but a script program in a wrapper: the EXE only starts
// an interpreter. The program itself sits in an archive:
//   PyInstaller  Python byte code in an archive appended to the EXE
//   Electron     JavaScript in resources\app.asar next to the EXE
//   AutoIt       an AutoIt script (compiled to tokens) in the SCRIPT resource or appended to the EXE
//   Nuitka       Python compiled to native code: its files, and what is known about its modules (helpernuitka.h)
// and installers, whose EXE carries the files it installs:
//   Inno Setup, NSIS
// The archives are read with DiE's own parsers (XPyInstallerCArchive, XPYZ, XASAR, XAUTOIT, XInnoSetup, XNSIS); nothing
// is run. Other installers DiE can read (MSI, InstallShield, WiX Burn...) fit the same table.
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
        FORMAT_ELECTRON,
        FORMAT_AUTOIT,
        FORMAT_INNO,
        FORMAT_NSIS,
        FORMAT_NUITKA
    };

    struct PROBE {
        FORMAT format;
        QString sName;        // "PyInstaller", "Electron", "AutoIt", "Inno Setup", "NSIS"
        QString sLanguage;    // "Python 3.13", "JavaScript", "AutoIt"; installers: "installer"
        QString sArchive;     // the file holding the archive: the EXE itself or app.asar
        qint64 nArchiveEnd;   // PyInstaller, Nuitka: end of the archive in the file (a signature can follow)
        qint64 nArchiveOffset;  // Nuitka: its start
        qint32 nPythonVersion;  // 27, 38, 313; 0 = unknown
        bool bInstaller;      // an installer: the EXE carries files to install, it is no script program
        bool bOneFile;        // Nuitka: the program's files are packed inside (otherwise they lie next to it)
        bool bUninstaller;    // NSIS: the uninstaller an installer wrote (it carries few or no files)

        bool isValid() const { return format != FORMAT_NONE; }
    };

    struct EXTRACTED {
        QString sPath;
        QString sWhat;        // "main script", "module", "data file"
        qint64 nSize;
        bool bMain;           // the program's own start script
        bool bRead;           // a program whose contents are among the results already (Nuitka's compiled program)
    };

    struct BYTECODE {
        QString sPath;        // a .pyc file of the program's own
        QString sModule;      // "main", "package/module"
        bool bMain;
    };

    struct EXTRACT_RESULT {
        bool bSuccess;
        QString sError;
        QList<EXTRACTED> listFiles;
        QList<BYTECODE> listByteCode;  // without Python's own modules
        QStringList listLog;
        qint32 nSkipped;      // entries that could not be read or written
    };

    static const qint32 N_MAX_FILES = 50000;

    static PROBE probe(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct = nullptr);
    static EXTRACT_RESULT extract(const QString &sFileName, const PROBE &probe, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPERWRAPPER_H
