// DiE Helper (fork addition): Python byte code (.pyc) back to source text, with a command-line decompiler the user installed
// (pycdc, decompyle3, uncompyle6 or any other that prints the source of the .pyc file it is given). The tool gets a
// temporary copy of each module and reads it; the program itself is never run.
#ifndef HELPERPYDECOMPILE_H
#define HELPERPYDECOMPILE_H

#include <QCoreApplication>
#include <QList>
#include <QStringList>

#include "xbinary.h"

class HelperPyDecompile {
    Q_DECLARE_TR_FUNCTIONS(HelperPyDecompile)

public:
    struct MODULE {
        QString sFileName;  // the .pyc file, whatever its name
        QString sName;      // "main", "package/module"
        bool bMain;         // the program's own start script
    };

    struct SOURCE {
        QString sPath;
        QString sName;
        qint32 nLines;
        bool bMain;
        bool bComplete;     // false: the decompiler gave up on a part of it, or something of the byte code is not in it
        QStringList listMissing;  // what the byte code has and the source does not (HelperPyCheck)
    };

    struct RESULT {
        bool bSuccess;      // at least one module has source now
        QString sError;
        QList<SOURCE> listSources;
        qint32 nFailed;     // modules without any source
        QStringList listLog;
    };

    static const qint32 N_MAX_MODULES = 2000;

    // the path set in Options -> Helper, else a known decompiler on PATH; empty = none
    static QString findTool();
    static QString installAdvice();
    static RESULT decompile(const QList<MODULE> &listModules, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPERPYDECOMPILE_H
