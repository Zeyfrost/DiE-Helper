// DiE Helper (fork addition): writing extracted files safely. Used by everything that takes files out of a sample
// (.NET bundles and resources, hidden programs, PyInstaller / Electron archives).
#ifndef HELPERFILES_H
#define HELPERFILES_H

#include <QByteArray>
#include <QSet>
#include <QString>

class HelperFiles {
public:
    static const qint64 N_MAX_ENTRY = 512LL * 1024 * 1024;   // one extracted file
    static const qint64 N_MAX_TOTAL = 2048LL * 1024 * 1024;  // all files of one extraction

    // a name from inside a sample as a relative path that stays in its folder: no "..", no drive, plain characters
    static QString safeRelative(const QString &sName);
    // the same path made inert: what Windows would start on a double-click gets ".bin" (programs, byte code) or
    // ".txt" (scripts) appended, so an extracted file can be read but not started by accident
    static QString inertName(const QString &sPath);
    static QString uniquePath(const QString &sPath, QSet<QString> *pSetUsed);
    // a new folder <sName>, <sName>_2, ... in sRoot; empty = it cannot be created
    static QString newFolder(const QString &sRoot, const QString &sName);
    static bool writeFile(const QString &sPath, const QByteArray &baData);
    static bool isSameFile(const QString &sFirst, const QString &sSecond);
    static QString sizeText(qint64 nSize);
};

#endif  // HELPERFILES_H
