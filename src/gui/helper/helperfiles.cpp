// DiE Helper (fork addition): writing extracted files safely (see helperfiles.h).
#include "helperfiles.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>

QString HelperFiles::safeRelative(const QString &sName)
{
    static const QRegularExpression regExp("[^A-Za-z0-9_.\\-]+");
    // device names Windows reserves in every folder, with or without an extension
    static const QRegularExpression regExpDevice("^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\.|$)", QRegularExpression::CaseInsensitiveOption);
    QStringList listParts;

    for (const QString &sPart : QString(sName).replace('\\', '/').split('/')) {
        if (sPart.isEmpty() || (sPart == ".") || (sPart == "..")) {
            continue;
        }

        QString sSafe = QString(sPart).replace(regExp, "_").left(120);

        while (sSafe.startsWith('.')) {
            sSafe.remove(0, 1);
        }

        while (sSafe.endsWith('.')) {
            sSafe.chop(1);  // Windows drops them: "x.exe." would become "x.exe"
        }

        if (regExpDevice.match(sSafe).hasMatch()) {
            sSafe.prepend('_');
        }

        listParts.append(sSafe.isEmpty() ? QString("_") : sSafe);
    }

    return listParts.isEmpty() ? QString("_") : listParts.join('/');
}

QString HelperFiles::inertName(const QString &sPath)
{
    static const QSet<QString> stPrograms = {"exe", "com", "scr", "pif", "cpl",  "msi",  "msp", "msix", "appx", "lnk",
                                             "url", "jar", "chm", "gadget", "application", "appref-ms", "pyc", "pyo", "pyz", "pyzw",
                                             "msc", "xll", "diagcab", "jnlp", "scf", "settingcontent-ms", "library-ms", "search-ms", "wsb"};
    static const QSet<QString> stScripts = {"bat", "cmd", "ps1", "psm1", "ps1xml", "vb", "vbs", "vbe", "ws", "js", "jse", "wsf", "wsh", "wsc", "hta", "sct", "reg", "inf", "py", "pyw",
                                            "au3", "a3x", "ahk"};  // AutoIt and AutoHotkey run their scripts on a double-click once installed
    QString sSuffix = QFileInfo(sPath).suffix().toLower();

    if (stPrograms.contains(sSuffix)) {
        return sPath + QString(".bin");
    }

    if (stScripts.contains(sSuffix)) {
        return sPath + QString(".txt");
    }

    return sPath;
}

QString HelperFiles::uniquePath(const QString &sPath, QSet<QString> *pSetUsed)
{
    QString sResult = sPath;
    QFileInfo fileInfo(sPath);

    // the number goes before all the extensions: "tool_2.exe.bin", not "tool.exe_2.bin"
    for (qint32 i = 2; pSetUsed->contains(sResult.toLower()); i++) {
        sResult = QDir(fileInfo.path()).filePath(QString("%1_%2%3").arg(fileInfo.baseName()).arg(i).arg(fileInfo.completeSuffix().isEmpty() ? QString() : "." + fileInfo.completeSuffix()));
    }

    pSetUsed->insert(sResult.toLower());

    return sResult;
}

QString HelperFiles::newFolder(const QString &sRoot, const QString &sName)
{
    QString sResult = QDir(sRoot).filePath(sName);

    for (qint32 i = 2; QFileInfo::exists(sResult) && (i < 10000); i++) {
        sResult = QDir(sRoot).filePath(QString("%1_%2").arg(sName).arg(i));
    }

    return (!QFileInfo::exists(sResult) && QDir().mkpath(sResult)) ? sResult : QString();
}

bool HelperFiles::writeFile(const QString &sPath, const QByteArray &baData)
{
    QDir().mkpath(QFileInfo(sPath).absolutePath());
    QFile file(sPath);

    return file.open(QIODevice::WriteOnly) && (file.write(baData) == baData.size()) && file.flush();
}

bool HelperFiles::isSameFile(const QString &sFirst, const QString &sSecond)
{
    return QFileInfo(sFirst) == QFileInfo(sSecond);  // compares the files, not the spelling: letter case, links
}

QString HelperFiles::sizeText(qint64 nSize)
{
    if (nSize >= 1024 * 1024) {
        return QString("%1 MB").arg(QString::number((double)nSize / (1024.0 * 1024.0), 'f', 1));
    }

    if (nSize >= 1024) {
        return QString("%1 KB").arg(QString::number((double)nSize / 1024.0, 'f', 1));
    }

    return QString("%1 bytes").arg(nSize);
}
