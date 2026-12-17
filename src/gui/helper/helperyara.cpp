// DiE Helper (fork addition): DiE's YARA packer rules for the evidence (see helperyara.h).
#include "helperyara.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QRegularExpression>
#include <QSet>

#ifdef USE_YARA
#ifdef Q_OS_WIN
#include <windows.h>
#endif
#include "yara.h"

namespace {

QMutex g_mutex;
YR_RULES *g_pRules = nullptr;  // compiled once, kept for the session
bool g_bTried = false;
QString g_sError;
QSet<QString> g_stAtEntryPoint;  // rules whose condition reads "... at pe.entry_point"

// the rules' text: which ones are anchored at the entry point (the rest match anywhere in the file)
void _readAnchors(const QString &sPath)
{
    QFile file(sPath);

    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }

    const QString sText = QString::fromUtf8(file.readAll());
    static const QRegularExpression regRule("(?m)^\\s*(?:private\\s+)?rule\\s+(\\w+)");
    QRegularExpressionMatchIterator it = regRule.globalMatch(sText);
    QString sRule;
    qint64 nStart = -1;

    auto close = [&](qint64 nEnd) {
        if ((nStart >= 0) && sText.mid(nStart, nEnd - nStart).contains("pe.entry_point")) {
            g_stAtEntryPoint.insert(sRule);
        }
    };

    while (it.hasNext()) {
        QRegularExpressionMatch match = it.next();
        close(match.capturedStart());
        sRule = match.captured(1);
        nStart = match.capturedStart();
    }

    close(sText.size());
}

// compilers, installers and file formats in the PEiD-derived rules: facts about the file, not packing
bool _isNotPacker(const QString &sRule)
{
    static const char *pszPrefixes[] = {"NET",        "MSVisual",    "MicrosoftVisual", "Microsoft", "Borland", "Delphi",   "MinGW",    "GCC",
                                        "PureBasic",  "PellesC",     "LCC",             "Watcom",    "FreePascal", "Dev",   "Intel",    "Cygwin",
                                        "VisualBasic", "Nullsoft",   "NSIS",            "InnoSetup", "Install", "Setup",    "Wise",     "CreateInstall",
                                        "PKZIP",      "WinZip",      "WinRAR",          "7Zip",      "Gentee",  "Macromedia"};

    for (const char *pszPrefix : pszPrefixes) {
        if (sRule.startsWith(QLatin1String(pszPrefix), Qt::CaseInsensitive)) {
            return true;
        }
    }

    return false;
}

void _compileCallback(int nErrorLevel, const char *pszFileName, int nLine, const YR_RULE *pRule, const char *pszMessage, void *pUserData)
{
    Q_UNUSED(pszFileName)
    Q_UNUSED(pRule)

    if ((nErrorLevel == YARA_ERROR_LEVEL_ERROR) && pUserData) {
        QString *psError = static_cast<QString *>(pUserData);

        if (psError->isEmpty()) {
            *psError = QString("packer.yar line %1: %2").arg(nLine).arg(QString::fromUtf8(pszMessage ? pszMessage : ""));
        }
    }
}

YR_RULES *_rules(QString *psError)
{
    QMutexLocker locker(&g_mutex);

    if (!g_bTried) {
        g_bTried = true;
        QString sPath = QCoreApplication::applicationDirPath() + "/yara_rules/packer.yar";
#ifdef Q_OS_WIN
        FILE *pFile = _wfopen(reinterpret_cast<const wchar_t *>(sPath.utf16()), L"r");
#else
        FILE *pFile = fopen(sPath.toUtf8().constData(), "r");
#endif
        YR_COMPILER *pCompiler = nullptr;

        if (!pFile) {
            g_sError = QString("%1 not found").arg(QFileInfo(sPath).fileName());
        } else if (yr_initialize() != ERROR_SUCCESS) {
            // reference-counted in libyara: safe even though the GUI initialises it too; never finalised here, the
            // compiled rules live as long as the process
            g_sError = "YARA could not be initialised";
        } else if (yr_compiler_create(&pCompiler) != ERROR_SUCCESS) {
            g_sError = "the YARA compiler could not be created";
        } else {
            yr_compiler_set_callback(pCompiler, _compileCallback, &g_sError);

            if ((yr_compiler_add_file(pCompiler, pFile, "packer", "packer.yar") == 0) && (yr_compiler_get_rules(pCompiler, &g_pRules) == ERROR_SUCCESS)) {
                g_sError.clear();
                _readAnchors(sPath);
            } else if (g_sError.isEmpty()) {
                g_sError = "packer.yar could not be compiled";
            }
        }

        if (pCompiler) {
            yr_compiler_destroy(pCompiler);
        }

        if (pFile) {
            fclose(pFile);
        }
    }

    *psError = g_sError;

    return g_pRules;
}

int _scanCallback(YR_SCAN_CONTEXT *pContext, int nMessage, void *pMessageData, void *pUserData)
{
    Q_UNUSED(pContext)

    if (nMessage == CALLBACK_MSG_RULE_MATCHING) {
        const YR_RULE *pRule = static_cast<const YR_RULE *>(pMessageData);
        HelperYara::MATCH match;
        match.sRule = QString::fromUtf8(pRule->identifier);
        match.bAtEntryPoint = g_stAtEntryPoint.contains(match.sRule);  // read-only after the compile
        match.bNotPacker = _isNotPacker(match.sRule);
        const YR_META *pMeta = nullptr;

        yr_rule_metas_foreach(pRule, pMeta)
        {
            if ((pMeta->type == META_TYPE_STRING) && (qstrcmp(pMeta->identifier, "description") == 0)) {
                match.sDescription = QString::fromUtf8(pMeta->string);
                break;
            }
        }

        static_cast<QList<HelperYara::MATCH> *>(pUserData)->append(match);
    }

    return CALLBACK_CONTINUE;
}

}  // namespace
#endif

HelperYara::RESULT HelperYara::scanPackers(const QString &sFileName)
{
    RESULT result = {};

#ifdef USE_YARA
    YR_RULES *pRules = _rules(&result.sError);

    if (!pRules) {
        return result;
    }

    // opened read-only with a wide path (non-ASCII folders); the shared rules allow several scans at once
#ifdef Q_OS_WIN
    HANDLE hFile = CreateFileW(reinterpret_cast<LPCWSTR>(sFileName.utf16()), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                               nullptr);

    if (hFile == INVALID_HANDLE_VALUE) {
        result.sError = QString("Cannot open %1").arg(QFileInfo(sFileName).fileName());
        return result;
    }

    int nError = yr_rules_scan_fd(pRules, hFile, SCAN_FLAGS_REPORT_RULES_MATCHING, _scanCallback, &result.listMatches, 10);
    CloseHandle(hFile);
#else
    const QByteArray baFileName = sFileName.toUtf8();
    int nError = yr_rules_scan_file(pRules, baFileName.constData(), SCAN_FLAGS_REPORT_RULES_MATCHING, _scanCallback, &result.listMatches, 10);
#endif

    if (nError != ERROR_SUCCESS) {
        result.sError = QString("YARA scan failed (%1)").arg(nError);
        return result;
    }

    result.bIsValid = true;
#else
    Q_UNUSED(sFileName)
    result.sError = "this build has no YARA";
#endif

    return result;
}

QString HelperYara::displayName(const MATCH &match)
{
    if (!match.sDescription.isEmpty()) {
        return match.sDescription;
    }

    // words start at a capital after a small letter, after a digit run, and at a version ("V200", "v1") after a letter;
    // capitals in a row stay together (NETexecutable, EXECryptor, ASPack: acronyms cannot be told from words)
    const QString sRule = QString(match.sRule).replace('_', ' ');
    QString sResult;

    for (qint32 i = 0; i < sRule.size(); i++) {
        QChar c = sRule.at(i);
        QChar cPrevious = (i > 0) ? sRule.at(i - 1) : QChar(' ');
        QChar cNext = (i + 1 < sRule.size()) ? sRule.at(i + 1) : QChar(' ');
        bool bSplit = false;

        if (c.isUpper() && cPrevious.isLower()) {
            bSplit = true;
        } else if (c.isLetter() && cPrevious.isDigit() && !((c == 'x') || (c == 'X'))) {
            bSplit = true;  // "290Markus"; "2x" (2.x) stays together
        } else if (((c == 'v') || (c == 'V')) && cNext.isDigit() && cPrevious.isLetter()) {
            bSplit = true;
        }

        if (bSplit && !sResult.endsWith(' ')) {
            sResult.append(' ');
        }

        sResult.append(c);
    }

    return sResult.simplified();
}
