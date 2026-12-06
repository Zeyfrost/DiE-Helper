// DiE Helper (fork addition): Visual C++ runtime signatures made from the local Visual Studio. Ported from Sextant's
// msvc.py, objfile.py and make_from_objects (https://github.com/EGKrb/sextant, Apache-2.0; changes: C++, DiE's
// disassembler for the padding trim).
#include "helpermsvcsigs.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <algorithm>
#include <cstring>

#include "xdisasmcore.h"

// the static parts of the runtime: /MT (libcmt, libvcruntime, libcpmt, libucrt), /MD (msvcrt, msvcprt and vcruntime
// hold the startup code and inline parts linked into every program), ConcRT, and the debug builds
static const char *const g_pszLibraries[] = {"libcmt.lib",  "libvcruntime.lib", "libcpmt.lib",    "libconcrt.lib",
                                             "msvcrt.lib",  "msvcprt.lib",      "vcruntime.lib",  "legacy_stdio_definitions.lib",
                                             "oldnames.lib", "libcmtd.lib",     "libvcruntimed.lib", "libcpmtd.lib",
                                             "msvcrtd.lib", "msvcprtd.lib",     "vcruntimed.lib"};
static const char *const g_pszUcrt[] = {"libucrt.lib", "ucrt.lib", "libucrtd.lib"};
static const QByteArray g_baBigObjClass = QByteArray::fromHex("c7a1bad1eebaa94baf20faf66aa4dcb8");

static quint16 _le16(const char *p)
{
    return (quint16)((quint8)p[0] | ((quint8)p[1] << 8));
}

static quint32 _le32(const char *p)
{
    return (quint32)(quint8)p[0] | ((quint32)(quint8)p[1] << 8) | ((quint32)(quint8)p[2] << 16) | ((quint32)(quint8)p[3] << 24);
}

// ---------------------------------------------------------------------------------------------------------------
// Toolsets

static QStringList _installations()
{
    QStringList listResult;
    QString sProgramFilesX86 = qEnvironmentVariable("ProgramFiles(x86)", "C:/Program Files (x86)");
    QString sVswhere = QDir(sProgramFilesX86).filePath("Microsoft Visual Studio/Installer/vswhere.exe");

    if (QFileInfo::exists(sVswhere)) {
        QProcess process;
        process.start(sVswhere, {"-all", "-products", "*", "-prerelease", "-property", "installationPath"});

        if (process.waitForFinished(60000)) {
            for (const QString &sLine : QString::fromLocal8Bit(process.readAllStandardOutput()).split('\n')) {
                if (!sLine.trimmed().isEmpty()) {
                    listResult.append(sLine.trimmed());
                }
            }
        }
    }

    for (const QString &sRoot : {qEnvironmentVariable("ProgramFiles", "C:/Program Files"), sProgramFilesX86}) {
        QDir dirVs(QDir(sRoot).filePath("Microsoft Visual Studio"));

        for (const QString &sYear : dirVs.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            QDir dirYear(dirVs.filePath(sYear));

            for (const QString &sEdition : dirYear.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                listResult.append(dirYear.filePath(sEdition));
            }
        }
    }

    QStringList listUnique;
    QSet<QString> setSeen;

    for (const QString &sPath : listResult) {
        QString sKey = QDir::cleanPath(sPath).toLower();

        if (QFileInfo(QDir(sPath).filePath("VC/Tools/MSVC")).isDir() && !setSeen.contains(sKey)) {
            setSeen.insert(sKey);
            listUnique.append(sPath);
        }
    }

    return listUnique;
}

static void _sdkUcrt(const QString &sArch, QString *psUcrt, QString *psSdk)
{
    QDir dirLib(QDir(qEnvironmentVariable("ProgramFiles(x86)", "C:/Program Files (x86)")).filePath("Windows Kits/10/Lib"));
    QStringList listVersions = dirLib.entryList({"10.*"}, QDir::Dirs | QDir::NoDotAndDotDot);

    std::sort(listVersions.begin(), listVersions.end(), [](const QString &a, const QString &b) {
        QStringList listA = a.split('.');
        QStringList listB = b.split('.');

        for (qint32 i = 0; i < qMin(listA.count(), listB.count()); i++) {
            if (listA.at(i).toInt() != listB.at(i).toInt()) {
                return listA.at(i).toInt() < listB.at(i).toInt();
            }
        }

        return listA.count() < listB.count();
    });

    for (const QString &sVersion : listVersions) {
        QString sUcrt = dirLib.filePath(sVersion + "/ucrt/" + sArch);

        if (QFileInfo::exists(QDir(sUcrt).filePath("libucrt.lib"))) {
            *psUcrt = sUcrt;  // the newest wins (sorted ascending)
            *psSdk = sVersion;
        }
    }
}

QList<HelperMsvcSigs::TOOLSET> HelperMsvcSigs::getToolsets()
{
    QMap<QString, TOOLSET> mapFound;

    for (const QString &sInstallation : _installations()) {
        QDir dirMsvc(QDir(sInstallation).filePath("VC/Tools/MSVC"));

        for (const QString &sVersion : dirMsvc.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            for (const QString &sArch : {QString("x64"), QString("x86")}) {
                QString sFolder = dirMsvc.filePath(sVersion + "/lib/" + sArch);
                QString sKey = sVersion + "|" + sArch;

                if (!QFileInfo::exists(QDir(sFolder).filePath("libcmt.lib")) || mapFound.contains(sKey)) {
                    continue;
                }

                TOOLSET toolset = {};
                toolset.sVersion = sVersion;
                toolset.sArch = sArch;
                toolset.sFolder = sFolder;

                for (const char *pszLibrary : g_pszLibraries) {
                    if (QFileInfo::exists(QDir(sFolder).filePath(pszLibrary))) {
                        toolset.listLibraries.append(pszLibrary);
                    }
                }

                _sdkUcrt(sArch, &toolset.sUcrt, &toolset.sSdk);
                mapFound.insert(sKey, toolset);
            }
        }
    }

    return mapFound.values();
}

bool HelperMsvcSigs::isVisualStudioPresent()
{
    return !getToolsets().isEmpty();
}

QString HelperMsvcSigs::toolsetName(const TOOLSET &toolset)
{
    return QString("msvc-%1-%2").arg(toolset.sVersion, toolset.sArch);
}

QString HelperMsvcSigs::toolsetProcessor(const TOOLSET &toolset)
{
    return (toolset.sArch == "x64") ? QString("x86:LE:64") : QString("x86:LE:32");
}

bool HelperMsvcSigs::hasSignatures(const QString &sProcessor)
{
    QFile file(QDir(HelperLibSigs::getSigsFolder()).filePath("index.json"));

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    QJsonObject index = QJsonDocument::fromJson(file.readAll()).object();

    for (QJsonObject::const_iterator iter = index.constBegin(); iter != index.constEnd(); ++iter) {
        QJsonObject info = iter.value().toObject();

        if ((info.value("toolchain").toString() == "msvc") && (info.value("processor").toString() == sProcessor) &&
            QFileInfo::exists(QDir(HelperLibSigs::getSigsFolder()).filePath(iter.key() + ".sxsig"))) {
            return true;
        }
    }

    return false;
}

QStringList HelperMsvcSigs::makeAll(const QString &sProcessor, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct, bool bForce)
{
    QStringList listResult;

    for (const TOOLSET &toolset : getToolsets()) {
        if (!sProcessor.isEmpty() && (toolsetProcessor(toolset) != sProcessor)) {
            continue;
        }

        QString sFileName = QDir(HelperLibSigs::getSigsFolder()).filePath(toolsetName(toolset) + ".sxsig");

        if (!bForce && QFileInfo::exists(sFileName)) {
            continue;
        }

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            break;
        }

        if (make(toolset, pListLog, pPdStruct)) {
            listResult.append(sFileName);
        }
    }

    return listResult;
}

// ---------------------------------------------------------------------------------------------------------------
// Archives and COFF objects (port of objfile.py)

QList<QPair<QString, QByteArray>> HelperMsvcSigs::archiveMembers(const QByteArray &baData)
{
    QList<QPair<QString, QByteArray>> listResult;

    if (!baData.startsWith("!<arch>\n")) {
        return listResult;
    }

    qint64 nPos = 8;
    QByteArray baLongNames;

    while (nPos + 60 <= baData.size()) {
        QString sName = QString::fromLatin1(baData.mid(nPos, 16)).trimmed();
        qint64 nSize = QString::fromLatin1(baData.mid(nPos + 48, 10)).trimmed().toLongLong();

        if ((nSize < 0) || (nPos + 60 + nSize > baData.size())) {
            break;
        }

        QByteArray baBody = baData.mid(nPos + 60, nSize);
        nPos += 60 + nSize + (nSize & 1);

        if ((sName == "/") || (sName == "/SYM64/") || sName.startsWith("__.SYMDEF")) {
            continue;
        }

        if (sName == "//") {
            baLongNames = baBody;
            continue;
        }

        if (sName.startsWith("/") && (sName.length() > 1)) {
            bool bOK = false;
            qint32 nOffset = sName.mid(1).toInt(&bOK);

            if (bOK && (nOffset >= 0) && (nOffset < baLongNames.size())) {
                qint32 nEnd = nOffset;

                while ((nEnd < baLongNames.size()) && (baLongNames.at(nEnd) != '\n') && (baLongNames.at(nEnd) != '\0')) {
                    nEnd++;
                }

                sName = QString::fromLatin1(baLongNames.mid(nOffset, nEnd - nOffset));
            }
        }

        while (sName.endsWith('/')) {
            sName.chop(1);
        }

        listResult.append(qMakePair(sName, baBody));
    }

    return listResult;
}

QString HelperMsvcSigs::undecorateX86(const QString &sName)
{
    // the C name of a 32-bit symbol: "_" before C names, "@n" after __stdcall ones, "@name@n" for __fastcall; C++ names stay
    if (sName.startsWith('?')) {
        return sName;
    }

    if (sName.startsWith('@') && sName.mid(1).contains('@')) {
        QString sBase = sName.mid(1).section('@', 0, -2);
        bool bDigits = false;
        sName.section('@', -1).toInt(&bDigits);

        return bDigits ? sBase : sName;
    }

    QString sResult = sName;

    if (sResult.startsWith('_')) {
        sResult = sResult.mid(1);

        if (sResult.contains('@')) {
            bool bDigits = false;
            sResult.section('@', -1).toInt(&bDigits);

            if (bDigits) {
                sResult = sResult.section('@', 0, -2);
            }
        }
    }

    return sResult;
}

QList<HelperMsvcSigs::OBJFUNCTION> HelperMsvcSigs::coffFunctions(const QByteArray &baData, const QString &sMember, quint16 *pnMachine)
{
    QList<OBJFUNCTION> listResult;
    const char *pData = baData.constData();
    qint64 nSize = baData.size();

    if (nSize < 20) {
        return listResult;
    }

    quint16 nMachine = 0;
    quint32 nSections = 0;
    quint32 nSymbolTable = 0;
    quint32 nSymbols = 0;
    qint64 nSectionHeaders = 0;
    qint32 nSymbolSize = 18;
    bool bBigObj = false;

    if ((_le16(pData) == 0) && (_le16(pData + 2) == 0xFFFF)) {
        // import object or /bigobj
        if ((nSize < 56) || (_le16(pData + 4) < 2) || (baData.mid(12, 16) != g_baBigObjClass)) {
            return listResult;
        }

        nMachine = _le16(pData + 6);
        nSections = _le32(pData + 44);
        nSymbolTable = _le32(pData + 48);
        nSymbols = _le32(pData + 52);
        nSectionHeaders = 56;
        nSymbolSize = 20;
        bBigObj = true;
    } else {
        nMachine = _le16(pData);
        nSections = _le16(pData + 2);
        nSymbolTable = _le32(pData + 8);
        nSymbols = _le32(pData + 12);
        nSectionHeaders = 20 + _le16(pData + 16);
    }

    if (pnMachine) {
        *pnMachine = nMachine;
    }

    if (((nMachine != 0x8664) && (nMachine != 0x14C)) || !nSymbolTable || (nSymbolTable + (qint64)nSymbols * nSymbolSize > nSize) ||
        (nSectionHeaders + (qint64)nSections * 40 > nSize)) {
        return listResult;
    }

    const qint64 nStringTable = nSymbolTable + (qint64)nSymbols * nSymbolSize;

    auto stringAt = [&](qint64 nOffset) -> QString {
        if ((nOffset < 0) || (nOffset >= nSize)) {
            return QString();
        }

        return QString::fromLatin1(pData + nOffset, (int)strnlen(pData + nOffset, (size_t)(nSize - nOffset)));
    };

    struct SECTION {
        QString sName;
        quint32 nRawSize;
        quint32 nRaw;
        quint32 nRelocations;
        quint32 nRelocationCount;
        quint32 nCharacteristics;
    };

    QList<SECTION> listSections;

    for (quint32 i = 0; i < nSections; i++) {
        const char *p = pData + nSectionHeaders + (qint64)i * 40;
        SECTION section = {};
        section.sName = QString::fromLatin1(p, (int)strnlen(p, 8));

        if (section.sName.startsWith('/') && (section.sName.length() > 1)) {
            section.sName = stringAt(nStringTable + section.sName.mid(1).toLongLong());
        }

        section.nRawSize = _le32(p + 16);
        section.nRaw = _le32(p + 20);
        section.nRelocations = _le32(p + 24);
        section.nRelocationCount = _le16(p + 32);
        section.nCharacteristics = _le32(p + 36);
        listSections.append(section);
    }

    struct SYMBOL {
        QString sName;
        quint32 nValue;
        qint32 nSection;
        quint16 nType;
        quint8 nClass;
        bool bValid;
    };

    QList<SYMBOL> listSymbols;

    for (quint32 i = 0; i < nSymbols;) {
        const char *p = pData + nSymbolTable + (qint64)i * nSymbolSize;
        SYMBOL symbol = {};
        symbol.bValid = true;

        if (_le32(p) == 0) {
            symbol.sName = stringAt(nStringTable + _le32(p + 4));
        } else {
            symbol.sName = QString::fromLatin1(p, (int)strnlen(p, 8));
        }

        symbol.nValue = _le32(p + 8);
        symbol.nSection = bBigObj ? (qint32)_le32(p + 12) : (qint32)(qint16)_le16(p + 12);
        qint32 nRest = bBigObj ? 16 : 14;
        symbol.nType = _le16(p + nRest);
        symbol.nClass = (quint8)p[nRest + 2];
        quint8 nAux = (quint8)p[nRest + 3];
        listSymbols.append(symbol);

        for (quint8 j = 0; j < nAux; j++) {
            listSymbols.append(SYMBOL());  // aux records keep the symbol indexes the relocations use
        }

        i += 1 + nAux;
    }

    auto cleanName = [&](const QString &sName) -> QString { return (nMachine == 0x14C) ? undecorateX86(sName) : sName; };

    // functions: per code section, the symbols that name places in it
    QMap<qint32, QList<QPair<quint32, QString>>> mapBySection;

    for (const SYMBOL &symbol : listSymbols) {
        if (!symbol.bValid || (symbol.nSection <= 0) || (symbol.nSection > listSections.count())) {
            continue;
        }

        const SECTION &section = listSections.at(symbol.nSection - 1);

        if (!(section.nCharacteristics & 0x20)) {
            continue;  // not code
        }

        bool bFunction = ((symbol.nClass == 2) || (symbol.nClass == 3)) && ((symbol.nType & 0x30) == 0x20);

        if (bFunction || ((symbol.nClass == 2) && (symbol.sName != section.sName))) {
            QPair<quint32, QString> entry(symbol.nValue, symbol.sName);

            if (!mapBySection[symbol.nSection].contains(entry)) {
                mapBySection[symbol.nSection].append(entry);
            }
        }
    }

    for (QMap<qint32, QList<QPair<quint32, QString>>>::iterator iter = mapBySection.begin(); iter != mapBySection.end(); ++iter) {
        const SECTION &section = listSections.at(iter.key() - 1);

        if ((qint64)section.nRaw + section.nRawSize > nSize) {
            continue;
        }

        QByteArray baBody = baData.mid(section.nRaw, section.nRawSize);
        QByteArray baMask(baBody.size(), '\x01');
        QMap<qint32, QString> mapCallers;

        for (quint32 k = 0; k < section.nRelocationCount; k++) {
            qint64 nRelocation = (qint64)section.nRelocations + (qint64)k * 10;

            if (nRelocation + 10 > nSize) {
                break;
            }

            quint32 nAddress = _le32(pData + nRelocation);
            quint32 nSymbol = _le32(pData + nRelocation + 4);
            quint16 nRelType = _le16(pData + nRelocation + 8);
            qint32 nRelSize = 4;

            if (nMachine == 0x8664) {
                nRelSize = (nRelType == 1) ? 8 : ((nRelType == 0xA) ? 2 : ((nRelType == 0xC) ? 1 : 4));
            } else {
                nRelSize = (nRelType == 0xA) ? 2 : ((nRelType == 0xD) ? 1 : 4);
            }

            for (qint64 j = nAddress; (j < (qint64)nAddress + nRelSize) && (j < baMask.size()); j++) {
                baMask[(qint32)j] = 0;
            }

            if ((nSymbol < (quint32)listSymbols.count()) && listSymbols.at(nSymbol).bValid && (nAddress < (quint32)baBody.size())) {
                QString sTarget = listSymbols.at(nSymbol).sName;

                if ((nAddress >= 1) && (((quint8)baBody.at(nAddress - 1) == 0xE8) || ((quint8)baBody.at(nAddress - 1) == 0xE9))) {
                    mapCallers.insert(nAddress - 1, cleanName(sTarget));
                } else if ((nAddress >= 2) && ((quint8)baBody.at(nAddress - 2) == 0xFF) &&
                           (((quint8)baBody.at(nAddress - 1) == 0x15) || ((quint8)baBody.at(nAddress - 1) == 0x25))) {
                    mapCallers.insert(nAddress - 2, cleanName(sTarget.startsWith("__imp_") ? sTarget.mid(6) : sTarget));
                }
            }
        }

        QList<QPair<quint32, QString>> listFunctions = iter.value();
        std::sort(listFunctions.begin(), listFunctions.end());

        for (qint32 i = 0; i < listFunctions.count(); i++) {
            quint32 nStart = listFunctions.at(i).first;
            quint32 nEnd = (i + 1 < listFunctions.count()) ? listFunctions.at(i + 1).first : (quint32)baBody.size();

            // several names at one place: each gets the bytes up to the next different place
            for (qint32 j = i + 1; (j < listFunctions.count()) && (nEnd == nStart); j++) {
                nEnd = listFunctions.at(j).first;
            }

            if (nEnd == nStart) {
                nEnd = (quint32)baBody.size();
            }

            if ((nEnd <= nStart) || (nStart >= (quint32)baBody.size())) {
                continue;
            }

            OBJFUNCTION function = {};
            function.sName = cleanName(listFunctions.at(i).second);
            function.baData = baBody.mid(nStart, nEnd - nStart);
            function.baMask = baMask.mid(nStart, nEnd - nStart);
            function.sOrigin = QString("%1|%2|%3").arg(sMember).arg(iter.key()).arg(nStart);

            for (QMap<qint32, QString>::const_iterator call = mapCallers.constBegin(); call != mapCallers.constEnd(); ++call) {
                if ((call.key() >= (qint32)nStart) && (call.key() < (qint32)nEnd)) {
                    function.listCalls.append(qMakePair(call.key() - (qint32)nStart, call.value()));
                }
            }

            listResult.append(function);
        }
    }

    return listResult;
}

// the length of a function without the alignment padding after its last instruction (port of _trim_padding)
static qint32 _trimPadding(XDisasmCore *pDisasm, const QByteArray &baData)
{
    XDisasmAbstract::DISASM_OPTIONS options = {};
    options.bIsUppercase = false;
    options.bNoStrings = true;

    qint32 nSize = qMin(baData.size(), HelperLibSigs::N_MAX_SIZE + 64);
    QByteArray baCopy = baData.left(nSize);  // disAsmList takes a non-const buffer
    QList<XDisasmAbstract::DISASM_RESULT> listResults = pDisasm->disAsmList(baCopy.data(), nSize, 0, options, -1, nullptr);
    qint64 nEnd = 0;
    qint64 nPos = 0;

    for (const XDisasmAbstract::DISASM_RESULT &disasmResult : listResults) {
        if (!disasmResult.bIsValid || (disasmResult.nSize <= 0) || ((qint64)disasmResult.nAddress != nPos)) {
            break;
        }

        nPos = (qint64)disasmResult.nAddress + disasmResult.nSize;
        QString sMnemonic = disasmResult.sMnemonic.toLower();
        bool bZero = true;

        for (qint64 i = disasmResult.nAddress; i < nPos; i++) {
            bZero &= (baData.at((qint32)i) == 0);
        }

        if (sMnemonic.startsWith("nop") || (sMnemonic == "int3") || bZero) {
            continue;
        }

        nEnd = nPos;
    }

    if (nPos < nSize) {
        // undecodable bytes (data) that are not padding: keep everything
        for (qint64 i = nPos; i < nSize; i++) {
            quint8 nByte = (quint8)baData.at((qint32)i);

            if ((nByte != 0xCC) && (nByte != 0x90) && (nByte != 0x00)) {
                return baData.size();
            }
        }
    }

    return nEnd ? (qint32)nEnd : baData.size();
}

bool HelperMsvcSigs::make(const TOOLSET &toolset, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct)
{
    QStringList listPaths;

    for (const QString &sLibrary : toolset.listLibraries) {
        listPaths.append(QDir(toolset.sFolder).filePath(sLibrary));
    }

    if (!toolset.sUcrt.isEmpty()) {
        for (const char *pszLibrary : g_pszUcrt) {
            QString sPath = QDir(toolset.sUcrt).filePath(pszLibrary);

            if (QFileInfo::exists(sPath)) {
                listPaths.append(sPath);
            }
        }
    }

    const quint16 nExpectedMachine = (toolset.sArch == "x64") ? 0x8664 : 0x14C;
    XDisasmCore disasm;
    disasm.setMode((toolset.sArch == "x64") ? XBinary::DM_X86_64 : XBinary::DM_X86_32);

    QList<HelperLibSigs::SIGNATURE> listSignatures;
    QHash<QString, QSet<QString>> mapOriginNames;  // origin -> names (aliases)
    QList<QString> listOrigins;                     // same order as listSignatures
    QSet<QByteArray> setSeen;

    for (const QString &sPath : listPaths) {
        QFile file(sPath);

        if (!file.open(QIODevice::ReadOnly)) {
            continue;
        }

        QByteArray baArchive = file.readAll();
        file.close();

        for (const QPair<QString, QByteArray> &member : archiveMembers(baArchive)) {
            if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
                return false;
            }

            quint16 nMachine = 0;
            QList<OBJFUNCTION> listFunctions = coffFunctions(member.second, QFileInfo(sPath).fileName() + ":" + member.first, &nMachine);

            if (nMachine != nExpectedMachine) {
                continue;  // another processor in the same archive
            }

            for (const OBJFUNCTION &function : listFunctions) {
                if (function.sName.contains(".cold")) {
                    continue;
                }

                qint32 nLength = qMin(_trimPadding(&disasm, function.baData), HelperLibSigs::N_MAX_SIZE);

                if (nLength < HelperLibSigs::N_MIN_SIZE) {
                    continue;
                }

                HelperLibSigs::SIGNATURE signature = {};
                signature.sName = function.sName;
                signature.baMask = function.baMask.left(nLength);
                signature.nFixed = signature.baMask.count('\x01');

                if (signature.nFixed < HelperLibSigs::N_MIN_FIXED) {
                    continue;
                }

                signature.baPattern = function.baData.left(nLength);

                for (qint32 i = 0; i < nLength; i++) {
                    if (!signature.baMask.at(i)) {
                        signature.baPattern[i] = 0;
                    }
                }

                for (const QPair<qint32, QString> &call : function.listCalls) {
                    if (call.first < nLength) {
                        signature.listCalls.append(call);
                    }
                }

                // exact duplicates go (the same code calling other functions is another signature)
                QByteArray baKey = signature.sName.toUtf8() + '\0' + signature.baPattern + '\0' + signature.baMask;

                for (const QPair<qint32, QString> &call : signature.listCalls) {
                    baKey += QByteArray::number(call.first) + call.second.toUtf8() + '\0';
                }

                if (setSeen.contains(baKey)) {
                    continue;
                }

                setSeen.insert(baKey);
                listSignatures.append(signature);
                listOrigins.append(function.sOrigin);
                mapOriginNames[function.sOrigin].insert(function.sName);
            }
        }
    }

    // names of one function (same object, section and offset) are aliases
    for (qint32 i = 0; i < listSignatures.count(); i++) {
        if (mapOriginNames.value(listOrigins.at(i)).count() > 1) {
            listSignatures[i].sAlias = QString::fromLatin1(QCryptographicHash::hash(listOrigins.at(i).toUtf8(), QCryptographicHash::Sha1).toHex().left(12));
        }
    }

    QString sName = toolsetName(toolset);
    QString sProcessor = toolsetProcessor(toolset);
    QString sFileName = QDir(HelperLibSigs::getSigsFolder()).filePath(sName + ".sxsig");
    QString sError;

    if (listSignatures.isEmpty() || !HelperLibSigs::saveSetFile(sFileName, sName, sProcessor, listSignatures, &sError)) {
        pListLog->append(sError.isEmpty() ? tr("No signatures made from %1").arg(QDir::toNativeSeparators(toolset.sFolder)) : sError);
        return false;
    }

    QStringList listLibraries;

    for (const QString &sPath : listPaths) {
        listLibraries.append(QFileInfo(sPath).fileName());
    }

    QVariantMap mapEntry;
    mapEntry.insert("description", tr("Microsoft Visual C++ %1 runtime (%2)%3").arg(toolset.sVersion, toolset.sArch, toolset.sSdk.isEmpty() ? QString() : tr(" and Universal CRT %1").arg(toolset.sSdk)));
    mapEntry.insert("platform", "windows");
    mapEntry.insert("processor", sProcessor);
    mapEntry.insert("signatures", listSignatures.count());
    mapEntry.insert("licence", "made on this machine from Microsoft's libraries; not redistributable");
    mapEntry.insert("local", true);
    mapEntry.insert("toolchain", "msvc");
    mapEntry.insert("libraries", listLibraries);
    HelperLibSigs::writeIndexEntry(HelperLibSigs::getSigsFolder(), sName, mapEntry);

    pListLog->append(tr("Visual C++ %1 (%2): %3 signatures from %4 libraries").arg(toolset.sVersion, toolset.sArch).arg(listSignatures.count()).arg(listPaths.count()));

    return true;
}
