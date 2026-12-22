// DiE Helper (fork addition): library-function signatures, ported from Sextant's signatures.py
// (https://github.com/EGKrb/sextant, Apache-2.0; changes: C++, DiE's parsers, function starts without a function
// analysis, no "similar code" or vtable checks).
#include "helperlibsigs.h"

#include <QDataStream>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QMutex>
#include <QMutexLocker>
#include <QProcess>
#include <QSet>
#include <QTemporaryFile>
#include <algorithm>

#include "helpermsvcsigs.h"
#include "xgzip.h"
#include "xpe.h"
#include "xxz.h"
#include "xzip.h"

static const qint32 N_KEY = 4;           // bytes in a row that index the signatures
static const qint32 N_ANCHOR_SPAN = 48;  // among the first bytes of a signature
static const qint32 N_PASSES = 4;        // matching passes (names found in one pass confirm calls in the next)
static const qint32 N_FIXED_SHORT = 24;  // a much shorter signature than the function, or a guessed start, needs this many fixed bytes
static const quint32 N_CACHE_MAGIC = 0x58534844;  // "DHSX"
static const qint32 N_CACHE_VERSION = 1;
static const char *const g_pszFormat = "sextant-signatures";
static const char *const g_pszPackRepository = "EGKrb/sextant";
static const char *const g_pszPackTagPrefix = "signatures-";

struct HelperLibSigs::INDEXED {
    SET set;
    QList<qint32> listAnchors;                 // signature offsets k that index something (sorted)
    QHash<quint64, QVector<qint32>> mapIndex;  // (k << 32) | first 4 fixed bytes at k -> signatures
    QVector<qint32> listRest;                  // signatures without 4 fixed bytes in a row early on
};

static quint32 _le32(const quint8 *p)
{
    return (quint32)p[0] | ((quint32)p[1] << 8) | ((quint32)p[2] << 16) | ((quint32)p[3] << 24);
}

// ---------------------------------------------------------------------------------------------------------------
// Files

QString HelperLibSigs::getSigsFolder()
{
    QString sBase = qEnvironmentVariable("LOCALAPPDATA");

    if (sBase.isEmpty()) {
        sBase = QDir::homePath();
    }

    return QDir(sBase).filePath("DiE-Helper/sigs");
}

QString HelperLibSigs::getPackFolder()
{
    return QDir(getSigsFolder()).filePath("pack");
}

static bool _unpackSingle(XArchive *pArchive, QByteArray *pbaData, XBinary::PDSTRUCT *pPdStruct)
{
    QMap<XArchive::UNPACK_PROP, QVariant> mapProperties;
    XArchive::UNPACK_STATE state = {};

    if (!pArchive->initUnpack(&state, mapProperties, pPdStruct)) {
        return false;
    }

    QTemporaryFile fileTemp;
    bool bResult = fileTemp.open() && pArchive->unpackCurrent(&state, &fileTemp, pPdStruct);
    pArchive->finishUnpack(&state, pPdStruct);

    if (bResult) {
        fileTemp.seek(0);
        *pbaData = fileTemp.readAll();
    }

    return bResult && !pbaData->isEmpty();
}

static bool _readSignatureFile(const QString &sFileName, QByteArray *pbaData, QString *psError, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        *psError = HelperLibSigs::tr("Cannot open %1").arg(sFileName);
        return false;
    }

    QByteArray baHead = file.peek(6);
    bool bResult = false;

    if (baHead.startsWith(QByteArray::fromHex("FD377A585A00"))) {
        XXZ xz(&file);
        bResult = _unpackSingle(&xz, pbaData, pPdStruct);
    } else if (baHead.startsWith(QByteArray::fromHex("1F8B"))) {
        XGzip gzip(&file);
        bResult = _unpackSingle(&gzip, pbaData, pPdStruct);
    } else {
        *pbaData = file.readAll();
        bResult = !pbaData->isEmpty();
    }

    if (!bResult) {
        *psError = HelperLibSigs::tr("Cannot decompress %1").arg(QFileInfo(sFileName).fileName());
    }

    return bResult;
}

static QString _cacheFileName(const QString &sFileName)
{
    QFileInfo fileInfo(sFileName);

    return QDir(fileInfo.absolutePath()).filePath(fileInfo.completeBaseName() + ".sxcache");
}

static bool _loadCache(const QString &sFileName, HelperLibSigs::SET *pSet)
{
    QFileInfo source(sFileName);
    QFile file(_cacheFileName(sFileName));

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    QDataStream stream(&file);
    stream.setVersion(QDataStream::Qt_6_0);

    quint32 nMagic = 0;
    qint32 nVersion = 0;
    qint64 nSourceSize = 0;
    qint64 nSourceTime = 0;
    QString sName;
    QString sProcessor;
    qint32 nCount = 0;
    stream >> nMagic >> nVersion >> nSourceSize >> nSourceTime >> sName >> sProcessor >> nCount;

    if ((nMagic != N_CACHE_MAGIC) || (nVersion != N_CACHE_VERSION) || (nSourceSize != source.size()) ||
        (nSourceTime != source.lastModified().toMSecsSinceEpoch()) || (nCount < 0) || (nCount > 10000000)) {
        return false;
    }

    pSet->sProcessor = sProcessor;
    pSet->listLibraries = QStringList(sName);
    pSet->listSignatures.reserve(nCount);

    for (qint32 i = 0; (i < nCount) && (stream.status() == QDataStream::Ok); i++) {
        HelperLibSigs::SIGNATURE signature = {};
        qint32 nCalls = 0;
        stream >> signature.sName >> signature.baPattern >> signature.baMask >> nCalls;

        for (qint32 j = 0; (j < nCalls) && (j < 100000); j++) {
            qint32 nOffset = 0;
            QString sCallee;
            stream >> nOffset >> sCallee;
            signature.listCalls.append(qMakePair(nOffset, sCallee));
        }

        stream >> signature.sAlias;
        signature.nFixed = signature.baMask.count('\x01');
        pSet->listSignatures.append(signature);
    }

    return (stream.status() == QDataStream::Ok) && (pSet->listSignatures.count() == nCount);
}

static void _saveCache(const QString &sFileName, const HelperLibSigs::SET &set)
{
    QFileInfo source(sFileName);
    QFile file(_cacheFileName(sFileName));

    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return;
    }

    QDataStream stream(&file);
    stream.setVersion(QDataStream::Qt_6_0);
    stream << N_CACHE_MAGIC << N_CACHE_VERSION << (qint64)source.size() << (qint64)source.lastModified().toMSecsSinceEpoch() << set.listLibraries.value(0)
           << set.sProcessor << (qint32)set.listSignatures.count();

    for (const HelperLibSigs::SIGNATURE &signature : set.listSignatures) {
        stream << signature.sName << signature.baPattern << signature.baMask << (qint32)signature.listCalls.count();

        for (const QPair<qint32, QString> &call : signature.listCalls) {
            stream << call.first << call.second;
        }

        stream << signature.sAlias;
    }
}

bool HelperLibSigs::loadSetFile(const QString &sFileName, SET *pSet, QString *psError, XBinary::PDSTRUCT *pPdStruct)
{
    *pSet = SET();

    if (_loadCache(sFileName, pSet)) {
        return true;
    }

    *pSet = SET();
    QByteArray baData;

    if (!_readSignatureFile(sFileName, &baData, psError, pPdStruct)) {
        return false;
    }

    QJsonParseError error = {};
    QJsonDocument document = QJsonDocument::fromJson(baData, &error);
    baData.clear();

    if (error.error != QJsonParseError::NoError) {
        *psError = tr("%1: %2").arg(QFileInfo(sFileName).fileName(), error.errorString());
        return false;
    }

    QJsonObject root = document.object();

    if (root.value("format").toString() != QString(g_pszFormat)) {
        *psError = tr("%1 is not a Sextant signature file").arg(QFileInfo(sFileName).fileName());
        return false;
    }

    if (root.value("version").toInt() > 1) {
        *psError = tr("%1 was made by a newer Sextant (format version %2)").arg(QFileInfo(sFileName).fileName()).arg(root.value("version").toInt());
        return false;
    }

    pSet->sProcessor = root.value("processor").toString();
    pSet->listLibraries = QStringList(root.value("name").toString());

    QJsonArray listSignatures = root.value("signatures").toArray();
    pSet->listSignatures.reserve(listSignatures.count());

    for (const QJsonValue &value : listSignatures) {
        QJsonObject object = value.toObject();
        QByteArray baText = object.value("bytes").toString().toLatin1();
        qint32 nSize = baText.size() / 2;

        SIGNATURE signature = {};
        signature.sName = object.value("name").toString();
        signature.sAlias = object.value("alias").toString();
        signature.baPattern.resize(nSize);
        signature.baMask.resize(nSize);

        for (qint32 i = 0; i < nSize; i++) {
            const char *p = baText.constData() + 2 * i;

            if ((p[0] == '.') && (p[1] == '.')) {
                signature.baPattern[i] = 0;
                signature.baMask[i] = 0;
            } else {
                signature.baPattern[i] = (char)QByteArray(p, 2).toUInt(nullptr, 16);
                signature.baMask[i] = 1;
                signature.nFixed++;
            }
        }

        for (const QJsonValue &call : object.value("calls").toArray()) {
            QJsonArray pair = call.toArray();
            signature.listCalls.append(qMakePair(pair.at(0).toInt(), pair.at(1).toString()));
        }

        if (!signature.sName.isEmpty() && (nSize > 0)) {
            pSet->listSignatures.append(signature);
        }

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            return false;
        }
    }

    _saveCache(sFileName, *pSet);  // the next load skips decompressing and parsing

    return true;
}

bool HelperLibSigs::saveSetFile(const QString &sFileName, const QString &sName, const QString &sProcessor, const QList<SIGNATURE> &listSignatures, QString *psError)
{
    // plain JSON, which Sextant reads too (its loader only decompresses when it sees xz / gzip magic)
    QJsonArray array;

    for (const SIGNATURE &signature : listSignatures) {
        QString sBytes;
        sBytes.reserve(signature.baPattern.size() * 2);

        for (qint32 i = 0; i < signature.baPattern.size(); i++) {
            sBytes += signature.baMask.at(i) ? QString("%1").arg((quint8)signature.baPattern.at(i), 2, 16, QChar('0')) : QString("..");
        }

        QJsonObject object;
        object.insert("name", signature.sName);
        object.insert("bytes", sBytes);

        if (!signature.listCalls.isEmpty()) {
            QJsonArray calls;

            for (const QPair<qint32, QString> &call : signature.listCalls) {
                calls.append(QJsonArray({call.first, call.second}));
            }

            object.insert("calls", calls);
        }

        if (!signature.sAlias.isEmpty()) {
            object.insert("alias", signature.sAlias);
        }

        array.append(object);
    }

    QJsonObject root;
    root.insert("format", QString(g_pszFormat));
    root.insert("version", 1);
    root.insert("name", sName);
    root.insert("processor", sProcessor);
    root.insert("signatures", array);

    QDir().mkpath(QFileInfo(sFileName).absolutePath());
    QFile file(sFileName);

    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || (file.write(QJsonDocument(root).toJson(QJsonDocument::Compact)) <= 0)) {
        *psError = tr("Cannot write %1").arg(sFileName);
        return false;
    }

    file.close();
    QFile::remove(_cacheFileName(sFileName));

    return true;
}

static QJsonObject _readIndex(const QString &sFolder)
{
    QFile file(QDir(sFolder).filePath("index.json"));

    if (!file.open(QIODevice::ReadOnly)) {
        return QJsonObject();
    }

    return QJsonDocument::fromJson(file.readAll()).object();
}

bool HelperLibSigs::writeIndexEntry(const QString &sFolder, const QString &sKey, const QVariantMap &mapEntry)
{
    QJsonObject index = _readIndex(sFolder);
    index.insert(sKey, QJsonObject::fromVariantMap(mapEntry));

    QDir().mkpath(sFolder);
    QFile file(QDir(sFolder).filePath("index.json"));

    return file.open(QIODevice::WriteOnly | QIODevice::Truncate) && (file.write(QJsonDocument(index).toJson(QJsonDocument::Indented)) > 0);
}

QString HelperLibSigs::getStatusText()
{
    QStringList listLines;

    QJsonObject pack = _readIndex(getPackFolder());

    if (pack.isEmpty()) {
        listLines.append(tr("Library signature pack: not downloaded."));
    } else {
        qint32 nSignatures = 0;

        for (const QJsonValue &value : pack) {
            nSignatures += value.toObject().value("signatures").toInt();
        }

        QFile fileTag(QDir(getPackFolder()).filePath("pack.txt"));
        QString sTag = fileTag.open(QIODevice::ReadOnly) ? QString::fromUtf8(fileTag.readAll()).trimmed() : QString();
        listLines.append(tr("Library signature pack %1: %2 files, %3 signatures (MinGW, Clang, GCC, glibc libraries).").arg(sTag).arg(pack.count()).arg(nSignatures));
    }

    QJsonObject local = _readIndex(getSigsFolder());
    QStringList listMsvc;

    for (QJsonObject::const_iterator iter = local.constBegin(); iter != local.constEnd(); ++iter) {
        listMsvc.append(QString("%1 (%2)").arg(iter.key()).arg(iter.value().toObject().value("signatures").toInt()));
    }

    listLines.append(listMsvc.isEmpty() ? tr("Visual C++ runtime signatures: not made yet (made from your Visual Studio on first need).")
                                        : tr("Visual C++ runtime signatures: %1.").arg(listMsvc.join(", ")));

    return listLines.join("\n");
}

// ---------------------------------------------------------------------------------------------------------------
// Pack download (asked for by the user in Options -> Helper)

// curl.exe ships with Windows 10 / 11 (System32); die.exe does not link Qt Network. A generic User-Agent, no
// personal data; the process is stopped when the user cancels.
static bool _curl(const QStringList &listArguments, QByteArray *pbaOutput, QString *psError, XBinary::PDSTRUCT *pPdStruct)
{
    QString sCurl = QDir(qEnvironmentVariable("SystemRoot", "C:/Windows")).filePath("System32/curl.exe");

    if (!QFileInfo::exists(sCurl)) {
        sCurl = "curl";
    }

    QProcess process;
    process.start(sCurl, QStringList({"-L", "-s", "-S", "-f", "-A", "DiE-Helper", "--retry", "2"}) + listArguments);

    if (!process.waitForStarted(10000)) {
        *psError = HelperLibSigs::tr("curl.exe could not be started: %1").arg(process.errorString());
        return false;
    }

    while (!process.waitForFinished(200)) {
        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            process.kill();
            process.waitForFinished(2000);
            *psError = HelperLibSigs::tr("Cancelled");
            return false;
        }
    }

    if (pbaOutput) {
        *pbaOutput = process.readAllStandardOutput();
    }

    if ((process.exitStatus() != QProcess::NormalExit) || (process.exitCode() != 0)) {
        *psError = HelperLibSigs::tr("Download failed (curl exit code %1): %2").arg(process.exitCode()).arg(QString::fromLocal8Bit(process.readAllStandardError()).trimmed());
        return false;
    }

    return true;
}

bool HelperLibSigs::downloadPack(QStringList *pListLog, QString *psError, XBinary::PDSTRUCT *pPdStruct)
{
    QByteArray baReleases;

    if (!_curl({QString("https://api.github.com/repos/%1/releases?per_page=50").arg(g_pszPackRepository)}, &baReleases, psError, pPdStruct)) {
        return false;
    }

    QJsonArray releases = QJsonDocument::fromJson(baReleases).array();
    QString sTag;
    QString sUrl;
    qint64 nSize = 0;

    for (const QJsonValue &value : releases) {
        QJsonObject release = value.toObject();
        QString sReleaseTag = release.value("tag_name").toString();

        if (!sReleaseTag.startsWith(g_pszPackTagPrefix) || (sReleaseTag <= sTag)) {
            continue;
        }

        for (const QJsonValue &asset : release.value("assets").toArray()) {
            if (asset.toObject().value("name").toString().endsWith(".zip")) {
                sTag = sReleaseTag;
                sUrl = asset.toObject().value("browser_download_url").toString();
                nSize = asset.toObject().value("size").toVariant().toLongLong();
                break;
            }
        }
    }

    if (sUrl.isEmpty()) {
        *psError = tr("No signature pack is published");
        return false;
    }

    pListLog->append(tr("Downloading %1 (%2 MB) from %3").arg(sTag).arg(nSize / (1024 * 1024)).arg(sUrl));

    QDir().mkpath(getSigsFolder());
    QString sZip = QDir(getSigsFolder()).filePath("pack.zip.part");
    QFile::remove(sZip);

    if (!_curl({"-o", sZip, sUrl}, nullptr, psError, pPdStruct)) {
        QFile::remove(sZip);
        return false;
    }

    // extract the signature files into a fresh folder, then swap it in
    QString sNew = getPackFolder() + ".new";
    QDir(sNew).removeRecursively();
    QDir().mkpath(sNew);
    qint32 nFiles = 0;

    {
        QFile fileZip(sZip);

        if (fileZip.open(QIODevice::ReadOnly)) {
            XZip zip(&fileZip);
            QMap<XArchive::UNPACK_PROP, QVariant> mapProperties;
            XArchive::UNPACK_STATE state = {};

            if (zip.isValid(pPdStruct) && zip.initUnpack(&state, mapProperties, pPdStruct)) {
                while ((state.nCurrentIndex < state.nNumberOfRecords) && XBinary::isPdStructNotCanceled(pPdStruct)) {
                    XBinary::ARCHIVERECORD record = zip.infoCurrent(&state, pPdStruct);
                    QString sName = QFileInfo(record.mapProperties.value(XBinary::FPART_PROP_ORIGINALNAME).toString()).fileName();
                    bool bFolder = record.mapProperties.value(XBinary::FPART_PROP_ISFOLDER).toBool();

                    if (!bFolder && (sName.endsWith(".sxsig") || (sName == "index.json") || (sName == "SOURCES.md"))) {
                        QFile fileOut(QDir(sNew).filePath(sName));

                        if (fileOut.open(QIODevice::ReadWrite | QIODevice::Truncate)) {
                            if (zip.unpackCurrent(&state, &fileOut, pPdStruct)) {
                                nFiles++;
                            }

                            fileOut.close();
                        }
                    }

                    if (!zip.moveToNext(&state, pPdStruct)) {
                        break;
                    }
                }

                zip.finishUnpack(&state, pPdStruct);
            }

            fileZip.close();
        }
    }

    QFile::remove(sZip);

    if ((nFiles == 0) || !QFileInfo::exists(QDir(sNew).filePath("index.json")) || !XBinary::isPdStructNotCanceled(pPdStruct)) {
        QDir(sNew).removeRecursively();
        *psError = tr("The pack could not be extracted");
        return false;
    }

    QFile fileTag(QDir(sNew).filePath("pack.txt"));

    if (fileTag.open(QIODevice::WriteOnly)) {
        fileTag.write(sTag.toUtf8());
        fileTag.close();
    }

    QDir(getPackFolder()).removeRecursively();

    if (!QDir().rename(sNew, getPackFolder())) {
        *psError = tr("Cannot move the pack into %1").arg(getPackFolder());
        return false;
    }

    pListLog->append(tr("%1 file(s) extracted into %2").arg(nFiles).arg(QDir::toNativeSeparators(getPackFolder())));

    return true;
}

// ---------------------------------------------------------------------------------------------------------------
// Toolchain (port of Sextant's toolchains())

QStringList HelperLibSigs::detectToolchains(XPE *pPE, XBinary::_MEMORY_MAP *pMemoryMap, bool *pbCertain)
{
    if (pbCertain) {
        *pbCertain = false;
    }

    // Microsoft's linker leaves its "Rich" header between the DOS stub and the PE header
    quint32 nLfanew = pPE->read_uint32(0x3C);

    if ((nLfanew > 0x80) && (nLfanew < 0x1000) && pPE->read_array(0x80, nLfanew - 0x80).contains("Rich")) {
        if (pbCertain) {
            *pbCertain = true;
        }

        return QStringList("msvc");
    }

    QSet<QString> setLibraries;

    for (const XPE::IMPORT_HEADER &header : pPE->getImports(pMemoryMap, nullptr)) {
        setLibraries.insert(header.sName.toLower());
    }

    bool bUcrt = false;
    bool bMsvcrt = setLibraries.contains("msvcrt.dll");
    bool bGcc = false;
    bool bClang = false;

    for (const QString &sLibrary : setLibraries) {
        bUcrt |= sLibrary.startsWith("api-ms-win-crt-") || (sLibrary == "ucrtbase.dll");
        bGcc |= sLibrary.startsWith("libgcc_s") || sLibrary.startsWith("libstdc++");
        bClang |= sLibrary.startsWith("libc++") || sLibrary.startsWith("libunwind");
    }

    for (const XPE_DEF::IMAGE_SECTION_HEADER &header : pPE->getSectionHeaders()) {
        bGcc |= (QString::fromLatin1((const char *)header.Name, (int)strnlen((const char *)header.Name, 8)) == QString(".eh_frame"));
    }

    if (pbCertain) {
        *pbCertain = bGcc || bClang;  // otherwise the MinGW flavours below are only the likely candidates
    }

    if (!pPE->is64()) {
        return QStringList("mingw32");
    }

    QStringList listResult;

    if (bGcc || !bClang) {
        if (bUcrt && !bMsvcrt) {
            listResult << "ucrt64";
        } else if (bMsvcrt && !bUcrt) {
            listResult << "mingw64";
        } else {
            listResult << "ucrt64" << "mingw64";
        }
    }

    if ((bClang || !bGcc) && (!bMsvcrt || bUcrt)) {
        listResult << "clang64";
    }

    return listResult;
}

QString HelperLibSigs::toolchainsToString(const QStringList &listToolchains)
{
    QStringList listNames;

    for (const QString &sToolchain : listToolchains) {
        QString sName;

        if (sToolchain == "msvc") {
            sName = tr("Visual C++");
        } else if (sToolchain == "clang64") {
            sName = tr("Clang (MinGW-w64)");
        } else if (sToolchain == "mingw32") {
            sName = tr("GCC (MinGW-w64, 32-bit)");
        } else {
            sName = tr("GCC (MinGW-w64)");
        }

        if (!listNames.contains(sName)) {
            listNames.append(sName);
        }
    }

    return listNames.join(tr(" or "));
}

// ---------------------------------------------------------------------------------------------------------------
// Loading and indexing the signatures that fit a file

QSharedPointer<HelperLibSigs::INDEXED> HelperLibSigs::_getIndexed(const QString &sProcessor, const QStringList &listToolchains, QStringList *pListSets,
                                                                  QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct)
{
    struct ENTRY {
        QString sKey;
        QString sPath;
        QString sDescription;
    };

    QList<ENTRY> listEntries;

    for (const QString &sFolder : {getPackFolder(), getSigsFolder()}) {
        QJsonObject index = _readIndex(sFolder);

        for (QJsonObject::const_iterator iter = index.constBegin(); iter != index.constEnd(); ++iter) {
            QJsonObject info = iter.value().toObject();
            QString sPath = QDir(sFolder).filePath(iter.key() + ".sxsig");

            if (!QFileInfo::exists(sPath) || (info.value("processor").toString() != sProcessor)) {
                continue;
            }

            QString sPlatform = info.value("platform").toString();

            if (!sPlatform.isEmpty() && (sPlatform != "windows")) {
                continue;
            }

            QStringList listMadeBy;

            if (info.value("toolchain").isArray()) {
                for (const QJsonValue &value : info.value("toolchain").toArray()) {
                    listMadeBy.append(value.toString());
                }
            } else if (!info.value("toolchain").toString().isEmpty()) {
                listMadeBy.append(info.value("toolchain").toString());
            }

            bool bFits = listToolchains.isEmpty() || listMadeBy.isEmpty();

            for (const QString &sToolchain : listMadeBy) {
                bFits |= listToolchains.contains(sToolchain);
            }

            if (bFits) {
                listEntries.append({iter.key(), sPath, info.value("description").toString()});
            }
        }
    }

    std::sort(listEntries.begin(), listEntries.end(), [](const ENTRY &a, const ENTRY &b) { return a.sKey < b.sKey; });

    QStringList listPaths;

    for (const ENTRY &entry : listEntries) {
        listPaths.append(entry.sPath);
        pListSets->append(entry.sKey);
    }

    if (listPaths.isEmpty()) {
        return QSharedPointer<INDEXED>();
    }

    // loaded once per process for a given choice of files
    static QMutex g_mutex;
    static QHash<QString, QSharedPointer<INDEXED>> g_mapCache;
    QString sCacheKey = sProcessor;

    for (const QString &sPath : listPaths) {
        // a downloaded or remade file has a new time: it is loaded again
        sCacheKey += "|" + sPath + "@" + QString::number(QFileInfo(sPath).lastModified().toMSecsSinceEpoch());
    }

    QMutexLocker locker(&g_mutex);

    if (g_mapCache.contains(sCacheKey)) {
        return g_mapCache.value(sCacheKey);
    }

    QSharedPointer<INDEXED> pIndexed(new INDEXED);
    pIndexed->set.sProcessor = sProcessor;

    for (const ENTRY &entry : listEntries) {
        SET set;
        QString sError;

        if (!loadSetFile(entry.sPath, &set, &sError, pPdStruct)) {
            pListLog->append(sError);
            continue;
        }

        qint32 nLibrary = pIndexed->set.listLibraries.count();
        pIndexed->set.listLibraries.append(entry.sKey);
        pIndexed->set.listDescriptions.append(entry.sDescription);

        for (SIGNATURE &signature : set.listSignatures) {
            signature.nLibrary = nLibrary;
            pIndexed->set.listSignatures.append(signature);
        }
    }

    // each signature under its rarest run of four fixed bytes among its first ones (functions often start alike)
    const QList<SIGNATURE> &listSignatures = pIndexed->set.listSignatures;
    QVector<QVector<quint64>> listPlaces(listSignatures.count());
    QHash<quint64, qint32> mapFrequency;

    for (qint32 i = 0; i < listSignatures.count(); i++) {
        const QByteArray &baMask = listSignatures.at(i).baMask;
        const quint8 *pPattern = (const quint8 *)listSignatures.at(i).baPattern.constData();
        qint32 nLimit = qMin(baMask.size(), N_ANCHOR_SPAN) - N_KEY + 1;

        for (qint32 k = 0; k < nLimit; k++) {
            if (baMask.at(k) && baMask.at(k + 1) && baMask.at(k + 2) && baMask.at(k + 3)) {
                quint64 nKey = ((quint64)k << 32) | _le32(pPattern + k);
                listPlaces[i].append(nKey);
                mapFrequency[nKey]++;
            }
        }
    }

    QSet<qint32> setAnchors;

    for (qint32 i = 0; i < listSignatures.count(); i++) {
        if (listPlaces.at(i).isEmpty()) {
            pIndexed->listRest.append(i);
            continue;
        }

        quint64 nBest = listPlaces.at(i).first();

        for (quint64 nKey : listPlaces.at(i)) {
            qint32 nFrequency = mapFrequency.value(nKey);
            qint32 nBestFrequency = mapFrequency.value(nBest);

            if ((nFrequency < nBestFrequency) || ((nFrequency == nBestFrequency) && ((nKey >> 32) < (nBest >> 32)))) {
                nBest = nKey;
            }
        }

        pIndexed->mapIndex[nBest].append(i);
        setAnchors.insert((qint32)(nBest >> 32));
    }

    pIndexed->listAnchors = setAnchors.values();
    std::sort(pIndexed->listAnchors.begin(), pIndexed->listAnchors.end());

    pListLog->append(tr("%1 signature(s) loaded from %2 file(s)").arg(listSignatures.count()).arg(pIndexed->set.listLibraries.count()));
    g_mapCache.insert(sCacheKey, pIndexed);

    return pIndexed;
}

// ---------------------------------------------------------------------------------------------------------------
// Matching (port of Sextant's find / _match_at / _check_calls)

static QString _preferredName(const QSet<QString> &setNames)
{
    // among aliases of one function, the name a reader expects: no leading underscores, then the shortest
    QString sResult;
    qint32 nBestUnderscores = 0;

    for (const QString &sName : setNames) {
        qint32 nUnderscores = 0;

        while ((nUnderscores < sName.length()) && (sName.at(nUnderscores) == QChar('_'))) {
            nUnderscores++;
        }

        if (sResult.isEmpty() || (nUnderscores < nBestUnderscores) || ((nUnderscores == nBestUnderscores) && (sName.length() < sResult.length())) ||
            ((nUnderscores == nBestUnderscores) && (sName.length() == sResult.length()) && (sName < sResult))) {
            sResult = sName;
            nBestUnderscores = nUnderscores;
        }
    }

    return sResult;
}

static QString _baseName(const QString &sName)
{
    QString sResult = sName;

    if (sResult.startsWith("__imp_")) {
        sResult = sResult.mid(6);
    }

    return sResult.section('@', 0, 0);
}

HelperLibSigs::RESULT HelperLibSigs::identify(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};

    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        result.sError = tr("Cannot open %1").arg(sFileName);
        return result;
    }

    XPE pe(&file);

    if (!pe.isValid()) {
        result.sError = tr("Library signatures work on PE files (EXE/DLL) only");
        return result;
    }

    quint16 nMachine = pe.getFileHeader_Machine();

    if ((nMachine != 0x14C) && (nMachine != 0x8664)) {
        result.sError = tr("Library signatures cover x86 and x64 code only");
        return result;
    }

    const bool bIs64 = pe.is64();
    const QString sProcessor = bIs64 ? QString("x86:LE:64") : QString("x86:LE:32");
    XBinary::_MEMORY_MAP memoryMap = pe.getMemoryMap();
    result.listToolchains = detectToolchains(&pe, &memoryMap);
    result.bIsValid = true;

    // Visual C++: the runtime's signatures are made here from the local Visual Studio, the first time they are needed
    if (result.listToolchains.contains("msvc") && !HelperMsvcSigs::hasSignatures(sProcessor)) {
        if (HelperMsvcSigs::isVisualStudioPresent()) {
            result.listLog.append(tr("Making the Visual C++ runtime signatures from the local Visual Studio (once)..."));
            HelperMsvcSigs::makeAll(sProcessor, &result.listLog, pPdStruct);
        } else {
            result.sAdvice = tr("The file was built with Visual C++, whose runtime signatures are made from a local Visual Studio (or Build Tools); none is "
                                "installed here.");
        }
    }

    QSharedPointer<INDEXED> pIndexed = _getIndexed(sProcessor, result.listToolchains, &result.listSets, &result.listLog, pPdStruct);

    if (pIndexed.isNull() || pIndexed->set.listSignatures.isEmpty()) {
        if (result.sAdvice.isEmpty()) {
            result.sAdvice = result.listToolchains.contains("msvc")
                                 ? tr("No Visual C++ runtime signatures for this processor yet (Options -> Helper -> Make Visual C++ signatures).")
                                 : tr("No library signatures for this kind of file yet: download the signature pack (Options -> Helper).");
        }

        return result;
    }

    if (!result.listToolchains.contains("msvc") && !QFileInfo::exists(QDir(getPackFolder()).filePath("index.json"))) {
        result.sAdvice = tr("Only local signatures are available: the signature pack (MinGW / Clang / GCC libraries) is not downloaded (Options -> Helper).");
    }

    const SET &set = pIndexed->set;
    result.nSignatures = set.listSignatures.count();

    // ---- the file and its executable sections
    file.seek(0);
    QByteArray baFile = file.read(qMin<qint64>(file.size(), 512LL * 1024 * 1024));
    const quint8 *pFile = (const quint8 *)baFile.constData();
    const qint64 nFileSize = baFile.size();
    const XADDR nImageBase = pe.getOptionalHeader_ImageBase();

    struct SECTION {
        quint32 nRVA;
        qint64 nRaw;
        qint64 nRawSize;
        bool bExecutable;
    };

    QList<SECTION> listSections;
    qint64 nSectionsSize = 0;

    for (const XPE_DEF::IMAGE_SECTION_HEADER &header : pe.getSectionHeaders()) {
        SECTION section = {};
        section.nRVA = header.VirtualAddress;
        section.nRaw = header.PointerToRawData;
        section.nRawSize = qMin<qint64>(qMin<qint64>(header.SizeOfRawData, header.Misc.VirtualSize ? header.Misc.VirtualSize : header.SizeOfRawData),
                                        qMax<qint64>(0, nFileSize - header.PointerToRawData));
        section.bExecutable = (header.Characteristics & 0x20000000) || (header.Characteristics & 0x20);

        // in a crafted file every section can cover the whole file: twice its size is enough
        if ((section.nRaw > 0) && (section.nRawSize > 0) && (nSectionsSize + section.nRawSize <= 2 * nFileSize)) {
            nSectionsSize += section.nRawSize;
            listSections.append(section);
        }
    }

    // RVA -> file offset and the number of file bytes available from there inside the same section
    auto locate = [&](quint32 nRVA, qint64 *pnAvailable, bool bExecutableOnly) -> qint64 {
        for (const SECTION &section : listSections) {
            if ((nRVA >= section.nRVA) && ((qint64)nRVA < (qint64)section.nRVA + section.nRawSize) && (section.bExecutable || !bExecutableOnly)) {
                qint64 nDelta = nRVA - section.nRVA;

                if (pnAvailable) {
                    *pnAvailable = section.nRawSize - nDelta;
                }

                return section.nRaw + nDelta;
            }
        }

        return -1;
    };

    // ---- import slots and thunks -> names
    QHash<quint32, QString> mapImports;  // IAT slot RVA -> function

    for (const XPE::IMPORT_HEADER &header : pe.getImports(&memoryMap, nullptr)) {
        for (const XPE::IMPORT_POSITION &position : header.listPositions) {
            QString sFunction = position.sFunction.isEmpty() ? position.sName : position.sFunction;

            if (!sFunction.isEmpty()) {
                mapImports.insert((quint32)position.nThunkRVA, sFunction);
            }
        }
    }

    auto slotOf = [&](quint32 nRVA, qint64 nOffset) -> qint64 {
        // FF 15 / FF 25 (optionally REX 48): the IAT slot the instruction reads, as an RVA; -1 if it is not one
        qint64 nPos = nOffset;
        quint32 nInsnRVA = nRVA;

        if ((nPos + 1 < nFileSize) && (pFile[nPos] == 0x48) && (pFile[nPos + 1] == 0xFF)) {
            nPos++;
            nInsnRVA++;
        }

        if ((nPos + 6 > nFileSize) || (pFile[nPos] != 0xFF) || ((pFile[nPos + 1] != 0x15) && (pFile[nPos + 1] != 0x25))) {
            return -1;
        }

        qint32 nDisp = (qint32)_le32(pFile + nPos + 2);

        if (bIs64) {
            return (qint64)nInsnRVA + 6 + nDisp;
        }

        qint64 nSlot = (qint64)(quint32)nDisp - (qint64)nImageBase;

        return ((nSlot >= 0) && (nSlot <= 0xFFFFFFFFLL)) ? nSlot : -1;
    };

    QHash<quint32, QString> mapNames;  // RVA -> name found so far

    auto calleeName = [&](quint32 nTarget) -> QString {
        if (mapNames.contains(nTarget)) {
            return mapNames.value(nTarget);
        }

        qint64 nOffset = locate(nTarget, nullptr, true);

        if (nOffset >= 0) {
            qint64 nSlot = slotOf(nTarget, nOffset);  // an import thunk: jmp [IAT]

            if ((nSlot >= 0) && mapImports.contains((quint32)nSlot)) {
                return mapImports.value((quint32)nSlot);
            }
        }

        return QString();
    };

    // whether the calls of the code agree with the signature's: (no contradiction, calls confirmed)
    auto checkCalls = [&](quint32 nStart, const SIGNATURE &signature, qint32 *pnConfirmed) -> bool {
        *pnConfirmed = 0;

        for (const QPair<qint32, QString> &call : signature.listCalls) {
            quint32 nRVA = nStart + call.first;
            qint64 nOffset = locate(nRVA, nullptr, false);

            if (nOffset < 0) {
                return false;
            }

            QString sKnown;

            if ((nOffset + 5 <= nFileSize) && ((pFile[nOffset] == 0xE8) || (pFile[nOffset] == 0xE9))) {
                sKnown = calleeName((quint32)((qint64)nRVA + 5 + (qint32)_le32(pFile + nOffset + 1)));
            } else {
                qint64 nSlot = slotOf(nRVA, nOffset);

                if (nSlot >= 0) {
                    sKnown = mapImports.value((quint32)nSlot);
                }
            }

            if (sKnown.isEmpty()) {
                continue;  // nothing known about the callee: neither confirms nor contradicts
            }

            if ((sKnown != call.second) && (_baseName(sKnown) != _baseName(call.second))) {
                return false;
            }

            (*pnConfirmed)++;
        }

        return true;
    };

    // the signature that fits the code at nStart, if exactly one function fits
    auto matchAt = [&](quint32 nStart, qint32 nKnownSize, bool bGuessedStart, MATCH *pMatch) -> bool {
        qint64 nAvailable = 0;
        qint64 nOffset = locate(nStart, &nAvailable, true);

        if ((nOffset < 0) || (nAvailable < N_MIN_SIZE)) {
            return false;
        }

        nAvailable = qMin<qint64>(nAvailable, N_MAX_SIZE);
        const quint8 *pData = pFile + nOffset;
        qint32 nFunctionSize = (nKnownSize > 0) ? qMin(qMax(nKnownSize, N_MIN_SIZE), N_MAX_SIZE) : 0;

        QList<qint32> listBest;
        qint32 nBestConfirmed = -1;
        qint32 nBestSize = -1;

        auto consider = [&](qint32 nIndex) {
            const SIGNATURE &signature = set.listSignatures.at(nIndex);
            qint32 nSize = signature.baPattern.size();

            if (nSize > nAvailable) {
                return;
            }

            // much shorter than a known function: must be distinctive (the start may also be a guess)
            if ((nFunctionSize > 0) && (nSize < nFunctionSize / 2) && (nSize < N_MAX_SIZE) && (signature.nFixed < N_FIXED_SHORT)) {
                return;
            }

            const quint8 *pPattern = (const quint8 *)signature.baPattern.constData();
            const char *pMask = signature.baMask.constData();

            for (qint32 i = 0; i < nSize; i++) {
                if (pMask[i] && (pData[i] != pPattern[i])) {
                    return;
                }
            }

            qint32 nConfirmed = 0;

            if (!checkCalls(nStart, signature, &nConfirmed)) {
                return;
            }

            // a guessed start (a gap, an alignment boundary) needs a distinctive signature or a confirmed call
            if (bGuessedStart && (signature.nFixed < N_FIXED_SHORT) && (nConfirmed == 0)) {
                return;
            }

            if ((nConfirmed > nBestConfirmed) || ((nConfirmed == nBestConfirmed) && (nSize > nBestSize))) {
                listBest = QList<qint32>({nIndex});
                nBestConfirmed = nConfirmed;
                nBestSize = nSize;
            } else if ((nConfirmed == nBestConfirmed) && (nSize == nBestSize)) {
                listBest.append(nIndex);
            }
        };

        for (qint32 k : pIndexed->listAnchors) {
            if (k + N_KEY > nAvailable) {
                break;
            }

            QHash<quint64, QVector<qint32>>::const_iterator iter = pIndexed->mapIndex.constFind(((quint64)k << 32) | _le32(pData + k));

            if (iter != pIndexed->mapIndex.constEnd()) {
                for (qint32 nIndex : iter.value()) {
                    consider(nIndex);
                }
            }
        }

        for (qint32 nIndex : pIndexed->listRest) {
            consider(nIndex);
        }

        if (listBest.isEmpty()) {
            return false;
        }

        // one function, or one function under several names (aliases)
        QSet<QString> setNames;
        QSet<QString> setAliases;

        for (qint32 nIndex : listBest) {
            setNames.insert(set.listSignatures.at(nIndex).sName);
            setAliases.insert(set.listSignatures.at(nIndex).sAlias);
        }

        bool bSameCode = (setAliases.count() == 1) && !setAliases.values().first().isEmpty();

        if ((setNames.count() != 1) && !bSameCode) {
            return false;
        }

        QString sChosen = _preferredName(setNames);

        for (qint32 nIndex : listBest) {
            const SIGNATURE &signature = set.listSignatures.at(nIndex);

            if (signature.sName == sChosen) {
                pMatch->nRVA = nStart;
                pMatch->nOffset = nOffset;
                pMatch->nAddress = nImageBase + nStart;
                pMatch->sName = sChosen;
                pMatch->sLibrary = set.listLibraries.value(signature.nLibrary);
                pMatch->nSize = signature.baPattern.size();
                pMatch->nConfirmed = nBestConfirmed;
                return true;
            }
        }

        return false;
    };

    // ---- function starts: .pdata (x64), entry point, exports, call targets
    QMap<quint32, qint32> mapStarts;  // RVA -> known size (0: unknown)

    if (bIs64) {
        for (const XPE_DEF::S_IMAGE_RUNTIME_FUNCTION_ENTRY &entry : pe.getExceptionsList(&memoryMap)) {
            if (entry.EndAddress > entry.BeginAddress) {
                mapStarts.insert(entry.BeginAddress, (qint32)qMin<quint32>(entry.EndAddress - entry.BeginAddress, 0x7FFFFFFF));
            }
        }
    }

    mapStarts.insert(pe.getOptionalHeader_AddressOfEntryPoint(), mapStarts.value(pe.getOptionalHeader_AddressOfEntryPoint(), 0));

    for (const XPE::EXPORT_POSITION &position : pe.getExport(&memoryMap, false, nullptr).listPositions) {
        if (!mapStarts.contains(position.nRVA)) {
            mapStarts.insert(position.nRVA, 0);
        }
    }

    for (const SECTION &section : listSections) {
        if (!section.bExecutable) {
            continue;
        }

        const quint8 *pData = pFile + section.nRaw;

        for (qint64 j = 0; j + 5 <= section.nRawSize; j++) {
            if (pData[j] == 0xE8) {
                quint32 nTarget = (quint32)((qint64)section.nRVA + j + 5 + (qint32)_le32(pData + j + 1));

                if (!mapStarts.contains(nTarget) && (locate(nTarget, nullptr, true) >= 0)) {
                    mapStarts.insert(nTarget, 0);
                }
            }
        }
    }

    QMap<quint32, MATCH> mapFound;

    for (qint32 nPass = 0; (nPass < N_PASSES) && XBinary::isPdStructNotCanceled(pPdStruct); nPass++) {
        bool bNew = false;

        for (QMap<quint32, qint32>::const_iterator iter = mapStarts.constBegin(); iter != mapStarts.constEnd(); ++iter) {
            if (mapFound.contains(iter.key())) {
                continue;
            }

            MATCH match = {};

            if (matchAt(iter.key(), iter.value(), false, &match)) {
                mapFound.insert(iter.key(), match);
                mapNames.insert(iter.key(), match.sName);
                bNew = true;
            }
        }

        result.nCandidates = mapStarts.count();

        if (!bNew) {
            break;
        }
    }

    // ---- code no known start covers: after padding or a return, and at 16-byte boundaries (Sextant's gap scan)
    for (const SECTION &section : listSections) {
        if (!section.bExecutable || !XBinary::isPdStructNotCanceled(pPdStruct)) {
            continue;
        }

        const quint8 *pData = pFile + section.nRaw;
        qint64 nPos = 0;

        while (nPos < section.nRawSize) {
            quint32 nRVA = section.nRVA + (quint32)nPos;

            // inside a function already named: skip it
            QMap<quint32, MATCH>::const_iterator iterBefore = mapFound.upperBound(nRVA);

            if (iterBefore != mapFound.constBegin()) {
                --iterBefore;

                if (nRVA < iterBefore.key() + (quint32)iterBefore.value().nSize) {
                    nPos = (qint64)iterBefore.key() + iterBefore.value().nSize - section.nRVA;
                    continue;
                }
            }

            quint8 nByte = pData[nPos];
            bool bPadding = (nByte == 0xCC) || (nByte == 0x90) || (nByte == 0x00);
            bool bAfterBreak = (nPos > 0) && ((pData[nPos - 1] == 0xCC) || (pData[nPos - 1] == 0x90) || (pData[nPos - 1] == 0x00) || (pData[nPos - 1] == 0xC3));
            bool bAligned = ((nRVA & 0xF) == 0);

            if (!bPadding && (bAfterBreak || bAligned) && !mapStarts.contains(nRVA)) {
                result.nCandidates++;
                MATCH match = {};

                if (matchAt(nRVA, 0, true, &match)) {
                    mapFound.insert(nRVA, match);
                    mapNames.insert(nRVA, match.sName);
                    nPos += match.nSize;
                    continue;
                }
            }

            nPos++;
        }
    }

    // ---- result
    QMap<QString, qint32> mapPerLibrary;

    for (const MATCH &match : mapFound) {
        result.listMatches.append(match);
        mapPerLibrary[match.sLibrary]++;
    }

    for (QMap<QString, qint32>::const_iterator iter = mapPerLibrary.constBegin(); iter != mapPerLibrary.constEnd(); ++iter) {
        LIBRARY library = {};
        library.sKey = iter.key();
        library.sDescription = set.listDescriptions.value(set.listLibraries.indexOf(iter.key()));
        library.nFunctions = iter.value();
        result.listLibraries.append(library);
    }

    std::sort(result.listLibraries.begin(), result.listLibraries.end(), [](const LIBRARY &a, const LIBRARY &b) { return a.nFunctions > b.nFunctions; });

    result.listLog.append(tr("%1 function(s) recognised among %2 place(s) tried, with %3 signature(s)").arg(result.listMatches.count()).arg(result.nCandidates).arg(result.nSignatures));

    return result;
}
