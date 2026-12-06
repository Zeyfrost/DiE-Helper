// DiE Helper (fork addition): static .NET cleaning (probe, unwrap, rename, decompile). Unwrap and rename are adapted
// from vmpeel's layers/dotnet.py (MIT by permission of its author).
#include "helpernetclean.h"

#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QProcess>
#include <QRegularExpression>
#include <QSet>
#include <QStandardPaths>
#include <QtEndian>

#include <algorithm>

#include "helperdecompressor.h"
#include "helpernetinfo.h"
#include "helpernetmeta.h"
#include "helpersettings.h"

static const qint64 N_MAX_BUNDLE_SCAN = 256 * 1024 * 1024;  // the marker is in the host, before the appended files
static const qint64 N_MAX_MANIFEST = 8 * 1024 * 1024;
static const qint64 N_MAX_ENTRY = 512 * 1024 * 1024;
static const qint64 N_MAX_TOTAL = 2048LL * 1024 * 1024;
static const qint32 N_MAX_RENAMED_ROWS = 5000;
static const qint32 N_MAX_LISTED_FILES = 300;
static const qint64 N_DECOMPILE_TIMEOUT_MS = 30 * 60 * 1000;

// .NET single-file bundle marker (SHA-256 of ".net core bundle"), placed in the host after the manifest offset
static const char g_bundleSignature[] = "\x8b\x12\x02\xb9\x6a\x61\x20\x38\x72\x7b\x93\x02\x14\xd7\xa0\x32\x13\xf5\xb9\xe6\xef\xae\x33\x18\xee\x3b\x2d\xce\x24\xb3\x6a\xae";

namespace {

struct BUNDLE_ENTRY {
    qint64 nOffset;
    qint64 nSize;
    qint64 nCompressed;
    quint8 nType;  // 0 unknown, 1 assembly, 2 native binary, 3 deps.json, 4 runtimeconfig.json, 5 symbols
    QString sPath;
};

struct BUNDLE {
    bool bValid;
    QString sVersion;
    QList<BUNDLE_ENTRY> listEntries;
    QString sMain;  // path of the application's own assembly
};

// bounded little-endian reader
struct READER {
    const QByteArray &baData;
    qint64 nPos;
    bool bOk;

    explicit READER(const QByteArray &baInput) : baData(baInput), nPos(0), bOk(true) {}

    bool has(qint64 nSize)
    {
        bOk = bOk && (nPos >= 0) && (nPos + nSize <= baData.size());
        return bOk;
    }

    quint64 u(qint32 nSize)
    {
        if (!has(nSize)) {
            return 0;
        }

        quint64 nResult = 0;

        for (qint32 i = 0; i < nSize; i++) {
            nResult |= (quint64)(quint8)baData.at((qint32)nPos + i) << (8 * i);
        }

        nPos += nSize;
        return nResult;
    }

    QString string7()
    {
        // a string with a 7-bit encoded length (BinaryWriter)
        quint32 nLength = 0;

        for (qint32 nShift = 0; nShift < 35; nShift += 7) {
            quint8 nByte = (quint8)u(1);
            nLength |= (quint32)(nByte & 0x7F) << nShift;

            if (!(nByte & 0x80)) {
                break;
            }
        }

        if ((nLength > 4096) || !has(nLength)) {
            bOk = false;
            return QString();
        }

        QString sResult = QString::fromUtf8(baData.constData() + nPos, (qint32)nLength);
        nPos += nLength;
        return sResult;
    }
};

}  // namespace

static qint64 _findBundleMarker(QFile *pFile)
{
    const QByteArray baSignature(g_bundleSignature, 32);
    qint64 nSize = qMin(pFile->size(), N_MAX_BUNDLE_SCAN);
    const qint64 nChunk = 16 * 1024 * 1024;

    for (qint64 nPos = 0; nPos < nSize; nPos += nChunk - 64) {
        if (!pFile->seek(nPos)) {
            break;
        }

        QByteArray baChunk = pFile->read(qMin(nChunk, nSize - nPos));
        qint32 nFound = baChunk.indexOf(baSignature);

        while (nFound >= 0) {
            if (nPos + nFound >= 8) {
                return nPos + nFound;
            }

            nFound = baChunk.indexOf(baSignature, nFound + 1);
        }

        if (nPos + baChunk.size() >= nSize) {
            break;
        }
    }

    return -1;
}

static BUNDLE _readBundle(QFile *pFile)
{
    BUNDLE result = {};
    qint64 nFileSize = pFile->size();
    qint64 nMarker = _findBundleMarker(pFile);

    if (nMarker < 8) {
        return result;
    }

    pFile->seek(nMarker - 8);
    QByteArray baHeaderOffset = pFile->read(8);

    if (baHeaderOffset.size() != 8) {
        return result;
    }

    qint64 nHeader = qFromLittleEndian<qint64>(baHeaderOffset.constData());

    // a host that is not bundled has the marker with a zero offset
    if ((nHeader < nMarker + 0x20) || (nHeader > nFileSize - 0x10)) {
        return result;
    }

    pFile->seek(nHeader);
    QByteArray baManifest = pFile->read(qMin(nFileSize - nHeader, N_MAX_MANIFEST));
    READER reader(baManifest);
    quint32 nMajor = (quint32)reader.u(4);
    quint32 nMinor = (quint32)reader.u(4);
    qint32 nCount = (qint32)reader.u(4);
    reader.string7();  // bundle id

    if (!reader.bOk || (nMajor < 1) || (nMajor > 20) || (nCount < 1) || (nCount > 0x10000)) {
        return result;
    }

    if (nMajor >= 2) {
        reader.u(8);  // deps.json offset, size
        reader.u(8);
        reader.u(8);  // runtimeconfig.json offset, size
        reader.u(8);
        reader.u(8);  // flags
    }

    for (qint32 i = 0; (i < nCount) && reader.bOk; i++) {
        BUNDLE_ENTRY entry = {};
        entry.nOffset = (qint64)reader.u(8);
        entry.nSize = (qint64)reader.u(8);

        if (nMajor >= 6) {
            entry.nCompressed = (qint64)reader.u(8);
        }

        entry.nType = (quint8)reader.u(1);
        entry.sPath = reader.string7();
        qint64 nStored = entry.nCompressed ? entry.nCompressed : entry.nSize;

        if (!reader.bOk || (entry.nOffset < 0) || (nStored < 0) || (entry.nOffset + nStored > nFileSize)) {
            return result;
        }

        result.listEntries.append(entry);
    }

    if (!reader.bOk) {
        return result;
    }

    result.bValid = true;
    result.sVersion = QString("%1.%2").arg(nMajor).arg(nMinor);

    // the application's assembly: <name>.dll next to <name>.runtimeconfig.json, else the host's own name
    QStringList listCandidates;

    for (const BUNDLE_ENTRY &entry : result.listEntries) {
        if ((entry.nType == 4) && entry.sPath.endsWith(".runtimeconfig.json", Qt::CaseInsensitive)) {
            listCandidates.append(entry.sPath.left(entry.sPath.length() - 19) + ".dll");
        }
    }

    listCandidates.append(QFileInfo(pFile->fileName()).completeBaseName() + ".dll");

    for (const QString &sCandidate : listCandidates) {
        for (const BUNDLE_ENTRY &entry : result.listEntries) {
            if ((entry.nType == 1) && (entry.sPath.compare(sCandidate, Qt::CaseInsensitive) == 0)) {
                result.sMain = entry.sPath;
                break;
            }
        }

        if (!result.sMain.isEmpty()) {
            break;
        }
    }

    return result;
}

static QString _costuraName(const QString &sResource, bool *pbCompressed)
{
    // costura.<name>.dll.compressed, costura32.<name>.dll, costura64.<name>.dll.compressed ...
    QString sLower = sResource.toLower();
    QString sName = sResource;

    for (const char *pszPrefix : {"costura32.", "costura64.", "costura."}) {
        if (sLower.startsWith(QString::fromLatin1(pszPrefix))) {
            sName = sResource.mid((qint32)strlen(pszPrefix));
            break;
        }
    }

    *pbCompressed = sName.endsWith(".compressed", Qt::CaseInsensitive);

    if (*pbCompressed) {
        sName.chop(11);
    }

    return sName;
}

static bool _isCostura(const QString &sResource)
{
    return sResource.startsWith("costura.", Qt::CaseInsensitive) || sResource.startsWith("costura32.", Qt::CaseInsensitive) ||
           sResource.startsWith("costura64.", Qt::CaseInsensitive);
}

static bool _isPe(const QByteArray &baData)
{
    if ((baData.size() < 0x40) || !baData.startsWith("MZ")) {
        return false;
    }

    quint32 nNt = qFromLittleEndian<quint32>(baData.constData() + 0x3C);

    return (nNt + 4 <= (quint32)baData.size()) && (baData.mid((qint32)nNt, 4) == QByteArray("PE\0\0", 4));
}

static bool _isDll(const QByteArray &baData)
{
    quint32 nNt = qFromLittleEndian<quint32>(baData.constData() + 0x3C);

    return (nNt + 24 <= (quint32)baData.size()) && (qFromLittleEndian<quint16>(baData.constData() + nNt + 22) & 0x2000);
}

static QString _safeRelative(const QString &sName)
{
    static const QRegularExpression regExp("[^A-Za-z0-9_.\\-]+");
    QStringList listParts;

    for (const QString &sPart : QString(sName).replace('\\', '/').split('/')) {
        if (sPart.isEmpty() || (sPart == ".") || (sPart == "..")) {
            continue;
        }

        QString sSafe = QString(sPart).replace(regExp, "_").left(120);

        while (sSafe.startsWith('.')) {
            sSafe.remove(0, 1);
        }

        listParts.append(sSafe.isEmpty() ? QString("_") : sSafe);
    }

    return listParts.isEmpty() ? QString("_") : listParts.join('/');
}

static bool _writeFile(const QString &sPath, const QByteArray &baData)
{
    QDir().mkpath(QFileInfo(sPath).absolutePath());
    QFile file(sPath);

    return file.open(QIODevice::WriteOnly) && (file.write(baData) == baData.size());
}

static QString _uniquePath(const QString &sPath, QSet<QString> *pSetUsed)
{
    QString sResult = sPath;
    QFileInfo fileInfo(sPath);

    for (qint32 i = 2; pSetUsed->contains(sResult.toLower()); i++) {
        sResult = QDir(fileInfo.path()).filePath(QString("%1_%2%3").arg(fileInfo.completeBaseName()).arg(i).arg(fileInfo.suffix().isEmpty() ? QString() : "." + fileInfo.suffix()));
    }

    pSetUsed->insert(sResult.toLower());

    return sResult;
}

static QString _size(qint64 nSize)
{
    if (nSize >= 1024 * 1024) {
        return QString("%1 MB").arg(QString::number((double)nSize / (1024.0 * 1024.0), 'f', 1));
    }

    if (nSize >= 1024) {
        return QString("%1 KB").arg(QString::number((double)nSize / 1024.0, 'f', 1));
    }

    return QString("%1 bytes").arg(nSize);
}

// ---------------------------------------------------------------------------------------------------------------
// Probe

HelperNetClean::PROBE HelperNetClean::probe(const QString &sFileName)
{
    PROBE result = {};
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return result;
    }

    BUNDLE bundle = _readBundle(&file);

    if (bundle.bValid) {
        result.bBundle = true;
        result.sBundleVersion = bundle.sVersion;
        result.nBundleFiles = bundle.listEntries.count();
        result.sBundleMain = bundle.sMain;
        result.listSigns.append({tr(".NET single-file bundle"), tr("manifest %1, %2 file(s) appended to the host%3")
                                                                     .arg(bundle.sVersion)
                                                                     .arg(bundle.listEntries.count())
                                                                     .arg(bundle.sMain.isEmpty() ? QString() : tr("; the application is %1").arg(bundle.sMain))});
        return result;
    }

    file.close();

    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError)) {
        return result;
    }

    result.bIsNet = true;
    HelperNetMeta &meta = assembly.meta();
    QList<HelperNetAssembly::RESOURCE> listResources = assembly.resources();
    result.nResources = listResources.count();
    QStringList listCostura;
    QStringList listEmbedded;

    for (const HelperNetAssembly::RESOURCE &resource : listResources) {
        if (_isCostura(resource.sName)) {
            result.nCostura++;
            listCostura.append(resource.sName);
        } else if (resource.nOffset >= 0) {
            QByteArray baHead = assembly.data().mid((qint32)resource.nOffset, (qint32)qMin<qint64>(resource.nSize, 0x400));

            if (_isPe(baHead)) {
                result.nEmbeddedPe++;
                listEmbedded.append(QString("%1 (%2)").arg(resource.sName, _size(resource.nSize)));
            }
        }
    }

    if (result.nCostura) {
        result.listSigns.append({QString("Costura.Fody"), tr("%1 embedded file(s) in resources, e.g. %2").arg(result.nCostura).arg(listCostura.mid(0, 3).join(", "))});
    }

    if (result.nEmbeddedPe) {
        result.listSigns.append({tr("Assembly inside a resource"), tr("%1 resource(s) are PE files, loaded at run time from memory: %2").arg(result.nEmbeddedPe).arg(listEmbedded.mid(0, 3).join(", "))});
    }

    // anti-tamper: an initializer that unprotects its own image (VirtualProtect on Marshal.GetHINSTANCE's base) to decrypt
    // method bodies in place
    bool bVirtualProtect = false;
    bool bGetHInstance = false;

    for (const HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_IMPLMAP)) {
        bVirtualProtect |= (meta.string(row.value(2)) == "VirtualProtect");
    }

    for (const HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_MEMBERREF)) {
        bGetHInstance |= (meta.string(row.value(1)) == "GetHINSTANCE");
    }

    if (bVirtualProtect && bGetHInstance) {
        result.listSigns.append({tr("Anti-tamper (method bodies decrypted at start-up)"), tr("P/Invoke VirtualProtect on the module's own image (Marshal.GetHINSTANCE)")});
    }

    // invalid metadata: duplicate or unknown streams (the runtime reads the first of a name; tools may read another)
    QStringList listStreams = meta.streamNames();
    QStringList listOdd;
    QSet<QString> setSeen;
    static const QSet<QString> setKnown = {"#~", "#-", "#Strings", "#US", "#GUID", "#Blob", "#Pdb", "#JTD"};

    for (const QString &sStream : listStreams) {
        if (setSeen.contains(sStream) || !setKnown.contains(sStream)) {
            listOdd.append(sStream);
        }

        setSeen.insert(sStream);
    }

    if (!listOdd.isEmpty()) {
        result.listSigns.append({tr("Invalid metadata streams"), tr("duplicate or unknown stream(s) %1 (ConfuserEx and others add them to break tools)").arg(listOdd.join(", "))});
    }

    return result;
}

// ---------------------------------------------------------------------------------------------------------------
// Unwrap

HelperNetClean::UNWRAP_RESULT HelperNetClean::unwrap(const QString &sFileName, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct)
{
    UNWRAP_RESULT result = {};
    result.sFolder = sFolder;
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        result.sError = tr("Cannot open the file");
        return result;
    }

    QSet<QString> setUsed;
    qint64 nTotal = 0;
    BUNDLE bundle = _readBundle(&file);

    if (bundle.bValid) {
        result.listLog.append(tr(".NET single-file bundle, manifest %1: %2 file(s)").arg(bundle.sVersion).arg(bundle.listEntries.count()));
        static const char *pszTypes[] = {"file", "assembly", "native library", "deps.json", "runtimeconfig.json", "symbols"};

        for (const BUNDLE_ENTRY &entry : bundle.listEntries) {
            if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
                result.sError = tr("Cancelled");
                return result;
            }

            qint64 nStored = entry.nCompressed ? entry.nCompressed : entry.nSize;

            if ((nStored > N_MAX_ENTRY) || (entry.nSize > N_MAX_ENTRY) || (nTotal + entry.nSize > N_MAX_TOTAL)) {
                result.listLog.append(tr("Skipped %1: too large (%2)").arg(entry.sPath, _size(entry.nSize)));
                continue;
            }

            file.seek(entry.nOffset);
            QByteArray baData = file.read(nStored);

            if (entry.nCompressed) {
                QByteArray baOutput;

                if (!HelperDecompressor::decompress(HelperDecompressor::ALGO_DEFLATE, baData, &baOutput, entry.nSize) || (baOutput.size() != entry.nSize)) {
                    result.listLog.append(tr("Skipped %1: its compressed data does not inflate").arg(entry.sPath));
                    continue;
                }

                baData = baOutput;
            }

            QString sPath = _uniquePath(QDir(sFolder).filePath(_safeRelative(entry.sPath)), &setUsed);

            if (!_writeFile(sPath, baData)) {
                result.sError = tr("Cannot write %1").arg(QDir::toNativeSeparators(sPath));
                return result;
            }

            nTotal += baData.size();
            EXTRACTED fileInfo = {};
            fileInfo.sPath = sPath;
            fileInfo.nSize = baData.size();
            fileInfo.bAssembly = _isPe(baData);
            fileInfo.sWhat = tr("bundle %1%2").arg(QString::fromLatin1(pszTypes[(entry.nType <= 5) ? entry.nType : 0]), entry.nCompressed ? tr(", was compressed") : QString());

            if (entry.sPath == bundle.sMain) {
                fileInfo.sWhat = tr("the application's own assembly");
                result.sMainAssembly = sPath;
            }

            result.listFiles.append(fileInfo);
        }

        result.bSuccess = !result.listFiles.isEmpty();

        if (!result.bSuccess) {
            result.sError = tr("No file of the bundle could be extracted");
        }

        return result;
    }

    file.close();

    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError)) {
        result.sError = sError;
        return result;
    }

    QList<HelperNetAssembly::RESOURCE> listResources = assembly.resources();

    if (listResources.isEmpty()) {
        result.sError = tr("The assembly carries no resources and is not a single-file bundle: nothing to extract");
        return result;
    }

    for (const HelperNetAssembly::RESOURCE &resource : listResources) {
        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            result.sError = tr("Cancelled");
            return result;
        }

        if (!resource.bInFile || (resource.nOffset < 0)) {
            result.listLog.append(tr("%1: stored in another file").arg(resource.sName));
            continue;
        }

        if ((resource.nSize > N_MAX_ENTRY) || (nTotal + resource.nSize > N_MAX_TOTAL)) {
            result.listLog.append(tr("Skipped %1: too large (%2)").arg(resource.sName, _size(resource.nSize)));
            continue;
        }

        QByteArray baData = assembly.resourceData(resource, N_MAX_ENTRY);
        QString sName = resource.sName;
        QString sWhat = tr("resource");
        QString sSubFolder = "resources";

        if (_isCostura(resource.sName)) {
            bool bCompressed = false;
            sName = _costuraName(resource.sName, &bCompressed);
            sWhat = tr("Costura.Fody embedded file");

            if (bCompressed) {
                QByteArray baOutput;

                if (HelperDecompressor::decompress(HelperDecompressor::ALGO_DEFLATE, baData, &baOutput, N_MAX_ENTRY) && !baOutput.isEmpty()) {
                    baData = baOutput;
                    sWhat = tr("Costura.Fody embedded file, inflated");
                } else {
                    sName = resource.sName;
                    sWhat = tr("Costura.Fody embedded file (does not inflate; saved as stored)");
                }
            }

            sSubFolder = "assemblies";
        }

        bool bPe = _isPe(baData);

        if (bPe) {
            sSubFolder = "assemblies";

            if (!sName.endsWith(".dll", Qt::CaseInsensitive) && !sName.endsWith(".exe", Qt::CaseInsensitive)) {
                sName += _isDll(baData) ? ".dll" : ".exe";
            }

            if (!_isCostura(resource.sName)) {
                sWhat = tr("PE file inside a resource");
            }
        }

        QString sPath = _uniquePath(QDir(sFolder).filePath(sSubFolder + "/" + _safeRelative(sName)), &setUsed);

        if (!_writeFile(sPath, baData)) {
            result.sError = tr("Cannot write %1").arg(QDir::toNativeSeparators(sPath));
            return result;
        }

        nTotal += baData.size();
        EXTRACTED fileInfo = {};
        fileInfo.sPath = sPath;
        fileInfo.sWhat = sWhat;
        fileInfo.nSize = baData.size();
        fileInfo.bAssembly = bPe;
        result.listFiles.append(fileInfo);
    }

    result.bSuccess = !result.listFiles.isEmpty();

    if (!result.bSuccess) {
        result.sError = tr("No resource could be extracted");
    }

    return result;
}

// ---------------------------------------------------------------------------------------------------------------
// Rename

namespace {

struct RENAMER {
    HelperNetMeta *pMeta;
    QHash<QString, QString> mapNames;   // kind + '\1' + old name -> new name
    QHash<QString, qint32> mapCounters;  // prefix -> last number
    QList<HelperNetClean::RENAMED> listRenamed;

    QString assign(const QString &sKind, const QString &sOld, const QString &sPrefix, const QString &sSuffix = QString())
    {
        QString sKey = sKind + QChar(1) + sOld;
        auto it = mapNames.constFind(sKey);

        if (it != mapNames.constEnd()) {
            return it.value();
        }

        qint32 nNumber = mapCounters.value(sPrefix, 0) + 1;
        mapCounters.insert(sPrefix, nNumber);
        QString sNew = QString("%1%2%3").arg(sPrefix).arg(nNumber).arg(sSuffix);
        mapNames.insert(sKey, sNew);

        if (listRenamed.count() < N_MAX_RENAMED_ROWS) {
            listRenamed.append({sKind, HelperNetInfo::escapeName(sOld), sNew});
        }

        return sNew;
    }

    QString find(const QString &sKind, const QString &sOld) const
    {
        return mapNames.value(sKind + QChar(1) + sOld);
    }
};

}  // namespace

static bool _isScrambled(const QString &sName)
{
    return HelperNetInfo::classifyName(sName) == 2;
}

// parameter and generic parameter names: only the unreadable ones (one-letter names are normal there)
static bool _isUnreadable(const QString &sName)
{
    if (sName.isEmpty()) {
        return false;
    }

    for (const QChar &cChar : sName) {
        if ((cChar.unicode() <= 0x20) || (cChar.unicode() > 0x7E)) {
            return true;
        }
    }

    return !(sName.at(0).isLetter() || (sName.at(0) == '_'));
}

static bool _isOwnTypeRef(const HelperNetMeta &meta, quint32 nRow)
{
    const QVector<HelperNetMeta::ROW> &listRows = meta.rows(HelperNetMeta::T_TYPEREF);

    return (nRow > 0) && ((qint32)nRow <= listRows.count()) && (meta.coded(HelperNetMeta::C_RESOLUTIONSCOPE, listRows.at((qint32)nRow - 1).value(0)).first == 0x00);
}

// whether a MemberRef's parent is the program's own: one of its types or methods, or an instance of one of its generic
// types (a TypeSpec GENERICINST of a TypeDef)
static bool _isInternalParent(const HelperNetMeta &meta, quint32 nParent)
{
    QPair<qint32, quint32> parent = meta.coded(HelperNetMeta::C_MEMBERREFPARENT, nParent);

    if ((parent.first == HelperNetMeta::T_TYPEDEF) || (parent.first == HelperNetMeta::T_METHODDEF)) {
        return true;
    }

    if (parent.first == HelperNetMeta::T_TYPEREF) {
        return _isOwnTypeRef(meta, parent.second);
    }

    const QVector<HelperNetMeta::ROW> &listSpecs = meta.rows(HelperNetMeta::T_TYPESPEC);

    if ((parent.first != HelperNetMeta::T_TYPESPEC) || (parent.second == 0) || ((qint32)parent.second > listSpecs.count())) {
        return false;
    }

    QByteArray baSignature = meta.blob(listSpecs.at((qint32)parent.second - 1).value(0));

    if ((baSignature.size() < 3) || ((quint8)baSignature.at(0) != 0x15) || (((quint8)baSignature.at(1) != 0x11) && ((quint8)baSignature.at(1) != 0x12))) {
        return false;
    }

    quint32 nCoded = 0;
    qint32 nHeader = 0;

    if (!HelperNetMeta::readCompressed(baSignature, 2, &nCoded, &nHeader)) {
        return false;
    }

    // TypeDefOrRefEncoded: tag 0 = TypeDef, 1 = TypeRef
    return ((nCoded & 3) == 0) || (((nCoded & 3) == 1) && _isOwnTypeRef(meta, nCoded >> 2));
}

HelperNetClean::RENAME_RESULT HelperNetClean::rename(const QString &sFileName, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RENAME_RESULT result = {};
    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError)) {
        result.sError = sError;
        return result;
    }

    HelperNetMeta &meta = assembly.meta();

    for (qint32 nTable : {HelperNetMeta::T_FIELDPTR, HelperNetMeta::T_METHODPTR, HelperNetMeta::T_PARAMPTR, HelperNetMeta::T_EVENTPTR, HelperNetMeta::T_PROPERTYPTR}) {
        if (meta.rowCount(nTable) > 0) {
            result.sError = tr("The metadata uses pointer tables (uncompressed #- stream); renaming them is not supported");
            return result;
        }
    }

    RENAMER renamer = {};
    renamer.pMeta = &meta;
    qint32 nTypes = 0, nNamespaces = 0, nMethods = 0, nFields = 0, nProperties = 0, nEvents = 0, nParams = 0, nGeneric = 0, nMemberRefs = 0,
           nTypeRefs = 0, nResources = 0;

    // what each type is, for its new name
    QVector<QString> listTypeRefNames;

    for (const HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_TYPEREF)) {
        QString sName = meta.string(row.value(1));
        QString sNamespace = meta.string(row.value(2));
        listTypeRefNames.append(sNamespace.isEmpty() ? sName : (sNamespace + "." + sName));
    }

    auto typePrefix = [&](const HelperNetMeta::ROW &row) -> QString {
        if (row.value(0) & 0x20) {
            return QString("Interface");
        }

        QPair<qint32, quint32> base = meta.coded(HelperNetMeta::C_TYPEDEFORREF, row.value(3));
        QString sBase = ((base.first == HelperNetMeta::T_TYPEREF) && (base.second > 0)) ? listTypeRefNames.value((qint32)base.second - 1) : QString();

        if (sBase == "System.Enum") {
            return QString("Enum");
        } else if (sBase == "System.ValueType") {
            return QString("Struct");
        } else if (sBase == "System.MulticastDelegate") {
            return QString("Delegate");
        } else if (sBase == "System.Attribute") {
            return QString("Attribute");
        }

        return QString("Class");
    };

    // types and namespaces; full names kept for the resources named after a type (WinForms "<Type>.resources")
    QHash<QString, QString> mapTypeFull;

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_TYPEDEF)) {
        QString sName = meta.string(row.value(1));
        QString sNamespace = meta.string(row.value(2));
        QString sOldFull = sNamespace.isEmpty() ? sName : (sNamespace + "." + sName);
        QString sBase = sName;
        QString sArity;
        qint32 nTick = sName.lastIndexOf('`');

        if (nTick > 0) {
            bool bDigits = false;
            sName.mid(nTick + 1).toInt(&bDigits);

            if (bDigits) {
                // a generic type keeps its arity suffix (`1), which reflection and the runtime's names show
                sBase = sName.left(nTick);
                sArity = sName.mid(nTick);
            }
        }

        QString sNewName = sName;
        QString sNewNamespace = sNamespace;

        if (_isScrambled(sBase)) {
            sNewName = renamer.assign("type", sName, typePrefix(row), sArity);
            row[1] = meta.addString(sNewName);
            nTypes++;
        }

        bool bScrambledNamespace = false;

        for (const QString &sPart : sNamespace.split('.', Qt::SkipEmptyParts)) {
            bScrambledNamespace |= _isScrambled(sPart);
        }

        if (bScrambledNamespace) {
            bool bNew = renamer.find("namespace", sNamespace).isEmpty();
            sNewNamespace = renamer.assign("namespace", sNamespace, "Namespace");
            row[2] = meta.addString(sNewNamespace);
            nNamespaces += bNew ? 1 : 0;  // distinct namespaces, not the types in them
        }

        if ((sNewName != sName) || (sNewNamespace != sNamespace)) {
            mapTypeFull.insert(sOldFull, sNewNamespace.isEmpty() ? sNewName : (sNewNamespace + "." + sNewName));
        }
    }

    // properties and events first: their accessors (get_X, set_X, add_X, remove_X) take the same new names
    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_PROPERTY)) {
        QString sName = meta.string(row.value(1));

        if (_isScrambled(sName)) {
            row[1] = meta.addString(renamer.assign("property", sName, "Property"));
            nProperties++;
        }
    }

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_EVENT)) {
        QString sName = meta.string(row.value(1));

        if (_isScrambled(sName)) {
            row[1] = meta.addString(renamer.assign("event", sName, "Event"));
            nEvents++;
        }
    }

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_METHODDEF)) {
        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            result.sError = tr("Cancelled");
            return result;
        }

        QString sName = meta.string(row.value(3));

        if ((row.value(2) & 0x1000) || !_isScrambled(sName)) {
            continue;  // RTSpecialName (.ctor, .cctor) stays
        }

        QString sNew;
        QString sKey = sName;

        for (const char *pszPrefix : {"get_", "set_"}) {
            if (sName.startsWith(QString::fromLatin1(pszPrefix))) {
                sNew = QString::fromLatin1(pszPrefix) + renamer.assign("property", sName.mid(4), "Property");
            }
        }

        for (const char *pszPrefix : {"add_", "remove_"}) {
            QString sPrefix = QString::fromLatin1(pszPrefix);

            if (sNew.isEmpty() && sName.startsWith(sPrefix)) {
                sNew = sPrefix + renamer.assign("event", sName.mid(sPrefix.length()), "Event");
            }
        }

        if (sNew.isEmpty()) {
            sNew = renamer.assign("method", sName, "Method");
        } else {
            renamer.mapNames.insert(QString("method") + QChar(1) + sName, sNew);  // for the member references
        }

        row[3] = meta.addString(sNew);
        nMethods++;
    }

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_FIELD)) {
        QString sName = meta.string(row.value(1));

        if (!(row.value(0) & 0x400) && _isScrambled(sName)) {
            row[1] = meta.addString(renamer.assign("field", sName, "field"));
            nFields++;
        }
    }

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_PARAM)) {
        QString sName = meta.string(row.value(2));

        if (_isUnreadable(sName)) {
            row[2] = meta.addString(QString("arg%1").arg(row.value(1)));
            nParams++;
        }
    }

    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_GENERICPARAM)) {
        QString sName = meta.string(row.value(3));

        if (_isUnreadable(sName)) {
            row[3] = meta.addString(QString("T%1").arg(row.value(0)));
            nGeneric++;
        }
    }

    // references to the program's own members (generic instances, varargs): the same new names
    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_MEMBERREF)) {
        if (!_isInternalParent(meta, row.value(0))) {
            continue;
        }

        QString sName = meta.string(row.value(1));
        QByteArray baSignature = meta.blob(row.value(2));
        QString sKind = (!baSignature.isEmpty() && ((quint8)baSignature.at(0) == 0x06)) ? QString("field") : QString("method");
        QString sNew = renamer.find(sKind, sName);

        if (!sNew.isEmpty()) {
            row[1] = meta.addString(sNew);
            nMemberRefs++;
        }
    }

    // references to the module's own types (some obfuscators write them): name and namespace as the types'
    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_TYPEREF)) {
        if (meta.coded(HelperNetMeta::C_RESOLUTIONSCOPE, row.value(0)).first != 0x00) {
            continue;
        }

        QString sNewName = renamer.find("type", meta.string(row.value(1)));
        QString sNewNamespace = renamer.find("namespace", meta.string(row.value(2)));

        if (!sNewName.isEmpty()) {
            row[1] = meta.addString(sNewName);
        }

        if (!sNewNamespace.isEmpty()) {
            row[2] = meta.addString(sNewNamespace);
        }

        if (!sNewName.isEmpty() || !sNewNamespace.isEmpty()) {
            nTypeRefs++;
        }
    }

    // resources named after a renamed type (WinForms designers: ComponentResourceManager looks them up by type name)
    for (HelperNetMeta::ROW &row : meta.rows(HelperNetMeta::T_MANIFESTRESOURCE)) {
        QString sName = meta.string(row.value(2));

        if (sName.endsWith(".resources")) {
            QString sNewType = mapTypeFull.value(sName.left(sName.length() - 10));

            if (!sNewType.isEmpty()) {
                row[2] = meta.addString(sNewType + ".resources");
                nResources++;
            }
        }
    }

    result.listCounts = {{tr("types"), nTypes},
                         {tr("namespaces"), nNamespaces},
                         {tr("methods"), nMethods},
                         {tr("fields"), nFields},
                         {tr("properties"), nProperties},
                         {tr("events"), nEvents},
                         {tr("parameters"), nParams},
                         {tr("generic parameters"), nGeneric},
                         {tr("member references"), nMemberRefs},
                         {tr("type references"), nTypeRefs},
                         {tr("resources"), nResources}};
    result.nTotal = nTypes + nNamespaces + nMethods + nFields + nProperties + nEvents + nParams + nGeneric;
    result.listRenamed = renamer.listRenamed;

    if (result.nTotal == 0) {
        result.sError = tr("No scrambled name to rename");
        return result;
    }

    QByteArray baOutput = assembly.withMetadata(meta.serialize(), &sError);

    if (baOutput.isEmpty()) {
        result.sError = sError;
        return result;
    }

    // the copy must read back: same tables, the new names in place
    HelperNetAssembly check;

    if (!check.loadData(baOutput, &sError)) {
        result.sError = tr("The renamed copy does not read back (%1); nothing was written").arg(sError);
        return result;
    }

    for (qint32 nTable : {HelperNetMeta::T_TYPEDEF, HelperNetMeta::T_METHODDEF, HelperNetMeta::T_FIELD, HelperNetMeta::T_MEMBERREF}) {
        if (check.meta().rowCount(nTable) != meta.rowCount(nTable)) {
            result.sError = tr("The renamed copy reads back with different tables; nothing was written");
            return result;
        }
    }

    QFile::remove(sOutput);

    if (!_writeFile(sOutput, baOutput)) {
        result.sError = tr("Cannot write %1").arg(QDir::toNativeSeparators(sOutput));
        return result;
    }

    result.bSuccess = true;

    QStringList listCounts;

    for (const QPair<QString, qint32> &count : result.listCounts) {
        if (count.second) {
            listCounts.append(QString("%1 %2").arg(count.second).arg(count.first));
        }
    }

    result.listLog.append(tr("Renamed: %1").arg(listCounts.join(", ")));
    result.listLog.append(tr("The new metadata is in a section of its own (.dhmeta); the copy was read back and checked."));

    if (assembly.isStrongNameSigned()) {
        result.listLog.append(tr("The strong-name signature no longer matches; its flag was cleared."));
    }

    for (qint32 i = 0; (i < result.listRenamed.count()) && (i < 20); i++) {
        result.listLog.append(QString("%1 %2 -> %3").arg(result.listRenamed.at(i).sKind, result.listRenamed.at(i).sOld, result.listRenamed.at(i).sNew));
    }

    return result;
}

// ---------------------------------------------------------------------------------------------------------------
// Decompile (ilspycmd)

static QString _resolveShim(const QString &sPath)
{
    // a .NET global tool may come as a .cmd shim: "%~dp0.store\...\ilspycmd.exe" %*
    if (!sPath.endsWith(".cmd", Qt::CaseInsensitive) && !sPath.endsWith(".bat", Qt::CaseInsensitive)) {
        return sPath;
    }

    QFile file(sPath);

    if (file.open(QIODevice::ReadOnly)) {
        QString sText = QString::fromLocal8Bit(file.read(4096));
        static const QRegularExpression regExp("\"%~dp0([^\"]+?\\.exe)\"", QRegularExpression::CaseInsensitiveOption);
        QRegularExpressionMatch match = regExp.match(sText);

        if (match.hasMatch()) {
            QString sExe = QDir::cleanPath(QFileInfo(sPath).absolutePath() + "/" + QString(match.captured(1)).replace('\\', '/'));

            if (QFileInfo(sExe).isFile()) {
                return sExe;
            }
        }
    }

    return sPath;
}

QString HelperNetClean::findIlSpyCmd()
{
    QStringList listCandidates;
    QString sConfigured = HelperSettings::getToolPath(HelperSettings::TOOL_ILSPYCMD);

    if (!sConfigured.isEmpty()) {
        listCandidates.append(sConfigured);
    }

    QString sTools = QDir::homePath() + "/.dotnet/tools/";
    listCandidates.append(sTools + "ilspycmd.exe");
    listCandidates.append(sTools + "ilspycmd.cmd");
    listCandidates.append(QStandardPaths::findExecutable("ilspycmd"));

    for (const QString &sCandidate : listCandidates) {
        if (!sCandidate.isEmpty() && QFileInfo(sCandidate).isFile()) {
            return _resolveShim(sCandidate);
        }
    }

    return QString();
}

QString HelperNetClean::ilSpyInstallAdvice()
{
    return tr("ILSpy's command-line tool (ilspycmd) is not installed. Install the .NET SDK, then run \"dotnet tool install -g ilspycmd\" "
              "(or set its path in Options -> Helper). It only reads the file.");
}

HelperNetClean::DECOMPILE_RESULT HelperNetClean::decompile(const QString &sFileName, const QString &sFolder, const QStringList &listReferenceFolders,
                                                           XBinary::PDSTRUCT *pPdStruct)
{
    DECOMPILE_RESULT result = {};
    result.sFolder = sFolder;
    QString sTool = findIlSpyCmd();

    if (sTool.isEmpty()) {
        result.sError = ilSpyInstallAdvice();
        return result;
    }

    QDir().mkpath(sFolder);

    QStringList listArguments = {"-p", "-o", QDir::toNativeSeparators(sFolder)};

    for (const QString &sReference : listReferenceFolders) {
        if (QFileInfo(sReference).isDir()) {
            listArguments << "-r" << QDir::toNativeSeparators(sReference);
        }
    }

    listArguments.append(QDir::toNativeSeparators(sFileName));

    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);

    if (sTool.endsWith(".exe", Qt::CaseInsensitive)) {
        process.start(sTool, listArguments);
    } else {
        process.start("cmd.exe", QStringList() << "/c" << QDir::toNativeSeparators(sTool) << listArguments);
    }

    result.listLog.append(QString("ilspycmd %1").arg(listArguments.join(' ')));

    if (!process.waitForStarted(30000)) {
        result.sError = tr("ilspycmd did not start (%1)").arg(QDir::toNativeSeparators(sTool));
        return result;
    }

    QElapsedTimer timer;
    timer.start();
    QStringList listOutput;
    bool bStopped = false;

    while (!process.waitForFinished(250)) {
        listOutput.append(QString::fromLocal8Bit(process.readAll()).split('\n', Qt::SkipEmptyParts));

        if (listOutput.count() > 200) {
            listOutput = listOutput.mid(listOutput.count() - 100);
        }

        if (!XBinary::isPdStructNotCanceled(pPdStruct) || (timer.elapsed() > N_DECOMPILE_TIMEOUT_MS)) {
            process.kill();
            process.waitForFinished(5000);
            bStopped = true;
            break;
        }
    }

    listOutput.append(QString::fromLocal8Bit(process.readAll()).split('\n', Qt::SkipEmptyParts));

    for (QString &sLine : listOutput) {
        sLine = sLine.trimmed();
    }

    if (bStopped) {
        result.sError = XBinary::isPdStructNotCanceled(pPdStruct) ? tr("ilspycmd took longer than 30 minutes and was stopped") : tr("Cancelled");
        return result;
    }

    // what it wrote
    QList<QPair<qint64, QString>> listCs;
    QDirIterator it(sFolder, QDir::Files, QDirIterator::Subdirectories);

    while (it.hasNext()) {
        QString sPath = it.next();

        if (sPath.endsWith(".csproj", Qt::CaseInsensitive) && result.sProject.isEmpty()) {
            result.sProject = sPath;
        } else if (sPath.endsWith(".cs", Qt::CaseInsensitive)) {
            QFile file(sPath);
            qint64 nLines = 0;

            if (file.open(QIODevice::ReadOnly)) {
                nLines = file.readAll().count('\n');
            }

            result.nLines += nLines;
            listCs.append(qMakePair(nLines, QDir(sFolder).relativeFilePath(sPath)));
        }
    }

    std::sort(listCs.begin(), listCs.end(), [](const QPair<qint64, QString> &a, const QPair<qint64, QString> &b) { return a.first > b.first; });

    for (const QPair<qint64, QString> &file : listCs) {
        if (result.listFiles.count() >= N_MAX_LISTED_FILES) {
            break;
        }

        result.listFiles.append(QString("%1 (%2 lines)").arg(file.second).arg(file.first));
    }

    result.nFiles = listCs.count();

    if ((process.exitStatus() != QProcess::NormalExit) || (process.exitCode() != 0) || (result.nFiles == 0)) {
        result.sError = tr("ilspycmd failed (exit code %1)%2").arg(process.exitCode()).arg(listOutput.isEmpty() ? QString() : QString(": ") + listOutput.mid(qMax(0, (int)listOutput.count() - 3)).join(" / "));
        result.listLog.append(listOutput.mid(qMax(0, (int)listOutput.count() - 20)));
        return result;
    }

    result.bSuccess = true;
    result.listLog.append(tr("%1 C# file(s), %2 lines, project %3").arg(result.nFiles).arg(result.nLines).arg(QFileInfo(result.sProject).fileName()));

    return result;
}
