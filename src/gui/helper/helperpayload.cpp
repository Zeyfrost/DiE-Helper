// DiE Helper (fork addition): programs hidden inside a native EXE/DLL (see helperpayload.h).
#include "helperpayload.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>

#include "helperfiles.h"
#include "xpe.h"

static const qint64 N_MIN_PE = 0x200;                             // smaller than any program worth extracting
static const qint32 N_MAX_RESOURCES = 4096;
static const qint32 N_MAX_COMPRESSED_TRIES = 256;                 // decompression attempts per file
static const qint64 N_MAX_COMPRESSED_INPUT = 64LL * 1024 * 1024;
static const qint64 N_MAX_DECOMPRESSED = 256LL * 1024 * 1024;

namespace {

// reads bytes through the candidate's transform, so one header check serves plain and XOR-ed programs
struct READER {
    const quint8 *pData;
    quint8 nKey;
    bool bKeepZeros;

    quint8 u8(qint64 n) const
    {
        quint8 b = pData[n];

        return (bKeepZeros && ((b == 0) || (b == nKey))) ? b : (quint8)(b ^ nKey);
    }
    quint16 u16(qint64 n) const { return (quint16)(u8(n) | (u8(n + 1) << 8)); }
    quint32 u32(qint64 n) const { return (quint32)u16(n) | ((quint32)u16(n + 2) << 16); }
};

struct PEINFO {
    qint64 nSize;
    QString sType;
    QString sExtension;
};

struct RANGE {
    qint64 nStart;
    qint64 nEnd;
    QString sWhere;
    QString sSlug;
    bool bWholeItem;  // a resource or the overlay: data of its own, so a program at its start owns all of it
};

}  // namespace

// a complete PE file at nBase, ending at or before nEnd
static bool _checkPe(const READER &reader, qint64 nBase, qint64 nEnd, PEINFO *pInfo)
{
    const qint64 nAvailable = nEnd - nBase;

    if (nAvailable < N_MIN_PE) {
        return false;
    }

    if ((reader.u8(nBase) != 'M') || (reader.u8(nBase + 1) != 'Z')) {
        return false;
    }

    const quint32 nNt = reader.u32(nBase + 0x3C);

    if ((nNt < 0x40) || (nNt > 0x4000) || (nNt & 3) || ((qint64)nNt + 24 + 96 > nAvailable)) {
        return false;
    }

    const qint64 nHeader = nBase + nNt;

    if (reader.u32(nHeader) != 0x00004550) {
        return false;
    }

    const quint16 nMachine = reader.u16(nHeader + 4);
    const quint16 nSections = reader.u16(nHeader + 6);
    const quint16 nOptionalSize = reader.u16(nHeader + 20);
    const quint16 nCharacteristics = reader.u16(nHeader + 22);
    const quint16 nMagic = reader.u16(nHeader + 24);
    const bool b64 = (nMachine == 0x8664) || (nMachine == 0xAA64);

    if (!b64 && (nMachine != 0x014C) && (nMachine != 0x01C4)) {
        return false;
    }

    if ((nSections < 1) || (nSections > 96) || (nMagic != (b64 ? 0x20B : 0x10B)) || (nOptionalSize < (b64 ? 112 : 96)) || (nOptionalSize > 0x400)) {
        return false;
    }

    const qint64 nTable = (qint64)nNt + 24 + nOptionalSize;

    if (nTable + (qint64)nSections * 40 > nAvailable) {
        return false;
    }

    qint64 nSize = reader.u32(nHeader + 24 + 60);  // SizeOfHeaders
    qint64 nRawTotal = 0;
    quint32 nLastRva = 0;

    if ((nSize < nTable + (qint64)nSections * 40) || (nSize > nAvailable)) {
        return false;
    }

    for (qint32 i = 0; i < nSections; i++) {
        const qint64 nSection = nBase + nTable + i * 40;
        const quint32 nRva = reader.u32(nSection + 12);
        const qint64 nRawSize = reader.u32(nSection + 16);
        const qint64 nRawOffset = reader.u32(nSection + 20);

        if ((nRva == 0) || (nRva <= nLastRva)) {
            return false;  // sections are stored in ascending address order
        }

        nLastRva = nRva;

        if (nRawSize && nRawOffset) {
            if (nRawOffset + nRawSize > nAvailable) {
                return false;
            }

            nSize = qMax(nSize, nRawOffset + nRawSize);
            nRawTotal += nRawSize;
        }
    }

    if (nRawTotal == 0) {
        return false;
    }

    // the signature is appended after the sections (its directory holds a file offset)
    const qint32 nDirectories = b64 ? 112 : 96;

    if (nOptionalSize >= nDirectories + 5 * 8) {
        const qint64 nCertificate = reader.u32(nHeader + 24 + nDirectories + 4 * 8);
        const qint64 nCertificateSize = reader.u32(nHeader + 24 + nDirectories + 4 * 8 + 4);

        if ((nCertificate >= nSize) && nCertificateSize && (nCertificate + nCertificateSize <= nAvailable)) {
            nSize = nCertificate + nCertificateSize;
        }
    }

    if (pInfo) {
        const bool bDriver = (reader.u16(nHeader + 24 + 68) == 1);  // IMAGE_SUBSYSTEM_NATIVE
        const bool bDll = nCharacteristics & 0x2000;
        pInfo->nSize = nSize;
        pInfo->sExtension = bDriver ? QString("sys") : (bDll ? QString("dll") : QString("exe"));
        pInfo->sType = QString("%1 %2-bit").arg(bDriver ? QString("driver") : (bDll ? QString("DLL") : QString("EXE"))).arg(b64 ? 64 : 32);
    }

    return true;
}

static QString _resourceTypeName(const XPE::RESOURCES_ID_NAME &idName)
{
    static const QMap<quint32, QString> mapTypes = {{1, "CURSOR"},   {2, "BITMAP"},       {3, "ICON"},         {4, "MENU"},     {5, "DIALOG"},    {6, "STRING"},
                                                    {9, "ACCELERATOR"}, {10, "RCDATA"},   {11, "MESSAGETABLE"}, {12, "GROUP_CURSOR"}, {14, "GROUP_ICON"}, {16, "VERSION"},
                                                    {23, "HTML"},    {24, "MANIFEST"}};

    return idName.bIsName ? idName.sName : mapTypes.value(idName.nID, QString("type %1").arg(idName.nID));
}

static QString _slug(const QString &sText)
{
    return HelperFiles::safeRelative(QString(sText).replace('/', '_').replace('\\', '_').replace('.', '_')).left(60);
}

// compressed data that can start at p: cheap checks first, so ordinary resources cost nothing
static QList<HelperDecompressor::ALGO> _likelyAlgorithms(const quint8 *p, qint64 nSize)
{
    QList<HelperDecompressor::ALGO> listResult;

    if (nSize < 64) {
        return listResult;
    }

    if (((p[0] & 0x0F) == 8) && ((p[0] >> 4) <= 7) && ((((quint32)p[0] << 8) | p[1]) % 31 == 0) && !(p[1] & 0x20)) {
        listResult.append(HelperDecompressor::ALGO_ZLIB);
    }

    if ((p[0] == 0x5D) && (p[1] == 0) && (p[2] == 0)) {
        listResult.append(HelperDecompressor::ALGO_LZMA);
    }

    if ((memcmp(p, "AP32", 4) == 0) || ((p[0] == 'M') && (p[1] != 'Z'))) {
        listResult.append(HelperDecompressor::ALGO_APLIB);  // the first byte of an aPLib stream is stored as it is
    }

    if (((p[1] & 0xF0) == 0xB0) && (p[3] == 'M') && (p[4] == 'Z') && !(p[2] & 3)) {
        listResult.append(HelperDecompressor::ALGO_LZNT1);  // chunk header, flag byte, then two literals
    }

    return listResult;
}

HelperPayload::RESULT HelperPayload::find(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        result.sError = QString("Cannot open the file");
        return result;
    }

    if (file.size() > N_MAX_FILE) {
        result.sError = QString("The file is larger than %1").arg(HelperFiles::sizeText(N_MAX_FILE));
        return result;
    }

    XPE pe(&file);

    if (!pe.isValid(pPdStruct)) {
        result.sError = QString("Not a PE file (EXE/DLL)");
        return result;
    }

    // --- where to look: resources first (they have exact borders and a name), then section data, then the overlay
    QList<RANGE> listRanges;
    const qint64 nFileSize = file.size();
    const QList<XPE::RESOURCE_RECORD> listResources = pe.getResources(N_MAX_RESOURCES, pPdStruct);

    for (const XPE::RESOURCE_RECORD &record : listResources) {
        if ((record.nOffset > 0) && (record.nSize >= 64) && (record.nOffset + record.nSize <= nFileSize)) {
            QString sType = _resourceTypeName(record.irin[0]);
            QString sName = record.irin[1].bIsName ? record.irin[1].sName : QString::number(record.irin[1].nID);
            listRanges.append({record.nOffset, record.nOffset + record.nSize, QString("resource %1 %2").arg(sType, sName), _slug(QString("rsrc_%1_%2").arg(sType, sName)), true});
        }
    }

    const qint32 nResourceRanges = listRanges.count();

    for (const XPE_DEF::IMAGE_SECTION_HEADER &section : pe.getSectionHeaders()) {
        qint64 nStart = section.PointerToRawData;
        qint64 nEnd = qMin(nStart + (qint64)section.SizeOfRawData, nFileSize);

        if ((nStart > 0) && (nEnd > nStart)) {
            QString sName = QString::fromLatin1((const char *)section.Name, (qsizetype)qstrnlen((const char *)section.Name, 8));
            listRanges.append({nStart, nEnd, QString("section %1").arg(sName), _slug(QString("section_%1").arg(QString(sName).remove('.'))), false});
        }
    }

    if (pe.isOverlayPresent(pPdStruct)) {
        qint64 nStart = pe.getOverlayOffset(pPdStruct);

        if ((nStart > 0) && (nStart < nFileSize)) {
            listRanges.append({nStart, nFileSize, QString("overlay"), QString("overlay"), true});
        }
    }

    if (!file.seek(0)) {
        result.sError = QString("Cannot read the file");
        return result;
    }

    const QByteArray baFile = file.readAll();

    if (baFile.size() != nFileSize) {
        result.sError = QString("Cannot read the file");
        return result;
    }

    const quint8 *p = (const quint8 *)baFile.constData();
    QMap<qint64, qint64> mapUsed;  // start -> end of what was found: nothing is searched inside it again
    qint32 nTries = 0;
    result.bIsValid = true;

    auto usedEnd = [&](qint64 n) -> qint64 {
        QMap<qint64, qint64>::const_iterator iter = mapUsed.upperBound(n);

        if (iter == mapUsed.constBegin()) {
            return -1;
        }

        --iter;

        return (n < iter.value()) ? iter.value() : -1;
    };

    for (qint32 nRange = 0; nRange < listRanges.count(); nRange++) {
        const RANGE &range = listRanges.at(nRange);

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            break;
        }

        // --- compressed programs: resources and the overlay, at their start or after a small size field
        bool bFound = false;

        if (range.bWholeItem && (range.nEnd - range.nStart <= N_MAX_COMPRESSED_INPUT)) {
            for (qint32 nSkip : {0, 4, 8, 10}) {
                const qint64 nStart = range.nStart + nSkip;

                if ((nStart + 64 > range.nEnd) || (usedEnd(nStart) != -1)) {
                    break;
                }

                QList<HelperDecompressor::ALGO> listAlgos;

                if (nSkip == 10) {
                    // gzip without optional fields: 10 header bytes, then raw deflate
                    if ((p[range.nStart] == 0x1F) && (p[range.nStart + 1] == 0x8B) && (p[range.nStart + 2] == 8) && (p[range.nStart + 3] == 0)) {
                        listAlgos.append(HelperDecompressor::ALGO_DEFLATE);
                    }
                } else {
                    listAlgos = _likelyAlgorithms(p + nStart, range.nEnd - nStart);
                }

                for (HelperDecompressor::ALGO algo : listAlgos) {
                    if (nTries >= N_MAX_COMPRESSED_TRIES) {
                        break;
                    }

                    nTries++;
                    QByteArray baOutput;
                    qint64 nConsumed = 0;
                    const QByteArray baInput = QByteArray::fromRawData(baFile.constData() + nStart, (qsizetype)(range.nEnd - nStart));

                    if (!HelperDecompressor::decompress(algo, baInput, &baOutput, N_MAX_DECOMPRESSED, &nConsumed) || (nConsumed <= 0) || (baOutput.size() < N_MIN_PE)) {
                        continue;
                    }

                    READER reader = {(const quint8 *)baOutput.constData(), 0, false};
                    PEINFO info = {};

                    if (_checkPe(reader, 0, baOutput.size(), &info)) {
                        const qint64 nStored = qMin<qint64>(nConsumed, range.nEnd - nStart);
                        result.listPayloads.append({nStart, nStored, baOutput.size(), METHOD_COMPRESSED, 0, algo, range.sWhere, range.sSlug, info.sType, info.sExtension});
                        mapUsed.insert(nStart, nStart + nStored);
                        bFound = true;
                        break;
                    }
                }

                if (bFound) {
                    break;
                }
            }
        }

        // --- plain and XOR-ed programs: 'M' and 'Z' differ by 0x17 whatever the key, and the first byte gives the key
        for (qint64 n = range.nStart; n + N_MIN_PE <= range.nEnd; n++) {
            if (((n & 0xFFFF) == 0) && !XBinary::isPdStructNotCanceled(pPdStruct)) {
                break;
            }

            if ((quint8)(p[n] ^ p[n + 1]) != ('M' ^ 'Z')) {
                continue;
            }

            const qint64 nUsedEnd = usedEnd(n);

            if (nUsedEnd != -1) {
                n = nUsedEnd - 1;
                continue;
            }

            READER reader = {p, (quint8)(p[n] ^ 'M'), false};
            PEINFO info = {};
            bool bValid = _checkPe(reader, n, range.nEnd, &info);

            if (!bValid && reader.nKey) {
                reader.bKeepZeros = true;
                bValid = _checkPe(reader, n, range.nEnd, &info);
            }

            if (!bValid) {
                continue;
            }

            // a program that starts its resource is the whole resource (it can have an overlay of its own); in the
            // overlay other data may follow, so there the program's own headers decide
            const qint64 nSize = ((nRange < nResourceRanges) && (n == range.nStart)) ? (range.nEnd - range.nStart) : info.nSize;

            if (result.listPayloads.count() >= N_MAX_PAYLOADS) {
                result.bCapped = true;
                break;
            }

            METHOD method = (reader.nKey == 0) ? METHOD_PLAIN : (reader.bKeepZeros ? METHOD_XOR_KEEP_ZEROS : METHOD_XOR);
            result.listPayloads.append({n, nSize, nSize, method, reader.nKey, HelperDecompressor::ALGO_ZLIB, range.sWhere, range.sSlug, info.sType, info.sExtension});
            mapUsed.insert(n, n + nSize);
            n += nSize - 1;
        }

        if (result.bCapped) {
            break;
        }
    }

    return result;
}

HelperPayload::EXTRACT_RESULT HelperPayload::extract(const QString &sFileName, const QList<PAYLOAD> &listPayloads, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct)
{
    EXTRACT_RESULT result = {};
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        result.sError = QString("Cannot open the file");
        return result;
    }

    QSet<QString> setUsed;
    qint64 nTotal = 0;

    for (qint32 i = 0; i < listPayloads.count(); i++) {
        const PAYLOAD &payload = listPayloads.at(i);

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            break;
        }

        if ((payload.nSize > HelperFiles::N_MAX_ENTRY) || (nTotal + payload.nSize > HelperFiles::N_MAX_TOTAL)) {
            result.listLog.append(QString("Skipped the program in %1: too large (%2)").arg(payload.sWhere, HelperFiles::sizeText(payload.nSize)));
            continue;
        }

        QByteArray baStored = file.seek(payload.nOffset) ? file.read(payload.nStoredSize) : QByteArray();
        QByteArray baData;

        if (baStored.size() != payload.nStoredSize) {
            result.listLog.append(QString("Skipped the program in %1: its bytes could not be read").arg(payload.sWhere));
            continue;
        }

        if (payload.method == METHOD_COMPRESSED) {
            HelperDecompressor::decompress(payload.algo, baStored, &baData, N_MAX_DECOMPRESSED);
        } else {
            READER reader = {(const quint8 *)baStored.constData(), payload.nKey, payload.method == METHOD_XOR_KEEP_ZEROS};
            baData.resize(baStored.size());

            for (qint64 n = 0; n < baStored.size(); n++) {
                baData[(qsizetype)n] = (char)reader.u8(n);
            }
        }

        READER check = {(const quint8 *)baData.constData(), 0, false};

        if ((baData.size() != payload.nSize) || !_checkPe(check, 0, baData.size(), nullptr)) {
            result.listLog.append(QString("Skipped the program in %1: it could not be decoded").arg(payload.sWhere));
            continue;
        }

        QString sName = HelperFiles::inertName(QString("payload_%1_%2.%3").arg(i + 1).arg(payload.sSlug, payload.sExtension));

        if (!sName.endsWith(".bin")) {
            sName += QString(".bin");  // a DLL or driver does not start by a click, but the rule is the same for all
        }

        QString sPath = HelperFiles::uniquePath(QDir(sFolder).filePath(sName), &setUsed);

        if (!HelperFiles::writeFile(sPath, baData)) {
            result.sError = QString("Cannot write %1 (a virus scanner may have blocked it)").arg(QDir::toNativeSeparators(sPath));
            return result;
        }

        nTotal += baData.size();
        QString sSha256 = QString::fromLatin1(QCryptographicHash::hash(baData, QCryptographicHash::Sha256).toHex());
        result.listFiles.append({sPath, sSha256, payload});
        result.listLog.append(QString("%1: %2 in %3, %4, at 0x%5").arg(sName, payload.sType, payload.sWhere, methodToString(payload)).arg(payload.nOffset, 0, 16));
    }

    result.bSuccess = !result.listFiles.isEmpty();

    if (!result.bSuccess && result.sError.isEmpty()) {
        result.sError = QString("No hidden program could be extracted");
    }

    return result;
}

bool HelperPayload::isInside(const QList<PAYLOAD> &listPayloads, qint64 nOffset)
{
    for (const PAYLOAD &payload : listPayloads) {
        if ((nOffset >= payload.nOffset) && (nOffset < payload.nOffset + payload.nStoredSize)) {
            return true;
        }
    }

    return false;
}

QString HelperPayload::methodToString(const PAYLOAD &payload)
{
    switch (payload.method) {
        case METHOD_PLAIN: return QString("stored as it is");
        case METHOD_XOR: return QString("XOR 0x%1").arg(payload.nKey, 2, 16, QChar('0')).toUpper().replace("0X", "0x");
        case METHOD_XOR_KEEP_ZEROS: return QString("XOR 0x%1").arg(payload.nKey, 2, 16, QChar('0')).toUpper().replace("0X", "0x") + QString(" (zero bytes kept)");
        case METHOD_COMPRESSED: return QString("compressed, %1").arg(HelperDecompressor::algoToString(payload.algo));
    }

    return QString();
}
