// DiE Helper (fork addition): UPX-specific finishing for "Decompress -> Rebuild": reads the UPX pack header,
// undoes UPX's call/jump filter and relocation encoding in the decompressed stream, then on the rebuilt copy
// rebuilds the import table, restores the original section names and clears the leftover UPX header block.
// Everything comes from data UPX itself stores in its stream ("extra info": original headers, packed
// imports, packed relocations); nothing is executed.
//
// Stream layout (as UPX's own PE unpacker reads it; verified on MSVC x86/x64 EXE and x86 DLL, UPX 5.30):
//   [image from RVAmin] ... [packed imports] ... [packed relocations, 0-terminated][extra info][dword: offset of extra info]
//   extra info = original IMAGE_NT_HEADERS + section table, then dwords: imports offset, ?, relocations offset, ...
#include "helperupx.h"

#include "helperrebuild.h"

#include <QFile>
#include <QMap>
#include <QSet>
#include <algorithm>
#include <cstring>

#include "xpe.h"

static quint32 _readLE32(const unsigned char *p)
{
    return (quint32)p[0] | ((quint32)p[1] << 8) | ((quint32)p[2] << 16) | ((quint32)p[3] << 24);
}

static quint64 _readLE64(const unsigned char *p)
{
    return (quint64)_readLE32(p) | ((quint64)_readLE32(p + 4) << 32);
}

static quint32 _readBE32(const unsigned char *p)
{
    return ((quint32)p[0] << 24) | ((quint32)p[1] << 16) | ((quint32)p[2] << 8) | (quint32)p[3];
}

static quint64 _readBE64(const unsigned char *p)
{
    return ((quint64)_readBE32(p) << 32) | (quint64)_readBE32(p + 4);
}

static void _writeLE32(unsigned char *p, quint32 nValue)
{
    p[0] = (unsigned char)(nValue);
    p[1] = (unsigned char)(nValue >> 8);
    p[2] = (unsigned char)(nValue >> 16);
    p[3] = (unsigned char)(nValue >> 24);
}

static void _writeLE64(unsigned char *p, quint64 nValue)
{
    _writeLE32(p, (quint32)nValue);
    _writeLE32(p + 4, (quint32)(nValue >> 32));
}

static QString _sectionName(const XPE_DEF::IMAGE_SECTION_HEADER &header)
{
    return QString::fromLatin1((const char *)header.Name, (int)strnlen((const char *)header.Name, 8));
}

HelperUpx::PACKINFO HelperUpx::readPackHeader(const QString &sFileName)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }

    return findPackHeader(file.read(0x1000));
}

HelperUpx::PACKINFO HelperUpx::findPackHeader(const QByteArray &baHead)
{
    // pack header: "UPX!" version format method level u_adler c_adler u_len c_len u_file_size filter filter_cto n_mru checksum
    const unsigned char *pHead = (const unsigned char *)baHead.constData();

    auto read = [&](qint64 nOffset) {
        const unsigned char *p = pHead + nOffset;
        PACKINFO result = {};
        result.nOffset = nOffset;
        result.nVersion = p[4];
        result.nFormat = p[5];
        result.nMethod = p[6];
        result.nUncompressedSize = _readLE32(p + 16);
        result.nCompressedSize = _readLE32(p + 20);
        result.nFilter = p[28];
        result.nFilterCto = p[29];
        result.bIsValid = (result.nVersion >= 10) && (result.nUncompressedSize > 0);

        return result;
    };

    const qint32 nMagic = baHead.indexOf("UPX!");

    if ((nMagic >= 0) && (nMagic + 32 <= baHead.size())) {
        const PACKINFO result = read(nMagic);

        if (result.bIsValid) {
            return result;
        }
    }

    // "UPX!" overwritten: the header still has its checksum, the sum of the bytes after "UPX!" modulo 251
    for (qint64 i = 0x40; i + 32 <= baHead.size(); i++) {
        const unsigned char *p = pHead + i;

        // the formats of Windows programs, 32 and 64 bit; the methods NRV2B/D/E (three each), LZMA and deflate
        if ((p[4] < 10) || (p[4] > 32) || ((p[5] != 9) && (p[5] != 36)) || !(((p[6] >= 2) && (p[6] <= 10)) || (p[6] == 14) || (p[6] == 15))) {
            continue;
        }

        quint32 nSum = 0;

        for (qint32 j = 4; j < 31; j++) {
            nSum += p[j];
        }

        PACKINFO result = read(i);

        if (((nSum % 251) == p[31]) && (result.nCompressedSize > 0) && (result.nCompressedSize < result.nUncompressedSize) && (result.nUncompressedSize < 0x40000000)) {
            result.bMagicChanged = true;
            return result;
        }
    }

    return {};
}

HelperUpx::HEADERS HelperUpx::_getHeaders(const QByteArray &baStream)
{
    HEADERS result = {};
    const unsigned char *pData = (const unsigned char *)baStream.constData();
    qint64 nSize = baStream.size();

    if (nSize < 0x200) {
        return result;
    }

    qint64 nNT = _readLE32(pData + nSize - 4);

    if ((nNT <= 0) || (nNT + 0x100 > nSize) || (memcmp(pData + nNT, "PE\0\0", 4) != 0)) {
        return result;
    }

    quint16 nMachine = (quint16)(pData[nNT + 4] | (pData[nNT + 5] << 8));
    quint16 nMagic = (quint16)(pData[nNT + 24] | (pData[nNT + 25] << 8));

    if (!(((nMachine == 0x14c) && (nMagic == 0x10b)) || ((nMachine == 0x8664) && (nMagic == 0x20b)))) {
        return result;
    }

    result.nNT = nNT;
    result.nExtra = nNT;
    result.bIs64 = (nMagic == 0x20b);
    result.nSections = (quint16)(pData[nNT + 6] | (pData[nNT + 7] << 8));
    quint16 nOptionalSize = (quint16)(pData[nNT + 20] | (pData[nNT + 21] << 8));
    result.nSectionTable = nNT + 24 + nOptionalSize;
    result.nWords = result.nSectionTable + (qint64)result.nSections * 40;
    result.nDataDirectory = nNT + 24 + (result.bIs64 ? 112 : 96);
    result.nImageBase = result.bIs64 ? _readLE64(pData + nNT + 24 + 24) : _readLE32(pData + nNT + 24 + 28);
    result.nSizeOfCode = _readLE32(pData + nNT + 24 + 4);
    result.nBaseOfCode = _readLE32(pData + nNT + 24 + 20);
    result.bIsValid = (result.nSections >= 1) && (result.nSections <= 96) && (result.nWords + 4 <= nSize);

    return result;
}

// Ported from DIE-engine dep/XStaticUnpacker/xupx.cpp applyPEFilter() (MIT, hors), the 32-bit PE filters only.
// They follow UPX's filter/ct.h (call-trick) and filter/ctok.h (call-trick with a CTO byte, optional Jcc).
bool HelperUpx::_applyFilter(unsigned char *pData, qint64 nDataSize, quint8 nFilter, quint8 nFilterCto, quint32 nAddValue)
{
    if (nFilter == 0) {
        return true;
    }

    if ((nFilter == 0x14) || (nFilter == 0x16)) {
        for (qint64 i = 0; i < (nDataSize - 5); i++) {
            if ((pData[i] == 0xe8) || ((nFilter == 0x16) && (pData[i] == 0xe9))) {
                _writeLE32(pData + i + 1, _readBE32(pData + i + 1) - (quint32)i - 1 - nAddValue);
                i += 4;
            }
        }
    } else if ((nFilter == 0x24) || (nFilter == 0x26)) {
        quint32 nCto = ((quint32)nFilterCto) << 24;

        for (qint64 i = 0; i < (nDataSize - 5); i++) {
            if (((pData[i] == 0xe8) || ((nFilter == 0x26) && (pData[i] == 0xe9))) && (pData[i + 1] == nFilterCto)) {
                _writeLE32(pData + i + 1, _readBE32(pData + i + 1) - (quint32)i - 1 - nAddValue - nCto);
                i += 4;
            }
        }
    } else if ((nFilter == 0x49) || (nFilter == 0x46) || (nFilter == 0x36)) {
        // 0x49 also handles Jcc (0F 8x); 0x36/0x46 are the same loop without it (UPX's own condition)
        quint32 nCto = ((quint32)nFilterCto) << 24;
        quint32 nLastCall = 0;

        for (qint64 i = 0; i < (nDataSize - 5); i++) {
            bool bMatch = (pData[i] == 0xe8) || (pData[i] == 0xe9);

            if ((!bMatch) && (i > 0) && (9 <= (0x0f & nFilter)) && (nLastCall != (quint32)i) && (pData[i - 1] == 0x0f) && (pData[i] >= 0x80) && (pData[i] <= 0x8f)) {
                bMatch = true;
            }

            if (bMatch && (pData[i + 1] == nFilterCto)) {
                _writeLE32(pData + i + 1, _readBE32(pData + i + 1) - (quint32)i - 1 - nAddValue - nCto);
                i += 4;
                nLastCall = (quint32)i + 1;
            }
        }
    } else {
        return false;  // filter not ported: leave the stream as is
    }

    return true;
}

// UPX's packed relocation list: bytes < 0xF0 are position deltas; 0xFn + le16 is a larger delta (n * 0x10000 + le16),
// with a following le32 if that is 0. The list ends with 0 right before the extra info. Its offset is one of the
// dwords after the section table: take the one whose list ends exactly there.
qint64 HelperUpx::_findRelocList(const QByteArray &baStream, const HEADERS &headers)
{
    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    qint64 nSize = baStream.size();

    for (qint64 w = headers.nWords; (w + 4) <= (nSize - 4); w++) {
        qint64 nCandidate = _readLE32(pStream + w);

        if ((nCandidate <= 0) || (nCandidate >= headers.nExtra)) {
            continue;
        }

        qint64 q = nCandidate;

        while ((q < headers.nExtra) && (pStream[q] != 0)) {
            if (pStream[q] >= 0xf0) {
                if (q + 3 > headers.nExtra) {
                    break;
                }

                bool bLong = ((pStream[q] & 0x0f) * 0x10000 + (pStream[q + 1] | (pStream[q + 2] << 8))) == 0;
                q += bLong ? 7 : 3;
            } else {
                q++;
            }
        }

        if (q == headers.nExtra - 1) {
            return nCandidate;
        }
    }

    return -1;
}

bool HelperUpx::unfilter(QByteArray *pbaStream, qint64 nStreamRVA, const PACKINFO &packInfo, QList<ORIGINAL_SECTION> *pListOriginalSections, QStringList *pListLog)
{
    HEADERS headers = _getHeaders(*pbaStream);

    if (!headers.bIsValid) {
        pListLog->append(QString("UPX: the stream has no UPX extra info (original headers); left as is"));
        return false;
    }

    unsigned char *pStream = (unsigned char *)pbaStream->data();
    qint64 nSize = pbaStream->size();

    if (pListOriginalSections) {
        for (qint32 i = 0; i < headers.nSections; i++) {
            const unsigned char *pSection = pStream + headers.nSectionTable + i * 40;
            ORIGINAL_SECTION section = {};
            section.sName = QString::fromLatin1((const char *)pSection, (int)strnlen((const char *)pSection, 8));
            section.nVirtualSize = _readLE32(pSection + 8);
            section.nVirtualAddress = _readLE32(pSection + 12);
            pListOriginalSections->append(section);
        }
    }

    // 1) call/jump filter over the original code range
    qint64 nCodeOffset = (qint64)headers.nBaseOfCode - nStreamRVA;

    if ((packInfo.nFilter == 0) || (headers.nSizeOfCode == 0) || (nCodeOffset < 0) || (nCodeOffset + headers.nSizeOfCode > nSize)) {
        pListLog->append(QString("UPX: no call/jump filter to undo (filter 0x%1)").arg(packInfo.nFilter, 0, 16));
    } else if (!_applyFilter(pStream + nCodeOffset, headers.nSizeOfCode, packInfo.nFilter, packInfo.nFilterCto, (quint32)nCodeOffset)) {
        pListLog->append(QString("UPX: filter 0x%1 is not supported; call/jump targets in the code stay transformed").arg(packInfo.nFilter, 0, 16));
    } else {
        pListLog->append(QString("UPX: undid call/jump filter 0x%1 (cto 0x%2) over the original code RVA 0x%3..0x%4")
                             .arg(packInfo.nFilter, 0, 16)
                             .arg(packInfo.nFilterCto, 0, 16)
                             .arg(headers.nBaseOfCode, 0, 16)
                             .arg(headers.nBaseOfCode + headers.nSizeOfCode, 0, 16));
    }

    // 2) relocations: UPX stores each relocated address big-endian, relative to ImageBase + RVAmin
    //    (dword for PE32, qword for PE32+). Verified byte-exact on x86 and x64 MSVC builds.
    quint32 nRelocDirRVA = _readLE32(pStream + headers.nDataDirectory + 5 * 8);

    if (nRelocDirRVA) {
        qint64 nRelocStart = _findRelocList(*pbaStream, headers);

        if (nRelocStart > 0) {
            QList<qint64> listPositions = _relocPositions(*pbaStream, headers, nRelocStart);
            quint64 nAdd = headers.nImageBase + (quint64)nStreamRVA;

            for (qint64 nPos : listPositions) {
                if (headers.bIs64) {
                    _writeLE64(pStream + nPos, _readBE64(pStream + nPos) + nAdd);
                } else {
                    _writeLE32(pStream + nPos, _readBE32(pStream + nPos) + (quint32)nAdd);
                }
            }

            pListLog->append(QString("UPX: restored %1 relocated %2-bit address(es)").arg(listPositions.count()).arg(headers.bIs64 ? 64 : 32));
        } else {
            pListLog->append(QString("UPX: relocation list not found; absolute addresses stay in UPX's encoded form"));
        }
    }

    return true;
}

QList<qint64> HelperUpx::_relocPositions(const QByteArray &baStream, const HEADERS &headers, qint64 nRelocStart)
{
    // stream offsets of the relocated addresses (only the list is read: unfilter changes the addresses, not the list)
    QList<qint64> listResult;
    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    qint64 q = nRelocStart;
    qint64 nPos = -4;
    qint32 nWidth = headers.bIs64 ? 8 : 4;

    while ((q < headers.nExtra) && (pStream[q] != 0)) {
        quint8 b = pStream[q];

        if (b < 0xf0) {
            nPos += b;
        } else {
            if (q + 3 > headers.nExtra) {
                break;
            }

            qint64 nDelta = (b & 0x0f) * 0x10000 + (pStream[q + 1] | (pStream[q + 2] << 8));
            q += 2;

            if (nDelta == 0) {
                if (q + 5 > headers.nExtra) {
                    break;
                }

                nDelta = _readLE32(pStream + q + 1);
                q += 4;
            }

            nPos += nDelta;
        }

        q++;

        if ((nPos >= 0) && (nPos + nWidth <= nRelocStart)) {
            listResult.append(nPos);
        }
    }

    return listResult;
}

// As UPX's own unpacker (PeFile::rebuildResources): UPX compresses most resources into the image (their data is back
// at the original place once decompressed) but keeps some uncompressed in its own .rsrc (icons, version info,
// manifest), each with its ORIGINAL RVA in the 4 bytes before the data. Those go back, the icon group gets its count
// back (UPX lowers it to 1; the entries are all still there), and the directory is rebuilt at the original RVA,
// which UPX left empty. Then UPX's .rsrc is unused and can be dropped.
bool HelperUpx::_rebuildResources(XPE *pPE, const QByteArray &baStream, const HEADERS &headers, QStringList *pListLog)
{
    struct LEAF {
        quint32 nType;  // id, or 0x80000000 | index into listNames
        quint32 nName;
        quint32 nLang;
        quint32 nDataRVA;
        quint32 nSize;
        quint32 nCodePage;
    };

    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    quint32 nOrigRVA = _readLE32(pStream + headers.nDataDirectory + 2 * 8);
    quint32 nOrigSize = _readLE32(pStream + headers.nDataDirectory + 2 * 8 + 4);
    XPE_DEF::IMAGE_DATA_DIRECTORY current = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_RESOURCE);

    if (!nOrigRVA || !nOrigSize || !current.VirtualAddress || (current.VirtualAddress == nOrigRVA)) {
        return false;
    }

    XBinary::_MEMORY_MAP memoryMap = pPE->getMemoryMap();
    auto read = [&](quint32 nRVA, qint64 nSize, QByteArray *pbaData) -> bool {
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, nRVA);

        if ((nOffset < 0) || !XBinary::isOffsetAndSizeValid(&memoryMap, nOffset, nSize)) {
            return false;
        }

        *pbaData = pPE->read_array(nOffset, nSize);
        return pbaData->size() == nSize;
    };

    // UPX's directory: three levels (type / name / language), names as length-prefixed UTF-16
    const quint32 nBase = current.VirtualAddress;
    QList<QByteArray> listNames;
    QList<LEAF> listLeaves;
    bool bValid = true;

    auto readEntries = [&](quint32 nDirOffset, QList<QPair<quint32, quint32>> *pList) {
        QByteArray baHeader;

        if (!read(nBase + nDirOffset, 16, &baHeader)) {
            bValid = false;
            return;
        }

        qint32 nCount = (quint16)_readLE32((const unsigned char *)baHeader.constData() + 12) + (quint16)(_readLE32((const unsigned char *)baHeader.constData() + 12) >> 16);
        QByteArray baEntries;

        if ((nCount > 4096) || !read(nBase + nDirOffset + 16, (qint64)nCount * 8, &baEntries)) {
            bValid = false;
            return;
        }

        for (qint32 i = 0; i < nCount; i++) {
            quint32 nId = _readLE32((const unsigned char *)baEntries.constData() + i * 8);
            quint32 nTarget = _readLE32((const unsigned char *)baEntries.constData() + i * 8 + 4);

            if (nId & 0x80000000) {
                QByteArray baLength;

                if (!read(nBase + (nId & 0x7FFFFFFF), 2, &baLength)) {
                    bValid = false;
                    return;
                }

                QByteArray baName;
                qint32 nChars = (quint8)baLength.at(0) | ((quint8)baLength.at(1) << 8);

                if (!read(nBase + (nId & 0x7FFFFFFF), 2 + nChars * 2, &baName)) {
                    bValid = false;
                    return;
                }

                nId = 0x80000000 | (quint32)listNames.count();
                listNames.append(baName);
            }

            pList->append(qMakePair(nId, nTarget));
        }
    };

    QList<QPair<quint32, quint32>> listTypes;
    qint32 nDirectories = 0;
    readEntries(0, &listTypes);

    for (qint32 t = 0; bValid && (t < listTypes.count()); t++) {
        QList<QPair<quint32, quint32>> listItems;
        readEntries(listTypes.at(t).second & 0x7FFFFFFF, &listItems);

        for (qint32 n = 0; bValid && (n < listItems.count()); n++) {
            QList<QPair<quint32, quint32>> listLangs;
            readEntries(listItems.at(n).second & 0x7FFFFFFF, &listLangs);

            // a crafted directory can point at itself: real programs stay far below these numbers
            if ((++nDirectories > 65536) || (listLeaves.count() > 65536) || (listNames.count() > 65536)) {
                bValid = false;
            }

            for (qint32 l = 0; bValid && (l < listLangs.count()); l++) {
                QByteArray baEntry;

                if (!read(nBase + listLangs.at(l).second, 16, &baEntry)) {
                    bValid = false;
                    break;
                }

                const unsigned char *pEntry = (const unsigned char *)baEntry.constData();
                listLeaves.append({listTypes.at(t).first, listItems.at(n).first, listLangs.at(l).first, _readLE32(pEntry), _readLE32(pEntry + 4), _readLE32(pEntry + 8)});
            }
        }
    }

    if (!bValid || listLeaves.isEmpty()) {
        pListLog->append(QString("UPX: the resource directory could not be read; UPX's own one is kept"));
        return false;
    }

    // the data UPX kept in its own section goes back to its original place
    const quint32 nOrigEnd = nOrigRVA + nOrigSize;
    QList<QPair<quint32, QByteArray>> listWrites;  // RVA, data
    qint32 nMoved = 0;

    for (LEAF &leaf : listLeaves) {
        if ((leaf.nDataRVA >= nOrigRVA) && (leaf.nDataRVA + leaf.nSize <= nOrigEnd)) {
            continue;  // compressed by UPX: already back in place
        }

        QByteArray baData;
        QByteArray baOrigin;

        if (!read(leaf.nDataRVA - 4, 4, &baOrigin) || !read(leaf.nDataRVA, leaf.nSize, &baData)) {
            bValid = false;
            break;
        }

        quint32 nOrigin = _readLE32((const unsigned char *)baOrigin.constData());

        if ((nOrigin < nOrigRVA) || (nOrigin + leaf.nSize > nOrigEnd)) {
            bValid = false;  // not UPX's layout: leave the resources as they are
            break;
        }

        if ((leaf.nType == 14) && (baData.size() >= 6)) {  // RT_GROUP_ICON: the count of the entries that follow
            quint16 nEntries = (quint16)((baData.size() - 6) / 14);
            baData[4] = (char)(nEntries & 0xFF);
            baData[5] = (char)(nEntries >> 8);
        }

        listWrites.append(qMakePair(nOrigin, baData));
        leaf.nDataRVA = nOrigin;
        nMoved++;
    }

    if (!bValid) {
        pListLog->append(QString("UPX: resources not in UPX's layout; UPX's own directory is kept"));
        return false;
    }

    // the new directory: all tables (types, then each type's names, then each name's languages), then the data
    // entries, then the names; it must end before the first resource's data
    QList<quint32> listTypeIds;
    QMap<quint32, QList<quint32>> mapNames;                 // type -> names, in order
    QMap<QPair<quint32, quint32>, QList<qint32>> mapLangs;  // (type, name) -> leaf indexes

    for (qint32 i = 0; i < listLeaves.count(); i++) {
        const LEAF &leaf = listLeaves.at(i);

        if (!listTypeIds.contains(leaf.nType)) {
            listTypeIds.append(leaf.nType);
        }

        if (!mapNames[leaf.nType].contains(leaf.nName)) {
            mapNames[leaf.nType].append(leaf.nName);
        }

        mapLangs[qMakePair(leaf.nType, leaf.nName)].append(i);
    }

    quint32 nTables = 16 + 8 * listTypeIds.count();

    for (quint32 nType : listTypeIds) {
        nTables += 16 + 8 * mapNames.value(nType).count();

        for (quint32 nName : mapNames.value(nType)) {
            nTables += 16 + 8 * mapLangs.value(qMakePair(nType, nName)).count();
        }
    }

    quint32 nDataEntries = nTables;
    quint32 nStrings = nDataEntries + 16 * listLeaves.count();
    QByteArray baTree(nStrings, '\0');
    QMap<quint32, quint32> mapNameOffset;

    for (qint32 i = 0; i < listNames.count(); i++) {
        if (baTree.size() % 2) {
            baTree.append('\0');
        }

        mapNameOffset.insert(0x80000000 | (quint32)i, (quint32)baTree.size());
        baTree.append(listNames.at(i));
    }

    quint32 nFirstData = 0xFFFFFFFF;

    for (const LEAF &leaf : listLeaves) {
        nFirstData = qMin(nFirstData, leaf.nDataRVA);
    }

    if (nOrigRVA + (quint32)baTree.size() > nFirstData) {
        pListLog->append(QString("UPX: the rebuilt resource directory (0x%1 bytes) would overlap the resource data; UPX's own one is kept").arg(baTree.size(), 0, 16));
        return false;
    }

    unsigned char *p = (unsigned char *)baTree.data();
    quint32 nNextTable = 0;
    quint32 nNextEntry = nDataEntries;
    auto idOf = [&](quint32 nId) { return (nId & 0x80000000) ? (0x80000000 | mapNameOffset.value(nId)) : nId; };
    auto writeTable = [&](quint32 nAt, const QList<quint32> &listIds, const QList<quint32> &listTargets) {
        qint32 nNamed = 0;

        for (quint32 nId : listIds) {
            nNamed += (nId & 0x80000000) ? 1 : 0;
        }

        _writeLE32(p + nAt + 12, (quint32)nNamed | ((quint32)(listIds.count() - nNamed) << 16));

        for (qint32 i = 0; i < listIds.count(); i++) {
            _writeLE32(p + nAt + 16 + i * 8, idOf(listIds.at(i)));
            _writeLE32(p + nAt + 16 + i * 8 + 4, listTargets.at(i));
        }
    };

    // tables in order: root, then per type its name table, then per name its language table
    const quint32 nRoot = nNextTable;
    nNextTable += 16 + 8 * listTypeIds.count();
    QList<quint32> listTypeTargets;

    for (quint32 nType : listTypeIds) {
        const quint32 nNameTable = nNextTable;
        const QList<quint32> &listNameIds = mapNames[nType];
        nNextTable += 16 + 8 * listNameIds.count();
        listTypeTargets.append(0x80000000 | nNameTable);
        QList<quint32> listNameTargets;

        for (quint32 nName : listNameIds) {
            const quint32 nLangTable = nNextTable;
            const QList<qint32> &listIndexes = mapLangs[qMakePair(nType, nName)];
            nNextTable += 16 + 8 * listIndexes.count();
            listNameTargets.append(0x80000000 | nLangTable);
            QList<quint32> listLangIds;
            QList<quint32> listLangTargets;

            for (qint32 nIndex : listIndexes) {
                const LEAF &leaf = listLeaves.at(nIndex);
                _writeLE32(p + nNextEntry, leaf.nDataRVA);
                _writeLE32(p + nNextEntry + 4, leaf.nSize);
                _writeLE32(p + nNextEntry + 8, leaf.nCodePage);
                listLangIds.append(leaf.nLang);
                listLangTargets.append(nNextEntry);
                nNextEntry += 16;
            }

            writeTable(nLangTable, listLangIds, listLangTargets);
        }

        writeTable(nNameTable, listNameIds, listNameTargets);
    }

    writeTable(nRoot, listTypeIds, listTypeTargets);

    // everything checked: write the moved data and the directory
    listWrites.append(qMakePair(nOrigRVA, baTree));

    for (const QPair<quint32, QByteArray> &write : listWrites) {
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, write.first);

        if ((nOffset < 0) || !XBinary::isOffsetAndSizeValid(&memoryMap, nOffset, write.second.size())) {
            pListLog->append(QString("UPX: the original resource area is not in the file; UPX's own directory is kept"));
            return false;
        }
    }

    for (const QPair<quint32, QByteArray> &write : listWrites) {
        pPE->write_array(XBinary::relAddressToOffset(&memoryMap, write.first), write.second);
    }

    XPE_DEF::IMAGE_DATA_DIRECTORY directory = {nOrigRVA, nOrigSize};
    pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_RESOURCE, &directory);
    pListLog->append(QString("UPX: resources back in place: %1 resource(s), %2 moved out of UPX's own section, directory rebuilt at RVA 0x%3")
                         .arg(listLeaves.count())
                         .arg(nMoved)
                         .arg(nOrigRVA, 0, 16));

    return true;
}

void HelperUpx::_restoreDirectories(XPE *pPE, const QByteArray &baStream, const HEADERS &headers, QStringList *pListLog)
{
    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    XBinary::_MEMORY_MAP memoryMap = pPE->getMemoryMap();
    QStringList listRestored;

    // exports: UPX moves a DLL's export table into its own section and leaves the original area empty; as its own
    // unpacker (PeFile::rebuildExports) the table goes back to the original RVA, its internal pointers moved with it
    quint32 nExportRVA = _readLE32(pStream + headers.nDataDirectory);
    quint32 nExportSize = _readLE32(pStream + headers.nDataDirectory + 4);
    XPE_DEF::IMAGE_DATA_DIRECTORY current = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT);

    if (nExportRVA && (nExportSize >= 40) && current.VirtualAddress && (current.VirtualAddress != nExportRVA)) {
        qint64 nFrom = XBinary::relAddressToOffset(&memoryMap, current.VirtualAddress);
        qint64 nTo = XBinary::relAddressToOffset(&memoryMap, nExportRVA);

        if ((nFrom >= 0) && (nTo >= 0) && XBinary::isOffsetAndSizeValid(&memoryMap, nFrom, nExportSize) && XBinary::isOffsetAndSizeValid(&memoryMap, nTo, nExportSize)) {
            QByteArray baExport = pPE->read_array(nFrom, nExportSize);
            unsigned char *p = (unsigned char *)baExport.data();
            quint32 nStart = current.VirtualAddress;
            quint32 nEnd = nStart + nExportSize;
            qint64 nDelta = (qint64)nExportRVA - (qint64)nStart;
            auto move = [&](qint64 nAt) {
                // an RVA that points inside the moved block moves with it (code RVAs and anything outside stay)
                if ((nAt >= 0) && (nAt + 4 <= baExport.size())) {
                    quint32 nValue = _readLE32(p + nAt);

                    if ((nValue >= nStart) && (nValue < nEnd)) {
                        _writeLE32(p + nAt, (quint32)(nValue + nDelta));
                    }
                }
            };
            quint32 nFunctions = _readLE32(p + 20);
            quint32 nNames = _readLE32(p + 24);
            qint64 nFunctionsAt = (qint64)_readLE32(p + 28) - nStart;
            qint64 nNamesAt = (qint64)_readLE32(p + 32) - nStart;

            // the arrays first (their positions are read before the header fields move)
            for (quint32 i = 0; (nNamesAt >= 0) && (i < nNames) && (nNamesAt + (i + 1) * 4 <= baExport.size()); i++) {
                move(nNamesAt + i * 4);
            }

            for (quint32 i = 0; (nFunctionsAt >= 0) && (i < nFunctions) && (nFunctionsAt + (i + 1) * 4 <= baExport.size()); i++) {
                move(nFunctionsAt + i * 4);  // forwarder strings live in the block
            }

            move(12);  // Name
            move(28);  // AddressOfFunctions
            move(32);  // AddressOfNames
            move(36);  // AddressOfNameOrdinals

            pPE->write_array(nTo, baExport);
            XPE_DEF::IMAGE_DATA_DIRECTORY directory = {nExportRVA, nExportSize};
            pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT, &directory);
            listRestored.append(QString("exports (RVA 0x%1)").arg(nExportRVA, 0, 16));
        }
    }

    // load config: UPX keeps a copy for its stub; the original is still in the image at its own place
    quint32 nLoadConfigRVA = _readLE32(pStream + headers.nDataDirectory + 10 * 8);
    quint32 nLoadConfigSize = _readLE32(pStream + headers.nDataDirectory + 10 * 8 + 4);
    current = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);

    if (nLoadConfigRVA && (current.VirtualAddress != nLoadConfigRVA)) {
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, nLoadConfigRVA);

        if ((nOffset >= 0) && XBinary::isOffsetAndSizeValid(&memoryMap, nOffset, qMax<quint32>(nLoadConfigSize, 4)) &&
            (_readLE32((const unsigned char *)pPE->read_array(nOffset, 4).constData()) != 0)) {  // its first field is its size
            XPE_DEF::IMAGE_DATA_DIRECTORY directory = {nLoadConfigRVA, nLoadConfigSize};
            pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, &directory);
            listRestored.append(QString("load config (RVA 0x%1)").arg(nLoadConfigRVA, 0, 16));
        }
    }

    if (!listRestored.isEmpty()) {
        pListLog->append(QString("UPX: moved back to their original place: %1").arg(listRestored.join(", ")));
    }
}

bool HelperUpx::_rebuildRelocs(XPE *pPE, const QByteArray &baStream, qint64 nStreamRVA, const HEADERS &headers, QStringList *pListLog)
{
    // as UPX's own unpacker (PeFile::rebuildRelocs): the standard base relocation blocks written back at the
    // ORIGINAL directory, from the list UPX keeps. Without this the copy keeps the stub's few entries while ASLR
    // still moves it, and its absolute addresses would point into the wrong image.
    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    quint32 nDirRVA = _readLE32(pStream + headers.nDataDirectory + 5 * 8);
    quint32 nDirSize = _readLE32(pStream + headers.nDataDirectory + 5 * 8 + 4);
    XPE_DEF::IMAGE_DATA_DIRECTORY directory = {};

    if ((nDirRVA == 0) || (nDirSize == 0)) {
        // the original had no relocations: the stub's own must not stay
        pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_BASERELOC, &directory);
        return true;
    }

    XBinary::_MEMORY_MAP memoryMap = pPE->getMemoryMap();
    qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, nDirRVA);
    QByteArray baBlocks;

    if (nDirSize == 8) {
        // an empty table some DLLs carry (UPX writes it back the same way)
        baBlocks = QByteArray("\0\0\0\0\x08\0\0\0", 8);
    } else {
        qint64 nRelocStart = _findRelocList(baStream, headers);

        if (nRelocStart <= 0) {
            pListLog->append(QString("UPX: relocation list not found; the relocation table was not rebuilt"));
            return false;
        }

        QList<quint32> listRVAs;

        for (qint64 nPos : _relocPositions(baStream, headers, nRelocStart)) {
            listRVAs.append((quint32)(nStreamRVA + nPos));
        }

        std::sort(listRVAs.begin(), listRVAs.end());
        listRVAs.erase(std::unique(listRVAs.begin(), listRVAs.end()), listRVAs.end());
        quint16 nType = headers.bIs64 ? 10 : 3;  // IMAGE_REL_BASED_DIR64 / HIGHLOW

        for (qint32 i = 0; i < listRVAs.count();) {
            quint32 nPage = listRVAs.at(i) & ~0xFFFu;
            qint32 j = i;

            while ((j < listRVAs.count()) && ((listRVAs.at(j) & ~0xFFFu) == nPage)) {
                j++;
            }

            qint32 nEntries = j - i;
            qint32 nPadded = nEntries + (nEntries & 1);  // blocks stay 4-byte aligned: an odd count gets one ABSOLUTE entry
            QByteArray baBlock(8 + nPadded * 2, '\0');
            _writeLE32((unsigned char *)baBlock.data(), nPage);
            _writeLE32((unsigned char *)baBlock.data() + 4, (quint32)baBlock.size());

            for (qint32 k = 0; k < nEntries; k++) {
                quint16 nEntry = (quint16)((nType << 12) | (listRVAs.at(i + k) & 0xFFF));
                baBlock[8 + k * 2] = (char)(nEntry & 0xFF);
                baBlock[8 + k * 2 + 1] = (char)(nEntry >> 8);
            }

            baBlocks.append(baBlock);
            i = j;
        }
    }

    if ((nOffset < 0) || baBlocks.isEmpty() || !XBinary::isOffsetAndSizeValid(&memoryMap, nOffset, baBlocks.size())) {
        pListLog->append(QString("UPX: the original relocation area RVA 0x%1 is not in the file; the relocation table was not rebuilt").arg(nDirRVA, 0, 16));
        return false;
    }

    pPE->write_array(nOffset, baBlocks);
    directory.VirtualAddress = nDirRVA;
    directory.Size = (quint32)baBlocks.size();
    pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_BASERELOC, &directory);
    pListLog->append(QString("UPX: rebuilt the relocation table in place (RVA 0x%1, 0x%2 bytes)").arg(nDirRVA, 0, 16).arg(baBlocks.size(), 0, 16));

    return true;
}

// UPX's packed import list (offset = first dword after the section table), per DLL:
//   le32 DLL name offset (into the PACKED file's own import section), le32 IAT RVA (relative to RVAmin),
//   entries: 0x01 name\0 | 0xFF le16 ordinal, ..., 0x00 ; the list ends with a 0 name offset.
// Rebuilt as a new ".idata" section whose descriptors keep the ORIGINAL IAT addresses (FirstThunk), so code
// that calls through the IAT still points at the right slots; the IAT slots get the import-by-name thunks.
bool HelperUpx::_rebuildImports(const QString &sRebuiltFile, const QString &sPackedFile, const QByteArray &baStream, qint64 nStreamRVA, const HEADERS &headers,
                                QStringList *pListLog)
{
    using ENTRY = IMPORT_ENTRY;
    using DLL = IMPORT_DLL;

    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    qint64 nImports = _readLE32(pStream + headers.nWords);

    if ((nImports <= 0) || (nImports >= headers.nExtra)) {
        pListLog->append(QString("UPX: no packed import list"));
        return false;
    }

    // DLL names live in the packed file's import section
    QByteArray baPackedImports;
    {
        QFile filePacked(sPackedFile);

        if (!filePacked.open(QIODevice::ReadOnly)) {
            return false;
        }

        XPE pePacked(&filePacked);
        XBinary::_MEMORY_MAP memoryMap = pePacked.getMemoryMap();
        XPE_DEF::IMAGE_DATA_DIRECTORY directory = pePacked.getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IMPORT);
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, directory.VirtualAddress);

        if (nOffset < 0) {
            return false;
        }

        baPackedImports = pePacked.read_array(nOffset, 0x10000);
    }

    QList<DLL> listDlls;
    qint64 q = nImports;

    while ((q + 8 <= headers.nExtra) && (_readLE32(pStream + q) != 0)) {
        DLL dll = {};
        quint32 nNameOffset = _readLE32(pStream + q);
        dll.nIAT = _readLE32(pStream + q + 4) + (quint32)nStreamRVA;
        q += 8;

        if (nNameOffset < (quint32)baPackedImports.size()) {
            dll.baName = QByteArray(baPackedImports.constData() + nNameOffset);
        }

        while ((q < headers.nExtra) && (pStream[q] != 0)) {
            ENTRY entry = {};

            if (pStream[q] == 0x01) {
                entry.baName = QByteArray((const char *)pStream + q + 1);
                q += 1 + entry.baName.size() + 1;
            } else if (pStream[q] == 0xff) {
                entry.bOrdinal = true;
                entry.nOrdinal = (quint16)(pStream[q + 1] | (pStream[q + 2] << 8));
                q += 3;
            } else {
                pListLog->append(QString("UPX: unknown import entry type 0x%1; imports not rebuilt").arg(pStream[q], 0, 16));
                return false;
            }

            dll.listEntries.append(entry);
        }

        q++;  // entries terminator

        if (dll.baName.isEmpty() || dll.listEntries.isEmpty()) {
            pListLog->append(QString("UPX: malformed import list; imports not rebuilt"));
            return false;
        }

        listDlls.append(dll);
    }

    if (listDlls.isEmpty()) {
        return false;
    }

    QFile file(sRebuiltFile);

    if (!file.open(QIODevice::ReadWrite)) {
        return false;
    }

    XPE pe(&file);
    qint32 nPtr = headers.bIs64 ? 8 : 4;

    if (_rebuildImportsInPlace(&pe, baStream, nStreamRVA, headers, listDlls, pListLog)) {
        file.close();
        return true;
    }

    quint32 nSectionAlignment = qMax<quint32>(pe.getOptionalHeader_SectionAlignment(), 1);
    quint32 nNewRVA = ((pe.getOptionalHeader_SizeOfImage() + nSectionAlignment - 1) / nSectionAlignment) * nSectionAlignment;

    // layout of the new section: descriptors | OFT arrays | hint/name entries | DLL names
    qint32 nDescriptors = (listDlls.count() + 1) * 20;
    qint32 nThunks = 0;

    for (const DLL &dll : listDlls) {
        nThunks += (dll.listEntries.count() + 1) * nPtr;
    }

    QByteArray baSection(nDescriptors + nThunks, 0);
    QList<QList<quint64>> listThunkValues;
    qint32 nThunkOffset = nDescriptors;

    for (qint32 i = 0; i < listDlls.count(); i++) {
        const DLL &dll = listDlls.at(i);
        QList<quint64> listValues;

        for (const ENTRY &entry : dll.listEntries) {
            quint64 nValue = 0;

            if (entry.bOrdinal) {
                nValue = (headers.bIs64 ? 0x8000000000000000ULL : 0x80000000ULL) | entry.nOrdinal;
            } else {
                if (baSection.size() % 2) {
                    baSection.append('\0');
                }

                nValue = nNewRVA + baSection.size();
                baSection.append(QByteArray(2, '\0'));  // hint 0
                baSection.append(entry.baName);
                baSection.append('\0');
            }

            listValues.append(nValue);
        }

        unsigned char *pDescriptor = (unsigned char *)baSection.data() + i * 20;
        _writeLE32(pDescriptor + 0, nNewRVA + nThunkOffset);  // OriginalFirstThunk
        _writeLE32(pDescriptor + 16, dll.nIAT);               // FirstThunk: the ORIGINAL IAT slot

        for (qint32 j = 0; j < listValues.count(); j++) {
            if (headers.bIs64) {
                _writeLE64((unsigned char *)baSection.data() + nThunkOffset + j * nPtr, listValues.at(j));
            } else {
                _writeLE32((unsigned char *)baSection.data() + nThunkOffset + j * nPtr, (quint32)listValues.at(j));
            }
        }

        nThunkOffset += (listValues.count() + 1) * nPtr;
        listThunkValues.append(listValues);
    }

    for (qint32 i = 0; i < listDlls.count(); i++) {
        _writeLE32((unsigned char *)baSection.data() + i * 20 + 12, nNewRVA + baSection.size());  // Name
        baSection.append(listDlls.at(i).baName);
        baSection.append('\0');
    }

    // add the section by hand (append raw data + one more section header in the free header space):
    // the rebuilt copy has no overlay, so this is a plain append
    {
        quint32 nFileAlignment = qMax<quint32>(pe.getOptionalHeader_FileAlignment(), 1);
        quint16 nNumberOfSections = pe.getFileHeader_NumberOfSections();
        qint64 nHeaderOffset = pe.getSectionsTableOffset() + (qint64)nNumberOfSections * 40;
        QList<XPE_DEF::IMAGE_SECTION_HEADER> listCurrent = pe.getSectionHeaders();
        qint64 nFirstRaw = pe.getOptionalHeader_SizeOfHeaders();

        for (const XPE_DEF::IMAGE_SECTION_HEADER &current : listCurrent) {
            if (current.PointerToRawData && (current.PointerToRawData < nFirstRaw)) {
                nFirstRaw = current.PointerToRawData;
            }
        }

        if (nHeaderOffset + 40 > nFirstRaw) {
            pListLog->append(QString("UPX: no room for another section header; imports not rebuilt"));
            return false;
        }

        qint64 nRawOffset = ((file.size() + nFileAlignment - 1) / nFileAlignment) * nFileAlignment;
        qint64 nRawSize = ((baSection.size() + nFileAlignment - 1) / nFileAlignment) * nFileAlignment;
        QByteArray baRaw = baSection;
        baRaw.append(QByteArray(nRawSize - baSection.size(), '\0'));

        file.resize(nRawOffset);
        file.seek(nRawOffset);
        file.write(baRaw);

        XPE_DEF::IMAGE_SECTION_HEADER header = {};
        memcpy(header.Name, ".idata", 6);
        header.Misc.VirtualSize = baSection.size();
        header.VirtualAddress = nNewRVA;
        header.SizeOfRawData = (quint32)nRawSize;
        header.PointerToRawData = (quint32)nRawOffset;
        header.Characteristics = 0xC0000040;  // initialized data, RW

        file.seek(nHeaderOffset);
        file.write((const char *)&header, sizeof(header));

        XPE peHeaders(&file);
        peHeaders.setFileHeader_NumberOfSections(nNumberOfSections + 1);
        peHeaders.setOptionalHeader_SizeOfImage(((nNewRVA + baSection.size() + nSectionAlignment - 1) / nSectionAlignment) * nSectionAlignment);
    }

    // point the directories at the new table and fill the original IAT slots
    XPE peNew(&file);
    XPE_DEF::IMAGE_DATA_DIRECTORY directoryImport = {};
    directoryImport.VirtualAddress = nNewRVA;
    directoryImport.Size = nDescriptors;
    peNew.setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IMPORT, &directoryImport);

    XPE_DEF::IMAGE_DATA_DIRECTORY directoryIAT = {};
    directoryIAT.VirtualAddress = _readLE32(pStream + headers.nDataDirectory + 12 * 8);
    directoryIAT.Size = _readLE32(pStream + headers.nDataDirectory + 12 * 8 + 4);
    peNew.setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IAT, &directoryIAT);

    XBinary::_MEMORY_MAP memoryMap = peNew.getMemoryMap();
    qint32 nFunctions = 0;

    for (qint32 i = 0; i < listDlls.count(); i++) {
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, listDlls.at(i).nIAT);

        if (nOffset < 0) {
            continue;
        }

        QByteArray baIAT((listThunkValues.at(i).count() + 1) * nPtr, 0);

        for (qint32 j = 0; j < listThunkValues.at(i).count(); j++) {
            if (headers.bIs64) {
                _writeLE64((unsigned char *)baIAT.data() + j * nPtr, listThunkValues.at(i).at(j));
            } else {
                _writeLE32((unsigned char *)baIAT.data() + j * nPtr, (quint32)listThunkValues.at(i).at(j));
            }
        }

        peNew.write_array(nOffset, baIAT);
        nFunctions += listThunkValues.at(i).count();
    }

    QStringList listNames;

    for (const DLL &dll : listDlls) {
        listNames.append(QString("%1 (%2)").arg(QString::fromLatin1(dll.baName)).arg(dll.listEntries.count()));
    }

    pListLog->append(QString("UPX: rebuilt imports: %1 function(s) from %2 DLL(s) [%3]; IAT at the original addresses")
                         .arg(nFunctions)
                         .arg(listDlls.count())
                         .arg(listNames.join(", ")));

    file.close();

    return true;
}

// As UPX's own unpacker (PeFile::rebuildImports): the import table goes back where it was. The original import
// directory comes from the stored headers; the dword after the import list offset is where UPX wants the names
// (DLL names first, then each function's hint/name entry). Descriptors keep the fields that survived in the image
// (OriginalFirstThunk, ...): only Name and FirstThunk are written, as UPX does. Without a names position the names
// go where the image already points (the descriptor's Name, the IAT's hint/name RVAs).
bool HelperUpx::_rebuildImportsInPlace(XPE *pPE, const QByteArray &baStream, qint64 nStreamRVA, const HEADERS &headers, const QList<IMPORT_DLL> &listDlls,
                                       QStringList *pListLog)
{
    if ((qint64)headers.nWords + 8 > baStream.size()) {
        return false;
    }

    const unsigned char *pStream = (const unsigned char *)baStream.constData();
    quint32 nDirRVA = _readLE32(pStream + headers.nDataDirectory + 1 * 8);
    quint32 nDirSize = _readLE32(pStream + headers.nDataDirectory + 1 * 8 + 4);
    quint32 nNamesPos = _readLE32(pStream + headers.nWords + 4);

    if ((nDirRVA == 0) || (nDirSize <= 20)) {
        return false;
    }

    XBinary::_MEMORY_MAP memoryMap = pPE->getMemoryMap();
    auto offsetOf = [&](quint64 nRVA, qint64 nSize) -> qint64 {
        qint64 nOffset = (nRVA < 0xFFFFFFFFULL) ? XBinary::relAddressToOffset(&memoryMap, (qint64)nRVA) : -1;
        return ((nOffset >= 0) && XBinary::isOffsetAndSizeValid(&memoryMap, nOffset, nSize)) ? nOffset : -1;
    };
    auto readPtr = [&](quint32 nRVA, qint32 nWidth, quint64 *pnValue) -> bool {
        qint64 nOffset = offsetOf(nRVA, nWidth);

        if (nOffset < 0) {
            return false;
        }

        QByteArray ba = pPE->read_array(nOffset, nWidth);
        *pnValue = (nWidth == 8) ? _readLE64((const unsigned char *)ba.constData()) : _readLE32((const unsigned char *)ba.constData());
        return true;
    };

    qint32 nPtr = headers.bIs64 ? 8 : 4;
    quint64 nOrdinalFlag = headers.bIs64 ? 0x8000000000000000ULL : 0x80000000ULL;
    quint32 nNames = nNamesPos ? (nNamesPos + (quint32)nStreamRVA) : 0;  // the same base as the IAT RVAs in the list
    quint32 nDllNamesSize = 0;

    for (const IMPORT_DLL &dll : listDlls) {
        nDllNamesSize += dll.baName.size() + 1;
    }

    nDllNamesSize = (nDllNamesSize + 1) & ~1u;

    // every write is checked first: nothing is changed unless the whole table fits
    QList<QPair<qint64, QByteArray>> listWrites;
    bool bValid = (offsetOf(nDirRVA, (qint64)(listDlls.count() + 1) * 20) >= 0);
    auto addWrite = [&](quint64 nRVA, const QByteArray &baData) {
        qint64 nOffset = offsetOf(nRVA, baData.size());
        bValid = bValid && (nOffset >= 0);
        listWrites.append(qMakePair(nOffset, baData));
    };
    auto bytesOf = [](quint64 nValue, qint32 nWidth) {
        QByteArray ba(nWidth, '\0');

        if (nWidth == 8) {
            _writeLE64((unsigned char *)ba.data(), nValue);
        } else {
            _writeLE32((unsigned char *)ba.data(), (quint32)nValue);
        }

        return ba;
    };

    quint32 nDllName = nNames;
    quint32 nFuncName = nNames + nDllNamesSize;
    const quint32 nFuncStart = nFuncName;
    qint32 nFunctions = 0;

    for (qint32 i = 0; bValid && (i < listDlls.count()); i++) {
        const IMPORT_DLL &dll = listDlls.at(i);
        quint32 nDescriptor = nDirRVA + i * 20;

        if (nNames) {
            addWrite(nDllName, dll.baName + QByteArray(1, '\0'));
            addWrite(nDescriptor + 12, bytesOf(nDllName, 4));
            nDllName += dll.baName.size() + 1;
        } else {
            quint64 nOldName = 0;
            bValid = bValid && readPtr(nDescriptor + 12, 4, &nOldName) && nOldName;
            addWrite(nOldName, dll.baName + QByteArray(1, '\0'));
        }

        addWrite(nDescriptor + 16, bytesOf(dll.nIAT, 4));
        QByteArray baIAT;

        for (qint32 j = 0; j < dll.listEntries.count(); j++) {
            const IMPORT_ENTRY &entry = dll.listEntries.at(j);
            quint64 nValue = 0;

            if (entry.bOrdinal) {
                nValue = nOrdinalFlag | entry.nOrdinal;
            } else if (nNames) {
                if ((nFuncName - nFuncStart) & 1) {
                    nFuncName -= 1;  // hint/name entries start 2-aligned: the hint's first byte takes the previous NUL
                }

                addWrite(nFuncName + 2, entry.baName + QByteArray(1, '\0'));  // the hint stays as it is in the image
                nValue = nFuncName;
                nFuncName += 2 + entry.baName.size() + 1;
            } else {
                bValid = bValid && readPtr(dll.nIAT + j * nPtr, nPtr, &nValue) && nValue && !(nValue & nOrdinalFlag);
                addWrite(nValue + 2, entry.baName + QByteArray(1, '\0'));
            }

            baIAT.append(bytesOf(nValue, nPtr));
        }

        baIAT.append(QByteArray(nPtr, '\0'));
        addWrite(dll.nIAT, baIAT);
        nFunctions += dll.listEntries.count();
    }

    if (!bValid) {
        pListLog->append(QString("UPX: the original import area RVA 0x%1 does not fit the file; imports rebuilt in a new section instead").arg(nDirRVA, 0, 16));
        return false;
    }

    for (const QPair<qint64, QByteArray> &write : listWrites) {
        pPE->write_array(write.first, write.second);
    }

    XPE_DEF::IMAGE_DATA_DIRECTORY directory = {};
    directory.VirtualAddress = nDirRVA;
    directory.Size = nDirSize;
    pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IMPORT, &directory);
    directory.VirtualAddress = _readLE32(pStream + headers.nDataDirectory + 12 * 8);
    directory.Size = _readLE32(pStream + headers.nDataDirectory + 12 * 8 + 4);
    pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_IAT, &directory);
    directory = {};
    pPE->setOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, &directory);  // bindings are stale

    QStringList listNames;

    for (const IMPORT_DLL &dll : listDlls) {
        listNames.append(QString("%1 (%2)").arg(QString::fromLatin1(dll.baName)).arg(dll.listEntries.count()));
    }

    pListLog->append(QString("UPX: rebuilt imports in place: %1 function(s) from %2 DLL(s) [%3]; import table at the original RVA 0x%4")
                         .arg(nFunctions)
                         .arg(listDlls.count())
                         .arg(listNames.join(", "))
                         .arg(nDirRVA, 0, 16));

    return true;
}

static quint32 _alignUp(quint32 nValue, quint32 nAlignment)
{
    return nAlignment ? ((nValue + nAlignment - 1) / nAlignment) * nAlignment : nValue;
}

bool HelperUpx::_splitIntoOriginalSections(XPE *pPE, const QByteArray &baStream, const HEADERS &headers, QStringList *pListLog)
{
    // The rebuild puts the whole image into UPX's first section (UPX0 and the spill-over after it): one big section
    // instead of .text/.rdata/.data/... That hides the original layout (names, flags, per-section entropy, and a
    // packer layer inside). UPX keeps the original section table in its stream, so the merged range is cut back
    // into those sections when the rebuilt sections map file offsets to RVAs linearly (they do, by construction).
    const unsigned char *pData = (const unsigned char *)baStream.constData();
    QList<XPE_DEF::IMAGE_SECTION_HEADER> listOriginal;

    for (qint32 i = 0; i < headers.nSections; i++) {
        XPE_DEF::IMAGE_SECTION_HEADER header = {};
        memcpy(&header, pData + headers.nSectionTable + (qint64)i * 40, 40);
        listOriginal.append(header);
    }

    QList<XPE_DEF::IMAGE_SECTION_HEADER> listCurrent = pPE->getSectionHeaders();
    quint32 nSectionAlignment = pPE->getOptionalHeader_SectionAlignment();

    if (listOriginal.isEmpty() || listCurrent.isEmpty() || !nSectionAlignment) {
        return false;
    }

    for (qint32 i = 1; i < listOriginal.count(); i++) {
        if (listOriginal.at(i).VirtualAddress < listOriginal.at(i - 1).VirtualAddress + listOriginal.at(i - 1).Misc.VirtualSize) {
            pListLog->append(QString("Section layout: the original section table is not in address order; kept the rebuilt layout"));
            return false;
        }
    }

    quint32 nFirstVA = listOriginal.first().VirtualAddress;
    quint32 nLastEnd = _alignUp(listOriginal.last().VirtualAddress + listOriginal.last().Misc.VirtualSize, nSectionAlignment);

    // the merged range: rebuilt sections k..m, contiguous, one constant (raw offset - RVA), covering all original sections
    qint32 k = -1;

    for (qint32 i = 0; i < listCurrent.count(); i++) {
        if (listCurrent.at(i).VirtualAddress == nFirstVA) {
            k = i;
            break;
        }
    }

    if ((k == -1) || (listCurrent.at(k).SizeOfRawData == 0)) {
        pListLog->append(QString("Section layout: no rebuilt section starts at the first original section (0x%1); kept the rebuilt layout").arg(nFirstVA, 0, 16));
        return false;
    }

    qint64 nDelta = (qint64)listCurrent.at(k).PointerToRawData - (qint64)listCurrent.at(k).VirtualAddress;
    qint32 m = k;

    while (_alignUp(listCurrent.at(m).VirtualAddress + listCurrent.at(m).Misc.VirtualSize, nSectionAlignment) < nLastEnd) {
        const XPE_DEF::IMAGE_SECTION_HEADER &previous = listCurrent.at(m);

        if (m + 1 >= listCurrent.count()) {
            return false;
        }

        const XPE_DEF::IMAGE_SECTION_HEADER &next = listCurrent.at(m + 1);
        bool bContiguous = (next.VirtualAddress == _alignUp(previous.VirtualAddress + previous.Misc.VirtualSize, nSectionAlignment)) &&
                           ((qint64)next.PointerToRawData - (qint64)next.VirtualAddress == nDelta) && (next.PointerToRawData == previous.PointerToRawData + previous.SizeOfRawData);

        if (!bContiguous) {
            pListLog->append(QString("Section layout: the rebuilt sections are not one linear block; kept the rebuilt layout"));
            return false;
        }

        m++;
    }

    quint32 nMergedEnd = _alignUp(listCurrent.at(m).VirtualAddress + listCurrent.at(m).Misc.VirtualSize, nSectionAlignment);
    qint64 nRawEnd = (qint64)listCurrent.at(m).PointerToRawData + listCurrent.at(m).SizeOfRawData;

    QList<XPE_DEF::IMAGE_SECTION_HEADER> listNew = listCurrent.mid(0, k);
    QStringList listDescriptions;

    for (qint32 i = 0; i < listOriginal.count(); i++) {
        XPE_DEF::IMAGE_SECTION_HEADER header = listOriginal.at(i);
        quint32 nNextVA = (i + 1 < listOriginal.count()) ? listOriginal.at(i + 1).VirtualAddress : nLastEnd;
        qint64 nRaw = (qint64)header.VirtualAddress + nDelta;
        qint64 nRawSize = qMin<qint64>(qMin<qint64>(header.SizeOfRawData, nNextVA - header.VirtualAddress), nRawEnd - nRaw);

        if ((header.SizeOfRawData == 0) || (nRawSize <= 0)) {
            header.PointerToRawData = 0;  // virtual only, as in the original
            header.SizeOfRawData = 0;
        } else {
            header.PointerToRawData = (quint32)nRaw;
            header.SizeOfRawData = (quint32)nRawSize;
        }

        header.PointerToRelocations = 0;
        header.PointerToLinenumbers = 0;
        header.NumberOfRelocations = 0;
        header.NumberOfLinenumbers = 0;
        listNew.append(header);

        quint32 nFlags = header.Characteristics;
        listDescriptions.append(QString("%1 %2%3%4")
                                    .arg(_sectionName(header), (nFlags & XPE_DEF::S_IMAGE_SCN_MEM_READ) ? "R" : "-", (nFlags & XPE_DEF::S_IMAGE_SCN_MEM_WRITE) ? "W" : "-",
                                         (nFlags & XPE_DEF::S_IMAGE_SCN_MEM_EXECUTE) ? "X" : "-"));
    }

    if (nLastEnd < nMergedEnd) {
        // what follows the original image in the merged block: UPX's own data (stored headers, packed imports/relocations)
        XPE_DEF::IMAGE_SECTION_HEADER tail = {};
        memcpy(tail.Name, ".udata", 6);
        tail.VirtualAddress = nLastEnd;
        tail.Misc.VirtualSize = nMergedEnd - nLastEnd;
        qint64 nRaw = (qint64)nLastEnd + nDelta;

        if (nRaw < nRawEnd) {
            tail.PointerToRawData = (quint32)nRaw;
            tail.SizeOfRawData = (quint32)(nRawEnd - nRaw);
        }

        tail.Characteristics = 0x00000040 /* IMAGE_SCN_CNT_INITIALIZED_DATA */ | XPE_DEF::S_IMAGE_SCN_MEM_READ | XPE_DEF::S_IMAGE_SCN_MEM_WRITE;
        listNew.append(tail);
    }

    listNew.append(listCurrent.mid(m + 1));

    // room for the longer section table in front of the first section's data
    qint64 nTable = pPE->getSectionsTableOffset();
    qint64 nLimit = pPE->getOptionalHeader_SizeOfHeaders();

    for (const XPE_DEF::IMAGE_SECTION_HEADER &header : listNew) {
        if (header.PointerToRawData && (header.PointerToRawData < nLimit)) {
            nLimit = header.PointerToRawData;
        }
    }

    if (nTable + (qint64)listNew.count() * 40 > nLimit) {
        pListLog->append(QString("Section layout: no room for %1 section headers; kept the rebuilt layout").arg(listNew.count()));
        return false;
    }

    for (qint32 i = 0; i < listNew.count(); i++) {
        pPE->write_array(nTable + (qint64)i * 40, QByteArray((const char *)&listNew.at(i), 40));
    }

    for (qint32 i = listNew.count(); i < listCurrent.count(); i++) {
        pPE->write_array(nTable + (qint64)i * 40, QByteArray(40, '\0'));
    }

    pPE->setFileHeader_NumberOfSections((quint16)listNew.count());
    pListLog->append(QString("Restored the original section layout and flags: %1").arg(listDescriptions.join(", ")));

    return true;
}

qint64 HelperUpx::getOriginalEntryPoint(const QByteArray &baStream)
{
    HEADERS headers = _getHeaders(baStream);

    if (!headers.bIsValid) {
        return -1;
    }

    // AddressOfEntryPoint: optional header + 16
    return _readLE32((const unsigned char *)baStream.constData() + headers.nNT + 24 + 16);
}

bool HelperUpx::finishRebuiltFile(const QString &sRebuiltFile, const QString &sPackedFile, const QByteArray &baStream, qint64 nStreamRVA,
                                  const QList<ORIGINAL_SECTION> &listOriginalSections, QStringList *pListLog)
{
    HEADERS headers = _getHeaders(baStream);

    if (!headers.bIsValid) {
        return false;
    }

    _rebuildImports(sRebuiltFile, sPackedFile, baStream, nStreamRVA, headers, pListLog);

    QFile file(sRebuiltFile);

    if (!file.open(QIODevice::ReadWrite)) {
        return false;
    }

    XPE pe(&file);

    if (!pe.isValid()) {
        return false;
    }

    // the original entry point, from the headers UPX stored (more reliable than following the stub's tail jump)
    qint64 nOriginalEntryPoint = getOriginalEntryPoint(baStream);

    if ((nOriginalEntryPoint > 0) && ((quint32)nOriginalEntryPoint != pe.getOptionalHeader_AddressOfEntryPoint())) {
        pListLog->append(QString("Entry point set from UPX's stored headers: RVA 0x%1 (was 0x%2)").arg(nOriginalEntryPoint, 0, 16).arg(pe.getOptionalHeader_AddressOfEntryPoint(), 0, 16));
        pe.setOptionalHeader_AddressOfEntryPoint((quint32)nOriginalEntryPoint);
    }

    _splitIntoOriginalSections(&pe, baStream, headers, pListLog);
    _rebuildRelocs(&pe, baStream, nStreamRVA, headers, pListLog);
    _restoreDirectories(&pe, baStream, headers, pListLog);
    _rebuildResources(&pe, baStream, headers, pListLog);

    // section names: exact VA match first; leftover packer sections take the name of the original section that
    // starts inside them (they now hold the tail of the image), so no UPX names remain. UPX keeps only ".rsrc"
    // under its own name; anything else that is not an original name is a leftover, whatever it was renamed to
    // ("UPX1", or "abc1" in a tampered file).
    QList<XPE_DEF::IMAGE_SECTION_HEADER> listSections = pe.getSectionHeaders();
    QStringList listRenamed;
    QSet<QString> stOriginalNames;

    for (const ORIGINAL_SECTION &original : listOriginalSections) {
        stOriginalNames.insert(original.sName);
    }

    QSet<QString> stUsedNames;  // leftovers get unique names: repeated names make scanners call the file packed
    qint32 nLeftover = 0;

    for (qint32 i = 0; i < listSections.count(); i++) {
        QString sOld = _sectionName(listSections.at(i));
        QString sNew;
        quint32 nVA = listSections.at(i).VirtualAddress;
        quint32 nEnd = nVA + qMax<quint32>(listSections.at(i).Misc.VirtualSize, listSections.at(i).SizeOfRawData);

        for (const ORIGINAL_SECTION &original : listOriginalSections) {
            if (original.nVirtualAddress == nVA) {
                sNew = original.sName;
                break;
            }
        }

        // ".rsrc" is the one name UPX keeps, ".idata" is the import section rebuilt above
        bool bKeep = (sOld == QString(".rsrc")) || (sOld == QString(".idata")) || stOriginalNames.contains(sOld);

        if (sNew.isEmpty() && !bKeep) {
            for (const ORIGINAL_SECTION &original : listOriginalSections) {
                if ((original.nVirtualAddress > nVA) && (original.nVirtualAddress < nEnd)) {
                    sNew = original.sName;
                    break;
                }
            }

            if (sNew.isEmpty() || stUsedNames.contains(sNew)) {
                // nothing original inside: the packer's own loader data
                sNew = (nLeftover == 0) ? QString(".udata") : QString(".udata%1").arg(nLeftover);
                nLeftover++;
            }
        }

        if (!sNew.isEmpty() && (sNew != sOld)) {
            pe.setSection_NameAsString(i, sNew.left(8));
            listRenamed.append(QString("%1 -> %2").arg(sOld, sNew.left(8)));
        }

        stUsedNames.insert(sNew.isEmpty() ? sOld : sNew.left(8));
    }

    if (!listRenamed.isEmpty()) {
        pListLog->append(QString("Restored section names: %1").arg(listRenamed.join(", ")));
    }


    // the "UPX!" pack header (with the version string before it) is meaningless in an unpacked copy and makes
    // scanners keep reporting UPX: clear it
    QByteArray baHead = pe.read_array(0, qMin<qint64>(0x1000, pe.getSize()));
    qint32 nMagic = baHead.indexOf("UPX!");

    if (nMagic >= 0) {
        // version string "x.xx\0" + 32-byte pack header, but never past the end of the headers (the block usually
        // ends exactly where the first section's raw data starts)
        qint64 nFirstRaw = pe.getOptionalHeader_SizeOfHeaders();

        for (const XPE_DEF::IMAGE_SECTION_HEADER &section : listSections) {
            if (section.PointerToRawData && (section.PointerToRawData < nFirstRaw)) {
                nFirstRaw = section.PointerToRawData;
            }
        }

        qint64 nStart = qMax(0, nMagic - 5);
        qint64 nEnd = qMin<qint64>(nMagic + 32, nFirstRaw);

        if (nEnd > nStart) {
            pe.write_array(nStart, QByteArray((qsizetype)(nEnd - nStart), '\0'));
            pListLog->append(QString("Cleared the leftover UPX pack header at offset 0x%1..0x%2").arg(nStart, 0, 16).arg(nEnd, 0, 16));
        }
    }

    pe.fixCheckSum();
    file.close();

    // UPX's own sections (its loader and data, now ".udata*", and its own ".rsrc"): every section that is not one of
    // the original program's; `upx -d` drops them as well. Kept while anything still points into them.
    QSet<quint32> stOriginalRVAs;

    for (const ORIGINAL_SECTION &original : listOriginalSections) {
        stOriginalRVAs.insert(original.nVirtualAddress);
    }

    QString sDropped = HelperRebuild::dropLeftoverSections(sRebuiltFile, [&](const QString &, quint32 nRVA) { return !stOriginalRVAs.contains(nRVA); });

    if (!sDropped.isEmpty()) {
        pListLog->append(sDropped);
    }

    return true;
}
