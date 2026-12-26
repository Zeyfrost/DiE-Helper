// DiE Helper (fork addition): unpacks Linux programs and libraries (ELF) packed with UPX. See helperelfupx.h.
//
// What a packed file looks like (numbers in the byte order of the program):
//   program headers of the packed file
//   l_info  12 bytes: checksum, "UPX!", loader size, version, format
//   p_info  12 bytes: program id, size of the original file, block size
//   blocks  each: original size, packed size, method, filter, filter parameter, 0, then the data
//           the first block is the original ELF header with its program headers, then the loaded segments follow
//   loader
//   blocks  with what lies between and after the segments
//   header  32 bytes with sizes, two Adler-32 and its own checksum, then the offset of p_info
// A library keeps its start (symbols, relocations) and its writable segment as they are; only its first start function
// is replaced by the loader, which keeps the old one right before its code.
#include "helperelfupx.h"

#include <QList>
#include <cstring>

#include "helperdecompressor.h"

static const qint64 _N_INFO_SIZE = 12;    // l_info, p_info and b_info
static const qint64 _N_HEADER_SIZE = 32;  // the header at the end
static const qint64 _N_NEAR_START = 0x2000;

namespace {

struct _SEGMENT {
    quint32 nType;
    quint64 nOffset;
    quint64 nAddress;
    quint64 nFileSize;
};

struct _ELF {
    bool bIsValid;
    bool b64;
    bool bBig;
    quint16 nMachine;
    quint64 nEntry;
    quint64 nSectionsEnd;  // where the section table ends; 0 = none
    qint64 nHeadersSize;   // ELF header and program headers
    QList<_SEGMENT> listSegments;
};

struct _EXTENT {  // a part of the original file
    qint64 nOffset;
    qint64 nSize;
};

struct _HEADER {
    qint64 nOffset;
    qint64 nInfoOffset;
    quint8 nVersion;
    qint64 nFileSize;
    quint32 nAdlerOriginal;
    quint32 nAdlerPacked;
};

struct _BLOCK {
    qint64 nOffset;  // of its data
    qint64 nOriginalSize;
    qint64 nPackedSize;
    quint8 nMethod;
    quint8 nFilter;
    quint8 nParameter;
};

}  // namespace

static quint16 _read16(const char *pData, bool bBig)
{
    const unsigned char *p = (const unsigned char *)pData;

    return bBig ? (quint16)((p[0] << 8) | p[1]) : (quint16)((p[1] << 8) | p[0]);
}

static quint32 _read32(const char *pData, bool bBig)
{
    return bBig ? (((quint32)_read16(pData, true) << 16) | _read16(pData + 2, true)) : (((quint32)_read16(pData + 2, false) << 16) | _read16(pData, false));
}

static quint64 _read64(const char *pData, bool bBig)
{
    return bBig ? (((quint64)_read32(pData, true) << 32) | _read32(pData + 4, true)) : (((quint64)_read32(pData + 4, false) << 32) | _read32(pData, false));
}

static quint64 _readWord(const char *pData, bool bBig, bool b64)
{
    return b64 ? _read64(pData, bBig) : _read32(pData, bBig);
}

static void _write(char *pData, quint64 nValue, qint32 nBytes, bool bBig)
{
    for (qint32 i = 0; i < nBytes; i++) {
        pData[bBig ? (nBytes - 1 - i) : i] = (char)(nValue >> (8 * i));
    }
}

static quint32 _adler32(quint32 nAdler, const char *pData, qint64 nSize)
{
    quint32 nLow = nAdler & 0xffff;
    quint32 nHigh = nAdler >> 16;

    while (nSize > 0) {
        qint64 nPart = qMin<qint64>(nSize, 5552);  // no overflow up to here

        for (qint64 i = 0; i < nPart; i++) {
            nLow += (unsigned char)pData[i];
            nHigh += nLow;
        }

        nLow %= 65521;
        nHigh %= 65521;
        pData += nPart;
        nSize -= nPart;
    }

    return (nHigh << 16) | nLow;
}

// bAll: every program header has to be inside the data
static _ELF _readElf(const char *pData, qint64 nSize, bool bAll)
{
    _ELF result = {};

    if ((nSize < 52) || (memcmp(pData, "\x7f"
                                       "ELF",
                                4) != 0) ||
        (pData[4] < 1) || (pData[4] > 2) || (pData[5] < 1) || (pData[5] > 2)) {
        return result;
    }

    result.b64 = (pData[4] == 2);
    result.bBig = (pData[5] == 2);

    const qint64 nElfSize = result.b64 ? 64 : 52;
    const qint64 nEntrySize = result.b64 ? 56 : 32;

    if (nSize < nElfSize) {
        return result;
    }

    const bool bBig = result.bBig;
    const char *pTail = pData + (result.b64 ? 52 : 40);  // e_ehsize
    const quint64 nTable = result.b64 ? _read64(pData + 32, bBig) : _read32(pData + 28, bBig);
    const quint64 nSections = result.b64 ? _read64(pData + 40, bBig) : _read32(pData + 32, bBig);
    const qint64 nCount = _read16(pTail + 4, bBig);
    const quint64 nSectionsSize = (quint64)_read16(pTail + 6, bBig) * _read16(pTail + 8, bBig);

    result.nMachine = _read16(pData + 18, bBig);
    result.nEntry = _readWord(pData + 24, bBig, result.b64);

    if (nSections && nSectionsSize && (nSections < ((quint64)1 << 40))) {
        result.nSectionsEnd = nSections + nSectionsSize;
    }

    if ((_read16(pTail + 2, bBig) != nEntrySize) || (nTable < (quint64)nElfSize) || (nTable > (quint64)nSize) || (nCount == 0)) {
        return result;
    }

    result.nHeadersSize = (qint64)nTable + nCount * nEntrySize;

    if (bAll && (result.nHeadersSize > nSize)) {
        return result;
    }

    for (qint64 i = 0; i < nCount; i++) {
        const qint64 nEntry = (qint64)nTable + i * nEntrySize;

        if ((nEntry + nEntrySize) > nSize) {
            break;
        }

        const char *p = pData + nEntry;
        _SEGMENT segment = {};
        segment.nType = _read32(p, bBig);
        segment.nOffset = result.b64 ? _read64(p + 8, bBig) : _read32(p + 4, bBig);
        segment.nAddress = result.b64 ? _read64(p + 16, bBig) : _read32(p + 8, bBig);
        segment.nFileSize = result.b64 ? _read64(p + 32, bBig) : _read32(p + 16, bBig);
        result.listSegments.append(segment);
    }

    result.bIsValid = !result.listSegments.isEmpty();

    return result;
}

// the segments that are loaded and have data in the file; empty if one of them is outside the limit
static QList<_EXTENT> _loadedParts(const _ELF &elf, qint64 nLimit, QList<quint64> *pListAddresses)
{
    QList<_EXTENT> listResult;

    for (const _SEGMENT &segment : elf.listSegments) {
        if ((segment.nType != 1) || (segment.nFileSize == 0)) {
            continue;
        }

        if ((segment.nOffset > (quint64)nLimit) || (segment.nFileSize > ((quint64)nLimit - segment.nOffset))) {
            return QList<_EXTENT>();
        }

        listResult.append({(qint64)segment.nOffset, (qint64)segment.nFileSize});

        if (pListAddresses) {
            pListAddresses->append(segment.nAddress);
        }
    }

    return listResult;
}

static bool _isMethod(quint8 nMethod)
{
    return (nMethod == 2) || (nMethod == 3) || (nMethod == 5) || (nMethod == 6) || (nMethod == 8) || (nMethod == 9) || (nMethod == 14) || (nMethod == 15);
}

static bool _readBlock(const char *pData, qint64 nSize, qint64 nOffset, bool bBig, _BLOCK *pBlock)
{
    if ((nOffset < 0) || (nOffset > (nSize - _N_INFO_SIZE))) {
        return false;
    }

    const char *p = pData + nOffset;
    pBlock->nOffset = nOffset + _N_INFO_SIZE;
    pBlock->nOriginalSize = _read32(p, bBig);
    pBlock->nPackedSize = _read32(p + 4, bBig);
    pBlock->nMethod = (quint8)p[8];
    pBlock->nFilter = (quint8)p[9];
    pBlock->nParameter = (quint8)p[10];

    if ((pBlock->nPackedSize == 0) || (pBlock->nPackedSize > pBlock->nOriginalSize) || (pBlock->nPackedSize > (nSize - pBlock->nOffset))) {
        return false;
    }

    return (pBlock->nPackedSize == pBlock->nOriginalSize) || _isMethod(pBlock->nMethod);  // the same size: stored as it is
}

// UPX turns the relative targets of calls into absolute ones before packing; this is the way back
static bool _undoFilter(QByteArray *pbaData, quint8 nFilter, quint8 nParameter)
{
    char *pData = pbaData->data();
    unsigned char *pBytes = (unsigned char *)pData;
    const qint64 nSize = pbaData->size();
    const quint32 nMark = (quint32)nParameter << 24;

    if (nFilter == 0) {
        return true;
    }

    if ((nFilter == 0x14) || (nFilter == 0x16) || (nFilter == 0x24) || (nFilter == 0x26) || (nFilter == 0x36) || (nFilter == 0x46) || (nFilter == 0x49)) {
        // x86: E8 / E9, from 0x24 on only with the parameter as the first byte, 0x49 also 0F 8x
        const bool bMark = (nFilter >= 0x24);
        const bool bJumps = (nFilter != 0x14) && (nFilter != 0x24);
        qint64 nAfterLast = 0;

        for (qint64 i = 0; i < (nSize - 5); i++) {
            bool bMatch = (pBytes[i] == 0xe8) || (bJumps && (pBytes[i] == 0xe9));

            if (!bMatch && (nFilter == 0x49) && (i > 0) && (nAfterLast != i) && (pBytes[i - 1] == 0x0f) && ((pBytes[i] & 0xf0) == 0x80)) {
                bMatch = true;
            }

            if (bMatch && (!bMark || (pBytes[i + 1] == nParameter))) {
                _write(pData + i + 1, _read32(pData + i + 1, true) - (quint32)(i + 1) - (bMark ? nMark : 0), 4, false);
                i += 4;
                nAfterLast = i + 1;
            }
        }

        return true;
    }

    if ((nFilter == 0x50) || (nFilter == 0x51)) {  // ARM: BL with 24 bits
        const bool bBig = (nFilter == 0x51);

        for (qint64 i = 0; i < (nSize - 4); i += 4) {
            const quint32 nCode = _read32(pData + i, bBig);

            if ((nCode & 0x0f000000) == 0x0b000000) {
                _write(pData + i, (nCode & 0xff000000) | ((nCode - (quint32)(i / 4)) & 0x00ffffff), 4, bBig);
            }
        }

        return true;
    }

    if (nFilter == 0x52) {  // ARM64: B / BL with 26 bits
        for (qint64 i = 0; i < (nSize - 4); i += 4) {
            const quint32 nCode = _read32(pData + i, false);

            if ((nCode & 0x7c000000) == 0x14000000) {
                _write(pData + i, (nCode & 0xfc000000) | ((nCode - (quint32)(i / 4)) & 0x03ffffff), 4, false);
            }
        }

        return true;
    }

    if (nFilter == 0xd0) {  // PowerPC: B / BL, the parameter in the top 4 bits of the target
        for (qint64 i = 0; i <= (nSize - 4); i += 4) {
            const quint32 nCode = _read32(pData + i, true);

            if (((nCode >> 26) == 18) && (((nCode >> 22) & 0x0f) == nParameter)) {
                _write(pData + i, (nCode & 0xfc000003) | (((nCode & 0x003ffffc) - (quint32)i) & 0x03fffffc), 4, true);
            }
        }

        return true;
    }

    return false;
}

static bool _decode(const char *pData, const _BLOCK &block, QByteArray *pbaResult, QString *psError)
{
    const char *pBlock = pData + block.nOffset;

    if (block.nPackedSize == block.nOriginalSize) {
        *pbaResult = QByteArray(pBlock, block.nOriginalSize);

        return true;
    }

    HelperDecompressor::ALGO algo = HelperDecompressor::ALGO_NRV2E;
    QByteArray baInput = QByteArray::fromRawData(pBlock, block.nPackedSize);

    if (block.nMethod <= 3) {
        algo = HelperDecompressor::ALGO_NRV2B;
    } else if (block.nMethod <= 6) {
        algo = HelperDecompressor::ALGO_NRV2D;
    } else if (block.nMethod == 15) {
        algo = HelperDecompressor::ALGO_DEFLATE;
    } else if (block.nMethod == 14) {
        // two bytes of LZMA settings; the decoder wants the header of an .lzma file
        const quint8 nFirst = (quint8)pBlock[0];
        const quint8 nSecond = (block.nPackedSize > 2) ? (quint8)pBlock[1] : 0xff;
        const qint32 nPb = nFirst & 7;
        const qint32 nLp = nSecond >> 4;
        const qint32 nLc = nSecond & 15;

        if ((nPb > 4) || (nLp > 4) || (nLc > 8) || ((nFirst >> 3) != (nLc + nLp))) {
            *psError = QString("The compressed data is damaged");

            return false;
        }

        algo = HelperDecompressor::ALGO_LZMA;
        quint32 nDictionary = 0x1000;

        while (nDictionary < block.nOriginalSize) {
            nDictionary <<= 1;
        }

        baInput = QByteArray(13, 0);
        baInput[0] = (char)((nPb * 5 + nLp) * 9 + nLc);
        _write(baInput.data() + 1, nDictionary, 4, false);
        _write(baInput.data() + 5, (quint64)block.nOriginalSize, 8, false);
        baInput.append(pBlock + 2, block.nPackedSize - 2);
    }

    if (!HelperDecompressor::decompress(algo, baInput, pbaResult, block.nOriginalSize) || (pbaResult->size() != block.nOriginalSize)) {
        *psError = QString("The compressed data is damaged");

        return false;
    }

    if (!_undoFilter(pbaResult, block.nFilter, block.nParameter)) {
        *psError = QString("Unknown UPX filter 0x%1").arg(block.nFilter, 2, 16, QChar('0'));

        return false;
    }

    return true;
}

// Follows the blocks from nOffset on: do they fill exactly these parts of the file? nBlockSize 0: any size
static bool _walk(const char *pData, qint64 nSize, bool bBig, qint64 nOffset, const QList<_EXTENT> &listParts, qint64 nBlockSize, QList<_BLOCK> *pListBlocks,
                  qint64 *pnEnd)
{
    pListBlocks->clear();

    for (const _EXTENT &part : listParts) {
        qint64 nLeft = part.nSize;

        while (nLeft > 0) {
            _BLOCK block = {};

            if (!_readBlock(pData, nSize, nOffset, bBig, &block) || (block.nOriginalSize > nLeft)) {
                return false;
            }

            if (nBlockSize && (block.nOriginalSize != qMin(nLeft, nBlockSize))) {
                return false;
            }

            pListBlocks->append(block);
            nLeft -= block.nOriginalSize;
            nOffset = block.nOffset + block.nPackedSize;
        }
    }

    *pnEnd = nOffset;

    return true;
}

static bool _walkAny(const char *pData, qint64 nSize, bool bBig, qint64 nOffset, const QList<_EXTENT> &listParts, qint64 nBlockSize, QList<_BLOCK> *pListBlocks,
                     qint64 *pnEnd)
{
    return (nBlockSize && _walk(pData, nSize, bBig, nOffset, listParts, nBlockSize, pListBlocks, pnEnd)) ||
           _walk(pData, nSize, bBig, nOffset, listParts, 0, pListBlocks, pnEnd);
}

// every header with a right checksum, the last one first. "UPX!" itself is not needed
static QList<_HEADER> _findHeaders(const char *pData, qint64 nSize, bool bBig)
{
    QList<_HEADER> listResult;
    const unsigned char *pBytes = (const unsigned char *)pData;

    for (qint64 i = nSize - _N_HEADER_SIZE; (i >= 0) && (listResult.size() < 16); i--) {
        // version, format, method, level
        if ((pBytes[i + 4] < 10) || (pBytes[i + 4] > 0x20) || (pBytes[i + 7] > 15) || ((pBytes[i + 5] >= 128) != bBig) || !_isMethod(pBytes[i + 6]) ||
            (pBytes[i + 5] < 9)) {
            continue;
        }

        quint32 nSum = 0;

        for (qint64 j = 4; j < 31; j++) {
            nSum += pBytes[i + j];
        }

        if ((nSum % 251) != pBytes[i + 31]) {
            continue;
        }

        const char *p = pData + i;
        _HEADER header = {};
        header.nOffset = i;
        header.nInfoOffset = (i <= (nSize - _N_HEADER_SIZE - 4)) ? (qint64)_read32(p + _N_HEADER_SIZE, bBig) : -1;
        header.nVersion = pBytes[i + 4];
        header.nFileSize = _read32(p + 24, bBig);
        header.nAdlerOriginal = _read32(p + (bBig ? 16 : 8), bBig);
        header.nAdlerPacked = _read32(p + (bBig ? 20 : 12), bBig);

        // the size has to make sense, too: the checksum is only one byte
        if ((header.nFileSize >= 52) && (header.nFileSize >= (qint64)_read32(p + (bBig ? 12 : 20), bBig) / 2)) {
            listResult.append(header);
        }
    }

    return listResult;
}

// a packed library keeps its dynamic segment, at the same address
static bool _isSameLibrary(const _ELF &packed, const _ELF &original)
{
    for (const _SEGMENT &first : packed.listSegments) {
        for (const _SEGMENT &second : original.listSegments) {
            if ((first.nType == 2) && (second.nType == 2)) {
                return (first.nAddress == second.nAddress) && (first.nFileSize == second.nFileSize);
            }
        }
    }

    return false;
}

// Are there blocks after a p_info at nOffset? Proven by decoding the first one
static HelperElfUpx::LAYOUT _checkBlocks(const char *pData, qint64 nSize, const _ELF &packed, qint64 nOffset, bool bTrusted, _BLOCK *pBlock)
{
    if ((nOffset < 52) || (nOffset > (nSize - 2 * _N_INFO_SIZE)) || !_readBlock(pData, nSize, nOffset + _N_INFO_SIZE, packed.bBig, pBlock)) {
        return HelperElfUpx::LAYOUT_NONE;
    }

    const qint64 nTable = pBlock->nOriginalSize - (packed.b64 ? 64 : 52);
    const qint64 nEntrySize = packed.b64 ? 56 : 32;
    QByteArray baBlock;
    QString sError;

    if ((nTable > 0) && ((nTable % nEntrySize) == 0) && (nTable <= (nEntrySize * 1024)) && (pBlock->nFilter == 0)) {
        if (_decode(pData, *pBlock, &baBlock, &sError)) {
            const _ELF original = _readElf(baBlock.constData(), baBlock.size(), true);

            if (original.bIsValid && (original.b64 == packed.b64) && (original.bBig == packed.bBig) && (original.nMachine == packed.nMachine) &&
                (original.nHeadersSize == baBlock.size()) && ((nOffset < _N_NEAR_START) || _isSameLibrary(packed, original))) {
                return HelperElfUpx::LAYOUT_SEGMENTS;
            }
        }

        return HelperElfUpx::LAYOUT_NONE;
    }

    const qint64 nFileSize = _read32(pData + nOffset + 4, packed.bBig);
    const qint64 nBlockSize = _read32(pData + nOffset + 8, packed.bBig);

    const bool bSizes = (nFileSize > 0) && (nBlockSize > 0);

    if ((nOffset < _N_NEAR_START) && (!bSizes || (pBlock->nOriginalSize == qMin(nFileSize, nBlockSize))) && (pBlock->nOriginalSize <= HelperElfUpx::MAX_OUTPUT) &&
        (pBlock->nOriginalSize >= 52)) {
        if (_decode(pData, *pBlock, &baBlock, &sError) && ((bTrusted && bSizes) || _readElf(baBlock.constData(), baBlock.size(), false).bIsValid)) {
            return HelperElfUpx::LAYOUT_WHOLE;
        }
    }

    return HelperElfUpx::LAYOUT_NONE;
}

HelperElfUpx::INFO HelperElfUpx::inspect(const char *pData, qint64 nSize)
{
    INFO result = {};
    result.nInfoOffset = -1;
    result.nHeaderOffset = -1;
    result.nExtraOffset = -1;

    const _ELF packed = _readElf(pData, nSize, false);

    if (!packed.bIsValid) {
        return result;
    }

    const QList<_HEADER> listHeaders = _findHeaders(pData, nSize, packed.bBig);
    _BLOCK block = {};
    _HEADER header = {};
    header.nOffset = -1;

    for (const _HEADER &candidate : listHeaders) {
        result.layout = _checkBlocks(pData, nSize, packed, candidate.nInfoOffset, true, &block);

        if (result.layout != LAYOUT_NONE) {
            result.nInfoOffset = candidate.nInfoOffset;
            header = candidate;
            break;
        }
    }

    if (result.layout == LAYOUT_NONE) {
        qint32 nAttempts = 0;

        for (qint64 i = (packed.nHeadersSize + 3) & ~3ll; (i <= (nSize - 2 * _N_INFO_SIZE)) && (nAttempts < 256); i += 4) {
            const quint32 nFirst = _read32(pData + i + _N_INFO_SIZE, packed.bBig);
            const quint32 nPacked = _read32(pData + i + _N_INFO_SIZE + 4, packed.bBig);

            if ((nPacked < 16) || (nPacked > nFirst) || ((nFirst > 0x10000) && (i >= _N_NEAR_START))) {
                continue;
            }

            if (!_readBlock(pData, nSize, i + _N_INFO_SIZE, packed.bBig, &block)) {
                continue;
            }

            nAttempts++;
            result.layout = _checkBlocks(pData, nSize, packed, i, false, &block);

            if (result.layout != LAYOUT_NONE) {
                result.nInfoOffset = i;
                break;
            }
        }

        if (result.layout == LAYOUT_NONE) {
            return result;
        }

        for (const _HEADER &candidate : listHeaders) {  // its offset may have been changed, but the size fits
            if (candidate.nFileSize == (qint64)_read32(pData + result.nInfoOffset + 4, packed.bBig)) {
                header = candidate;
                break;
            }
        }
    }

    const char *pInfo = pData + result.nInfoOffset;
    result.nMethod = block.nMethod;
    result.nFileSize = _read32(pInfo + 4, packed.bBig);
    result.nBlockSize = _read32(pInfo + 8, packed.bBig);
    result.bMarksChanged = (memcmp(pInfo - 8, "UPX!", 4) != 0);
    // UPX rounds nothing here: the block size is never larger than the file
    result.bSizesChanged = (result.nFileSize == 0) || (result.nBlockSize == 0) || (result.nBlockSize > result.nFileSize);

    if (header.nOffset >= 0) {
        result.nHeaderOffset = header.nOffset;
        result.nVersion = header.nVersion;
        result.nAdlerOriginal = header.nAdlerOriginal;
        result.nAdlerPacked = header.nAdlerPacked;
        result.bMarksChanged = result.bMarksChanged || (memcmp(pData + header.nOffset, "UPX!", 4) != 0);

        if (header.nFileSize != result.nFileSize) {
            result.bSizesChanged = true;
            result.nFileSize = header.nFileSize;  // this one is covered by a checksum
        }

        for (qint64 i = header.nOffset + _N_HEADER_SIZE + 4; i < nSize; i++) {
            if (pData[i] != 0) {
                result.nExtraOffset = header.nOffset + _N_HEADER_SIZE + 4;
                break;
            }
        }
    }

    if (result.bSizesChanged) {
        result.nBlockSize = 0;

        if ((result.layout == LAYOUT_WHOLE) && (header.nOffset < 0)) {  // then it is what the blocks add up to
            result.nFileSize = 0;

            for (qint64 i = result.nInfoOffset + _N_INFO_SIZE; _readBlock(pData, nSize, i, packed.bBig, &block); i = block.nOffset + block.nPackedSize) {
                result.nFileSize += block.nOriginalSize;
            }
        }
    }

    // UPX keeps the start of a library; programs only keep their headers
    result.bLibrary = false;

    if (result.layout == LAYOUT_SEGMENTS) {
        QByteArray baHead;
        QString sError;

        if (_decode(pData, block, &baHead, &sError)) {
            const _ELF original = _readElf(baHead.constData(), baHead.size(), true);
            result.bLibrary = _isSameLibrary(packed, original) && (result.nInfoOffset >= (original.nHeadersSize + _N_INFO_SIZE));
        }
    }

    return result;
}

// what is between the segments and after the last one, in the order of the segments
static QList<_EXTENT> _gaps(const QList<_EXTENT> &listLoads, qint64 nFileSize)
{
    QList<_EXTENT> listResult;

    for (const _EXTENT &load : listLoads) {
        const qint64 nEnd = load.nOffset + load.nSize;
        qint64 nNext = nFileSize;

        for (const _EXTENT &other : listLoads) {
            if ((other.nOffset >= nEnd) && (other.nOffset < nNext)) {
                nNext = other.nOffset;
            }
        }

        if (nNext > nEnd) {
            listResult.append({nEnd, nNext - nEnd});
        }
    }

    return listResult;
}

static bool _findGapBlocks(const char *pData, qint64 nSize, const _ELF &packed, qint64 nFrom, const QList<_EXTENT> &listGaps, qint64 nBlockSize,
                           QList<_BLOCK> *pListBlocks)
{
    qint64 nEnd = 0;

    // UPX writes them right after a segment of the packed file
    for (const _SEGMENT &segment : packed.listSegments) {
        if ((segment.nType == 1) && (segment.nOffset < (quint64)nSize) && (segment.nFileSize < (quint64)nSize)) {
            const qint64 nStart = (qint64)((segment.nOffset + segment.nFileSize + 3) & ~(quint64)3);

            if ((nStart >= nFrom) && _walkAny(pData, nSize, packed.bBig, nStart, listGaps, nBlockSize, pListBlocks, &nEnd)) {
                return true;
            }
        }
    }

    const qint64 nFirst = nBlockSize ? qMin(nBlockSize, listGaps.first().nSize) : listGaps.first().nSize;
    char pattern[4];
    _write(pattern, (quint64)nFirst, 4, packed.bBig);

    for (qint64 i = nFrom; i <= (nSize - _N_INFO_SIZE); i++) {
        if ((pData[i] == pattern[0]) && (memcmp(pData + i, pattern, 4) == 0) && _walkAny(pData, nSize, packed.bBig, i, listGaps, nBlockSize, pListBlocks, &nEnd)) {
            return true;
        }
    }

    pListBlocks->clear();

    return false;
}

static qint64 _toOffset(const _ELF &elf, quint64 nAddress, qint64 nBytes, qint64 nSize)
{
    for (const _SEGMENT &segment : elf.listSegments) {
        if ((segment.nType == 1) && (nAddress >= segment.nAddress) && ((nAddress - segment.nAddress) < segment.nFileSize)) {
            const quint64 nOffset = segment.nOffset + (nAddress - segment.nAddress);

            return ((nOffset < (quint64)nSize) && (nBytes <= (nSize - (qint64)nOffset))) ? (qint64)nOffset : -1;
        }
    }

    return -1;
}

// The loader took the place of the first start function of a library: DT_INIT, or the first entry of DT_INIT_ARRAY. For
// the second UPX also changes the relocation of that entry, the unused first symbol and the value of the last dynamic entry
static bool _restoreStart(QByteArray *pbaData, const _ELF &original, quint64 nLoader, quint64 nStart)
{
    char *pData = pbaData->data();
    const qint64 nSize = pbaData->size();
    const bool bBig = original.bBig;
    const bool b64 = original.b64;
    const qint32 nWord = b64 ? 8 : 4;
    qint64 nDynamic = -1;
    qint64 nDynamicSize = 0;

    for (const _SEGMENT &segment : original.listSegments) {
        if ((segment.nType == 2) && (segment.nFileSize < (quint64)nSize)) {
            nDynamic = _toOffset(original, segment.nAddress, (qint64)segment.nFileSize, nSize);
            nDynamicSize = (qint64)segment.nFileSize;
        }
    }

    if (nDynamic < 0) {
        return false;
    }

    quint64 nArray = 0;
    quint64 nSymbols = 0;
    quint64 nRela = 0;
    quint64 nRelaSize = 0;
    quint64 nRel = 0;
    qint64 nLast = -1;

    for (qint64 i = nDynamic; (i + 2 * nWord) <= (nDynamic + nDynamicSize); i += 2 * nWord) {
        const quint64 nTag = _readWord(pData + i, bBig, b64);
        const quint64 nValue = _readWord(pData + i + nWord, bBig, b64);

        if (nTag == 0) {
            nLast = i + nWord;
            break;
        } else if ((nTag == 12) && (nValue == nLoader)) {
            _write(pData + i + nWord, nStart, nWord, bBig);

            return true;
        } else if (nTag == 25) {
            nArray = nValue;
        } else if (nTag == 6) {
            nSymbols = nValue;
        } else if (nTag == 7) {
            nRela = nValue;
        } else if (nTag == 8) {
            nRelaSize = nValue;
        } else if (nTag == 17) {
            nRel = nValue;
        }
    }

    const qint64 nSlot = nArray ? _toOffset(original, nArray, nWord, nSize) : -1;
    bool bResult = false;

    if ((nSlot >= 0) && (_readWord(pData + nSlot, bBig, b64) == nLoader)) {
        _write(pData + nSlot, nStart, nWord, bBig);
        bResult = true;
    }

    const qint64 nTable = (nRela && nArray && (nRelaSize <= (quint64)nSize)) ? _toOffset(original, nRela, (qint64)nRelaSize, nSize) : -1;

    if (nTable >= 0) {
        for (qint64 i = nTable; (i + 3 * nWord) <= (nTable + (qint64)nRelaSize); i += 3 * nWord) {
            if ((_readWord(pData + i, bBig, b64) == nArray) && (_readWord(pData + i + 2 * nWord, bBig, b64) == nLoader)) {
                _write(pData + i + 2 * nWord, nStart, nWord, bBig);
                bResult = true;
                break;
            }
        }
    }

    if (!bResult) {
        return false;
    }

    const qint64 nSymbolSize = b64 ? 24 : 16;
    const qint64 nSymbol = nSymbols ? _toOffset(original, nSymbols, nSymbolSize, nSize) : -1;

    if ((nSymbol >= 0) && (_readWord(pData + nSymbol, bBig, b64) == nArray)) {
        memset(pData + nSymbol, 0, nSymbolSize);
    }

    if (nLast >= 0) {
        const quint64 nValue = _readWord(pData + nLast, bBig, b64);

        if (nValue && ((nValue == nRela) || (nValue == nRel))) {
            _write(pData + nLast, 0, nWord, bBig);
        }
    }

    return true;
}

// decodes the blocks into their places; false = stopped at a damaged one
static bool _fill(const char *pData, const QList<_BLOCK> &listBlocks, const QList<_EXTENT> &listParts, QByteArray *pbaResult, quint32 *pnAdlerOriginal,
                  quint32 *pnAdlerPacked, QString *psError)
{
    qint32 nBlock = 0;

    for (const _EXTENT &part : listParts) {
        qint64 nDone = 0;

        while (nDone < part.nSize) {
            const _BLOCK &block = listBlocks.at(nBlock++);
            QByteArray baBlock;

            if (!_decode(pData, block, &baBlock, psError)) {
                return false;
            }

            memcpy(pbaResult->data() + part.nOffset + nDone, baBlock.constData(), baBlock.size());
            *pnAdlerOriginal = _adler32(*pnAdlerOriginal, baBlock.constData(), baBlock.size());
            *pnAdlerPacked = _adler32(*pnAdlerPacked, pData + block.nOffset, block.nPackedSize);
            nDone += baBlock.size();
        }
    }

    return true;
}

HelperElfUpx::RESULT HelperElfUpx::unpack(const char *pData, qint64 nSize, qint64 nMaxOutput)
{
    RESULT result = {};
    const INFO info = inspect(pData, nSize);

    if (!info.isValid()) {
        result.sError = QString("Not packed with UPX, or damaged");

        return result;
    }

    const _ELF packed = _readElf(pData, nSize, false);
    const bool bBig = packed.bBig;
    const qint64 nFirst = info.nInfoOffset + _N_INFO_SIZE;
    quint32 nAdlerOriginal = 1;
    quint32 nAdlerPacked = 1;
    bool bLibrary = false;
    bool bStart = true;
    QList<_BLOCK> listBlocks;
    QList<_BLOCK> listGapBlocks;
    QList<_EXTENT> listParts;
    QList<_EXTENT> listGaps;
    qint64 nEnd = 0;

    if (info.bMarksChanged) {
        result.listLog.append(QString("The UPX marks were changed"));
    }

    if (info.bSizesChanged) {
        result.listLog.append(QString("The UPX sizes were changed"));
    }

    if (info.nFileSize > nMaxOutput) {
        result.sError = QString("The original file is too large");

        return result;
    }

    if (info.layout == LAYOUT_WHOLE) {
        listParts.append({0, info.nFileSize});

        if (!_walkAny(pData, nSize, bBig, nFirst, listParts, info.nBlockSize, &listBlocks, &nEnd)) {
            result.sError = QString("The compressed blocks are damaged");

            return result;
        }

        result.baData = QByteArray(info.nFileSize, 0);

        if (!_fill(pData, listBlocks, listParts, &result.baData, &nAdlerOriginal, &nAdlerPacked, &result.sError)) {
            result.baData.clear();

            return result;
        }

        result.bComplete = true;
    } else {
        _BLOCK block = {};
        QByteArray baHead;

        if (!_readBlock(pData, nSize, nFirst, bBig, &block) || !_decode(pData, block, &baHead, &result.sError)) {
            return result;
        }

        const _ELF original = _readElf(baHead.constData(), baHead.size(), true);
        QList<quint64> listAddresses;
        const QList<_EXTENT> listLoads = _loadedParts(original, nMaxOutput, &listAddresses);
        const qint64 nHead = baHead.size();

        if (listLoads.isEmpty() || (listLoads.first().nOffset != 0) || (listLoads.first().nSize < nHead)) {
            result.sError = QString("The original program headers are damaged");

            return result;
        }

        qint64 nLoadedEnd = 0;

        for (const _EXTENT &load : listLoads) {
            nLoadedEnd = qMax(nLoadedEnd, load.nOffset + load.nSize);
        }

        // a program: every segment is packed
        listParts.append({0, nHead});

        for (const _EXTENT &load : listLoads) {
            const qint64 nSkip = (load.nOffset < nHead) ? qMin(load.nSize, nHead - load.nOffset) : 0;

            if (load.nSize > nSkip) {
                listParts.append({load.nOffset + nSkip, load.nSize - nSkip});
            }
        }

        QList<_EXTENT> listKept;       // of the original
        QList<qint64> listKeptOffset;  // where that is in the packed file
        quint64 nStart = 0;

        if (!_walkAny(pData, nSize, bBig, nFirst, listParts, info.nBlockSize, &listBlocks, &nEnd)) {
            // a library: its start and the segments that are still in the packed file are not packed
            const qint64 nLoader = _toOffset(packed, packed.nEntry, 1, nSize);
            qint64 nKept = info.nInfoOffset - _N_INFO_SIZE;
            bLibrary = true;

            if (nLoader >= _N_INFO_SIZE) {
                const qint64 nValue = _read32(pData + nLoader - 4, bBig);
                nStart = _read32(pData + nLoader - 12, bBig);

                if ((nValue <= nKept) && (nValue > (nKept - 4))) {
                    nKept = nValue;
                }
            }

            listParts.clear();
            listParts.append({0, nHead});

            for (qint32 i = 0; i < listLoads.size(); i++) {
                const _EXTENT load = listLoads.at(i);
                const qint64 nLoadEnd = load.nOffset + load.nSize;
                qint64 nFrom = load.nOffset;
                bool bKept = false;

                if (nFrom < nKept) {
                    listKept.append({nFrom, qMin(nLoadEnd, nKept) - nFrom});
                    listKeptOffset.append(nFrom);
                    nFrom = qMin(nLoadEnd, nKept);
                }

                for (const _SEGMENT &segment : packed.listSegments) {
                    if ((i > 0) && (nFrom == load.nOffset) && (segment.nType == 1) && (segment.nAddress == listAddresses.at(i)) &&
                        (segment.nFileSize == (quint64)load.nSize) && (segment.nOffset <= (quint64)nSize) &&
                        (segment.nFileSize <= ((quint64)nSize - segment.nOffset))) {
                        listKept.append(load);
                        listKeptOffset.append((qint64)segment.nOffset);
                        bKept = true;
                        break;
                    }
                }

                if (!bKept && (nLoadEnd > nFrom)) {
                    listParts.append({nFrom, nLoadEnd - nFrom});
                }
            }

            if (!_walkAny(pData, nSize, bBig, nFirst, listParts, info.nBlockSize, &listBlocks, &nEnd)) {
                result.sError = QString("The compressed blocks are damaged");

                return result;
            }
        }

        // the size of the original: as UPX noted it, or where its section table ends
        qint64 nFileSize = 0;
        const QList<qint64> listSizes = {info.nFileSize, (qint64)original.nSectionsEnd};

        for (qint64 nCandidate : listSizes) {
            if ((nCandidate < nLoadedEnd) || (nCandidate > nMaxOutput) || result.bComplete) {
                continue;
            }

            listGaps = _gaps(listLoads, nCandidate);

            if (listGaps.isEmpty() || _findGapBlocks(pData, nSize, packed, nEnd, listGaps, info.nBlockSize, &listGapBlocks)) {
                nFileSize = nCandidate;
                result.bComplete = true;
            }
        }

        if (!result.bComplete) {
            // no size anywhere: take the blocks up to the end mark
            nFileSize = nLoadedEnd;
            listGaps = _gaps(listLoads, nLoadedEnd);

            if (!listGaps.isEmpty() && _findGapBlocks(pData, nSize, packed, nEnd, listGaps, 0, &listGapBlocks)) {
                qint64 nNext = listGapBlocks.last().nOffset + listGapBlocks.last().nPackedSize;
                qint64 nTail = 0;

                while (_readBlock(pData, nSize, nNext, bBig, &block) && (block.nOriginalSize <= (nMaxOutput - nLoadedEnd - nTail))) {
                    listGapBlocks.append(block);
                    nTail += block.nOriginalSize;
                    nNext = block.nOffset + block.nPackedSize;
                }

                if (nTail) {
                    listGaps.append({nLoadedEnd, nTail});
                    nFileSize += nTail;
                }

                result.bComplete = (nNext <= (nSize - 4)) && (_read32(pData + nNext, bBig) == 0);
            } else {
                listGaps.clear();
            }
        }

        result.baData = QByteArray(nFileSize, 0);

        for (qint32 i = 0; i < listKept.size(); i++) {
            const _EXTENT &kept = listKept.at(i);

            if (kept.nSize <= (nSize - listKeptOffset.at(i))) {
                memcpy(result.baData.data() + kept.nOffset, pData + listKeptOffset.at(i), kept.nSize);
            }
        }

        if (!_fill(pData, listBlocks, listParts, &result.baData, &nAdlerOriginal, &nAdlerPacked, &result.sError)) {
            result.baData.clear();
            result.bComplete = false;

            return result;
        }

        QString sGapError;

        if (!listGaps.isEmpty() && !_fill(pData, listGapBlocks, listGaps, &result.baData, &nAdlerOriginal, &nAdlerPacked, &sGapError)) {
            result.bComplete = false;
        }

        if (!result.bComplete) {
            // without the end of the file there is no section table: other tools would complain about it
            char *pTail = result.baData.data() + (original.b64 ? 58 : 46);
            memset(result.baData.data() + (original.b64 ? 40 : 32), 0, original.b64 ? 8 : 4);
            memset(pTail + 2, 0, 4);
            result.listLog.append(QString("The end of the file is missing (sections, symbols)"));
        }

        if (bLibrary) {
            bStart = (_toOffset(original, nStart, 1, nFileSize) >= 0) && _restoreStart(&result.baData, original, packed.nEntry, nStart);

            if (!bStart) {
                result.listLog.append(QString("The first start function of the library could not be restored"));
            }
        }
    }

    result.bSuccess = true;

    if (info.nHeaderOffset >= 0) {
        const bool bRight = result.bComplete && (nAdlerOriginal == info.nAdlerOriginal);
        result.bVerified = bRight && bStart;

        if (bRight) {
            result.listLog.append(bLibrary ? QString("Checksum of the packed parts is right") : QString("Checksum is right"));
        } else if (result.bComplete) {
            result.listLog.append((nAdlerPacked == info.nAdlerPacked) ? QString("The checksum was changed") : QString("Checksum is wrong"));
        }
    } else {
        result.listLog.append(QString("No checksum found"));
    }

    if (info.nExtraOffset >= 0) {
        result.listLog.append(QString("Data added after the packed program: %1 bytes").arg(nSize - info.nExtraOffset));
    }

    return result;
}
