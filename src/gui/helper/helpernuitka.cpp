// DiE Helper (fork addition): Nuitka programs (see helpernuitka.h).
#include "helpernuitka.h"

#include <QSet>
#include <QStringList>
#include <QtEndian>
#include <algorithm>
#include <cstring>
#include <memory>
#include <string_view>

#include "helperfiles.h"
#include "xzstddecoder.h"

static const char g_szZstdMagic[] = "\x28\xB5\x2F\xFD";
static const char g_szOneFileMark[] = "NUITKA_ONEFILE_PARENT";  // the variable the starter sets for the program
static const char g_szByteCodeName[] = ".bytecode";
static const qint64 N_MAX_TABLE = 16 * 1024 * 1024;
static const qint32 N_MAX_CANDIDATES = 64;
static const qint32 N_MAX_ENTRIES = 50000;
static const qint32 N_MAX_DEPTH = 100;
static const qint32 N_MAX_VALUE_TEXT = 4000;  // one value in an outline

static qint64 _find(const char *pData, qint64 nSize, const char *pWhat, qint64 nWhat, qint64 nFrom = 0)
{
    if ((nFrom < 0) || (nFrom >= nSize)) {
        return -1;
    }

    const size_t nResult = std::string_view(pData, (size_t)nSize).find(std::string_view(pWhat, (size_t)nWhat), (size_t)nFrom);

    return (nResult == std::string_view::npos) ? -1 : (qint64)nResult;
}

// ---- the files of a one-file program

namespace {

struct ENTRY {
    QString sName;
    bool bLink;
    qint64 nSize;
    quint32 nChecksum;  // CRC32, 0 = none
};

}  // namespace

// a zero-terminated name; false when it does not end inside the data
static bool _readName(const char *pData, qint64 nSize, qint64 *pnPos, bool bWide, QString *psName)
{
    const qint64 nStep = bWide ? 2 : 1;

    for (qint64 n = *pnPos; (n + nStep <= nSize) && (n - *pnPos < 0x10000); n += nStep) {
        if ((pData[n] == 0) && (!bWide || (pData[n + 1] == 0))) {
            if (bWide) {
                QString sName;

                for (qint64 i = *pnPos; i < n; i += 2) {
                    sName.append(QChar(qFromLittleEndian<quint16>(pData + i)));
                }

                *psName = sName;
            } else {
                *psName = QString::fromUtf8(pData + *pnPos, n - *pnPos);
            }

            *pnPos = n + nStep;
            return true;
        }
    }

    return false;
}

// the whole table must fit: the entries end where it ends, and the last one (only) is marked
static bool _readTable(const char *pTable, qint64 nSize, bool bWide, bool bChecksums, QList<ENTRY> *pListEntries)
{
    qint64 nPos = 0;
    const qint64 nFixed = bChecksums ? 16 : 12;
    pListEntries->clear();

    while (nPos + nFixed < nSize) {
        const quint32 nFlags = qFromLittleEndian<quint32>(pTable + nPos);
        const quint64 nFileSize = qFromLittleEndian<quint64>(pTable + nPos + nFixed - 8);
        ENTRY entry = {};
        entry.bLink = (nFlags & 2);
        entry.nSize = (qint64)nFileSize;
        entry.nChecksum = bChecksums ? qFromLittleEndian<quint32>(pTable + nPos + 4) : 0;
        nPos += nFixed;

        if ((nFlags & ~7U) || (nFileSize > (1ULL << 40)) || !_readName(pTable, nSize, &nPos, bWide, &entry.sName) || entry.sName.isEmpty()) {
            return false;
        }

        QString sTarget;

        if (entry.bLink && !_readName(pTable, nSize, &nPos, bWide, &sTarget)) {
            return false;
        }

        pListEntries->append(entry);

        if (nFlags & 4) {
            return nPos == nSize;
        }

        if (pListEntries->count() >= N_MAX_ENTRIES) {
            return false;
        }
    }

    return false;
}

// is nOffset the header (table size, data size) of a table that ends at nData?
static bool _checkTable(const char *pData, qint64 nSize, qint64 nOffset, HelperNuitka::PAYLOAD *pPayload)
{
    if ((nOffset < 0) || (nOffset + 16 > nSize)) {
        return false;
    }

    const quint64 nTable = qFromLittleEndian<quint64>(pData + nOffset);
    const quint64 nBody = qFromLittleEndian<quint64>(pData + nOffset + 8);
    const qint64 nRest = nSize - nOffset - 16;

    if ((nTable < 14) || (nTable > (quint64)N_MAX_TABLE) || ((qint64)nTable > nRest) || !nBody || (nBody > (quint64)(nRest - (qint64)nTable))) {
        return false;
    }

    QList<ENTRY> listEntries;

    for (bool bWide : {true, false}) {
        for (bool bChecksums : {true, false}) {
            if (_readTable(pData + nOffset + 16, (qint64)nTable, bWide, bChecksums, &listEntries)) {
                pPayload->layout = HelperNuitka::LAYOUT_TABLE;
                pPayload->nOffset = nOffset + 16;
                pPayload->nTableSize = (qint64)nTable;
                pPayload->nDataOffset = nOffset + 16 + (qint64)nTable;
                pPayload->nDataSize = (qint64)nBody;
                pPayload->bCompressed = (nBody >= 4) && (memcmp(pData + pPayload->nDataOffset, g_szZstdMagic, 4) == 0);
                pPayload->bWideNames = bWide;
                pPayload->bChecksums = bChecksums;
                return true;
            }
        }
    }

    return false;
}

// "KAY" + Zstandard, or "KAX" + the first file's name
static bool _checkStream(const char *pData, qint64 nSize, qint64 nOffset, bool bWide, HelperNuitka::PAYLOAD *pPayload)
{
    if ((nOffset < 0) || (nOffset + 16 > nSize) || (memcmp(pData + nOffset, "KA", 2) != 0)) {
        return false;
    }

    const char cType = pData[nOffset + 2];
    const qint64 nData = nOffset + 3;

    if (cType == 'X') {
        qint64 nPos = nData;
        QString sName;

        if (!_readName(pData, qMin(nSize, nData + 2048), &nPos, bWide, &sName) || sName.isEmpty()) {
            return false;
        }

        for (const QChar &c : sName) {
            if (!c.isPrint()) {
                return false;
            }
        }
    } else if ((cType != 'Y') || (memcmp(pData + nData, g_szZstdMagic, 4) != 0)) {
        return false;
    }

    pPayload->layout = HelperNuitka::LAYOUT_STREAM;
    pPayload->nOffset = nData;
    pPayload->nDataOffset = nData;
    pPayload->nDataSize = nSize - nData;
    pPayload->bCompressed = (cType == 'Y');
    pPayload->bWideNames = bWide;

    return true;
}

HelperNuitka::PAYLOAD HelperNuitka::findPayload(const char *pData, qint64 nSize)
{
    PAYLOAD result = {};

    if (!pData || (nSize < 1024) || (_find(pData, nSize, g_szOneFileMark, sizeof(g_szOneFileMark) - 1) < 0)) {
        return result;
    }

    const bool bWindows = (memcmp(pData, "MZ", 2) == 0);

    // appended to the program: the last 8 bytes are its size (a signature can follow, so other places are tried too)
    {
        const quint64 nAttached = qFromLittleEndian<quint64>(pData + nSize - 8);

        if (nAttached && (nAttached < (quint64)(nSize - 8))) {
            const qint64 nStart = nSize - 8 - (qint64)nAttached;

            if (_checkStream(pData, nSize - 8, nStart, bWindows, &result) || _checkTable(pData, nSize - 8, nStart, &result) ||
                ((memcmp(pData + nStart, "KAYKAY!", 7) == 0) && _checkTable(pData, nSize - 8, nStart + 7, &result))) {
                return result;
            }
        }
    }

    // in a resource or in the program's data: at the start of the compressed stream, or of the first program file
    const struct {
        const char *pMagic;
        qint32 nMagic;
    } starts[] = {{g_szZstdMagic, 4}, {"MZ", 2}, {"\x7F" "ELF", 4}};

    for (const auto &start : starts) {
        qint32 nCandidates = 0;

        for (qint64 n = _find(pData, nSize, start.pMagic, start.nMagic, 16); (n >= 0) && (nCandidates < N_MAX_CANDIDATES); n = _find(pData, nSize, start.pMagic, start.nMagic, n + 1)) {
            nCandidates++;

            if ((start.nMagic == 4) && (start.pMagic == g_szZstdMagic) && _checkStream(pData, nSize, n - 3, bWindows, &result)) {
                return result;
            }

            // the table lies right before the data: look back for the header whose first field is that distance
            const qint64 nLimit = qMax<qint64>(0, n - 16 - ((start.pMagic == g_szZstdMagic) ? N_MAX_TABLE : N_MAX_TABLE / 16));

            for (qint64 nHeader = n - 16 - 14; nHeader >= nLimit; nHeader--) {
                quint64 nTable = 0;
                memcpy(&nTable, pData + nHeader, 8);

                if ((qFromLittleEndian(nTable) == (quint64)(n - 16 - nHeader)) && _checkTable(pData, nSize, nHeader, &result)) {
                    return result;
                }
            }
        }
    }

    // not compressed, one stream: "KAX" and a file name
    for (qint64 n = _find(pData, nSize, "KAX", 3); n >= 0; n = _find(pData, nSize, "KAX", 3, n + 1)) {
        if (_checkStream(pData, nSize, n, bWindows, &result)) {
            return result;
        }
    }

    return result;
}

namespace {

// the payload's data, compressed or not, read from front to back
class STREAM {
public:
    STREAM(const char *pData, qint64 nSize, bool bCompressed) : m_pData(pData), m_nSize(nSize), m_nPos(0), m_bCompressed(bCompressed), m_bEnd(false), m_pStream(nullptr), m_nReady(0)
    {
        if (bCompressed) {
            m_pStream = ZSTD_createDStream();
            m_bEnd = !m_pStream || ZSTD_isError(ZSTD_initDStream(m_pStream));

            if (m_pStream) {
                ZSTD_DCtx_setMaxWindowSize(m_pStream, (size_t)1 << 27);  // Nuitka's level 22 uses 128 MB at most
            }
        }
    }

    ~STREAM()
    {
        if (m_pStream) {
            ZSTD_freeDStream(m_pStream);
        }
    }

    STREAM(const STREAM &) = delete;
    STREAM &operator=(const STREAM &) = delete;

    // false when fewer bytes are left; pResult may be null (skip)
    bool read(qint64 nSize, QByteArray *pResult)
    {
        if (pResult) {
            pResult->clear();
        }

        while (nSize > 0) {
            if (m_nReady >= m_baBuffer.size()) {
                if (!_fill()) {
                    return false;
                }
            }

            const qint64 nPart = qMin<qint64>(nSize, m_baBuffer.size() - m_nReady);

            if (pResult) {
                pResult->append(m_baBuffer.constData() + m_nReady, nPart);
            }

            m_nReady += nPart;
            nSize -= nPart;
        }

        return true;
    }

    bool peek(qint64 nSize, QByteArray *pResult)
    {
        while (m_baBuffer.size() - m_nReady < nSize) {
            const QByteArray baRest = m_baBuffer.mid(m_nReady);

            if (!_fill()) {
                m_baBuffer = baRest;
                m_nReady = 0;
                return false;
            }

            m_baBuffer.prepend(baRest);
        }

        *pResult = m_baBuffer.mid(m_nReady, nSize);
        return true;
    }

private:
    // the next piece into the buffer, whose old content is used up
    bool _fill()
    {
        static const qint64 N_PIECE = 1024 * 1024;
        m_baBuffer.clear();
        m_nReady = 0;

        if (!m_bCompressed) {
            const qint64 nPart = qMin(N_PIECE, m_nSize - m_nPos);

            if (nPart <= 0) {
                return false;
            }

            m_baBuffer = QByteArray(m_pData + m_nPos, nPart);
            m_nPos += nPart;
            return true;
        }

        while (!m_bEnd) {
            QByteArray baOut(N_PIECE, Qt::Uninitialized);
            ZSTD_inBuffer input = {m_pData, (size_t)m_nSize, (size_t)m_nPos};
            ZSTD_outBuffer output = {baOut.data(), (size_t)baOut.size(), 0};
            const size_t nResult = ZSTD_decompressStream(m_pStream, &output, &input);
            const bool bMoved = ((qint64)input.pos != m_nPos) || output.pos;
            m_nPos = (qint64)input.pos;
            m_bEnd = ZSTD_isError(nResult) || (nResult == 0) || !bMoved;

            if (output.pos) {
                baOut.truncate((qsizetype)output.pos);
                m_baBuffer = baOut;
                return true;
            }
        }

        return false;
    }

    const char *m_pData;
    qint64 m_nSize;
    qint64 m_nPos;
    bool m_bCompressed;
    bool m_bEnd;
    ZSTD_DStream *m_pStream;
    QByteArray m_baBuffer;
    qint64 m_nReady;
};

}  // namespace

static quint32 _crc32(const QByteArray &baData)
{
    static quint32 nTable[256] = {};

    if (!nTable[1]) {
        for (quint32 i = 255; i < 256; i--) {  // entry 1 last: it marks the table as ready
            quint32 nValue = i;

            for (qint32 j = 0; j < 8; j++) {
                nValue = (nValue >> 1) ^ ((nValue & 1) ? 0xEDB88320U : 0);
            }

            nTable[i] = nValue;
        }
    }

    quint32 nResult = 0xFFFFFFFFU;

    for (char c : baData) {
        nResult = (nResult >> 8) ^ nTable[(nResult ^ (quint8)c) & 0xFF];
    }

    return nResult ^ 0xFFFFFFFFU;
}

static bool _isProgramStart(const QByteArray &baData, qint32 nOffset)
{
    return (baData.mid(nOffset, 2) == "MZ") || (baData.mid(nOffset, 4) == QByteArray("\x7F" "ELF", 4));
}

QString HelperNuitka::readFiles(const char *pData, qint64 nSize, const PAYLOAD &payload, qint32 *pnSkipped, qint32 *pnDamaged,
                                const std::function<bool(const QString &sName, const QByteArray &baData)> &function)
{
    if (!payload.isValid() || (payload.nDataOffset + payload.nDataSize > nSize)) {
        return QString("No Nuitka archive");
    }

    STREAM stream(pData + payload.nDataOffset, payload.nDataSize, payload.bCompressed);
    const QString sBroken = QString("The archive ends early or is damaged");
    QByteArray baFile;

    // one file; too large ones are passed over
    auto handle = [&](const QString &sName, qint64 nFileSize, quint32 nExpected, bool *pbStop) {
        if (nFileSize > HelperFiles::N_MAX_ENTRY) {
            (*pnSkipped)++;
            return stream.read(nFileSize, nullptr);
        }

        if (!stream.read(nFileSize, &baFile)) {
            return false;
        }

        if (nExpected) {
            const quint32 nActual = _crc32(baFile);
            *pnDamaged += ((nActual ? nActual : 1) != nExpected) ? 1 : 0;  // Nuitka stores 1 for a checksum of 0
        }

        *pbStop = !function(sName, baFile);
        return true;
    };

    bool bStop = false;

    if (payload.layout == LAYOUT_TABLE) {
        QList<ENTRY> listEntries;
        _readTable(pData + payload.nOffset, payload.nTableSize, payload.bWideNames, payload.bChecksums, &listEntries);

        for (const ENTRY &entry : listEntries) {
            if (!entry.bLink && !handle(entry.sName, entry.nSize, entry.nChecksum, &bStop)) {
                return sBroken;
            }

            if (bStop) {
                break;
            }
        }

        return QString();
    }

    // one stream: name, [flags on Linux], size, [CRC32], data ... and an empty name at the end
    qint32 nChecksumSize = -1;  // bytes between size and data; the first file is the program, which shows it

    auto readName = [&](QString *psName) {
        QByteArray baName;
        QByteArray baChar;
        const qint32 nStep = payload.bWideNames ? 2 : 1;

        while (baName.size() < 0x10000) {
            if (!stream.read(nStep, &baChar)) {
                return false;
            }

            if (baChar.count('\0') == nStep) {
                qint64 nPos = 0;
                return _readName((baName + baChar).constData(), baName.size() + nStep, &nPos, payload.bWideNames, psName);
            }

            baName += baChar;
        }

        return false;
    };

    for (qint32 i = 0; i < N_MAX_ENTRIES; i++) {
        QString sName;
        QByteArray baField;

        if (!readName(&sName)) {
            return sBroken;
        }

        if (sName.isEmpty()) {
            break;
        }

        if (!payload.bWideNames) {
            if (!stream.read(1, &baField)) {
                return sBroken;
            }

            if (baField.at(0) & 2) {  // a link: its target follows, no data
                if (!readName(&sName)) {
                    return sBroken;
                }

                continue;
            }
        }

        if (!stream.read(8, &baField)) {
            return sBroken;
        }

        const quint64 nFileSize = qFromLittleEndian<quint64>(baField.constData());

        if (nChecksumSize == -1) {
            QByteArray baStart;
            stream.peek(8, &baStart);
            nChecksumSize = _isProgramStart(baStart, 0) ? 0 : (_isProgramStart(baStart, 4) ? 4 : -2);

            if (nChecksumSize == -2) {
                return QString("This kind of Nuitka archive is not known (each file compressed on its own, or a newer format)");
            }
        }

        baField.clear();

        if ((nFileSize > (1ULL << 40)) || !stream.read(nChecksumSize, &baField) ||
            !handle(sName, (qint64)nFileSize, nChecksumSize ? qFromLittleEndian<quint32>(baField.constData()) : 0, &bStop)) {
            return sBroken;
        }

        if (bStop) {
            break;
        }
    }

    return QString();
}

// ---- the constants: per module "name\0", size, number of values, the values, "."

namespace {

struct CHUNK {
    QString sName;
    qint64 nOffset;  // of the number of values
    qint64 nSize;
};

struct FUNCTION {
    QString sName;
    QString sParent;  // the classes / functions around it: "NoteBook", "outer.<locals>"
    QStringList listVariables;
    qint32 nArguments;
    qint32 nKeywordOnly;
    qint32 nPositionalOnly;
    quint64 nFlags;
    qint32 nLine;
    bool bClass;

    QString path() const { return sParent.isEmpty() ? sName : (sParent + "." + sName); }
};

struct VALUE {
    char cType;            // the tag; 0 = none
    QString sText;         // as Python writes it
    QString sPlain;        // texts and names: the characters
    QStringList listPlain;  // tuples of names
};

// The format differs a little between Nuitka versions; which reading is right shows when all values end where the module ends
struct DIALECT {
    bool bDictMinusOne;  // Nuitka 4 stores a dictionary's length minus one
    qint32 nFlagShift;   // Python before 3.11 has no flag for the qualified name
};

class READER {
public:
    READER(const char *pData, qint64 nSize, const DIALECT &dialect) : m_pData(pData), m_nSize(nSize), m_nPos(0), m_dialect(dialect), m_bError(false), m_last() {}

    QList<VALUE> listValues;
    QList<FUNCTION> listFunctions;

    bool readAll()
    {
        if (m_nSize < 3) {
            return false;
        }

        const qint32 nCount = qFromLittleEndian<quint16>(m_pData);
        m_nPos = 2;

        for (qint32 i = 0; (i < nCount) && !m_bError; i++) {
            const VALUE value = _value(0);

            if (!m_bError) {
                listValues.append(value);
            }
        }

        return !m_bError && (m_nPos == m_nSize - 1) && (m_pData[m_nPos] == '.');
    }

private:
    VALUE _fail()
    {
        m_bError = true;
        return VALUE();
    }

    quint8 _byte()
    {
        if (m_nPos >= m_nSize) {
            m_bError = true;
            return 0;
        }

        return (quint8)m_pData[m_nPos++];
    }

    quint64 _length()
    {
        quint64 nResult = 0;

        for (qint32 nShift = 0; nShift < 64; nShift += 7) {
            const quint8 nByte = _byte();
            nResult |= (quint64)(nByte & 0x7F) << nShift;

            if (!(nByte & 0x80)) {
                return nResult;
            }
        }

        m_bError = true;
        return 0;
    }

    QByteArray _bytes(quint64 nCount)
    {
        if (nCount > (quint64)(m_nSize - m_nPos)) {
            m_bError = true;
            return QByteArray();
        }

        const QByteArray baResult(m_pData + m_nPos, (qsizetype)nCount);
        m_nPos += (qint64)nCount;
        return baResult;
    }

    QByteArray _zeroTerminated()
    {
        const void *pEnd = memchr(m_pData + m_nPos, 0, (size_t)(m_nSize - m_nPos));

        if (!pEnd) {
            m_bError = true;
            return QByteArray();
        }

        const QByteArray baResult = _bytes((const char *)pEnd - (m_pData + m_nPos));
        m_nPos++;
        return baResult;
    }

    static QString _quoted(const QString &sText)
    {
        QString sResult = "'";
        const QString sCut = sText.left(N_MAX_VALUE_TEXT);

        for (const QChar &c : sCut) {
            if ((c == '\'') || (c == '\\')) {
                sResult += QString("\\") + c;
            } else if (c == '\n') {
                sResult += "\\n";
            } else if (c == '\r') {
                sResult += "\\r";
            } else if (c == '\t') {
                sResult += "\\t";
            } else if (c.isPrint() || c.isSurrogate()) {
                sResult += c;
            } else {
                sResult += QString("\\u%1").arg(c.unicode(), 4, 16, QChar('0'));
            }
        }

        return sResult + "'" + ((sText.size() > sCut.size()) ? QString("  # ... %1 characters in all").arg(sText.size()) : QString());
    }

    static QString _quoted(const QByteArray &baData)
    {
        QString sResult = "b'";
        const QByteArray baCut = baData.left(N_MAX_VALUE_TEXT / 4);

        for (char c : baCut) {
            if ((c == '\'') || (c == '\\')) {
                sResult += QString("\\") + QChar(c);
            } else if ((c >= 0x20) && (c < 0x7F)) {
                sResult += QChar(c);
            } else {
                sResult += QString("\\x%1").arg((quint8)c, 2, 16, QChar('0'));
            }
        }

        return sResult + "'" + ((baData.size() > baCut.size()) ? QString("  # ... %1 bytes in all").arg(baData.size()) : QString());
    }

    static VALUE _make(char cType, const QString &sText) { return {cType, sText, QString(), QStringList()}; }

    static VALUE _text(char cType, const QString &sPlain) { return {cType, _quoted(sPlain), sPlain, QStringList()}; }

    static QString _joined(const QStringList &list)
    {
        QString sResult = list.join(", ");
        return (sResult.size() > N_MAX_VALUE_TEXT) ? (sResult.left(N_MAX_VALUE_TEXT) + " ...") : sResult;
    }

    QStringList _items(quint64 nCount, qint32 nDepth, QStringList *pListPlain = nullptr)
    {
        QStringList listResult;
        m_last = VALUE();

        if (nCount > (quint64)(m_nSize - m_nPos)) {
            m_bError = true;
        }

        for (quint64 i = 0; (i < nCount) && !m_bError; i++) {
            const VALUE value = _value(nDepth + 1);
            listResult.append(value.sText);

            if (pListPlain) {
                pListPlain->append(value.sPlain);
            }
        }

        return listResult;
    }

    VALUE _dictionary(quint64 nCount, qint32 nDepth, const QString &sFormat)
    {
        // all keys, then all values
        const QStringList listKeys = _items(nCount, nDepth);
        const QStringList listItems = _items(nCount, nDepth);
        QStringList listPairs;

        for (qsizetype i = 0; (i < listKeys.count()) && (i < listItems.count()); i++) {
            listPairs.append(listKeys.at(i) + ": " + listItems.at(i));
        }

        return _make('D', sFormat.arg(_joined(listPairs)));
    }

    QString _double()
    {
        const QByteArray baData = _bytes(8);
        return (baData.size() == 8) ? QString::number(qFromLittleEndian<double>(baData.constData()), 'g', 17) : QString();
    }

    // parts of 31 bits, the highest first
    QString _bigNumber()
    {
        const quint64 nParts = _length();
        QList<quint32> listDigits;  // base 10^9, lowest first

        if (nParts > 2000) {
            for (quint64 i = 0; (i < nParts) && !m_bError; i++) {
                _length();
            }

            return QString("0  # a number of about %1 bits").arg(nParts * 31);
        }

        for (quint64 i = 0; (i < nParts) && !m_bError; i++) {
            quint64 nCarry = _length();

            for (quint32 &nDigit : listDigits) {
                const quint64 nTemp = ((quint64)nDigit << 31) + nCarry;
                nDigit = (quint32)(nTemp % 1000000000ULL);
                nCarry = nTemp / 1000000000ULL;
            }

            while (nCarry) {
                listDigits.append((quint32)(nCarry % 1000000000ULL));
                nCarry /= 1000000000ULL;
            }
        }

        QString sResult = listDigits.isEmpty() ? QString("0") : QString::number(listDigits.last());

        for (qsizetype i = listDigits.count() - 2; i >= 0; i--) {
            sResult += QString("%1").arg(listDigits.at(i), 9, 10, QChar('0'));
        }

        return sResult;
    }

    VALUE _code(char cType, qint32 nDepth)
    {
        FUNCTION function = {};
        m_last = VALUE();
        function.nFlags = _length() << m_dialect.nFlagShift;  // now: 1 parent, 2 outer variables, 4 keyword-only, 8 positional-only

        if (cType == 'K') {
            return _make(cType, "<module>");
        }

        function.bClass = (cType == 'W');
        function.sName = (cType == 'Y') ? QString("<genexpr>") : _value(nDepth + 1).sPlain;
        const quint64 nLine = _length();
        function.nLine = (nLine < 100000000) ? (qint32)nLine + 1 : 0;
        const VALUE variables = _value(nDepth + 1);

        if ((variables.cType != 'T') || function.sName.isEmpty()) {
            return _fail();
        }

        function.listVariables = variables.listPlain;
        function.nArguments = (cType == 'C') ? (qint32)qMin<quint64>(_length(), 10000) : ((cType == 'Y') ? 1 : 0);

        if (function.nFlags & 1) {
            const VALUE parent = _value(nDepth + 1);

            if (parent.sPlain.isEmpty()) {
                return _fail();
            }

            function.sParent = parent.sPlain;
        }

        if ((function.nFlags & 2) && (cType != 'W') && (_value(nDepth + 1).cType != 'T')) {
            return _fail();
        }

        if (cType == 'C') {
            function.nKeywordOnly = (function.nFlags & 4) ? (qint32)qMin<quint64>(_length() + 1, 10000) : 0;
            function.nPositionalOnly = (function.nFlags & 8) ? (qint32)qMin<quint64>(_length() + 1, 10000) : 0;
        }

        if (function.nArguments + function.nKeywordOnly > function.listVariables.count()) {
            return _fail();
        }

        if (!m_bError) {
            listFunctions.append(function);
        }

        return _make(cType, QString("<code %1>").arg(function.path()));
    }

    VALUE _value(qint32 nDepth)
    {
        if (nDepth > N_MAX_DEPTH) {
            return _fail();
        }

        const char cType = (char)_byte();
        const VALUE result = m_bError ? VALUE() : _typed(cType, nDepth);
        m_last = result;
        return result;
    }

    VALUE _typed(char cType, qint32 nDepth)
    {
        static const char *const pszAnonymous[] = {"NoneType", "ellipsis", "NotImplementedType", "function", "generator", "builtin_function_or_method", "code", "module"};
        static const char *const pszSpecial[] = {"Ellipsis", "NotImplemented", "sys.version_info"};
        static const char *const pszFloats[] = {"0.0", "-0.0", "nan", "-nan", "inf", "-inf"};

        switch (cType) {
            case 'p': return m_last.cType ? m_last : _fail();
            case 'n': return _make(cType, "None");
            case 't': return _make(cType, "True");
            case 'F': return _make(cType, "False");
            case 'T': {
                VALUE result = _make(cType, QString());
                const QStringList listItems = _items(_length(), nDepth, &result.listPlain);
                result.sText = "(" + _joined(listItems) + ((listItems.count() == 1) ? ",)" : ")");
                return result;
            }
            case 'L': return _make(cType, "[" + _joined(_items(_length(), nDepth)) + "]");
            case 'S': return _make(cType, "{" + _joined(_items(_length(), nDepth)) + "}");
            case 'P': return _make(cType, "frozenset({" + _joined(_items(_length(), nDepth)) + "})");
            case 'U': return _make(cType, "{}");
            case 'N':
            case 'D': return _dictionary(_length() + (m_dialect.bDictMinusOne ? 1 : 0), nDepth, "{%1}");
            case 'e':
            case 'R': return _dictionary(_length(), nDepth, "frozendict({%1})");
            case 'l':
            case 'i': return _make(cType, QString::number(_length()));
            case 'q':
            case 'I': return _make(cType, "-" + QString::number(_length()));
            case 'g': return _make(cType, _bigNumber());
            case 'G': return _make(cType, "-" + _bigNumber());
            case 'Z': {
                const quint8 nIndex = _byte();
                return (nIndex < 6) ? _make(cType, pszFloats[nIndex]) : _fail();
            }
            case 'f': return _make(cType, _double());
            case 'j': {
                const QString sReal = _double();
                return _make(cType, QString("complex(%1, %2)").arg(sReal, _double()));
            }
            case 'J': return _make(cType, "complex(" + _items(2, nDepth).join(", ") + ")");
            case 's': return _text(cType, QString());
            case 'w': return _text(cType, QString::fromUtf8(_bytes(1)));
            case 'v': return _text(cType, QString::fromUtf8(_bytes(_length())));
            case 'u':
            case 'a': return _text(cType, QString::fromUtf8(_zeroTerminated()));
            case 'd': return _make(cType, _quoted(_bytes(1)));
            case 'b': return _make(cType, _quoted(_bytes(_length())));
            case 'c': return _make(cType, _quoted(_zeroTerminated()));
            case 'B': return _make(cType, "bytearray(" + _quoted(_bytes(_length())) + ")");
            case 'X': {
                const quint64 nBlob = _length();
                _bytes(nBlob);
                return _make(cType, QString("<%1 bytes of data>").arg(nBlob));
            }
            case ':': return _make(cType, "slice(" + _items(3, nDepth).join(", ") + ")");
            case ';': return _make(cType, "range(" + _items(3, nDepth).join(", ") + ")");
            case 'M': {
                const quint8 nIndex = _byte();
                return _make(cType, (nIndex < 8) ? QString(pszAnonymous[nIndex]) : QString("<type %1>").arg(nIndex));
            }
            case 'Q': {
                const quint8 nIndex = _byte();
                return (nIndex < 3) ? _make(cType, pszSpecial[nIndex]) : _fail();
            }
            case 'O':
            case 'E': return _make(cType, QString::fromUtf8(_zeroTerminated()));
            case 'A': {
                const QStringList listItems = _items(2, nDepth);
                return _make(cType, listItems.value(0) + "[" + listItems.value(1) + "]");
            }
            case 'H': return _make(cType, "Union" + _items(1, nDepth).join(QString()));
            case 'C':
            case 'K':
            case 'W':
            case 'Y': return _code(cType, nDepth);
            default: return _fail();
        }
    }

    const char *m_pData;
    qint64 m_nSize;
    qint64 m_nPos;
    DIALECT m_dialect;
    bool m_bError;
    VALUE m_last;
};

}  // namespace

// the modules from one of them on; each must end with "." where its size says
static QList<CHUNK> _readChunks(const char *pData, qint64 nSize, qint64 nFrom)
{
    QList<CHUNK> listResult;
    qint64 nPos = nFrom;

    while (listResult.count() < N_MAX_ENTRIES) {
        const qint64 nStart = nPos;

        while ((nPos < nSize) && (nPos - nStart < 512) && ((quint8)pData[nPos] >= 0x20)) {
            nPos++;
        }

        if ((nPos + 5 > nSize) || pData[nPos]) {
            break;
        }

        CHUNK chunk = {};
        chunk.sName = QString::fromUtf8(pData + nStart, nPos - nStart);
        chunk.nSize = qFromLittleEndian<quint32>(pData + nPos + 1);
        chunk.nOffset = nPos + 5;

        if ((chunk.nSize < 3) || (chunk.nSize > nSize - chunk.nOffset) || (pData[chunk.nOffset + chunk.nSize - 1] != '.')) {
            break;
        }

        listResult.append(chunk);
        nPos = chunk.nOffset + chunk.nSize;
    }

    return listResult;
}

static QList<CHUNK> _findChunks(const char *pData, qint64 nSize)
{
    // the byte code comes first; programs without any start with another module, so the main one is tried too
    const QByteArray anchors[] = {QByteArray(g_szByteCodeName, sizeof(g_szByteCodeName)), QByteArray("__main__\0", 9)};

    for (const QByteArray &baAnchor : anchors) {
        for (qint64 n = _find(pData, nSize, baAnchor.constData(), baAnchor.size()); n >= 0; n = _find(pData, nSize, baAnchor.constData(), baAnchor.size(), n + 1)) {
            const QList<CHUNK> listChunks = _readChunks(pData, nSize, n);
            bool bMain = false;

            for (const CHUNK &chunk : listChunks) {
                bMain = bMain || (chunk.sName == "__main__");
            }

            if (bMain) {
                return listChunks;
            }
        }
    }

    return QList<CHUNK>();
}

bool HelperNuitka::isProgram(const char *pData, qint64 nSize)
{
    static const char szVersion[] = "__nuitka_version__";

    return pData && ((_find(pData, nSize, szVersion, sizeof(szVersion) - 1) >= 0) || (_find(pData, nSize, g_szOneFileMark, sizeof(g_szOneFileMark) - 1) >= 0)) &&
           !_findChunks(pData, nSize).isEmpty();
}

static QString _signature(const FUNCTION &function)
{
    QStringList listArguments;
    qint32 nIndex = 0;

    for (qint32 i = 0; i < function.nArguments; i++) {
        listArguments.append(function.listVariables.value(nIndex++));

        if (function.nPositionalOnly && (i + 1 == function.nPositionalOnly)) {
            listArguments.append("/");
        }
    }

    // Python keeps the order: arguments, keyword-only ones, *args, **kwargs
    QStringList listKeyword;

    for (qint32 i = 0; i < function.nKeywordOnly; i++) {
        listKeyword.append(function.listVariables.value(nIndex++));
    }

    if (function.nFlags & 0x100) {
        listArguments.append("*" + function.listVariables.value(nIndex++));
    } else if (!listKeyword.isEmpty()) {
        listArguments.append("*");
    }

    listArguments.append(listKeyword);

    if (function.nFlags & 0x200) {
        listArguments.append("**" + function.listVariables.value(nIndex++));
    }

    return listArguments.join(", ");
}

static QString _outline(const QString &sModule, const QList<VALUE> &listValues, QList<FUNCTION> listFunctions, bool bComplete)
{
    QStringList listLines;
    listLines.append(QString("# Outline of the module %1").arg(sModule));
    listLines.append("# Rebuilt from what Nuitka keeps for it. It is not the source: the code itself was compiled.");

    if (!bComplete) {
        listLines.append("# Some values could not be read; this is the part before them.");
    }

    std::stable_sort(listFunctions.begin(), listFunctions.end(), [](const FUNCTION &first, const FUNCTION &second) { return first.nLine < second.nLine; });

    QSet<QString> setFunctions;  // what is known to be a function: anything else around one is a class
    QSet<QString> setShown;
    QSet<QString> setNames;

    for (const FUNCTION &function : listFunctions) {
        if (!function.bClass) {
            setFunctions.insert(function.path());
        }
    }

    for (const FUNCTION &function : listFunctions) {
        QStringList listParents = function.sParent.split(".", Qt::SkipEmptyParts);
        QString sPath;
        QString sIndent;

        for (const QString &sParent : listParents) {
            sPath += (sPath.isEmpty() ? QString() : QString(".")) + sParent;

            if (sParent == "<locals>") {
                continue;
            }

            if (!setFunctions.contains(sPath) && !setShown.contains(sPath)) {
                listLines.append(QString());
                listLines.append(QString("%1class %2:").arg(sIndent, sParent));
                setShown.insert(sPath);
            }

            sIndent += "    ";
        }

        setNames.insert(function.sName);

        if (function.bClass || (setShown.contains(function.path()) && (function.nArguments == 0))) {
            if (!setShown.contains(function.path())) {
                listLines.append(QString());
                listLines.append(QString("%1class %2:  # line %3").arg(sIndent, function.sName).arg(function.nLine));
                setShown.insert(function.path());
            }

            continue;
        }

        const quint64 nKind = (function.nFlags >> 4) & 3;
        const QString sNote = function.sName.startsWith("<") ? QString("# %1").arg(function.sName) : QString("%1def %2(%3):").arg((nKind >= 2) ? "async " : "", function.sName, _signature(function));
        listLines.append(QString());
        listLines.append(QString("%1%2  # line %3%4").arg(sIndent, sNote).arg(function.nLine).arg((nKind == 1) ? ", generator" : ""));

        const QStringList listLocals = function.listVariables.mid(function.nArguments + function.nKeywordOnly + ((function.nFlags & 0x100) ? 1 : 0) + ((function.nFlags & 0x200) ? 1 : 0));

        if (!listLocals.isEmpty()) {
            listLines.append(QString("%1    # variables: %2").arg(sIndent, listLocals.join(", ")));
        }

        setNames.unite(QSet<QString>(function.listVariables.begin(), function.listVariables.end()));
    }

    QStringList listTexts;
    QStringList listOther;
    QStringList listNames;
    QSet<QString> setSeen;

    for (const VALUE &value : listValues) {
        if (setSeen.contains(value.sText) || QString("nstFKCWYUMQ").contains(QChar(value.cType))) {
            continue;
        }

        setSeen.insert(value.sText);

        if (value.cType == 'a') {
            if (!setNames.contains(value.sPlain)) {
                listNames.append(value.sPlain);
            }
        } else if ((value.cType == 'u') || (value.cType == 'v') || (value.cType == 'w')) {
            listTexts.append(value.sText);
        } else {
            listOther.append(value.sText);
        }
    }

    auto addList = [&](const QString &sTitle, const QStringList &list) {
        if (!list.isEmpty()) {
            listLines.append(QString());
            listLines.append(QString());
            listLines.append(QString("# ---- %1").arg(sTitle));
            listLines.append(list);
        }
    };

    addList("texts, in the order of the program", listTexts);
    addList("other values", listOther);
    addList("names it uses (attributes, imports, short texts)", listNames);

    return listLines.join("\n") + "\n";
}

// a module's path from the file name inside its marshalled code: a length, then "json\decoder.py"
static QString _byteCodeName(const QByteArray &baCode)
{
    for (qsizetype n = baCode.indexOf(".py"); n >= 0; n = baCode.indexOf(".py", n + 1)) {
        const qsizetype nEnd = n + 3;

        for (qsizetype nLength = 4; (nLength < 256) && (nEnd - nLength - 2 >= 0); nLength++) {
            const quint8 c = (quint8)baCode.at(nEnd - nLength);

            if ((c < 0x20) || (c >= 0x7F)) {
                break;
            }

            const char cType = baCode.at(nEnd - nLength - 2) & 0x7F;

            if (((quint8)baCode.at(nEnd - nLength - 1) == nLength) && ((cType == 'z') || (cType == 'Z'))) {
                QString sResult = QString::fromLatin1(baCode.mid(nEnd - nLength, nLength - 3));
                return sResult.replace('\\', '/');
            }
        }
    }

    return QString();
}

HelperNuitka::CONSTANTS HelperNuitka::readConstants(const char *pData, qint64 nSize)
{
    CONSTANTS result = {};
    result.nOffset = -1;
    const QList<CHUNK> listChunks = pData ? _findChunks(pData, nSize) : QList<CHUNK>();

    if (listChunks.isEmpty()) {
        return result;
    }

    result.nOffset = listChunks.first().nOffset - 5 - listChunks.first().sName.toUtf8().size();

    // the reading under which most modules can be read to their end
    const DIALECT dialects[] = {{true, 0}, {false, 0}, {false, 1}, {true, 1}};
    DIALECT best = dialects[0];
    qint32 nBest = -1;

    for (const DIALECT &dialect : dialects) {
        qint32 nGood = 0;

        for (const CHUNK &chunk : listChunks) {
            if (chunk.sName != QString(g_szByteCodeName)) {
                READER reader(pData + chunk.nOffset, chunk.nSize, dialect);
                nGood += reader.readAll() ? 1 : 0;
            }
        }

        if (nGood > nBest) {
            nBest = nGood;
            best = dialect;
        }
    }

    for (const CHUNK &chunk : listChunks) {
        if (chunk.sName == QString(g_szByteCodeName)) {
            // each value is one module's code: "X", length, data
            const char *pChunk = pData + chunk.nOffset;
            qint64 nPos = 2;

            while ((nPos < chunk.nSize - 1) && (pChunk[nPos] == 'X')) {
                quint64 nLength = 0;
                nPos++;

                for (qint32 nShift = 0; (nPos < chunk.nSize) && (nShift < 63); nShift += 7) {
                    const quint8 nByte = (quint8)pChunk[nPos++];
                    nLength |= (quint64)(nByte & 0x7F) << nShift;

                    if (!(nByte & 0x80)) {
                        break;
                    }
                }

                if (nLength > (quint64)(chunk.nSize - nPos)) {
                    break;
                }

                BYTECODE code;
                code.baCode = QByteArray(pChunk + nPos, (qsizetype)nLength);
                code.sName = _byteCodeName(code.baCode);
                result.listByteCode.append(code);
                nPos += (qint64)nLength;
            }

            continue;
        }

        READER reader(pData + chunk.nOffset, chunk.nSize, best);
        MODULE module;
        module.sName = chunk.sName;
        module.bComplete = reader.readAll();
        module.nFunctions = 0;

        for (const FUNCTION &function : reader.listFunctions) {
            module.nFunctions += (function.bClass || function.sName.startsWith("<")) ? 0 : 1;
        }

        module.sOutline = _outline(chunk.sName.isEmpty() ? QString("(values all modules share)") : chunk.sName, reader.listValues, reader.listFunctions, module.bComplete);
        result.listModules.append(module);
    }

    return result;
}

qint32 HelperNuitka::pythonVersion(const char *pData, qint64 nSize)
{
    for (qint64 n = _find(pData, nSize, "python3", 7); n >= 0; n = _find(pData, nSize, "python3", 7, n + 1)) {
        const QByteArray baNext(pData + n + 7, (qsizetype)qMin<qint64>(8, nSize - n - 7));
        qsizetype nDigit = baNext.startsWith('.') ? 1 : 0;
        qint32 nMinor = 0;
        qint32 nDigits = 0;

        while ((nDigit < baNext.size()) && (baNext.at(nDigit) >= '0') && (baNext.at(nDigit) <= '9') && (nDigits < 3)) {
            nMinor = nMinor * 10 + (baNext.at(nDigit++) - '0');
            nDigits++;
        }

        const QByteArray baEnd = baNext.mid(nDigit, 4).toLower();

        if (nDigits && (nDigits < 3) && (nMinor < 40) && (baEnd.startsWith(".dll") || baEnd.startsWith(".so"))) {
            return (nMinor < 10) ? (30 + nMinor) : (300 + nMinor);
        }
    }

    return 0;
}

QByteArray HelperNuitka::pycMagic(qint32 nPythonVersion)
{
    static const struct {
        qint32 nVersion;
        quint16 nMagic;
    } records[] = {{36, 3379}, {37, 3394}, {38, 3413}, {39, 3425}, {310, 3439}, {311, 3495}, {312, 3531}, {313, 3571}, {314, 3627}};

    for (const auto &record : records) {
        if (record.nVersion == nPythonVersion) {
            QByteArray baResult(2, 0);
            qToLittleEndian<quint16>(record.nMagic, baResult.data());
            return baResult + "\r\n";
        }
    }

    return QByteArray();
}
