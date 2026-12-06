// DiE Helper (fork addition): .NET metadata read and written back. Adapted from vmpeel's layers/dotnet.py (MIT by permission of its author).
#include "helpernetmeta.h"

#include <QFile>
#include <QtEndian>

enum {
    TYPE_STRING = -1,
    TYPE_GUID = -2,
    TYPE_BLOB = -3,
    TYPE_INDEX = -4,
    TYPE_CODED = -5
};

struct CODEDINFO {
    qint32 nBits;
    qint32 listTables[24];  // -1: unused tag; ends at the first -2
};

// II.24.2.6
static const CODEDINFO g_coded[HelperNetMeta::__C_SIZE] = {
    {2, {0x02, 0x01, 0x1B, -2}},                                                                                                 // TypeDefOrRef
    {2, {0x04, 0x08, 0x17, -2}},                                                                                                 // HasConstant
    {5, {0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B, -2}},  // HasCustomAttribute
    {1, {0x04, 0x08, -2}},                                                                                                       // HasFieldMarshal
    {2, {0x02, 0x06, 0x20, -2}},                                                                                                 // HasDeclSecurity
    {3, {0x02, 0x01, 0x1A, 0x06, 0x1B, -2}},                                                                                     // MemberRefParent
    {1, {0x14, 0x17, -2}},                                                                                                       // HasSemantics
    {1, {0x06, 0x0A, -2}},                                                                                                       // MethodDefOrRef
    {1, {0x04, 0x06, -2}},                                                                                                       // MemberForwarded
    {2, {0x26, 0x23, 0x27, -2}},                                                                                                 // Implementation
    {3, {-1, -1, 0x06, 0x0A, -1, -2}},                                                                                           // CustomAttributeType
    {2, {0x00, 0x1A, 0x23, 0x01, -2}},                                                                                           // ResolutionScope
    {1, {0x02, 0x06, -2}},                                                                                                       // TypeOrMethodDef
};

HelperNetMeta::HelperNetMeta()
{
    m_nMajor = 0;
    m_nMinor = 0;
    m_nFlags = 0;
    m_nTableStream = -1;
    m_nStrings = -1;
    m_nBlob = -1;
    m_nGuid = -1;
    m_nUs = -1;
    m_nTsMajor = 0;
    m_nTsMinor = 0;
    m_nHeapSizes = 0;
    m_nSorted = 0;
    m_nSizeString = 2;
    m_nSizeGuid = 2;
    m_nSizeBlob = 2;
}

const QVector<HelperNetMeta::COLUMN> &HelperNetMeta::_schema(qint32 nTable)
{
    // II.22: the tables and their columns
    static const QMap<qint32, QVector<COLUMN>> mapSchema = {
        {0x00, {{"Generation", 2, 0}, {"Name", TYPE_STRING, 0}, {"Mvid", TYPE_GUID, 0}, {"EncId", TYPE_GUID, 0}, {"EncBaseId", TYPE_GUID, 0}}},
        {0x01, {{"ResolutionScope", TYPE_CODED, C_RESOLUTIONSCOPE}, {"Name", TYPE_STRING, 0}, {"Namespace", TYPE_STRING, 0}}},
        {0x02,
         {{"Flags", 4, 0},
          {"Name", TYPE_STRING, 0},
          {"Namespace", TYPE_STRING, 0},
          {"Extends", TYPE_CODED, C_TYPEDEFORREF},
          {"FieldList", TYPE_INDEX, 0x04},
          {"MethodList", TYPE_INDEX, 0x06}}},
        {0x03, {{"Field", TYPE_INDEX, 0x04}}},
        {0x04, {{"Flags", 2, 0}, {"Name", TYPE_STRING, 0}, {"Signature", TYPE_BLOB, 0}}},
        {0x05, {{"Method", TYPE_INDEX, 0x06}}},
        {0x06,
         {{"RVA", 4, 0}, {"ImplFlags", 2, 0}, {"Flags", 2, 0}, {"Name", TYPE_STRING, 0}, {"Signature", TYPE_BLOB, 0}, {"ParamList", TYPE_INDEX, 0x08}}},
        {0x07, {{"Param", TYPE_INDEX, 0x08}}},
        {0x08, {{"Flags", 2, 0}, {"Sequence", 2, 0}, {"Name", TYPE_STRING, 0}}},
        {0x09, {{"Class", TYPE_INDEX, 0x02}, {"Interface", TYPE_CODED, C_TYPEDEFORREF}}},
        {0x0A, {{"Class", TYPE_CODED, C_MEMBERREFPARENT}, {"Name", TYPE_STRING, 0}, {"Signature", TYPE_BLOB, 0}}},
        {0x0B, {{"Type", 1, 0}, {"Pad", 1, 0}, {"Parent", TYPE_CODED, C_HASCONSTANT}, {"Value", TYPE_BLOB, 0}}},
        {0x0C, {{"Parent", TYPE_CODED, C_HASCUSTOMATTRIBUTE}, {"Type", TYPE_CODED, C_CUSTOMATTRIBUTETYPE}, {"Value", TYPE_BLOB, 0}}},
        {0x0D, {{"Parent", TYPE_CODED, C_HASFIELDMARSHAL}, {"NativeType", TYPE_BLOB, 0}}},
        {0x0E, {{"Action", 2, 0}, {"Parent", TYPE_CODED, C_HASDECLSECURITY}, {"PermissionSet", TYPE_BLOB, 0}}},
        {0x0F, {{"PackingSize", 2, 0}, {"ClassSize", 4, 0}, {"Parent", TYPE_INDEX, 0x02}}},
        {0x10, {{"Offset", 4, 0}, {"Field", TYPE_INDEX, 0x04}}},
        {0x11, {{"Signature", TYPE_BLOB, 0}}},
        {0x12, {{"Parent", TYPE_INDEX, 0x02}, {"EventList", TYPE_INDEX, 0x14}}},
        {0x13, {{"Event", TYPE_INDEX, 0x14}}},
        {0x14, {{"Flags", 2, 0}, {"Name", TYPE_STRING, 0}, {"EventType", TYPE_CODED, C_TYPEDEFORREF}}},
        {0x15, {{"Parent", TYPE_INDEX, 0x02}, {"PropertyList", TYPE_INDEX, 0x17}}},
        {0x16, {{"Property", TYPE_INDEX, 0x17}}},
        {0x17, {{"Flags", 2, 0}, {"Name", TYPE_STRING, 0}, {"Type", TYPE_BLOB, 0}}},
        {0x18, {{"Semantics", 2, 0}, {"Method", TYPE_INDEX, 0x06}, {"Association", TYPE_CODED, C_HASSEMANTICS}}},
        {0x19, {{"Class", TYPE_INDEX, 0x02}, {"MethodBody", TYPE_CODED, C_METHODDEFORREF}, {"MethodDeclaration", TYPE_CODED, C_METHODDEFORREF}}},
        {0x1A, {{"Name", TYPE_STRING, 0}}},
        {0x1B, {{"Signature", TYPE_BLOB, 0}}},
        {0x1C, {{"MappingFlags", 2, 0}, {"MemberForwarded", TYPE_CODED, C_MEMBERFORWARDED}, {"ImportName", TYPE_STRING, 0}, {"ImportScope", TYPE_INDEX, 0x1A}}},
        {0x1D, {{"RVA", 4, 0}, {"Field", TYPE_INDEX, 0x04}}},
        {0x1E, {{"Token", 4, 0}, {"FuncCode", 4, 0}}},
        {0x1F, {{"Token", 4, 0}}},
        {0x20,
         {{"HashAlgId", 4, 0},
          {"Major", 2, 0},
          {"Minor", 2, 0},
          {"Build", 2, 0},
          {"Revision", 2, 0},
          {"Flags", 4, 0},
          {"PublicKey", TYPE_BLOB, 0},
          {"Name", TYPE_STRING, 0},
          {"Culture", TYPE_STRING, 0}}},
        {0x21, {{"Processor", 4, 0}}},
        {0x22, {{"PlatformId", 4, 0}, {"Major", 4, 0}, {"Minor", 4, 0}}},
        {0x23,
         {{"Major", 2, 0},
          {"Minor", 2, 0},
          {"Build", 2, 0},
          {"Revision", 2, 0},
          {"Flags", 4, 0},
          {"PublicKeyOrToken", TYPE_BLOB, 0},
          {"Name", TYPE_STRING, 0},
          {"Culture", TYPE_STRING, 0},
          {"HashValue", TYPE_BLOB, 0}}},
        {0x24, {{"Processor", 4, 0}, {"AssemblyRef", TYPE_INDEX, 0x23}}},
        {0x25, {{"PlatformId", 4, 0}, {"Major", 4, 0}, {"Minor", 4, 0}, {"AssemblyRef", TYPE_INDEX, 0x23}}},
        {0x26, {{"Flags", 4, 0}, {"Name", TYPE_STRING, 0}, {"HashValue", TYPE_BLOB, 0}}},
        {0x27, {{"Flags", 4, 0}, {"TypeDefId", 4, 0}, {"Name", TYPE_STRING, 0}, {"Namespace", TYPE_STRING, 0}, {"Implementation", TYPE_CODED, C_IMPLEMENTATION}}},
        {0x28, {{"Offset", 4, 0}, {"Flags", 4, 0}, {"Name", TYPE_STRING, 0}, {"Implementation", TYPE_CODED, C_IMPLEMENTATION}}},
        {0x29, {{"NestedClass", TYPE_INDEX, 0x02}, {"EnclosingClass", TYPE_INDEX, 0x02}}},
        {0x2A, {{"Number", 2, 0}, {"Flags", 2, 0}, {"Owner", TYPE_CODED, C_TYPEORMETHODDEF}, {"Name", TYPE_STRING, 0}}},
        {0x2B, {{"Method", TYPE_CODED, C_METHODDEFORREF}, {"Instantiation", TYPE_BLOB, 0}}},
        {0x2C, {{"Owner", TYPE_INDEX, 0x2A}, {"Constraint", TYPE_CODED, C_TYPEDEFORREF}}},
    };
    static const QVector<COLUMN> listEmpty;

    auto it = mapSchema.constFind(nTable);

    return (it != mapSchema.constEnd()) ? it.value() : listEmpty;
}

qint32 HelperNetMeta::column(qint32 nTable, const char *pszColumn)
{
    const QVector<COLUMN> &listColumns = _schema(nTable);

    for (qint32 i = 0; i < listColumns.count(); i++) {
        if (qstrcmp(listColumns.at(i).pszName, pszColumn) == 0) {
            return i;
        }
    }

    return -1;
}

void HelperNetMeta::_heapSizes()
{
    m_nSizeString = (m_nHeapSizes & 0x01) ? 4 : 2;
    m_nSizeGuid = (m_nHeapSizes & 0x02) ? 4 : 2;
    m_nSizeBlob = (m_nHeapSizes & 0x04) ? 4 : 2;
}

qint32 HelperNetMeta::_columnSize(const COLUMN &column) const
{
    if (column.nType > 0) {
        return column.nType;
    }

    switch (column.nType) {
        case TYPE_STRING: return m_nSizeString;
        case TYPE_GUID: return m_nSizeGuid;
        case TYPE_BLOB: return m_nSizeBlob;
        case TYPE_INDEX: return (m_mapCounts.value(column.nArg, 0) < 0x10000) ? 2 : 4;
        default: break;
    }

    const CODEDINFO &info = g_coded[column.nArg];
    quint32 nMost = 0;

    for (qint32 i = 0; info.listTables[i] != -2; i++) {
        if (info.listTables[i] >= 0) {
            nMost = qMax(nMost, m_mapCounts.value(info.listTables[i], 0));
        }
    }

    return (nMost < (1u << (16 - info.nBits))) ? 2 : 4;
}

bool HelperNetMeta::readCompressed(const QByteArray &baData, qint32 nOffset, quint32 *pnValue, qint32 *pnHeader)
{
    if ((nOffset < 0) || (nOffset >= baData.size())) {
        return false;
    }

    const quint8 *pData = (const quint8 *)baData.constData() + nOffset;
    qint32 nLeft = baData.size() - nOffset;
    quint8 nFirst = pData[0];

    if ((nFirst & 0x80) == 0) {
        *pnValue = nFirst;
        *pnHeader = 1;
    } else if ((nFirst & 0xC0) == 0x80) {
        if (nLeft < 2) {
            return false;
        }

        *pnValue = ((quint32)(nFirst & 0x3F) << 8) | pData[1];
        *pnHeader = 2;
    } else {
        if (nLeft < 4) {
            return false;
        }

        *pnValue = ((quint32)(nFirst & 0x1F) << 24) | ((quint32)pData[1] << 16) | ((quint32)pData[2] << 8) | pData[3];
        *pnHeader = 4;
    }

    return true;
}

bool HelperNetMeta::load(const QByteArray &baRaw, QString *psError)
{
    *this = HelperNetMeta();

    const quint8 *pRaw = (const quint8 *)baRaw.constData();
    qint32 nRawSize = baRaw.size();

    if ((nRawSize < 20) || (qFromLittleEndian<quint32>(pRaw) != 0x424A5342)) {
        *psError = QString("no metadata signature (BSJB)");
        return false;
    }

    m_nMajor = qFromLittleEndian<quint16>(pRaw + 4);
    m_nMinor = qFromLittleEndian<quint16>(pRaw + 6);
    quint32 nVersionLength = qFromLittleEndian<quint32>(pRaw + 12);

    if ((nVersionLength > 255) || (16 + (qint64)nVersionLength + 4 > nRawSize)) {
        *psError = QString("bad metadata version string");
        return false;
    }

    m_sVersion = QString::fromLatin1(QByteArray((const char *)pRaw + 16, (qint32)nVersionLength).split('\0').value(0));
    qint32 nOffset = 16 + (qint32)nVersionLength;
    m_nFlags = qFromLittleEndian<quint16>(pRaw + nOffset);
    quint16 nStreams = qFromLittleEndian<quint16>(pRaw + nOffset + 2);
    nOffset += 4;

    for (quint16 i = 0; i < nStreams; i++) {
        if (nOffset + 8 >= nRawSize) {
            *psError = QString("stream headers outside the metadata");
            return false;
        }

        quint32 nStreamOffset = qFromLittleEndian<quint32>(pRaw + nOffset);
        quint32 nStreamSize = qFromLittleEndian<quint32>(pRaw + nOffset + 4);
        qint32 nEnd = baRaw.indexOf('\0', nOffset + 8);

        if ((nEnd < 0) || (nEnd - (nOffset + 8) > 32)) {
            *psError = QString("bad stream name");
            return false;
        }

        QString sName = QString::fromLatin1(baRaw.mid(nOffset + 8, nEnd - (nOffset + 8)));
        nOffset = (nEnd + 4) & ~3;

        if ((qint64)nStreamOffset + nStreamSize > nRawSize) {
            *psError = QString("stream %1 outside the metadata").arg(sName);
            return false;
        }

        qint32 nIndex = m_listStreams.count();
        m_listStreams.append(qMakePair(sName, baRaw.mid((qint32)nStreamOffset, (qint32)nStreamSize)));

        // the runtime reads the first stream of a name; later ones (ConfuserEx's invalid metadata adds 1-byte #Strings / #Blob,
        // a #GUID, a #Schema) are kept as they are
        if ((sName == "#Strings") && (m_nStrings == -1)) {
            m_nStrings = nIndex;
        } else if ((sName == "#Blob") && (m_nBlob == -1)) {
            m_nBlob = nIndex;
        } else if ((sName == "#GUID") && (m_nGuid == -1)) {
            m_nGuid = nIndex;
        } else if ((sName == "#US") && (m_nUs == -1)) {
            m_nUs = nIndex;
        } else if (((sName == "#~") || (sName == "#-")) && (m_nTableStream == -1)) {
            m_nTableStream = nIndex;
        }
    }

    if (m_nTableStream == -1) {
        *psError = QString("no table stream");
        return false;
    }

    const QByteArray &baTables = m_listStreams.at(m_nTableStream).second;
    const quint8 *pTables = (const quint8 *)baTables.constData();
    qint32 nTablesSize = baTables.size();

    if (nTablesSize < 24) {
        *psError = QString("table stream too small");
        return false;
    }

    m_nTsMajor = pTables[4];
    m_nTsMinor = pTables[5];
    m_nHeapSizes = pTables[6];
    quint64 nValid = qFromLittleEndian<quint64>(pTables + 8);
    m_nSorted = qFromLittleEndian<quint64>(pTables + 16);
    qint32 nPos = 24;

    for (qint32 nTable = 0; nTable < 64; nTable++) {
        if ((nValid >> nTable) & 1) {
            if (nPos + 4 > nTablesSize) {
                *psError = QString("table counts outside the stream");
                return false;
            }

            m_mapCounts.insert(nTable, qFromLittleEndian<quint32>(pTables + nPos));
            nPos += 4;

            if (_schema(nTable).isEmpty()) {
                *psError = QString("table 0x%1 is not known to this reader").arg(nTable, 2, 16, QChar('0'));
                return false;
            }
        }
    }

    if (m_nHeapSizes & 0x40) {
        nPos += 4;  // extra data
    }

    _heapSizes();

    for (auto it = m_mapCounts.constBegin(); it != m_mapCounts.constEnd(); ++it) {
        const QVector<COLUMN> &listColumns = _schema(it.key());
        QVector<qint32> listSizes;
        qint32 nRowSize = 0;

        for (const COLUMN &column : listColumns) {
            listSizes.append(_columnSize(column));
            nRowSize += listSizes.last();
        }

        if ((qint64)nPos + (qint64)nRowSize * it.value() > nTablesSize) {
            *psError = QString("table 0x%1 outside the stream").arg(it.key(), 2, 16, QChar('0'));
            return false;
        }

        QVector<ROW> listRows;
        listRows.reserve((qint32)it.value());

        for (quint32 nRow = 0; nRow < it.value(); nRow++) {
            ROW row(listSizes.count());

            for (qint32 nColumn = 0; nColumn < listSizes.count(); nColumn++) {
                qint32 nSize = listSizes.at(nColumn);

                if (nSize == 1) {
                    row[nColumn] = pTables[nPos];
                } else if (nSize == 2) {
                    row[nColumn] = qFromLittleEndian<quint16>(pTables + nPos);
                } else {
                    row[nColumn] = qFromLittleEndian<quint32>(pTables + nPos);
                }

                nPos += nSize;
            }

            listRows.append(row);
        }

        m_mapRows.insert(it.key(), listRows);
    }

    return true;
}

QString HelperNetMeta::getVersion() const
{
    return m_sVersion;
}

bool HelperNetMeta::hasTable(qint32 nTable) const
{
    return m_mapCounts.contains(nTable);
}

qint32 HelperNetMeta::rowCount(qint32 nTable) const
{
    return m_mapRows.value(nTable).count();
}

QVector<HelperNetMeta::ROW> &HelperNetMeta::rows(qint32 nTable)
{
    return m_mapRows[nTable];
}

const QVector<HelperNetMeta::ROW> &HelperNetMeta::rows(qint32 nTable) const
{
    static const QVector<ROW> listEmpty;
    auto it = m_mapRows.constFind(nTable);

    return (it != m_mapRows.constEnd()) ? it.value() : listEmpty;
}

QPair<qint32, quint32> HelperNetMeta::coded(CODED kind, quint32 nValue) const
{
    const CODEDINFO &info = g_coded[kind];
    quint32 nTag = nValue & ((1u << info.nBits) - 1);
    qint32 nTable = -1;

    for (quint32 i = 0; info.listTables[i] != -2; i++) {
        if (i == nTag) {
            nTable = info.listTables[i];
            break;
        }
    }

    return qMakePair(nTable, nValue >> info.nBits);
}

QString HelperNetMeta::string(quint32 nIndex) const
{
    const QByteArray &baStrings = (m_nStrings >= 0) ? m_listStreams.at(m_nStrings).second : m_baEmpty;

    if ((qint32)nIndex >= baStrings.size()) {
        return QString();
    }

    qint32 nEnd = baStrings.indexOf('\0', (qint32)nIndex);

    if (nEnd < 0) {
        nEnd = baStrings.size();
    }

    return QString::fromUtf8(baStrings.constData() + nIndex, nEnd - (qint32)nIndex);
}

quint32 HelperNetMeta::addString(const QString &sString)
{
    auto it = m_hashAdded.constFind(sString);

    if (it != m_hashAdded.constEnd()) {
        return it.value();
    }

    if (m_nStrings < 0) {
        m_nStrings = m_listStreams.count();
        m_listStreams.append(qMakePair(QString("#Strings"), QByteArray(1, '\0')));
    }

    QByteArray &baStrings = m_listStreams[m_nStrings].second;
    quint32 nResult = (quint32)baStrings.size();
    baStrings.append(sString.toUtf8());
    baStrings.append('\0');
    m_hashAdded.insert(sString, nResult);

    return nResult;
}

QByteArray HelperNetMeta::blob(quint32 nIndex) const
{
    const QByteArray &baBlob = (m_nBlob >= 0) ? m_listStreams.at(m_nBlob).second : m_baEmpty;
    quint32 nLength = 0;
    qint32 nHeader = 0;

    if (!readCompressed(baBlob, (qint32)nIndex, &nLength, &nHeader) || ((qint64)nIndex + nHeader + nLength > baBlob.size())) {
        return QByteArray();
    }

    return baBlob.mid((qint32)nIndex + nHeader, (qint32)nLength);
}

QList<QPair<quint32, QString>> HelperNetMeta::userStrings() const
{
    QList<QPair<quint32, QString>> listResult;
    const QByteArray &baUs = (m_nUs >= 0) ? m_listStreams.at(m_nUs).second : m_baEmpty;
    qint32 nPos = 1;

    while (nPos < baUs.size()) {
        quint32 nLength = 0;
        qint32 nHeader = 0;

        if (!readCompressed(baUs, nPos, &nLength, &nHeader)) {
            break;
        }

        if (nLength == 0) {
            nPos++;
            continue;
        }

        if ((qint64)nPos + nHeader + nLength > baUs.size()) {
            break;
        }

        listResult.append(qMakePair((quint32)nPos, QString::fromUtf16((const char16_t *)(baUs.constData() + nPos + nHeader), (qint32)(nLength - 1) / 2)));
        nPos += nHeader + (qint32)nLength;
    }

    return listResult;
}

QStringList HelperNetMeta::streamNames() const
{
    QStringList listResult;

    for (const QPair<QString, QByteArray> &stream : m_listStreams) {
        listResult.append(stream.first);
    }

    return listResult;
}

static void _appendLE(QByteArray *pbaData, quint64 nValue, qint32 nSize)
{
    for (qint32 i = 0; i < nSize; i++) {
        pbaData->append((char)((nValue >> (8 * i)) & 0xFF));
    }
}

static void _pad4(QByteArray *pbaData)
{
    while (pbaData->size() % 4) {
        pbaData->append('\0');
    }
}

QByteArray HelperNetMeta::serialize()
{
    // heap index sizes from the heaps as they are now (extra data, flag 0x40, is not written)
    quint8 nHeap = m_nHeapSizes & ~0x47;
    qint32 nStringsSize = (m_nStrings >= 0) ? m_listStreams.at(m_nStrings).second.size() : 0;
    qint32 nGuidSize = (m_nGuid >= 0) ? m_listStreams.at(m_nGuid).second.size() : 0;
    qint32 nBlobSize = (m_nBlob >= 0) ? m_listStreams.at(m_nBlob).second.size() : 0;

    if (nStringsSize >= 0x10000) {
        nHeap |= 0x01;
    }

    if (nGuidSize / 16 >= 0x10000) {
        nHeap |= 0x02;
    }

    if (nBlobSize >= 0x10000) {
        nHeap |= 0x04;
    }

    m_nHeapSizes = nHeap;

    for (auto it = m_mapRows.constBegin(); it != m_mapRows.constEnd(); ++it) {
        m_mapCounts[it.key()] = (quint32)it.value().count();
    }

    _heapSizes();

    QByteArray baTables;
    _appendLE(&baTables, 0, 4);
    baTables.append((char)m_nTsMajor);
    baTables.append((char)m_nTsMinor);
    baTables.append((char)nHeap);
    baTables.append((char)1);

    quint64 nValid = 0;

    for (auto it = m_mapCounts.constBegin(); it != m_mapCounts.constEnd(); ++it) {
        nValid |= (1ULL << it.key());
    }

    _appendLE(&baTables, nValid, 8);
    _appendLE(&baTables, m_nSorted, 8);

    for (auto it = m_mapCounts.constBegin(); it != m_mapCounts.constEnd(); ++it) {
        _appendLE(&baTables, it.value(), 4);
    }

    for (auto it = m_mapCounts.constBegin(); it != m_mapCounts.constEnd(); ++it) {
        const QVector<COLUMN> &listColumns = _schema(it.key());
        QVector<qint32> listSizes;

        for (const COLUMN &column : listColumns) {
            listSizes.append(_columnSize(column));
        }

        for (const ROW &row : m_mapRows.value(it.key())) {
            for (qint32 nColumn = 0; nColumn < listSizes.count(); nColumn++) {
                _appendLE(&baTables, row.value(nColumn), listSizes.at(nColumn));
            }
        }
    }

    _pad4(&baTables);
    m_listStreams[m_nTableStream].second = baTables;

    // the metadata root
    QByteArray baVersion = m_sVersion.toLatin1();
    baVersion.append('\0');
    _pad4(&baVersion);

    qint32 nHeaderSize = 16 + baVersion.size() + 4;

    for (const QPair<QString, QByteArray> &stream : m_listStreams) {
        nHeaderSize += 8 + ((stream.first.toLatin1().size() + 1 + 3) & ~3);
    }

    QByteArray baResult;
    _appendLE(&baResult, 0x424A5342, 4);
    _appendLE(&baResult, m_nMajor, 2);
    _appendLE(&baResult, m_nMinor, 2);
    _appendLE(&baResult, 0, 4);
    _appendLE(&baResult, baVersion.size(), 4);
    baResult.append(baVersion);
    _appendLE(&baResult, m_nFlags, 2);
    _appendLE(&baResult, m_listStreams.count(), 2);

    qint32 nPos = nHeaderSize;

    for (const QPair<QString, QByteArray> &stream : m_listStreams) {
        qint32 nSize = (stream.second.size() + 3) & ~3;
        _appendLE(&baResult, nPos, 4);
        _appendLE(&baResult, nSize, 4);
        QByteArray baName = stream.first.toLatin1();
        baName.append('\0');
        _pad4(&baName);
        baResult.append(baName);
        nPos += nSize;
    }

    for (const QPair<QString, QByteArray> &stream : m_listStreams) {
        baResult.append(stream.second);
        _pad4(&baResult);
    }

    return baResult;
}

// ---------------------------------------------------------------------------------------------------------------
// The assembly in its PE file

HelperNetAssembly::HelperNetAssembly()
{
    m_nCorRVA = 0;
    m_nCorFlags = 0;
    m_nResourcesRVA = 0;
    m_nResourcesSize = 0;
    m_nNtOffset = 0;
}

static quint32 _u32(const QByteArray &baData, qint64 nOffset)
{
    if ((nOffset < 0) || (nOffset + 4 > baData.size())) {
        return 0;
    }

    return qFromLittleEndian<quint32>(baData.constData() + nOffset);
}

static quint16 _u16(const QByteArray &baData, qint64 nOffset)
{
    if ((nOffset < 0) || (nOffset + 2 > baData.size())) {
        return 0;
    }

    return qFromLittleEndian<quint16>(baData.constData() + nOffset);
}

static void _put32(QByteArray *pbaData, qint64 nOffset, quint32 nValue)
{
    if ((nOffset >= 0) && (nOffset + 4 <= pbaData->size())) {
        qToLittleEndian<quint32>(nValue, pbaData->data() + nOffset);
    }
}

static void _put16(QByteArray *pbaData, qint64 nOffset, quint16 nValue)
{
    if ((nOffset >= 0) && (nOffset + 2 <= pbaData->size())) {
        qToLittleEndian<quint16>(nValue, pbaData->data() + nOffset);
    }
}

bool HelperNetAssembly::load(const QString &sFileName, QString *psError, qint64 nMaxSize)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        *psError = QString("Cannot open the file");
        return false;
    }

    if (file.size() > nMaxSize) {
        *psError = QString("The file is too large (%1 MB) for the .NET metadata writer").arg(file.size() / (1024 * 1024));
        return false;
    }

    return loadData(file.readAll(), psError);
}

bool HelperNetAssembly::loadData(const QByteArray &baFile, QString *psError)
{
    m_baFile = baFile;
    m_listSections.clear();

    if ((m_baFile.size() < 0x100) || (_u16(m_baFile, 0) != 0x5A4D)) {
        *psError = QString("Not a PE file");
        return false;
    }

    m_nNtOffset = _u32(m_baFile, 0x3C);

    if (_u32(m_baFile, m_nNtOffset) != 0x00004550) {
        *psError = QString("Not a PE file");
        return false;
    }

    quint16 nSections = _u16(m_baFile, m_nNtOffset + 6);
    quint16 nOptionalSize = _u16(m_baFile, m_nNtOffset + 20);
    qint64 nOptional = m_nNtOffset + 24;
    quint16 nMagic = _u16(m_baFile, nOptional);
    qint64 nDirectories = nOptional + ((nMagic == 0x20B) ? 112 : 96);
    quint32 nDirectoryCount = _u32(m_baFile, nOptional + ((nMagic == 0x20B) ? 108 : 92));
    qint64 nSectionTable = nOptional + nOptionalSize;

    for (quint16 i = 0; i < nSections; i++) {
        qint64 nHeader = nSectionTable + 40 * i;

        if (nHeader + 40 > m_baFile.size()) {
            break;
        }

        SECTION section = {};
        section.baName = m_baFile.mid((qint32)nHeader, 8);
        section.nVirtualSize = _u32(m_baFile, nHeader + 8);
        section.nRVA = _u32(m_baFile, nHeader + 12);
        section.nRawSize = _u32(m_baFile, nHeader + 16);
        section.nRawOffset = _u32(m_baFile, nHeader + 20);
        m_listSections.append(section);
    }

    if (nDirectoryCount <= 14) {
        *psError = QString("No CLR header (not a .NET assembly)");
        return false;
    }

    m_nCorRVA = _u32(m_baFile, nDirectories + 8 * 14);

    if (m_nCorRVA == 0) {
        *psError = QString("No CLR header (not a .NET assembly)");
        return false;
    }

    qint64 nCor = rvaToOffset(m_nCorRVA);

    if (nCor < 0) {
        *psError = QString("The CLR header is outside the file");
        return false;
    }

    quint32 nMetadataRVA = _u32(m_baFile, nCor + 8);
    quint32 nMetadataSize = _u32(m_baFile, nCor + 12);
    m_nCorFlags = _u32(m_baFile, nCor + 16);
    m_nResourcesRVA = _u32(m_baFile, nCor + 24);
    m_nResourcesSize = _u32(m_baFile, nCor + 28);

    qint64 nMetadata = rvaToOffset(nMetadataRVA);

    if ((nMetadata < 0) || (nMetadata + nMetadataSize > m_baFile.size())) {
        *psError = QString("The metadata is outside the file");
        return false;
    }

    return m_meta.load(m_baFile.mid((qint32)nMetadata, (qint32)nMetadataSize), psError);
}

HelperNetMeta &HelperNetAssembly::meta()
{
    return m_meta;
}

const QByteArray &HelperNetAssembly::data() const
{
    return m_baFile;
}

qint64 HelperNetAssembly::rvaToOffset(quint32 nRVA) const
{
    for (const SECTION &section : m_listSections) {
        quint32 nSpan = qMax(section.nVirtualSize, section.nRawSize);

        if ((nRVA >= section.nRVA) && (nRVA < section.nRVA + nSpan)) {
            if (nRVA - section.nRVA < section.nRawSize) {
                return (qint64)section.nRawOffset + (nRVA - section.nRVA);
            }

            return -1;
        }
    }

    if (!m_listSections.isEmpty() && (nRVA < m_listSections.first().nRawOffset) && (nRVA < (quint32)m_baFile.size())) {
        return nRVA;  // headers
    }

    return -1;
}

bool HelperNetAssembly::isIlOnly() const
{
    return m_nCorFlags & 0x1;
}

bool HelperNetAssembly::isStrongNameSigned() const
{
    return m_nCorFlags & 0x8;
}

QString HelperNetAssembly::assemblyName() const
{
    const QVector<HelperNetMeta::ROW> &listRows = m_meta.rows(HelperNetMeta::T_ASSEMBLY);

    if (listRows.isEmpty()) {
        return QString();
    }

    return m_meta.string(listRows.first().value(HelperNetMeta::column(HelperNetMeta::T_ASSEMBLY, "Name")));
}

QString HelperNetAssembly::typeName(qint32 nTypeRow) const
{
    const QVector<HelperNetMeta::ROW> &listRows = m_meta.rows(HelperNetMeta::T_TYPEDEF);

    if ((nTypeRow < 0) || (nTypeRow >= listRows.count())) {
        return QString();
    }

    QString sName = m_meta.string(listRows.at(nTypeRow).value(1));
    QString sNamespace = m_meta.string(listRows.at(nTypeRow).value(2));

    return sNamespace.isEmpty() ? sName : (sNamespace + "." + sName);
}

QList<HelperNetAssembly::RESOURCE> HelperNetAssembly::resources() const
{
    QList<RESOURCE> listResult;

    for (const HelperNetMeta::ROW &row : m_meta.rows(HelperNetMeta::T_MANIFESTRESOURCE)) {
        RESOURCE resource = {};
        resource.sName = m_meta.string(row.value(2));
        resource.nFlags = row.value(1);
        resource.nOffset = -1;
        resource.bInFile = (row.value(3) == 0);

        if (resource.bInFile && m_nResourcesRVA) {
            qint64 nHeader = rvaToOffset(m_nResourcesRVA + row.value(0));

            if ((nHeader >= 0) && (nHeader + 4 <= m_baFile.size())) {
                quint32 nSize = _u32(m_baFile, nHeader);

                if (nHeader + 4 + (qint64)nSize <= m_baFile.size()) {
                    resource.nOffset = nHeader + 4;
                    resource.nSize = nSize;
                }
            }
        }

        listResult.append(resource);
    }

    return listResult;
}

QByteArray HelperNetAssembly::resourceData(const RESOURCE &resource, qint64 nMaxSize) const
{
    if ((resource.nOffset < 0) || (resource.nSize > nMaxSize)) {
        return QByteArray();
    }

    return m_baFile.mid((qint32)resource.nOffset, (qint32)resource.nSize);
}

QByteArray HelperNetAssembly::withMetadata(const QByteArray &baMetadata, QString *psError) const
{
    // add_section(): one more section with the payload, or the last section grows when there is no room for a header
    QByteArray baImage = m_baFile;
    qint64 nNt = m_nNtOffset;
    quint16 nSections = _u16(baImage, nNt + 6);
    quint16 nOptionalSize = _u16(baImage, nNt + 20);
    qint64 nOptional = nNt + 24;
    quint32 nSectionAlign = _u32(baImage, nOptional + 32);
    quint32 nFileAlign = _u32(baImage, nOptional + 36);
    quint32 nHeadersSize = _u32(baImage, nOptional + 60);
    qint64 nSectionTable = nOptional + nOptionalSize;

    if ((nSections == 0) || (nSectionAlign == 0) || (nFileAlign == 0) || (m_listSections.count() != nSections)) {
        *psError = QString("Unusual section table; the metadata cannot be written");
        return QByteArray();
    }

    auto alignUp = [](quint64 nValue, quint64 nAlign) -> quint64 { return (nValue + nAlign - 1) / nAlign * nAlign; };

    quint32 nFirstRaw = 0xFFFFFFFF;
    qint32 nLast = 0;
    quint64 nRawEnd = 0;
    quint64 nLastEnd = 0;

    for (qint32 i = 0; i < m_listSections.count(); i++) {
        const SECTION &section = m_listSections.at(i);

        if (section.nRawOffset) {
            nFirstRaw = qMin(nFirstRaw, section.nRawOffset);
        }

        if (section.nRVA > m_listSections.at(nLast).nRVA) {
            nLast = i;
        }

        nRawEnd = qMax<quint64>(nRawEnd, (quint64)section.nRawOffset + section.nRawSize);
        nLastEnd = qMax<quint64>(nLastEnd, (quint64)section.nRVA + qMax(section.nVirtualSize, section.nRawSize));
    }

    if (nRawEnd > (quint64)baImage.size()) {
        nRawEnd = baImage.size();
    }

    // the overlay (data after the sections: signatures, appended archives) goes after the new data
    QByteArray baOverlay = baImage.mid((qint32)nRawEnd);
    baImage.truncate((qint32)nRawEnd);

    quint64 nPayloadRVA = 0;
    quint64 nEnd = 0;
    qint64 nNewHeaderEnd = nSectionTable + 40 * (nSections + 1);

    if (nNewHeaderEnd <= (qint64)nFirstRaw) {
        if (nNewHeaderEnd > (qint64)nHeadersSize) {
            _put32(&baImage, nOptional + 60, (quint32)qMin<quint64>(alignUp(nNewHeaderEnd, nFileAlign), nFirstRaw));
        }

        nPayloadRVA = alignUp(nLastEnd, nSectionAlign);
        quint64 nRaw = alignUp(baImage.size(), nFileAlign);
        baImage.append(QByteArray((qint32)(nRaw - baImage.size()), '\0'));
        quint64 nRawSize = alignUp(baMetadata.size(), nFileAlign);
        baImage.append(baMetadata);
        baImage.append(QByteArray((qint32)(nRawSize - baMetadata.size()), '\0'));

        qint64 nHeader = nSectionTable + 40 * nSections;
        const QByteArray baName(".dhmeta\0", 8);

        for (qint32 i = 0; i < 8; i++) {
            baImage[(qint32)nHeader + i] = baName.at(i);
        }

        _put32(&baImage, nHeader + 8, (quint32)baMetadata.size());
        _put32(&baImage, nHeader + 12, (quint32)nPayloadRVA);
        _put32(&baImage, nHeader + 16, (quint32)nRawSize);
        _put32(&baImage, nHeader + 20, (quint32)nRaw);
        _put32(&baImage, nHeader + 24, 0);
        _put32(&baImage, nHeader + 28, 0);
        _put16(&baImage, nHeader + 32, 0);
        _put16(&baImage, nHeader + 34, 0);
        _put32(&baImage, nHeader + 36, 0x40000040);  // initialized data, readable
        _put16(&baImage, nNt + 6, (quint16)(nSections + 1));
        nEnd = nPayloadRVA + baMetadata.size();
    } else {
        // no room for one more section header: the last section grows (its data first, then the payload)
        const SECTION &section = m_listSections.at(nLast);

        if ((quint64)section.nRawOffset + section.nRawSize != nRawEnd) {
            *psError = QString("No room for a section header, and the last section is not last in the file");
            return QByteArray();
        }

        quint64 nOffset = alignUp(qMax(section.nVirtualSize, section.nRawSize), 16);
        nPayloadRVA = section.nRVA + nOffset;
        baImage.append(QByteArray((qint32)(section.nRawOffset + nOffset - baImage.size()), '\0'));
        baImage.append(baMetadata);
        quint64 nNewRawSize = alignUp(nOffset + baMetadata.size(), nFileAlign);
        baImage.append(QByteArray((qint32)(section.nRawOffset + nNewRawSize - baImage.size()), '\0'));

        qint64 nHeader = nSectionTable + 40 * nLast;
        quint32 nCharacteristics = _u32(baImage, nHeader + 36);
        _put32(&baImage, nHeader + 8, (quint32)(nOffset + baMetadata.size()));
        _put32(&baImage, nHeader + 16, (quint32)nNewRawSize);
        _put32(&baImage, nHeader + 36, (nCharacteristics | 0x40000040) & ~0x02000000);  // readable, not discardable
        nEnd = nPayloadRVA + baMetadata.size();
    }

    _put32(&baImage, nOptional + 56, (quint32)alignUp(nEnd, nSectionAlign));  // SizeOfImage
    _put32(&baImage, nOptional + 64, 0);                                     // the checksum no longer holds

    quint16 nMagic = _u16(baImage, nOptional);
    qint64 nDirectories = nOptional + ((nMagic == 0x20B) ? 112 : 96);

    if (_u32(baImage, nDirectories + 8 * 4 + 4)) {
        // the certificate no longer matches: it goes, with the overlay it lives in
        _put32(&baImage, nDirectories + 8 * 4, 0);
        _put32(&baImage, nDirectories + 8 * 4 + 4, 0);
        baOverlay.clear();
    }

    // the CLR header points at the new metadata; a strong name no longer matches, so its flag goes (.NET Framework would
    // refuse the assembly otherwise)
    qint64 nCor = rvaToOffset(m_nCorRVA);
    _put32(&baImage, nCor + 8, (quint32)nPayloadRVA);
    _put32(&baImage, nCor + 12, (quint32)baMetadata.size());
    _put32(&baImage, nCor + 16, _u32(baImage, nCor + 16) & ~0x8u);

    return baImage + baOverlay;
}
