// DiE Helper (fork addition): a PE file held in memory (patch bytes, add sections, edit relocations).
// The section writer is adapted from vmpeel's add_section (MIT by permission of its author).
#include "helperpeimage.h"

#include <QFile>
#include <QtEndian>

HelperPeImage::HelperPeImage()
{
    m_nNt = 0;
    m_nOptional = 0;
    m_nDirectories = 0;
    m_nDirectoryCount = 0;
    m_nSectionTable = 0;
    m_bIs64 = false;
}

quint8 HelperPeImage::u8(qint64 nOffset) const
{
    return ((nOffset >= 0) && (nOffset < m_baData.size())) ? (quint8)m_baData.at((qsizetype)nOffset) : 0;
}

quint16 HelperPeImage::u16(qint64 nOffset) const
{
    return ((nOffset >= 0) && (nOffset + 2 <= m_baData.size())) ? qFromLittleEndian<quint16>(m_baData.constData() + nOffset) : 0;
}

quint32 HelperPeImage::u32(qint64 nOffset) const
{
    return ((nOffset >= 0) && (nOffset + 4 <= m_baData.size())) ? qFromLittleEndian<quint32>(m_baData.constData() + nOffset) : 0;
}

quint64 HelperPeImage::u64(qint64 nOffset) const
{
    return ((nOffset >= 0) && (nOffset + 8 <= m_baData.size())) ? qFromLittleEndian<quint64>(m_baData.constData() + nOffset) : 0;
}

void HelperPeImage::put8(qint64 nOffset, quint8 nValue)
{
    if ((nOffset >= 0) && (nOffset < m_baData.size())) {
        m_baData[(qsizetype)nOffset] = (char)nValue;
    }
}

void HelperPeImage::put16(qint64 nOffset, quint16 nValue)
{
    if ((nOffset >= 0) && (nOffset + 2 <= m_baData.size())) {
        qToLittleEndian<quint16>(nValue, m_baData.data() + nOffset);
    }
}

void HelperPeImage::put32(qint64 nOffset, quint32 nValue)
{
    if ((nOffset >= 0) && (nOffset + 4 <= m_baData.size())) {
        qToLittleEndian<quint32>(nValue, m_baData.data() + nOffset);
    }
}

void HelperPeImage::put64(qint64 nOffset, quint64 nValue)
{
    if ((nOffset >= 0) && (nOffset + 8 <= m_baData.size())) {
        qToLittleEndian<quint64>(nValue, m_baData.data() + nOffset);
    }
}

QByteArray HelperPeImage::read(qint64 nOffset, qint64 nSize) const
{
    if ((nOffset < 0) || (nSize < 0) || (nOffset + nSize > m_baData.size())) {
        return QByteArray();
    }

    return m_baData.mid((qsizetype)nOffset, (qsizetype)nSize);
}

void HelperPeImage::write(qint64 nOffset, const QByteArray &baData)
{
    if ((nOffset >= 0) && (nOffset + baData.size() <= m_baData.size())) {
        memcpy(m_baData.data() + nOffset, baData.constData(), (size_t)baData.size());
    }
}

bool HelperPeImage::load(const QByteArray &baData, QString *psError)
{
    m_baData = baData;

    return _parse(psError);
}

bool HelperPeImage::loadFile(const QString &sFileName, QString *psError, qint64 nMaxSize)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        *psError = QString("Cannot open %1").arg(sFileName);
        return false;
    }

    if (file.size() > nMaxSize) {
        *psError = QString("The file is too large (%1 MB)").arg(file.size() / (1024 * 1024));
        return false;
    }

    return load(file.readAll(), psError);
}

bool HelperPeImage::saveFile(const QString &sFileName, QString *psError) const
{
    QFile::remove(sFileName);
    QFile file(sFileName);

    if (!file.open(QIODevice::WriteOnly) || (file.write(m_baData) != m_baData.size()) || !file.flush()) {
        *psError = QString("Cannot write %1").arg(sFileName);
        return false;
    }

    return true;
}

bool HelperPeImage::_parse(QString *psError)
{
    m_listSections.clear();

    if ((m_baData.size() < 0x100) || (u16(0) != 0x5A4D)) {
        *psError = QString("Not a PE file");
        return false;
    }

    m_nNt = u32(0x3C);

    if (u32(m_nNt) != 0x00004550) {
        *psError = QString("Not a PE file");
        return false;
    }

    quint16 nSections = u16(m_nNt + 6);
    quint16 nOptionalSize = u16(m_nNt + 20);
    m_nOptional = m_nNt + 24;
    m_bIs64 = (u16(m_nOptional) == 0x20B);
    m_nDirectories = m_nOptional + (m_bIs64 ? 112 : 96);
    m_nDirectoryCount = u32(m_nOptional + (m_bIs64 ? 108 : 92));
    m_nSectionTable = m_nOptional + nOptionalSize;

    for (quint16 i = 0; i < nSections; i++) {
        qint64 nHeader = m_nSectionTable + 40 * i;

        if (nHeader + 40 > m_baData.size()) {
            *psError = QString("The section table is outside the file");
            return false;
        }

        SECTION section = {};
        section.baName = m_baData.mid((qsizetype)nHeader, 8);
        section.nVirtualSize = u32(nHeader + 8);
        section.nRVA = u32(nHeader + 12);
        section.nRawSize = u32(nHeader + 16);
        section.nRawOffset = u32(nHeader + 20);
        section.nCharacteristics = u32(nHeader + 36);
        m_listSections.append(section);
    }

    return true;
}

QByteArray &HelperPeImage::data()
{
    return m_baData;
}

const QByteArray &HelperPeImage::data() const
{
    return m_baData;
}

bool HelperPeImage::is64() const
{
    return m_bIs64;
}

quint64 HelperPeImage::imageBase() const
{
    return m_bIs64 ? u64(m_nOptional + 24) : u32(m_nOptional + 28);
}

quint32 HelperPeImage::entryPointRVA() const
{
    return u32(m_nOptional + 16);
}

QList<HelperPeImage::SECTION> HelperPeImage::sections() const
{
    return m_listSections;
}

qint64 HelperPeImage::ntOffset() const
{
    return m_nNt;
}

qint64 HelperPeImage::optionalOffset() const
{
    return m_nOptional;
}

qint32 HelperPeImage::sectionOfRva(quint32 nRVA) const
{
    for (qint32 i = 0; i < m_listSections.count(); i++) {
        const SECTION &section = m_listSections.at(i);
        quint32 nSpan = qMax(section.nVirtualSize, section.nRawSize);

        if ((nRVA >= section.nRVA) && (nRVA - section.nRVA < nSpan)) {
            return i;
        }
    }

    return -1;
}

qint64 HelperPeImage::rvaToOffset(quint32 nRVA) const
{
    qint32 nSection = sectionOfRva(nRVA);

    if (nSection >= 0) {
        const SECTION &section = m_listSections.at(nSection);

        if (nRVA - section.nRVA < section.nRawSize) {
            return (qint64)section.nRawOffset + (nRVA - section.nRVA);
        }

        return -1;
    }

    if (!m_listSections.isEmpty() && (nRVA < m_listSections.first().nRawOffset) && (nRVA < (quint32)m_baData.size())) {
        return nRVA;  // headers
    }

    return -1;
}

qint64 HelperPeImage::offsetToRva(qint64 nOffset) const
{
    for (const SECTION &section : m_listSections) {
        if ((nOffset >= section.nRawOffset) && (nOffset < (qint64)section.nRawOffset + section.nRawSize)) {
            return section.nRVA + (nOffset - section.nRawOffset);
        }
    }

    return -1;
}

bool HelperPeImage::isExecutableRva(quint32 nRVA) const
{
    qint32 nSection = sectionOfRva(nRVA);

    return (nSection >= 0) && (m_listSections.at(nSection).nCharacteristics & 0x20000000);
}

quint32 HelperPeImage::dirRVA(qint32 nIndex) const
{
    return ((quint32)nIndex < m_nDirectoryCount) ? u32(m_nDirectories + 8 * nIndex) : 0;
}

quint32 HelperPeImage::dirSize(qint32 nIndex) const
{
    return ((quint32)nIndex < m_nDirectoryCount) ? u32(m_nDirectories + 8 * nIndex + 4) : 0;
}

void HelperPeImage::setDir(qint32 nIndex, quint32 nRVA, quint32 nSize)
{
    if ((quint32)nIndex < m_nDirectoryCount) {
        put32(m_nDirectories + 8 * nIndex, nRVA);
        put32(m_nDirectories + 8 * nIndex + 4, nSize);
    }
}

quint16 HelperPeImage::dllCharacteristics() const
{
    return u16(m_nOptional + 70);
}

void HelperPeImage::setDllCharacteristics(quint16 nValue)
{
    put16(m_nOptional + 70, nValue);
}

quint32 HelperPeImage::appendSection(const QByteArray &baName, const QByteArray &baPayload, quint32 nCharacteristics, QString *psError)
{
    quint16 nSections = u16(m_nNt + 6);
    quint32 nSectionAlign = u32(m_nOptional + 32);
    quint32 nFileAlign = u32(m_nOptional + 36);
    quint32 nHeadersSize = u32(m_nOptional + 60);

    if ((nSections == 0) || (nSectionAlign == 0) || (nFileAlign == 0) || (nFileAlign > 0x10000) || (m_listSections.count() != nSections)) {
        *psError = QString("Unusual section table; no section can be added");
        return 0;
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

    if (nRawEnd > (quint64)m_baData.size()) {
        nRawEnd = m_baData.size();
    }

    // the overlay (data after the sections: signatures, appended archives) goes after the new data
    QByteArray baOverlay = m_baData.mid((qsizetype)nRawEnd);
    m_baData.truncate((qsizetype)nRawEnd);

    quint64 nPayloadRVA = 0;
    quint64 nEnd = 0;
    qint64 nNewHeaderEnd = m_nSectionTable + 40 * (nSections + 1);

    if (nNewHeaderEnd <= (qint64)nFirstRaw) {
        if (nNewHeaderEnd > (qint64)nHeadersSize) {
            put32(m_nOptional + 60, (quint32)qMin<quint64>(alignUp(nNewHeaderEnd, nFileAlign), nFirstRaw));
        }

        nPayloadRVA = alignUp(nLastEnd, nSectionAlign);
        quint64 nRaw = alignUp(m_baData.size(), nFileAlign);
        m_baData.append(QByteArray((qsizetype)(nRaw - m_baData.size()), '\0'));
        quint64 nRawSize = alignUp(baPayload.size(), nFileAlign);
        m_baData.append(baPayload);
        m_baData.append(QByteArray((qsizetype)(nRawSize - baPayload.size()), '\0'));

        qint64 nHeader = m_nSectionTable + 40 * nSections;
        QByteArray baHeaderName = baName.left(8);
        baHeaderName.append(QByteArray(8 - baHeaderName.size(), '\0'));
        write(nHeader, baHeaderName);
        put32(nHeader + 8, (quint32)baPayload.size());
        put32(nHeader + 12, (quint32)nPayloadRVA);
        put32(nHeader + 16, (quint32)nRawSize);
        put32(nHeader + 20, (quint32)nRaw);
        put32(nHeader + 24, 0);
        put32(nHeader + 28, 0);
        put16(nHeader + 32, 0);
        put16(nHeader + 34, 0);
        put32(nHeader + 36, nCharacteristics);
        put16(m_nNt + 6, (quint16)(nSections + 1));
        nEnd = nPayloadRVA + baPayload.size();
    } else {
        // no room for one more section header: the last section grows (its data first, then the payload)
        const SECTION section = m_listSections.at(nLast);

        if ((quint64)section.nRawOffset + section.nRawSize != nRawEnd) {
            *psError = QString("No room for a section header, and the last section is not last in the file");
            m_baData.append(baOverlay);
            return 0;
        }

        quint64 nOffset = alignUp(qMax(section.nVirtualSize, section.nRawSize), 16);

        if (nOffset + baPayload.size() > 0x40000000) {
            *psError = QString("No room for a section header, and the last section is too large to grow");
            m_baData.append(baOverlay);
            return 0;
        }

        nPayloadRVA = section.nRVA + nOffset;
        m_baData.append(QByteArray((qsizetype)(section.nRawOffset + nOffset - m_baData.size()), '\0'));
        m_baData.append(baPayload);
        quint64 nNewRawSize = alignUp(nOffset + baPayload.size(), nFileAlign);
        m_baData.append(QByteArray((qsizetype)(section.nRawOffset + nNewRawSize - m_baData.size()), '\0'));

        qint64 nHeader = m_nSectionTable + 40 * nLast;
        put32(nHeader + 8, (quint32)(nOffset + baPayload.size()));
        put32(nHeader + 16, (quint32)nNewRawSize);
        put32(nHeader + 36, (section.nCharacteristics | nCharacteristics) & ~0x02000000u);  // not discardable
        nEnd = nPayloadRVA + baPayload.size();
    }

    put32(m_nOptional + 56, (quint32)alignUp(nEnd, nSectionAlign));  // SizeOfImage
    put32(m_nOptional + 64, 0);                                     // the checksum no longer holds

    if (dirSize(DIR_SECURITY)) {
        // the certificate no longer matches: it goes, with the overlay it lives in
        setDir(DIR_SECURITY, 0, 0);
        baOverlay.clear();
    }

    m_baData.append(baOverlay);

    QString sError;

    if (!_parse(&sError)) {
        *psError = sError;
        return 0;
    }

    return (quint32)nPayloadRVA;
}

qint32 HelperPeImage::neutralizeRelocations(quint32 nRVA, quint32 nSize)
{
    qint32 nResult = 0;
    quint32 nDirRVA = dirRVA(DIR_BASERELOC);
    quint32 nDirSize = dirSize(DIR_BASERELOC);
    qint64 nDir = nDirRVA ? rvaToOffset(nDirRVA) : -1;

    if (nDir < 0) {
        return 0;
    }

    qint64 nPos = nDir;
    qint64 nEndDir = qMin<qint64>(nDir + nDirSize, m_baData.size());

    while (nPos + 8 <= nEndDir) {
        quint32 nPage = u32(nPos);
        quint32 nBlock = u32(nPos + 4);

        if (nBlock < 8) {
            break;
        }

        for (qint64 nEntry = nPos + 8; nEntry + 2 <= qMin<qint64>(nPos + nBlock, nEndDir); nEntry += 2) {
            quint16 nValue = u16(nEntry);
            quint32 nType = nValue >> 12;
            quint32 nTarget = nPage + (nValue & 0xFFF);
            quint32 nWidth = (nType == 10) ? 8 : ((nType == 3) ? 4 : ((nType == 1) || (nType == 2) ? 2 : 0));

            if (nWidth && (nTarget < nRVA + nSize) && (nTarget + nWidth > nRVA)) {
                put16(nEntry, nValue & 0x0FFF);  // type 0: skipped by the loader
                nResult++;
            }
        }

        nPos += nBlock;
    }

    return nResult;
}
