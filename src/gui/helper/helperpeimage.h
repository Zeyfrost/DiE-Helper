// DiE Helper (fork addition): a PE file held in memory, for writers that patch bytes and add sections
// (.NET metadata writer, deobfuscator). Headers are parsed by hand so a patched image can be re-read at once.
// Data only: nothing is mapped or loaded. No GUI code.
#ifndef HELPERPEIMAGE_H
#define HELPERPEIMAGE_H

#include <QByteArray>
#include <QList>
#include <QString>

class HelperPeImage {
public:
    struct SECTION {
        QByteArray baName;
        quint32 nVirtualSize;
        quint32 nRVA;
        quint32 nRawSize;
        quint32 nRawOffset;
        quint32 nCharacteristics;
    };

    enum {
        DIR_EXPORT = 0,
        DIR_IMPORT = 1,
        DIR_RESOURCE = 2,
        DIR_EXCEPTION = 3,
        DIR_SECURITY = 4,
        DIR_BASERELOC = 5,
        DIR_DEBUG = 6,
        DIR_TLS = 9,
        DIR_LOAD_CONFIG = 10,
        DIR_BOUND_IMPORT = 11,
        DIR_IAT = 12,
        DIR_COM = 14
    };

    HelperPeImage();

    bool load(const QByteArray &baData, QString *psError);
    bool loadFile(const QString &sFileName, QString *psError, qint64 nMaxSize = 512 * 1024 * 1024);
    bool saveFile(const QString &sFileName, QString *psError) const;

    QByteArray &data();
    const QByteArray &data() const;
    bool is64() const;
    quint64 imageBase() const;
    quint32 entryPointRVA() const;
    QList<SECTION> sections() const;
    qint64 rvaToOffset(quint32 nRVA) const;   // -1 if not backed by file data
    qint64 offsetToRva(qint64 nOffset) const;  // -1 if not inside a section
    bool isExecutableRva(quint32 nRVA) const;
    qint32 sectionOfRva(quint32 nRVA) const;   // index, -1 if none

    quint32 dirRVA(qint32 nIndex) const;
    quint32 dirSize(qint32 nIndex) const;
    void setDir(qint32 nIndex, quint32 nRVA, quint32 nSize);
    quint16 dllCharacteristics() const;
    void setDllCharacteristics(quint16 nValue);

    // one more section holding the payload (or the last section grows when there is no room for a header);
    // SizeOfImage follows, the checksum is zeroed, a certificate (no longer valid) is dropped with the overlay part
    // it lives in. Returns the payload's RVA, 0 on failure. The headers are parsed again afterwards.
    quint32 appendSection(const QByteArray &baName, const QByteArray &baPayload, quint32 nCharacteristics, QString *psError);

    // base relocations whose target lies in [nRVA, nRVA + nSize) become type 0 (ABSOLUTE, a no-op); returns how many
    qint32 neutralizeRelocations(quint32 nRVA, quint32 nSize);

    quint8 u8(qint64 nOffset) const;
    quint16 u16(qint64 nOffset) const;
    quint32 u32(qint64 nOffset) const;
    quint64 u64(qint64 nOffset) const;
    void put8(qint64 nOffset, quint8 nValue);
    void put16(qint64 nOffset, quint16 nValue);
    void put32(qint64 nOffset, quint32 nValue);
    void put64(qint64 nOffset, quint64 nValue);
    QByteArray read(qint64 nOffset, qint64 nSize) const;
    void write(qint64 nOffset, const QByteArray &baData);

    qint64 ntOffset() const;
    qint64 optionalOffset() const;

private:
    bool _parse(QString *psError);

    QByteArray m_baData;
    QList<SECTION> m_listSections;
    qint64 m_nNt;
    qint64 m_nOptional;
    qint64 m_nDirectories;
    quint32 m_nDirectoryCount;
    qint64 m_nSectionTable;
    bool m_bIs64;
};

#endif  // HELPERPEIMAGE_H
