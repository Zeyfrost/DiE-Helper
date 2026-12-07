// DiE Helper (fork addition): .NET metadata (ECMA-335 partition II) read AND written back: the metadata root, its
// streams and heaps, every table as rows of column values, and a PE writer that puts new metadata into a section of
// its own. DiE's XCLIAssembly only reads; renaming needs to write. Adapted from vmpeel's layers/dotnet.py
// (MIT by permission of its author). Data only: the assembly is never loaded or run. No GUI code.
#ifndef HELPERNETMETA_H
#define HELPERNETMETA_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QMap>
#include <QPair>
#include <QString>
#include <QStringList>
#include <QVector>

class HelperNetMeta {
public:
    enum TABLE {
        T_MODULE = 0x00,
        T_TYPEREF = 0x01,
        T_TYPEDEF = 0x02,
        T_FIELDPTR = 0x03,
        T_FIELD = 0x04,
        T_METHODPTR = 0x05,
        T_METHODDEF = 0x06,
        T_PARAMPTR = 0x07,
        T_PARAM = 0x08,
        T_MEMBERREF = 0x0A,
        T_EVENTPTR = 0x13,
        T_EVENT = 0x14,
        T_PROPERTYPTR = 0x16,
        T_PROPERTY = 0x17,
        T_MODULEREF = 0x1A,
        T_TYPESPEC = 0x1B,
        T_IMPLMAP = 0x1C,
        T_ASSEMBLY = 0x20,
        T_ASSEMBLYREF = 0x23,
        T_MANIFESTRESOURCE = 0x28,
        T_GENERICPARAM = 0x2A
    };

    // coded index kinds (II.24.2.6)
    enum CODED {
        C_TYPEDEFORREF = 0,
        C_HASCONSTANT,
        C_HASCUSTOMATTRIBUTE,
        C_HASFIELDMARSHAL,
        C_HASDECLSECURITY,
        C_MEMBERREFPARENT,
        C_HASSEMANTICS,
        C_METHODDEFORREF,
        C_MEMBERFORWARDED,
        C_IMPLEMENTATION,
        C_CUSTOMATTRIBUTETYPE,
        C_RESOLUTIONSCOPE,
        C_TYPEORMETHODDEF,
        __C_SIZE
    };

    typedef QVector<quint32> ROW;

    HelperNetMeta();

    bool load(const QByteArray &baRaw, QString *psError);
    QByteArray serialize();

    QString getVersion() const;
    bool hasTable(qint32 nTable) const;
    qint32 rowCount(qint32 nTable) const;
    QVector<ROW> &rows(qint32 nTable);
    const QVector<ROW> &rows(qint32 nTable) const;
    // column index of a named column ("Name", "Flags", ...), -1 if the table has none
    static qint32 column(qint32 nTable, const char *pszColumn);
    // (table, 1-based row) of a coded index value; table -1 if the tag is invalid
    QPair<qint32, quint32> coded(CODED kind, quint32 nValue) const;

    QString string(quint32 nIndex) const;
    quint32 addString(const QString &sString);
    quint32 addUserString(const QString &sString);  // a #US entry; ldstr's operand is 0x70000000 | the result; 0 = heap full
    QByteArray blob(quint32 nIndex) const;
    QList<QPair<quint32, QString>> userStrings() const;
    QString userString(quint32 nIndex, bool *pbValid = nullptr) const;  // the #US entry at an offset (ldstr's operand & 0xFFFFFF)
    // stream names in file order; duplicates (ConfuserEx's invalid metadata) appear more than once
    QStringList streamNames() const;

    // compressed unsigned integer (II.23.2): value and header size; false if out of range
    static bool readCompressed(const QByteArray &baData, qint32 nOffset, quint32 *pnValue, qint32 *pnHeader);

private:
    struct COLUMN {
        const char *pszName;
        qint32 nType;  // >0: fixed size in bytes; or one of the TYPE_* below
        qint32 nArg;   // table (TYPE_INDEX) or coded kind (TYPE_CODED)
    };

    static const QVector<COLUMN> &_schema(qint32 nTable);
    qint32 _columnSize(const COLUMN &column) const;
    void _heapSizes();

    QString m_sVersion;
    quint16 m_nMajor;
    quint16 m_nMinor;
    quint16 m_nFlags;
    QList<QPair<QString, QByteArray>> m_listStreams;  // in file order; the first of a name is the one the runtime reads
    qint32 m_nTableStream;
    qint32 m_nStrings;
    qint32 m_nBlob;
    qint32 m_nGuid;
    qint32 m_nUs;
    quint8 m_nTsMajor;
    quint8 m_nTsMinor;
    quint8 m_nHeapSizes;
    quint64 m_nSorted;
    qint32 m_nSizeString;
    qint32 m_nSizeGuid;
    qint32 m_nSizeBlob;
    QMap<qint32, quint32> m_mapCounts;
    QMap<qint32, QVector<ROW>> m_mapRows;
    QHash<QString, quint32> m_hashAdded;
    QByteArray m_baEmpty;
};

// A .NET assembly in its PE file, loaded into memory
class HelperNetAssembly {
public:
    struct SECTION {
        QByteArray baName;
        quint32 nVirtualSize;
        quint32 nRVA;
        quint32 nRawSize;
        quint32 nRawOffset;
    };

    struct RESOURCE {
        QString sName;
        quint32 nFlags;
        bool bInFile;        // stored in this file (not in another file / assembly)
        qint64 nOffset;      // file offset of the data, -1 if not in this file
        qint64 nSize;
    };

    HelperNetAssembly();

    // nMaxSize: larger files are refused (everything is read into memory)
    bool load(const QString &sFileName, QString *psError, qint64 nMaxSize = 512 * 1024 * 1024);
    // the metadata of a PE file already in memory
    bool loadData(const QByteArray &baFile, QString *psError);

    HelperNetMeta &meta();
    const QByteArray &data() const;
    QString assemblyName() const;
    QString typeName(qint32 nTypeRow) const;  // 0-based TypeDef row: "Namespace.Name"
    QList<RESOURCE> resources() const;
    QByteArray resourceData(const RESOURCE &resource, qint64 nMaxSize = 256 * 1024 * 1024) const;
    qint64 rvaToOffset(quint32 nRVA) const;
    bool isIlOnly() const;
    bool isStrongNameSigned() const;

    // the file with its metadata replaced (in a new section ".dhmeta"); empty + error on failure
    // pbaFile: the file's bytes after IL patches (same layout); default: the file as loaded
    QByteArray withMetadata(const QByteArray &baMetadata, QString *psError, const QByteArray *pbaFile = nullptr) const;
    qint64 methodBodyOffset(quint32 nRVA) const;  // file offset of a method header, -1 if none

private:
    QByteArray m_baFile;
    HelperNetMeta m_meta;
    QList<SECTION> m_listSections;
    quint32 m_nCorRVA;
    quint32 m_nCorFlags;
    quint32 m_nResourcesRVA;
    quint32 m_nResourcesSize;
    qint64 m_nNtOffset;
};

#endif  // HELPERNETMETA_H
