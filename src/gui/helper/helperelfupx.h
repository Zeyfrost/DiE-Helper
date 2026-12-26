// DiE Helper (fork addition): unpacks Linux programs and libraries (ELF) packed with UPX, back to the original file.
// Also when the "UPX!" marks or the sizes were changed: the blocks are found by their structure and proven by decoding
// the original program header. Only reads bytes; nothing is run.
#ifndef HELPERELFUPX_H
#define HELPERELFUPX_H

#include <QByteArray>
#include <QString>
#include <QStringList>

class HelperElfUpx {
public:
    enum LAYOUT {
        LAYOUT_NONE = 0,
        LAYOUT_SEGMENTS,  // the original header, then the segments, then what is between them
        LAYOUT_WHOLE      // the whole file in one row of blocks (--force-execve and old versions)
    };

    struct INFO {
        LAYOUT layout;
        bool bLibrary;           // a shared library: UPX leaves a part of it unpacked
        bool bMarksChanged;      // "UPX!" was overwritten
        bool bSizesChanged;      // the sizes before the first block are missing or wrong
        qint64 nInfoOffset;      // p_info: program id, file size, block size; the blocks follow
        qint64 nHeaderOffset;    // UPX's header at the end, proven by its own checksum; -1 = none
        qint64 nExtraOffset;     // data somebody added after the packed program; -1 = none
        quint8 nVersion;         // of the format, from the header at the end; 0 = not known
        quint8 nMethod;          // of the first block: 2/3 NRV2B, 5/6 NRV2D, 8/9 NRV2E, 14 LZMA, 15 deflate
        qint64 nFileSize;        // of the original; 0 = not known
        qint64 nBlockSize;       // 0 = not known
        quint32 nAdlerOriginal;  // checksums, only with a header at the end
        quint32 nAdlerPacked;

        bool isValid() const { return layout != LAYOUT_NONE; }
    };

    struct RESULT {
        bool bSuccess;
        bool bComplete;  // false: data between or after the segments is missing (not loaded by the program itself)
        bool bVerified;  // UPX's checksum of the original data is right (in a library it covers only the packed parts)
        QByteArray baData;
        QString sError;
        QStringList listLog;
    };

    static const qint64 MAX_OUTPUT = 512ll << 20;

    // pData may be a mapped file
    static INFO inspect(const char *pData, qint64 nSize);
    static RESULT unpack(const char *pData, qint64 nSize, qint64 nMaxOutput = MAX_OUTPUT);
};

#endif  // HELPERELFUPX_H
