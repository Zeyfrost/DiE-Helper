// DiE Helper (fork addition): programs hidden inside a native EXE/DLL: in its resources, its section data or after its
// end (overlay); stored as they are, XOR-ed with one byte, or compressed. Every hit is confirmed by a complete PE header
// check on the decoded bytes (header offsets, machine, section table, section data inside the region), never by a
// text or "MZ" alone. Static only: the bytes are read and decoded, nothing is loaded or run.
#ifndef HELPERPAYLOAD_H
#define HELPERPAYLOAD_H

#include <QByteArray>
#include <QList>
#include <QStringList>

#include "helperdecompressor.h"
#include "xbinary.h"

class HelperPayload {
public:
    enum METHOD {
        METHOD_PLAIN = 0,
        METHOD_XOR,             // every byte ^ key
        METHOD_XOR_KEEP_ZEROS,  // zero bytes and bytes equal to the key were left alone
        METHOD_COMPRESSED
    };

    struct PAYLOAD {
        qint64 nOffset;      // file offset of the stored bytes
        qint64 nStoredSize;  // their size in the file
        qint64 nSize;        // size of the program once decoded
        METHOD method;
        quint8 nKey;         // XOR key
        HelperDecompressor::ALGO algo;  // METHOD_COMPRESSED
        QString sWhere;      // "resource RCDATA 101", "section .data", "overlay"
        QString sSlug;       // the same for a file name: "rsrc_RCDATA_101"
        QString sType;       // "EXE 64-bit", "DLL 32-bit", "driver 64-bit"
        QString sExtension;  // "exe", "dll", "sys"
    };

    struct RESULT {
        bool bIsValid;       // false: not a readable PE (see sError)
        QString sError;
        QList<PAYLOAD> listPayloads;
        bool bCapped;        // more than N_MAX_PAYLOADS were found
    };

    struct EXTRACTED {
        QString sPath;
        QString sSha256;
        PAYLOAD payload;
    };

    struct EXTRACT_RESULT {
        bool bSuccess;
        QString sError;
        QList<EXTRACTED> listFiles;
        QStringList listLog;
    };

    static const qint64 N_MAX_FILE = 256LL * 1024 * 1024;
    static const qint32 N_MAX_PAYLOADS = 64;

    static RESULT find(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct = nullptr);
    // writes each payload as <folder>/payload_<n>_<where>.<exe|dll|sys>.bin (a name Windows does not start)
    static EXTRACT_RESULT extract(const QString &sFileName, const QList<PAYLOAD> &listPayloads, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct = nullptr);

    static QString methodToString(const PAYLOAD &payload);  // "stored as it is", "XOR 0x5A", "compressed, zlib"
    static bool isInside(const QList<PAYLOAD> &listPayloads, qint64 nOffset);  // the file offset belongs to one of them
    static bool isEncoded(const PAYLOAD &payload) { return payload.method != METHOD_PLAIN; }
};

#endif  // HELPERPAYLOAD_H
