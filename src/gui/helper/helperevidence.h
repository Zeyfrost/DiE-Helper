// DiE Helper (fork addition): collects concrete evidence of packing/obfuscation from a Windows (PE) or Linux (ELF) file
// (sections, entropy, entry point, imports, TLS, overlay) and ranks it into indicators.
// No GUI code here; it runs on a worker thread.
#ifndef HELPEREVIDENCE_H
#define HELPEREVIDENCE_H

#include <QList>
#include <QMetaType>
#include <QSet>
#include <QString>
#include <QStringList>

#include "helpercodechecks.h"
#include "helperpayload.h"
#include "helperwrapper.h"
#include "xbinary.h"

class QFile;

class HelperEvidence {
public:
    enum SEVERITY {
        SEVERITY_INFO = 0,  // context, not suspicious by itself
        SEVERITY_LOW,
        SEVERITY_MEDIUM,
        SEVERITY_HIGH
    };

    enum CATEGORY {
        CATEGORY_PACKING = 0,   // compression / encryption of the image, unpacking stub
        CATEGORY_OBFUSCATION,   // code/metadata/string obfuscation, dynamic API resolution
        CATEGORY_ANTIANALYSIS,  // anti-debug / anti-VM / anti-dump hints
        CATEGORY_INFO           // neutral facts (overlay present, is a DLL, ...)
    };

    enum LOCATION {
        LOCATION_NONE = 0,
        LOCATION_HEX,     // open the hex view at nOffset (file offset), nSize bytes
        LOCATION_DISASM   // open the disassembler at nAddress (virtual address)
    };

    struct SECTION {
        qint32 nIndex;          // -1 for the pseudo-sections "Headers" and "Overlay"
        QString sName;          // as in the header ("UPX0", ".text"), "Headers", "Overlay"
        qint64 nRawOffset;      // PointerToRawData
        qint64 nRawSize;        // SizeOfRawData (clamped to the file size)
        qint64 nRVA;            // VirtualAddress (-1 for pseudo-sections)
        qint64 nVirtualSize;    // Misc.VirtualSize (-1 for pseudo-sections)
        quint32 nCharacteristics;
        bool bRead;
        bool bWrite;
        bool bExecute;
        bool bContainsEntryPoint;
        bool bIsUnusualName;    // not a standard compiler section name
        double dEntropy;        // 0..8 over the raw data; -1 if no raw data
    };

    struct INDICATOR {
        QString sId;            // stable id, e.g. "ep_last_section", "rwx_section"
        CATEGORY category;
        SEVERITY severity;
        qint32 nWeight;         // ranking weight (higher = stronger evidence of packing)
        QString sTitle;         // short chip text: "EP in last section"
        QString sDetails;       // one line with the facts: "EP RVA 0x1A2F0 in UPX1 (#1 of 2)"
        LOCATION location;
        qint64 nOffset;         // file offset for LOCATION_HEX (and for display)
        qint64 nSize;
        XADDR nAddress;         // virtual address for LOCATION_DISASM
    };

    struct RESULT {
        bool bIsValid;          // false: not a PE or could not be read (see sError)
        QString sError;
        QString sFileName;
        qint64 nFileSize;
        bool bIs64;
        bool bIsDll;
        bool bIsNET;
        bool bIsElf;            // a Linux program or library; then bIsDll means a shared library
        QString sMachine;       // Linux: "x86-64", "ARM"...
        bool bElfUpx;           // Linux: packed with UPX, proven by its compressed blocks (also without its marks)
        bool bFollowsCode;      // Linux: x86 code, which the checks can read
        QStringList listToolchains;  // what built it, as far as the file tells ("msvc", "clang64"...); empty: unknown
        XADDR nImageBase;
        qint64 nHeadersSize;    // SizeOfHeaders
        // entry point
        qint64 nEntryPointRVA;
        XADDR nEntryPointAddress;
        qint64 nEntryPointOffset;  // -1 if the EP is not backed by file data
        qint32 nEntryPointSection; // index into the real sections, -1 if none
        QByteArray baEntryPointBytes;  // first 32 bytes at the EP (empty if not in file)
        // layout (in file order: Headers, sections..., Overlay if present)
        QList<SECTION> listSections;
        double dFileEntropy;
        // imports
        qint32 nImportLibraries;
        qint32 nImportFunctions;
        QStringList listNotableImports;  // LoadLibrary*, GetProcAddress, VirtualAlloc*, VirtualProtect*, ...
        // TLS / overlay
        QList<XADDR> listTLSCallbacks;
        qint64 nOverlayOffset;  // -1 if none
        qint64 nOverlaySize;
        QString sProtector;           // a protector this module recognized itself ("VMProtect")
        QString sPackerOfSections;    // the packer whose section names the file has; names can be faked
        bool bOverlayIsZip;        // the data after the image is an ordinary ZIP archive that anyone can open
        bool bOverlayIsSignature;  // the data after the image is only the file's digital signature
        // native x86/x64 code, tested by its own call instructions (see _testCode): both false = not tested
        bool bCodeReadable;        // every code section holds ordinary machine code
        bool bCodeUnreadable;      // at least one code section holds something else: compressed or encrypted code
        bool bNoCode;              // a DLL without code worth mentioning (texts, icons, forwarders): nothing to pack
        bool bHybrid;              // Windows on ARM (CHPE, ARM64X): says x86/x64 but holds ARM code as well
        QStringList listDenseNotRandom;  // sections with high entropy that do not look random: tables, compressed text
        // strings (printable ASCII runs >= 5 chars over the whole file)
        qint32 nStringCount;
        double dStringDensity;  // strings per KiB of raw section data
        // .NET (only when bIsNET)
        qint32 nNetTypes;              // TypeDef rows (or names seen), 0 if unknown
        qint32 nNetObfuscatedNames;    // type/method/field names that are non-printable, very short random, or invisible-unicode
        qint32 nNetCostura;            // Costura.Fody embedded libraries (their compression explains high entropy)
        bool bNetOrdinaryStreams;  // only the standard metadata streams: no virtualiser's own data
        QStringList listNetSampleNames;// a few examples of the suspicious names (escaped)
        // programs inside the file (native files up to 64 MB) and script programs in a native wrapper
        QList<HelperPayload::PAYLOAD> listPayloads;
        HelperWrapper::PROBE wrapper;
        QList<INDICATOR> listIndicators;  // sorted by nWeight, descending; HelperVerdict makes the scores from them
    };

    // Reads and analyses the file. Safe to call from a worker thread. Never executes anything.
    static RESULT analyze(const QString &sFileName);

    // bytes that look encrypted: as random as random data of that size (entropy, chi-square of the bytes and of the differences
    // 1, 2 and 4 bytes apart, correlation at the same distances). Compressed data can pass too; tables and text do not
    static bool looksEncrypted(const quint8 *pData, qint64 nSize);
    // starts like a picture, sound, archive, compressed stream or program (also after a 4- or 8-byte length)
    static bool isKnownCompressedFormat(const QByteArray &baStart);

    static QString severityToString(SEVERITY severity);
    static QString categoryToString(CATEGORY category);
    // "PE64 EXE", "PE32 DLL", "ELF64 program (x86-64)"
    static QString formatToString(const RESULT &evidence);

private:
    static RESULT _analyzeElf(QFile *pFile, RESULT result);
    static void _addWrapper(RESULT *pResult, const QString &sFileName);
    // the signs for debugger, virtual machine and tool checks; true when the code holds a debugger check at all
    static bool _addCodeChecks(RESULT *pResult, const QList<HelperCodeChecks::SITE> &listCodeSites, const QSet<XADDR> &setEntryReach);
    static void _rank(RESULT *pResult);
};

Q_DECLARE_METATYPE(HelperEvidence::INDICATOR)  // row locations stored in QTreeWidgetItem data

#endif  // HELPEREVIDENCE_H
