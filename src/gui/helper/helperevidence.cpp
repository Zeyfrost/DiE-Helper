// DiE Helper (fork addition): collects concrete evidence of packing/obfuscation from a PE file and ranks it into indicators.
#include "helperevidence.h"

#include <QtEndian>
#include <QElapsedTimer>
#include <QFile>
#include <QHash>
#include <QSet>
#include <QVector>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <numeric>

#include "helperelfupx.h"
#include "helperapihash.h"
#include "helpercil.h"
#include "helpercodechecks.h"
#include "helperdecompressor.h"
#include "helperelf.h"
#include "helperlibsigs.h"
#include "helpernetchecks.h"
#include "helpernetclean.h"
#include "helpernetinfo.h"
#include "helperyara.h"
#include "xcliassembly.h"
#include "xpe.h"

// Same value as XBinary::D_ENTROPY_THRESHOLD (private there)
static const double D_ENTROPY_MEDIUM = 6.5;
static const double D_ENTROPY_HIGH = 7.0;
static const double D_ENTROPY_RESOURCES = 7.5;
static const qint64 N_ENTROPY_SAMPLE_MAX = 32 * 1024 * 1024;  // per section / overlay
static const qint64 N_CODE_CHECKS_MAX = 32 * 1024 * 1024;     // Linux: code read for the checks
static const qint64 N_STRINGS_SCAN_MAX = 64 * 1024 * 1024;    // over all raw section data
static const qint64 N_READ_CHUNK = 1024 * 1024;
static const qint64 N_EXAMINED_FACTOR = 2;  // sections are examined until together they are this many times the file
static const qint64 N_ENTROPY_MIN_SIZE = 0x400;  // entropy of tiny blocks is meaningless
static const qint32 N_EP_BYTES = 32;
static const qint32 N_NET_SAMPLE_NAMES = 5;
static const quint32 N_NET_MAX_TYPES = 0x10000;
static const quint32 N_NET_MAX_METHODS = 0x40000;
// the decryptor-call scan and the Costura probe read the whole assembly again: only up to this size when a file is opened
static const qint64 N_NET_MAX_DEEP_SCAN = 64 * 1024 * 1024;
static const quint32 N_SCN_CNT_CODE = 0x00000020;  // IMAGE_SCN_CNT_CODE
static const qint32 N_TLS_DEPTH = 2;               // a TLS callback's code: its own, and the functions it calls, two levels deep
static const qint32 N_ENTRY_DEPTH = 3;             // the entry point's code down to DllMain (CRT start-up -> dispatcher -> DllMain)
static const qint64 N_CHECK_GROUP = 0x400;         // debugger checks this close together belong to one place (a function or two)

static QString _hex(quint64 nValue)
{
    return QString("0x%1").arg(QString::number(nValue, 16).toUpper());
}

static QString _entropyToString(double dEntropy)
{
    return QString::number(dEntropy, 'f', 2);
}

static QString _flagsToString(bool bRead, bool bWrite, bool bExecute)
{
    QString sResult;

    sResult.append(bRead ? QChar('R') : QChar('-'));
    sResult.append(bWrite ? QChar('W') : QChar('-'));
    sResult.append(bExecute ? QChar('X') : QChar('-'));

    return sResult;
}

static QString _getSectionName(const XPE_DEF::IMAGE_SECTION_HEADER &header)
{
    qint32 nLength = 0;

    while ((nLength < XPE_DEF::S_IMAGE_SIZEOF_SHORT_NAME) && (header.Name[nLength] != 0)) {
        nLength++;
    }

    return QString::fromLatin1((const char *)header.Name, nLength);
}

static QString _sectionLabel(const HelperEvidence::SECTION &section)
{
    QString sResult = section.sName;

    if (sResult.isEmpty()) {
        sResult = QString("#%1").arg(section.nIndex);
    }

    return sResult;
}

static QString _rawRangeToString(const HelperEvidence::SECTION &section)
{
    return QString("raw %1..%2").arg(_hex(section.nRawOffset), _hex(section.nRawOffset + section.nRawSize));
}

static bool _isUnusualSectionName(const QString &sName)
{
    // Names emitted by the usual compilers/linkers (MSVC, Delphi, MinGW, Go, LLVM). Case-sensitive on purpose.
    static const QSet<QString> setStandard = {".text",   ".data",   ".rdata",  ".bss",    ".idata",   ".edata",  ".pdata",  ".rsrc",   ".reloc",
                                              ".tls",    ".CRT",    ".didat",  ".gfids",  ".00cfg",   ".xdata",  ".textbss", ".wixburn", ".sdata",  "CODE",
                                              "DATA",    "BSS",     ".itext",  ".orpc",   "_RDATA",   ".retplne", ".voltbl", ".didata", ".fptable",
                                              ".gehcont", ".eh_fram", ".buildid", ".symtab", ".rodata", ".qtmetad"};

    bool bResult = true;

    // .dhmeta*: the new .NET metadata the Helper's own rename / string decryption wrote
    if (setStandard.contains(sName) || sName.startsWith(".debug") || sName.startsWith("/") || sName.startsWith(".dhmeta")) {
        bResult = false;
    }

    return bResult;
}

// section names of Windows' own tools: drivers (PAGE..., INIT), control flow guard, hot patching
static bool _isWindowsSectionName(const QString &sName)
{
    return sName.startsWith("PAGE") || (sName == "INIT") || (sName == "GFIDS") || (sName == "fothk") || (sName == "NONPAGE") || (sName == "ALMOSTRO") || (sName == "INITDATA") ||
           (sName == "INITKDBG") || (sName == "MINIEX") || (sName == "CFGRO") || (sName == ".guids") || (sName == ".ndata");
}

// A wrapper DLL passes its calls on to another DLL and looks up its own function names there: they are in the file a second
// time, outside the export table (at least a quarter of them, and three: one name can be there by chance)
static bool _isWrapperDll(XPE *pPE, XBinary::_MEMORY_MAP *pMemoryMap)
{
    const qint64 nMaxSize = 16 * 1024 * 1024;
    const XPE_DEF::IMAGE_DATA_DIRECTORY directory = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT);
    const qint64 nTable = XBinary::relAddressToOffset(pMemoryMap, directory.VirtualAddress);

    if ((directory.VirtualAddress == 0) || (nTable <= 0) || (pPE->getSize() > nMaxSize)) {
        return false;
    }

    const XPE::EXPORT_HEADER exportHeader = pPE->getExport(pMemoryMap, false, nullptr);
    QSet<QByteArray> setNames;

    for (qint32 i = 0; i < exportHeader.listPositions.count(); i++) {
        const QByteArray baName = exportHeader.listPositions.at(i).sFunctionName.toLatin1();

        if (baName.size() >= 6) {
            setNames.insert(baName);
        }
    }

    const QByteArray baData = pPE->read_array(0, pPE->getSize());
    QSet<QByteArray> setFound;

    for (qint64 nStart = 0; !setNames.isEmpty() && (nStart < baData.size());) {
        qint64 nEnd = baData.indexOf('\0', nStart);
        nEnd = (nEnd == -1) ? baData.size() : nEnd;
        const bool bInTable = (nStart >= nTable) && (nStart < nTable + (qint64)directory.Size);

        if (!bInTable && (nEnd - nStart >= 6) && (nEnd - nStart <= 256)) {
            const QByteArray baName = baData.mid(nStart, nEnd - nStart);

            if (setNames.contains(baName)) {
                setFound.insert(baName);
            }
        }

        nStart = nEnd + 1;
    }

    return (setFound.count() >= 3) && (setFound.count() * 4 >= setNames.count());
}

// Are the functions it looks up at run time named in plain text? Then nothing is hidden: every GetProcAddress call shows its
// name, or many names of Windows functions stand in the file outside its import and export tables
static bool _looksUpPlainNames(XPE *pPE, XBinary::_MEMORY_MAP *pMemoryMap, const QString &sFileName, const QSet<QString> &setImported, qint64 nCodeSize)
{
    const qint64 nMaxSize = 16 * 1024 * 1024;
    const qint64 nMaxCode = 1024 * 1024;
    const qint32 nEnough = 8;

    if ((pPE->getSize() > nMaxSize) || (nCodeSize > nMaxCode)) {
        return false;
    }

    qint32 nPlain = 0;
    qint32 nOther = 0;

    for (const HelperApiHash::CALLSITE &callSite : HelperApiHash::scan(sFileName).listCallSites) {
        if (callSite.sCallee.endsWith("!GetProcAddress", Qt::CaseInsensitive) || callSite.sCallee.endsWith("!LdrGetProcedureAddress", Qt::CaseInsensitive)) {
            static const QRegularExpression regExpPlain("^\"[^\"]+\"$");
            (regExpPlain.match(callSite.sArgument).hasMatch() ? nPlain : nOther)++;
        }
    }

    if (nPlain && !nOther) {
        return true;
    }

    static const QRegularExpression regExpName("^[A-Z][A-Za-z0-9_]{5,63}$");
    const XPE_DEF::IMAGE_DATA_DIRECTORY directory = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT);
    const qint64 nExports = directory.VirtualAddress ? XBinary::relAddressToOffset(pMemoryMap, directory.VirtualAddress) : -1;
    const QByteArray baData = pPE->read_array(0, pPE->getSize());
    QSet<QString> setFound;

    for (qint64 nStart = 0; (nStart < baData.size()) && (setFound.count() < nEnough);) {
        qint64 nEnd = baData.indexOf('\0', nStart);
        nEnd = (nEnd == -1) ? baData.size() : nEnd;
        const bool bExport = (nExports != -1) && (nStart >= nExports) && (nStart < nExports + (qint64)directory.Size);

        if (!bExport && (nEnd - nStart >= 6) && (nEnd - nStart <= 64)) {
            const QString sName = QString::fromLatin1(baData.constData() + nStart, nEnd - nStart);

            if (regExpName.match(sName).hasMatch() && !setImported.contains(sName) && HelperApiHash::isKnownApiName(sName)) {
                setFound.insert(sName);
            }
        }

        nStart = nEnd + 1;
    }

    return setFound.count() >= nEnough;
}

// The .NET directory leads to metadata. kkrunchy, for one, keeps its own code in that part of the header
static bool _hasNetMetadata(XPE *pPE, XBinary::_MEMORY_MAP *pMemoryMap)
{
    const XPE_DEF::IMAGE_DATA_DIRECTORY directory = pPE->getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR);
    const qint64 nHeaderOffset = XBinary::relAddressToOffset(pMemoryMap, directory.VirtualAddress);

    if (nHeaderOffset == -1) {
        return false;
    }

    const qint64 nMetadataOffset = XBinary::relAddressToOffset(pMemoryMap, pPE->read_uint32(nHeaderOffset + 8));

    return (nMetadataOffset != -1) && (pPE->read_uint32(nMetadataOffset) == 0x424A5342);  // "BSJB"
}

// the packer or protector that gives its sections this name. Only names that no ordinary program had (6,200 checked); UPX
// has its own check, and general ones like ".packed" name nobody. The first one counts: ASPack has .adata too, after .aspack
static QString _packerOfSectionName(const QString &sName)
{
    static const QHash<QString, QString> mapNames = {
        {".aspack", "ASPack"},     {".adata", "Armadillo"},    {".ccg", "CCG"},           {"BitArts", "Crunch"},     {"DAStub", "DAStub"},      {"!EPack", "EPack"},
        {".enigma1", "Enigma"},    {".enigma2", "Enigma"},     {"kkrunchy", "kkrunchy"},  {".MaskPE", "MaskPE"},     {".MPRESS1", "MPRESS"},    {".MPRESS2", "MPRESS"},
        {".neolite", "NeoLite"},   {".neolit", "NeoLite"},     {".nsp0", "NsPack"},       {".nsp1", "NsPack"},       {".nsp2", "NsPack"},       {"nsp0", "NsPack"},
        {"nsp1", "NsPack"},        {"nsp2", "NsPack"},         {"PEPACK!!", "PEPack"},    {"pebundle", "PEBundle"},  {"PEBundle", "PEBundle"},  {"PEC2TO", "PECompact"},
        {"PEC2", "PECompact"},     {"PEC2MO", "PECompact"},    {"pec1", "PECompact"},     {"pec2", "PECompact"},     {"PELOCKnt", "PELock"},    {".perplex", "ACProtect"},
        {"PESHiELD", "PEShield"},  {".petite", "Petite"},      {"ProCrypt", "ProCrypt"},  {".RLPack", "RLPack"},     {".RPCrypt", "RPCrypt"},   {"RCryptor", "RPCrypt"},
        {".sforce3", "StarForce"}, {".shrink1", "Shrinker"},   {".shrink2", "Shrinker"},  {".shrink3", "Shrinker"},  {".spack", "Simple Pack"}, {".svkp", "SVKP"},
        {"Themida", "Themida"},    {".Themida", "Themida"},    {".themida", "Themida"},   {"WinLicen", "WinLicense"}, {".winlice", "WinLicense"}, {".Upack", "Upack"},
        {".ByDwing", "Upack"},     {".vmp0", "VMProtect"},     {".vmp1", "VMProtect"},    {".vmp2", "VMProtect"},    {"VProtect", "VProtect"},  {".WWPACK", "WWPack"},
        {".WWP32", "WWPack32"},    {".yP", "yoda's Protector"}, {".y0da", "yoda's Protector"}};

    return mapNames.value(sName);
}

static bool _isBssLikeName(const QString &sName)
{
    return (sName == ".bss") || (sName == "BSS") || (sName == ".textbss") || (sName == ".data") || (sName == "DATA") || (sName == ".tls") || (sName == ".CRT") || (sName == ".ndata");
}

static QString _escapeName(const QString &sName)
{
    QString sResult;
    qint32 nLength = sName.length();

    for (qint32 i = 0; (i < nLength) && (sResult.length() < 48); i++) {
        ushort nChar = sName.at(i).unicode();

        if ((nChar >= 0x20) && (nChar <= 0x7E)) {
            sResult.append(sName.at(i));
        } else {
            sResult.append(QString("\\u") + QString("%1").arg((uint)nChar, 4, 16, QChar('0')).toUpper());
        }
    }

    if (sResult.isEmpty()) {
        sResult = "\"\"";
    }

    return sResult;
}

static QString _readNetString(const QByteArray &baStrings, quint32 nIndex)
{
    QString sResult;
    qint64 nSize = baStrings.size();

    if ((nIndex > 0) && ((qint64)nIndex < nSize)) {
        const char *pData = baStrings.constData() + nIndex;
        qint64 nMax = qMin<qint64>(nSize - nIndex, 1024);
        qint64 nLength = 0;

        while ((nLength < nMax) && (pData[nLength] != 0)) {
            nLength++;
        }

        sResult = QString::fromUtf8(pData, (qint32)nLength);
    }

    return sResult;
}

// 0 - ignore (empty/compiler generated), 1 - looks normal, 2 - looks obfuscated
static qint32 _classifyNetName(const QString &sName)
{
    if (sName.isEmpty()) {
        return 0;
    }

    qint32 nLength = sName.length();

    // Non-printable / invisible / non-ASCII characters (ConfuserEx, .NET Reactor, Babel, ...)
    for (qint32 i = 0; i < nLength; i++) {
        ushort nChar = sName.at(i).unicode();

        if ((nChar < 0x20) || (nChar > 0x7E)) {
            return 2;
        }
    }

    // Compiler generated
    if (sName.startsWith(QChar('<')) || (sName == ".ctor") || (sName == ".cctor") || sName.startsWith("__StaticArrayInitTypeSize") || sName.startsWith("$")) {
        return 0;
    }

    // Roslyn names the fields holding array initial data after the data's SHA-256 (older compilers: MD5 / SHA-1 sizes)
    if ((nLength == 32) || (nLength == 40) || (nLength == 64)) {
        bool bHex = true;

        for (qint32 i = 0; (i < nLength) && bHex; i++) {
            ushort nChar = sName.at(i).unicode();
            bHex = ((nChar >= '0') && (nChar <= '9')) || ((nChar >= 'A') && (nChar <= 'F')) || ((nChar >= 'a') && (nChar <= 'f'));
        }

        if (bHex) {
            return 0;
        }
    }

    QString sBase = sName;

    qint32 nTick = sBase.lastIndexOf(QChar('`'));  // generic arity: List`1

    if (nTick > 0) {
        sBase.truncate(nTick);
    }

    if (sBase.startsWith("get_") || sBase.startsWith("set_") || sBase.startsWith("add_")) {
        sBase = sBase.mid(4);
    } else if (sBase.startsWith("remove_")) {
        sBase = sBase.mid(7);
    }

    qint32 nBaseLength = sBase.length();

    if (nBaseLength == 0) {
        return 0;
    }

    // Very short names: a, b, aa, Ab, ...
    if (nBaseLength <= 2) {
        static const QSet<QString> setShort = {"X",  "Y",  "Z",  "W",  "H",  "R",  "G",  "B",  "A",  "Id", "ID", "IO", "UI",
                                               "Ok", "OK", "Is", "To", "Do", "On", "Go", "Up", "Of", "Or", "At", "By", "In"};

        return setShort.contains(sBase) ? 1 : 2;
    }

    qint32 nLetters = 0;
    qint32 nVowels = 0;
    qint32 nUpper = 0;
    qint32 nDigits = 0;
    qint32 nHex = 0;
    qint32 nConfusable = 0;

    static const QString sVowels = "aeiouyAEIOUY";

    for (qint32 i = 0; i < nBaseLength; i++) {
        QChar cChar = sBase.at(i);
        char cLatin = cChar.toLatin1();

        if (cChar.isLetter()) {
            nLetters++;

            if (cChar.isUpper()) {
                nUpper++;
            }

            if (sVowels.contains(cChar)) {
                nVowels++;
            }
        } else if (cChar.isDigit()) {
            nDigits++;
        }

        if (((cLatin >= '0') && (cLatin <= '9')) || ((cLatin >= 'a') && (cLatin <= 'f')) || ((cLatin >= 'A') && (cLatin <= 'F'))) {
            nHex++;
        }

        if ((cLatin == 'I') || (cLatin == 'l') || (cLatin == '1') || (cLatin == '|') || (cLatin == 'O') || (cLatin == '0')) {
            nConfusable++;
        }
    }

    // lIlIIlIl / O0O0OO0
    if ((nBaseLength >= 4) && (nConfusable == nBaseLength)) {
        return 2;
    }

    // Hash-like names: 3f9a0c1e7b2d4a6f
    if ((nBaseLength >= 16) && (nHex == nBaseLength) && (nDigits >= 4) && (nLetters >= 4)) {
        return 2;
    }

    // Random gibberish: long, almost no vowels, not an all-caps acronym
    if ((nLetters >= 8) && (nUpper < nLetters) && ((nVowels * 100) < (nLetters * 12))) {
        return 2;
    }

    return 1;
}

static void _addIndicator(HelperEvidence::RESULT *pResult, const QString &sId, HelperEvidence::CATEGORY category, HelperEvidence::SEVERITY severity, qint32 nWeight,
                          const QString &sTitle, const QString &sDetails, HelperEvidence::LOCATION location = HelperEvidence::LOCATION_NONE, qint64 nOffset = -1,
                          qint64 nSize = 0, XADDR nAddress = (XADDR)-1)
{
    HelperEvidence::INDICATOR indicator = {};

    indicator.sId = sId;
    indicator.category = category;
    indicator.severity = severity;
    indicator.nWeight = nWeight;
    indicator.sTitle = sTitle;
    indicator.sDetails = sDetails;
    indicator.location = location;
    indicator.nOffset = nOffset;
    indicator.nSize = nSize;
    indicator.nAddress = nAddress;

    pResult->listIndicators.append(indicator);
}

static double _getEntropy(XBinary *pPE, qint64 nOffset, qint64 nSize)
{
    double dResult = -1;

    if ((nOffset >= 0) && (nSize > 0)) {
        dResult = pPE->getBinaryStatus(XBinary::BSTATUS_ENTROPY, nOffset, qMin<qint64>(nSize, N_ENTROPY_SAMPLE_MAX), nullptr);
    }

    return dResult;
}

static const QStringList &_antiDebugStrong()
{
    static const QStringList listResult = {"CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "ZwQueryInformationProcess", "NtSetInformationThread",
                                           "ZwSetInformationThread"};
    return listResult;
}

static const QStringList &_antiDebugWeak()
{
    static const QStringList listResult = {"IsDebuggerPresent", "OutputDebugStringA", "OutputDebugStringW"};
    return listResult;
}

static const QSet<QString> &_antiDebugFunctions()
{
    static const QSet<QString> setResult = QSet<QString>(_antiDebugStrong().begin(), _antiDebugStrong().end()) + QSet<QString>(_antiDebugWeak().begin(), _antiDebugWeak().end());
    return setResult;
}

// The import slots that the code reads: x64 with an address relative to the end of the instruction (call/jmp [rip+x],
// mov reg, [rip+x]: the distance is the instruction's last field), x86 with the absolute address. Raw bytes are enough: a
// table or text that happens to hold the same value only makes a function count as called, never the other way round
static QSet<quint32> _readSlots(XPE *pPE, const QList<HelperEvidence::SECTION> &listSections, const QHash<quint32, QString> &mapSlots, bool bIs64, XADDR nImageBase)
{
    QSet<quint32> setResult;

    for (const HelperEvidence::SECTION &section : listSections) {
        if (!section.bExecute || (section.nRawSize < 6) || (setResult.count() == mapSlots.count())) {
            continue;
        }

        const QByteArray baCode = pPE->read_array(section.nRawOffset, qMin<qint64>(section.nRawSize, N_ENTROPY_SAMPLE_MAX));
        const quint8 *p = (const quint8 *)baCode.constData();

        for (qint64 n = 0; n + 4 <= baCode.size(); n++) {
            const quint32 nValue = (quint32)p[n] | ((quint32)p[n + 1] << 8) | ((quint32)p[n + 2] << 16) | ((quint32)p[n + 3] << 24);
            const qint64 nSlot = bIs64 ? (qint64)section.nRVA + n + 4 + (qint32)nValue : (qint64)nValue - (qint64)nImageBase;

            if ((nSlot >= 0) && (nSlot <= 0xFFFFFFFFLL) && mapSlots.contains((quint32)nSlot)) {
                setResult.insert((quint32)nSlot);
            }
        }
    }

    return setResult;
}

static QStringList _presentFunctions(const QSet<QString> &setFunctions, const QStringList &listNames)
{
    QStringList listResult;

    for (qint32 i = 0; i < listNames.count(); i++) {
        if (setFunctions.contains(listNames.at(i))) {
            listResult.append(listNames.at(i));
        }
    }

    return listResult;
}

// data that is random-looking for an ordinary reason: pictures, archives, sound, fonts, compressed streams; some programs
// put a size field of 4 or 8 bytes in front
static bool _isKnownCompressedFormat(const QByteArray &baStart)
{
    static const QList<QByteArray> listMagic = {QByteArray("\x89PNG"), QByteArray("\xFF\xD8\xFF"), QByteArray("GIF8"), QByteArray("PK\x03\x04"), QByteArray("MSCF"),
                                                QByteArray("7z\xBC\xAF"), QByteArray("Rar!"), QByteArray("\x1F\x8B"), QByteArray("\xFD\x37zXZ"), QByteArray("OggS"),
                                                QByteArray("ID3"), QByteArray("\xFF\xFB"), QByteArray("RIFF"), QByteArray("wOFF"), QByteArray("wOF2"), QByteArray("BZh"),
                                                QByteArray("\x28\xB5\x2F\xFD"), QByteArray("\x04\x22\x4D\x18"), QByteArray("\x00\x00\x01\x00", 4), QByteArray("\xD0\xCF\x11\xE0"),
                                                QByteArray("fLaC"), QByteArray("SZDD"), QByteArray("MZ"), QByteArray("\x5D\x00\x00", 3), QByteArray("DDS "), QByteArray("MSWIM"),
                                                QByteArray("UnityFS\0", 8), QByteArray("UnityWeb\0", 9), QByteArray("UnityRaw\0", 9)};

    for (qint32 nSkip : {0, 4, 8}) {
        const QByteArray baPart = baStart.mid(nSkip);

        for (const QByteArray &baMagic : listMagic) {
            if (baPart.startsWith(baMagic)) {
                return true;
            }
        }

        // a zlib stream: its first two bytes are a multiple of 31
        if ((baPart.size() >= 2) && (baPart.at(0) == 0x78) && ((((quint8)baPart.at(0) << 8) | (quint8)baPart.at(1)) % 31 == 0)) {
            return true;
        }
    }

    return false;
}

// a compressed picture with a plain header: width, height, 24 or 32 bits per pixel, and less data than the pixels need
// (Windows ribbon: 388 of 388; random data: 1 of a million)
static bool _isPackedPicture(const QByteArray &baStart, qint64 nSize)
{
    if (baStart.size() < 6) {
        return false;
    }

    const uchar *p = (const uchar *)baStart.constData();
    const qint64 nWidth = qFromLittleEndian<quint16>(p);
    const qint64 nHeight = qFromLittleEndian<quint16>(p + 2);
    const qint64 nBits = qFromLittleEndian<quint16>(p + 4);

    return (nWidth > 0) && (nWidth <= 4096) && (nHeight > 0) && (nHeight <= 4096) && ((nBits == 24) || (nBits == 32)) && (nSize < nWidth * nHeight * nBits / 8);
}

// Is a code section ordinary machine code? In x86/x64 code most E8 bytes are "call rel32" instructions, and the target
// lies in the program's own code. In compressed or encrypted bytes the distance is random and almost never does.
// Measured on 602 code sections of 900 installed programs: the lowest share was 0.15; packed or encrypted code (UPX, XOR
// loops, random data): 0.05 at most. Entropy cannot tell this: XOR-ed code has the entropy of plain code.
namespace {
struct CODETEST {
    qint32 nCalls;  // E8 bytes with a distance behind them
    qint32 nGood;   // ... that lead into an executable section
    qint32 nPieces;         // 8 KB pieces of the section
    qint32 nRandomPieces;   // ... with enough such bytes, of which almost none is a call: no code there
    qint32 nSmallPieces;    // 4 KB pieces of the section
    qint32 nDensePieces;    // ... that look like random data
    qint32 nKey;            // one-byte key that turns unreadable pieces into calls to the program's own code, or 0
    bool bKeyIsAdd;         // the key was added, not XOR-ed
    qint32 nKeyTargets;     // different places these decoded calls lead to
    QByteArray baLongKey;   // or a repeating XOR key of 2..16 bytes (positions counted from the start of the section)
    bool bText;             // only text characters: code stored as letters (hex, base64)
    double randomShare() const { return qMax(nPieces ? (double)nRandomPieces / nPieces : 0.0, denseShare()); }
    double denseShare() const { return nSmallPieces ? (double)nDensePieces / nSmallPieces : 0.0; }
    double share() const { return nCalls ? (double)nGood / nCalls : 0.0; }
};
}  // namespace

static const qint32 N_CODE_MIN_CALLS = 30;       // fewer say nothing
static const double D_CODE_UNREADABLE = 0.08;
static const double D_CODE_READABLE = 0.35;
static const qint64 N_CODE_SAMPLE = 1024 * 1024;  // per section
static const qint32 N_CODE_PIECE = 8192;
static const qint32 N_CODE_PIECE_VECTOR = N_CODE_PIECE / 16;  // vector instructions in a piece of vector code (random bytes: 16)
static const qint32 N_CODE_PIECE_MIN_CALLS = 16;  // random bytes hold 32 per piece on average
// ordinary programs have tables inside their code (codecs, cryptography), up to a quarter of it on the same 900 files; the
// only ones above a third were protected (VMProtect, Warbird)
static const double D_CODE_PARTLY_UNREADABLE = 0.35;
// pieces of random-looking data: at most 14% of the code in 1060 ordinary programs
static const qint32 N_CODE_AT_ENTRY = 64 * 1024;       // on both sides of the entry point
static const qint32 N_CODE_AT_ENTRY_MIN_CALLS = 200;
static const qint32 N_CODE_SMALL_PIECE = 4096;
static const double D_CODE_PIECE_RANDOM = 7.9;
static const double D_CODE_PARTLY_RANDOM = 0.25;
// decoded calls: no ordinary program of the same 1100 had more than 11 targets at this share
static const qint32 N_CODE_KEY_MIN_TARGETS = 15;
static const double D_CODE_KEY_SHARE = 0.6;
// real code calls the same functions again and again: of the decoded calls, at least this share must lead to a place that
// is called more than once (or by the plain code). Measured: encrypted code 0.88 in the middle, almost always above 0.3;
// accidental hits in plain code and tables (absolute addresses that contain the key byte) 0.01 at most
static const double D_CODE_KEY_REPEATED = 0.3;
// repeating keys: up to this length, and only with enough unreadable code to count the bytes per position
static const qint32 N_CODE_LONG_KEY_MAX = 16;
static const qint64 N_CODE_LONG_KEY_MIN_BYTES = 8 * 1024;
static const qint32 N_CODE_LONG_KEY_CANDIDATES = 3;  // most common bytes per position, each with 5 likely plain bytes
static const qint32 N_CODE_LONG_KEY_ROUNDS = 2;
static const qint32 N_CODE_LONG_KEY_SIGNAL = 5;      // places reached before the alternatives are tried

// Does it look encrypted (looksEncrypted)? Limits measured on 2616 installed programs and on copies with encrypted data:
// random data stays inside them, tables, text, code and most compressed data do not
static const qint64 N_RANDOM_MIN_SIZE = 256;            // fewer bytes cannot be told from text or tables
static const double D_RANDOM_ENTROPY_MARGIN = 0.15;     // below the entropy random data of the same size has
static const double D_RANDOM_CHI_MAX = 320;             // chi-square against even bytes (random: 255 +- 23)
static const double D_RANDOM_CORRELATION_MAX = 0.1;
static const qint32 N_RANDOM_WINDOW = 1024;
static const qint64 N_RANDOM_STEP = 256;
static const qint64 N_RANDOM_SCAN_MAX = 4 * 1024 * 1024;  // per section
// .NET: a random-looking stretch this long is encrypted data (normal: 2 of 878 programs; copies with encrypted resources:
// 49 of 60). Native programs carry compressed data of this size (fonts, keys, MIME tables): only much longer stretches
// count there, outside the resources (normal: 4 of 1738 programs, all from one vendor; copies: 12 of 12)
static const qint64 N_NET_RANDOM_BLOB = 4096;
static const qint64 N_NATIVE_RANDOM_BLOB = 24 * 1024;
// Cipher tables hold every byte value exactly equally often (Kuznyechik in GnuTLS: chi-square 1 and 4 over 28 KB). Encrypted
// data is never that even: 208 and more in the encryption samples, 182 at least in 3000 random stretches
static const double D_TABLE_CHI_MAX = 60;
static const qint64 N_TABLE_MIN_SIZE = 4096;

static double _bytesEntropy(const quint8 *p, qint64 nSize)
{
    qint64 nCounts[256] = {};

    for (qint64 i = 0; i < nSize; i++) {
        nCounts[p[i]]++;
    }

    double dResult = 0;

    for (qint64 nCount : nCounts) {
        if (nCount) {
            const double dShare = (double)nCount / nSize;
            dResult -= dShare * std::log2(dShare);
        }
    }

    return dResult;
}

// Tables of numbers: one byte of every 4 or 8 (sign and exponent, or the high byte) hardly changes. Its entropy is far below
// that of the other bytes: 1.4 and more in dense tables; encrypted or compressed code 0.56 at most (528 pieces, all kinds)
static const qint32 N_TABLE_PIECE = 4096;
static const double D_TABLE_SPREAD = 1.2;

static bool _isNumberTable(const quint8 *p, qint64 nSize)
{
    for (qint32 nStride : {4, 8}) {
        const qint64 nRows = nSize / nStride;
        double dMin = 8.0;
        double dMax = 0.0;

        for (qint32 nColumn = 0; nColumn < nStride; nColumn++) {
            qint64 nCounts[256] = {};

            for (qint64 i = 0; i < nRows; i++) {
                nCounts[p[i * nStride + nColumn]]++;
            }

            double dEntropy = 0;

            for (qint64 nCount : nCounts) {
                if (nCount) {
                    const double dShare = (double)nCount / nRows;
                    dEntropy -= dShare * std::log2(dShare);
                }
            }

            dMin = qMin(dMin, dEntropy);
            dMax = qMax(dMax, dEntropy);
        }

        if (dMax - dMin >= D_TABLE_SPREAD) {
            return true;
        }
    }

    return false;
}

// The entropy of a section without its tables of numbers
static double _entropyWithoutTables(const QByteArray &baData)
{
    qint64 nCounts[256] = {};
    qint64 nTotal = 0;
    const quint8 *p = (const quint8 *)baData.constData();

    for (qint64 n = 0; n < baData.size(); n += N_TABLE_PIECE) {
        const qint64 nPiece = qMin<qint64>(N_TABLE_PIECE, baData.size() - n);

        if ((nPiece == N_TABLE_PIECE) && _isNumberTable(p + n, nPiece)) {
            continue;
        }

        for (qint64 i = 0; i < nPiece; i++) {
            nCounts[p[n + i]]++;
        }

        nTotal += nPiece;
    }

    double dResult = 0;

    for (qint64 nCount : nCounts) {
        if (nCount) {
            const double dShare = (double)nCount / nTotal;
            dResult -= dShare * std::log2(dShare);
        }
    }

    return dResult;
}

static const qint32 N_MAX_GZIP_TRIES = 256;
static const qint32 N_MAX_ZLIB_TRIES = 4096;
static const qint64 N_MAX_GZIP_OUTPUT = 64LL * 1024 * 1024;
static const qint64 N_MAX_UNPACK_TIME = 10000;  // ms for all tries on one block: a crafted file can make each of them slow

// The tables of a fast AES (four to encrypt, four to decrypt, 1 KB each, in both byte orders). The ones to decrypt look
// random, and together they make a stretch of 4 KB: every cryptography library has them (mscorlib, System.Core)
static const QList<QByteArray> &_aesTables()
{
    static const QList<QByteArray> listTables = []() {
        auto multiply = [](quint32 a, quint32 b) {
            quint32 nResult = 0;

            for (; b; b >>= 1) {
                nResult ^= (b & 1) ? a : 0;
                a = (a << 1) ^ ((a & 0x80) ? 0x11B : 0);
            }

            return (quint8)nResult;
        };

        quint8 box[256] = {};
        quint8 inverse[256] = {};

        for (qint32 i = 0; i < 256; i++) {
            quint32 n = 0;  // 1 / i

            for (quint32 k = 1; i && (k < 256) && !n; k++) {
                n = (multiply((quint32)i, k) == 1) ? k : 0;
            }

            box[i] = (quint8)(n ^ (n << 1 | n >> 7) ^ (n << 2 | n >> 6) ^ (n << 3 | n >> 5) ^ (n << 4 | n >> 4) ^ 0x63);
            inverse[box[i]] = (quint8)i;
        }

        QList<QByteArray> listResult;

        for (bool bDecrypt : {false, true}) {
            const quint8 factors[2][4] = {{2, 1, 1, 3}, {14, 9, 13, 11}};

            for (bool bReversed : {false, true}) {
                for (qint32 nTurn = 0; nTurn < 4; nTurn++) {
                    QByteArray baTable;

                    for (qint32 i = 0; i < 256; i++) {
                        for (qint32 k = 0; k < 4; k++) {
                            const qint32 nByte = bReversed ? 3 - k : k;
                            baTable.append((char)multiply(bDecrypt ? inverse[i] : box[i], factors[bDecrypt ? 1 : 0][(nByte + 4 - nTurn) % 4]));
                        }
                    }

                    listResult.append(baTable);
                }
            }
        }

        return listResult;
    }();

    return listTables;
}

// Pictures and archives whose end can be found (PNG, JPEG, ZIP, gzip, zlib): their bytes look random for an ordinary reason
// Tables for checksums (CRC-32, CRC-64): random-looking, but linear: T[0] = 0 and T[i ^ j] = T[i] ^ T[j] for all 256 entries
template <typename T>
static bool _isChecksumTable(const quint8 *p)
{
    auto entry = [p](qint32 nIndex) { return qFromLittleEndian<T>(p + nIndex * sizeof(T)); };

    if ((entry(0) != 0) || (entry(1) == 0) || (entry(2) == 0) || (entry(1) == entry(2))) {
        return false;
    }

    for (qint32 i = 3; i < 256; i++) {
        const qint32 nLowest = i & -i;

        if ((i != nLowest) && (entry(i) != (T)(entry(nLowest) ^ entry(i ^ nLowest)))) {
            return false;
        }
    }

    return true;
}

static void _addChecksumTables(const QByteArray &baData, QList<QPair<qint64, qint64>> *pListRanges)
{
    const quint8 *p = (const quint8 *)baData.constData();

    for (qint64 i = 0; i + 1024 <= baData.size();) {
        qint64 nTable = 0;

        if (qFromLittleEndian<quint32>(p + i) == 0) {
            nTable = _isChecksumTable<quint32>(p + i) ? 1024 : (((i + 2048 <= baData.size()) && _isChecksumTable<quint64>(p + i)) ? 2048 : 0);
        }

        if (nTable) {
            pListRanges->append(qMakePair(i, i + nTable));
        }

        i += nTable ? nTable : 4;
    }
}

static QList<QPair<qint64, qint64>> _knownDataRanges(const QByteArray &baData)
{
    QList<QPair<qint64, qint64>> listResult;
    const quint8 *p = (const quint8 *)baData.constData();
    const qint64 nSize = baData.size();
    const QByteArray baPng("\x89PNG\r\n\x1A\n", 8);
    const QByteArray baZip("PK\x03\x04", 4);
    const qint32 nMaxRanges = 20000;

    for (qint64 i = baData.indexOf(baPng); (i != -1) && (listResult.count() < nMaxRanges); i = baData.indexOf(baPng, i + 8)) {
        qint64 n = i + 8;

        while (n + 12 <= nSize) {
            const quint32 nLength = ((quint32)p[n] << 24) | ((quint32)p[n + 1] << 16) | ((quint32)p[n + 2] << 8) | p[n + 3];
            const bool bEnd = (memcmp(p + n + 4, "IEND", 4) == 0);
            n += 12 + (qint64)nLength;

            if (bEnd || (nLength > nSize)) {
                break;
            }
        }

        listResult.append(qMakePair(i, qMin(n, nSize)));
    }

    for (qint64 i = baData.indexOf(QByteArray("\xFF\xD8\xFF", 3)); (i != -1) && (i + 4 <= nSize) && (listResult.count() < nMaxRanges);
         i = baData.indexOf(QByteArray("\xFF\xD8\xFF", 3), i + 3)) {
        if (((p[i + 3] >= 0xE0) && (p[i + 3] <= 0xEF)) || (p[i + 3] == 0xDB)) {
            const qint64 nEnd = baData.indexOf(QByteArray("\xFF\xD9", 2), i + 4);

            if (nEnd == -1) {
                break;  // no picture ends after this place
            }

            listResult.append(qMakePair(i, nEnd + 2));
        }
    }

    for (qint64 i = baData.indexOf(baZip); (i != -1) && (i + 30 <= nSize) && (listResult.count() < nMaxRanges); i = baData.indexOf(baZip, i + 4)) {
        const quint16 nFlags = p[i + 6] | (p[i + 7] << 8);
        const quint32 nCompressed = p[i + 18] | (p[i + 19] << 8) | (p[i + 20] << 16) | ((quint32)p[i + 21] << 24);
        const quint16 nNameLength = p[i + 26] | (p[i + 27] << 8);
        const quint16 nExtraLength = p[i + 28] | (p[i + 29] << 8);

        if (nCompressed && !(nFlags & 8)) {
            listResult.append(qMakePair(i, qMin(nSize, i + 30 + nNameLength + nExtraLength + (qint64)nCompressed)));
        }
    }

    // Points of elliptic curves that cryptography libraries store in advance: random by nature, and the same in every program
    // that contains the library. Recognized by 12 bytes at a quarter, a half and three quarters of the table
    struct CURVETABLE {
        qint64 nSize;
        const char *pszProbes[3];
    };

    static const CURVETABLE curveTables[] = {{151552, {"c54babafc19b05d447327856", "9d33a018ab0896f36c433537", "e58ce012b3f5f113cab2f0a7"}},  // P-256 (OpenSSL)
                                             {88064, {"cd7955b63835f669a133f9ad", "c37fe6a87f140117be8520ab", "517c2576ef19e53ce777d418"}},   // P-256 (Go)
                                             {30720, {"63db148eb45ce7907e1f65ad", "85bd89d7c94fc857c3ea97c2", "be283731fb0ff26c4ab9c6a3"}},   // P-256
                                             {23808, {"420061917898940be8faebec", "ad2057fb8fd4bafb0e0df9db", "5fe646300a17c6f12435d200"}}};  // Ed25519

    for (const CURVETABLE &table : curveTables) {
        const QByteArray baFirst = QByteArray::fromHex(table.pszProbes[0]);
        const QByteArray baSecond = QByteArray::fromHex(table.pszProbes[1]);
        const QByteArray baThird = QByteArray::fromHex(table.pszProbes[2]);

        for (qint64 i = baData.indexOf(baFirst); i != -1; i = baData.indexOf(baFirst, i + 1)) {
            const qint64 nStart = i - table.nSize / 4;

            if ((nStart >= 0) && (nStart + table.nSize <= nSize) && (memcmp(p + nStart + table.nSize / 2, baSecond.constData(), baSecond.size()) == 0) &&
                (memcmp(p + nStart + table.nSize / 4 * 3, baThird.constData(), baThird.size()) == 0)) {
                listResult.append(qMakePair(nStart, nStart + table.nSize));
            }
        }
    }

    for (const QByteArray &baTable : _aesTables()) {
        const QByteArray baFirst = baTable.left(16);

        for (qint64 i = baData.indexOf(baFirst); (i != -1) && (i + baTable.size() <= nSize); i = baData.indexOf(baFirst, i + 16)) {
            if (memcmp(p + i, baTable.constData(), baTable.size()) == 0) {
                listResult.append(qMakePair(i, i + (qint64)baTable.size()));
            }
        }
    }

    // Unity asset files: name, format version, two version texts, then the size of the whole file (all numbers big-endian)
    for (const QByteArray &baUnity : {QByteArray("UnityFS\0", 8), QByteArray("UnityWeb\0", 9), QByteArray("UnityRaw\0", 9)}) {
        for (qint64 i = baData.indexOf(baUnity); (i != -1) && (listResult.count() < nMaxRanges); i = baData.indexOf(baUnity, i + 8)) {
            const qint64 nPlayer = baData.indexOf('\0', i + baUnity.size() + 4);
            const qint64 nEngine = (nPlayer == -1) ? -1 : baData.indexOf('\0', nPlayer + 1);

            if ((nEngine == -1) || (nEngine - i > 64) || (nEngine + 9 > nSize)) {
                continue;
            }

            const quint64 nLength = (baUnity.size() == 8) ? qFromBigEndian<quint64>(p + nEngine + 1) : qFromBigEndian<quint32>(p + nEngine + 1);

            if ((nLength > 32) && (nLength <= (quint64)(nSize - i))) {
                listResult.append(qMakePair(i, i + (qint64)nLength));
            }
        }
    }

    _addChecksumTables(baData, &listResult);

    // Type1 (PostScript) fonts keep their private part eexec-encrypted: a stretch of random-looking bytes that begins right
    // after the "eexec" keyword and ends with 512 zeros and "cleartomark". Embedded in PDF, print and font libraries (pdfium)
    const QByteArray baEexec("eexec");
    const QByteArray baClear("cleartomark");
    const qint64 nFontMax = 4 * 1024 * 1024;  // a Type1 font is far smaller; a lone keyword then means nothing
    const qint64 nTrailerWindow = 2048;       // the 512 zeros and their line breaks fit here
    qint64 nEnd = -1;                          // last "cleartomark" found; reused so a file full of keywords stays linear

    for (qint64 i = baData.indexOf(baEexec); (i != -1) && (listResult.count() < nMaxRanges); i = baData.indexOf(baEexec, i + 5)) {
        // real Type1 code, not the five letters by chance: printable PostScript right in front of the keyword
        bool bText = (i >= 16);

        for (qint64 k = i - 16; bText && (k < i); k++) {
            bText = ((p[k] >= 0x20) && (p[k] < 0x7F)) || (p[k] == '\r') || (p[k] == '\n') || (p[k] == '\t');
        }

        if (!bText) {
            continue;
        }

        qint64 nStart = i + 5;

        while ((nStart < nSize) && ((p[nStart] == ' ') || (p[nStart] == '\r') || (p[nStart] == '\n') || (p[nStart] == '\t'))) {
            nStart++;
        }

        if (nEnd < nStart) {
            nEnd = baData.indexOf(baClear, nStart);

            if (nEnd == -1) {
                break;  // no "cleartomark" ahead: no Type1 font can end past here
            }
        }

        // the encrypted part ends with 512 zeros then "cleartomark"; without them two bare keywords could wrap any data. The
        // window bounds the scan, so a long run of zeros or spaces before the keyword cannot make this quadratic either
        const qint64 nFloor = qMax(nStart, nEnd - nTrailerWindow);
        qint64 nZeros = 0;

        for (qint64 k = nEnd - 1; (k >= nFloor) && (nZeros < 512) && ((p[k] == '0') || (p[k] == 0) || (p[k] == ' ') || (p[k] == '\r') || (p[k] == '\n') || (p[k] == '\t')); k--) {
            nZeros += ((p[k] == '0') || (p[k] == 0)) ? 1 : 0;
        }

        if ((nZeros >= 512) && (nEnd - nStart <= nFontMax)) {
            listResult.append(qMakePair(nStart, nEnd));
        }
    }

    const QByteArray baGzip("\x1F\x8B\x08", 3);
    qint32 nTries = 0;
    QElapsedTimer timer;
    timer.start();

    for (qint64 i = baData.indexOf(baGzip); (i != -1) && (nTries < N_MAX_GZIP_TRIES) && (timer.elapsed() < N_MAX_UNPACK_TIME); nTries++) {
        qint64 nEnd = i + 3;

        if (HelperDecompressor::gunzip(baData, i, nullptr, N_MAX_GZIP_OUTPUT, &nEnd)) {
            listResult.append(qMakePair(i, nEnd));
        }

        i = baData.indexOf(baGzip, nEnd);
    }

    // .NET debug information inside the program (an embedded portable PDB): "MPDB", the size, and deflate data that gives
    // exactly that size and starts like a PDB
    const QByteArray baEmbeddedPdb("MPDB");
    nTries = 0;

    for (qint64 i = baData.indexOf(baEmbeddedPdb); (i != -1) && (i + 8 < nSize) && (nTries < N_MAX_GZIP_TRIES) && (timer.elapsed() < N_MAX_UNPACK_TIME);
         i = baData.indexOf(baEmbeddedPdb, i + 4), nTries++) {
        const quint32 nPdbSize = qFromLittleEndian<quint32>((const uchar *)baData.constData() + i + 4);
        QByteArray baOutput;
        qint64 nConsumed = 0;

        if ((nPdbSize <= N_MAX_GZIP_OUTPUT) &&
            HelperDecompressor::decompress(HelperDecompressor::ALGO_DEFLATE, QByteArray::fromRawData(baData.constData() + i + 8, nSize - i - 8), &baOutput, N_MAX_GZIP_OUTPUT, &nConsumed) &&
            (baOutput.size() == (qsizetype)nPdbSize) && baOutput.startsWith("BSJB")) {
            listResult.append(qMakePair(i, qMin(nSize, i + 8 + nConsumed)));
        }
    }

    // zlib: only two bytes to recognize it by, so it must really unpack, to more than it was
    nTries = 0;

    for (qint64 i = baData.indexOf('\x78'); (i != -1) && (i + N_RANDOM_WINDOW <= nSize) && (nTries < N_MAX_ZLIB_TRIES) && (timer.elapsed() < N_MAX_UNPACK_TIME);
         i = baData.indexOf('\x78', i + 1)) {
        if (((p[i + 1] != 0x01) && (p[i + 1] != 0x5E) && (p[i + 1] != 0x9C) && (p[i + 1] != 0xDA)) || ((p[i + 2] & 6) == 6)) {
            continue;
        }

        QByteArray baOutput;
        qint64 nConsumed = 0;
        nTries++;

        if (HelperDecompressor::decompress(HelperDecompressor::ALGO_ZLIB, QByteArray::fromRawData(baData.constData() + i, nSize - i), &baOutput, N_MAX_GZIP_OUTPUT, &nConsumed) &&
            (nConsumed >= N_RANDOM_WINDOW) && (baOutput.size() > nConsumed)) {
            listResult.append(qMakePair(i, qMin(nSize, i + nConsumed)));
            i += nConsumed - 1;
        }
    }

    return listResult;
}

bool HelperEvidence::looksEncrypted(const quint8 *pData, qint64 nSize)
{
    if (nSize < N_RANDOM_MIN_SIZE) {
        return false;
    }

    qint64 nCounts[256] = {};

    for (qint64 i = 0; i < nSize; i++) {
        nCounts[pData[i]]++;
    }

    // random data of this size: entropy about 8 - 255 / (2 n ln 2), chi-square about 255 +- 23
    const double dExpectedEntropy = 8.0 - 255.0 / (2.0 * nSize * std::log(2.0));
    const double dCell = nSize / 256.0;
    double dChi = 0;

    for (qint64 nCount : nCounts) {
        dChi += (nCount - dCell) * (nCount - dCell) / dCell;
    }

    if ((_bytesEntropy(pData, nSize) < dExpectedEntropy - D_RANDOM_ENTROPY_MARGIN) || (dChi > D_RANDOM_CHI_MAX)) {
        return false;
    }

    double dSum = 0;
    double dSquares = 0;

    for (qint64 i = 0; i < nSize; i++) {
        dSum += pData[i];
        dSquares += (double)pData[i] * pData[i];
    }

    const double dDenominator = nSize * dSquares - dSum * dSum;
    // the correlation of random bytes spreads by about 1 / sqrt(n)
    const double dCorrelationMax = qMax(D_RANDOM_CORRELATION_MAX, 3.0 / std::sqrt((double)nSize));

    if (dDenominator <= 0) {
        return false;
    }

    // tables of rising numbers and other structures show at these distances: in the differences or as correlation
    for (qint64 nLag : {1, 2, 4}) {
        const qint64 nPairs = nSize - nLag;
        qint64 nDifferences[256] = {};
        double dProducts = 0;

        for (qint64 i = 0; i < nPairs; i++) {
            nDifferences[(quint8)(pData[i + nLag] - pData[i])]++;
            dProducts += (double)pData[i] * pData[i + nLag];
        }

        const double dPairCell = nPairs / 256.0;
        double dDifferenceChi = 0;

        for (qint64 nCount : nDifferences) {
            dDifferenceChi += (nCount - dPairCell) * (nCount - dPairCell) / dPairCell;
        }

        const double dCorrelation = (nSize * (dProducts * nSize / nPairs) - dSum * dSum) / dDenominator;

        if ((dDifferenceChi * nSize / nPairs > D_RANDOM_CHI_MAX) || (std::fabs(dCorrelation) > dCorrelationMax)) {
            return false;
        }
    }

    return true;
}

bool HelperEvidence::isKnownCompressedFormat(const QByteArray &baStart)
{
    return _isKnownCompressedFormat(baStart);
}

// more even than random data can be: a table in which every byte value has its place
static bool _isEvenTable(const quint8 *p, qint64 nSize)
{
    if (nSize < N_TABLE_MIN_SIZE) {
        return false;
    }

    qint64 nCounts[256] = {};

    for (qint64 i = 0; i < nSize; i++) {
        nCounts[p[i]]++;
    }

    const double dCell = nSize / 256.0;
    double dChi = 0;

    for (qint64 nCount : nCounts) {
        dChi += (nCount - dCell) * (nCount - dCell) / dCell;
    }

    return dChi < D_TABLE_CHI_MAX;
}

// Random-looking stretches that are no picture or archive: 1 KB windows every 256 bytes, judged by looksEncrypted; windows
// at most two steps apart are joined. Returns (offset, size) pairs. A cheap entropy check comes first, so ordinary data
// costs little
static QList<QPair<qint64, qint64>> _randomBlobs(const QByteArray &baData)
{
    QList<QPair<qint64, qint64>> listResult;
    const quint8 *p = (const quint8 *)baData.constData();
    const qint64 nSize = baData.size();

    if (nSize < N_RANDOM_WINDOW) {
        return listResult;
    }

    QVector<qint32> listCovered(nSize + 1, 0);  // prefix count of bytes inside pictures and archives

    {
        QByteArray baCovered(nSize, 0);

        QList<QPair<qint64, qint64>> listRanges = _knownDataRanges(baData);
        std::sort(listRanges.begin(), listRanges.end());
        qint64 nDone = 0;  // ranges can overlap: each byte is marked once

        for (const QPair<qint64, qint64> &range : listRanges) {
            const qint64 nFrom = qMax(range.first, nDone);

            if (range.second > nFrom) {
                memset(baCovered.data() + nFrom, 1, range.second - nFrom);
                nDone = range.second;
            }
        }

        for (qint64 i = 0; i < nSize; i++) {
            listCovered[i + 1] = listCovered[i] + baCovered.at(i);
        }
    }

    // n log2 n for each count a window can hold, so the entropy of the sliding window costs 256 additions
    static const QVector<double> listLog = []() {
        QVector<double> listValues(N_RANDOM_WINDOW + 1, 0.0);

        for (qint32 i = 1; i <= N_RANDOM_WINDOW; i++) {
            listValues[i] = i * std::log2((double)i);
        }

        return listValues;
    }();

    const double dEntropyMin = 8.0 - 255.0 / (2.0 * N_RANDOM_WINDOW * std::log(2.0)) - D_RANDOM_ENTROPY_MARGIN;
    qint32 nCounts[256] = {};
    qint64 nStart = -1;
    qint64 nLast = -1;

    for (qint64 i = 0; i < N_RANDOM_WINDOW; i++) {
        nCounts[p[i]]++;
    }

    for (qint64 k = 0; k * N_RANDOM_STEP + N_RANDOM_WINDOW <= nSize; k++) {
        const qint64 nOffset = k * N_RANDOM_STEP;

        if (k > 0) {
            for (qint64 i = nOffset - N_RANDOM_STEP; i < nOffset; i++) {
                nCounts[p[i]]--;
                nCounts[p[i + N_RANDOM_WINDOW]]++;
            }
        }

        double dSum = 0;

        for (qint32 nCount : nCounts) {
            dSum += listLog.at(nCount);
        }

        const double dEntropy = std::log2((double)N_RANDOM_WINDOW) - dSum / N_RANDOM_WINDOW;
        const bool bRandom = (dEntropy >= dEntropyMin) && (listCovered.at(nOffset + N_RANDOM_WINDOW) - listCovered.at(nOffset) < N_RANDOM_WINDOW / 2) &&
                             HelperEvidence::looksEncrypted(p + nOffset, N_RANDOM_WINDOW);

        if (!bRandom) {
            continue;
        }

        if ((nStart != -1) && (k <= nLast + 2)) {
            nLast = k;
            continue;
        }

        if (nStart != -1) {
            listResult.append(qMakePair(nStart * N_RANDOM_STEP, (nLast - nStart) * N_RANDOM_STEP + N_RANDOM_WINDOW));
        }

        nStart = k;
        nLast = k;
    }

    if (nStart != -1) {
        listResult.append(qMakePair(nStart * N_RANDOM_STEP, (nLast - nStart) * N_RANDOM_STEP + N_RANDOM_WINDOW));
    }

    listResult.erase(std::remove_if(listResult.begin(), listResult.end(), [p](const QPair<qint64, qint64> &blob) { return _isEvenTable(p + blob.first, blob.second); }),
                     listResult.end());

    return listResult;
}

static qint64 _largestBlob(const QList<QPair<qint64, qint64>> &listBlobs, qint64 *pnOffset = nullptr)
{
    qint64 nResult = 0;

    for (const QPair<qint64, qint64> &blob : listBlobs) {
        if (blob.second > nResult) {
            nResult = blob.second;

            if (pnOffset) {
                *pnOffset = blob.first;
            }
        }
    }

    return nResult;
}

static qint64 _blobsTotal(const QList<QPair<qint64, qint64>> &listBlobs)
{
    qint64 nResult = 0;

    for (const QPair<qint64, qint64> &blob : listBlobs) {
        nResult += blob.second;
    }

    return nResult;
}

// An encrypted resource is random from end to end. Short random-looking stretches that make up less than half of a resource
// are parts of a table (the sort keys for Chinese in Mono's mscorlib). Not for containers, where one entry can be
// encrypted: .resources and programs. nBase: file offset of the stretches, nScanned: bytes looked at from there
static QList<QPair<qint64, qint64>> _withoutTableParts(XPE *pPE, const QList<QPair<qint64, qint64>> &listBlobs, qint64 nBase, qint64 nScanned,
                                                       const QList<HelperNetInfo::RESOURCE> &listResources)
{
    QList<QPair<qint64, qint64>> listResult = listBlobs;

    if (_largestBlob(listBlobs) < N_NET_RANDOM_BLOB) {
        return listResult;
    }

    for (const HelperNetInfo::RESOURCE &resource : listResources) {
        const qint64 nFrom = resource.nOffset - nBase;
        const qint64 nTo = nFrom + resource.nSize;

        if ((resource.nSize < 2 * N_NET_RANDOM_BLOB) || (nFrom < 0) || (nTo > nScanned)) {
            continue;
        }

        QList<QPair<qint64, qint64>> listInside;
        QList<QPair<qint64, qint64>> listOthers;

        for (const QPair<qint64, qint64> &blob : listResult) {
            const qint64 nMiddle = blob.first + blob.second / 2;
            ((nMiddle >= nFrom) && (nMiddle < nTo) ? listInside : listOthers).append(blob);
        }

        if (listInside.isEmpty() || (_largestBlob(listInside) >= 2 * N_NET_RANDOM_BLOB) || (_blobsTotal(listInside) * 2 >= resource.nSize)) {
            continue;
        }

        const QByteArray baStart = pPE->read_array(resource.nOffset, 4);

        if (!baStart.startsWith("MZ") && (baStart != QByteArray("\xCE\xCA\xEF\xBE", 4))) {
            listResult = listOthers;
        }
    }

    return listResult;
}

// Code XOR-ed with one byte, or with one byte added, keeps its entropy. But every byte that could be a hidden E8 names its
// own key, so one pass tries all 255: with the right key most decoded calls lead into the program's own code. Only pieces
// without any call or jump of the plain kind are looked at; jump tables and lists of addresses would give false hits.
static void _findCodeKey(const QByteArray &baCode, qint64 nRVA, const QList<HelperEvidence::SECTION> &listSections, CODETEST *pResult)
{
    const quint8 *p = (const quint8 *)baCode.constData();
    const qint64 nCount = baCode.size() - 4;

    auto isOwnCode = [&listSections](qint64 nTarget) {
        for (const HelperEvidence::SECTION &section : listSections) {
            if (section.bExecute && (nTarget >= section.nRVA) && (nTarget < section.nRVA + qMax(section.nVirtualSize, section.nRawSize))) {
                return true;
            }
        }

        return false;
    };
    auto target = [p, nRVA](qint64 n, quint8 nKey, bool bAdd) {
        quint32 nDistance = 0;

        for (qint32 i = 0; i < 4; i++) {
            nDistance |= (quint32)(quint8)(bAdd ? (p[n + 1 + i] - nKey) : (p[n + 1 + i] ^ nKey)) << (8 * i);
        }

        return nRVA + n + 5 + (qint32)nDistance;
    };

    QSet<qint64> stPlainTargets;  // where the plain calls lead

    for (qint64 n = 0; n < nCount; n++) {
        if (p[n] == 0xE8) {
            const qint64 nTarget = target(n, 0, false);

            if (isOwnCode(nTarget)) {
                stPlainTargets.insert(nTarget);
            }
        }
    }

    QList<qint64> listPieces;  // start of every piece without plain code

    for (qint64 nStart = 0; nStart < nCount; nStart += N_CODE_SMALL_PIECE) {
        qint32 nPlain = 0;

        for (qint64 n = nStart; (n < qMin(nStart + N_CODE_SMALL_PIECE, nCount)) && (nPlain <= 2); n++) {
            nPlain += (((p[n] == 0xE8) || (p[n] == 0xE9)) && isOwnCode(target(n, 0, false))) ? 1 : 0;
        }

        if (nPlain <= 2) {
            listPieces.append(nStart);
        }
    }

    for (bool bAdd : {false, true}) {
        qint32 nCalls[256] = {};
        qint32 nGood[256] = {};
        auto forEach = [&](auto function) {
            for (qint64 nStart : listPieces) {
                for (qint64 n = nStart; n < qMin(nStart + N_CODE_SMALL_PIECE, nCount); n++) {
                    function(n, (quint8)(bAdd ? (p[n] - 0xE8) : (p[n] ^ 0xE8)));
                }
            }
        };
        // four equal bytes are filler, no distance
        auto isGood = [&](qint64 n, quint8 nKey) {
            return !((p[n + 1] == p[n + 2]) && (p[n + 2] == p[n + 3]) && (p[n + 3] == p[n + 4])) && isOwnCode(target(n, nKey, bAdd));
        };

        forEach([&](qint64 n, quint8 nKey) {
            nCalls[nKey]++;
            nGood[nKey] += (nKey && isGood(n, nKey)) ? 1 : 0;
        });

        for (qint32 nKey = 1; nKey < 256; nKey++) {
            if ((nGood[nKey] < N_CODE_KEY_MIN_TARGETS) || (nGood[nKey] < D_CODE_KEY_SHARE * nCalls[nKey])) {
                continue;
            }

            QHash<qint64, qint32> mapTargets;
            forEach([&](qint64 n, quint8 nFound) {
                if ((nFound == nKey) && isGood(n, nFound)) {
                    mapTargets[target(n, nFound, bAdd)]++;
                }
            });

            qint32 nRepeated = 0;
            qint32 nAll = 0;

            for (auto it = mapTargets.constBegin(); it != mapTargets.constEnd(); ++it) {
                nAll += it.value();
                nRepeated += ((it.value() >= 2) || stPlainTargets.contains(it.key())) ? it.value() : 0;
            }

            if ((mapTargets.count() >= N_CODE_KEY_MIN_TARGETS) && (nRepeated >= D_CODE_KEY_REPEATED * nAll) && (mapTargets.count() > pResult->nKeyTargets)) {
                pResult->nKey = nKey;
                pResult->bKeyIsAdd = bAdd;
                pResult->nKeyTargets = mapTargets.count();
            }
        }
    }

    // A repeating key of 2..16 bytes: zero is the most common byte of machine code, so in every column (position modulo the
    // key length) the most common byte is that key byte. The same call test decides, so a wrong guess finds nothing
    qint64 nPieceBytes = 0;

    for (qint64 nStart : listPieces) {
        nPieceBytes += qMin(nStart + N_CODE_SMALL_PIECE, nCount) - nStart;
    }

    // Hundreds of small functions that differ only in an address repeat like a key. With the right key the decoded bytes
    // hold more starts of common instructions than the bytes in the file do; there it is the other way round (filler such as
    // 00 00 says nothing: a wrong key made of the most common bytes gives plenty)
    auto readsBetter = [&](auto decoded) {
        static const QSet<quint16> stCommon = {0x488B, 0x4889, 0x488D, 0x4883, 0x4C8B, 0x4C8D, 0x8B45, 0x8B4D, 0x8B55, 0x8945, 0x83C4, 0x83EC, 0x85C0,
                                               0xFF15, 0xFF75, 0x0F84, 0x0F85, 0x0FB6, 0x0F6F, 0x0F29};
        qint64 nPlain = 0;
        qint64 nDecoded = 0;

        for (qint64 nStart : listPieces) {
            for (qint64 n = nStart; n < qMin(nStart + N_CODE_SMALL_PIECE, nCount); n++) {
                nPlain += stCommon.contains((quint16)((p[n] << 8) | p[n + 1])) ? 1 : 0;
                nDecoded += stCommon.contains((quint16)(((quint8)decoded(n) << 8) | (quint8)decoded(n + 1))) ? 1 : 0;
            }
        }

        return nDecoded > nPlain;
    };

    if (pResult->nKey && !readsBetter([&](qint64 n) { return pResult->bKeyIsAdd ? (p[n] - pResult->nKey) : (p[n] ^ pResult->nKey); })) {
        pResult->nKey = 0;
        pResult->nKeyTargets = 0;
    }

    if (pResult->nKey || (nPieceBytes < N_CODE_LONG_KEY_MIN_BYTES)) {
        return;
    }

    struct KEYSCORE {
        qint32 nCalls;     // decoded E8 bytes
        qint32 nGood;      // ... whose distance leads into the program's own code
        qint32 nTargets;   // different places
        qint32 nRepeated;  // calls to places called more than once (or by the plain code)
    };

    auto score = [&](const QByteArray &baKey) {
        KEYSCORE result = {};
        const quint8 *pKey = (const quint8 *)baKey.constData();
        const qint64 nLength = baKey.size();
        auto decoded = [&](qint64 n) { return (quint8)(p[n] ^ pKey[n % nLength]); };
        QHash<qint64, qint32> mapTargets;

        for (qint64 nStart : listPieces) {
            for (qint64 n = nStart; n < qMin(nStart + N_CODE_SMALL_PIECE, nCount); n++) {
                if (decoded(n) != 0xE8) {
                    continue;
                }

                result.nCalls++;
                quint32 nDistance = 0;

                for (qint32 i = 0; i < 4; i++) {
                    nDistance |= (quint32)decoded(n + 1 + i) << (8 * i);
                }

                const qint64 nTarget = nRVA + n + 5 + (qint32)nDistance;
                const bool bFiller = ((nDistance >> 8) == (nDistance & 0xFFFFFF));  // four equal bytes

                if (!bFiller && isOwnCode(nTarget)) {
                    mapTargets[nTarget]++;
                }
            }
        }

        for (auto it = mapTargets.constBegin(); it != mapTargets.constEnd(); ++it) {
            result.nGood += it.value();
            result.nRepeated += ((it.value() >= 2) || stPlainTargets.contains(it.key())) ? it.value() : 0;
        }

        result.nTargets = mapTargets.count();

        return result;
    };

    // the shortest key that repeats to this one
    auto shortest = [](const QByteArray &baKey) {
        for (qint32 nPeriod = 1; nPeriod < baKey.size(); nPeriod++) {
            bool bRepeats = (baKey.size() % nPeriod == 0);

            for (qint32 c = nPeriod; (c < baKey.size()) && bRepeats; c++) {
                bRepeats = (baKey.at(c) == baKey.at(c % nPeriod));
            }

            if (bRepeats) {
                return baKey.left(nPeriod);
            }
        }

        return baKey;
    };

    for (qint32 nLength = 2; nLength <= N_CODE_LONG_KEY_MAX; nLength++) {
        QVector<qint32> listCounts(nLength * 256, 0);

        for (qint64 nStart : listPieces) {
            for (qint64 n = nStart; n < qMin(nStart + N_CODE_SMALL_PIECE, nCount); n++) {
                listCounts[(qint32)(n % nLength) * 256 + p[n]]++;
            }
        }

        // per column the most common bytes, most common first: the first guess for the key byte and its alternatives
        QVector<quint8> listCandidates(nLength * N_CODE_LONG_KEY_CANDIDATES);
        QByteArray baKey(nLength, 0);

        for (qint32 c = 0; c < nLength; c++) {
            QVector<qint32> listOrder(256);
            std::iota(listOrder.begin(), listOrder.end(), 0);
            const qint32 *pColumn = listCounts.constData() + c * 256;
            std::partial_sort(listOrder.begin(), listOrder.begin() + N_CODE_LONG_KEY_CANDIDATES, listOrder.end(),
                              [pColumn](qint32 a, qint32 b) { return pColumn[a] > pColumn[b]; });

            for (qint32 k = 0; k < N_CODE_LONG_KEY_CANDIDATES; k++) {
                listCandidates[c * N_CODE_LONG_KEY_CANDIDATES + k] = (quint8)listOrder.at(k);
            }

            baKey[c] = (char)listOrder.at(0);
        }

        // the most common byte of plain code is 00 in most programs, but 48 (x64 prefix), 0F, 8B or FF in others, often
        // in every position at once: start from the guess that decodes calls best. A key that repeats a shorter one was
        // tried with that length already (and one byte above)
        const QByteArray baTop = baKey;
        KEYSCORE best = {};
        bool bStart = false;

        for (quint8 nPlain : {0x00, 0x48, 0x0F, 0x8B, 0xFF}) {
            QByteArray baTry = baTop;

            for (qint32 c = 0; c < nLength; c++) {
                baTry[c] = (char)((quint8)baTop.at(c) ^ nPlain);
            }

            if (shortest(baTry).size() < nLength) {
                continue;
            }

            const KEYSCORE trial = score(baTry);

            if (!bStart || (trial.nRepeated > best.nRepeated)) {
                baKey = baTry;
                best = trial;
                bStart = true;
            }
        }

        if (!bStart) {
            continue;
        }

        // in x64 code 48, FF or 8B can be more common than 00 at a position: when some calls already decode, try the
        // alternatives one key byte at a time and keep what gives more calls to places called again (wrong bytes give
        // calls to random places, which are seldom called twice)
        if (best.nTargets >= N_CODE_LONG_KEY_SIGNAL) {
            for (qint32 nRound = 0; nRound < N_CODE_LONG_KEY_ROUNDS; nRound++) {
                for (qint32 c = 0; c < nLength; c++) {
                    for (qint32 k = 0; k < N_CODE_LONG_KEY_CANDIDATES; k++) {
                        for (quint8 nPlain : {0x00, 0x48, 0x0F, 0x8B, 0xFF}) {
                            const char cCandidate = (char)(listCandidates.at(c * N_CODE_LONG_KEY_CANDIDATES + k) ^ nPlain);

                            if (cCandidate == baKey.at(c)) {
                                continue;
                            }

                            QByteArray baTry = baKey;
                            baTry[c] = cCandidate;
                            const KEYSCORE trial = score(baTry);

                            if (trial.nRepeated > best.nRepeated) {
                                baKey = baTry;
                                best = trial;
                            }
                        }
                    }
                }
            }
        }

        if ((best.nGood >= N_CODE_KEY_MIN_TARGETS) && (best.nGood >= D_CODE_KEY_SHARE * best.nCalls) && (best.nTargets >= N_CODE_KEY_MIN_TARGETS) &&
            (best.nRepeated >= D_CODE_KEY_REPEATED * best.nGood) && (best.nTargets > pResult->nKeyTargets)) {
            pResult->baLongKey = shortest(baKey);
            pResult->nKeyTargets = best.nTargets;
        }
    }

    if (pResult->baLongKey.size() == 1) {
        pResult->baLongKey.clear();  // one byte after all: the one-byte search above is the authority for those
    }

    if (!pResult->baLongKey.isEmpty() &&
        !readsBetter([&](qint64 n) { return p[n] ^ (quint8)pResult->baLongKey.at((qsizetype)(n % pResult->baLongKey.size())); })) {
        pResult->baLongKey.clear();
        pResult->nKeyTargets = 0;
    }
}

// bLinux: x86-64 Linux code keeps data below the stack pointer, so E8 is often an offset ([rsp - 18h]), not a call
static CODETEST _testCode(XBinary *pPE, const HelperEvidence::SECTION &section, const QList<HelperEvidence::SECTION> &listSections, bool bLinux = false)
{
    CODETEST result = {};
    qint64 nSize = qMin<qint64>(section.nRawSize, N_CODE_SAMPLE);

    if (section.nVirtualSize > 0) {
        nSize = qMin(nSize, section.nVirtualSize);
    }

    const QByteArray baCode = pPE->read_array(section.nRawOffset, nSize);
    const quint8 *p = (const quint8 *)baCode.constData();

    qint32 nPieceCalls = 0;
    qint32 nPieceGood = 0;
    qint32 nPieceVector = 0;
    auto endPiece = [&]() {
        // hand-written vector code: long, without calls, and its E8 bytes are registers (movq mm5, mm0)
        const bool bVector = (nPieceVector >= N_CODE_PIECE_VECTOR);
        const qint64 nPieceOffset = (qint64)result.nPieces * N_CODE_PIECE;
        const bool bRandom = (nPieceCalls >= N_CODE_PIECE_MIN_CALLS) && (nPieceGood * 20 <= nPieceCalls) && !bVector &&
                             !_isNumberTable(p + nPieceOffset, qMin<qint64>(N_CODE_PIECE, baCode.size() - nPieceOffset));
        // Linux: calls through tables and long functions without calls are common; encrypted code is dense as well
        const bool bDense = !bLinux || (bRandom && (_getEntropy(pPE, section.nRawOffset + (qint64)result.nPieces * N_CODE_PIECE, qMin<qint64>(N_CODE_PIECE, nSize - (qint64)result.nPieces * N_CODE_PIECE)) >= D_ENTROPY_HIGH));
        result.nPieces++;
        result.nRandomPieces += (bRandom && bDense) ? 1 : 0;
        nPieceCalls = 0;
        nPieceGood = 0;
        nPieceVector = 0;
    };

    for (qint64 n = 0; n + 5 <= baCode.size(); n++) {
        if (n && (n % N_CODE_PIECE == 0)) {
            endPiece();
        }

        if ((p[n] == 0x0F) && (((p[n + 1] >= 0x51) && (p[n + 1] <= 0x7F)) || (p[n + 1] >= 0xD1) || ((p[n + 1] & 0xF8) == 0x10) || ((p[n + 1] & 0xF8) == 0x28))) {
            nPieceVector++;
        }

        if (p[n] != 0xE8) {
            continue;
        }

        if (bLinux && (((n >= 1) && ((p[n - 1] & 0xC0) == 0x40)) || ((n >= 2) && ((p[n - 2] & 0xC7) == 0x44)))) {
            continue;  // may be the offset of the instruction before
        }

        const qint64 nTarget = section.nRVA + n + 5 + (qint32)((quint32)p[n + 1] | ((quint32)p[n + 2] << 8) | ((quint32)p[n + 3] << 16) | ((quint32)p[n + 4] << 24));
        result.nCalls++;
        nPieceCalls++;

        for (const HelperEvidence::SECTION &target : listSections) {
            if (target.bExecute && (nTarget >= target.nRVA) && (nTarget < target.nRVA + qMax(target.nVirtualSize, target.nRawSize))) {
                result.nGood++;
                nPieceGood++;
                break;
            }
        }
    }

    endPiece();

    for (qint64 n = 0; n < nSize; n += N_CODE_SMALL_PIECE) {
        result.nSmallPieces++;
        result.nDensePieces += ((n + N_CODE_SMALL_PIECE <= nSize) && (_getEntropy(pPE, section.nRawOffset + n, N_CODE_SMALL_PIECE) >= D_CODE_PIECE_RANDOM)) ? 1 : 0;
    }

    // machine code uses nearly all 256 byte values
    if (baCode.size() >= N_CODE_PIECE) {
        qint64 nText = 0;

        for (char cByte : baCode) {
            nText += (((cByte >= 0x20) && (cByte < 0x7F)) || (cByte == '\r') || (cByte == '\n')) ? 1 : 0;
        }

        result.bText = (nText * 100 >= (qint64)baCode.size() * 95);
    }

    _findCodeKey(baCode, section.nRVA, listSections, &result);

    // readable code and a "key" that is mostly the same few bytes: tables inside the code, nothing is encrypted
    if ((result.baLongKey.size() >= 8) && (result.share() >= D_CODE_READABLE)) {
        const QSet<char> setKey(result.baLongKey.cbegin(), result.baLongKey.cend());

        if (setKey.count() * 2 <= result.baLongKey.size()) {
            result.baLongKey.clear();
        }
    }

    return result;
}

// Is the code around the entry point ordinary machine code?
static bool _readableAtEntry(XBinary *pPE, const HelperEvidence::SECTION &section, qint64 nEntryRVA)
{
    const qint64 nStart = qMax<qint64>(0, nEntryRVA - section.nRVA - N_CODE_AT_ENTRY);

    if (nStart >= section.nRawSize) {
        return false;
    }

    const QByteArray baCode = pPE->read_array(section.nRawOffset + nStart, qMin<qint64>(2 * N_CODE_AT_ENTRY, section.nRawSize - nStart));
    const quint8 *p = (const quint8 *)baCode.constData();
    qint32 nCalls = 0;
    qint32 nGood = 0;

    for (qint64 n = 0; n + 5 <= baCode.size(); n++) {
        if (p[n] == 0xE8) {
            const qint64 nTarget = nStart + n + 5 + (qint32)((quint32)p[n + 1] | ((quint32)p[n + 2] << 8) | ((quint32)p[n + 3] << 16) | ((quint32)p[n + 4] << 24));
            nCalls++;
            nGood += ((nTarget >= 0) && (nTarget < section.nRawSize)) ? 1 : 0;
        }
    }

    return (nGood >= N_CODE_AT_ENTRY_MIN_CALLS) && (nGood >= D_CODE_READABLE * nCalls);
}

// Is the data after the image a ZIP archive without a password? nSignature: where the digital signature behind it starts
// (0: none). The archive's own directory has to describe nearly all of the data
static bool _endsWithZip(QFile *pFile, qint64 nOverlay, qint64 nFileSize, qint64 nSignature)
{
    const qint64 nEnd = ((nSignature > nOverlay) && (nSignature < nFileSize)) ? nSignature : nFileSize;
    const qint64 nTail = qMin<qint64>(nEnd - nOverlay, 0xFFFF + 22 + 8);  // the longest comment, and the padding before a signature

    auto readAt = [pFile](qint64 nOffset, qint64 nSize) { return pFile->seek(nOffset) ? pFile->read(nSize) : QByteArray(); };
    auto number = [](const QByteArray &baData, qint32 nPos) { return qFromLittleEndian<quint32>((const uchar *)baData.constData() + nPos); };

    const QByteArray baTail = readAt(nEnd - nTail, nTail);
    const qsizetype nPos = baTail.lastIndexOf(QByteArray("PK\x05\x06", 4));

    if ((nPos < 0) || (nPos + 22 > baTail.size())) {
        return false;
    }

    const qint64 nDirectoryEnd = nEnd - nTail + nPos;
    const qint64 nDirectory = nDirectoryEnd - number(baTail, nPos + 12);
    const QByteArray baEntry = (nDirectory >= nOverlay) ? readAt(nDirectory, 46) : QByteArray();

    if ((baEntry.size() != 46) || !baEntry.startsWith(QByteArray("PK\x01\x02", 4)) || (baEntry.at(8) & 1)) {
        return false;
    }

    // offsets count from the start of the archive, or of the whole file
    const qint64 nBase = nDirectory - number(baTail, nPos + 16);
    const qint64 nFirst = (nBase >= nOverlay) ? nBase : (nBase + number(baEntry, 42));

    return (nFirst >= nOverlay) && readAt(nFirst, 4).startsWith(QByteArray("PK\x03\x04", 4)) && ((nDirectoryEnd - nFirst) * 10 >= (nEnd - nOverlay) * 9);
}

// a script program in a native wrapper, or an installer: its archive explains compressed data in the file
void HelperEvidence::_addWrapper(RESULT *pResult, const QString &sFileName)
{
    pResult->wrapper = HelperWrapper::probe(sFileName);
    const HelperWrapper::PROBE &wrapper = pResult->wrapper;

    if (!wrapper.isValid()) {
        return;
    }

    if (wrapper.format != HelperWrapper::FORMAT_ELECTRON) {
        // the compressed archive in the file is the wrapper's or the installer's, not packed code
        static const QSet<QString> stExplained = {"overlay_high_entropy", "high_file_entropy"};
        // Nuitka keeps its archive in the data section or a resource: a sign about that place is explained when the
        // archive is most of it
        static const QSet<QString> stInside = {"high_entropy_section", "encrypted_resources", "encrypted_data"};

        for (INDICATOR &indicator : pResult->listIndicators) {
            const qint64 nShared = qMin(indicator.nOffset + indicator.nSize, wrapper.nArchiveEnd) - qMax(indicator.nOffset, wrapper.nArchiveOffset);

            if (stExplained.contains(indicator.sId) || (wrapper.bOneFile && (indicator.nSize > 0) && stInside.contains(indicator.sId) && (nShared > indicator.nSize / 4 * 3))) {
                indicator.category = CATEGORY_INFO;
                indicator.severity = SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += QString(" (%1's archive)").arg(wrapper.sName);
            }
        }
    }

    if (wrapper.bInstaller) {
        _addIndicator(pResult, "installer", CATEGORY_INFO, SEVERITY_INFO, 0, QString("%1 installer").arg(wrapper.sName),
                      wrapper.bUninstaller ? QString("The uninstaller an NSIS installer wrote: its uninstall script and a few helper files at most")
                                           : QString("The files it installs are compressed in this EXE; its own code is the installer's, the same in "
                                                     "every %1 setup")
                                                 .arg(wrapper.sName));
        return;
    }

    QString sDetails;

    switch (wrapper.format) {
        case HelperWrapper::FORMAT_ELECTRON: sDetails = QString("The program is %1 code in resources\\app.asar next to this file; the EXE only starts it").arg(wrapper.sLanguage); break;
        case HelperWrapper::FORMAT_AUTOIT: sDetails = QString("The program is an AutoIt script stored in the file; the EXE is AutoIt's interpreter, which runs it"); break;
        case HelperWrapper::FORMAT_NUITKA:
            sDetails = wrapper.bOneFile ? QString("%1 compiled to native code; all its files are packed in this one").arg(wrapper.sLanguage) : QString("%1 compiled to native code").arg(wrapper.sLanguage);
            break;
        default: sDetails = QString("The program is %1 code in an archive at the end of the file; the program file only starts it").arg(wrapper.sLanguage); break;
    }

    _addIndicator(pResult, "script_wrapper", CATEGORY_INFO, SEVERITY_INFO, 0, QString("%1 program").arg(wrapper.sName), sDetails);
}

HelperEvidence::RESULT HelperEvidence::analyze(const QString &sFileName)
{
    RESULT result = {};

    result.bIsValid = false;
    result.sFileName = sFileName;
    result.nImageBase = 0;
    result.nEntryPointRVA = -1;
    result.nEntryPointAddress = (XADDR)-1;
    result.nEntryPointOffset = -1;
    result.nEntryPointSection = -1;
    result.dFileEntropy = 0;
    result.nOverlayOffset = -1;
    result.nOverlaySize = 0;

    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        result.sError = QString("Cannot open file: %1").arg(file.errorString());
        return result;
    }

    if (HelperElf::isElf(file.peek(4))) {
        result = _analyzeElf(&file, result);
        file.close();

        if (result.bIsValid) {
            _addWrapper(&result, sFileName);
        }

        return result;
    }

    XPE pe(&file);

    if (!pe.isValid()) {
        result.sError = "Not a valid PE file";
        file.close();
        return result;
    }

    result.bIsValid = true;
    result.nFileSize = pe.getSize();
    result.bIs64 = pe.is64();
    result.bIsDll = pe.isDll();
    result.bIsNET = pe.isNETPresent();
    result.nImageBase = pe.getOptionalHeader_ImageBase();

    const qint64 nFileSize = result.nFileSize;

    XBinary::_MEMORY_MAP memoryMap = pe.getMemoryMap();
    result.bIsNET = result.bIsNET && _hasNetMetadata(&pe, &memoryMap);

    {
        // "built with": only when the file says it (Rich header, GCC / Clang traits), not a guess
        bool bCertain = false;
        QStringList listToolchains = HelperLibSigs::detectToolchains(&pe, &memoryMap, &bCertain);

        if (bCertain) {
            result.listToolchains = listToolchains;
        }
    }

    // ---- headers
    qint64 nHeadersSize = pe.getOptionalHeader_SizeOfHeaders();

    if ((nHeadersSize <= 0) || (nHeadersSize > nFileSize)) {
        nHeadersSize = nFileSize;
    }

    result.nHeadersSize = nHeadersSize;

    // ---- real sections (header order)
    QList<XPE_DEF::IMAGE_SECTION_HEADER> listHeaders = pe.getSectionHeaders(nullptr);
    qint32 nNumberOfSections = listHeaders.count();
    QList<SECTION> listReal;
    QList<SECTION> listExamined;   // the sections whose bytes are looked at
    QSet<qint32> setSkipped;       // ... and the others: in a crafted file every section can cover the whole file
    qint64 nExaminedSize = 0;

    for (qint32 i = 0; i < nNumberOfSections; i++) {
        const XPE_DEF::IMAGE_SECTION_HEADER &header = listHeaders.at(i);

        SECTION section = {};
        section.nIndex = i;
        section.sName = _getSectionName(header);
        section.nRawOffset = header.PointerToRawData;
        section.nRawSize = header.SizeOfRawData;

        if (section.nRawOffset >= nFileSize) {
            section.nRawSize = 0;
        } else if (section.nRawOffset + section.nRawSize > nFileSize) {
            section.nRawSize = nFileSize - section.nRawOffset;
        }

        section.nRVA = header.VirtualAddress;
        section.nVirtualSize = header.Misc.VirtualSize;
        section.nCharacteristics = header.Characteristics;
        section.bRead = (header.Characteristics & XPE_DEF::S_IMAGE_SCN_MEM_READ) != 0;
        section.bWrite = (header.Characteristics & XPE_DEF::S_IMAGE_SCN_MEM_WRITE) != 0;
        section.bExecute = (header.Characteristics & XPE_DEF::S_IMAGE_SCN_MEM_EXECUTE) != 0;
        section.bContainsEntryPoint = false;
        section.bIsUnusualName = _isUnusualSectionName(section.sName) && !_isWindowsSectionName(section.sName);
        section.dEntropy = -1;

        if (nExaminedSize + section.nRawSize <= N_EXAMINED_FACTOR * nFileSize) {
            nExaminedSize += section.nRawSize;
            section.dEntropy = _getEntropy(&pe, section.nRawOffset, section.nRawSize);
            listExamined.append(section);
        } else {
            setSkipped.insert(i);
        }

        listReal.append(section);
    }

    // ---- entry point
    quint32 nEntryPointRVA = pe.getOptionalHeader_AddressOfEntryPoint();
    bool bHasEntryPoint = (nEntryPointRVA != 0);  // 0: IL-only .NET image or resource-only DLL

    result.nEntryPointRVA = nEntryPointRVA;

    if (bHasEntryPoint) {
        result.nEntryPointAddress = result.nImageBase + nEntryPointRVA;

        for (qint32 i = 0; i < nNumberOfSections; i++) {
            const XPE_DEF::IMAGE_SECTION_HEADER &header = listHeaders.at(i);
            qint64 nStart = header.VirtualAddress;
            qint64 nSpan = qMax<qint64>(header.Misc.VirtualSize, header.SizeOfRawData);

            if (((qint64)nEntryPointRVA >= nStart) && ((qint64)nEntryPointRVA < nStart + nSpan)) {
                result.nEntryPointSection = i;
                listReal[i].bContainsEntryPoint = true;
                break;
            }
        }

        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, nEntryPointRVA);

        if ((nOffset < 0) || (nOffset >= nFileSize)) {
            nOffset = -1;

            // Fallback: compute from the section table
            if (result.nEntryPointSection != -1) {
                const SECTION &section = listReal.at(result.nEntryPointSection);
                qint64 nDelta = (qint64)nEntryPointRVA - section.nRVA;

                if ((nDelta >= 0) && (nDelta < section.nRawSize)) {
                    nOffset = section.nRawOffset + nDelta;
                }
            } else if ((qint64)nEntryPointRVA < nHeadersSize) {
                nOffset = nEntryPointRVA;
            }
        }

        result.nEntryPointOffset = nOffset;

        if (nOffset != -1) {
            result.baEntryPointBytes = pe.read_array(nOffset, qMin<qint64>(N_EP_BYTES, nFileSize - nOffset));
        }
    }

    // ---- overlay
    if (XBinary::isOverlayPresent(&memoryMap, nullptr)) {
        qint64 nOverlayOffset = XBinary::getOverlayOffset(&memoryMap, nullptr);
        qint64 nOverlaySize = XBinary::getOverlaySize(&memoryMap, nullptr);

        if ((nOverlayOffset >= 0) && (nOverlayOffset < nFileSize) && (nOverlaySize > 0)) {
            result.nOverlayOffset = nOverlayOffset;
            result.nOverlaySize = qMin<qint64>(nOverlaySize, nFileSize - nOverlayOffset);

            // the signature sits in the overlay and looks random. Its directory holds a file offset; a real one starts
            // with its length, a revision and the type "PKCS#7", and is small (data can be hidden behind a fake one)
            const XPE_DEF::IMAGE_DATA_DIRECTORY security = pe.getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_SECURITY);
            result.bOverlayIsZip = _endsWithZip(&file, result.nOverlayOffset, nFileSize, security.VirtualAddress);
            const qint64 nSignature = security.VirtualAddress;

            if ((nSignature >= nOverlayOffset) && (security.Size >= 8) && (security.Size <= 0x20000) && (nSignature + security.Size <= nFileSize)) {
                const quint16 nRevision = pe.read_uint16(nSignature + 4);
                const bool bReal = (pe.read_uint32(nSignature) <= security.Size) && ((nRevision == 0x0200) || (nRevision == 0x0100)) && (pe.read_uint16(nSignature + 6) == 2);
                result.bOverlayIsSignature = bReal && (result.nOverlaySize - security.Size < 0x400);
            }
        }
    }

    // ---- layout in file order: Headers, sections..., Overlay
    {
        SECTION sectionHeaders = {};
        sectionHeaders.nIndex = -1;
        sectionHeaders.sName = "Headers";
        sectionHeaders.nRawOffset = 0;
        sectionHeaders.nRawSize = nHeadersSize;
        sectionHeaders.nRVA = -1;
        sectionHeaders.nVirtualSize = -1;
        sectionHeaders.nCharacteristics = 0;
        sectionHeaders.bRead = true;
        sectionHeaders.bWrite = false;
        sectionHeaders.bExecute = false;
        sectionHeaders.bContainsEntryPoint = bHasEntryPoint && (result.nEntryPointSection == -1) && ((qint64)nEntryPointRVA < nHeadersSize);
        sectionHeaders.bIsUnusualName = false;
        sectionHeaders.dEntropy = _getEntropy(&pe, 0, nHeadersSize);

        QList<SECTION> listOrdered;

        for (qint32 i = 0; i < nNumberOfSections; i++) {
            if (listReal.at(i).nRawSize > 0) {
                listOrdered.append(listReal.at(i));
            }
        }

        std::stable_sort(listOrdered.begin(), listOrdered.end(), [](const SECTION &section1, const SECTION &section2) {
            return section1.nRawOffset < section2.nRawOffset;
        });

        // Virtual-only sections ("UPX0") go before the first file-backed section with a higher RVA
        for (qint32 i = 0; i < nNumberOfSections; i++) {
            if (listReal.at(i).nRawSize <= 0) {
                qint32 nInsert = listOrdered.count();

                for (qint32 j = 0; j < listOrdered.count(); j++) {
                    if (listOrdered.at(j).nRVA > listReal.at(i).nRVA) {
                        nInsert = j;
                        break;
                    }
                }

                listOrdered.insert(nInsert, listReal.at(i));
            }
        }

        result.listSections.append(sectionHeaders);
        result.listSections.append(listOrdered);

        if (result.nOverlayOffset != -1) {
            SECTION sectionOverlay = {};
            sectionOverlay.nIndex = -1;
            sectionOverlay.sName = "Overlay";
            sectionOverlay.nRawOffset = result.nOverlayOffset;
            sectionOverlay.nRawSize = result.nOverlaySize;
            sectionOverlay.nRVA = -1;
            sectionOverlay.nVirtualSize = -1;
            sectionOverlay.nCharacteristics = 0;
            sectionOverlay.bRead = false;
            sectionOverlay.bWrite = false;
            sectionOverlay.bExecute = false;
            sectionOverlay.bContainsEntryPoint = false;
            sectionOverlay.bIsUnusualName = false;
            sectionOverlay.dEntropy = _getEntropy(&pe, result.nOverlayOffset, result.nOverlaySize);

            result.listSections.append(sectionOverlay);
        }
    }

    double dOverlayEntropy = -1;

    if (result.nOverlayOffset != -1) {
        dOverlayEntropy = result.listSections.last().dEntropy;
    }

    // ---- whole-file entropy (and image-only entropy when a big overlay would distort it)
    result.dFileEntropy = pe.getBinaryStatus(XBinary::BSTATUS_ENTROPY, 0, -1, nullptr);

    double dImageEntropy = result.dFileEntropy;

    if ((result.nOverlayOffset > 0) && (result.nOverlaySize * 10 > nFileSize)) {
        dImageEntropy = pe.getBinaryStatus(XBinary::BSTATUS_ENTROPY, 0, result.nOverlayOffset, nullptr);
    }

    // ---- strings: printable ASCII runs >= 5 that are NUL-terminated (C strings), or runs >= 16.
    // Random/compressed data yields ~4.5 unterminated 5-char runs per KiB, so the terminator is what separates real strings from noise.
    // .rsrc is skipped: large images/icons there would dilute the density of a perfectly normal program.
    {
        qint64 nScanned = 0;
        qint32 nStringCount = 0;

        for (qint32 i = 0; (i < nNumberOfSections) && (nScanned < N_STRINGS_SCAN_MAX); i++) {
            const SECTION &section = listReal.at(i);

            if ((section.nRawSize <= 0) || (section.sName == ".rsrc")) {
                continue;
            }

            qint64 nOffset = section.nRawOffset;
            qint64 nRemain = qMin<qint64>(section.nRawSize, N_STRINGS_SCAN_MAX - nScanned);
            qint32 nRun = 0;

            while (nRemain > 0) {
                QByteArray baChunk = pe.read_array(nOffset, qMin<qint64>(nRemain, N_READ_CHUNK));
                qint32 nChunkSize = baChunk.size();

                if (nChunkSize <= 0) {
                    break;
                }

                const char *pData = baChunk.constData();

                for (qint32 j = 0; j < nChunkSize; j++) {
                    quint8 nByte = (quint8)pData[j];

                    if ((nByte >= 0x20) && (nByte <= 0x7E)) {
                        nRun++;
                    } else {
                        if ((nRun >= 16) || ((nRun >= 5) && (nByte == 0))) {
                            nStringCount++;
                        }

                        nRun = 0;
                    }
                }

                nOffset += nChunkSize;
                nRemain -= nChunkSize;
                nScanned += nChunkSize;
            }

            if (nRun >= 16) {
                nStringCount++;
            }
        }

        result.nStringCount = nStringCount;
        result.dStringDensity = (nScanned > 0) ? ((double)nStringCount / ((double)nScanned / 1024.0)) : 0;
    }

    qint64 nRawSectionsSize = 0;

    for (qint32 i = 0; i < nNumberOfSections; i++) {
        if (listReal.at(i).sName != ".rsrc") {
            nRawSectionsSize += qMax<qint64>(listReal.at(i).nRawSize, 0);
        }
    }

    // ---- imports
    // Loader set of a typical packer stub; everything else (ordinals included) counts as "other"
    static const QSet<QString> setLoader = {"LoadLibraryA",   "LoadLibraryW",           "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll",
                                            "GetProcAddress", "LdrGetProcedureAddress", "VirtualProtect", "VirtualAlloc",   "VirtualFree",
                                            "ExitProcess",    "GetModuleHandleA",       "GetModuleHandleW"};

    QSet<QString> setFunctions;
    QHash<quint32, QString> mapAntiDebugSlots;  // import slot (RVA) -> anti-debug function, to see whether the code still calls it
    qint32 nOtherFunctions = 0;
    {
        QList<XPE::IMPORT_HEADER> listImports = pe.getImports(&memoryMap, nullptr);

        result.nImportLibraries = listImports.count();
        result.nImportFunctions = 0;

        for (qint32 i = 0; i < listImports.count(); i++) {
            const XPE::IMPORT_HEADER &importHeader = listImports.at(i);

            result.nImportFunctions += importHeader.listPositions.count();

            for (qint32 j = 0; j < importHeader.listPositions.count(); j++) {
                const QString &sFunction = importHeader.listPositions.at(j).sFunction;

                if (!sFunction.isEmpty()) {
                    setFunctions.insert(sFunction);
                }

                if (_antiDebugFunctions().contains(sFunction)) {
                    mapAntiDebugSlots.insert((quint32)importHeader.listPositions.at(j).nThunkRVA, sFunction);
                }

                if (sFunction.isEmpty() || !setLoader.contains(sFunction)) {
                    nOtherFunctions++;
                }
            }
        }

        static const QStringList listNotable = {"LoadLibraryA",
                                                "LoadLibraryW",
                                                "LoadLibraryExA",
                                                "LoadLibraryExW",
                                                "LdrLoadDll",
                                                "GetProcAddress",
                                                "LdrGetProcedureAddress",
                                                "VirtualAlloc",
                                                "VirtualAllocEx",
                                                "VirtualProtect",
                                                "VirtualProtectEx",
                                                "NtProtectVirtualMemory",
                                                "NtAllocateVirtualMemory",
                                                "WriteProcessMemory",
                                                "CreateRemoteThread",
                                                "NtUnmapViewOfSection",
                                                "ZwUnmapViewOfSection",
                                                "IsDebuggerPresent",
                                                "CheckRemoteDebuggerPresent",
                                                "NtQueryInformationProcess",
                                                "ZwQueryInformationProcess",
                                                "OutputDebugStringA",
                                                "OutputDebugStringW",
                                                "NtSetInformationThread",
                                                "ZwSetInformationThread",
                                                "GetTickCount",
                                                "GetTickCount64",
                                                "QueryPerformanceCounter",
                                                "FindWindowA",
                                                "FindWindowW",
                                                "CreateToolhelp32Snapshot",
                                                "CryptDecrypt",
                                                "RtlDecompressBuffer"};

        result.listNotableImports = _presentFunctions(setFunctions, listNotable);
    }

    // ---- TLS
    if (pe.isTLSPresent()) {
        result.listTLSCallbacks = pe.getTLS_CallbacksList(&memoryMap, nullptr);
    }

    // ---- .NET metadata names (TypeDef + MethodDef + Field via XCLIAssembly)
    qint32 nNetNamesExamined = 0;
    // ReadyToRun / crossgen images (the ManagedNativeHeader points at an "RTR\0" blob) carry precompiled native code
    // in .text: it is dense and random-looking by nature, not encrypted
    bool bNetReadyToRun = false;

    if (result.bIsNET) {
        XCLIAssembly *pCliAssembly = pe.getCliAssembly(nullptr);

        if (pCliAssembly) {
            XCLIAssembly::CLI_INFO cliInfo = pCliAssembly->getCliInfo(false, nullptr);

            if (cliInfo.bValid) {
                // a crossgen/ReadyToRun image: the ManagedNativeHeader points at an "RTR\0" blob (check the bytes, not just the pointer)
                if (cliInfo.header.ManagedNativeHeader.VirtualAddress != 0) {
                    const qint64 nNativeOffset = XBinary::relAddressToOffset(&memoryMap, cliInfo.header.ManagedNativeHeader.VirtualAddress);
                    bNetReadyToRun = (nNativeOffset >= 0) && (pe.read_array(nNativeOffset, 4) == QByteArray("RTR\x00", 4));
                }

                const QByteArray &baStrings = cliInfo.metaData.baStrings;

                // VMProtect's own code inside the program: its licence check and its virtual machine
                // (VMProtect.SDK.dll has the licence names only)
                static const QList<QByteArray> listVMProtect = {"BadHwid", "Blacklisted", "DateExpired", "DynamicILInfo", "GetHINSTANCE", "EmitCalli"};

                if (std::all_of(listVMProtect.cbegin(), listVMProtect.cend(), [&](const QByteArray &baName) { return baStrings.contains('\0' + baName + '\0'); })) {
                    result.sProtector = "VMProtect";
                    _addIndicator(&result, "vmprotect", CATEGORY_PACKING, SEVERITY_HIGH, 30, "VMProtect", "Its licence check and virtual machine are in the program");
                }

                quint32 nTypes = qMin<quint32>(cliInfo.metaData.Tables_TablesNumberOfIndexes[XCLIASSEMBLY_DEF::metadata_TypeDef], N_NET_MAX_TYPES);
                quint32 nMethods = qMin<quint32>(cliInfo.metaData.Tables_TablesNumberOfIndexes[XCLIASSEMBLY_DEF::metadata_MethodDef], N_NET_MAX_METHODS);
                // fields too: the renamer renames them, so the count the plan shows matches what it renames
                quint32 nFields = qMin<quint32>(cliInfo.metaData.Tables_TablesNumberOfIndexes[XCLIASSEMBLY_DEF::metadata_Field], N_NET_MAX_METHODS);
                QSet<QString> setSamples;

                result.nNetTypes = (qint32)nTypes;

                for (quint32 i = 0; i < nTypes + nMethods + nFields; i++) {
                    quint32 nNameIndex = 0;

                    if (i < nTypes) {
                        nNameIndex = pCliAssembly->getMetadataTypeDef(&cliInfo, (qint32)i).nTypeName;
                    } else if (i < nTypes + nMethods) {
                        nNameIndex = pCliAssembly->getMetadataMethodDef(&cliInfo, (qint32)(i - nTypes)).nName;
                    } else {
                        nNameIndex = pCliAssembly->getMetadataField(&cliInfo, (qint32)(i - nTypes - nMethods)).nName;
                    }

                    QString sName = _readNetString(baStrings, nNameIndex);
                    qint32 nClass = _classifyNetName(sName);

                    if (nClass == 0) {
                        continue;
                    }

                    nNetNamesExamined++;

                    if (nClass == 2) {
                        result.nNetObfuscatedNames++;

                        if (result.listNetSampleNames.count() < N_NET_SAMPLE_NAMES) {
                            QString sEscaped = _escapeName(sName);

                            if (!setSamples.contains(sEscaped)) {
                                setSamples.insert(sEscaped);
                                result.listNetSampleNames.append(sEscaped);
                            }
                        }
                    }
                }
            }

            delete pCliAssembly;
        }
    }

    // big resources that look random and are no known format: encrypted data, as loaders and droppers carry it
    QStringList listRandomResources;
    qint64 nRandomOffset = -1;
    qint64 nRandomSize = 0;

    if (!result.bIsNET) {
        for (const XPE::RESOURCE_RECORD &record : pe.getResources(2000)) {
            const bool bOwnData = record.irin[0].bIsName || (record.irin[0].nID == 10) || (record.irin[0].nID > 24);  // RCDATA and types of the program's own

            if (!bOwnData || (record.nSize < 0x4000) || (record.nOffset <= 0) || (record.nOffset + record.nSize > nFileSize) || (listRandomResources.count() >= 20) ||
                _isKnownCompressedFormat(pe.read_array(record.nOffset, 16)) || _isPackedPicture(pe.read_array(record.nOffset, 16), record.nSize) || (_getEntropy(&pe, record.nOffset, qMin<qint64>(record.nSize, 0x100000)) < 7.9)) {
                continue;
            }

            listRandomResources.append(QString("%1 %2 (%3 bytes)")
                                           .arg(record.irin[0].bIsName ? record.irin[0].sName : ((record.irin[0].nID == 10) ? QString("RCDATA") : QString("type %1").arg(record.irin[0].nID)),
                                                record.irin[1].bIsName ? record.irin[1].sName : QString::number(record.irin[1].nID))
                                           .arg(record.nSize));

            if (record.nSize > nRandomSize) {
                nRandomOffset = record.nOffset;
                nRandomSize = record.nSize;
            }
        }
    }

    // the code test reads the file: here, before it is closed (judged below)
    QList<CODETEST> listCodeTests;  // one per section, empty for sections without code
    const quint16 nMachine = pe.getFileHeader_Machine();
    const bool bNative = (pe.getOptionalHeader_Subsystem() == 1);  // drivers and other kernel modules
    // hybrid files (Windows on ARM: CHPE, ARM64X) say x86 or x64 but hold ARM code as well: the test cannot judge them
    bool bHybrid = false;

    for (const SECTION &section : listReal) {
        bHybrid = bHybrid || (section.sName == ".hexpthk") || (section.sName == ".a64xrm");
    }

    const bool bTestCode = !result.bIsNET && !bHybrid && ((nMachine == 0x014C) || (nMachine == 0x8664));

    result.bHybrid = bHybrid;
    // per section: random-looking stretches that are no picture or archive (offsets inside the section). .NET: every section
    // (resources live in .text); native: data sections, not the resources (installers keep their compressed payload there)
    // and not Qt's compressed MIME table
    QList<QList<QPair<qint64, qint64>>> listRandomBlobs;

    // .NET resources tested one by one: also the small ones (a key, a configuration) that no stretch of 4 KB shows
    QList<HelperNetInfo::RESOURCE> listNetResources;
    const QList<HelperNetInfo::RESOURCE> listEncryptedResources =
        (result.bIsNET && (result.nFileSize <= N_NET_MAX_DEEP_SCAN)) ? HelperNetInfo::encryptedResources(&file, &listNetResources) : QList<HelperNetInfo::RESOURCE>();

    for (const SECTION &section : listReal) {
        const bool bScan = result.bIsNET ? (section.nRawSize >= N_NET_RANDOM_BLOB)
                                         : (!section.bExecute && (section.nRawSize >= N_NATIVE_RANDOM_BLOB) && (section.sName != ".rsrc") && (section.sName != ".qtmimed"));

        listRandomBlobs.append((bScan && !setSkipped.contains(section.nIndex)) ? _randomBlobs(pe.read_array(section.nRawOffset, qMin<qint64>(section.nRawSize, N_RANDOM_SCAN_MAX)))
                                     : QList<QPair<qint64, qint64>>());

        if (result.bIsNET) {
            listRandomBlobs.last() = _withoutTableParts(&pe, listRandomBlobs.last(), section.nRawOffset, qMin<qint64>(section.nRawSize, N_RANDOM_SCAN_MAX), listNetResources);
        }
    }

    for (const SECTION &section : listReal) {
        listCodeTests.append((bTestCode && section.bExecute && (section.nRawSize >= N_ENTROPY_MIN_SIZE) && !setSkipped.contains(section.nIndex)) ? _testCode(&pe, section, listReal) : CODETEST());
    }

    // anti-debug functions the code still calls (judged below, only when all the code is readable)
    const bool bSlotsChecked = bTestCode && !mapAntiDebugSlots.isEmpty();
    QSet<QString> setAntiDebugCalled;

    if (bSlotsChecked) {
        for (quint32 nSlot : _readSlots(&pe, listExamined, mapAntiDebugSlots, result.bIs64, result.nImageBase)) {
            setAntiDebugCalled.insert(mapAntiDebugSlots.value(nSlot));
        }
    }

    // debugger checks and VirtualProtect calls in the code, and what each TLS callback's code reaches
    QList<HelperCodeChecks::SITE> listCodeSites;
    HelperApiHash::BYNUMBER byNumber = {};  // functions looked up by number
    HelperCodeChecks::OBFUSCATION obfuscation = {};
    QList<QStringList> listTlsChecks;  // per callback: the checks its code reaches
    bool bTlsJudged = false;           // every callback is code that could be followed
    QSet<XADDR> setEntryReach;         // code the entry point reaches (for a DLL: DllMain, run when it is loaded)

    if (result.bIsNET && (result.nFileSize <= N_NET_MAX_DEEP_SCAN)) {
        const HelperNetChecks::RESULT checks = HelperNetChecks::find(sFileName, result.nImageBase);
        listCodeSites = checks.listSites;
        setEntryReach = checks.setFirst;
        result.bNetOrdinaryStreams = checks.bOrdinaryStreams;
    }

    if (bTestCode) {
        const HelperCodeChecks::INPUT codeInput = HelperCodeChecks::read(&pe, N_ENTROPY_SAMPLE_MAX);
        listCodeSites = HelperCodeChecks::find(codeInput);
        byNumber = HelperApiHash::lookedUpByNumber(codeInput);
        obfuscation = HelperCodeChecks::obfuscation(codeInput);
        bTlsJudged = !result.listTLSCallbacks.isEmpty();

        if (bHasEntryPoint && result.bIsDll && !listCodeSites.isEmpty()) {
            setEntryReach = HelperCodeChecks::reach(codeInput, result.nEntryPointAddress, N_ENTRY_DEPTH);
        }

        // a callback counts when the checks its code reaches (its own and the functions it calls) are confirmed anti-debug, or
        // when its own code changes memory protection (an unpacking stub). A debug helper or an unconfirmed question deep in
        // ordinary helpers (logging, CHECK failures) means nothing
        for (XADDR nCallback : result.listTLSCallbacks) {
            const QSet<XADDR> setOwn = HelperCodeChecks::reach(codeInput, nCallback, 0);
            const QSet<XADDR> setDeep = HelperCodeChecks::reach(codeInput, nCallback, N_TLS_DEPTH);
            QList<HelperCodeChecks::SITE> listReached;
            QStringList listChecks;

            for (const HelperCodeChecks::SITE &site : listCodeSites) {
                if (site.kind == HelperCodeChecks::KIND_PROTECT) {
                    if (!site.bRuntime && setOwn.contains(site.nAddress)) {
                        listChecks.append(site.sWhat);
                    }
                } else if (setDeep.contains(site.nAddress)) {
                    listReached.append(site);
                }
            }

            const HelperCodeChecks::CONFIRMATION confirmation = HelperCodeChecks::confirm(listReached);

            if (confirmation.level == HelperCodeChecks::LEVEL_CONFIRMED) {
                listChecks = confirmation.listConfirmed + listChecks;
            }

            bTlsJudged = bTlsJudged && !setOwn.isEmpty();
            listTlsChecks.append(listChecks);
        }
    }

    // ======== indicators
    const SECTION *pEntryPointSection = (result.nEntryPointSection != -1) ? &(listReal.at(result.nEntryPointSection)) : nullptr;
    const qint32 nEntryPointBytes = result.baEntryPointBytes.size();
    const XADDR nEntryPointAddress = result.nEntryPointAddress;
    const LOCATION entryPointLocation = (result.nEntryPointOffset != -1) ? LOCATION_DISASM : LOCATION_NONE;

    QString sEntryPointSectionText;

    if (pEntryPointSection) {
        sEntryPointSectionText = QString("%1 (#%2 of %3, %4)")
                                     .arg(_sectionLabel(*pEntryPointSection), QString::number(pEntryPointSection->nIndex), QString::number(nNumberOfSections),
                                          _flagsToString(pEntryPointSection->bRead, pEntryPointSection->bWrite, pEntryPointSection->bExecute));
    }

    // dense because of tables of numbers? Judge the rest
    QList<double> listEntropy;
    QSet<qint32> setTables;       // sections that are only dense because of such tables
    QSet<qint32> setDataInCode;   // code sections whose dense part can only be data

    for (qint32 i = 0; i < nNumberOfSections; i++) {
        const SECTION &section = listReal.at(i);
        double dEntropy = section.dEntropy;

        if (!result.bIsNET && (dEntropy >= D_ENTROPY_MEDIUM) && (section.nRawSize >= N_TABLE_PIECE) && (section.sName != ".rsrc")) {
            const double dRest = _entropyWithoutTables(pe.read_array(section.nRawOffset, qMin(section.nRawSize, N_ENTROPY_SAMPLE_MAX)));

            if ((dRest < D_ENTROPY_MEDIUM) || ((dEntropy >= D_ENTROPY_HIGH) && (dRest < D_ENTROPY_HIGH))) {
                dEntropy = dRest;
                setTables.insert(i);
            }
        }

        listEntropy.append(dEntropy);
    }

    // a program that cannot change its code (not writable, and no function to make it so or to look one up) and starts in
    // ordinary code is not unpacked at run time: what cannot be read there is data
    {
        static const QStringList listChange = {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory", "ZwProtectVirtualMemory", "VirtualAlloc", "VirtualAllocEx", "VirtualAlloc2",
                                               "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory", "WriteProcessMemory", "NtWriteVirtualMemory", "MapViewOfFile", "MapViewOfFileEx",
                                               "CreateFileMappingA", "CreateFileMappingW", "GetProcAddress", "LdrGetProcedureAddress"};

        if (bTestCode && pEntryPointSection && !pEntryPointSection->bWrite && (pEntryPointSection->dEntropy >= D_ENTROPY_HIGH) && (result.nImportFunctions > 20) &&
            (byNumber.nNumbers == 0) && result.listTLSCallbacks.isEmpty() && _presentFunctions(setFunctions, listChange).isEmpty() &&
            _readableAtEntry(&pe, *pEntryPointSection, nEntryPointRVA)) {
            setDataInCode.insert(result.nEntryPointSection);
        }
    }

    const bool bWrapper = result.bIsDll && !result.bIsNET && (result.nImportFunctions > 0) && (result.nImportFunctions <= 20) && _isWrapperDll(&pe, &memoryMap);
    bool bPlainNames = false;

    if (!result.bIsNET && !bWrapper && (result.nImportFunctions <= 20) && (setFunctions.contains("GetProcAddress") || setFunctions.contains("LdrGetProcedureAddress"))) {
        qint64 nExecutable = 0;

        for (const SECTION &section : listReal) {
            nExecutable += section.bExecute ? section.nRawSize : 0;
        }

        bPlainNames = _looksUpPlainNames(&pe, &memoryMap, sFileName, setFunctions, nExecutable);
    }

    file.close();

    // ---- is the code readable at all? The most direct sign of packing, and of its absence
    const SECTION *pPartlyUnreadable = nullptr;
    double dPartlyUnreadable = 0.0;
    QSet<qint32> setUnreadable;  // sections with code that cannot be read, wholly or in part

    if (bTestCode) {
        qint64 nCodeSize = 0;
        qint32 nTested = 0;
        bool bAllReadable = true;
        bool bVirtualCode = false;
        QStringList listUnreadable;
        QStringList listAllTests;
        const SECTION *pUnreadable = nullptr;
        const SECTION *pPartly = nullptr;
        double dPartly = 0.0;
        qint32 nMostCalls = 0;
        bool bKeyFound = false;
        bool bTextCode = false;

        for (qint32 i = 0; i < listReal.count(); i++) {
            const SECTION &section = listReal.at(i);

            if (!section.bExecute) {
                continue;
            }

            nCodeSize += section.nRawSize;
            // .textbss: room the Visual C++ linker keeps for incremental linking
            bVirtualCode = bVirtualCode || ((section.nRawSize == 0) && (section.nVirtualSize > 0x1000) && (section.sName != ".textbss"));

            if (section.nRawSize < N_ENTROPY_MIN_SIZE) {
                continue;
            }

            const CODETEST &test = listCodeTests.at(i);
            listAllTests.append(setDataInCode.contains(i) ? QString("%1: most of them near the entry point, the rest is data").arg(_sectionLabel(section))
                                                          : QString("%1: %2 of %3").arg(_sectionLabel(section)).arg(test.nGood).arg(test.nCalls));

            if (test.bText || test.nKey || !test.baLongKey.isEmpty()) {
                setUnreadable.insert(i);
            }

            if (test.bText) {
                bTextCode = true;
                _addIndicator(&result, "code_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, 50, "Code is not readable",
                              QString("%1: letters instead of machine code").arg(_sectionLabel(section)), LOCATION_HEX, section.nRawOffset, section.nRawSize);
                continue;
            }

            if (test.nKey) {
                // the key is known: no need to judge this section by its calls
                bKeyFound = true;
                _addIndicator(&result, "code_one_byte_key", CATEGORY_PACKING, SEVERITY_HIGH, 50, "Code is encrypted with one byte",
                              QString("%1: decoded with %2 0x%3, its call instructions lead to %4 places in the program's own code")
                                  .arg(_sectionLabel(section), test.bKeyIsAdd ? QString("sub") : QString("xor"), QString::number(test.nKey, 16).toUpper().rightJustified(2, QChar('0')))
                                  .arg(test.nKeyTargets),
                              LOCATION_HEX, section.nRawOffset, section.nRawSize);
                continue;
            }

            if (!test.baLongKey.isEmpty()) {
                bKeyFound = true;
                _addIndicator(&result, "code_long_key", CATEGORY_PACKING, SEVERITY_HIGH, 50, QString("Code is encrypted with a %1-byte key").arg(test.baLongKey.size()),
                              QString("%1: decoded with xor %2 (repeating, from the start of the section), its call instructions lead to %3 places in the "
                                      "program's own code")
                                  .arg(_sectionLabel(section), QString(test.baLongKey.toHex(' ').toUpper()))
                                  .arg(test.nKeyTargets),
                              LOCATION_HEX, section.nRawOffset, section.nRawSize);
                continue;
            }

            const bool bPartly = ((test.nRandomPieces >= 3) && (test.nRandomPieces >= D_CODE_PARTLY_UNREADABLE * test.nPieces)) ||
                                 ((test.nDensePieces >= 4) && (test.denseShare() >= D_CODE_PARTLY_RANDOM)) ||
                                 ((test.nDensePieces >= 2) && (test.denseShare() >= D_CODE_PARTLY_UNREADABLE));

            if (bPartly && !setDataInCode.contains(i)) {
                setUnreadable.insert(i);
            }

            if (test.nCalls < N_CODE_MIN_CALLS) {
                if (bPartly && (test.randomShare() > dPartly)) {
                    dPartly = test.randomShare();
                    pPartly = &section;
                }

                continue;
            }

            nTested++;

            if (setDataInCode.contains(i)) {
                continue;
            }

            bAllReadable = bAllReadable && (test.share() >= D_CODE_READABLE) && (listEntropy.at(i) < D_ENTROPY_HIGH) && !bPartly;

            if (bPartly && (test.share() >= D_CODE_UNREADABLE) && (test.randomShare() > dPartly)) {
                dPartly = test.randomShare();
                pPartly = &section;
            }

            if ((test.share() < D_CODE_UNREADABLE) && (listEntropy.at(i) >= D_ENTROPY_HIGH)) {
                setUnreadable.insert(i);
                listUnreadable.append(QString("%1: %2 of %3 call instructions lead into the program's own code").arg(_sectionLabel(section)).arg(test.nGood).arg(test.nCalls));

                if (test.nCalls > nMostCalls) {
                    nMostCalls = test.nCalls;
                    pUnreadable = &section;
                }
            }
        }

        result.bCodeUnreadable = bKeyFound || bTextCode || (pUnreadable != nullptr);
        pPartlyUnreadable = pUnreadable ? nullptr : pPartly;
        dPartlyUnreadable = dPartly;
        result.bCodeReadable = (nTested > 0) && bAllReadable && !bVirtualCode && !bKeyFound && !pPartly;
        result.bNoCode = result.bIsDll && (nCodeSize < 0x1000) && !bVirtualCode;

        if (!listAllTests.isEmpty()) {
            _addIndicator(&result, "code_test", CATEGORY_INFO, SEVERITY_INFO, 0,
                          result.bCodeUnreadable ? "Code test: not readable" : (result.bCodeReadable ? "Code test: readable" : "Code test: unclear"),
                          QString("Call instructions that lead into the program's own code: %1").arg(listAllTests.join(", ")));
        }

        if (pUnreadable) {
            _addIndicator(&result, "code_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, (nMostCalls >= 40) ? 50 : 30, "Code is not readable",
                          listUnreadable.join("; ") + " (ordinary code: most of them): the code is compressed or encrypted", LOCATION_HEX, pUnreadable->nRawOffset,
                          pUnreadable->nRawSize);
        }
    }

    if (pPartlyUnreadable) {
        _addIndicator(&result, "code_partly_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, 30, "Part of the code is not readable",
                      QString("%1: about %2% of it holds no machine code (ordinary programs: tables, rarely more than a quarter): encrypted or protected code")
                          .arg(_sectionLabel(*pPartlyUnreadable))
                          .arg(qRound(dPartlyUnreadable * 100)),
                      LOCATION_HEX, pPartlyUnreadable->nRawOffset, pPartlyUnreadable->nRawSize);
    }

    // the program itself is plainly readable: dense parts are its data (pictures, tables, compressed resources)
    const bool bOrdinaryNet = result.bIsNET && (result.nNetTypes >= 10) && ((result.nNetObfuscatedNames * 10 < result.nNetTypes) || (result.nNetObfuscatedNames * 50 < nNetNamesExamined));
    const bool bPlainProgram = result.bCodeReadable || result.bNoCode || bOrdinaryNet;

    // code of another processor (ARM64) is not tested; when none of it is dense, the dense parts are data as well
    const bool bOtherMachine = !result.bIsNET && !bHybrid && (nMachine != 0x014C) && (nMachine != 0x8664) && (result.nEntryPointSection >= 0) &&
                               listReal.at(result.nEntryPointSection).bExecute &&
                               std::none_of(listReal.cbegin(), listReal.cend(), [](const SECTION &section) { return section.bExecute && (section.dEntropy >= D_ENTROPY_HIGH); });

    // ---- PACKING: section entropy
    QList<qint32> listPendingCodeEntropy;  // executable sections with entropy 6.5..7.0, decided at the end
    double dMaxSectionEntropy = -1;

    for (qint32 i = 0; i < nNumberOfSections; i++) {
        const SECTION &section = listReal.at(i);

        if ((section.dEntropy < 0) || (section.nRawSize < N_ENTROPY_MIN_SIZE)) {
            continue;
        }

        bool bIsResources = (section.sName == ".rsrc");

        if (!bIsResources) {
            dMaxSectionEntropy = qMax(dMaxSectionEntropy, listEntropy.at(i));
        }

        QString sDetails = QString("%1: %2, entropy %3, %4")
                               .arg(_sectionLabel(section), _rawRangeToString(section), _entropyToString(section.dEntropy),
                                    _flagsToString(section.bRead, section.bWrite, section.bExecute));

        if (bIsResources) {
            if ((section.dEntropy >= D_ENTROPY_RESOURCES) && (section.nRawSize >= 0x40000)) {
                _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 8, QString("High entropy resources (%1)").arg(_sectionLabel(section)),
                              sDetails + ", resources are compressed or encrypted", LOCATION_HEX, section.nRawOffset, section.nRawSize);
            }
        } else if (result.bIsNET && (section.dEntropy >= D_ENTROPY_HIGH) && (section.nRawSize >= N_NET_RANDOM_BLOB) &&
                   (_largestBlob(listRandomBlobs.at(i)) < N_NET_RANDOM_BLOB)) {
            result.listDenseNotRandom.append(section.sName);
            _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_LOW, 3, QString("Dense data: %1").arg(_sectionLabel(section)),
                          sDetails + ", pictures, archives or tables: nothing in it looks encrypted", LOCATION_HEX, section.nRawOffset, section.nRawSize);
        } else if (setDataInCode.contains(i) || (setTables.contains(i) && (section.dEntropy >= D_ENTROPY_HIGH))) {
            result.listDenseNotRandom.append(section.sName);
            _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_LOW, 3, QString("Dense data: %1").arg(_sectionLabel(section)),
                          sDetails + (setDataInCode.contains(i) ? ", compressed or encrypted data next to the code: the program cannot change its code" : ", tables of numbers"),
                          LOCATION_HEX, section.nRawOffset, section.nRawSize);
        } else if (setTables.contains(i)) {
            continue;
        } else if (section.dEntropy >= D_ENTROPY_HIGH) {
            bool bBig = (section.nRawSize >= 0x1000);
            // readable code next to dense data: tables, pictures or a payload, but the program itself is not packed
            const bool bOnlyData = (bPlainProgram || bOtherMachine) && (!section.bExecute || result.bIsNET);
            _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, (bBig && !bOnlyData) ? SEVERITY_HIGH : SEVERITY_MEDIUM,
                          (bBig && !bOnlyData) ? 20 : ((bOnlyData && (section.dEntropy >= 7.8)) ? 15 : 10),
                          QString("High entropy: %1").arg(_sectionLabel(section)), sDetails + ", compressed or encrypted data", LOCATION_HEX, section.nRawOffset,
                          section.nRawSize);
        } else if (section.dEntropy >= D_ENTROPY_MEDIUM) {
            if (section.bExecute || (section.nCharacteristics & N_SCN_CNT_CODE)) {
                // plain 32-bit x86 compiler output is denser than x64 and commonly reaches 6.5..6.7: start at 6.75
                if (section.dEntropy >= 6.75) {
                    listPendingCodeEntropy.append(i);
                }
            } else if ((section.sName != ".reloc") && (section.sName != ".pdata")) {  // lists of addresses: dense by nature
                _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, result.bCodeReadable ? SEVERITY_LOW : SEVERITY_MEDIUM, result.bCodeReadable ? 3 : 10,
                              QString("Elevated entropy: %1").arg(_sectionLabel(section)), sDetails, LOCATION_HEX, section.nRawOffset, section.nRawSize);
            }
        }
    }

    // ---- OBFUSCATION: a long random-looking stretch in the data of a native program (a payload it decrypts itself)
    if (!result.bIsNET) {
        QStringList listData;
        qint64 nDataOffset = -1;
        qint64 nDataSize = 0;

        for (qint32 i = 0; i < nNumberOfSections; i++) {
            qint64 nBlobOffset = 0;
            const qint64 nBlob = _largestBlob(listRandomBlobs.at(i), &nBlobOffset);

            if (nBlob >= N_NATIVE_RANDOM_BLOB) {
                const SECTION &section = listReal.at(i);
                listData.append(QString("%1: %2 KB at %3").arg(_sectionLabel(section)).arg(nBlob / 1024).arg(_hex(section.nRawOffset + nBlobOffset)));

                if (nBlob > nDataSize) {
                    nDataOffset = section.nRawOffset + nBlobOffset;
                    nDataSize = nBlob;
                }
            }
        }

        if (!listData.isEmpty()) {
            _addIndicator(&result, "encrypted_data", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 10, "Encrypted or compressed data",
                          QString("Random-looking data that is no picture, archive or table: %1. A payload the program decrypts or unpacks itself")
                              .arg(listData.join(", ")),
                          LOCATION_HEX, nDataOffset, nDataSize);
        }
    }

    if ((nNumberOfSections >= 1) && (nNumberOfSections <= 2) && (dMaxSectionEntropy >= D_ENTROPY_HIGH)) {
        _addIndicator(&result, "few_sections_high_entropy", CATEGORY_PACKING, SEVERITY_HIGH, 10, "Few sections, high entropy",
                      QString("%1 section(s) only, max section entropy %2").arg(nNumberOfSections).arg(_entropyToString(dMaxSectionEntropy)));
    }

    // ---- encrypted data in resources
    if (!listRandomResources.isEmpty()) {
        _addIndicator(&result, "encrypted_resources", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, "Encrypted data in resources",
                      QString("Random-looking and no known format: %1%2").arg(QStringList(listRandomResources.mid(0, 4)).join(", "), (listRandomResources.count() > 4) ? QString(", ...") : QString()),
                      LOCATION_HEX, nRandomOffset, nRandomSize);
    }

    // ---- PACKING: whole-file entropy
    {
        bool bOverlayExcluded = (result.nOverlayOffset > 0) && (result.nOverlaySize * 10 > nFileSize);
        QString sDetails = bOverlayExcluded ? QString("Image entropy %1 (0x0..%2, overlay excluded), whole file %3")
                                                  .arg(_entropyToString(dImageEntropy), _hex(result.nOverlayOffset), _entropyToString(result.dFileEntropy))
                                            : QString("Whole file entropy %1 over %2 bytes").arg(_entropyToString(result.dFileEntropy), _hex(nFileSize));

        const bool bOnlyTables = !setTables.isEmpty() && (dMaxSectionEntropy < D_ENTROPY_HIGH);

        if ((bPlainProgram || bOnlyTables) && (dImageEntropy >= 6.8)) {
            // the average comes from data (pictures, compressed resources): the sections have their own rows
            _addIndicator(&result, "high_file_entropy", CATEGORY_PACKING, SEVERITY_LOW, (dImageEntropy >= 7.2) ? 6 : 3, "Elevated file entropy", sDetails + (bPlainProgram ? "; from data, the program itself is readable" : "; from tables of numbers"));
        } else if (dImageEntropy >= 7.2) {
            _addIndicator(&result, "high_file_entropy", CATEGORY_PACKING, SEVERITY_HIGH, 15, "High file entropy", sDetails);
        } else if (dImageEntropy >= 6.8) {
            _addIndicator(&result, "high_file_entropy", CATEGORY_PACKING, SEVERITY_MEDIUM, 8, "Elevated file entropy", sDetails);
        }
    }

    // a driver's INIT section runs once and is discarded; it holds the entry point, and older ones are writable as well
    auto isDriverInit = [bNative](const SECTION &section) { return bNative && (section.sName == "INIT") && (section.nCharacteristics & 0x02000000); };

    // ---- PACKING: entry point placement
    if (bHasEntryPoint) {
        QString sEntryPointText = QString("EP RVA %1 (VA %2)").arg(_hex(nEntryPointRVA), _hex(nEntryPointAddress));

        if (!pEntryPointSection) {
            QString sWhere = ((qint64)nEntryPointRVA < nHeadersSize) ? QString("inside the PE headers (SizeOfHeaders %1)").arg(_hex(nHeadersSize))
                                                                     : QString("outside every section");
            _addIndicator(&result, "ep_outside_sections", CATEGORY_PACKING, SEVERITY_HIGH, 15, "EP outside sections", QString("%1 is %2").arg(sEntryPointText, sWhere),
                          entryPointLocation, result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
        } else {
            qint32 nFirstCodeSection = -1;

            for (qint32 i = 0; i < nNumberOfSections; i++) {
                if ((listReal.at(i).sName != ".textbss") && (listReal.at(i).bExecute || (listReal.at(i).nCharacteristics & N_SCN_CNT_CODE))) {
                    nFirstCodeSection = i;
                    break;
                }
            }

            bool bEntryPointExecutable = pEntryPointSection->bExecute || (pEntryPointSection->nCharacteristics & N_SCN_CNT_CODE);

            if ((nNumberOfSections >= 2) && (result.nEntryPointSection == nNumberOfSections - 1)) {
                _addIndicator(&result, "ep_last_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 12, "EP in last section",
                              QString("%1 in %2").arg(sEntryPointText, sEntryPointSectionText), entryPointLocation, result.nEntryPointOffset, nEntryPointBytes,
                              nEntryPointAddress);
            }

            if (!bEntryPointExecutable) {
                _addIndicator(&result, "ep_not_executable", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, "EP in non-executable section",
                              QString("%1 in %2, section has neither MEM_EXECUTE nor CNT_CODE").arg(sEntryPointText, sEntryPointSectionText), entryPointLocation,
                              result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
            } else if ((nFirstCodeSection != -1) && (nFirstCodeSection != result.nEntryPointSection) && (pEntryPointSection->sName != ".itext") && !isDriverInit(*pEntryPointSection) && !bHybrid) {
                _addIndicator(&result, "ep_not_first_code_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 8, "EP not in first code section",
                              QString("%1 in %2, first code section is %3").arg(sEntryPointText, sEntryPointSectionText, _sectionLabel(listReal.at(nFirstCodeSection))),
                              entryPointLocation, result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
            }

            if (pEntryPointSection->bWrite && pEntryPointSection->bExecute && !isDriverInit(*pEntryPointSection)) {
                _addIndicator(&result, "ep_rwx_section", CATEGORY_PACKING, SEVERITY_HIGH, 15, "EP in RWX section",
                              QString("%1 in %2, characteristics %3").arg(sEntryPointText, sEntryPointSectionText, _hex(pEntryPointSection->nCharacteristics)),
                              entryPointLocation, result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
            } else if ((pEntryPointSection->bWrite) && !isDriverInit(*pEntryPointSection)) {
                _addIndicator(&result, "ep_writable_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, "EP in writable section",
                              QString("%1 in %2, characteristics %3").arg(sEntryPointText, sEntryPointSectionText, _hex(pEntryPointSection->nCharacteristics)),
                              entryPointLocation, result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
            }
        }

        // ---- PACKING: stub patterns at EP
        if (nEntryPointBytes > 0) {
            const quint8 *pBytes = (const quint8 *)result.baEntryPointBytes.constData();
            QStringList listPatterns;
            qint32 nStubWeight = 0;

            if (!result.bIs64 && (nEntryPointBytes >= 2) && (pBytes[0] == 0x9C) && (pBytes[1] == 0x60)) {
                listPatterns.append("PUSHFD; PUSHAD (9C 60)");
                nStubWeight = qMax(nStubWeight, 15);
            } else if (!result.bIs64 && (pBytes[0] == 0x60)) {
                listPatterns.append("PUSHAD (60)");
                nStubWeight = qMax(nStubWeight, 15);
            }

            if ((nEntryPointBytes >= 5) && (pBytes[0] == 0xE8) && (pBytes[1] == 0x00) && (pBytes[2] == 0x00) && (pBytes[3] == 0x00) && (pBytes[4] == 0x00)) {
                listPatterns.append("CALL $+5 (E8 00 00 00 00)");
                nStubWeight = qMax(nStubWeight, 10);
            }

            if (!result.bIs64 && (nEntryPointBytes >= 6) && (pBytes[0] == 0x68) && (pBytes[5] == 0xC3)) {
                listPatterns.append("PUSH imm32; RET (68 .. .. .. .. C3)");
                nStubWeight = qMax(nStubWeight, 10);
            }

            if (!result.bIs64 && (pBytes[0] == 0xEA)) {
                listPatterns.append("JMP FAR (EA)");
                nStubWeight = qMax(nStubWeight, 10);
            }

            if ((nEntryPointBytes >= 5) && (pBytes[0] == 0xE9) && pEntryPointSection) {
                qint32 nRel = (qint32)((quint32)pBytes[1] | ((quint32)pBytes[2] << 8) | ((quint32)pBytes[3] << 16) | ((quint32)pBytes[4] << 24));
                qint64 nTarget = (qint64)nEntryPointRVA + 5 + nRel;
                qint64 nStart = pEntryPointSection->nRVA;
                qint64 nSpan = qMax<qint64>(pEntryPointSection->nVirtualSize, listHeaders.at(pEntryPointSection->nIndex).SizeOfRawData);

                if ((nTarget < nStart) || (nTarget >= nStart + nSpan)) {
                    listPatterns.append(QString("JMP rel32 to RVA %1 outside the EP section").arg(_hex((quint64)qMax<qint64>(nTarget, 0))));
                    nStubWeight = qMax(nStubWeight, 8);
                }
            }

            if (!listPatterns.isEmpty()) {
                _addIndicator(&result, "ep_stub_pattern", CATEGORY_PACKING, (nStubWeight >= 15) ? SEVERITY_HIGH : SEVERITY_MEDIUM, nStubWeight, "Unpacking stub at EP",
                              QString("At EP offset %1: %2; bytes %3")
                                  .arg(_hex(result.nEntryPointOffset), listPatterns.join(", "),
                                       QString::fromLatin1(result.baEntryPointBytes.left(8).toHex(' ').toUpper())),
                              LOCATION_DISASM, result.nEntryPointOffset, nEntryPointBytes, nEntryPointAddress);
            }
        }
    }

    // ---- PACKING: section layout
    {
        QStringList listRWX;
        bool bSmallRWX = true;
        qint32 nFirstRWX = -1;
        QStringList listUnusual;
        QStringList listPackerNames;

        for (qint32 i = 0; i < nNumberOfSections; i++) {
            const SECTION &section = listReal.at(i);
            const XPE_DEF::IMAGE_SECTION_HEADER &header = listHeaders.at(i);

            // one empty page: too small to unpack a program into
            bSmallRWX = bSmallRWX && (!(section.bWrite && section.bExecute) || ((section.nRawSize == 0) && (section.nVirtualSize <= 0x1000)));

            if (section.bWrite && section.bExecute && (section.sName != ".textbss") && !isDriverInit(section)) {
                listRWX.append(QString("%1 (%2)").arg(_sectionLabel(section), _hex(section.nCharacteristics)));

                if ((nFirstRWX == -1) && (section.nRawSize > 0)) {
                    nFirstRWX = i;
                }
            }

            const QString sPacker = _packerOfSectionName(section.sName);

            if (!sPacker.isEmpty()) {
                listPackerNames.append(section.sName);
                result.sPackerOfSections = result.sPackerOfSections.isEmpty() ? sPacker : result.sPackerOfSections;
            } else if (section.bIsUnusualName && !listUnusual.contains(_sectionLabel(section))) {
                listUnusual.append(_sectionLabel(section));
            }

            // virtual-only section
            if ((header.SizeOfRawData == 0) && (section.nVirtualSize > 0x1000)) {
                QString sDetails = QString("%1: RVA %2, virtual size %3, no raw data, %4")
                                       .arg(_sectionLabel(section), _hex(section.nRVA), _hex(section.nVirtualSize),
                                            _flagsToString(section.bRead, section.bWrite, section.bExecute));

                if (section.bExecute && (section.sName != ".textbss")) {
                    _addIndicator(&result, "virtual_only_section", CATEGORY_PACKING, SEVERITY_HIGH, 15, QString("Virtual-only code section: %1").arg(_sectionLabel(section)),
                                  sDetails + ", filled at run time (unpacking target)");
                } else if (section.bWrite && !_isBssLikeName(section.sName)) {  // read-only and empty: stays empty
                    _addIndicator(&result, "virtual_only_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 8, QString("Virtual-only section: %1").arg(_sectionLabel(section)),
                                  sDetails);
                }
            } else if ((section.nRawSize > 0) && (section.nVirtualSize > section.nRawSize * 4) && (section.nVirtualSize >= 0x10000)) {
                // raw much smaller than virtual
                if (section.bExecute || !_isBssLikeName(section.sName)) {
                    _addIndicator(&result, "raw_smaller_than_virtual", CATEGORY_PACKING, section.bExecute ? SEVERITY_MEDIUM : SEVERITY_LOW, section.bExecute ? 10 : 5,
                                  QString("Raw << virtual: %1").arg(_sectionLabel(section)),
                                  QString("%1: %2, virtual size %3 (%4x raw)")
                                      .arg(_sectionLabel(section), _rawRangeToString(section), _hex(section.nVirtualSize),
                                           QString::number(section.nVirtualSize / section.nRawSize)),
                                  LOCATION_HEX, section.nRawOffset, section.nRawSize);
                }
            }
        }

        if ((nNumberOfSections > 0) && (listHeaders.at(0).SizeOfRawData == 0) && (listReal.at(0).sName != ".textbss")) {
            _addIndicator(&result, "first_section_empty", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, "Empty first section",
                          QString("%1: RVA %2, virtual size %3, SizeOfRawData 0")
                              .arg(_sectionLabel(listReal.at(0)), _hex(listReal.at(0).nRVA), _hex(listReal.at(0).nVirtualSize)));
        }

        if (!listRWX.isEmpty()) {
            if (nFirstRWX != -1) {
                _addIndicator(&result, "rwx_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, "RWX section", QString("Writable + executable: %1").arg(listRWX.join(", ")),
                              LOCATION_HEX, listReal.at(nFirstRWX).nRawOffset, listReal.at(nFirstRWX).nRawSize);
            } else {
                _addIndicator(&result, "rwx_section", CATEGORY_PACKING, bSmallRWX ? SEVERITY_LOW : SEVERITY_MEDIUM, bSmallRWX ? 3 : 10, "RWX section",
                              QString("Writable + executable: %1").arg(listRWX.join(", ")));
            }
        }

        if (!listPackerNames.isEmpty()) {
            _addIndicator(&result, "packer_section_names", CATEGORY_PACKING, SEVERITY_MEDIUM, 15, QString("Section names of %1").arg(result.sPackerOfSections),
                          listPackerNames.join(", "));
        }

        if (!listUnusual.isEmpty() && !bHybrid) {
            _addIndicator(&result, "unusual_section_names", CATEGORY_PACKING, SEVERITY_LOW, 6, "Unusual section names",
                          QString("Not emitted by common compilers: %1").arg(listUnusual.join(", ")));
        }
    }

    // ---- PACKING / OBFUSCATION: imports
    bool bHasLoadLibrary = setFunctions.contains("LoadLibraryA") || setFunctions.contains("LoadLibraryW") || setFunctions.contains("LoadLibraryExA") ||
                           setFunctions.contains("LoadLibraryExW") || setFunctions.contains("LdrLoadDll");
    bool bHasGetModuleHandle = setFunctions.contains("GetModuleHandleA") || setFunctions.contains("GetModuleHandleW");
    bool bHasGetProcAddress = setFunctions.contains("GetProcAddress") || setFunctions.contains("LdrGetProcedureAddress");

    if (!result.bIsNET) {
        bool bLoader = bHasLoadLibrary || (bHasGetModuleHandle && (result.nImportFunctions <= 4));
        bool bRebuilt = false;

        if (bLoader && bHasGetProcAddress && (result.nImportFunctions <= 32) && (nOtherFunctions <= result.nImportLibraries + 1)) {
            bRebuilt = true;
            _addIndicator(&result, "imports_rebuilt", CATEGORY_PACKING, SEVERITY_HIGH, 20, "Imports rebuilt at run time",
                          QString("Only %1 function(s) from %2 librar(y/ies), loader set: %3")
                              .arg(result.nImportFunctions)
                              .arg(result.nImportLibraries)
                              .arg(_presentFunctions(setFunctions, {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll", "GetModuleHandleA",
                                                                    "GetModuleHandleW", "GetProcAddress", "LdrGetProcedureAddress", "VirtualProtect", "VirtualAlloc",
                                                                    "VirtualFree"})
                                       .join(", ")));
        }

        bool bResourceOnlyDll = result.bIsDll && (!bHasEntryPoint || result.bNoCode);

        if ((result.nImportFunctions == 0) && !bResourceOnlyDll) {
            // kernel modules and bare helper DLLs with readable code simply call nothing
            const bool bUsual = result.bCodeReadable || bNative;
            _addIndicator(&result, "no_imports", CATEGORY_PACKING, bUsual ? SEVERITY_LOW : SEVERITY_HIGH, result.bCodeReadable ? 5 : (bNative ? 8 : 15), "No imports",
                          bNative ? "The import table is empty or invalid: usual for firmware, not for a driver"
                                  : "The import table is empty or invalid: APIs are resolved manually at run time");
        } else if (!bRebuilt && !result.bNoCode && (result.nImportFunctions > 0) && (result.nImportFunctions <= 5)) {
            QStringList listFunctions = setFunctions.values();
            listFunctions.sort();

            // functions looked up by number are missing from the imports for that reason
            const bool bExplained = result.bCodeReadable && (byNumber.nNumbers >= 3);

            _addIndicator(&result, "few_imports", CATEGORY_PACKING, bExplained ? SEVERITY_LOW : SEVERITY_MEDIUM, bExplained ? 0 : 10, "Very few imports",
                          QString("%1 function(s) from %2 librar(y/ies): %3%4")
                              .arg(result.nImportFunctions)
                              .arg(result.nImportLibraries)
                              .arg(listFunctions.join(", "), bExplained ? QString(" (others are looked up by number)") : QString()));
        }

        if (bHasGetProcAddress && (result.nImportFunctions <= 20)) {
            _addIndicator(&result, "dynamic_api_resolution", CATEGORY_OBFUSCATION, (bWrapper || bPlainNames) ? SEVERITY_LOW : SEVERITY_MEDIUM, (bWrapper || bPlainNames) ? 3 : 10, "Dynamic API resolution",
                          QString("GetProcAddress imported with only %1 static import(s)%2")
                              .arg(result.nImportFunctions)
                              .arg(bWrapper ? QString(": passes its own functions on to another DLL") : (bPlainNames ? QString(": by plain names, nothing hidden") : QString())));
        }
    }

    // ---- PACKING: overlay
    if (result.nOverlayOffset != -1) {
        if (!result.bOverlayIsSignature && (result.nOverlaySize >= 0x1000) && (dOverlayEntropy >= D_ENTROPY_HIGH)) {
            // a WiX setup: the files it installs
            const bool bSetup = bPlainProgram && std::any_of(listReal.cbegin(), listReal.cend(), [](const SECTION &section) { return section.sName == ".wixburn"; });
            bool bVeryHigh = (dOverlayEntropy >= D_ENTROPY_RESOURCES) && !bSetup && !result.bOverlayIsZip;
            _addIndicator(&result, "overlay_high_entropy", CATEGORY_PACKING, bVeryHigh ? SEVERITY_MEDIUM : SEVERITY_LOW, bVeryHigh ? 8 : 4, "High entropy overlay",
                          QString("Overlay: raw %1..%2, entropy %3, %4")
                              .arg(_hex(result.nOverlayOffset), _hex(result.nOverlayOffset + result.nOverlaySize), _entropyToString(dOverlayEntropy),
                                   result.bOverlayIsZip ? "a ZIP archive" : "compressed/encrypted payload appended to the image"),
                          LOCATION_HEX, result.nOverlayOffset, result.nOverlaySize);
        }
    }

    // ---- executable sections with entropy 6.5..7.0: packed-image part or obfuscated code
    if (!listPendingCodeEntropy.isEmpty()) {
        qint32 nPackingSoFar = 0;

        for (qint32 i = 0; i < result.listIndicators.count(); i++) {
            if (result.listIndicators.at(i).category == CATEGORY_PACKING) {
                nPackingSoFar += result.listIndicators.at(i).nWeight;
            }
        }

        for (qint32 i = 0; i < listPendingCodeEntropy.count(); i++) {
            const SECTION &section = listReal.at(listPendingCodeEntropy.at(i));
            QString sDetails = QString("%1: %2, entropy %3, %4")
                                   .arg(_sectionLabel(section), _rawRangeToString(section), _entropyToString(section.dEntropy),
                                        _flagsToString(section.bRead, section.bWrite, section.bExecute));

            if (result.bCodeReadable || result.bIsNET) {
                continue;  // dense but ordinary code (long constants, vector code); .NET sections hold no machine code
            }

            if (nPackingSoFar >= 20) {
                _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, QString("Elevated entropy: %1").arg(_sectionLabel(section)), sDetails,
                              LOCATION_HEX, section.nRawOffset, section.nRawSize);
            } else {
                _addIndicator(&result, "code_entropy_elevated", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 8, QString("Dense code: %1").arg(_sectionLabel(section)),
                              sDetails + " (normal compiled code is about 5.5..6.7): possibly encrypted or obfuscated code", LOCATION_HEX, section.nRawOffset,
                              section.nRawSize);
            }
        }
    }

    // ---- OBFUSCATION: strings
    if ((nRawSectionsSize > 32 * 1024) && (result.dStringDensity < 0.5)) {
        bool bVeryLow = (result.dStringDensity < 0.1);
        // with readable code (or in .NET files, whose texts are UTF-16) it only means a program with little text
        // and it proves nothing alone: it only counts beside code that cannot be read
        const bool bWeak = result.bCodeReadable || result.bIsNET || result.bNoCode || (!result.bCodeUnreadable && !pPartlyUnreadable);
        _addIndicator(&result, "low_string_density", CATEGORY_OBFUSCATION, bWeak ? SEVERITY_LOW : (bVeryLow ? SEVERITY_HIGH : SEVERITY_MEDIUM), bWeak ? 4 : (bVeryLow ? 15 : 10),
                      "Very few strings",
                      QString(bWeak ? "%1 string(s) in %2 KiB of section data (%3 per KiB)" : "%1 string(s) in %2 KiB of section data (%3 per KiB): strings are encrypted or packed")
                          .arg(result.nStringCount)
                          .arg(nRawSectionsSize / 1024)
                          .arg(QString::number(result.dStringDensity, 'f', 2)));
    }

    // ---- OBFUSCATION: decryption/decompression APIs
    {
        QStringList listCrypt = _presentFunctions(setFunctions, {"CryptDecrypt", "RtlDecompressBuffer"});

        if (!listCrypt.isEmpty()) {
            _addIndicator(&result, "decryption_apis", CATEGORY_OBFUSCATION, SEVERITY_LOW, 5, "Run-time decryption APIs", QString("Imports %1").arg(listCrypt.join(", ")));
        }
    }

    // ---- OBFUSCATION: .NET
    if (result.bIsNET) {
        if ((result.nNetObfuscatedNames > 0) && (nNetNamesExamined > 0)) {
            double dRatio = (double)result.nNetObfuscatedNames / (double)nNetNamesExamined;
            QString sDetails = QString("%1 of %2 type/method/field names look obfuscated (%3%), %4 TypeDef rows; e.g. %5")
                                   .arg(result.nNetObfuscatedNames)
                                   .arg(nNetNamesExamined)
                                   .arg(QString::number(dRatio * 100.0, 'f', 0))
                                   .arg(result.nNetTypes)
                                   .arg(result.listNetSampleNames.join(", "));

            // a real obfuscator renames a large share of the names; a few short odd ones (x, y, a loop counter) in an
            // otherwise normal library are not obfuscation and only make a quiet "odd names" note
            if ((result.nNetObfuscatedNames >= 5) && (dRatio >= 0.25)) {
                _addIndicator(&result, "net_obfuscated_names", CATEGORY_OBFUSCATION, SEVERITY_HIGH, 25, "Obfuscated .NET names", sDetails);
            } else if ((result.nNetObfuscatedNames >= 5) && (dRatio >= 0.15)) {
                _addIndicator(&result, "net_obfuscated_names", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 15, "Obfuscated .NET names", sDetails);
            } else if (result.nNetObfuscatedNames >= 3) {
                _addIndicator(&result, "net_obfuscated_names", CATEGORY_OBFUSCATION, SEVERITY_LOW, 6, "Some odd .NET names", sDetails);
            }
        }

        // string decryptors: the quick checks above cannot see them; the same test the decryption step uses, nothing evaluated
        HelperCil::SCAN decryptors = (result.nFileSize <= N_NET_MAX_DEEP_SCAN) ? HelperCil::scanDecryptorCalls(sFileName) : HelperCil::SCAN();

        if (decryptors.bIsValid && (decryptors.nSites > 0)) {
            QStringList listCounts;

            for (const QString &sDecryptor : decryptors.listDecryptors) {
                listCounts.append(QString("%1 (%2)").arg(sDecryptor).arg(decryptors.mapDecryptors.value(sDecryptor)));
            }

            QString sDetails = QString("%1%2 call(s) pass constants to string decryptors: %3")
                                   .arg(decryptors.bCapped ? QString("at least ") : QString())
                                   .arg(decryptors.nSites)
                                   .arg(QStringList(listCounts.mid(0, 6)).join(", ") + ((listCounts.count() > 6) ? QString(", ...") : QString()));

            // the same title at every count, so a run that leaves a few calls shows the sign as "still there"
            if (decryptors.nSites >= 10) {
                _addIndicator(&result, "net_string_decryptors", CATEGORY_OBFUSCATION, SEVERITY_HIGH, 25, "Encrypted .NET strings", sDetails);
            } else if (decryptors.nSites >= 3) {
                _addIndicator(&result, "net_string_decryptors", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 15, "Encrypted .NET strings", sDetails);
            } else {
                _addIndicator(&result, "net_string_decryptors", CATEGORY_OBFUSCATION, SEVERITY_LOW, 6, "Encrypted .NET strings", sDetails);
            }
        }

        QStringList listHigh;
        qint64 nFirstHighOffset = -1;
        qint64 nFirstHighSize = 0;

        for (qint32 i = 0; i < nNumberOfSections; i++) {
            const SECTION &section = listReal.at(i);

            // in a ReadyToRun image the executable section is precompiled native code: dense by nature, not encrypted.
            // Other sections (and the per-resource check below) are still judged, so a real encrypted payload is reported
            if (bNetReadyToRun && section.bExecute) {
                continue;
            }

            const bool bLoose = (_largestBlob(listRandomBlobs.at(i)) >= N_NET_RANDOM_BLOB);

            // dense resources without a random-looking stretch (icons, the compiler's profile data in Microsoft's libraries):
            // the other sections have this test above, .rsrc has a branch of its own there
            if (!bLoose && (section.sName == ".rsrc") && (section.nRawSize >= N_NET_RANDOM_BLOB) && (section.nRawSize <= N_RANDOM_SCAN_MAX) &&
                !setSkipped.contains(section.nIndex)) {
                continue;
            }

            if (((section.dEntropy >= D_ENTROPY_HIGH) && (section.nRawSize >= N_ENTROPY_MIN_SIZE) && !result.listDenseNotRandom.contains(section.sName)) || bLoose) {
                listHigh.append(QString("%1 (%2, entropy %3%4)")
                                    .arg(_sectionLabel(section), _rawRangeToString(section), _entropyToString(section.dEntropy),
                                         bLoose ? QString(", %1 KB random-looking that is no picture or archive").arg(_blobsTotal(listRandomBlobs.at(i)) / 1024)
                                                : QString()));

                if (nFirstHighOffset == -1) {
                    nFirstHighOffset = section.nRawOffset;
                    nFirstHighSize = section.nRawSize;
                }
            }
        }

        if (!listHigh.isEmpty()) {
            _addIndicator(&result, "net_high_entropy", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, ".NET with encrypted data",
                          QString("High entropy in a .NET image: %1 (encrypted resources or embedded payload)").arg(listHigh.join(", ")), LOCATION_HEX, nFirstHighOffset,
                          nFirstHighSize);
        }

        if (!listEncryptedResources.isEmpty()) {
            QStringList listNames;

            for (const HelperNetInfo::RESOURCE &resource : listEncryptedResources) {
                listNames.append(QString("%1 (%2 bytes)").arg(resource.sName).arg(resource.nSize));
            }

            _addIndicator(&result, "net_encrypted_resources", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, "Encrypted .NET resources",
                          QString("Resources whose bytes look random and are no known format: %1%2. The program decrypts them itself (a payload, a key or settings)")
                              .arg(QStringList(listNames.mid(0, 8)).join(", "), (listNames.count() > 8) ? QString(", ...") : QString()),
                          LOCATION_HEX, listEncryptedResources.first().nOffset, listEncryptedResources.first().nSize);
        }
    }

    const bool bCodeChecks = _addCodeChecks(&result, listCodeSites, setEntryReach);

    // ---- OBFUSCATION: functions looked up by a number instead of their name (nothing in the imports, no name in the file)
    if (byNumber.nNumbers >= 3) {
        QStringList listNames;

        for (const HelperApiHash::HIT &hit : byNumber.listNamed) {
            listNames.append(hit.sFunction);
        }

        listNames.sort();
        const QString sNames = listNames.isEmpty() ? QString("names not found") : listNames.mid(0, 4).join(", ") + ((listNames.count() > 4) ? QString(", ...") : QString());
        _addIndicator(&result, "hidden_functions", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, "Functions looked up by number", QString("%1: %2").arg(byNumber.nNumbers).arg(sNames),
                      LOCATION_DISASM, -1, 0, byNumber.nResolver);
    }

    if (obfuscation.nStates) {
        _addIndicator(&result, "flattened_code", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, "Flattened code", QString("%1 blocks chosen by random numbers").arg(obfuscation.nStates),
                      LOCATION_DISASM, -1, 0, obfuscation.nFlattened);
    }

    if (obfuscation.nDecodedJumps) {
        _addIndicator(&result, "virtual_machine", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 15, "Virtual machine", "Runs encrypted code of its own", LOCATION_DISASM, -1, 0,
                      obfuscation.nMachine);
    }

    // ---- encrypted code and an exception handler: some programs decrypt themselves in the handler. Worth a look, no more
    // (readable programs are left out: every C++ runtime has handlers)
    if (!result.bCodeReadable && !result.bIsNET) {
        bool bDense = result.bCodeUnreadable;

        for (const SECTION &section : result.listSections) {
            bDense = bDense || ((section.nIndex >= 0) && section.bExecute && (section.dEntropy >= D_ENTROPY_HIGH));
        }

        const QStringList listHandlers = _presentFunctions(setFunctions, {"AddVectoredExceptionHandler", "SetUnhandledExceptionFilter"});

        if (bDense && !listHandlers.isEmpty()) {
            _addIndicator(&result, "exception_handler", CATEGORY_INFO, SEVERITY_INFO, 0, "Exception handler and encrypted code", listHandlers.join(", "));
        }
    }

    // ---- memory protection changed by the code (VirtualProtect & co.): who calls it, and with what
    {
        const QStringList listProtect = _presentFunctions(setFunctions, {"VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory", "ZwProtectVirtualMemory"});

        if (!listProtect.isEmpty() && bTestCode && result.bCodeReadable) {
            QStringList listCalls;
            QStringList listExecutableWritable;  // the calls that make memory writable and executable
            qint32 nRuntime = 0;
            const HelperCodeChecks::SITE *pFirst = nullptr;
            const HelperCodeChecks::SITE *pFirstWritable = nullptr;

            for (const HelperCodeChecks::SITE &site : listCodeSites) {
                if (site.kind != HelperCodeChecks::KIND_PROTECT) {
                    continue;
                }

                if (site.bRuntime) {
                    nRuntime++;
                    continue;
                }

                const QString sProtect = HelperCodeChecks::protectToString(site.nProtect);
                const QString sCall = QString("%1: %2(%3)").arg(_hex(site.nAddress), site.sWhat, sProtect.isEmpty() ? QString("...") : sProtect);
                listCalls.append(sCall);
                pFirst = pFirst ? pFirst : &site;

                if ((site.nProtect == 0x40) || (site.nProtect == 0x80)) {
                    listExecutableWritable.append(sCall);
                    pFirstWritable = pFirstWritable ? pFirstWritable : &site;
                }
            }

            const QString sNames = listProtect.join(", ");
            const qint32 nOther = listCalls.count() - listExecutableWritable.count();

            if (pFirstWritable) {
                _addIndicator(&result, "memory_protect", CATEGORY_OBFUSCATION, SEVERITY_LOW, 3, "Makes memory writable and executable",
                              QString("%1%2 (self-modifying code, code decrypted at run time, hooks or a JIT)")
                                  .arg(listExecutableWritable.mid(0, 4).join("; ") +
                                           ((listExecutableWritable.count() > 4) ? QString("; ... (%1 calls)").arg(listExecutableWritable.count()) : QString()),
                                       (nOther > 0) ? QString("; %1 other call(s)").arg(nOther) : QString()),
                              LOCATION_DISASM, pFirstWritable->nOffset, 0, pFirstWritable->nAddress);
            } else if (pFirst) {
                _addIndicator(&result, "memory_protect", CATEGORY_INFO, SEVERITY_INFO, 0, "Changes memory protection",
                              listCalls.mid(0, 4).join("; ") + ((listCalls.count() > 4) ? QString("; ... (%1 calls)").arg(listCalls.count()) : QString()),
                              LOCATION_DISASM, pFirst->nOffset, 0, pFirst->nAddress);
            } else if (nRuntime > 0) {
                _addIndicator(&result, "memory_protect", CATEGORY_INFO, SEVERITY_INFO, 0, QString("%1: MinGW runtime only").arg(sNames),
                              QString("Called only by the MinGW runtime's start-up code, which makes the image writable for a moment to fix addresses "
                                      "(pseudo-relocations); every MinGW program has it. The program's own code does not call it"));
            } else {
                _addIndicator(&result, "memory_protect", CATEGORY_INFO, SEVERITY_INFO, 0, QString("%1: not called").arg(sNames),
                              QString("Imports %1, but no instruction of the code calls it").arg(sNames));
            }
        }
    }

    // ---- ANTIANALYSIS: imports
    {
        QStringList listStrong = _presentFunctions(setFunctions, _antiDebugStrong());
        QStringList listWeak = _presentFunctions(setFunctions, _antiDebugWeak());

        // imported but no instruction reads its import slot: nothing calls it (after a clean-up, or a leftover import).
        // Only when all the code is readable: in packed code the calls cannot be seen
        if (bSlotsChecked && result.bCodeReadable) {
            QStringList listUnused;

            for (const QString &sFunction : listStrong + listWeak) {
                if (!setAntiDebugCalled.contains(sFunction)) {
                    listUnused.append(sFunction);
                }
            }

            if (!listUnused.isEmpty()) {
                for (const QString &sFunction : listUnused) {
                    listStrong.removeAll(sFunction);
                    listWeak.removeAll(sFunction);
                }

                _addIndicator(&result, "antidebug_unused", CATEGORY_INFO, SEVERITY_INFO, 0, "Anti-debug imports not called",
                              QString("Imports %1, but no instruction of the code calls %2").arg(listUnused.join(", "), (listUnused.count() == 1) ? "it" : "them"));
            }
        }

        // the Nt functions have many ordinary uses (a third of the Windows files with them check nothing)
        const bool bClear = listStrong.contains("CheckRemoteDebuggerPresent");

        if (bCodeChecks) {
            // the code shows the checks themselves (antidebug_code): the imports add nothing
        } else if (!listStrong.isEmpty() && !bClear) {
            _addIndicator(&result, "antidebug_imports", CATEGORY_ANTIANALYSIS, SEVERITY_LOW, 4, "Debugger check possible",
                          QString("Imports %1 (can ask for a debugger; many programs use them for other things)").arg((listStrong + listWeak).join(", ")));
        } else if (!listStrong.isEmpty()) {
            _addIndicator(&result, "antidebug_imports", CATEGORY_ANTIANALYSIS, SEVERITY_MEDIUM, 10, "Anti-debug APIs",
                          QString("Imports %1").arg((listStrong + listWeak).join(", ")));

            QStringList listTiming = _presentFunctions(setFunctions, {"GetTickCount", "GetTickCount64", "QueryPerformanceCounter"});

            if (!listTiming.isEmpty()) {
                _addIndicator(&result, "timing_checks", CATEGORY_ANTIANALYSIS, SEVERITY_LOW, 5, "Timing checks",
                              QString("%1 together with anti-debug APIs").arg(listTiming.join(", ")));
            }
        } else if (!listWeak.isEmpty()) {
            // IsDebuggerPresent is imported by every MSVC CRT: weak evidence only
            _addIndicator(&result, "antidebug_imports", CATEGORY_ANTIANALYSIS, SEVERITY_LOW, 3, "Debugger check",
                          QString("Imports %1 (also used by the MSVC runtime)").arg(listWeak.join(", ")));
        }

        QStringList listInjection =
            _presentFunctions(setFunctions, {"WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "VirtualAllocEx"});

        if (_presentFunctions(setFunctions, {"WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "ZwUnmapViewOfSection"}).count() > 0) {
            // injecting code into another process is an ordinary capability (debuggers, crash reporters, launchers,
            // installers, media and build tools): it is neither packing nor a way of hiding this program from analysis. So
            // the imports are shown as information and do not change the verdict, unless the program independently hides
            // something (packed or encrypted code or data, imports rebuilt at run time): a sign of packing or obfuscation
            // already found. Then injection, with hollowing, is worth naming as anti-analysis
            bool bHides = false;

            for (const INDICATOR &indicator : result.listIndicators) {
                // data behind the image is not hiding the program (shell32.dll: a large signature)
                if (((indicator.category == CATEGORY_PACKING) || (indicator.category == CATEGORY_OBFUSCATION)) && (indicator.severity >= SEVERITY_MEDIUM) &&
                    (indicator.sId != "overlay_high_entropy")) {
                    bHides = true;
                    break;
                }
            }

            // one alone is ordinary (debuggers, crash reporters, mapped files); injection needs several
            const bool bSeveral = (listInjection.count() >= 2);

            if (bHides) {
                _addIndicator(&result, "injection_apis", CATEGORY_ANTIANALYSIS, bSeveral ? SEVERITY_MEDIUM : SEVERITY_LOW, bSeveral ? 10 : 4, "Process injection APIs",
                              QString(bSeveral ? "Imports %1 (process hollowing / injection; the program also hides itself)" : "Imports %1 (one alone has ordinary uses)").arg(listInjection.join(", ")));
            } else {
                _addIndicator(&result, "injection_apis", CATEGORY_INFO, SEVERITY_INFO, 0, "Process injection APIs",
                              QString("Imports %1 (can inject code into another process; ordinary for debuggers, launchers and installers)").arg(listInjection.join(", ")));
            }
        }

        QStringList listEnum = _presentFunctions(setFunctions, {"FindWindowA", "FindWindowW", "CreateToolhelp32Snapshot"});

        if (!listEnum.isEmpty()) {
            _addIndicator(&result, "enumeration_apis", CATEGORY_ANTIANALYSIS, SEVERITY_LOW, 4, "Window/process enumeration",
                          QString("Imports %1 (can be used to look for debuggers and analysis tools)").arg(listEnum.join(", ")));
        }
    }

    // ---- ANTIANALYSIS: TLS callbacks
    if (!result.listTLSCallbacks.isEmpty()) {
        QStringList listAddresses;

        for (qint32 i = 0; (i < result.listTLSCallbacks.count()) && (i < 8); i++) {
            listAddresses.append(_hex(result.listTLSCallbacks.at(i)));
        }

        if (result.listTLSCallbacks.count() > 8) {
            listAddresses.append("...");
        }

        XADDR nFirstCallback = result.listTLSCallbacks.at(0);
        qint64 nCallbackOffset = XBinary::addressToOffset(&memoryMap, nFirstCallback);

        if ((nCallbackOffset < 0) || (nCallbackOffset >= nFileSize)) {
            nCallbackOffset = -1;
        }

        const LOCATION callbackLocation = (nCallbackOffset != -1) ? LOCATION_DISASM : LOCATION_NONE;

        // what the callbacks' code does (their own code and the functions they call): MinGW, Rust, Delphi and MSVC
        // (thread_local) programs have callbacks as a matter of course, and theirs check nothing
        QStringList listChecking;
        bool bCallbacksEncrypted = !setUnreadable.isEmpty();

        for (XADDR nCallback : result.listTLSCallbacks) {
            bool bInside = false;

            for (qint32 i : setUnreadable) {
                const qint64 nRVA = (qint64)(nCallback - result.nImageBase);
                bInside = bInside || ((nRVA >= listReal.at(i).nRVA) && (nRVA < listReal.at(i).nRVA + listReal.at(i).nRawSize));
            }

            bCallbacksEncrypted = bCallbacksEncrypted && bInside;
        }

        for (qint32 i = 0; i < listTlsChecks.count(); i++) {
            if (!listTlsChecks.at(i).isEmpty()) {
                listChecking.append(QString("%1: %2").arg(_hex(result.listTLSCallbacks.at(i)), listTlsChecks.at(i).join(", ")));
            }
        }

        if (!listChecking.isEmpty()) {
            _addIndicator(&result, "tls_callbacks", CATEGORY_ANTIANALYSIS, SEVERITY_MEDIUM, 10, "TLS callback checks for a debugger",
                          QString("Code that runs before the entry point: %1").arg(listChecking.join("; ")), callbackLocation, nCallbackOffset, 0, nFirstCallback);
        } else if (bTlsJudged && result.bCodeReadable && (nCallbackOffset != -1)) {
            _addIndicator(&result, "tls_callbacks", CATEGORY_INFO, SEVERITY_INFO, 0, "TLS callbacks",
                          QString("%1 callback(s) at %2; the code they reach makes no confirmed debugger check and changes no memory protection "
                                  "(compilers add such callbacks: MinGW, Rust, Delphi, Visual C++ thread_local)")
                              .arg(result.listTLSCallbacks.count())
                              .arg(listAddresses.join(", ")),
                          callbackLocation, nCallbackOffset, 0, nFirstCallback);
        } else if ((nCallbackOffset != -1) && (bTlsJudged || bCallbacksEncrypted)) {
            // a packed program: its stub's callbacks were followed and check nothing, or they are the program's own ones, still
            // encrypted: those cannot run before the program is decrypted
            _addIndicator(&result, "tls_callbacks", CATEGORY_INFO, SEVERITY_INFO, 0, "TLS callbacks",
                          QString("%1 callback(s) at %2; %3").arg(result.listTLSCallbacks.count()).arg(listAddresses.join(", "),
                              bCallbacksEncrypted ? QString("part of the encrypted program") : QString("no debugger check in the code they reach")),
                          callbackLocation, nCallbackOffset, 0, nFirstCallback);
        } else {
            // the callbacks' code cannot be read (packed, encrypted, outside the file): they may do anything before the EP
            const bool bSuspicious = result.bCodeUnreadable || (pPartlyUnreadable != nullptr) || (nCallbackOffset == -1);

            _addIndicator(&result, "tls_callbacks", CATEGORY_ANTIANALYSIS, bSuspicious ? SEVERITY_MEDIUM : SEVERITY_LOW, bSuspicious ? 8 : 3, "TLS callbacks",
                          QString("%1 callback(s), code runs before the EP: %2").arg(result.listTLSCallbacks.count()).arg(listAddresses.join(", ")), callbackLocation,
                          nCallbackOffset, 0, nFirstCallback);
        }
    }

    // ---- INFO
    if (bHasEntryPoint) {
        QString sSection;

        if (pEntryPointSection) {
            sSection = QString("section %1 (%2)").arg(_sectionLabel(*pEntryPointSection),
                                                      _flagsToString(pEntryPointSection->bRead, pEntryPointSection->bWrite, pEntryPointSection->bExecute));
        } else {
            sSection = "no section";
        }

        QString sOffset = (result.nEntryPointOffset != -1) ? _hex(result.nEntryPointOffset) : QString("none (not in file)");

        _addIndicator(&result, "entry_point", CATEGORY_INFO, SEVERITY_INFO, 2, "Entry point",
                      QString("RVA %1, offset %2, %3").arg(_hex(nEntryPointRVA), sOffset, sSection), entryPointLocation, result.nEntryPointOffset, nEntryPointBytes,
                      nEntryPointAddress);
    } else {
        _addIndicator(&result, "entry_point", CATEGORY_INFO, SEVERITY_INFO, 2, "No native entry point",
                      result.bIsNET ? QString("AddressOfEntryPoint is 0 (IL-only .NET image)") : QString("AddressOfEntryPoint is 0 (resource-only DLL)"));
    }

    {
        QString sDetails = QString("%1 librar(y/ies), %2 function(s)").arg(result.nImportLibraries).arg(result.nImportFunctions);

        if (!result.listNotableImports.isEmpty()) {
            sDetails += QString("; notable: %1").arg(result.listNotableImports.join(", "));
        }

        _addIndicator(&result, "imports_summary", CATEGORY_INFO, SEVERITY_INFO, 1, "Imports", sDetails);
    }

    if (result.bIsDll) {
        _addIndicator(&result, "is_dll", CATEGORY_INFO, SEVERITY_INFO, 0, "DLL", "The file is a dynamic-link library");
    }

    if (result.bIsNET) {
        _addIndicator(&result, "is_net", CATEGORY_INFO, SEVERITY_INFO, 0, ".NET",
                      QString("CLI header present, %1 TypeDef rows").arg(result.nNetTypes));
    }

    if (result.nOverlayOffset != -1) {
        _addIndicator(&result, "overlay_present", CATEGORY_INFO, SEVERITY_INFO, 0, result.bOverlayIsSignature ? "Digital signature" : "Overlay",
                      (result.bOverlayIsSignature ? QString("The file is signed (not checked here). ") : QString()) + QString("Data after the image: raw %1..%2 (%3 bytes), entropy %4")
                          .arg(_hex(result.nOverlayOffset), _hex(result.nOverlayOffset + result.nOverlaySize))
                          .arg(result.nOverlaySize)
                          .arg(_entropyToString(dOverlayEntropy)),
                      LOCATION_HEX, result.nOverlayOffset, result.nOverlaySize);
    }

    // ---- DiE's YARA packer rules (yara_rules/packer.yar): one more signature source next to DiE's own
    if (result.nFileSize <= N_NET_MAX_DEEP_SCAN) {
        HelperYara::RESULT yara = HelperYara::scanPackers(sFileName);

        if (yara.bIsValid && !yara.listMatches.isEmpty()) {
            // a packer signature at the entry point counts; compiler / installer rules and patterns found anywhere in
            // the file (they also match inside normal programs) are only listed
            QStringList listPackers;
            QStringList listOther;

            for (const HelperYara::MATCH &match : yara.listMatches) {
                QString sName = HelperYara::displayName(match);
                QStringList *pList = (match.bAtEntryPoint && !match.bNotPacker) ? &listPackers : &listOther;

                if (!pList->contains(sName)) {
                    pList->append(sName);
                }
            }

            if (!listPackers.isEmpty()) {
                _addIndicator(&result, "yara_packer", CATEGORY_PACKING, SEVERITY_MEDIUM, 15, QString("YARA: %1").arg(listPackers.first()),
                              QString("packer.yar signature(s) at the entry point: %1").arg(listPackers.join(", ")), LOCATION_DISASM, -1, 0,
                              result.nEntryPointAddress);
            }

            if (!listOther.isEmpty()) {
                _addIndicator(&result, "yara_other", CATEGORY_INFO, SEVERITY_INFO, 0, "YARA rules", QString("packer.yar: %1").arg(listOther.join(", ")));
            }
        }
    }

    // ---- Costura.Fody: the compressed libraries it embeds are what makes the image look packed; the Assistant already
    // knows this (it extracts them and does not count the file as packed), the card has to say the same
    if (result.bIsNET && (result.nFileSize <= N_NET_MAX_DEEP_SCAN)) {
        HelperNetClean::PROBE probe = HelperNetClean::probe(sFileName);
        result.nNetCostura = probe.nCostura;

        if (probe.nCostura > 0) {
            static const QSet<QString> stExplained = {"high_entropy_section", "few_sections_high_entropy", "high_file_entropy", "net_high_entropy"};

            for (INDICATOR &indicator : result.listIndicators) {
                if (stExplained.contains(indicator.sId)) {
                    indicator.category = CATEGORY_INFO;
                    indicator.severity = SEVERITY_INFO;
                    indicator.nWeight = 0;
                    indicator.sDetails += QString(" (Costura.Fody)");
                }
            }

            _addIndicator(&result, "net_costura", CATEGORY_INFO, SEVERITY_INFO, 0, "Costura.Fody",
                          QString("%1 librar(y/ies) embedded as compressed resources").arg(probe.nCostura));
        }
    }

    _addWrapper(&result, sFileName);

    // ---- programs hidden in resources, section data or the overlay (a .NET bundle, a PyInstaller or AutoIt program and
    // an installer hold their own files: they have their own extraction)
    const bool bOwnArchive = result.wrapper.isValid() && (result.wrapper.format != HelperWrapper::FORMAT_ELECTRON);

    if (!result.bIsNET && !bOwnArchive && (result.nFileSize <= N_NET_MAX_DEEP_SCAN) &&
        !((result.nOverlayOffset != -1) && HelperNetClean::probe(sFileName).bBundle)) {
        result.listPayloads = HelperPayload::find(sFileName).listPayloads;
        QStringList listPlain;
        QStringList listEncoded;
        const HelperPayload::PAYLOAD *pFirstPlain = nullptr;
        const HelperPayload::PAYLOAD *pFirstEncoded = nullptr;

        for (const HelperPayload::PAYLOAD &payload : result.listPayloads) {
            const bool bEncoded = HelperPayload::isEncoded(payload) && (payload.method != HelperPayload::METHOD_COMPRESSED);
            QString sText = QString("%1 in %2").arg(payload.sType, payload.sWhere);

            if (HelperPayload::isEncoded(payload)) {
                sText += QString(", %1").arg(HelperPayload::methodToString(payload));
            }

            if (bEncoded) {
                pFirstEncoded = pFirstEncoded ? pFirstEncoded : &payload;
            } else {
                pFirstPlain = pFirstPlain ? pFirstPlain : &payload;
            }

            (bEncoded ? listEncoded : listPlain).append(sText);
        }

        auto join = [](const QStringList &list) { return QStringList(list.mid(0, 5)).join("; ") + ((list.count() > 5) ? QString("; ... (%1 in all)").arg(list.count()) : QString()); };

        if (pFirstEncoded) {
            // nobody encodes a program by accident: a dropper or crypter decodes and starts it
            _addIndicator(&result, "hidden_program", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 25, "Hidden program", join(listEncoded), LOCATION_HEX, pFirstEncoded->nOffset,
                          pFirstEncoded->nStoredSize);
        }

        if (pFirstPlain) {
            // installers, tools with a driver and many ordinary programs do this, compressed or not
            _addIndicator(&result, "embedded_program", CATEGORY_INFO, SEVERITY_INFO, 0, "Carries a program", join(listPlain), LOCATION_HEX, pFirstPlain->nOffset,
                          pFirstPlain->nStoredSize);
        }
    }

    _rank(&result);

    return result;
}

bool HelperEvidence::_addCodeChecks(RESULT *pResult, const QList<HelperCodeChecks::SITE> &listCodeSites, const QSet<XADDR> &setEntryReach)
{
    // ---- ANTIANALYSIS: debugger, virtual machine and analysis-tool checks in the code, place by place (see
    // HelperCodeChecks::confirm). Counted only when a second fact confirms the question: the code quits silently or mixes the
    // answer into data, or the method has no ordinary use. Otherwise a debug helper (asks, then breaks into the debugger or
    // reports it) or an unconfirmed question: listed, never counted (Windows' own DLLs read PEB.BeingDebugged to break into
    // a debugger; installers ask whether they run in a virtual machine)
    bool bCodeChecks = false;
    {
        // three families, each said on its own: a debugger, a virtual machine or sandbox, analysis tools
        struct FAMILY {
            QList<HelperCodeChecks::KIND> listKinds;
            QString sId;
            QString sTitle;
            qint32 nWeight;
            QString sQuestionsId;
            QString sQuestionsTitle;
        };

        const QList<FAMILY> listFamilies = {
            {{HelperCodeChecks::KIND_DEBUGGER_API, HelperCodeChecks::KIND_PEB_FLAG, HelperCodeChecks::KIND_TIMING, HelperCodeChecks::KIND_DEBUGGER_TRICK},
             "antidebug_code", "Debugger checks in the code", 10, "antidebug_questions", "Debugger questions (not anti-debug)"},
            {{HelperCodeChecks::KIND_VM}, "antivm_code", "Virtual machine checks in the code", 8, "antivm_questions", "Virtual machine questions (not anti-VM)"},
            {{HelperCodeChecks::KIND_TOOL}, "analysis_tools", "Looks for analysis tools", 8, "analysis_tools_questions", "Analysis tool names (not confirmed)"},
        };

        for (const FAMILY &family : listFamilies) {
            QList<HelperCodeChecks::SITE> listFamilySites;

            for (const HelperCodeChecks::SITE &site : listCodeSites) {
                if (family.listKinds.contains(site.kind)) {
                    listFamilySites.append(site);
                }
            }

            QStringList listConfirmed;
            QStringList listHelpers;
            QStringList listUnconfirmed;
            HelperCodeChecks::SITE firstConfirmed = {};
            HelperCodeChecks::SITE firstOther = {};

            for (const QList<HelperCodeChecks::SITE> &listPlace : HelperCodeChecks::places(listFamilySites, N_CHECK_GROUP)) {
                const HelperCodeChecks::CONFIRMATION confirmation = HelperCodeChecks::confirm(listPlace);

                if (confirmation.level == HelperCodeChecks::LEVEL_NONE) {
                    continue;
                }

                QStringList listWhat;

                for (const HelperCodeChecks::SITE &site : listPlace) {
                    if (!listWhat.contains(site.sWhat)) {
                        listWhat.append(site.sWhat);
                    }
                }

                const QString sAddress = _hex(listPlace.first().nAddress);

                if (confirmation.level == HelperCodeChecks::LEVEL_CONFIRMED) {
                    bool bOnLoad = false;

                    for (const HelperCodeChecks::SITE &site : listPlace) {
                        bOnLoad = bOnLoad || setEntryReach.contains(site.nAddress);
                    }

                    // a program's main always runs from the entry point; for a DLL it says the check runs on LoadLibrary
                    firstConfirmed = listConfirmed.isEmpty() ? listPlace.first() : firstConfirmed;
                    listConfirmed.append(QString("%1: %2%3").arg(sAddress, confirmation.listConfirmed.join(", "),
                                                                  !bOnLoad ? QString() : pResult->bIsNET ? QString(" (runs first)") : pResult->bIsDll ? QString(" (runs when the DLL is loaded)") : QString()));
                } else {
                    firstOther = (listHelpers.isEmpty() && listUnconfirmed.isEmpty()) ? listPlace.first() : firstOther;

                    if (confirmation.level == HelperCodeChecks::LEVEL_HELPER) {
                        listHelpers.append(QString("%1: %2").arg(sAddress, confirmation.sHelper));
                    } else {
                        listUnconfirmed.append(QString("%1: %2").arg(sAddress, listWhat.join(", ")));
                    }
                }
            }

            auto places = [](const QStringList &listPlaces) {
                return listPlaces.mid(0, 4).join("; ") + ((listPlaces.count() > 4) ? QString("; ... (%1 places)").arg(listPlaces.count()) : QString());
            };

            // the import-based anti-debug guess is left out once the code itself has been judged
            if (family.sId == QString("antidebug_code")) {
                bCodeChecks = !listConfirmed.isEmpty() || !listHelpers.isEmpty() || !listUnconfirmed.isEmpty();
            }

            if (!listConfirmed.isEmpty()) {
                _addIndicator(pResult, family.sId, CATEGORY_ANTIANALYSIS, SEVERITY_MEDIUM, family.nWeight, family.sTitle, places(listConfirmed), LOCATION_DISASM,
                              firstConfirmed.nOffset, 0, firstConfirmed.nAddress);
            }

            if (!listHelpers.isEmpty() || !listUnconfirmed.isEmpty()) {
                QStringList listParts;

                if (!listHelpers.isEmpty()) {
                    listParts.append(QString("debug helpers: %1").arg(places(listHelpers)));
                }

                if (!listUnconfirmed.isEmpty()) {
                    listParts.append(QString("not confirmed: %1").arg(places(listUnconfirmed)));
                }

                _addIndicator(pResult, family.sQuestionsId, CATEGORY_INFO, SEVERITY_INFO, 0, family.sQuestionsTitle, listParts.join(" | "), LOCATION_DISASM,
                              firstOther.nOffset, 0, firstOther.nAddress);
            }
        }
    }

    return bCodeChecks;
}

void HelperEvidence::_rank(RESULT *pResult)
{
    std::stable_sort(pResult->listIndicators.begin(), pResult->listIndicators.end(), [](const INDICATOR &indicator1, const INDICATOR &indicator2) {
        return indicator1.nWeight > indicator2.nWeight;
    });
}

HelperEvidence::RESULT HelperEvidence::_analyzeElf(QFile *pFile, RESULT result)
{
    const qint64 nFileSize = pFile->size();
    uchar *pMap = pFile->map(0, nFileSize);

    if (!pMap) {
        result.sError = "Cannot read the file";
        return result;
    }

    const QByteArray baFile = QByteArray::fromRawData((const char *)pMap, nFileSize);
    const HelperElf::RESULT elf = HelperElf::parse(baFile);

    if (!elf.bIsValid) {
        result.sError = elf.sError;
        pFile->unmap(pMap);
        return result;
    }

    XBinary binary(pFile);
    result.bIsValid = true;
    result.bIsElf = true;
    result.nFileSize = nFileSize;
    result.bIs64 = elf.bIs64;
    result.bIsDll = elf.bLibrary;
    result.sMachine = elf.sMachine;
    result.bFollowsCode = elf.bIsX86;
    result.nImageBase = elf.nBase;
    result.nHeadersSize = elf.bIs64 ? 64 : 52;
    result.nImportLibraries = elf.listLibraries.count();
    result.nImportFunctions = elf.setImports.count();
    result.listNotableImports = _presentFunctions(elf.setImports, {"ptrace", "prctl", "mprotect", "dlopen", "dlsym", "memfd_create", "execve", "system", "getppid"});

    // ---- entry point
    if (elf.nEntry) {
        result.nEntryPointAddress = elf.nEntry;
        result.nEntryPointRVA = (qint64)(elf.nEntry - elf.nBase);
        result.nEntryPointOffset = HelperElf::toOffset(elf, elf.nEntry);

        if (result.nEntryPointOffset != -1) {
            result.baEntryPointBytes = QByteArray(baFile.constData() + result.nEntryPointOffset, (qsizetype)qMin<qint64>(N_EP_BYTES, nFileSize - result.nEntryPointOffset));
        }
    }

    // ---- VMProtect: the program (a library: its init function) starts in code added behind its own, with the way into
    // the virtual machine: push number; call (endbr64 and jumps may come first)
    if (elf.bIsX86) {
        auto segmentOf = [&](XADDR nAddress) -> qint32 {
            for (qint32 i = 0; i < elf.listSegments.count(); i++) {
                const HelperElf::SEGMENT &segment = elf.listSegments.at(i);

                if (segment.bExecute && (nAddress >= segment.nAddress) && (nAddress - segment.nAddress < (XADDR)segment.nFileSize)) {
                    return i;
                }
            }

            return -1;
        };

        for (const XADDR nStart : {elf.nEntry, elf.nInit}) {
            const qint32 nSegment = nStart ? segmentOf(nStart) : -1;
            bool bOwnCode = false;

            for (const HelperElf::SEGMENT &segment : elf.listSegments) {
                bOwnCode = bOwnCode || ((nSegment != -1) && segment.bExecute && (segment.nAddress < elf.listSegments.at(nSegment).nAddress));
            }

            XADDR nAddress = nStart;
            bool bFound = false;

            for (qint32 i = 0; bOwnCode && (i < 8) && (segmentOf(nAddress) != -1); i++) {
                const qint64 nOffset = HelperElf::toOffset(elf, nAddress);

                if ((nOffset < 0) || (nOffset + 10 > nFileSize)) {
                    break;
                }

                const uchar *pCode = pMap + nOffset;

                if ((pCode[0] == 0xF3) && (pCode[1] == 0x0F) && (pCode[2] == 0x1E) && ((pCode[3] == 0xFA) || (pCode[3] == 0xFB))) {
                    nAddress += 4;
                } else if (pCode[0] == 0xE9) {
                    nAddress += 5 + (qint64)qFromLittleEndian<qint32>(pCode + 1);
                } else {
                    bFound = (pCode[0] == 0x68) && (pCode[5] == 0xE8) && (segmentOf(nAddress) == nSegment) &&
                             (segmentOf(nAddress + 10 + (qint64)qFromLittleEndian<qint32>(pCode + 6)) != -1);
                    break;
                }
            }

            if (bFound) {
                result.sProtector = "VMProtect";
                _addIndicator(&result, "vmprotect", CATEGORY_PACKING, SEVERITY_HIGH, 30, "VMProtect", "Starts in its virtual machine, in code added behind the program's own", LOCATION_HEX,
                              HelperElf::toOffset(elf, nStart), 10);
                break;
            }
        }
    }

    // ---- layout: the sections, or the loaded segments when the section table is missing or does not cover the entry point
    QList<SECTION> listReal;
    QSet<qint32> setSkipped;  // see N_EXAMINED_FACTOR
    qint64 nExaminedSize = 0;

    auto add = [&](const QString &sName, qint64 nOffset, qint64 nFile, XADDR nAddress, qint64 nMemory, bool bLoaded, bool bRead, bool bWrite, bool bExecute) {
        SECTION section = {};
        section.nIndex = listReal.count();
        section.sName = sName;
        section.nRawOffset = nOffset;
        section.nRawSize = nFile;
        section.nRVA = bLoaded ? (qint64)(nAddress - elf.nBase) : -1;
        section.nVirtualSize = bLoaded ? nMemory : -1;
        section.bRead = bRead;
        section.bWrite = bWrite;
        section.bExecute = bExecute;
        section.bContainsEntryPoint = bLoaded && elf.nEntry && (elf.nEntry >= nAddress) && (elf.nEntry - nAddress < (XADDR)qMax(nMemory, nFile));
        section.dEntropy = -1;

        if (nExaminedSize + nFile <= N_EXAMINED_FACTOR * nFileSize) {
            nExaminedSize += nFile;
            section.dEntropy = _getEntropy(&binary, nOffset, nFile);
        } else {
            setSkipped.insert(section.nIndex);
        }

        if (section.bContainsEntryPoint && (result.nEntryPointSection == -1)) {
            result.nEntryPointSection = section.nIndex;
        }

        listReal.append(section);
    };

    bool bSections = false;

    for (const HelperElf::SECTION &section : elf.listSections) {
        bSections = bSections || (section.bLoaded && section.bExecute && (elf.bLibrary || ((elf.nEntry >= section.nAddress) && (elf.nEntry - section.nAddress < (XADDR)section.nFileSize))));
    }

    if (bSections) {
        for (const HelperElf::SECTION &section : elf.listSections) {
            if (section.nSize > 0) {
                add(section.sName, section.nOffset, section.nFileSize, section.nAddress, section.nSize, section.bLoaded, section.bLoaded, section.bWrite, section.bExecute);
            }
        }
    } else {
        for (const HelperElf::SEGMENT &segment : elf.listSegments) {
            add(QString("Segment %1").arg(listReal.count() + 1), segment.nOffset, segment.nFileSize, segment.nAddress, segment.nMemorySize, true, segment.bRead, segment.bWrite,
                segment.bExecute);
        }
    }

    if ((elf.nEnd > 0) && (nFileSize - elf.nEnd > 0)) {
        result.nOverlayOffset = elf.nEnd;
        result.nOverlaySize = nFileSize - elf.nEnd;
    }

    {
        SECTION headers = {};
        headers.nIndex = -1;
        headers.sName = "Headers";
        headers.nRawSize = result.nHeadersSize;
        headers.nRVA = -1;
        headers.nVirtualSize = -1;
        headers.dEntropy = _getEntropy(&binary, 0, result.nHeadersSize);

        QList<SECTION> listOrdered = listReal;
        std::stable_sort(listOrdered.begin(), listOrdered.end(), [](const SECTION &a, const SECTION &b) { return a.nRawOffset < b.nRawOffset; });
        result.listSections.append(headers);
        result.listSections.append(listOrdered);

        if (result.nOverlayOffset != -1) {
            SECTION overlay = {};
            overlay.nIndex = -1;
            overlay.sName = "Overlay";
            overlay.nRawOffset = result.nOverlayOffset;
            overlay.nRawSize = result.nOverlaySize;
            overlay.nRVA = -1;
            overlay.nVirtualSize = -1;
            overlay.dEntropy = _getEntropy(&binary, result.nOverlayOffset, result.nOverlaySize);
            result.listSections.append(overlay);
        }
    }

    result.dFileEntropy = binary.getBinaryStatus(XBinary::BSTATUS_ENTROPY, 0, -1, nullptr);

    // ---- strings: as for PE files (terminated runs of 5 characters, or runs of 16)
    {
        qint64 nScanned = 0;

        for (const SECTION &section : listReal) {
            const qint64 nSize = qMin(section.nRawSize, N_STRINGS_SCAN_MAX - nScanned);
            const char *pData = baFile.constData() + section.nRawOffset;
            qint32 nRun = 0;

            for (qint64 i = 0; i < nSize; i++) {
                if (((quint8)pData[i] >= 0x20) && ((quint8)pData[i] <= 0x7E)) {
                    nRun++;
                } else {
                    result.nStringCount += ((nRun >= 16) || ((nRun >= 5) && (pData[i] == 0))) ? 1 : 0;
                    nRun = 0;
                }
            }

            nScanned += nSize;
        }

        result.dStringDensity = (nScanned > 0) ? ((double)result.nStringCount / ((double)nScanned / 1024.0)) : 0;
    }

    // ---- is the code readable (x86 and x86-64)
    qint32 nTested = 0;
    bool bAllReadable = true;
    QStringList listTests;

    for (const SECTION &section : listReal) {
        if (!section.bExecute || (section.nRawSize < N_ENTROPY_MIN_SIZE) || setSkipped.contains(section.nIndex)) {
            continue;
        }

        const QString sWhere = QString("%1: %2, entropy %3").arg(_sectionLabel(section), _rawRangeToString(section), _entropyToString(section.dEntropy));

        if (!elf.bIsX86) {
            if (section.dEntropy >= D_ENTROPY_RESOURCES) {
                result.bCodeUnreadable = true;
                _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_HIGH, 50, QString("Code is not readable: %1").arg(_sectionLabel(section)),
                              sWhere + ": compressed or encrypted code", LOCATION_HEX, section.nRawOffset, section.nRawSize);
            }

            continue;
        }

        const CODETEST test = _testCode(&binary, section, listReal, true);
        listTests.append(QString("%1: %2 of %3").arg(_sectionLabel(section)).arg(test.nGood).arg(test.nCalls));
        const bool bKey = test.nKey || !test.baLongKey.isEmpty();
        const bool bPartly = ((test.nRandomPieces >= 3) && (test.nRandomPieces >= D_CODE_PARTLY_UNREADABLE * test.nPieces)) ||
                             ((test.nDensePieces >= 4) && (test.denseShare() >= D_CODE_PARTLY_RANDOM)) ||
                             ((test.nDensePieces >= 2) && (test.denseShare() >= D_CODE_PARTLY_UNREADABLE));

        if (test.bText) {
            result.bCodeUnreadable = true;
            _addIndicator(&result, "code_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, 50, "Code is not readable",
                          QString("%1: letters instead of machine code").arg(_sectionLabel(section)), LOCATION_HEX, section.nRawOffset, section.nRawSize);
        } else if (bKey) {
            result.bCodeUnreadable = true;
            _addIndicator(&result, "code_one_byte_key", CATEGORY_PACKING, SEVERITY_HIGH, 50, QString("Code is encrypted with a %1-byte key").arg(test.nKey ? 1 : test.baLongKey.size()),
                          QString("%1: %2 %3").arg(_sectionLabel(section), (test.nKey && test.bKeyIsAdd) ? QString("sub") : QString("xor"),
                                                 test.nKey ? QString::number(test.nKey, 16).toUpper().rightJustified(2, QChar('0')) : QString(test.baLongKey.toHex(' ').toUpper())),
                          LOCATION_HEX, section.nRawOffset, section.nRawSize);
        } else if ((test.nCalls >= N_CODE_MIN_CALLS) && (test.share() < D_CODE_UNREADABLE) && (section.dEntropy >= D_ENTROPY_HIGH)) {
            result.bCodeUnreadable = true;
            _addIndicator(&result, "code_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, (test.nCalls >= 40) ? 50 : 30, "Code is not readable",
                          QString("%1; %2 of %3 call instructions lead into the program's own code").arg(sWhere).arg(test.nGood).arg(test.nCalls), LOCATION_HEX, section.nRawOffset,
                          section.nRawSize);
        } else if (bPartly) {
            bAllReadable = false;
            _addIndicator(&result, "code_partly_not_readable", CATEGORY_PACKING, SEVERITY_HIGH, 30, "Part of the code is not readable", sWhere, LOCATION_HEX, section.nRawOffset,
                          section.nRawSize);
        } else if (section.dEntropy >= D_ENTROPY_HIGH) {
            bAllReadable = false;
            _addIndicator(&result, "high_entropy_section", CATEGORY_PACKING, SEVERITY_HIGH, 20, QString("High entropy: %1").arg(_sectionLabel(section)), sWhere, LOCATION_HEX,
                          section.nRawOffset, section.nRawSize);
        }

        if (test.nCalls >= N_CODE_MIN_CALLS) {
            nTested++;
            bAllReadable = bAllReadable && (test.share() >= D_CODE_READABLE);
        }
    }

    result.bCodeReadable = (nTested > 0) && bAllReadable && !result.bCodeUnreadable;

    if (!listTests.isEmpty()) {
        _addIndicator(&result, "code_test", CATEGORY_INFO, SEVERITY_INFO, 0,
                      result.bCodeUnreadable ? "Code test: not readable" : (result.bCodeReadable ? "Code test: readable" : "Code test: unclear"),
                      QString("Call instructions that lead into the program's own code: %1").arg(listTests.join(", ")));
    }

    // ---- UPX leaves its mark behind the ELF header and at the end of the file
    {
        const HelperElfUpx::INFO upx = HelperElfUpx::inspect(baFile.constData(), baFile.size());
        result.bElfUpx = upx.isValid();
        result.sPackerOfSections = result.bElfUpx ? QString("UPX") : result.sPackerOfSections;
        const qint64 nFirst = baFile.left(0x400).indexOf("UPX!");
        const qint64 nLast = baFile.right(0x40).indexOf("UPX!");

        if ((nFirst != -1) || (nLast != -1)) {
            const qint64 nMark = (nFirst != -1) ? nFirst : (nFileSize - qMin<qint64>(0x40, nFileSize) + nLast);
            _addIndicator(&result, "upx_mark", CATEGORY_PACKING, SEVERITY_HIGH, 30, "UPX mark", QString("\"UPX!\" at %1").arg(_hex(nMark)), LOCATION_HEX, nMark, 4);
        } else if (result.bElfUpx) {
            _addIndicator(&result, "upx_mark", CATEGORY_PACKING, SEVERITY_HIGH, 30, "UPX without its marks", QString("UPX's compressed blocks at %1").arg(_hex(upx.nInfoOffset)),
                          LOCATION_HEX, upx.nInfoOffset, 12);
        }
    }

    // ---- data that looks encrypted
    for (const SECTION &section : listReal) {
        // debug information and .gnu_debugdata are compressed in many ordinary programs, and never loaded; the lookup
        // table for function names (.gnu.hash) is made of hashes
        if (section.bExecute || (section.nRVA == -1) || (section.nRawSize < N_ENTROPY_MIN_SIZE) || (section.sName == QString(".gnu.hash")) || setSkipped.contains(section.nIndex)) {
            continue;
        }

        const QByteArray baData(baFile.constData() + section.nRawOffset, (qsizetype)qMin(section.nRawSize, N_RANDOM_SCAN_MAX));
        qint64 nBlobOffset = 0;
        const qint64 nBlob = _largestBlob(_randomBlobs(baData), &nBlobOffset);

        if (nBlob >= N_NATIVE_RANDOM_BLOB) {
            _addIndicator(&result, "encrypted_data", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 10, "Encrypted or compressed data",
                          QString("%1: %2 KB at %3").arg(_sectionLabel(section)).arg(nBlob / 1024).arg(_hex(section.nRawOffset + nBlobOffset)), LOCATION_HEX,
                          section.nRawOffset + nBlobOffset, nBlob);
            break;
        }
    }

    // ---- layout signs
    for (const HelperElf::SEGMENT &segment : elf.listSegments) {
        if (segment.bWrite && segment.bExecute) {
            const bool bEntry = elf.nEntry && (elf.nEntry >= segment.nAddress) && (elf.nEntry - segment.nAddress < (XADDR)segment.nMemorySize);
            _addIndicator(&result, "rwx_section", CATEGORY_PACKING, SEVERITY_MEDIUM, 10, "Writable and executable memory",
                          QString("Segment at %1%2").arg(_hex(segment.nAddress), bEntry ? QString(", with the entry point") : QString()), LOCATION_HEX, segment.nOffset, segment.nFileSize);
            break;
        }
    }

    if (elf.nEntry && (result.nEntryPointOffset == -1)) {
        _addIndicator(&result, "ep_not_in_file", CATEGORY_PACKING, SEVERITY_HIGH, 15, "Entry point is not in the file", QString("Entry point %1").arg(_hex(elf.nEntry)));
    }

    if (elf.bSectionsBroken) {
        _addIndicator(&result, "sections_broken", CATEGORY_ANTIANALYSIS, SEVERITY_MEDIUM, 10, "Broken section table", "It points outside the file: disassemblers stumble over it, Linux ignores it");
    } else if (elf.bSectionsMissing) {
        _addIndicator(&result, "sections_missing", CATEGORY_PACKING, SEVERITY_LOW, 5, "No section table", "Removed, or never written (packers, small hand-made programs)");
    }

    if (result.nOverlayOffset != -1) {
        const double dOverlay = result.listSections.last().dEntropy;
        const bool bDense = (dOverlay >= D_ENTROPY_RESOURCES) && (result.nOverlaySize >= 0x1000);
        _addIndicator(&result, bDense ? "overlay_high_entropy" : "overlay", bDense ? CATEGORY_PACKING : CATEGORY_INFO, bDense ? SEVERITY_LOW : SEVERITY_INFO, bDense ? 5 : 0,
                      "Data after the image", QString("%1 bytes at %2, entropy %3").arg(result.nOverlaySize).arg(_hex(result.nOverlayOffset), _entropyToString(dOverlay)), LOCATION_HEX,
                      result.nOverlayOffset, result.nOverlaySize);
    }

    if (!elf.bDynamic) {
        _addIndicator(&result, "static_program", CATEGORY_INFO, SEVERITY_INFO, 0, "Uses no shared libraries", "Everything it needs is in the file");
    }

    if (!elf.bSymbols && !elf.bSectionsMissing) {
        _addIndicator(&result, "stripped", CATEGORY_INFO, SEVERITY_INFO, 0, "No symbols", "The names of its own functions were removed");
    }

    // ---- what the code asks for
    if (elf.bIsX86) {
        const HelperCodeChecks::INPUT codeInput = HelperCodeChecks::read(elf, baFile, N_CODE_CHECKS_MAX);
        const QList<HelperCodeChecks::SITE> listSites = HelperCodeChecks::find(codeInput);
        const HelperCodeChecks::OBFUSCATION obfuscation = HelperCodeChecks::obfuscation(codeInput);
        _addCodeChecks(&result, listSites, QSet<XADDR>());

        if (obfuscation.nStates) {
            _addIndicator(&result, "flattened_code", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 12, "Flattened code", QString("%1 blocks chosen by random numbers").arg(obfuscation.nStates),
                          LOCATION_DISASM, -1, 0, obfuscation.nFlattened);
        }

        if (obfuscation.nDecodedJumps) {
            _addIndicator(&result, "virtual_machine", CATEGORY_OBFUSCATION, SEVERITY_MEDIUM, 15, "Virtual machine", "Runs encrypted code of its own", LOCATION_DISASM, -1, 0,
                          obfuscation.nMachine);
        }

        for (const HelperCodeChecks::SITE &site : listSites) {
            if ((site.kind == HelperCodeChecks::KIND_PROTECT) && (site.nProtect != -1) && ((site.nProtect & 6) == 6)) {
                _addIndicator(&result, "memory_protect", CATEGORY_OBFUSCATION, SEVERITY_LOW, 3, "Makes memory writable and executable",
                              QString("%1: %2 (self-modifying code, code decrypted at run time, or a JIT)").arg(_hex(site.nAddress), site.sWhat), LOCATION_DISASM, site.nOffset, 0, site.nAddress);
                break;
            }
        }
    } else {
        // the code of other processors is not followed: only what the names tell
        QStringList listHints = _presentFunctions(elf.setImports, {"ptrace"});

        if (baFile.contains("TracerPid")) {
            listHints.append("TracerPid");
        }

        if (!listHints.isEmpty()) {
            _addIndicator(&result, "antidebug_imports", CATEGORY_ANTIANALYSIS, SEVERITY_LOW, 4, "Debugger check possible",
                          QString("%1 (%2 code is not followed)").arg(listHints.join(", "), elf.sMachine));
        }
    }

    pFile->unmap(pMap);
    _rank(&result);

    return result;
}

QString HelperEvidence::formatToString(const RESULT &evidence)
{
    if (evidence.bIsElf) {
        return QString("%1 %2 (%3)").arg(evidence.bIs64 ? "ELF64" : "ELF32", evidence.bIsDll ? "library" : "program", evidence.sMachine);
    }

    return QString("%1 %2").arg(evidence.bIs64 ? "PE64" : "PE32", evidence.bIsDll ? "DLL" : "EXE");
}

QString HelperEvidence::severityToString(SEVERITY severity)
{
    QString sResult;

    switch (severity) {
        case SEVERITY_INFO: sResult = "Info"; break;
        case SEVERITY_LOW: sResult = "Low"; break;
        case SEVERITY_MEDIUM: sResult = "Medium"; break;
        case SEVERITY_HIGH: sResult = "High"; break;
    }

    return sResult;
}

QString HelperEvidence::categoryToString(CATEGORY category)
{
    QString sResult;

    switch (category) {
        case CATEGORY_PACKING: sResult = "Packing"; break;
        case CATEGORY_OBFUSCATION: sResult = "Obfuscation"; break;
        case CATEGORY_ANTIANALYSIS: sResult = "Anti-analysis"; break;
        case CATEGORY_INFO: sResult = "Info"; break;
    }

    return sResult;
}
