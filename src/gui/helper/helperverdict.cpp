// DiE Helper (fork addition): turns DiE's detections + the file evidence into one ranked indicator list,
// the packing / obfuscation scores and a verdict. Shared by the Packing tab and the batch scan.
#include "helperverdict.h"

#include "helpercolors.h"

#include <QDir>
#include <QHash>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <algorithm>
#include <functional>
#include <numeric>

#include "helperhints.h"

static const qint32 N_WEIGHT_DETECTION = 50;            // a named signature match from DiE
static const qint32 N_WEIGHT_DETECTION_HEURISTIC = 20;  // a DiE heuristic match
static const qint32 N_WEIGHT_HEURISTIC_MINOR = 5;       // ... for each reason that is only unusual

static void _rank(QList<HelperEvidence::INDICATOR> *pList)
{
    std::stable_sort(pList->begin(), pList->end(), [](const HelperEvidence::INDICATOR &a, const HelperEvidence::INDICATOR &b) {
        bool bInfoA = (a.category == HelperEvidence::CATEGORY_INFO);
        bool bInfoB = (b.category == HelperEvidence::CATEGORY_INFO);

        if (bInfoA != bInfoB) {
            return !bInfoA;  // facts last
        }

        return a.nWeight > b.nWeight;
    });
}

bool HelperVerdict::isObfuscatorType(const QString &sType, const QString &sName)
{
    return sType.contains("obfusc", Qt::CaseInsensitive) || sName.contains("obfusc", Qt::CaseInsensitive);
}

QStringList HelperVerdict::getCheckHints(const HelperEvidence::INDICATOR &indicator, const HelperEvidence::RESULT &evidence)
{
    static const QSet<QString> stChecks = {"antidebug_code", "antivm_code", "analysis_tools"};

    if (!stChecks.contains(indicator.sId)) {
        return QStringList();
    }

    struct HINT {
        QString sCheck;  // as HelperCodeChecks::SITE::sWhat names it
        QString sText;
        QString sName;   // how the line starts; empty: sCheck
    };

    QList<HINT> listHints;

    if (evidence.bIsNET) {
        const QString sFalse = tr("replace the call with false.");
        listHints = {{"Debugger.IsAttached", sFalse},
                     {"Debugger.IsLogging", sFalse},
                     {"IsDebuggerPresent", sFalse},
                     {"CheckRemoteDebuggerPresent", tr("after the call, set the variable it fills to false.")},
                     {"ProcessDebugPort", tr("after the call, set the variable it fills to 0.")},
                     {"ProcessDebugObjectHandle", tr("after the call, set the variable it fills to 0.")},
                     {"ProcessDebugFlags", tr("after the call, set the variable it fills to 1 (0 means a debugger).")},
                     {"ThreadHideFromDebugger", tr("delete the call.")}};
    } else {
        const QString sScylla = tr("ScyllaHide covers it.");
        const QString sException = tr("the program waits for this exception. If x64dbg stops here, continue with Shift+F9 (pass the exception), do not step over it.");
        const QString sKernel = tr("only sees a kernel debugger. x64dbg does not trigger it.");
        listHints = {{"IsDebuggerPresent", tr("break after the call and set EAX to 0.")},
                     {"CheckRemoteDebuggerPresent", tr("after the call, set the variable it filled (second argument) to 0.")},
                     {"ProcessDebugPort", tr("after the call, set the variable it filled (third argument) to 0.")},
                     {"ProcessDebugObjectHandle", tr("after the call, set the variable it filled (third argument) to 0.")},
                     {"ProcessDebugFlags", tr("after the call, set the variable it filled (third argument) to 1 (0 means a debugger).")},
                     {"ThreadHideFromDebugger", tr("break on the call and change the second argument from 0x11 to 0.")},
                     {"SystemKernelDebuggerInformation", sKernel},
                     {"KdDebuggerEnabled", sKernel},
                     {"PEB.BeingDebugged", tr("set the byte at PEB+2 to 0 before it is read.")},
                     {"PEB.NtGlobalFlag", evidence.bIs64 ? tr("set the dword at PEB+0xBC to 0 before it is read.") : tr("set the dword at PEB+0x68 to 0 before it is read.")},
                     {"heap flags", tr("start the program first, then attach x64dbg: the flags are only set when a debugger starts it.")},
                     {"OutputDebugString + GetLastError", sScylla},
                     {"BlockInput twice", sScylla},
                     {"(invalid handle)", sScylla, tr("Closing an invalid handle")},
                     {"(DebugObject)", sScylla, tr("NtQueryObject")},
                     {"NtYieldExecution", sScylla},
                     {"debug registers", tr("use normal breakpoints (F2) instead of hardware breakpoints.")},
                     {"0xCC scan", tr("use hardware breakpoints in the scanned code: they do not change its bytes.")},
                     {"RaiseException(DBG_CONTROL_C)", sException},
                     {"PAGE_GUARD page", sException},
                     {"int 2Dh", sException},
                     {"ICEBP", sException},
                     {"trap flag", sException},
                     {"patches Dbg", tr("only stops attaching. Start the program in x64dbg instead."), tr("Patched attach function")},
                     {"parent process", evidence.bIsElf ? tr("start the program without gdb, then attach gdb to it.") : tr("start the program from Explorer, then attach x64dbg to it.")},
                     {"ptrace(PTRACE_TRACEME)", tr("in gdb, break after the call and set the result (EAX / RAX) to 0.")},
                     {"TracerPid", tr("in gdb, set the number to 0 after it is read.")},
                     {"SIGTRAP handler", tr("when gdb stops at the int3, continue with \"signal SIGTRAP\".")},
                     {"LD_PRELOAD", tr("start the program without LD_PRELOAD.")},
                     {"hypervisor bit", tr("break after CPUID and clear bit 31 of ECX.")},
                     {"hypervisor vendor (cpuid", tr("break after CPUID and set EBX, ECX and EDX to 0."), tr("hypervisor vendor")},
                     {"VMware backdoor", tr("break after the IN instruction and set EBX to 0.")}};
        listHints.append({" twice", tr("do not step between the two time readings. Break after the second one."), tr("Timing")});
    }

    // .NET: dnSpyEx shows the RVA of each method, not addresses
    auto address = [&](const QString &sAddress) {
        return evidence.bIsNET ? QString("RVA 0x%1").arg(sAddress.toULongLong(nullptr, 16) - evidence.nImageBase, 0, 16) : QString("0x%1").arg(sAddress.toLower());
    };

    auto addOnce = [](QStringList *pList, const QString &sText) {
        if (!pList->contains(sText)) {
            pList->append(sText);
        }
    };

    static const QRegularExpression rxPlace("^0x([0-9A-Fa-f]+): ");
    static const QRegularExpression rxNames("\"[^\"]*\"");
    static const QRegularExpression rxReaction("-> ([^;]+?) at 0x([0-9A-Fa-f]+)");
    QMap<qint32, QStringList> mapPlaces;  // index in listHints -> where
    QStringList listJumps;
    QStringList listMixes;

    // the places as HelperEvidence writes them: "0x401000: IsDebuggerPresent -> quits (ExitProcess) at 0x401020; ..."
    for (const QString &sPlace : indicator.sDetails.split("; ")) {
        const QRegularExpressionMatch place = rxPlace.match(sPlace);

        if (!place.hasMatch()) {
            continue;
        }

        const QString sChecks = QString(sPlace).remove(rxNames);

        for (qint32 i = 0; i < listHints.count(); i++) {
            const QString &sCheck = listHints.at(i).sCheck;

            if (sChecks.contains(sCheck) && ((sCheck != QString(" twice")) || QString(sChecks).remove("BlockInput twice").contains(sCheck))) {
                addOnce(&mapPlaces[i], address(place.captured(1)));
            }
        }

        QRegularExpressionMatchIterator reactions = rxReaction.globalMatch(sChecks);

        while (reactions.hasNext()) {
            const QRegularExpressionMatch reaction = reactions.next();
            addOnce(reaction.captured(1).startsWith("mixes") ? &listMixes : &listJumps, address(reaction.captured(2)));
        }
    }

    QStringList listResult;

    for (QMap<qint32, QStringList>::const_iterator iter = mapPlaces.constBegin(); iter != mapPlaces.constEnd(); ++iter) {
        const HINT &hint = listHints.at(iter.key());
        const QString sName = hint.sName.isEmpty() ? hint.sCheck : hint.sName;
        listResult.append(tr("%1, near %2: %3").arg(sName, iter.value().join(", "), hint.sText));
    }

    if (!listJumps.isEmpty()) {
        const QString sWhere = listJumps.join(", ");
        listResult.append(evidence.bIsNET   ? tr("Any check: the \"if\" that leads to %1 decides. Reverse or delete it.").arg(sWhere)
                          : evidence.bIsElf ? tr("Any check: the conditional jump that leads to %1 decides. In gdb, break on it and set $pc to its other side.").arg(sWhere)
                                            : tr("Any check: the conditional jump that leads to %1 decides. In x64dbg, break on it and change the flag it tests (ZF for je / jne).").arg(sWhere));
    }

    if (!listMixes.isEmpty()) {
        listResult.append(tr("At %1 the answer goes into a calculation: correct the answer itself, there is no jump to change.").arg(listMixes.join(", ")));
    }

    if (evidence.bIsNET && !listResult.isEmpty()) {
        listResult.append(tr("To change .NET code: in dnSpyEx, right-click the method -> Edit Method (C#), or Edit IL Instructions if that does not compile. Save a copy. The RVA is in the comment above each method."));
    }

    return listResult;
}

QString HelperVerdict::getRecordTitle(const XScanEngine::SCANSTRUCT &scanStruct)
{
    QString sResult;

    if (scanStruct.bIsHeuristic) {
        sResult += "(Heur) ";
    } else if (scanStruct.bIsAHeuristic) {
        sResult += "(A-Heur) ";
    }

    QString sType = XScanEngine::translateType(scanStruct.sType);

    if (!sType.isEmpty()) {
        sResult += sType + ": ";
    }

    sResult += scanStruct.sName;

    if (!scanStruct.sVersion.isEmpty()) {
        sResult += QString(" (%1)").arg(scanStruct.sVersion);
    }

    return sResult;
}

// every reason of a heuristic detection ("a + b - signature x") is about the data after the image
static bool _onlyAboutOverlay(const QString &sDetails)
{
    const QStringList listReasons = sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts);

    for (const QString &sReason : listReasons) {
        if (!sReason.contains("overlay", Qt::CaseInsensitive)) {
            return false;
        }
    }

    return !listReasons.isEmpty();
}

// A DiE heuristic reason that is only unusual, not proof by itself. Some are common in ordinary native programs
// (measured on 900 installed ones); the .NET ones are things ordinary compilers and the framework's own libraries
// produce too: SuppressIldasmAttribute ("Anti-ILDASM"), two folded constants with an operator ("Math mutations"),
// references to the reflection-emit APIs ("Calls encrypt", "Virtualization"), a System.Reflection.ObfuscationAttribute
// ("Watermark"), an assembly name unlike the module name ("Modified build info"), odd-looking names ("Bad namings").
// The distinctive .NET techniques (control flow, calli/ldftn tricks, invalid opcodes, a named protector runtime) are
// not listed here, so they keep the full weight.
static bool _isMinorReason(const QString &sReason)
{
    static const QRegularExpression regExpMinor(
        "^(Custom DOS|No IAT|Empty IAT|Empty EAT|No EAT|Phantom EAT|Strange exports|No-SEH|Section names repeating|Text section is not first|Only one section|"
        "Anti-debug|High entropy VA without ASLR|ASLR with stripped relocs|Sections like Nullsoft|Sections like WiX|EXE in imports|Too many sections|Sections like a protector|Recurring import names|Embedded PE|Base of code mismatch|SFX|"
        "EXE as DLL|Short names|Watermark|Modified build info|Modified managed EP|CLR constructor|Virtualization|Anti-ILDASM|Math mutations|Calls encrypt|Bad namings|Strange EP position|"
        ".* has wrong (offset|size)|.* zero padding)",
        QRegularExpression::CaseInsensitiveOption);

    return regExpMinor.match(sReason.trimmed()).hasMatch();
}

// DiE's generic heuristic gives its reasons ("a + b + c"). Some are signs of packing; others are only unusual (see
// _isMinorReason). Those count a little each, so that only several of them matter
static qint32 _heuristicWeight(const QString &sReasons, qint32 nFull)
{
    const QStringList listReasons = sReasons.split(QString(" + "), Qt::SkipEmptyParts);
    qint32 nResult = 0;

    for (const QString &sReason : listReasons) {
        if (!_isMinorReason(sReason)) {
            return nFull;  // a real sign among them
        }

        nResult += N_WEIGHT_HEURISTIC_MINOR;
    }

    return listReasons.isEmpty() ? nFull : qMin(nResult, nFull);
}

// every reason the heuristic gives is one of the unreliable ones (no distinctive sign among them)
static bool _onlyMinorReasons(const QString &sReasons)
{
    const QStringList listReasons = sReasons.split(QString(" + "), Qt::SkipEmptyParts);

    for (const QString &sReason : listReasons) {
        if (!_isMinorReason(sReason)) {
            return false;
        }
    }

    return !listReasons.isEmpty();
}

// a signature (no heuristic) names this packer
static bool _isNamed(const QList<XScanEngine::SCANSTRUCT> &listRecords, const char *pszName)
{
    return std::any_of(listRecords.cbegin(), listRecords.cend(), [pszName](const XScanEngine::SCANSTRUCT &record) {
        return !record.bIsHeuristic && !record.bIsAHeuristic && (record.sName == QString(pszName));
    });
}

// The version for the verdict, without the ones that were wrong for files whose packer version is known. The evidence
// list still shows what DiE says
static QString _versionForVerdict(const XScanEngine::SCANSTRUCT &record)
{
    if ((record.sName == QString("NsPack")) && ((record.sVersion == QString("2.X")) || (record.sVersion == QString("3.X")))) {
        return QString();  // a guess from the first section: 2.3 and 4.1 look like "3.X" too
    }

    if ((record.sName == QString("Enigma")) && record.sVersion.contains(" build ")) {
        return QString();  // the number in the file is not the release: 1.55 has 1.52, 3.1 has 3.90
    }

    if ((record.sName == QString("PECompact")) && record.sInfo.contains("unknown magic") && record.sVersion.startsWith("3.")) {
        return QString("3.X");  // a build DiE does not know
    }

    if ((record.sName == QString("VMProtect")) && (record.sVersion == QString("2.0.3-2.13"))) {
        return QString("2.X");  // 2.46 as well
    }

    return record.sVersion;
}

// DiE rules that also match ordinary files: VMProtect's "DS" only counts bit instructions near the entry point, the
// Warbird rule for drivers takes PAGEVRFY (the Driver Verifier's code) for a sign, and .NET Reactor "2.X-3.X" is only the
// entry point every Delphi program starts with (Inno Setup's own setups among them). Doubtful when the code is readable
// and the protector's own sections (or .NET code) are missing. UPX is also claimed for sections that are only named UPX0 /
// UPX1: the real one unpacks into a section that is writable and executable, and its code is not readable before
bool HelperVerdict::isDoubtful(const XScanEngine::SCANSTRUCT &record, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords)
{
    if (record.bIsHeuristic || record.bIsAHeuristic) {
        return false;
    }

    // DiE only looks for the word "KoiVM"; the real one keeps its byte code in a metadata stream of its own
    if (record.sName.contains("KoiVM", Qt::CaseInsensitive)) {
        return evidence.bIsNET && evidence.bNetOrdinaryStreams;
    }

    // "elf walk" is five fixed bytes, anywhere in the code
    if (record.sName.contains("obfusheader", Qt::CaseInsensitive)) {
        return record.sInfo == QString("elf walk");
    }

    // PELock without a version only counts common instructions after the entry point: VMProtect's code matches by chance
    if ((record.sName == QString("PELock")) && record.sVersion.isEmpty()) {
        return std::any_of(listRecords.cbegin(), listRecords.cend(), [](const XScanEngine::SCANSTRUCT &other) {
            return !other.bIsHeuristic && !other.bIsAHeuristic && other.sName.startsWith("VMProtect", Qt::CaseInsensitive);
        });
    }

    // VMProtect's "DS" (see above) also fits Armadillo's entry code
    if (record.sName.contains("VMProtect", Qt::CaseInsensitive) && (record.sInfo == QString("DS")) && _isNamed(listRecords, "Armadillo")) {
        return evidence.sPackerOfSections != QString("VMProtect");
    }

    // ASProtect "SKE 2.72+" is the start ASPack 2.12 and later have too; ASPack also names its section
    if ((record.sName == QString("ASProtect")) && (record.sVersion == QString("SKE 2.72+"))) {
        return (evidence.sPackerOfSections == QString("ASPack")) && _isNamed(listRecords, "ASPack");
    }

    if (!evidence.bCodeReadable) {
        return false;
    }

    // PELock "2.X" is the start of every Visual C++ 2003 program
    if ((record.sName == QString("PELock")) && (record.sVersion == QString("2.X"))) {
        return true;
    }

    static const QRegularExpression regExpWarbird("^(\\?g_Encry.*|PROTDATA|PAGEwx[1-6])$");
    bool bUnusual = false;
    bool bWarbird = false;
    bool bUnpacksInto = false;

    for (const HelperEvidence::SECTION &section : evidence.listSections) {
        if (section.nIndex >= 0) {
            bUnusual = bUnusual || section.bIsUnusualName;
            bWarbird = bWarbird || regExpWarbird.match(section.sName).hasMatch();
            bUnpacksInto = bUnpacksInto || (section.bWrite && section.bExecute);
        }
    }

    if (record.sName.contains("VMProtect", Qt::CaseInsensitive)) {
        return (record.sInfo == QString("DS")) && !bUnusual;
    }

    if (record.sName.contains("Warbird", Qt::CaseInsensitive)) {
        return !bWarbird;
    }

    if (record.sName.contains(".NET Reactor", Qt::CaseInsensitive)) {
        return !evidence.bIsNET && (record.sVersion == QString("2.X-3.X"));
    }

    if (record.sName.compare("UPX", Qt::CaseInsensitive) == 0) {
        return !bUnpacksInto;
    }

    return false;
}

QList<HelperEvidence::INDICATOR> HelperVerdict::getDetectionIndicators(const QList<XScanEngine::SCANSTRUCT> &listRecords, bool bIsNet)
{
    // DiE's own detections are the strongest evidence; heuristic ones carry their reasons in sInfo
    QList<HelperEvidence::INDICATOR> listResult;

    for (qint32 i = 0; i < listRecords.count(); i++) {
        const XScanEngine::SCANSTRUCT &record = listRecords.at(i);

        if (record.sName.isEmpty()) {
            continue;
        }

        bool bIsObfuscator = isObfuscatorType(record.sType, record.sName);
        // the heuristic calls these "Protection: Anti analysis"
        bool bIsAnti = record.sType.contains("anti", Qt::CaseInsensitive) || record.sName.startsWith("Anti analysis", Qt::CaseInsensitive);

        if (!bIsObfuscator && !bIsAnti && !HelperHints::isPackingType(record.sType)) {
            continue;
        }

        bool bIsHeuristic = record.bIsHeuristic || record.bIsAHeuristic;

        HelperEvidence::INDICATOR indicator = {};
        indicator.sId = QString("die_detection");
        indicator.category = bIsAnti ? HelperEvidence::CATEGORY_ANTIANALYSIS : (bIsObfuscator ? HelperEvidence::CATEGORY_OBFUSCATION : HelperEvidence::CATEGORY_PACKING);
        indicator.severity = bIsHeuristic ? HelperEvidence::SEVERITY_MEDIUM : HelperEvidence::SEVERITY_HIGH;
        indicator.nWeight = bIsHeuristic ? N_WEIGHT_DETECTION_HEURISTIC : N_WEIGHT_DETECTION;

        if (bIsHeuristic && !record.sInfo.isEmpty()) {
            indicator.nWeight = _heuristicWeight(record.sInfo, N_WEIGHT_DETECTION_HEURISTIC);

            if (bIsAnti) {
                // it goes by names and strings alone; checks confirmed in the code have their own indicators
                indicator.nWeight = qMin(indicator.nWeight, 2 * N_WEIGHT_HEURISTIC_MINOR);
            } else if (bIsNet && bIsObfuscator && _onlyMinorReasons(record.sInfo)) {
                // the .NET obfuscation heuristic read only names and attributes the framework's own libraries carry
                // too (System.Private.CoreLib, mscorlib, Microsoft.VisualBasic.Core); several of them still fall short
                // of "obfuscated". Our own measured signs (net_obfuscated_names, net_string_decryptors) confirm real
                // obfuscation on their own
                indicator.nWeight = qMin(indicator.nWeight, 2 * N_WEIGHT_HEURISTIC_MINOR);
            }

            indicator.severity = (indicator.nWeight < 15) ? HelperEvidence::SEVERITY_LOW : HelperEvidence::SEVERITY_MEDIUM;
        }
        indicator.sTitle = QString("DiE: %1").arg(getRecordTitle(record));

        QStringList listDetails;

        if (!record.sInfo.isEmpty()) {
            listDetails.append(record.sInfo);
        }

        if (!record.varInfo.isEmpty()) {
            QString sPath = QDir::fromNativeSeparators(record.varInfo2);
            listDetails.append(tr("signature %1 (%2)").arg(record.varInfo, sPath.contains("/db_custom/", Qt::CaseInsensitive) ? tr("custom DB") : tr("main DB")));
        }

        indicator.sDetails = listDetails.join(QString(" - "));
        indicator.location = HelperEvidence::LOCATION_NONE;
        indicator.nOffset = -1;

        listResult.append(indicator);
    }

    return listResult;
}

bool HelperVerdict::isPacked(const RESULT &verdict, const HelperEvidence::RESULT &evidence)
{
    if (verdict.listNamedPackers.isEmpty() && evidence.bIsNET && (evidence.nNetCostura > 0)) {
        return false;  // the compressed data behind the score are the libraries Costura.Fody embeds, not a packed program
    }

    return !verdict.listNamedPackers.isEmpty() || (verdict.nPackingScore >= N_PACKED_SCORE);
}

bool HelperVerdict::isObfuscated(const RESULT &verdict)
{
    return !verdict.listNamedObfuscators.isEmpty() || (verdict.nObfuscationScore >= N_OBFUSCATED_SCORE);
}

bool HelperVerdict::isImportTableMissing(const HelperEvidence::RESULT &evidence)
{
    return evidence.nImportFunctions <= N_IMPORTS_MISSING;
}

// --- how likely is packing? Signs of one kind mostly have one cause (dense data gives a dense section, a dense file and
// a DiE guess about both), so each kind counts as one witness: its strongest sign, and a little for the others. Different
// kinds add up. The numbers are bits (log2): how much rarer a sign is in ordinary programs than in packed ones, measured
// on 2,600 installed programs and capped, as rarer ones cannot be measured with that many
enum FAMILY {
    FAMILY_SIGNATURE = 0,
    FAMILY_CODE,
    FAMILY_DATA,
    FAMILY_LAYOUT,
    FAMILY_START,
    FAMILY_IMPORTS,
    FAMILY_MARK,
    __FAMILY_SIZE
};

static const double D_BITS_PROOF = 14.0;       // an exact signature, or code that was tested and is not code
static const double D_BITS_CODE = 10.0;        // the same, from fewer instructions or only a part of the code
static const double D_BITS_MAX = 8.0;          // any other sign, however rare
static const double D_BITS_MINOR = 5.5;        // a sign its own check already found an ordinary reason for
static const double D_BITS_SAME_KIND = 2.0;    // at most, for all further signs of one kind
static const double D_BITS_START = -9.0;       // before any sign: few programs are packed
static const double D_BITS_READABLE = -10.0;   // the code was tested and is ordinary code, or there is none to pack
static const double D_SCORE_PER_BIT = 5.0;     // 0 bits = N_SUSPICIOUS_SCORE, 5 bits = N_PACKED_SCORE

static FAMILY _familyOfReason(const QString &sReason)
{
    static const QRegularExpression regExpData("compress|entropy|encrypted", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression regExpStart("\\bEP\\b|entry ?point", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression regExpImports("IAT|import", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression regExpLayout("RWX|wrong (offset|size)|section|virtual|Base of code|Base/Size", QRegularExpression::CaseInsensitiveOption);

    if (regExpData.match(sReason).hasMatch()) {
        return FAMILY_DATA;
    } else if (regExpStart.match(sReason).hasMatch()) {
        return FAMILY_START;
    } else if (regExpImports.match(sReason).hasMatch()) {
        return FAMILY_IMPORTS;
    } else if (regExpLayout.match(sReason).hasMatch()) {
        return FAMILY_LAYOUT;
    }

    return FAMILY_MARK;
}

static FAMILY _familyOfSign(const QString &sId)
{
    static const QHash<QString, FAMILY> mapFamilies = {
        {"code_not_readable", FAMILY_CODE},       {"code_one_byte_key", FAMILY_CODE},          {"code_long_key", FAMILY_CODE},
        {"code_partly_not_readable", FAMILY_CODE}, {"high_entropy_section", FAMILY_DATA},       {"high_file_entropy", FAMILY_DATA},
        {"few_sections_high_entropy", FAMILY_DATA}, {"overlay_high_entropy", FAMILY_DATA},      {"virtual_only_section", FAMILY_LAYOUT},
        {"raw_smaller_than_virtual", FAMILY_LAYOUT}, {"first_section_empty", FAMILY_LAYOUT},    {"rwx_section", FAMILY_LAYOUT},
        {"unusual_section_names", FAMILY_LAYOUT}, {"sections_missing", FAMILY_LAYOUT},         {"ep_outside_sections", FAMILY_START},
        {"ep_last_section", FAMILY_START},        {"ep_not_executable", FAMILY_START},         {"ep_not_first_code_section", FAMILY_START},
        {"ep_rwx_section", FAMILY_START},         {"ep_writable_section", FAMILY_START},       {"ep_stub_pattern", FAMILY_START},
        {"ep_not_in_file", FAMILY_START},         {"imports_rebuilt", FAMILY_IMPORTS},         {"no_imports", FAMILY_IMPORTS},
        {"few_imports", FAMILY_IMPORTS}};

    return mapFamilies.value(sId, FAMILY_MARK);
}

// signs that ordinary programs show too; every other one is rare enough for the cap
static double _bitsOfSign(const QString &sId, FAMILY family, qint32 nWeight)
{
    if (family == FAMILY_CODE) {
        return (nWeight >= N_WEIGHT_DETECTION) ? D_BITS_PROOF : D_BITS_CODE;
    } else if (sId == QString("upx_mark")) {
        return D_BITS_CODE;
    } else if (sId == QString("unusual_section_names")) {
        return 3.5;
    } else if (sId == QString("no_imports")) {
        return (nWeight <= 8) ? 4.7 : D_BITS_MAX;
    } else if (sId == QString("high_file_entropy")) {
        return (nWeight <= 3) ? 5.1 : ((nWeight <= 6) ? 6.8 : D_BITS_MAX);
    } else if (sId == QString("high_entropy_section")) {
        return (nWeight <= 3) ? 5.9 : ((nWeight <= 10) ? 7.2 : D_BITS_MAX);
    }

    return (nWeight <= N_WEIGHT_HEURISTIC_MINOR) ? D_BITS_MINOR : D_BITS_MAX;
}

// nWeight is that of the whole guess: below the full one its real reasons were explained already
static double _bitsOfHeuristic(FAMILY family, const QString &sReason, qint32 nWeight)
{
    if ((nWeight >= N_WEIGHT_DETECTION_HEURISTIC) && !_isMinorReason(sReason)) {
        return D_BITS_MAX;
    }

    return (family == FAMILY_MARK) ? 3.4 : D_BITS_MINOR;
}

struct PACKING_SCORE {
    qint32 nScore;                    // 0..100
    bool bProven;                     // the code itself shows it
    QList<FAMILY> listFamilies;       // the kinds that speak for it, strongest first
};

static PACKING_SCORE _scorePacking(const HelperEvidence::RESULT &evidence, const QList<HelperEvidence::INDICATOR> &listIndicators)
{
    PACKING_SCORE result = {};
    QList<double> listBits[__FAMILY_SIZE];
    bool bMeasured[__FAMILY_SIZE] = {};  // a sign of the Helper's own, not only DiE's guess
    bool bEncryptedData = false;

    for (const HelperEvidence::INDICATOR &indicator : listIndicators) {
        static const QSet<QString> stEncryptedData = {"encrypted_data", "encrypted_resources", "net_high_entropy", "net_encrypted_resources"};
        bEncryptedData = bEncryptedData || stEncryptedData.contains(indicator.sId);

        if ((indicator.category != HelperEvidence::CATEGORY_PACKING) || (indicator.nWeight <= 0)) {
            continue;
        }

        if (indicator.sId != QString("die_detection")) {
            const FAMILY family = _familyOfSign(indicator.sId);
            listBits[family].append(_bitsOfSign(indicator.sId, family, indicator.nWeight));
            bMeasured[family] = true;
            result.bProven = result.bProven || ((family == FAMILY_CODE) && (indicator.nWeight >= N_WEIGHT_DETECTION));
        } else if (indicator.severity == HelperEvidence::SEVERITY_HIGH) {
            listBits[FAMILY_SIGNATURE].append(D_BITS_PROOF);
            bMeasured[FAMILY_SIGNATURE] = true;
        } else if (indicator.sTitle.contains("Heur)")) {
            QMap<FAMILY, double> mapFamilies;  // once per kind, however many reasons
            const QStringList listReasons = indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts);

            for (const QString &sReason : listReasons) {
                const FAMILY family = _familyOfReason(sReason);
                mapFamilies[family] = qMax(mapFamilies.value(family, 0.0), _bitsOfHeuristic(family, sReason, indicator.nWeight));
            }

            for (auto it = mapFamilies.constBegin(); it != mapFamilies.constEnd(); ++it) {
                listBits[it.key()].append(it.value());
            }
        }
    }

    // what only DiE's guess speaks for is one witness, whatever it lists
    qint32 nGuess = -1;

    for (qint32 i = 0; i < __FAMILY_SIZE; i++) {
        std::sort(listBits[i].begin(), listBits[i].end(), std::greater<double>());

        if (!listBits[i].isEmpty() && !bMeasured[i]) {
            if (nGuess == -1) {
                nGuess = i;
            } else if (listBits[i].first() > listBits[nGuess].first()) {
                listBits[nGuess].clear();
                nGuess = i;
            } else {
                listBits[i].clear();
            }
        }
    }

    double dBits = D_BITS_START;
    QList<QPair<double, FAMILY>> listFound;

    for (qint32 i = 0; i < __FAMILY_SIZE; i++) {
        if (!listBits[i].isEmpty()) {
            const double dStrongest = listBits[i].takeFirst();
            const double dFamily = dStrongest + qMin(D_BITS_SAME_KIND, std::accumulate(listBits[i].cbegin(), listBits[i].cend(), 0.0) / 4);
            listFound.append(qMakePair(dFamily, (FAMILY)i));
            dBits += dFamily;
        }
    }

    // a .NET library with nothing but <Module> in it holds resources only
    const bool bNothingToPack = evidence.bNoCode || (evidence.bIsNET && evidence.bIsDll && (evidence.nNetTypes == 1));

    if (evidence.bCodeReadable || bNothingToPack) {
        dBits += D_BITS_READABLE;
    }

    // dense data and nothing else: the encrypted data that was found, not a packed program. Missing imports and nothing
    // else: a packed program would also hold its packed content
    if ((listFound.count() == 1) && ((bEncryptedData && (listFound.first().second == FAMILY_DATA)) || (listFound.first().second == FAMILY_IMPORTS))) {
        dBits = qMin(dBits, -1.0);
    }

    std::stable_sort(listFound.begin(), listFound.end(), [](const QPair<double, FAMILY> &a, const QPair<double, FAMILY> &b) { return a.first > b.first; });

    for (const QPair<double, FAMILY> &found : std::as_const(listFound)) {
        result.listFamilies.append(found.second);
    }

    result.nScore = qBound(0, qRound(HelperVerdict::N_SUSPICIOUS_SCORE + D_SCORE_PER_BIT * dBits), 100);

    // the packed content must be somewhere in the file: without dense data or unreadable code an odd layout stays a weak sign
    const bool bContent = std::any_of(listFound.cbegin(), listFound.cend(), [](const QPair<double, FAMILY> &found) {
        return (found.second == FAMILY_SIGNATURE) || (found.second == FAMILY_CODE) || (found.second == FAMILY_DATA);
    });

    if (!bContent && (result.nScore >= HelperVerdict::N_PACKED_SCORE)) {
        result.nScore = HelperVerdict::N_PACKED_SCORE - 1;
    }

    return result;
}

// findings that were followed in the code or decoded, not only guessed from names and entropy
static bool _isProof(const HelperEvidence::INDICATOR &indicator)
{
    static const QSet<QString> stProof = {"hidden_program", "sections_broken"};
    static const QSet<QString> stChecks = {"antidebug_code", "antivm_code", "analysis_tools"};

    // a check whose answer changes what the program does ("IsDebuggerPresent -> ends the program"); functions with names
    return stProof.contains(indicator.sId) || (stChecks.contains(indicator.sId) && indicator.sDetails.contains("->")) ||
           ((indicator.sId == QString("hidden_functions")) && !indicator.sDetails.contains("names not found")) || ((indicator.sId == QString("net_string_decryptors")) && (indicator.nWeight >= 25)) ||
           ((indicator.sId == QString("tls_callbacks")) && (indicator.nWeight >= 10));
}

// one finding of the obfuscation or anti-analysis kind; only signs that are more than "low" count
static HelperVerdict::CERTAINTY _certaintyOf(const QList<HelperEvidence::INDICATOR> &listIndicators, HelperEvidence::CATEGORY category)
{
    static const QSet<QString> stStrong = {"virtual_machine", "flattened_code", "antidebug_code", "antivm_code", "analysis_tools"};
    QSet<QString> stIds;
    bool bStrong = false;

    for (const HelperEvidence::INDICATOR &indicator : listIndicators) {
        if ((indicator.category != category) || (indicator.severity < HelperEvidence::SEVERITY_MEDIUM)) {
            continue;
        }

        if (_isProof(indicator)) {
            return HelperVerdict::CERTAINTY_CONFIRMED;
        }

        stIds.insert(indicator.sId);
        bStrong = bStrong || stStrong.contains(indicator.sId) || (indicator.nWeight >= 25);
    }

    return stIds.isEmpty() ? HelperVerdict::CERTAINTY_NONE : ((bStrong || (stIds.count() >= 2)) ? HelperVerdict::CERTAINTY_LIKELY : HelperVerdict::CERTAINTY_WEAK);
}

QString HelperVerdict::certaintyToString(CERTAINTY certainty)
{
    switch (certainty) {
        case CERTAINTY_CONFIRMED: return tr("confirmed");
        case CERTAINTY_LIKELY: return tr("likely");
        case CERTAINTY_WEAK: return tr("weak signs");
        default: return QString();
    }
}

QStringList HelperVerdict::getCertaintyTexts(const RESULT &verdict)
{
    QStringList listResult;

    if (verdict.packing != CERTAINTY_NONE) {
        listResult.append(tr("packing: %1 (%2)").arg(certaintyToString(verdict.packing), verdict.listPackingReasons.join(", ")));
    }

    if (verdict.obfuscation != CERTAINTY_NONE) {
        listResult.append(tr("obfuscation: %1").arg(certaintyToString(verdict.obfuscation)));
    }

    if (verdict.antiAnalysis != CERTAINTY_NONE) {
        listResult.append(tr("anti-analysis: %1").arg(certaintyToString(verdict.antiAnalysis)));
    }

    return listResult;
}

HelperVerdict::RESULT HelperVerdict::compute(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords)
{
    RESULT result = {};

    // --- merge DiE detections with the file evidence, rank everything by weight
    QList<HelperEvidence::INDICATOR> listDetections = getDetectionIndicators(listRecords, evidence.bIsNET);

    // DiE's heuristic names Costura.Fody's embedded libraries as a generic packer; the evidence confirmed Costura, so
    // it explains the hit rather than adding to the packing score
    if (evidence.nNetCostura > 0) {
        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            bool bHeuristic = (indicator.severity != HelperEvidence::SEVERITY_HIGH);

            bool bNamesCostura = indicator.sDetails.contains("Costura", Qt::CaseInsensitive) || indicator.sTitle.contains("Costura", Qt::CaseInsensitive);

            if (bHeuristic && (indicator.category == HelperEvidence::CATEGORY_PACKING) && bNamesCostura) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (Costura.Fody)");
            } else if (bHeuristic && (indicator.category == HelperEvidence::CATEGORY_OBFUSCATION) && indicator.sDetails.startsWith("CLR constructor")) {
                // a module initializer: Costura.Fody's loader starts that way (other signs of obfuscation still count)
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (Costura.Fody's loader)");
            }
        }
    }

    bool bWarbirdDoubtful = false;
    bool bUpxDoubtful = false;

    for (const XScanEngine::SCANSTRUCT &record : listRecords) {
        if (!isDoubtful(record, evidence, listRecords)) {
            continue;
        }

        const bool bUpx = (record.sName.compare("UPX", Qt::CaseInsensitive) == 0);
        const bool bNameOnly = bUpx || record.sName.contains("KoiVM", Qt::CaseInsensitive);
        bWarbirdDoubtful = bWarbirdDoubtful || record.sName.contains("Warbird", Qt::CaseInsensitive);
        bUpxDoubtful = bUpxDoubtful || bUpx;

        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if (indicator.sTitle == QString("DiE: %1").arg(getRecordTitle(record))) {
                indicator.severity = HelperEvidence::SEVERITY_LOW;
                indicator.nWeight = N_WEIGHT_HEURISTIC_MINOR;
                indicator.sDetails += bNameOnly ? tr(" (not %1, only named like it)").arg(record.sName)
                                                : (evidence.bCodeReadable ? tr(" (doubtful: the code is readable)") : tr(" (doubtful: a very short match)"));
            }
        }
    }

    // DiE's heuristic repeats the same mistake from the section names
    const QStringList listMistaken = (bWarbirdDoubtful ? QStringList({"Sections like Warbird"}) : QStringList()) +
                                     (bUpxDoubtful ? QStringList({"Sections like UPX", "Sections collision (\"UPX\")"}) : QStringList());

    if (!listMistaken.isEmpty()) {
        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            const QStringList listReasons = indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts);

            QStringList listOther = listReasons;

            for (const QString &sMistaken : listMistaken) {
                listOther.removeAll(sMistaken);
            }

            if ((indicator.nWeight == N_WEIGHT_DETECTION_HEURISTIC) && (listOther.count() < listReasons.count())) {
                indicator.nWeight = qMin(N_WEIGHT_DETECTION_HEURISTIC,
                                         N_WEIGHT_HEURISTIC_MINOR + (listOther.isEmpty() ? 0 : _heuristicWeight(listOther.join(QString(" + ")), N_WEIGHT_DETECTION_HEURISTIC)));
                indicator.severity = (indicator.nWeight < 15) ? HelperEvidence::SEVERITY_LOW : HelperEvidence::SEVERITY_MEDIUM;
            }
        }
    }

    // "No IAT" is the missing import table once more
    const bool bNoImports = std::any_of(evidence.listIndicators.cbegin(), evidence.listIndicators.cend(), [](const HelperEvidence::INDICATOR &indicator) { return indicator.sId == "no_imports"; });

    for (HelperEvidence::INDICATOR &indicator : listDetections) {
        const QString sReasons = indicator.sDetails.section(QString(" - signature "), 0, 0).trimmed();

        if (bNoImports && (indicator.severity != HelperEvidence::SEVERITY_HIGH) && ((sReasons == QString("No IAT")) || (sReasons == QString("Empty IAT")))) {
            indicator.category = HelperEvidence::CATEGORY_INFO;
            indicator.severity = HelperEvidence::SEVERITY_INFO;
            indicator.nWeight = 0;
        }
    }

    // an empty section that is read-only or one page at most: no program can be unpacked into it
    {
        static const QRegularExpression regExpLayout("^Section #\\d+ \\(\"(.*)\"\\) has (RWX|wrong (offset|size|offset/size))$", QRegularExpression::CaseInsensitiveOption);
        QSet<QString> stEmpty;

        for (const HelperEvidence::SECTION &section : evidence.listSections) {
            if ((section.nIndex >= 0) && (section.nRawSize == 0) && ((!section.bWrite && !section.bExecute) || (section.nVirtualSize <= 0x1000))) {
                stEmpty.insert(section.sName);
            }
        }

        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if (stEmpty.isEmpty() || (indicator.severity == HelperEvidence::SEVERITY_HIGH) || (indicator.category != HelperEvidence::CATEGORY_PACKING)) {
                continue;
            }

            const QStringList listReasons = indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts);
            QStringList listOther;

            for (const QString &sReason : listReasons) {
                const QRegularExpressionMatch match = regExpLayout.match(sReason.trimmed());

                if (!match.hasMatch() || !stEmpty.contains(match.captured(1))) {
                    listOther.append(sReason.trimmed());
                }
            }

            if (listOther.count() == listReasons.count()) {
                continue;
            }

            indicator.nWeight = listOther.isEmpty() ? 0 : qMin(indicator.nWeight, _heuristicWeight(listOther.join(QString(" + ")), N_WEIGHT_DETECTION_HEURISTIC));
            indicator.severity = !indicator.nWeight ? HelperEvidence::SEVERITY_INFO : ((indicator.nWeight < 15) ? HelperEvidence::SEVERITY_LOW : HelperEvidence::SEVERITY_MEDIUM);
            indicator.category = !indicator.nWeight ? HelperEvidence::CATEGORY_INFO : indicator.category;
            indicator.sDetails += tr(" (an empty section)");
        }
    }

    // DiE's heuristic also reads the programs inside the file: a section this file does not have says nothing about it
    {
        static const QRegularExpression regExpSection("^(?:EP-)?section #\\d+ \\(\"([A-Za-z0-9._]+)\"\\)", QRegularExpression::CaseInsensitiveOption);
        QSet<QString> stNames;

        for (const HelperEvidence::SECTION &section : evidence.listSections) {
            stNames.insert(section.sName);
        }

        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if ((indicator.severity == HelperEvidence::SEVERITY_HIGH) || (indicator.category != HelperEvidence::CATEGORY_PACKING) || evidence.listSections.isEmpty()) {
                continue;
            }

            const QStringList listReasons = indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts);
            bool bElsewhere = !listReasons.isEmpty();

            for (const QString &sReason : listReasons) {
                const QRegularExpressionMatch match = regExpSection.match(sReason.trimmed());
                bElsewhere = bElsewhere && match.hasMatch() && !match.captured(1).isEmpty() && !stNames.contains(match.captured(1));
            }

            if (bElsewhere) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (a program inside the file)");
            }
        }
    }

    {
        QSet<QString> stData;

        for (const QString &sName : evidence.listDenseNotRandom) {
            stData.insert(sName);
        }

        for (const HelperEvidence::SECTION &section : evidence.listSections) {
            if ((section.nIndex >= 0) && !section.bExecute && (evidence.bCodeReadable || evidence.bNoCode)) {
                stData.insert(section.sName);
            }
        }

        const bool bWixSetup = evidence.bCodeReadable && std::any_of(evidence.listSections.cbegin(), evidence.listSections.cend(), [](const HelperEvidence::SECTION &section) { return section.sName == ".wixburn"; });

        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if ((indicator.nWeight == N_WEIGHT_DETECTION_HEURISTIC) && (indicator.category == HelperEvidence::CATEGORY_PACKING)) {
                static const QRegularExpression regExpCompressed("^Section #\\d+ \\(\"(.*)\"\\) compressed$");
                static const QRegularExpression regExpInit("^Section #\\d+ \\(\"(INIT|\\.textbss)\"\\) has RWX$");
                QStringList listOther;
                qint32 nRepeated = 0;

                for (const QString &sReason : indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts)) {
                    const QRegularExpressionMatch match = regExpCompressed.match(sReason);

                    if ((match.hasMatch() && stData.contains(match.captured(1))) || regExpInit.match(sReason).hasMatch() || (bWixSetup && (sReason == QString("Overlay high entropy")))) {
                        nRepeated++;
                    } else {
                        listOther.append(sReason);
                    }
                }

                if (nRepeated) {
                    indicator.nWeight = qMin(N_WEIGHT_DETECTION_HEURISTIC, 3 + (listOther.isEmpty() ? 0 : _heuristicWeight(listOther.join(QString(" + ")), N_WEIGHT_DETECTION_HEURISTIC)));
                    indicator.severity = (indicator.nWeight < 15) ? HelperEvidence::SEVERITY_LOW : HelperEvidence::SEVERITY_MEDIUM;
                }
            }
        }
    }

    // DiE calls PyInstaller a packer; it is a wrapper around byte code, and no native code is compressed. (A real packer
    // on top of it is still named by its own detection.)
    const bool bPyInstaller = (evidence.wrapper.format == HelperWrapper::FORMAT_PYINSTALLER);
    const bool bNuitka = (evidence.wrapper.format == HelperWrapper::FORMAT_NUITKA);  // the same for Nuitka
    // the data after the image is the wrapper's or the installer's archive
    const bool bArchiveAfterImage = evidence.wrapper.isValid() && (evidence.wrapper.format != HelperWrapper::FORMAT_ELECTRON);

    if ((evidence.bOverlayIsSignature || evidence.bOverlayIsZip) && !bArchiveAfterImage) {
        // "Overlay high entropy" / "Strange overlay" is the digital signature, or a ZIP archive
        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if ((indicator.category == HelperEvidence::CATEGORY_PACKING) && (indicator.severity != HelperEvidence::SEVERITY_HIGH) && _onlyAboutOverlay(indicator.sDetails)) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += evidence.bOverlayIsZip ? tr(" (a ZIP archive)") : tr(" (the digital signature)");
            }
        }
    }

    if (bArchiveAfterImage) {
        for (HelperEvidence::INDICATOR &indicator : listDetections) {
            if (bNuitka && (indicator.category == HelperEvidence::CATEGORY_PACKING) && indicator.sTitle.contains("Nuitka", Qt::CaseInsensitive)) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (Python compiled to native code)");
                continue;
            }

            // DiE's heuristic "Section #1 (".rdata") compressed": the section that holds Nuitka's archive
            if (evidence.wrapper.bOneFile && (indicator.category == HelperEvidence::CATEGORY_PACKING) && indicator.sTitle.contains("(Heur)") && !indicator.sDetails.contains(" + ")) {
                for (const HelperEvidence::SECTION &section : evidence.listSections) {
                    if ((section.nIndex >= 0) && (evidence.wrapper.nArchiveOffset >= section.nRawOffset) && (evidence.wrapper.nArchiveOffset < section.nRawOffset + section.nRawSize) &&
                        indicator.sDetails.contains(QString("(\"%1\") compressed").arg(section.sName))) {
                        indicator.category = HelperEvidence::CATEGORY_INFO;
                        indicator.severity = HelperEvidence::SEVERITY_INFO;
                        indicator.nWeight = 0;
                        indicator.sDetails += tr(" (Nuitka's archive)");
                        break;
                    }
                }
            }

            if (bPyInstaller && (indicator.category == HelperEvidence::CATEGORY_PACKING) && indicator.sTitle.contains("PyInstaller", Qt::CaseInsensitive)) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (a wrapper: the program is Python byte code)");
                continue;
            }

            // DiE's heuristic on the data after the image: that is the wrapper's or installer's archive. When every
            // reason it gives ("a + b") is about the overlay it says nothing; otherwise the other reasons count alone
            if ((indicator.category == HelperEvidence::CATEGORY_PACKING) && (indicator.severity != HelperEvidence::SEVERITY_HIGH) && _onlyAboutOverlay(indicator.sDetails)) {
                indicator.category = HelperEvidence::CATEGORY_INFO;
                indicator.severity = HelperEvidence::SEVERITY_INFO;
                indicator.nWeight = 0;
                indicator.sDetails += tr(" (%1's archive)").arg(evidence.wrapper.sName);
            } else if ((indicator.category == HelperEvidence::CATEGORY_PACKING) && (indicator.severity != HelperEvidence::SEVERITY_HIGH) &&
                       indicator.sTitle.contains("(Heur)") && indicator.sDetails.contains(" - signature ")) {
                QStringList listOther;

                for (const QString &sReason : indicator.sDetails.section(QString(" - signature "), 0, 0).split(QString(" + "), Qt::SkipEmptyParts)) {
                    if (!sReason.contains("overlay", Qt::CaseInsensitive)) {
                        listOther.append(sReason.trimmed());
                    }
                }

                const qint32 nWeight = _heuristicWeight(listOther.join(QString(" + ")), indicator.nWeight);

                if (nWeight < indicator.nWeight) {
                    indicator.nWeight = nWeight;
                    indicator.severity = HelperEvidence::SEVERITY_LOW;
                    indicator.sDetails += tr(" (the overlay is %1's archive)").arg(evidence.wrapper.sName);
                }
            }
        }
    }

    QList<HelperEvidence::INDICATOR> listAll = listDetections + evidence.listIndicators;
    _rank(&listAll);

    for (qint32 i = 0; i < listRecords.count(); i++) {
        const XScanEngine::SCANSTRUCT &record = listRecords.at(i);

        if (record.sName.isEmpty() || record.bIsHeuristic || record.bIsAHeuristic || isDoubtful(record, evidence, listRecords)) {
            continue;
        }

        const QString sVersion = _versionForVerdict(record);
        QString sLabel = record.sName + (sVersion.isEmpty() ? QString() : QString(" %1").arg(sVersion));

        if (isObfuscatorType(record.sType, record.sName)) {
            result.listNamedObfuscators.append(sLabel);
        } else if (HelperHints::isPackingType(record.sType) && !(bPyInstaller && record.sName.contains("PyInstaller", Qt::CaseInsensitive)) &&
                   !(bNuitka && record.sName.contains("Nuitka", Qt::CaseInsensitive))) {
            result.listNamedPackers.append(sLabel);
        }
    }

    const bool bOwnName = !evidence.sProtector.isEmpty() && result.listNamedPackers.isEmpty();

    if (bOwnName) {
        result.listNamedPackers.append(evidence.sProtector);
    }

    const PACKING_SCORE packingScore = _scorePacking(evidence, listAll);
    const bool bNamedPacker = !result.listNamedPackers.isEmpty();
    const qint32 nPackingScore = (bNamedPacker && (packingScore.nScore < N_PACKED_SCORE)) ? N_PACKED_SCORE : packingScore.nScore;

    // While the file is packed, some "obfuscation" facts are just side effects of the packing: the stub
    // resolves imports itself and the strings are compressed. Keep them visible, but do not let them
    // claim the file is obfuscated on top of being packed.
    if (!result.listNamedPackers.isEmpty() || (nPackingScore >= N_PACKED_SCORE)) {
        static const QSet<QString> stExplainedByPacking = {"dynamic_api_resolution", "low_string_density", "code_entropy_elevated", "encrypted_data"};

        for (qint32 i = 0; i < listAll.count(); i++) {
            HelperEvidence::INDICATOR &indicator = listAll[i];

            if (stExplainedByPacking.contains(indicator.sId)) {
                indicator.severity = HelperEvidence::SEVERITY_LOW;
                indicator.nWeight = qMin(indicator.nWeight, 2);
                indicator.sDetails += tr(" (expected while the file is packed)");
            }
        }

        _rank(&listAll);
    }

    qint32 nObfuscationScore = 0;

    for (qint32 i = 0; i < listAll.count(); i++) {
        if ((listAll.at(i).category == HelperEvidence::CATEGORY_OBFUSCATION) || (listAll.at(i).category == HelperEvidence::CATEGORY_ANTIANALYSIS)) {
            nObfuscationScore += listAll.at(i).nWeight;
        }
    }

    nObfuscationScore = qMin(100, nObfuscationScore);

    // --- verdict
    // one protector is enough for red; green only when every packer named is one the Helper unpacks
    bool bProtector = !evidence.sProtector.isEmpty();
    bool bSimplePacker = !result.listNamedPackers.isEmpty();

    for (const XScanEngine::SCANSTRUCT &record : listRecords) {
        const bool bNamed = !record.sName.isEmpty() && !record.bIsHeuristic && !record.bIsAHeuristic && !isDoubtful(record, evidence, listRecords);
        bProtector = bProtector || (bNamed && !isObfuscatorType(record.sType, record.sName) &&
                                    (record.sType.contains("protect", Qt::CaseInsensitive) || record.sType.contains("virtualiz", Qt::CaseInsensitive)));
    }

    for (const QString &sName : result.listNamedPackers) {
        static const QStringList listSimpleWindows = {"UPX", "ASPack", "FSG", "MEW", "NsPack", "Petite", "yoda's Crypter", "yC"};
        static const QStringList listSimpleLinux = {"UPX"};
        const QStringList &listSimple = evidence.bIsElf ? listSimpleLinux : listSimpleWindows;
        bSimplePacker = bSimplePacker && std::any_of(listSimple.cbegin(), listSimple.cend(), [&sName](const QString &sSimple) {
                            return (sName.compare(sSimple, Qt::CaseInsensitive) == 0) || sName.startsWith(sSimple + QString(" "), Qt::CaseInsensitive);
                        });
    }

    // --- how sure is it?
    if (!result.listNamedPackers.isEmpty()) {
        // a protector's signature in a program whose code can be read: one of the two is wrong. Not for MoleBox: its
        // starter is ordinary code, the program is in the data after the image
        const bool bMoleBox = result.listNamedPackers.first().startsWith("MoleBox");
        const bool bContradicted = bProtector && evidence.bCodeReadable && evidence.sProtector.isEmpty() && !bMoleBox;
        result.packing = bContradicted ? CERTAINTY_LIKELY : CERTAINTY_CONFIRMED;
        result.listPackingReasons.append(bOwnName ? tr("found in the code") : (bContradicted ? tr("signature, but readable code") : tr("signature")));
    } else if (nPackingScore >= N_SUSPICIOUS_SCORE) {
        result.packing = (nPackingScore < N_PACKED_SCORE) ? CERTAINTY_WEAK : (packingScore.bProven ? CERTAINTY_CONFIRMED : CERTAINTY_LIKELY);

        const QStringList listNames = {tr("signature"), tr("unreadable code"), tr("dense data"), tr("section layout"), tr("entry point"), tr("imports"), tr("packer marks")};

        for (FAMILY family : packingScore.listFamilies) {
            result.listPackingReasons.append(listNames.at(family));
        }
    }

    result.obfuscation = result.listNamedObfuscators.isEmpty() ? _certaintyOf(listAll, HelperEvidence::CATEGORY_OBFUSCATION) : CERTAINTY_CONFIRMED;
    result.antiAnalysis = _certaintyOf(listAll, HelperEvidence::CATEGORY_ANTIANALYSIS);

    const QColor colorPacked = bProtector ? HelperColors::protector() : (bSimplePacker ? HelperColors::simplePacker() : HelperColors::packing());
    QColor colorKind;  // of the main finding, the first line of the headline

    // one line of the headline in the colour of what it names
    auto headlinePart = [&colorKind](const QColor &color, const QString &sHtml) {
        colorKind = colorKind.isValid() ? colorKind : color;

        return QString("<span style='color:%1'>%2</span>").arg(color.name(), sHtml);
    };

    QString sHeadline;
    QString sShort;
    QString sTabTitle;
    bool bNotPacked = false;
    QStringList listFound;     // what else the file is, and what was found in it
    QStringList listHeadline;  // the same for the headline, one line each

    // sAlone: not packed, the finding is the verdict; sBehind: how it follows a packed verdict
    auto addFound = [&](const QString &sAlone, const QString &sBehind) {
        const QString &sText = bNotPacked ? sAlone : sBehind;

        if (!sText.isEmpty()) {
            listFound.append(sText);
        }
    };

    bool bOnlyWarbird = !result.listNamedPackers.isEmpty();

    for (const QString &sName : result.listNamedPackers) {
        bOnlyWarbird = bOnlyWarbird && sName.contains("Warbird", Qt::CaseInsensitive);
    }

    // VMProtect without packing: every code section still has its content in the file (packed: filled at the start only)
    bool bOnlyVMProtect = !result.listNamedPackers.isEmpty();

    for (const QString &sName : result.listNamedPackers) {
        bOnlyVMProtect = bOnlyVMProtect && sName.startsWith("VMProtect", Qt::CaseInsensitive);
    }

    for (const HelperEvidence::SECTION &section : evidence.listSections) {
        bOnlyVMProtect = bOnlyVMProtect && !((section.nIndex >= 0) && section.bExecute && (section.nRawSize == 0) && (section.nVirtualSize > 0));
    }

    if (bOnlyWarbird) {
        // Windows' own protection: some functions are encrypted, the rest of the program is ordinary
        sHeadline = tr("PROTECTED: %1 - parts of the code are encrypted, the program itself is not packed").arg(result.listNamedPackers.join(", "));
        sShort = tr("Protected: %1 (parts of the code)").arg(result.listNamedPackers.join(", "));
        sTabTitle = tr("Packing: %1").arg(result.listNamedPackers.first());
        result.level = LEVEL_PACKED;
    } else if (bOwnName || bOnlyVMProtect) {
        sHeadline = tr("PROTECTED: %1").arg(result.listNamedPackers.join(", "));
        sShort = tr("Protected: %1").arg(result.listNamedPackers.join(", "));
        sTabTitle = tr("Packing: %1").arg(result.listNamedPackers.first());
        result.level = LEVEL_PACKED;
    } else if (!result.listNamedPackers.isEmpty()) {
        sHeadline = tr("PACKED / PROTECTED: %1").arg(result.listNamedPackers.join(", "));
        sShort = tr("Packed: %1").arg(result.listNamedPackers.join(", "));
        sTabTitle = tr("Packing: %1").arg(result.listNamedPackers.first());
        result.level = LEVEL_PACKED;
    } else if (nPackingScore >= N_PACKED_SCORE) {
        const bool bConfirmed = (result.packing == CERTAINTY_CONFIRMED);
        const QString sPacker = evidence.sPackerOfSections.isEmpty() ? tr("unknown packer") : tr("looks like %1").arg(evidence.sPackerOfSections);
        sHeadline = bConfirmed ? tr("PACKED - %1").arg(sPacker) : tr("LIKELY PACKED - %1").arg(sPacker);
        sShort = bConfirmed ? tr("Packed (%1)").arg(sPacker) : tr("Likely packed (%1)").arg(sPacker);
        sTabTitle = bConfirmed ? tr("Packing: %1").arg(sPacker) : tr("Packing: likely packed");
        result.level = LEVEL_PACKED;
    } else if (nPackingScore >= N_SUSPICIOUS_SCORE) {
        sHeadline = tr("POSSIBLY PACKED - weak signs only");
        sShort = tr("Possibly packed");
        sTabTitle = tr("Packing: possibly packed");
        result.level = LEVEL_SUSPICIOUS;
    } else {
        bNotPacked = true;  // the text then starts with what else was found
        result.level = LEVEL_CLEAN;
    }

    if (!bNotPacked) {
        listHeadline.append(headlinePart(colorPacked, sHeadline.toHtmlEscaped()));  // a version can be text out of the file
    }

    if (evidence.wrapper.isValid() && !isPacked(result, evidence) && (nPackingScore < N_PACKED_SCORE)) {
        // what matters about such a file: the EXE is only the starter, or only the setup
        if (evidence.wrapper.bUninstaller) {
            listHeadline.append(headlinePart(HelperColors::wrapper(), tr("UNINSTALLER (%1)").arg(evidence.wrapper.sName.toHtmlEscaped())));
            addFound(evidence.wrapper.sName, tr(": %1").arg(evidence.wrapper.sName));
        } else if (evidence.wrapper.bInstaller) {
            listHeadline.append(headlinePart(HelperColors::wrapper(), tr("INSTALLER (%1): the files it installs are inside").arg(evidence.wrapper.sName.toHtmlEscaped())));
            addFound(tr("%1 installer").arg(evidence.wrapper.sName), tr(": %1 installer").arg(evidence.wrapper.sName));
        } else if (bNuitka) {
            listHeadline.append(headlinePart(HelperColors::wrapper(), tr("%1 PROGRAM compiled with Nuitka").arg(evidence.wrapper.sLanguage.toUpper().toHtmlEscaped())));
            addFound(tr("%1 program (Nuitka)").arg(evidence.wrapper.sLanguage), tr(": %1 program (Nuitka)").arg(evidence.wrapper.sLanguage));
        } else {
            listHeadline.append(headlinePart(HelperColors::wrapper(), tr("%1 PROGRAM in a wrapper (%2): the EXE only starts it").arg(evidence.wrapper.sLanguage.toUpper().toHtmlEscaped(), evidence.wrapper.sName.toHtmlEscaped())));
            addFound(tr("%1 program (%2)").arg(evidence.wrapper.sLanguage, evidence.wrapper.sName), tr(": %1 program (%2)").arg(evidence.wrapper.sLanguage, evidence.wrapper.sName));
        }
    }

    if (bNotPacked && !listFound.isEmpty()) {
        sTabTitle = listFound.first();  // "NSIS installer", "AutoIt program (...)"; a protection below comes first
    }

    if (!result.listNamedObfuscators.isEmpty()) {
        listHeadline.append(headlinePart(HelperColors::obfuscation(), tr("OBFUSCATED: %1").arg(result.listNamedObfuscators.join(", ")).toHtmlEscaped()));
        addFound(tr("Obfuscated: %1").arg(result.listNamedObfuscators.join(", ")), tr(" + obfuscated (%1)").arg(result.listNamedObfuscators.join(", ")));
        sTabTitle = bNotPacked ? tr("Obfuscated: %1").arg(result.listNamedObfuscators.first()) : sTabTitle + tr(" + obfuscated");
        result.level = LEVEL_PACKED;
    } else {
        // name what was found instead of only a score: "ANTI-ANALYSIS: Anti-debug APIs, TLS callbacks"
        QStringList listObfuscation;
        QStringList listAnti;

        for (qint32 i = 0; i < listAll.count(); i++) {
            const HelperEvidence::INDICATOR &indicator = listAll.at(i);

            if (indicator.severity < HelperEvidence::SEVERITY_MEDIUM) {
                continue;
            }

            if (indicator.category == HelperEvidence::CATEGORY_OBFUSCATION) {
                listObfuscation.append(indicator.sTitle);
            } else if (indicator.category == HelperEvidence::CATEGORY_ANTIANALYSIS) {
                listAnti.append(indicator.sTitle);
            }
        }

        QStringList listParts;

        if (!listObfuscation.isEmpty()) {
            listParts.append(headlinePart(HelperColors::obfuscation(), tr("OBFUSCATION: %1").arg(QStringList(listObfuscation.mid(0, 3)).join(", ")).toHtmlEscaped()));
        }

        if (!listAnti.isEmpty()) {
            listParts.append(headlinePart(HelperColors::antiAnalysis(), tr("ANTI-ANALYSIS: %1").arg(QStringList(listAnti.mid(0, 3)).join(", ")).toHtmlEscaped()));
        }

        const QString sObfuscated = (result.obfuscation == CERTAINTY_CONFIRMED) ? tr("Obfuscated") : ((result.obfuscation == CERTAINTY_LIKELY) ? tr("Likely obfuscated") : tr("Possibly obfuscated"));

        if (!listParts.isEmpty()) {
            listHeadline.append(listParts.join(QString(" | ")));

            if (!listObfuscation.isEmpty()) {
                addFound(sObfuscated, tr(" + obfuscation"));
            }

            if (!listAnti.isEmpty()) {
                addFound(tr("Anti-analysis"), listObfuscation.isEmpty() ? tr(" + anti-analysis") : QString());
            }

            if (bNotPacked) {
                sTabTitle = listObfuscation.isEmpty() ? tr("Anti-analysis") : sObfuscated;
                result.level = LEVEL_SUSPICIOUS;
            } else {
                sTabTitle += listObfuscation.isEmpty() ? tr(" + anti-analysis") : tr(" + obfuscation");
            }
        }
    }

    if (bNotPacked) {
        if (listFound.isEmpty()) {
            listHeadline.append(headlinePart(HelperColors::nothing(), tr("NO PROTECTION FOUND")));
            listFound.append(tr("No protection found"));
        }

        // "Likely obfuscated + anti-analysis"
        sShort = listFound.first();

        for (qint32 i = 1; i < listFound.count(); i++) {
            sShort += QString(" + ") + listFound.at(i).left(1).toLower() + listFound.at(i).mid(1);
        }

        sTabTitle = sTabTitle.isEmpty() ? tr("Protection: none") : sTabTitle;
    } else {
        sShort += listFound.join(QString());
    }

    result.color = colorKind;
    result.sHeadlineHtml = listHeadline.join(QString("<br>"));
    result.sShort = sShort;
    result.sTabTitle = sTabTitle;
    result.nPackingScore = nPackingScore;
    result.nObfuscationScore = nObfuscationScore;
    result.listIndicators = listAll;

    return result;
}

qint32 HelperVerdict::getBestDetectionIndex(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints)
{
    // named signature > heuristic, and a detection with a hint > one without
    qint32 nBestIndex = -1;
    qint32 nBestScore = -1;

    for (qint32 i = 0; i < listRecords.count(); i++) {
        const XScanEngine::SCANSTRUCT &record = listRecords.at(i);

        if (record.sName.isEmpty()) {
            continue;
        }

        if (!HelperHints::isPackingType(record.sType) && !isObfuscatorType(record.sType, record.sName)) {
            continue;
        }

        if (isDoubtful(record, evidence, listRecords)) {
            continue;
        }

        qint32 nScore = 0;

        if (!record.bIsHeuristic && !record.bIsAHeuristic) {
            nScore += 2;
        }

        if (hints.lookup(record.sName, nullptr)) {
            nScore += 1;
        }

        if (nScore > nBestScore) {
            nBestScore = nScore;
            nBestIndex = i;
        }
    }

    return nBestIndex;
}
