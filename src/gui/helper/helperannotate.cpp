// DiE Helper (fork addition): annotation scripts for Ghidra and IDA (see helperannotate.h).
#include "helperannotate.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QSet>

#include "helperelf.h"
#include "xpe.h"

static const qint32 N_ENTRY_BYTES = 16;      // bytes at the entry point the scripts compare before changing anything
static const qint32 N_MAX_COMMENT = 240;     // characters of one recovered string kept in a comment
static const qint32 N_MAX_LABEL = 200;
static const qint64 N_CODE_CHECKS_MAX = 32 * 1024 * 1024;  // code read for the debugger checks

bool HelperAnnotate::readHeader(const QString &sFileName, INPUT *pInput, QString *psError)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        *psError = tr("Cannot open %1: %2").arg(QDir::toNativeSeparators(sFileName), file.errorString());
        return false;
    }

    pInput->sFileName = sFileName;
    pInput->baEntryBytes.clear();
    pInput->listTlsRVAs.clear();
    pInput->nMainRVA = 0;
    pInput->bIsElf = HelperElf::isElf(file.peek(4));

    if (pInput->bIsElf) {
        const QByteArray baFile = file.readAll();
        const HelperElf::RESULT elf = HelperElf::parse(baFile);

        if (!elf.bIsValid) {
            *psError = elf.sError;
            return false;
        }

        XADDR nEnd = elf.nBase;

        for (const HelperElf::SEGMENT &segment : elf.listSegments) {
            nEnd = qMax(nEnd, segment.nAddress + (XADDR)qMax(segment.nMemorySize, segment.nFileSize));
        }

        auto toRva = [&](XADDR nAddress) { return ((nAddress > elf.nBase) && (nAddress < nEnd)) ? (quint32)(nAddress - elf.nBase) : 0; };

        pInput->bIs64 = elf.bIs64;
        pInput->nImageBase = elf.nBase;
        pInput->nSizeOfImage = (quint32)qMin<XADDR>(nEnd - elf.nBase, 0xFFFFFFFF);
        pInput->nEntryPointRVA = toRva(elf.nEntry);
        pInput->nMainRVA = toRva(elf.nMain);

        const qint64 nOffset = pInput->nEntryPointRVA ? HelperElf::toOffset(elf, elf.nEntry) : -1;

        if (nOffset >= 0) {
            pInput->baEntryBytes = baFile.mid(nOffset, N_ENTRY_BYTES);
        }

        pInput->listCodeChecks = elf.bIsX86 ? HelperCodeChecks::find(HelperCodeChecks::read(elf, baFile, N_CODE_CHECKS_MAX)) : QList<HelperCodeChecks::SITE>();

        return true;
    }

    XPE pe(&file);

    if (!pe.isValid()) {
        *psError = tr("Not a valid PE file.");
        return false;
    }

    XBinary::_MEMORY_MAP memoryMap = pe.getMemoryMap();

    pInput->bIs64 = pe.is64();
    pInput->nImageBase = pe.getOptionalHeader_ImageBase();
    pInput->nSizeOfImage = pe.getOptionalHeader_SizeOfImage();
    pInput->nEntryPointRVA = pe.getOptionalHeader_AddressOfEntryPoint();

    if (pInput->nEntryPointRVA) {
        qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, pInput->nEntryPointRVA);

        if (nOffset >= 0) {
            pInput->baEntryBytes = pe.read_array(nOffset, qMin((qint64)N_ENTRY_BYTES, pe.getSize() - nOffset));
        }
    }

    if (pe.isTLSPresent()) {
        const QList<XADDR> listCallbacks = pe.getTLS_CallbacksList(&memoryMap, nullptr);

        for (XADDR nAddress : listCallbacks) {
            if ((nAddress >= pInput->nImageBase) && (nAddress - pInput->nImageBase < pInput->nSizeOfImage)) {
                pInput->listTlsRVAs.append((quint32)(nAddress - pInput->nImageBase));
            }
        }
    }

    pInput->listCodeChecks = HelperCodeChecks::find(HelperCodeChecks::read(&pe, N_CODE_CHECKS_MAX));

    file.close();

    return true;
}

HelperAnnotate::INPUT HelperAnnotate::collect(const QString &sFileName, QStringList *pListLog, XBinary::PDSTRUCT *pPdStruct)
{
    INPUT result = {};
    QString sError;

    if (!readHeader(sFileName, &result, &sError)) {
        pListLog->append(sError);
        return result;
    }

    HelperStrings::RESULT strings = HelperStrings::recover(sFileName, pPdStruct);

    if (strings.bIsValid) {
        result.listStrings = strings.listRecords;
    } else {
        pListLog->append(tr("Strings: %1").arg(strings.sError));
    }

    if (result.bIsElf || !XBinary::isPdStructNotCanceled(pPdStruct)) {
        return result;  // API hashes and the library signatures are for Windows programs
    }

    HelperApiHash::RESULT hashes = HelperApiHash::scan(sFileName, pPdStruct);

    if (hashes.bIsValid) {
        result.listHashes = hashes.listHits;
        result.listCallSites = hashes.listCallSites;
    }

    if (!hashes.sError.isEmpty()) {
        pListLog->append(tr("API hashes: %1").arg(hashes.sError));
    }

    if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
        return result;
    }

    HelperLibSigs::RESULT libraries = HelperLibSigs::identify(sFileName, pPdStruct);

    if (libraries.bIsValid) {
        result.listLibraries = libraries.listMatches;

        if (!libraries.sAdvice.isEmpty()) {
            pListLog->append(tr("Library functions: %1").arg(libraries.sAdvice));
        }
    } else {
        pListLog->append(tr("Library functions: %1").arg(libraries.sError));
    }

    return result;
}

QString HelperAnnotate::_sanitizeLabel(const QString &sName)
{
    // letters, digits and the characters both Ghidra and IDA accept in names (C++ mangled names keep ? @ $)
    QString sResult;

    for (QChar c : sName) {
        bool bOk = ((c.unicode() < 0x80) && c.isLetterOrNumber()) || (c == '_') || (c == '?') || (c == '@') || (c == '$') || (c == '.');
        sResult.append(bOk ? c : QChar('_'));
    }

    if (sResult.isEmpty() || sResult.at(0).isDigit()) {
        sResult.prepend('_');
    }

    return sResult.left(N_MAX_LABEL);
}

static QString _readable(const QString &sText)
{
    // one comment line: control characters shown as escapes, long strings cut
    QString sResult;

    for (QChar c : sText) {
        if (c == '\n') {
            sResult += "\\n";
        } else if (c == '\r') {
            sResult += "\\r";
        } else if (c == '\t') {
            sResult += "\\t";
        } else if ((c.unicode() < 0x20) || (c.unicode() == 0x7F)) {
            sResult += QString("\\x%1").arg(c.unicode(), 2, 16, QChar('0'));
        } else {
            sResult += c;
        }
    }

    if (sResult.size() > N_MAX_COMMENT) {
        sResult = sResult.left(N_MAX_COMMENT) + "...";
    }

    return sResult;
}

QList<HelperAnnotate::ANNOTATION> HelperAnnotate::build(const INPUT &input, qint32 *pnSkipped)
{
    QMap<quint32, ANNOTATION> mapAnnotations;
    qint32 nSkipped = 0;

    auto toRva = [&](XADDR nAddress, quint32 *pnRVA) -> bool {
        if ((nAddress == (XADDR)-1) || (nAddress < input.nImageBase) || (nAddress - input.nImageBase >= input.nSizeOfImage)) {
            nSkipped++;
            return false;
        }

        *pnRVA = (quint32)(nAddress - input.nImageBase);
        return true;
    };

    auto at = [&](quint32 nRVA) -> ANNOTATION & {
        if (!mapAnnotations.contains(nRVA)) {
            ANNOTATION annotation = {};
            annotation.nRVA = nRVA;
            mapAnnotations.insert(nRVA, annotation);
        }

        return mapAnnotations[nRVA];
    };

    auto addComment = [](ANNOTATION *pAnnotation, const QString &sComment) {
        if (!pAnnotation->listComments.contains(sComment)) {
            pAnnotation->listComments.append(sComment);
        }
    };

    QSet<QString> stLabels;

    auto setLabel = [&](ANNOTATION *pAnnotation, const QString &sName, bool bFunction) {
        if (!pAnnotation->sLabel.isEmpty()) {
            return;  // a second name for the same place (aliases): the comment keeps it
        }

        QString sLabel = _sanitizeLabel(sName);
        QString sUnique = sLabel;

        for (qint32 i = 2; stLabels.contains(sUnique); i++) {
            sUnique = QString("%1_%2").arg(sLabel).arg(i);  // IDA refuses a name used twice
        }

        stLabels.insert(sUnique);
        pAnnotation->sLabel = sUnique;
        pAnnotation->bFunction = bFunction;
    };

    if (input.nEntryPointRVA && (input.nEntryPointRVA < input.nSizeOfImage)) {
        addComment(&at(input.nEntryPointRVA), tr("entry point"));
    }

    if (input.nMainRVA) {
        ANNOTATION &annotation = at(input.nMainRVA);
        setLabel(&annotation, QString("main"), true);
        addComment(&annotation, tr("main(): the program's own code starts here"));
    }

    for (qint32 i = 0; i < input.listTlsRVAs.count(); i++) {
        ANNOTATION &annotation = at(input.listTlsRVAs.at(i));
        setLabel(&annotation, QString("tls_callback_%1").arg(i), true);
        addComment(&annotation, tr("TLS callback: runs before the entry point"));
    }

    for (qint32 i = 0; i < input.listStoppedTlsRVAs.count(); i++) {
        if (input.listStoppedTlsRVAs.at(i) >= input.nSizeOfImage) {
            nSkipped++;
            continue;
        }

        ANNOTATION &annotation = at(input.listStoppedTlsRVAs.at(i));
        setLabel(&annotation, QString("tls_callback_%1").arg(i), true);
        addComment(&annotation, tr("TLS callback (stopped in this copy)"));
    }

    for (const HelperLibSigs::MATCH &match : input.listLibraries) {
        quint32 nRVA = match.nRVA;

        if (!nRVA && !toRva(match.nAddress, &nRVA)) {
            continue;
        }

        if (nRVA >= input.nSizeOfImage) {
            nSkipped++;
            continue;
        }

        ANNOTATION &annotation = at(nRVA);
        setLabel(&annotation, match.sName, true);
        addComment(&annotation, tr("library function %1 [%2]").arg(match.sName, match.sLibrary));
    }

    for (const HelperStrings::RECORD &record : input.listStrings) {
        quint32 nRVA = 0;

        if (record.sMethod.startsWith(".NET") || !toRva(record.nAddress, &nRVA)) {
            continue;
        }

        addComment(&at(nRVA), tr("string \"%1\" (%2)").arg(_readable(record.sString), record.sMethod));
    }

    for (const HelperApiHash::HIT &hit : input.listHashes) {
        quint32 nRVA = 0;

        if (!toRva(hit.nAddress, &nRVA)) {
            continue;
        }

        QString sApi = hit.sLibrary.isEmpty() ? hit.sFunction : QString("%1!%2").arg(hit.sLibrary, hit.sFunction);
        addComment(&at(nRVA), tr("API hash 0x%1 (%2) = %3").arg(hit.nHash, 8, 16, QChar('0')).arg(hit.sAlgorithm, sApi));
    }

    for (const HelperCodeChecks::SITE &site : input.listCodeChecks) {
        quint32 nRVA = 0;

        if (!toRva(site.nAddress, &nRVA)) {
            continue;
        }

        QString sComment;

        if (site.kind == HelperCodeChecks::KIND_DEBUGGER_API) {
            sComment = tr("debugger check: %1").arg(site.sWhat);
        } else if (site.kind == HelperCodeChecks::KIND_PEB_FLAG) {
            sComment = tr("debugger check: reads %1").arg(site.sWhat);
        } else if (site.kind == HelperCodeChecks::KIND_TIMING) {
            sComment = tr("time measured: %1 (a debugger makes the code slow)").arg(site.sWhat);
        } else if (site.kind == HelperCodeChecks::KIND_DEBUGGER_TRICK) {
            sComment = tr("debugger check: %1").arg(site.sWhat);
        } else if (site.kind == HelperCodeChecks::KIND_VM) {
            sComment = tr("virtual machine check: %1").arg(site.sWhat);
        } else if (site.kind == HelperCodeChecks::KIND_TOOL) {
            sComment = tr("looks for analysis tools: %1").arg(site.sWhat);
        }

        if ((site.kind != HelperCodeChecks::KIND_PROTECT) && (site.reaction != HelperCodeChecks::REACTION_NONE)) {
            sComment += tr(" -> %1 at 0x%2").arg(site.sReaction).arg(site.nReaction, 0, 16);
        }

        if (site.kind == HelperCodeChecks::KIND_PROTECT) {
            const QString sProtect = HelperCodeChecks::protectToString(site.nProtect);
            sComment = QString("%1(%2)").arg(site.sWhat, sProtect.isEmpty() ? QString("...") : sProtect);

            if (site.bRuntime) {
                sComment += tr(" - MinGW runtime start-up (pseudo-relocations)");
            }
        }

        addComment(&at(nRVA), sComment);
    }

    for (const HelperApiHash::CALLSITE &callSite : input.listCallSites) {
        quint32 nRVA = 0;

        if (callSite.sArgument.startsWith('?') || !toRva(callSite.nAddress, &nRVA)) {
            continue;  // the argument is computed at run time: nothing to say
        }

        QString sCallee = callSite.sCallee.section('!', -1);
        addComment(&at(nRVA), QString("%1(%2)").arg(sCallee, _readable(callSite.sArgument)));
    }

    if (pnSkipped) {
        *pnSkipped = nSkipped;
    }

    return mapAnnotations.values();
}

QString HelperAnnotate::_pyString(const QString &sText)
{
    // u"..." with only ASCII inside: valid in Jython 2.7 (Ghidra), PyGhidra and IDA's Python 3
    QString sResult = "u\"";
    const QList<uint> listCodes = sText.toUcs4();

    for (uint nCode : listCodes) {
        if (nCode == '\\') {
            sResult += "\\\\";
        } else if (nCode == '"') {
            sResult += "\\\"";
        } else if ((nCode < 0x20) || (nCode == 0x7F)) {
            sResult += QString("\\x%1").arg(nCode, 2, 16, QChar('0'));
        } else if (nCode < 0x80) {
            sResult += QChar((ushort)nCode);
        } else if (nCode <= 0xFFFF) {
            sResult += QString("\\u%1").arg(nCode, 4, 16, QChar('0'));
        } else {
            sResult += QString("\\U%1").arg(nCode, 8, 16, QChar('0'));
        }
    }

    sResult += "\"";

    return sResult;
}

static QString _asciiOnly(const QString &sText)
{
    QString sResult;

    for (QChar c : sText) {
        sResult += ((c.unicode() >= 0x20) && (c.unicode() < 0x7F)) ? c : QChar('?');
    }

    return sResult;
}

QString HelperAnnotate::_data(const INPUT &input, const QList<ANNOTATION> &listAnnotations)
{
    QStringList listBytes;

    for (char c : input.baEntryBytes) {
        listBytes.append(QString("0x%1").arg((quint8)c, 2, 16, QChar('0')));
    }

    QString sResult;
    sResult += QString("FILE_NAME = %1\n").arg(_pyString(QFileInfo(input.sFileName).fileName()));
    sResult += QString("IMAGE_BASE = 0x%1  # in the file's header; the script uses the database's own image base\n").arg(input.nImageBase, 0, 16);
    sResult += QString("IMAGE_SIZE = 0x%1\n").arg(input.nSizeOfImage, 0, 16);
    sResult += QString("ENTRY_RVA = 0x%1\n").arg(input.nEntryPointRVA, 0, 16);
    sResult += QString("ENTRY_BYTES = [%1]\n").arg(listBytes.join(", "));
    sResult += "\n";
    sResult += "# (rva, name or None, 1 = function start, comment or None)\n";
    sResult += "ITEMS = [\n";

    for (const ANNOTATION &annotation : listAnnotations) {
        sResult += QString("    (0x%1, %2, %3, %4),\n")
                       .arg(annotation.nRVA, 0, 16)
                       .arg(annotation.sLabel.isEmpty() ? QString("None") : _pyString(annotation.sLabel))
                       .arg(annotation.bFunction ? 1 : 0)
                       .arg(annotation.listComments.isEmpty() ? QString("None") : _pyString(annotation.listComments.join("\n")));
    }

    sResult += "]\n";

    return sResult;
}

static QString _header(const HelperAnnotate::INPUT &input, const QList<HelperAnnotate::ANNOTATION> &listAnnotations, const QString &sTool, const QString &sHowTo)
{
    qint32 nLabels = 0;
    qint32 nComments = 0;

    for (const HelperAnnotate::ANNOTATION &annotation : listAnnotations) {
        nLabels += annotation.sLabel.isEmpty() ? 0 : 1;
        nComments += annotation.listComments.count();
    }

    QString sResult;
    sResult += QString("# DiE-Helper annotations for %1, made %2 (UTC).\n").arg(_asciiOnly(QFileInfo(input.sFileName).fileName()), QDateTime::currentDateTimeUtc().toString("yyyy-MM-dd HH:mm"));

    if (input.bIsElf) {
        sResult += QString("# %1 name(s) and %2 comment(s) for %3: main(), recovered strings, debugger checks, mprotect calls and the entry\n").arg(nLabels).arg(nComments).arg(sTool);
        sResult += "# point, all found statically by DiE-Helper.\n";
    } else {
        sResult += QString("# %1 name(s) and %2 comment(s) for %3: library functions, recovered strings, API hashes,\n").arg(nLabels).arg(nComments).arg(sTool);
        sResult += "# GetProcAddress / LoadLibrary arguments, debugger checks, VirtualProtect calls, the entry point and TLS callbacks,\n";
        sResult += "# all found statically by DiE-Helper.\n";
    }

    sResult += "# The script only adds names and comments to the database; it never changes bytes. It keeps names that are\n";
    sResult += "# already there (yours, or the tool's own library names) and adds the Helper's name as a comment instead.\n";
    sResult += "# Addresses are relative to the image base, so it fits any copy with the same layout (for example the\n";
    sResult += "# .clean copy). Before changing anything it compares the bytes at the entry point; set FORCE = True to skip that.\n";
    sResult += sHowTo;

    return sResult;
}

QString HelperAnnotate::ghidraScript(const INPUT &input, const QList<ANNOTATION> &listAnnotations)
{
    QString sResult =
        _header(input, listAnnotations, "Ghidra",
                "# How to run: open the file in Ghidra and let the auto-analysis finish. Put this script into your ghidra_scripts\n"
                "# folder (or add its folder in Window -> Script Manager -> Manage Script Directories, ticked), click Refresh\n"
                "# Script List, select it (category DiE-Helper) and click Run.\n"
                "# Python in Ghidra 12 needs PyGhidra: start Ghidra with support\\pyghidraRun.bat. Older Ghidra runs it with Jython.\n"
                "# @category DiE-Helper\n");

    sResult += "\nfrom ghidra.program.model.symbol import SourceType\n\n";
    sResult += _data(input, listAnnotations);
    sResult +=
        "\n"
        "FORCE = False\n"
        "PREFIX = u\"DiE-Helper: \"\n"
        "\n"
        "\n"
        "def _addr(rva):\n"
        "    return currentProgram.getImageBase().add(rva)\n"
        "\n"
        "\n"
        "def _same_file():\n"
        "    a = _addr(ENTRY_RVA)\n"
        "    if not currentProgram.getMemory().contains(a):\n"
        "        return False\n"
        "    if not ENTRY_BYTES:\n"
        "        return True\n"
        "    try:\n"
        "        data = getBytes(a, len(ENTRY_BYTES))\n"
        "    except Exception:\n"
        "        return False\n"
        "    return [int(b) & 0xFF for b in data] == ENTRY_BYTES\n"
        "\n"
        "\n"
        "def _is_default(symbol):\n"
        "    return (symbol is None) or (symbol.getSource() == SourceType.DEFAULT)\n"
        "\n"
        "\n"
        "def _set_name(a, name, is_function):\n"
        "    if is_function:\n"
        "        f = getFunctionAt(a)\n"
        "        if f is None:\n"
        "            if createFunction(a, name) is not None:\n"
        "                return True\n"
        "        elif _is_default(f.getSymbol()):\n"
        "            f.setName(name, SourceType.USER_DEFINED)\n"
        "            return True\n"
        "        else:\n"
        "            return False\n"
        "    if not _is_default(getSymbolAt(a)):\n"
        "        return False\n"
        "    createLabel(a, name, True)\n"
        "    return True\n"
        "\n"
        "\n"
        "def _add_comment(a, text):\n"
        "    text = PREFIX + text.replace(u\"\\n\", u\"\\n\" + PREFIX)\n"
        "    old = getEOLComment(a)\n"
        "    if old:\n"
        "        if text in old:\n"
        "            return False\n"
        "        text = old + u\"\\n\" + text\n"
        "    setEOLComment(a, text)\n"
        "    return True\n"
        "\n"
        "\n"
        "def run():\n"
        "    if not FORCE and not _same_file():\n"
        "        print(\"DiE-Helper: the bytes at the entry point differ from \" + FILE_NAME + \": this script was made for another file. \"\n"
        "              \"Nothing was changed (set FORCE = True to apply it anyway).\")\n"
        "        return\n"
        "    names = 0\n"
        "    comments = 0\n"
        "    outside = 0\n"
        "    failed = 0\n"
        "    memory = currentProgram.getMemory()\n"
        "    for (rva, name, is_function, comment) in ITEMS:\n"
        "        a = _addr(rva)\n"
        "        if not memory.contains(a):\n"
        "            outside += 1\n"
        "            continue\n"
        "        try:\n"
        "            if name and _set_name(a, name, is_function):\n"
        "                names += 1\n"
        "            if comment and _add_comment(a, comment):\n"
        "                comments += 1\n"
        "        except Exception:\n"
        "            failed += 1\n"
        "    print(\"DiE-Helper: %d name(s) and %d comment(s) added, %d place(s) outside the program, %d failed.\" % (names, comments, outside, failed))\n"
        "\n"
        "\n"
        "run()\n";

    return sResult;
}

QString HelperAnnotate::idaScript(const INPUT &input, const QList<ANNOTATION> &listAnnotations)
{
    QString sResult = _header(input, listAnnotations, "IDA",
                              "# How to run: open the file in IDA (7.4 or newer, Python 3), then File -> Script file... and pick this file.\n");

    sResult += "\nimport ida_auto\nimport ida_bytes\nimport ida_funcs\nimport ida_name\nimport idaapi\nimport idc\n\n";
    sResult += _data(input, listAnnotations);
    sResult +=
        "\n"
        "FORCE = False\n"
        "PREFIX = \"DiE-Helper: \"\n"
        "\n"
        "\n"
        "def _ea(rva):\n"
        "    return idaapi.get_imagebase() + rva\n"
        "\n"
        "\n"
        "def _same_file():\n"
        "    ea = _ea(ENTRY_RVA)\n"
        "    if not ida_bytes.is_mapped(ea):\n"
        "        return False\n"
        "    if not ENTRY_BYTES:\n"
        "        return True\n"
        "    data = ida_bytes.get_bytes(ea, len(ENTRY_BYTES))\n"
        "    return (data is not None) and (list(bytearray(data)) == ENTRY_BYTES)\n"
        "\n"
        "\n"
        "def _set_name(ea, name, is_function):\n"
        "    if is_function and (ida_funcs.get_func(ea) is None):\n"
        "        ida_funcs.add_func(ea)\n"
        "    flags = ida_bytes.get_flags(ea)\n"
        "    if ida_bytes.has_name(flags) and not ida_bytes.has_dummy_name(flags):\n"
        "        return False  # a real name is there already (yours or a FLIRT library name)\n"
        "    return bool(idc.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK))\n"
        "\n"
        "\n"
        "def _add_comment(ea, text):\n"
        "    text = PREFIX + text.replace(\"\\n\", \"\\n\" + PREFIX)\n"
        "    old = idc.get_cmt(ea, 0)\n"
        "    if old:\n"
        "        if text in old:\n"
        "            return False\n"
        "        text = old + \"\\n\" + text\n"
        "    return bool(idc.set_cmt(ea, text, 0))\n"
        "\n"
        "\n"
        "def run():\n"
        "    ida_auto.auto_wait()\n"
        "    if not FORCE and not _same_file():\n"
        "        print(\"DiE-Helper: the bytes at the entry point differ from \" + FILE_NAME + \": this script was made for another file. \"\n"
        "              \"Nothing was changed (set FORCE = True to apply it anyway).\")\n"
        "        return\n"
        "    names = 0\n"
        "    comments = 0\n"
        "    outside = 0\n"
        "    failed = 0\n"
        "    for (rva, name, is_function, comment) in ITEMS:\n"
        "        ea = _ea(rva)\n"
        "        if not ida_bytes.is_mapped(ea):\n"
        "            outside += 1\n"
        "            continue\n"
        "        try:\n"
        "            if name and _set_name(ea, name, is_function):\n"
        "                names += 1\n"
        "            if comment and _add_comment(ea, comment):\n"
        "                comments += 1\n"
        "        except Exception:\n"
        "            failed += 1\n"
        "    print(\"DiE-Helper: %d name(s) and %d comment(s) added, %d place(s) outside the program, %d failed.\" % (names, comments, outside, failed))\n"
        "\n"
        "\n"
        "run()\n";

    return sResult;
}

static bool _writeText(const QString &sFileName, const QString &sText, QString *psError)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        *psError = QString("Cannot write %1: %2").arg(QDir::toNativeSeparators(sFileName), file.errorString());
        return false;
    }

    QByteArray baData = sText.toUtf8();
    bool bResult = (file.write(baData) == baData.size()) && file.flush();
    file.close();

    if (!bResult) {
        *psError = QString("Cannot write %1").arg(QDir::toNativeSeparators(sFileName));
    }

    return bResult;
}

HelperAnnotate::RESULT HelperAnnotate::write(const INPUT &input, const QString &sFolder, const QString &sBaseName)
{
    RESULT result = {};

    if (input.sFileName.isEmpty() || !input.nSizeOfImage) {
        result.sError = tr("No file header was read for the scripts.");
        return result;
    }

    QList<ANNOTATION> listAnnotations = build(input, &result.nSkipped);

    for (const ANNOTATION &annotation : listAnnotations) {
        result.nLabels += annotation.sLabel.isEmpty() ? 0 : 1;
        result.nComments += annotation.listComments.count();
    }

    if (listAnnotations.isEmpty()) {
        result.sError = tr("Nothing to annotate: no library function, hidden string, API hash or entry point was found.");
        return result;
    }

    QDir().mkpath(sFolder);
    result.sGhidraScript = QDir(sFolder).filePath(sBaseName + ".ghidra.py");
    result.sIdaScript = QDir(sFolder).filePath(sBaseName + ".ida.py");

    if (!_writeText(result.sGhidraScript, ghidraScript(input, listAnnotations), &result.sError) ||
        !_writeText(result.sIdaScript, idaScript(input, listAnnotations), &result.sError)) {
        return result;
    }

    result.bSuccess = true;
    result.listLog.append(tr("%1 name(s), %2 comment(s) at %3 place(s)").arg(result.nLabels).arg(result.nComments).arg(listAnnotations.count()));

    if (result.nSkipped > 0) {
        result.listLog.append(tr("%1 finding(s) outside the image left out").arg(result.nSkipped));
    }

    result.listLog.append(tr("Ghidra: %1").arg(QDir::toNativeSeparators(result.sGhidraScript)));
    result.listLog.append(tr("IDA: %1").arg(QDir::toNativeSeparators(result.sIdaScript)));

    return result;
}
