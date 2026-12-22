// DiE Helper (fork addition): the layout of a Linux program or library (see helperelf.h).
#include "helperelf.h"

#include <cstring>

static const qint32 N_MAX_SEGMENTS = 256;
static const qint32 N_MAX_SECTIONS = 4096;
static const qint32 N_MAX_DYNAMIC = 4096;
static const qint64 N_MAX_SYMBOLS = 400000;
static const qint64 N_MAX_RELOCATIONS = 400000;
static const qint32 N_MAX_NAME = 512;
static const qint32 N_START_CODE = 0x50;  // bytes of start code searched for the address of main

namespace {

// bounds-checked reads in the file's byte order; outside the file everything reads as 0
struct READER {
    const quint8 *p;
    qint64 nSize;
    bool bBig;
    bool b64;

    quint64 number(qint64 n, qint32 nBytes) const
    {
        quint64 nResult = 0;

        if ((n < 0) || (n > nSize - nBytes)) {
            return 0;
        }

        for (qint32 i = 0; i < nBytes; i++) {
            nResult |= (quint64)p[n + i] << (8 * (bBig ? (nBytes - 1 - i) : i));
        }

        return nResult;
    }

    quint16 u16(qint64 n) const { return (quint16)number(n, 2); }
    quint32 u32(qint64 n) const { return (quint32)number(n, 4); }
    quint64 word(qint64 n) const { return number(n, b64 ? 8 : 4); }

    QString text(qint64 n) const
    {
        if ((n < 0) || (n >= nSize)) {
            return QString();
        }

        const qint64 nMax = qMin<qint64>(N_MAX_NAME, nSize - n);
        const void *pEnd = memchr(p + n, 0, (size_t)nMax);

        return pEnd ? QString::fromLatin1((const char *)(p + n), (qsizetype)((const quint8 *)pEnd - (p + n))) : QString();
    }
};

}  // namespace

static QString _machineToString(quint16 nMachine)
{
    switch (nMachine) {
        case 3: return "x86";
        case 8: return "MIPS";
        case 20: return "PowerPC";
        case 21: return "PowerPC64";
        case 22: return "S390";
        case 40: return "ARM";
        case 62: return "x86-64";
        case 183: return "ARM64";
        case 243: return "RISC-V";
        default: return QString("machine %1").arg(nMachine);
    }
}

bool HelperElf::isElf(const QByteArray &baStart)
{
    return baStart.startsWith(QByteArray("\x7F" "ELF", 4));
}

qint64 HelperElf::toOffset(const RESULT &elf, XADDR nAddress)
{
    for (const SEGMENT &segment : elf.listSegments) {
        if ((nAddress >= segment.nAddress) && (nAddress - segment.nAddress < (XADDR)segment.nFileSize)) {
            return segment.nOffset + (qint64)(nAddress - segment.nAddress);
        }
    }

    return -1;
}

HelperElf::RESULT HelperElf::parse(const QByteArray &baFile)
{
    RESULT result = {};
    const qint64 nFileSize = baFile.size();

    if (!isElf(baFile) || (nFileSize < 52) || ((baFile.at(4) != 1) && (baFile.at(4) != 2)) || ((baFile.at(4) == 2) && (nFileSize < 64))) {
        result.sError = "Not a valid ELF file";
        return result;
    }

    const bool b64 = (baFile.at(4) == 2);
    const READER reader = {(const quint8 *)baFile.constData(), nFileSize, baFile.at(5) == 2, b64};
    const quint16 nType = reader.u16(16);

    if ((nType != 2) && (nType != 3)) {
        result.sError = "An ELF object file or memory dump, not a program or library";
        return result;
    }

    result.bIs64 = b64;
    result.bBigEndian = reader.bBig;
    result.nMachine = reader.u16(18);
    result.sMachine = _machineToString(result.nMachine);
    result.bIsX86 = !reader.bBig && (b64 ? (result.nMachine == 62) : (result.nMachine == 3));
    result.nEntry = reader.word(24);

    const quint64 nPhOffset = reader.word(b64 ? 32 : 28);
    const quint64 nShOffset = reader.word(b64 ? 40 : 32);
    const qint64 nTail = b64 ? 54 : 42;  // e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    const qint64 nPhSize = reader.u16(nTail);
    const qint32 nPhCount = qMin<qint32>(reader.u16(nTail + 2), N_MAX_SEGMENTS);
    const qint64 nShSize = reader.u16(nTail + 4);
    const qint32 nShCount = qMin<qint32>(reader.u16(nTail + 6), N_MAX_SECTIONS);
    const qint32 nShNames = reader.u16(nTail + 8);

    auto grow = [&](quint64 nStart, quint64 nLength) {
        if ((nStart <= (quint64)nFileSize) && (nLength <= (quint64)nFileSize - nStart)) {
            result.nEnd = qMax(result.nEnd, (qint64)(nStart + nLength));
        }
    };

    // the part of [nOffset, nOffset + nLength) that is in the file
    auto clamp = [&](quint64 nOffset, quint64 nLength) -> qint64 {
        return (nOffset >= (quint64)nFileSize) ? 0 : (qint64)qMin(nLength, (quint64)nFileSize - nOffset);
    };

    // ---- segments
    qint64 nDynamicOffset = -1;
    qint64 nDynamicSize = 0;
    bool bInterpreter = false;
    bool bBase = false;

    grow(nPhOffset, (quint64)nPhCount * nPhSize);

    for (qint32 i = 0; (nPhSize >= (b64 ? 56 : 32)) && (nPhOffset < (quint64)nFileSize) && (i < nPhCount); i++) {
        const qint64 n = (qint64)nPhOffset + i * nPhSize;
        const quint32 nSegmentType = reader.u32(n);
        const quint32 nFlags = reader.u32(n + (b64 ? 4 : 24));
        const quint64 nOffset = reader.word(n + (b64 ? 8 : 4));
        const quint64 nAddress = reader.word(n + (b64 ? 16 : 8));
        const quint64 nInFile = reader.word(n + (b64 ? 32 : 16));
        const quint64 nInMemory = reader.word(n + (b64 ? 40 : 20));

        if (nSegmentType == 1) {
            SEGMENT segment = {};
            segment.nOffset = (qint64)qMin(nOffset, (quint64)nFileSize);
            segment.nFileSize = clamp(nOffset, nInFile);
            segment.nAddress = nAddress;
            segment.nMemorySize = (qint64)qMin(nInMemory, (quint64)1 << 40);
            segment.bRead = (nFlags & 4) != 0;
            segment.bWrite = (nFlags & 2) != 0;
            segment.bExecute = (nFlags & 1) != 0;
            result.listSegments.append(segment);
            result.nBase = bBase ? qMin(result.nBase, (XADDR)nAddress) : (XADDR)nAddress;
            bBase = true;
            grow(nOffset, nInFile);
        } else if (nSegmentType == 2) {
            nDynamicOffset = (nOffset < (quint64)nFileSize) ? (qint64)nOffset : -1;
            nDynamicSize = clamp(nOffset, nInFile);
        } else if (nSegmentType == 3) {
            bInterpreter = true;
        }
    }

    if (result.listSegments.isEmpty()) {
        result.sError = "An ELF file that loads nothing";
        return result;
    }

    result.bIsValid = true;
    result.nDynamic = nDynamicOffset;
    result.nDynamicSize = nDynamicSize;

    // ---- sections
    if ((nShOffset == 0) || (nShCount == 0)) {
        result.bSectionsMissing = true;
    } else if ((nShSize < (b64 ? 64 : 40)) || (nShOffset >= (quint64)nFileSize) || ((quint64)nShCount * nShSize > (quint64)nFileSize - nShOffset)) {
        result.bSectionsBroken = true;
    } else {
        const qint64 nNamesHeader = (qint64)nShOffset + (qint64)nShNames * nShSize;
        const quint64 nNames = (nShNames < nShCount) ? reader.word(nNamesHeader + (b64 ? 24 : 16)) : (quint64)nFileSize;
        grow(nShOffset, (quint64)nShCount * nShSize);

        for (qint32 i = 0; i < nShCount; i++) {
            const qint64 n = (qint64)nShOffset + i * nShSize;
            const quint64 nFlags = reader.word(n + 8);
            const quint64 nOffset = reader.word(n + (b64 ? 24 : 16));
            const quint64 nSize = reader.word(n + (b64 ? 32 : 20));
            SECTION section = {};
            section.nType = reader.u32(n + 4);
            section.sName = (nNames < (quint64)nFileSize) ? reader.text((qint64)nNames + reader.u32(n)) : QString();
            section.nOffset = (qint64)qMin(nOffset, (quint64)nFileSize);
            section.nSize = (qint64)qMin(nSize, (quint64)1 << 40);
            section.nFileSize = (section.nType == SECTION_NOBITS) ? 0 : clamp(nOffset, nSize);
            section.bLoaded = (nFlags & 2) != 0;
            section.bWrite = (nFlags & 1) != 0;
            section.bExecute = (nFlags & 4) != 0;
            section.nAddress = section.bLoaded ? reader.word(n + (b64 ? 16 : 12)) : 0;

            if (section.nType != 0) {
                result.listSections.append(section);

                if (section.nType != SECTION_NOBITS) {
                    grow(nOffset, nSize);
                }
            }
        }

        result.bSectionsMissing = result.listSections.isEmpty();
    }

    // ---- symbols
    const qint64 nSymbolSize = b64 ? 24 : 16;

    struct SYMBOL {
        QString sName;
        XADDR nValue;
        bool bDefined;
        bool bFunction;
    };

    auto symbol = [&](qint64 nTable, qint64 nStrings, qint64 nIndex) {
        const qint64 n = nTable + nIndex * nSymbolSize;
        SYMBOL entry = {};
        entry.sName = reader.text(nStrings + reader.u32(n)).section(QChar('@'), 0, 0);
        entry.nValue = reader.word(n + (b64 ? 8 : 4));
        entry.bDefined = (reader.u16(n + (b64 ? 6 : 14)) != 0) && (entry.nValue != 0);
        const qint32 nKind = (qint32)(reader.number(n + (b64 ? 4 : 12), 1) & 0xF);
        entry.bFunction = (nKind == 2) || (nKind == 10);
        return entry;
    };

    // several names can share an address (exit / __GI_exit): the shortest without leading underscores is the public one
    auto addFunction = [&](XADDR nAddress, const QString &sName) {
        const QString sOld = result.mapFunctions.value(nAddress);

        if (!sName.isEmpty() && (sOld.isEmpty() || (sOld.startsWith("__") && !sName.startsWith("__")))) {
            result.mapFunctions.insert(nAddress, sName);
        }
    };

    for (qint32 i = 0; i < result.listSections.count(); i++) {
        const SECTION &section = result.listSections.at(i);

        if ((section.nType != 2) && (section.nType != 11)) {
            continue;
        }

        result.bSymbols = result.bSymbols || (section.nType == 2);

        // the names are in the string table that belongs to it: .strtab / .dynstr
        for (const SECTION &strings : result.listSections) {
            if ((strings.nType == 3) && (strings.sName == ((section.nType == 2) ? QString(".strtab") : QString(".dynstr")))) {
                const qint64 nCount = qMin(section.nFileSize / nSymbolSize, N_MAX_SYMBOLS);

                for (qint64 k = 1; k < nCount; k++) {
                    const SYMBOL entry = symbol(section.nOffset, strings.nOffset, k);

                    if (entry.bDefined && entry.bFunction) {
                        addFunction(entry.nValue, entry.sName);

                        if (entry.sName == QString("main")) {
                            result.nMain = entry.nValue;
                        }
                    }
                }

                break;
            }
        }
    }

    // ---- libraries and imports, from the dynamic segment (the loader uses this one, not the section table)
    if (nDynamicOffset != -1) {
        QHash<quint64, quint64> mapDynamic;
        QList<quint64> listNeeded;
        const qint64 nEntry = b64 ? 16 : 8;

        for (qint64 i = 0; (i < N_MAX_DYNAMIC) && ((i + 1) * nEntry <= nDynamicSize); i++) {
            const quint64 nTag = reader.word(nDynamicOffset + i * nEntry);
            const quint64 nValue = reader.word(nDynamicOffset + i * nEntry + nEntry / 2);

            if (nTag == 0) {
                break;
            }

            result.nInit = (nTag == 12) ? (XADDR)nValue : result.nInit;
            (nTag == 1) ? listNeeded.append(nValue) : (void)mapDynamic.insert(nTag, nValue);
        }

        const qint64 nStrings = toOffset(result, mapDynamic.value(5));
        const qint64 nSymbols = toOffset(result, mapDynamic.value(6));
        result.nGot = mapDynamic.value(3);

        for (quint64 nName : listNeeded) {
            const QString sName = ((nStrings != -1) && (nName < (quint64)nFileSize)) ? reader.text(nStrings + (qint64)nName) : QString();

            if (!sName.isEmpty()) {
                result.listLibraries.append(sName);
            }
        }

        struct TABLE {
            quint64 nAddress;
            quint64 nSize;
            bool bAddend;
        };

        for (const TABLE &table : {TABLE{mapDynamic.value(7), mapDynamic.value(8), true}, TABLE{mapDynamic.value(17), mapDynamic.value(18), false},
                                   TABLE{mapDynamic.value(23), mapDynamic.value(2), mapDynamic.value(20) == 7}}) {
            const qint64 nTable = table.nAddress ? toOffset(result, table.nAddress) : -1;
            const qint64 nRow = (b64 ? 16 : 8) + (table.bAddend ? (b64 ? 8 : 4) : 0);

            if ((nTable == -1) || (nSymbols == -1) || (nStrings == -1)) {
                continue;
            }

            const qint64 nRows = qMin(clamp((quint64)nTable, table.nSize) / nRow, N_MAX_RELOCATIONS);

            for (qint64 i = 0; i < nRows; i++) {
                const quint64 nInfo = reader.word(nTable + i * nRow + (b64 ? 8 : 4));
                const qint64 nIndex = (qint64)(b64 ? (nInfo >> 32) : (nInfo >> 8));

                if ((nIndex == 0) || (nIndex > N_MAX_SYMBOLS)) {
                    continue;
                }

                const SYMBOL entry = symbol(nSymbols, nStrings, nIndex);

                if (!entry.sName.isEmpty()) {
                    result.mapSlots.insert(reader.word(nTable + i * nRow), entry.sName);

                    if (!entry.bDefined) {
                        result.setImports.insert(entry.sName);
                    }
                }
            }
        }
    }

    result.bDynamic = bInterpreter || !result.listLibraries.isEmpty();
    result.bLibrary = (nType == 3) && !bInterpreter && (result.bDynamic || !result.nEntry);

    if (!result.bIsX86) {
        return result;
    }

    // ---- the stubs that call an import through its slot: "jmp [slot]", with endbr64 / bnd in front in newer programs
    qint64 nBudget = 256 * 1024 * 1024;  // bytes: many segments can cover the same part of a crafted file

    for (const SEGMENT &segment : result.listSegments) {
        for (qint64 n = segment.nOffset; segment.bExecute && (nBudget-- > 0) && !result.mapSlots.isEmpty() && (n + 6 <= segment.nOffset + segment.nFileSize); n++) {
            if ((reader.p[n] != 0xFF) || ((reader.p[n + 1] != 0x25) && (b64 || (reader.p[n + 1] != 0xA3)))) {
                continue;
            }

            const XADDR nAddress = segment.nAddress + (XADDR)(n - segment.nOffset);
            const qint64 nField = (qint32)reader.u32(n + 2);
            XADDR nSlot = b64 ? (XADDR)((qint64)nAddress + 6 + nField) : (XADDR)((quint32)nField + ((reader.p[n + 1] == 0xA3) ? (quint32)result.nGot : 0));
            nSlot = b64 ? nSlot : (nSlot & 0xFFFFFFFF);
            const QString sName = result.mapSlots.value(nSlot);

            if (sName.isEmpty()) {
                continue;
            }

            qint64 nStart = n - (((n > segment.nOffset) && (reader.p[n - 1] == 0xF2)) ? 1 : 0);
            addFunction(segment.nAddress + (XADDR)(nStart - segment.nOffset), sName);
            result.setStubs.insert(segment.nAddress + (XADDR)(nStart - segment.nOffset));

            if ((nStart - 4 >= segment.nOffset) && (reader.p[nStart - 4] == 0xF3) && (reader.p[nStart - 3] == 0x0F) && (reader.p[nStart - 2] == 0x1E)) {
                addFunction(segment.nAddress + (XADDR)(nStart - 4 - segment.nOffset), sName);
                result.setStubs.insert(segment.nAddress + (XADDR)(nStart - 4 - segment.nOffset));
            }
        }
    }

    // ---- main: the start code hands its address to the C library
    const qint64 nStart = toOffset(result, result.nEntry);

    for (qint64 n = nStart; (nStart != -1) && (result.nMain == 0) && (n < nStart + N_START_CODE) && (n + 10 <= nFileSize); n++) {
        const quint8 *p = reader.p + n;
        XADDR nMain = 0;

        if (b64 && (p[0] == 0x48) && (p[1] == 0x8D) && (p[2] == 0x3D)) {
            nMain = (XADDR)((qint64)result.nEntry + (n - nStart) + 7 + (qint32)reader.u32(n + 3));  // lea rdi, [main]
        } else if (b64 && (p[0] == 0x48) && (p[1] == 0xC7) && (p[2] == 0xC7)) {
            nMain = reader.u32(n + 3);  // mov rdi, main
        } else if (!b64 && (p[0] == 0x68) && (p[5] == 0xE8)) {
            nMain = reader.u32(n + 1);  // push main; call __libc_start_main
        }

        for (const SEGMENT &segment : result.listSegments) {
            if (segment.bExecute && nMain && (nMain >= segment.nAddress) && (nMain - segment.nAddress < (XADDR)segment.nFileSize)) {
                result.nMain = nMain;
            }
        }
    }

    return result;
}

QHash<XADDR, quint64> HelperElf::relocations(const QByteArray &baFile, const RESULT &elf)
{
    QHash<XADDR, quint64> mapResult;

    if (!elf.bIsValid || !elf.bIsX86 || (elf.nDynamic < 0)) {
        return mapResult;
    }

    const READER reader = {(const quint8 *)baFile.constData(), (qint64)baFile.size(), false, elf.bIs64};
    const qint64 nWord = elf.bIs64 ? 8 : 4;
    quint64 nTable = 0;
    quint64 nTableSize = 0;

    for (qint64 i = 0; (i < N_MAX_DYNAMIC) && ((i + 1) * 2 * nWord <= elf.nDynamicSize); i++) {
        const quint64 nTag = reader.word(elf.nDynamic + i * 2 * nWord);
        const quint64 nValue = reader.word(elf.nDynamic + i * 2 * nWord + nWord);

        if (nTag == 0) {
            break;
        } else if (nTag == 7) {  // DT_RELA
            nTable = nValue;
        } else if (nTag == 8) {  // DT_RELASZ
            nTableSize = nValue;
        }
    }

    const qint64 nOffset = nTable ? toOffset(elf, nTable) : -1;

    if (nOffset == -1) {
        return mapResult;
    }

    const qint64 nRow = 3 * nWord;
    const qint64 nRows = qMin((qint64)(qMin<quint64>(nTableSize, baFile.size() - nOffset) / nRow), N_MAX_RELOCATIONS);

    for (qint64 i = 0; i < nRows; i++) {
        const qint64 nEntry = nOffset + i * nRow;
        const quint64 nInfo = reader.word(nEntry + nWord);
        const quint32 nType = elf.bIs64 ? (quint32)nInfo : (quint32)(nInfo & 0xFF);
        const XADDR nAddress = reader.word(nEntry);

        // R_X86_64_RELATIVE and R_386_RELATIVE
        if ((nType == 8) && (toOffset(elf, nAddress) != -1)) {
            mapResult.insert(nAddress, reader.word(nEntry + 2 * nWord));
        }
    }

    return mapResult;
}
