// DiE Helper (fork addition): static decryption of a simple entry-point decryption loop (see helperstubdecrypt.h).
#include "helperstubdecrypt.h"

#include <QFile>
#include <QHash>

#include "helperoepfinder.h"
#include "helperpeimage.h"
#include "helperrebuild.h"
#include "xdisasmcore.h"
#include "xpe.h"

static const qint32 N_STUB_BYTES = 512;       // read from the entry point
static const qint32 N_STUB_INSTRUCTIONS = 64;

// the register family: rsi / esi / si / sil -> "si", r8 / r8d / r8b -> "r8"
static QString _family(QString sReg)
{
    sReg = sReg.trimmed().toLower();

    if (sReg.startsWith('r') && (sReg.size() >= 2) && sReg.at(1).isDigit()) {
        QString sResult("r");

        for (qint32 i = 1; (i < sReg.size()) && sReg.at(i).isDigit(); i++) {
            sResult.append(sReg.at(i));
        }

        return sResult;
    }

    if (((sReg.size() == 3) && ((sReg.at(0) == 'r') || (sReg.at(0) == 'e')))) {
        sReg = sReg.mid(1);  // rsi / esi -> si, rcx / ecx -> cx
    }

    if ((sReg.size() == 3) && sReg.endsWith('l')) {
        sReg.chop(1);  // sil / dil -> si / di
    }

    if ((sReg.size() == 2) && ((sReg.at(1) == 'l') || (sReg.at(1) == 'h'))) {
        return QString(sReg.at(0)) + "x";  // al / ah -> ax
    }

    return sReg;
}

static bool _number(const QString &sText, quint64 *pnValue)
{
    QString s = sText.trimmed().toLower();
    bool bOk = false;
    quint64 nValue = s.startsWith("0x") ? s.mid(2).toULongLong(&bOk, 16) : s.toULongLong(&bOk, 10);

    if (bOk) {
        *pnValue = nValue;
    }

    return bOk;
}

static quint8 _rol8(quint8 n, qint32 nBits)
{
    nBits &= 7;
    return (quint8)((n << nBits) | (n >> ((8 - nBits) & 7)));
}

HelperStubDecrypt::RESULT HelperStubDecrypt::decrypt(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    HelperPeImage image;
    QString sError;

    if (!image.loadFile(sInput, &sError)) {
        result.sError = sError;
        return result;
    }

    const quint64 nImageBase = image.imageBase();
    const quint32 nEntry = image.entryPointRVA();
    const qint64 nEntryOffset = image.rvaToOffset(nEntry);

    if (nEntryOffset < 0) {
        result.sError = tr("The entry point is not in the file's data.");
        return result;
    }

    // ---- the loop: disassembled from the entry point, never run
    XDisasmCore disasmCore;  // no setOptions(): never pass a null XOptions
    disasmCore.setMode(image.is64() ? XBinary::DM_X86_64 : XBinary::DM_X86_32);
    XDisasmAbstract::DISASM_OPTIONS options = {};
    options.bIsUppercase = false;
    options.bNoStrings = true;

    QByteArray baStub = image.read(nEntryOffset, N_STUB_BYTES);
    QList<XDisasmAbstract::DISASM_RESULT> listStub =
        disasmCore.disAsmList(baStub.data(), baStub.size(), nImageBase + nEntry, options, N_STUB_INSTRUCTIONS, pPdStruct);

    QHash<QString, quint64> mapAddress;  // register family -> address loaded into it (lea / mov reg, imm)
    QString sOp;
    quint8 nKey = 0;
    QString sPointer;
    quint64 nCount = 0;

    for (const XDisasmAbstract::DISASM_RESULT &ins : listStub) {
        if (!ins.bIsValid) {
            break;
        }

        const QString sMnemonic = ins.sMnemonic.toLower();
        const QString sFirst = ins.sOperands.section(',', 0, 0).trimmed().toLower();
        const QString sSecond = ins.sOperands.section(',', 1).trimmed().toLower();
        quint64 nValue = 0;

        if ((sMnemonic == "lea") && (ins.memType != XDisasmAbstract::MEMTYPE_NONE)) {
            mapAddress.insert(_family(sFirst), ins.nXrefToMemory);
        } else if ((sMnemonic == "mov") && !sFirst.contains('[') && _number(sSecond, &nValue)) {
            mapAddress.insert(_family(sFirst), nValue);
        } else if (sOp.isEmpty() && ((sMnemonic == "xor") || (sMnemonic == "add") || (sMnemonic == "sub") || (sMnemonic == "rol") || (sMnemonic == "ror")) &&
                   sFirst.startsWith("byte ptr [") && _number(sSecond, &nValue) && (nValue <= 0xFF)) {
            // xor byte ptr [rsi], 0xa5: the transform, its key and the pointer register
            QString sInside = sFirst.mid(sFirst.indexOf('[') + 1).section(']', 0, 0).trimmed();

            if (sInside.contains(' ') || sInside.contains('+') || sInside.contains('*')) {
                continue;  // an indexed operand: not the simple loop this reverses
            }

            sOp = sMnemonic;
            nKey = (quint8)nValue;
            sPointer = _family(sInside);
            nCount = mapAddress.value("cx", 0);  // loop counter set before the loop (mov ecx, size)
            result.listLog.append(QString("0x%1: %2 %3").arg(ins.nAddress, 0, 16).arg(ins.sMnemonic, ins.sOperands));
        }
    }

    if (sOp.isEmpty() || !mapAddress.contains(sPointer)) {
        result.sError = tr("No simple decryption loop at the entry point (a byte xor / add / sub / rol / ror with a constant key over a range).");
        return result;
    }

    // ---- the range: the pointer's start (an address or an RVA), the counter or the rest of its section
    quint64 nStart = mapAddress.value(sPointer);
    quint32 nStartRVA = (nStart >= nImageBase) ? (quint32)(nStart - nImageBase) : (quint32)nStart;
    qint32 nSection = image.sectionOfRva(nStartRVA);

    if (nSection < 0) {
        result.sError = tr("The loop's range (RVA 0x%1) is outside the sections.").arg(nStartRVA, 0, 16);
        return result;
    }

    const HelperPeImage::SECTION section = image.sections().at(nSection);
    qint64 nOffset = image.rvaToOffset(nStartRVA);
    qint64 nRawEnd = (qint64)section.nRawOffset + section.nRawSize;
    qint64 nSize = (nCount > 0) ? (qint64)nCount : (nRawEnd - nOffset);

    if ((nOffset < 0) || (nSize <= 0) || (nSize > nRawEnd - nOffset)) {
        result.sError = tr("The loop's range does not fit its section.");
        return result;
    }

    // ---- the original entry point: where the stub jumps, inside the decrypted range
    HelperOepFinder::RESULT oep = HelperOepFinder::find(sInput, pPdStruct);
    qint64 nOep = -1;

    for (const HelperOepFinder::CANDIDATE &candidate : oep.listCandidates) {
        if ((candidate.nRVA >= nStartRVA) && (candidate.nRVA < nStartRVA + nSize)) {
            nOep = candidate.nRVA;
            result.listLog.append(tr("Original entry point 0x%1 (%2, confidence %3)").arg(candidate.nAddress, 0, 16).arg(candidate.sRule).arg(candidate.nConfidence));
            break;
        }
    }

    if (nOep < 0) {
        result.sError = tr("The decryption loop was found, but no jump from it into the decrypted range.");
        return result;
    }

    // ---- reverse the transform in a copy
    QByteArray baBefore = image.read(nOffset, nSize);
    QByteArray baAfter = baBefore;

    for (qint32 i = 0; i < baAfter.size(); i++) {
        quint8 n = (quint8)baAfter.at(i);

        if (sOp == "xor") {
            n ^= nKey;
        } else if (sOp == "add") {
            n = (quint8)(n - nKey);
        } else if (sOp == "sub") {
            n = (quint8)(n + nKey);
        } else if (sOp == "rol") {
            n = _rol8(n, 8 - (nKey & 7));
        } else {
            n = _rol8(n, nKey & 7);
        }

        baAfter[i] = (char)n;
    }

    // the check before trusting it: code has many zero bytes (a key moves them away), and the original entry point must
    // disassemble into ordinary instructions
    qint64 nZerosBefore = baBefore.count('\0');
    qint64 nZerosAfter = baAfter.count('\0');
    qint64 nOepInRange = nOep - nStartRVA;
    QByteArray baOep = baAfter.mid((qsizetype)nOepInRange, 64);
    QList<XDisasmAbstract::DISASM_RESULT> listOep = disasmCore.disAsmList(baOep.data(), baOep.size(), nImageBase + nOep, options, 8, pPdStruct);
    // read up to the first jmp / ret: a short entry function (sub rsp; call; add rsp; jmp) is followed by int3 padding
    qint32 nGood = 0;
    bool bCode = true;
    bool bEnded = false;  // reached a jmp / ret (x86 MSVC: "call; jmp" is the whole entry function)

    for (const XDisasmAbstract::DISASM_RESULT &ins : listOep) {
        QString sMnemonic = ins.sMnemonic.toLower();

        if (!ins.bIsValid || sMnemonic.isEmpty() || (sMnemonic == "int3") || (sMnemonic == "hlt")) {
            bCode = false;
            break;
        }

        nGood++;

        if ((sMnemonic == "jmp") || sMnemonic.startsWith("ret")) {
            bEnded = true;
            break;
        }
    }

    bCode = bCode && (bEnded ? (nGood >= 2) : (nGood >= 4));

    if ((nZerosAfter <= nZerosBefore) || !bCode || baOep.startsWith(QByteArray(2, '\0'))) {
        result.sError = tr("Reversing %1 0x%2 did not give code at the original entry point; the copy was not written.").arg(sOp).arg(nKey, 2, 16, QChar('0'));
        return result;
    }

    image.write(nOffset, baAfter);
    image.put32(image.optionalOffset() + 16, (quint32)nOep);  // AddressOfEntryPoint

    // the packer made the code section writable so its loop could decrypt in place: that goes back too (RWX would otherwise
    // still look packed to the next check)
    const qint64 nSectionHeader = image.optionalOffset() + image.u16(image.ntOffset() + 20) + 40 * nSection;
    const quint32 nCharacteristics = image.u32(nSectionHeader + 36);

    if ((nCharacteristics & 0x80000000) && (nCharacteristics & (0x20000000 | 0x00000020))) {
        image.put32(nSectionHeader + 36, nCharacteristics & ~0x80000000u);
        result.listLog.append(tr("Section %1: writable flag removed (0x%2 -> 0x%3)")
                                  .arg(QString::fromLatin1(section.baName).remove(QChar('\0')))
                                  .arg(nCharacteristics, 8, 16, QChar('0'))
                                  .arg(nCharacteristics & ~0x80000000u, 8, 16, QChar('0')));
    }

    if (!image.saveFile(sOutput, &sError)) {
        result.sError = sError;
        return result;
    }

    result.bSuccess = true;
    result.sTransform = QString("%1 0x%2").arg(sOp, QString("%1").arg(nKey, 2, 16, QChar('0')).toUpper());
    result.nRegionRVA = nStartRVA;
    result.nRegionSize = (quint32)nSize;
    result.nOepRVA = (quint32)nOep;
    result.listLog.append(tr("Range RVA 0x%1, 0x%2 bytes in %3; zero bytes %4 -> %5").arg(nStartRVA, 0, 16).arg(nSize, 0, 16)
                              .arg(QString::fromLatin1(section.baName).trimmed().remove(QChar('\0')))
                              .arg(nZerosBefore)
                              .arg(nZerosAfter));

    // the packer's loader (the section of the old entry point, outside the decrypted range) is dead code now:
    // dropped when it is last and nothing uses it
    // the bytes changed: the checksum must match the copy (the drop below fixes it again if it shortens the file)
    {
        QFile fileOut(sOutput);

        if (fileOut.open(QIODevice::ReadWrite)) {
            XPE pe(&fileOut);

            if (pe.isValid()) {
                pe.fixCheckSum();
            }
        }
    }

    for (const HelperPeImage::SECTION &loader : image.sections()) {
        const qint64 nLoaderStart = loader.nRVA;
        const qint64 nLoaderEnd = nLoaderStart + qMax(loader.nVirtualSize, loader.nRawSize);
        bool bHasEntry = ((qint64)nEntry >= nLoaderStart) && ((qint64)nEntry < nLoaderEnd);
        bool bOutside = (nLoaderStart >= (qint64)nStartRVA + (qint64)nSize) || (nLoaderEnd <= (qint64)nStartRVA);

        if (bHasEntry && bOutside) {
            const quint32 nLoaderRVA = (quint32)loader.nRVA;
            QString sDropped = HelperRebuild::dropLeftoverSections(sOutput, [nLoaderRVA](const QString &, quint32 nRVA) { return nRVA == nLoaderRVA; });

            if (!sDropped.isEmpty()) {
                result.bLoaderRemoved = true;
                result.listLog.append(sDropped);
            }

            break;
        }
    }

    return result;
}
