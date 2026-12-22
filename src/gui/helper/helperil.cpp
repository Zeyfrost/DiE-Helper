// DiE Helper (fork addition): .NET method bodies as instructions (see helperil.h).
#include "helperil.h"

#include <cstring>

qint32 HelperIl::operandKind(quint32 nOp)
{
    if (nOp >= 0xFE00) {
        switch (nOp & 0xFF) {
            case 0x06:
            case 0x07:
            case 0x15:
            case 0x16:
            case 0x1C: return 4;
            case 0x09:
            case 0x0A:
            case 0x0B:
            case 0x0C:
            case 0x0D:
            case 0x0E: return 2;
            case 0x12:
            case 0x19: return 1;
            default: return 0;
        }
    }

    if ((nOp >= 0x2B) && (nOp <= 0x37)) {
        return 1;
    }

    if ((nOp >= 0x38) && (nOp <= 0x44)) {
        return 4;
    }

    switch (nOp) {
        case 0x0E:
        case 0x0F:
        case 0x10:
        case 0x11:
        case 0x12:
        case 0x13:
        case 0x1F:
        case 0xDE: return 1;
        case 0x20:
        case 0x27:
        case 0x28:
        case 0x29:
        case 0x6F:
        case 0x70:
        case 0x71:
        case 0x72:
        case 0x73:
        case 0x74:
        case 0x75:
        case 0x79:
        case 0x7B:
        case 0x7C:
        case 0x7D:
        case 0x7E:
        case 0x7F:
        case 0x80:
        case 0x81:
        case 0x8C:
        case 0x8D:
        case 0x8F:
        case 0xA3:
        case 0xA4:
        case 0xA5:
        case 0xC2:
        case 0xC6:
        case 0xD0:
        case 0xDD: return 4;
        case 0x21: return 8;
        case 0x22: return 5;
        case 0x23: return 9;
        case 0x45: return 10;
        default: return 0;
    }
}

quint32 HelperIl::le32(const QByteArray &baData, qint64 nOffset)
{
    quint32 nResult = 0;

    for (qint32 i = 0; i < 4; i++) {
        nResult |= (quint32)(quint8)baData.at(nOffset + i) << (8 * i);
    }

    return nResult;
}

bool HelperIl::decode(const QByteArray &baCode, METHOD *pMethod)
{
    qint32 nPc = 0;
    qint32 nSize = baCode.size();

    while (nPc < nSize) {
        INS ins = {};
        ins.nOffset = nPc;
        quint32 nOp = (quint8)baCode.at(nPc);

        if (nOp == 0xFE) {
            if (nPc + 1 >= nSize) {
                return false;
            }

            nOp = 0xFE00 | (quint8)baCode.at(nPc + 1);
            nPc += 2;
        } else {
            nPc += 1;
        }

        ins.nOp = nOp;
        qint32 nKind = operandKind(nOp);

        if (nKind == 10) {
            if (nPc + 4 > nSize) {
                return false;
            }

            quint32 nCount = le32(baCode, nPc);

            if ((nCount > 0x10000) || (nPc + 4 + 4 * (qint64)nCount > nSize)) {
                return false;
            }

            qint32 nBase = nPc + 4 + 4 * (qint32)nCount;

            for (quint32 i = 0; i < nCount; i++) {
                qint32 nTarget = nBase + (qint32)le32(baCode, nPc + 4 + 4 * i);
                ins.listSwitch.append(nTarget);
                pMethod->stTargets.insert(nTarget);
            }

            nPc = nBase;
        } else if (nKind == 1) {
            if (nPc + 1 > nSize) {
                return false;
            }

            quint8 nByte = (quint8)baCode.at(nPc);
            bool bUnsigned = ((nOp >= 0x0E) && (nOp <= 0x13)) || (nOp == 0xFE12) || (nOp == 0xFE19);
            ins.nArg = bUnsigned ? nByte : (qint8)nByte;
            nPc += 1;
        } else if (nKind == 2) {
            if (nPc + 2 > nSize) {
                return false;
            }

            ins.nArg = (quint8)baCode.at(nPc) | ((quint8)baCode.at(nPc + 1) << 8);
            nPc += 2;
        } else if ((nKind == 4) || (nKind == 5)) {
            if (nPc + 4 > nSize) {
                return false;
            }

            quint32 nValue = le32(baCode, nPc);

            if (nKind == 5) {
                float f = 0;
                memcpy(&f, &nValue, 4);
                ins.dArg = f;
            } else {
                ins.nArg = (qint32)nValue;
            }

            nPc += 4;
        } else if ((nKind == 8) || (nKind == 9)) {
            if (nPc + 8 > nSize) {
                return false;
            }

            quint64 nValue = (quint64)le32(baCode, nPc) | ((quint64)le32(baCode, nPc + 4) << 32);

            if (nKind == 9) {
                double d = 0;
                memcpy(&d, &nValue, 8);
                ins.dArg = d;
            } else {
                ins.nArg = (qint64)nValue;
            }

            nPc += 8;
        }

        if (((nOp >= 0x2B) && (nOp <= 0x44)) || (nOp == 0xDD) || (nOp == 0xDE)) {
            pMethod->stTargets.insert(nPc + (qint32)ins.nArg);
        }

        ins.nLength = nPc - ins.nOffset;
        pMethod->mapAt.insert(ins.nOffset, pMethod->listIns.size());
        pMethod->listIns.append(ins);
    }

    return true;
}

void HelperIl::read(const HelperNetAssembly &assembly, quint32 nRva, METHOD *pMethod, quint32 *pnClausesRva)
{
    const QByteArray &baData = assembly.data();
    const qint64 nOffset = nRva ? assembly.rvaToOffset(nRva) : -1;

    if ((nOffset < 0) || (nOffset >= baData.size())) {
        return;
    }

    const quint8 nFirst = (quint8)baData.at(nOffset);
    qint64 nHeaderSize = 0;
    qint64 nCodeSize = 0;
    bool bMore = false;

    if ((nFirst & 3) == 2) {  // tiny header
        nHeaderSize = 1;
        nCodeSize = nFirst >> 2;
    } else if (((nFirst & 3) == 3) && (nOffset + 12 <= baData.size())) {  // fat header
        const quint16 nFlags = (quint8)baData.at(nOffset) | ((quint8)baData.at(nOffset + 1) << 8);
        nHeaderSize = (nFlags >> 12) * 4;
        nCodeSize = le32(baData, nOffset + 4);
        bMore = (nFlags & 0x8);
    }

    if ((nHeaderSize <= 0) || (nOffset + nHeaderSize + nCodeSize > baData.size()) || (nCodeSize > 0x1000000)) {
        return;
    }

    pMethod->nCodeRva = nRva + (quint32)nHeaderSize;

    if (!decode(baData.mid(nOffset + nHeaderSize, nCodeSize), pMethod)) {
        pMethod->listIns.clear();
        return;
    }

    pMethod->bValid = !pMethod->listIns.isEmpty();

    if (bMore && pnClausesRva) {
        *pnClausesRva = nRva + (quint32)nHeaderSize + (quint32)nCodeSize;
    }
}
