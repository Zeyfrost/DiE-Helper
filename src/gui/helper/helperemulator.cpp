// DiE Helper (fork addition): a calculator for a program's own decryption routines (see helperemulator.h).
#include "helperemulator.h"

#include <QElapsedTimer>
#include <QHash>
#include <QMap>
#include <QSet>
#include <QVector>
#include <algorithm>
#include <cstring>

static const qint64 N_LOOP_MAX = 0x400;          // bytes of a decryption loop
static const qint64 N_FUNCTION_MAX = 0x1000;     // bytes from a function's start to its loop
static const qint64 N_LEAD_IN = 0x400;           // bytes before a call read for its arguments
static const qint32 N_STEPS_MAX = 3000000;       // one routine (64 KB of data: about a million)
static const qint64 N_STEPS_TOTAL = 60000000;
static const qint32 N_STEPS_IDLE = 20000;        // steps without a new byte written
static const qint64 N_TIME_MAX = 6000;           // milliseconds, all routines
static const qint32 N_SITES_MAX = 6000;
static const qint32 N_OUTPUT_MIN = 5;
static const qint32 N_PAGE = 4096;
static const qint32 N_PAGES_MAX = 1024;
static const qint32 N_LEVELS = 3;                // functions around a routine
static const qint64 N_WRAPPER_MAX = 0x200;       // ... each at most this long up to the call
static const qint32 N_DEPTH_MAX = 12;            // calls inside a routine

namespace {

struct INS {
    quint16 nOp = 0;  // 0x00..0xFF, 0x0Fxx, 0x38xx (0F 38), 0x3Axx (0F 3A)
    quint8 nLength = 0;
    quint8 nSize = 4;  // operand size of the "v" forms
    bool bRex = false;
    bool b66 = false;
    bool bF2 = false;
    bool bF3 = false;
    bool bSegment = false;  // fs / gs: not known
    bool bModRM = false;
    bool bMemory = false;
    bool bAddress32 = false;
    quint8 nReg = 0;
    quint8 nExtension = 0;  // the reg field without REX
    quint8 nRm = 0;
    qint8 nBase = -1;   // -1: none, 16: the next instruction
    qint8 nIndex = -1;
    quint8 nScale = 1;
    qint64 nDisp = 0;
    qint64 nImm = 0;
};

// one instruction; false: not a valid one (or one this file does not read)
bool decode(const quint8 *p, qint64 nAvailable, bool b64, INS *pIns)
{
    *pIns = INS();
    INS &ins = *pIns;
    qint64 n = 0;
    quint8 nRex = 0;

    for (; n < nAvailable; n++) {
        const quint8 nByte = p[n];

        if (nByte == 0x66) {
            ins.b66 = true;
        } else if (nByte == 0xF2) {
            ins.bF2 = true;
        } else if (nByte == 0xF3) {
            ins.bF3 = true;
        } else if ((nByte == 0x64) || (nByte == 0x65)) {
            ins.bSegment = true;
        } else if (nByte == 0x67) {
            ins.bAddress32 = true;
        } else if ((nByte != 0x2E) && (nByte != 0x36) && (nByte != 0x3E) && (nByte != 0x26) && (nByte != 0xF0)) {
            break;
        }
    }

    if (ins.bAddress32 && !b64) {
        return false;
    }

    if (b64 && (n < nAvailable) && ((p[n] & 0xF0) == 0x40)) {
        nRex = p[n++];
        ins.bRex = true;
    }

    if ((n >= nAvailable) || (n > 10)) {
        return false;
    }

    ins.nSize = (nRex & 8) ? 8 : (ins.b66 ? 2 : 4);
    quint8 nOp = p[n++];
    qint32 nImm = 0;  // bytes

    if (nOp == 0x0F) {
        if (n >= nAvailable) {
            return false;
        }

        nOp = p[n++];

        if ((nOp == 0x38) || (nOp == 0x3A)) {
            if (n >= nAvailable) {
                return false;
            }

            ins.nOp = (nOp << 8) | p[n++];
            ins.bModRM = true;
            nImm = (nOp == 0x3A) ? 1 : 0;
        } else {
            ins.nOp = 0x0F00 | nOp;
            const bool bNone = (nOp == 0x05) || (nOp == 0x06) || (nOp == 0x08) || (nOp == 0x09) || (nOp == 0x0B) || ((nOp >= 0x30) && (nOp <= 0x37)) || (nOp == 0x77) ||
                               ((nOp & 0xF0) == 0x80) || ((nOp >= 0xA0) && (nOp <= 0xA2)) || ((nOp >= 0xA8) && (nOp <= 0xAA)) || ((nOp & 0xF8) == 0xC8);
            ins.bModRM = !bNone;

            if ((nOp & 0xF0) == 0x80) {
                nImm = 4;
            } else if (((nOp >= 0x70) && (nOp <= 0x73)) || (nOp == 0xA4) || (nOp == 0xAC) || (nOp == 0xBA) || (nOp == 0xC2) || ((nOp >= 0xC4) && (nOp <= 0xC6))) {
                nImm = 1;
            }
        }
    } else {
        ins.nOp = nOp;
        const qint32 nFull = (ins.nSize == 2) ? 2 : 4;

        if (b64) {
            static const QSet<quint8> setInvalid = {0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61, 0x62, 0x82, 0x9A, 0xC4, 0xC5, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA};

            if (setInvalid.contains(nOp)) {
                return false;
            }
        }

        if (nOp < 0x40) {
            ins.bModRM = ((nOp & 7) < 4);
            nImm = ((nOp & 7) == 4) ? 1 : (((nOp & 7) == 5) ? nFull : 0);
        } else if ((nOp == 0x62) || (nOp == 0x63) || (nOp == 0x69) || (nOp == 0x6B) || ((nOp >= 0x80) && (nOp <= 0x8F)) || (nOp == 0xC0) || (nOp == 0xC1) ||
                   ((nOp >= 0xC4) && (nOp <= 0xC7)) || ((nOp >= 0xD0) && (nOp <= 0xD3)) || ((nOp >= 0xD8) && (nOp <= 0xDF)) || (nOp == 0xF6) || (nOp == 0xF7) || (nOp >= 0xFE)) {
            ins.bModRM = true;
        }

        if ((nOp == 0x68) || (nOp == 0x69) || (nOp == 0x81) || (nOp == 0xA9) || (nOp == 0xC7)) {
            nImm = nFull;
        } else if ((nOp == 0x6A) || (nOp == 0x6B) || ((nOp & 0xF0) == 0x70) || (nOp == 0x80) || (nOp == 0x82) || (nOp == 0x83) || (nOp == 0xA8) || ((nOp & 0xF8) == 0xB0) || (nOp == 0xC0) ||
                   (nOp == 0xC1) || (nOp == 0xC6) || (nOp == 0xCD) || (nOp == 0xD4) || (nOp == 0xD5) || ((nOp & 0xF8) == 0xE0) || (nOp == 0xEB)) {
            nImm = 1;
        } else if ((nOp & 0xF8) == 0xB8) {
            nImm = ins.nSize;
        } else if ((nOp & 0xFC) == 0xA0) {
            nImm = (b64 && !ins.bAddress32) ? 8 : 4;
        } else if ((nOp == 0xC2) || (nOp == 0xCA)) {
            nImm = 2;
        } else if (nOp == 0xC8) {
            nImm = 3;
        } else if ((nOp == 0xE8) || (nOp == 0xE9)) {
            nImm = 4;
        } else if ((nOp == 0x9A) || (nOp == 0xEA)) {
            nImm = 6;
        }
    }

    if (ins.bModRM) {
        if (n >= nAvailable) {
            return false;
        }

        const quint8 nModRM = p[n++];
        const quint8 nMod = nModRM >> 6;
        ins.nExtension = (nModRM >> 3) & 7;
        ins.nReg = ins.nExtension | ((nRex & 4) ? 8 : 0);
        ins.nRm = (nModRM & 7) | ((nRex & 1) ? 8 : 0);
        ins.bMemory = (nMod != 3);

        if (ins.bMemory) {
            qint32 nDisp = (nMod == 1) ? 1 : ((nMod == 2) ? 4 : 0);

            if ((nModRM & 7) == 4) {
                if (n >= nAvailable) {
                    return false;
                }

                const quint8 nSib = p[n++];
                const qint32 nIndex = ((nSib >> 3) & 7) | ((nRex & 2) ? 8 : 0);
                ins.nScale = 1 << (nSib >> 6);
                ins.nIndex = (nIndex == 4) ? -1 : nIndex;
                ins.nBase = (nSib & 7) | ((nRex & 1) ? 8 : 0);

                if (((nSib & 7) == 5) && (nMod == 0)) {
                    ins.nBase = -1;
                    nDisp = 4;
                }
            } else if (((nModRM & 7) == 5) && (nMod == 0)) {
                ins.nBase = b64 ? 16 : -1;
                nDisp = 4;
            } else {
                ins.nBase = ins.nRm;
            }

            if (n + nDisp > nAvailable) {
                return false;
            }

            if (nDisp == 1) {
                ins.nDisp = (qint8)p[n];
            } else if (nDisp == 4) {
                qint32 nValue;
                memcpy(&nValue, p + n, 4);
                ins.nDisp = nValue;
            }

            n += nDisp;
        }

        if (((nOp == 0xF6) || (nOp == 0xF7)) && (ins.nOp < 0x100) && (ins.nExtension < 2)) {
            nImm = (nOp == 0xF6) ? 1 : ((ins.nSize == 2) ? 2 : 4);
        }
    } else {
        ins.nRm = (nOp & 7) | ((nRex & 1) ? 8 : 0);  // push / pop / mov / xchg / bswap: the register is in the opcode
    }

    if (n + nImm > nAvailable) {
        return false;
    }

    if (nImm == 1) {
        ins.nImm = (qint8)p[n];
    } else if (nImm == 2) {
        ins.nImm = (qint16)(p[n] | (p[n + 1] << 8));
    } else if (nImm == 3) {
        ins.nImm = p[n] | (p[n + 1] << 8);
    } else if ((nImm == 4) || (nImm == 6)) {
        qint32 nValue;
        memcpy(&nValue, p + n, 4);
        ins.nImm = nValue;
    } else if (nImm == 8) {
        memcpy(&ins.nImm, p + n, 8);
    }

    n += nImm;
    ins.nLength = (quint8)n;

    return (n <= 15);
}

// a value of up to 8 bytes; nMask: which of its bytes are known
struct VALUE {
    quint64 nValue = 0;
    quint8 nMask = 0;
};

quint64 sizeMask(qint32 nSize)
{
    return (nSize >= 8) ? ~0ULL : ((1ULL << (nSize * 8)) - 1);
}

quint8 knownMask(qint32 nSize)
{
    return (quint8)((1 << nSize) - 1);
}

qint64 signExtend(quint64 nValue, qint32 nSize)
{
    return (nSize == 1) ? (qint64)(qint8)nValue : ((nSize == 2) ? (qint64)(qint16)nValue : ((nSize == 4) ? (qint64)(qint32)nValue : (qint64)nValue));
}

struct PAGE {
    quint8 data[N_PAGE];
    quint8 known[N_PAGE];
    quint8 written[N_PAGE];  // 1: computed, 2: copied
};

struct XMM {
    quint8 data[16];
    quint16 nMask;
};

class MACHINE {
public:
    MACHINE(const QList<HelperEmulator::AREA> &listAreas, bool b64, bool bLinux) : m_listAreas(listAreas), m_b64(b64), m_bLinux(bLinux), m_nWord(b64 ? 8 : 4)
    {
        m_timer.start();
        m_nStack = b64 ? 0x7FF000000000ULL : 0xBF000000ULL;
        m_nHeap = b64 ? 0x7E0000000000ULL : 0xB0000000ULL;
        m_nReturn = b64 ? 0x7D0000000000ULL : 0xAF000000ULL;
        reset();
    }

    ~MACHINE() { qDeleteAll(m_mapPages); }

    void reset()
    {
        qDeleteAll(m_mapPages);
        m_mapPages.clear();
        m_nLastPage = ~0ULL;
        m_pLastPage = nullptr;

        for (VALUE &value : m_registers) {
            value = VALUE();
        }

        for (XMM &xmm : m_xmm) {
            xmm.nMask = 0;
        }

        m_registers[4] = known(m_nStack);
        m_registers[5] = known(m_nStack + 0x1000);
        m_bFlags = false;
        m_bDirection = false;
        m_nHeapNext = m_nHeap;
        m_nImageReads = 0;
        m_nWritten = 0;
    }

    void forgetWrites()
    {
        for (PAGE *pPage : m_mapPages) {
            memset(pPage->written, 0, N_PAGE);
        }

        m_nImageReads = 0;
        m_nWritten = 0;
    }

    qint64 imageReads() const { return m_nImageReads; }

    const HelperEmulator::AREA *codeAt(quint64 nAddress) const
    {
        for (const HelperEmulator::AREA &area : m_listAreas) {
            if (area.bCode && (nAddress >= area.nAddress) && (nAddress < area.nAddress + area.baData.size())) {
                return &area;
            }
        }

        return nullptr;
    }

    // The instructions from nFrom to nTo one after the other, as if no branch was taken and no function did anything: what is
    // left are the constants (and addresses) the code before a call has set. Only a jump forward is followed: over code that
    // belongs to another case, or (nLoopEnd) into the loop at nTo, where its condition is. Returns where to go on, 0: nothing known
    quint64 leadIn(quint64 nFrom, quint64 nTo, quint64 nLoopEnd = 0)
    {
        const HelperEmulator::AREA *pArea = codeAt(nFrom);

        if (!pArea) {
            return 0;
        }

        while (nFrom < nTo) {
            INS ins;
            const qint64 nPos = nFrom - pArea->nAddress;

            if (!decode((const quint8 *)pArea->baData.constData() + nPos, pArea->baData.size() - nPos, m_b64, &ins)) {
                return 0;
            }

            quint64 nNext = nFrom + ins.nLength;
            const quint16 nOp = ins.nOp;

            if ((nOp == 0xE8) || ((nOp == 0xFF) && (ins.nExtension == 2))) {
                forgetVolatile();
            } else if ((nOp == 0xE9) || (nOp == 0xEB) || ((nOp & 0xFFF0) == 0x70) || ((nOp & 0xFFF0) == 0x0F80) || ((nOp >= 0xE0) && (nOp <= 0xE3)) || (nOp == 0xC3) || (nOp == 0xC2) || (nOp == 0xCC) ||
                       ((nOp == 0xFF) && (ins.nExtension >= 4) && (ins.nExtension <= 5))) {
                const quint64 nTarget = nNext + ins.nImm;

                if (((nOp == 0xE9) || (nOp == 0xEB)) && (ins.nImm > 0) && (nTarget <= qMax(nTo, nLoopEnd))) {
                    nNext = nTarget;
                }
            } else {
                quint64 nIgnored = nNext;

                if (!step(ins, nNext, &nIgnored)) {
                    if (ins.bModRM) {
                        m_registers[ins.nReg].nMask = 0;
                        m_xmm[ins.nReg].nMask = 0;

                        if (!ins.bMemory) {
                            m_registers[ins.nRm].nMask = 0;
                            m_xmm[ins.nRm].nMask = 0;
                        }
                    } else {
                        m_registers[0].nMask = 0;
                    }

                    m_bFlags = false;
                }
            }

            nFrom = nNext;
        }

        return ((nFrom == nTo) || ((nFrom > nTo) && (nFrom < nLoopEnd))) ? nFrom : 0;
    }

    // A function call at nCall: computed until it returns
    bool call(quint64 nTarget)
    {
        if (!push(m_nReturn)) {
            return false;
        }

        return run(nTarget, m_nReturn, 0, 0);
    }

    // A loop [nStart, nEnd): computed until it is left
    bool loop(quint64 nFrom, quint64 nStart, quint64 nEnd) { return run(nFrom, 0, nStart, nEnd); }

    // the bytes written, each piece in one
    QList<HelperEmulator::OUTPUT> written(XADDR nSource) const
    {
        QList<HelperEmulator::OUTPUT> listResult;
        HelperEmulator::OUTPUT run = {nSource, QByteArray(), QByteArray()};
        quint64 nLast = 0;

        auto finish = [&]() {
            if (run.baData.size() >= N_OUTPUT_MIN) {
                listResult.append(run);
            }

            run.baData.clear();
            run.baCopied.clear();
        };

        for (QMap<quint64, PAGE *>::const_iterator it = m_mapPages.constBegin(); it != m_mapPages.constEnd(); ++it) {
            for (qint32 i = 0; i < N_PAGE; i++) {
                const quint64 nAddress = it.key() * N_PAGE + i;

                if (!it.value()->written[i] || !it.value()->known[i]) {
                    continue;
                }

                if (!run.baData.isEmpty() && (nAddress != nLast + 1)) {
                    finish();
                }

                run.baData.append((char)it.value()->data[i]);
                run.baCopied.append((char)((it.value()->written[i] == 2) ? 1 : 0));
                nLast = nAddress;
            }
        }

        finish();

        return listResult;
    }

    qint64 steps() const { return m_nTotalSteps; }

private:
    VALUE known(quint64 nValue, qint32 nSize = 8) const
    {
        VALUE value;
        value.nValue = nValue & sizeMask(nSize);
        value.nMask = knownMask(nSize);
        return value;
    }

    void forgetVolatile()
    {
        static const qint32 aWindows[] = {0, 1, 2, 8, 9, 10, 11};
        static const qint32 aLinux[] = {0, 1, 2, 6, 7, 8, 9, 10, 11};

        if (m_b64 && m_bLinux) {
            for (qint32 n : aLinux) {
                m_registers[n].nMask = 0;
            }
        } else {
            for (qint32 n : aWindows) {
                if (m_b64 || (n < 8)) {
                    m_registers[n].nMask = 0;
                }
            }
        }

        for (qint32 i = 0; i < ((m_b64 && !m_bLinux) ? 6 : 16); i++) {
            m_xmm[i].nMask = 0;
        }

        m_bFlags = false;
    }

    // ---- memory
    PAGE *page(quint64 nAddress)
    {
        const quint64 nPage = nAddress / N_PAGE;

        if (nPage == m_nLastPage) {
            return m_pLastPage;
        }

        PAGE *pPage = m_mapPages.value(nPage, nullptr);

        if (!pPage) {
            if (m_mapPages.count() >= N_PAGES_MAX) {
                return nullptr;
            }

            pPage = new PAGE;
            memset(pPage, 0, sizeof(PAGE));

            for (const HelperEmulator::AREA &area : m_listAreas) {
                const quint64 nStart = qMax<quint64>(nPage * N_PAGE, area.nAddress);
                const quint64 nEnd = qMin<quint64>((nPage + 1) * N_PAGE, area.nAddress + qMax<quint64>(area.nVirtualSize, area.baData.size()));

                for (quint64 n = nStart; n < nEnd; n++) {
                    const quint64 nPos = n - area.nAddress;
                    pPage->data[n - nPage * N_PAGE] = (nPos < (quint64)area.baData.size()) ? (quint8)area.baData.at(nPos) : 0;
                    pPage->known[n - nPage * N_PAGE] = 1;
                }
            }

            m_mapPages.insert(nPage, pPage);
        }

        m_nLastPage = nPage;
        m_pLastPage = pPage;

        return pPage;
    }

    bool mapped(quint64 nAddress) const
    {
        if ((nAddress >= m_nStack - 0x100000) && (nAddress < m_nStack + 0x100000)) {
            return true;
        }

        if ((nAddress >= m_nHeap) && (nAddress < m_nHeapNext)) {
            return true;
        }

        for (const HelperEmulator::AREA &area : m_listAreas) {
            if ((nAddress >= area.nAddress) && (nAddress < area.nAddress + qMax<quint64>(area.nVirtualSize, area.baData.size()))) {
                return true;
            }
        }

        return false;
    }

    bool read(quint64 nAddress, qint32 nSize, quint8 *pData, quint16 *pnMask)
    {
        *pnMask = 0;

        if (!mapped(nAddress) || !mapped(nAddress + nSize - 1)) {
            return false;
        }

        const bool bImage = (nAddress < m_nReturn);

        for (qint32 i = 0; i < nSize; i++) {
            PAGE *pPage = page(nAddress + i);

            if (!pPage) {
                return false;
            }

            const qint32 nPos = (nAddress + i) % N_PAGE;
            pData[i] = pPage->data[nPos];
            *pnMask |= pPage->known[nPos] ? (1 << i) : 0;
            m_nImageReads += (bImage && !pPage->written[nPos]) ? 1 : 0;
        }

        memcpy(m_lastRead, pData, nSize);
        m_nLastRead = nSize;

        return true;
    }

    bool write(quint64 nAddress, qint32 nSize, const quint8 *pData, quint16 nMask)
    {
        if (!mapped(nAddress) || !mapped(nAddress + nSize - 1)) {
            return false;
        }

        const quint8 nHow = ((nSize == m_nLastRead) && !memcmp(pData, m_lastRead, nSize)) ? 2 : 1;

        for (qint32 i = 0; i < nSize; i++) {
            PAGE *pPage = page(nAddress + i);

            if (!pPage) {
                return false;
            }

            const qint32 nPos = (nAddress + i) % N_PAGE;
            m_nWritten += pPage->written[nPos] ? 0 : 1;
            pPage->data[nPos] = pData[i];
            pPage->known[nPos] = (nMask >> i) & 1;
            pPage->written[nPos] = nHow;
        }

        return true;
    }

    bool load(quint64 nAddress, qint32 nSize, VALUE *pValue)
    {
        quint8 data[8] = {};
        quint16 nMask = 0;
        const bool bResult = read(nAddress, nSize, data, &nMask);
        memcpy(&pValue->nValue, data, 8);
        pValue->nMask = (quint8)nMask;
        return bResult;
    }

    bool store(quint64 nAddress, qint32 nSize, const VALUE &value)
    {
        quint8 data[8];
        memcpy(data, &value.nValue, 8);
        return write(nAddress, nSize, data, value.nMask);
    }

    bool push(quint64 nValue) { return push(known(nValue)); }

    bool push(const VALUE &value)
    {
        m_registers[4].nValue = (m_registers[4].nValue - m_nWord) & sizeMask(m_nWord);
        return store(m_registers[4].nValue, m_nWord, value);
    }

    bool pop(VALUE *pValue)
    {
        const bool bResult = load(m_registers[4].nValue, m_nWord, pValue);
        m_registers[4].nValue = (m_registers[4].nValue + m_nWord) & sizeMask(m_nWord);
        return bResult;
    }

    // ---- registers
    VALUE getRegister(qint32 nRegister, qint32 nSize, bool bRex) const
    {
        VALUE value;

        if ((nSize == 1) && !bRex && (nRegister >= 4) && (nRegister < 8)) {
            value.nValue = (m_registers[nRegister - 4].nValue >> 8) & 0xFF;  // ah, ch, dh, bh
            value.nMask = (m_registers[nRegister - 4].nMask >> 1) & 1;
        } else {
            value.nValue = m_registers[nRegister].nValue & sizeMask(nSize);
            value.nMask = m_registers[nRegister].nMask & knownMask(nSize);
        }

        return value;
    }

    void setRegister(qint32 nRegister, qint32 nSize, bool bRex, const VALUE &value)
    {
        if ((nSize == 1) && !bRex && (nRegister >= 4) && (nRegister < 8)) {
            VALUE &target = m_registers[nRegister - 4];
            target.nValue = (target.nValue & ~0xFF00ULL) | ((value.nValue & 0xFF) << 8);
            target.nMask = (target.nMask & ~2) | ((value.nMask & 1) << 1);
            return;
        }

        VALUE &target = m_registers[nRegister];

        if (nSize >= 4) {
            target.nValue = value.nValue & sizeMask(nSize);
            target.nMask = (value.nMask & knownMask(nSize)) | ((nSize == 4) ? 0xF0 : 0);
        } else {
            target.nValue = (target.nValue & ~sizeMask(nSize)) | (value.nValue & sizeMask(nSize));
            target.nMask = (target.nMask & ~knownMask(nSize)) | (value.nMask & knownMask(nSize));
        }
    }

    bool address(const INS &ins, quint64 nNext, quint64 *pnAddress) const
    {
        if (ins.bSegment) {
            return false;
        }

        quint64 nAddress = ins.nDisp;

        if (ins.nBase == 16) {
            nAddress += nNext;
        } else if (ins.nBase >= 0) {
            if (m_registers[ins.nBase].nMask != 0xFF) {
                return false;
            }

            nAddress += m_registers[ins.nBase].nValue;
        }

        if (ins.nIndex >= 0) {
            if (m_registers[ins.nIndex].nMask != 0xFF) {
                return false;
            }

            nAddress += m_registers[ins.nIndex].nValue * ins.nScale;
        }

        *pnAddress = nAddress & ((m_b64 && !ins.bAddress32) ? ~0ULL : 0xFFFFFFFFULL);

        return true;
    }

    bool getRm(const INS &ins, quint64 nNext, qint32 nSize, VALUE *pValue)
    {
        if (!ins.bMemory) {
            *pValue = getRegister(ins.nRm, nSize, ins.bRex);
            return true;
        }

        quint64 nAddress = 0;
        return address(ins, nNext, &nAddress) && load(nAddress, nSize, pValue);
    }

    bool setRm(const INS &ins, quint64 nNext, qint32 nSize, const VALUE &value)
    {
        if (!ins.bMemory) {
            setRegister(ins.nRm, nSize, ins.bRex, value);
            return true;
        }

        quint64 nAddress = 0;
        return address(ins, nNext, &nAddress) && store(nAddress, nSize, value);
    }

    // ---- arithmetic
    void setLogicFlags(quint64 nResult, qint32 nSize, bool bKnown)
    {
        m_bFlags = bKnown;
        m_bCarry = false;
        m_bOverflow = false;
        setResultFlags(nResult, nSize);
    }

    void setResultFlags(quint64 nResult, qint32 nSize)
    {
        nResult &= sizeMask(nSize);
        m_bZero = (nResult == 0);
        m_bSign = (nResult >> (nSize * 8 - 1)) & 1;
        quint8 nParity = (quint8)nResult;
        nParity ^= nParity >> 4;
        nParity ^= nParity >> 2;
        nParity ^= nParity >> 1;
        m_bParity = !(nParity & 1);
    }

    // nKind: add, or, adc, sbb, and, sub, xor, cmp (as in the opcodes)
    VALUE arithmetic(qint32 nKind, const VALUE &a, const VALUE &b, qint32 nSize)
    {
        const quint64 nMask = sizeMask(nSize);
        const quint64 x = a.nValue & nMask;
        const quint64 y = b.nValue & nMask;
        const quint8 nAll = knownMask(nSize);
        const bool bKnown = ((a.nMask & nAll) == nAll) && ((b.nMask & nAll) == nAll);
        VALUE result;

        if ((nKind == 1) || (nKind == 4) || (nKind == 6)) {
            result.nValue = (nKind == 1) ? (x | y) : ((nKind == 4) ? (x & y) : (x ^ y));
            result.nMask = a.nMask & b.nMask & nAll;

            if (nKind == 4) {  // and 0: known whatever the other side is
                for (qint32 i = 0; i < nSize; i++) {
                    const bool bZeroA = ((a.nMask >> i) & 1) && !((x >> (i * 8)) & 0xFF);
                    const bool bZeroB = ((b.nMask >> i) & 1) && !((y >> (i * 8)) & 0xFF);

                    if (bZeroA || bZeroB) {
                        result.nMask |= 1 << i;
                        result.nValue &= ~(0xFFULL << (i * 8));
                    }
                }
            }

            setLogicFlags(result.nValue, nSize, result.nMask == nAll);
            return result;
        }

        const bool bUsesCarry = (nKind == 2) || (nKind == 3);
        const quint64 nCarry = (bUsesCarry && m_bCarry) ? 1 : 0;
        const bool bAll = bKnown && (!bUsesCarry || m_bFlags);
        const quint64 nSign = 1ULL << (nSize * 8 - 1);

        if ((nKind == 0) || (nKind == 2)) {
            result.nValue = (x + y + nCarry) & nMask;
            m_bCarry = (result.nValue < x) || (nCarry && (result.nValue == x));
            m_bOverflow = (~(x ^ y) & (x ^ result.nValue) & nSign) != 0;
        } else {
            result.nValue = (x - y - nCarry) & nMask;
            m_bCarry = (x < y) || (nCarry && (x == y));
            m_bOverflow = ((x ^ y) & (x ^ result.nValue) & nSign) != 0;
        }

        result.nMask = bAll ? nAll : 0;
        setResultFlags(result.nValue, nSize);
        m_bFlags = bAll;

        return result;
    }

    // nKind: rol, ror, rcl, rcr, shl, shr, sal, sar (as in the opcodes). False: not computed
    bool shift(qint32 nKind, VALUE *pValue, const VALUE &count, qint32 nSize)
    {
        if (!(count.nMask & 1) || (nKind == 2) || (nKind == 3)) {
            return false;
        }

        const qint32 nBits = nSize * 8;
        const qint32 n = count.nValue & ((nSize == 8) ? 63 : 31);

        if (n == 0) {
            return true;
        }

        if ((pValue->nMask & knownMask(nSize)) != knownMask(nSize)) {
            pValue->nMask = 0;
            m_bFlags = false;
            return true;
        }

        const quint64 nMask = sizeMask(nSize);
        const quint64 x = pValue->nValue & nMask;
        quint64 nResult = 0;

        if (nKind < 2) {
            const qint32 k = n % nBits;
            nResult = !k ? x : ((nKind == 0) ? ((x << k) | (x >> (nBits - k))) : ((x >> k) | (x << (nBits - k))));
            m_bCarry = (nKind == 0) ? (nResult & 1) : ((nResult >> (nBits - 1)) & 1);
        } else if ((nKind == 4) || (nKind == 6)) {
            nResult = (n >= nBits) ? 0 : (x << n);
            m_bCarry = (n <= nBits) && ((x >> (nBits - n)) & 1);
            setResultFlags(nResult, nSize);
            m_bFlags = true;
        } else if (nKind == 5) {
            nResult = (n >= nBits) ? 0 : (x >> n);
            m_bCarry = (n <= nBits) && ((x >> (n - 1)) & 1);
            setResultFlags(nResult, nSize);
            m_bFlags = true;
        } else {
            const qint64 nSigned = signExtend(x, nSize);
            nResult = (quint64)(nSigned >> qMin(n, 63));
            m_bCarry = (nSigned >> qMin(n - 1, 63)) & 1;
            setResultFlags(nResult, nSize);
            m_bFlags = true;
        }

        // only defined for a shift by one
        const bool bTop = (nResult >> (nBits - 1)) & 1;
        m_bOverflow = false;

        if (n == 1) {
            if (nKind == 1) {
                m_bOverflow = (bTop != (bool)((nResult >> (nBits - 2)) & 1));
            } else if (nKind == 5) {
                m_bOverflow = (x >> (nBits - 1)) & 1;
            } else if (nKind != 7) {
                m_bOverflow = (bTop != m_bCarry);
            }
        }

        pValue->nValue = nResult & nMask;

        return true;
    }

    bool condition(qint32 nCode) const
    {
        bool bResult = false;

        switch (nCode >> 1) {
            case 0: bResult = m_bOverflow; break;
            case 1: bResult = m_bCarry; break;
            case 2: bResult = m_bZero; break;
            case 3: bResult = m_bCarry || m_bZero; break;
            case 4: bResult = m_bSign; break;
            case 5: bResult = m_bParity; break;
            case 6: bResult = (m_bSign != m_bOverflow); break;
            default: bResult = m_bZero || (m_bSign != m_bOverflow); break;
        }

        return (nCode & 1) ? !bResult : bResult;
    }

    // ---- SSE: moves and the operations byte loops are turned into
    bool vector(const INS &ins, quint64 nNext)
    {
        const quint8 nOp = (quint8)ins.nOp;
        XMM &reg = m_xmm[ins.nReg];

        auto source = [&](qint32 nSize, XMM *pValue) {
            memset(pValue, 0, sizeof(XMM));

            if (!ins.bMemory) {
                *pValue = m_xmm[ins.nRm];
                return true;
            }

            quint64 nAddress = 0;
            return address(ins, nNext, &nAddress) && read(nAddress, nSize, pValue->data, &pValue->nMask);
        };

        const bool bMoveLoad = ((nOp == 0x10) || (nOp == 0x28) || (nOp == 0x6F)) && !ins.bF2 && !(ins.bF3 && (nOp == 0x10));
        const bool bMoveStore = ((nOp == 0x11) || (nOp == 0x29) || (nOp == 0x7F)) && !ins.bF2 && !(ins.bF3 && (nOp == 0x11));

        if ((nOp == 0x6F) || (nOp == 0x7F) || (nOp >= 0xD0) || ((nOp >= 0x60) && (nOp <= 0x76))) {
            if (!ins.b66 && !ins.bF3 && !ins.bF2) {
                return false;  // MMX
            }
        }

        if (bMoveLoad) {
            XMM value;

            if (!source(16, &value)) {
                return false;
            }

            reg = value;
            return true;
        }

        if (bMoveStore) {
            if (!ins.bMemory) {
                m_xmm[ins.nRm] = reg;
                return true;
            }

            quint64 nAddress = 0;
            return address(ins, nNext, &nAddress) && write(nAddress, 16, reg.data, reg.nMask);
        }

        if ((nOp == 0x6E) && ins.b66) {  // movd / movq xmm, r/m
            VALUE value;
            const qint32 nSize = (ins.nSize == 8) ? 8 : 4;

            if (!getRm(ins, nNext, nSize, &value)) {
                return false;
            }

            memset(reg.data, 0, 16);
            memcpy(reg.data, &value.nValue, nSize);
            reg.nMask = value.nMask | (0xFFFF & ~knownMask(nSize));
            return true;
        }

        if ((nOp == 0x7E) && ins.b66) {  // movd / movq r/m, xmm
            VALUE value;
            memcpy(&value.nValue, reg.data, 8);
            value.nMask = (quint8)reg.nMask;
            return setRm(ins, nNext, (ins.nSize == 8) ? 8 : 4, value);
        }

        if (((nOp == 0x7E) && ins.bF3) || ((nOp == 0x10) && (ins.bF2 || ins.bF3))) {  // movq / movsd / movss xmm, ...
            const qint32 nSize = ((nOp == 0x10) && ins.bF3) ? 4 : 8;
            XMM value;

            if (!source(nSize, &value)) {
                return false;
            }

            const bool bClear = ins.bMemory || (nOp == 0x7E);
            memcpy(reg.data, value.data, nSize);
            reg.nMask = (reg.nMask & ~knownMask(nSize)) | (value.nMask & knownMask(nSize));

            if (bClear) {
                memset(reg.data + nSize, 0, 16 - nSize);
                reg.nMask |= 0xFFFF & ~knownMask(nSize);
            }

            return true;
        }

        if (((nOp == 0xD6) && ins.b66) || ((nOp == 0x11) && (ins.bF2 || ins.bF3))) {
            const qint32 nSize = ((nOp == 0x11) && ins.bF3) ? 4 : 8;
            quint64 nAddress = 0;
            return ins.bMemory && address(ins, nNext, &nAddress) && write(nAddress, nSize, reg.data, reg.nMask);
        }

        if (((nOp == 0x70) && ins.b66)) {  // pshufd
            XMM value;

            if (!source(16, &value)) {
                return false;
            }

            XMM result = {};

            for (qint32 i = 0; i < 4; i++) {
                const qint32 k = (ins.nImm >> (i * 2)) & 3;
                memcpy(result.data + i * 4, value.data + k * 4, 4);
                result.nMask |= ((value.nMask >> (k * 4)) & 15) << (i * 4);
            }

            reg = result;
            return true;
        }

        if ((nOp >= 0x71) && (nOp <= 0x73) && ins.b66 && !ins.bMemory) {  // shifts by a number
            XMM &target = m_xmm[ins.nRm];
            const qint32 nCount = (quint8)ins.nImm;
            const qint32 nWidth = (nOp == 0x71) ? 2 : ((nOp == 0x72) ? 4 : 8);
            const bool bLeft = (ins.nExtension >= 6);

            if (target.nMask != 0xFFFF) {
                target.nMask = 0;
                return true;
            }

            if ((nOp == 0x73) && (ins.nExtension & 1)) {  // whole bytes
                XMM result = {};
                result.nMask = 0xFFFF;

                for (qint32 i = 0; i < 16; i++) {
                    const qint32 k = bLeft ? (i - nCount) : (i + nCount);
                    result.data[i] = ((k >= 0) && (k < 16)) ? target.data[k] : 0;
                }

                target = result;
                return true;
            }

            for (qint32 i = 0; i < 16; i += nWidth) {
                quint64 a = 0;
                memcpy(&a, target.data + i, nWidth);

                if (ins.nExtension == 4) {
                    a = (quint64)(signExtend(a, nWidth) >> qMin(nCount, nWidth * 8 - 1));
                } else {
                    a = (nCount >= nWidth * 8) ? 0 : (bLeft ? (a << nCount) : (a >> nCount));
                }

                memcpy(target.data + i, &a, nWidth);
            }

            return true;
        }

        const bool bUnpack = ((nOp >= 0x60) && (nOp <= 0x62)) || ((nOp >= 0x68) && (nOp <= 0x6A)) || (nOp == 0x6C) || (nOp == 0x6D);

        if ((bUnpack || (nOp == 0x67) || (nOp == 0x63) || (nOp == 0x6B)) && ins.b66) {
            XMM value;

            if (!source(16, &value)) {
                return false;
            }

            XMM result = {};

            if (bUnpack) {
                const qint32 nWidth = (nOp >= 0x6C) ? 8 : (1 << (nOp & 3));
                const qint32 nHalf = ((nOp >= 0x68) && (nOp != 0x6C)) ? 8 : 0;

                for (qint32 i = 0; i < 16; i++) {
                    const qint32 k = nHalf + (i / (nWidth * 2)) * nWidth + i % nWidth;
                    const XMM &from = ((i / nWidth) & 1) ? value : reg;
                    result.data[i] = from.data[k];
                    result.nMask |= ((from.nMask >> k) & 1) << i;
                }
            } else {
                const qint32 nWidth = (nOp == 0x6B) ? 4 : 2;  // narrowed to half, with the nearest value that fits
                const qint64 nLow = (nOp == 0x67) ? 0 : ((nOp == 0x63) ? -128 : -32768);
                const qint64 nHigh = (nOp == 0x67) ? 255 : ((nOp == 0x63) ? 127 : 32767);

                for (qint32 i = 0; i < 32 / nWidth; i++) {
                    const XMM &from = (i < 16 / nWidth) ? reg : value;
                    const qint32 k = (i % (16 / nWidth)) * nWidth;
                    quint64 a = 0;
                    memcpy(&a, from.data + k, nWidth);
                    const qint64 nResult = qBound(nLow, signExtend(a, nWidth), nHigh);
                    memcpy(result.data + i * nWidth / 2, &nResult, nWidth / 2);
                    const quint16 nWanted = knownMask(nWidth) << k;
                    result.nMask |= ((from.nMask & nWanted) == nWanted) ? (knownMask(nWidth / 2) << (i * nWidth / 2)) : 0;
                }
            }

            reg = result;
            return true;
        }

        // two operands, byte by byte or in lanes
        const bool bBitwise = (nOp == 0xEF) || (nOp == 0x57) || (nOp == 0xDB) || (nOp == 0x54) || (nOp == 0xEB) || (nOp == 0x56) || (nOp == 0xDF) || (nOp == 0x55);
        const qint32 nLane = ((nOp == 0xFC) || (nOp == 0xF8)) ? 1 : (((nOp == 0xFD) || (nOp == 0xF9)) ? 2 : (((nOp == 0xFE) || (nOp == 0xFA)) ? 4 : (((nOp == 0xD4) || (nOp == 0xFB)) ? 8 : 0)));

        if (!bBitwise && !nLane) {
            return false;
        }

        if (((nOp == 0xEF) || (nOp == 0x57)) && !ins.bMemory && (ins.nReg == ins.nRm)) {
            memset(&reg, 0, sizeof(XMM));
            reg.nMask = 0xFFFF;
            return true;
        }

        XMM value;

        if (!source(16, &value)) {
            return false;
        }

        if (bBitwise) {
            for (qint32 i = 0; i < 16; i++) {
                const quint8 a = reg.data[i];
                const quint8 b = value.data[i];
                reg.data[i] = ((nOp == 0xEF) || (nOp == 0x57)) ? (a ^ b) : (((nOp == 0xDB) || (nOp == 0x54)) ? (a & b) : (((nOp == 0xEB) || (nOp == 0x56)) ? (a | b) : (~a & b)));
            }

            reg.nMask &= value.nMask;
            return true;
        }

        const bool bSubtract = (nOp == 0xF8) || (nOp == 0xF9) || (nOp == 0xFA) || (nOp == 0xFB);
        quint16 nMask = 0;

        for (qint32 i = 0; i < 16; i += nLane) {
            quint64 a = 0;
            quint64 b = 0;
            memcpy(&a, reg.data + i, nLane);
            memcpy(&b, value.data + i, nLane);
            a = bSubtract ? (a - b) : (a + b);
            memcpy(reg.data + i, &a, nLane);
            const quint16 nWanted = knownMask(nLane) << i;
            nMask |= (((reg.nMask & value.nMask) & nWanted) == nWanted) ? nWanted : 0;
        }

        reg.nMask = nMask;
        return true;
    }

    // One instruction. False: not known, or not computable
    bool step(const INS &ins, quint64 nNext, quint64 *pnTarget)
    {
        const quint16 nOp = ins.nOp;
        const qint32 nSize = ins.nSize;
        const qint32 nBySize = (nOp & 1) ? nSize : 1;  // the "b" and "v" forms of most instructions
        VALUE a;
        VALUE b;

        // ---- two bytes
        if (nOp >= 0x100) {
            if ((nOp & 0xFFF0) == 0x0F80) {
                if (!m_bFlags) {
                    return false;
                }

                if (condition(nOp & 15)) {
                    *pnTarget = (nNext + ins.nImm) & sizeMask(m_nWord);
                }

                return true;
            }

            if ((nOp & 0xFFF0) == 0x0F40) {  // cmovcc
                if (!getRm(ins, nNext, nSize, &a) || !m_bFlags) {
                    return false;
                }

                setRegister(ins.nReg, nSize, ins.bRex, condition(nOp & 15) ? a : getRegister(ins.nReg, nSize, ins.bRex));
                return true;
            }

            if ((nOp & 0xFFF0) == 0x0F90) {  // setcc
                return m_bFlags && setRm(ins, nNext, 1, known(condition(nOp & 15) ? 1 : 0, 1));
            }

            switch (nOp) {
                case 0x0FB6:
                case 0x0FB7:
                case 0x0FBE:
                case 0x0FBF: {
                    const qint32 nFrom = (nOp & 1) ? 2 : 1;

                    if (!getRm(ins, nNext, nFrom, &a)) {
                        return false;
                    }

                    if (nOp < 0x0FB8) {
                        a.nMask = (a.nMask & knownMask(nFrom)) | (0xFF & ~knownMask(nFrom));
                    } else {
                        const bool bKnown = (a.nMask & knownMask(nFrom)) == knownMask(nFrom);
                        a = known((quint64)signExtend(a.nValue, nFrom));
                        a.nMask = bKnown ? 0xFF : 0;
                    }

                    setRegister(ins.nReg, nSize, ins.bRex, a);
                    return true;
                }
                case 0x0FAF:
                    if (!getRm(ins, nNext, nSize, &a)) {
                        return false;
                    }

                    b = getRegister(ins.nReg, nSize, ins.bRex);
                    a.nMask = (((a.nMask & b.nMask) & knownMask(nSize)) == knownMask(nSize)) ? knownMask(nSize) : 0;
                    a.nValue = (a.nValue * b.nValue) & sizeMask(nSize);
                    setRegister(ins.nReg, nSize, ins.bRex, a);
                    m_bFlags = false;
                    return true;
                case 0x0F1E:
                case 0x0F1F:
                case 0x0F18:
                case 0x0F0D: return true;  // nop, endbr, prefetch
                case 0x0FA4:
                case 0x0FA5:
                case 0x0FAC:
                case 0x0FAD: {
                    if (!getRm(ins, nNext, nSize, &a)) {
                        return false;
                    }

                    b = getRegister(ins.nReg, nSize, ins.bRex);
                    const VALUE count = (nOp & 1) ? getRegister(1, 1, true) : known((quint8)ins.nImm, 1);
                    const qint32 n = count.nValue & ((nSize == 8) ? 63 : 31);

                    if (!count.nMask || (nSize == 2) || (((a.nMask & b.nMask) & knownMask(nSize)) != knownMask(nSize))) {
                        return false;
                    }

                    if (n) {
                        const qint32 nBits = nSize * 8;
                        a.nValue = ((nOp < 0x0FA8) ? ((a.nValue << n) | (b.nValue >> (nBits - n))) : ((a.nValue >> n) | (b.nValue << (nBits - n)))) & sizeMask(nSize);
                        m_bFlags = false;
                    }

                    return setRm(ins, nNext, nSize, a);
                }
                case 0x0FBA:
                case 0x0FA3: {
                    if ((nOp == 0x0FBA) && (ins.nExtension != 4)) {
                        return false;
                    }

                    b = (nOp == 0x0FBA) ? known((quint8)ins.nImm, 1) : getRegister(ins.nReg, nSize, ins.bRex);

                    if (((nOp == 0x0FA3) && ins.bMemory) || !getRm(ins, nNext, nSize, &a) || ((a.nMask & knownMask(nSize)) != knownMask(nSize)) || !(b.nMask & 1)) {
                        return false;
                    }

                    m_bCarry = (a.nValue >> (b.nValue % (nSize * 8))) & 1;
                    return true;
                }
                default: break;
            }

            if ((nOp & 0xFFF8) == 0x0FC8) {  // bswap
                a = getRegister(ins.nRm, nSize, true);

                if ((a.nMask & knownMask(nSize)) != knownMask(nSize)) {
                    return false;
                }

                quint64 nResult = 0;

                for (qint32 i = 0; i < nSize; i++) {
                    nResult |= ((a.nValue >> (i * 8)) & 0xFF) << ((nSize - 1 - i) * 8);
                }

                setRegister(ins.nRm, nSize, true, known(nResult, nSize));
                return true;
            }

            return ((nOp >> 8) == 0x0F) && vector(ins, nNext);
        }

        // ---- add, or, adc, sbb, and, sub, xor, cmp
        if ((nOp < 0x40) && ((nOp & 7) < 6)) {
            const qint32 nKind = nOp >> 3;
            const qint32 nForm = nOp & 7;

            if (nForm < 4) {
                VALUE rm;

                if ((nKind == 6) && !ins.bMemory && (ins.nReg == ins.nRm)) {
                    setRegister(ins.nRm, nBySize, ins.bRex, known(0, nBySize));
                    setLogicFlags(0, nBySize, true);
                    return true;
                }

                if (!getRm(ins, nNext, nBySize, &rm)) {
                    return false;
                }

                const VALUE reg = getRegister(ins.nReg, nBySize, ins.bRex);
                const VALUE result = (nForm < 2) ? arithmetic(nKind, rm, reg, nBySize) : arithmetic(nKind, reg, rm, nBySize);

                if (nKind == 7) {
                    return true;
                }

                if (nForm < 2) {
                    return setRm(ins, nNext, nBySize, result);
                }

                setRegister(ins.nReg, nBySize, ins.bRex, result);
                return true;
            }

            const VALUE result = arithmetic(nKind, getRegister(0, nBySize, true), known((quint64)ins.nImm, nBySize), nBySize);

            if (nKind != 7) {
                setRegister(0, nBySize, true, result);
            }

            return true;
        }

        if ((nOp >= 0x40) && (nOp < 0x50)) {  // 32-bit inc / dec
            const bool bCarry = m_bCarry;
            const VALUE result = arithmetic((nOp < 0x48) ? 0 : 5, getRegister(nOp & 7, nSize, true), known(1, nSize), nSize);
            setRegister(nOp & 7, nSize, true, result);
            m_bCarry = bCarry;
            return true;
        }

        if ((nOp >= 0x50) && (nOp < 0x58)) {
            return push(getRegister(ins.nRm, m_nWord, true));
        }

        if ((nOp >= 0x58) && (nOp < 0x60)) {
            if (!pop(&a)) {
                return false;
            }

            setRegister(ins.nRm, m_nWord, true, a);
            return true;
        }

        if ((nOp & 0xF0) == 0x70) {
            if (!m_bFlags) {
                return false;
            }

            if (condition(nOp & 15)) {
                *pnTarget = (nNext + ins.nImm) & sizeMask(m_nWord);
            }

            return true;
        }

        if ((nOp >= 0xB0) && (nOp < 0xC0)) {
            const qint32 nWidth = (nOp < 0xB8) ? 1 : nSize;
            setRegister(ins.nRm, nWidth, ins.bRex, known((quint64)ins.nImm, nWidth));
            return true;
        }

        if ((nOp > 0x90) && (nOp < 0x98)) {  // xchg
            a = getRegister(0, nSize, true);
            b = getRegister(ins.nRm, nSize, true);
            setRegister(0, nSize, true, b);
            setRegister(ins.nRm, nSize, true, a);
            return true;
        }

        switch (nOp) {
            case 0x63:
                if (!m_b64 || !getRm(ins, nNext, 4, &a)) {
                    return false;
                }

                b = known((quint64)signExtend(a.nValue, 4), nSize);
                b.nMask = ((a.nMask & 15) == 15) ? b.nMask : 0;
                setRegister(ins.nReg, nSize, ins.bRex, b);
                return true;
            case 0x68:
            case 0x6A: return push(known((quint64)ins.nImm, m_nWord));
            case 0x69:
            case 0x6B:
                if (!getRm(ins, nNext, nSize, &a)) {
                    return false;
                }

                a.nMask = ((a.nMask & knownMask(nSize)) == knownMask(nSize)) ? knownMask(nSize) : 0;
                a.nValue = (a.nValue * (quint64)ins.nImm) & sizeMask(nSize);
                setRegister(ins.nReg, nSize, ins.bRex, a);
                m_bFlags = false;
                return true;
            case 0x80:
            case 0x81:
            case 0x83: {
                const qint32 nWidth = (nOp == 0x80) ? 1 : nSize;

                if (!getRm(ins, nNext, nWidth, &a)) {
                    return false;
                }

                const VALUE result = arithmetic(ins.nExtension, a, known((quint64)ins.nImm, nWidth), nWidth);
                return (ins.nExtension == 7) || setRm(ins, nNext, nWidth, result);
            }
            case 0x84:
            case 0x85:
                if (!getRm(ins, nNext, nBySize, &a)) {
                    return false;
                }

                arithmetic(4, a, getRegister(ins.nReg, nBySize, ins.bRex), nBySize);
                return true;
            case 0x86:
            case 0x87:
                if (!getRm(ins, nNext, nBySize, &a)) {
                    return false;
                }

                b = getRegister(ins.nReg, nBySize, ins.bRex);

                if (!setRm(ins, nNext, nBySize, b)) {
                    return false;
                }

                setRegister(ins.nReg, nBySize, ins.bRex, a);
                return true;
            case 0x88:
            case 0x89: return setRm(ins, nNext, nBySize, getRegister(ins.nReg, nBySize, ins.bRex));
            case 0x8A:
            case 0x8B:
                if (!getRm(ins, nNext, nBySize, &a)) {
                    return false;
                }

                setRegister(ins.nReg, nBySize, ins.bRex, a);
                return true;
            case 0x8D: {
                quint64 nAddress = 0;

                if (!ins.bMemory || !address(ins, nNext, &nAddress)) {
                    return false;
                }

                setRegister(ins.nReg, nSize, ins.bRex, known(nAddress));
                return true;
            }
            case 0x8F: return pop(&a) && setRm(ins, nNext, m_nWord, a);
            case 0x90: return true;
            case 0x98:  // cbw, cwde, cdqe
                a = getRegister(0, nSize / 2, true);
                b = known((quint64)signExtend(a.nValue, nSize / 2), nSize);
                b.nMask = (a.nMask == knownMask(nSize / 2)) ? b.nMask : 0;
                setRegister(0, nSize, true, b);
                return true;
            case 0x99:  // cwd, cdq, cqo
                a = getRegister(0, nSize, true);
                b = known((signExtend(a.nValue, nSize) < 0) ? ~0ULL : 0, nSize);
                b.nMask = (a.nMask == knownMask(nSize)) ? b.nMask : 0;
                setRegister(2, nSize, true, b);
                return true;
            case 0xA8:
            case 0xA9: arithmetic(4, getRegister(0, nBySize, true), known((quint64)ins.nImm, nBySize), nBySize); return true;
            case 0xA0:
            case 0xA1:
                if (ins.bSegment || !load((quint64)ins.nImm & sizeMask(m_nWord), nBySize, &a)) {
                    return false;
                }

                setRegister(0, nBySize, true, a);
                return true;
            case 0xA2:
            case 0xA3: return !ins.bSegment && store((quint64)ins.nImm & sizeMask(m_nWord), nBySize, getRegister(0, nBySize, true));
            case 0xA4:
            case 0xA5:
            case 0xAA:
            case 0xAB:
            case 0xAC:
            case 0xAD: return text(ins, nBySize);
            case 0xC0:
            case 0xC1:
            case 0xD0:
            case 0xD1:
            case 0xD2:
            case 0xD3: {
                const VALUE count = (nOp < 0xD0) ? known((quint8)ins.nImm, 1) : ((nOp < 0xD2) ? known(1, 1) : getRegister(1, 1, true));
                return getRm(ins, nNext, nBySize, &a) && shift(ins.nExtension, &a, count, nBySize) && setRm(ins, nNext, nBySize, a);
            }
            case 0xC2:
            case 0xC3:
                if (!pop(&a) || (a.nMask != knownMask(m_nWord))) {
                    return false;
                }

                if (nOp == 0xC2) {
                    m_registers[4].nValue += (quint16)ins.nImm;
                }

                *pnTarget = a.nValue;
                return true;
            case 0xC6:
            case 0xC7: return setRm(ins, nNext, nBySize, known((quint64)ins.nImm, nBySize));
            case 0xC9:
                m_registers[4] = m_registers[5];

                if ((m_registers[4].nMask != 0xFF) || !pop(&a)) {
                    return false;
                }

                setRegister(5, m_nWord, true, a);
                return true;
            case 0xE2:  // loop
                a = getRegister(1, m_nWord, true);

                if (a.nMask != knownMask(m_nWord)) {
                    return false;
                }

                a.nValue = (a.nValue - 1) & sizeMask(m_nWord);
                setRegister(1, m_nWord, true, a);

                if (a.nValue) {
                    *pnTarget = (nNext + ins.nImm) & sizeMask(m_nWord);
                }

                return true;
            case 0xE8:
                if (!push(nNext)) {
                    return false;
                }

                *pnTarget = (nNext + ins.nImm) & sizeMask(m_nWord);
                return true;
            case 0xE9:
            case 0xEB: *pnTarget = (nNext + ins.nImm) & sizeMask(m_nWord); return true;
            case 0xF6:
            case 0xF7: return unary(ins, nNext, nBySize);
            case 0xFC: m_bDirection = false; return true;
            case 0xFD: m_bDirection = true; return true;
            case 0xFE:
            case 0xFF: {
                if (ins.nExtension < 2) {
                    if (!getRm(ins, nNext, nBySize, &a)) {
                        return false;
                    }

                    const bool bCarry = m_bCarry;
                    const VALUE result = arithmetic(ins.nExtension ? 5 : 0, a, known(1, nBySize), nBySize);
                    m_bCarry = bCarry;
                    return setRm(ins, nNext, nBySize, result);
                }

                if ((nOp == 0xFE) || !getRm(ins, nNext, m_nWord, &a)) {
                    return false;
                }

                if (ins.nExtension == 6) {
                    return push(a);
                }

                if (((ins.nExtension != 2) && (ins.nExtension != 4)) || (a.nMask != knownMask(m_nWord))) {
                    return false;
                }

                if ((ins.nExtension == 2) && !push(nNext)) {
                    return false;
                }

                *pnTarget = a.nValue;
                return true;
            }
            default: return false;
        }
    }

    // movs, stos, lods, with or without rep
    bool text(const INS &ins, qint32 nSize)
    {
        const bool bRepeat = ins.bF2 || ins.bF3;
        const qint32 nKind = ins.nOp & 0xFE;
        quint64 nCount = 1;

        if (bRepeat) {
            const VALUE count = getRegister(1, m_nWord, true);

            if (count.nMask != knownMask(m_nWord)) {
                return false;
            }

            nCount = count.nValue;
        }

        // one instruction, but up to 0x40000 rounds: the time is looked at here as well
        if ((nCount > 0x40000) || ((nCount > 0x40) && (m_timer.elapsed() >= N_TIME_MAX))) {
            return false;
        }

        const qint64 nStep = m_bDirection ? -nSize : nSize;

        for (; nCount > 0; nCount--) {
            VALUE value = getRegister(0, nSize, true);

            if (nKind != 0xAA) {
                if ((m_registers[6].nMask != 0xFF) || !load(m_registers[6].nValue, nSize, &value)) {
                    return false;
                }

                m_registers[6].nValue = (m_registers[6].nValue + nStep) & sizeMask(m_nWord);
            }

            if (nKind == 0xAC) {
                setRegister(0, nSize, true, value);
            } else {
                if ((m_registers[7].nMask != 0xFF) || !store(m_registers[7].nValue, nSize, value)) {
                    return false;
                }

                m_registers[7].nValue = (m_registers[7].nValue + nStep) & sizeMask(m_nWord);
            }
        }

        if (bRepeat) {
            setRegister(1, m_nWord, true, known(0, m_nWord));
        }

        return true;
    }

    // test, not, neg, mul, imul, div, idiv
    bool unary(const INS &ins, quint64 nNext, qint32 nSize)
    {
        VALUE a;

        if (!getRm(ins, nNext, nSize, &a)) {
            return false;
        }

        const quint8 nAll = knownMask(nSize);

        if (ins.nExtension < 2) {
            arithmetic(4, a, known((quint64)ins.nImm, nSize), nSize);
            return true;
        }

        if (ins.nExtension == 2) {
            a.nValue = ~a.nValue & sizeMask(nSize);
            return setRm(ins, nNext, nSize, a);
        }

        if (ins.nExtension == 3) {
            return setRm(ins, nNext, nSize, arithmetic(5, known(0, nSize), a, nSize));
        }

        const VALUE low = getRegister(0, nSize, true);
        const VALUE high = (nSize == 1) ? getRegister(4, 1, false) : getRegister(2, nSize, true);

        if (((a.nMask & nAll) != nAll) || (low.nMask != nAll)) {
            return false;
        }

        m_bFlags = false;

        if (ins.nExtension < 6) {
            quint64 nLow = 0;
            quint64 nHigh = 0;

            if (nSize == 8) {
                const bool bSigned = (ins.nExtension == 5);
                const quint64 x0 = low.nValue & 0xFFFFFFFF;
                const quint64 x1 = low.nValue >> 32;
                const quint64 y0 = a.nValue & 0xFFFFFFFF;
                const quint64 y1 = a.nValue >> 32;
                const quint64 nMiddle = x1 * y0 + ((x0 * y0) >> 32);
                const quint64 nMiddle2 = x0 * y1 + (nMiddle & 0xFFFFFFFF);
                nLow = low.nValue * a.nValue;
                nHigh = x1 * y1 + (nMiddle >> 32) + (nMiddle2 >> 32);

                if (bSigned) {
                    nHigh -= ((qint64)low.nValue < 0) ? a.nValue : 0;
                    nHigh -= ((qint64)a.nValue < 0) ? low.nValue : 0;
                }
            } else {
                const quint64 nProduct = (ins.nExtension == 4) ? (low.nValue * a.nValue) : (quint64)(signExtend(low.nValue, nSize) * signExtend(a.nValue, nSize));
                nLow = nProduct & sizeMask(nSize);
                nHigh = (nProduct >> (nSize * 8)) & sizeMask(nSize);
            }

            if (nSize == 1) {
                setRegister(0, 2, true, known(nLow | (nHigh << 8), 2));
            } else {
                setRegister(0, nSize, true, known(nLow, nSize));
                setRegister(2, nSize, true, known(nHigh, nSize));
            }

            return true;
        }

        if ((high.nMask != nAll) || (a.nValue == 0)) {
            return false;
        }

        quint64 nQuotient = 0;
        quint64 nRemainder = 0;

        if (nSize == 8) {
            const bool bPlain = (ins.nExtension == 6) ? (high.nValue == 0) : (high.nValue == (((qint64)low.nValue < 0) ? ~0ULL : 0));

            if (!bPlain || ((ins.nExtension == 7) && (a.nValue == ~0ULL))) {
                return false;
            }

            nQuotient = (ins.nExtension == 6) ? (low.nValue / a.nValue) : (quint64)((qint64)low.nValue / (qint64)a.nValue);
            nRemainder = (ins.nExtension == 6) ? (low.nValue % a.nValue) : (quint64)((qint64)low.nValue % (qint64)a.nValue);
        } else {
            const quint64 nDividend = low.nValue | (high.nValue << (nSize * 8));

            if (ins.nExtension == 6) {
                nQuotient = nDividend / a.nValue;
                nRemainder = nDividend % a.nValue;

                if (nQuotient > sizeMask(nSize)) {
                    return false;  // the processor would raise an error
                }
            } else {
                const qint64 nSigned = signExtend(nDividend, nSize * 2);
                const qint64 nDivisor = signExtend(a.nValue, nSize);

                if (nDivisor == -1) {
                    return false;
                }

                nQuotient = (quint64)(nSigned / nDivisor);
                nRemainder = (quint64)(nSigned % nDivisor);

                if (signExtend(nQuotient, nSize) != (qint64)nQuotient) {
                    return false;
                }
            }
        }

        if (nSize == 1) {
            setRegister(0, 2, true, known((nQuotient & 0xFF) | ((nRemainder & 0xFF) << 8), 2));
        } else {
            setRegister(0, nSize, true, known(nQuotient, nSize));
            setRegister(2, nSize, true, known(nRemainder, nSize));
        }

        return true;
    }

    // Computed from nStart until nReturn is reached, or (nReturn 0) until [nLoopStart, nLoopEnd) is left
    bool run(quint64 nStart, quint64 nReturn, quint64 nLoopStart, quint64 nLoopEnd)
    {
        quint64 nAt = nStart;
        qint32 nIdle = 0;
        qint64 nWritten = m_nWritten;
        qint32 nDepth = 0;
        const HelperEmulator::AREA *pArea = nullptr;

        for (qint32 nSteps = 0; nSteps < N_STEPS_MAX; nSteps++) {
            if (nReturn && (nAt == nReturn)) {
                return true;
            }

            if (!nReturn && !nDepth && ((nAt < nLoopStart) || (nAt >= nLoopEnd))) {
                return true;
            }

            if (!pArea || (nAt < pArea->nAddress) || (nAt >= pArea->nAddress + pArea->baData.size())) {
                pArea = codeAt(nAt);
            }

            if (!pArea) {
                // a function of Windows or a library: skipped. Its result is taken for new memory, as most such calls inside a
                // decryption routine ask for some
                VALUE back;

                if (!m_b64 || !pop(&back) || (back.nMask != 0xFF)) {
                    return false;
                }

                forgetVolatile();
                m_registers[0] = known(m_nHeapNext);
                m_nHeapNext += 0x20000;
                nAt = back.nValue;
                nDepth--;
                continue;
            }

            QHash<quint64, INS>::const_iterator it = m_mapDecoded.constFind(nAt);

            if (it == m_mapDecoded.constEnd()) {
                INS ins;
                const qint64 nPos = nAt - pArea->nAddress;

                if (!decode((const quint8 *)pArea->baData.constData() + nPos, pArea->baData.size() - nPos, m_b64, &ins)) {
                    return false;
                }

                it = m_mapDecoded.insert(nAt, ins);
            }

            const INS &ins = it.value();
            const quint64 nNext = nAt + ins.nLength;
            quint64 nTarget = nNext;
            m_nTotalSteps++;

            if (!step(ins, nNext, &nTarget)) {
                return false;
            }

            if ((ins.nOp == 0xE8) || ((ins.nOp == 0xFF) && (ins.nExtension == 2))) {
                if (++nDepth > N_DEPTH_MAX) {
                    return false;
                }
            } else if ((ins.nOp == 0xC3) || (ins.nOp == 0xC2)) {
                nDepth--;
            }

            if (m_nWritten != nWritten) {
                nWritten = m_nWritten;
                nIdle = 0;
            } else if (++nIdle > N_STEPS_IDLE) {
                return false;
            }

            nAt = nTarget;
        }

        return false;
    }

    const QList<HelperEmulator::AREA> &m_listAreas;
    bool m_b64;
    bool m_bLinux;
    qint32 m_nWord;
    quint64 m_nStack;
    quint64 m_nHeap;
    quint64 m_nHeapNext;
    quint64 m_nReturn;
    VALUE m_registers[16];
    XMM m_xmm[16];
    bool m_bFlags = false;  // the flags are known
    bool m_bCarry = false;
    bool m_bZero = false;
    bool m_bSign = false;
    bool m_bOverflow = false;
    bool m_bParity = false;
    bool m_bDirection = false;
    qint64 m_nImageReads = 0;
    qint64 m_nWritten = 0;
    quint8 m_lastRead[16] = {};
    qint32 m_nLastRead = 0;
    qint64 m_nTotalSteps = 0;
    QElapsedTimer m_timer;  // since the machine was made
    QMap<quint64, PAGE *> m_mapPages;
    quint64 m_nLastPage = ~0ULL;
    PAGE *m_pLastPage = nullptr;
    QHash<quint64, INS> m_mapDecoded;
};

struct LOOP {
    XADDR nStart;
    XADDR nEnd;  // behind the jump back
};

struct CALLSITE {
    XADDR nAddress;
    XADDR nTarget;
};

// does the loop mix bytes and store them?
bool isDecryption(const HelperEmulator::AREA &area, bool b64, const LOOP &loop)
{
    bool bStores = false;
    bool bMixes = false;

    for (qint64 n = loop.nStart - area.nAddress; n < (qint64)(loop.nEnd - area.nAddress);) {
        INS ins;

        if (!decode((const quint8 *)area.baData.constData() + n, area.baData.size() - n, b64, &ins)) {
            return false;
        }

        const quint16 nOp = ins.nOp;
        const bool bStack = ins.bMemory && ((ins.nBase == 4) || (ins.nBase == 5)) && (ins.nIndex < 0);

        if (((nOp == 0x30) || (nOp == 0x31) || (nOp == 0x00) || (nOp == 0x28)) && ins.bMemory && !bStack) {
            bStores = true;
            bMixes = true;
        } else if (((nOp == 0x80) || ((nOp >= 0xC0) && (nOp <= 0xC1)) || ((nOp >= 0xD0) && (nOp <= 0xD3)) || (nOp == 0xF6)) && ins.bMemory && !bStack && (ins.nExtension != 7) &&
                   !((nOp == 0xF6) && (ins.nExtension != 2) && (ins.nExtension != 3))) {
            bStores = true;
            bMixes = true;
        } else if (((nOp == 0x88) || (nOp == 0x89) || (nOp == 0x0F11) || (nOp == 0x0F29) || (nOp == 0x0F7F)) && ins.bMemory && !bStack) {
            bStores = true;
        } else if (nOp == 0xAA) {
            bStores = true;
        } else if (((nOp >= 0x30) && (nOp <= 0x33) && (ins.bMemory || (ins.nReg != ins.nRm))) || (nOp == 0x34) || (nOp == 0x35) || (((nOp == 0x80) || (nOp == 0x81) || (nOp == 0x83)) && (ins.nExtension == 6)) ||
                   (nOp == 0x0FEF) || (nOp == 0x0F57) || (nOp == 0x00) || (nOp == 0x02) || (nOp == 0x04) || (nOp == 0x28) || (nOp == 0x2A) || (nOp == 0x2C) || ((nOp == 0x80) && ((ins.nExtension == 0) || (ins.nExtension == 5))) ||
                   (((nOp == 0xC0) || (nOp == 0xD0) || (nOp == 0xD2)) && (ins.nExtension < 2)) || ((nOp == 0xF6) && (ins.nExtension == 2))) {
            bMixes = true;
        }

        n += ins.nLength;
    }

    return bStores && bMixes;
}
}  // namespace

QList<HelperEmulator::OUTPUT> HelperEmulator::decrypt(const QList<AREA> &listAreas, bool bIs64, bool bLinux, XBinary::PDSTRUCT *pPdStruct)
{
    QList<OUTPUT> listResult;
    QList<LOOP> listLoops;
    QList<CALLSITE> listCalls;
    QList<XADDR> listFunctions;  // targets of calls, sorted

    // ---- read the code once: calls, and loops that decrypt
    for (const AREA &area : listAreas) {
        if (!area.bCode) {
            continue;
        }

        const quint8 *p = (const quint8 *)area.baData.constData();
        const qint64 nSize = area.baData.size();

        for (qint64 n = 0; n < nSize;) {
            INS ins;

            if (!decode(p + n, nSize - n, bIs64, &ins)) {
                n++;
                continue;
            }

            const XADDR nAddress = area.nAddress + n;
            const XADDR nTarget = nAddress + ins.nLength + ins.nImm;

            if (ins.nOp == 0xE8) {
                if ((nTarget >= area.nAddress) && (nTarget < area.nAddress + nSize)) {
                    listCalls.append({nAddress, nTarget});
                    listFunctions.append(nTarget);
                }
            } else if ((((ins.nOp & 0xFFF0) == 0x70) || ((ins.nOp & 0xFFF0) == 0x0F80) || (ins.nOp == 0xEB) || (ins.nOp == 0xE9) || (ins.nOp == 0xE2)) && (nTarget < nAddress) &&
                       (nAddress - nTarget <= (XADDR)N_LOOP_MAX) && (nTarget >= area.nAddress)) {
                const LOOP loop = {nTarget, nAddress + ins.nLength};

                if (isDecryption(area, bIs64, loop)) {
                    listLoops.append(loop);
                }
            }

            n += ins.nLength;
        }

        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            return listResult;
        }
    }

    if (listLoops.isEmpty()) {
        return listResult;
    }

    std::sort(listFunctions.begin(), listFunctions.end());
    listFunctions.erase(std::unique(listFunctions.begin(), listFunctions.end()), listFunctions.end());

    // the function an address belongs to: the last known start before it
    auto functionOf = [&](XADDR nAddress) -> XADDR {
        QList<XADDR>::const_iterator it = std::upper_bound(listFunctions.constBegin(), listFunctions.constEnd(), nAddress);
        return (it == listFunctions.constBegin()) ? 0 : *(it - 1);
    };

    QSet<XADDR> setDecryptors;

    for (const LOOP &loop : listLoops) {
        const XADDR nFunction = functionOf(loop.nStart);

        if (nFunction && (loop.nStart - nFunction <= (XADDR)N_FUNCTION_MAX)) {
            setDecryptors.insert(nFunction);
        }
    }

    QElapsedTimer timer;
    timer.start();
    MACHINE machine(listAreas, bIs64, bLinux);
    qint32 nSites = 0;

    // the start of the code before nAddress that is read for constants. Not on an instruction's boundary when the function is
    // long: a few starts are tried, wrong ones find the right boundary again after some instructions
    auto prepare = [&](XADDR nAddress, XADDR nLoopEnd) -> quint64 {
        const XADDR nFunction = functionOf(nAddress);
        const AREA *pArea = machine.codeAt(nAddress);
        const XADDR nLowest = qMax<XADDR>(pArea->nAddress, (nAddress > (XADDR)N_LEAD_IN) ? (nAddress - N_LEAD_IN) : 0);

        for (XADDR nFrom = qMax(nFunction, nLowest), i = 0; (i < 16) && (nFrom + i < nAddress); i++) {
            machine.reset();

            const quint64 nEntry = machine.leadIn(nFrom + i, nAddress, nLoopEnd);

            if (nEntry) {
                return nEntry;
            }

            if (nFrom == nFunction) {
                break;
            }
        }

        return 0;
    };

    auto collect = [&](XADDR nAddress) {
        const QList<OUTPUT> listWritten = machine.written(nAddress);

        for (const OUTPUT &output : listWritten) {
            if (machine.imageReads() >= output.baData.size() / 2) {
                listResult.append(output);
            }
        }
    };

    auto mayGoOn = [&]() {
        return (nSites++ < N_SITES_MAX) && (machine.steps() < N_STEPS_TOTAL) && (timer.elapsed() < N_TIME_MAX) && XBinary::isPdStructNotCanceled(pPdStruct);
    };

    // a small function that only passes on what it is asked for (a number, for example) is computed for each of its callers
    for (qint32 nLevel = 0; (nLevel < N_LEVELS) && !setDecryptors.isEmpty(); nLevel++) {
        QSet<XADDR> setWrappers;

        for (const CALLSITE &site : listCalls) {
            if (!setDecryptors.contains(site.nTarget)) {
                continue;
            }

            if (!mayGoOn()) {
                break;
            }

            const qint32 nBefore = listResult.count();

            if (prepare(site.nAddress, 0)) {
                machine.forgetWrites();
                // stopped halfway (printing the text, for example): what was decrypted by then counts too
                machine.call(site.nTarget);
                collect(site.nAddress);
            }

            const XADDR nCaller = functionOf(site.nAddress);

            if ((listResult.count() == nBefore) && nCaller && (site.nAddress - nCaller <= (XADDR)N_WRAPPER_MAX)) {
                setWrappers.insert(nCaller);
            }
        }

        setDecryptors = setWrappers;
    }

    for (const LOOP &loop : listLoops) {
        if (!mayGoOn()) {
            break;
        }

        const quint64 nEntry = prepare(loop.nStart, loop.nEnd);

        if (nEntry) {
            machine.forgetWrites();

            if (machine.loop(nEntry, loop.nStart, loop.nEnd)) {
                collect(loop.nStart);
            }
        }
    }

    return listResult;
}