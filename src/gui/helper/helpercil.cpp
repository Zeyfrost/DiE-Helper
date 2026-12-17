// DiE Helper (fork addition): .NET string decryption by a CIL interpreter (see helpercil.h). Port of the managed part
// of vmpeel's layers/cil.py (MIT by permission of its author). Changes from the original: C++ values instead of Python objects (every type
// error of the original becomes an explicit "unsupported"), .NET semantics for truth tests (an empty string is not
// false), Convert.ToInt32(double) rounds to even, Encoding.ASCII decodes non-ASCII bytes to '?', a string read back
// check of the written copy; left out: native code, platform calls, native memory, delegates, reflection, anti-tamper.
#include "helpercil.h"

#include <QDir>
#include <QFile>
#include <QHash>
#include <QSet>
#include <QSharedPointer>
#include <QVector>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>
#include <limits>

#include "helpernetmeta.h"

namespace {

// ---------------------------------------------------------------------------------------------------------------
// Values

struct UNSUPPORTED {
    QString sWhat;
};

[[noreturn]] void _unsupported(const QString &sWhat)
{
    throw UNSUPPORTED{sWhat};
}

enum VTYPE : quint8 {
    V_NOTHING = 0,  // a void call's "result"
    V_NULL,
    V_I4,           // n holds the value sign-extended from 32 bits
    V_I8,
    V_R8,
    V_STR,
    V_ARR,
    V_OBJ,
    V_REF,          // a managed pointer (ldloca, ldelema, ldflda, ldsflda)
    V_TOKEN,        // ldtoken
    V_FTN           // ldftn: a MethodDef row
};

struct ARR;
struct OBJ;
struct REF;

struct VALUE {
    VTYPE t = V_NULL;
    quint8 nBox = 0;  // an integer boxed as a char (1), a bool (2) or an unsigned type (3): ToString / Concat print "A" / "True" / 4294967295
    qint64 n = 0;
    double d = 0.0;
    QString s;
    QSharedPointer<ARR> arr;
    QSharedPointer<OBJ> obj;
    QSharedPointer<REF> ref;

    bool isInt() const { return (t == V_I4) || (t == V_I8); }
    bool isNumber() const { return isInt() || (t == V_R8); }
    double real() const { return (t == V_R8) ? d : (double)n; }
};

qint64 _i32(qint64 nValue)
{
    return (qint32)(quint32)(quint64)nValue;
}

VALUE _I4(qint64 nValue)
{
    VALUE result;
    result.t = V_I4;
    result.n = _i32(nValue);
    return result;
}

VALUE _I8(qint64 nValue)
{
    VALUE result;
    result.t = V_I8;
    result.n = nValue;
    return result;
}

VALUE _R8(double dValue)
{
    VALUE result;
    result.t = V_R8;
    result.d = dValue;
    return result;
}

VALUE _STR(const QString &sValue)
{
    VALUE result;
    result.t = V_STR;
    result.s = sValue;
    return result;
}

VALUE _NOTHING()
{
    VALUE result;
    result.t = V_NOTHING;
    return result;
}

bool _isIntElem(const QString &sElem)
{
    static const QSet<QString> stInts = {"i1", "u1", "bool", "char", "i2", "u2", "i4", "u4", "i8", "u8", "i", "u"};
    return stInts.contains(sElem);
}

bool _isWideElem(const QString &sElem)
{
    return (sElem == "i8") || (sElem == "u8") || (sElem == "i") || (sElem == "u");
}

qint32 _elemSize(const QString &sElem)
{
    if ((sElem == "i1") || (sElem == "u1") || (sElem == "bool")) {
        return 1;
    }

    if ((sElem == "char") || (sElem == "i2") || (sElem == "u2")) {
        return 2;
    }

    if ((sElem == "i4") || (sElem == "u4") || (sElem == "r4")) {
        return 4;
    }

    if ((sElem == "i8") || (sElem == "u8") || (sElem == "r8")) {
        return 8;
    }

    return 0;
}

// an integer stored into a typed slot (array element, typed pointer): truncated to the slot's width
VALUE _storeConv(const QString &sElem, const VALUE &value)
{
    if (!value.isInt() || sElem.isEmpty()) {
        return value;
    }

    qint64 n = value.n;

    if ((sElem == "u1") || (sElem == "bool")) {
        return _I4(n & 0xFF);
    }

    if (sElem == "i1") {
        return _I4((qint8)(quint8)(n & 0xFF));
    }

    if ((sElem == "char") || (sElem == "u2")) {
        return _I4(n & 0xFFFF);
    }

    if (sElem == "i2") {
        return _I4((qint16)(quint16)(n & 0xFFFF));
    }

    if ((sElem == "i4") || (sElem == "u4")) {
        return _I4(n);
    }

    if (_isWideElem(sElem)) {
        return _I8(n);
    }

    return value;
}

struct ARR {
    QString sElem;
    qint32 nMode = 2;  // 0: integers, 1: reals, 2: any values
    QVector<qint64> listInt;
    QVector<double> listReal;
    QVector<VALUE> listValue;

    qint32 size() const { return (nMode == 0) ? listInt.size() : ((nMode == 1) ? listReal.size() : listValue.size()); }

    VALUE get(qint64 nIndex) const
    {
        if ((nIndex < 0) || (nIndex >= size())) {
            _unsupported("index");
        }

        if (nMode == 0) {
            return _isWideElem(sElem) ? _I8(listInt.at(nIndex)) : _I4(listInt.at(nIndex));
        }

        if (nMode == 1) {
            return _R8(listReal.at(nIndex));
        }

        return listValue.at(nIndex);
    }

    void set(qint64 nIndex, const VALUE &value)
    {
        if ((nIndex < 0) || (nIndex >= size())) {
            _unsupported("index");
        }

        if (nMode == 0) {
            if (!value.isInt()) {
                _unsupported("a non-integer in an integer array");
            }

            listInt[nIndex] = _storeConv(sElem, value).n;
        } else if (nMode == 1) {
            if (!value.isNumber()) {
                _unsupported("a non-number in a real array");
            }

            listReal[nIndex] = (sElem == "r4") ? (double)(float)value.real() : value.real();
        } else {
            listValue[nIndex] = value;
        }
    }
};

struct OBJ {
    qint32 nType = -1;   // TypeDef row (0-based) for the assembly's classes and value types
    QString sKind;       // the base-library objects modelled: "sb", "ms", "encoding", "object"
    bool bValueType = false;
    QHash<quint32, VALUE> mapFields;
    QString sText;       // StringBuilder: its text; Encoding: its name
    QSharedPointer<ARR> buf;  // MemoryStream
    qint64 nPos = 0;
    qint64 nLen = 0;
    bool bGrow = false;
};

struct REF {
    enum KIND { R_ARRAY, R_FRAME, R_STATIC, R_FIELD };
    KIND kind = R_FRAME;
    QSharedPointer<ARR> arr;
    QSharedPointer<QHash<qint64, VALUE>> frame;
    QSharedPointer<OBJ> obj;
    QHash<quint32, VALUE> *pStatics = nullptr;
    qint64 nKey = 0;

    VALUE get() const
    {
        switch (kind) {
            case R_ARRAY: return arr->get(nKey);
            case R_FRAME: return frame->value(nKey, _I4(0));
            case R_STATIC: return pStatics->value((quint32)nKey, _I4(0));
            case R_FIELD: return obj->mapFields.value((quint32)nKey, _I4(0));
        }

        return VALUE();
    }

    void set(const VALUE &value)
    {
        switch (kind) {
            case R_ARRAY: arr->set(nKey, value); break;
            case R_FRAME: frame->insert(nKey, value); break;
            case R_STATIC: pStatics->insert((quint32)nKey, value); break;
            case R_FIELD: obj->mapFields.insert((quint32)nKey, value); break;
        }
    }
};

VALUE _makeRef(const REF &ref)
{
    VALUE result;
    result.t = V_REF;
    result.ref = QSharedPointer<REF>::create(ref);
    return result;
}

VALUE _makeArr(const QSharedPointer<ARR> &pArr)
{
    VALUE result;
    result.t = V_ARR;
    result.arr = pArr;
    return result;
}

VALUE _makeObj(const QSharedPointer<OBJ> &pObj)
{
    VALUE result;
    result.t = V_OBJ;
    result.obj = pObj;
    return result;
}

QSharedPointer<ARR> _newArr(const QString &sElem, qint32 nSize)
{
    QSharedPointer<ARR> pArr = QSharedPointer<ARR>::create();
    pArr->sElem = sElem;

    if (_isIntElem(sElem)) {
        pArr->nMode = 0;
        pArr->listInt.fill(0, nSize);
    } else if ((sElem == "r4") || (sElem == "r8")) {
        pArr->nMode = 1;
        pArr->listReal.fill(0.0, nSize);
    } else {
        pArr->nMode = 2;
        pArr->listValue.resize(nSize);
    }

    return pArr;
}

QSharedPointer<ARR> _byteArr(const QByteArray &baData)
{
    QSharedPointer<ARR> pArr = _newArr("u1", baData.size());

    for (qint32 i = 0; i < baData.size(); i++) {
        pArr->listInt[i] = (quint8)baData.at(i);
    }

    return pArr;
}

VALUE _deref(const VALUE &value)
{
    return (value.t == V_REF) ? value.ref->get() : value;
}

// value types are copied when stored
VALUE _copy(const VALUE &value)
{
    if ((value.t == V_OBJ) && value.obj && value.obj->bValueType) {
        QSharedPointer<OBJ> pCopy = QSharedPointer<OBJ>::create(*value.obj);

        for (auto it = pCopy->mapFields.begin(); it != pCopy->mapFields.end(); ++it) {
            it.value() = _copy(it.value());
        }

        return _makeObj(pCopy);
    }

    return value;
}

bool _truth(const VALUE &value)
{
    switch (value.t) {
        case V_NOTHING:
        case V_NULL: return false;
        case V_I4:
        case V_I8: return value.n != 0;
        case V_R8: return value.d != 0.0;
        default: return true;
    }
}

bool _isNullish(const VALUE &value)
{
    // an object local never assigned reads as 0 here
    return (value.t == V_NULL) || ((value.t == V_I4) && (value.n == 0));
}

bool _equals(const VALUE &a, const VALUE &b)
{
    if (a.isInt() && b.isInt()) {
        return a.n == b.n;
    }

    if (a.isNumber() && b.isNumber()) {
        return a.real() == b.real();
    }

    if ((a.t == V_NULL) || (b.t == V_NULL)) {
        return _isNullish(a) && _isNullish(b);
    }

    if (a.t != b.t) {
        return false;
    }

    switch (a.t) {
        case V_STR: return a.s == b.s;
        case V_ARR: return a.arr == b.arr;
        case V_OBJ: return a.obj == b.obj;
        case V_TOKEN:
        case V_FTN: return a.n == b.n;
        default: return false;
    }
}

qint64 _int(const VALUE &value)
{
    if (!value.isInt()) {
        _unsupported("an integer was expected");
    }

    return value.n;
}

const QString &_str(const VALUE &value)
{
    if (value.t != V_STR) {
        _unsupported("a string was expected");
    }

    return value.s;
}

QSharedPointer<ARR> _arr(const VALUE &value)
{
    VALUE v = _deref(value);

    if ((v.t != V_ARR) || !v.arr) {
        _unsupported("an array was expected");
    }

    return v.arr;
}

QString _strOf(const VALUE &value)
{
    switch (value.t) {
        case V_NULL: return QString();
        case V_STR: return value.s;
        case V_I4:
        case V_I8:
            if (value.nBox == 1) {
                return QString(QChar((ushort)(value.n & 0xFFFF)));
            }

            if (value.nBox == 2) {
                return value.n ? QString("True") : QString("False");
            }

            if (value.nBox == 3) {
                return QString::number((quint64)value.n & ((value.t == V_I8) ? ~0ULL : 0xFFFFFFFFULL));
            }

            return QString::number(value.n);
        case V_OBJ:
            if (value.obj->sKind == "sb") {
                return value.obj->sText;
            }
            break;
        default: break;
    }

    _unsupported("ToString of an object");
}

QByteArray _bytes(const QSharedPointer<ARR> &pArr)
{
    if (pArr->nMode != 0) {
        _unsupported("bytes of a non-integer array");
    }

    QByteArray baResult(pArr->listInt.size(), '\0');

    for (qint32 i = 0; i < pArr->listInt.size(); i++) {
        baResult[i] = (char)(pArr->listInt.at(i) & 0xFF);
    }

    return baResult;
}

// an array of primitives as its bytes (little endian)
QByteArray _raw(const QSharedPointer<ARR> &pArr)
{
    qint32 nSize = _elemSize(pArr->sElem);

    if (!nSize || (pArr->nMode == 2)) {
        _unsupported("bytes of an array of objects");
    }

    QByteArray baResult;
    baResult.reserve(nSize * pArr->size());

    for (qint32 i = 0; i < pArr->size(); i++) {
        if (pArr->nMode == 1) {
            if (nSize == 4) {
                float f = (float)pArr->listReal.at(i);
                baResult.append((const char *)&f, 4);
            } else {
                double d = pArr->listReal.at(i);
                baResult.append((const char *)&d, 8);
            }
        } else {
            quint64 nValue = (quint64)pArr->listInt.at(i);

            for (qint32 j = 0; j < nSize; j++) {
                baResult.append((char)((nValue >> (8 * j)) & 0xFF));
            }
        }
    }

    return baResult;
}

// fills an array of primitives from bytes (little endian), as many elements as it has
void _unraw(const QSharedPointer<ARR> &pArr, const QByteArray &baData)
{
    qint32 nSize = _elemSize(pArr->sElem);

    if (!nSize || (pArr->nMode == 2) || (baData.size() < nSize * pArr->size())) {
        _unsupported("array data");
    }

    for (qint32 i = 0; i < pArr->size(); i++) {
        const char *pData = baData.constData() + nSize * i;

        if (pArr->nMode == 1) {
            if (nSize == 4) {
                float f = 0;
                memcpy(&f, pData, 4);
                pArr->listReal[i] = f;
            } else {
                double d = 0;
                memcpy(&d, pData, 8);
                pArr->listReal[i] = d;
            }
        } else {
            quint64 nValue = 0;

            for (qint32 j = 0; j < nSize; j++) {
                nValue |= (quint64)(quint8)pData[j] << (8 * j);
            }

            pArr->listInt[i] = _storeConv(pArr->sElem, _I8((qint64)nValue)).n;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Encodings (the names are Python's, as in the original)

QString _decode(const QString &sEncoding, const QByteArray &baData)
{
    if (sEncoding == "utf-8") {
        return QString::fromUtf8(baData);
    }

    if (sEncoding == "ascii") {
        QString sResult;

        for (char c : baData) {
            sResult.append(((quint8)c < 0x80) ? QChar((ushort)(quint8)c) : QChar('?'));  // what .NET's ASCII decoder does
        }

        return sResult;
    }

    if ((sEncoding == "utf-16-le") || (sEncoding == "utf-16-be")) {
        QString sResult;

        for (qint32 i = 0; i + 1 < baData.size(); i += 2) {
            quint8 b0 = (quint8)baData.at(i);
            quint8 b1 = (quint8)baData.at(i + 1);
            sResult.append(QChar((ushort)((sEncoding == "utf-16-le") ? (b0 | (b1 << 8)) : (b1 | (b0 << 8)))));
        }

        return sResult;
    }

    if (sEncoding == "utf-32-le") {
        QVector<char32_t> listCodes;

        for (qint32 i = 0; i + 3 < baData.size(); i += 4) {
            listCodes.append((char32_t)((quint8)baData.at(i) | ((quint8)baData.at(i + 1) << 8) | ((quint8)baData.at(i + 2) << 16) | ((quint32)(quint8)baData.at(i + 3) << 24)));
        }

        return QString::fromUcs4(listCodes.constData(), listCodes.size());
    }

    if (sEncoding == "latin-1") {
        return QString::fromLatin1(baData);
    }

    _unsupported("encoding " + sEncoding);
}

QByteArray _encode(const QString &sEncoding, const QString &sText)
{
    if (sEncoding == "utf-8") {
        return sText.toUtf8();
    }

    QByteArray baResult;

    if ((sEncoding == "ascii") || (sEncoding == "latin-1")) {
        ushort nMax = (sEncoding == "ascii") ? 0x80 : 0x100;

        for (QChar c : sText) {
            baResult.append((c.unicode() < nMax) ? (char)c.unicode() : '?');
        }

        return baResult;
    }

    if ((sEncoding == "utf-16-le") || (sEncoding == "utf-16-be")) {
        for (QChar c : sText) {
            ushort n = c.unicode();

            if (sEncoding == "utf-16-le") {
                baResult.append((char)(n & 0xFF));
                baResult.append((char)(n >> 8));
            } else {
                baResult.append((char)(n >> 8));
                baResult.append((char)(n & 0xFF));
            }
        }

        return baResult;
    }

    if (sEncoding == "utf-32-le") {
        const QList<uint> listCodes = sText.toUcs4();

        for (uint nCode : listCodes) {
            for (qint32 j = 0; j < 4; j++) {
                baResult.append((char)((nCode >> (8 * j)) & 0xFF));
            }
        }

        return baResult;
    }

    _unsupported("encoding " + sEncoding);
}

// ---------------------------------------------------------------------------------------------------------------
// IL

struct INS {
    qint32 nOffset;
    quint32 nOp;      // two-byte opcodes as 0xFExx
    qint64 nArg;
    double dArg;
    QVector<qint32> listSwitch;  // switch: the targets
    qint32 nLength;
};

struct CLAUSE {
    quint32 nFlags;
    quint32 nTryOffset;
    quint32 nTryLength;
    quint32 nHandlerOffset;
    quint32 nHandlerLength;
    quint32 nToken;
};

struct METHOD {
    bool bValid = false;
    quint32 nCodeRva = 0;
    QVector<INS> listIns;
    QHash<qint32, qint32> mapAt;  // IL offset -> instruction index
    QSet<qint32> stTargets;       // branch targets
    QList<CLAUSE> listClauses;
};

// operand kinds: 0 none, 1 int8, 2 int16, 4 int32 / token, 5 float32, 8 int64, 9 float64, 10 switch
qint32 _operandKind(quint32 nOp)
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

quint32 _le32(const QByteArray &baData, qint64 nOffset)
{
    quint32 nResult = 0;

    for (qint32 i = 0; i < 4; i++) {
        nResult |= (quint32)(quint8)baData.at(nOffset + i) << (8 * i);
    }

    return nResult;
}

bool _decodeIl(const QByteArray &baCode, METHOD *pMethod)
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
        qint32 nKind = _operandKind(nOp);

        if (nKind == 10) {
            if (nPc + 4 > nSize) {
                return false;
            }

            quint32 nCount = _le32(baCode, nPc);

            if ((nCount > 0x10000) || (nPc + 4 + 4 * (qint64)nCount > nSize)) {
                return false;
            }

            qint32 nBase = nPc + 4 + 4 * (qint32)nCount;

            for (quint32 i = 0; i < nCount; i++) {
                qint32 nTarget = nBase + (qint32)_le32(baCode, nPc + 4 + 4 * i);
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

            quint32 nValue = _le32(baCode, nPc);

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

            quint64 nValue = (quint64)_le32(baCode, nPc) | ((quint64)_le32(baCode, nPc + 4) << 32);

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

// ---------------------------------------------------------------------------------------------------------------
// Signatures

quint32 _compressed(const QByteArray &baSig, qint32 *pnPos)
{
    quint32 nValue = 0;
    qint32 nHeader = 0;

    if (!HelperNetMeta::readCompressed(baSig, *pnPos, &nValue, &nHeader)) {
        _unsupported("signature");
    }

    *pnPos += nHeader;

    return nValue;
}

// the type at a position of a signature, as much of it as the interpreter dispatches on
QString _parseType(const QByteArray &baSig, qint32 *pnPos)
{
    static const QHash<quint8, QString> mapTypes = {{0x01, "void"}, {0x02, "bool"}, {0x03, "char"}, {0x04, "i1"},     {0x05, "u1"},
                                                    {0x06, "i2"},   {0x07, "u2"},   {0x08, "i4"},   {0x09, "u4"},     {0x0A, "i8"},
                                                    {0x0B, "u8"},   {0x0C, "r4"},   {0x0D, "r8"},   {0x0E, "string"}, {0x18, "i"},
                                                    {0x19, "u"},    {0x1C, "object"}};

    for (qint32 nGuard = 0; nGuard < 64; nGuard++) {
        if (*pnPos >= baSig.size()) {
            _unsupported("signature");
        }

        quint8 nType = (quint8)baSig.at(*pnPos);
        (*pnPos)++;

        if (mapTypes.contains(nType)) {
            return mapTypes.value(nType);
        }

        if (nType == 0x1D) {  // szarray
            return _parseType(baSig, pnPos) + "[]";
        }

        if ((nType == 0x11) || (nType == 0x12)) {  // valuetype / class
            _compressed(baSig, pnPos);
            return "class";
        }

        if ((nType == 0x0F) || (nType == 0x10)) {  // pointer, byref
            return _parseType(baSig, pnPos) + "&";
        }

        if (nType == 0x15) {  // generic instance
            _parseType(baSig, pnPos);
            quint32 nCount = _compressed(baSig, pnPos);

            for (quint32 i = 0; i < nCount; i++) {
                _parseType(baSig, pnPos);
            }

            return "generic";
        }

        if ((nType == 0x13) || (nType == 0x1E)) {  // !n of the type, !!n of the method
            return QString((nType == 0x1E) ? "!!" : "!") + QString::number(_compressed(baSig, pnPos));
        }

        if ((nType == 0x1F) || (nType == 0x20)) {  // modifiers
            _compressed(baSig, pnPos);
            continue;
        }

        _unsupported(QString("signature element 0x%1").arg(nType, 0, 16));
    }

    _unsupported("signature");
}

struct SIG {
    bool bThis = false;
    QStringList listParams;
    QString sRet;
};

SIG _methodSig(const QByteArray &baSig)
{
    if (baSig.isEmpty()) {
        _unsupported("signature");
    }

    SIG result;
    quint8 nConv = (quint8)baSig.at(0);
    qint32 nPos = 1;

    if (nConv & 0x10) {
        _compressed(baSig, &nPos);  // generic parameter count
    }

    quint32 nCount = _compressed(baSig, &nPos);
    result.sRet = _parseType(baSig, &nPos);

    for (quint32 i = 0; (i < nCount) && (i < 256); i++) {
        result.listParams.append(_parseType(baSig, &nPos));
    }

    result.bThis = (nConv & 0x20);

    return result;
}

// ---------------------------------------------------------------------------------------------------------------
// The base-library methods the interpreter models ("Type::Name/parameters")

enum BCL_ID {
    B_STR_LENGTH = 0, B_STR_CHARS, B_STR_TOCHARARRAY, B_STR_SUBSTRING1, B_STR_SUBSTRING2, B_STR_INTERN, B_STR_ISINTERNED, B_STR_CONCAT1,
    B_STR_CONCAT2, B_STR_CONCAT3, B_STR_CONCAT4, B_STR_EQUALITY, B_STR_REPLACE, B_STR_TOUPPER, B_STR_TOLOWER, B_STR_TRIM, B_STR_INDEXOF,
    B_STR_TOSTRING, B_SB_APPEND, B_SB_TOSTRING, B_SB_LENGTH, B_SB_GETCHARS, B_SB_SETCHARS, B_SB_INSERT, B_ENC_GETSTRING1, B_ENC_GETSTRING3,
    B_ENC_GETBYTES, B_CONV_FROMBASE64, B_CONV_TOBASE64, B_CONV_TOCHAR, B_CONV_TOINT32, B_CHAR_TOSTRING1, B_CHAR_TOSTRING0, B_INT_TOSTRING,
    B_ARRAY_REVERSE, B_ARRAY_COPY3, B_ARRAY_COPY5, B_BLOCKCOPY, B_BC_TOINT32, B_BC_TOUINT32, B_BC_TOINT64, B_BC_TODOUBLE, B_BC_TOSINGLE,
    B_INITIALIZEARRAY, B_OBJECT_CTOR, B_VALUETYPE_CTOR, B_MS_READBYTE, B_MS_READ, B_MS_WRITE, B_MS_WRITEBYTE, B_MS_TOARRAY, B_MS_LENGTH,
    B_MS_GETPOSITION, B_MS_SETPOSITION, B_MS_FLUSH, B_MS_CLOSE, B_MS_DISPOSE, B_IDISPOSABLE_DISPOSE, B_MATH_MAX, B_MATH_MIN, B_MATH_ABS,
    B_ENC_UTF8, B_ENC_ASCII, B_ENC_UNICODE, B_ENC_BIGENDIAN, B_ENC_UTF32, B_ENC_DEFAULT, B_ENC_LATIN1, B_OBJECT_TOSTRING, B_STR_TOSPAN, B_SPAN_TOSTRING
};

const QHash<QString, qint32> &_bclIds()
{
    static const QHash<QString, qint32> mapIds = {
        {"System.String::get_Length/0", B_STR_LENGTH},
        {"System.String::get_Chars/1", B_STR_CHARS},
        {"System.String::ToCharArray/0", B_STR_TOCHARARRAY},
        {"System.String::Substring/1", B_STR_SUBSTRING1},
        {"System.String::Substring/2", B_STR_SUBSTRING2},
        {"System.String::Intern/1", B_STR_INTERN},
        {"System.String::IsInterned/1", B_STR_ISINTERNED},
        {"System.String::Concat/1", B_STR_CONCAT1},
        {"System.String::Concat/2", B_STR_CONCAT2},
        {"System.String::Concat/3", B_STR_CONCAT3},
        {"System.String::Concat/4", B_STR_CONCAT4},
        {"System.String::op_Equality/2", B_STR_EQUALITY},
        {"System.String::Replace/2", B_STR_REPLACE},
        {"System.String::ToUpper/0", B_STR_TOUPPER},
        {"System.String::ToLower/0", B_STR_TOLOWER},
        {"System.String::Trim/0", B_STR_TRIM},
        {"System.String::IndexOf/1", B_STR_INDEXOF},
        {"System.String::ToString/0", B_STR_TOSTRING},
        {"System.Text.StringBuilder::Append/1", B_SB_APPEND},
        {"System.Text.StringBuilder::ToString/0", B_SB_TOSTRING},
        {"System.Text.StringBuilder::get_Length/0", B_SB_LENGTH},
        {"System.Text.StringBuilder::get_Chars/1", B_SB_GETCHARS},
        {"System.Text.StringBuilder::set_Chars/2", B_SB_SETCHARS},
        {"System.Text.StringBuilder::Insert/2", B_SB_INSERT},
        {"System.Text.Encoding::GetString/1", B_ENC_GETSTRING1},
        {"System.Text.Encoding::GetString/3", B_ENC_GETSTRING3},
        {"System.Text.Encoding::GetBytes/1", B_ENC_GETBYTES},
        {"System.Convert::FromBase64String/1", B_CONV_FROMBASE64},
        {"System.Convert::ToBase64String/1", B_CONV_TOBASE64},
        {"System.Convert::ToChar/1", B_CONV_TOCHAR},
        {"System.Convert::ToInt32/1", B_CONV_TOINT32},
        {"System.Char::ToString/1", B_CHAR_TOSTRING1},
        {"System.Char::ToString/0", B_CHAR_TOSTRING0},
        {"System.Int32::ToString/0", B_INT_TOSTRING},
        {"System.Array::Reverse/1", B_ARRAY_REVERSE},
        {"System.Array::Copy/3", B_ARRAY_COPY3},
        {"System.Array::Copy/5", B_ARRAY_COPY5},
        {"System.Buffer::BlockCopy/5", B_BLOCKCOPY},
        {"System.BitConverter::ToInt32/2", B_BC_TOINT32},
        {"System.BitConverter::ToUInt32/2", B_BC_TOUINT32},
        {"System.BitConverter::ToInt64/2", B_BC_TOINT64},
        {"System.BitConverter::ToDouble/2", B_BC_TODOUBLE},
        {"System.BitConverter::ToSingle/2", B_BC_TOSINGLE},
        {"System.Runtime.CompilerServices.RuntimeHelpers::InitializeArray/2", B_INITIALIZEARRAY},
        {"System.Object::.ctor/0", B_OBJECT_CTOR},
        {"System.ValueType::.ctor/0", B_VALUETYPE_CTOR},
        {"System.IO.MemoryStream::ReadByte/0", B_MS_READBYTE},
        {"System.IO.MemoryStream::Read/3", B_MS_READ},
        {"System.IO.MemoryStream::Write/3", B_MS_WRITE},
        {"System.IO.MemoryStream::WriteByte/1", B_MS_WRITEBYTE},
        {"System.IO.MemoryStream::ToArray/0", B_MS_TOARRAY},
        {"System.IO.MemoryStream::get_Length/0", B_MS_LENGTH},
        {"System.IO.MemoryStream::get_Position/0", B_MS_GETPOSITION},
        {"System.IO.MemoryStream::set_Position/1", B_MS_SETPOSITION},
        {"System.IO.MemoryStream::Flush/0", B_MS_FLUSH},
        {"System.IO.MemoryStream::Close/0", B_MS_CLOSE},
        {"System.IO.MemoryStream::Dispose/0", B_MS_DISPOSE},
        {"System.IDisposable::Dispose/0", B_IDISPOSABLE_DISPOSE},
        {"System.Math::Max/2", B_MATH_MAX},
        {"System.Math::Min/2", B_MATH_MIN},
        {"System.Math::Abs/1", B_MATH_ABS},
        {"System.Text.Encoding::get_UTF8/0", B_ENC_UTF8},
        {"System.Text.Encoding::get_ASCII/0", B_ENC_ASCII},
        {"System.Text.Encoding::get_Unicode/0", B_ENC_UNICODE},
        {"System.Text.Encoding::get_BigEndianUnicode/0", B_ENC_BIGENDIAN},
        {"System.Text.Encoding::get_UTF32/0", B_ENC_UTF32},
        {"System.Text.Encoding::get_Default/0", B_ENC_DEFAULT},
        {"System.Text.Encoding::get_Latin1/0", B_ENC_LATIN1},
        {"System.Object::ToString/0", B_OBJECT_TOSTRING},
        // ReadOnlySpan<char> (modern C#: text + c compiles to Concat(span, span)) is modelled as the string it covers
        {"System.String::op_Implicit/1", B_STR_TOSPAN},
        {"System.MemoryExtensions::AsSpan/1", B_STR_TOSPAN},
        {"System.ReadOnlySpan`1::ToString/0", B_SPAN_TOSTRING},
        {"System.Span`1::ToString/0", B_SPAN_TOSTRING},
    };

    return mapIds;
}

QString _bclKey(const QString &sType, const QString &sName, qint32 nParams)
{
    return QString("%1::%2/%3").arg(sType, sName).arg(nParams);
}

// the methods decryptors call to decode (one of them makes a method "decryptor-like")
bool _isDecodingName(const QString &sName)
{
    static const QSet<QString> stNames = {"GetString", "GetBytes", "FromBase64String", "ToCharArray", "BlockCopy", "InitializeArray", "Reverse", "get_Chars", "Decompress"};
    return stNames.contains(sName);
}

// what replaces a decrypted constant: its length
qint32 _replacementLength(const QString &sKind)
{
    if ((sKind == "string") || (sKind == "i4") || (sKind == "u4") || (sKind == "i2") || (sKind == "u2") || (sKind == "i1") || (sKind == "u1") ||
        (sKind == "char") || (sKind == "bool") || (sKind == "r4")) {
        return 5;
    }

    if ((sKind == "i8") || (sKind == "u8") || (sKind == "r8")) {
        return 9;
    }

    return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// The interpreter

class VM {
public:
    VM(HelperNetAssembly *pAssembly, XBinary::PDSTRUCT *pPdStruct) : m_pAssembly(pAssembly), m_meta(pAssembly->meta()), m_pPdStruct(pPdStruct)
    {
        const QVector<HelperNetMeta::ROW> &listTypes = m_meta.rows(0x02);

        for (qint32 t = 0; t < listTypes.count(); t++) {
            QPair<qint32, qint32> fields = fieldRange(t);
            QPair<qint32, qint32> methods = methodRange(t);

            for (qint32 f = fields.first; f < fields.second; f++) {
                m_mapFieldOwner.insert((quint32)(f + 1), t);
            }

            for (qint32 m = methods.first; m < methods.second; m++) {
                m_mapMethodOwner.insert((quint32)(m + 1), t);
            }

            // value types: TypeDefs extending System.ValueType (or System.Enum)
            QPair<qint32, quint32> base = m_meta.coded(HelperNetMeta::C_TYPEDEFORREF, listTypes.at(t).value(3));

            if ((base.first == 0x01) && (base.second > 0) && ((qint32)base.second <= m_meta.rowCount(0x01))) {
                const HelperNetMeta::ROW &row = m_meta.rows(0x01).at(base.second - 1);

                if ((m_meta.string(row.value(2)) == "System") && ((m_meta.string(row.value(1)) == "ValueType") || (m_meta.string(row.value(1)) == "Enum"))) {
                    m_stValueTypes.insert(t);
                }
            }
        }

        for (const HelperNetMeta::ROW &row : m_meta.rows(0x1D)) {
            m_mapFieldRva.insert(row.value(1), row.value(0));
        }

        m_listGeneric.append(QStringList());
    }

    qint64 m_nSteps = 0;
    qint64 m_nMaxSteps = 3000000;
    QSet<quint32> m_stStaticWrites;  // the static fields a site's evaluation assigned

    HelperNetMeta &meta() { return m_meta; }
    HelperNetAssembly *assembly() { return m_pAssembly; }

    QPair<qint32, qint32> methodRange(qint32 nType) const
    {
        const QVector<HelperNetMeta::ROW> &listTypes = m_meta.rows(0x02);
        qint32 nFirst = (qint32)listTypes.at(nType).value(5) - 1;
        qint32 nLast = (nType + 1 < listTypes.count()) ? ((qint32)listTypes.at(nType + 1).value(5) - 1) : m_meta.rowCount(0x06);
        return qMakePair(qMax(0, nFirst), qMin(nLast, m_meta.rowCount(0x06)));
    }

    QPair<qint32, qint32> fieldRange(qint32 nType) const
    {
        const QVector<HelperNetMeta::ROW> &listTypes = m_meta.rows(0x02);
        qint32 nFirst = (qint32)listTypes.at(nType).value(4) - 1;
        qint32 nLast = (nType + 1 < listTypes.count()) ? ((qint32)listTypes.at(nType + 1).value(4) - 1) : m_meta.rowCount(0x04);
        return qMakePair(qMax(0, nFirst), qMin(nLast, m_meta.rowCount(0x04)));
    }

    qint32 methodOwner(quint32 nMethod) const { return m_mapMethodOwner.value(nMethod, -1); }
    qint32 fieldOwner(quint32 nField) const { return m_mapFieldOwner.value(nField, -1); }

    QString methodName(quint32 nMethod) const
    {
        if ((nMethod == 0) || ((qint32)nMethod > m_meta.rowCount(0x06))) {
            return QString("?");
        }

        qint32 nType = methodOwner(nMethod);
        QString sName = m_meta.string(m_meta.rows(0x06).at(nMethod - 1).value(3));

        return (nType >= 0) ? QString("%1::%2").arg(m_pAssembly->typeName(nType), sName) : sName;
    }

    QString fieldName(quint32 nField) const
    {
        if ((nField == 0) || ((qint32)nField > m_meta.rowCount(0x04))) {
            return QString("?");
        }

        qint32 nType = fieldOwner(nField);
        QString sName = m_meta.string(m_meta.rows(0x04).at(nField - 1).value(1));

        return (nType >= 0) ? QString("%1::%2").arg(m_pAssembly->typeName(nType), sName) : sName;
    }

    // the decoded body of a method (cached); bValid false for none
    QSharedPointer<METHOD> method(quint32 nRva)
    {
        if (m_mapMethods.contains(nRva)) {
            return m_mapMethods.value(nRva);
        }

        QSharedPointer<METHOD> pMethod = QSharedPointer<METHOD>::create();
        m_mapMethods.insert(nRva, pMethod);

        const QByteArray &baData = m_pAssembly->data();
        qint64 nOffset = nRva ? m_pAssembly->rvaToOffset(nRva) : -1;

        if ((nOffset < 0) || (nOffset >= baData.size())) {
            return pMethod;
        }

        quint8 nFirst = (quint8)baData.at(nOffset);
        qint64 nHeaderSize = 0;
        qint64 nCodeSize = 0;
        bool bMore = false;

        if ((nFirst & 3) == 2) {  // tiny header
            nHeaderSize = 1;
            nCodeSize = nFirst >> 2;
        } else if ((nFirst & 3) == 3) {  // fat header
            if (nOffset + 12 > baData.size()) {
                return pMethod;
            }

            quint16 nFlags = (quint8)baData.at(nOffset) | ((quint8)baData.at(nOffset + 1) << 8);
            nHeaderSize = (nFlags >> 12) * 4;
            nCodeSize = _le32(baData, nOffset + 4);
            bMore = (nFlags & 0x8);
        } else {
            return pMethod;
        }

        if ((nHeaderSize <= 0) || (nOffset + nHeaderSize + nCodeSize > baData.size()) || (nCodeSize > 0x1000000)) {
            return pMethod;
        }

        pMethod->nCodeRva = nRva + (quint32)nHeaderSize;

        if (!_decodeIl(baData.mid(nOffset + nHeaderSize, nCodeSize), pMethod.data())) {
            pMethod->listIns.clear();
            return pMethod;
        }

        if (bMore) {
            pMethod->listClauses = _clauses(nRva + (quint32)nHeaderSize + (quint32)nCodeSize);
        }

        pMethod->bValid = !pMethod->listIns.isEmpty();

        return pMethod;
    }

    // ---- metadata
    QString typeNameOf(qint32 nTable, quint32 nIndex) const
    {
        if ((nTable == 0x01) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x01))) {
            const HelperNetMeta::ROW &row = m_meta.rows(0x01).at(nIndex - 1);
            QString sNamespace = m_meta.string(row.value(2));
            QString sName = m_meta.string(row.value(1));
            return sNamespace.isEmpty() ? sName : (sNamespace + "." + sName);
        }

        if ((nTable == 0x02) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x02))) {
            return m_pAssembly->typeName((qint32)nIndex - 1);
        }

        if ((nTable == 0x1B) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x1B))) {
            // a generic instance (Nullable<uint>): its generic type's name
            QByteArray baSig = m_meta.blob(m_meta.rows(0x1B).at(nIndex - 1).value(0));

            if ((baSig.size() > 2) && ((quint8)baSig.at(0) == 0x15) && (((quint8)baSig.at(1) == 0x11) || ((quint8)baSig.at(1) == 0x12))) {
                qint32 nPos = 2;
                quint32 nCoded = _compressed(baSig, &nPos);
                qint32 nTag = nCoded & 3;

                if (nTag < 2) {
                    return typeNameOf((nTag == 0) ? 0x02 : 0x01, nCoded >> 2);
                }
            }
        }

        return QString("?");
    }

    struct MEMBER {
        bool bDef = false;
        quint32 nRow = 0;
        bool bInst = false;
        QStringList listInst;
        QString sType;
        QString sName;
        QByteArray baSig;
    };

    MEMBER member(quint32 nToken)
    {
        MEMBER result;
        quint32 nTable = nToken >> 24;
        quint32 nIndex = nToken & 0xFFFFFF;

        if (nTable == 0x06) {
            if ((nIndex == 0) || ((qint32)nIndex > m_meta.rowCount(0x06))) {
                _unsupported("method token");
            }

            result.bDef = true;
            result.nRow = nIndex;
            return result;
        }

        if (nTable == 0x2B) {
            if ((nIndex == 0) || ((qint32)nIndex > m_meta.rowCount(0x2B))) {
                _unsupported("method token");
            }

            const HelperNetMeta::ROW &row = m_meta.rows(0x2B).at(nIndex - 1);
            QPair<qint32, quint32> method = m_meta.coded(HelperNetMeta::C_METHODDEFORREF, row.value(0));
            result.bInst = true;
            result.listInst = instantiation(m_meta.blob(row.value(1)));

            if (method.first == 0x06) {
                if ((method.second == 0) || ((qint32)method.second > m_meta.rowCount(0x06))) {
                    _unsupported("method token");
                }

                result.bDef = true;
                result.nRow = method.second;
                return result;
            }

            nTable = 0x0A;
            nIndex = method.second;
        }

        if ((nTable == 0x0A) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x0A))) {
            const HelperNetMeta::ROW &row = m_meta.rows(0x0A).at(nIndex - 1);
            QPair<qint32, quint32> parent = m_meta.coded(HelperNetMeta::C_MEMBERREFPARENT, row.value(0));
            result.sType = typeNameOf(parent.first, parent.second);
            result.sName = m_meta.string(row.value(1));
            result.baSig = m_meta.blob(row.value(2));
            return result;
        }

        _unsupported(QString("method token 0x%1").arg(nToken, 8, 16, QChar('0')));
    }

    QStringList instantiation(const QByteArray &baBlob)
    {
        if (baBlob.isEmpty() || ((quint8)baBlob.at(0) != 0x0A)) {
            _unsupported("method instantiation");
        }

        qint32 nPos = 1;
        quint32 nCount = _compressed(baBlob, &nPos);
        QStringList listResult;

        for (quint32 i = 0; (i < nCount) && (i < 64); i++) {
            listResult.append(resolveGeneric(_parseType(baBlob, &nPos)));
        }

        return listResult;
    }

    QString resolveGeneric(const QString &sType) const
    {
        if (sType.startsWith("!!")) {
            const QStringList &listContext = m_listGeneric.last();
            qint32 nIndex = sType.mid(2).toInt();
            return (nIndex < listContext.count()) ? listContext.at(nIndex) : QString("object");
        }

        return sType;
    }

    // the element kind of a type token: a primitive's name, "vt:<typedef>" for the assembly's value types, "object" otherwise
    QString typeKind(quint32 nToken)
    {
        quint32 nTable = nToken >> 24;
        quint32 nIndex = nToken & 0xFFFFFF;

        if ((nTable == 0x02) && m_stValueTypes.contains((qint32)nIndex - 1)) {
            return QString("vt:%1").arg((qint32)nIndex - 1);
        }

        if (nTable == 0x1B) {
            if ((nIndex == 0) || ((qint32)nIndex > m_meta.rowCount(0x1B))) {
                _unsupported("type token");
            }

            qint32 nPos = 0;
            return resolveGeneric(_parseType(m_meta.blob(m_meta.rows(0x1B).at(nIndex - 1).value(0)), &nPos));
        }

        static const QHash<QString, QString> mapNames = {{"System.Byte", "u1"},    {"System.SByte", "i1"},    {"System.Char", "char"},    {"System.Int16", "i2"},
                                                         {"System.UInt16", "u2"},  {"System.Int32", "i4"},    {"System.UInt32", "u4"},    {"System.Int64", "i8"},
                                                         {"System.UInt64", "u8"},  {"System.Boolean", "bool"}, {"System.String", "string"}, {"System.Single", "r4"},
                                                         {"System.Double", "r8"},  {"System.IntPtr", "i"},    {"System.UIntPtr", "u"}};
        QString sName = ((nTable == 0x01) || (nTable == 0x02)) ? typeNameOf((qint32)nTable, nIndex) : QString("?");

        return mapNames.value(sName, QString("object"));
    }

    VALUE defaultOf(const QString &sKind)
    {
        if (sKind.startsWith("vt:")) {
            QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
            pObj->nType = sKind.mid(3).toInt();
            pObj->bValueType = true;
            return _makeObj(pObj);
        }

        if ((sKind == "i8") || (sKind == "u8")) {
            return _I8(0);
        }

        if ((sKind == "r4") || (sKind == "r8")) {
            return _R8(0.0);
        }

        if (_isIntElem(sKind)) {
            return _I4(0);
        }

        return VALUE();
    }

    QString fieldKind(quint32 nField)
    {
        if (m_mapFieldKinds.contains(nField)) {
            return m_mapFieldKinds.value(nField);
        }

        QString sKind("object");

        if ((nField > 0) && ((qint32)nField <= m_meta.rowCount(0x04))) {
            QByteArray baSig = m_meta.blob(m_meta.rows(0x04).at(nField - 1).value(2));

            if (baSig.size() > 1) {
                try {
                    if ((quint8)baSig.at(1) == 0x11) {  // valuetype TypeDefOrRef
                        qint32 nPos = 2;
                        quint32 nCoded = _compressed(baSig, &nPos);
                        qint32 nType = (qint32)(nCoded >> 2) - 1;

                        if (((nCoded & 3) == 0) && m_stValueTypes.contains(nType)) {
                            sKind = QString("vt:%1").arg(nType);
                        }
                    } else {
                        qint32 nPos = 1;
                        sKind = _parseType(baSig, &nPos);
                    }
                } catch (const UNSUPPORTED &) {
                    sKind = "object";
                }
            }
        }

        m_mapFieldKinds.insert(nField, sKind);

        return sKind;
    }

    VALUE fieldGet(const VALUE &object, quint32 nField)
    {
        if ((object.t != V_OBJ) || !object.obj) {
            _unsupported("field of a non-object");
        }

        if (!object.obj->mapFields.contains(nField)) {
            object.obj->mapFields.insert(nField, defaultOf(fieldKind(nField)));
        }

        return object.obj->mapFields.value(nField);
    }

    // ---- static data
    void ensureCctor(qint32 nType)
    {
        if ((nType < 0) || m_stCctorDone.contains(nType)) {
            return;
        }

        m_stCctorDone.insert(nType);
        QPair<qint32, qint32> range = methodRange(nType);

        for (qint32 m = range.first; m < range.second; m++) {
            if (m_meta.string(m_meta.rows(0x06).at(m).value(3)) != ".cctor") {
                continue;
            }

            qint64 nSavedSteps = m_nSteps;
            qint64 nSavedMax = m_nMaxSteps;
            QSet<quint32> stSavedWrites = m_stStaticWrites;
            qint32 nSavedLenient = m_nLenientFrame;
            m_nSteps = 0;
            m_nMaxSteps = qMax(m_nMaxSteps, (qint64)60000000);
            m_stStaticWrites.clear();  // what static initialization assigns is no site's doing
            m_nLenientFrame = m_nDepth + 1;

            try {
                callDef((quint32)(m + 1), QVector<VALUE>(), nullptr);
            } catch (const UNSUPPORTED &unsupported) {
                if (unsupported.sWhat == "cancelled") {
                    m_nSteps = nSavedSteps;
                    m_nMaxSteps = nSavedMax;
                    m_stStaticWrites = stSavedWrites;
                    m_nLenientFrame = nSavedLenient;
                    throw;
                }

                // a static constructor made of calls to initializers (ConfuserEx's <Module>..cctor): each one alone, so that one
                // the interpreter cannot run does not stop the others; what each set stays
                eachInitializer((quint32)(m + 1));
            }

            m_nSteps = nSavedSteps;
            m_nMaxSteps = nSavedMax;
            m_stStaticWrites = stSavedWrites;
            m_nLenientFrame = nSavedLenient;
        }
    }

    void eachInitializer(quint32 nMethod)
    {
        QSharedPointer<METHOD> pMethod = method(m_meta.rows(0x06).at(nMethod - 1).value(0));

        if (!pMethod->bValid) {
            return;
        }

        for (const INS &ins : pMethod->listIns) {
            if ((ins.nOp != 0x28) && (ins.nOp != 0x2A) && (ins.nOp != 0x00)) {
                return;
            }
        }

        for (const INS &ins : pMethod->listIns) {
            if ((ins.nOp == 0x28) && (((quint32)ins.nArg >> 24) == 0x06)) {
                try {
                    m_nSteps = 0;
                    callDef((quint32)ins.nArg & 0xFFFFFF, QVector<VALUE>(), nullptr);
                } catch (const UNSUPPORTED &unsupported) {
                    if (unsupported.sWhat == "cancelled") {
                        throw;
                    }
                }
            }
        }
    }

    VALUE ldsfld(quint32 nToken)
    {
        if ((nToken >> 24) != 0x04) {
            _unsupported("static field of another assembly");
        }

        quint32 nField = nToken & 0xFFFFFF;
        ensureCctor(fieldOwner(nField));

        if (!m_mapStatics.contains(nField)) {
            QString sKind = fieldKind(nField);

            if (sKind.startsWith("vt:") || sKind.endsWith("&") || _isIntElem(sKind) || (sKind == "r4") || (sKind == "r8")) {
                m_mapStatics.insert(nField, defaultOf(sKind));
            } else {
                _unsupported("static field not set");
            }
        }

        return m_mapStatics.value(nField);
    }

    // ---- running
    VALUE callDef(quint32 nMethod, QVector<VALUE> args, const QStringList *pInst)
    {
        if ((nMethod == 0) || ((qint32)nMethod > m_meta.rowCount(0x06))) {
            _unsupported("method row");
        }

        const HelperNetMeta::ROW &row = m_meta.rows(0x06).at(nMethod - 1);
        quint32 nRva = row.value(0);
        quint32 nImplFlags = row.value(1);
        quint32 nFlags = row.value(2);

        if ((nImplFlags & 3) == 1) {
            _unsupported("native code");  // ConfuserEx's x86 mode: not interpreted here
        }

        if (nFlags & 0x2000) {
            _unsupported("platform call");
        }

        if ((nImplFlags & 0x1000) || (nImplFlags & 0x4) || !nRva) {
            _unsupported("a method without IL");
        }

        QSharedPointer<METHOD> pMethod = method(nRva);

        if (!pMethod->bValid) {
            _unsupported("no body");
        }

        ensureCctor(methodOwner(nMethod));

        if (m_nDepth >= 64) {
            _unsupported("recursion");
        }

        struct GUARD {
            VM *pVm;
            ~GUARD()
            {
                pVm->m_listGeneric.removeLast();
                pVm->m_nDepth--;
            }
        };

        m_nDepth++;
        m_listGeneric.append(pInst ? *pInst : m_listGeneric.last());
        GUARD guard{this};

        QSharedPointer<QHash<qint64, VALUE>> pArgs = QSharedPointer<QHash<qint64, VALUE>>::create();

        for (qint32 i = 0; i < args.count(); i++) {
            pArgs->insert(i, args.at(i));
        }

        return run(*pMethod, pArgs);
    }

    // a call left out: its arguments popped, a default value for its result
    VALUE skipCall(quint32 nOp, quint32 nToken, QVector<VALUE> *pStack)
    {
        QByteArray baSig;
        quint32 nTable = nToken >> 24;
        quint32 nIndex = nToken & 0xFFFFFF;

        if ((nTable == 0x06) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x06))) {
            baSig = m_meta.blob(m_meta.rows(0x06).at(nIndex - 1).value(4));
        } else if ((nTable == 0x0A) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x0A))) {
            baSig = m_meta.blob(m_meta.rows(0x0A).at(nIndex - 1).value(2));
        } else if ((nTable == 0x2B) && (nIndex > 0) && ((qint32)nIndex <= m_meta.rowCount(0x2B))) {
            QPair<qint32, quint32> method = m_meta.coded(HelperNetMeta::C_METHODDEFORREF, m_meta.rows(0x2B).at(nIndex - 1).value(0));

            if ((method.first == 0x06) && (method.second > 0) && ((qint32)method.second <= m_meta.rowCount(0x06))) {
                baSig = m_meta.blob(m_meta.rows(0x06).at(method.second - 1).value(4));
            } else if ((method.first == 0x0A) && (method.second > 0) && ((qint32)method.second <= m_meta.rowCount(0x0A))) {
                baSig = m_meta.blob(m_meta.rows(0x0A).at(method.second - 1).value(2));
            }
        }

        if (baSig.isEmpty()) {
            _unsupported("call token");
        }

        SIG sig = _methodSig(baSig);
        qint32 nPop = sig.listParams.count() + ((sig.bThis && (nOp != 0x73)) ? 1 : 0);

        for (qint32 i = 0; (i < nPop) && !pStack->isEmpty(); i++) {
            pStack->removeLast();
        }

        if (nOp == 0x73) {
            QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
            pObj->sKind = "object";
            return _makeObj(pObj);
        }

        if (sig.sRet == "void") {
            return _NOTHING();
        }

        return defaultOf(sig.sRet.startsWith("!") ? QString("object") : sig.sRet);
    }

    VALUE run(const METHOD &method, const QSharedPointer<QHash<qint64, VALUE>> &pArgs);

private:
    QList<CLAUSE> _clauses(quint32 nRva)
    {
        QList<CLAUSE> listResult;
        const QByteArray &baData = m_pAssembly->data();
        quint32 nPos = (nRva + 3) & ~3u;

        for (qint32 nGuard = 0; nGuard < 64; nGuard++) {
            qint64 nOffset = m_pAssembly->rvaToOffset(nPos);

            if ((nOffset < 0) || (nOffset + 4 > baData.size())) {
                break;
            }

            quint8 nKind = (quint8)baData.at(nOffset);
            bool bFat = (nKind & 0x40);
            quint32 nSize = bFat ? (_le32(baData, nOffset) >> 8) : (quint8)baData.at(nOffset + 1);
            qint32 nEntry = bFat ? 24 : 12;

            if ((nSize < 4) || (nOffset + nSize > baData.size())) {
                break;
            }

            for (quint32 i = 0; i < (nSize - 4) / nEntry; i++) {
                qint64 nClause = nOffset + 4 + nEntry * i;
                CLAUSE clause = {};

                if (bFat) {
                    clause.nFlags = _le32(baData, nClause);
                    clause.nTryOffset = _le32(baData, nClause + 4);
                    clause.nTryLength = _le32(baData, nClause + 8);
                    clause.nHandlerOffset = _le32(baData, nClause + 12);
                    clause.nHandlerLength = _le32(baData, nClause + 16);
                    clause.nToken = _le32(baData, nClause + 20);
                } else {
                    auto u16 = [&](qint64 n) { return (quint32)((quint8)baData.at(n) | ((quint8)baData.at(n + 1) << 8)); };
                    clause.nFlags = u16(nClause);
                    clause.nTryOffset = u16(nClause + 2);
                    clause.nTryLength = (quint8)baData.at(nClause + 4);
                    clause.nHandlerOffset = u16(nClause + 5);
                    clause.nHandlerLength = (quint8)baData.at(nClause + 7);
                    clause.nToken = _le32(baData, nClause + 8);
                }

                listResult.append(clause);
            }

            if (!(nKind & 0x80)) {
                break;
            }

            nPos += nSize;
        }

        return listResult;
    }

    VALUE _call(quint32 nOp, quint32 nToken, QVector<VALUE> *pStack);
    quint32 _virtualTarget(const VALUE &self, quint32 nMethod);
    VALUE _construct(const QString &sType, const QStringList &listParams, QVector<VALUE> &args);
    VALUE _bcl(qint32 nId, const VALUE &self, const QStringList &listParams, QVector<VALUE> &args);

    HelperNetAssembly *m_pAssembly;
    HelperNetMeta &m_meta;
    XBinary::PDSTRUCT *m_pPdStruct;
    QHash<quint32, QSharedPointer<METHOD>> m_mapMethods;
    QHash<quint32, VALUE> m_mapStatics;
    QSet<qint32> m_stCctorDone;
    qint32 m_nDepth = 0;
    qint32 m_nLenientFrame = -1;
    QList<QStringList> m_listGeneric;  // the instantiations of the generic methods being run (!!0 ...)
    QHash<quint32, qint32> m_mapFieldOwner;
    QHash<quint32, qint32> m_mapMethodOwner;
    QHash<quint32, quint32> m_mapFieldRva;
    QSet<qint32> m_stValueTypes;
    QHash<quint32, QString> m_mapFieldKinds;
};

VALUE _binop(quint32 nOp, const VALUE &a, const VALUE &b)
{
    if ((a.t == V_R8) || (b.t == V_R8)) {
        if (!a.isNumber() || !b.isNumber()) {
            _unsupported("arithmetic on objects");
        }

        double x = a.real();
        double y = b.real();

        switch (nOp) {
            case 0x58: return _R8(x + y);
            case 0x59: return _R8(x - y);
            case 0x5A: return _R8(x * y);
            case 0x5B: return _R8((y != 0.0) ? (x / y) : NAN);
            default: _unsupported("float operation");
        }
    }

    if (!a.isInt() || !b.isInt()) {
        _unsupported("arithmetic on objects");
    }

    bool bWide = (a.t == V_I8) || (b.t == V_I8);
    quint64 nMask = bWide ? ~0ULL : 0xFFFFFFFFULL;
    qint64 x = a.n;
    qint64 y = b.n;
    auto fix = [bWide](quint64 nValue) { return bWide ? _I8((qint64)nValue) : _I4((qint64)nValue); };

    switch (nOp) {
        case 0x58: return fix((quint64)x + (quint64)y);
        case 0x59: return fix((quint64)x - (quint64)y);
        case 0x5A: return fix((quint64)x * (quint64)y);
        case 0x5B:
        case 0x5D:
            if (y == 0) {
                _unsupported("division by zero");
            }

            if ((y == -1) && (bWide ? (x == std::numeric_limits<qint64>::min()) : (x == std::numeric_limits<qint32>::min()))) {
                _unsupported("overflow");  // .NET throws
            }

            return fix((quint64)((nOp == 0x5B) ? (x / y) : (x % y)));
        case 0x5C:
        case 0x5E: {
            quint64 ux = (quint64)x & nMask;
            quint64 uy = (quint64)y & nMask;

            if (uy == 0) {
                _unsupported("division by zero");
            }

            return fix((nOp == 0x5C) ? (ux / uy) : (ux % uy));
        }
        case 0x5F: return fix((quint64)(x & y));
        case 0x60: return fix((quint64)(x | y));
        case 0x61: return fix((quint64)(x ^ y));
        default: break;
    }

    qint32 nShift = (qint32)(y & (bWide ? 63 : 31));

    switch (nOp) {
        case 0x62: return fix((quint64)x << nShift);
        case 0x63: return fix((quint64)(x >> nShift));
        case 0x64: return fix(((quint64)x & nMask) >> nShift);
        default: break;
    }

    _unsupported(QString("operation 0x%1").arg(nOp, 0, 16));
}

// conv.* : the kind it converts to, empty if the opcode is not a conversion
QString _convKind(quint32 nOp)
{
    switch (nOp) {
        case 0x67:
        case 0xB3:
        case 0x82: return "i1";
        case 0x68:
        case 0xB5:
        case 0x83: return "i2";
        case 0x69:
        case 0xB7:
        case 0x84: return "i4";
        case 0x6A:
        case 0xB9:
        case 0x85: return "i8";
        case 0x6D:
        case 0xB8:
        case 0x88: return "u4";
        case 0x6E:
        case 0xBA:
        case 0x89: return "u8";
        case 0xD1:
        case 0xB6:
        case 0x87: return "u2";
        case 0xD2:
        case 0xB4:
        case 0x86: return "u1";
        case 0xD3:
        case 0xD4: return "i";
        case 0xE0:
        case 0xD5: return "u";
        case 0x6B: return "r4";
        case 0x6C: return "r8";
        default: return QString();
    }
}

VALUE _conv(const QString &sKind, const VALUE &value)
{
    if (!value.isNumber()) {
        _unsupported("conversion of an object");
    }

    if ((sKind == "r4") || (sKind == "r8")) {
        double d = value.real();
        return _R8((sKind == "r4") ? (double)(float)d : d);
    }

    qint64 n = value.n;
    bool bFromI8 = (value.t == V_I8);

    if (value.t == V_R8) {
        if (!std::isfinite(value.d) || (std::fabs(value.d) >= 9.2e18)) {
            _unsupported("conversion out of range");
        }

        n = (qint64)value.d;  // truncation, as conv does
        bFromI8 = true;
    }

    if (sKind == "i1") {
        return _I4((qint8)(quint8)(n & 0xFF));
    }

    if (sKind == "u1") {
        return _I4(n & 0xFF);
    }

    if (sKind == "i2") {
        return _I4((qint16)(quint16)(n & 0xFFFF));
    }

    if (sKind == "u2") {
        return _I4(n & 0xFFFF);
    }

    if ((sKind == "i4") || (sKind == "u4")) {
        return _I4(n);
    }

    if ((sKind == "i8") || (sKind == "i")) {
        return _I8(n);
    }

    // u8 / u: an int32 is zero-extended ((ulong)someUint), an int64 kept
    return _I8(bFromI8 ? n : (qint64)((quint64)n & 0xFFFFFFFFULL));
}

bool _compare(qint32 nCondition, const VALUE &a, const VALUE &b)
{
    // beq bge bgt ble blt bne.un bge.un bgt.un ble.un blt.un
    if (nCondition == 0) {
        return _equals(a, b);
    }

    if (nCondition == 5) {
        return !_equals(a, b);
    }

    if (!a.isNumber() || !b.isNumber()) {
        _unsupported("comparison of objects");
    }

    if (a.isInt() && b.isInt()) {
        bool bWide = (a.t == V_I8) || (b.t == V_I8);
        quint64 nMask = bWide ? ~0ULL : 0xFFFFFFFFULL;

        if (nCondition >= 5) {
            quint64 ua = (quint64)a.n & nMask;
            quint64 ub = (quint64)b.n & nMask;

            switch (nCondition) {
                case 6: return ua >= ub;
                case 7: return ua > ub;
                case 8: return ua <= ub;
                case 9: return ua < ub;
            }
        }

        switch (nCondition) {
            case 1: return a.n >= b.n;
            case 2: return a.n > b.n;
            case 3: return a.n <= b.n;
            case 4: return a.n < b.n;
        }
    }

    double x = a.real();
    double y = b.real();

    switch (nCondition) {
        case 1:
        case 6: return x >= y;
        case 2:
        case 7: return x > y;
        case 3:
        case 8: return x <= y;
        default: return x < y;
    }
}

VALUE VM::run(const METHOD &method, const QSharedPointer<QHash<qint64, VALUE>> &pArgs)
{
    QSharedPointer<QHash<qint64, VALUE>> pLocals = QSharedPointer<QHash<qint64, VALUE>>::create();
    QVector<VALUE> stack;
    QList<QPair<QList<qint32>, qint32>> listLeaving;  // [finally handlers still to run, the leave's target]
    qint32 k = 0;

    auto pop = [&]() -> VALUE {
        if (stack.isEmpty()) {
            _unsupported("empty stack");
        }

        return stack.takeLast();
    };
    auto push = [&](const VALUE &value) { stack.append(value); };
    auto argAt = [&](qint64 nIndex) -> VALUE {
        if (!pArgs->contains(nIndex)) {
            _unsupported("argument");
        }

        return pArgs->value(nIndex);
    };

    while (true) {
        m_nSteps++;

        if (m_nSteps > m_nMaxSteps) {
            _unsupported("step limit");
        }

        if (((m_nSteps & 0xFFFF) == 0) && !XBinary::isPdStructNotCanceled(m_pPdStruct)) {
            _unsupported("cancelled");
        }

        const INS &ins = method.listIns.at(k);
        quint32 nOp = ins.nOp;
        qint32 nNext = ins.nOffset + ins.nLength;
        qint32 nJump = -1;
        bool bJump = false;

        if ((nOp == 0x00) || (nOp == 0x74) || (nOp == 0x75) || (nOp == 0xFE16) || (nOp == 0xFE13) || (nOp == 0xFE14) || (nOp == 0xFE1E) || (nOp == 0xFE12) ||
            (nOp == 0xFE19)) {
            // nop; castclass / isinst: values stay as they are; prefixes
        } else if (nOp == 0x8C) {
            // box: the value stays, but a boxed char or bool prints as "A" / "True" (string + char compiles to Concat(object, object))
            VALUE value = pop();
            QString sKind = typeKind((quint32)ins.nArg);

            if (value.isInt()) {
                // char / bool print as "A" / "True", unsigned values as unsigned; an enum prints its member name, which is
                // not modelled: it stops the evaluation instead of giving a wrong text
                value.nBox = (sKind == "char") ? 1 : ((sKind == "bool") ? 2 : (((sKind == "u4") || (sKind == "u8") || (sKind == "u")) ? 3 : 0));

                if (sKind.startsWith("vt:")) {
                    _unsupported("a boxed enum");
                }
            }

            push(value);
        } else if ((nOp == 0xA5) || (nOp == 0x79)) {
            // unbox.any / unbox: a plain value again
            VALUE value = pop();
            value.nBox = 0;
            push(value);
        } else if ((nOp >= 0x02) && (nOp <= 0x05)) {
            push(argAt(nOp - 0x02));
        } else if ((nOp >= 0x06) && (nOp <= 0x09)) {
            push(pLocals->value(nOp - 0x06, _I4(0)));
        } else if ((nOp >= 0x0A) && (nOp <= 0x0D)) {
            pLocals->insert(nOp - 0x0A, _copy(pop()));
        } else if ((nOp == 0x0E) || (nOp == 0xFE09)) {
            push(argAt(ins.nArg));
        } else if ((nOp == 0x10) || (nOp == 0xFE0B)) {
            argAt(ins.nArg);
            pArgs->insert(ins.nArg, _copy(pop()));
        } else if ((nOp == 0x11) || (nOp == 0xFE0C)) {
            push(pLocals->value(ins.nArg, _I4(0)));
        } else if ((nOp == 0x13) || (nOp == 0xFE0E)) {
            pLocals->insert(ins.nArg, _copy(pop()));
        } else if ((nOp == 0x12) || (nOp == 0xFE0D) || (nOp == 0x0F) || (nOp == 0xFE0A)) {
            REF ref;
            ref.kind = REF::R_FRAME;
            ref.frame = ((nOp == 0x12) || (nOp == 0xFE0D)) ? pLocals : pArgs;
            ref.nKey = ins.nArg;
            push(_makeRef(ref));
        } else if (nOp == 0x14) {
            push(VALUE());
        } else if ((nOp >= 0x15) && (nOp <= 0x1E)) {
            push(_I4((qint64)nOp - 0x16));
        } else if ((nOp == 0x1F) || (nOp == 0x20)) {
            push(_I4(ins.nArg));
        } else if (nOp == 0x21) {
            push(_I8(ins.nArg));
        } else if ((nOp == 0x22) || (nOp == 0x23)) {
            push(_R8(ins.dArg));
        } else if (nOp == 0x25) {
            if (stack.isEmpty()) {
                _unsupported("empty stack");
            }

            push(stack.last());
        } else if (nOp == 0x26) {
            pop();
        } else if ((nOp == 0x28) || (nOp == 0x6F) || (nOp == 0x73)) {
            VALUE result;

            if (m_nLenientFrame == m_nDepth) {
                // a static constructor's own call the interpreter cannot follow (an anti-debug check, a thread): skipped, as
                // when the check finds nothing; what the others set still comes
                qint32 nDepthBefore = m_nDepth;
                QVector<VALUE> listSaved = stack;

                try {
                    result = _call(nOp, (quint32)ins.nArg, &stack);
                } catch (const UNSUPPORTED &unsupported) {
                    if (unsupported.sWhat == "cancelled") {
                        throw;
                    }

                    m_nDepth = nDepthBefore;
                    stack = listSaved;
                    result = skipCall(nOp, (quint32)ins.nArg, &stack);
                }
            } else {
                result = _call(nOp, (quint32)ins.nArg, &stack);
            }

            if (result.t != V_NOTHING) {
                push(result);
            }
        } else if (nOp == 0x2A) {
            return stack.isEmpty() ? VALUE() : pop();
        } else if ((nOp == 0x2B) || (nOp == 0x38) || (nOp == 0xDE) || (nOp == 0xDD)) {
            bJump = true;
            nJump = nNext + (qint32)ins.nArg;

            if ((nOp == 0xDE) || (nOp == 0xDD)) {
                stack.clear();
                QList<qint32> listHandlers;

                for (const CLAUSE &clause : method.listClauses) {
                    bool bFromInside = ((quint32)ins.nOffset >= clause.nTryOffset) && ((quint32)ins.nOffset < clause.nTryOffset + clause.nTryLength);
                    bool bToInside = ((quint32)nJump >= clause.nTryOffset) && ((quint32)nJump < clause.nTryOffset + clause.nTryLength);

                    if ((clause.nFlags & 2) && bFromInside && !bToInside) {
                        listHandlers.append((qint32)clause.nHandlerOffset);
                    }
                }

                if (!listHandlers.isEmpty()) {
                    listLeaving.append(qMakePair(listHandlers.mid(1), nJump));
                    nJump = listHandlers.first();
                }
            }
        } else if (nOp == 0xDC) {  // endfinally: the next handler the leave exits, then its target
            if (!listLeaving.isEmpty()) {
                bJump = true;

                if (!listLeaving.last().first.isEmpty()) {
                    nJump = listLeaving.last().first.takeFirst();
                } else {
                    nJump = listLeaving.takeLast().second;
                }
            }
        } else if ((nOp == 0x2C) || (nOp == 0x39)) {
            if (!_truth(pop())) {
                bJump = true;
                nJump = nNext + (qint32)ins.nArg;
            }
        } else if ((nOp == 0x2D) || (nOp == 0x3A)) {
            if (_truth(pop())) {
                bJump = true;
                nJump = nNext + (qint32)ins.nArg;
            }
        } else if (((nOp >= 0x2E) && (nOp <= 0x37)) || ((nOp >= 0x3B) && (nOp <= 0x44))) {
            VALUE b = pop();
            VALUE a = pop();

            if (_compare((nOp <= 0x37) ? (qint32)(nOp - 0x2E) : (qint32)(nOp - 0x3B), a, b)) {
                bJump = true;
                nJump = nNext + (qint32)ins.nArg;
            }
        } else if (nOp == 0x45) {
            qint64 nValue = _int(pop());

            if ((nValue >= 0) && (nValue < ins.listSwitch.count())) {
                bJump = true;
                nJump = ins.listSwitch.at((qint32)nValue);
            }
        } else if ((nOp >= 0x58) && (nOp <= 0x64)) {
            VALUE b = pop();
            VALUE a = pop();
            push(_binop(nOp, a, b));
        } else if (nOp == 0x65) {
            VALUE a = pop();

            if (a.t == V_R8) {
                push(_R8(-a.d));
            } else {
                push((a.t == V_I8) ? _I8((qint64)(0 - (quint64)a.n)) : _I4(-_int(a)));
            }
        } else if (nOp == 0x66) {
            VALUE a = pop();
            push((a.t == V_I8) ? _I8(~a.n) : _I4(~_int(a)));
        } else if (!_convKind(nOp).isEmpty()) {
            push(_conv(_convKind(nOp), pop()));
        } else if (nOp == 0x76) {
            VALUE a = pop();
            push(_R8((double)((quint64)_int(a) & ((a.t == V_I8) ? ~0ULL : 0xFFFFFFFFULL))));
        } else if (nOp == 0x72) {
            bool bValid = false;
            QString sText = m_meta.userString((quint32)ins.nArg & 0xFFFFFF, &bValid);

            if (!bValid) {
                _unsupported("user string");
            }

            push(_STR(sText));
        } else if (nOp == 0x7E) {
            push(ldsfld((quint32)ins.nArg));
        } else if (nOp == 0x7F) {
            quint32 nField = (quint32)ins.nArg & 0xFFFFFF;

            if (!m_mapStatics.contains(nField)) {
                ldsfld((quint32)ins.nArg);
            }

            REF ref;
            ref.kind = REF::R_STATIC;
            ref.pStatics = &m_mapStatics;
            ref.nKey = nField;
            push(_makeRef(ref));
        } else if (nOp == 0x80) {
            if (((quint32)ins.nArg >> 24) != 0x04) {
                _unsupported("stsfld");
            }

            quint32 nField = (quint32)ins.nArg & 0xFFFFFF;
            m_mapStatics.insert(nField, _copy(pop()));
            m_stStaticWrites.insert(nField);
        } else if ((nOp == 0x7B) || (nOp == 0x7C)) {
            if (((quint32)ins.nArg >> 24) != 0x04) {
                _unsupported("field of another assembly");
            }

            quint32 nField = (quint32)ins.nArg & 0xFFFFFF;
            VALUE object = _deref(pop());

            if (object.isInt()) {
                _unsupported("a field through a native pointer");
            }

            if (nOp == 0x7B) {
                push(fieldGet(object, nField));
            } else {
                fieldGet(object, nField);
                REF ref;
                ref.kind = REF::R_FIELD;
                ref.obj = object.obj;
                ref.nKey = nField;
                push(_makeRef(ref));
            }
        } else if (nOp == 0x7D) {
            VALUE value = pop();
            VALUE object = _deref(pop());

            if ((object.t != V_OBJ) || !object.obj || (((quint32)ins.nArg >> 24) != 0x04)) {
                _unsupported("stfld");
            }

            object.obj->mapFields.insert((quint32)ins.nArg & 0xFFFFFF, _copy(value));
        } else if (nOp == 0x8D) {
            qint64 nCount = _int(pop());

            if ((nCount < 0) || (nCount > (1 << 22))) {
                _unsupported("array size");
            }

            QString sElem = typeKind((quint32)ins.nArg);

            // object arrays hold full values: a smaller limit than arrays of numbers
            if (!_isIntElem(sElem) && (sElem != "r4") && (sElem != "r8") && (nCount > (1 << 20))) {
                _unsupported("array size");
            }

            QSharedPointer<ARR> pArr = _newArr(sElem, (qint32)nCount);

            if (sElem.startsWith("vt:")) {
                for (qint32 i = 0; i < nCount; i++) {
                    pArr->listValue[i] = defaultOf(sElem);
                }
            }

            push(_makeArr(pArr));
        } else if (nOp == 0x8E) {
            push(_I4(_arr(pop())->size()));
        } else if (((nOp >= 0x90) && (nOp <= 0x9A)) || (nOp == 0xA3)) {
            qint64 nIndex = _int(pop());
            push(_arr(pop())->get(nIndex));
        } else if (((nOp >= 0x9B) && (nOp <= 0xA2)) || (nOp == 0xA4)) {
            VALUE value = pop();
            qint64 nIndex = _int(pop());
            _arr(pop())->set(nIndex, _copy(value));
        } else if (nOp == 0x8F) {
            qint64 nIndex = _int(pop());
            QSharedPointer<ARR> pArr = _arr(pop());

            if ((nIndex < 0) || (nIndex >= pArr->size())) {
                _unsupported("index");
            }

            REF ref;
            ref.kind = REF::R_ARRAY;
            ref.arr = pArr;
            ref.nKey = nIndex;
            push(_makeRef(ref));
        } else if ((nOp == 0x71) || ((nOp >= 0x46) && (nOp <= 0x50))) {
            VALUE pointer = pop();

            if (pointer.t != V_REF) {
                _unsupported("indirect load through a native pointer");
            }

            // ldind.<type> reads as that type (a byte through ldind.u1 is 0..255 whatever the slot holds)
            static const QHash<quint32, QString> mapLoad = {{0x46, "i1"}, {0x47, "u1"}, {0x48, "i2"}, {0x49, "u2"}, {0x4A, "i4"},
                                                            {0x4B, "u4"}, {0x4C, "i8"}, {0x4D, "i"},  {0x4E, "r4"}, {0x4F, "r8"}};
            QString sKind = mapLoad.value(nOp);
            VALUE value = pointer.ref->get();
            push((sKind.isEmpty() || !value.isNumber()) ? value : _conv(sKind, value));
        } else if ((nOp == 0x81) || ((nOp >= 0x51) && (nOp <= 0x57)) || (nOp == 0xDF)) {
            VALUE value = pop();
            VALUE pointer = pop();

            if (pointer.t != V_REF) {
                _unsupported("indirect store through a native pointer");
            }

            // stind.<type> stores that width (stind.i1 into a local byte keeps the low 8 bits)
            static const QHash<quint32, QString> mapStore = {{0x52, "i1"}, {0x53, "i2"}, {0x54, "i4"}, {0x55, "i8"}, {0x56, "r4"}, {0x57, "r8"}, {0xDF, "i"}};
            QString sKind = mapStore.value(nOp);
            pointer.ref->set((sKind.isEmpty() || !value.isNumber()) ? _copy(value) : _conv(sKind, value));
        } else if (nOp == 0xFE15) {
            VALUE pointer = pop();

            if (pointer.t != V_REF) {
                _unsupported("initobj");
            }

            pointer.ref->set(defaultOf(typeKind((quint32)ins.nArg)));
        } else if (nOp == 0xD0) {
            VALUE token;
            token.t = V_TOKEN;
            token.n = (quint32)ins.nArg;
            push(token);
        } else if (nOp == 0xFE01) {
            VALUE b = pop();
            VALUE a = pop();
            push(_I4(_equals(a, b) ? 1 : 0));
        } else if ((nOp >= 0xFE02) && (nOp <= 0xFE05)) {
            VALUE b = pop();
            VALUE a = pop();
            bool bGreater = (nOp == 0xFE02) || (nOp == 0xFE03);
            bool bResult = false;

            if (!a.isNumber() || !b.isNumber()) {
                // `x != null` compiles to cgt.un against null
                if ((nOp == 0xFE03) && (b.t == V_NULL)) {
                    bResult = !_isNullish(a);
                } else {
                    _unsupported("comparison of objects");
                }
            } else {
                bResult = _compare(bGreater ? ((nOp == 0xFE03) ? 7 : 2) : ((nOp == 0xFE05) ? 9 : 4), a, b);
            }

            push(_I4(bResult ? 1 : 0));
        } else if (nOp == 0xFE06) {
            if (((quint32)ins.nArg >> 24) != 0x06) {
                _unsupported("ldftn of another assembly");
            }

            VALUE ftn;
            ftn.t = V_FTN;
            ftn.n = (quint32)ins.nArg & 0xFFFFFF;
            push(ftn);
        } else {
            _unsupported(QString("opcode 0x%1").arg(nOp, 0, 16));
        }

        if (bJump) {
            if (!method.mapAt.contains(nJump)) {
                _unsupported("jump into an instruction");
            }

            k = method.mapAt.value(nJump);
        } else {
            k++;

            if (k >= method.listIns.count()) {
                _unsupported("fell off the end");
            }
        }
    }
}

VALUE VM::_call(quint32 nOp, quint32 nToken, QVector<VALUE> *pStack)
{
    MEMBER member = this->member(nToken);

    auto popArgs = [&](qint32 nCount) {
        if (pStack->count() < nCount) {
            _unsupported("empty stack");
        }

        QVector<VALUE> args = pStack->mid(pStack->count() - nCount);
        pStack->resize(pStack->count() - nCount);
        return args;
    };

    if (member.bDef) {
        const HelperNetMeta::ROW &row = m_meta.rows(0x06).at(member.nRow - 1);
        SIG sig = _methodSig(m_meta.blob(row.value(4)));
        QVector<VALUE> args = popArgs(sig.listParams.count());
        const QStringList *pInst = member.bInst ? &member.listInst : nullptr;

        if (((row.value(1) & 3) == 3) && !row.value(0)) {
            _unsupported("delegate");  // the runtime implements a delegate type's methods
        }

        if (nOp == 0x73) {
            qint32 nType = methodOwner(member.nRow);
            QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
            pObj->nType = nType;
            pObj->bValueType = m_stValueTypes.contains(nType);
            VALUE object = _makeObj(pObj);
            callDef(member.nRow, QVector<VALUE>{object} + args, pInst);
            return object;
        }

        VALUE result;

        if (sig.bThis) {
            VALUE self = popArgs(1).first();
            quint32 nMethod = (nOp == 0x6F) ? _virtualTarget(self, member.nRow) : member.nRow;
            result = callDef(nMethod, QVector<VALUE>{self} + args, pInst);
        } else {
            result = callDef(member.nRow, args, pInst);
        }

        return (sig.sRet == "void") ? _NOTHING() : result;
    }

    SIG sig = _methodSig(member.baSig);
    QVector<VALUE> args = popArgs(sig.listParams.count());

    if (nOp == 0x73) {
        return _construct(member.sType, sig.listParams, args);
    }

    VALUE self = sig.bThis ? popArgs(1).first() : VALUE();

    // a value type built at an address (ldloca s; ...; call instance void ReadOnlySpan<char>::.ctor(...))
    if ((member.sName == ".ctor") && (self.t == V_REF) && ((member.sType == "System.ReadOnlySpan`1") || (member.sType == "System.Span`1"))) {
        self.ref->set(_construct(member.sType, sig.listParams, args));
        return _NOTHING();
    }

    qint32 nId = _bclIds().value(_bclKey(member.sType, member.sName, sig.listParams.count()), -1);

    if ((nId == -1) && (member.sType == "System.IO.Stream")) {
        nId = _bclIds().value(_bclKey("System.IO.MemoryStream", member.sName, sig.listParams.count()), -1);
    }

    if (nId == -1) {
        _unsupported(QString("%1::%2/%3").arg(member.sType, member.sName).arg(sig.listParams.count()));
    }

    VALUE result = _bcl(nId, _deref(self), sig.listParams, args);

    return (sig.sRet == "void") ? _NOTHING() : result;
}

quint32 VM::_virtualTarget(const VALUE &self, quint32 nMethod)
{
    // the override of a virtual method in the object's own class
    VALUE object = _deref(self);
    const HelperNetMeta::ROW &row = m_meta.rows(0x06).at(nMethod - 1);

    if (!(row.value(2) & 0x40) || (object.t != V_OBJ) || !object.obj || (object.obj->nType < 0)) {
        return nMethod;
    }

    QString sName = m_meta.string(row.value(3));
    QByteArray baSig = m_meta.blob(row.value(4));
    qint32 nType = object.obj->nType;

    for (qint32 nGuard = 0; (nGuard < 16) && (nType >= 0) && (nType < m_meta.rowCount(0x02)); nGuard++) {
        QPair<qint32, qint32> range = methodRange(nType);

        for (qint32 m = range.first; m < range.second; m++) {
            const HelperNetMeta::ROW &candidate = m_meta.rows(0x06).at(m);

            if ((m_meta.string(candidate.value(3)) == sName) && (m_meta.blob(candidate.value(4)) == baSig) && candidate.value(0)) {
                return (quint32)(m + 1);
            }
        }

        QPair<qint32, quint32> base = m_meta.coded(HelperNetMeta::C_TYPEDEFORREF, m_meta.rows(0x02).at(nType).value(3));

        if (base.first != 0x02) {
            break;
        }

        nType = (qint32)base.second - 1;
    }

    return nMethod;
}

VALUE VM::_construct(const QString &sType, const QStringList &listParams, QVector<VALUE> &args)
{
    if (sType == "System.String") {
        if (listParams == QStringList{"char[]"}) {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            QString sResult;

            for (qint32 i = 0; i < pArr->size(); i++) {
                sResult.append(QChar((ushort)(_int(pArr->get(i)) & 0xFFFF)));
            }

            return _STR(sResult);
        }

        if (listParams == QStringList({"char[]", "i4", "i4"})) {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            qint64 nStart = _int(args.at(1));
            qint64 nCount = _int(args.at(2));

            if ((nStart < 0) || (nCount < 0) || (nStart + nCount > pArr->size())) {
                _unsupported("index");
            }

            QString sResult;

            for (qint64 i = nStart; i < nStart + nCount; i++) {
                sResult.append(QChar((ushort)(_int(pArr->get((qint32)i)) & 0xFFFF)));
            }

            return _STR(sResult);
        }

        if (listParams == QStringList({"char", "i4"})) {
            qint64 nCount = _int(args.at(1));

            if ((nCount < 0) || (nCount > (1 << 24))) {
                _unsupported("string size");
            }

            return _STR(QString((qsizetype)nCount, QChar((ushort)(_int(args.at(0)) & 0xFFFF))));
        }
    }

    if (sType == "System.Text.StringBuilder") {
        QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
        pObj->sKind = "sb";

        if (!listParams.isEmpty() && (listParams.first() == "string")) {
            pObj->sText = _strOf(args.at(0));
        }

        return _makeObj(pObj);
    }

    if (sType == "System.IO.MemoryStream") {
        QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
        pObj->sKind = "ms";

        if (!listParams.isEmpty() && (listParams.first() == "u1[]")) {
            pObj->buf = _arr(args.at(0));
            pObj->nLen = pObj->buf->size();
            pObj->bGrow = false;
        } else if (listParams.isEmpty() || (listParams == QStringList{"i4"})) {
            pObj->buf = _newArr("u1", 0);
            pObj->bGrow = true;
        } else {
            _unsupported("new MemoryStream");
        }

        return _makeObj(pObj);
    }

    // new ReadOnlySpan<char>(ref c) / (char[]) / (char[], start, length): the characters it covers, as a string
    if ((sType == "System.ReadOnlySpan`1") || (sType == "System.Span`1")) {
        if (listParams == QStringList{"!0&"}) {
            return _STR(QString(QChar((ushort)(_int(_deref(args.at(0))) & 0xFFFF))));
        }

        if (!listParams.isEmpty() && (listParams.first() == "!0[]")) {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            qint64 nStart = (listParams.count() == 3) ? _int(args.at(1)) : 0;
            qint64 nCount = (listParams.count() == 3) ? _int(args.at(2)) : pArr->size();

            if ((pArr->sElem != "char") || (nStart < 0) || (nCount < 0) || (nStart + nCount > pArr->size())) {
                _unsupported("span");
            }

            QString sResult;

            for (qint64 i = nStart; i < nStart + nCount; i++) {
                sResult.append(QChar((ushort)(_int(pArr->get(i)) & 0xFFFF)));
            }

            return _STR(sResult);
        }
    }

    if ((sType == "System.Object") && listParams.isEmpty()) {
        QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
        pObj->sKind = "object";
        return _makeObj(pObj);
    }

    _unsupported("new " + sType);
}

VALUE VM::_bcl(qint32 nId, const VALUE &self, const QStringList &listParams, QVector<VALUE> &args)
{
    auto sb = [&]() -> QSharedPointer<OBJ> {
        if ((self.t != V_OBJ) || (self.obj->sKind != "sb")) {
            _unsupported("not a StringBuilder");
        }

        return self.obj;
    };
    auto ms = [&]() -> QSharedPointer<OBJ> {
        if ((self.t != V_OBJ) || (self.obj->sKind != "ms")) {
            _unsupported("not a MemoryStream");
        }

        return self.obj;
    };
    auto encoding = [&]() -> QString {
        if ((self.t != V_OBJ) || (self.obj->sKind != "encoding")) {
            _unsupported("not an Encoding");
        }

        return self.obj->sText;
    };
    auto chr = [](qint64 n) { return QChar((ushort)(n & 0xFFFF)); };
    auto encodingObj = [](const QString &sName) {
        QSharedPointer<OBJ> pObj = QSharedPointer<OBJ>::create();
        pObj->sKind = "encoding";
        pObj->sText = sName;
        return _makeObj(pObj);
    };
    auto msWrite = [&](const QSharedPointer<OBJ> &pMs, const QSharedPointer<ARR> &pBuf, qint64 nOffset, qint64 nCount) {
        if ((nOffset < 0) || (nCount < 0) || (nOffset + nCount > pBuf->size())) {
            _unsupported("index");
        }

        qint64 nEnd = pMs->nPos + nCount;

        if (nEnd > pMs->buf->size()) {
            if (!pMs->bGrow || (nEnd > (1 << 26))) {
                _unsupported("MemoryStream full");
            }

            pMs->buf->listInt.resize((qint32)nEnd);
        }

        for (qint64 i = 0; i < nCount; i++) {
            pMs->buf->listInt[(qint32)(pMs->nPos + i)] = _int(pBuf->get((qint32)(nOffset + i))) & 0xFF;
        }

        pMs->nPos = nEnd;
        pMs->nLen = qMax(pMs->nLen, nEnd);
    };
    auto substring = [&](const QString &s, qint64 nStart, qint64 nCount) {
        if ((nStart < 0) || (nCount < 0) || (nStart + nCount > s.size())) {
            _unsupported("index");
        }

        return s.mid((qsizetype)nStart, (qsizetype)nCount);
    };
    auto bitBytes = [&](qint32 nSize) {
        QByteArray baData = _bytes(_arr(args.at(0)));
        qint64 nOffset = _int(args.at(1));

        if ((nOffset < 0) || (nOffset + nSize > baData.size())) {
            _unsupported("index");
        }

        return baData.mid((qsizetype)nOffset, nSize);
    };

    switch (nId) {
        case B_STR_LENGTH: return _I4(_str(self).size());
        case B_STR_CHARS: {
            const QString &s = _str(self);
            qint64 nIndex = _int(args.at(0));

            if ((nIndex < 0) || (nIndex >= s.size())) {
                _unsupported("index");
            }

            return _I4(s.at((qsizetype)nIndex).unicode());
        }
        case B_STR_TOCHARARRAY: {
            const QString &s = _str(self);
            QSharedPointer<ARR> pArr = _newArr("char", s.size());

            for (qint32 i = 0; i < s.size(); i++) {
                pArr->listInt[i] = s.at(i).unicode();
            }

            return _makeArr(pArr);
        }
        case B_STR_SUBSTRING1: {
            const QString &s = _str(self);
            qint64 nStart = _int(args.at(0));
            return _STR(substring(s, nStart, s.size() - nStart));
        }
        case B_STR_SUBSTRING2: return _STR(substring(_str(self), _int(args.at(0)), _int(args.at(1))));
        case B_STR_INTERN:
        case B_STR_ISINTERNED: return args.at(0);
        case B_STR_CONCAT1: {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            QString sResult;

            for (qint32 i = 0; i < pArr->size(); i++) {
                sResult += _strOf(pArr->get(i));
            }

            return _STR(sResult);
        }
        case B_STR_CONCAT2:
        case B_STR_CONCAT3:
        case B_STR_CONCAT4: {
            QString sResult;

            for (const VALUE &value : args) {
                sResult += _strOf(_deref(value));
            }

            return _STR(sResult);
        }
        case B_STR_EQUALITY: return _I4(_equals(args.at(0), args.at(1)) ? 1 : 0);
        case B_STR_REPLACE:
            if (listParams.value(0) == "char") {
                return _STR(QString(_str(self)).replace(chr(_int(args.at(0))), chr(_int(args.at(1)))));
            }

            if (_str(args.at(0)).isEmpty()) {
                _unsupported("Replace of an empty string");
            }

            return _STR(QString(_str(self)).replace(_str(args.at(0)), _strOf(args.at(1))));
        case B_STR_TOUPPER: return _STR(_str(self).toUpper());
        case B_STR_TOLOWER: return _STR(_str(self).toLower());
        case B_STR_TRIM: return _STR(_str(self).trimmed());
        case B_STR_INDEXOF:
            return _I4((listParams.value(0) == "char") ? _str(self).indexOf(chr(_int(args.at(0)))) : _str(self).indexOf(_str(args.at(0))));
        case B_STR_TOSTRING: return _STR(_str(self));
        case B_SB_APPEND: {
            QSharedPointer<OBJ> pSb = sb();
            QString sParam = listParams.value(0);

            if (sParam == "char") {
                pSb->sText.append(chr(_int(args.at(0))));
            } else if (sParam == "char[]") {
                QSharedPointer<ARR> pArr = _arr(args.at(0));

                for (qint32 i = 0; i < pArr->size(); i++) {
                    pSb->sText.append(chr(_int(pArr->get(i))));
                }
            } else {
                pSb->sText.append(_strOf(_deref(args.at(0))));
            }

            if (pSb->sText.size() > (1 << 24)) {
                _unsupported("string size");
            }

            return self;
        }
        case B_SB_TOSTRING: return _STR(sb()->sText);
        case B_SB_LENGTH: return _I4(sb()->sText.size());
        case B_SB_GETCHARS: {
            QSharedPointer<OBJ> pSb = sb();
            qint64 nIndex = _int(args.at(0));

            if ((nIndex < 0) || (nIndex >= pSb->sText.size())) {
                _unsupported("index");
            }

            return _I4(pSb->sText.at((qsizetype)nIndex).unicode());
        }
        case B_SB_SETCHARS: {
            QSharedPointer<OBJ> pSb = sb();
            qint64 nIndex = _int(args.at(0));

            if ((nIndex < 0) || (nIndex >= pSb->sText.size())) {
                _unsupported("index");
            }

            pSb->sText[(qsizetype)nIndex] = chr(_int(args.at(1)));
            return _NOTHING();
        }
        case B_SB_INSERT: {
            QSharedPointer<OBJ> pSb = sb();
            qint64 nIndex = _int(args.at(0));

            if ((nIndex < 0) || (nIndex > pSb->sText.size())) {
                _unsupported("index");
            }

            pSb->sText.insert((qsizetype)nIndex, (listParams.value(1) == "char") ? QString(chr(_int(args.at(1)))) : _strOf(_deref(args.at(1))));
            return self;
        }
        case B_ENC_GETSTRING1: return _STR(_decode(encoding(), _bytes(_arr(args.at(0)))));
        case B_ENC_GETSTRING3: {
            QByteArray baData = _bytes(_arr(args.at(0)));
            qint64 nStart = _int(args.at(1));
            qint64 nCount = _int(args.at(2));

            if ((nStart < 0) || (nCount < 0) || (nStart + nCount > baData.size())) {
                _unsupported("index");
            }

            return _STR(_decode(encoding(), baData.mid((qsizetype)nStart, (qsizetype)nCount)));
        }
        case B_ENC_GETBYTES: {
            QString sText;

            if (args.at(0).t == V_STR) {
                sText = args.at(0).s;
            } else {
                QSharedPointer<ARR> pArr = _arr(args.at(0));

                for (qint32 i = 0; i < pArr->size(); i++) {
                    sText.append(chr(_int(pArr->get(i))));
                }
            }

            return _makeArr(_byteArr(_encode(encoding(), sText)));
        }
        case B_CONV_FROMBASE64: {
            QByteArray baText = _str(args.at(0)).toLatin1();
            baText.replace(' ', "").replace('\t', "").replace('\r', "").replace('\n', "");  // .NET skips white space
            QByteArray::FromBase64Result decoded = QByteArray::fromBase64Encoding(baText, QByteArray::AbortOnBase64DecodingErrors);

            if (!decoded) {
                _unsupported("Base64");
            }

            return _makeArr(_byteArr(decoded.decoded));
        }
        case B_CONV_TOBASE64: return _STR(QString::fromLatin1(_bytes(_arr(args.at(0))).toBase64()));
        case B_CONV_TOCHAR: return _I4(_int(args.at(0)) & 0xFFFF);
        case B_CONV_TOINT32: {
            VALUE value = args.at(0);

            if (value.t == V_STR) {
                bool bOk = false;
                qint32 nResult = value.s.trimmed().toInt(&bOk);

                if (!bOk) {
                    _unsupported("ToInt32 of a string");
                }

                return _I4(nResult);
            }

            if (value.t == V_R8) {
                double d = std::nearbyint(value.d);  // .NET rounds to even

                if (!std::isfinite(d) || (d > 2147483647.0) || (d < -2147483648.0)) {
                    _unsupported("overflow");
                }

                return _I4((qint64)d);
            }

            return _I4(_int(value));
        }
        case B_CHAR_TOSTRING1: return _STR(QString(chr(_int(args.at(0)))));
        case B_CHAR_TOSTRING0: return self.isInt() ? _STR(QString(chr(self.n))) : _STR(_strOf(self));
        case B_INT_TOSTRING: return _STR(QString::number(_int(self)));
        case B_OBJECT_TOSTRING: return _STR(_strOf(self));  // a boxed value (char, bool, number), a string, a StringBuilder
        case B_STR_TOSPAN: return _STR((args.at(0).t == V_NULL) ? QString() : _str(args.at(0)));
        case B_SPAN_TOSTRING: return _STR(_str(self));
        case B_ARRAY_REVERSE: {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            std::reverse(pArr->listInt.begin(), pArr->listInt.end());
            std::reverse(pArr->listReal.begin(), pArr->listReal.end());
            std::reverse(pArr->listValue.begin(), pArr->listValue.end());
            return _NOTHING();
        }
        case B_ARRAY_COPY3:
        case B_ARRAY_COPY5: {
            bool bFive = (nId == B_ARRAY_COPY5);
            QSharedPointer<ARR> pSource = _arr(args.at(0));
            qint64 nSourceIndex = bFive ? _int(args.at(1)) : 0;
            QSharedPointer<ARR> pTarget = _arr(args.at(bFive ? 2 : 1));
            qint64 nTargetIndex = bFive ? _int(args.at(3)) : 0;
            qint64 nCount = _int(args.at(bFive ? 4 : 2));

            if ((nSourceIndex < 0) || (nTargetIndex < 0) || (nCount < 0) || (nSourceIndex + nCount > pSource->size()) || (nTargetIndex + nCount > pTarget->size())) {
                _unsupported("index");
            }

            QVector<VALUE> listCopy;

            for (qint64 i = 0; i < nCount; i++) {
                listCopy.append(pSource->get((qint32)(nSourceIndex + i)));
            }

            for (qint64 i = 0; i < nCount; i++) {
                pTarget->set((qint32)(nTargetIndex + i), listCopy.at((qint32)i));
            }

            return _NOTHING();
        }
        case B_BLOCKCOPY: {
            // offsets and count in bytes, any primitive arrays
            QSharedPointer<ARR> pSource = _arr(args.at(0));
            qint64 nSourceOffset = _int(args.at(1));
            QSharedPointer<ARR> pTarget = _arr(args.at(2));
            qint64 nTargetOffset = _int(args.at(3));
            qint64 nCount = _int(args.at(4));
            QByteArray baSource = _raw(pSource);
            QByteArray baTarget = _raw(pTarget);

            if ((nSourceOffset < 0) || (nTargetOffset < 0) || (nCount < 0) || (nSourceOffset + nCount > baSource.size()) || (nTargetOffset + nCount > baTarget.size())) {
                _unsupported("index");
            }

            baTarget.replace((qsizetype)nTargetOffset, (qsizetype)nCount, baSource.mid((qsizetype)nSourceOffset, (qsizetype)nCount));
            _unraw(pTarget, baTarget);
            return _NOTHING();
        }
        case B_BC_TOINT32:
        case B_BC_TOUINT32: {
            QByteArray baData = bitBytes(4);
            return _I4((qint64)_le32(baData, 0));
        }
        case B_BC_TOINT64: {
            QByteArray baData = bitBytes(8);
            return _I8((qint64)((quint64)_le32(baData, 0) | ((quint64)_le32(baData, 4) << 32)));
        }
        case B_BC_TODOUBLE: {
            QByteArray baData = bitBytes(8);
            double d = 0;
            memcpy(&d, baData.constData(), 8);
            return _R8(d);
        }
        case B_BC_TOSINGLE: {
            QByteArray baData = bitBytes(4);
            float f = 0;
            memcpy(&f, baData.constData(), 4);
            return _R8(f);
        }
        case B_INITIALIZEARRAY: {
            QSharedPointer<ARR> pArr = _arr(args.at(0));
            VALUE handle = args.at(1);

            if ((handle.t != V_TOKEN) || (((quint64)handle.n >> 24) != 0x04)) {
                _unsupported("InitializeArray handle");
            }

            quint32 nRva = m_mapFieldRva.value((quint32)handle.n & 0xFFFFFF);
            qint32 nSize = _elemSize(pArr->sElem);

            if (!nRva || !nSize || (pArr->nMode == 2)) {
                _unsupported("InitializeArray data");
            }

            qint64 nOffset = m_pAssembly->rvaToOffset(nRva);
            qint64 nBytes = (qint64)nSize * pArr->size();

            if ((nOffset < 0) || (nOffset + nBytes > m_pAssembly->data().size())) {
                _unsupported("InitializeArray data outside the file");
            }

            _unraw(pArr, m_pAssembly->data().mid((qsizetype)nOffset, (qsizetype)nBytes));
            return _NOTHING();
        }
        case B_OBJECT_CTOR:
        case B_VALUETYPE_CTOR:
        case B_MS_FLUSH:
        case B_MS_CLOSE:
        case B_MS_DISPOSE:
        case B_IDISPOSABLE_DISPOSE: return _NOTHING();
        case B_MS_READBYTE: {
            QSharedPointer<OBJ> pMs = ms();

            if (pMs->nPos >= pMs->nLen) {
                return _I4(-1);
            }

            pMs->nPos++;
            return _I4(_int(pMs->buf->get((qint32)(pMs->nPos - 1))) & 0xFF);
        }
        case B_MS_READ: {
            QSharedPointer<OBJ> pMs = ms();
            QSharedPointer<ARR> pBuf = _arr(args.at(0));
            qint64 nOffset = _int(args.at(1));
            qint64 nCount = qMax((qint64)0, qMin(_int(args.at(2)), pMs->nLen - pMs->nPos));

            if ((nOffset < 0) || (nOffset + nCount > pBuf->size())) {
                _unsupported("index");
            }

            for (qint64 i = 0; i < nCount; i++) {
                pBuf->set((qint32)(nOffset + i), pMs->buf->get((qint32)(pMs->nPos + i)));
            }

            pMs->nPos += nCount;
            return _I4(nCount);
        }
        case B_MS_WRITE: msWrite(ms(), _arr(args.at(0)), _int(args.at(1)), _int(args.at(2))); return _NOTHING();
        case B_MS_WRITEBYTE: {
            QSharedPointer<ARR> pOne = _newArr("u1", 1);
            pOne->listInt[0] = _int(args.at(0)) & 0xFF;
            msWrite(ms(), pOne, 0, 1);
            return _NOTHING();
        }
        case B_MS_TOARRAY: {
            QSharedPointer<OBJ> pMs = ms();
            QSharedPointer<ARR> pArr = _newArr("u1", (qint32)pMs->nLen);

            for (qint64 i = 0; i < pMs->nLen; i++) {
                pArr->listInt[(qint32)i] = _int(pMs->buf->get((qint32)i)) & 0xFF;
            }

            return _makeArr(pArr);
        }
        case B_MS_LENGTH: return _I8(ms()->nLen);
        case B_MS_GETPOSITION: return _I8(ms()->nPos);
        case B_MS_SETPOSITION: {
            qint64 nPos = _int(args.at(0));

            if (nPos < 0) {
                _unsupported("position");
            }

            ms()->nPos = nPos;
            return _NOTHING();
        }
        case B_MATH_MAX:
        case B_MATH_MIN: {
            VALUE a = args.at(0);
            VALUE b = args.at(1);
            bool bMax = (nId == B_MATH_MAX);

            if (a.isInt() && b.isInt() && ((listParams.value(0) == "u4") || (listParams.value(0) == "u8"))) {
                quint64 nMask = (listParams.value(0) == "u4") ? 0xFFFFFFFFULL : ~0ULL;
                bool bFirst = bMax ? (((quint64)a.n & nMask) >= ((quint64)b.n & nMask)) : (((quint64)a.n & nMask) <= ((quint64)b.n & nMask));
                return bFirst ? a : b;
            }

            if (!a.isNumber() || !b.isNumber()) {
                _unsupported("Math of objects");
            }

            bool bFirst = bMax ? (a.real() >= b.real()) : (a.real() <= b.real());

            if (a.isInt() && b.isInt()) {
                bFirst = bMax ? (a.n >= b.n) : (a.n <= b.n);
            }

            return bFirst ? a : b;
        }
        case B_MATH_ABS: {
            VALUE a = args.at(0);

            if (a.t == V_R8) {
                return _R8(std::fabs(a.d));
            }

            return (a.t == V_I8) ? _I8((a.n < 0) ? (qint64)(0 - (quint64)a.n) : a.n) : _I4((_int(a) < 0) ? -a.n : a.n);
        }
        case B_ENC_UTF8:
        case B_ENC_DEFAULT: return encodingObj("utf-8");
        case B_ENC_ASCII: return encodingObj("ascii");
        case B_ENC_UNICODE: return encodingObj("utf-16-le");
        case B_ENC_BIGENDIAN: return encodingObj("utf-16-be");
        case B_ENC_UTF32: return encodingObj("utf-32-le");
        case B_ENC_LATIN1: return encodingObj("latin-1");
        default: break;
    }

    _unsupported("base-library method");
}

// ---------------------------------------------------------------------------------------------------------------
// Which calls are decryptions

// (type, value) of the constant instruction k pushes; type empty if it is not a constant
QPair<QString, VALUE> _constArg(const METHOD &method, qint32 k, HelperNetMeta &meta)
{
    const INS &ins = method.listIns.at(k);

    if ((ins.nOp >= 0x15) && (ins.nOp <= 0x1E)) {
        return qMakePair(QString("i4"), _I4((qint64)ins.nOp - 0x16));
    }

    if ((ins.nOp == 0x1F) || (ins.nOp == 0x20)) {
        return qMakePair(QString("i4"), _I4(ins.nArg));
    }

    if (ins.nOp == 0x72) {
        bool bValid = false;
        QString sText = meta.userString((quint32)ins.nArg & 0xFFFFFF, &bValid);
        return bValid ? qMakePair(QString("string"), _STR(sText)) : qMakePair(QString(), VALUE());
    }

    if (ins.nOp == 0x21) {
        return qMakePair(QString("i8"), _I8(ins.nArg));
    }

    return qMakePair(QString(), VALUE());
}

// static fields assigned outside their type's static constructor
QHash<quint32, bool> _staticsWritten(VM &vm)
{
    QHash<quint32, bool> mapResult;
    HelperNetMeta &meta = vm.meta();
    const QVector<HelperNetMeta::ROW> &listMethods = meta.rows(0x06);

    for (qint32 m = 0; m < listMethods.count(); m++) {
        QSharedPointer<METHOD> pMethod = vm.method(listMethods.at(m).value(0));

        if (!pMethod->bValid) {
            continue;
        }

        bool bCctor = (meta.string(listMethods.at(m).value(3)) == ".cctor");

        for (const INS &ins : pMethod->listIns) {
            if (((ins.nOp == 0x80) || (ins.nOp == 0x7F)) && (((quint32)ins.nArg >> 24) == 0x04)) {
                quint32 nField = (quint32)ins.nArg & 0xFFFFFF;

                if (!(bCctor && (vm.fieldOwner(nField) == vm.methodOwner((quint32)(m + 1))))) {
                    mapResult.insert(nField, true);
                }
            }
        }
    }

    return mapResult;
}

// whether a MethodSpec instantiates a static T M<T>(uint / int) that reads static data (ConfuserEx's Get<T>)
bool _genericDecoder(VM &vm, quint32 nToken)
{
    HelperNetMeta &meta = vm.meta();
    quint32 nIndex = nToken & 0xFFFFFF;

    if ((nIndex == 0) || ((qint32)nIndex > meta.rowCount(0x2B))) {
        return false;
    }

    QPair<qint32, quint32> method = meta.coded(HelperNetMeta::C_METHODDEFORREF, meta.rows(0x2B).at(nIndex - 1).value(0));

    if ((method.first != 0x06) || (method.second == 0) || ((qint32)method.second > meta.rowCount(0x06))) {
        return false;
    }

    const HelperNetMeta::ROW &row = meta.rows(0x06).at(method.second - 1);

    try {
        SIG sig = _methodSig(meta.blob(row.value(4)));
        QSharedPointer<METHOD> pMethod = vm.method(row.value(0));
        bool bLdsfld = false;

        for (const INS &ins : pMethod->listIns) {
            bLdsfld |= (ins.nOp == 0x7E);
        }

        return sig.sRet.startsWith("!!") && ((sig.listParams == QStringList{"u4"}) || (sig.listParams == QStringList{"i4"})) && bLdsfld;
    } catch (const UNSUPPORTED &) {
        return false;
    }
}

// whether a small method only passes its arguments on to a generic decoder (a reference proxy)
bool _relay(VM &vm, quint32 nMethod)
{
    QSharedPointer<METHOD> pMethod = vm.method(vm.meta().rows(0x06).at(nMethod - 1).value(0));

    if (!pMethod->bValid || (pMethod->listIns.count() > 12)) {
        return false;
    }

    for (const INS &ins : pMethod->listIns) {
        if ((ins.nOp == 0x28) && (((quint32)ins.nArg >> 24) == 0x2B) && _genericDecoder(vm, (quint32)ins.nArg)) {
            return true;
        }
    }

    return false;
}

QString _memberRefTypeName(VM &vm, quint32 nToken, QString *psName, qint32 *pnParams)
{
    HelperNetMeta &meta = vm.meta();
    quint32 nIndex = nToken & 0xFFFFFF;

    if ((nIndex == 0) || ((qint32)nIndex > meta.rowCount(0x0A))) {
        return QString();
    }

    const HelperNetMeta::ROW &row = meta.rows(0x0A).at(nIndex - 1);
    QPair<qint32, quint32> parent = meta.coded(HelperNetMeta::C_MEMBERREFPARENT, row.value(0));
    *psName = meta.string(row.value(1));

    try {
        *pnParams = _methodSig(meta.blob(row.value(2))).listParams.count();
    } catch (const UNSUPPORTED &) {
        *pnParams = -1;
    }

    return (parent.first == 0x01) ? vm.typeNameOf(0x01, parent.second) : QString();
}

// whether a MemberRef is a base-library method the interpreter models (or a String / StringBuilder constructor)
bool _decodingCall(VM &vm, quint32 nToken)
{
    QString sName;
    qint32 nParams = 0;
    QString sType = _memberRefTypeName(vm, nToken, &sName, &nParams);

    if (sType.isEmpty()) {
        return false;
    }

    return _bclIds().contains(_bclKey(sType, sName, nParams)) || (((sType == "System.String") || (sType == "System.Text.StringBuilder")) && (sName == ".ctor"));
}

// whether a method (or one it calls) works the way decryptors do: xor on array data, decoding calls, static data
bool _decryptorLike(VM &vm, quint32 nMethod, QHash<quint32, bool> *pMemo, qint32 nDepth = 0)
{
    if (pMemo->contains(nMethod)) {
        return pMemo->value(nMethod);
    }

    pMemo->insert(nMethod, false);
    HelperNetMeta &meta = vm.meta();
    QSharedPointer<METHOD> pMethod = vm.method(meta.rows(0x06).at(nMethod - 1).value(0));

    if (!pMethod->bValid) {
        return false;
    }

    bool bXor = false;
    bool bArrayAccess = false;

    for (const INS &ins : pMethod->listIns) {
        bXor |= (ins.nOp == 0x61);
        bArrayAccess |= ((ins.nOp >= 0x90) && (ins.nOp <= 0xA4)) || (ins.nOp == 0x8F);
    }

    bool bResult = bXor && bArrayAccess;

    for (qint32 i = 0; (i < pMethod->listIns.count()) && !bResult; i++) {
        const INS &ins = pMethod->listIns.at(i);

        if ((ins.nOp != 0x28) && (ins.nOp != 0x6F) && (ins.nOp != 0x73)) {
            continue;
        }

        quint32 nTable = (quint32)ins.nArg >> 24;

        if (nTable == 0x0A) {
            QString sName;
            qint32 nParams = 0;
            const QString sType = _memberRefTypeName(vm, (quint32)ins.nArg, &sName, &nParams);

            // (any MemberRef parent: the original looks at the name only)
            if (sName.isEmpty()) {
                quint32 nIndex = (quint32)ins.nArg & 0xFFFFFF;

                if ((nIndex > 0) && ((qint32)nIndex <= meta.rowCount(0x0A))) {
                    sName = meta.string(meta.rows(0x0A).at(nIndex - 1).value(1));
                }
            }

            // ResourceManager.GetString and the like fetch a text by its name (every .NET library's messages); only an
            // encoding's GetString turns bytes into text
            bResult = _isDecodingName(sName) && !((sName == "GetString") && !sType.isEmpty() && !sType.startsWith("System.Text."));
        } else if ((nTable == 0x06) && (nDepth < 2)) {
            quint32 nCallee = (quint32)ins.nArg & 0xFFFFFF;

            if ((nCallee > 0) && ((qint32)nCallee <= meta.rowCount(0x06))) {
                bResult = _decryptorLike(vm, nCallee, pMemo, nDepth + 1);
            }
        } else if (nTable == 0x2B) {
            bResult = _genericDecoder(vm, (quint32)ins.nArg);  // a relay to a generic decoder (ConfuserEx's proxies in front of Get<T>)
        }
    }

    pMemo->insert(nMethod, bResult);

    return bResult;
}

// whether a parameterless static method returning a string computes it from static data (a decryptor's getter) rather
// than from the program's state: no instance fields, calls outside the assembly only to decoding methods, and the
// static fields it reads assigned nowhere but in static constructors
bool _stringGetter(VM &vm, quint32 nMethod, const QHash<quint32, bool> &mapWritten)
{
    QSharedPointer<METHOD> pMethod = vm.method(vm.meta().rows(0x06).at(nMethod - 1).value(0));

    if (!pMethod->bValid || (pMethod->listIns.count() > 400)) {
        return false;
    }

    bool bData = false;

    for (const INS &ins : pMethod->listIns) {
        quint32 nTable = (quint32)ins.nArg >> 24;

        if ((ins.nOp == 0x7B) || (ins.nOp == 0x7C) || (ins.nOp == 0x7D)) {
            return false;
        }

        if (((ins.nOp == 0x28) || (ins.nOp == 0x6F) || (ins.nOp == 0x73)) && (nTable == 0x0A) && !_decodingCall(vm, (quint32)ins.nArg)) {
            return false;
        }

        if ((ins.nOp == 0x7E) && (nTable == 0x04) && mapWritten.value((quint32)ins.nArg & 0xFFFFFF)) {
            return false;
        }

        bData |= (ins.nOp == 0x7E) || (ins.nOp == 0x72);
    }

    return bData;
}

struct PATCH {
    qint64 nFileOffset;
    qint32 nLength;
    QString sKind;
    VALUE value;
};

QByteArray _loadConst(const QString &sKind, const VALUE &value)
{
    QByteArray baResult;
    auto append = [&](quint64 nValue, qint32 nSize) {
        for (qint32 i = 0; i < nSize; i++) {
            baResult.append((char)((nValue >> (8 * i)) & 0xFF));
        }
    };

    if ((sKind == "i8") || (sKind == "u8")) {
        baResult.append('\x21');
        append((quint64)value.n, 8);
    } else if (sKind == "r4") {
        float f = (float)value.real();
        quint32 n = 0;
        memcpy(&n, &f, 4);
        baResult.append('\x22');
        append(n, 4);
    } else if (sKind == "r8") {
        double d = value.real();
        quint64 n = 0;
        memcpy(&n, &d, 8);
        baResult.append('\x23');
        append(n, 8);
    } else {
        baResult.append('\x20');
        append((quint32)_i32(value.n), 4);
    }

    return baResult;
}

QString _valueText(const QString &sKind, const VALUE &value)
{
    if (sKind == "string") {
        return value.s;
    }

    return (value.t == V_R8) ? QString::number(value.d) : QString::number(value.n);
}

}  // namespace

// ---------------------------------------------------------------------------------------------------------------

namespace {

// a call site (or string-table read) that looks like a decryption, not evaluated yet
struct CANDIDATE {
    quint32 nRow;                   // the method it is in (1-based MethodDef row)
    QSharedPointer<METHOD> pMethod;
    qint32 nStart;                  // IL offsets of the site: [nStart, nEnd)
    qint32 nEnd;
    QString sKind;                  // "string", "i4", ...
    QString sDecryptor;
    bool bCall;                     // a decryptor call (not a string-table read)
    std::function<VALUE()> evaluate;
};

// The sites of the original's decrypt_strings. bCallsOnly: no string-table reads (a normal program's constant tables
// look the same; the evidence count only wants decryptor calls). Stops after nMaxMethods method bodies (*pbCapped).
// Throws UNSUPPORTED("cancelled").
QList<CANDIDATE> _findCandidates(VM &vm, const QHash<quint32, bool> &mapWritten, bool bCallsOnly, qint32 nMaxMethods, XBinary::PDSTRUCT *pPdStruct,
                                 bool *pbCapped)
{
    QList<CANDIDATE> listResult;
    HelperNetMeta &meta = vm.meta();
    QHash<quint32, bool> mapDecryptor;
    const QVector<HelperNetMeta::ROW> &listMethods = meta.rows(0x06);
    qint32 nProgress = XBinary::getFreeIndex(pPdStruct);
    XBinary::setPdStructInit(pPdStruct, nProgress, listMethods.count());

    if (pbCapped) {
        *pbCapped = (nMaxMethods > 0) && (listMethods.count() > nMaxMethods);
    }

    for (qint32 m = 0; m < listMethods.count(); m++) {
        if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
            _unsupported("cancelled");
        }

        if ((nMaxMethods > 0) && (m >= nMaxMethods)) {
            break;
        }

        XBinary::setPdStructCurrent(pPdStruct, nProgress, m);
        quint32 nRow = (quint32)(m + 1);
        QSharedPointer<METHOD> pMethod = vm.method(listMethods.at(m).value(0));

        if (!pMethod->bValid) {
            continue;
        }

        const METHOD &method = *pMethod;

        for (qint32 k = 0; k < method.listIns.count(); k++) {
            const INS &ins = method.listIns.at(k);
            quint32 nTable = (quint32)ins.nArg >> 24;
            CANDIDATE candidate;
            candidate.nRow = nRow;
            candidate.pMethod = pMethod;
            candidate.nEnd = ins.nOffset + ins.nLength;

            if ((ins.nOp == 0x28) && ((nTable == 0x06) || (nTable == 0x2B))) {
                quint32 nCallee = 0;
                QStringList listInst;
                bool bInst = false;
                SIG sig;

                try {
                    if (nTable == 0x2B) {
                        // a generic method (ConfuserEx's Get<T>(uint)): its instantiation gives the result's type
                        VM::MEMBER member = vm.member((quint32)ins.nArg);

                        if (!member.bDef) {
                            continue;
                        }

                        nCallee = member.nRow;
                        listInst = member.listInst;
                        bInst = true;
                    } else {
                        nCallee = (quint32)ins.nArg & 0xFFFFFF;
                    }

                    if ((nCallee == 0) || ((qint32)nCallee > listMethods.count())) {
                        continue;
                    }

                    sig = _methodSig(meta.blob(listMethods.at(nCallee - 1).value(4)));

                    if (bInst) {
                        auto substitute = [&](const QString &sType) { return sType.startsWith("!!") ? listInst.value(sType.mid(2).toInt(), QString("object")) : sType; };
                        sig.sRet = substitute(sig.sRet);

                        for (QString &sParam : sig.listParams) {
                            sParam = substitute(sParam);
                        }
                    }
                } catch (const UNSUPPORTED &unsupported) {
                    if (unsupported.sWhat == "cancelled") {
                        throw;
                    }

                    continue;
                }

                qint32 nParams = sig.listParams.count();

                // strings; numbers only from generic decoders (a plain function of constants may have effects)
                if (sig.bThis || (k < nParams) || (nCallee == nRow)) {
                    continue;
                }

                if ((sig.sRet != "string") && !((bInst || _relay(vm, nCallee)) && _replacementLength(sig.sRet))) {
                    continue;
                }

                // no parameter: a getter per string, as Obfuscar's; the site is the call alone
                if (!nParams && !_stringGetter(vm, nCallee, mapWritten)) {
                    continue;
                }

                // a decryptor, not any function of the program that happens to take constants
                if (bInst ? !(nParams && (_genericDecoder(vm, (quint32)ins.nArg) || _decryptorLike(vm, nCallee, &mapDecryptor))) : !_decryptorLike(vm, nCallee, &mapDecryptor)) {
                    continue;  // (generic: Array.Empty<T>() and other helpers without an argument decode nothing)
                }

                QVector<VALUE> listValues;
                bool bConstants = true;

                for (qint32 j = 0; j < nParams; j++) {
                    QPair<QString, VALUE> constant = _constArg(method, k - nParams + j, meta);
                    QString sType = sig.listParams.at(j);
                    static const QSet<QString> stSmall = {"char", "i2", "u2", "u1", "i1", "u4", "bool"};

                    if (constant.first.isEmpty() || ((constant.first != sType) && !(stSmall.contains(sType) && (constant.first == "i4")))) {
                        bConstants = false;
                        break;
                    }

                    listValues.append(constant.second);
                }

                if (!bConstants) {
                    continue;
                }

                candidate.nStart = method.listIns.at(k - nParams).nOffset;
                candidate.sKind = sig.sRet;
                candidate.sDecryptor = vm.methodName(nCallee);
                candidate.bCall = true;
                VM *pVm = &vm;
                candidate.evaluate = [pVm, nCallee, listValues, listInst, bInst]() { return pVm->callDef(nCallee, listValues, bInst ? &listInst : nullptr); };
            } else if (!bCallsOnly && ((ins.nOp == 0x9A) || (ins.nOp == 0xA3)) && (k >= 2)) {
                // ldsfld string[] f ; ldc.i4 i ; ldelem.ref
                const INS &load = method.listIns.at(k - 2);
                QPair<QString, VALUE> constant = _constArg(method, k - 1, meta);
                quint32 nField = (quint32)load.nArg & 0xFFFFFF;

                if ((load.nOp != 0x7E) || (((quint32)load.nArg >> 24) != 0x04) || (constant.first != "i4") || mapWritten.value(nField)) {
                    continue;
                }

                qint64 nIndex = constant.second.n;
                quint32 nToken = (quint32)load.nArg;
                candidate.nStart = load.nOffset;
                candidate.sKind = "string";
                candidate.sDecryptor = QString("%1[%2]").arg(vm.fieldName(nField)).arg(nIndex);
                candidate.bCall = false;
                VM *pVm = &vm;
                candidate.evaluate = [pVm, nToken, nIndex]() {
                    VALUE array = pVm->ldsfld(nToken);

                    if ((array.t != V_ARR) || !array.arr || (nIndex < 0) || (nIndex >= array.arr->size())) {
                        _unsupported("array");
                    }

                    return array.arr->get(nIndex);
                };
            } else {
                continue;
            }

            listResult.append(candidate);
        }
    }

    XBinary::setPdStructFinished(pPdStruct, nProgress);

    return listResult;
}

}  // namespace

HelperCil::SCAN HelperCil::scanDecryptorCalls(const QString &sFileName, qint32 nMaxMethods)
{
    SCAN result = {};
    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError) || assembly.meta().rowCount(0x03) || assembly.meta().rowCount(0x05) || assembly.meta().rowCount(0x07)) {
        return result;
    }

    try {
        VM vm(&assembly, nullptr);
        QHash<quint32, bool> mapWritten = _staticsWritten(vm);
        const QList<CANDIDATE> listCandidates = _findCandidates(vm, mapWritten, true, nMaxMethods, nullptr, &result.bCapped);

        for (const CANDIDATE &candidate : listCandidates) {
            if (!result.mapDecryptors.contains(candidate.sDecryptor)) {
                result.listDecryptors.append(candidate.sDecryptor);
            }

            result.mapDecryptors[candidate.sDecryptor]++;
        }

        result.nSites = listCandidates.count();
        result.bIsValid = true;
    } catch (const UNSUPPORTED &) {
        result.bIsValid = false;
    }

    return result;
}

QStringList HelperCil::usedUserStrings(const QString &sFileName, bool *pbValid)
{
    QStringList listResult;
    HelperNetAssembly assembly;
    QString sError;
    bool bValid = assembly.load(sFileName, &sError);

    if (pbValid) {
        *pbValid = bValid;
    }

    if (!bValid) {
        return listResult;
    }

    VM vm(&assembly, nullptr);
    QSet<quint32> stOffsets;

    for (const HelperNetMeta::ROW &row : assembly.meta().rows(0x06)) {
        QSharedPointer<METHOD> pMethod = vm.method(row.value(0));

        for (const INS &ins : pMethod->listIns) {
            if (ins.nOp == 0x72) {
                stOffsets.insert((quint32)ins.nArg & 0xFFFFFF);
            }
        }
    }

    // in heap order, as the #US list shows them
    for (const QPair<quint32, QString> &entry : assembly.meta().userStrings()) {
        if (stOffsets.contains(entry.first)) {
            listResult.append(entry.second);
        }
    }

    return listResult;
}

HelperCil::RESULT HelperCil::decryptStrings(const QString &sFileName, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError)) {
        result.sError = sError;
        return result;
    }

    HelperNetMeta &meta = assembly.meta();

    if (meta.rowCount(0x03) || meta.rowCount(0x05) || meta.rowCount(0x07)) {
        result.sError = tr("Uncompressed metadata tables with pointer tables (#-) are not handled.");
        return result;
    }

    VM vm(&assembly, pPdStruct);
    QHash<quint32, bool> mapWritten = _staticsWritten(vm);
    QList<PATCH> listPatches;
    QSet<qint64> stPatched;

    auto fail = [&](const QString &sMethod, qint32 nOffset, const QString &sWhy) {
        result.nFailed++;

        if (result.listFailed.count() < 50) {
            result.listFailed.append(QString("%1 @IL_%2: %3").arg(sMethod).arg(nOffset, 4, 16, QChar('0')).arg(sWhy));
        }
    };

    try {
        const QList<CANDIDATE> listCandidates = _findCandidates(vm, mapWritten, false, 0, pPdStruct, nullptr);

        for (const CANDIDATE &candidate : listCandidates) {
            if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
                break;
            }

            const METHOD &method = *candidate.pMethod;
            QString sMethodName = vm.methodName(candidate.nRow);
            qint32 nStart = candidate.nStart;
            qint32 nEnd = candidate.nEnd;
            const QString &sKind = candidate.sKind;
            result.nCandidates++;

            // no branch and no exception clause may lead into the middle of the site
            bool bStraddles = false;

            for (qint32 nTarget : method.stTargets) {
                bStraddles |= (nTarget > nStart) && (nTarget < nEnd);
            }

            for (const CLAUSE &clause : method.listClauses) {
                for (qint32 nBound : {(qint32)clause.nTryOffset, (qint32)(clause.nTryOffset + clause.nTryLength), (qint32)clause.nHandlerOffset,
                                      (qint32)(clause.nHandlerOffset + clause.nHandlerLength)}) {
                    bStraddles |= (nBound > nStart) && (nBound < nEnd);
                }
            }

            if (nEnd - nStart < _replacementLength(sKind)) {
                fail(sMethodName, nStart, tr("too short to replace"));
                continue;
            }

            if (bStraddles) {
                fail(sMethodName, nStart, tr("a branch leads into the middle of it"));
                continue;
            }

            vm.m_nSteps = 0;
            vm.m_stStaticWrites.clear();
            VALUE value;

            try {
                value = candidate.evaluate();
            } catch (const UNSUPPORTED &unsupported) {
                if (unsupported.sWhat == "cancelled") {
                    throw;
                }

                fail(sMethodName, nStart, tr("the decryptor uses %1, which is not interpreted").arg(unsupported.sWhat));
                continue;
            }

            // what the program's own code assigns (not a decryptor's cache) must not change behind its back
            bool bConflict = false;

            for (quint32 nField : vm.m_stStaticWrites) {
                bConflict |= mapWritten.value(nField);
            }

            if (bConflict) {
                fail(sMethodName, nStart, tr("it changes data the program itself uses"));
                continue;
            }

            if (((sKind == "string") && (value.t != V_STR)) || ((sKind != "string") && !value.isNumber())) {
                fail(sMethodName, nStart, tr("the result is not a constant"));
                continue;
            }

            qint64 nCodeOffset = assembly.rvaToOffset(method.nCodeRva);

            if ((nCodeOffset < 0) || stPatched.contains(nCodeOffset + nStart)) {
                continue;  // a body shared by two methods: once
            }

            stPatched.insert(nCodeOffset + nStart);

            SITE site = {};
            site.sMethod = sMethodName;
            site.nOffset = nStart;
            site.sDecryptor = candidate.sDecryptor;
            site.sKind = sKind;
            site.sText = _valueText(sKind, value);
            result.listSites.append(site);

            PATCH patch = {};
            patch.nFileOffset = nCodeOffset + nStart;
            patch.nLength = nEnd - nStart;
            patch.sKind = sKind;
            patch.value = value;
            listPatches.append(patch);
        }
    } catch (const UNSUPPORTED &) {
        // cancelled
    }

    if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
        result.sError = tr("Cancelled");
        result.listSites.clear();
        return result;
    }

    if (listPatches.isEmpty()) {
        result.sError = (result.nCandidates > 0) ? tr("%1 decryption call(s) found, but none could be evaluated statically.").arg(result.nCandidates)
                                                 : tr("No string decryptor found: no call site passes constants to a decrypting method.");
        result.listLog.append(result.sError);
        return result;
    }

    // ---- the copy: each site becomes ldstr / ldc + nops; the new strings go into the #US heap of new metadata
    QByteArray baPatched = assembly.data();
    QHash<QString, quint32> mapUs;
    QList<PATCH> listApplied;

    for (const PATCH &patch : listPatches) {
        QByteArray baCode;

        if (patch.sKind == "string") {
            quint32 nIndex = mapUs.value(patch.value.s);

            if (!nIndex) {
                nIndex = meta.addUserString(patch.value.s);

                if (!nIndex) {
                    result.listLog.append(tr("The #US heap is full: the remaining strings stay encrypted."));
                    break;
                }

                mapUs.insert(patch.value.s, nIndex);
            }

            quint32 nToken = 0x70000000 | nIndex;
            baCode.append('\x72');

            for (qint32 i = 0; i < 4; i++) {
                baCode.append((char)((nToken >> (8 * i)) & 0xFF));
            }
        } else {
            baCode = _loadConst(patch.sKind, patch.value);
        }

        baCode.append(QByteArray(patch.nLength - baCode.size(), '\0'));  // nops
        baPatched.replace((qsizetype)patch.nFileOffset, patch.nLength, baCode);
        listApplied.append(patch);
    }

    // sites the heap had no room for are not in the copy
    while (result.listSites.count() > listApplied.count()) {
        result.listSites.removeLast();
    }

    QByteArray baOutput = assembly.withMetadata(meta.serialize(), &sError, &baPatched);

    if (baOutput.isEmpty()) {
        result.sError = sError;
        return result;
    }

    // the copy must read back: the same methods, every site now loading its text
    HelperNetAssembly check;

    if (!check.loadData(baOutput, &sError)) {
        result.sError = tr("The decrypted copy does not read back (%1); nothing was written").arg(sError);
        return result;
    }

    if (check.meta().rowCount(0x06) != meta.rowCount(0x06)) {
        result.sError = tr("The decrypted copy reads back with different tables; nothing was written");
        return result;
    }

    for (const PATCH &patch : listApplied) {
        const QByteArray &baData = check.data();
        bool bOk = (patch.nFileOffset + patch.nLength <= baData.size());

        if (bOk && (patch.sKind == "string")) {
            bOk = ((quint8)baData.at(patch.nFileOffset) == 0x72) && (check.meta().userString(_le32(baData, patch.nFileOffset + 1) & 0xFFFFFF) == patch.value.s);
        } else if (bOk) {
            bOk = (baData.mid((qsizetype)patch.nFileOffset, _loadConst(patch.sKind, patch.value).size()) == _loadConst(patch.sKind, patch.value));
        }

        if (!bOk) {
            result.sError = tr("A replaced site does not read back as its text; nothing was written");
            return result;
        }
    }

    QFile::remove(sOutput);
    QFile file(sOutput);

    if (!file.open(QIODevice::WriteOnly) || (file.write(baOutput) != baOutput.size())) {
        result.sError = tr("Cannot write %1").arg(QDir::toNativeSeparators(sOutput));
        return result;
    }

    file.close();
    result.bSuccess = true;
    result.listLog.append(tr("%1 site(s) replaced by their text, %2 left as they were.").arg(result.listSites.count()).arg(result.nFailed));
    result.listLog.append(tr("The copy was read back and every site checked."));

    for (qint32 i = 0; (i < result.listSites.count()) && (i < 20); i++) {
        const SITE &site = result.listSites.at(i);
        result.listLog.append(QString("%1 @IL_%2: \"%3\"").arg(site.sMethod).arg(site.nOffset, 4, 16, QChar('0')).arg(site.sText.left(120)));
    }

    for (const QString &sFailed : result.listFailed.mid(0, 10)) {
        result.listLog.append(tr("Left: %1").arg(sFailed));
    }

    return result;
}
