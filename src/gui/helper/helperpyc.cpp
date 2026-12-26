// DiE Helper (fork addition): readable listings of compiled Python (see helperpyc.h).
#include "helperpyc.h"

#include <QHash>
#include <QSet>
#include <QtEndian>
#include <charconv>
#include <cmath>
#include <cstring>
#include <vector>

static const qint64 N_MAX_SIZE = 64 * 1024 * 1024;
static const qint32 N_MAX_OBJECTS = 2000000;
static const qint32 N_MAX_DEPTH = 200;
static const qint32 N_MAX_LEVEL = 60;               // functions in functions
static const qint32 N_MAX_FUNCTIONS = 100000;
static const qint32 N_MAX_INSTRUCTIONS = 1000000;   // in one module
static const qint64 N_MAX_WORK = 100 * 1024 * 1024; // many functions can share the same big tables
static const qint32 N_MAX_VARIABLES = 300;          // shown of one function
static const qint32 N_MAX_VALUE_TEXT = 4000;        // one value
static const qint32 N_MAX_NAME_TEXT = 300;
static const qint64 N_MAX_ALL_VALUES = 32 * 1024 * 1024;
static const qint64 N_MAX_TEXT = 48 * 1024 * 1024;  // the whole listing

// ---- instructions of each Python version: a number sets the counter, *N = N places of the interpreter's own after it

static const char g_szOpcodes36[] =
    "1 POP_TOP ROT_TWO ROT_THREE DUP_TOP DUP_TOP_TWO 9 NOP UNARY_POSITIVE UNARY_NEGATIVE UNARY_NOT 15 UNARY_INVERT "
    "BINARY_MATRIX_MULTIPLY INPLACE_MATRIX_MULTIPLY 19 BINARY_POWER BINARY_MULTIPLY 22 BINARY_MODULO BINARY_ADD "
    "BINARY_SUBTRACT BINARY_SUBSCR BINARY_FLOOR_DIVIDE BINARY_TRUE_DIVIDE INPLACE_FLOOR_DIVIDE INPLACE_TRUE_DIVIDE 50 "
    "GET_AITER GET_ANEXT BEFORE_ASYNC_WITH 55 INPLACE_ADD INPLACE_SUBTRACT INPLACE_MULTIPLY 59 INPLACE_MODULO "
    "STORE_SUBSCR DELETE_SUBSCR BINARY_LSHIFT BINARY_RSHIFT BINARY_AND BINARY_XOR BINARY_OR INPLACE_POWER GET_ITER "
    "GET_YIELD_FROM_ITER PRINT_EXPR LOAD_BUILD_CLASS YIELD_FROM GET_AWAITABLE 75 INPLACE_LSHIFT INPLACE_RSHIFT "
    "INPLACE_AND INPLACE_XOR INPLACE_OR BREAK_LOOP WITH_CLEANUP_START WITH_CLEANUP_FINISH RETURN_VALUE IMPORT_STAR "
    "SETUP_ANNOTATIONS YIELD_VALUE POP_BLOCK END_FINALLY POP_EXCEPT STORE_NAME DELETE_NAME UNPACK_SEQUENCE FOR_ITER "
    "UNPACK_EX STORE_ATTR DELETE_ATTR STORE_GLOBAL DELETE_GLOBAL 100 LOAD_CONST LOAD_NAME BUILD_TUPLE BUILD_LIST "
    "BUILD_SET BUILD_MAP LOAD_ATTR COMPARE_OP IMPORT_NAME IMPORT_FROM JUMP_FORWARD JUMP_IF_FALSE_OR_POP "
    "JUMP_IF_TRUE_OR_POP JUMP_ABSOLUTE POP_JUMP_IF_FALSE POP_JUMP_IF_TRUE LOAD_GLOBAL 119 CONTINUE_LOOP SETUP_LOOP "
    "SETUP_EXCEPT SETUP_FINALLY 124 LOAD_FAST STORE_FAST DELETE_FAST STORE_ANNOTATION 130 RAISE_VARARGS CALL_FUNCTION "
    "MAKE_FUNCTION BUILD_SLICE 135 LOAD_CLOSURE LOAD_DEREF STORE_DEREF DELETE_DEREF 141 CALL_FUNCTION_KW "
    "CALL_FUNCTION_EX SETUP_WITH EXTENDED_ARG LIST_APPEND SET_ADD MAP_ADD LOAD_CLASSDEREF BUILD_LIST_UNPACK "
    "BUILD_MAP_UNPACK BUILD_MAP_UNPACK_WITH_CALL BUILD_TUPLE_UNPACK BUILD_SET_UNPACK SETUP_ASYNC_WITH FORMAT_VALUE "
    "BUILD_CONST_KEY_MAP BUILD_STRING BUILD_TUPLE_UNPACK_WITH_CALL";

// 3.7 to 3.10: what changed since the version before; "-" = gone
static const char g_szChanges37[] = "127 - 160 LOAD_METHOD CALL_METHOD";
static const char g_szChanges38[] = "6 ROT_FOUR 53 BEGIN_FINALLY END_ASYNC_FOR 80 - 119 - - - 162 CALL_FINALLY POP_FINALLY";
static const char g_szChanges39[] =
    "48 RERAISE WITH_EXCEPT_START 53 - 74 LOAD_ASSERTION_ERROR 81 - LIST_TO_TUPLE 88 - 117 IS_OP CONTAINS_OP 121 "
    "JUMP_IF_NOT_EXC_MATCH 149 - - - - - 158 - 162 LIST_EXTEND SET_UPDATE DICT_MERGE DICT_UPDATE";
static const char g_szChanges310[] =
    "30 GET_LEN MATCH_MAPPING MATCH_SEQUENCE MATCH_KEYS COPY_DICT_WITHOUT_KEYS 48 - 99 ROT_N 119 RERAISE 129 GEN_START "
    "152 MATCH_CLASS";

static const char g_szOpcodes311[] =
    "0 CACHE POP_TOP PUSH_NULL 9 NOP UNARY_POSITIVE UNARY_NEGATIVE UNARY_NOT 15 UNARY_INVERT 25 BINARY_SUBSCR*4 30 "
    "GET_LEN MATCH_MAPPING MATCH_SEQUENCE MATCH_KEYS 35 PUSH_EXC_INFO CHECK_EXC_MATCH CHECK_EG_MATCH 49 "
    "WITH_EXCEPT_START GET_AITER GET_ANEXT BEFORE_ASYNC_WITH BEFORE_WITH END_ASYNC_FOR 60 STORE_SUBSCR*1 DELETE_SUBSCR "
    "68 GET_ITER GET_YIELD_FROM_ITER PRINT_EXPR LOAD_BUILD_CLASS 74 LOAD_ASSERTION_ERROR RETURN_GENERATOR 82 "
    "LIST_TO_TUPLE RETURN_VALUE IMPORT_STAR SETUP_ANNOTATIONS YIELD_VALUE ASYNC_GEN_WRAP PREP_RERAISE_STAR POP_EXCEPT "
    "STORE_NAME DELETE_NAME UNPACK_SEQUENCE*1 FOR_ITER UNPACK_EX STORE_ATTR*4 DELETE_ATTR STORE_GLOBAL DELETE_GLOBAL "
    "SWAP LOAD_CONST LOAD_NAME BUILD_TUPLE BUILD_LIST BUILD_SET BUILD_MAP LOAD_ATTR*4 COMPARE_OP*2 IMPORT_NAME "
    "IMPORT_FROM JUMP_FORWARD JUMP_IF_FALSE_OR_POP JUMP_IF_TRUE_OR_POP 114 POP_JUMP_FORWARD_IF_FALSE "
    "POP_JUMP_FORWARD_IF_TRUE LOAD_GLOBAL*5 IS_OP CONTAINS_OP RERAISE COPY 122 BINARY_OP*1 SEND LOAD_FAST STORE_FAST "
    "DELETE_FAST 128 POP_JUMP_FORWARD_IF_NOT_NONE POP_JUMP_FORWARD_IF_NONE RAISE_VARARGS GET_AWAITABLE MAKE_FUNCTION "
    "BUILD_SLICE JUMP_BACKWARD_NO_INTERRUPT MAKE_CELL LOAD_CLOSURE LOAD_DEREF STORE_DEREF DELETE_DEREF JUMP_BACKWARD "
    "142 CALL_FUNCTION_EX 144 EXTENDED_ARG LIST_APPEND SET_ADD MAP_ADD LOAD_CLASSDEREF COPY_FREE_VARS 151 RESUME "
    "MATCH_CLASS 155 FORMAT_VALUE BUILD_CONST_KEY_MAP BUILD_STRING 160 LOAD_METHOD*10 162 LIST_EXTEND SET_UPDATE "
    "DICT_MERGE DICT_UPDATE PRECALL*1 171 CALL*4 KW_NAMES POP_JUMP_BACKWARD_IF_NOT_NONE POP_JUMP_BACKWARD_IF_NONE "
    "POP_JUMP_BACKWARD_IF_FALSE POP_JUMP_BACKWARD_IF_TRUE";

static const char g_szOpcodes312[] =
    "0 CACHE POP_TOP PUSH_NULL 4 END_FOR END_SEND 9 NOP 11 UNARY_NEGATIVE UNARY_NOT 15 UNARY_INVERT 25 BINARY_SUBSCR*1 "
    "BINARY_SLICE STORE_SLICE 30 GET_LEN MATCH_MAPPING MATCH_SEQUENCE MATCH_KEYS 35 PUSH_EXC_INFO CHECK_EXC_MATCH "
    "CHECK_EG_MATCH 49 WITH_EXCEPT_START GET_AITER GET_ANEXT BEFORE_ASYNC_WITH BEFORE_WITH END_ASYNC_FOR CLEANUP_THROW 60 "
    "STORE_SUBSCR*1 DELETE_SUBSCR 68 GET_ITER GET_YIELD_FROM_ITER 71 LOAD_BUILD_CLASS 74 LOAD_ASSERTION_ERROR "
    "RETURN_GENERATOR 83 RETURN_VALUE 85 SETUP_ANNOTATIONS 87 LOAD_LOCALS 89 POP_EXCEPT STORE_NAME DELETE_NAME "
    "UNPACK_SEQUENCE*1 FOR_ITER*1 UNPACK_EX STORE_ATTR*4 DELETE_ATTR STORE_GLOBAL DELETE_GLOBAL SWAP LOAD_CONST LOAD_NAME "
    "BUILD_TUPLE BUILD_LIST BUILD_SET BUILD_MAP LOAD_ATTR*9 COMPARE_OP*1 IMPORT_NAME IMPORT_FROM JUMP_FORWARD 114 "
    "POP_JUMP_IF_FALSE POP_JUMP_IF_TRUE LOAD_GLOBAL*4 IS_OP CONTAINS_OP RERAISE COPY RETURN_CONST BINARY_OP*1 SEND*1 "
    "LOAD_FAST STORE_FAST DELETE_FAST LOAD_FAST_CHECK POP_JUMP_IF_NOT_NONE POP_JUMP_IF_NONE RAISE_VARARGS GET_AWAITABLE "
    "MAKE_FUNCTION BUILD_SLICE JUMP_BACKWARD_NO_INTERRUPT MAKE_CELL LOAD_CLOSURE LOAD_DEREF STORE_DEREF DELETE_DEREF "
    "JUMP_BACKWARD LOAD_SUPER_ATTR*1 CALL_FUNCTION_EX LOAD_FAST_AND_CLEAR EXTENDED_ARG LIST_APPEND SET_ADD MAP_ADD 149 "
    "COPY_FREE_VARS YIELD_VALUE RESUME MATCH_CLASS 155 FORMAT_VALUE BUILD_CONST_KEY_MAP BUILD_STRING 162 LIST_EXTEND "
    "SET_UPDATE DICT_MERGE DICT_UPDATE 171 CALL*3 KW_NAMES CALL_INTRINSIC_1 CALL_INTRINSIC_2 LOAD_FROM_DICT_OR_GLOBALS "
    "LOAD_FROM_DICT_OR_DEREF";

static const char g_szOpcodes313[] =
    "0 CACHE BEFORE_ASYNC_WITH BEFORE_WITH 4 BINARY_SLICE BINARY_SUBSCR*1 CHECK_EG_MATCH CHECK_EXC_MATCH CLEANUP_THROW "
    "DELETE_SUBSCR END_ASYNC_FOR END_FOR END_SEND EXIT_INIT_CHECK FORMAT_SIMPLE FORMAT_WITH_SPEC GET_AITER 18 GET_ANEXT "
    "GET_ITER GET_LEN GET_YIELD_FROM_ITER 23 LOAD_ASSERTION_ERROR LOAD_BUILD_CLASS LOAD_LOCALS MAKE_FUNCTION MATCH_KEYS "
    "MATCH_MAPPING MATCH_SEQUENCE NOP POP_EXCEPT POP_TOP PUSH_EXC_INFO PUSH_NULL RETURN_GENERATOR RETURN_VALUE "
    "SETUP_ANNOTATIONS STORE_SLICE STORE_SUBSCR*1 TO_BOOL*3 UNARY_INVERT UNARY_NEGATIVE UNARY_NOT WITH_EXCEPT_START "
    "BINARY_OP*1 BUILD_CONST_KEY_MAP BUILD_LIST BUILD_MAP BUILD_SET BUILD_SLICE BUILD_STRING BUILD_TUPLE CALL*3 "
    "CALL_FUNCTION_EX CALL_INTRINSIC_1 CALL_INTRINSIC_2 CALL_KW COMPARE_OP*1 CONTAINS_OP*1 CONVERT_VALUE COPY "
    "COPY_FREE_VARS DELETE_ATTR DELETE_DEREF DELETE_FAST DELETE_GLOBAL DELETE_NAME DICT_MERGE DICT_UPDATE 71 EXTENDED_ARG "
    "FOR_ITER*1 GET_AWAITABLE IMPORT_FROM IMPORT_NAME IS_OP JUMP_BACKWARD*1 JUMP_BACKWARD_NO_INTERRUPT JUMP_FORWARD "
    "LIST_APPEND LIST_EXTEND LOAD_ATTR*9 LOAD_CONST LOAD_DEREF LOAD_FAST LOAD_FAST_AND_CLEAR LOAD_FAST_CHECK "
    "LOAD_FAST_LOAD_FAST LOAD_FROM_DICT_OR_DEREF LOAD_FROM_DICT_OR_GLOBALS LOAD_GLOBAL*4 LOAD_NAME LOAD_SUPER_ATTR*1 "
    "MAKE_CELL MAP_ADD MATCH_CLASS POP_JUMP_IF_FALSE*1 POP_JUMP_IF_NONE*1 POP_JUMP_IF_NOT_NONE*1 POP_JUMP_IF_TRUE*1 "
    "RAISE_VARARGS RERAISE RETURN_CONST SEND*1 SET_ADD SET_FUNCTION_ATTRIBUTE SET_UPDATE STORE_ATTR*4 STORE_DEREF "
    "STORE_FAST STORE_FAST_LOAD_FAST STORE_FAST_STORE_FAST STORE_GLOBAL STORE_NAME SWAP UNPACK_EX UNPACK_SEQUENCE*1 "
    "YIELD_VALUE 149 RESUME";

static const char g_szOpcodes314[] =
    "0 CACHE BINARY_SLICE BUILD_TEMPLATE 4 CALL_FUNCTION_EX CHECK_EG_MATCH CHECK_EXC_MATCH CLEANUP_THROW DELETE_SUBSCR "
    "END_FOR END_SEND EXIT_INIT_CHECK FORMAT_SIMPLE FORMAT_WITH_SPEC GET_AITER GET_ANEXT GET_ITER 18 GET_LEN "
    "GET_YIELD_FROM_ITER 21 LOAD_BUILD_CLASS LOAD_LOCALS MAKE_FUNCTION MATCH_KEYS MATCH_MAPPING MATCH_SEQUENCE NOP "
    "NOT_TAKEN POP_EXCEPT POP_ITER POP_TOP PUSH_EXC_INFO PUSH_NULL RETURN_GENERATOR RETURN_VALUE SETUP_ANNOTATIONS "
    "STORE_SLICE STORE_SUBSCR*1 TO_BOOL*3 UNARY_INVERT UNARY_NEGATIVE UNARY_NOT WITH_EXCEPT_START BINARY_OP*5 "
    "BUILD_INTERPOLATION BUILD_LIST BUILD_MAP BUILD_SET BUILD_SLICE BUILD_STRING BUILD_TUPLE CALL*3 CALL_INTRINSIC_1 "
    "CALL_INTRINSIC_2 CALL_KW*3 COMPARE_OP*1 CONTAINS_OP*1 CONVERT_VALUE COPY COPY_FREE_VARS DELETE_ATTR DELETE_DEREF "
    "DELETE_FAST DELETE_GLOBAL DELETE_NAME DICT_MERGE DICT_UPDATE END_ASYNC_FOR EXTENDED_ARG FOR_ITER*1 GET_AWAITABLE "
    "IMPORT_FROM IMPORT_NAME IS_OP JUMP_BACKWARD*1 JUMP_BACKWARD_NO_INTERRUPT JUMP_FORWARD LIST_APPEND LIST_EXTEND "
    "LOAD_ATTR*9 LOAD_COMMON_CONSTANT LOAD_CONST LOAD_DEREF LOAD_FAST LOAD_FAST_AND_CLEAR LOAD_FAST_BORROW "
    "LOAD_FAST_BORROW_LOAD_FAST_BORROW LOAD_FAST_CHECK LOAD_FAST_LOAD_FAST LOAD_FROM_DICT_OR_DEREF "
    "LOAD_FROM_DICT_OR_GLOBALS LOAD_GLOBAL*4 LOAD_NAME LOAD_SMALL_INT LOAD_SPECIAL LOAD_SUPER_ATTR*1 MAKE_CELL MAP_ADD "
    "MATCH_CLASS POP_JUMP_IF_FALSE*1 POP_JUMP_IF_NONE*1 POP_JUMP_IF_NOT_NONE*1 POP_JUMP_IF_TRUE*1 RAISE_VARARGS RERAISE "
    "SEND*1 SET_ADD SET_FUNCTION_ATTRIBUTE SET_UPDATE STORE_ATTR*4 STORE_DEREF STORE_FAST STORE_FAST_LOAD_FAST "
    "STORE_FAST_STORE_FAST STORE_GLOBAL STORE_NAME SWAP UNPACK_EX UNPACK_SEQUENCE*1 YIELD_VALUE 128 RESUME";

static const char *const g_listCompare[] = {"<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD"};
static const char *const g_listOperators[] = {"+",  "&",  "//",  "<<",  "@",  "*",  "%",  "|",  "**",  ">>",  "-",  "/",  "^", "+=",
                                              "&=", "//=", "<<=", "@=", "*=", "%=", "|=", "**=", ">>=", "-=", "/=", "^=", "[]"};
static const char *const g_listIntrinsics1[] = {"",           "print",         "import *",  "StopIteration error", "async generator value",
                                                "unary +",    "list to tuple", "TypeVar",   "ParamSpec",           "TypeVarTuple",
                                                "Generic[..]", "type alias"};
static const char *const g_listIntrinsics2[] = {"", "raise again *", "TypeVar with bound", "TypeVar with constraints", "set type parameters", "set type default"};
static const char *const g_listFunctionParts[] = {"defaults", "keyword defaults", "annotations", "closure", "annotate"};
static const char *const g_listConversions[] = {"", "str", "repr", "ascii"};
static const char *const g_listSpecial[] = {"__enter__", "__exit__", "__aenter__", "__aexit__"};
static const char *const g_listCommon[] = {"AssertionError", "NotImplementedError", "tuple", "all", "any"};

template <size_t N>
static QString _pick(const char *const (&list)[N], quint32 nIndex)
{
    return (nIndex < N) ? QString::fromLatin1(list[nIndex]) : QString();
}

namespace {

enum KIND { KIND_NONE = 0, KIND_NUMBER, KIND_CONST, KIND_NAME, KIND_LOCAL, KIND_TWO_LOCALS, KIND_CELL, KIND_FORWARD, KIND_BACKWARD, KIND_ABSOLUTE };

struct OPCODE {
    QString sName;
    qint32 nCache = 0;
    KIND kind = KIND_NONE;
};

struct OPCODES {
    OPCODE list[256];
};

}  // namespace

// 312 -> 12, 39 -> 9
static qint32 _minor(qint32 nVersion)
{
    return (nVersion >= 100) ? (nVersion % 100) : (nVersion % 10);
}

static KIND _kind(const QString &sName, qint32 nOpcode, qint32 nMinor)
{
    static const QSet<QString> setNames = {"STORE_NAME",  "DELETE_NAME", "LOAD_NAME",     "IMPORT_NAME",   "IMPORT_FROM",      "STORE_ATTR",
                                           "DELETE_ATTR", "LOAD_ATTR",   "STORE_GLOBAL",  "DELETE_GLOBAL", "LOAD_GLOBAL",      "LOAD_METHOD",
                                           "LOAD_SUPER_ATTR", "LOAD_FROM_DICT_OR_GLOBALS", "STORE_ANNOTATION"};
    static const QSet<QString> setForward = {"FOR_ITER",   "JUMP_FORWARD",     "SEND",         "SETUP_LOOP", "SETUP_EXCEPT",
                                             "SETUP_WITH", "SETUP_ASYNC_WITH", "CALL_FINALLY", "SETUP_FINALLY"};
    const qint32 nFirst = (nMinor >= 14) ? 44 : ((nMinor == 13) ? 45 : 90);  // the ones below have no argument

    if (nOpcode < nFirst) {
        return KIND_NONE;
    } else if ((sName == "LOAD_CONST") || (sName == "RETURN_CONST") || (sName == "KW_NAMES")) {
        return KIND_CONST;
    } else if (setNames.contains(sName)) {
        return KIND_NAME;
    } else if (sName.count("_FAST") == 2) {
        return KIND_TWO_LOCALS;
    } else if (sName.contains("_FAST")) {
        return KIND_LOCAL;
    } else if (sName.endsWith("DEREF") || (sName == "LOAD_CLOSURE") || (sName == "MAKE_CELL")) {
        return KIND_CELL;
    } else if (sName.contains("JUMP_BACKWARD") || (sName == "END_ASYNC_FOR")) {
        return KIND_BACKWARD;
    } else if (setForward.contains(sName)) {
        return KIND_FORWARD;
    } else if (sName.contains("JUMP")) {
        return (nMinor >= 11) ? KIND_FORWARD : KIND_ABSOLUTE;
    }

    return KIND_NUMBER;
}

static void _readOpcodes(const char *pTable, OPCODES *pOpcodes)
{
    qint32 nOpcode = 0;

    for (const QString &sPart : QString::fromLatin1(pTable).split(' ', Qt::SkipEmptyParts)) {
        if (sPart.at(0).isDigit()) {
            nOpcode = sPart.toInt();
            continue;
        }

        OPCODE &opcode = pOpcodes->list[nOpcode & 0xFF];
        opcode.sName = (sPart == "-") ? QString() : sPart.section('*', 0, 0);
        opcode.nCache = sPart.section('*', 1).toInt();
        nOpcode++;
    }
}

static const OPCODES &_opcodes(qint32 nMinor)
{
    static const std::vector<OPCODES> listAll = [] {
        std::vector<OPCODES> list(9);  // 3.6 to 3.14
        const char *const listTables[9] = {g_szOpcodes36,  g_szChanges37,  g_szChanges38,  g_szChanges39, g_szChanges310,
                                           g_szOpcodes311, g_szOpcodes312, g_szOpcodes313, g_szOpcodes314};

        for (qint32 i = 0; i < 9; i++) {
            if ((i >= 1) && (i <= 4)) {
                list[i] = list[i - 1];
            }

            _readOpcodes(listTables[i], &list[i]);

            for (qint32 n = 0; n < 256; n++) {
                list[i].list[n].kind = _kind(list[i].list[n].sName, n, i + 6);
            }
        }

        return list;
    }();

    return listAll[qBound(6, nMinor, 14) - 6];
}

// ---- values as Python writes them

static bool _isPrintable(char32_t nChar)
{
    if ((nChar >= 0x20) && (nChar < 0x7F)) {
        return true;
    }

    switch (QChar::category(nChar)) {
        case QChar::Other_Control:
        case QChar::Other_Format:
        case QChar::Other_Surrogate:
        case QChar::Other_PrivateUse:
        case QChar::Other_NotAssigned:
        case QChar::Separator_Line:
        case QChar::Separator_Paragraph:
        case QChar::Separator_Space: return false;
        default: return true;
    }
}

static QString _escaped(char32_t nChar)
{
    if (nChar == '\n') {
        return "\\n";
    } else if (nChar == '\r') {
        return "\\r";
    } else if (nChar == '\t') {
        return "\\t";
    } else if (nChar < 0x100) {
        return QString("\\x%1").arg((quint32)nChar, 2, 16, QChar('0'));
    } else if (nChar < 0x10000) {
        return QString("\\u%1").arg((quint32)nChar, 4, 16, QChar('0'));
    }

    return QString("\\U%1").arg((quint32)nChar, 8, 16, QChar('0'));
}

// the character at *pnPos, which moves on; half of a pair stays as it is
static char32_t _nextChar(const QString &sText, qsizetype *pnPos)
{
    const QChar c = sText.at((*pnPos)++);

    if (c.isHighSurrogate() && (*pnPos < sText.size()) && sText.at(*pnPos).isLowSurrogate()) {
        return QChar::surrogateToUcs4(c, sText.at((*pnPos)++));
    }

    return c.unicode();
}

static QString _quoted(const QString &sText)
{
    const QChar cQuote = (sText.contains('\'') && !sText.contains('"')) ? '"' : '\'';
    QString sResult = cQuote;

    for (qsizetype i = 0; i < sText.size();) {
        if (sResult.size() > N_MAX_VALUE_TEXT) {
            return sResult + cQuote + "...";
        }

        const char32_t nChar = _nextChar(sText, &i);

        if ((nChar == '\\') || (nChar == cQuote.unicode())) {
            sResult += QString("\\") + QChar((char16_t)nChar);
        } else if (_isPrintable(nChar)) {
            sResult += QString::fromUcs4(&nChar, 1);
        } else {
            sResult += _escaped(nChar);
        }
    }

    return sResult + cQuote;
}

static QString _quoted(const QByteArray &baData)
{
    const char cQuote = (baData.contains('\'') && !baData.contains('"')) ? '"' : '\'';
    QString sResult = QString("b") + QChar(cQuote);

    for (const char c : baData) {
        if (sResult.size() > N_MAX_VALUE_TEXT) {
            return sResult + QChar(cQuote) + "...";
        }

        if ((c == '\\') || (c == cQuote)) {
            sResult += QString("\\") + QChar(c);
        } else if (((quint8)c >= 0x20) && ((quint8)c < 0x7F)) {
            sResult += QChar(c);
        } else {
            sResult += _escaped((quint8)c);
        }
    }

    return sResult + QChar(cQuote);
}

// the shortest text that reads back as the same number
static QString _float(double dValue, bool bPart = false)
{
    if (std::isnan(dValue)) {
        return "nan";
    } else if (std::isinf(dValue)) {
        return (dValue < 0) ? "-inf" : "inf";
    }

    char szBuffer[64];
    const std::to_chars_result result = std::to_chars(szBuffer, szBuffer + sizeof(szBuffer), dValue, std::chars_format::scientific);
    QString sDigits = QString::fromLatin1(szBuffer, result.ptr - szBuffer);
    const qint32 nExponent = sDigits.section('e', 1).toInt();
    sDigits = sDigits.section('e', 0, 0);
    const QString sSign = sDigits.startsWith('-') ? "-" : "";
    sDigits.remove('-').remove('.');

    if ((nExponent < -4) || (nExponent >= 16)) {
        const QString sRest = sDigits.mid(1);
        return sSign + sDigits.at(0) + (sRest.isEmpty() ? QString() : ("." + sRest)) + ((nExponent < 0) ? "e-" : "e+") +
               QString("%1").arg(qAbs(nExponent), 2, 10, QChar('0'));
    } else if (nExponent < 0) {
        return sSign + "0." + QString(-nExponent - 1, '0') + sDigits;
    } else if (sDigits.size() <= nExponent + 1) {
        return sSign + sDigits.leftJustified(nExponent + 1, '0') + (bPart ? "" : ".0");
    }

    return sSign + sDigits.left(nExponent + 1) + "." + sDigits.mid(nExponent + 1);
}

static QString _complex(double dReal, double dImaginary)
{
    const QString sImaginary = _float(dImaginary, true) + "j";

    if ((dReal == 0) && !std::signbit(dReal)) {
        return sImaginary;
    }

    return "(" + _float(dReal, true) + (sImaginary.startsWith('-') ? "" : "+") + sImaginary + ")";
}

// names come from the file: nothing in them may break the lines of the listing
static QString _cleanName(const QString &sName)
{
    QString sResult = "";  // an empty name is a name too: "from . import x"

    for (qsizetype i = 0; (i < sName.size()) && (sResult.size() < N_MAX_NAME_TEXT);) {
        const char32_t nChar = _nextChar(sName, &i);
        sResult += _isPrintable(nChar) ? QString::fromUcs4(&nChar, 1) : _escaped(nChar);
    }

    return sResult;
}

// ---- marshal, the format of compiled Python

namespace {

struct OBJECT {
    char cType = 'N';      // s = bytes, u = text, i = number (as text), others as in the format
    qint32 nCode = -1;
    QString sText;
    QByteArray baData;
    std::vector<qint32> listItems;
};

struct CODE {
    qint32 nArguments = 0;
    qint32 nPositionalOnly = 0;
    qint32 nKeywordOnly = 0;
    quint32 nFlags = 0;
    qint32 nFirstLine = 0;
    qint32 nCode = 0;  // these are numbers of objects
    qint32 nConsts = 0;
    qint32 nNames = 0;
    qint32 nLocals = 0;
    qint32 nKinds = 0;  // 3.11+
    qint32 nFree = 0;   // up to 3.10
    qint32 nCells = 0;
    qint32 nFileName = 0;
    qint32 nName = 0;
    qint32 nLines = 0;
    qint32 nHandlers = 0;
};

class READER {
public:
    READER(const QByteArray &baData, qint32 nMinor)
        : m_pData(baData.constData()), m_nSize(baData.size()), m_nMinor(nMinor)
    {
        m_listObjects.push_back(OBJECT());  // 0 = None
        m_listObjects.push_back(OBJECT());  // 1 = no object, the end of a dictionary
        m_listObjects[1].cType = '0';
    }

    // the number of the module's code, or -1
    qint32 readModule()
    {
        if (m_nSize > N_MAX_SIZE) {
            m_sError = "too big";
            return -1;
        }

        if (!m_nSize || ((m_pData[0] & 0x7F) != 'c')) {
            m_sError = "no Python byte code, or encrypted";
            return -1;
        }

        const qint32 nObject = _read(0);

        return m_sError.isEmpty() ? object(nObject).nCode : -1;
    }

    QString error() const { return m_sError; }
    const OBJECT &object(qint32 nObject) const { return m_listObjects[(size_t)nObject]; }
    const CODE &code(qint32 nCode) const { return m_listCodes[(size_t)nCode]; }

    // item nIndex of a tuple, or -1
    qint32 item(qint32 nTuple, qint64 nIndex) const
    {
        const std::vector<qint32> &listItems = object(nTuple).listItems;

        return ((nIndex >= 0) && (nIndex < (qint64)listItems.size())) ? listItems[(size_t)nIndex] : -1;
    }

    qint32 count(qint32 nTuple) const { return (qint32)object(nTuple).listItems.size(); }

    // a name in a tuple of names; null = there is none
    QString name(qint32 nTuple, qint64 nIndex) const
    {
        const qint32 nObject = item(nTuple, nIndex);

        return ((nObject >= 0) && (object(nObject).cType == 'u')) ? _cleanName(object(nObject).sText) : QString();
    }

    // a constant as Python writes it
    QString value(qint32 nObject)
    {
        const auto it = m_mapValues.constFind(nObject);

        if (it != m_mapValues.constEnd()) {
            return it.value();
        }

        if (m_nValueText > N_MAX_ALL_VALUES) {
            return "...";
        }

        QString sResult;
        _value(nObject, &sResult, 0);

        if (sResult.size() > N_MAX_VALUE_TEXT + 100) {
            sResult = sResult.left(N_MAX_VALUE_TEXT) + "...";
        }

        m_nValueText += sResult.size() + 16;
        m_mapValues.insert(nObject, sResult);

        return sResult;
    }

private:
    qint32 _fail(const char *pszError = "damaged")
    {
        if (m_sError.isEmpty()) {
            m_sError = QString::fromLatin1(pszError);
        }

        m_nPos = m_nSize;

        return 0;
    }

    const char *_take(qint64 nCount)
    {
        if ((nCount < 0) || (nCount > m_nSize - m_nPos)) {
            _fail();
            return nullptr;
        }

        const char *pResult = m_pData + m_nPos;
        m_nPos += nCount;

        return pResult;
    }

    quint8 _byte()
    {
        const char *pByte = _take(1);
        return pByte ? (quint8)*pByte : 0;
    }

    qint32 _number()
    {
        const char *pNumber = _take(4);
        return pNumber ? qFromLittleEndian<qint32>(pNumber) : 0;
    }

    double _double()
    {
        const char *pNumber = _take(8);
        return pNumber ? qFromLittleEndian<double>(pNumber) : 0;
    }

    double _textDouble()
    {
        const qint32 nCount = _byte();
        const char *pText = _take(nCount);
        return pText ? QByteArray(pText, nCount).toDouble() : 0;
    }

    qint32 _add(char cType, const QString &sText = QString(), const QByteArray &baData = QByteArray())
    {
        if (m_listObjects.size() >= (size_t)N_MAX_OBJECTS) {
            return _fail("too big");
        }

        OBJECT object;
        object.cType = cType;
        object.sText = sText;
        object.baData = baData;
        m_listObjects.push_back(std::move(object));

        return (qint32)m_listObjects.size() - 1;
    }

    qint32 _single(char cType)
    {
        if (!m_nSingles[(quint8)cType]) {
            m_nSingles[(quint8)cType] = _add(cType);
        }

        return m_nSingles[(quint8)cType];
    }

    // UTF-8 as Python stores it: halves of pairs are allowed
    qint32 _text(qint64 nCount, bool bAscii)
    {
        const char *pText = _take(nCount);

        if (!pText) {
            return 0;
        }

        if (bAscii) {
            return _add('u', QString::fromLatin1(pText, nCount));
        }

        QString sText;
        sText.reserve(nCount);

        for (qint64 i = 0; i < nCount;) {
            const quint8 nFirst = (quint8)pText[i++];
            const qint32 nMore = (nFirst < 0x80) ? 0 : (((nFirst & 0xE0) == 0xC0) ? 1 : (((nFirst & 0xF0) == 0xE0) ? 2 : (((nFirst & 0xF8) == 0xF0) ? 3 : -1)));

            if ((nMore < 0) || (nMore > nCount - i)) {
                return _fail();
            }

            char32_t nChar = nMore ? (nFirst & (0x3F >> nMore)) : nFirst;

            for (qint32 j = 0; j < nMore; j++) {
                const quint8 nNext = (quint8)pText[i++];

                if ((nNext & 0xC0) != 0x80) {
                    return _fail();
                }

                nChar = (nChar << 6) | (nNext & 0x3F);
            }

            if (nChar > 0x10FFFF) {
                return _fail();
            } else if (nChar >= 0x10000) {
                sText += QChar(QChar::highSurrogate(nChar));
                sText += QChar(QChar::lowSurrogate(nChar));
            } else {
                sText += QChar((char16_t)nChar);
            }
        }

        return _add('u', sText);
    }

    // digits of 15 bits, the smallest first
    qint32 _bigNumber()
    {
        const qint32 nCount = _number();
        const qint64 nDigits = qAbs((qint64)nCount);
        const char *pDigits = _take(nDigits * 2);

        if (!pDigits) {
            return 0;
        }

        std::vector<quint32> listDigits;

        for (qint64 i = 0; i < nDigits; i++) {
            const quint16 nDigit = qFromLittleEndian<quint16>(pDigits + i * 2);

            if (nDigit > 0x7FFF) {
                return _fail();
            }

            listDigits.push_back(nDigit);
        }

        const QString sSign = (nCount < 0) ? "-" : "";

        if (nDigits > 300) {
            return _add('i', sSign + QString("<number with %1 bits>").arg(nDigits * 15));
        }

        QString sResult;

        while (!listDigits.empty()) {
            quint32 nRest = 0;

            for (size_t i = listDigits.size(); i-- > 0;) {
                const quint32 nValue = (nRest << 15) | listDigits[i];
                listDigits[i] = nValue / 10000;
                nRest = nValue % 10000;
            }

            while (!listDigits.empty() && !listDigits.back()) {
                listDigits.pop_back();
            }

            sResult.prepend(listDigits.empty() ? QString::number(nRest) : QString("%1").arg(nRest, 4, 10, QChar('0')));
        }

        return _add('i', sSign + (sResult.isEmpty() ? "0" : sResult));
    }

    // nSlot: its place in the list of references, or -1
    qint32 _items(char cType, qint64 nCount, qint32 nSlot, qint32 nDepth)
    {
        if ((nCount < 0) || (nCount > m_nSize - m_nPos)) {
            return _fail();
        }

        const qint32 nResult = _add(cType);

        if (nSlot >= 0) {
            m_listReferences[(size_t)nSlot] = nResult;
        }

        std::vector<qint32> listItems;

        for (qint64 i = 0; (i < nCount) && m_sError.isEmpty(); i++) {
            const qint32 nItem = _read(nDepth + 1);

            if (nItem == 1) {
                return _fail();
            }

            listItems.push_back(nItem);
        }

        if (m_sError.isEmpty()) {
            m_listObjects[(size_t)nResult].listItems = std::move(listItems);
        }

        return nResult;
    }

    qint32 _dictionary(qint32 nSlot, qint32 nDepth)
    {
        const qint32 nResult = _add('{');

        if (nSlot >= 0) {
            m_listReferences[(size_t)nSlot] = nResult;
        }

        std::vector<qint32> listItems;

        while (m_sError.isEmpty()) {
            const qint32 nKey = _read(nDepth + 1);

            if (nKey == 1) {
                break;
            }

            const qint32 nValue = _read(nDepth + 1);

            if (nValue == 1) {
                return _fail();
            }

            listItems.push_back(nKey);
            listItems.push_back(nValue);
        }

        if (m_sError.isEmpty()) {
            m_listObjects[(size_t)nResult].listItems = std::move(listItems);
        }

        return nResult;
    }

    // an object that must have this type; tuples of names must hold only names
    qint32 _typed(char cType, qint32 nDepth, bool bNames = false)
    {
        const qint32 nObject = _read(nDepth + 1);

        if (!m_sError.isEmpty() || (object(nObject).cType != cType)) {
            return _fail();
        }

        if (bNames && !m_setNames.contains(nObject)) {
            for (const qint32 nItem : object(nObject).listItems) {
                if (object(nItem).cType != 'u') {
                    return _fail();
                }
            }

            m_setNames.insert(nObject);
        }

        return nObject;
    }

    qint32 _code(qint32 nSlot, qint32 nDepth)
    {
        CODE code;
        code.nArguments = _number();
        code.nPositionalOnly = (m_nMinor >= 8) ? _number() : 0;
        code.nKeywordOnly = _number();

        if (m_nMinor < 11) {
            _number();  // the number of local variables
        }

        _number();  // stack
        code.nFlags = (quint32)_number();
        code.nCode = _typed('s', nDepth);
        code.nConsts = _typed('(', nDepth);
        code.nNames = _typed('(', nDepth, true);
        code.nLocals = _typed('(', nDepth, true);

        if (m_nMinor >= 11) {
            code.nKinds = _typed('s', nDepth);
        } else {
            code.nFree = _typed('(', nDepth, true);
            code.nCells = _typed('(', nDepth, true);
        }

        code.nFileName = _typed('u', nDepth);
        code.nName = _typed('u', nDepth);

        if (m_nMinor >= 11) {
            _typed('u', nDepth);  // the name with its classes
        }

        code.nFirstLine = _number();
        code.nLines = _typed('s', nDepth);

        if (m_nMinor >= 11) {
            code.nHandlers = _typed('s', nDepth);
        }

        if (!m_sError.isEmpty()) {
            return 0;
        }

        const qint64 nLocals = count(code.nLocals);

        if ((code.nArguments < 0) || (code.nPositionalOnly < 0) || (code.nPositionalOnly > code.nArguments) || (code.nKeywordOnly < 0) ||
            ((qint64)code.nArguments + code.nKeywordOnly + ((code.nFlags & 4) ? 1 : 0) + ((code.nFlags & 8) ? 1 : 0) > nLocals) ||
            ((m_nMinor >= 11) && (object(code.nKinds).baData.size() != nLocals))) {
            return _fail();
        }

        m_listCodes.push_back(code);
        const qint32 nResult = _add('c');
        m_listObjects[(size_t)nResult].nCode = (qint32)m_listCodes.size() - 1;

        if (nSlot >= 0) {
            m_listReferences[(size_t)nSlot] = nResult;
        }

        return nResult;
    }

    qint32 _read(qint32 nDepth)
    {
        if (nDepth > N_MAX_DEPTH) {
            return _fail("nested too deep");
        }

        const quint8 nByte = _byte();
        const char cType = (char)(nByte & 0x7F);

        if (!m_sError.isEmpty()) {
            return 0;
        }

        // these never get a reference
        switch (cType) {
            case '0': return 1;
            case 'N': return 0;
            case 'T':
            case 'F':
            case 'S':
            case '.': return _single(cType);
            case 'r': {
                const qint32 nIndex = _number();

                if ((nIndex < 0) || ((size_t)nIndex >= m_listReferences.size()) || (m_listReferences[(size_t)nIndex] < 0)) {
                    return _fail();
                }

                return m_listReferences[(size_t)nIndex];
            }
            default: break;
        }

        qint32 nSlot = -1;

        if (nByte & 0x80) {
            nSlot = (qint32)m_listReferences.size();
            m_listReferences.push_back(-1);
        }

        qint32 nResult = 0;

        switch (cType) {
            case 'i': nResult = _add('i', QString::number(_number())); break;
            case 'I': {
                const char *pNumber = _take(8);
                nResult = _add('i', pNumber ? QString::number(qFromLittleEndian<qint64>(pNumber)) : QString());
                break;
            }
            case 'l': nResult = _bigNumber(); break;
            case 'g': nResult = _add('i', _float(_double())); break;
            case 'f': nResult = _add('i', _float(_textDouble())); break;
            case 'y':
            case 'x': {
                const double dReal = (cType == 'y') ? _double() : _textDouble();
                const double dImaginary = (cType == 'y') ? _double() : _textDouble();
                nResult = _add('i', _complex(dReal, dImaginary));
                break;
            }
            case 's': {
                const qint32 nCount = _number();
                const char *pBytes = _take(nCount);
                nResult = pBytes ? _add('s', QString(), QByteArray(pBytes, nCount)) : 0;
                break;
            }
            case 't':
            case 'u': nResult = _text(_number(), false); break;
            case 'a':
            case 'A': nResult = _text(_number(), true); break;
            case 'z':
            case 'Z': nResult = _text(_byte(), true); break;
            case ')': nResult = _items('(', _byte(), nSlot, nDepth); break;
            case '(':
            case '[':
            case '<':
            case '>': nResult = _items(cType, _number(), nSlot, nDepth); break;
            case ':': nResult = (m_nMinor >= 14) ? _items(':', 3, nSlot, nDepth) : _fail(); break;
            case '{': nResult = _dictionary(nSlot, nDepth); break;
            case 'c': nResult = _code(nSlot, nDepth); break;
            default: return _fail();
        }

        if ((nSlot >= 0) && m_sError.isEmpty()) {
            m_listReferences[(size_t)nSlot] = nResult;
        }

        return nResult;
    }

    void _valueList(const OBJECT &object, const char *pszStart, const char *pszEnd, QString *psResult, qint32 nDepth)
    {
        *psResult += pszStart;

        for (size_t i = 0; (i < object.listItems.size()) && (psResult->size() <= N_MAX_VALUE_TEXT); i++) {
            const bool bValue = (object.cType == '{') && (i % 2);
            *psResult += i ? (bValue ? ": " : ", ") : "";
            _value(object.listItems[i], psResult, nDepth + 1);
        }

        *psResult += pszEnd;
    }

    // stops soon after N_MAX_VALUE_TEXT, so values that contain each other end too
    void _value(qint32 nObject, QString *psResult, qint32 nDepth)
    {
        const OBJECT &item = object(nObject);

        if ((nDepth > N_MAX_DEPTH) || (psResult->size() > N_MAX_VALUE_TEXT)) {
            *psResult += "...";
            return;
        }

        switch (item.cType) {
            case 'N': *psResult += "None"; break;
            case 'T': *psResult += "True"; break;
            case 'F': *psResult += "False"; break;
            case 'S': *psResult += "StopIteration"; break;
            case '.': *psResult += "Ellipsis"; break;
            case 'i': *psResult += item.sText; break;
            case 'u': *psResult += _quoted(item.sText); break;
            case 's': *psResult += _quoted(item.baData); break;
            case '(': _valueList(item, "(", (item.listItems.size() == 1) ? ",)" : ")", psResult, nDepth); break;
            case '[': _valueList(item, "[", "]", psResult, nDepth); break;
            case '{': _valueList(item, "{", "}", psResult, nDepth); break;
            case '<': item.listItems.empty() ? (void)(*psResult += "set()") : _valueList(item, "{", "}", psResult, nDepth); break;
            case '>': item.listItems.empty() ? (void)(*psResult += "frozenset()") : _valueList(item, "frozenset({", "})", psResult, nDepth); break;
            case ':': _valueList(item, "slice(", ")", psResult, nDepth); break;
            case 'c': *psResult += "<code " + _cleanName(object(code(item.nCode).nName).sText) + ">"; break;
            default: *psResult += "?"; break;
        }
    }

    const char *m_pData;
    qint64 m_nSize;
    qint64 m_nPos = 0;
    qint32 m_nMinor;
    QString m_sError;
    std::vector<OBJECT> m_listObjects;
    std::vector<CODE> m_listCodes;
    std::vector<qint32> m_listReferences;
    QSet<qint32> m_setNames;  // tuples already checked
    qint32 m_nSingles[128] = {};
    QHash<qint32, QString> m_mapValues;
    qint64 m_nValueText = 0;
};

// ---- code objects to functions

class LISTER {
public:
    LISTER(READER *pReader, qint32 nMinor) : m_pReader(pReader), m_nMinor(nMinor), m_opcodes(_opcodes(nMinor)) {}

    void add(qint32 nCode, const QString &sParent, qint32 nLevel)
    {
        if ((nLevel > N_MAX_LEVEL) || (listFunctions.count() >= N_MAX_FUNCTIONS) || (m_nInstructions >= N_MAX_INSTRUCTIONS)) {
            bCut = true;
            return;
        }

        if (m_setDone.contains(nCode)) {
            return;
        }

        m_setDone.insert(nCode);

        const CODE code = m_pReader->code(nCode);
        m_nWork += sParent.size() + m_pReader->count(code.nConsts) + m_pReader->object(code.nLines).baData.size() + m_pReader->object(code.nHandlers).baData.size() +
                   (qint64)qMin(m_pReader->count(code.nLocals), N_MAX_VARIABLES) * (qMin(m_pReader->count(code.nCells), N_MAX_VARIABLES) + 100);

        if (m_nWork > N_MAX_WORK) {
            bCut = true;
            return;
        }

        HelperPyc::FUNCTION function = {};
        function.sName = _cleanName(m_pReader->object(code.nName).sText);
        function.sPath = nLevel ? (sParent.isEmpty() ? function.sName : (sParent + "." + function.sName)) : QString();
        function.nLine = code.nFirstLine;
        function.nLevel = nLevel;
        function.nFlags = code.nFlags;
        function.bClass = nLevel && !(code.nFlags & 1);  // only functions have numbered variables

        if (!function.bClass && nLevel) {
            function.sSignature = _signature(code);
        }

        _variables(code, &function);
        _instructions(code, &function);
        _handlers(code, &function);
        function.sDoc = _doc(code, function);
        m_nWork += function.sDoc.size();

        const QString sPath = function.sPath;
        listFunctions.append(std::move(function));

        for (const qint32 nItem : m_pReader->object(code.nConsts).listItems) {
            if (m_pReader->object(nItem).nCode >= 0) {
                add(m_pReader->object(nItem).nCode, sPath, nLevel + 1);
            }
        }
    }

    QList<HelperPyc::FUNCTION> listFunctions;
    bool bCut = false;

private:
    QString _signature(const CODE &code) const
    {
        QStringList listResult;
        const qint32 nNamed = code.nArguments + code.nKeywordOnly;

        if (nNamed > N_MAX_VARIABLES) {
            return "...";
        }

        for (qint32 i = 0; i < code.nArguments; i++) {
            listResult.append(m_pReader->name(code.nLocals, i));

            if (i + 1 == code.nPositionalOnly) {
                listResult.append("/");
            }
        }

        if (code.nFlags & 4) {
            listResult.append("*" + m_pReader->name(code.nLocals, nNamed));
        } else if (code.nKeywordOnly) {
            listResult.append("*");
        }

        for (qint32 i = code.nArguments; i < nNamed; i++) {
            listResult.append(m_pReader->name(code.nLocals, i));
        }

        if (code.nFlags & 8) {
            listResult.append("**" + m_pReader->name(code.nLocals, nNamed + ((code.nFlags & 4) ? 1 : 0)));
        }

        return listResult.join(", ");
    }

    void _variables(const CODE &code, HelperPyc::FUNCTION *pFunction) const
    {
        const qint32 nCount = qMin(m_pReader->count(code.nLocals), N_MAX_VARIABLES);
        const QByteArray &baKinds = m_pReader->object(code.nKinds).baData;

        for (qint32 i = code.nArguments + code.nKeywordOnly + ((code.nFlags & 4) ? 1 : 0) + ((code.nFlags & 8) ? 1 : 0); i < nCount; i++) {
            if ((m_nMinor < 11) || !((quint8)baKinds.at(i) & 0x80)) {  // 0x80 = from the function around it
                pFunction->listVariables.append(m_pReader->name(code.nLocals, i));
            }
        }

        // up to 3.10 the variables that inner functions use are kept apart, arguments among them
        for (qint32 i = 0; (m_nMinor < 11) && (i < qMin(m_pReader->count(code.nCells), N_MAX_VARIABLES)); i++) {
            const QString sName = m_pReader->name(code.nCells, i);
            bool bArgument = false;

            for (qint32 j = 0; (j < nCount) && !bArgument; j++) {
                bArgument = (m_pReader->name(code.nLocals, j) == sName);
            }

            if (!bArgument) {
                pFunction->listVariables.append(sName);
            }
        }
    }

    // where a source line starts: offset -> line
    QHash<qint32, qint32> _lines(const CODE &code) const
    {
        QHash<qint32, qint32> mapResult;
        const QByteArray &baLines = m_pReader->object(code.nLines).baData;
        const qint64 nCode = m_pReader->object(code.nCode).baData.size();
        qint64 nLine = code.nFirstLine;
        qint64 nLast = -1;
        qint64 nOffset = 0;

        const auto addLine = [&]() {
            if ((nLine != nLast) && (nLine >= 0) && (nLine <= 0x7FFFFFFF) && (nOffset < nCode)) {
                mapResult.insert((qint32)nOffset, (qint32)nLine);
                nLast = nLine;
            }
        };

        if (m_nMinor < 10) {
            for (qsizetype i = 0; i + 1 < baLines.size(); i += 2) {
                if (baLines.at(i)) {
                    addLine();
                    nOffset += (quint8)baLines.at(i);
                }

                nLine += (qint8)baLines.at(i + 1);
            }

            addLine();
        } else if (m_nMinor == 10) {
            for (qsizetype i = 0; i + 1 < baLines.size(); i += 2) {
                if ((qint8)baLines.at(i + 1) != -128) {  // -128 = belongs to no line
                    nLine += (qint8)baLines.at(i + 1);

                    if (baLines.at(i)) {
                        addLine();
                    }
                }

                nOffset += (quint8)baLines.at(i);
            }
        } else {
            qsizetype nPos = 0;
            const auto readNumber = [&]() {
                quint32 nResult = 0;

                for (qint32 nShift = 0; nPos < baLines.size(); nShift += 6) {
                    const quint8 nByte = (quint8)baLines.at(nPos++);
                    nResult |= (nShift < 32) ? ((quint32)(nByte & 0x3F) << nShift) : 0;

                    if (!(nByte & 0x40)) {
                        break;
                    }
                }

                return nResult;
            };
            const auto readSigned = [&]() {
                const quint32 nValue = readNumber();
                return (nValue & 1) ? -(qint64)(nValue >> 1) : (qint64)(nValue >> 1);
            };

            while (nPos < baLines.size()) {
                const quint8 nByte = (quint8)baLines.at(nPos++);
                const qint32 nKind = (nByte >> 3) & 15;

                if (nKind == 15) {  // belongs to no line
                    nLast = (m_nMinor >= 13) ? -1 : nLast;
                } else {
                    if (nKind == 14) {
                        nLine += readSigned();
                        readNumber();
                        readNumber();
                        readNumber();
                    } else if (nKind == 13) {
                        nLine += readSigned();
                    } else if (nKind >= 10) {
                        nLine += nKind - 10;
                        nPos += 2;
                    } else {
                        nPos++;
                    }

                    addLine();
                }

                nOffset += ((nByte & 7) + 1) * 2;
            }
        }

        return mapResult;
    }

    // the argument of one instruction: what it stands for; false = it points nowhere
    bool _argument(const CODE &code, const OPCODE &opcode, HelperPyc::INSTRUCTION *pInstruction)
    {
        const quint32 nArgument = (quint32)pInstruction->nArgument;
        const QString &sName = opcode.sName;
        QString &sValue = pInstruction->sValue;

        switch (opcode.kind) {
            case KIND_NONE: return true;
            case KIND_CONST: {
                const qint32 nObject = m_pReader->item(code.nConsts, nArgument);
                sValue = (nObject >= 0) ? m_pReader->value(nObject) : QString();
                return nObject >= 0;
            }
            case KIND_NAME: {
                quint32 nIndex = nArgument;

                if (((sName == "LOAD_GLOBAL") && (m_nMinor >= 11)) || ((sName == "LOAD_ATTR") && (m_nMinor >= 12))) {
                    nIndex >>= 1;
                } else if (sName == "LOAD_SUPER_ATTR") {
                    nIndex >>= 2;
                }

                sValue = m_pReader->name(code.nNames, nIndex);
                return !sValue.isNull();
            }
            case KIND_LOCAL: sValue = m_pReader->name(code.nLocals, nArgument); return !sValue.isNull();
            case KIND_TWO_LOCALS: {
                const QString sFirst = m_pReader->name(code.nLocals, nArgument >> 4);
                const QString sSecond = m_pReader->name(code.nLocals, nArgument & 15);
                sValue = sFirst + ", " + sSecond;
                return !sFirst.isNull() && !sSecond.isNull();
            }
            case KIND_CELL: {
                if (m_nMinor >= 11) {
                    sValue = m_pReader->name(code.nLocals, nArgument);
                } else {
                    const qint64 nCells = m_pReader->count(code.nCells);
                    sValue = (nArgument < nCells) ? m_pReader->name(code.nCells, nArgument) : m_pReader->name(code.nFree, nArgument - nCells);
                }

                return !sValue.isNull();
            }
            case KIND_FORWARD:
            case KIND_BACKWARD:
            case KIND_ABSOLUTE: {
                const qint64 nDistance = (qint64)nArgument * ((m_nMinor >= 10) ? 2 : 1);
                const qint64 nNext = (qint64)pInstruction->nOffset + 2 + opcode.nCache * 2;
                const qint64 nTarget = (opcode.kind == KIND_ABSOLUTE) ? nDistance : ((opcode.kind == KIND_FORWARD) ? (nNext + nDistance) : (nNext - nDistance));

                if ((nTarget < 0) || (nTarget >= m_pReader->object(code.nCode).baData.size())) {
                    return false;
                }

                pInstruction->nTarget = (qint32)nTarget;
                sValue = QString("%1 %2").arg((sName == "END_ASYNC_FOR") ? "from" : "to").arg(nTarget);
                return true;
            }
            case KIND_NUMBER: break;
        }

        if (sName == "COMPARE_OP") {
            sValue = _pick(g_listCompare, (m_nMinor >= 13) ? (nArgument >> 5) : ((m_nMinor == 12) ? (nArgument >> 4) : nArgument));
            return !sValue.isEmpty();
        } else if (sName == "BINARY_OP") {
            sValue = _pick(g_listOperators, nArgument);
            return !sValue.isEmpty();
        } else if (sName == "IS_OP") {
            sValue = nArgument ? "is not" : "is";
        } else if (sName == "CONTAINS_OP") {
            sValue = nArgument ? "not in" : "in";
        } else if ((sName == "MAKE_FUNCTION") || (sName == "SET_FUNCTION_ATTRIBUTE")) {
            QStringList listParts;

            for (qint32 i = 0; i < 5; i++) {
                if (nArgument & (1U << i)) {
                    listParts.append(g_listFunctionParts[i]);
                }
            }

            sValue = listParts.join(", ");
        } else if (sName == "FORMAT_VALUE") {
            sValue = _pick(g_listConversions, nArgument & 3) + ((nArgument & 4) ? " with format" : "");
            sValue = sValue.trimmed();
        } else if (sName == "CONVERT_VALUE") {
            sValue = _pick(g_listConversions, nArgument);
        } else if (sName == "CALL_INTRINSIC_1") {
            sValue = _pick(g_listIntrinsics1, nArgument);
        } else if (sName == "CALL_INTRINSIC_2") {
            sValue = _pick(g_listIntrinsics2, nArgument);
        } else if (sName == "LOAD_SPECIAL") {
            sValue = _pick(g_listSpecial, nArgument);
        } else if (sName == "LOAD_COMMON_CONSTANT") {
            sValue = _pick(g_listCommon, nArgument);
        }

        return true;
    }

    void _instructions(const CODE &code, HelperPyc::FUNCTION *pFunction)
    {
        const QByteArray baCode = m_pReader->object(code.nCode).baData;
        const QHash<qint32, qint32> mapLines = _lines(code);
        QHash<qint32, qint32> mapPlaces;  // offset -> number of the instruction
        quint32 nExtended = 0;

        for (qint32 nOffset = 0; nOffset + 1 < baCode.size(); nOffset += 2) {
            if (m_nInstructions >= N_MAX_INSTRUCTIONS) {
                bCut = true;
                break;
            }

            const qint32 nOpcode = (quint8)baCode.at(nOffset);
            const OPCODE &opcode = m_opcodes.list[nOpcode];
            HelperPyc::INSTRUCTION instruction = {};
            instruction.nOffset = nOffset;
            instruction.nOpcode = nOpcode;
            instruction.nArgument = -1;
            instruction.nTarget = -1;
            instruction.nLine = mapLines.value(nOffset, -1);

            if (opcode.sName.isEmpty() || (opcode.sName == "CACHE")) {
                instruction.sName = QString("<%1>").arg(nOpcode);
                instruction.nArgument = (quint8)baCode.at(nOffset + 1);
                instruction.bBad = true;
                nExtended = 0;
            } else {
                instruction.sName = opcode.sName;

                if (opcode.kind != KIND_NONE) {
                    instruction.nArgument = nExtended | (quint8)baCode.at(nOffset + 1);
                    instruction.bBad = !_argument(code, opcode, &instruction);
                }

                nExtended = (opcode.sName == "EXTENDED_ARG") ? ((quint32)instruction.nArgument << 8) : 0;
            }

            mapPlaces.insert(nOffset, (qint32)pFunction->listInstructions.count());
            pFunction->listInstructions.append(instruction);
            m_nInstructions++;
            nOffset += opcode.nCache * 2;
        }

        for (HelperPyc::INSTRUCTION &instruction : pFunction->listInstructions) {
            if (instruction.nTarget >= 0) {
                const qint32 nPlace = mapPlaces.value(instruction.nTarget, -1);

                if (nPlace >= 0) {
                    pFunction->listInstructions[nPlace].bIsTarget = true;
                } else if (!bCut) {
                    instruction.bBad = true;  // into the middle of an instruction
                }
            }
        }
    }

    void _handlers(const CODE &code, HelperPyc::FUNCTION *pFunction)
    {
        const QByteArray &baTable = m_pReader->object(code.nHandlers).baData;
        qsizetype nPos = 0;

        while ((m_nMinor >= 11) && (nPos < baTable.size())) {
            quint32 listNumbers[4] = {};

            for (quint32 &nNumber : listNumbers) {
                quint8 nByte = 0x40;

                while ((nByte & 0x40) && (nPos < baTable.size())) {
                    nByte = (quint8)baTable.at(nPos++);
                    nNumber = (nNumber << 6) | (nByte & 0x3F);
                }

                if (nByte & 0x40) {
                    return;  // cut off
                }
            }

            const qint64 nCode = m_pReader->object(code.nCode).baData.size();
            const qint64 nEnd = ((qint64)listNumbers[0] + listNumbers[1]) * 2;

            if ((nEnd > nCode) || ((qint64)listNumbers[2] * 2 >= nCode) || (++m_nHandlers > N_MAX_INSTRUCTIONS)) {
                return;
            }

            pFunction->listHandlers.append(
                {(qint32)listNumbers[0] * 2, (qint32)nEnd, (qint32)listNumbers[2] * 2, (qint32)(listNumbers[3] >> 1), (bool)(listNumbers[3] & 1)});
        }
    }

    QString _doc(const CODE &code, const HelperPyc::FUNCTION &function) const
    {
        const auto textOf = [this, &code](qint64 nIndex) {
            const qint32 nObject = m_pReader->item(code.nConsts, nIndex);
            return ((nObject >= 0) && (m_pReader->object(nObject).cType == 'u')) ? m_pReader->object(nObject).sText.left(100000) : QString();
        };

        if (function.nLevel && !function.bClass) {
            const bool bNone = function.sName.startsWith('<') || ((m_nMinor >= 14) && !(code.nFlags & 0x4000000));
            return bNone ? QString() : textOf(0);
        }

        // modules and classes store it as a variable, near the start
        for (qsizetype i = 1; i < qMin<qsizetype>(function.listInstructions.count(), 24); i++) {
            const HelperPyc::INSTRUCTION &store = function.listInstructions.at(i);
            const HelperPyc::INSTRUCTION &load = function.listInstructions.at(i - 1);

            if ((store.sName == "STORE_NAME") && (store.sValue == "__doc__") && (load.sName == "LOAD_CONST")) {
                return textOf(load.nArgument);
            }
        }

        return QString();
    }

    READER *m_pReader;
    qint32 m_nMinor;
    const OPCODES &m_opcodes;
    QSet<qint32> m_setDone;
    qint32 m_nInstructions = 0;
    qint64 m_nWork = 0;
    qint32 m_nHandlers = 0;
};

}  // namespace

// ---- the text

static QString _docText(const QString &sDoc, const QString &sIndent)
{
    QString sResult = sIndent + "\"\"\"";

    for (qsizetype i = 0; i < sDoc.size();) {
        const char32_t nChar = _nextChar(sDoc, &i);

        if (nChar == '\n') {
            while (sResult.endsWith(' ')) {
                sResult.chop(1);
            }

            sResult += "\n" + sIndent;

            // the text is indented as in the source: only as deep as the listing
            for (qint32 n = 0; (n < sIndent.size()) && (i < sDoc.size()) && (sDoc.at(i) == ' '); n++) {
                i++;
            }
        } else if (_isPrintable(nChar) || (nChar == '\t') || (nChar == ' ')) {
            sResult += QString::fromUcs4(&nChar, 1);
        } else {
            sResult += _escaped(nChar);
        }
    }

    return sResult + "\"\"\"\n";
}

// pbCut is set when the text reaches nMax
static QString _functionText(const HelperPyc::FUNCTION &function, qint64 nMax, bool *pbCut)
{
    const QString sIndent((function.nLevel ? function.nLevel - 1 : 0) * 4, ' ');
    const QString sInner = function.nLevel ? (sIndent + "    ") : QString();
    QString sResult = "\n";

    if (function.nLevel) {
        const QString sLine = QString("  # line %1").arg(function.nLine);

        if (function.bClass) {
            sResult += sIndent + "class " + function.sName + ":" + sLine;
        } else if (function.sName.startsWith('<')) {
            sResult += sIndent + "# " + function.sName + "(" + function.sSignature + ")" + sLine.mid(3).prepend(',');
        } else {
            sResult += sIndent + ((function.nFlags & 0x280) ? "async " : "") + "def " + function.sName + "(" + function.sSignature + "):" + sLine;
        }

        sResult += (function.nLevel > 1) ? (", " + function.sPath + "\n") : QString("\n");
    }

    if (!function.sDoc.isEmpty()) {
        sResult += _docText(function.sDoc, sInner);
    }

    if (!function.listVariables.isEmpty()) {
        sResult += sInner + "# variables: " + function.listVariables.join(", ") + "\n";
    }

    QSet<qint32> setTargets;

    for (const HelperPyc::HANDLER &handler : function.listHandlers) {
        setTargets.insert(handler.nTarget);
    }

    qint32 nStart = -1;  // of an instruction whose argument is spread over several
    qint32 nLine = -1;
    bool bTarget = false;

    for (const HelperPyc::INSTRUCTION &instruction : function.listInstructions) {
        if (sResult.size() > nMax) {
            *pbCut = true;
            return sResult;
        }

        nStart = (nStart < 0) ? instruction.nOffset : nStart;
        nLine = (instruction.nLine >= 0) ? instruction.nLine : nLine;
        bTarget = bTarget || instruction.bIsTarget || setTargets.contains(instruction.nOffset);

        if ((instruction.sName == "EXTENDED_ARG") && (&instruction != &function.listInstructions.last())) {
            continue;
        }

        QString sValue = instruction.sValue;

        if (sValue.isEmpty() && (instruction.nArgument >= 0)) {
            sValue = (instruction.sName == "IMPORT_NAME") ? QString("''") : QString::number(instruction.nArgument);
        }

        QString sText = sInner + QString("%1 %2 %3  %4 %5")
                                     .arg((nLine >= 0) ? QString::number(nLine) : QString(), 5)
                                     .arg(bTarget ? ">>" : "", 2)
                                     .arg(nStart, 5)
                                     .arg(instruction.sName, -24);
        sText = sText.arg(QString());

        while (sText.endsWith(' ') && sValue.isEmpty()) {
            sText.chop(1);
        }

        sResult += sText + sValue + (instruction.bBad ? "  # ?" : "") + "\n";
        nStart = -1;
        nLine = -1;
        bTarget = false;
    }

    for (const HelperPyc::HANDLER &handler : function.listHandlers) {
        sResult += sInner + QString("# error in %1 to %2: go to %3\n").arg(handler.nStart).arg(handler.nEnd - 2).arg(handler.nTarget);
    }

    return sResult;
}

static QString _moduleName(const READER &reader, qint32 nCode)
{
    QString sResult = _cleanName(reader.object(reader.code(nCode).nFileName).sText);

    if (sResult.startsWith("<frozen ") && sResult.endsWith('>')) {
        sResult = sResult.mid(8).chopped(1).replace('.', '/');
    }

    sResult.replace('\\', '/');

    return sResult.endsWith(".py", Qt::CaseInsensitive) ? sResult.chopped(3) : sResult;
}

// ---- public

HelperPyc::RESULT HelperPyc::listing(const QByteArray &baCode, qint32 nVersion)
{
    RESULT result = {};
    result.nVersion = nVersion;

    if (!isVersionSupported(nVersion)) {
        result.sError = "this Python version is not known";
        return result;
    }

    const qint32 nMinor = _minor(nVersion);
    READER reader(baCode, nMinor);
    const qint32 nCode = reader.readModule();

    if (nCode < 0) {
        result.sError = reader.error();
        return result;
    }

    LISTER lister(&reader, nMinor);
    lister.add(nCode, QString(), 0);
    result.sModule = _moduleName(reader, nCode);

    QString sBody;
    qint64 nInstructions = 0;

    for (const FUNCTION &function : lister.listFunctions) {
        result.nClasses += function.bClass ? 1 : 0;
        result.nFunctions += (function.nLevel && !function.bClass) ? 1 : 0;
        nInstructions += function.listInstructions.count();

        for (const INSTRUCTION &instruction : function.listInstructions) {
            result.nBad += instruction.bBad ? 1 : 0;
        }

        if (sBody.size() < N_MAX_TEXT) {
            sBody += _functionText(function, N_MAX_TEXT - sBody.size(), &lister.bCut);
        } else {
            lister.bCut = true;
        }
    }

    result.sText = QString("# %1: Python %2 byte code, %3 function(s), %4 class(es)\n")
                       .arg(result.sModule.isEmpty() ? QString("?") : result.sModule, versionToString(nVersion))
                       .arg(result.nFunctions)
                       .arg(result.nClasses) +
                   "# line, >> = jumped to, offset, instruction, value\n" + sBody + (lister.bCut ? "\n# too long, the rest is left out\n" : "");
    result.bReadable = (qint64)result.nBad * 20 <= nInstructions;
    result.sError = result.bReadable ? QString() : "instructions changed or encrypted";

    return result;
}

HelperPyc::RESULT HelperPyc::listingFile(const QByteArray &baFile)
{
    const qint32 nVersion = versionFromMagic(baFile);

    if (!nVersion) {
        RESULT result = {};
        result.sError = "no .pyc file, or a Python version not known";
        return result;
    }

    return listing(baFile.mid(headerSize(nVersion)), nVersion);
}

QList<HelperPyc::FUNCTION> HelperPyc::functions(const QByteArray &baCode, qint32 nVersion, QString *psError)
{
    QString sError = "this Python version is not known";
    QList<FUNCTION> listResult;

    if (isVersionSupported(nVersion)) {
        READER reader(baCode, _minor(nVersion));
        const qint32 nCode = reader.readModule();
        sError = reader.error();

        if (nCode >= 0) {
            LISTER lister(&reader, _minor(nVersion));
            lister.add(nCode, QString(), 0);
            listResult = lister.listFunctions;
        }
    }

    if (psError) {
        *psError = sError;
    }

    return listResult;
}

QString HelperPyc::moduleName(const QByteArray &baCode, qint32 nVersion)
{
    // the layouts differ so much that only the right one can be read to the end
    const QList<qint32> listVersions = isVersionSupported(nVersion) ? QList<qint32>({nVersion}) : QList<qint32>({314, 310, 37});

    for (const qint32 nTry : listVersions) {
        READER reader(baCode, _minor(nTry));
        const qint32 nCode = reader.readModule();

        if (nCode >= 0) {
            return _moduleName(reader, nCode);
        }
    }

    return QString();
}

qint32 HelperPyc::versionFromMagic(const QByteArray &baFile)
{
    if ((baFile.size() < 4) || (baFile.at(2) != '\r') || (baFile.at(3) != '\n')) {
        return 0;
    }

    // of the released versions
    switch (qFromLittleEndian<quint16>(baFile.constData())) {
        case 3379: return 36;
        case 3394: return 37;
        case 3413: return 38;
        case 3425: return 39;
        case 3439: return 310;
        case 3495: return 311;
        case 3531: return 312;
        case 3571: return 313;
        case 3627: return 314;
        default: return 0;
    }
}

qint32 HelperPyc::headerSize(qint32 nVersion)
{
    return (_minor(nVersion) < 7) ? 12 : 16;
}

bool HelperPyc::isVersionSupported(qint32 nVersion)
{
    return ((nVersion >= 36) && (nVersion <= 39)) || ((nVersion >= 310) && (nVersion <= 314));
}

QString HelperPyc::versionToString(qint32 nVersion)
{
    return QString("3.%1").arg(_minor(nVersion));
}
