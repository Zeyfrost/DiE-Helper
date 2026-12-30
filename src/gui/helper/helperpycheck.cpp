// DiE Helper (fork addition): compares decompiled Python source with its byte code (see helperpycheck.h).
#include "helperpycheck.h"

#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include "helperpyc.h"

static const qint32 N_MAX_DIFFERENCES = 50;

// the source with the contents of texts and comments blanked: what is left is code. Line breaks stay
static QString _codeOnly(const QString &sSource)
{
    QString sResult = sSource;
    const qsizetype nSize = sSource.size();
    qsizetype i = 0;

    while (i < nSize) {
        const QChar c = sSource.at(i);

        if (c == '#') {
            while ((i < nSize) && (sSource.at(i) != '\n')) {
                sResult[i++] = ' ';
            }
        } else if ((c == '\'') || (c == '"')) {
            const bool bTriple = (i + 2 < nSize) && (sSource.at(i + 1) == c) && (sSource.at(i + 2) == c);
            const qsizetype nQuotes = bTriple ? 3 : 1;
            i += nQuotes;

            while (i < nSize) {
                if ((sSource.at(i) == '\\') && (i + 1 < nSize)) {
                    sResult[i] = ' ';
                    sResult[i + 1] = (sSource.at(i + 1) == '\n') ? '\n' : ' ';
                    i += 2;
                    continue;
                }

                if (sSource.at(i) == c && (!bTriple || ((i + 2 < nSize) && (sSource.at(i + 1) == c) && (sSource.at(i + 2) == c)))) {
                    i += nQuotes;
                    break;
                }

                if (sSource.at(i) == '\n') {
                    if (!bTriple) {
                        break;  // not closed: do not swallow the rest
                    }
                } else {
                    sResult[i] = ' ';
                }

                i++;
            }
        } else {
            i++;
        }
    }

    return sResult;
}

namespace {

// a piece of the source, and what is in it
struct BLOCK {
    QString sText;
    QString sCode;
    QMap<QString, qint32> mapWords;  // of the text: names inside f-strings count
    QSet<QString> stNumbers;
    QMap<QString, qint32> mapKeywords;
};

}  // namespace

static BLOCK _makeBlock(const QString &sText, const QString &sCode)
{
    static const QRegularExpression regExpWord("[^\\W\\d]\\w*", QRegularExpression::UseUnicodePropertiesOption);
    static const QRegularExpression regExpNumber("(?<![\\w.])(0[xX][0-9a-fA-F]+|\\d+)(?![\\w.])");
    BLOCK result = {};
    result.sText = sText;
    result.sCode = sCode;

    for (auto it = regExpWord.globalMatch(sText); it.hasNext();) {
        result.mapWords[it.next().captured()]++;
    }

    for (auto it = regExpWord.globalMatch(sCode); it.hasNext();) {
        result.mapKeywords[it.next().captured()]++;
    }

    for (auto it = regExpNumber.globalMatch(sText); it.hasNext();) {
        const QString sNumber = it.next().captured();
        bool bOk = false;
        const qulonglong nValue = sNumber.toULongLong(&bOk, sNumber.startsWith("0x", Qt::CaseInsensitive) ? 16 : 10);
        result.stNumbers.insert(bOk ? QString::number(nValue) : sNumber);
    }

    return result;
}

// "def name" number nIndex with its body: up to the next line that is not indented deeper
static bool _findFunction(const QString &sSource, const QString &sCode, const QString &sName, qint32 nIndex, BLOCK *pBlock)
{
    const QRegularExpression regExp(QString("^([ \\t]*)(?:async[ \\t]+)?def[ \\t]+%1\\b").arg(QRegularExpression::escape(sName)),
                                    QRegularExpression::MultilineOption | QRegularExpression::UseUnicodePropertiesOption);
    QRegularExpressionMatchIterator it = regExp.globalMatch(sCode);

    for (qint32 i = 0; it.hasNext(); i++) {
        const QRegularExpressionMatch match = it.next();

        if (i != nIndex) {
            continue;
        }

        const qsizetype nIndent = match.captured(1).size();
        const qsizetype nStart = match.capturedStart();
        qsizetype nLine = sCode.indexOf(':', match.capturedEnd());  // the arguments may take several lines
        qint32 nDepth = 0;

        for (qsizetype n = match.capturedEnd(); n < sCode.size(); n++) {
            const QChar c = sCode.at(n);
            nDepth += ((c == '(') || (c == '[') || (c == '{')) ? 1 : (((c == ')') || (c == ']') || (c == '}')) ? -1 : 0);

            if ((c == ':') && (nDepth <= 0)) {
                nLine = n;
                break;
            }
        }

        qsizetype nEnd = sCode.size();
        nLine = (nLine < 0) ? -1 : sCode.indexOf('\n', nLine);

        while (nLine >= 0) {
            const qsizetype nBegin = nLine + 1;
            nLine = sCode.indexOf('\n', nBegin);
            const QStringView sLine = QStringView(sCode).mid(nBegin, (nLine < 0) ? -1 : (nLine - nBegin));
            qsizetype nSpaces = 0;

            while ((nSpaces < sLine.size()) && sLine.at(nSpaces).isSpace()) {
                nSpaces++;
            }

            if ((nSpaces < sLine.size()) && (nSpaces <= nIndent)) {
                nEnd = nBegin;
                break;
            }
        }

        *pBlock = _makeBlock(sSource.mid(nStart, nEnd - nStart), sCode.mid(nStart, nEnd - nStart));
        return true;
    }

    return false;
}

static bool _isDunder(const QString &sName)
{
    return sName.startsWith("__") && sName.endsWith("__");
}

// one function (or the module, a class body) against its piece of the source
static void _compare(const HelperPyc::FUNCTION &function, const BLOCK &block, QStringList *pListResult)
{
    static const QRegularExpression regExpName("[^\\W\\d]\\w*", QRegularExpression::UseUnicodePropertiesOption);
    static const QRegularExpression regExpNumber("^-?\\d{1,18}$");
    const QString sWhere = (function.sName == "<module>") ? QString("module") : (function.sPath + (function.bClass ? QString() : QString("()")));
    const QList<HelperPyc::INSTRUCTION> &listCode = function.listInstructions;
    QStringList listNames;
    QStringList listValues;
    QSet<qint32> stForLoops;
    QSet<qint32> stLoops;
    // the source lines each one is on: the compiler repeats code (finally, ends of loops), but keeps its line
    QSet<qint32> stFor;
    QSet<qint32> stExcept;
    QSet<qint32> stWith;
    QSet<qint32> stRaise;
    QSet<qint32> stAssert;
    QSet<qint32> stReturn;
    QMap<QString, QSet<qint32>> mapNames;
    qint32 nLine = -1;
    qint32 nExtended = -1;  // where the EXTENDED_ARG before an instruction starts: jumps lead there
    QSet<QString> stRestored;  // comprehensions give their variable its old value back: more uses than in the source
    bool bHandlers = false;    // error handlers are at the end and jump back to where the program goes on: no loops
    bool bWait = false;  // yield from, await: they jump back too

    for (qsizetype i = 0; i < listCode.count(); i++) {
        const HelperPyc::INSTRUCTION &instruction = listCode.at(i);
        const QString &sName = instruction.sName;
        const QString sNext = (i + 1 < listCode.count()) ? listCode.at(i + 1).sName : QString();
        const QString sNextValue = (i + 1 < listCode.count()) ? listCode.at(i + 1).sValue : QString();
        const QString sAfter = (i + 2 < listCode.count()) ? listCode.at(i + 2).sName : QString();
        const QString sBefore = (i > 0) ? listCode.at(i - 1).sName : QString();
        nLine = (instruction.nLine >= 0) ? instruction.nLine : nLine;

        if (sName == "EXTENDED_ARG") {
            nExtended = (nExtended < 0) ? instruction.nOffset : nExtended;
            continue;
        }

        const qint32 nStart = (nExtended >= 0) ? nExtended : instruction.nOffset;
        nExtended = -1;

        if (sName.contains("FOR_ITER") || (sName == "GET_ANEXT")) {
            stFor.insert(nLine);
            stForLoops.insert(nStart);
            stForLoops.insert(instruction.nOffset);
        } else if (sName == "SEND") {
            bWait = true;
        } else if (sName == "CHECK_EXC_MATCH" || sName == "CHECK_EG_MATCH" || sName == "JUMP_IF_NOT_EXC_MATCH" || ((sName == "COMPARE_OP") && instruction.sValue.contains("exception"))) {
            stExcept.insert(nLine);
        } else if ((sName == "BEFORE_WITH") || (sName == "SETUP_WITH") || (sName == "BEFORE_ASYNC_WITH") || ((sName == "LOAD_SPECIAL") && instruction.sValue.contains("enter"))) {
            stWith.insert(nLine);
        } else if (sName == "RAISE_VARARGS") {
            stRaise.insert(nLine);
        } else if ((sName == "LOAD_ASSERTION_ERROR") || ((sName == "LOAD_COMMON_CONSTANT") && instruction.sValue.contains("Assertion"))) {
            stAssert.insert(nLine);
        }

        bHandlers = bHandlers || (sName == "PUSH_EXC_INFO");

        if ((instruction.nTarget >= 0) && (instruction.nTarget <= instruction.nOffset) && !sName.contains("NO_INTERRUPT") && !bHandlers) {
            stLoops.insert(instruction.nTarget);
        }

        if (!function.bClass && !function.sName.startsWith('<')) {
            const QString sResult = (i > 0) ? listCode.at(i - 1).sValue : QString();

            // after a finally block the return is there once for each way through the block
            const bool bAfterCleanup = (sBefore == "RETURN_VALUE") || (sBefore == "POP_TOP") || sBefore.contains("JUMP") || (sBefore == "NOP");

            if (((sName == "RETURN_VALUE") && !bAfterCleanup && !((sBefore == "LOAD_CONST") && (sResult == "None"))) || ((sName == "RETURN_CONST") && (instruction.sValue != "None"))) {
                stReturn.insert(nLine);
            }
        }

        // "except ... as error" ends with error = None, del error: the compiler's own
        if (sName == "LOAD_FAST_AND_CLEAR") {
            stRestored.insert(instruction.sValue);
        }

        // super() without arguments takes them by itself
        if ((sNext == "LOAD_SUPER_ATTR") && sName.startsWith("LOAD_FAST")) {
            continue;
        }

        if (sName.startsWith("DELETE_") || (sName.startsWith("STORE_") && (sBefore == "LOAD_CONST") && sNext.startsWith("DELETE_") && (sNextValue == instruction.sValue))) {
            continue;
        }

        const bool bName = (sName.startsWith("LOAD_") || sName.startsWith("STORE_") || sName.startsWith("DELETE_") || sName.startsWith("IMPORT_")) &&
                           (sName.contains("NAME") || sName.contains("GLOBAL") || sName.contains("ATTR") || sName.contains("METHOD") || sName.contains("DEREF") || sName.contains("_FAST") ||
                            sName.contains("IMPORT_FROM"));

        if (bName) {
            for (auto it = regExpName.globalMatch(instruction.sValue); it.hasNext();) {
                QString sText = it.next().captured();

                // _Class__name is written as __name in the source
                if (sText.startsWith('_') && !sText.startsWith("__") && (sText.indexOf("__", 1) > 0) && !block.mapWords.contains(sText)) {
                    sText = sText.mid(sText.indexOf("__", 1));
                }

                if (!_isDunder(sText) && (sText != "NULL")) {
                    mapNames[sText].insert(nLine);
                }
            }
        } else if ((sName == "LOAD_CONST") || (sName == "RETURN_CONST") || (sName == "LOAD_SMALL_INT")) {
            const QString &sValue = instruction.sValue;

            // the compiler's own: import levels, the names of functions and classes, line numbers
            if ((sNext == "IMPORT_NAME") || (sAfter == "IMPORT_NAME") || (sNext == "MAKE_FUNCTION") || ((sNext == "STORE_NAME") && _isDunder(sNextValue) && (sNextValue != "__version__"))) {
                continue;
            }

            if (regExpNumber.match(sValue).hasMatch()) {
                const bool bNegative = sValue.startsWith('-');
                const QString sNumber = bNegative ? sValue.mid(1) : sValue;

                if (!block.stNumbers.contains(sNumber) || (bNegative && !block.sText.contains(QRegularExpression(QString("[-~]\\s*(0[xX][0-9a-fA-F]+|%1\\b)").arg(sNumber))))) {
                    listValues.append(sValue);
                }
            } else if ((sValue.size() > 2) && (sValue.startsWith('\'') || sValue.startsWith('"')) && sValue.endsWith(sValue.at(0))) {
                const QString sText = sValue.mid(1, sValue.size() - 2);

                // (escapes, f-string braces and shortened texts look different in the source)
                // ("return" is the key of a function's result type)
                if ((sText != "return") && !sText.contains('\\') && !sText.contains('{') && !sText.contains('}') && !sText.contains("...") && !sText.contains(QChar(0x2026)) && !sText.contains('\'') &&
                    !sText.contains('"') && !block.sText.contains(sText)) {
                    listValues.append(sValue.left(40));
                }
            }
        }
    }

    auto add = [&](const QString &sText) {
        if (pListResult->count() < N_MAX_DIFFERENCES) {
            pListResult->append(sWhere + ": " + sText);
        }
    };

    auto keyword = [&](const char *pszWord) { return block.mapKeywords.value(QString::fromLatin1(pszWord)); };

    QStringList listFewer;

    for (auto it = mapNames.constBegin(); it != mapNames.constEnd(); ++it) {
        const qint32 nWords = block.mapWords.value(it.key());

        if (nWords == 0) {
            listNames.append(it.key());
        } else if ((nWords < it.value().count()) && !stRestored.contains(it.key())) {
            listFewer.append(it.key());
        }
    }

    if (!listNames.isEmpty()) {
        add(QString("%1 missing").arg(QStringList(listNames.mid(0, 5)).join(", ")));
    }

    if (!listFewer.isEmpty()) {
        add(QString("%1 used less often than in the byte code").arg(QStringList(listFewer.mid(0, 5)).join(", ")));
    }

    if (!listValues.isEmpty()) {
        listValues.removeDuplicates();
        add(QString("value %1 missing").arg(QStringList(listValues.mid(0, 5)).join(", ")));
    }

    const bool bWhile = !(stLoops - stForLoops).isEmpty() && !bWait;

    static const QRegularExpression regExpFormatted("\\b[rR]?[fFtT][rR]?['\"]");
    const qint32 nForWords = block.sText.contains(regExpFormatted) ? block.mapWords.value("for") : keyword("for");  // f"{... for ...}"

    if ((stFor.count() > nForWords) || (bWhile && (keyword("while") == 0))) {
        add(QString("a loop is missing"));
    }

    if (stExcept.count() > keyword("except")) {
        add(QString("an error handler (except) is missing"));
    }

    // one with statement can have several parts, on a line each
    static const QRegularExpression regExpParts("^[ \\t]*(?:async[ \\t]+)?with\\b[^\\n]*,", QRegularExpression::MultilineOption);

    if ((stWith.count() > keyword("with")) && ((keyword("with") == 0) || !block.sCode.contains(regExpParts))) {
        add(QString("a with statement is missing"));
    }

    if (stRaise.count() > keyword("raise") + keyword("assert")) {
        add(QString("a raise is missing"));
    }

    if (stAssert.count() > keyword("assert") + keyword("AssertionError")) {
        add(QString("an assert is missing"));
    }

    if (stReturn.count() > keyword("return")) {
        add(QString("a return is missing"));
    }

    if ((keyword("continue") + keyword("break") > 0) && (keyword("for") + keyword("while") == 0)) {
        add(QString("continue or break without a loop"));
    }
}

QStringList HelperPyCheck::differences(const QByteArray &baFile, const QString &sSource)
{
    QStringList listResult;
    const qint32 nVersion = HelperPyc::versionFromMagic(baFile);
    QString sError;
    const QList<HelperPyc::FUNCTION> listFunctions = nVersion ? HelperPyc::functions(baFile.mid(HelperPyc::headerSize(nVersion)), nVersion, &sError) : QList<HelperPyc::FUNCTION>();

    if (listFunctions.isEmpty()) {
        return {QString("not compared: the byte code cannot be read")};
    }

    const QString sCode = _codeOnly(sSource);
    const BLOCK module = _makeBlock(sSource, sCode);
    QMap<QString, qint32> mapSeen;
    QMap<QString, qint32> mapPaths;

    for (const HelperPyc::FUNCTION &function : listFunctions) {
        mapPaths[function.sPath]++;
    }

    // what no person writes: the decompiler lost track there
    static const QRegularExpression regExpNonsense("\\bNone\\s*\\(|\\bwith\\s+None\\b|\\bif\\s+not\\s+None\\b|<NODE|<EXCEPTION|\\?\\?\\?");

    if (sCode.contains(regExpNonsense)) {
        listResult.append(QString("module: broken code (%1)").arg(regExpNonsense.match(sCode).captured()));
    }

    for (const HelperPyc::FUNCTION &function : listFunctions) {
        if (function.sName.startsWith('<')) {
            _compare(function, module, &listResult);  // the module itself, lambdas, comprehensions
            continue;
        }

        if (function.bClass) {
            if (!sCode.contains(QRegularExpression(QString("\\bclass[ \\t]+%1\\b").arg(QRegularExpression::escape(function.sName)), QRegularExpression::UseUnicodePropertiesOption))) {
                listResult.append(QString("class %1 is missing").arg(function.sPath));
            }

            _compare(function, module, &listResult);
            continue;
        }

        BLOCK block = {};
        const QString sKey = function.sName;

        if (_findFunction(sSource, sCode, function.sName, mapSeen[sKey]++, &block)) {
            QStringList listFunction;
            _compare(function, block, &listFunction);

            for (qint32 i = 0; !listFunction.isEmpty() && (mapPaths.value(function.sPath) > 1) && (i < 100) && _findFunction(sSource, sCode, function.sName, i, &block); i++) {
                QStringList listOther;
                _compare(function, block, &listOther);
                listFunction = listOther.isEmpty() ? listOther : listFunction;
            }

            listResult.append(listFunction.mid(0, qMax((qsizetype)0, N_MAX_DIFFERENCES - listResult.count())));
        } else if ((listResult.count() < N_MAX_DIFFERENCES) && !function.sPath.contains("<generic parameters") &&
                   !sCode.contains(QRegularExpression(QString("\\btype[ \\t]+%1\\b").arg(QRegularExpression::escape(function.sName))))) {
            // (Python 3.12: "type Name = ..." and type parameters are small functions in the byte code)
            listResult.append(QString("%1() is missing").arg(function.sPath));
        }
    }

    return listResult;
}
