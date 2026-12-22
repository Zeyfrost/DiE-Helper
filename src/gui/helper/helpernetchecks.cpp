// DiE Helper (fork addition): debugger, virtual machine and analysis-tool checks in .NET code (see helpernetchecks.h).
#include "helpernetchecks.h"

#include <QHash>
#include <QMap>
#include <QStringList>

#include <algorithm>

#include "helperil.h"
#include "helpernetmeta.h"

static const qint32 N_STEPS_PATH = 400;    // instructions followed on one path from a question
static const qint32 N_STEPS_ALL = 3000;    // and on all its paths
static const qint32 N_SIDE_STEPS = 30;     // instructions of one side of a branch
static const qint32 N_SIDE_CONSTANT = 3;   // instructions after a branch in which a constant is the answer
static const qint32 N_ARGUMENTS_BACK = 12; // instructions before a call searched for its arguments
static const qint32 N_CALLERS_MAX = 32;
static const qint32 N_SITES_MAX = 2000;
static const qint64 N_STEPS_FILE = 20000000;  // instructions followed in the whole file

namespace {

typedef HelperIl::INS INS;
typedef HelperIl::METHOD METHOD;

enum MEANING {
    MEANING_NONE = 0,       // tracked, but what it says is not known
    MEANING_YES = 1,        // non-zero: found
    MEANING_NO = -1,        // zero: found
    MEANING_NOT_NEGATIVE = 2 // IndexOf: 0 or more is found
};

// a value on the stack or in a local
struct VALUE {
    bool bTracked = false;
    qint32 nMeaning = MEANING_NONE;
    bool bName = false;    // a known name, or an array of them
    bool bKnown = false;   // a constant
    qint64 nValue = 0;
};

struct REACTION {
    HelperCodeChecks::REACTION reaction = HelperCodeChecks::REACTION_NONE;
    XADDR nAt = 0;
    QString sHow;
    bool bQuits = false;
};

struct TRACE {
    REACTION reaction;
    bool bReturned = false;
    qint32 nMeaning = MEANING_NONE;
};

struct PATH {
    qint32 nIndex;
    qint32 nSteps;
    QVector<VALUE> listStack;
    QHash<qint32, VALUE> mapLocals;
    qint32 nSide;       // just after a decision: 1 found, -1 not
    qint32 nSideSteps;
};

struct CALLEE {
    QString sName;      // "System.Diagnostics.Debugger::get_IsAttached", "native::IsDebuggerPresent" for P/Invoke
    quint32 nRow = 0;   // a method of this assembly (1-based), 0 if not
    qint32 nArguments = 0;
    bool bReturns = false;
};

class SCANNER {
public:
    SCANNER(HelperNetAssembly *pAssembly, XADDR nImageBase) : m_pAssembly(pAssembly), m_meta(pAssembly->meta()), m_nImageBase(nImageBase)
    {
        for (const HelperNetMeta::ROW &row : m_meta.rows(HelperNetMeta::T_IMPLMAP)) {
            const QPair<qint32, quint32> member = m_meta.coded(HelperNetMeta::C_MEMBERFORWARDED, row.value(1));

            if (member.first == HelperNetMeta::T_METHODDEF) {
                m_mapNative.insert(member.second, m_meta.string(row.value(2)));
            }
        }
    }

    HelperNetChecks::RESULT scan(qint32 nMaxMethods)
    {
        HelperNetChecks::RESULT result = {};
        const qint32 nMethods = qMin(m_meta.rowCount(HelperNetMeta::T_METHODDEF), nMaxMethods);

        // ---- every body once: who calls whom, and lists of names kept in static fields
        qint64 nInstructions = 0;

        for (qint32 i = 0; i < nMethods; i++) {
            METHOD method;

            // in a crafted file every method can have the same large body: more instructions than bytes are not read
            if (nInstructions <= m_pAssembly->data().size()) {
                HelperIl::read(*m_pAssembly, m_meta.rows(HelperNetMeta::T_METHODDEF).at(i).value(0), &method);
                nInstructions += method.listIns.count();
            }

            m_listMethods.append(method);
        }

        for (qint32 i = 0; i < nMethods; i++) {
            const METHOD &method = m_listMethods.at(i);
            QList<HelperCodeChecks::STRING> listNames;

            for (qint32 k = 0; k < method.listIns.count(); k++) {
                const INS &ins = method.listIns.at(k);

                if ((ins.nOp == 0x28) || (ins.nOp == 0x6F)) {
                    const quint32 nRow = _callee(ins).nRow;

                    if (nRow) {
                        m_mapCallers[nRow].append({i, k});
                    }
                } else if (ins.nOp == 0x8D) {
                    listNames.clear();
                } else if (ins.nOp == 0x72) {
                    listNames.append(_names(ins));
                } else if ((ins.nOp == 0x80) && !listNames.isEmpty()) {
                    m_mapFieldNames.insert((quint32)ins.nArg, listNames);
                    listNames.clear();
                }
            }
        }

        // ---- the questions
        for (qint32 i = 0; i < nMethods; i++) {
            const METHOD &method = m_listMethods.at(i);

            for (qint32 k = 0; (k < method.listIns.count()) && (result.listSites.count() < N_SITES_MAX); k++) {
                const INS &ins = method.listIns.at(k);

                if ((ins.nOp == 0x28) || (ins.nOp == 0x6F)) {
                    _question(i, k, _callee(ins), &result);
                } else if (ins.nOp == 0x72) {
                    for (const HelperCodeChecks::STRING &string : _names(ins)) {
                        _name(i, k, string.text, QStringList(string.sText), &result);
                    }
                } else if ((ins.nOp == 0x7E) && m_mapFieldNames.contains((quint32)ins.nArg)) {
                    QMap<qint32, QStringList> mapTexts;

                    for (const HelperCodeChecks::STRING &string : m_mapFieldNames.value((quint32)ins.nArg)) {
                        if (!mapTexts[string.text].contains(string.sText)) {
                            mapTexts[string.text].append(string.sText);
                        }
                    }

                    for (QMap<qint32, QStringList>::const_iterator iter = mapTexts.constBegin(); iter != mapTexts.constEnd(); ++iter) {
                        _name(i, k, (HelperCodeChecks::TEXT)iter.key(), iter.value(), &result);
                    }
                }
            }
        }

        // ---- what runs first: the module initializer (<Module>::.cctor) and the methods it calls
        QSet<XADDR> setFirstMethods;

        for (qint32 i = 0; i < nMethods; i++) {
            if (!_isModuleInitializer(i)) {
                continue;
            }

            setFirstMethods.insert(_address(i, 0));

            for (const INS &ins : m_listMethods.at(i).listIns) {
                const quint32 nRow = ((ins.nOp == 0x28) || (ins.nOp == 0x6F)) ? _callee(ins).nRow : 0;

                if (nRow && ((qint32)nRow <= nMethods)) {
                    setFirstMethods.insert(_address((qint32)nRow - 1, 0));
                }
            }
        }

        for (const HelperCodeChecks::SITE &site : result.listSites) {
            if (setFirstMethods.contains(site.nGroup)) {
                result.setFirst.insert(site.nAddress);
            }
        }

        std::sort(result.listSites.begin(), result.listSites.end(), [](const HelperCodeChecks::SITE &a, const HelperCodeChecks::SITE &b) { return a.nAddress < b.nAddress; });

        return result;
    }

private:
    XADDR _address(qint32 nMethod, qint32 nIndex) const
    {
        const METHOD &method = m_listMethods.at(nMethod);
        return m_nImageBase + method.nCodeRva + ((nIndex < method.listIns.count()) ? method.listIns.at(nIndex).nOffset : 0);
    }

    bool _isModuleInitializer(qint32 nMethod) const
    {
        const QVector<HelperNetMeta::ROW> &listTypes = m_meta.rows(HelperNetMeta::T_TYPEDEF);

        if (listTypes.isEmpty() || (m_meta.string(m_meta.rows(HelperNetMeta::T_METHODDEF).at(nMethod).value(3)) != QString(".cctor"))) {
            return false;
        }

        // the first type is <Module>; its methods end where the next type's start
        const quint32 nEnd = (listTypes.count() > 1) ? listTypes.at(1).value(5) : 0xFFFFFFFF;
        const QVector<HelperNetMeta::ROW> &listPointers = m_meta.rows(HelperNetMeta::T_METHODPTR);

        if (listPointers.isEmpty()) {
            return (quint32)(nMethod + 1) < nEnd;
        }

        for (quint32 n = listTypes.at(0).value(5); (n < nEnd) && (n > 0) && ((qint32)n <= listPointers.count()); n++) {
            if (listPointers.at(n - 1).value(0) == (quint32)(nMethod + 1)) {
                return true;
            }
        }

        return false;
    }

    QList<HelperCodeChecks::STRING> _names(const INS &ins) const
    {
        QList<HelperCodeChecks::STRING> listResult;

        for (const HelperCodeChecks::STRING &string : HelperCodeChecks::namesIn(m_meta.userString((quint32)ins.nArg & 0xFFFFFF))) {
            if ((string.text == HelperCodeChecks::TEXT_VM) || (string.text == HelperCodeChecks::TEXT_TOOL)) {
                listResult.append(string);
            }
        }

        return listResult;
    }

    // number of parameters and whether something is returned, from a method signature
    static void _signature(const QByteArray &baSignature, CALLEE *pCallee)
    {
        if (baSignature.isEmpty()) {
            return;
        }

        const quint8 nFlags = (quint8)baSignature.at(0);
        qint32 nPos = 1;
        quint32 nValue = 0;
        qint32 nHeader = 0;

        if (nFlags & 0x10) {  // generic: the number of its type parameters first
            HelperNetMeta::readCompressed(baSignature, nPos, &nValue, &nHeader);
            nPos += qMax(1, nHeader);
        }

        if (!HelperNetMeta::readCompressed(baSignature, nPos, &nValue, &nHeader)) {
            return;
        }

        nPos += nHeader;
        pCallee->nArguments = (qint32)qMin<quint32>(nValue, 64) + ((nFlags & 0x20) ? 1 : 0);
        pCallee->bReturns = (nPos < baSignature.size()) && ((quint8)baSignature.at(nPos) != 0x01);
    }

    QString _typeName(const QPair<qint32, quint32> &type) const
    {
        if ((type.second == 0) || ((qint32)type.second > m_meta.rowCount(type.first))) {
            return QString();
        }

        if (type.first == HelperNetMeta::T_TYPEREF) {
            const HelperNetMeta::ROW &row = m_meta.rows(HelperNetMeta::T_TYPEREF).at(type.second - 1);
            const QString sNamespace = m_meta.string(row.value(2));
            return (sNamespace.isEmpty() ? QString() : sNamespace + ".") + m_meta.string(row.value(1));
        }

        return (type.first == HelperNetMeta::T_TYPEDEF) ? m_pAssembly->typeName((qint32)type.second - 1) : QString();
    }

    CALLEE _callee(const INS &ins)
    {
        const quint32 nToken = (quint32)ins.nArg;

        if (m_mapCallees.contains(nToken)) {
            return m_mapCallees.value(nToken);
        }

        CALLEE result;
        qint32 nTable = nToken >> 24;
        quint32 nRow = nToken & 0xFFFFFF;

        if ((nTable == 0x2B) && nRow && ((qint32)nRow <= m_meta.rowCount(0x2B))) {
            const QPair<qint32, quint32> method = m_meta.coded(HelperNetMeta::C_METHODDEFORREF, m_meta.rows(0x2B).at(nRow - 1).value(0));
            nTable = method.first;
            nRow = method.second;
        }

        if (nRow && ((nTable == HelperNetMeta::T_METHODDEF) || (nTable == HelperNetMeta::T_MEMBERREF)) && ((qint32)nRow <= m_meta.rowCount(nTable))) {
            const HelperNetMeta::ROW &row = m_meta.rows(nTable).at(nRow - 1);

            if (nTable == HelperNetMeta::T_METHODDEF) {
                result.nRow = nRow;
                result.sName = m_mapNative.contains(nRow) ? QString("native::%1").arg(m_mapNative.value(nRow)) : QString("::%1").arg(m_meta.string(row.value(3)));
                _signature(m_meta.blob(row.value(4)), &result);
            } else {
                result.sName = QString("%1::%2").arg(_typeName(m_meta.coded(HelperNetMeta::C_MEMBERREFPARENT, row.value(0))), m_meta.string(row.value(1)));
                _signature(m_meta.blob(row.value(2)), &result);
            }
        }

        m_mapCallees.insert(nToken, result);

        return result;
    }

    static bool _constant(const INS &ins, qint64 *pnValue)
    {
        if ((ins.nOp >= 0x15) && (ins.nOp <= 0x1E)) {
            *pnValue = (qint64)ins.nOp - 0x16;
            return true;
        }

        if ((ins.nOp == 0x1F) || (ins.nOp == 0x20) || (ins.nOp == 0x21)) {
            *pnValue = ins.nArg;
            return true;
        }

        if (ins.nOp == 0x14) {  // ldnull
            *pnValue = 0;
            return true;
        }

        return false;
    }

    // ---- what a call means for the program
    static bool _quits(const QString &sName)
    {
        static const QSet<QString> setNames = {"System.Environment::Exit",          "System.Environment::FailFast",
                                               "System.Diagnostics.Process::Kill",  "System.Windows.Forms.Application::Exit",
                                               "System.Windows.Forms.Application::ExitThread", "System.Windows.Forms.Form::Close",
                                               "System.Windows.Application::Shutdown",
                                               "Microsoft.VisualBasic.CompilerServices.ProjectData::EndApp",
                                               "native::ExitProcess",               "native::TerminateProcess",
                                               "native::NtTerminateProcess"};
        return setNames.contains(sName);
    }

    static bool _reports(const QString &sName)
    {
        static const QStringList listTypes = {"System.Diagnostics.Debug::", "System.Diagnostics.Trace::", "System.Console::Write", "System.Windows.Forms.MessageBox::", "System.Windows.MessageBox::",
                                              "Microsoft.VisualBasic.Interaction::MsgBox", "System.Diagnostics.EventLog::"};
        static const QSet<QString> setNames = {"System.Diagnostics.Debugger::Break", "System.Diagnostics.Debugger::Launch", "System.Diagnostics.Debugger::Log",
                                               "native::OutputDebugStringA",         "native::OutputDebugStringW",          "native::OutputDebugString",
                                               "native::DebugBreak",                 "native::MessageBox",                  "native::MessageBoxA",
                                               "native::MessageBoxW"};

        for (const QString &sType : listTypes) {
            if (sName.startsWith(sType)) {
                return true;
            }
        }

        return setNames.contains(sName);
    }

    // one side of a branch, up to its next decision; one call into the program itself is followed
    REACTION _side(qint32 nMethod, qint32 nIndex, qint32 nDepth)
    {
        REACTION result;
        const METHOD &method = m_listMethods.at(nMethod);

        for (qint32 i = 0; (i < N_SIDE_STEPS) && (nIndex >= 0) && (nIndex < method.listIns.count()); i++) {
            const INS &ins = method.listIns.at(nIndex);

            auto react = [&](HelperCodeChecks::REACTION reaction, const QString &sHow) {
                if (result.reaction == HelperCodeChecks::REACTION_NONE) {
                    result.reaction = reaction;
                    result.nAt = _address(nMethod, nIndex);
                    result.sHow = sHow;
                }
            };

            if ((ins.nOp == 0x2B) || (ins.nOp == 0x38) || (ins.nOp == 0xDD) || (ins.nOp == 0xDE)) {
                const qint32 nTarget = method.mapAt.value(ins.nOffset + ins.nLength + (qint32)ins.nArg, -1);

                if (nTarget == nIndex) {
                    react(HelperCodeChecks::REACTION_HOSTILE, "hangs");
                    result.bQuits = true;
                    break;
                }

                nIndex = nTarget;
                continue;
            }

            if ((ins.nOp == 0x2A) || (ins.nOp == 0x7A) || ((ins.nOp >= 0x2C) && (ins.nOp <= 0x45)) || (ins.nOp == 0xDC)) {
                break;  // returns, throws, or decides something else
            }

            if ((ins.nOp == 0x28) || (ins.nOp == 0x6F)) {
                const CALLEE callee = _callee(ins);

                if (_quits(callee.sName)) {
                    react(HelperCodeChecks::REACTION_HOSTILE, QString("quits (%1)").arg(callee.sName.section(QString("::"), 1)));
                    result.bQuits = true;
                    break;
                }

                if (_reports(callee.sName)) {
                    react(HelperCodeChecks::REACTION_HELPER, QString("reports it (%1)").arg(callee.sName.section(QString("::"), 1)));
                } else if (callee.nRow && (nDepth == 0) && ((qint32)callee.nRow <= m_listMethods.count())) {
                    const REACTION inner = _side((qint32)callee.nRow - 1, 0, 1);

                    if (inner.reaction != HelperCodeChecks::REACTION_NONE) {
                        react(inner.reaction, inner.sHow);
                    }

                    if (inner.bQuits) {
                        result.bQuits = true;
                        break;
                    }
                }
            }

            nIndex++;
        }

        return result;
    }

    // ---- follows an answer (or a name to the call that compares it) along every path
    TRACE _follow(qint32 nMethod, qint32 nIndex, const VALUE &pushed, qint32 nLocal, bool bMix, bool bMessageCounts)
    {
        TRACE result;
        REACTION helper;
        const METHOD &method = m_listMethods.at(nMethod);
        QSet<QString> setSeen;
        bool bConflict = false;
        qint32 nAll = 0;
        PATH first = {nIndex, 0, {}, {}, 0, 0};

        if (nLocal >= 0) {
            first.mapLocals.insert(nLocal, pushed);
        } else {
            first.listStack.append(pushed);
        }

        QList<PATH> listWork = {first};

        while (!listWork.isEmpty() && (nAll < N_STEPS_ALL) && (m_nSteps < N_STEPS_FILE) && (result.reaction.reaction != HelperCodeChecks::REACTION_HOSTILE)) {
            PATH path = listWork.takeLast();

            while ((path.nIndex >= 0) && (path.nIndex < method.listIns.count()) && (path.nSteps++ < N_STEPS_PATH) && (nAll++ < N_STEPS_ALL)) {
                const INS &ins = method.listIns.at(path.nIndex);
                const quint32 nOp = ins.nOp;
                m_nSteps++;
                QString sState = QString("%1/%2/").arg(path.nIndex).arg(path.nSide);
                bool bAnything = (path.nSide != 0);

                for (const VALUE &value : path.listStack) {
                    bAnything = bAnything || value.bTracked || value.bName;
                    sState += value.bTracked ? QString::number(value.nMeaning) + "," : (value.bName ? QString("n,") : QString("-,"));
                }

                QList<qint32> listLocals = path.mapLocals.keys();
                std::sort(listLocals.begin(), listLocals.end());

                for (qint32 n : listLocals) {
                    const VALUE &value = path.mapLocals[n];

                    if (value.bTracked || value.bName) {
                        bAnything = true;
                        sState += QString("%1=%2;").arg(n).arg(value.bTracked ? QString::number(value.nMeaning) : QString("n"));
                    }
                }

                if (!bAnything || setSeen.contains(sState)) {
                    break;
                }

                setSeen.insert(sState);

                if (path.nSide && (++path.nSideSteps > N_SIDE_CONSTANT)) {
                    path.nSide = 0;
                }

                auto pop = [&]() { return path.listStack.isEmpty() ? VALUE() : path.listStack.takeLast(); };
                auto push = [&](const VALUE &value) { path.listStack.append(value); };
                auto keep = [&](const VALUE &value, qint32 nMeaning) {
                    VALUE changed;
                    changed.bTracked = value.bTracked;
                    changed.nMeaning = nMeaning;
                    return changed;
                };
                auto target = [&]() { return method.mapAt.value(ins.nOffset + ins.nLength + (qint32)ins.nArg, -1); };

                // a yes / no from comparing two values: MEANING of "equal", "greater" or "less"
                auto compared = [&](VALUE a, VALUE b, qint32 nKind) -> VALUE {  // 0 equal, 1 greater, 2 less
                    if (!a.bTracked && b.bTracked) {
                        std::swap(a, b);
                        nKind = (nKind == 1) ? 2 : (nKind == 2) ? 1 : 0;
                    }

                    VALUE answer;
                    answer.bTracked = a.bTracked;

                    if (!a.bTracked || !b.bKnown) {
                        return answer;
                    }

                    if (a.nMeaning == MEANING_NOT_NEGATIVE) {
                        const bool bNegative = ((nKind == 0) && (b.nValue == -1)) || ((nKind == 2) && (b.nValue == 0));
                        answer.nMeaning = bNegative ? MEANING_NO : ((nKind == 1) && (b.nValue == -1)) ? MEANING_YES : MEANING_NONE;
                    } else if ((nKind == 0) && (b.nValue == 0)) {
                        answer.nMeaning = -a.nMeaning;
                    } else if (((nKind == 0) && (b.nValue == 1)) || ((nKind == 1) && (b.nValue == 0))) {
                        answer.nMeaning = a.nMeaning;
                    } else if ((nKind == 2) && (b.nValue == 1)) {
                        answer.nMeaning = -a.nMeaning;
                    }

                    return answer;
                };

                // ---- branches
                bool bBranch = false;
                VALUE condition;

                if ((nOp == 0x2C) || (nOp == 0x39) || (nOp == 0x2D) || (nOp == 0x3A)) {
                    bBranch = true;
                    condition = pop();
                    condition.nMeaning = (condition.nMeaning == MEANING_NOT_NEGATIVE) ? MEANING_NONE : condition.nMeaning;

                    if ((nOp == 0x2C) || (nOp == 0x39)) {
                        condition.nMeaning = -condition.nMeaning;  // taken when zero
                    }
                } else if (((nOp >= 0x2E) && (nOp <= 0x37)) || ((nOp >= 0x3B) && (nOp <= 0x44))) {
                    bBranch = true;
                    const VALUE b = pop();
                    const VALUE a = pop();
                    const quint32 nShort = (nOp >= 0x3B) ? nOp - 0x3B + 0x2E : nOp;

                    switch (nShort) {
                        case 0x2E: condition = compared(a, b, 0); break;                                    // beq
                        case 0x2F: condition = compared(a, b, 2); condition.nMeaning *= -1; break;          // bge: not less
                        case 0x30: condition = compared(a, b, 1); break;                                    // bgt
                        case 0x31: condition = compared(a, b, 1); condition.nMeaning *= -1; break;          // ble: not greater
                        case 0x32: condition = compared(a, b, 2); break;                                    // blt
                        case 0x33: condition = compared(a, b, 0); condition.nMeaning *= -1; break;          // bne.un
                        case 0x34: condition = compared(a, b, 2); condition.nMeaning *= -1; break;
                        case 0x35: condition = compared(a, b, 1); break;
                        case 0x36: condition = compared(a, b, 1); condition.nMeaning *= -1; break;
                        default: condition = compared(a, b, 2); break;
                    }
                }

                if (bBranch) {
                    const qint32 nTaken = target();
                    const qint32 nFound = condition.bTracked ? condition.nMeaning : 0;  // 1: found when taken

                    if (condition.bTracked) {
                        const REACTION taken = _side(nMethod, nTaken, 0);
                        const REACTION fall = _side(nMethod, path.nIndex + 1, 0);
                        const REACTION &yes = (nFound >= 0) ? taken : fall;
                        const REACTION &no = (nFound >= 0) ? fall : taken;
                        const bool bSilent = (yes.reaction == HelperCodeChecks::REACTION_HOSTILE) || (bMessageCounts && yes.bQuits);

                        if ((nFound != 0) && bSilent && !no.bQuits && !((nFound > 0) && _runsInto(method, path.nIndex + 1, nTaken))) {
                            result.reaction = yes;
                            result.reaction.reaction = HelperCodeChecks::REACTION_HOSTILE;

                            if (yes.reaction == HelperCodeChecks::REACTION_HELPER) {
                                result.reaction.sHow = "quits after a message";
                            }

                            break;
                        }

                        if ((yes.reaction == HelperCodeChecks::REACTION_HELPER) && (helper.reaction == HelperCodeChecks::REACTION_NONE)) {
                            helper = yes;
                        }
                    }

                    PATH other = path;
                    other.nIndex = nTaken;
                    other.nSide = nFound;
                    other.nSideSteps = 0;
                    listWork.append(other);
                    path.nSide = -nFound;
                    path.nSideSteps = 0;
                    path.nIndex++;
                    continue;
                }

                if ((nOp == 0x2B) || (nOp == 0x38)) {
                    path.nIndex = target();
                    continue;
                }

                if ((nOp == 0xDD) || (nOp == 0xDE)) {  // leave: out of a try block
                    path.listStack.clear();
                    path.nIndex = target();
                    continue;
                }

                if (nOp == 0x2A) {
                    const VALUE value = pop();

                    if (value.bTracked && (value.nMeaning != MEANING_NONE) && !bConflict) {
                        bConflict = result.bReturned && (result.nMeaning != value.nMeaning);
                        result.bReturned = !bConflict;
                        result.nMeaning = value.nMeaning;
                    }

                    break;
                }

                if ((nOp == 0x7A) || (nOp == 0x45) || (nOp == 0xDC) || (nOp == 0xFE1A)) {
                    break;
                }

                // ---- values
                qint64 nConstant = 0;
                qint32 nLocalIndex = -1;

                if ((nOp >= 0x06) && (nOp <= 0x09)) {
                    nLocalIndex = nOp - 0x06;
                } else if ((nOp == 0x11) || (nOp == 0xFE0C)) {
                    nLocalIndex = (qint32)ins.nArg;
                }

                qint32 nStore = -1;

                if ((nOp >= 0x0A) && (nOp <= 0x0D)) {
                    nStore = nOp - 0x0A;
                } else if ((nOp == 0x13) || (nOp == 0xFE0E)) {
                    nStore = (qint32)ins.nArg;
                }

                if (_constant(ins, &nConstant)) {
                    VALUE value;
                    value.bKnown = true;
                    value.nValue = nConstant;

                    if (path.nSide) {  // "if (attached) return true;"
                        value.bTracked = true;
                        value.nMeaning = nConstant ? path.nSide : -path.nSide;
                    }

                    push(value);
                } else if (nLocalIndex != -1) {
                    push(path.mapLocals.value(nLocalIndex));
                } else if (nStore != -1) {
                    path.mapLocals.insert(nStore, pop());
                } else if (nOp == 0x25) {
                    const VALUE value = pop();
                    push(value);
                    push(value);
                } else if (nOp == 0x26) {
                    pop();
                } else if ((nOp == 0xFE01) || (nOp == 0xFE02) || (nOp == 0xFE03) || (nOp == 0xFE04) || (nOp == 0xFE05)) {
                    const VALUE b = pop();
                    const VALUE a = pop();
                    push(compared(a, b, (nOp == 0xFE01) ? 0 : (nOp <= 0xFE03) ? 1 : 2));
                } else if (((nOp >= 0x58) && (nOp <= 0x64)) || ((nOp >= 0xD6) && (nOp <= 0xDB))) {
                    const VALUE b = pop();
                    const VALUE a = pop();
                    const VALUE &answer = a.bTracked ? a : b;
                    const VALUE &other = a.bTracked ? b : a;
                    const bool bMixes = (nOp == 0x58) || (nOp == 0x59) || (nOp == 0x61);  // add, sub, xor

                    if (bMix && bMixes && answer.bTracked && (answer.nMeaning != MEANING_NONE) && !other.bTracked && !other.bKnown && (helper.reaction == HelperCodeChecks::REACTION_NONE) &&
                        _insideLoop(method, path.nIndex)) {
                        result.reaction = {HelperCodeChecks::REACTION_HOSTILE, _address(nMethod, path.nIndex), "mixes the answer into data", false};
                        break;
                    }

                    VALUE value;
                    value.bTracked = answer.bTracked;

                    if ((nOp == 0x5F) || (nOp == 0x60)) {  // and, or: the one meaning that is known
                        value.nMeaning = (a.bTracked && b.bTracked && (a.nMeaning != b.nMeaning)) ? ((a.nMeaning == 0) ? b.nMeaning : (b.nMeaning == 0) ? a.nMeaning : 0) : answer.nMeaning;
                    } else if ((nOp == 0x61) && other.bKnown && (other.nValue == 1)) {
                        value.nMeaning = -answer.nMeaning;
                    }

                    value.nMeaning = (value.nMeaning == MEANING_NOT_NEGATIVE) || (value.nMeaning == -MEANING_NOT_NEGATIVE) ? MEANING_NONE : value.nMeaning;
                    push(value);
                } else if (((nOp >= 0x67) && (nOp <= 0x6E)) || (nOp == 0x76) || ((nOp >= 0x82) && (nOp <= 0x8C)) || ((nOp >= 0xB3) && (nOp <= 0xBA)) || ((nOp >= 0xD1) && (nOp <= 0xD5)) ||
                           (nOp == 0xE0) || (nOp == 0x8E) || (nOp == 0x74) || (nOp == 0x75) || (nOp == 0xA5)) {
                    // conversions, boxing, an array's length: the same meaning
                    VALUE value = pop();
                    value.bName = value.bName && (nOp != 0x8E);
                    push(value);
                } else if ((nOp == 0x65) || (nOp == 0x66)) {
                    const VALUE value = pop();
                    push(keep(value, (nOp == 0x65) && (value.nMeaning != MEANING_NOT_NEGATIVE) ? value.nMeaning : MEANING_NONE));
                } else if ((nOp >= 0x90 && nOp <= 0x9A) || (nOp == 0xA3) || (nOp == 0x8F)) {  // an element: a name out of a list
                    pop();
                    const VALUE array = pop();
                    VALUE value;
                    value.bName = array.bName;
                    push(value);
                } else if (((nOp >= 0x9B) && (nOp <= 0xA2)) || (nOp == 0xA4)) {  // into an array: "dup; index; name; stelem"
                    const VALUE value = pop();
                    pop();
                    pop();

                    if (value.bName) {
                        VALUE array = pop();
                        array.bName = true;
                        push(array);
                    }
                } else if ((nOp == 0x28) || (nOp == 0x6F) || (nOp == 0x73)) {
                    const CALLEE callee = _callee(ins);
                    const qint32 nArguments = callee.nArguments - ((nOp == 0x73) && (callee.nArguments > 0) ? 1 : 0);
                    QList<VALUE> listArguments;

                    for (qint32 i = 0; i < nArguments; i++) {
                        listArguments.prepend(pop());
                    }

                    if ((nOp == 0x73) || callee.bReturns) {
                        push(_returned(callee, listArguments));
                    }
                } else if (nOp == 0x7E) {  // a static field; IntPtr.Zero is a constant
                    VALUE value;
                    value.bKnown = _isZeroField((quint32)ins.nArg);
                    push(value);
                } else {
                    // everything else by its stack effect only
                    static const QHash<quint32, QPair<qint32, qint32>> mapEffects = {
                        {0x02, {0, 1}}, {0x03, {0, 1}}, {0x04, {0, 1}}, {0x05, {0, 1}}, {0x0E, {0, 1}}, {0x0F, {0, 1}}, {0x10, {1, 0}},   {0x12, {0, 1}},   {0x22, {0, 1}},
                        {0x23, {0, 1}}, {0x51, {2, 0}}, {0x52, {2, 0}}, {0x53, {2, 0}}, {0x54, {2, 0}}, {0x55, {2, 0}}, {0x56, {2, 0}},   {0x57, {2, 0}},   {0x70, {2, 0}},
                        {0x71, {1, 1}}, {0x72, {0, 1}}, {0x79, {1, 1}}, {0x7B, {1, 1}}, {0x7C, {1, 1}}, {0x7D, {2, 0}}, {0x7F, {0, 1}},   {0x80, {1, 0}},   {0x81, {2, 0}},
                        {0x8D, {1, 1}}, {0xD0, {0, 1}}, {0xDF, {2, 0}}, {0xFE06, {0, 1}}, {0xFE07, {1, 1}}, {0xFE09, {0, 1}}, {0xFE0A, {0, 1}}, {0xFE0B, {1, 0}}, {0xFE0D, {0, 1}},
                        {0xFE0F, {1, 1}}, {0xFE15, {1, 0}}, {0xFE1C, {0, 1}}};
                    const QPair<qint32, qint32> effect = ((nOp >= 0x46) && (nOp <= 0x50)) ? QPair<qint32, qint32>(1, 1) : mapEffects.value(nOp, {0, 0});

                    for (qint32 i = 0; i < effect.first; i++) {
                        pop();
                    }

                    for (qint32 i = 0; i < effect.second; i++) {
                        push(VALUE());
                    }
                }

                path.nIndex++;
            }
        }

        if (result.reaction.reaction == HelperCodeChecks::REACTION_NONE) {
            result.reaction = helper;
        }

        return result;
    }

    // the code after a branch has no other way than into its target: both sides end the same way
    static bool _runsInto(const METHOD &method, qint32 nFrom, qint32 nTo)
    {
        for (qint32 i = nFrom; i < nTo; i++) {
            const INS &ins = method.listIns.at(i);

            if ((ins.nOp == 0x2A) || (ins.nOp == 0x7A) || (ins.nOp == 0x45)) {
                return false;
            }

            if (((ins.nOp >= 0x2B) && (ins.nOp <= 0x44)) || (ins.nOp == 0xDD) || (ins.nOp == 0xDE)) {
                const qint32 nTarget = method.mapAt.value(ins.nOffset + ins.nLength + (qint32)ins.nArg, -1);

                if ((nTarget < nFrom) || (nTarget > nTo)) {
                    return false;  // another way out
                }
            }
        }

        return (nFrom < nTo);
    }

    static bool _insideLoop(const METHOD &method, qint32 nIndex)
    {
        const qint32 nOffset = method.listIns.at(nIndex).nOffset;

        for (qint32 i = nIndex; i < method.listIns.count(); i++) {
            const INS &ins = method.listIns.at(i);

            if ((ins.nOp >= 0x2B) && (ins.nOp <= 0x44) && (ins.nOffset + ins.nLength + (qint32)ins.nArg <= nOffset)) {
                return true;
            }
        }

        return false;
    }

    bool _isZeroField(quint32 nToken) const
    {
        const quint32 nRow = nToken & 0xFFFFFF;

        if (((nToken >> 24) != HelperNetMeta::T_MEMBERREF) || !nRow || ((qint32)nRow > m_meta.rowCount(HelperNetMeta::T_MEMBERREF))) {
            return false;
        }

        return (m_meta.string(m_meta.rows(HelperNetMeta::T_MEMBERREF).at(nRow - 1).value(1)) == QString("Zero"));
    }

    // the value a call returns: the answer passed through, or the result of comparing a known name
    static VALUE _returned(const CALLEE &callee, const QList<VALUE> &listArguments)
    {
        VALUE result;
        const QString sMethod = callee.sName.section(QString("::"), 1);
        bool bName = false;
        const VALUE *pAnswer = nullptr;
        const VALUE *pOther = nullptr;

        for (const VALUE &value : listArguments) {
            bName = bName || value.bName;

            if (value.bTracked && !value.bKnown) {
                pAnswer = &value;
            } else {
                pOther = &value;
            }
        }

        if (bName) {
            static const QSet<QString> setFound = {"Contains",  "Equals", "op_Equality", "StartsWith",  "EndsWith",   "Exists",          "GetProcessesByName", "OpenSubKey",
                                                   "IsMatch",   "Any",    "FindWindow",  "FindWindowA", "FindWindowW", "GetModuleHandle", "GetModuleHandleA",   "GetModuleHandleW",
                                                   "Intersect", "LoadLibrary"};
            static const QSet<QString> setSame = {"CompareString", "Compare", "CompareTo", "CompareOrdinal", "op_Inequality"};
            static const QSet<QString> setStill = {"ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant", "Trim", "Concat", "Format", "Combine", "ToArray", "ToList", "Replace"};

            if (setFound.contains(sMethod) || setSame.contains(sMethod) || sMethod.startsWith(QString("IndexOf"))) {
                result.bTracked = true;
                result.nMeaning = setFound.contains(sMethod) ? MEANING_YES : (setSame.contains(sMethod) ? MEANING_NO : MEANING_NOT_NEGATIVE);
            } else {
                result.bName = setStill.contains(sMethod);
            }
        } else if (pAnswer && pOther && pOther->bKnown && (pOther->nValue == 0) && ((sMethod == QString("op_Equality")) || (sMethod == QString("op_Inequality")))) {
            result.bTracked = true;
            result.nMeaning = (sMethod == QString("op_Equality")) ? -pAnswer->nMeaning : pAnswer->nMeaning;  // IntPtr compared with Zero
        }

        return result;
    }

    // ---- the sites
    HelperCodeChecks::SITE _site(qint32 nMethod, qint32 nIndex, HelperCodeChecks::KIND kind, const QString &sWhat, HelperCodeChecks::WAY way, bool bDistinctive) const
    {
        HelperCodeChecks::SITE site = {};
        site.kind = kind;
        site.nAddress = _address(nMethod, nIndex);
        site.nGroup = _address(nMethod, 0);
        site.nOffset = m_pAssembly->rvaToOffset((quint32)(site.nAddress - m_nImageBase));
        site.sWhat = sWhat;
        site.way = way;
        site.bDistinctive = bDistinctive;
        site.nProtect = -1;
        return site;
    }

    // the answer in this method, and through a getter in the methods that call it
    void _trace(qint32 nMethod, qint32 nIndex, const VALUE &pushed, qint32 nLocal, bool bMix, bool bMessageCounts, HelperCodeChecks::SITE *pSite)
    {
        TRACE trace = _follow(nMethod, nIndex, pushed, nLocal, bMix, bMessageCounts);

        if (trace.bReturned && (trace.reaction.reaction == HelperCodeChecks::REACTION_NONE)) {
            const QList<QPair<qint32, qint32>> listCallers = m_mapCallers.value((quint32)(nMethod + 1));

            for (qint32 i = 0; (i < qMin<qint32>(listCallers.count(), N_CALLERS_MAX)) && (trace.reaction.reaction != HelperCodeChecks::REACTION_HOSTILE); i++) {
                VALUE value;
                value.bTracked = true;
                value.nMeaning = trace.nMeaning;
                const TRACE caller = _follow(listCallers.at(i).first, listCallers.at(i).second + 1, value, -1, bMix, bMessageCounts);

                if (caller.reaction.reaction != HelperCodeChecks::REACTION_NONE) {
                    trace.reaction = caller.reaction;
                }
            }
        }

        pSite->reaction = trace.reaction.reaction;
        pSite->nReaction = trace.reaction.nAt;
        pSite->sReaction = trace.reaction.sHow;
    }

    void _question(qint32 nMethod, qint32 nIndex, const CALLEE &callee, HelperNetChecks::RESULT *pResult)
    {
        const METHOD &method = m_listMethods.at(nMethod);
        QString sWhat;
        HelperCodeChecks::WAY way = HelperCodeChecks::WAY_API;
        bool bDistinctive = false;
        bool bOutput = false;
        VALUE value;
        value.bTracked = true;
        value.nMeaning = MEANING_YES;

        if (callee.sName == QString("System.Diagnostics.Debugger::get_IsAttached")) {
            sWhat = "Debugger.IsAttached";
        } else if (callee.sName == QString("System.Diagnostics.Debugger::IsLogging")) {
            sWhat = "Debugger.IsLogging";
        } else if (callee.sName == QString("native::IsDebuggerPresent")) {
            sWhat = "IsDebuggerPresent";
        } else if (callee.sName == QString("native::CheckRemoteDebuggerPresent")) {
            sWhat = "CheckRemoteDebuggerPresent";
            bOutput = true;
        } else if ((callee.sName == QString("native::NtQueryInformationProcess")) || (callee.sName == QString("native::NtSetInformationThread"))) {
            // the class is the constant before the output variable (the first constant of the call)
            const bool bThread = callee.sName.endsWith(QString("Thread"));
            qint64 nClass = -1;

            for (qint32 k = nIndex - 1; (k >= 0) && (k >= nIndex - N_ARGUMENTS_BACK); k--) {
                const quint32 nOp = method.listIns.at(k).nOp;
                qint64 nValue = 0;

                if ((nOp == 0x28) || (nOp == 0x6F)) {
                    if (_callee(method.listIns.at(k)).nArguments == 0) {
                        continue;  // IntPtr.Size, IntPtr.Zero
                    }

                    break;  // the process handle: the arguments before it belong to other calls
                }

                if (_constant(method.listIns.at(k), &nValue) && (method.listIns.at(k).nOp != 0x14)) {
                    nClass = nValue;
                }
            }

            if (bThread ? (nClass != 0x11) : ((nClass != 7) && (nClass != 0x1E) && (nClass != 0x1F))) {
                return;
            }

            const QString sClass = bThread ? QString("ThreadHideFromDebugger") : (nClass == 7) ? QString("ProcessDebugPort") : (nClass == 0x1E) ? QString("ProcessDebugObjectHandle") : QString("ProcessDebugFlags");
            sWhat = QString("%1(%2)").arg(callee.sName.section(QString("::"), 1), sClass);
            bDistinctive = (nClass != 7);
            way = bDistinctive ? HelperCodeChecks::WAY_NONE : HelperCodeChecks::WAY_PORT;
            value.nMeaning = (nClass == 0x1F) ? MEANING_NO : MEANING_YES;
            bOutput = !bThread;
        } else {
            return;
        }

        HelperCodeChecks::SITE site = _site(nMethod, nIndex, HelperCodeChecks::KIND_DEBUGGER_API, sWhat, way, bDistinctive);
        qint32 nLocal = -1;

        for (qint32 k = nIndex - 1; bOutput && (nLocal == -1) && (k >= 0) && (k >= nIndex - N_ARGUMENTS_BACK); k--) {
            const INS &ins = method.listIns.at(k);
            nLocal = ((ins.nOp == 0x12) || (ins.nOp == 0xFE0D)) ? (qint32)ins.nArg : -1;
        }

        if (!bOutput || (nLocal != -1)) {
            _trace(nMethod, nIndex + 1, value, nLocal, true, false, &site);
        }

        pResult->listSites.append(site);
    }

    void _name(qint32 nMethod, qint32 nIndex, HelperCodeChecks::TEXT text, const QStringList &listNames, HelperNetChecks::RESULT *pResult)
    {
        const bool bTool = (text == HelperCodeChecks::TEXT_TOOL);
        const QString sNames = "\"" + listNames.join(QString("\", \"")) + "\"";
        HelperCodeChecks::SITE site = _site(nMethod, nIndex, bTool ? HelperCodeChecks::KIND_TOOL : HelperCodeChecks::KIND_VM,
                                            QString("%1 name%2 %3").arg(bTool ? QString("tool") : QString("VM"), (listNames.count() > 1) ? QString("s") : QString(), sNames),
                                            HelperCodeChecks::WAY_NONE, false);
        VALUE value;
        value.bName = true;
        _trace(nMethod, nIndex + 1, value, -1, false, true, &site);

        // a name that only sits in a text or a list says nothing: listed only when something is done with it
        if (site.reaction != HelperCodeChecks::REACTION_NONE) {
            pResult->listSites.append(site);
        }
    }

    HelperNetAssembly *m_pAssembly;
    const HelperNetMeta &m_meta;
    XADDR m_nImageBase;
    QList<METHOD> m_listMethods;
    qint64 m_nSteps = 0;
    QHash<quint32, QString> m_mapNative;                                // method row -> the DLL function it stands for
    QHash<quint32, QList<QPair<qint32, qint32>>> m_mapCallers;          // method row -> (method, instruction)
    QHash<quint32, QList<HelperCodeChecks::STRING>> m_mapFieldNames;    // static field token -> the known names stored in it
    QHash<quint32, CALLEE> m_mapCallees;
};

}  // namespace

HelperNetChecks::RESULT HelperNetChecks::find(const QString &sFileName, XADDR nImageBase, qint32 nMaxMethods)
{
    RESULT result = {};
    HelperNetAssembly assembly;
    QString sError;

    if (!assembly.load(sFileName, &sError)) {
        return result;
    }

    SCANNER scanner(&assembly, nImageBase);
    result = scanner.scan(nMaxMethods);
    static const QSet<QString> setStandard = {"#~", "#-", "#Strings", "#US", "#GUID", "#Blob", "#Pdb", "#JTD"};
    result.bOrdinaryStreams = true;

    for (const QString &sName : assembly.meta().streamNames()) {
        result.bOrdinaryStreams = result.bOrdinaryStreams && setStandard.contains(sName);
    }

    return result;
}
