// DiE Helper (fork addition): .NET method bodies as instructions (ECMA-335 partition III). Shared by the string decryption
// (helpercil.cpp) and the debugger checks (helpernetchecks.cpp). Data only: nothing is loaded or run. No GUI code.
#ifndef HELPERIL_H
#define HELPERIL_H

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QSet>
#include <QVector>

#include "helpernetmeta.h"

class HelperIl {
public:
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
    static qint32 operandKind(quint32 nOp);
    static quint32 le32(const QByteArray &baData, qint64 nOffset);
    static bool decode(const QByteArray &baCode, METHOD *pMethod);
    // the body at an RVA (bValid false for none). pnClausesRva: where its exception clauses start, 0 if it has none
    static void read(const HelperNetAssembly &assembly, quint32 nRva, METHOD *pMethod, quint32 *pnClausesRva = nullptr);
};

#endif  // HELPERIL_H
