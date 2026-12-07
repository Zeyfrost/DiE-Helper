// DiE Helper (fork addition): .NET string decryption. A small CIL interpreter runs an obfuscator's string decryptor
// (a static method of the assembly) on the constant arguments found at each call site, together with the static
// constructors it depends on, on a whitelist of base-library methods (String, StringBuilder, Encoding, Convert,
// Array, Buffer, BitConverter, RuntimeHelpers.InitializeArray, Math, MemoryStream). Each site it can evaluate is
// replaced by `ldstr "text"` (or the constant) plus nops in a COPY; anything else stops the evaluation and the site
// stays as it was. Interpreting is not running: the assembly is never loaded by .NET, no native code, no platform
// call, no file / network / reflection access is modelled.
// Port of the managed part of vmpeel's layers/cil.py (https://github.com/EGKrb/vmpeel, MIT by permission of its author).
// No GUI code; safe on a worker thread.
#ifndef HELPERCIL_H
#define HELPERCIL_H

#include <QCoreApplication>
#include <QList>
#include <QMap>
#include <QStringList>

#include "xbinary.h"

class HelperCil {
    Q_DECLARE_TR_FUNCTIONS(HelperCil)

public:
    struct SITE {
        QString sMethod;      // "Namespace.Type::Method" the site is in
        qint32 nOffset;       // IL offset of the site in that method
        QString sDecryptor;   // the method called ("Type::Method"), or "Type::field[3]" for a string table
        QString sKind;        // "string", "i4", "r8", ...
        QString sText;        // the decrypted text (strings) or the value (numbers)
    };

    struct RESULT {
        bool bSuccess;        // a copy was written (at least one site replaced)
        QString sError;       // also set when nothing was found (bSuccess false, listSites empty)
        qint32 nCandidates;   // call sites that looked like decryptions
        qint32 nFailed;       // candidates the interpreter could not evaluate (they stay as calls)
        QList<SITE> listSites;
        QStringList listFailed;  // "method @offset: reason", capped
        QStringList listLog;
    };

    static RESULT decryptStrings(const QString &sFileName, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);

    // A quick count for the evidence: calls that pass constants to a method that looks like a string decryptor (the
    // same test decryptStrings uses), nothing evaluated. String-table reads are not counted (normal programs have them).
    struct SCAN {
        bool bIsValid;
        bool bCapped;                  // more methods than nMaxMethods: the count is a lower bound
        qint32 nSites;
        QStringList listDecryptors;    // in order of first use
        QMap<QString, qint32> mapDecryptors;  // decryptor -> calls
    };

    static SCAN scanDecryptorCalls(const QString &sFileName, qint32 nMaxMethods = 50000);

    // the #US strings some method body loads with ldstr (after decryption the decryptors' old arguments stay in the heap
    // unused); pbValid false if the file could not be read
    static QStringList usedUserStrings(const QString &sFileName, bool *pbValid = nullptr);
};

#endif  // HELPERCIL_H
