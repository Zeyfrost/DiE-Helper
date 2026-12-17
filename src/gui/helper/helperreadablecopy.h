// DiE Helper (fork addition): a READING copy with the decoded data strings written over their encoded bytes, so a
// hex view or a disassembler shows "SOFTWARE\Microsoft\..." where the file has XOR'ed bytes. Only single-byte
// transforms (xor / add / rol / rolling xor; same length, NUL kept), never stack strings or .NET strings, and only
// where decoding the bytes in the file again gives exactly the recovered text. The program would decode the text a
// second time when run, so this copy is for reading, not for running.
#ifndef HELPERREADABLECOPY_H
#define HELPERREADABLECOPY_H

#include <QStringList>

#include "helperstrings.h"

class HelperReadableCopy {
public:
    struct RESULT {
        bool bSuccess;
        QString sError;
        qint32 nWritten;   // strings written in place
        QStringList listLog;
    };

    static const qint32 N_MIN_SCORE = 50;  // weaker "strings" are too likely noise to overwrite bytes with

    static RESULT write(const QString &sInput, const QString &sOutput, const QList<HelperStrings::RECORD> &listRecords);
    static RESULT write(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);  // scans first
};

#endif  // HELPERREADABLECOPY_H
