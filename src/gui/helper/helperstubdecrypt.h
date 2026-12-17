// DiE Helper (fork addition): static decryption of code encrypted by a simple loop at the entry point (a byte-wise
// xor / add / sub / rol / ror with a constant key over a range, then a jump to the original entry point). The loop is
// only disassembled: its key, range and target are read and the transform is reversed in a COPY, whose entry point
// becomes the original one. Nothing is executed or emulated. No GUI code; safe on a worker thread.
#ifndef HELPERSTUBDECRYPT_H
#define HELPERSTUBDECRYPT_H

#include <QCoreApplication>
#include <QStringList>

#include "xbinary.h"

class HelperStubDecrypt {
    Q_DECLARE_TR_FUNCTIONS(HelperStubDecrypt)

public:
    struct RESULT {
        bool bSuccess;
        QString sError;
        QString sTransform;    // "xor 0xA5"
        quint32 nRegionRVA;
        quint32 nRegionSize;
        quint32 nOepRVA;
        bool bLoaderRemoved;   // the packer's loader section was last and unused: dropped
        QStringList listLog;
    };

    static RESULT decrypt(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPERSTUBDECRYPT_H
