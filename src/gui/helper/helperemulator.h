// DiE Helper (fork addition): computes a program's own decryption routines on paper. A small x86 / x64 calculator reads the
// machine code and works on a copy of the program's bytes in a memory of its own: the program is never started, no instruction
// of it reaches the processor, and a call to Windows or a library is only skipped. No GUI code; safe on a worker thread.
//
// What it follows: a function with a loop that mixes bytes and stores them (or such a loop itself), with the constants its
// caller hands over. Whatever is not known (input, results of other functions) stops the calculation.
#ifndef HELPEREMULATOR_H
#define HELPEREMULATOR_H

#include <QByteArray>
#include <QList>

#include "xbinary.h"

class HelperEmulator {
public:
    // a loaded part of the file
    struct AREA {
        XADDR nAddress;
        qint64 nOffset;       // in the file
        QByteArray baData;
        qint64 nVirtualSize;  // zeros follow the data up to here
        bool bCode;
    };

    // bytes a routine wrote, in one piece
    struct OUTPUT {
        XADDR nAddress;     // the call (or the loop) that produced them
        QByteArray baData;
        QByteArray baCopied;  // 1: the byte was only copied from another place, 0: it was computed
    };

    static QList<OUTPUT> decrypt(const QList<AREA> &listAreas, bool bIs64, bool bLinux, XBinary::PDSTRUCT *pPdStruct = nullptr);
};

#endif  // HELPEREMULATOR_H