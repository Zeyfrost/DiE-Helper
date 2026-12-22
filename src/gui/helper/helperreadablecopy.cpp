// DiE Helper (fork addition): the reading copy with decoded data strings in place (see helperreadablecopy.h).
#include "helperreadablecopy.h"

#include <QFile>
#include <QRegularExpression>
#include <functional>

#include "xpe.h"

// the transform of a record's method, applied to one encoded byte at position i of the string
static bool _decoder(const QString &sMethod, std::function<quint8(quint8, qint32)> *pDecode)
{
    static const QRegularExpression regExp("^(xor rolling|xor|add|rol) (0x[0-9A-Fa-f]+|\\d+)$");
    QRegularExpressionMatch match = regExp.match(sMethod);

    if (!match.hasMatch()) {
        return false;  // stack strings, .NET #US, anything else: not a same-length byte transform in the data
    }

    QString sKind = match.captured(1);
    bool bOk = false;
    QString sKey = match.captured(2);
    quint32 nKey = sKey.startsWith("0x") ? sKey.mid(2).toUInt(&bOk, 16) : sKey.toUInt(&bOk, 10);

    if (!bOk) {
        return false;
    }

    if (sKind == "xor") {
        *pDecode = [nKey](quint8 b, qint32) { return (quint8)(b ^ nKey); };
    } else if (sKind == "xor rolling") {
        *pDecode = [nKey](quint8 b, qint32 i) { return (quint8)(b ^ ((nKey + i) & 0xFF)); };
    } else if (sKind == "add") {
        *pDecode = [nKey](quint8 b, qint32) { return (quint8)((b + nKey) & 0xFF); };
    } else {
        quint32 nBits = nKey & 7;
        *pDecode = [nBits](quint8 b, qint32) { return (quint8)(nBits ? ((b << nBits) | (b >> (8 - nBits))) : b); };
    }

    return true;
}

HelperReadableCopy::RESULT HelperReadableCopy::write(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    HelperStrings::RESULT strings = HelperStrings::recover(sInput, pPdStruct);

    if (!strings.bIsValid) {
        RESULT result = {};
        result.sError = strings.sError;
        return result;
    }

    return write(sInput, sOutput, strings.listRecords);
}

HelperReadableCopy::RESULT HelperReadableCopy::write(const QString &sInput, const QString &sOutput, const QList<HelperStrings::RECORD> &listRecords)
{
    RESULT result = {};
    QFile fileIn(sInput);

    if (!fileIn.open(QIODevice::ReadOnly)) {
        result.sError = QString("Cannot open %1").arg(sInput);
        return result;
    }

    QByteArray baFile = fileIn.readAll();
    fileIn.close();

    // only bytes inside a section's raw data (never headers or overlay)
    QList<QPair<qint64, qint64>> listRanges;
    {
        QFile file(sInput);

        if (file.open(QIODevice::ReadOnly)) {
            XPE pe(&file);

            if (pe.isValid()) {
                for (const XPE_DEF::IMAGE_SECTION_HEADER &section : pe.getSectionHeaders()) {
                    listRanges.append(qMakePair((qint64)section.PointerToRawData, (qint64)section.PointerToRawData + section.SizeOfRawData));
                }
            }
        }
    }

    qint32 nChecked = 0;

    for (const HelperStrings::RECORD &record : listRecords) {
        std::function<quint8(quint8, qint32)> decode;

        if ((record.nScore < N_MIN_SCORE) || !_decoder(record.sMethod, &decode)) {
            continue;
        }

        QByteArray baText = record.sString.toLatin1();
        qint64 nOffset = record.nOffset;
        bool bInside = false;

        for (const QPair<qint64, qint64> &range : listRanges) {
            bInside = bInside || ((nOffset >= range.first) && (nOffset + baText.size() <= range.second));
        }

        if (!bInside || baText.isEmpty() || (QString::fromLatin1(baText) != record.sString)) {
            continue;
        }

        nChecked++;

        // decoding the file's bytes again must give exactly the text; otherwise nothing is written for this record
        bool bSame = true;

        for (qint32 i = 0; bSame && (i < baText.size()); i++) {
            bSame = (decode((quint8)baFile.at(nOffset + i), i) == (quint8)baText.at(i));
        }

        if (!bSame) {
            result.listLog.append(QString("Skipped at 0x%1: the bytes there do not decode to \"%2\"").arg(nOffset, 0, 16).arg(record.sString.left(40)));
            continue;
        }

        baFile.replace(nOffset, baText.size(), baText);
        result.nWritten++;
        result.listLog.append(QString("0x%1 (%2): %3").arg(nOffset, 0, 16).arg(record.sMethod, record.sString.left(80)));
    }

    if (result.nWritten == 0) {
        result.sError = nChecked ? QString("None of the decoded strings could be confirmed in the file's bytes")
                                 : QString("No encoded data strings (xor / add / rol) to write back");
        return result;
    }

    QFile fileOut(sOutput);

    if (!fileOut.open(QIODevice::WriteOnly) || (fileOut.write(baFile) != baFile.size()) || !fileOut.flush()) {
        result.sError = QString("Cannot write %1").arg(sOutput);
        return result;
    }

    fileOut.close();

    if (fileOut.open(QIODevice::ReadWrite)) {
        XPE pe(&fileOut);

        if (pe.isValid()) {
            pe.fixCheckSum();
        }
    }

    result.bSuccess = true;
    result.listLog.prepend(QString("%1 decoded string(s) written in place (same length, for reading only: the program would decode them again)").arg(result.nWritten));

    return result;
}
