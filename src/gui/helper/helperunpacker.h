// DiE Helper (fork addition): static unpacking through DiE's own XStaticUnpacker classes
// (UPX, ASPack, FSG, MEW, NsPack, Petite, yC) and repair of renamed/scrambled UPX headers. Never executes anything.
#ifndef HELPERUNPACKER_H
#define HELPERUNPACKER_H

#include <QStringList>

#include "helperdecompressor.h"
#include "xbinary.h"

class HelperUnpacker {
public:
    struct INFO {
        bool bAvailable;          // a built-in static unpacker recognises the file
        XBinary::FT fileType;     // e.g. FT_PE32_UPX
        QString sPacker;          // "UPX", "ASPack", ...
        bool bLooksLikeBrokenUpx; // UPX layout/stub but renamed sections or wiped magic: "Repair UPX header" applies
    };

    struct RESULT {
        bool bSuccess;
        QString sError;
        QStringList listLog;
        QString sSummary;  // one line: what was restored (for the Assistant's step result)
        bool bStillPacked;  // repairUpx: only the header was repaired
    };

    static INFO detect(const QString &sFileName);
    // Writes the unpacked file to sOutput (sInput is only read). UPX goes through unpackUpx (all versions, 5.x included);
    // the other packers through DiE's static unpackers.
    static RESULT unpack(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);
    // UPX decoded by the Helper itself: the compressed stream named by the pack header, its filter, then the original
    // section table, imports, relocations and entry point UPX keeps (DiE's own UPX unpacker does not support UPX 5.x)
    static RESULT unpackUpx(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);
    // "Decompress and rebuild" for a blob the caller chose from HelperDecompressor::scan (the Assistant and Tools ->
    // Decompress): a complete EXE/DLL inside is saved as it is; UPX's stream gets UPX's own finishing; for any other
    // packer the image is rebuilt with the data (entry point = best OEP candidate), the compressed data cleared and
    // the packer's own sections dropped when they are last and unused. bRebuildImports: only for a missing table.
    static RESULT rebuildFromBlob(const QString &sInput, const QString &sOutput, const HelperDecompressor::BLOB &blob, bool bRebuildImports,
                                  XBinary::PDSTRUCT *pPdStruct = nullptr);
    // Restores UPX0/UPX1/UPX2 section names and the "UPX!" magic in a copy, then unpacks it into sOutput.
    // If unpacking still fails, sOutput holds the repaired (still packed) copy, so `upx -d` can be tried on it.
    static RESULT repairUpx(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct = nullptr);

private:
    static RESULT _unpackAs(XBinary::FT fileType, const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct);
    static QString _packerName(XBinary::FT fileType);
};

#endif  // HELPERUNPACKER_H
