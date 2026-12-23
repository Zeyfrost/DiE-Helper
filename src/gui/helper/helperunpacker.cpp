// DiE Helper (fork addition): static unpacking through DiE's own XStaticUnpacker classes
// (UPX, ASPack, FSG, MEW, NsPack, Petite, yC) and repair of renamed/scrambled UPX headers. Never executes anything.
#include "helperunpacker.h"

#include <QtEndian>

#include <QDir>
#include <QFile>
#include <QSet>
#include <QTemporaryDir>
#include <cstring>

#include "helperdecompressor.h"
#include "helperfiles.h"
#include "helperoepfinder.h"
#include "helperpeimage.h"
#include "helperrebuild.h"
#include "helperupx.h"
#include "xarchives.h"
#include "xformats.h"
#include "xpe.h"

static const XBinary::FT g_listUnpackerTypes[] = {XBinary::FT_PE32_UPX,    XBinary::FT_PE64_UPX,    XBinary::FT_PE32_ASPACK, XBinary::FT_PE32_FSG,
                                                  XBinary::FT_PE32_MEW,    XBinary::FT_PE32_NSPACK, XBinary::FT_PE32_PETITE, XBinary::FT_PE32_YODA};

QString HelperUnpacker::_packerName(XBinary::FT fileType)
{
    switch (fileType) {
        case XBinary::FT_PE32_UPX:
        case XBinary::FT_PE64_UPX: return QString("UPX");
        case XBinary::FT_PE32_ASPACK: return QString("ASPack");
        case XBinary::FT_PE32_FSG: return QString("FSG");
        case XBinary::FT_PE32_MEW: return QString("MEW");
        case XBinary::FT_PE32_NSPACK: return QString("NsPack");
        case XBinary::FT_PE32_PETITE: return QString("Petite");
        case XBinary::FT_PE32_YODA: return QString("yC (yoda's Crypter)");
        default: return XBinary::fileTypeIdToString(fileType);
    }
}

HelperUnpacker::INFO HelperUnpacker::detect(const QString &sFileName)
{
    INFO result = {};
    result.fileType = XBinary::FT_UNKNOWN;

    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return result;
    }

    QSet<XBinary::FT> stTypes = XFormats::getFileTypes(&file, XBinary::FT_FLAG_EXECUTABLES | XBinary::FT_FLAG_STATICUNPACKERS);

    for (XBinary::FT fileType : g_listUnpackerTypes) {
        if (stTypes.contains(fileType)) {
            result.bAvailable = true;
            result.fileType = fileType;
            result.sPacker = _packerName(fileType);
            break;
        }
    }

    if (!result.bAvailable) {
        // UPX whose section names / magic were tampered with: virtual-only first section + RWX EP section +
        // the classic UPX entry stubs. DiE's stock signature usually still says "UPX (modified)".
        XPE pe(&file);

        if (pe.isValid() && !pe.isNETPresent()) {
            QList<XPE_DEF::IMAGE_SECTION_HEADER> listSections = pe.getSectionHeaders();

            if (listSections.count() >= 2 && listSections.at(0).SizeOfRawData == 0 && listSections.at(0).Misc.VirtualSize > 0) {
                // stock UPX stubs: x86 EXE, x64 EXE, x86 DLL, x64 DLL prologues (same as db/PE/packer_UPX.2.sg)
                bool bStub = pe.compareEntryPoint("60BE........8DBE") || pe.compareEntryPoint("53565755488D35") || pe.compareEntryPoint("807C2408") ||
                             pe.compareEntryPoint("48894C2408");
                const HelperUpx::PACKINFO packInfo = HelperUpx::readPackHeader(sFileName);
                result.bLooksLikeBrokenUpx = bStub || packInfo.bMagicChanged;

                // the header is fine, DiE only lists the file under another type (a PyInstaller program whose starter
                // is packed): ordinary UPX, nothing to repair
                if (bStub && packInfo.bIsValid && !packInfo.bMagicChanged) {
                    result.bLooksLikeBrokenUpx = false;
                    result.bAvailable = true;
                    result.fileType = pe.is64() ? XBinary::FT_PE64_UPX : XBinary::FT_PE32_UPX;
                    result.sPacker = _packerName(result.fileType);
                }
            }
        }
    }

    file.close();

    return result;
}

HelperUnpacker::RESULT HelperUnpacker::_unpackAs(XBinary::FT fileType, const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};

    QFile fileIn(sInput);

    if (!fileIn.open(QIODevice::ReadOnly)) {
        result.sError = QString("Cannot open %1").arg(sInput);
        return result;
    }

    if (HelperFiles::isSameFile(sInput, sOutput)) {
        result.sError = QString("The original file is never overwritten");
        return result;
    }

    QFile fileOut(sOutput);

    if (!fileOut.open(QIODevice::ReadWrite | QIODevice::Truncate)) {
        result.sError = QString("Cannot create %1").arg(sOutput);
        return result;
    }

    XBinary *pUnpacker = XFormats::createClass(fileType, &fileIn);

    if (!pUnpacker) {
        result.sError = QString("No static unpacker available for %1 in this build").arg(_packerName(fileType));
        fileOut.remove();
        return result;
    }

    result.listLog.append(QString("Static unpacker: %1 (%2), recognised: %3").arg(_packerName(fileType), XBinary::fileTypeIdToString(fileType), pUnpacker->isValid(pPdStruct) ? "yes" : "no"));

    // 1) XUPX implements unpack(); 2) the other classes go through the generic single-stream archive API
    bool bOK = pUnpacker->unpack(&fileOut, pPdStruct);
    result.listLog.append(QString("unpack(): %1").arg(bOK ? "ok" : "failed"));

    if (!bOK) {
        fileOut.resize(0);
        fileOut.seek(0);
        bOK = pUnpacker->unpackSingleStream(&fileOut, pUnpacker->getDefaultUnpackProperties(), pPdStruct);
        result.listLog.append(QString("unpackSingleStream(): %1").arg(bOK ? "ok" : "failed"));
    }

    delete pUnpacker;

    qint64 nOutSize = fileOut.size();
    fileOut.close();
    fileIn.close();

    if (!bOK || (nOutSize == 0)) {
        // 3) exactly what DiE's own "Unpack" button does: XArchives::decompressToFolder into a temp folder
        QTemporaryDir tempDir;

        if (tempDir.isValid() && XArchives::decompressToFolder(sInput, tempDir.path(), QMap<XBinary::UNPACK_PROP, QVariant>(), pPdStruct)) {
            QFileInfoList listFiles = QDir(tempDir.path()).entryInfoList(QDir::Files, QDir::Size);
            result.listLog.append(QString("decompressToFolder(): %1 file(s)").arg(listFiles.count()));

            if (!listFiles.isEmpty()) {
                QFile::remove(sOutput);
                bOK = QFile::copy(listFiles.first().absoluteFilePath(), sOutput);
                nOutSize = QFileInfo(sOutput).size();
            }
        } else {
            result.listLog.append(QString("decompressToFolder(): failed"));
        }
    }

    if (bOK && (nOutSize > 0)) {
        result.bSuccess = true;
        result.listLog.append(QString("Unpacked %1 -> %2 (%3 bytes)").arg(sInput, sOutput).arg(nOutSize));
    } else {
        result.sError = QString("%1 unpacker could not unpack this file (unsupported version or modified stub)").arg(_packerName(fileType));
        QFile::remove(sOutput);
    }

    return result;
}

HelperUnpacker::RESULT HelperUnpacker::unpack(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    INFO info = detect(sInput);

    if (!info.bAvailable) {
        RESULT result = {};
        result.sError = info.bLooksLikeBrokenUpx ? QString("Looks like UPX with a tampered header: use \"Repair UPX header\"")
                                                 : QString("No built-in static unpacker recognises this file (supported: UPX, ASPack, FSG, MEW, NsPack, Petite, yC)");
        return result;
    }

    if (info.sPacker.startsWith("UPX")) {
        // the Helper's own decoder handles every version (5.x too); DiE's unpacker stays for layouts it does not recognise
        RESULT result = unpackUpx(sInput, sOutput, pPdStruct);

        if (!result.bSuccess) {
            RESULT resultDie = _unpackAs(info.fileType, sInput, sOutput, pPdStruct);
            resultDie.listLog.prepend(QString("Helper decoder: %1").arg(result.sError));

            if (resultDie.bSuccess) {
                return resultDie;
            }

            result.listLog += resultDie.listLog;
        }

        return result;
    }

    return _unpackAs(info.fileType, sInput, sOutput, pPdStruct);
}

// The stream decoded from what the pack header says (method, sizes): it starts where the section with the entry point
// has its data. For files whose entry code was changed, where the search has nothing to go by
static bool _decodeByPackHeader(const QString &sInput, const HelperUpx::PACKINFO &packInfo, HelperDecompressor::BLOB *pBlob)
{
    QFile file(sInput);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    XPE pe(&file);
    const QList<XPE_DEF::IMAGE_SECTION_HEADER> listSections = pe.isValid() ? pe.getSectionHeaders() : QList<XPE_DEF::IMAGE_SECTION_HEADER>();
    const qint32 nSection = listSections.isEmpty() ? -1 : pe.getEntryPointSection();

    if ((nSection < 0) || (nSection >= listSections.count()) || (packInfo.nCompressedSize < 16)) {
        return false;
    }

    pBlob->nOffset = listSections.at(nSection).PointerToRawData;
    pBlob->nCompressedSize = packInfo.nCompressedSize;
    QByteArray baStream = pe.read_array(pBlob->nOffset, packInfo.nCompressedSize);

    if (baStream.size() != (qsizetype)packInfo.nCompressedSize) {
        return false;
    }

    if (packInfo.nMethod == 14) {
        // UPX's two property bytes (lc + lp and pb, lp and lc) as the usual header, with the size
        const quint8 nLcLp = (quint8)baStream.at(0) >> 3;
        const quint8 nPb = (quint8)baStream.at(0) & 7;
        const quint8 nLp = (quint8)baStream.at(1) >> 4;
        const quint8 nLc = (quint8)baStream.at(1) & 15;

        if ((nLc > 8) || (nLp > 4) || (nPb > 4) || (nLcLp != nLc + nLp)) {
            return false;
        }

        QByteArray baHeader(13, '\0');
        baHeader[0] = (char)((nPb * 5 + nLp) * 9 + nLc);
        baHeader[4] = 0x10;  // a dictionary of 256 MiB: the decoder takes no more than the size
        qToLittleEndian<quint64>(packInfo.nUncompressedSize, baHeader.data() + 5);
        baStream = baHeader + baStream.mid(2);
        pBlob->algo = HelperDecompressor::ALGO_LZMA;
    } else if ((packInfo.nMethod >= 2) && (packInfo.nMethod <= 10)) {
        static const HelperDecompressor::ALGO algos[] = {HelperDecompressor::ALGO_NRV2B, HelperDecompressor::ALGO_NRV2D, HelperDecompressor::ALGO_NRV2E};
        pBlob->algo = algos[(packInfo.nMethod - 2) / 3];
    } else {
        pBlob->algo = HelperDecompressor::ALGO_DEFLATE;
    }

    return HelperDecompressor::decompress(pBlob->algo, baStream, &pBlob->baData, packInfo.nUncompressedSize) &&
           (pBlob->baData.size() == (qsizetype)packInfo.nUncompressedSize);
}

HelperUnpacker::RESULT HelperUnpacker::unpackUpx(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    HelperUpx::PACKINFO packInfo = HelperUpx::readPackHeader(sInput);

    if (!packInfo.bIsValid) {
        result.sError = QString("No UPX pack header (\"UPX!\") in the file");
        return result;
    }

    // the compressed stream: the one whose decompressed size is the pack header's u_len
    HelperDecompressor::RESULT scan = HelperDecompressor::scan(sInput, pPdStruct);
    qint32 nStream = -1;

    for (qint32 i = 0; i < scan.listBlobs.count(); i++) {
        if ((qint64)packInfo.nUncompressedSize == scan.listBlobs.at(i).baData.size()) {
            nStream = i;
            break;
        }
    }

    HelperDecompressor::BLOB blob = {};

    if (nStream != -1) {
        blob = scan.listBlobs.at(nStream);
    } else if (!_decodeByPackHeader(sInput, packInfo, &blob)) {
        result.sError = QString("UPX's compressed stream (%1 bytes once decompressed) was not found; the method may not be supported").arg(packInfo.nUncompressedSize);
        result.listLog = scan.listLog.mid(0, 20);
        return result;
    }

    if (HelperUpx::getOriginalEntryPoint(blob.baData) <= 0) {
        result.sError = QString("The stream does not end with UPX's stored headers; the format may not be supported");
        return result;
    }

    return rebuildFromBlob(sInput, sOutput, blob, false, pPdStruct);
}

static QString _clearLeftoverStream(const QString &sInput, qint64 nOffset, qint64 nSize, const QString &sOutput)
{
    // the packer's code no longer runs (the entry point is the original one), so its compressed data is dead weight;
    // left in place it would still look "packed" and be decompressed again as a fake second layer
    if ((nOffset < 0) || (nSize < 64)) {
        return QString();
    }

    QFile fileIn(sInput);

    if (!fileIn.open(QIODevice::ReadOnly) || !fileIn.seek(nOffset)) {
        return QString();
    }

    QByteArray baStream = fileIn.read(nSize);
    fileIn.close();

    QFile fileOut(sOutput);

    if ((baStream.size() != nSize) || !fileOut.open(QIODevice::ReadWrite)) {
        return QString();
    }

    // the rebuild moved the sections around: find the same bytes again (only if they occur exactly once)
    QByteArray baAll = fileOut.readAll();
    qint64 nFound = baAll.indexOf(baStream);

    if ((nFound < 0) || (baAll.indexOf(baStream, nFound + 1) >= 0)) {
        return QString();
    }

    fileOut.seek(nFound);
    fileOut.write(QByteArray((qsizetype)nSize, '\0'));

    XPE pe(&fileOut);

    if (pe.isValid()) {
        pe.fixCheckSum();
    }

    fileOut.close();

    return QString("Cleared the leftover compressed data (%1 bytes at offset 0x%2): the packer's code no longer runs, so nothing reads it").arg(nSize).arg(nFound, 0, 16);
}

HelperUnpacker::RESULT HelperUnpacker::rebuildFromBlob(const QString &sInput, const QString &sOutput, const HelperDecompressor::BLOB &blob, bool bRebuildImports,
                                                       XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};
    QString sAlgo = HelperDecompressor::algoToString(blob.algo);

    // a complete EXE/DLL inside (droppers, "packers" that compress the whole file): that file IS the result
    if (blob.baData.startsWith("MZ") && blob.sDetails.contains("PE image")) {
        QFile file(sOutput);

        if (file.open(QIODevice::WriteOnly) && (file.write(blob.baData) == blob.baData.size()) && file.flush()) {
            result.bSuccess = true;
            result.sSummary = QString("The compressed data is a complete EXE/DLL (%1, %2 bytes); saved it as the result").arg(sAlgo).arg(blob.baData.size());
        } else {
            result.sError = QString("Cannot write %1").arg(sOutput);
        }

        return result;
    }

    // the input's layout
    quint64 nImageBase = 0;
    QList<XPE_DEF::IMAGE_SECTION_HEADER> listSections;
    quint32 nEntryPoint = 0;
    {
        QFile file(sInput);

        if (!file.open(QIODevice::ReadOnly)) {
            result.sError = QString("Cannot open %1").arg(sInput);
            return result;
        }

        XPE pe(&file);

        if (!pe.isValid()) {
            result.sError = QString("Not a PE file");
            return result;
        }

        nImageBase = pe.getOptionalHeader_ImageBase();
        listSections = pe.getSectionHeaders();
        nEntryPoint = pe.getOptionalHeader_AddressOfEntryPoint();
    }

    // the rebuild's target: the first section without raw data (UPX0 and the like), else the first section
    qint64 nTargetRVA = listSections.isEmpty() ? -1 : listSections.first().VirtualAddress;
    bool bEmptySection = false;  // UPX decompresses into one (UPX0)

    for (const XPE_DEF::IMAGE_SECTION_HEADER &section : listSections) {
        if ((section.SizeOfRawData == 0) && (section.Misc.VirtualSize > 0)) {
            nTargetRVA = section.VirtualAddress;
            bEmptySection = true;
            break;
        }
    }

    // UPX: the stream whose size is the pack header's u_len, ending with UPX's stored headers
    QByteArray baData = blob.baData;
    HelperUpx::PACKINFO packInfo = HelperUpx::readPackHeader(sInput);
    QList<HelperUpx::ORIGINAL_SECTION> listOriginalSections;
    QStringList listUpxLog;
    bool bUpx = packInfo.bIsValid && ((qint64)packInfo.nUncompressedSize == baData.size()) && bEmptySection &&
                HelperUpx::unfilter(&baData, nTargetRVA, packInfo, &listOriginalSections, &listUpxLog);

    HelperOepFinder::RESULT oep = HelperOepFinder::find(sInput, pPdStruct);
    qint64 nOepRVA = oep.listCandidates.isEmpty() ? -1 : oep.listCandidates.first().nRVA;

    HelperRebuild::OPTIONS options = {};
    options.nOEP = (nOepRVA >= 0) ? (XADDR)(nImageBase + nOepRVA) : 0;  // for UPX the stored entry point wins later
    options.nTargetRVA = bEmptySection ? nTargetRVA : -1;  // the section found above, also when an empty 0/0 one comes first
    options.bRebuildImports = bRebuildImports && !bUpx;  // UPX's own packed import list is restored instead
    options.bFixChecksum = true;
    options.bRestoreCharacteristics = true;

    HelperRebuild::RESULT rebuild = HelperRebuild::rebuildWithBlob(sInput, sOutput, baData, options, pPdStruct);
    result.listLog.append(QString("Entry point: %1").arg((nOepRVA >= 0) ? QString("0x%1 (%2)").arg(options.nOEP, 0, 16).arg(oep.listCandidates.first().sRule)
                                                                           : QString("unchanged (no candidate)")));
    result.listLog.append(listUpxLog);
    result.listLog.append(rebuild.listLog);

    if (!rebuild.bSuccess) {
        result.sError = rebuild.sError;
        QFile::remove(sOutput);
        return result;
    }

    if (bUpx) {
        HelperUpx::finishRebuiltFile(sOutput, sInput, baData, nTargetRVA, listOriginalSections, &result.listLog);
        result.sSummary = QString("%1 stream at 0x%2 decompressed (%3 -> %4 bytes); imports, relocations, section table and entry point restored")
                              .arg(sAlgo)
                              .arg(blob.nOffset, 0, 16)
                              .arg(blob.nCompressedSize)
                              .arg(blob.baData.size());
    } else {
        QString sCleared = _clearLeftoverStream(sInput, blob.nOffset, blob.nCompressedSize, sOutput);

        if (!sCleared.isEmpty()) {
            result.listLog.append(sCleared);
        }

        // the packer's own sections: the one that held the compressed data and the one with its entry point (the
        // loader), never one the data was written into
        QSet<quint32> stPackerSections;

        for (const XPE_DEF::IMAGE_SECTION_HEADER &section : listSections) {
            quint32 nStart = section.VirtualAddress;
            quint32 nEnd = nStart + qMax<quint32>(section.Misc.VirtualSize, section.SizeOfRawData);
            bool bHeldBlob = section.SizeOfRawData && (blob.nOffset >= section.PointerToRawData) && (blob.nOffset < (qint64)section.PointerToRawData + section.SizeOfRawData);
            bool bLoader = (nEntryPoint >= nStart) && (nEntryPoint < nEnd);
            bool bTarget = ((qint64)nEnd > nTargetRVA) && ((qint64)nStart < nTargetRVA + blob.baData.size());

            if ((bHeldBlob || bLoader) && !bTarget) {
                stPackerSections.insert(nStart);
            }
        }

        QString sDropped = HelperRebuild::dropLeftoverSections(sOutput, [&](const QString &, quint32 nRVA) { return stPackerSections.contains(nRVA); });

        if (!sDropped.isEmpty()) {
            result.listLog.append(sDropped);
        }

        result.sSummary = QString("%1 data at 0x%2 decompressed (%3 -> %4 bytes); entry point %5%6")
                              .arg(sAlgo)
                              .arg(blob.nOffset, 0, 16)
                              .arg(blob.nCompressedSize)
                              .arg(blob.baData.size())
                              .arg((nOepRVA >= 0) ? QString("0x%1").arg(options.nOEP, 0, 16) : QString("unchanged"))
                              .arg(sDropped.isEmpty() ? QString() : QString("; the packer's own sections removed"));
    }

    result.bSuccess = true;

    return result;
}

HelperUnpacker::RESULT HelperUnpacker::repairUpx(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    RESULT result = {};

    QString sRepaired = sOutput + QString(".repaired.tmp");
    QFile::remove(sRepaired);

    if (!XBinary::copyFile(sInput, sRepaired)) {
        result.sError = QString("Cannot copy %1").arg(sInput);
        return result;
    }

    {
        QFile file(sRepaired);

        if (!file.open(QIODevice::ReadWrite)) {
            result.sError = QString("Cannot open the copy");
            QFile::remove(sRepaired);
            return result;
        }

        XPE pe(&file);

        if (!pe.isValid()) {
            result.sError = QString("Not a valid PE file");
            file.remove();
            return result;
        }

        QList<XPE_DEF::IMAGE_SECTION_HEADER> listSections = pe.getSectionHeaders();
        qint32 nEntryPointSection = pe.getEntryPointSection();

        // 1) section names: UPX0 = empty virtual section, UPX1 = compressed data + stub (EP), UPX2 = imports/loader data
        //    (".rsrc" is kept: UPX leaves the resource section name alone)
        for (qint32 i = 0; i < listSections.count(); i++) {
            QString sOld = QString::fromLatin1((const char *)listSections.at(i).Name, strnlen((const char *)listSections.at(i).Name, 8));
            QString sNew;

            if (i == 0) {
                sNew = QString("UPX0");
            } else if (i == nEntryPointSection || (i == 1)) {
                sNew = QString("UPX1");
            } else if (sOld != QString(".rsrc")) {
                sNew = QString("UPX2");
            }

            if (!sNew.isEmpty() && (sNew != sOld)) {
                pe.setSection_NameAsString(i, sNew);
                result.listLog.append(QString("Section #%1: \"%2\" -> \"%3\"").arg(i).arg(sOld, sNew));
            }
        }

        // 2) "UPX!" magic of the pack header: "<version>\0UPX!" just before the stub data, in the first 4 KiB.
        //    A wiped magic leaves "<d>.<dd>\0" followed by 4 zero bytes.
        //    Overwritten with anything else, the header is found by its checksum.
        QByteArray baHead = pe.read_array(0, qMin<qint64>(0x1000, pe.getSize()));
        const HelperUpx::PACKINFO packInfo = HelperUpx::findPackHeader(baHead);

        if (packInfo.bIsValid && packInfo.bMagicChanged) {
            pe.write_array(packInfo.nOffset, QByteArray("UPX!"));
            result.listLog.append(QString("Restored \"UPX!\" magic at offset 0x%1 (the header's checksum is right)").arg(packInfo.nOffset, 0, 16));
        } else if (!baHead.contains("UPX!")) {
            bool bRestored = false;

            for (qint32 i = 0; (i + 9) <= baHead.size(); i++) {
                const char *p = baHead.constData() + i;

                if ((p[0] >= '0') && (p[0] <= '9') && (p[1] == '.') && (p[2] >= '0') && (p[2] <= '9') && (p[3] >= '0') && (p[3] <= '9') && (p[4] == 0) && (p[5] == 0) &&
                    (p[6] == 0) && (p[7] == 0) && (p[8] == 0)) {
                    pe.write_array(i + 5, QByteArray("UPX!"));
                    result.listLog.append(QString("Restored \"UPX!\" magic at offset 0x%1 (after version \"%2\")").arg(i + 5, 0, 16).arg(QString::fromLatin1(p, 4)));
                    bRestored = true;
                    break;
                }
            }

            if (!bRestored) {
                result.listLog.append(QString("\"UPX!\" magic is missing and its slot was not found; unpacking may fail"));
            }
        } else {
            result.listLog.append(QString("\"UPX!\" magic present"));
        }

        file.close();
    }

    // the repaired copy is ordinary UPX again: the Helper's own decoder (every version), then DiE's for older variants
    RESULT resultUnpack = unpackUpx(sRepaired, sOutput, pPdStruct);

    if (!resultUnpack.bSuccess) {
        resultUnpack = _unpackAs(XBinary::FT_PE32_UPX, sRepaired, sOutput, pPdStruct);
    }

    if (!resultUnpack.bSuccess) {
        // XUPX picks PE32/PE64 itself from the file; try the 64-bit type explicitly as well
        resultUnpack = _unpackAs(XBinary::FT_PE64_UPX, sRepaired, sOutput, pPdStruct);
    }

    result.listLog = resultUnpack.listLog + result.listLog;
    result.sSummary = resultUnpack.sSummary;

    if (resultUnpack.bSuccess) {
        result.bSuccess = true;
        QFile::remove(sRepaired);
    } else {
        // keep the repaired (still packed) copy as the result so `upx -d` can be tried on it
        QFile::remove(sOutput);

        if (!QFile::rename(sRepaired, sOutput)) {
            result.sError = QString("Cannot write %1").arg(sOutput);
            QFile::remove(sRepaired);
            return result;
        }

        result.bSuccess = true;
        result.bStillPacked = true;
        result.listLog.append(QString("Unpacking still failed (%1). Saved the REPAIRED, still packed copy: try `upx -d` on it.").arg(resultUnpack.sError));
    }

    return result;
}
