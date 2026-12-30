// DiE Helper (fork addition): hidden imports written into a copy (see helperhiddenimports.h).
#include "helperhiddenimports.h"

#include <QFile>
#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include "helperpeimage.h"
#include "xpe.h"

static QString _hex(quint64 nValue)
{
    return QString("0x%1").arg(nValue, 0, 16);
}

QList<HelperHiddenImports::FUNCTION> HelperHiddenImports::find(const HelperApiHash::RESULT &scan, const QSet<QString> &stImported)
{
    QList<FUNCTION> listResult;
    QSet<QString> stSeen = stImported;

    auto add = [&](const QString &sLibrary, const QString &sName, const QString &sSource) {
        if (sName.isEmpty() || sLibrary.isEmpty() || stSeen.contains(sName) || !HelperApiHash::isKnownApiName(sName)) {
            return;
        }

        stSeen.insert(sName);
        listResult.append({sLibrary.toLower(), sName, sSource});
    };

    for (const HelperApiHash::HIT &hit : scan.listHits) {
        add(hit.sLibrary, hit.sFunction, QString("%1 hash at %2").arg(hit.sAlgorithm, _hex(hit.nAddress)));
    }

    // GetProcAddress(module, "Name"): a plain string argument (not a computed one, not a module name)
    static const QRegularExpression regExpName("^\"([A-Za-z_][A-Za-z0-9_@]*)\"");

    // these are in hundreds of DLLs: the name alone does not tell which one is meant
    static const QSet<QString> stEverywhere = {"DllGetClassObject", "DllCanUnloadNow", "DllMain", "DllInstall", "DllRegisterServer", "DllUnregisterServer", "DllGetVersion",
                                               "DllGetActivationFactory"};
    static const QRegularExpression regExpModule("^\"(?:.*[\\\\/])?([^\\\\/\"]+)\"");
    static const QRegularExpression regExpLoader("!(?:LoadLibrary|GetModuleHandle)", QRegularExpression::CaseInsensitiveOption);
    const XADDR nModuleNear = 0x400;  // bytes from loading a DLL to looking a function up in it
    QString sModule;
    XADDR nModule = 0;

    for (const HelperApiHash::CALLSITE &callSite : scan.listCallSites) {
        if (callSite.sCallee.contains(regExpLoader)) {
            sModule = regExpModule.match(callSite.sArgument).captured(1);
            sModule += (sModule.isEmpty() || sModule.contains(QChar('.'))) ? QString() : QString(".dll");
            nModule = callSite.nAddress;
        }

        if (!callSite.sCallee.endsWith("!GetProcAddress", Qt::CaseInsensitive)) {
            continue;
        }

        QRegularExpressionMatch match = regExpName.match(callSite.sArgument);

        if (match.hasMatch()) {
            const QString sName = match.captured(1);
            const bool bNear = (callSite.nAddress > nModule) && (callSite.nAddress - nModule <= nModuleNear);
            add(stEverywhere.contains(sName) ? (bNear ? sModule : QString()) : HelperApiHash::libraryOf(sName), sName, QString("GetProcAddress at %1").arg(_hex(callSite.nAddress)));
        }
    }

    return listResult;
}

HelperHiddenImports::RESULT HelperHiddenImports::write(const QString &sInput, const QString &sOutput, XBinary::PDSTRUCT *pPdStruct)
{
    HelperApiHash::RESULT scan = HelperApiHash::scan(sInput, pPdStruct);

    if (!scan.bIsValid) {
        RESULT result = {};
        result.sError = scan.sError;
        return result;
    }

    return write(sInput, sOutput, scan);
}

HelperHiddenImports::RESULT HelperHiddenImports::write(const QString &sInput, const QString &sOutput, const HelperApiHash::RESULT &scan)
{
    RESULT result = {};
    HelperPeImage image;

    if (!image.loadFile(sInput, &result.sError)) {
        return result;
    }

    const bool bIs64 = image.is64();
    const qint32 nPtr = bIs64 ? 8 : 4;
    const quint64 nOrdinalFlag = bIs64 ? 0x8000000000000000ULL : 0x80000000ULL;

    // the current descriptors (copied as they are) and the names they already import
    QByteArray baDescriptors;
    QSet<QString> stImported;
    qint64 nDescOffset = image.dirRVA(1) ? image.rvaToOffset(image.dirRVA(1)) : -1;

    qint32 nThunksRead = 0;  // of all descriptors together: in a crafted file they can share one long table

    for (qint32 i = 0; (nDescOffset >= 0) && (i < 4096); i++) {
        QByteArray baDescriptor = image.read(nDescOffset + i * 20, 20);

        if ((baDescriptor.size() < 20) || (baDescriptor == QByteArray(20, '\0'))) {
            break;
        }

        baDescriptors.append(baDescriptor);
        quint32 nThunks = image.u32(nDescOffset + i * 20) ? image.u32(nDescOffset + i * 20) : image.u32(nDescOffset + i * 20 + 16);
        qint64 nThunkOffset = nThunks ? image.rvaToOffset(nThunks) : -1;

        for (qint32 j = 0; (nThunkOffset >= 0) && (j < 65536) && (nThunksRead < 1000000); j++, nThunksRead++) {
            quint64 nValue = bIs64 ? ((quint64)image.u32(nThunkOffset + j * 8) | ((quint64)image.u32(nThunkOffset + j * 8 + 4) << 32)) : image.u32(nThunkOffset + j * 4);

            if (nValue == 0) {
                break;
            }

            if (!(nValue & nOrdinalFlag)) {
                qint64 nName = image.rvaToOffset((quint32)nValue);

                if (nName >= 0) {
                    stImported.insert(QString::fromLatin1(image.read(nName + 2, 256).constData()));
                }
            }
        }
    }

    result.listAdded = find(scan, stImported);

    if (result.listAdded.isEmpty()) {
        result.sError = QString("No hidden imports: no API hash or GetProcAddress name that the file does not import already");
        return result;
    }

    // one new descriptor per library, in the order the functions were found
    QMap<QString, QList<qint32>> mapLibraries;
    QStringList listLibraries;

    for (qint32 i = 0; i < result.listAdded.count(); i++) {
        const QString &sLibrary = result.listAdded.at(i).sLibrary;

        if (!mapLibraries.contains(sLibrary)) {
            listLibraries.append(sLibrary);
        }

        mapLibraries[sLibrary].append(i);
    }

    // layout: descriptors (old + new + terminator) | per library: lookup table, IAT | hint/name entries | DLL names
    const qint32 nOldCount = baDescriptors.size() / 20;
    const qint32 nDescSize = (nOldCount + listLibraries.count() + 1) * 20;
    qint32 nSize = (nDescSize + 7) & ~7;
    QMap<QString, qint32> mapLookup;
    QMap<QString, qint32> mapIat;

    for (const QString &sLibrary : listLibraries) {
        qint32 nArray = (mapLibraries.value(sLibrary).count() + 1) * nPtr;
        mapLookup.insert(sLibrary, nSize);
        mapIat.insert(sLibrary, nSize + nArray);
        nSize += 2 * nArray;
    }

    QList<qint32> listHintName;

    for (const FUNCTION &function : result.listAdded) {
        nSize = (nSize + 1) & ~1;
        listHintName.append(nSize);
        nSize += 2 + function.sName.size() + 1;
    }

    QMap<QString, qint32> mapDllName;

    for (const QString &sLibrary : listLibraries) {
        mapDllName.insert(sLibrary, nSize);
        nSize += sLibrary.size() + 1;
    }

    // the section first (its RVA is part of the content), then the content
    quint32 nRVA = image.appendSection(QByteArray(".himp"), QByteArray(nSize, '\0'), 0xC0000040, &result.sError);  // data, read + write (the loader fills the IAT)

    if (!nRVA) {
        return result;
    }

    QByteArray baSection(nSize, '\0');
    auto put32 = [&](qint32 nAt, quint32 nValue) {
        for (qint32 k = 0; k < 4; k++) {
            baSection[nAt + k] = (char)((nValue >> (8 * k)) & 0xFF);
        }
    };
    auto putPtr = [&](qint32 nAt, quint64 nValue) {
        put32(nAt, (quint32)nValue);

        if (bIs64) {
            put32(nAt + 4, (quint32)(nValue >> 32));
        }
    };

    baSection.replace(0, baDescriptors.size(), baDescriptors);

    for (qint32 d = 0; d < listLibraries.count(); d++) {
        const QString &sLibrary = listLibraries.at(d);
        const QList<qint32> &listIndexes = mapLibraries.value(sLibrary);
        qint32 nDesc = (nOldCount + d) * 20;
        put32(nDesc + 0, nRVA + mapLookup.value(sLibrary));   // OriginalFirstThunk
        put32(nDesc + 12, nRVA + mapDllName.value(sLibrary));  // Name
        put32(nDesc + 16, nRVA + mapIat.value(sLibrary));      // FirstThunk

        for (qint32 k = 0; k < listIndexes.count(); k++) {
            quint32 nHintName = nRVA + listHintName.at(listIndexes.at(k));
            putPtr(mapLookup.value(sLibrary) + k * nPtr, nHintName);
            putPtr(mapIat.value(sLibrary) + k * nPtr, nHintName);
        }

        QByteArray baName = sLibrary.toLatin1();
        baSection.replace(mapDllName.value(sLibrary), baName.size(), baName);
    }

    for (qint32 i = 0; i < result.listAdded.count(); i++) {
        QByteArray baName = result.listAdded.at(i).sName.toLatin1();
        baSection.replace(listHintName.at(i) + 2, baName.size(), baName);  // hint 0: the loader looks the name up
    }

    image.write(image.rvaToOffset(nRVA), baSection);
    image.setDir(1, nRVA, nDescSize);

    if (image.dirRVA(11)) {
        image.setDir(11, 0, 0);  // bound imports belong to the old table
        result.listLog.append(QString("Bound import directory cleared"));
    }

    if (!image.saveFile(sOutput, &result.sError)) {
        return result;
    }

    {
        QFile file(sOutput);  // appendSection zeroed the checksum

        if (file.open(QIODevice::ReadWrite)) {
            XPE pe(&file);

            if (pe.isValid()) {
                pe.fixCheckSum();
            }
        }
    }

    for (const FUNCTION &function : result.listAdded) {
        result.listLog.append(QString("%1!%2 (%3)").arg(function.sLibrary, function.sName, function.sSource));
    }

    result.listLog.prepend(QString("Import table moved to a new section .himp at RVA %1: the %2 original descriptor(s) copied (their IATs unchanged), %3 "
                                   "hidden function(s) added from %4 librar%5")
                               .arg(_hex(nRVA))
                               .arg(nOldCount)
                               .arg(result.listAdded.count())
                               .arg(listLibraries.count())
                               .arg((listLibraries.count() == 1) ? "y" : "ies"));
    result.bSuccess = true;

    return result;
}
