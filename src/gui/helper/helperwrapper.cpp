// DiE Helper (fork addition): script programs in a native wrapper (see helperwrapper.h).
#include "helperwrapper.h"

#include <QBuffer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QtEndian>
#include <cstring>
#include <functional>

#include "helperautoit.h"
#include "helperfiles.h"
#include "helpernuitka.h"
#include "helperpyc.h"
#include "subdevice.h"
#include "xasar.h"
#include "xautoit.h"
#include "xinnosetup.h"
#include "xnsis.h"
#include "xpyinstallercarchive.h"
#include "xpe.h"
#include "xpyz.h"

// PyInstaller's cookie (big-endian), at the end of the archive:
//   magic[8], archive length, TOC offset, TOC length, Python version, and since 2.1 the Python DLL's name[64]
static const char g_szCookieMagic[] = {'M', 'E', 'I', '\x0c', '\x0b', '\x0a', '\x0b', '\x0e'};
static const qint64 N_COOKIE_SIZE = 88;
static const qint64 N_COOKIE_SIZE_OLD = 24;
static const qint64 N_COOKIE_SEARCH = 1024 * 1024;  // a signature after the archive is far smaller
static const qint64 N_MAX_CODE = 256LL * 1024 * 1024;  // byte code held in memory at once (real programs: a few MB)

static QString _pythonToString(qint32 nVersion)
{
    if (nVersion <= 0) {
        return QString("Python");
    }

    return (nVersion >= 100) ? QString("Python %1.%2").arg(nVersion / 100).arg(nVersion % 100) : QString("Python %1.%2").arg(nVersion / 10).arg(nVersion % 10);
}

static bool _probePyInstaller(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    const qint64 nFileSize = file.size();
    const qint64 nTail = qMin(nFileSize, N_COOKIE_SEARCH);

    if (!file.seek(nFileSize - nTail)) {
        return false;
    }

    const QByteArray baTail = file.read(nTail);
    const qint64 nIndex = baTail.lastIndexOf(QByteArray(g_szCookieMagic, sizeof(g_szCookieMagic)));

    if ((nIndex < 0) || (nIndex + N_COOKIE_SIZE_OLD > baTail.size())) {
        return false;
    }

    const qint32 nVersion = (qint32)qFromBigEndian<quint32>(baTail.constData() + nIndex + 20);

    // DiE's parser wants the archive to end the file: show it the file up to the end of the cookie
    for (qint64 nCookieSize : {N_COOKIE_SIZE, N_COOKIE_SIZE_OLD}) {
        const qint64 nEnd = nFileSize - nTail + nIndex + nCookieSize;

        if (nEnd > nFileSize) {
            continue;
        }

        SubDevice subDevice(&file, 0, nEnd);

        if (subDevice.open(QIODevice::ReadOnly) && XPyInstallerCArchive::isValid(&subDevice, pPdStruct)) {
            pProbe->format = HelperWrapper::FORMAT_PYINSTALLER;
            pProbe->sName = QString("PyInstaller");
            pProbe->nPythonVersion = ((nVersion >= 20) && (nVersion < 1000)) ? nVersion : 0;
            pProbe->sLanguage = _pythonToString(pProbe->nPythonVersion);
            pProbe->sArchive = sFileName;
            pProbe->nArchiveEnd = nEnd;
            return true;
        }
    }

    return false;
}

// The EXE itself must be Electron: other programs (updaters, services) can sit in the same folder. Every Electron EXE
// exports Node.js's functions for native modules; newer ones also have Chromium's "CPADinfo" section.
static bool _isElectronExe(const QString &sFileName)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    XPE pe(&file);

    if (!pe.isValid() || pe.isNETPresent()) {
        return false;
    }

    for (const XPE_DEF::IMAGE_SECTION_HEADER &section : pe.getSectionHeaders()) {
        if (memcmp(section.Name, "CPADinfo", 8) == 0) {
            return true;
        }
    }

    const XPE_DEF::IMAGE_DATA_DIRECTORY exports = pe.getOptionalHeader_DataDirectory(XPE_DEF::S_IMAGE_DIRECTORY_ENTRY_EXPORT);

    if (!exports.VirtualAddress || !exports.Size || (exports.Size > 64 * 1024 * 1024)) {
        return false;
    }

    XBinary::_MEMORY_MAP memoryMap = pe.getMemoryMap();
    const qint64 nOffset = XBinary::relAddressToOffset(&memoryMap, exports.VirtualAddress);

    return (nOffset > 0) && pe.read_array(nOffset, exports.Size).contains("napi_create_function");
}

static bool _probeElectron(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    QFileInfo fileInfo(sFileName);

    if (fileInfo.suffix().compare("exe", Qt::CaseInsensitive) != 0) {
        return false;  // the DLLs in the same folder are not the program
    }

    QString sArchive = fileInfo.absoluteDir().filePath("resources/app.asar");
    QFile file(sArchive);

    if (!QFileInfo(sArchive).isFile() || !_isElectronExe(sFileName) || !file.open(QIODevice::ReadOnly) || !XASAR::isValid(&file, pPdStruct)) {
        return false;
    }

    pProbe->format = HelperWrapper::FORMAT_ELECTRON;
    pProbe->sName = QString("Electron");
    pProbe->sLanguage = QString("JavaScript");
    pProbe->sArchive = sArchive;

    return true;
}

// AutoIt: Aut2Exe's marker (a GUID, then "AU3!EA05" or "AU3!EA06") at the start of the RCDATA resource SCRIPT (3.2.6 and
// later) or of the data after the image (older). DiE's own check takes the text "AU3!EA06" anywhere in the file, which
// programs that only mention it (scanners, this one) contain too
static const char g_szAutoItMagic[] = "\xA3\x48\x4B\xBE\x98\x6C\x4A\xA9\x99\x4C\x53\x0A\x86\xD6\x48\x7D" "AU3!EA0";
static const qint64 N_AUTOIT_OVERLAY_SEARCH = 64 * 1024;

static bool _probeAutoIt(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    XPE pe(&file);

    if (!pe.isValid() || pe.isNETPresent()) {
        return false;
    }

    const QByteArray baMagic(g_szAutoItMagic, sizeof(g_szAutoItMagic) - 1);
    auto isMarker = [&](const QByteArray &baData) {
        return baData.startsWith(baMagic) && (baData.size() >= baMagic.size() + 1) && ((baData.at(baMagic.size()) == '5') || (baData.at(baMagic.size()) == '6'));
    };
    bool bFound = false;
    QString sVersion;

    for (const XPE::RESOURCE_RECORD &record : pe.getResources(2000)) {
        if ((record.irin[0].nID == 10) && record.irin[1].bIsName && (record.irin[1].sName.compare("SCRIPT", Qt::CaseInsensitive) == 0) && (record.nOffset > 0)) {
            const QByteArray baStart = pe.read_array(record.nOffset, baMagic.size() + 1);

            if (isMarker(baStart)) {
                bFound = true;
                sVersion = QString("EA0") + QChar(baStart.at(baMagic.size()));
                break;
            }
        }
    }

    const qint64 nOverlay = pe.getOverlayOffset();

    if (!bFound && (nOverlay > 0)) {
        const QByteArray baOverlay = pe.read_array(nOverlay, N_AUTOIT_OVERLAY_SEARCH);
        const qint32 nIndex = baOverlay.indexOf(baMagic);

        if ((nIndex >= 0) && isMarker(baOverlay.mid(nIndex))) {
            bFound = true;
            sVersion = QString("EA0") + QChar(baOverlay.at(nIndex + baMagic.size()));
        }
    }

    if (!bFound || !XAUTOIT::isValid(&file, pPdStruct)) {
        return false;
    }

    pProbe->format = HelperWrapper::FORMAT_AUTOIT;
    pProbe->sName = QString("AutoIt %1").arg(sVersion);
    pProbe->sLanguage = QString("AutoIt");
    pProbe->sArchive = sFileName;

    return true;
}

// Inno Setup: the loader's offset table (RCDATA 11111, or "Inno" at 0x30 in old versions) checked by DiE's XInnoSetup
static bool _probeInno(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    XPE pe(&file);

    if (!pe.isValid() || pe.isNETPresent() || (pe.getOverlayOffset() <= 0)) {
        return false;
    }

    bool bTable = (pe.read_array(0x30, 4) == QByteArray("Inno"));

    for (const XPE::RESOURCE_RECORD &record : pe.getResources(2000)) {
        bTable = bTable || ((record.irin[0].nID == 10) && !record.irin[1].bIsName && (record.irin[1].nID == 11111));
    }

    XInnoSetup inno(&file);

    if (!bTable || !inno.isValid(pPdStruct)) {
        return false;
    }

    pProbe->format = HelperWrapper::FORMAT_INNO;
    pProbe->sName = QString("Inno Setup");
    pProbe->sLanguage = QString("installer");
    pProbe->sArchive = sFileName;
    pProbe->bInstaller = true;

    return true;
}

// NSIS: the first header (flags, 0xDEADBEEF, "NullsoftInst") at a multiple of 512 bytes in the data after the image, where
// NSIS's own loader looks for it. DiE's own check takes the text "NullsoftInst" anywhere in the file
static const qint64 N_NSIS_SEARCH = 4 * 1024 * 1024;

static bool _probeNsis(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return false;
    }

    XPE pe(&file);
    const qint64 nOverlay = pe.isValid() ? pe.getOverlayOffset() : -1;

    if ((nOverlay <= 0) || pe.isNETPresent()) {
        return false;
    }

    const qint64 nFileSize = file.size();
    qint64 nHeader = -1;
    quint32 nFlags = 0;

    for (qint64 n = (nOverlay / 512) * 512; (n + 28 <= nFileSize) && (n < nOverlay + N_NSIS_SEARCH); n += 512) {
        const QByteArray baHeader = pe.read_array(n, 20);

        if ((baHeader.size() == 20) && (baHeader.mid(4, 16) == QByteArray("\xEF\xBE\xAD\xDE" "NullsoftInst", 16))) {
            nHeader = n;
            nFlags = qFromLittleEndian<quint32>(baHeader.constData());
            break;
        }
    }

    XNSIS nsis(&file);

    if ((nHeader < 0) || !nsis.isValid(pPdStruct)) {
        return false;
    }

    pProbe->format = HelperWrapper::FORMAT_NSIS;
    pProbe->bUninstaller = (nFlags & 1);  // FH_FLAGS_UNINSTALL
    pProbe->sName = pProbe->bUninstaller ? QString("NSIS uninstaller") : QString("NSIS");
    pProbe->sLanguage = QString("installer");
    pProbe->sArchive = sFileName;
    pProbe->bInstaller = true;

    return true;
}

// the modules that come with Python (3.6 to 3.14)
static const char g_szPythonModules[] =
    "__future__ __hello__ __phello__ _abc _aix_support _android_support _apple_support _ast _asyncio _bisect _blake2 _bootlocale _bootsubprocess _bz2 "
    "_codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections _collections_abc _colorize "
    "_compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _dummy_thread "
    "_dummy_threading _elementtree _frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _imp _interpchannels "
    "_interpqueues _interpreters _io _ios_support _json _locale _lsprof _lzma _markupbase _md5 _msi _multibytecodec _multiprocessing "
    "_opcode _opcode_metadata _operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc _pydatetime _pydecimal "
    "_pyio _pylong _pyrepl _queue _random _scproxy _sha1 _sha2 _sha3 _signal _sitebuiltins _socket _sqlite3 _sre _ssl _stat _statistics "
    "_string _strptime _struct _suggestions _symtable _sysconfig _thread _threading_local _tkinter _tokenize _tracemalloc _typing _uuid "
    "_warnings _weakref _weakrefset _winapi _wmi _zoneinfo abc aifc antigravity argparse array ast asynchat asyncio asyncore atexit "
    "audioop base64 bdb binascii binhex bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections "
    "colorsys compileall concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm "
    "decimal difflib dis distutils doctest dummy_threading email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput "
    "fnmatch formatter fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html "
    "http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma "
    "macpath mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath "
    "nturl2path numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil platform plistlib "
    "poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline "
    "reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd smtplib sndhdr socket "
    "socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau symbol "
    "symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit tkinter token "
    "tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid venv warnings "
    "wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo";

// Nuitka: a one-file program (all its files in an archive inside), or the compiled program itself. The names Nuitka's own
// code uses are looked for first; then the archive or the constants must really be there
static const qint64 N_NUITKA_MAX_SIZE = 2048LL * 1024 * 1024;

static bool _probeNuitka(const QString &sFileName, HelperWrapper::PROBE *pProbe, XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(pPdStruct)
    QFile file(sFileName);

    if (!file.open(QIODevice::ReadOnly) || (file.size() < 1024) || (file.size() > N_NUITKA_MAX_SIZE)) {
        return false;
    }

    const char *pData = (const char *)file.map(0, file.size());

    if (!pData || ((memcmp(pData, "MZ", 2) != 0) && (memcmp(pData, "\x7F" "ELF", 4) != 0))) {
        return false;
    }

    const HelperNuitka::PAYLOAD payload = HelperNuitka::findPayload(pData, file.size());

    if (!payload.isValid() && !HelperNuitka::isProgram(pData, file.size())) {
        return false;
    }

    pProbe->format = HelperWrapper::FORMAT_NUITKA;
    pProbe->sName = QString("Nuitka");
    pProbe->bOneFile = payload.isValid();
    pProbe->nArchiveOffset = payload.nDataOffset;
    pProbe->nArchiveEnd = payload.nDataOffset + payload.nDataSize;
    pProbe->sArchive = sFileName;

    if (!payload.isValid()) {
        pProbe->nPythonVersion = HelperNuitka::pythonVersion(pData, file.size());
    } else if (payload.layout == HelperNuitka::LAYOUT_TABLE) {
        // the table names Python's own library
        const QByteArray baTable = QByteArray(pData + payload.nOffset, payload.nTableSize).replace(QByteArray(1, '\0'), QByteArray());
        pProbe->nPythonVersion = HelperNuitka::pythonVersion(baTable.constData(), baTable.size());
    }

    pProbe->sLanguage = _pythonToString(pProbe->nPythonVersion);

    return true;
}

HelperWrapper::PROBE HelperWrapper::probe(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct)
{
    // one line per format; the first that recognises the file wins
    typedef bool (*PROBE_FUNCTION)(const QString &, PROBE *, XBinary::PDSTRUCT *);
    static const PROBE_FUNCTION probes[] = {_probePyInstaller, _probeElectron, _probeAutoIt, _probeInno, _probeNsis, _probeNuitka};

    for (PROBE_FUNCTION function : probes) {
        PROBE result = {};

        if (function(sFileName, &result, pPdStruct)) {
            return result;
        }
    }

    return PROBE();
}

// every record of one of DiE's archive classes, unpacked into memory and handed to the callback (false = stop)
static bool _forEachRecord(XBinary *pArchive, XBinary::PDSTRUCT *pPdStruct, qint32 *pnSkipped,
                           const std::function<bool(const QString &sName, const XBinary::ARCHIVERECORD &record, const QByteArray &baData)> &function)
{
    XBinary::UNPACK_STATE state = {};

    if (!pArchive->initUnpack(&state, pArchive->getDefaultUnpackProperties(), pPdStruct)) {
        return false;
    }

    const qint32 nCount = qMin(state.nNumberOfRecords, HelperWrapper::N_MAX_FILES);

    for (qint32 i = 0; (i < nCount) && XBinary::isPdStructNotCanceled(pPdStruct); i++) {
        const XBinary::ARCHIVERECORD record = pArchive->infoCurrent(&state, pPdStruct);
        const QString sName = record.mapProperties.value(XBinary::FPART_PROP_ORIGINALNAME).toString();
        const qint64 nSize = record.mapProperties.value(XBinary::FPART_PROP_UNCOMPRESSEDSIZE).toLongLong();

        if (!record.mapProperties.value(XBinary::FPART_PROP_ISFOLDER, false).toBool()) {
            QBuffer buffer;

            if ((nSize >= 0) && (nSize <= HelperFiles::N_MAX_ENTRY) && buffer.open(QIODevice::ReadWrite) && pArchive->unpackCurrent(&state, &buffer, pPdStruct)) {
                if (!function(sName, record, buffer.data())) {
                    break;
                }
            } else {
                (*pnSkipped)++;
            }
        }

        if ((i + 1 < nCount) && !pArchive->moveToNext(&state, pPdStruct)) {
            *pnSkipped += nCount - i - 1;
            break;
        }
    }

    pArchive->finishUnpack(&state, pPdStruct);

    return true;
}

// a .pyc file = Python's magic number, fields for the source's date and size (here 0), then the marshalled code
static QByteArray _pycHeader(const QByteArray &baMagic, qint32 nVersion)
{
    const qint32 nMajor = (nVersion >= 100) ? nVersion / 100 : nVersion / 10;
    const qint32 nMinor = (nVersion >= 100) ? nVersion % 100 : nVersion % 10;
    const qint32 nFull = nMajor * 100 + nMinor;
    qint32 nSize = (nFull >= 307) ? 16 : ((nFull >= 303) ? 12 : 8);

    if ((nVersion <= 0) && (baMagic.size() >= 2)) {
        // no usable version in the archive: the magic number tells (3.7: 3390 and up, 3.3: 3190 and up, Python 2: 60000 and up)
        const quint16 nMagic = qFromLittleEndian<quint16>(baMagic.constData());
        nSize = ((nMagic >= 3390) && (nMagic < 20000)) ? 16 : (((nMagic >= 3190) && (nMagic < 3390)) ? 12 : 8);
    }

    return baMagic + QByteArray(nSize - 4, '\0');
}

namespace {

static const qint64 N_MAX_LISTINGS = 512LL * 1024 * 1024;

// collects the files of one extraction: safe, inert, unique names; size limits
class WRITER {
public:
    WRITER(const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult) : m_sFolder(sFolder), m_pResult(pResult), m_nTotal(0) {}

    bool write(const QString &sName, const QByteArray &baData, const QString &sWhat, bool bMain = false)
    {
        if ((m_nTotal + baData.size() > HelperFiles::N_MAX_TOTAL) || (m_pResult->listFiles.count() >= HelperWrapper::N_MAX_FILES)) {
            m_pResult->listLog.append(QString("Stopped at %1: the limit of %2 or %3 files is reached").arg(sName, HelperFiles::sizeText(HelperFiles::N_MAX_TOTAL)).arg(HelperWrapper::N_MAX_FILES));
            return false;
        }

        QString sPath = HelperFiles::uniquePath(QDir(m_sFolder).filePath(HelperFiles::inertName(HelperFiles::safeRelative(sName))), &m_setUsed);

        if (!HelperFiles::writeFile(sPath, baData)) {
            m_pResult->listLog.append(QString("Cannot write %1").arg(sName));
            m_pResult->nSkipped++;
            return true;
        }

        m_nTotal += baData.size();
        m_pResult->listFiles.append({sPath, sWhat, baData.size(), bMain});

        return true;
    }

    // the byte code of a module as text: in "readable", Python's own modules in "readable/python". It has its own limit, so
    // it never takes the place of the program's files. true: written
    bool writeListing(const QString &sModule, const QByteArray &baCode, qint32 nVersion, bool bMain = false)
    {
        static const QStringList listNames = QString::fromLatin1(g_szPythonModules).split(' ');
        static const QSet<QString> stPython(listNames.cbegin(), listNames.cend());

        if (m_nListingSize > N_MAX_LISTINGS) {
            m_nNoListing++;
            return false;
        }

        const HelperPyc::RESULT listing = HelperPyc::listing(baCode, nVersion);

        if (!listing.bReadable) {
            m_nNoListing++;
            m_sNoListing = m_sNoListing.isEmpty() ? listing.sError : m_sNoListing;
            return false;
        }

        const QString sTop = sModule.section('/', 0, 0).section('.', 0, 0);
        const bool bPython = !bMain && (stPython.contains(sTop) || sTop.startsWith("_sysconfigdata"));
        const QByteArray baText = listing.sText.toUtf8();
        const QString sPath = HelperFiles::uniquePath(
            QDir(m_sFolder).filePath(HelperFiles::safeRelative((bPython ? QString("readable/python/") : QString("readable/")) + sModule + QString(".txt"))), &m_setUsed);

        if (!HelperFiles::writeFile(sPath, baText)) {
            return false;
        }

        m_nListingSize += baText.size();
        m_nListings++;
        m_nChanged += listing.nBad ? 1 : 0;

        if (!bPython) {
            m_pResult->listFiles.append({sPath, QString("%1, readable: %2 function(s)").arg(bMain ? QString("main script") : QString("module")).arg(listing.nFunctions), baText.size(), bMain});
        }

        return true;
    }

    void logListings()
    {
        if (m_nListings) {
            m_pResult->listLog.append(QString("%1 module(s) written as readable byte code").arg(m_nListings));
        }

        if (m_nChanged) {
            m_pResult->listLog.append(QString("%1 module(s) hold instructions Python does not know: changed or encrypted").arg(m_nChanged));
        }

        if (m_nNoListing) {
            m_pResult->listLog.append(QString("%1 module(s) without a readable copy%2").arg(m_nNoListing).arg(m_sNoListing.isEmpty() ? QString(": the limit is reached") : QString(" (%1)").arg(m_sNoListing)));
        }
    }

private:
    QString m_sFolder;
    HelperWrapper::EXTRACT_RESULT *m_pResult;
    QSet<QString> m_setUsed;
    qint64 m_nTotal;
    qint64 m_nListingSize = 0;
    qint32 m_nListings = 0;
    qint32 m_nChanged = 0;
    qint32 m_nNoListing = 0;
    QString m_sNoListing;
};

}  // namespace

static qint32 _versionOf(const QByteArray &baMagic, qint32 nVersion)
{
    const qint32 nResult = HelperPyc::versionFromMagic(baMagic);

    return nResult ? nResult : nVersion;
}

static void _extractPyInstaller(const HelperWrapper::PROBE &probe, const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult, XBinary::PDSTRUCT *pPdStruct)
{
    struct ITEM {
        QString sName;
        char cType;
        QByteArray baData;
    };

    QFile file(probe.sArchive);

    if (!file.open(QIODevice::ReadOnly)) {
        pResult->sError = QString("Cannot open the file");
        return;
    }

    SubDevice subDevice(&file, 0, probe.nArchiveEnd);

    if (!subDevice.open(QIODevice::ReadOnly)) {
        pResult->sError = QString("Cannot read the archive");
        return;
    }

    XPyInstallerCArchive archive(&subDevice);
    WRITER writer(sFolder, pResult);
    QList<ITEM> listCode;  // byte code needs Python's magic number, which is only known once the PYZ was seen
    QByteArray baMagic;
    qint32 nModules = 0;
    qint64 nCode = 0;

    bool bRead = _forEachRecord(&archive, pPdStruct, &pResult->nSkipped, [&](const QString &sName, const XBinary::ARCHIVERECORD &record, const QByteArray &baData) {
        // DiE's record has no type: it is the last byte of the entry's fixed part in the table of contents
        const qint64 nHeader = record.mapProperties.value(XBinary::FPART_PROP_HEADER_OFFSET).toLongLong();
        char cType = 0;

        if ((nHeader > 0) && subDevice.seek(nHeader + 17)) {
            subDevice.getChar(&cType);
        }

        switch (cType) {
            case 's':  // scripts: the program's own, and PyInstaller's start-up helpers (pyi...)
            case 'm':
            case 'M':
                if (nCode + baData.size() > N_MAX_CODE) {
                    pResult->nSkipped++;
                } else {
                    nCode += baData.size();
                    listCode.append({sName, cType, baData});
                }

                break;
            case 'o':
            case 'd': break;  // options and references to other archives: no file
            case 'z':
            case 'Z': {
                if ((baData.size() < 12) || !baData.startsWith(QByteArray("PYZ\0", 4))) {
                    return writer.write(sName, baData, QString("module archive (unknown format)"));
                }

                baMagic = baData.mid(4, 4);
                QBuffer buffer;
                buffer.setData(baData);
                buffer.open(QIODevice::ReadOnly);
                XPYZ pyz(&buffer);
                const QByteArray baHeader = _pycHeader(baMagic, probe.nPythonVersion);
                bool bContinue = true;
                bool bPyz = _forEachRecord(&pyz, pPdStruct, &pResult->nSkipped, [&](const QString &sModule, const XBinary::ARCHIVERECORD &, const QByteArray &baCode) {
                    QString sPath = sModule;

                    if (sPath.endsWith(".marshal")) {
                        sPath.chop(8);  // DiE's name for code without its .pyc header
                    }

                    nModules++;
                    bContinue = writer.write(QString("modules/") + sPath, baHeader + baCode, QString("Python module"));
                    writer.writeListing(sPath.endsWith(".pyc") ? sPath.chopped(4) : sPath, baCode, _versionOf(baMagic, probe.nPythonVersion));
                    return bContinue;
                });

                if (!bPyz) {
                    pResult->listLog.append(QString("%1: the module archive could not be read (encrypted by an old PyInstaller, or a newer format); saved as it is").arg(sName));
                    return writer.write(sName, baData, QString("module archive (not readable)"));
                }

                return bContinue;
            }
            default: return writer.write(QString("files/") + sName, baData, QString("data file or library"));
        }

        return true;
    });

    if (!bRead) {
        pResult->sError = QString("The PyInstaller archive could not be read");
        return;
    }

    for (const ITEM &item : listCode) {
        const bool bOwn = (item.cType == 's') && !item.sName.startsWith("pyi");
        // before PyInstaller 5.3 modules were stored with their header: Python's magic always ends with CR LF
        const bool bHasHeader = (item.baData.size() > 16) && (item.baData.at(2) == '\r') && (item.baData.at(3) == '\n');
        QString sWhat = bOwn ? QString("main script (byte code)") : QString("PyInstaller start-up code");
        const QByteArray baItemMagic = bHasHeader ? item.baData.left(4) : baMagic;
        const qint32 nItemVersion = _versionOf(baItemMagic, probe.nPythonVersion);
        // PyInstaller's own start-up code is the same in every program: only the program's scripts are made readable
        const bool bListing = bOwn && writer.writeListing(item.sName, bHasHeader ? item.baData.mid(HelperPyc::headerSize(nItemVersion)) : item.baData, nItemVersion, true);

        if (!bHasHeader && baMagic.isEmpty()) {
            writer.write(item.sName + QString(".marshal"), item.baData, sWhat + QString(", without its .pyc header"), bOwn && !bListing);
            continue;
        }

        writer.write((bOwn ? QString() : QString("startup/")) + item.sName + QString(".pyc"), (bHasHeader ? QByteArray() : _pycHeader(baMagic, probe.nPythonVersion)) + item.baData, sWhat, bOwn && !bListing);
    }

    writer.logListings();

    pResult->listLog.prepend(QString("PyInstaller archive, %1: %2 module(s)").arg(probe.sLanguage).arg(nModules));
}

static void _extractElectron(const HelperWrapper::PROBE &probe, const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(probe.sArchive);

    if (!file.open(QIODevice::ReadOnly)) {
        pResult->sError = QString("Cannot open %1").arg(QDir::toNativeSeparators(probe.sArchive));
        return;
    }

    XASAR archive(&file);
    WRITER writer(sFolder, pResult);

    if (!_forEachRecord(&archive, pPdStruct, &pResult->nSkipped, [&](const QString &sName, const XBinary::ARCHIVERECORD &, const QByteArray &baData) {
            QString sLower = sName.toLower();
            bool bMain = (sLower == "package.json");
            QString sWhat = bMain ? QString("package.json (its \"main\" names the start script)")
                                  : (sLower.startsWith("node_modules/") ? QString("library") : QString("program file"));
            return writer.write(sName, baData, sWhat, bMain);
        })) {
        pResult->sError = QString("app.asar could not be read");
        return;
    }

    pResult->listLog.prepend(QString("Electron archive %1").arg(QDir::toNativeSeparators(probe.sArchive)));
}

// DiE's XAUTOIT gives the script as tokens (EA06) or as text (EA05) and the files FileInstall added under their names
static void _extractAutoIt(const HelperWrapper::PROBE &probe, const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(probe.sArchive);

    if (!file.open(QIODevice::ReadOnly)) {
        pResult->sError = QString("Cannot open the file");
        return;
    }

    XAUTOIT archive(&file);
    WRITER writer(sFolder, pResult);
    qint32 nAdded = 0;

    if (!_forEachRecord(&archive, pPdStruct, &pResult->nSkipped, [&](const QString &sName, const XBinary::ARCHIVERECORD &, const QByteArray &baData) {
            if (sName == QString("autoit_script.au3.tokens")) {
                QString sText;
                QString sError;
                const bool bText = HelperAutoIt::decompile(baData, &sText, &sError);

                if (!bText) {
                    pResult->listLog.append(QString("The script's tokens could not all be read (%1): saved as they are%2").arg(sError, sText.isEmpty() ? QString() : QString(", with the part that could")));
                    writer.write(QString("script.au3.tokens"), baData, QString("the script as AutoIt's tokens"));
                }

                return sText.isEmpty() || writer.write(QString("script.au3"), sText.toUtf8(), bText ? QString("main script (from AutoIt's tokens)") : QString("main script, first part"), true);
            }

            if (sName.contains(QString("AUTOIT SCRIPT"), Qt::CaseInsensitive) || sName.contains(QString("AUTOIT UNICODE SCRIPT"), Qt::CaseInsensitive)) {
                return writer.write(QString("script.au3"), baData, QString("main script"), true);  // older versions keep the text itself
            }

            nAdded++;
            return writer.write(QString("files/") + sName, baData, QString("file added with FileInstall"));
        })) {
        pResult->sError = QString("The AutoIt script could not be read");
        return;
    }

    pResult->listLog.prepend(QString("%1 script, %2 file(s) added with FileInstall").arg(probe.sName).arg(nAdded));
}

// installers: every file they carry, under the name it is installed as ({app}\..., $INSTDIR\... made safe)
static void _extractInstaller(const HelperWrapper::PROBE &probe, const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(probe.sArchive);

    if (!file.open(QIODevice::ReadOnly)) {
        pResult->sError = QString("Cannot open the file");
        return;
    }

    XInnoSetup inno(&file);
    XNSIS nsis(&file);
    XBinary *pArchive = (probe.format == HelperWrapper::FORMAT_INNO) ? (XBinary *)&inno : (XBinary *)&nsis;
    WRITER writer(sFolder, pResult);

    if (!_forEachRecord(pArchive, pPdStruct, &pResult->nSkipped, [&](const QString &sName, const XBinary::ARCHIVERECORD &, const QByteArray &baData) {
            return writer.write(sName, baData, QString("installed file"));
        })) {
        pResult->sError = QString("The %1 data could not be read").arg(probe.sName);
        return;
    }

    pResult->listLog.prepend(QString("%1: %2 file(s)").arg(probe.sName).arg(pResult->listFiles.count()));
}

// what Nuitka keeps about the Python modules: an outline per module, and the byte code of those it did not compile
static bool _writeNuitkaModules(const HelperNuitka::CONSTANTS &constants, qint32 nPythonVersion, WRITER *pWriter, HelperWrapper::EXTRACT_RESULT *pResult)
{
    qint32 nFunctions = 0;
    qint32 nPartly = 0;

    for (const HelperNuitka::MODULE &module : constants.listModules) {
        const bool bMain = (module.sName == "__main__");
        const QString sName = module.sName.isEmpty() ? QString("shared_values") : module.sName;
        nFunctions += module.nFunctions;
        nPartly += module.bComplete ? 0 : 1;

        if (!pWriter->write(QString("outline/%1.txt").arg(sName), module.sOutline.toUtf8(),
                            module.sName.isEmpty() ? QString("values all modules share")
                                                   : QString("%1, outline: %2 function(s)").arg(bMain ? QString("main module") : QString("module")).arg(module.nFunctions),
                            bMain)) {
            return false;
        }
    }

    const QByteArray baMagic = HelperNuitka::pycMagic(nPythonVersion);
    qint32 nNumber = 0;

    for (const HelperNuitka::BYTECODE &code : constants.listByteCode) {
        nNumber++;
        const QString sName = QString("bytecode/") + (code.sName.isEmpty() ? QString("module_%1").arg(nNumber) : code.sName);

        if (!pWriter->write(sName + (baMagic.isEmpty() ? QString(".marshal") : QString(".pyc")), (baMagic.isEmpty() ? QByteArray() : _pycHeader(baMagic, nPythonVersion)) + code.baCode,
                            QString("module Nuitka did not compile (byte code)"))) {
            return false;
        }

        pWriter->writeListing(code.sName.isEmpty() ? QString("module_%1").arg(nNumber) : code.sName, code.baCode, nPythonVersion);
    }

    pResult->listLog.append(QString("%1 compiled module(s) with %2 function(s), %3 module(s) as byte code").arg(constants.listModules.count()).arg(nFunctions).arg(constants.listByteCode.count()));

    if (nPartly) {
        pResult->listLog.append(QString("%1 module(s) could only be read in part").arg(nPartly));
    }

    pWriter->logListings();

    return true;
}

static void _extractNuitka(const HelperWrapper::PROBE &probe, const QString &sFolder, HelperWrapper::EXTRACT_RESULT *pResult, XBinary::PDSTRUCT *pPdStruct)
{
    QFile file(probe.sArchive);
    const char *pData = file.open(QIODevice::ReadOnly) ? (const char *)file.map(0, file.size()) : nullptr;

    if (!pData) {
        pResult->sError = QString("Cannot open the file");
        return;
    }

    WRITER writer(sFolder, pResult);
    qint32 nPythonVersion = probe.nPythonVersion;
    HelperNuitka::CONSTANTS constants = {};
    constants.nOffset = -1;

    if (probe.bOneFile) {
        qint32 nFiles = 0;
        qint32 nDamaged = 0;

        const QString sError = HelperNuitka::readFiles(pData, file.size(), HelperNuitka::findPayload(pData, file.size()), &pResult->nSkipped, &nDamaged, [&](const QString &sName, const QByteArray &baData) {
            // the compiled program is one of the first files; the others are Python's own libraries and data
            bool bProgram = false;

            if (!constants.isValid() && (baData.startsWith("MZ") || baData.startsWith("\x7F" "ELF"))) {
                constants = HelperNuitka::readConstants(baData.constData(), baData.size());
                bProgram = constants.isValid();
            }

            if (!nPythonVersion) {
                nPythonVersion = HelperNuitka::pythonVersion(sName.toLatin1().constData(), sName.size());
            }

            nFiles++;
            return writer.write(QString("files/") + sName, baData, bProgram ? QString("the compiled program") : QString("data file or library")) && XBinary::isPdStructNotCanceled(pPdStruct);
        });

        if (!sError.isEmpty()) {
            pResult->listLog.append(sError);

            if (!nFiles) {
                pResult->sError = sError;
                return;
            }
        }

        pResult->listLog.append(QString("%1 file(s) unpacked").arg(nFiles));

        if (nDamaged) {
            pResult->listLog.append(QString("%1 file(s) are damaged: their checksum is wrong").arg(nDamaged));
        }
    } else {
        constants = HelperNuitka::readConstants(pData, file.size());
    }

    if (constants.isValid()) {
        _writeNuitkaModules(constants, nPythonVersion, &writer, pResult);
    } else {
        pResult->listLog.append(QString("The names and texts of the modules were not found (a newer or changed Nuitka)"));
    }

    pResult->listLog.prepend(QString("%1 program, %2").arg(probe.sName, _pythonToString(nPythonVersion)));
}

HelperWrapper::EXTRACT_RESULT HelperWrapper::extract(const QString &sFileName, const PROBE &probe, const QString &sFolder, XBinary::PDSTRUCT *pPdStruct)
{
    Q_UNUSED(sFileName)
    EXTRACT_RESULT result = {};

    switch (probe.format) {
        case FORMAT_PYINSTALLER: _extractPyInstaller(probe, sFolder, &result, pPdStruct); break;
        case FORMAT_ELECTRON: _extractElectron(probe, sFolder, &result, pPdStruct); break;
        case FORMAT_AUTOIT: _extractAutoIt(probe, sFolder, &result, pPdStruct); break;
        case FORMAT_INNO:
        case FORMAT_NSIS: _extractInstaller(probe, sFolder, &result, pPdStruct); break;
        case FORMAT_NUITKA: _extractNuitka(probe, sFolder, &result, pPdStruct); break;
        case FORMAT_NONE: result.sError = QString("Not a script program in a known wrapper"); break;
    }

    if (result.nSkipped) {
        result.listLog.append(QString("%1 entr(y/ies) could not be read or written").arg(result.nSkipped));
    }

    // an uninstaller may carry nothing but its script: that is a result too
    if (result.sError.isEmpty() && result.listFiles.isEmpty() && probe.bUninstaller) {
        result.listLog.append(QString("The uninstaller carries no files (only its uninstall script)"));
        result.bSuccess = true;
        return result;
    }

    result.bSuccess = result.sError.isEmpty() && !result.listFiles.isEmpty();

    if (!result.bSuccess && result.sError.isEmpty()) {
        result.sError = result.nSkipped ? QString("None of its %1 entr(y/ies) could be read (damaged data, or a check sum that does not match)").arg(result.nSkipped)
                                        : QString("The archive holds no files");
    }

    return result;
}
