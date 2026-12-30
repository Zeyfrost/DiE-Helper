// DiE Helper (fork addition): known library files (see helperknownfiles.h).
#include "helperknownfiles.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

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

bool HelperKnownFiles::isPythonModule(const QString &sModule)
{
    static const QStringList listNames = QString::fromLatin1(g_szPythonModules).split(' ');
    static const QSet<QString> stNames(listNames.cbegin(), listNames.cend());
    const QString sTop = sModule.section('/', 0, 0).section('.', 0, 0);

    return stNames.contains(sTop) || sTop.startsWith("_sysconfigdata");
}

namespace {

struct LIBRARY {
    const char *pszName;     // regular expression for the whole file name
    const char *pszMarkers;  // one of these must be in the file (as text or UTF-16), separated by "|"
    const char *pszLibrary;
};

}  // namespace

static const LIBRARY g_listLibraries[] = {
    {"(python[23]\\d*|libpython[23].*)\\.(dll|so.*)", "Py_Initialize|Py_Main", "Python"},
    {"pywintypes\\d+\\.dll|pythoncom\\d+\\.dll", "PyWinGlobals|PyWinTypes|pythoncom", "Python"},
    {"(vcruntime|msvcp|msvcr|concrt|vcomp|vccorlib|mfc)\\d+.*\\.dll|(ucrtbase|msvcrt|dbghelp)\\.dll|api-ms-win-.*\\.dll|d3dcompiler_\\d+\\.dll", "Microsoft Corporation",
     "Microsoft runtime"},
    {"(System|Microsoft)(\\..*)?\\.dll|(mscorlib|netstandard|WindowsBase|Presentation.*|UIAutomation.*|ReachFramework|WindowsFormsIntegration|Accessibility|DirectWriteForwarder|PenImc.*|"
     "wpfgfx.*|coreclr|clr(jit|gc|etwrc).*|hostfxr|hostpolicy|mscor.*)\\.dll|createdump\\.exe(\\.bin)?",
     "Microsoft Corporation", ".NET"},
    {"Newtonsoft\\.Json\\.dll", "Newtonsoft", "Json.NET"},
    {"lib(crypto|ssl)([-_.].*)?\\.(dll|so.*)", "OpenSSL", "OpenSSL"},
    {"(sqlite3|libsqlite3.*)\\.(dll|so.*)", "SQLite format 3", "SQLite"},
    {"(zlib1?|libz(-ng)?)\\.(dll|so.*)", "inflate ", "zlib"},
    {"libffi.*\\.(dll|so.*)", "ffi_call", "libffi"},
    {"(lib)?(tcl|tk)\\d.*\\.(dll|so.*)", "Tcl_", "Tcl/Tk"},
    {"(lib)?Qt[56].*\\.(dll|so.*)", "The Qt Company|Qt_5|Qt_6", "Qt"},
    {"(ld-linux.*|lib(c|m|dl|pthread|rt|util|resolv|nsl|crypt))([-.].*)?\\.so.*", "GNU C Library|GNU libc|stable release version|GLIBC_PRIVATE", "GNU C library"},
    {"libstdc[+_]{2}\\.so.*", "GLIBCXX_3", "GNU C++ library"},
    {"libgcc_s.*\\.so.*", "_Unwind_", "GCC runtime"},
    {"(libbz2.*)\\.(dll|so.*)", "BZ2_", "bzip2"},
    {"(liblzma.*)\\.(dll|so.*)", "lzma_", "XZ Utils"},
    {"(libexpat.*)\\.(dll|so.*)", "XML_Parse", "Expat"},
    {"(libreadline.*)\\.so.*", "rl_", "Readline"},
    {"(libtinfo.*|libncurses.*)\\.so.*", "setupterm", "ncurses"},
    {"(libuuid.*)\\.so.*", "uuid_generate", "libuuid"},
    {"ffmpeg\\.dll", "avcodec", "FFmpeg"},
    {"(libEGL|libGLESv2)\\.dll", "ANGLE", "ANGLE"},
    {"vk_swiftshader\\.dll|vulkan-1\\.dll", "SwiftShader|Vulkan", "Vulkan"},
};

static bool _contains(const QByteArray &baData, const QByteArray &baText)
{
    QByteArray baWide;

    for (char c : baText) {
        baWide.append(c).append('\0');
    }

    return baData.contains(baText) || baData.contains(baWide);
}

QString HelperKnownFiles::library(const QString &sFileName)
{
    const QFileInfo fileInfo(sFileName);
    const QString sName = fileInfo.fileName();
    QString sLibrary;
    QList<QByteArray> listMarkers;

    // "_socket.pyd", "_json.cpython-312-x86_64-linux-gnu.so"
    if ((sName.endsWith(".pyd", Qt::CaseInsensitive) || sName.endsWith(".so")) && isPythonModule(sName)) {
        sLibrary = QString("Python");
        listMarkers.append("PyInit_" + sName.section('.', 0, 0).toLatin1());
    }

    for (const LIBRARY &library : g_listLibraries) {
        if (!sLibrary.isEmpty()) {
            break;
        }

        const QRegularExpression regExp(QRegularExpression::anchoredPattern(QString::fromLatin1(library.pszName)), QRegularExpression::CaseInsensitiveOption);

        if (regExp.match(sName).hasMatch()) {
            sLibrary = QString::fromLatin1(library.pszLibrary);
            listMarkers = QByteArray(library.pszMarkers).split('|');
        }
    }

    if (sLibrary.isEmpty()) {
        return QString();
    }

    QFile file(sFileName);
    const uchar *pData = file.open(QIODevice::ReadOnly) ? file.map(0, file.size()) : nullptr;

    if (!pData) {
        return QString();
    }

    const QByteArray baData = QByteArray::fromRawData((const char *)pData, file.size());

    for (const QByteArray &baMarker : listMarkers) {
        if (_contains(baData, baMarker)) {
            return sLibrary;
        }
    }

    return QString();
}
