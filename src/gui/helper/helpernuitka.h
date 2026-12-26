// DiE Helper (fork addition): reads programs made with Nuitka, which translates Python to C and compiles it. The Python
// source is not in such a file, but a lot around it is:
//   one-file programs  every file of the program, usually compressed with Zstandard (Windows and Linux)
//   constants          per module: function names, arguments, line numbers, texts and numbers
//   byte code          library modules Nuitka did not compile
// Only reads bytes; nothing is run.
#ifndef HELPERNUITKA_H
#define HELPERNUITKA_H

#include <QByteArray>
#include <QList>
#include <QString>
#include <functional>

class HelperNuitka {
public:
    enum LAYOUT {
        LAYOUT_NONE = 0,
        LAYOUT_STREAM,  // "KAX" / "KAY", then each file's name, size and data in one stream
        LAYOUT_TABLE    // Nuitka 4: a table of all files, then their data in one stream
    };

    struct PAYLOAD {
        LAYOUT layout;
        qint64 nOffset;     // the table, or the stream after "KAX" / "KAY"
        qint64 nTableSize;  // LAYOUT_TABLE
        qint64 nDataOffset;
        qint64 nDataSize;   // may include padding after the stream
        bool bCompressed;
        bool bWideNames;    // UTF-16 names (Windows)
        bool bChecksums;    // LAYOUT_TABLE: a CRC32 per file

        bool isValid() const { return layout != LAYOUT_NONE; }
    };

    struct MODULE {
        QString sName;     // "greeter.words"; empty = values shared by all modules
        bool bComplete;    // every value could be read
        QString sOutline;  // readable text: classes, functions, texts, names
        qint32 nFunctions;
    };

    struct BYTECODE {
        QString sName;     // "json/decoder"
        QByteArray baCode;  // marshalled code, without a .pyc header
    };

    struct CONSTANTS {
        qint64 nOffset;  // -1 = none
        QList<MODULE> listModules;
        QList<BYTECODE> listByteCode;

        bool isValid() const { return nOffset >= 0; }
    };

    // pData may be a mapped file
    static PAYLOAD findPayload(const char *pData, qint64 nSize);
    // every file of the program, the program itself first (false from the function = stop). An empty return = all read;
    // *pnDamaged: files whose checksum is wrong
    static QString readFiles(const char *pData, qint64 nSize, const PAYLOAD &payload, qint32 *pnSkipped, qint32 *pnDamaged,
                             const std::function<bool(const QString &sName, const QByteArray &baData)> &function);
    static bool isProgram(const char *pData, qint64 nSize);  // compiled by Nuitka, with its constants
    static CONSTANTS readConstants(const char *pData, qint64 nSize);

    // "python312.dll", "libpython3.12.so" -> 312; 0 = none found
    static qint32 pythonVersion(const char *pData, qint64 nSize);
    // the start of a .pyc file for that version; empty = version not known
    static QByteArray pycMagic(qint32 nPythonVersion);
};

#endif  // HELPERNUITKA_H
