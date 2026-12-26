// DiE Helper (fork addition): makes compiled Python (.pyc, Python 3.6 to 3.14) readable: classes and functions with their
// arguments, docstrings and line numbers, and the instructions with names, values and jump targets in place. It is a
// listing, not source code. Only reads bytes; nothing is run.
#ifndef HELPERPYC_H
#define HELPERPYC_H

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

class HelperPyc {
public:
    struct INSTRUCTION {
        qint32 nOffset;
        qint32 nOpcode;
        QString sName;     // "LOAD_CONST"; "<217>" when this Python version has no such instruction
        qint64 nArgument;  // -1 = none
        QString sValue;    // what the argument stands for: a name, a value, "to 24"
        qint32 nTarget;    // jumps: the offset, otherwise -1
        qint32 nLine;      // the source line that starts here, otherwise -1
        bool bIsTarget;    // something jumps here
        bool bBad;         // unknown instruction, or an argument that points nowhere
    };

    struct HANDLER {  // Python 3.11 and later: an error between start and end goes on at target
        qint32 nStart;
        qint32 nEnd;  // the first offset after it
        qint32 nTarget;
        qint32 nDepth;
        bool bLastInstruction;
    };

    struct FUNCTION {
        QString sName;       // "add_note", "<module>", "<lambda>"
        QString sPath;       // "NoteBook.add_note"
        QString sSignature;  // "self, note_text, *, flag"
        QString sDoc;        // docstring, as text
        QStringList listVariables;  // local variables without the arguments
        qint32 nLine;
        qint32 nLevel;       // 0 = the module, 1 = a function or class in it, ...
        quint32 nFlags;
        bool bClass;
        QList<INSTRUCTION> listInstructions;
        QList<HANDLER> listHandlers;
    };

    struct RESULT {
        bool bReadable;      // false: sError tells why
        QString sError;
        qint32 nVersion;     // 312 = Python 3.12, 39 = Python 3.9
        QString sModule;     // "json/decoder", from the path stored in the code
        QString sText;       // the listing
        qint32 nFunctions;
        qint32 nClasses;
        qint32 nBad;         // instructions this Python version does not know: changed or encrypted byte code
    };

    // marshalled code without a .pyc header; the version as in "python312.dll"
    static RESULT listing(const QByteArray &baCode, qint32 nVersion);
    // a whole .pyc file
    static RESULT listingFile(const QByteArray &baFile);

    static QList<FUNCTION> functions(const QByteArray &baCode, qint32 nVersion, QString *psError = nullptr);
    // the module's path without ".py", with "/"; the version may be 0 (not known). Empty = not readable
    static QString moduleName(const QByteArray &baCode, qint32 nVersion = 0);

    static qint32 versionFromMagic(const QByteArray &baFile);  // 0 = no .pyc, or a version not known
    static qint32 headerSize(qint32 nVersion);
    static bool isVersionSupported(qint32 nVersion);
    static QString versionToString(qint32 nVersion);  // "3.12"
};

#endif  // HELPERPYC_H
