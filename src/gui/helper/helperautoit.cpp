// DiE Helper (fork addition): AutoIt tokens -> .au3 text (see helperautoit.h).
//
// The token format, the indent rules and the keyword / function / macro tables are adapted from AutoIt-Ripper
// (autoit_ripper/opcodes.py and autoit_data.py, https://github.com/nazywam/AutoIt-Ripper):
//
//   MIT License
//
//   Copyright (c) 2020 Michał Praszmo
//
//   Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
//   documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
//   rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
//   persons to whom the Software is furnished to do so, subject to the following conditions:
//
//   The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
//   Software.
//
//   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
//   WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
//   COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
//   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#include "helperautoit.h"

#include <QHash>
#include <QLocale>
#include <QStringList>

#include <cstring>

// token tables (AutoIt-Ripper's autoit_data.py)
static const char *const g_listKeywords[] = {
    "<Dummy>", "And", "Or", "Not", "If", "Then", "Else", "ElseIf", "EndIf", "While", "WEnd", "Do", "Until", "For", "Next", "To", "Step", "In",
    "ExitLoop", "ContinueLoop", "Select", "Case", "EndSelect", "Switch", "EndSwitch", "ContinueCase", "Dim", "ReDim", "Local", "Global", "Const",
    "Static", "Func", "EndFunc", "Return", "Exit", "ByRef", "With", "EndWith", "True", "False", "Default", "Null", "Volatile", "Enum",
};
static const qint32 g_nKeywords = (qint32)(sizeof(g_listKeywords) / sizeof(g_listKeywords[0]));

static const char *const g_listFunctions[] = {
    "Abs", "ACos", "AdlibRegister", "AdlibUnRegister", "Asc", "AscW", "ASin", "Assign", "ATan", "AutoItSetOption", "AutoItWinGetTitle",
    "AutoItWinSetTitle", "Beep", "Binary", "BinaryLen", "BinaryMid", "BinaryToString", "BitAND", "BitNOT", "BitOR", "BitRotate", "BitShift",
    "BitXOR", "BlockInput", "Break", "Call", "CDTray", "Ceiling", "Chr", "ChrW", "ClipGet", "ClipPut", "ConsoleRead", "ConsoleWrite",
    "ConsoleWriteError", "ControlClick", "ControlCommand", "ControlDisable", "ControlEnable", "ControlFocus", "ControlGetFocus", "ControlGetHandle",
    "ControlGetPos", "ControlGetText", "ControlHide", "ControlListView", "ControlMove", "ControlSend", "ControlSetText", "ControlShow",
    "ControlTreeView", "Cos", "Dec", "DirCopy", "DirCreate", "DirGetSize", "DirMove", "DirRemove", "DllCall", "DllCallAddress", "DllCallbackFree",
    "DllCallbackGetPtr", "DllCallbackRegister", "DllClose", "DllOpen", "DllStructCreate", "DllStructGetData", "DllStructGetPtr", "DllStructGetSize",
    "DllStructSetData", "DriveGetDrive", "DriveGetFileSystem", "DriveGetLabel", "DriveGetSerial", "DriveGetType", "DriveMapAdd", "DriveMapDel",
    "DriveMapGet", "DriveSetLabel", "DriveSpaceFree", "DriveSpaceTotal", "DriveStatus", "DUMMYSPEEDTEST", "EnvGet", "EnvSet", "EnvUpdate", "Eval",
    "Execute", "Exp", "FileChangeDir", "FileClose", "FileCopy", "FileCreateNTFSLink", "FileCreateShortcut", "FileDelete", "FileExists",
    "FileFindFirstFile", "FileFindNextFile", "FileFlush", "FileGetAttrib", "FileGetEncoding", "FileGetLongName", "FileGetPos", "FileGetShortcut",
    "FileGetShortName", "FileGetSize", "FileGetTime", "FileGetVersion", "FileInstall", "FileMove", "FileOpen", "FileOpenDialog", "FileRead",
    "FileReadLine", "FileReadToArray", "FileRecycle", "FileRecycleEmpty", "FileSaveDialog", "FileSelectFolder", "FileSetAttrib", "FileSetEnd",
    "FileSetPos", "FileSetTime", "FileWrite", "FileWriteLine", "Floor", "FtpSetProxy", "FuncName", "GUICreate", "GUICtrlCreateAvi",
    "GUICtrlCreateButton", "GUICtrlCreateCheckbox", "GUICtrlCreateCombo", "GUICtrlCreateContextMenu", "GUICtrlCreateDate", "GUICtrlCreateDummy",
    "GUICtrlCreateEdit", "GUICtrlCreateGraphic", "GUICtrlCreateGroup", "GUICtrlCreateIcon", "GUICtrlCreateInput", "GUICtrlCreateLabel",
    "GUICtrlCreateList", "GUICtrlCreateListView", "GUICtrlCreateListViewItem", "GUICtrlCreateMenu", "GUICtrlCreateMenuItem", "GUICtrlCreateMonthCal",
    "GUICtrlCreateObj", "GUICtrlCreatePic", "GUICtrlCreateProgress", "GUICtrlCreateRadio", "GUICtrlCreateSlider", "GUICtrlCreateTab",
    "GUICtrlCreateTabItem", "GUICtrlCreateTreeView", "GUICtrlCreateTreeViewItem", "GUICtrlCreateUpdown", "GUICtrlDelete", "GUICtrlGetHandle",
    "GUICtrlGetState", "GUICtrlRead", "GUICtrlRecvMsg", "GUICtrlRegisterListViewSort", "GUICtrlSendMsg", "GUICtrlSendToDummy", "GUICtrlSetBkColor",
    "GUICtrlSetColor", "GUICtrlSetCursor", "GUICtrlSetData", "GUICtrlSetDefBkColor", "GUICtrlSetDefColor", "GUICtrlSetFont", "GUICtrlSetGraphic",
    "GUICtrlSetImage", "GUICtrlSetLimit", "GUICtrlSetOnEvent", "GUICtrlSetPos", "GUICtrlSetResizing", "GUICtrlSetState", "GUICtrlSetStyle",
    "GUICtrlSetTip", "GUIDelete", "GUIGetCursorInfo", "GUIGetMsg", "GUIGetStyle", "GUIRegisterMsg", "GUISetAccelerators", "GUISetBkColor",
    "GUISetCoord", "GUISetCursor", "GUISetFont", "GUISetHelp", "GUISetIcon", "GUISetOnEvent", "GUISetState", "GUISetStyle", "GUIStartGroup",
    "GUISwitch", "Hex", "HotKeySet", "HttpSetProxy", "HttpSetUserAgent", "HWnd", "InetClose", "InetGet", "InetGetInfo", "InetGetSize", "InetRead",
    "IniDelete", "IniRead", "IniReadSection", "IniReadSectionNames", "IniRenameSection", "IniWrite", "IniWriteSection", "InputBox", "Int", "IsAdmin",
    "IsArray", "IsBinary", "IsBool", "IsDeclared", "IsDllStruct", "IsFloat", "IsFunc", "IsHWnd", "IsInt", "IsKeyword", "IsMap", "IsNumber", "IsObj",
    "IsPtr", "IsString", "Log", "MapAppend", "MapExists", "MapKeys", "MapRemove", "MemGetStats", "Mod", "MouseClick", "MouseClickDrag", "MouseDown",
    "MouseGetCursor", "MouseGetPos", "MouseMove", "MouseUp", "MouseWheel", "MsgBox", "Number", "ObjCreate", "ObjCreateInterface", "ObjEvent",
    "ObjGet", "ObjName", "OnAutoItExitRegister", "OnAutoItExitUnRegister", "Opt", "Ping", "PixelChecksum", "PixelGetColor", "PixelSearch",
    "ProcessClose", "ProcessExists", "ProcessGetStats", "ProcessList", "ProcessSetPriority", "ProcessWait", "ProcessWaitClose", "ProgressOff",
    "ProgressOn", "ProgressSet", "Ptr", "Random", "RegDelete", "RegEnumKey", "RegEnumVal", "RegRead", "RegWrite", "Round", "Run", "RunAs",
    "RunAsWait", "RunWait", "Send", "SendKeepActive", "SetError", "SetExtended", "ShellExecute", "ShellExecuteWait", "Shutdown", "Sin", "Sleep",
    "SoundPlay", "SoundSetWaveVolume", "SplashImageOn", "SplashOff", "SplashTextOn", "Sqrt", "SRandom", "StatusbarGetText", "StderrRead",
    "StdinWrite", "StdioClose", "StdoutRead", "String", "StringAddCR", "StringCompare", "StringFormat", "StringFromASCIIArray", "StringInStr",
    "StringIsAlNum", "StringIsAlpha", "StringIsASCII", "StringIsDigit", "StringIsFloat", "StringIsInt", "StringIsLower", "StringIsSpace",
    "StringIsUpper", "StringIsXDigit", "StringLeft", "StringLen", "StringLower", "StringMid", "StringRegExp", "StringRegExpReplace", "StringReplace",
    "StringReverse", "StringRight", "StringSplit", "StringStripCR", "StringStripWS", "StringToASCIIArray", "StringToBinary", "StringTrimLeft",
    "StringTrimRight", "StringUpper", "Tan", "TCPAccept", "TCPCloseSocket", "TCPConnect", "TCPListen", "TCPNameToIP", "TCPRecv", "TCPSend",
    "TCPShutdown", "TCPStartup", "TimerDiff", "TimerInit", "ToolTip", "TrayCreateItem", "TrayCreateMenu", "TrayGetMsg", "TrayItemDelete",
    "TrayItemGetHandle", "TrayItemGetState", "TrayItemGetText", "TrayItemSetOnEvent", "TrayItemSetState", "TrayItemSetText", "TraySetClick",
    "TraySetIcon", "TraySetOnEvent", "TraySetPauseIcon", "TraySetState", "TraySetToolTip", "TrayTip", "UBound", "UDPBind", "UDPCloseSocket",
    "UDPOpen", "UDPRecv", "UDPSend", "UDPShutdown", "UDPStartup", "VarGetType", "WinActivate", "WinActive", "WinClose", "WinExists", "WinFlash",
    "WinGetCaretPos", "WinGetClassList", "WinGetClientSize", "WinGetHandle", "WinGetPos", "WinGetProcess", "WinGetState", "WinGetText",
    "WinGetTitle", "WinKill", "WinList", "WinMenuSelectItem", "WinMinimizeAll", "WinMinimizeAllUndo", "WinMove", "WinSetOnTop", "WinSetState",
    "WinSetTitle", "WinSetTrans", "WinWait", "WinWaitActive", "WinWaitClose", "WinWaitNotActive",
};
static const qint32 g_nFunctions = (qint32)(sizeof(g_listFunctions) / sizeof(g_listFunctions[0]));

static const char *const g_listMacros[] = {
    "extended", "MSEC", "SEC", "MIN", "error", "HOUR", "MDAY", "MON", "YEAR", "WDAY", "YDAY", "ProgramFilesDir", "CommonFilesDir", "MyDocumentsDir",
    "AppDataCommonDir", "DesktopCommonDir", "DocumentsCommonDir", "FavoritesCommonDir", "ProgramsCommonDir", "StartMenuCommonDir",
    "StartupCommonDir", "LocalAppDataDir", "AppDataDir", "DesktopDir", "FavoritesDir", "ProgramsDir", "StartMenuDir", "StartupDir", "ComputerName",
    "WindowsDir", "SystemDir", "SW_HIDE", "SW_MINIMIZE", "SW_MAXIMIZE", "SW_RESTORE", "SW_SHOW", "SW_SHOWDEFAULT", "SW_ENABLE", "SW_DISABLE",
    "SW_SHOWMAXIMIZED", "SW_SHOWMINIMIZED", "SW_SHOWMINNOACTIVE", "SW_SHOWNA", "SW_SHOWNOACTIVATE", "SW_SHOWNORMAL", "SW_LOCK", "SW_UNLOCK",
    "TrayIconVisible", "TrayIconFlashing", "ScriptFullPath", "ScriptName", "ScriptDir", "ScriptLineNumber", "WorkingDir", "OSType", "OSVersion",
    "OSBuild", "OSServicePack", "OSLang", "ProcessorArch", "OSArch", "CPUArch", "KBLayout", "AutoItVersion", "AutoItExe", "IPAddress1", "IPAddress2",
    "IPAddress3", "IPAddress4", "CR", "LF", "CRLF", "DesktopWidth", "DesktopHeight", "DesktopDepth", "DesktopRefresh", "Compiled", "ComSpec", "TAB",
    "UserName", "TempDir", "UserProfileDir", "HomeDrive", "HomePath", "HomeShare", "LogonServer", "LogonDomain", "LogonDNSDomain",
    "InetGetBytesRead ", "InetGetActive ", "NumParams", "HotKeyPressed", "AutoItPID", "AutoItUnicode", "AutoItX64", "Unicode ", "MUILang",
    "COM_EventObj", "GUI_CtrlId", "GUI_CtrlHandle", "GUI_DragId", "GUI_DragFile", "GUI_DropId", "GUI_WinHandle",
};
static const qint32 g_nMacros = (qint32)(sizeof(g_listMacros) / sizeof(g_listMacros[0]));

static const qint32 N_MAX_LINES = 5000000;
static const qint32 N_MAX_TEXT = 256 * 1024 * 1024;  // characters

namespace {

class READER {
public:
    explicit READER(const QByteArray &baData) : m_p((const quint8 *)baData.constData()), m_nSize(baData.size()), m_nOffset(0), m_bError(false) {}

    bool isError() const { return m_bError; }
    bool atEnd() const { return m_nOffset >= m_nSize; }

    quint8 peek() const { return (m_nOffset < m_nSize) ? m_p[m_nOffset] : 0; }

    quint64 read(qint32 nBytes)
    {
        if (m_bError || (m_nOffset + nBytes > m_nSize)) {
            m_bError = true;
            return 0;
        }

        quint64 nResult = 0;

        for (qint32 i = 0; i < nBytes; i++) {
            nResult |= (quint64)m_p[m_nOffset + i] << (8 * i);
        }

        m_nOffset += nBytes;

        return nResult;
    }

    // a name or string: its length in characters, then UTF-16 characters XOR-ed with that length
    QString xoredString()
    {
        const quint32 nKey = (quint32)read(4);

        if (m_bError || ((qint64)nKey * 2 > m_nSize - m_nOffset)) {
            m_bError = true;
            return QString();
        }

        QString sResult(nKey, QChar(' '));

        for (quint32 i = 0; i < nKey; i++) {
            sResult[i] = QChar((quint16)(read(2) ^ nKey));
        }

        return sResult;
    }

private:
    const quint8 *m_p;
    qint64 m_nSize;
    qint64 m_nOffset;
    bool m_bError;
};

}  // namespace

// the spelling of the tables for names stored in upper case
static QString _spelling(const QString &sName, const char *const *ppTable, qint32 nCount)
{
    static QHash<const char *const *, QHash<QString, QString>> mapTables;

    if (!mapTables.contains(ppTable)) {
        QHash<QString, QString> &map = mapTables[ppTable];

        for (qint32 i = 0; i < nCount; i++) {
            const QString sEntry = QString::fromUtf8(ppTable[i]);
            map.insert(sEntry.toUpper(), sEntry);
        }
    }

    return mapTables.value(ppTable).value(sName.toUpper(), sName);
}

static QString _number(double dValue)
{
    // as Python prints a float: shortest form, with ".0" for whole numbers
    QString sResult = QLocale::c().toString(dValue, 'g', QLocale::FloatingPointShortest);

    if (!sResult.contains('.') && !sResult.contains('e') && !sResult.contains("inf") && !sResult.contains("nan")) {
        sResult += QString(".0");
    }

    return sResult;
}

bool HelperAutoIt::decompile(const QByteArray &baTokens, QString *psText, QString *psError)
{
    static const char *const listOperators[] = {",", "=", ">", "<", "<>", ">=", "<=", "(", ")", "+", "-", "/", "*",
                                                "&", "[", "]", "==", "^", "+=", "-=", "/=", "*=", "&=", "?", ":"};
    READER reader(baTokens);
    const quint32 nLines = (quint32)reader.read(4);
    qint32 nIndent = 0;
    qint32 nNextIndent = 0;
    QStringList listItems;
    QString sText;

    auto keywordIndent = [&](const QString &sKeyword) {
        static const QStringList listOpen = {"While", "Do", "For", "Select", "Switch", "Func", "If"};
        static const QStringList listMiddle = {"Case", "Else", "ElseIf"};
        static const QStringList listClose = {"WEnd", "Until", "Next", "EndSelect", "EndSwitch", "EndFunc", "EndIf"};

        if (listOpen.contains(sKeyword)) {
            nNextIndent++;
        }

        if (listMiddle.contains(sKeyword)) {
            nIndent--;
        }

        if (listClose.contains(sKeyword)) {
            nNextIndent--;
            nIndent--;
        }

        if ((sKeyword == QString("Then")) && (reader.peek() != 0x7F)) {
            nNextIndent--;  // If ... Then <statement> on one line opens no block
        }

        if (sKeyword == QString("EndFunc")) {
            nNextIndent = 0;
        }
    };

    if (reader.isError() || (nLines > (quint32)N_MAX_LINES)) {
        *psError = QString("not AutoIt tokens (line count %1)").arg(nLines);
        return false;
    }

    for (quint32 nLine = 0; (nLine < nLines) && !reader.isError();) {
        const quint8 nOpcode = (quint8)reader.read(1);

        if (reader.isError()) {
            break;
        }

        if (nOpcode == 0x7F) {
            sText += QString(qMax(nIndent, 0), QChar('\t')) + listItems.join(QChar(' ')) + QString("\r\n");
            listItems.clear();
            nIndent = nNextIndent;
            nLine++;

            if (sText.size() > N_MAX_TEXT) {
                *psText = sText;
                *psError = QString("the script is larger than %1 characters").arg(N_MAX_TEXT);
                return false;
            }

            continue;
        }

        QString sItem;

        switch (nOpcode) {
            case 0x00: {  // keyword by number
                const qint32 nIndex = (qint32)(quint32)reader.read(4);

                if ((nIndex < 0) || (nIndex >= g_nKeywords)) {
                    *psText = sText;
                    *psError = QString("unknown keyword number %1 in line %2").arg(nIndex).arg(nLine + 1);
                    return false;
                }

                sItem = QString::fromUtf8(g_listKeywords[nIndex]);
                keywordIndent(sItem);
                break;
            }
            case 0x01: {  // function by number
                const qint32 nIndex = (qint32)(quint32)reader.read(4);

                if ((nIndex < 0) || (nIndex >= g_nFunctions)) {
                    *psText = sText;
                    *psError = QString("unknown function number %1 in line %2").arg(nIndex).arg(nLine + 1);
                    return false;
                }

                sItem = QString::fromUtf8(g_listFunctions[nIndex]);
                break;
            }
            case 0x05: sItem = QString::number((quint32)reader.read(4)); break;
            case 0x10: sItem = QString::number(reader.read(8)); break;
            case 0x20: {
                const quint64 nBits = reader.read(8);
                double dValue = 0;
                memcpy(&dValue, &nBits, sizeof(dValue));
                sItem = _number(dValue);
                break;
            }
            case 0x30:  // keyword by name
                sItem = _spelling(reader.xoredString(), g_listKeywords, g_nKeywords);
                keywordIndent(sItem);
                break;
            case 0x31: sItem = _spelling(reader.xoredString(), g_listFunctions, g_nFunctions); break;
            case 0x32: sItem = QString("@") + _spelling(reader.xoredString(), g_listMacros, g_nMacros); break;
            case 0x33: sItem = QString("$") + reader.xoredString(); break;
            case 0x34:
            case 0x37: sItem = reader.xoredString(); break;
            case 0x35: sItem = QString(".") + reader.xoredString(); break;
            case 0x36: sItem = QString("\"") + reader.xoredString().replace(QString("\""), QString("\"\"")) + QString("\""); break;
            default:
                if ((nOpcode >= 0x40) && (nOpcode <= 0x58)) {
                    sItem = QString::fromLatin1(listOperators[nOpcode - 0x40]);
                    break;
                }

                *psText = sText;
                *psError = QString("unknown token 0x%1 in line %2").arg(nOpcode, 2, 16, QChar('0')).arg(nLine + 1);
                return false;
        }

        listItems.append(sItem);
    }

    *psText = sText;

    if (reader.isError()) {
        *psError = QString("the tokens end early (%1 lines read)").arg(sText.count(QString("\r\n")));
        return false;
    }

    return true;
}
