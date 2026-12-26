// DiE Helper (fork addition): the "Actions" toolbar of the Packing tab - static unpacking, OEP finding,
// generic decompression + rebuild, string / API-hash / .NET deobfuscation views, PE surgery on copies,
// reports, signature maker, batch scan and optional external tools. Every action reads the original file
// and writes NEW files only; nothing is ever executed (external tools run on copies, by the user's choice).
#include "helperactions.h"

#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include "dialogpe.h"
#include "helperannotate.h"
#include "helperapihash.h"
#include "helperbatch.h"
#include "helpercil.h"
#include "helperdetailsview.h"
#include "helperfiles.h"
#include "helperlibsigs.h"
#include "helperprogress.h"
#include "helperdecompressor.h"
#include "helpernetclean.h"
#include "helpernetinfo.h"
#include "helperoepfinder.h"
#include "helperpesurgery.h"
#include "helperrebuild.h"
#include "helperreport.h"
#include "helpersectionmap.h"
#include "helpersettings.h"
#include "helpersignaturemaker.h"
#include "helperstrings.h"
#include "helperhiddenimports.h"
#include "helperreadablecopy.h"
#include "helperstubdecrypt.h"
#include "helperunpacker.h"
#include "helperverdict.h"
#include "xoptions.h"
#include "xshortcuts.h"
#include "xthreadobject.h"
#include "xdialogprocess.h"

// ---------------------------------------------------------------------------------------------------------------
// Background runner: one std::function on a worker thread under DiE's progress dialog (Cancel supported)

class HelperTask : public XThreadObject {
public:
    HelperTask(const QString &sTitle, const std::function<void(XBinary::PDSTRUCT *)> &function) : m_sTitle(sTitle), m_function(function), m_pPdStruct(nullptr)
    {
    }

    // the progress dialog owns the PDSTRUCT; it exists only after the dialog is constructed with this task
    void setPdStruct(XBinary::PDSTRUCT *pPdStruct)
    {
        m_pPdStruct = pPdStruct;
    }

    QString getTitle() override
    {
        return m_sTitle;
    }

    void process() override
    {
        qint32 nIndex = XBinary::getFreeIndex(m_pPdStruct);
        XBinary::setPdStructInit(m_pPdStruct, nIndex, 0);
        XBinary::setPdStructStatus(m_pPdStruct, nIndex, m_sTitle);

        m_function(m_pPdStruct);

        XBinary::setPdStructFinished(m_pPdStruct, nIndex);
    }

private:
    QString m_sTitle;
    std::function<void(XBinary::PDSTRUCT *)> m_function;
    XBinary::PDSTRUCT *m_pPdStruct;
};

// ---------------------------------------------------------------------------------------------------------------
// Before / after comparison of two files (section maps + scores from the static evidence)

static QWidget *_createCompareColumn(QWidget *pParent, const QString &sTitle, const QString &sFileName)
{
    HelperEvidence::RESULT evidence = HelperEvidence::analyze(sFileName);
    HelperVerdict::RESULT verdict = HelperVerdict::compute(evidence, QList<XScanEngine::SCANSTRUCT>());

    QWidget *pWidget = new QWidget(pParent);
    QVBoxLayout *pLayout = new QVBoxLayout(pWidget);
    QLabel *pLabel = new QLabel(pWidget);
    pLabel->setTextFormat(Qt::RichText);
    pLabel->setWordWrap(true);

    if (evidence.bIsValid) {
        pLabel->setText(QString("<b>%1</b>: %2<br><span style='color:%3; font-weight:bold'>%4</span><br><small>packing %5/100 &middot; obfuscation %6/100 &middot; "
                                "%7 section(s) &middot; %8 import function(s) &middot; entropy %9 &middot; %10 bytes</small>")
                            .arg(sTitle, QFileInfo(sFileName).fileName().toHtmlEscaped(), verdict.color.name(), verdict.sHeadlineHtml)
                            .arg(verdict.nPackingScore)
                            .arg(verdict.nObfuscationScore)
                            .arg(evidence.listSections.count())
                            .arg(evidence.nImportFunctions)
                            .arg(evidence.dFileEntropy, 0, 'f', 2)
                            .arg(evidence.nFileSize));
    } else {
        pLabel->setText(QString("<b>%1</b>: %2<br>%3").arg(sTitle, QFileInfo(sFileName).fileName().toHtmlEscaped(), evidence.sError.toHtmlEscaped()));
    }

    HelperSectionMap *pMap = new HelperSectionMap(pWidget);
    pMap->setData(evidence);

    pLayout->addWidget(pLabel);
    pLayout->addWidget(pMap);

    return pWidget;
}

static void _showCompareDialog(QWidget *pParent, const QString &sBefore, const QString &sAfter)
{
    QDialog dialog(pParent);
    dialog.setWindowTitle(QObject::tr("Before / after"));
    dialog.resize(1000, 380);

    QVBoxLayout *pLayout = new QVBoxLayout(&dialog);
    pLayout->addWidget(_createCompareColumn(&dialog, QObject::tr("Before"), sBefore));
    pLayout->addWidget(_createCompareColumn(&dialog, QObject::tr("After"), sAfter));
    pLayout->addStretch();

    QDialogButtonBox *pButtons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    QObject::connect(pButtons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    pLayout->addWidget(pButtons);

    dialog.exec();
}

// ---------------------------------------------------------------------------------------------------------------

static QString _hex(qint64 nValue)
{
    return QString("0x%1").arg(nValue, 0, 16);
}

static HelperEvidence::INDICATOR _location(HelperEvidence::LOCATION location, qint64 nOffset, qint64 nSize, XADDR nAddress)
{
    HelperEvidence::INDICATOR result = {};
    result.location = location;
    result.nOffset = nOffset;
    result.nSize = nSize;
    result.nAddress = nAddress;

    return result;
}

HelperActions::HelperActions(QWidget *pParent) : QObject(pParent)
{
    m_pParentWidget = pParent;
    m_pShortcuts = nullptr;
    m_pOptions = nullptr;
    m_evidence = {};
    m_bHasEvidence = false;
    m_bUnpackerAvailable = false;
    m_bBrokenUpx = false;

    m_pProgress = nullptr;
    m_pMenuUnpack = nullptr;
    m_pMenuDecode = nullptr;
    m_pMenuRepair = nullptr;
    m_pMenuExport = nullptr;
    m_pActionUnpack = nullptr;
    m_pActionRepairUpx = nullptr;
    m_pActionOep = nullptr;
    m_pActionDecompress = nullptr;
    m_pActionDecryptStub = nullptr;
    m_pActionReadable = nullptr;
    m_pActionStrings = nullptr;
    m_pActionApiHashes = nullptr;
    m_pActionNet = nullptr;
    m_pActionLibraries = nullptr;
    m_pActionNetRename = nullptr;
    m_pActionNetStrings = nullptr;
    m_pActionNetUnwrap = nullptr;
    m_pActionNetDecompile = nullptr;
}

QAction *HelperActions::_addAction(QMenu *pMenu, const QString &sName, const QString &sDescription, const char *pszSlot)
{
    // the description is a tooltip: as a second column (after a tab) Qt makes the menu twice as wide as its text
    QAction *pAction = pMenu->addAction(sName);
    pAction->setToolTip(sDescription);

    if (pszSlot) {
        connect(pAction, SIGNAL(triggered()), this, pszSlot);
    }

    return pAction;
}

QWidget *HelperActions::createToolBar(QWidget *pParent)
{
    QWidget *pBar = new QWidget(pParent);
    QHBoxLayout *pLayout = new QHBoxLayout(pBar);
    pLayout->setContentsMargins(0, 0, 0, 0);
    pLayout->setSpacing(4);

    QLabel *pLabel = new QLabel(tr("Tools:"), pBar);
    pLabel->setToolTip(tr("Every tool reads the file and writes NEW files only; nothing is ever run"));
    pLayout->addWidget(pLabel);

    auto addMenuButton = [&](const QString &sText, const QString &sToolTip) {
        QToolButton *pButton = new QToolButton(pBar);
        pButton->setText(sText + QString("    "));  // room for the arrow the style draws
        pButton->setAccessibleName(sText);
        pButton->setToolTip(sToolTip);
        pButton->setToolButtonStyle(Qt::ToolButtonTextOnly);
        pButton->setPopupMode(QToolButton::InstantPopup);
        QMenu *pMenu = new QMenu(pButton);
        pMenu->setToolTipsVisible(true);
        // no light shadow behind greyed out entries: on a dark theme it makes them look blurred
        QPalette palette = pMenu->palette();
        palette.setColor(QPalette::Disabled, QPalette::Light, palette.color(QPalette::Window));
        pMenu->setPalette(palette);
        pButton->setMenu(pMenu);
        pLayout->addWidget(pButton);
        m_listMenuButtons.append(pButton);

        return pMenu;
    };

    m_pMenuUnpack = addMenuButton(tr("Unpack"), tr("Get the original program back: unpackers, UPX repair, original entry point, decompression"));
    m_pActionUnpack = _addAction(m_pMenuUnpack, tr("Unpack (built-in)"), tr("UPX (all versions), ASPack, FSG, MEW, NsPack, Petite, yC"), SLOT(onUnpack()));
    m_pActionRepairUpx = _addAction(m_pMenuUnpack, tr("Repair UPX"), tr("put back renamed sections / wiped \"UPX!\", then unpack"), SLOT(onRepairUpx()));
    m_pActionDecompress = _addAction(m_pMenuUnpack, tr("Decompress && rebuild"), tr("decode the compressed data, build a new EXE/DLL"), SLOT(onDecompress()));
    m_pActionDecryptStub = _addAction(m_pMenuUnpack, tr("Decrypt the code"), tr("reverse a simple decryption loop at the entry point (xor / add / rol ...)"), SLOT(onDecryptStub()));
    m_pActionOep = _addAction(m_pMenuUnpack, tr("Find OEP"), tr("where the original program starts, found statically"), SLOT(onFindOep()));

    m_pMenuDecode = addMenuButton(tr("Decode"), tr("Make hidden things readable: strings, API hashes, library code, .NET names and C# source"));
    m_pActionStrings = _addAction(m_pMenuDecode, tr("Strings"), tr("recover scrambled text (stack strings, XOR/ADD/ROL)"), SLOT(onStrings()));
    m_pActionApiHashes = _addAction(m_pMenuDecode, tr("API hashes"), tr("turn hash numbers back into Windows function names"), SLOT(onApiHashes()));
    m_pActionNet = _addAction(m_pMenuDecode, tr(".NET view"), tr("obfuscated names, obfuscator markers, encrypted methods"), SLOT(onNetInfo()));
    m_pActionLibraries = _addAction(m_pMenuDecode, tr("Library functions"), tr("recognise known library code (zlib, C runtime...) by signatures"), SLOT(onLibraries()));
    m_pActionReadable = _addAction(m_pMenuDecode, tr("Readable copy"), tr("a copy with the decoded strings in place, for reading"), SLOT(onReadableCopy()));
    m_pMenuDecode->addSeparator();
    m_pActionNetUnwrap = _addAction(m_pMenuDecode, tr(".NET: extract carried files"), tr("single-file bundle, Costura, assemblies in resources"), SLOT(onNetUnwrap()));
    m_pActionNetRename = _addAction(m_pMenuDecode, tr(".NET: readable names (may break)"), tr("a copy with the scrambled names replaced"), SLOT(onNetRename()));
    m_pActionNetStrings = _addAction(m_pMenuDecode, tr(".NET: decrypt strings (may break)"), tr("a copy with the decrypted text in place of the decryptor calls"), SLOT(onNetStrings()));
    m_pActionNetDecompile = _addAction(m_pMenuDecode, tr(".NET: decompile to C#"), tr("a C# project, written by ILSpy's ilspycmd"), SLOT(onNetDecompile()));

    // entries greyed out when they cannot apply to the open file (checked in _updateButtons)
    auto gate = [this](QAction *pAction, std::function<bool()> isApplicable) { m_listGated.append(qMakePair(pAction, isApplicable)); };
    auto isNative = [this]() { return m_bHasEvidence && !m_evidence.bIsElf && !m_evidence.bIsNET; };
    auto isPE = [this]() { return m_bHasEvidence && !m_evidence.bIsElf; };
    auto isProgram = [this]() { return m_bHasEvidence; };                                // Windows or Linux
    auto isNotNet = [this]() { return m_bHasEvidence && !m_evidence.bIsNET; };
    auto hasOverlay = [this]() { return m_bHasEvidence && (m_evidence.nOverlayOffset > 0) && (m_evidence.nOverlaySize > 0); };
    auto hasRwx = [this]() {
        bool bRwx = false;

        for (const HelperEvidence::SECTION &section : m_evidence.listSections) {
            bRwx = bRwx || ((section.nIndex >= 0) && section.bWrite && section.bExecute);
        }

        return m_bHasEvidence && !m_evidence.bIsElf && bRwx;
    };

    m_pMenuRepair = addMenuButton(tr("Repair PE"), tr("Small fixes, always written to a NEW copy"));
    gate(_addAction(m_pMenuRepair, tr("Set entry point..."), tr("pre-filled with the best OEP"), SLOT(onSetEntryPoint())), isNative);
    gate(_addAction(m_pMenuRepair, tr("Rebuild imports"), tr("rebuild a missing import table from leftovers"), SLOT(onRebuildImports())), isNative);
    gate(_addAction(m_pMenuRepair, tr("Add hidden imports"), tr("functions found by API hash / GetProcAddress become real imports"), SLOT(onHiddenImports())),
         isNative);
    gate(_addAction(m_pMenuRepair, tr("Restore section flags"), tr("no more writable + executable sections"), SLOT(onRestoreFlags())), hasRwx);
    gate(_addAction(m_pMenuRepair, tr("Rename section..."), tr("give a section a new name"), SLOT(onRenameSection())), isPE);
    gate(_addAction(m_pMenuRepair, tr("Stop TLS callbacks (may break)"), tr("code that runs before the entry point: neutralize or remove"), SLOT(onRemoveTls())),
         [this]() { return m_bHasEvidence && !m_evidence.listTLSCallbacks.isEmpty(); });
    m_pMenuRepair->addSeparator();
    gate(_addAction(m_pMenuRepair, tr("Strip overlay (may break)"), tr("remove data appended after the image"), SLOT(onStripOverlay())),
         [hasOverlay, isPE]() { return isPE() && hasOverlay(); });
    gate(_addAction(m_pMenuRepair, tr("Fix checksum"), tr("recompute the PE checksum"), SLOT(onFixChecksum())), isPE);

    m_pMenuExport = addMenuButton(tr("Export"), tr("Save things out of the file, write reports and signatures, scan folders"));
    gate(_addAction(m_pMenuExport, tr("Report..."), tr("HTML / Markdown / JSON with everything shown here"), SLOT(onReport())), isProgram);
    gate(_addAction(m_pMenuExport, tr("Ghidra / IDA scripts..."), tr("names and comments with the findings, for your disassembler"), SLOT(onAnnotate())), isNotNet);
    gate(_addAction(m_pMenuExport, tr("Custom signature..."), tr("teach DiE to recognise this packer next time"), SLOT(onSignature())), isNative);
    m_pMenuExport->addSeparator();
    gate(_addAction(m_pMenuExport, tr("Extract hidden programs"), tr("programs in resources, data or the overlay, also encoded ones"), SLOT(onPayloads())),
         [this]() { return m_bHasEvidence && !m_evidence.listPayloads.isEmpty(); });
    gate(_addAction(m_pMenuExport, tr("Extract the program's files"), tr("Python (PyInstaller, Nuitka), JavaScript (Electron), AutoIt programs and installers"), SLOT(onSource())),
         [this]() { return m_bHasEvidence && m_evidence.wrapper.isValid(); });
    gate(_addAction(m_pMenuExport, tr("Extract embedded files..."), tr("files hidden inside (DiE's extractor)"), SLOT(onExtract())),
         [this]() { return !m_sFileName.isEmpty(); });
    gate(_addAction(m_pMenuExport, tr("Save overlay..."), tr("the data appended after the image"), SLOT(onSaveOverlay())), hasOverlay);
    gate(_addAction(m_pMenuExport, tr("Save section..."), tr("one section's raw bytes"), SLOT(onSaveSection())), isProgram);
    m_pMenuExport->addSeparator();
    _addAction(m_pMenuExport, tr("Batch scan a folder..."), tr("verdict of many files in one table"), SLOT(onBatch()));

    pLayout->addStretch();

    _updateButtons();

    return pBar;
}

void HelperActions::setGlobal(XShortcuts *pShortcuts, XOptions *pOptions)
{
    m_pShortcuts = pShortcuts;
    m_pOptions = pOptions;
}

void HelperActions::setProgress(HelperProgress *pProgress)
{
    m_pProgress = pProgress;
}

void HelperActions::setFileName(const QString &sFileName)
{
    m_sFileName = sFileName;
    m_evidence = {};
    m_bHasEvidence = false;
    m_listRecords.clear();
    m_listTables.clear();
    m_listOepRVAs.clear();

    HelperUnpacker::INFO info = sFileName.isEmpty() ? HelperUnpacker::INFO() : HelperUnpacker::detect(sFileName);
    m_bUnpackerAvailable = info.bAvailable;
    m_bBrokenUpx = info.bLooksLikeBrokenUpx;
    m_sUnpacker = info.sPacker;

    _updateButtons();
}

void HelperActions::setContext(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords)
{
    m_evidence = evidence;
    m_bHasEvidence = evidence.bIsValid;
    m_listRecords = listRecords;

    // "UPX (modified)" / renamed sections from DiE also qualify for the repair
    for (qint32 i = 0; i < listRecords.count(); i++) {
        if (listRecords.at(i).sName.startsWith("UPX", Qt::CaseInsensitive) && !m_bUnpackerAvailable) {
            m_bBrokenUpx = true;
        }
    }

    _updateButtons();
}

void HelperActions::_updateButtons()
{
    if (!m_pMenuUnpack) {
        return;
    }

    bool bPE = m_bHasEvidence && !m_evidence.bIsElf;

    // entries that do not apply stay visible but greyed out, so every tool can be discovered
    m_pActionUnpack->setEnabled(bPE && m_bUnpackerAvailable);
    bool bUpx = m_sUnpacker.startsWith("UPX");
    m_pActionUnpack->setText(m_bUnpackerAvailable ? tr("Unpack %1").arg(m_sUnpacker) : tr("Unpack (built-in)"));
    m_pActionUnpack->setToolTip(!m_bUnpackerAvailable ? tr("no built-in unpacker recognises this file")
                                : bUpx                ? tr("the Helper's UPX decoder (all versions), DiE's as a fallback")
                                                      : tr("DiE's own unpacker for this file"));
    m_pActionRepairUpx->setEnabled(bPE && m_bBrokenUpx);
    m_pActionOep->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionDecompress->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionDecryptStub->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionStrings->setEnabled(m_bHasEvidence);
    m_pActionApiHashes->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionNet->setEnabled(bPE && m_evidence.bIsNET);
    m_pActionLibraries->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionReadable->setEnabled(bPE && !m_evidence.bIsNET);
    m_pActionNetUnwrap->setEnabled(bPE && (m_evidence.bIsNET || _isNetBundle()));
    m_pActionNetRename->setEnabled(bPE && m_evidence.bIsNET);
    m_pActionNetStrings->setEnabled(bPE && m_evidence.bIsNET);
    m_pActionNetDecompile->setEnabled(bPE && m_evidence.bIsNET);

    for (const QPair<QAction *, std::function<bool()>> &gated : m_listGated) {
        gated.first->setEnabled(gated.second());
    }

    for (QToolButton *pButton : m_listMenuButtons) {
        pButton->setEnabled(!m_sFileName.isEmpty());
    }

    // external tools (Options -> Helper), each in the menu of its purpose
    for (QAction *pAction : m_listExternalActions) {
        pAction->setVisible(false);
        pAction->deleteLater();  // this can run while one of them is still being handled
    }

    m_listExternalActions.clear();

    struct TOOL {
        HelperSettings::TOOL tool;
        QMenu *pMenu;
        QString sName;
        QString sDescription;
    };

    QString sCustomName = HelperSettings::getCustomToolName().isEmpty() ? tr("Custom tool") : HelperSettings::getCustomToolName();
    QList<TOOL> listTools = {{HelperSettings::TOOL_UPX, m_pMenuUnpack, tr("upx -d"), tr("the official UPX tool, on a copy")},
                             {HelperSettings::TOOL_DE4DOT, m_pMenuDecode, tr("de4dot"), tr(".NET cleaner, on a copy (its string decryption runs code)")},
                             {HelperSettings::TOOL_CUSTOM, m_pMenuUnpack, sCustomName, tr("your own tool, on a copy")}};

    QSet<QMenu *> stSeparated;

    for (const TOOL &tool : listTools) {
        if (!HelperSettings::getToolPath(tool.tool).isEmpty()) {
            HelperSettings::TOOL nTool = tool.tool;

            if (!stSeparated.contains(tool.pMenu)) {
                stSeparated.insert(tool.pMenu);
                m_listExternalActions.append(tool.pMenu->addSeparator());
            }

            QAction *pAction = _addAction(tool.pMenu, tool.sName, tool.sDescription, nullptr);
            connect(pAction, &QAction::triggered, this, [this, nTool]() { onExternalTool(nTool); });
            m_listExternalActions.append(pAction);
        }
    }
}

bool HelperActions::_isReady(const QString &sTitle)
{
    if (m_sFileName.isEmpty() || !QFileInfo::exists(m_sFileName)) {
        QMessageBox::information(m_pParentWidget, sTitle, tr("Open a file first."));
        return false;
    }

    return true;
}

bool HelperActions::_hasEvidence(const QString &sTitle)
{
    // tools that read the analysis (sections, overlay) wait until it is there
    if (!m_bHasEvidence) {
        QMessageBox::information(m_pParentWidget, sTitle, tr("The file is still being analysed; try again in a moment."));
        return false;
    }

    return true;
}

bool HelperActions::_isStillPacked() const
{
    return m_bHasEvidence && HelperVerdict::isPacked(HelperVerdict::compute(m_evidence, m_listRecords), m_evidence);
}

bool HelperActions::runInBackground(QWidget *pParent, XShortcuts *pShortcuts, XOptions *pOptions, const QString &sTitle,
                                    const std::function<void(XBinary::PDSTRUCT *)> &function)
{
    // declared before the dialog so it outlives it (the dialog waits for its thread in the destructor)
    HelperTask task(sTitle, function);
    XDialogProcess dialogProcess(pParent, &task);
    task.setPdStruct(dialogProcess.getPdStruct());

    if (pShortcuts && pOptions) {
        dialogProcess.setGlobal(pShortcuts, pOptions);
    }

    dialogProcess.start();
    dialogProcess.showDialogDelay();

    return dialogProcess.isSuccess();
}

void HelperActions::showCompareDialog(QWidget *pParent, const QString &sBefore, const QString &sAfter)
{
    _showCompareDialog(pParent, sBefore, sAfter);
}

bool HelperActions::_run(const QString &sTitle, const std::function<void(XBinary::PDSTRUCT *)> &function)
{
    if (m_pProgress) {
        return m_pProgress->run(sTitle, function);  // inline, in the Packing tab
    }

    return runInBackground(m_pParentWidget, m_pShortcuts, m_pOptions, sTitle, function);
}

QString HelperActions::_getOutputFileName(const QString &sSuffix, const QString &sFilter)
{
    QFileInfo fileInfo(m_sFileName);
    QString sBaseName = fileInfo.completeBaseName();
    QString sExt = fileInfo.suffix().isEmpty() ? QString() : QString(".") + fileInfo.suffix();

    // sSuffix like "unpacked" -> name.unpacked.exe; sSuffix with its own extension ("report.html") -> name.report.html
    QString sFileName = sSuffix.contains('.') ? QString("%1.%2").arg(sBaseName, sSuffix) : QString("%1.%2%3").arg(sBaseName, sSuffix, sExt);

    QString sFolder = HelperSettings::getOutputFolder();

    if (!sFolder.isEmpty()) {
        QDir().mkpath(sFolder);
        QString sResult = QDir(sFolder).filePath(sFileName);
        QFileInfo resultInfo(sResult);

        for (qint32 i = 1; QFileInfo::exists(sResult) && (i < 1000); i++) {
            sResult = QDir(sFolder).filePath(QString("%1_%2.%3").arg(resultInfo.completeBaseName()).arg(i).arg(resultInfo.suffix()));
        }

        return sResult;
    }

    QString sResult = QFileDialog::getSaveFileName(m_pParentWidget, tr("Save result as"), fileInfo.dir().filePath(sFileName), sFilter);

    if (!sResult.isEmpty() && HelperFiles::isSameFile(sResult, m_sFileName)) {
        QMessageBox::warning(m_pParentWidget, tr("Save result as"), tr("The original file is never overwritten. Choose another name."));
        return QString();
    }

    return sResult;
}

void HelperActions::_log(const QString &sTitle, const QStringList &listLines)
{
    QString sText = QString("[%1] %2").arg(sTitle, listLines.join(QString("\n    ")));
    emit logMessage(sText);
}

void HelperActions::_emitTable(const TABLE &table)
{
    for (qint32 i = 0; i < m_listTables.count(); i++) {
        if (m_listTables.at(i).sTitle == table.sTitle) {
            m_listTables.removeAt(i);
            break;
        }
    }

    m_listTables.append(table);
    emit tableReady(table);
}

void HelperActions::_showCancelled(const QString &sTitle)
{
    _log(sTitle, QStringList(tr("Cancelled")));
    emit resultReady(QString("result:") + sTitle, tr("%1: cancelled").arg(sTitle),
                     QString("<h3>%1</h3><p>%2</p>").arg(sTitle.toHtmlEscaped(), tr("Cancelled. The partial result was discarded and no file was kept; run it again from the Tools menus.")));
}

void HelperActions::_showError(const QString &sTitle, const QString &sError)
{
    _log(sTitle, QStringList(tr("FAILED: %1").arg(sError)));
    emit resultReady(QString("result:") + sTitle, tr("%1: failed").arg(sTitle),
                     QString("<h3>%1</h3><p style='color:#dc3c3c'><b>%2</b> %3</p>").arg(sTitle.toHtmlEscaped(), tr("Failed:"), sError.toHtmlEscaped()));
}

void HelperActions::_finishFileAction(const QString &sTitle, bool bSuccess, const QString &sError, const QStringList &listLog, const QString &sOutput)
{
    QStringList listLines = listLog;
    QString sLogHtml = listLog.isEmpty() ? QString() : QString("<p><b>%1</b></p><pre style='font-size:small'>%2</pre>").arg(tr("Details:"), listLog.join("\n").toHtmlEscaped());

    if (!bSuccess) {
        listLines.append(tr("FAILED: %1").arg(sError));
        _log(sTitle, listLines);
        emit resultReady(QString("result:") + sTitle, tr("%1: failed").arg(sTitle),
                         QString("<h3>%1</h3><p style='color:#dc3c3c'><b>%2</b> %3</p>%4").arg(sTitle.toHtmlEscaped(), tr("Failed:"), sError.toHtmlEscaped(), sLogHtml));
        return;
    }

    listLines.append(tr("Result: %1").arg(QDir::toNativeSeparators(sOutput)));
    _log(sTitle, listLines);

    // the result page: where the file is and what to do with it next (links handled by the Packing tab)
    QStringList listLinks = {HelperDetailsView::linkTo("open", sOutput, tr("Open in DiE")), HelperDetailsView::linkTo("compare", sOutput, tr("Compare before/after")),
                             HelperDetailsView::linkTo("folder", sOutput, tr("Show folder"))};
    QString sHtml = QString("<h3>%1</h3><p style='color:#46aa5a'><b>%2</b></p><p>%3</p><p>%4</p>%5")
                        .arg(sTitle.toHtmlEscaped(), tr("Done."), QDir::toNativeSeparators(sOutput).toHtmlEscaped(), listLinks.join(" &nbsp;&middot;&nbsp; "), sLogHtml);
    emit resultReady(QString("result:") + sTitle, tr("%1: done").arg(sTitle), sHtml);
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 1

void HelperActions::onUnpack()
{
    const QString sTitle = tr("Unpack %1").arg(m_sUnpacker);

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("unpacked"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperUnpacker::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperUnpacker::unpack(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onRepairUpx()
{
    const QString sTitle = tr("Repair UPX header");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("unpacked"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperUnpacker::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperUnpacker::repairUpx(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onFindOep()
{
    const QString sTitle = tr("Find OEP");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperOepFinder::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperOepFinder::find(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    TABLE table = {};
    table.sTitle = tr("OEP candidates");
    table.listHeaders = {tr("Confidence"), tr("OEP (VA)"), tr("RVA"), tr("Section"), tr("Rule"), tr("Details"), tr("Jump site")};
    m_listOepRVAs.clear();

    for (const HelperOepFinder::CANDIDATE &candidate : result.listCandidates) {
        table.listRows.append({QString("%1%").arg(candidate.nConfidence), _hex(candidate.nAddress), _hex(candidate.nRVA), candidate.sSection, candidate.sRule,
                               candidate.sDetails, _hex(candidate.nJumpSiteAddress)});
        table.listLocations.append(_location(HelperEvidence::LOCATION_DISASM, candidate.nOffset, 1, candidate.nJumpSiteAddress ? candidate.nJumpSiteAddress : candidate.nAddress));
        m_listOepRVAs.append(candidate.nRVA);
    }

    if (result.listCandidates.isEmpty()) {
        table.listRows.append({QString(), QString(), QString(), QString(), tr("no candidate"), result.listTrace.isEmpty() ? QString() : result.listTrace.last(), QString()});
        table.listLocations.append(HelperEvidence::INDICATOR());
    }

    _emitTable(table);
    _log(sTitle, QStringList(tr("%1 candidate(s); walk log:").arg(result.listCandidates.count())) + result.listTrace.mid(0, 60));
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 2

void HelperActions::onDecompress()
{
    const QString sTitle = tr("Decompress (generic)");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperDecompressor::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperDecompressor::scan(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    TABLE table = {};
    table.sTitle = tr("Compressed blobs");
    table.listHeaders = {tr("Score"), tr("Algorithm"), tr("Offset"), tr("Section"), tr("Packed size"), tr("Unpacked size"), tr("Details")};

    for (const HelperDecompressor::BLOB &blob : result.listBlobs) {
        table.listRows.append({QString::number(blob.nScore), HelperDecompressor::algoToString(blob.algo), _hex(blob.nOffset), blob.sSection,
                               (blob.nCompressedSize >= 0) ? _hex(blob.nCompressedSize) : QString("?"), _hex(blob.baData.size()), blob.sDetails});
        table.listLocations.append(_location(HelperEvidence::LOCATION_HEX, blob.nOffset, qMax<qint64>(blob.nCompressedSize, 1), 0));
    }

    _emitTable(table);
    _log(sTitle, result.listLog.mid(0, 60));

    if (result.listBlobs.isEmpty()) {
        _showError(sTitle, tr("No compressed stream recognised (tried NRV2B/D/E, LZMA, aPLib, zlib, deflate, LZNT1)."));
        return;
    }

    // choose a blob, then rebuild a PE with it (or just save the raw data)
    QStringList listItems;

    for (const HelperDecompressor::BLOB &blob : result.listBlobs) {
        listItems.append(QString("%1 at %2 -> %3 bytes (score %4)").arg(HelperDecompressor::algoToString(blob.algo), _hex(blob.nOffset)).arg(blob.baData.size()).arg(blob.nScore));
    }

    bool bOK = false;
    QString sItem = QInputDialog::getItem(m_pParentWidget, sTitle, tr("Decompressed stream to use:"), listItems, 0, false, &bOK);

    if (!bOK) {
        return;
    }

    const HelperDecompressor::BLOB &blob = result.listBlobs.at(listItems.indexOf(sItem));

    QMessageBox messageBox(m_pParentWidget);
    messageBox.setWindowTitle(sTitle);
    messageBox.setText(tr("Rebuild a PE with this data placed back into the image (entry point = best OEP candidate), or save the raw decompressed bytes?"));
    QPushButton *pButtonRebuild = messageBox.addButton(tr("Rebuild PE"), QMessageBox::AcceptRole);
    QPushButton *pButtonRaw = messageBox.addButton(tr("Save raw data"), QMessageBox::ActionRole);
    messageBox.addButton(QMessageBox::Cancel);
    messageBox.exec();

    if (messageBox.clickedButton() == pButtonRaw) {
        QString sOutput = _getOutputFileName(QString("blob.bin"), tr("Binary (*.bin);;All files (*)"));

        if (!sOutput.isEmpty()) {
            QFile file(sOutput);
            bool bSaved = file.open(QIODevice::WriteOnly) && (file.write(blob.baData) == blob.baData.size()) && file.flush();
            _finishFileAction(sTitle, bSaved, tr("Cannot write %1").arg(sOutput), QStringList(blob.sDetails), sOutput);
        }
    } else if (messageBox.clickedButton() == pButtonRebuild) {
        QString sOutput = _getOutputFileName(QString("rebuilt"), tr("Executables (*.exe *.dll);;All files (*)"));

        if (sOutput.isEmpty()) {
            return;
        }

        // the same "Decompress and rebuild" as the Assistant's step (UPX finishing, leftover data cleared, the
        // packer's own sections dropped, a complete EXE/DLL inside saved as it is)
        HelperUnpacker::RESULT result = {};
        bool bRebuildImports = HelperVerdict::isImportTableMissing(m_evidence);  // keep a complete import table as it is

        if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperUnpacker::rebuildFromBlob(sInput, sOutput, blob, bRebuildImports, pPdStruct); })) {
            QFile::remove(sOutput);
            _showCancelled(sTitle);
            return;
        }

        QStringList listLog = result.listLog;

        if (!result.sSummary.isEmpty()) {
            listLog.prepend(result.sSummary);
        }

        _finishFileAction(sTitle, result.bSuccess, result.sError, listLog, sOutput);
    }
}

void HelperActions::onDecryptStub()
{
    const QString sTitle = tr("Decrypt the code");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("decrypted"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperStubDecrypt::RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperStubDecrypt::decrypt(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    QStringList listLog = result.listLog;

    if (result.bSuccess) {
        listLog.prepend(tr("Code decrypted (%1 over RVA 0x%2, 0x%3 bytes); entry point set to the original one, RVA 0x%4%5.")
                            .arg(result.sTransform)
                            .arg(result.nRegionRVA, 0, 16)
                            .arg(result.nRegionSize, 0, 16)
                            .arg(result.nOepRVA, 0, 16)
                            .arg(result.bLoaderRemoved ? tr("; the packer's loader section removed") : QString()));
    } else {
        QFile::remove(sOutput);
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, listLog, sOutput);
}

void HelperActions::onHiddenImports()
{
    const QString sTitle = tr("Add hidden imports");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("hidden_imports"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperHiddenImports::RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperHiddenImports::write(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    if (!result.bSuccess) {
        QFile::remove(sOutput);
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onReadableCopy()
{
    const QString sTitle = tr("Readable copy");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("readable"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperReadableCopy::RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperReadableCopy::write(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    if (!result.bSuccess) {
        QFile::remove(sOutput);
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onRebuildImports()
{
    const QString sTitle = tr("Rebuild imports");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("imports"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperRebuild::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperRebuild::reconstructImports(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

// ---------------------------------------------------------------------------------------------------------------
// Tier 3

void HelperActions::onStrings()
{
    const QString sTitle = tr("Recover strings");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperStrings::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperStrings::recover(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    TABLE table = {};
    table.sTitle = tr("Recovered strings");
    table.listHeaders = {tr("Score"), tr("Method"), tr("Offset"), tr("Address"), tr("String")};

    for (const HelperStrings::RECORD &record : result.listRecords) {
        table.listRows.append({QString::number(record.nScore), record.sMethod, (record.nOffset >= 0) ? _hex(record.nOffset) : QString(), record.nAddress ? _hex(record.nAddress) : QString(),
                               record.sString});
        table.listLocations.append((record.nOffset >= 0) ? _location(HelperEvidence::LOCATION_HEX, record.nOffset, qMax(1, (int)record.sString.size()), 0)
                                                         : HelperEvidence::INDICATOR());
    }

    _emitTable(table);
    _log(sTitle, QStringList(tr("%1 string(s) recovered").arg(result.listRecords.count())));
}

void HelperActions::onApiHashes()
{
    const QString sTitle = tr("API hashes");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperApiHash::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperApiHash::scan(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    TABLE table = {};
    table.sTitle = tr("API hashes");
    table.listHeaders = {tr("Kind"), tr("Address"), tr("Value"), tr("Algorithm / callee"), tr("API")};

    for (const HelperApiHash::HIT &hit : result.listHits) {
        table.listRows.append({tr("hash"), hit.nAddress ? _hex(hit.nAddress) : _hex(hit.nOffset), QString("0x%1").arg(hit.nHash, 8, 16, QChar('0')), hit.sAlgorithm,
                               hit.sLibrary.isEmpty() ? hit.sFunction : QString("%1!%2").arg(hit.sLibrary, hit.sFunction)});
        table.listLocations.append(hit.nAddress ? _location(HelperEvidence::LOCATION_DISASM, hit.nOffset, 4, hit.nAddress) : _location(HelperEvidence::LOCATION_HEX, hit.nOffset, 4, 0));
    }

    for (const HelperApiHash::CALLSITE &callSite : result.listCallSites) {
        table.listRows.append({tr("call site"), _hex(callSite.nAddress), QString(), callSite.sCallee, callSite.sArgument});
        table.listLocations.append(_location(HelperEvidence::LOCATION_DISASM, -1, 1, callSite.nAddress));
    }

    _emitTable(table);
    _log(sTitle, QStringList(tr("%1 hash hit(s), %2 call site(s); %3 known API names").arg(result.listHits.count()).arg(result.listCallSites.count()).arg(result.nKnownApis)));
}

void HelperActions::onNetInfo()
{
    const QString sTitle = tr(".NET deobfuscation view");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperNetInfo::RESULT result = {};
    QString sInput = m_sFileName;
    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperNetInfo::analyze(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    TABLE table = {};
    table.sTitle = tr(".NET");
    table.listHeaders = {tr("Kind"), tr("Name / marker"), tr("Readable alias / details"), tr("Offset"), tr("Entropy")};

    for (const HelperNetInfo::MARKER &marker : result.listMarkers) {
        table.listRows.append({tr("marker"), marker.sName, marker.sDetails, QString(), QString()});
        table.listLocations.append(HelperEvidence::INDICATOR());
    }

    for (const HelperNetInfo::METHOD &method : result.listTopEntropyMethods) {
        table.listRows.append({tr("method body"), method.sName, tr("%1 bytes").arg(method.nSize), _hex(method.nOffset), QString::number(method.dEntropy, 'f', 2)});
        table.listLocations.append(_location(HelperEvidence::LOCATION_HEX, method.nOffset, method.nSize, 0));
    }

    for (const HelperNetInfo::NAME &name : result.listNames) {
        if (name.bObfuscated) {
            table.listRows.append({name.sKind, name.sOriginal, name.sAlias, QString(), QString()});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }
    }

    for (const QString &sString : result.listUserStrings) {
        table.listRows.append({tr("user string"), sString, QString(), QString(), QString()});
        table.listLocations.append(HelperEvidence::INDICATOR());
    }

    _emitTable(table);
    _log(sTitle, QStringList(tr("%1 marker(s), %2 name(s), %3 user string(s)").arg(result.listMarkers.count()).arg(result.listNames.count()).arg(result.listUserStrings.count())));
}

void HelperActions::onLibraries()
{
    const QString sTitle = tr("Library functions");

    if (!_isReady(sTitle)) {
        return;
    }

    HelperLibSigs::RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperLibSigs::identify(sInput, pPdStruct); })) {
        _showCancelled(sTitle);
        return;
    }

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    QStringList listSummary;
    listSummary.append(tr("Built with: %1").arg(result.listToolchains.isEmpty() ? tr("unknown") : HelperLibSigs::toolchainsToString(result.listToolchains)));

    for (const HelperLibSigs::LIBRARY &library : result.listLibraries) {
        listSummary.append(tr("%1: %2 function(s)").arg(library.sDescription.isEmpty() ? library.sKey : library.sDescription).arg(library.nFunctions));
    }

    if (!result.sAdvice.isEmpty()) {
        listSummary.append(result.sAdvice);
    }

    _log(sTitle, listSummary + result.listLog);

    if (result.listMatches.isEmpty()) {
        QString sHtml = QString("<h3>%1</h3><p>%2</p>").arg(sTitle, tr("No library function recognised (%1 signature(s) tried).").arg(result.nSignatures));

        for (const QString &sLine : listSummary) {
            sHtml += QString("<p>%1</p>").arg(sLine.toHtmlEscaped());
        }

        emit resultReady(QString("result:") + sTitle, tr("%1: none").arg(sTitle), sHtml);
        return;
    }

    TABLE table = {};
    table.sTitle = sTitle;
    table.listHeaders = {tr("Address"), tr("Name"), tr("Library"), tr("Size"), tr("Calls confirmed")};

    for (const HelperLibSigs::MATCH &match : result.listMatches) {
        table.listRows.append({_hex(match.nAddress), match.sName, match.sLibrary, QString::number(match.nSize), QString::number(match.nConfirmed)});
        table.listLocations.append(_location(HelperEvidence::LOCATION_DISASM, match.nOffset, match.nSize, match.nAddress));
    }

    _emitTable(table);
}

// ---------------------------------------------------------------------------------------------------------------
// PE surgery (copies)

// ---------------------------------------------------------------------------------------------------------------
// .NET: unwrap, rename, decompile

bool HelperActions::_isNetBundle() const
{
    for (const XScanEngine::SCANSTRUCT &record : m_listRecords) {
        if (record.sName.contains("single-file bundle", Qt::CaseInsensitive)) {
            return true;
        }
    }

    return false;
}

QString HelperActions::_getOutputFolder(const QString &sSuffix)
{
    QFileInfo fileInfo(m_sFileName);
    QString sParent = HelperSettings::getOutputFolder();

    if (sParent.isEmpty()) {
        sParent = QFileDialog::getExistingDirectory(m_pParentWidget, tr("Where should the new folder go?"), fileInfo.absolutePath());

        if (sParent.isEmpty()) {
            return QString();
        }
    }

    QString sResult = QDir(sParent).filePath(QString("%1.%2").arg(fileInfo.completeBaseName(), sSuffix));

    for (qint32 i = 2; QFileInfo::exists(sResult) && (i < 1000); i++) {
        sResult = QDir(sParent).filePath(QString("%1.%2_%3").arg(fileInfo.completeBaseName(), sSuffix).arg(i));
    }

    return sResult;
}

void HelperActions::_finishFolderAction(const QString &sTitle, bool bSuccess, const QString &sError, const QStringList &listLog, const QString &sFolder)
{
    QString sLogHtml = listLog.isEmpty() ? QString() : QString("<p><b>%1</b></p><pre style='font-size:small'>%2</pre>").arg(tr("Details:"), listLog.join("\n").toHtmlEscaped());
    QStringList listLines = listLog;

    if (!bSuccess) {
        listLines.append(tr("FAILED: %1").arg(sError));
        _log(sTitle, listLines);
        emit resultReady(QString("result:") + sTitle, tr("%1: failed").arg(sTitle),
                         QString("<h3>%1</h3><p style='color:#dc3c3c'><b>%2</b> %3</p>%4").arg(sTitle.toHtmlEscaped(), tr("Failed:"), sError.toHtmlEscaped(), sLogHtml));
        return;
    }

    listLines.append(tr("Result: %1").arg(QDir::toNativeSeparators(sFolder)));
    _log(sTitle, listLines);
    QString sHtml = QString("<h3>%1</h3><p style='color:#46aa5a'><b>%2</b></p><p>%3</p><p>%4</p>%5")
                        .arg(sTitle.toHtmlEscaped(), tr("Done."), QDir::toNativeSeparators(sFolder).toHtmlEscaped(), HelperDetailsView::linkTo("file", sFolder, tr("Open folder")),
                             sLogHtml);
    emit resultReady(QString("result:") + sTitle, tr("%1: done").arg(sTitle), sHtml);
}

void HelperActions::onNetUnwrap()
{
    const QString sTitle = tr(".NET: extract carried files");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sFolder = _getOutputFolder("files");

    if (sFolder.isEmpty()) {
        return;
    }

    HelperNetClean::UNWRAP_RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperNetClean::unwrap(sInput, sFolder, pPdStruct); })) {
        QDir(sFolder).removeRecursively();
        _showCancelled(sTitle);
        return;
    }

    if (result.bSuccess) {
        TABLE table = {};
        table.sTitle = tr(".NET: files the program carries");
        table.listHeaders = {tr("File"), tr("What"), tr("Size (bytes)")};

        for (const HelperNetClean::EXTRACTED &file : result.listFiles) {
            table.listRows.append({QDir::toNativeSeparators(QDir(sFolder).relativeFilePath(file.sPath)), file.sWhat, QString::number(file.nSize)});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        _emitTable(table);

        if (!result.sMainAssembly.isEmpty()) {
            result.listLog.append(tr("The application's own assembly: %1 (open it in DiE to go on)").arg(QDir::toNativeSeparators(result.sMainAssembly)));
        }
    }

    _finishFolderAction(sTitle, result.bSuccess, result.sError, result.listLog, sFolder);
}

void HelperActions::onPayloads()
{
    const QString sTitle = tr("Extract hidden programs");

    if (!_isReady(sTitle) || !_hasEvidence(sTitle)) {
        return;
    }

    QString sFolder = _getOutputFolder("payloads");

    if (sFolder.isEmpty()) {
        return;
    }

    HelperPayload::EXTRACT_RESULT result = {};
    QString sInput = m_sFileName;
    const QList<HelperPayload::PAYLOAD> listPayloads = m_evidence.listPayloads;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperPayload::extract(sInput, listPayloads, sFolder, pPdStruct); })) {
        QDir(sFolder).removeRecursively();
        _showCancelled(sTitle);
        return;
    }

    if (result.bSuccess) {
        TABLE table = {};
        table.sTitle = tr("Programs hidden inside the file");
        table.listHeaders = {tr("File"), tr("Type"), tr("Found in"), tr("How it was stored"), tr("Size (bytes)"), tr("SHA-256")};

        for (const HelperPayload::EXTRACTED &file : result.listFiles) {
            table.listRows.append({QFileInfo(file.sPath).fileName(), file.payload.sType, file.payload.sWhere, HelperPayload::methodToString(file.payload), QString::number(file.payload.nSize),
                                   file.sSha256});
            table.listLocations.append(_location(HelperEvidence::LOCATION_HEX, file.payload.nOffset, file.payload.nStoredSize, 0));
        }

        _emitTable(table);
    }

    _finishFolderAction(sTitle, result.bSuccess, result.sError, result.listLog, sFolder);
}

void HelperActions::onSource()
{
    const QString sTitle = tr("Extract the program's files");

    if (!_isReady(sTitle) || !_hasEvidence(sTitle)) {
        return;
    }

    QString sFolder = _getOutputFolder("files");

    if (sFolder.isEmpty()) {
        return;
    }

    HelperWrapper::EXTRACT_RESULT result = {};
    QString sInput = m_sFileName;
    const HelperWrapper::PROBE wrapper = m_evidence.wrapper;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperWrapper::extract(sInput, wrapper, sFolder, pPdStruct); })) {
        QDir(sFolder).removeRecursively();
        _showCancelled(sTitle);
        return;
    }

    if (result.bSuccess) {
        TABLE table = {};
        table.sTitle = wrapper.bInstaller ? tr("Files the %1 installer carries").arg(wrapper.sName) : tr("Files of the %1 program").arg(wrapper.sLanguage);
        table.listHeaders = {tr("File"), tr("What"), tr("Size (bytes)")};

        for (const HelperWrapper::EXTRACTED &file : result.listFiles) {
            if (table.listRows.count() >= 1000) {
                break;
            }

            table.listRows.append({QDir::toNativeSeparators(QDir(sFolder).relativeFilePath(file.sPath)), file.sWhat, QString::number(file.nSize)});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        _emitTable(table);
    }

    _finishFolderAction(sTitle, result.bSuccess, result.sError, result.listLog, sFolder);
}

void HelperActions::onNetRename()
{
    const QString sTitle = tr(".NET: readable names");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("readable"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperNetClean::RENAME_RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperNetClean::rename(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    if (result.bSuccess) {
        TABLE table = {};
        table.sTitle = tr(".NET: scrambled names and their new names");
        table.listHeaders = {tr("Kind"), tr("Scrambled name"), tr("New name")};

        for (const HelperNetClean::RENAMED &renamed : result.listRenamed) {
            table.listRows.append({renamed.sKind, renamed.sOld, renamed.sNew});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        _emitTable(table);
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onNetStrings()
{
    const QString sTitle = tr(".NET: decrypt strings");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("strings"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    HelperCil::RESULT result = {};
    QString sInput = m_sFileName;

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperCil::decryptStrings(sInput, sOutput, pPdStruct); })) {
        QFile::remove(sOutput);
        _showCancelled(sTitle);
        return;
    }

    if (!result.listSites.isEmpty() || !result.listFailed.isEmpty()) {
        TABLE table = {};
        table.sTitle = tr(".NET: decrypted strings");
        table.listHeaders = {tr("Method"), tr("IL offset"), tr("Decryptor"), tr("Text")};

        for (const HelperCil::SITE &site : result.listSites) {
            table.listRows.append({site.sMethod, QString("IL_%1").arg(site.nOffset, 4, 16, QChar('0')), site.sDecryptor, site.sText});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        for (const QString &sFailed : result.listFailed) {
            table.listRows.append({sFailed, QString(), QString(), tr("(left as it was)")});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        _emitTable(table);
    }

    if (!result.bSuccess && (result.nCandidates == 0)) {
        // nothing to decrypt is a finding, not a failure
        _log(sTitle, QStringList(result.sError));
        emit resultReady(QString("result:") + sTitle, tr("%1: none").arg(sTitle), QString("<h3>%1</h3><p>%2</p>").arg(sTitle.toHtmlEscaped(), result.sError.toHtmlEscaped()));
        return;
    }

    _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
}

void HelperActions::onNetDecompile()
{
    const QString sTitle = tr(".NET: decompile to C#");

    if (!_isReady(sTitle)) {
        return;
    }

    if (HelperNetClean::findIlSpyCmd().isEmpty()) {
        _showError(sTitle, HelperNetClean::ilSpyInstallAdvice());
        return;
    }

    QString sFolder = _getOutputFolder("src");

    if (sFolder.isEmpty()) {
        return;
    }

    HelperNetClean::DECOMPILE_RESULT result = {};
    QString sInput = m_sFileName;
    QStringList listReferences = {QFileInfo(m_sFileName).absolutePath()};

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) { result = HelperNetClean::decompile(sInput, sFolder, listReferences, pPdStruct); })) {
        QDir(sFolder).removeRecursively();
        _showCancelled(sTitle);
        return;
    }

    if (result.bSuccess) {
        TABLE table = {};
        table.sTitle = tr(".NET: C# source written by ILSpy");
        table.listHeaders = {tr("File")};

        for (const QString &sFile : result.listFiles) {
            table.listRows.append({sFile});
            table.listLocations.append(HelperEvidence::INDICATOR());
        }

        _emitTable(table);
    }

    _finishFolderAction(sTitle, result.bSuccess, result.sError, result.listLog, sFolder);
}

void HelperActions::onSetEntryPoint(){
    const QString sTitle = tr("Set entry point");

    if (!_isReady(sTitle) || !_hasEvidence(sTitle)) {
        return;
    }

    if (m_evidence.bIsNET) {
        QMessageBox::information(m_pParentWidget, sTitle, tr("A .NET program starts at the method named in its .NET header; the PE entry point is only a stub."));
        return;
    }

    qint64 nDefault = m_listOepRVAs.isEmpty() ? m_evidence.nEntryPointRVA : m_listOepRVAs.first();
    bool bOK = false;
    QString sValue = QInputDialog::getText(m_pParentWidget, sTitle, tr("New entry point RVA (hex). Pre-filled with the best OEP candidate if \"Find OEP\" ran:"),
                                           QLineEdit::Normal, QString::number(nDefault, 16), &bOK);

    if (!bOK) {
        return;
    }

    qint64 nRVA = sValue.trimmed().remove("0x", Qt::CaseInsensitive).toLongLong(&bOK, 16);

    if (!bOK) {
        QMessageBox::warning(m_pParentWidget, sTitle, tr("Not a hex number: %1").arg(sValue));
        return;
    }

    // the new entry point must be inside a section of the image
    QString sSection;

    for (const HelperEvidence::SECTION &section : m_evidence.listSections) {
        if ((section.nIndex >= 0) && (nRVA >= section.nRVA) && (nRVA < section.nRVA + qMax(section.nVirtualSize, section.nRawSize))) {
            sSection = section.sName;
            break;
        }
    }

    if (sSection.isEmpty() || (nRVA <= 0)) {
        QMessageBox::warning(m_pParentWidget, sTitle, tr("RVA 0x%1 is not inside any section of the file; nothing was written.").arg(nRVA, 0, 16));
        return;
    }

    QString sOutput = _getOutputFileName(QString("ep"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::setEntryPoint(m_sFileName, sOutput, nRVA);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onStripOverlay()
{
    const QString sTitle = tr("Strip overlay");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("nooverlay"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::stripOverlay(m_sFileName, sOutput);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onSaveOverlay()
{
    const QString sTitle = tr("Save overlay");

    if (!_isReady(sTitle) || !_hasEvidence(sTitle)) {
        return;
    }

    if ((m_evidence.nOverlayOffset <= 0) || (m_evidence.nOverlaySize <= 0)) {
        QMessageBox::information(m_pParentWidget, sTitle, tr("The file has no overlay."));
        return;
    }

    QString sOutput = _getOutputFileName(QString("overlay.bin"), tr("Binary (*.bin);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::saveRange(m_sFileName, sOutput, m_evidence.nOverlayOffset, m_evidence.nOverlaySize);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onSaveSection()
{
    const QString sTitle = tr("Save section");

    if (!_isReady(sTitle)) {
        return;
    }

    QStringList listItems;
    QList<qint32> listIndexes;

    for (qint32 i = 0; i < m_evidence.listSections.count(); i++) {
        const HelperEvidence::SECTION &section = m_evidence.listSections.at(i);

        if (section.nRawSize > 0) {
            listItems.append(QString("%1 (offset %2, %3 bytes, entropy %4)").arg(section.sName, _hex(section.nRawOffset)).arg(section.nRawSize).arg(section.dEntropy, 0, 'f', 2));
            listIndexes.append(i);
        }
    }

    bool bOK = false;
    QString sItem = QInputDialog::getItem(m_pParentWidget, sTitle, tr("Section:"), listItems, 0, false, &bOK);

    if (!bOK || sItem.isEmpty()) {
        return;
    }

    const HelperEvidence::SECTION &section = m_evidence.listSections.at(listIndexes.at(listItems.indexOf(sItem)));
    QString sSafeName = section.sName;
    sSafeName.replace(QRegularExpression("[^A-Za-z0-9_]"), "_");
    QString sOutput = _getOutputFileName(QString("%1.bin").arg(sSafeName.isEmpty() ? QString("section") : sSafeName), tr("Binary (*.bin);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::saveRange(m_sFileName, sOutput, section.nRawOffset, section.nRawSize);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onRestoreFlags()
{
    const QString sTitle = tr("Restore section flags");

    if (!_isReady(sTitle)) {
        return;
    }

    // as the Assistant: a packed file's unpacking code writes into its sections, so the copy would not run
    if (_isStillPacked() &&
        (QMessageBox::question(m_pParentWidget, sTitle,
                               tr("The file is still packed: its unpacking code writes into the sections whose flags this changes, so the copy will "
                                  "probably not run. Unpack it first.\n\nChange the flags anyway (for reading only)?"),
                               QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("flags"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::restoreSectionFlags(m_sFileName, sOutput);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onRenameSection()
{
    const QString sTitle = tr("Rename section");

    if (!_isReady(sTitle)) {
        return;
    }

    QStringList listItems;
    QList<qint32> listHeaderIndexes;

    for (const HelperEvidence::SECTION &section : m_evidence.listSections) {
        if (section.nIndex >= 0) {
            listItems.append(QString("#%1 %2").arg(section.nIndex).arg(section.sName));
            listHeaderIndexes.append(section.nIndex);
        }
    }

    bool bOK = false;
    QString sItem = QInputDialog::getItem(m_pParentWidget, sTitle, tr("Section:"), listItems, 0, false, &bOK);

    if (!bOK || sItem.isEmpty()) {
        return;
    }

    QString sName = QInputDialog::getText(m_pParentWidget, sTitle, tr("New name (max 8 characters):"), QLineEdit::Normal, QString(), &bOK);

    if (!bOK || sName.isEmpty()) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("renamed"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::renameSection(m_sFileName, sOutput, listHeaderIndexes.at(listItems.indexOf(sItem)), sName);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onRemoveTls()
{
    const QString sTitle = tr("Stop TLS callbacks");

    if (!_isReady(sTitle)) {
        return;
    }

    // the same two ways as the Assistant: neutralize (the default: only the callback list is emptied, thread-local
    // data stays) or remove the whole TLS directory (breaks programs that use thread-local variables)
    QMessageBox messageBox(m_pParentWidget);
    messageBox.setWindowTitle(sTitle);
    messageBox.setText(tr("TLS callbacks run before the entry point. Neutralize them (the callback list is emptied, the program's thread-local data "
                          "stays), or remove the whole TLS directory (also removes the thread-local data, which can break the program)?"));
    QPushButton *pButtonNeutralize = messageBox.addButton(tr("Neutralize"), QMessageBox::AcceptRole);
    QPushButton *pButtonRemove = messageBox.addButton(tr("Remove the directory"), QMessageBox::ActionRole);
    messageBox.addButton(QMessageBox::Cancel);
    messageBox.setDefaultButton(pButtonNeutralize);
    messageBox.exec();

    bool bNeutralize = (messageBox.clickedButton() == pButtonNeutralize);

    if (!bNeutralize && (messageBox.clickedButton() != pButtonRemove)) {
        return;
    }

    QString sOutput = _getOutputFileName(bNeutralize ? QString("tls_neutralized") : QString("notls"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result =
            bNeutralize ? HelperPeSurgery::neutralizeTlsCallbacks(m_sFileName, sOutput) : HelperPeSurgery::removeTls(m_sFileName, sOutput);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

void HelperActions::onFixChecksum()
{
    const QString sTitle = tr("Fix checksum");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("checksum"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (!sOutput.isEmpty()) {
        HelperPeSurgery::RESULT result = HelperPeSurgery::fixChecksum(m_sFileName, sOutput);
        _finishFileAction(sTitle, result.bSuccess, result.sError, result.listLog, sOutput);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// More

void HelperActions::onExtract()
{
    if (!_isReady(tr("Extract"))) {
        return;
    }

    QFile file(m_sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }

    FW_DEF::OPTIONS options = {};
    options.nStartType = SPE::TYPE_EXTRACTOR;
    options.nImageBase = -1;

    DialogPE dialog(m_pParentWidget);

    if (m_pShortcuts && m_pOptions) {
        dialog.setGlobal(m_pShortcuts, m_pOptions);
    }

    dialog.setData(&file, options);
    dialog.exec();

    file.close();
}

void HelperActions::onReport()
{
    const QString sTitle = tr("Export report");

    if (!_isReady(sTitle)) {
        return;
    }

    QString sOutput = _getOutputFileName(QString("report.html"), tr("HTML (*.html);;Markdown (*.md);;JSON (*.json)"));

    if (sOutput.isEmpty()) {
        return;
    }

    QList<HelperReport::EXTRA> listExtras;

    for (const TABLE &table : m_listTables) {
        HelperReport::EXTRA extra = {};
        extra.sTitle = table.sTitle;
        extra.listHeaders = table.listHeaders;
        extra.listRows = table.listRows;
        listExtras.append(extra);
    }

    HelperEvidence::RESULT evidence = m_bHasEvidence ? m_evidence : HelperEvidence::analyze(m_sFileName);
    QString sContent = HelperReport::build(HelperReport::formatFromFileName(sOutput), m_sFileName, evidence, m_listRecords, listExtras);
    bool bSaved = HelperReport::save(sOutput, sContent);

    _finishFileAction(sTitle, bSaved, tr("Cannot write %1").arg(sOutput), QStringList(tr("%1 result table(s) included").arg(listExtras.count())), sOutput);
}

void HelperActions::onAnnotate()
{
    const QString sTitle = tr("Ghidra / IDA scripts");

    if (!_isReady(sTitle)) {
        return;
    }

    QFileInfo fileInfo(m_sFileName);
    QString sFolder = HelperSettings::getOutputFolder();

    if (sFolder.isEmpty()) {
        sFolder = QFileDialog::getExistingDirectory(m_pParentWidget, tr("Where should the scripts go?"), fileInfo.absolutePath());

        if (sFolder.isEmpty()) {
            return;
        }
    }

    // <name>.ghidra.py / <name>.ida.py, or <name>_2... when an earlier pair is there
    QString sBaseName = fileInfo.completeBaseName();

    for (qint32 i = 2; (QFileInfo::exists(QDir(sFolder).filePath(sBaseName + ".ghidra.py")) || QFileInfo::exists(QDir(sFolder).filePath(sBaseName + ".ida.py"))) && (i < 1000);
         i++) {
        sBaseName = QString("%1_%2").arg(fileInfo.completeBaseName()).arg(i);
    }

    QString sInput = m_sFileName;
    QStringList listLog;
    HelperAnnotate::RESULT result = {};

    if (!_run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) {
            HelperAnnotate::INPUT input = HelperAnnotate::collect(sInput, &listLog, pPdStruct);

            if (XBinary::isPdStructNotCanceled(pPdStruct)) {
                result = HelperAnnotate::write(input, sFolder, sBaseName);
            }
        })) {
        _showCancelled(sTitle);
        return;
    }

    listLog = result.listLog + listLog;

    if (!result.bSuccess) {
        _finishFolderAction(sTitle, false, result.sError, listLog, sFolder);
        return;
    }

    _log(sTitle, listLog);

    QString sLogHtml = QString("<pre style='font-size:small'>%1</pre>").arg(listLog.join("\n").toHtmlEscaped());
    QString sHtml = QString("<h3>%1</h3><p style='color:#46aa5a'><b>%2</b> %3</p><p>%4<br>%5</p><p>%6</p>%7")
                        .arg(sTitle.toHtmlEscaped(), tr("Done."),
                             tr("%1 name(s) and %2 comment(s).").arg(result.nLabels).arg(result.nComments).toHtmlEscaped(),
                             HelperDetailsView::linkTo("folder", result.sGhidraScript, QFileInfo(result.sGhidraScript).fileName()),
                             HelperDetailsView::linkTo("folder", result.sIdaScript, QFileInfo(result.sIdaScript).fileName()),
                             tr("Run the matching script on this file in Ghidra (Script Manager) or IDA (File -> Script file).")
                                 .toHtmlEscaped(),
                             sLogHtml);
    emit resultReady(QString("result:") + sTitle, tr("%1: done").arg(sTitle), sHtml);
}

void HelperActions::onSignature()
{
    const QString sTitle = tr("Make custom signature");

    if (!_isReady(sTitle)) {
        return;
    }

    bool bOK = false;
    QString sType = QInputDialog::getItem(m_pParentWidget, sTitle, tr("Type:"), {"packer", "protector", "cryptor", "joiner", "installer", "malware", "tool"}, 0, true, &bOK);

    if (!bOK || sType.isEmpty()) {
        return;
    }

    QString sName = QInputDialog::getText(m_pParentWidget, sTitle, tr("Name (shown by DiE):"), QLineEdit::Normal, QFileInfo(m_sFileName).completeBaseName(), &bOK);

    if (!bOK || sName.isEmpty()) {
        return;
    }

    HelperSignatureMaker::RESULT result = HelperSignatureMaker::makeFromEntryPoint(m_sFileName, sType, sName);

    if (!result.bIsValid) {
        _showError(sTitle, result.sError);
        return;
    }

    QString sDbCustom = m_pOptions ? XOptions::convertPathName(m_pOptions->getValue(XOptions::ID_SCAN_DIE_DATABASE_CUSTOM_PATH).toString()) : QString();

    if (sDbCustom.isEmpty()) {
        sDbCustom = XOptions::convertPathName(QString("$data/db_custom"));
    }

    QMessageBox messageBox(m_pParentWidget);
    messageBox.setWindowTitle(sTitle);
    messageBox.setText(tr("Pattern: %1\n\nSave to the custom database (%2)?").arg(result.sPattern, QDir::toNativeSeparators(sDbCustom)));
    messageBox.setDetailedText(result.sScript + QString("\n\n") + result.listNotes.join("\n"));
    messageBox.setStandardButtons(QMessageBox::Save | QMessageBox::Cancel);

    if (messageBox.exec() != QMessageBox::Save) {
        return;
    }

    QString sSavedFileName;
    QString sError;
    bool bSaved = HelperSignatureMaker::save(sDbCustom, result, sType, sName, false, &sSavedFileName, &sError);

    if (!bSaved && QFileInfo::exists(sSavedFileName) &&
        (QMessageBox::question(m_pParentWidget, sTitle, tr("%1 exists. Overwrite?").arg(QDir::toNativeSeparators(sSavedFileName))) == QMessageBox::Yes)) {
        bSaved = HelperSignatureMaker::save(sDbCustom, result, sType, sName, true, &sSavedFileName, &sError);
    }

    QStringList listLog = result.listNotes;
    listLog.append(tr("Rescan (or restart DiE) to load it. To keep it across rebuilds, also copy it into the repo's db_custom/PE folder."));
    _finishFileAction(sTitle, bSaved, sError, listLog, sSavedFileName);
}

void HelperActions::onBatch()
{
    HelperBatchDialog dialog(m_pParentWidget, m_pOptions);
    dialog.exec();
}

// ---------------------------------------------------------------------------------------------------------------
// External tools (optional; the user configures the executables; they only see copies)

void HelperActions::onExternalTool(qint32 nTool)
{
    HelperSettings::TOOL tool = (HelperSettings::TOOL)nTool;
    QString sProgram = HelperSettings::getToolPath(tool);
    QString sTitle = (tool == HelperSettings::TOOL_UPX) ? QString("upx -d") : ((tool == HelperSettings::TOOL_DE4DOT) ? QString("de4dot") : HelperSettings::getCustomToolName());

    if (!_isReady(sTitle)) {
        return;
    }

    if (!QFileInfo(sProgram).isFile()) {
        _showError(sTitle, tr("Tool not found: %1 (Options -> Helper)").arg(sProgram));
        return;
    }

    QString sOutput = _getOutputFileName((tool == HelperSettings::TOOL_DE4DOT) ? QString("cleaned") : QString("unpacked"), tr("Executables (*.exe *.dll);;All files (*)"));

    if (sOutput.isEmpty()) {
        return;
    }

    // the tool only ever gets a copy: the original stays untouched even if the tool misbehaves
    QString sCopy = QDir(QFileInfo(sOutput).absolutePath()).filePath(QFileInfo(m_sFileName).fileName() + QString(".input.tmp"));
    QFile::remove(sCopy);
    QFile::remove(sOutput);

    if (!QFile::copy(m_sFileName, sCopy)) {
        _showError(sTitle, tr("Cannot create a working copy in %1").arg(QFileInfo(sOutput).absolutePath()));
        return;
    }

    QStringList listArguments;

    if (tool == HelperSettings::TOOL_UPX) {
        listArguments = {"-d", "-o", sOutput, sCopy};
    } else if (tool == HelperSettings::TOOL_DE4DOT) {
        listArguments = {"-f", sCopy, "-o", sOutput};
    } else {
        listArguments = QProcess::splitCommand(HelperSettings::getCustomToolArguments());

        for (QString &sArgument : listArguments) {  // after the split: the paths may hold spaces
            sArgument.replace("%in%", sCopy).replace("%out%", sOutput);
        }
    }

    QStringList listLog;
    listLog.append(QString("%1 %2").arg(QDir::toNativeSeparators(sProgram), listArguments.join(' ')));
    qint32 nExitCode = -1;
    bool bFinished = false;

    _run(sTitle, [&](XBinary::PDSTRUCT *pPdStruct) {
        QProcess process;
        process.setProcessChannelMode(QProcess::MergedChannels);
        process.start(sProgram, listArguments);

        if (!process.waitForStarted(10000)) {
            listLog.append(tr("Cannot start: %1").arg(process.errorString()));
            return;
        }

        while (!process.waitForFinished(200)) {
            if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
                process.kill();
                process.waitForFinished(2000);
                listLog.append(tr("Cancelled"));
                return;
            }
        }

        bFinished = true;
        nExitCode = process.exitCode();
        listLog.append(QString::fromLocal8Bit(process.readAll()).trimmed().split('\n'));
    });

    QFile::remove(sCopy);

    bool bSuccess = bFinished && (nExitCode == 0) && QFileInfo::exists(sOutput);
    _finishFileAction(sTitle, bSuccess, tr("%1 failed (exit code %2)").arg(sTitle).arg(nExitCode), listLog, sOutput);
}
