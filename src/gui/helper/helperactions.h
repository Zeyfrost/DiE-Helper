// DiE Helper (fork addition): the "Actions" toolbar of the Packing tab - static unpacking, OEP finding,
// generic decompression + rebuild, string / API-hash / .NET deobfuscation views, PE surgery on copies,
// reports, signature maker, batch scan and optional external tools. Every action reads the original file
// and writes NEW files only; nothing is ever executed (external tools run on copies, by the user's choice).
#ifndef HELPERACTIONS_H
#define HELPERACTIONS_H

#include <QObject>
#include <QStringList>
#include <functional>

#include "helperevidence.h"
#include "xscanengine.h"

class QAction;
class QMenu;
class QToolButton;
class QWidget;
class HelperProgress;
class XOptions;
class XShortcuts;

class HelperActions : public QObject {
    Q_OBJECT

public:
    // A result table for the Packing tab; each row may carry a location (hex offset or disasm address)
    struct TABLE {
        QString sTitle;
        QStringList listHeaders;
        QList<QStringList> listRows;
        QList<HelperEvidence::INDICATOR> listLocations;  // same length as listRows; LOCATION_NONE = no link
    };

    explicit HelperActions(QWidget *pParent);

    // Runs function on a worker thread under DiE's progress dialog (Cancel supported); blocks until it is done
    static bool runInBackground(QWidget *pParent, XShortcuts *pShortcuts, XOptions *pOptions, const QString &sTitle,
                                const std::function<void(XBinary::PDSTRUCT *)> &function);
    // Section maps + scores of two files, one above the other
    static void showCompareDialog(QWidget *pParent, const QString &sBefore, const QString &sAfter);

    // Four menu buttons by purpose: Unpack, Decode, Repair PE, Export
    QWidget *createToolBar(QWidget *pParent);
    void setGlobal(XShortcuts *pShortcuts, XOptions *pOptions);
    void setProgress(HelperProgress *pProgress);  // jobs show their progress inline there (else DiE's progress dialog)
    void setFileName(const QString &sFileName);
    void setContext(const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords);

signals:
    void tableReady(const HelperActions::TABLE &table);
    void resultReady(const QString &sKey, const QString &sTitle, const QString &sHtml);  // a file result or an error, for the details panel
    void logMessage(const QString &sText);
    void openFileRequested(const QString &sFileName);

private slots:
    void onUnpack();
    void onRepairUpx();
    void onFindOep();
    void onDecompress();
    void onDecryptStub();
    void onHiddenImports();
    void onReadableCopy();
    void onPayloads();
    void onSource();
    bool _hasEvidence(const QString &sTitle);
    bool _isStillPacked() const;
    void onStrings();
    void onApiHashes();
    void onNetInfo();
    void onLibraries();
    void onNetRename();
    void onNetUnwrap();
    void onNetStrings();
    void onNetDecompile();
    void onSetEntryPoint();
    void onStripOverlay();
    void onSaveOverlay();
    void onSaveSection();
    void onRestoreFlags();
    void onRenameSection();
    void onRemoveTls();
    void onFixChecksum();
    void onRebuildImports();
    void onExtract();
    void onReport();
    void onAnnotate();
    void onSignature();
    void onBatch();
    void onExternalTool(qint32 nTool);

private:
    bool _run(const QString &sTitle, const std::function<void(XBinary::PDSTRUCT *)> &function);
    QString _getOutputFileName(const QString &sSuffix, const QString &sFilter);
    QString _getOutputFolder(const QString &sSuffix);  // a new folder <name>.<suffix> (not created); empty if cancelled
    void _finishFolderAction(const QString &sTitle, bool bSuccess, const QString &sError, const QStringList &listLog, const QString &sFolder);
    bool _isNetBundle() const;
    void _finishFileAction(const QString &sTitle, bool bSuccess, const QString &sError, const QStringList &listLog, const QString &sOutput);
    void _showError(const QString &sTitle, const QString &sError);
    void _showCancelled(const QString &sTitle);
    void _log(const QString &sTitle, const QStringList &listLines);
    void _emitTable(const TABLE &table);
    void _updateButtons();
    bool _isReady(const QString &sTitle);

    QWidget *m_pParentWidget;
    XShortcuts *m_pShortcuts;
    XOptions *m_pOptions;
    HelperProgress *m_pProgress;
    QString m_sFileName;
    HelperEvidence::RESULT m_evidence;
    bool m_bHasEvidence;
    QList<XScanEngine::SCANSTRUCT> m_listRecords;
    QList<TABLE> m_listTables;      // results of this file's actions (for the report)
    QList<qint64> m_listOepRVAs;    // last "Find OEP" result, best first
    bool m_bUnpackerAvailable;
    bool m_bBrokenUpx;
    QString m_sUnpacker;

    QAction *_addAction(QMenu *pMenu, const QString &sName, const QString &sDescription, const char *pszSlot);

    QList<QToolButton *> m_listMenuButtons;
    QMenu *m_pMenuUnpack;
    QMenu *m_pMenuDecode;
    QMenu *m_pMenuRepair;
    QMenu *m_pMenuExport;
    QAction *m_pActionUnpack;
    QAction *m_pActionRepairUpx;
    QAction *m_pActionOep;
    QAction *m_pActionDecompress;
    QAction *m_pActionDecryptStub;
    QAction *m_pActionReadable;
    QList<QPair<QAction *, std::function<bool()>>> m_listGated;  // Repair PE / Export entries and when they apply
    QAction *m_pActionStrings;
    QAction *m_pActionApiHashes;
    QAction *m_pActionNet;
    QAction *m_pActionLibraries;
    QAction *m_pActionNetRename;
    QAction *m_pActionNetUnwrap;
    QAction *m_pActionNetStrings;
    QAction *m_pActionNetDecompile;
    QList<QAction *> m_listExternalActions;  // configured external tools, rebuilt by _updateButtons
};

#endif  // HELPERACTIONS_H
