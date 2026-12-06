// DiE Helper (fork addition): the "Packing" tab beside DiE's detection list, as one page:
//   status card (verdict, facts, entry point, main button) / section map / tools + inline progress /
//   plan (Unpack Assistant) beside a details panel / collapsible evidence list.
// Shows at a glance HOW an EXE/DLL is packed or obfuscated and walks the user back to the original program.
#ifndef HELPERPACKINGVIEW_H
#define HELPERPACKINGVIEW_H

#include <QFutureWatcher>
#include <QWidget>
#include <functional>

#include "helperactions.h"
#include "helperevidence.h"
#include "helperhints.h"
#include "helperverdict.h"
#include "xscanengine.h"

class QFrame;
class QLabel;
class QPushButton;
class QSplitter;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;
class HelperAssistantPanel;
class HelperDetailsView;
class HelperProgress;
class HelperSectionMap;
class XOptions;
class XShortcuts;

class HelperPackingView : public QWidget {
    Q_OBJECT

public:
    explicit HelperPackingView(QWidget *pParent = nullptr);

    void setGlobal(XShortcuts *pShortcuts, XOptions *pOptions);
    void setFileName(const QString &sFileName);
    void reloadHints();

public slots:
    void onResultsReady(const XScanEngine::SCAN_RESULT &scanResult);
    void onResultSelected(const XScanEngine::SCANSTRUCT &scanStruct);
    void onScanCleared();

signals:
    void summaryChanged(const QString &sTabTitle, const QColor &color);
    void openFileRequested(const QString &sFileName);  // "Open in DiE" on a result

private slots:
    void onEvidenceFinished();
    void onSectionClicked(qint32 nSectionIndex);
    void onEntryPointClicked();
    void onIndicatorClicked(QTreeWidgetItem *pItem, int nColumn);
    void onLinkActivated(const QString &sLink);
    void onDetailsLink(const QString &sScheme, const QString &sValue);
    void onMainButton();
    void onAssistantStateChanged();
    void onBusyChanged(bool bBusy);
    void onEvidenceToggled(bool bChecked);

private:
    enum COLUMN {
        COLUMN_SEVERITY = 0,
        COLUMN_CATEGORY,
        COLUMN_INDICATOR,
        COLUMN_DETAILS,
        COLUMN_LOCATION,
        __COLUMN_SIZE
    };

    void _refresh();
    void _updateHint();
    void _setCardColor(const QColor &color);
    bool _deferIfBusy(const std::function<void()> &function);  // a job runs: apply the change when it is done
    void _openLocation(const HelperEvidence::INDICATOR &indicator);
    void _openHex(qint64 nOffset, qint64 nSize);
    void _openDisasm(XADDR nAddress);
    qint32 _getBestDetectionIndex() const;
    QString _getHintHtml(const XScanEngine::SCANSTRUCT *pRecord, const HelperHints::HINT &hint, bool bIsFallback) const;
    QString _getIndicatorHtml(const HelperEvidence::INDICATOR &indicator) const;

    static QString _listToHtml(const QStringList &listItems, bool bOrdered);
    static QString _textToHtml(const QString &sText);
    static QColor _severityColor(HelperEvidence::SEVERITY severity);

    XShortcuts *m_pShortcuts;
    XOptions *m_pOptions;

    QFrame *m_pFrameCard;
    QLabel *m_pLabelVerdict;
    QLabel *m_pLabelFacts;
    QLabel *m_pLabelEntryPoint;
    QPushButton *m_pPushButtonMain;
    HelperSectionMap *m_pSectionMap;
    QLabel *m_pLabelLegend;
    QWidget *m_pToolBar;
    HelperProgress *m_pProgress;
    QSplitter *m_pSplitterMain;
    HelperActions *m_pActions;
    HelperAssistantPanel *m_pAssistantPanel;
    HelperDetailsView *m_pDetails;
    QToolButton *m_pToolButtonEvidence;
    QTreeWidget *m_pTreeIndicators;

    QFutureWatcher<HelperEvidence::RESULT> m_watcher;
    QString m_sFileName;
    HelperEvidence::RESULT m_evidence;
    bool m_bEvidenceReady;
    QList<XScanEngine::SCANSTRUCT> m_listRecords;
    bool m_bResultsReady;
    XScanEngine::SCANSTRUCT m_selectedRecord;
    bool m_bHasSelectedRecord;
    QList<HelperEvidence::INDICATOR> m_listShownIndicators;  // same order as the tree rows
    HelperVerdict::RESULT m_verdict;                         // last computed verdict (reports, actions)
    HelperHints m_hints;
    QList<std::function<void()>> m_listDeferred;
};

#endif  // HELPERPACKINGVIEW_H
