// DiE Helper (fork addition): the "Plan" panel of the Packing tab. Shows the Unpack Assistant's plan for the open
// file as a checklist and runs it step by step ("Next step") or all at once (runAll, the main button of the Packing
// tab). The selected step's explanation goes to the details panel. Results land in a work folder; the original
// file is never changed.
#ifndef HELPERASSISTANTPANEL_H
#define HELPERASSISTANTPANEL_H

#include <QWidget>

#include "helperassistant.h"

class QComboBox;
class QLabel;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;
class HelperProgress;
class XOptions;
class XShortcuts;

class HelperAssistantPanel : public QWidget {
    Q_OBJECT

public:
    explicit HelperAssistantPanel(QWidget *pParent = nullptr);

    void setGlobal(XShortcuts *pShortcuts, XOptions *pOptions);
    void setProgress(HelperProgress *pProgress);
    // Re-plans unless a run on the same file has already started
    void setContext(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const HelperHints &hints);
    void setHintHtml(const QString &sHtml);    // "how this packer works" text, shown with the unpack steps
    void setMessage(const QString &sMessage);  // no plan (no file, not a PE, still analysing)

    bool hasPlan() const;          // there is something to do
    bool canRun() const;           // steps are left
    bool isStarted() const;
    bool isOriginalPacked() const;
    bool isRunFor(const QString &sFileName) const { return m_assistant.isStarted() && (m_sFileName == sFileName); }
    bool planChangesFile() const;  // false: the plan only analyses and reports (no new file)
    QString getResultFileName() const;  // final file, else the newest intermediate one; empty if nothing was written
    void showSelectedStep();       // (re)send the selected step to the details panel

public slots:
    void runAll();
    void openResult();

signals:
    void stateChanged();  // plan, progress or result changed: the Packing tab updates its main button
    void detailsChanged(const QString &sTitle, const QString &sHtml);
    void openFileRequested(const QString &sFileName);
    void logMessage(const QString &sText);

private slots:
    void onNext();
    void onStartOver();
    void onStepSelected();
    void onOptionsChanged();
    void onStepToggled(QTreeWidgetItem *pItem, int nColumn);
    void onResetSteps();
    void onCompare();
    void onOpenReport();
    void onShowFolder();

private:
    enum COLUMN {
        COLUMN_ON = 0,
        COLUMN_NUMBER,
        COLUMN_STEP,
        COLUMN_STATUS,
        COLUMN_RESULT,
        __COLUMN_SIZE
    };

    void _run(bool bAll);
    bool _prepareWorkFolder();
    void _replan();
    void _updateView(bool bAfterRun = false);
    QString _getStepHtml(const HelperAssistant::STEP &step) const;
    QString _getOutcomeHtml() const;
    QString _getSummaryHtml() const;
    QString _getSignChangesHtml() const;  // which signs the run removed and which are left
    HelperAssistant::OPTIONS _getOptions() const;

    XShortcuts *m_pShortcuts;
    XOptions *m_pOptions;
    HelperProgress *m_pProgress;
    HelperAssistant m_assistant;

    QString m_sFileName;
    HelperEvidence::RESULT m_evidence;
    QList<XScanEngine::SCANSTRUCT> m_listRecords;
    HelperHints m_hints;
    QString m_sHintHtml;
    QSet<HelperAssistant::KIND> m_stOff;  // steps switched off, kept in helper.ini

    QLabel *m_pLabelHeadline;
    QTreeWidget *m_pTreeSteps;
    QComboBox *m_pComboBoxTls;
    QPushButton *m_pPushButtonReset;
    QPushButton *m_pPushButtonNext;
    QPushButton *m_pPushButtonStartOver;
    QWidget *m_pWidgetResult;
    QLabel *m_pLabelResult;
    QPushButton *m_pPushButtonOpen;
    QPushButton *m_pPushButtonCompare;
    QPushButton *m_pPushButtonReport;
    QPushButton *m_pPushButtonFolder;
};

#endif  // HELPERASSISTANTPANEL_H
