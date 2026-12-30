// DiE Helper (fork addition): the batch window. Scans or unpacks every file of a folder (HelperFolder), one table row
// per file, exportable as CSV. The work runs off the GUI thread; nothing is ever executed.
#ifndef HELPERBATCH_H
#define HELPERBATCH_H

#include <QColor>
#include <QDialog>
#include <QFuture>
#include <QStringList>
#include <memory>

#include "helperfolder.h"

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTableWidgetItem;
class XOptions;

class HelperBatchDialog : public QDialog {
    Q_OBJECT

public:
    explicit HelperBatchDialog(QWidget *pParent, XOptions *pOptions);
    ~HelperBatchDialog() override;

public slots:
    void reject() override;

private slots:
    void onBrowseClicked();
    void onStartClicked();
    void onUnpackClicked();
    void onOverviewClicked();
    void onRowDoubleClicked(QTableWidgetItem *pItem);
    void onStopClicked();
    void onExportClicked();

private:
    enum COLUMN {
        COLUMN_FILE = 0,
        COLUMN_TYPE,
        COLUMN_VERDICT,
        COLUMN_RESULT,
        COLUMN_CERTAINTY,
        COLUMN_PACKING,
        COLUMN_OBFUSCATION,
        COLUMN_DETECTIONS,
        COLUMN_INDICATORS,
        __COLUMN_SIZE
    };

    static QString _csvField(const QString &sText);

    void _start(bool bUnpack);
    void _addRow(const HelperFolder::ROW &row);
    void _setProgress(const QString &sText);
    void _onFinished(const HelperFolder::SUMMARY &summary);
    void _setRunning(bool bRunning);
    void _stopAndWait();

    XOptions *m_pOptions;

    QLineEdit *m_pLineEditFolder;
    QPushButton *m_pPushButtonBrowse;
    QCheckBox *m_pCheckBoxRecursive;
    QLineEdit *m_pLineEditMask;
    QCheckBox *m_pCheckBoxAll;
    QPushButton *m_pPushButtonStart;
    QPushButton *m_pPushButtonUnpack;
    QPushButton *m_pPushButtonOverview;
    QPushButton *m_pPushButtonStop;
    QPushButton *m_pPushButtonExport;
    QPushButton *m_pPushButtonClose;
    QTableWidget *m_pTableWidget;
    QLabel *m_pLabelProgress;

    QFuture<void> m_future;
    std::shared_ptr<HelperFolder::CONTROL> m_pControl;
    bool m_bRunning;
    QString m_sRootFolder;
    QString m_sOverview;
    QList<HelperFolder::ROW> m_listRows;  // scan order, for the CSV export
};

#endif  // HELPERBATCH_H
