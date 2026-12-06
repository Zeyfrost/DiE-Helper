// DiE Helper (fork addition): the details panel of the Packing tab. Shows what was clicked (a plan step, an
// indicator) or what a tool produced (result tables, file results, errors, the action log). Earlier results stay
// reachable from the "Show" list instead of piling up as tabs. Links inside pages are handed to the Packing tab.
#ifndef HELPERDETAILSVIEW_H
#define HELPERDETAILSVIEW_H

#include <QWidget>

#include "helperactions.h"
#include "helperevidence.h"

class QComboBox;
class QLabel;
class QStackedWidget;
class QTextBrowser;
class QTreeWidget;
class QUrl;

class HelperDetailsView : public QWidget {
    Q_OBJECT

public:
    explicit HelperDetailsView(QWidget *pParent = nullptr);

    // sKey identifies the entry: showing the same key again replaces it (e.g. "step" for the selected plan step)
    void showHtml(const QString &sKey, const QString &sTitle, const QString &sHtml);
    void showTable(const HelperActions::TABLE &table);
    void appendLog(const QString &sLine);  // the "Action log" entry
    void clearHistory();

    static QString linkTo(const QString &sScheme, const QString &sValue, const QString &sText);  // <a href> for linkActivated

signals:
    // "open:<file>", "compare:<file>", "folder:<file>", "hex:<offset>,<size>", "disasm:<address>"
    void linkActivated(const QString &sScheme, const QString &sValue);
    void locationActivated(const HelperEvidence::INDICATOR &location);

private slots:
    void onHistoryChanged(int nIndex);
    void onAnchorClicked(const QUrl &url);

private:
    struct ENTRY {
        QString sKey;
        QString sTitle;
        bool bIsTable;
        QString sHtml;
        HelperActions::TABLE table;
    };

    void _add(const ENTRY &entry);
    void _show(const ENTRY &entry);
    void _fillTable(const HelperActions::TABLE &table);
    QString _logHtml() const;

    QComboBox *m_pComboBoxHistory;
    QStackedWidget *m_pStackedWidget;
    QTextBrowser *m_pTextBrowser;
    QTreeWidget *m_pTreeTable;
    QList<ENTRY> m_listEntries;  // most recent first
    QStringList m_listLog;
    QString m_sCurrentKey;
};

#endif  // HELPERDETAILSVIEW_H
