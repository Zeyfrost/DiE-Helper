// DiE Helper (fork addition): the details panel of the Packing tab (selected item, tool results, history, log).
#include "helperdetailsview.h"

#include "helpercalmrows.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QStackedWidget>
#include <QTextBrowser>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

static const qint32 N_MAX_ENTRIES = 40;
static const char *const g_pszLogKey = "log";

HelperDetailsView::HelperDetailsView(QWidget *pParent) : QWidget(pParent)
{
    m_pComboBoxHistory = new QComboBox(this);
    m_pComboBoxHistory->setToolTip(tr("Everything shown here during this session: plan steps, tool results, the action log"));
    m_pComboBoxHistory->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_pComboBoxHistory->setMinimumContentsLength(30);

    m_pTextBrowser = new QTextBrowser(this);
    m_pTextBrowser->setOpenLinks(false);

    m_pTreeTable = new QTreeWidget(this);
    m_pTreeTable->setRootIsDecorated(false);
    m_pTreeTable->setAlternatingRowColors(true);
    HelperColors::setCalmRows(m_pTreeTable);
    m_pTreeTable->setUniformRowHeights(true);

    m_pStackedWidget = new QStackedWidget(this);
    m_pStackedWidget->addWidget(m_pTextBrowser);
    m_pStackedWidget->addWidget(m_pTreeTable);

    QHBoxLayout *pLayoutTop = new QHBoxLayout;
    pLayoutTop->setContentsMargins(0, 0, 0, 0);
    QLabel *pLabel = new QLabel(tr("<b>Details</b> &nbsp; Show:"), this);
    pLayoutTop->addWidget(pLabel);
    pLayoutTop->addWidget(m_pComboBoxHistory, 1);

    QVBoxLayout *pLayout = new QVBoxLayout(this);
    pLayout->setContentsMargins(0, 0, 0, 0);
    pLayout->setSpacing(3);
    pLayout->addLayout(pLayoutTop);
    pLayout->addWidget(m_pStackedWidget, 1);

    connect(m_pComboBoxHistory, SIGNAL(activated(int)), this, SLOT(onHistoryChanged(int)));
    connect(m_pTextBrowser, SIGNAL(anchorClicked(QUrl)), this, SLOT(onAnchorClicked(QUrl)));

    // the location column opens hex/disasm, as in the evidence list
    connect(m_pTreeTable, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem *pItem, int nColumn) {
        if (nColumn == m_pTreeTable->columnCount() - 1) {
            emit locationActivated(pItem->data(0, Qt::UserRole).value<HelperEvidence::INDICATOR>());
        }
    });
    connect(m_pTreeTable, &QTreeWidget::itemDoubleClicked, this,
            [this](QTreeWidgetItem *pItem, int) { emit locationActivated(pItem->data(0, Qt::UserRole).value<HelperEvidence::INDICATOR>()); });

    clearHistory();
}

QString HelperDetailsView::linkTo(const QString &sScheme, const QString &sValue, const QString &sText)
{
    QUrl url;
    url.setScheme(sScheme);
    url.setPath(sValue);

    return QString("<a href=\"%1\">%2</a>").arg(url.toString(QUrl::FullyEncoded).toHtmlEscaped(), sText.toHtmlEscaped());
}

void HelperDetailsView::clearHistory()
{
    m_listEntries.clear();
    m_listLog.clear();
    m_sCurrentKey.clear();
    m_pComboBoxHistory->clear();
    m_pTextBrowser->clear();
    m_pTreeTable->clear();
    m_pStackedWidget->setCurrentWidget(m_pTextBrowser);
}

void HelperDetailsView::showHtml(const QString &sKey, const QString &sTitle, const QString &sHtml)
{
    ENTRY entry = {};
    entry.sKey = sKey;
    entry.sTitle = sTitle;
    entry.sHtml = sHtml;
    _add(entry);
}

void HelperDetailsView::showTable(const HelperActions::TABLE &table)
{
    ENTRY entry = {};
    entry.sKey = QString("table:") + table.sTitle;  // a new run of the same tool replaces its entry
    entry.sTitle = QString("%1 (%2)").arg(table.sTitle).arg(table.listRows.count());
    entry.bIsTable = true;
    entry.table = table;
    _add(entry);
}

void HelperDetailsView::appendLog(const QString &sLine)
{
    m_listLog.append(sLine);

    bool bHasEntry = false;

    for (const ENTRY &entry : m_listEntries) {
        bHasEntry |= (entry.sKey == QString(g_pszLogKey));
    }

    if (!bHasEntry) {
        // listed, but not brought to the front: the log is there when wanted
        ENTRY entry = {};
        entry.sKey = QString(g_pszLogKey);
        entry.sTitle = tr("Action log");
        m_listEntries.append(entry);
        m_pComboBoxHistory->addItem(entry.sTitle, entry.sKey);
    }

    if (m_sCurrentKey == QString(g_pszLogKey)) {
        m_pTextBrowser->setHtml(_logHtml());
    }
}

QString HelperDetailsView::_logHtml() const
{
    return QString("<h3>%1</h3><pre>%2</pre>").arg(tr("Action log"), m_listLog.join("\n").toHtmlEscaped());
}

void HelperDetailsView::_add(const ENTRY &entry)
{
    for (qint32 i = 0; i < m_listEntries.count(); i++) {
        if (m_listEntries.at(i).sKey == entry.sKey) {
            m_listEntries.removeAt(i);
            break;
        }
    }

    m_listEntries.prepend(entry);

    while (m_listEntries.count() > N_MAX_ENTRIES) {
        m_listEntries.removeLast();
    }

    m_pComboBoxHistory->blockSignals(true);
    m_pComboBoxHistory->clear();

    for (const ENTRY &item : m_listEntries) {
        m_pComboBoxHistory->addItem(item.sTitle, item.sKey);
    }

    m_pComboBoxHistory->setCurrentIndex(0);
    m_pComboBoxHistory->blockSignals(false);

    _show(entry);
}

void HelperDetailsView::onHistoryChanged(int nIndex)
{
    if ((nIndex >= 0) && (nIndex < m_listEntries.count())) {
        _show(m_listEntries.at(nIndex));
    }
}

void HelperDetailsView::_show(const ENTRY &entry)
{
    m_sCurrentKey = entry.sKey;

    if (entry.sKey == QString(g_pszLogKey)) {
        m_pTextBrowser->setHtml(_logHtml());
        m_pStackedWidget->setCurrentWidget(m_pTextBrowser);
    } else if (entry.bIsTable) {
        _fillTable(entry.table);
        m_pStackedWidget->setCurrentWidget(m_pTreeTable);
    } else {
        m_pTextBrowser->setHtml(entry.sHtml);
        m_pStackedWidget->setCurrentWidget(m_pTextBrowser);
    }
}

void HelperDetailsView::_fillTable(const HelperActions::TABLE &table)
{
    m_pTreeTable->clear();
    m_pTreeTable->setColumnCount(table.listHeaders.count() + 1);
    m_pTreeTable->setHeaderLabels(table.listHeaders + QStringList(tr("Location")));

    for (qint32 i = 0; i < table.listRows.count(); i++) {
        QTreeWidgetItem *pItem = new QTreeWidgetItem(m_pTreeTable, table.listRows.at(i));
        HelperEvidence::INDICATOR location = (i < table.listLocations.count()) ? table.listLocations.at(i) : HelperEvidence::INDICATOR();
        qint32 nLocationColumn = table.listHeaders.count();

        for (qint32 j = 0; j < table.listRows.at(i).count(); j++) {
            pItem->setToolTip(j, table.listRows.at(i).at(j));
        }

        if (location.location == HelperEvidence::LOCATION_HEX) {
            pItem->setText(nLocationColumn, tr("hex 0x%1").arg(location.nOffset, 0, 16));
        } else if (location.location == HelperEvidence::LOCATION_DISASM) {
            pItem->setText(nLocationColumn, tr("disasm 0x%1").arg(location.nAddress, 0, 16));
        }

        if (location.location != HelperEvidence::LOCATION_NONE) {
            QFont font = pItem->font(nLocationColumn);
            font.setUnderline(true);
            pItem->setFont(nLocationColumn, font);
            pItem->setForeground(nLocationColumn, palette().color(QPalette::Link));
        }

        pItem->setData(0, Qt::UserRole, QVariant::fromValue(location));
    }

    for (qint32 i = 0; i < m_pTreeTable->columnCount(); i++) {
        m_pTreeTable->resizeColumnToContents(i);
    }
}

void HelperDetailsView::onAnchorClicked(const QUrl &url)
{
    emit linkActivated(url.scheme(), url.path(QUrl::FullyDecoded));
}
