// DiE Helper (fork addition): the "Packing" tab beside DiE's detection list, as one page: status card, section map,
// tools with inline progress, the Unpack Assistant's plan beside a details panel, and the evidence list.
#include "helperpackingview.h"

#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QSplitter>
#include <QTime>
#include <QToolButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrent>
#include <new>

#include "dialoghexview.h"
#include "dialogmultidisasm.h"
#include "helperassistantpanel.h"
#include "helpercolors.h"
#include "helperdetailsview.h"
#include "helperlibsigs.h"
#include "helperprogress.h"
#include "helpersectionmap.h"
#include "helpersettings.h"
#include "xoptions.h"
#include "xshortcuts.h"

HelperPackingView::HelperPackingView(QWidget *pParent) : QWidget(pParent)
{
    m_pShortcuts = nullptr;
    m_pOptions = nullptr;
    m_evidence = {};
    m_bEvidenceReady = false;
    m_bResultsReady = false;
    m_selectedRecord = {};
    m_bHasSelectedRecord = false;

    QVBoxLayout *pLayout = new QVBoxLayout(this);
    pLayout->setContentsMargins(4, 4, 4, 4);
    pLayout->setSpacing(4);

    // --- status card: what the file is, and the one button that moves it forward
    m_pFrameCard = new QFrame(this);
    m_pFrameCard->setObjectName("helperCard");

    m_pLabelVerdict = new QLabel(m_pFrameCard);
    m_pLabelVerdict->setWordWrap(true);
    m_pLabelVerdict->setTextFormat(Qt::RichText);

    m_pLabelFacts = new QLabel(m_pFrameCard);
    m_pLabelFacts->setWordWrap(true);
    m_pLabelFacts->setTextFormat(Qt::RichText);

    m_pLabelEntryPoint = new QLabel(m_pFrameCard);
    m_pLabelEntryPoint->setTextFormat(Qt::RichText);
    m_pLabelEntryPoint->setWordWrap(true);
    m_pLabelEntryPoint->setTextInteractionFlags(Qt::TextBrowserInteraction);

    m_pPushButtonMain = new QPushButton(m_pFrameCard);
    QFont fontMain = m_pPushButtonMain->font();
    fontMain.setBold(true);
    fontMain.setPointSizeF(fontMain.pointSizeF() * 1.15);
    m_pPushButtonMain->setFont(fontMain);
    m_pPushButtonMain->setMinimumHeight(36);
    m_pPushButtonMain->setMinimumWidth(200);
    m_pPushButtonMain->setVisible(false);

    QVBoxLayout *pLayoutCardText = new QVBoxLayout;
    pLayoutCardText->setSpacing(2);
    pLayoutCardText->addWidget(m_pLabelVerdict);
    pLayoutCardText->addWidget(m_pLabelFacts);
    pLayoutCardText->addWidget(m_pLabelEntryPoint);

    QHBoxLayout *pLayoutCard = new QHBoxLayout(m_pFrameCard);
    pLayoutCard->setContentsMargins(10, 6, 10, 6);
    pLayoutCard->addLayout(pLayoutCardText, 1);
    pLayoutCard->addWidget(m_pPushButtonMain, 0, Qt::AlignVCenter);

    // --- section map
    m_pSectionMap = new HelperSectionMap(this);

    m_pLabelLegend = new QLabel(this);
    m_pLabelLegend->setTextFormat(Qt::RichText);
    {
        auto swatch = [](const QColor &color, const QString &sText) {
            return QString("<span style='color:%1'>&#9632;</span>&nbsp;%2").arg(color.name(), sText);
        };
        QStringList listParts;
        listParts.append(tr("Entropy:"));
        listParts.append(swatch(HelperSectionMap::entropyToColor(4.0), tr("data &lt;5")));
        listParts.append(swatch(HelperSectionMap::entropyToColor(6.0), tr("code 5-6.5")));
        listParts.append(swatch(HelperSectionMap::entropyToColor(6.8), tr("suspicious 6.5-7.2")));
        listParts.append(swatch(HelperSectionMap::entropyToColor(7.5), tr("packed/encrypted &ge;7.2")));
        listParts.append(QString("&#9636;&nbsp;%1").arg(tr("virtual only")));
        listParts.append(QString("<span style='color:#ffdc00'>&#9650;</span>&nbsp;%1").arg(tr("entry point")));
        listParts.append(tr("(click a section for its bytes)"));
        m_pLabelLegend->setText(QString("<small>%1</small>").arg(listParts.join("&nbsp;&nbsp; ")));
    }

    // --- tools (grouped menus) and the inline progress of whatever runs
    m_pActions = new HelperActions(this);
    m_pToolBar = m_pActions->createToolBar(this);
    m_pProgress = new HelperProgress(this);
    m_pActions->setProgress(m_pProgress);

    QHBoxLayout *pLayoutTools = new QHBoxLayout;
    pLayoutTools->setContentsMargins(0, 0, 0, 0);
    pLayoutTools->addWidget(m_pToolBar);
    pLayoutTools->addWidget(m_pProgress, 1);

    // --- plan | details
    m_pAssistantPanel = new HelperAssistantPanel(this);
    m_pAssistantPanel->setProgress(m_pProgress);
    m_pDetails = new HelperDetailsView(this);

    QSplitter *pSplitterWork = new QSplitter(Qt::Horizontal, this);
    pSplitterWork->addWidget(m_pAssistantPanel);
    pSplitterWork->addWidget(m_pDetails);
    pSplitterWork->setStretchFactor(0, 1);
    pSplitterWork->setStretchFactor(1, 1);
    pSplitterWork->setChildrenCollapsible(false);

    // --- evidence (collapsible)
    QWidget *pWidgetEvidence = new QWidget(this);
    m_pToolButtonEvidence = new QToolButton(pWidgetEvidence);
    m_pToolButtonEvidence->setCheckable(true);
    m_pToolButtonEvidence->setChecked(true);
    m_pToolButtonEvidence->setArrowType(Qt::DownArrow);
    m_pToolButtonEvidence->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_pToolButtonEvidence->setAutoRaise(true);
    m_pToolButtonEvidence->setText(tr("Evidence"));
    m_pToolButtonEvidence->setToolTip(tr("Why the file was flagged, strongest first. Click a row for an explanation, the Location cell to see the bytes."));

    m_pTreeIndicators = new QTreeWidget(pWidgetEvidence);
    m_pTreeIndicators->setColumnCount(__COLUMN_SIZE);
    m_pTreeIndicators->setHeaderLabels({tr("Severity"), tr("Category"), tr("Indicator"), tr("Details"), tr("Location")});
    m_pTreeIndicators->setRootIsDecorated(false);
    m_pTreeIndicators->setAlternatingRowColors(true);
    HelperColors::setCalmRows(m_pTreeIndicators);
    m_pTreeIndicators->setUniformRowHeights(true);
    m_pTreeIndicators->setSelectionMode(QAbstractItemView::SingleSelection);
    m_pTreeIndicators->header()->setStretchLastSection(false);
    m_pTreeIndicators->header()->setSectionResizeMode(COLUMN_SEVERITY, QHeaderView::ResizeToContents);
    m_pTreeIndicators->header()->setSectionResizeMode(COLUMN_CATEGORY, QHeaderView::ResizeToContents);
    m_pTreeIndicators->header()->setSectionResizeMode(COLUMN_INDICATOR, QHeaderView::ResizeToContents);
    m_pTreeIndicators->header()->setSectionResizeMode(COLUMN_DETAILS, QHeaderView::Stretch);
    m_pTreeIndicators->header()->setSectionResizeMode(COLUMN_LOCATION, QHeaderView::ResizeToContents);

    QVBoxLayout *pLayoutEvidence = new QVBoxLayout(pWidgetEvidence);
    pLayoutEvidence->setContentsMargins(0, 0, 0, 0);
    pLayoutEvidence->setSpacing(0);
    pLayoutEvidence->addWidget(m_pToolButtonEvidence);
    pLayoutEvidence->addWidget(m_pTreeIndicators, 1);

    m_pSplitterMain = new QSplitter(Qt::Vertical, this);
    m_pSplitterMain->addWidget(pSplitterWork);
    m_pSplitterMain->addWidget(pWidgetEvidence);
    m_pSplitterMain->setStretchFactor(0, 3);
    m_pSplitterMain->setStretchFactor(1, 1);
    m_pSplitterMain->setChildrenCollapsible(false);

    pLayout->addWidget(m_pFrameCard);
    pLayout->addWidget(m_pSectionMap);
    pLayout->addWidget(m_pLabelLegend);
    pLayout->addLayout(pLayoutTools);
    pLayout->addWidget(m_pSplitterMain, 1);

    // --- wiring
    connect(m_pActions, &HelperActions::tableReady, m_pDetails, &HelperDetailsView::showTable);
    connect(m_pActions, &HelperActions::resultReady, m_pDetails, &HelperDetailsView::showHtml);
    connect(m_pActions, &HelperActions::logMessage, this,
            [this](const QString &sText) { m_pDetails->appendLog(QString("%1  %2").arg(QTime::currentTime().toString("HH:mm:ss"), sText)); });
    connect(m_pActions, &HelperActions::openFileRequested, this, &HelperPackingView::openFileRequested);

    connect(m_pAssistantPanel, &HelperAssistantPanel::detailsChanged, this, [this](const QString &sTitle, const QString &sHtml) { m_pDetails->showHtml("step", sTitle, sHtml); });
    connect(m_pAssistantPanel, &HelperAssistantPanel::logMessage, this,
            [this](const QString &sText) { m_pDetails->appendLog(QString("%1  %2").arg(QTime::currentTime().toString("HH:mm:ss"), sText)); });
    connect(m_pAssistantPanel, &HelperAssistantPanel::openFileRequested, this, &HelperPackingView::openFileRequested);
    connect(m_pAssistantPanel, SIGNAL(stateChanged()), this, SLOT(onAssistantStateChanged()));

    connect(m_pDetails, &HelperDetailsView::linkActivated, this, &HelperPackingView::onDetailsLink);
    connect(m_pDetails, &HelperDetailsView::locationActivated, this, &HelperPackingView::_openLocation);

    connect(m_pProgress, SIGNAL(busyChanged(bool)), this, SLOT(onBusyChanged(bool)));
    connect(m_pPushButtonMain, SIGNAL(clicked()), this, SLOT(onMainButton()));
    connect(m_pToolButtonEvidence, SIGNAL(toggled(bool)), this, SLOT(onEvidenceToggled(bool)));
    connect(&m_watcher, SIGNAL(finished()), this, SLOT(onEvidenceFinished()));
    connect(m_pSectionMap, SIGNAL(sectionClicked(qint32)), this, SLOT(onSectionClicked(qint32)));
    connect(m_pSectionMap, SIGNAL(entryPointClicked()), this, SLOT(onEntryPointClicked()));
    connect(m_pTreeIndicators, SIGNAL(itemClicked(QTreeWidgetItem *, int)), this, SLOT(onIndicatorClicked(QTreeWidgetItem *, int)));
    connect(m_pLabelEntryPoint, SIGNAL(linkActivated(QString)), this, SLOT(onLinkActivated(QString)));

    m_hints.load(HelperSettings::resolveHintsPath());
    _setCardColor(palette().color(QPalette::Mid));
    _refresh();
}

void HelperPackingView::setGlobal(XShortcuts *pShortcuts, XOptions *pOptions)
{
    m_pShortcuts = pShortcuts;
    m_pOptions = pOptions;
    m_pActions->setGlobal(pShortcuts, pOptions);
    m_pAssistantPanel->setGlobal(pShortcuts, pOptions);
}

// ---------------------------------------------------------------------------------------------------------------
// A job (assistant run or tool) works on the current file in the background: the tab locks its controls, and file
// changes coming from DiE meanwhile are applied once the job is done.

bool HelperPackingView::_deferIfBusy(const std::function<void()> &function)
{
    if (!m_pProgress->isBusy()) {
        return false;
    }

    m_listDeferred.append(function);

    return true;
}

void HelperPackingView::onBusyChanged(bool bBusy)
{
    m_pPushButtonMain->setEnabled(!bBusy);
    m_pToolBar->setEnabled(!bBusy);
    m_pSplitterMain->setEnabled(!bBusy);
    m_pSectionMap->setEnabled(!bBusy);
    m_pLabelEntryPoint->setEnabled(!bBusy);

    if (!bBusy) {
        QList<std::function<void()>> listDeferred = m_listDeferred;
        m_listDeferred.clear();

        for (const std::function<void()> &function : listDeferred) {
            function();
        }
    }
}

void HelperPackingView::setFileName(const QString &sFileName)
{
    if (_deferIfBusy([this, sFileName]() { setFileName(sFileName); })) {
        return;
    }

    // results of the previous file's tools no longer apply
    m_pDetails->clearHistory();
    m_pActions->setFileName(sFileName);

    m_sFileName = sFileName;
    m_evidence = {};
    m_bEvidenceReady = false;
    m_listRecords.clear();
    m_bResultsReady = false;
    m_bHasSelectedRecord = false;

    if (!sFileName.isEmpty()) {
        // parsing + entropy of big files takes a moment: keep the GUI responsive
        m_watcher.setFuture(QtConcurrent::run(&HelperEvidence::analyze, sFileName));
    }

    _refresh();
}

void HelperPackingView::reloadHints()
{
    m_hints.load(HelperSettings::resolveHintsPath());
    _updateHint();
}

void HelperPackingView::onResultsReady(const XScanEngine::SCAN_RESULT &scanResult)
{
    if (_deferIfBusy([this, scanResult]() { onResultsReady(scanResult); })) {
        return;
    }

    m_listRecords = scanResult.listRecords;
    m_bResultsReady = true;
    m_bHasSelectedRecord = false;
    _refresh();
}

void HelperPackingView::onResultSelected(const XScanEngine::SCANSTRUCT &scanStruct)
{
    if (scanStruct.sName.isEmpty()) {
        return;  // file type header row
    }

    if (_deferIfBusy([this, scanStruct]() { onResultSelected(scanStruct); })) {
        return;
    }

    m_selectedRecord = scanStruct;
    m_bHasSelectedRecord = true;
    _updateHint();
}

void HelperPackingView::onScanCleared()
{
    if (_deferIfBusy([this]() { onScanCleared(); })) {
        return;
    }

    // a (re)scan started: DiE's detections are gone, the file evidence stays valid
    m_listRecords.clear();
    m_bResultsReady = false;
    m_bHasSelectedRecord = false;
    _refresh();
}

void HelperPackingView::onEvidenceFinished()
{
    HelperEvidence::RESULT result = {};

    try {
        result = m_watcher.result();  // passes on what the analysis threw
    } catch (const std::bad_alloc &) {
        result.sFileName = m_sFileName;
        result.sError = tr("not enough memory for this file");
    }

    if (_deferIfBusy([this, result]() {
            if (result.sFileName == m_sFileName) {
                m_evidence = result;
                m_bEvidenceReady = true;
                _refresh();
            }
        })) {
        return;
    }

    if (result.sFileName != m_sFileName) {
        return;  // stale: the file changed while it was being analysed
    }

    m_evidence = result;
    m_bEvidenceReady = true;
    _refresh();
}

// ---------------------------------------------------------------------------------------------------------------

void HelperPackingView::_setCardColor(const QColor &color)
{
    m_pFrameCard->setStyleSheet(QString("QFrame#helperCard { border: 2px solid %1; border-radius: 6px; }").arg(color.name()));
}

void HelperPackingView::_refresh()
{
    m_pTreeIndicators->clear();
    m_listShownIndicators.clear();

    auto showEmpty = [this](const QString &sVerdict, const QString &sPlanMessage, const QString &sTabTitle) {
        m_pLabelVerdict->setText(QString("<span style='font-size:large; font-weight:bold'>%1</span>").arg(sVerdict));
        m_pLabelFacts->clear();
        m_pLabelEntryPoint->clear();
        m_pSectionMap->clear();
        m_pAssistantPanel->setMessage(sPlanMessage);
        m_pToolButtonEvidence->setText(tr("Evidence"));
        _setCardColor(palette().color(QPalette::Mid));
        emit summaryChanged(sTabTitle, palette().color(QPalette::WindowText));
        _updateHint();
    };

    if (m_sFileName.isEmpty()) {
        showEmpty(tr("Open a Windows or Linux program to see how it is packed or obfuscated."), tr("The plan to unpack and clean the file appears here."), tr("Packing"));
        return;
    }

    if (!m_bEvidenceReady) {
        showEmpty(tr("Analysing %1 ...").arg(QFileInfo(m_sFileName).fileName().toHtmlEscaped()), tr("Analysing the file ..."), tr("Packing ..."));
        return;
    }

    if (!m_evidence.bIsValid) {
        showEmpty(tr("Packing analysis is available for Windows (EXE/DLL) and Linux (ELF) programs only.") +
                      (m_evidence.sError.isEmpty() ? QString() : QString(" <small>(%1)</small>").arg(m_evidence.sError.toHtmlEscaped())),
                  tr("The Unpack Assistant works on Windows (EXE/DLL) and Linux (ELF) programs only."), tr("Packing: n/a"));
        return;
    }

    // --- DiE detections + file evidence -> ranked indicators, scores and verdict (shared with the batch scan)
    HelperVerdict::RESULT verdict = HelperVerdict::compute(m_evidence, m_listRecords);
    const QList<HelperEvidence::INDICATOR> &listAll = verdict.listIndicators;
    m_verdict = verdict;
    m_pActions->setContext(m_evidence, m_listRecords);  // enables the tools that apply to this file

    QStringList listFacts;
    listFacts.append(HelperEvidence::formatToString(m_evidence));

    if (m_evidence.bIsNET) {
        listFacts.append(".NET");
    }

    if (!m_evidence.bIsNET && !m_evidence.listToolchains.isEmpty()) {
        listFacts.append(tr("built with %1").arg(HelperLibSigs::toolchainsToString(m_evidence.listToolchains)));
    }

    listFacts.append(tr("packing score %1/100").arg(verdict.nPackingScore));
    listFacts.append(tr("obfuscation/anti-analysis score %1/100").arg(verdict.nObfuscationScore));
    listFacts.append(tr("file entropy %1").arg(m_evidence.dFileEntropy, 0, 'f', 2));

    if (!m_bResultsReady) {
        listFacts.append(tr("DiE scan running ..."));
    }

    m_pLabelVerdict->setText(QString("<span style='font-size:x-large; font-weight:bold; color:%1'>%2</span>").arg(verdict.color.name(), verdict.sHeadlineHtml));
    m_pLabelFacts->setText(QString("<small>%1</small>").arg(listFacts.join(QString(" &middot; "))));
    _setCardColor(verdict.color);

    m_pSectionMap->setData(m_evidence);

    // --- entry point line
    {
        QString sSection = tr("no section");

        if ((m_evidence.nEntryPointSection >= 0)) {
            for (qint32 i = 0; i < m_evidence.listSections.count(); i++) {
                const HelperEvidence::SECTION &section = m_evidence.listSections.at(i);

                if (section.nIndex == m_evidence.nEntryPointSection) {
                    sSection = QString("%1 [%2%3%4]").arg(section.sName.toHtmlEscaped(), section.bRead ? "R" : "-", section.bWrite ? "W" : "-", section.bExecute ? "X" : "-");
                    break;
                }
            }
        }

        QStringList listBytes;

        for (qint32 i = 0; i < qMin(16, m_evidence.baEntryPointBytes.size()); i++) {
            listBytes.append(QString("%1").arg((quint8)m_evidence.baEntryPointBytes.at(i), 2, 16, QChar('0')).toUpper());
        }

        QString sOffset = (m_evidence.nEntryPointOffset >= 0) ? QString("0x%1").arg(m_evidence.nEntryPointOffset, 0, 16) : tr("not in file");

        m_pLabelEntryPoint->setText(tr("<small><b>Entry point</b> RVA 0x%1 (offset %2) in %3 &nbsp; <code>%4</code> &nbsp; <a href='ep:disasm'>disassemble</a> &middot; "
                                       "<a href='ep:hex'>hex</a></small>")
                                        .arg(m_evidence.nEntryPointRVA, 0, 16)
                                        .arg(sOffset, sSection, listBytes.join(' ')));
    }

    // --- evidence list
    qint32 nStrong = 0;

    for (qint32 i = 0; i < listAll.count(); i++) {
        const HelperEvidence::INDICATOR &indicator = listAll.at(i);

        QTreeWidgetItem *pItem = new QTreeWidgetItem(m_pTreeIndicators);
        pItem->setText(COLUMN_SEVERITY, HelperEvidence::severityToString(indicator.severity));
        pItem->setForeground(COLUMN_SEVERITY, _severityColor(indicator.severity));
        pItem->setText(COLUMN_CATEGORY, HelperEvidence::categoryToString(indicator.category));
        pItem->setText(COLUMN_INDICATOR, indicator.sTitle);
        pItem->setText(COLUMN_DETAILS, indicator.sDetails);
        pItem->setToolTip(COLUMN_DETAILS, indicator.sDetails);
        pItem->setToolTip(COLUMN_INDICATOR, tr("weight %1").arg(indicator.nWeight));

        if (indicator.severity == HelperEvidence::SEVERITY_HIGH) {
            QFont font = pItem->font(COLUMN_INDICATOR);
            font.setBold(true);
            pItem->setFont(COLUMN_INDICATOR, font);
        }

        if (indicator.severity >= HelperEvidence::SEVERITY_MEDIUM) {
            nStrong++;
        }

        if (indicator.location == HelperEvidence::LOCATION_HEX) {
            pItem->setText(COLUMN_LOCATION, tr("hex 0x%1").arg(indicator.nOffset, 0, 16));
        } else if (indicator.location == HelperEvidence::LOCATION_DISASM) {
            pItem->setText(COLUMN_LOCATION, tr("disasm 0x%1").arg(indicator.nAddress, 0, 16));
        }

        if (indicator.location != HelperEvidence::LOCATION_NONE) {
            QFont font = pItem->font(COLUMN_LOCATION);
            font.setUnderline(true);
            pItem->setFont(COLUMN_LOCATION, font);
            pItem->setForeground(COLUMN_LOCATION, palette().color(QPalette::Link));
            pItem->setToolTip(COLUMN_LOCATION, tr("Click to open"));
        }

        m_listShownIndicators.append(indicator);
    }

    m_pToolButtonEvidence->setText(tr("Evidence: %1 indicator(s), %2 strong - why the file was flagged (click a row for an explanation)").arg(listAll.count()).arg(nStrong));

    emit summaryChanged(verdict.sTabTitle, verdict.color);

    // the plan uses the same detections
    // the plan needs DiE's detections: planned without them, a UPX file looked like "an unknown packer" when the
    // button was pressed while the scan was still running
    if (m_bResultsReady || m_pAssistantPanel->isRunFor(m_sFileName)) {  // a started run keeps its results through a rescan
        m_pAssistantPanel->setContext(m_sFileName, m_evidence, m_listRecords, m_hints);
    } else {
        m_pAssistantPanel->setMessage(tr("Waiting for DiE's signature scan; the plan follows from its detections."));
    }

    _updateHint();
}

void HelperPackingView::onAssistantStateChanged()
{
    // the main button always does the most useful next thing
    if (m_pAssistantPanel->canRun()) {
        if (m_pAssistantPanel->isStarted()) {
            m_pPushButtonMain->setText(tr("Continue ▶"));
            m_pPushButtonMain->setToolTip(tr("Run the remaining steps of the plan"));
        } else if (m_pAssistantPanel->isOriginalPacked()) {
            m_pPushButtonMain->setText(tr("Unpack && clean ▶"));
            m_pPushButtonMain->setToolTip(tr("Run the whole plan below: unpack, check, clean up, report"));
        } else if (!m_pAssistantPanel->planChangesFile()) {
            m_pPushButtonMain->setText(tr("Look deeper ▶"));
            m_pPushButtonMain->setToolTip(tr("Run the analysis steps below; the file is not changed, the findings go into the report"));
        } else {
            m_pPushButtonMain->setText(tr("Clean up ▶"));
            m_pPushButtonMain->setToolTip(tr("Run the clean-up plan below"));
        }

        m_pPushButtonMain->setVisible(true);
    } else if (!m_pAssistantPanel->getResultFileName().isEmpty()) {
        m_pPushButtonMain->setText(tr("Open the result in DiE"));
        m_pPushButtonMain->setToolTip(QDir::toNativeSeparators(m_pAssistantPanel->getResultFileName()));
        m_pPushButtonMain->setVisible(true);
    } else {
        m_pPushButtonMain->setVisible(false);
    }
}

void HelperPackingView::onMainButton()
{
    if (m_pAssistantPanel->canRun()) {
        m_pAssistantPanel->runAll();
    } else {
        m_pAssistantPanel->openResult();
    }
}

void HelperPackingView::onEvidenceToggled(bool bChecked)
{
    m_pToolButtonEvidence->setArrowType(bChecked ? Qt::DownArrow : Qt::RightArrow);
    m_pTreeIndicators->setVisible(bChecked);

    // collapsed: the plan and details take the space
    QList<int> listSizes = m_pSplitterMain->sizes();

    if (listSizes.count() == 2) {
        qint32 nTotal = listSizes.at(0) + listSizes.at(1);
        qint32 nBottom = bChecked ? nTotal / 4 : m_pToolButtonEvidence->sizeHint().height();
        m_pSplitterMain->setSizes({nTotal - nBottom, nBottom});
    }
}

qint32 HelperPackingView::_getBestDetectionIndex() const
{
    // named signature > heuristic, and a detection with a hint > one without
    qint32 nBestIndex = -1;
    qint32 nBestScore = -1;

    for (qint32 i = 0; i < m_listRecords.count(); i++) {
        const XScanEngine::SCANSTRUCT &record = m_listRecords.at(i);

        if (record.sName.isEmpty()) {
            continue;
        }

        if (!HelperHints::isPackingType(record.sType) && !HelperVerdict::isObfuscatorType(record.sType, record.sName)) {
            continue;
        }

        qint32 nScore = 0;

        if (!record.bIsHeuristic && !record.bIsAHeuristic) {
            nScore += 2;
        }

        if (m_hints.lookup(record.sName, nullptr)) {
            nScore += 1;
        }

        if (nScore > nBestScore) {
            nBestScore = nScore;
            nBestIndex = i;
        }
    }

    return nBestIndex;
}

void HelperPackingView::_updateHint()
{
    const XScanEngine::SCANSTRUCT *pRecord = nullptr;

    if (m_bHasSelectedRecord) {
        pRecord = &m_selectedRecord;
    } else {
        qint32 nIndex = _getBestDetectionIndex();

        if (nIndex != -1) {
            pRecord = &m_listRecords.at(nIndex);
        }
    }

    HelperHints::HINT hint = {};
    bool bFound = false;
    bool bIsFallback = false;

    if (pRecord) {
        bFound = m_hints.lookup(pRecord->sName, &hint);

        if (!bFound && (HelperHints::isPackingType(pRecord->sType) || HelperVerdict::isObfuscatorType(pRecord->sType, pRecord->sName))) {
            bFound = m_hints.getGeneric(&hint);
            bIsFallback = bFound;
        }
    } else if (m_bEvidenceReady && (m_evidence.nPackingScore >= HelperVerdict::N_SUSPICIOUS_SCORE)) {
        // packed by something DiE does not know: the generic approach
        bFound = m_hints.getGeneric(&hint);
        bIsFallback = bFound;
    }

    // the plan shows this "how this packer works" text with its unpack and manual-guide steps
    if (!m_hints.isLoaded()) {
        m_pAssistantPanel->setHintHtml(QString("<p style='color:#d9534f'>%1 %2</p>")
                                           .arg(tr("Hints file not loaded (Options &rarr; Helper):"), m_hints.getLastError().toHtmlEscaped()));
    } else if (!bFound) {
        m_pAssistantPanel->setHintHtml(
            pRecord ? QString("<p>%1</p>").arg(tr("No hint for \"%1\". Add an entry with that name to hints.json (Options &rarr; Helper shows which file is used).").arg(pRecord->sName.toHtmlEscaped()))
                    : QString());
    } else {
        m_pAssistantPanel->setHintHtml(_getHintHtml(pRecord, hint, bIsFallback));
    }
}

QString HelperPackingView::_getHintHtml(const XScanEngine::SCANSTRUCT *pRecord, const HelperHints::HINT &hint, bool bIsFallback) const
{
    QString sHtml;

    if (pRecord) {
        sHtml += QString("<p style='margin-bottom:2px'><b>%1</b></p>").arg(HelperVerdict::getRecordTitle(*pRecord).toHtmlEscaped());
    }

    if (bIsFallback) {
        sHtml += QString("<p style='color:#e0a000'>%1</p>").arg(tr("No specific hint; showing the generic unpacking approach."));
    }

    QString sHeader = hint.sName.toHtmlEscaped();

    if (!hint.sCategory.isEmpty()) {
        sHeader += QString(" <span style='color:gray'>(%1)</span>").arg(hint.sCategory.toHtmlEscaped());
    }

    sHtml += QString("<h4 style='margin-bottom:2px'>%1</h4>").arg(sHeader);

    struct SECTION {
        QString sTitle;
        QString sBody;
        bool bIsList;
    };

    QList<SECTION> listSections;
    listSections.append({tr("What it does"), _textToHtml(hint.sWhatItDoes), false});
    listSections.append({tr("OEP pattern"), _textToHtml(hint.sOepPattern), false});
    listSections.append({tr("Try first"), _listToHtml(hint.listTryFirst, true), true});
    listSections.append({tr("Tools"), _listToHtml(hint.listTools, false), true});
    listSections.append({tr("Pitfalls"), _listToHtml(hint.listPitfalls, false), true});

    if (m_bEvidenceReady && m_evidence.bIsDll && !hint.sDllNotes.isEmpty()) {
        listSections.append({tr("This is a DLL"), _textToHtml(hint.sDllNotes), false});
    }

    listSections.append({tr("Notes"), _textToHtml(hint.sNotes), false});

    for (qint32 i = 0; i < listSections.count(); i++) {
        if (listSections.at(i).sBody.isEmpty()) {
            continue;
        }

        sHtml += QString("<p style='margin-bottom:0'><b>%1</b></p>").arg(listSections.at(i).sTitle);
        sHtml += listSections.at(i).bIsList ? listSections.at(i).sBody : QString("<p style='margin-top:0'>%1</p>").arg(listSections.at(i).sBody);
    }

    return sHtml;
}

QString HelperPackingView::_getIndicatorHtml(const HelperEvidence::INDICATOR &indicator) const
{
    QString sMeaning;

    switch (indicator.category) {
        case HelperEvidence::CATEGORY_PACKING:
            sMeaning = tr("A sign that the file is compressed or encrypted and unpacks itself when it runs.");
            break;
        case HelperEvidence::CATEGORY_OBFUSCATION:
            sMeaning = tr("A sign that code, names or strings were deliberately made hard to read.");
            break;
        case HelperEvidence::CATEGORY_ANTIANALYSIS:
            sMeaning = tr("A sign that the program checks for debuggers, virtual machines or analysis tools.");
            break;
        default: sMeaning = tr("A neutral fact about the file, shown for context."); break;
    }

    if (indicator.sId == QString("code_one_byte_key")) {
        sMeaning = tr("Code of this program is stored encrypted with a single byte. The Helper tried all keys: with this one, the decoded call instructions lead "
                      "into the program's own code, which does not happen by chance. The program decodes itself when it starts.");
    } else if (indicator.sId == QString("code_long_key")) {
        sMeaning = tr("Code of this program is stored XOR-encrypted with a short key that repeats. With this key the decoded call instructions lead into the "
                      "program's own code, which does not happen by chance. The program decodes itself when it starts.");
    } else if (indicator.sId == QString("code_not_readable")) {
        sMeaning = tr("In ordinary programs most call instructions lead to other functions of the same program. Here almost none do, so these bytes are not machine "
                      "code yet: the code is compressed or encrypted and is restored when the program starts.");
    } else if (indicator.sId == QString("code_partly_not_readable")) {
        sMeaning = tr("A large part of the code section holds no machine code. Ordinary programs keep some tables there, but not this much: part of the code is "
                      "probably encrypted or protected.");
    } else if (indicator.sId == QString("encrypted_data")) {
        sMeaning = tr("A long stretch of the program's data is as random as encrypted data: no picture, archive or table looks like this. Loaders carry their payload "
                      "this way. Compressed data can look the same, so this sign alone does not prove it.");
    } else if (indicator.sId == QString("net_encrypted_resources")) {
        sMeaning = tr("These resources are as random as encrypted data and are no known format (no picture, text or .resources file). Normal .NET programs store "
                      "readable resources; loaders store their payload, a key or their settings encrypted and decrypt them when they run.");
    } else if (indicator.sId == QString("hidden_program")) {
        sMeaning = tr("A complete program is stored inside this file in encoded form. Ordinary programs have no reason to do that; droppers do it to get a "
                      "second program past a virus scanner and start it later. Export -> Extract hidden programs saves it so that it cannot be started by a click.");
    } else if (indicator.sId == QString("embedded_program")) {
        sMeaning = tr("A complete program is stored inside this file as it is. Installers and many ordinary tools do this (a driver, a helper program), so it says nothing bad by "
                      "itself. It is worth a look of its own: Export -> Extract hidden programs.");
    } else if (indicator.sId == QString("installer")) {
        sMeaning = tr("A setup program: the EXE's own code is the installer's and says nothing about the program it installs. That program is among the files the "
                      "setup carries: Export -> Extract the program's files gets them, without installing anything.");
    } else if (indicator.sId == QString("antidebug_questions")) {
        sMeaning = tr("The code asks whether a debugger is attached, but nothing shows that it acts against one. Debug helpers ask, then break into "
                      "the debugger or report it; Windows' own DLLs read the BeingDebugged field for the same reason. Listed for completeness, not "
                      "counted as anti-debug.");
    } else if (indicator.sId == QString("antidebug_code")) {
        sMeaning = tr("The program checks for a debugger and acts against it. Each place found was confirmed by a second, independent fact: what the "
                      "code does with the answer (it quits without a word, or mixes the answer into data so that a result quietly goes wrong), or a "
                      "method that has no ordinary use (the NtGlobalFlag heap bits, ProcessDebugObjectHandle / ProcessDebugFlags, hiding a thread from "
                      "the debugger, hardware-breakpoint and guard-page tests, int 2Dh, patching DbgUiRemoteBreakin...). Under a debugger the program "
                      "may behave differently: hide the debugger (ScyllaHide) or read the code statically.");
    } else if (indicator.sId == QString("flattened_code")) {
        sMeaning = tr("The order of the code is hidden: a loop picks the next block by a random number. Decompilers show one big switch.");
    } else if (indicator.sId == QString("virtual_machine")) {
        sMeaning = tr("Part of the program is stored as encrypted instructions that only its own virtual machine can run. A decompiler shows the machine, not what it does.");
    } else if (indicator.sId == QString("hidden_functions")) {
        sMeaning = tr("The program finds Windows functions by a number instead of their name, so they are missing from its imports.");
    } else if (indicator.sId == QString("exception_handler")) {
        sMeaning = tr("The code is encrypted and the program handles its own crashes. It may crash on purpose and decrypt itself in the handler.");
    } else if (indicator.sId == QString("antivm_questions")) {
        sMeaning = tr("The code asks whether it runs in a virtual machine or a sandbox, but nothing shows that it acts on the answer. Installers, "
                      "drivers and licence checks ask too. Listed for completeness, not counted.");
    } else if (indicator.sId == QString("antivm_code")) {
        sMeaning = tr("The program checks whether it runs in a virtual machine or a sandbox (CPUID, the VMware port, descriptor tables, VirtualBox "
                      "or VMware files, keys and drivers, Sandboxie, Wine) and acts on the answer: it quits without a word, or the method has no "
                      "other use. Malware does this to stay quiet in an analyst's VM: in a VM it may do nothing at all.");
    } else if (indicator.sId == QString("analysis_tools_questions")) {
        sMeaning = tr("The code looks for the name of an analysis tool (a debugger's window, a monitor's process), but nothing shows that it acts on "
                      "the answer. Listed for completeness, not counted.");
    } else if (indicator.sId == QString("analysis_tools")) {
        sMeaning = tr("The program looks for analysis tools by process or window name (x64dbg, OllyDbg, WinDbg, Process Monitor, Wireshark...) and "
                      "acts on what it finds: it quits without a word. Renamed tools (or a hiding plug-in) get past such checks.");
    } else if ((indicator.sId == QString("tls_callbacks")) && (indicator.severity == HelperEvidence::SEVERITY_INFO)) {
        sMeaning = tr("TLS callbacks run before the entry point. These ones do nothing suspicious: the code they reach makes no confirmed debugger "
                      "check and their own code changes no memory protection. Compilers add such callbacks themselves (MinGW, Rust, Delphi, "
                      "Visual C++ thread_local), so they are left as they are.");
    } else if (indicator.sId == QString("tls_callbacks")) {
        sMeaning = tr("TLS callbacks run before the entry point, before a debugger usually stops. Protections put debugger checks or unpacking code there. "
                      "Set the debugger to stop on TLS callbacks (x64dbg: Options -> Preferences -> Events).");
    } else if (indicator.sId == QString("memory_protect")) {
        sMeaning = tr("VirtualProtect changes what a memory page allows (read, write, execute). Making memory writable and executable lets a program change its own "
                      "code or run code it decrypted; hooks and JIT compilers do it too. MinGW programs call it at start-up to fix addresses, which means nothing.");
    } else if (indicator.sId == QString("script_wrapper")) {
        sMeaning = tr("The real program is a script; this EXE only starts it. Reading the EXE's own code shows nothing about what the program does: Export -> Extract the "
                      "program's files gets the scripts.");
    }

    QString sHtml = QString("<h3>%1</h3>").arg(indicator.sTitle.toHtmlEscaped());
    sHtml += QString("<p><b style='color:%1'>%2</b> &middot; %3 &middot; %4</p>")
                 .arg(_severityColor(indicator.severity).name(), HelperEvidence::severityToString(indicator.severity), HelperEvidence::categoryToString(indicator.category),
                      tr("weight %1").arg(indicator.nWeight));
    sHtml += QString("<p><b>%1</b> %2</p>").arg(tr("What it means:"), sMeaning.toHtmlEscaped());

    if (!indicator.sDetails.isEmpty()) {
        sHtml += QString("<p><b>%1</b> %2</p>").arg(tr("Found here:"), indicator.sDetails.toHtmlEscaped());
    }

    if (indicator.location == HelperEvidence::LOCATION_HEX) {
        sHtml += QString("<p>%1</p>").arg(HelperDetailsView::linkTo("hex", QString("%1,%2").arg(indicator.nOffset).arg(indicator.nSize), tr("Show the bytes (hex view)")));
    } else if (indicator.location == HelperEvidence::LOCATION_DISASM) {
        sHtml += QString("<p>%1</p>").arg(HelperDetailsView::linkTo("disasm", QString::number(indicator.nAddress), tr("Show the code (disassembler)")));
    }

    return sHtml;
}

void HelperPackingView::onSectionClicked(qint32 nSectionIndex)
{
    if ((nSectionIndex < 0) || (nSectionIndex >= m_evidence.listSections.count())) {
        return;
    }

    const HelperEvidence::SECTION &section = m_evidence.listSections.at(nSectionIndex);

    if (section.nRawSize > 0) {
        _openHex(section.nRawOffset, section.nRawSize);
    } else if (section.nRVA >= 0) {
        // virtual-only: nothing in the file, show where it will live in memory instead
        _openDisasm(m_evidence.nImageBase + section.nRVA);
    }
}

void HelperPackingView::onEntryPointClicked()
{
    if (m_bEvidenceReady && m_evidence.bIsValid) {
        _openDisasm(m_evidence.nEntryPointAddress);
    }
}

void HelperPackingView::onLinkActivated(const QString &sLink)
{
    if (sLink == QString("ep:disasm")) {
        onEntryPointClicked();
    } else if ((sLink == QString("ep:hex")) && (m_evidence.nEntryPointOffset >= 0)) {
        _openHex(m_evidence.nEntryPointOffset, qMax(1, m_evidence.baEntryPointBytes.size()));
    }
}

void HelperPackingView::onDetailsLink(const QString &sScheme, const QString &sValue)
{
    if (sScheme == QString("open")) {
        emit openFileRequested(sValue);
    } else if (sScheme == QString("compare")) {
        HelperActions::showCompareDialog(this, m_sFileName, sValue);
    } else if (sScheme == QString("folder")) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(sValue).absolutePath()));
    } else if (sScheme == QString("file")) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(sValue));  // e.g. the HTML report, in the default browser
    } else if (sScheme == QString("hex")) {
        QStringList listParts = sValue.split(',');
        _openHex(listParts.value(0).toLongLong(), listParts.value(1).toLongLong());
    } else if (sScheme == QString("disasm")) {
        _openDisasm((XADDR)sValue.toULongLong());
    }
}

void HelperPackingView::onIndicatorClicked(QTreeWidgetItem *pItem, int nColumn)
{
    qint32 nIndex = m_pTreeIndicators->indexOfTopLevelItem(pItem);

    if ((nIndex < 0) || (nIndex >= m_listShownIndicators.count())) {
        return;
    }

    const HelperEvidence::INDICATOR &indicator = m_listShownIndicators.at(nIndex);

    // the Location cell opens the bytes; anywhere else explains the indicator in the details panel
    if (nColumn == COLUMN_LOCATION) {
        _openLocation(indicator);
    } else {
        m_pDetails->showHtml("indicator", tr("Evidence: %1").arg(indicator.sTitle), _getIndicatorHtml(indicator));
    }
}

void HelperPackingView::_openLocation(const HelperEvidence::INDICATOR &indicator)
{
    if (indicator.location == HelperEvidence::LOCATION_HEX) {
        _openHex(indicator.nOffset, indicator.nSize);
    } else if (indicator.location == HelperEvidence::LOCATION_DISASM) {
        _openDisasm(indicator.nAddress);
    }
}

void HelperPackingView::_openHex(qint64 nOffset, qint64 nSize)
{
    QFile file(m_sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }

    XHexViewWidget::OPTIONS options = {};
    options.nStartSelectionOffset = nOffset;
    options.nSizeOfSelection = qMax<qint64>(nSize, 1);
    options.sTitle = QFileInfo(m_sFileName).fileName();

    DialogHexView dialog(this);

    if (m_pShortcuts && m_pOptions) {
        dialog.setGlobal(m_pShortcuts, m_pOptions);
    }

    dialog.setData(&file, options);
    dialog.exec();

    file.close();
}

void HelperPackingView::_openDisasm(XADDR nAddress)
{
    QFile file(m_sFileName);

    if (!file.open(QIODevice::ReadOnly)) {
        return;
    }

    XMultiDisasmWidget::OPTIONS options = {};
    options.fileType = m_evidence.bIsElf ? (m_evidence.bIs64 ? XBinary::FT_ELF64 : XBinary::FT_ELF32) : m_evidence.bIs64 ? XBinary::FT_PE64 : XBinary::FT_PE32;
    options.nInitAddress = nAddress;
    options.sTitle = QFileInfo(m_sFileName).fileName();
    options.bMenu_Hex = true;

    DialogMultiDisasm dialog(this);

    if (m_pShortcuts && m_pOptions) {
        dialog.setGlobal(m_pShortcuts, m_pOptions);
    }

    dialog.setData(&file, options);
    dialog.exec();

    file.close();
}

QString HelperPackingView::_listToHtml(const QStringList &listItems, bool bOrdered)
{
    if (listItems.isEmpty()) {
        return QString();
    }

    QString sTag = bOrdered ? "ol" : "ul";
    QString sResult = QString("<%1 style='margin-top:0'>").arg(sTag);

    for (qint32 i = 0; i < listItems.count(); i++) {
        sResult += QString("<li>%1</li>").arg(_textToHtml(listItems.at(i)));
    }

    sResult += QString("</%1>").arg(sTag);

    return sResult;
}

QString HelperPackingView::_textToHtml(const QString &sText)
{
    // escape, then render `code` spans the way hints.json writes commands
    static const QRegularExpression regExpCode("`([^`]+)`");

    QString sResult = sText.toHtmlEscaped();
    sResult.replace(regExpCode, QString("<code>\\1</code>"));

    return sResult.replace(QChar('\n'), QString("<br>"));
}

QColor HelperPackingView::_severityColor(HelperEvidence::SEVERITY severity)
{
    switch (severity) {
        case HelperEvidence::SEVERITY_HIGH: return QColor(230, 150, 30);
        case HelperEvidence::SEVERITY_MEDIUM: return QColor(200, 190, 60);
        default: return QColor(130, 130, 130);
    }
}
