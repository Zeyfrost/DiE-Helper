// DiE Helper (fork addition): the "Plan" panel of the Packing tab (plan checklist, step-by-step or one-click run,
// result box); the selected step is explained in the details panel.
#include "helperassistantpanel.h"

#include <QComboBox>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>

#include "helperactions.h"
#include "helperdetailsview.h"
#include "helperfiles.h"
#include "helperprogress.h"
#include "helperscan.h"
#include "helpersettings.h"

static const QColor g_colorDone(70, 170, 90);
static const QColor g_colorFailed(220, 60, 60);
static const QColor g_colorSkipped(130, 130, 130);
static const QColor g_colorMayBreak(230, 150, 30);

HelperAssistantPanel::HelperAssistantPanel(QWidget *pParent) : QWidget(pParent)
{
    m_pShortcuts = nullptr;
    m_pOptions = nullptr;
    m_pProgress = nullptr;
    m_evidence = {};
    m_stOff = HelperAssistant::kindsFromIds(HelperSettings::getStepsOff());

    QVBoxLayout *pLayout = new QVBoxLayout(this);
    pLayout->setContentsMargins(0, 0, 0, 0);
    pLayout->setSpacing(4);

    m_pLabelHeadline = new QLabel(this);
    m_pLabelHeadline->setWordWrap(true);
    m_pLabelHeadline->setTextFormat(Qt::RichText);

    m_pTreeSteps = new QTreeWidget(this);
    m_pTreeSteps->setColumnCount(__COLUMN_SIZE);
    m_pTreeSteps->setHeaderLabels({QString(), tr("#"), tr("Step"), tr("Status"), tr("Result")});
    m_pTreeSteps->setRootIsDecorated(false);
    m_pTreeSteps->setUniformRowHeights(true);
    m_pTreeSteps->setSelectionMode(QAbstractItemView::SingleSelection);
    m_pTreeSteps->header()->setStretchLastSection(true);
    m_pTreeSteps->header()->setMinimumSectionSize(16);
    m_pTreeSteps->header()->setSectionResizeMode(COLUMN_ON, QHeaderView::ResizeToContents);
    m_pTreeSteps->header()->setSectionResizeMode(COLUMN_NUMBER, QHeaderView::ResizeToContents);
    m_pTreeSteps->header()->setSectionResizeMode(COLUMN_STEP, QHeaderView::ResizeToContents);
    m_pTreeSteps->header()->setSectionResizeMode(COLUMN_STATUS, QHeaderView::ResizeToContents);

    // options: what the clean-up may change
    m_pComboBoxTls = new QComboBox(this);
    m_pComboBoxTls->addItem(tr("Neutralize callbacks (may break the program, rarely)"), (int)HelperAssistant::TLS_NEUTRALIZE);
    m_pComboBoxTls->addItem(tr("Remove TLS directory (may break the program)"), (int)HelperAssistant::TLS_REMOVE);
    m_pComboBoxTls->addItem(tr("Leave as is"), (int)HelperAssistant::TLS_LEAVE);
    m_pComboBoxTls->setToolTip(tr("TLS callbacks run before the entry point; malware hides anti-debug checks there.\n"
                                  "Neutralize: the callbacks stop, TLS data is kept.\nRemove: the whole TLS directory goes (programs that use thread-local variables may crash)."));
    m_pPushButtonReset = new QPushButton(tr("All steps on"), this);
    m_pPushButtonReset->setToolTip(tr("Switch every step on again. The choice is kept for the next files"));

    QHBoxLayout *pLayoutOptions = new QHBoxLayout;
    pLayoutOptions->addWidget(new QLabel(tr("TLS tricks:"), this));
    pLayoutOptions->addWidget(m_pComboBoxTls);
    pLayoutOptions->addStretch(1);
    pLayoutOptions->addWidget(m_pPushButtonReset);

    // title row: one step at a time here; "run everything" is the main button on top of the Packing tab
    m_pPushButtonNext = new QPushButton(tr("Next step"), this);
    m_pPushButtonNext->setToolTip(tr("Run only the next step (marked ▶), then look at what it did"));
    m_pPushButtonStartOver = new QPushButton(tr("Start over"), this);
    m_pPushButtonStartOver->setToolTip(tr("Forget the results of this run and plan again (files already written stay in their folder)"));

    QLabel *pLabelTitle = new QLabel(tr("<b>Plan</b>"), this);
    QHBoxLayout *pLayoutTitle = new QHBoxLayout;
    pLayoutTitle->addWidget(pLabelTitle);
    pLayoutTitle->addStretch(1);
    pLayoutTitle->addWidget(m_pPushButtonNext);
    pLayoutTitle->addWidget(m_pPushButtonStartOver);

    // result box
    m_pWidgetResult = new QWidget(this);
    m_pLabelResult = new QLabel(m_pWidgetResult);
    m_pLabelResult->setWordWrap(true);
    m_pLabelResult->setTextFormat(Qt::RichText);
    m_pLabelResult->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_pPushButtonOpen = new QPushButton(tr("Open in DiE"), m_pWidgetResult);
    m_pPushButtonCompare = new QPushButton(tr("Compare before/after"), m_pWidgetResult);
    m_pPushButtonReport = new QPushButton(tr("Open report"), m_pWidgetResult);
    m_pPushButtonFolder = new QPushButton(tr("Show folder"), m_pWidgetResult);

    QHBoxLayout *pLayoutResultButtons = new QHBoxLayout;
    pLayoutResultButtons->setContentsMargins(0, 0, 0, 0);
    pLayoutResultButtons->addWidget(m_pPushButtonOpen);
    pLayoutResultButtons->addWidget(m_pPushButtonCompare);
    pLayoutResultButtons->addWidget(m_pPushButtonReport);
    pLayoutResultButtons->addWidget(m_pPushButtonFolder);
    pLayoutResultButtons->addStretch(1);

    QVBoxLayout *pLayoutResult = new QVBoxLayout(m_pWidgetResult);
    pLayoutResult->setContentsMargins(0, 0, 0, 0);
    pLayoutResult->addWidget(m_pLabelResult);
    pLayoutResult->addLayout(pLayoutResultButtons);

    pLayout->addLayout(pLayoutTitle);
    pLayout->addWidget(m_pLabelHeadline);
    pLayout->addWidget(m_pTreeSteps, 1);
    pLayout->addLayout(pLayoutOptions);
    pLayout->addWidget(m_pWidgetResult);

    connect(m_pPushButtonNext, SIGNAL(clicked()), this, SLOT(onNext()));
    connect(m_pPushButtonStartOver, SIGNAL(clicked()), this, SLOT(onStartOver()));
    connect(m_pTreeSteps, SIGNAL(itemSelectionChanged()), this, SLOT(onStepSelected()));
    connect(m_pComboBoxTls, SIGNAL(currentIndexChanged(int)), this, SLOT(onOptionsChanged()));
    connect(m_pTreeSteps, SIGNAL(itemChanged(QTreeWidgetItem*,int)), this, SLOT(onStepToggled(QTreeWidgetItem*,int)));
    connect(m_pPushButtonReset, SIGNAL(clicked()), this, SLOT(onResetSteps()));
    connect(m_pPushButtonOpen, SIGNAL(clicked()), this, SLOT(openResult()));
    connect(m_pPushButtonCompare, SIGNAL(clicked()), this, SLOT(onCompare()));
    connect(m_pPushButtonReport, SIGNAL(clicked()), this, SLOT(onOpenReport()));
    connect(m_pPushButtonFolder, SIGNAL(clicked()), this, SLOT(onShowFolder()));

    setMessage(tr("Open a file: the assistant plans how to unpack and clean it."));
}


void HelperAssistantPanel::setGlobal(XShortcuts *pShortcuts, XOptions *pOptions)
{
    m_pShortcuts = pShortcuts;
    m_pOptions = pOptions;
}

void HelperAssistantPanel::setProgress(HelperProgress *pProgress)
{
    m_pProgress = pProgress;
}

HelperAssistant::OPTIONS HelperAssistantPanel::_getOptions() const
{
    HelperAssistant::OPTIONS result = {};
    result.tlsMode = (HelperAssistant::TLS_MODE)m_pComboBoxTls->currentData().toInt();
    result.bDecode = true;
    result.stOff = m_stOff;
    result.scanOptions = HelperScan::getScanOptions(m_pOptions);
    result.sUpxPath = HelperSettings::getToolPath(HelperSettings::TOOL_UPX);

    return result;
}

void HelperAssistantPanel::setContext(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords,
                                      const HelperHints &hints)
{
    bool bSameFile = (sFileName == m_sFileName);

    m_sFileName = sFileName;
    m_evidence = evidence;
    m_listRecords = listRecords;
    m_hints = hints;

    // a run in progress on this file keeps its results (a rescan of the same file must not wipe them)
    if (bSameFile && m_assistant.isStarted()) {
        _updateView();
        return;
    }

    _replan();
}

void HelperAssistantPanel::setHintHtml(const QString &sHtml)
{
    if (sHtml != m_sHintHtml) {
        m_sHintHtml = sHtml;
        showSelectedStep();  // unpack steps carry the hint
    }
}

void HelperAssistantPanel::setMessage(const QString &sMessage)
{
    m_sFileName.clear();
    m_assistant.clear();
    m_pLabelHeadline->setText(sMessage.toHtmlEscaped());
    _updateView();
}

bool HelperAssistantPanel::hasPlan() const
{
    return m_assistant.isValid() && m_assistant.hasWork();
}

bool HelperAssistantPanel::canRun() const
{
    return hasPlan() && !m_assistant.isFinished();
}

bool HelperAssistantPanel::isStarted() const
{
    return m_assistant.isStarted();
}

bool HelperAssistantPanel::planChangesFile() const
{
    for (const HelperAssistant::STEP &step : m_assistant.getSteps()) {
        if (m_assistant.isOff(step)) {
            continue;
        }

        switch (step.kind) {
            case HelperAssistant::KIND_DECODE:
            case HelperAssistant::KIND_NET_NAMES:
            case HelperAssistant::KIND_LIBRARIES:
            case HelperAssistant::KIND_HIDDEN_IMPORTS:  // both only write copies when the decode step finds something
            case HelperAssistant::KIND_READABLE:
            case HelperAssistant::KIND_PAYLOADS:  // these two only extract to a folder
            case HelperAssistant::KIND_SOURCE:
            case HelperAssistant::KIND_NET_DECOMPILE:
            case HelperAssistant::KIND_PY_DECOMPILE:
            case HelperAssistant::KIND_INSIDE:
            case HelperAssistant::KIND_ANNOTATE:
            case HelperAssistant::KIND_MANUAL_GUIDE:
            case HelperAssistant::KIND_REPORT:
            case HelperAssistant::KIND_CHECK: break;
            case HelperAssistant::KIND_NET_UNWRAP:
                // embedded files are only extracted to a folder; a single-file bundle gives a new program file
                if (m_assistant.getOriginalState().net.bBundle) {
                    return true;
                }

                break;
            default: return true;
        }
    }

    return false;
}

bool HelperAssistantPanel::isOriginalPacked() const
{
    if (!m_assistant.isValid()) {
        return false;
    }

    return m_assistant.isOriginalPacked();
}

QString HelperAssistantPanel::getResultFileName() const
{
    QString sResult = m_assistant.getFinalFileName();

    if (sResult.isEmpty() && (m_assistant.getCurrentState().sFileName != m_assistant.getOriginalFileName())) {
        sResult = m_assistant.getCurrentState().sFileName;
    }

    return sResult;
}

void HelperAssistantPanel::_replan()
{
    m_assistant.start(m_sFileName, m_evidence, m_listRecords, _getOptions(), m_hints);
    _updateView(true);
}

void HelperAssistantPanel::onOptionsChanged()
{
    m_assistant.setOptions(_getOptions());
    _updateView();
}

void HelperAssistantPanel::onStepToggled(QTreeWidgetItem *pItem, int nColumn)
{
    const QList<HelperAssistant::STEP> listSteps = m_assistant.getSteps();
    const qint32 nIndex = m_pTreeSteps->indexOfTopLevelItem(pItem);

    if ((nColumn != COLUMN_ON) || (nIndex < 0) || (nIndex >= listSteps.count()) || (listSteps.at(nIndex).status != HelperAssistant::STEP_TODO)) {
        return;
    }

    const HelperAssistant::KIND kind = listSteps.at(nIndex).kind;

    if (pItem->checkState(COLUMN_ON) == Qt::Checked) {
        m_stOff.remove(kind);
    } else {
        m_stOff.insert(kind);
    }

    HelperSettings::setStepsOff(HelperAssistant::kindsToIds(m_stOff));
    QMetaObject::invokeMethod(this, "onOptionsChanged", Qt::QueuedConnection);  // it rebuilds the list this item is in
}

void HelperAssistantPanel::onResetSteps()
{
    m_stOff.clear();
    HelperSettings::setStepsOff(QStringList());
    onOptionsChanged();
}

void HelperAssistantPanel::onStartOver()
{
    _replan();
}

void HelperAssistantPanel::runAll()
{
    _run(true);
}

void HelperAssistantPanel::onNext()
{
    _run(false);
}

bool HelperAssistantPanel::_prepareWorkFolder()
{
    if (!m_assistant.getWorkFolder().isEmpty()) {
        return true;
    }

    QFileInfo fileInfo(m_sFileName);
    QString sRoot = HelperSettings::getOutputFolder();

    if (sRoot.isEmpty()) {
        sRoot = QFileDialog::getExistingDirectory(this, tr("Where should the assistant save its files? (a new sub-folder is created)"), fileInfo.absolutePath());

        if (sRoot.isEmpty()) {
            return false;
        }
    }

    const QString sFolder = HelperFiles::newFolder(sRoot, fileInfo.completeBaseName() + QString(".assistant"));

    if (sFolder.isEmpty()) {
        QMessageBox::warning(this, tr("Unpack Assistant"), tr("Cannot create a folder in %1").arg(QDir::toNativeSeparators(sRoot)));
        return false;
    }

    m_assistant.setWorkFolder(sFolder);
    emit logMessage(tr("[Assistant] work folder: %1").arg(QDir::toNativeSeparators(sFolder)));

    return true;
}

void HelperAssistantPanel::_run(bool bAll)
{
    if (!canRun() || !_prepareWorkFolder()) {
        return;
    }

    m_assistant.setOptions(_getOptions());

    QList<HelperAssistant::STEP> listBefore = m_assistant.getSteps();
    QString sTitle = bAll ? tr("Unpack Assistant: all steps") : tr("Unpack Assistant: next step");

    auto function = [&](XBinary::PDSTRUCT *pPdStruct) {
        if (bAll) {
            m_assistant.runAll(pPdStruct);
        } else {
            m_assistant.runNext(pPdStruct);
        }
    };

    if (m_pProgress) {
        m_pProgress->run(sTitle, function);  // inline progress + Cancel in the Packing tab
    } else {
        HelperActions::runInBackground(this, m_pShortcuts, m_pOptions, sTitle, function);
    }

    // the action log gets one line per step that finished in this run
    QList<HelperAssistant::STEP> listAfter = m_assistant.getSteps();
    qint32 nDoneBefore = 0;

    for (const HelperAssistant::STEP &step : listBefore) {
        nDoneBefore += (step.status != HelperAssistant::STEP_TODO) ? 1 : 0;
    }

    qint32 nCounter = 0;

    for (qint32 i = 0; i < listAfter.count(); i++) {
        const HelperAssistant::STEP &step = listAfter.at(i);

        if (step.status == HelperAssistant::STEP_TODO) {
            continue;
        }

        if (nCounter++ < nDoneBefore) {
            continue;
        }

        emit logMessage(tr("[Assistant] %1. %2: %3 - %4").arg(i + 1).arg(step.sTitle, HelperAssistant::statusToString(step.status), step.sResult));
    }

    _updateView(true);
}

void HelperAssistantPanel::_updateView(bool bAfterRun)
{
    QList<HelperAssistant::STEP> listSteps = m_assistant.getSteps();
    qint32 nNext = m_assistant.getNextIndex();
    qint32 nSelected = m_pTreeSteps->currentItem() ? m_pTreeSteps->indexOfTopLevelItem(m_pTreeSteps->currentItem()) : -1;

    if (m_assistant.isValid()) {
        QString sHeadline = m_assistant.getHeadline().toHtmlEscaped();

        if (m_assistant.isFinished()) {
            sHeadline = tr("<b>Finished.</b> Result: %1").arg(_getOutcomeHtml());

            if (m_assistant.isStillPacked() && !m_assistant.getManualGuide().isEmpty()) {
                sHeadline += tr(" See the manual guide.");
            }
        }

        m_pLabelHeadline->setText(sHeadline);
    }

    m_pTreeSteps->blockSignals(true);
    m_pTreeSteps->clear();

    for (qint32 i = 0; i < listSteps.count(); i++) {
        const HelperAssistant::STEP &step = listSteps.at(i);
        QTreeWidgetItem *pItem = new QTreeWidgetItem(m_pTreeSteps);

        QString sTitle = step.sTitle;

        if (step.bMayBreak) {
            sTitle += QString("  ") + tr("[may break the program]");
            pItem->setForeground(COLUMN_STEP, g_colorMayBreak);
        }

        if (step.bFallback && (step.status == HelperAssistant::STEP_TODO)) {
            sTitle += QString("  ") + tr("(only if needed)");
        }

        const bool bOff = m_assistant.isOff(step);

        if (HelperAssistant::isOptional(step.kind)) {
            // (a step that ran keeps its box, but it no longer does anything)
            const bool bOn = (step.status == HelperAssistant::STEP_TODO) ? !bOff : !m_stOff.contains(step.kind);
            pItem->setCheckState(COLUMN_ON, bOn ? Qt::Checked : Qt::Unchecked);

            if (step.status != HelperAssistant::STEP_TODO) {
                pItem->setFlags(pItem->flags() & ~Qt::ItemIsUserCheckable);
            }
        }

        pItem->setText(COLUMN_NUMBER, (i == nNext) ? QString("%1 ▶").arg(i + 1) : QString::number(i + 1));
        pItem->setText(COLUMN_STEP, sTitle);
        pItem->setText(COLUMN_STATUS, bOff ? tr("off") : HelperAssistant::statusToString(step.status));
        pItem->setText(COLUMN_RESULT, step.sResult);
        pItem->setToolTip(COLUMN_STEP, step.sWhat);
        pItem->setToolTip(COLUMN_RESULT, step.sResult);

        if (step.status == HelperAssistant::STEP_DONE) {
            pItem->setForeground(COLUMN_STATUS, g_colorDone);
        } else if (step.status == HelperAssistant::STEP_FAILED) {
            pItem->setForeground(COLUMN_STATUS, g_colorFailed);
        } else if (step.status == HelperAssistant::STEP_SKIPPED) {
            pItem->setForeground(COLUMN_STATUS, g_colorSkipped);
            pItem->setForeground(COLUMN_RESULT, g_colorSkipped);
        }

        if (bOff) {
            for (qint32 nColumn = 0; nColumn < __COLUMN_SIZE; nColumn++) {
                pItem->setForeground(nColumn, g_colorSkipped);
            }
        }

        if (i == nNext) {
            QFont font = pItem->font(COLUMN_STEP);
            font.setBold(true);
            pItem->setFont(COLUMN_NUMBER, font);
            pItem->setFont(COLUMN_STEP, font);
        }
    }

    // after a run: follow the next step (when finished: the manual guide, else the last step); otherwise keep the selection
    qint32 nSelect = (!bAfterRun && (nSelected >= 0) && (nSelected < listSteps.count())) ? nSelected : nNext;

    if ((nSelect == -1) && !listSteps.isEmpty()) {
        nSelect = listSteps.count() - 1;

        // finished: show the manual guide if there is one, it is what the user needs next
        for (qint32 i = 0; i < listSteps.count(); i++) {
            if ((listSteps.at(i).kind == HelperAssistant::KIND_MANUAL_GUIDE) && (listSteps.at(i).status == HelperAssistant::STEP_DONE)) {
                nSelect = i;
            }
        }
    }

    if (nSelect >= 0) {
        m_pTreeSteps->setCurrentItem(m_pTreeSteps->topLevelItem(nSelect));
    }

    m_pTreeSteps->blockSignals(false);

    if (bAfterRun) {
        if (m_assistant.isFinished()) {
            emit detailsChanged(tr("Result of the run"), _getSummaryHtml());  // the summary (with the guide, if any)
        } else {
            showSelectedStep();
        }
    }

    bool bCanRun = canRun();
    m_pPushButtonNext->setEnabled(bCanRun);
    m_pPushButtonStartOver->setEnabled(m_assistant.isStarted());
    m_pComboBoxTls->setEnabled(m_assistant.isValid() && !m_assistant.isStarted());
    m_pPushButtonReset->setEnabled(!m_stOff.isEmpty() && !m_assistant.isFinished());

    // result box: after the first step
    QString sReport = m_assistant.getReportFileName();
    bool bShowResult = m_assistant.isStarted();
    m_pWidgetResult->setVisible(bShowResult);

    if (bShowResult) {
        const HelperAssistant::STATE &before = m_assistant.getOriginalState();
        const HelperAssistant::STATE &after = m_assistant.getCurrentState();
        QString sResult = getResultFileName();
        QStringList listLines;
        listLines.append(tr("<b>Before:</b> <span style='color:%1'>%2</span> &nbsp; <b>Now:</b> <span style='color:%3'>%4</span>")
                             .arg(before.verdict.color.name(), before.verdict.sShort.toHtmlEscaped(), after.verdict.color.name(), after.verdict.sShort.toHtmlEscaped()));

        QString sSigns = _getSignChangesHtml();

        if (!sSigns.isEmpty()) {
            listLines.append(sSigns);
        }

        if (!sResult.isEmpty()) {
            listLines.append(tr("<b>%1</b> %2").arg(m_assistant.getFinalFileName().isEmpty() ? tr("Latest file:") : tr("Result file:"),
                                                     QDir::toNativeSeparators(sResult).toHtmlEscaped()));
        }

        QStringList listLeft = m_assistant.getWhatsLeft();

        if (!listLeft.isEmpty()) {
            listLines.append(tr("<b>What is left:</b> %1").arg(listLeft.join(QString(" ")).toHtmlEscaped()));
        }

        m_pLabelResult->setText(listLines.join("<br>"));
        m_pPushButtonOpen->setEnabled(!sResult.isEmpty());
        m_pPushButtonCompare->setEnabled(!sResult.isEmpty());
        m_pPushButtonReport->setEnabled(!sReport.isEmpty());
        m_pPushButtonFolder->setEnabled(!m_assistant.getWorkFolder().isEmpty());
    }

    emit stateChanged();
}

void HelperAssistantPanel::onStepSelected()
{
    showSelectedStep();
}

QString HelperAssistantPanel::_getSignChangesHtml() const
{
    // the one-line status only names the kind of signs ("+ anti-analysis"): say which ones went and which are still there
    const HelperAssistant::STATE &before = m_assistant.getOriginalState();
    const HelperAssistant::STATE &after = m_assistant.getCurrentState();

    if (before.sFileName == after.sFileName) {
        return QString();  // no new file yet: nothing to compare
    }

    QSet<QString> stBefore;
    QSet<QString> stAfter;
    QStringList listRemoved;
    QStringList listKept;
    QStringList listNew;
    // DiE's own detections are only known for a file that was scanned again ("Check the result")
    bool bRescanned = !after.listRecords.isEmpty();

    auto isSign = [&](const HelperEvidence::INDICATOR &indicator) {
        if ((indicator.category == HelperEvidence::CATEGORY_INFO) || (indicator.severity == HelperEvidence::SEVERITY_INFO)) {
            return false;
        }

        if (!bRescanned && (indicator.sId == "die_detection")) {
            return false;
        }

        // a lone low-severity IsDebuggerPresent is the Visual C++ runtime's ("What is left" leaves it out too)
        return !((indicator.sId == "antidebug_imports") && (indicator.severity == HelperEvidence::SEVERITY_LOW));
    };

    auto keyOf = [](const HelperEvidence::INDICATOR &indicator) { return indicator.sId + "|" + indicator.sTitle; };

    QMap<QString, QString> mapAfterDetails;

    for (const HelperEvidence::INDICATOR &indicator : after.verdict.listIndicators) {
        if (isSign(indicator)) {
            stAfter.insert(keyOf(indicator));
            mapAfterDetails.insert(keyOf(indicator), indicator.sDetails);
        }
    }

    for (const HelperEvidence::INDICATOR &indicator : before.verdict.listIndicators) {
        if (!isSign(indicator) || stBefore.contains(keyOf(indicator))) {
            continue;
        }

        stBefore.insert(keyOf(indicator));

        if (!stAfter.contains(keyOf(indicator))) {
            listRemoved.append(indicator.sTitle);
        } else if (mapAfterDetails.value(keyOf(indicator)) != indicator.sDetails) {
            // the same kind of sign, but about other things now (UPX0/UPX1 -> the rebuild's .udata): say what it is about now
            listKept.append(QString("%1 (%2)").arg(indicator.sTitle, mapAfterDetails.value(keyOf(indicator))));
        } else {
            listKept.append(indicator.sTitle);
        }
    }

    for (const HelperEvidence::INDICATOR &indicator : after.verdict.listIndicators) {
        if (isSign(indicator) && !stBefore.contains(keyOf(indicator)) && !listNew.contains(indicator.sTitle)) {
            listNew.append(indicator.sTitle);
        }
    }

    QStringList listLines;

    if (!listRemoved.isEmpty()) {
        listLines.append(QString("<b>%1</b> %2").arg(tr("Signs removed:"), listRemoved.join(", ").toHtmlEscaped()));
    }

    if (!listKept.isEmpty()) {
        listLines.append(QString("<b>%1</b> %2").arg(tr("Signs still there:"), listKept.join(", ").toHtmlEscaped()));
    }

    if (!listNew.isEmpty()) {
        // after unpacking, signs the packer hid (imports, strings) can show up: they were in the program all along
        bool bWasPacked = HelperVerdict::isPacked(before.verdict, before.evidence);
        listLines.append(QString("<b>%1</b> %2").arg(bWasPacked ? tr("Now visible:") : tr("New signs:"), listNew.join(", ").toHtmlEscaped()));
    }

    return listLines.join("<br>");
}

QString HelperAssistantPanel::_getOutcomeHtml() const
{
    return QString("<span style='color:%1'>%2</span>").arg(HelperAssistant::outcomeToColor(m_assistant.getOutcome()).name(), m_assistant.getOutcomeText().toHtmlEscaped());
}

QString HelperAssistantPanel::_getSummaryHtml() const
{
    // what a finished run produced, and what to do next
    const HelperAssistant::STATE &before = m_assistant.getOriginalState();
    const HelperAssistant::STATE &after = m_assistant.getCurrentState();
    QString sResult = getResultFileName();
    QString sHtml = QString("<h3>%1</h3>").arg(_getOutcomeHtml());

    sHtml += QString("<p><b>%1</b> <span style='color:%2'>%3</span><br><b>%4</b> <span style='color:%5'>%6</span></p>")
                 .arg(tr("Before:"), before.verdict.color.name(), before.verdict.sShort.toHtmlEscaped(), tr("Now:"), after.verdict.color.name(),
                      after.verdict.sShort.toHtmlEscaped());

    QString sSigns = _getSignChangesHtml();

    if (!sSigns.isEmpty()) {
        sHtml += QString("<p>%1</p>").arg(sSigns);
    }

    qint32 nDone = 0;
    qint32 nFailed = 0;
    qint32 nSkipped = 0;

    for (const HelperAssistant::STEP &step : m_assistant.getSteps()) {
        nDone += (step.status == HelperAssistant::STEP_DONE) ? 1 : 0;
        nFailed += (step.status == HelperAssistant::STEP_FAILED) ? 1 : 0;
        nSkipped += (step.status == HelperAssistant::STEP_SKIPPED) ? 1 : 0;
    }

    sHtml += QString("<p>%1</p>").arg(tr("%1 step(s) done, %2 failed, %3 skipped.").arg(nDone).arg(nFailed).arg(nSkipped));

    // source code or extracted files are a result too: "no new file" would only confuse
    const QList<HelperAssistant::OUTPUT> listOutputs = m_assistant.getOutputs();
    const bool bFolders = std::any_of(listOutputs.cbegin(), listOutputs.cend(), [](const HelperAssistant::OUTPUT &output) { return QFileInfo(output.sPath).isDir(); });

    if (!sResult.isEmpty()) {
        sHtml += QString("<p><b>%1</b> %2<br>%3 &middot; %4 &middot; %5</p>")
                     .arg(m_assistant.getFinalFileName().isEmpty() ? tr("Latest file:") : tr("Result file:"), QDir::toNativeSeparators(sResult).toHtmlEscaped(),
                          HelperDetailsView::linkTo("open", sResult, tr("Open in DiE")), HelperDetailsView::linkTo("compare", sResult, tr("Compare before/after")),
                          HelperDetailsView::linkTo("folder", sResult, tr("Show folder")));
    } else if (m_assistant.isStillPacked() || !bFolders) {
        sHtml += QString("<p><b>%1</b> %2</p>")
                     .arg(tr("No new file:"), m_assistant.isStillPacked() ? tr("static unpacking did not succeed, so there is nothing to save; the manual guide below "
                                                                                "explains how to finish by hand.")
                                                                           : tr("none of the steps had to change the file. The findings are in the report, and "
                                                                                "\"What is left\" says what still needs doing."));
    }

    // every version the run wrote, with what it is and whether it runs like the original
    if (!listOutputs.isEmpty()) {
        sHtml += QString("<p><b>%1</b></p><table cellspacing='0' cellpadding='2'>").arg(tr("What the run wrote:"));

        for (const HelperAssistant::OUTPUT &output : listOutputs) {
            // a folder opens itself; a file only shows its folder ("file" would open it with its default program,
            // which for an EXE means running the sample)
            bool bFolder = QFileInfo(output.sPath).isDir();
            QString sLink = HelperDetailsView::linkTo(bFolder ? "file" : "folder", output.sPath, QFileInfo(output.sPath).fileName());
            sHtml += QString("<tr><td>%1</td><td>&nbsp;%2</td><td>&nbsp;<i>%3</i></td></tr>").arg(sLink, output.sWhat.toHtmlEscaped(), output.sRuns.toHtmlEscaped());
        }

        sHtml += QString("</table>");
    }

    const QList<HelperAssistant::INSIDE> listInside = m_assistant.getInside();

    if (!listInside.isEmpty()) {
        sHtml += QString("<p><b>%1</b></p><table cellspacing='0' cellpadding='2'>").arg(tr("Programs inside:"));

        for (const HelperAssistant::INSIDE &inside : listInside) {
            const QString sName = inside.sFolder.isEmpty() ? inside.sName.toHtmlEscaped() : HelperDetailsView::linkTo("file", inside.sFolder, inside.sName);
            sHtml += QString("<tr><td>%1</td><td>&nbsp;%2</td></tr>").arg(sName, inside.sOutcome.toHtmlEscaped());
        }

        sHtml += QString("</table>");
    }

    QStringList listLeft = m_assistant.getWhatsLeft();
    sHtml += QString("<p><b>%1</b></p>").arg(tr("What is left:"));

    if (listLeft.isEmpty()) {
        sHtml += QString("<p>%1</p>").arg(tr("Nothing: every planned step worked. Open the result in DiE to look at the original program."));
    } else {
        sHtml += QString("<ul>");

        for (const QString &sItem : listLeft) {
            sHtml += QString("<li>%1</li>").arg(sItem.toHtmlEscaped());
        }

        sHtml += QString("</ul>");
    }

    if (!m_assistant.getManualGuide().isEmpty()) {
        sHtml += QString("<p><b>%1</b></p><ol>").arg(tr("Manual guide (your own work, inside a virtual machine):"));

        for (const QString &sLine : m_assistant.getManualGuide()) {
            sHtml += QString("<li>%1</li>").arg(sLine.toHtmlEscaped());
        }

        sHtml += QString("</ol>");
    }

    sHtml += QString("<p style='color:gray'>%1</p>").arg(tr("Click any step on the left for what it did and its log."));

    return sHtml;
}

void HelperAssistantPanel::showSelectedStep()
{
    QList<HelperAssistant::STEP> listSteps = m_assistant.getSteps();
    qint32 nIndex = m_pTreeSteps->currentItem() ? m_pTreeSteps->indexOfTopLevelItem(m_pTreeSteps->currentItem()) : -1;

    if ((nIndex >= 0) && (nIndex < listSteps.count())) {
        emit detailsChanged(tr("Plan step %1: %2").arg(nIndex + 1).arg(listSteps.at(nIndex).sTitle), _getStepHtml(listSteps.at(nIndex)));
    } else if (m_assistant.isValid() && !m_sHintHtml.isEmpty()) {
        emit detailsChanged(tr("About this packer"), m_sHintHtml);
    }
}

QString HelperAssistantPanel::_getStepHtml(const HelperAssistant::STEP &step) const
{
    QString sHtml = QString("<h3 style='margin-bottom:4px'>%1</h3>").arg(step.sTitle.toHtmlEscaped());

    if (step.bMayBreak) {
        sHtml += QString("<p style='color:%1'><b>%2</b></p>")
                     .arg(g_colorMayBreak.name(), tr("May break the program: this changes how it behaves. The original file is kept, and the report records the change."));
    }

    sHtml += QString("<p><b>%1</b> %2</p>").arg(tr("What it does:"), step.sWhat.toHtmlEscaped());

    if (!step.sWhy.isEmpty()) {
        sHtml += QString("<p><b>%1</b> %2</p>").arg(tr("Why it is in the plan:"), step.sWhy.toHtmlEscaped());
    }

    QString sStatus = HelperAssistant::statusToString(step.status);

    if (!step.sResult.isEmpty()) {
        sStatus += QString(" - ") + step.sResult;
    }

    sHtml += QString("<p><b>%1</b> %2</p>").arg(tr("Status:"), sStatus.toHtmlEscaped());

    if (!step.sOutput.isEmpty() && QFileInfo(step.sOutput).isDir()) {
        sHtml += QString("<p><b>%1</b> %2 &nbsp; %3</p>")
                     .arg(tr("Folder written:"), QDir::toNativeSeparators(step.sOutput).toHtmlEscaped(), HelperDetailsView::linkTo("file", step.sOutput, tr("Open folder")));
    } else if (!step.sOutput.isEmpty()) {
        sHtml += QString("<p><b>%1</b> %2 &nbsp; %3 &middot; %4</p>")
                     .arg(tr("File written:"), QDir::toNativeSeparators(step.sOutput).toHtmlEscaped(), HelperDetailsView::linkTo("open", step.sOutput, tr("Open in DiE")),
                          HelperDetailsView::linkTo("folder", step.sOutput, tr("Show folder")));
    }

    if ((step.kind == HelperAssistant::KIND_MANUAL_GUIDE) && (step.status == HelperAssistant::STEP_DONE)) {
        sHtml += QString("<p><b>%1</b></p><ol>").arg(tr("Manual guide (your own work, inside a virtual machine):"));

        for (const QString &sLine : m_assistant.getManualGuide()) {
            sHtml += QString("<li>%1</li>").arg(sLine.toHtmlEscaped());
        }

        sHtml += QString("</ol>");
    } else if (!step.listLog.isEmpty()) {
        sHtml += QString("<p><b>%1</b></p><pre style='font-size:small'>%2</pre>").arg(tr("Details:"), QStringList(step.listLog.mid(0, 60)).join("\n").toHtmlEscaped());
    }

    bool bAboutPacker = (step.kind == HelperAssistant::KIND_REPAIR_UPX) || (step.kind == HelperAssistant::KIND_UNPACK_BUILTIN) ||
                        (step.kind == HelperAssistant::KIND_DECOMPRESS_REBUILD) || (step.kind == HelperAssistant::KIND_EXTERNAL_UPX) ||
                        (step.kind == HelperAssistant::KIND_MANUAL_GUIDE);

    if (bAboutPacker && !m_sHintHtml.isEmpty()) {
        sHtml += QString("<hr><p><b>%1</b></p>%2").arg(tr("About this packer"), m_sHintHtml);
    }

    return sHtml;
}

void HelperAssistantPanel::openResult()
{
    QString sResult = getResultFileName();

    if (!sResult.isEmpty()) {
        emit openFileRequested(sResult);
    }
}

void HelperAssistantPanel::onCompare()
{
    QString sResult = getResultFileName();

    if (!sResult.isEmpty()) {
        HelperActions::showCompareDialog(this, m_assistant.getOriginalFileName(), sResult);
    }
}

void HelperAssistantPanel::onOpenReport()
{
    if (!m_assistant.getReportFileName().isEmpty()) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_assistant.getReportFileName()));
    }
}

void HelperAssistantPanel::onShowFolder()
{
    if (!m_assistant.getWorkFolder().isEmpty()) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_assistant.getWorkFolder()));
    }
}
