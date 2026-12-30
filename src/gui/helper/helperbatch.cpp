// DiE Helper (fork addition): the batch window (see helperbatch.h); the work itself is in HelperFolder.
#include "helperbatch.h"

#include "helpercalmrows.h"

#include <QCheckBox>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QTableWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrent>
#include <functional>

#include "helperscan.h"
#include "helpersettings.h"
#include "xoptions.h"

HelperBatchDialog::HelperBatchDialog(QWidget *pParent, XOptions *pOptions) : QDialog(pParent)
{
    m_pOptions = pOptions;
    m_bRunning = false;

    setWindowTitle(tr("Helper: scan or unpack a folder"));
    setWindowFlags(windowFlags() | Qt::WindowMaximizeButtonHint);
    resize(1200, 640);

    m_pLineEditFolder = new QLineEdit(this);
    m_pLineEditFolder->setPlaceholderText(tr("Folder with the files"));
    m_pPushButtonBrowse = new QPushButton(tr("Browse..."), this);

    m_pCheckBoxRecursive = new QCheckBox(tr("Recursive"), this);
    m_pCheckBoxRecursive->setChecked(true);
    m_pLineEditMask = new QLineEdit(this);
    m_pLineEditMask->setText(QString("*.exe;*.dll;*.sys;*.ocx;*.scr;*.bin;*"));
    m_pLineEditMask->setToolTip(tr("File name masks separated by ';'"));

    m_pPushButtonStart = new QPushButton(tr("Scan"), this);
    m_pPushButtonStart->setToolTip(tr("Only look at the files; nothing is written"));
    m_pPushButtonUnpack = new QPushButton(tr("Unpack all"), this);
    m_pPushButtonUnpack->setToolTip(tr("Unpack every packed file, installer and program with others inside. Each gets a folder of its own;\n"
                                       "the steps are the ones switched on in the plan of the Packing tab. The files themselves are not changed."));
    m_pCheckBoxAll = new QCheckBox(tr("Also files with nothing to unpack"), this);
    m_pCheckBoxAll->setToolTip(tr("Clean programs too: hidden strings, library functions, source of .NET programs. Takes longer"));
    m_pPushButtonOverview = new QPushButton(tr("Open overview"), this);
    m_pPushButtonStop = new QPushButton(tr("Stop"), this);
    m_pPushButtonExport = new QPushButton(tr("Export CSV..."), this);
    m_pPushButtonClose = new QPushButton(tr("Close"), this);

    m_pTableWidget = new QTableWidget(this);
    m_pTableWidget->setColumnCount(__COLUMN_SIZE);
    m_pTableWidget->setHorizontalHeaderLabels({tr("File"), tr("Type"), tr("Verdict"), tr("Result"), tr("Certainty"), tr("Packing"), tr("Obfuscation"), tr("DiE detections"), tr("Top indicators")});
    m_pTableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_pTableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_pTableWidget->setAlternatingRowColors(true);
    HelperColors::setCalmRows(m_pTableWidget);
    m_pTableWidget->setWordWrap(false);
    m_pTableWidget->verticalHeader()->setVisible(false);
    m_pTableWidget->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    m_pTableWidget->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_pTableWidget->horizontalHeader()->setStretchLastSection(true);
    m_pTableWidget->setColumnWidth(COLUMN_FILE, 260);
    m_pTableWidget->setColumnWidth(COLUMN_TYPE, 110);
    m_pTableWidget->setColumnWidth(COLUMN_VERDICT, 220);
    m_pTableWidget->setColumnWidth(COLUMN_RESULT, 220);
    m_pTableWidget->setColumnWidth(COLUMN_CERTAINTY, 200);
    m_pTableWidget->setColumnWidth(COLUMN_PACKING, 70);
    m_pTableWidget->setColumnWidth(COLUMN_OBFUSCATION, 90);
    m_pTableWidget->setColumnWidth(COLUMN_DETECTIONS, 260);

    m_pLabelProgress = new QLabel(this);
    m_pLabelProgress->setTextFormat(Qt::PlainText);
    m_pLabelProgress->setText(tr("Choose a folder, then scan or unpack. Files are only read, never executed."));

    QHBoxLayout *pLayoutFolder = new QHBoxLayout;
    pLayoutFolder->addWidget(new QLabel(tr("Folder:"), this));
    pLayoutFolder->addWidget(m_pLineEditFolder, 1);
    pLayoutFolder->addWidget(m_pPushButtonBrowse);

    QHBoxLayout *pLayoutMask = new QHBoxLayout;
    pLayoutMask->addWidget(m_pCheckBoxRecursive);
    pLayoutMask->addSpacing(12);
    pLayoutMask->addWidget(new QLabel(tr("Mask:"), this));
    pLayoutMask->addWidget(m_pLineEditMask, 1);

    QHBoxLayout *pLayoutButtons = new QHBoxLayout;
    pLayoutButtons->addWidget(m_pPushButtonStart);
    pLayoutButtons->addWidget(m_pPushButtonUnpack);
    pLayoutButtons->addWidget(m_pCheckBoxAll);
    pLayoutButtons->addWidget(m_pPushButtonStop);
    pLayoutButtons->addStretch(1);
    pLayoutButtons->addWidget(m_pPushButtonOverview);
    pLayoutButtons->addWidget(m_pPushButtonExport);
    pLayoutButtons->addWidget(m_pPushButtonClose);

    QVBoxLayout *pLayout = new QVBoxLayout(this);
    pLayout->addLayout(pLayoutFolder);
    pLayout->addLayout(pLayoutMask);
    pLayout->addLayout(pLayoutButtons);
    pLayout->addWidget(m_pTableWidget, 1);
    pLayout->addWidget(m_pLabelProgress);

    connect(m_pPushButtonBrowse, SIGNAL(clicked()), this, SLOT(onBrowseClicked()));
    connect(m_pPushButtonStart, SIGNAL(clicked()), this, SLOT(onStartClicked()));
    connect(m_pPushButtonUnpack, SIGNAL(clicked()), this, SLOT(onUnpackClicked()));
    connect(m_pPushButtonOverview, SIGNAL(clicked()), this, SLOT(onOverviewClicked()));
    connect(m_pTableWidget, SIGNAL(itemDoubleClicked(QTableWidgetItem*)), this, SLOT(onRowDoubleClicked(QTableWidgetItem*)));
    connect(m_pPushButtonStop, SIGNAL(clicked()), this, SLOT(onStopClicked()));
    connect(m_pPushButtonExport, SIGNAL(clicked()), this, SLOT(onExportClicked()));
    connect(m_pPushButtonClose, SIGNAL(clicked()), this, SLOT(reject()));

    m_pPushButtonStart->setDefault(true);
    _setRunning(false);
}

HelperBatchDialog::~HelperBatchDialog()
{
    _stopAndWait();
}

void HelperBatchDialog::reject()
{
    _stopAndWait();

    QDialog::reject();
}

void HelperBatchDialog::onBrowseClicked()
{
    QString sDirectory = QFileDialog::getExistingDirectory(this, tr("Open directory") + QString("..."), m_pLineEditFolder->text().trimmed(), QFileDialog::ShowDirsOnly);

    if (!sDirectory.isEmpty()) {
        m_pLineEditFolder->setText(QDir::toNativeSeparators(sDirectory));
    }
}

void HelperBatchDialog::onStartClicked()
{
    _start(false);
}

void HelperBatchDialog::onUnpackClicked()
{
    _start(true);
}

void HelperBatchDialog::onOverviewClicked()
{
    if (!m_sOverview.isEmpty()) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(m_sOverview));
    }
}

void HelperBatchDialog::onRowDoubleClicked(QTableWidgetItem *pItem)
{
    const QTableWidgetItem *pItemFile = m_pTableWidget->item(pItem->row(), COLUMN_FILE);
    const QString sFolder = pItemFile ? pItemFile->data(Qt::UserRole).toString() : QString();

    if (!sFolder.isEmpty()) {
        QDesktopServices::openUrl(QUrl::fromLocalFile(sFolder));
    }
}

void HelperBatchDialog::_start(bool bUnpack)
{
    if (m_bRunning) {
        return;
    }

    QString sFolder = m_pLineEditFolder->text().trimmed();

    if (sFolder.isEmpty() || !QFileInfo(sFolder).isDir()) {
        QMessageBox::warning(this, tr("Batch scan"), tr("Choose an existing folder."));
        return;
    }

    QString sOutput;

    if (bUnpack) {
        sOutput = HelperSettings::getOutputFolder();

        if (sOutput.isEmpty()) {
            sOutput = QFileDialog::getExistingDirectory(this, tr("Where should the results go? (a new sub-folder is created)"), sFolder);

            if (sOutput.isEmpty()) {
                return;
            }
        }
    }

    m_future.waitForFinished();  // the previous run has already posted its "finished"; this returns at once

    // --- read every option here, on the GUI thread
    HelperFolder::SETTINGS settings = {};
    settings.sFolder = QDir(sFolder).absolutePath();
    settings.bRecursive = m_pCheckBoxRecursive->isChecked();
    settings.listMasks = m_pLineEditMask->text().split(QRegularExpression(QString("[;,\\s]+")), Qt::SkipEmptyParts);

    if (settings.listMasks.isEmpty()) {
        settings.listMasks.append(QString("*"));
    }

    settings.bUnpack = bUnpack;
    settings.bAll = m_pCheckBoxAll->isChecked();
    settings.sOutput = sOutput;
    settings.options.tlsMode = HelperAssistant::TLS_NEUTRALIZE;
    settings.options.bDecode = true;
    settings.options.stOff = HelperAssistant::kindsFromIds(HelperSettings::getStepsOff());
    settings.options.scanOptions = HelperScan::getScanOptions(m_pOptions);
    settings.options.sUpxPath = HelperSettings::getToolPath(HelperSettings::TOOL_UPX);

    if (bUnpack) {
        settings.hints.load(HelperSettings::resolveHintsPath());
    }

    // --- reset the view
    m_sRootFolder = settings.sFolder;
    m_listRows.clear();
    m_sOverview.clear();
    m_pTableWidget->setSortingEnabled(false);
    m_pTableWidget->setRowCount(0);
    _setRunning(true);
    _setProgress(tr("Collecting files..."));

    m_pControl = std::make_shared<HelperFolder::CONTROL>();
    std::shared_ptr<HelperFolder::CONTROL> pControl = m_pControl;

    // The worker talks to the dialog only through queued calls; a queued call whose context object is gone is dropped by
    // Qt, and the dialog waits for the worker before it dies anyway
    m_future = QtConcurrent::run([this, settings, pControl]() {
        auto post = [this](std::function<void()> function) { QMetaObject::invokeMethod(this, function, Qt::QueuedConnection); };
        const HelperFolder::SUMMARY summary = HelperFolder::run(
            settings, pControl.get(), [this, post](const QString &sText) { post([this, sText]() { _setProgress(sText); }); },
            [this, post](const HelperFolder::ROW &row) { post([this, row]() { _addRow(row); }); });
        post([this, summary]() { _onFinished(summary); });
    });
}

void HelperBatchDialog::onStopClicked()
{
    if (m_pControl) {
        HelperFolder::stop(m_pControl.get());
    }

    if (m_bRunning) {
        _setProgress(tr("Stopping..."));
    }
}

void HelperBatchDialog::onExportClicked()
{
    if (m_listRows.isEmpty()) {
        QMessageBox::information(this, tr("Export CSV"), tr("Nothing to export yet."));
        return;
    }

    QString sDefault = QDir(m_sRootFolder.isEmpty() ? QDir::homePath() : m_sRootFolder).filePath(QString("die_helper_batch.csv"));
    QString sFileName = QFileDialog::getSaveFileName(this, tr("Export CSV"), sDefault, QString("CSV (*.csv);;%1 (*)").arg(tr("All files")));

    if (sFileName.isEmpty()) {
        return;
    }

    // RFC 4180: CRLF line ends, fields quoted when needed, quotes doubled. UTF-8 with BOM so Excel detects the encoding.
    QStringList listHeaders = {tr("File"), tr("Type"), tr("Verdict"), tr("Result"), tr("Certainty"), tr("Packing"), tr("Obfuscation"), tr("DiE detections"), tr("Top indicators")};
    QStringList listLines;

    {
        QStringList listFields;

        for (qint32 i = 0; i < listHeaders.count(); i++) {
            listFields.append(_csvField(listHeaders.at(i)));
        }

        listLines.append(listFields.join(QChar(',')));
    }

    for (qint32 i = 0; i < m_listRows.count(); i++) {
        const HelperFolder::ROW &row = m_listRows.at(i);

        QStringList listFields;
        listFields.append(_csvField(QDir::toNativeSeparators(row.sFileName)));
        listFields.append(_csvField(row.sType));
        listFields.append(_csvField(row.sVerdict));
        listFields.append(_csvField(row.sResult));
        listFields.append(_csvField(row.sCertainty));
        listFields.append((row.nPackingScore >= 0) ? QString::number(row.nPackingScore) : QString());
        listFields.append((row.nObfuscationScore >= 0) ? QString::number(row.nObfuscationScore) : QString());
        listFields.append(_csvField(row.sDetections));
        listFields.append(_csvField(row.sTopIndicators));

        listLines.append(listFields.join(QChar(',')));
    }

    QByteArray baData("\xEF\xBB\xBF");
    baData.append(listLines.join(QString("\r\n")).toUtf8());
    baData.append("\r\n");

    QSaveFile file(sFileName);
    bool bSuccess = false;

    if (file.open(QIODevice::WriteOnly)) {
        if (file.write(baData) == baData.size()) {
            bSuccess = file.commit();
        } else {
            file.cancelWriting();
        }
    }

    if (bSuccess) {
        _setProgress(tr("Exported %1 rows to %2").arg(m_listRows.count()).arg(QDir::toNativeSeparators(sFileName)));
    } else {
        QMessageBox::critical(this, tr("Export CSV"), tr("Cannot write %1").arg(QDir::toNativeSeparators(sFileName)));
    }
}

QString HelperBatchDialog::_csvField(const QString &sText)
{
    QString sResult = sText;

    // A cell starting with = + - @ is run as a formula by spreadsheet programs; file names and DiE strings come from
    // untrusted samples, so such cells get a leading apostrophe (shown as text, not evaluated).
    if ((sResult.size() > 1) && QString("=+-@").contains(sResult.at(0))) {
        sResult.prepend(QChar('\''));
    } else if (sResult.startsWith(QChar('\t')) || sResult.startsWith(QChar('\r'))) {
        sResult.prepend(QChar('\''));
    }

    if (sResult.contains(QChar('"')) || sResult.contains(QChar(',')) || sResult.contains(QChar('\r')) || sResult.contains(QChar('\n'))) {
        sResult.replace(QString("\""), QString("\"\""));
        sResult = QString("\"%1\"").arg(sResult);
    }

    return sResult;
}

void HelperBatchDialog::_addRow(const HelperFolder::ROW &row)
{
    m_listRows.append(row);

    qint32 nRow = m_pTableWidget->rowCount();
    m_pTableWidget->insertRow(nRow);

    QString sRelative = QDir(m_sRootFolder).relativeFilePath(row.sFileName);

    QTableWidgetItem *pItemFile = new QTableWidgetItem(QDir::toNativeSeparators(sRelative));
    pItemFile->setToolTip(QDir::toNativeSeparators(row.sFileName));
    pItemFile->setData(Qt::UserRole, row.sResultFolder);
    m_pTableWidget->setItem(nRow, COLUMN_FILE, pItemFile);

    m_pTableWidget->setItem(nRow, COLUMN_TYPE, new QTableWidgetItem(row.sType));

    QTableWidgetItem *pItemVerdict = new QTableWidgetItem(row.sVerdict);
    pItemVerdict->setToolTip(row.sVerdict);

    if (row.colorVerdict.isValid()) {
        pItemVerdict->setForeground(QBrush(row.colorVerdict));
    }

    m_pTableWidget->setItem(nRow, COLUMN_VERDICT, pItemVerdict);

    QTableWidgetItem *pItemResult = new QTableWidgetItem(row.sResult);

    if (!row.sResult.isEmpty()) {
        QStringList listTip = {row.sResult};
        listTip.append(row.listLeft);

        if (!row.sResultFolder.isEmpty()) {
            listTip.append(tr("Double-click opens the folder"));
        }

        pItemResult->setToolTip(listTip.join(QChar('\n')));
        pItemResult->setForeground(QBrush(HelperAssistant::outcomeToColor(row.outcome)));
    }

    m_pTableWidget->setItem(nRow, COLUMN_RESULT, pItemResult);

    QTableWidgetItem *pItemCertainty = new QTableWidgetItem(row.sCertainty);
    pItemCertainty->setToolTip(row.sCertainty);
    m_pTableWidget->setItem(nRow, COLUMN_CERTAINTY, pItemCertainty);

    // numbers as data so the column sorts numerically; n/a stays empty
    QTableWidgetItem *pItemPacking = new QTableWidgetItem;
    QTableWidgetItem *pItemObfuscation = new QTableWidgetItem;

    if (row.nPackingScore >= 0) {
        pItemPacking->setData(Qt::DisplayRole, row.nPackingScore);
    }

    if (row.nObfuscationScore >= 0) {
        pItemObfuscation->setData(Qt::DisplayRole, row.nObfuscationScore);
    }

    m_pTableWidget->setItem(nRow, COLUMN_PACKING, pItemPacking);
    m_pTableWidget->setItem(nRow, COLUMN_OBFUSCATION, pItemObfuscation);

    QTableWidgetItem *pItemDetections = new QTableWidgetItem(row.sDetections);
    pItemDetections->setToolTip(row.sDetections.split(QString("; ")).join(QChar('\n')));
    m_pTableWidget->setItem(nRow, COLUMN_DETECTIONS, pItemDetections);

    QTableWidgetItem *pItemIndicators = new QTableWidgetItem(row.sTopIndicators);
    pItemIndicators->setToolTip(row.sTopIndicators.split(QString("; ")).join(QChar('\n')));
    m_pTableWidget->setItem(nRow, COLUMN_INDICATORS, pItemIndicators);
}

void HelperBatchDialog::_setProgress(const QString &sText)
{
    m_pLabelProgress->setText(sText);
}

void HelperBatchDialog::_onFinished(const HelperFolder::SUMMARY &summary)
{
    m_sOverview = summary.sOverview;
    _setRunning(false);
    m_pTableWidget->setSortingEnabled(true);

    const QString sTime = QString::number((double)summary.nElapsedMs / 1000.0, 'f', 1);
    QString sText;

    if (!summary.sError.isEmpty()) {
        sText = summary.sError;
    } else if (summary.bStopped) {
        sText = tr("Stopped: %1 of %2 files scanned in %3 s").arg(summary.nScanned).arg(summary.nTotal).arg(sTime);
    } else if (summary.nTotal == 0) {
        sText = tr("No files match the mask");
    } else {
        sText = tr("Done: %1 files scanned in %2 s").arg(summary.nScanned).arg(sTime);
    }

    if (summary.nUnpacked) {
        sText += tr(", %1 worked on: %2").arg(summary.nUnpacked).arg(QDir::toNativeSeparators(summary.sResults));
    }

    _setProgress(sText);
}

void HelperBatchDialog::_setRunning(bool bRunning)
{
    m_bRunning = bRunning;

    m_pLineEditFolder->setEnabled(!bRunning);
    m_pPushButtonBrowse->setEnabled(!bRunning);
    m_pCheckBoxRecursive->setEnabled(!bRunning);
    m_pLineEditMask->setEnabled(!bRunning);
    m_pCheckBoxAll->setEnabled(!bRunning);
    m_pPushButtonStart->setEnabled(!bRunning);
    m_pPushButtonUnpack->setEnabled(!bRunning);
    m_pPushButtonOverview->setEnabled(!bRunning && !m_sOverview.isEmpty());
    m_pPushButtonStop->setEnabled(bRunning);
    m_pPushButtonExport->setEnabled(!bRunning);
}

void HelperBatchDialog::_stopAndWait()
{
    if (m_pControl) {
        HelperFolder::stop(m_pControl.get());
    }

    // The worker only posts queued calls to this thread, so blocking here cannot deadlock
    m_future.waitForFinished();
}
