// DiE Helper (fork addition): "Helper" page of the Options dialog (hints file, output folder, external tools).
#include "helperoptionswidget.h"

#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

#include "helperactions.h"
#include "helperhints.h"
#include "helperlibsigs.h"
#include "helpermsvcsigs.h"
#include "helpernetclean.h"
#include "helperpydecompile.h"
#include "helpersettings.h"
#include "xoptions.h"

HelperOptionsWidget::HelperOptionsWidget(QWidget *pParent) : QWidget(pParent)
{
    QVBoxLayout *pMainLayout = new QVBoxLayout(this);

    // --- hints file
    QGroupBox *pGroupHints = new QGroupBox(tr("Hints file (JSON)"), this);
    QVBoxLayout *pHintsLayout = new QVBoxLayout(pGroupHints);
    QHBoxLayout *pPathLayout = new QHBoxLayout;
    m_pLineEditHintsPath = new QLineEdit(pGroupHints);
    m_pLineEditHintsPath->setToolTip(tr("\"$data\" is the folder of die.exe"));
    QPushButton *pButtonBrowse = new QPushButton(tr("Browse..."), pGroupHints);
    QPushButton *pButtonReset = new QPushButton(tr("Default"), pGroupHints);
    pPathLayout->addWidget(m_pLineEditHintsPath, 1);
    pPathLayout->addWidget(pButtonBrowse);
    pPathLayout->addWidget(pButtonReset);
    m_pLabelStatus = new QLabel(pGroupHints);
    m_pLabelStatus->setWordWrap(true);
    m_pLabelStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pHintsLayout->addLayout(pPathLayout);
    pHintsLayout->addWidget(m_pLabelStatus);

    // --- output
    QGroupBox *pGroupOutput = new QGroupBox(tr("Results of actions (unpacked / patched copies, reports)"), this);
    QGridLayout *pOutputLayout = new QGridLayout(pGroupOutput);
    m_pLineEditOutputFolder = _addPathRow(pGroupOutput, pOutputLayout, 0, tr("Auto folder"), true, QString());
    m_pLineEditOutputFolder->setPlaceholderText(tr("empty = ask with Save as... every time"));
    QLabel *pLabelOutputNote = new QLabel(tr("The original file is never modified. Samples are never executed."), pGroupOutput);
    pLabelOutputNote->setWordWrap(true);
    pOutputLayout->addWidget(pLabelOutputNote, 1, 0, 1, 3);

    // --- external tools
    QGroupBox *pGroupTools = new QGroupBox(tr("External tools (optional, run on a copy)"), this);
    QGridLayout *pToolsLayout = new QGridLayout(pGroupTools);
    const QString sExeFilter = tr("Programs") + QString(" (*.exe);;") + tr("All files") + QString(" (*)");
    m_pLineEditUpx = _addPathRow(pGroupTools, pToolsLayout, 0, QString("upx.exe"), false, sExeFilter);
    m_pLineEditDe4dot = _addPathRow(pGroupTools, pToolsLayout, 1, QString("de4dot.exe"), false, sExeFilter);
    m_pLineEditCustomTool = _addPathRow(pGroupTools, pToolsLayout, 2, tr("Custom tool"), false, sExeFilter);
    m_pLineEditCustomName = new QLineEdit(pGroupTools);
    m_pLineEditCustomName->setPlaceholderText(tr("button name"));
    m_pLineEditCustomArguments = new QLineEdit(pGroupTools);
    m_pLineEditCustomArguments->setToolTip(tr("%in% = input copy, %out% = output file"));
    pToolsLayout->addWidget(new QLabel(tr("Custom name"), pGroupTools), 3, 0);
    pToolsLayout->addWidget(m_pLineEditCustomName, 3, 1, 1, 2);
    pToolsLayout->addWidget(new QLabel(tr("Custom arguments"), pGroupTools), 4, 0);
    pToolsLayout->addWidget(m_pLineEditCustomArguments, 4, 1, 1, 2);
    m_pLineEditUpx->setPlaceholderText(tr("empty = button hidden"));
    m_pLineEditDe4dot->setPlaceholderText(tr("empty = button hidden"));
    m_pLineEditCustomTool->setPlaceholderText(tr("empty = button hidden"));
    m_pLineEditIlSpy = _addPathRow(pGroupTools, pToolsLayout, 5, QString("ilspycmd"), false, sExeFilter);
    m_pLineEditIlSpy->setToolTip(tr("ILSpy's command-line decompiler (.NET -> C#). Install: dotnet tool install -g ilspycmd. It only reads the file."));
    m_pLineEditPython = _addPathRow(pGroupTools, pToolsLayout, 6, tr("Python decompiler"), false, sExeFilter);
    m_pLineEditPython->setToolTip(tr("Python byte code -> source: pycdc, decompyle3, or any program that prints the source of a .pyc file. It only reads the file."));

    // --- library-function signatures (Sextant's format): the pack is downloaded on request, Visual C++ ones made here
    QGroupBox *pGroupSigs = new QGroupBox(tr("Library-function signatures (name zlib, OpenSSL, C runtime... functions)"), this);
    QVBoxLayout *pSigsLayout = new QVBoxLayout(pGroupSigs);
    m_pLabelSigs = new QLabel(pGroupSigs);
    m_pLabelSigs->setWordWrap(true);
    m_pLabelSigs->setTextInteractionFlags(Qt::TextSelectableByMouse);
    QPushButton *pButtonDownload = new QPushButton(tr("Download signature pack (about 50 MB)"), pGroupSigs);
    pButtonDownload->setToolTip(tr("MinGW / Clang / GCC builds of common libraries, from Sextant's releases on GitHub (github.com/EGKrb/sextant)"));
    QPushButton *pButtonMsvc = new QPushButton(tr("Make Visual C++ signatures again"), pGroupSigs);
    pButtonMsvc->setToolTip(tr("From the Visual Studio / Build Tools installed here (made automatically the first time a Visual C++ program needs them)"));
    QHBoxLayout *pSigsButtons = new QHBoxLayout;
    pSigsButtons->addWidget(pButtonDownload);
    pSigsButtons->addWidget(pButtonMsvc);
    pSigsButtons->addStretch(1);
    QLabel *pLabelSigsNote = new QLabel(tr("Stored in %1. Downloading and making them reads data only; nothing is executed.").arg(QDir::toNativeSeparators(HelperLibSigs::getSigsFolder())),
                                        pGroupSigs);
    pLabelSigsNote->setWordWrap(true);
    pSigsLayout->addWidget(m_pLabelSigs);
    pSigsLayout->addLayout(pSigsButtons);
    pSigsLayout->addWidget(pLabelSigsNote);

    connect(pButtonDownload, &QPushButton::clicked, this, [this]() {
        QStringList listLog;
        QString sError;
        bool bResult = false;
        HelperActions::runInBackground(this, nullptr, nullptr, tr("Downloading the signature pack"),
                                       [&](XBinary::PDSTRUCT *pPdStruct) { bResult = HelperLibSigs::downloadPack(&listLog, &sError, pPdStruct); });

        if (bResult) {
            QMessageBox::information(this, tr("Signature pack"), listLog.join("\n"));
        } else {
            QMessageBox::warning(this, tr("Signature pack"), sError);
        }

        _updateSigsStatus();
    });

    connect(pButtonMsvc, &QPushButton::clicked, this, [this]() {
        if (!HelperMsvcSigs::isVisualStudioPresent()) {
            QMessageBox::information(this, tr("Visual C++ signatures"), tr("No Visual Studio or Build Tools installation with the C++ libraries was found."));
            return;
        }

        QStringList listLog;
        HelperActions::runInBackground(this, nullptr, nullptr, tr("Making the Visual C++ signatures"),
                                       [&](XBinary::PDSTRUCT *pPdStruct) { HelperMsvcSigs::makeAll(QString(), &listLog, pPdStruct, true); });
        QMessageBox::information(this, tr("Visual C++ signatures"), listLog.isEmpty() ? tr("Nothing was made.") : listLog.join("\n"));
        _updateSigsStatus();
    });

    pMainLayout->addWidget(pGroupHints);
    pMainLayout->addWidget(pGroupOutput);
    pMainLayout->addWidget(pGroupTools);
    pMainLayout->addWidget(pGroupSigs);
    pMainLayout->addStretch();

    connect(pButtonBrowse, SIGNAL(clicked()), this, SLOT(browseSlot()));
    connect(pButtonReset, SIGNAL(clicked()), this, SLOT(resetSlot()));
    connect(m_pLineEditHintsPath, SIGNAL(textChanged(QString)), this, SLOT(updateStatus()));

    reload();
}

QLineEdit *HelperOptionsWidget::_addPathRow(QWidget *pParent, QGridLayout *pLayout, qint32 nRow, const QString &sLabel, bool bFolder, const QString &sFilter)
{
    QLineEdit *pLineEdit = new QLineEdit(pParent);
    QPushButton *pButton = new QPushButton(tr("Browse..."), pParent);

    pLayout->addWidget(new QLabel(sLabel, pParent), nRow, 0);
    pLayout->addWidget(pLineEdit, nRow, 1);
    pLayout->addWidget(pButton, nRow, 2);
    pLayout->setColumnStretch(1, 1);

    connect(pButton, &QPushButton::clicked, this, [this, pLineEdit, bFolder, sFilter, sLabel]() {
        QString sResult;

        if (bFolder) {
            sResult = QFileDialog::getExistingDirectory(this, sLabel, pLineEdit->text());
        } else {
            sResult = QFileDialog::getOpenFileName(this, sLabel, QFileInfo(pLineEdit->text()).absolutePath(), sFilter);
        }

        if (!sResult.isEmpty()) {
            pLineEdit->setText(QDir::toNativeSeparators(sResult));
        }
    });

    return pLineEdit;
}

void HelperOptionsWidget::save()
{
    HelperSettings::setHintsPath(m_pLineEditHintsPath->text());
    HelperSettings::setOutputFolder(m_pLineEditOutputFolder->text());
    HelperSettings::setToolPath(HelperSettings::TOOL_UPX, m_pLineEditUpx->text());
    HelperSettings::setToolPath(HelperSettings::TOOL_DE4DOT, m_pLineEditDe4dot->text());
    HelperSettings::setToolPath(HelperSettings::TOOL_CUSTOM, m_pLineEditCustomTool->text());
    HelperSettings::setToolPath(HelperSettings::TOOL_ILSPYCMD, m_pLineEditIlSpy->text());
    HelperSettings::setToolPath(HelperSettings::TOOL_PYDECOMPILER, m_pLineEditPython->text());
    HelperSettings::setCustomToolName(m_pLineEditCustomName->text());
    HelperSettings::setCustomToolArguments(m_pLineEditCustomArguments->text());
}

void HelperOptionsWidget::reload()
{
    QString sPath = HelperSettings::getHintsPath();

    if (sPath.isEmpty()) {
        sPath = HelperSettings::getDefaultHintsPath();
    }

    m_pLineEditHintsPath->setText(sPath);
    m_pLineEditOutputFolder->setText(HelperSettings::getOutputFolder());
    m_pLineEditUpx->setText(HelperSettings::getToolPath(HelperSettings::TOOL_UPX));
    m_pLineEditDe4dot->setText(HelperSettings::getToolPath(HelperSettings::TOOL_DE4DOT));
    m_pLineEditCustomTool->setText(HelperSettings::getToolPath(HelperSettings::TOOL_CUSTOM));
    m_pLineEditIlSpy->setText(HelperSettings::getToolPath(HelperSettings::TOOL_ILSPYCMD));
    {
        QString sFound = HelperSettings::getToolPath(HelperSettings::TOOL_ILSPYCMD).isEmpty() ? HelperNetClean::findIlSpyCmd() : QString();
        m_pLineEditIlSpy->setPlaceholderText(sFound.isEmpty() ? tr("empty = found automatically (not installed now)") : tr("empty = found automatically: %1").arg(QDir::toNativeSeparators(sFound)));
    }
    m_pLineEditPython->setText(HelperSettings::getToolPath(HelperSettings::TOOL_PYDECOMPILER));
    {
        QString sFound = HelperSettings::getToolPath(HelperSettings::TOOL_PYDECOMPILER).isEmpty() ? HelperPyDecompile::findTool() : QString();
        m_pLineEditPython->setPlaceholderText(sFound.isEmpty() ? tr("empty = found automatically (not installed now)") : tr("empty = found automatically: %1").arg(QDir::toNativeSeparators(sFound)));
    }
    m_pLineEditCustomName->setText(HelperSettings::getCustomToolName());
    m_pLineEditCustomArguments->setText(HelperSettings::getCustomToolArguments());
    updateStatus();
    _updateSigsStatus();
}

void HelperOptionsWidget::_updateSigsStatus()
{
    m_pLabelSigs->setText(HelperLibSigs::getStatusText());
}

void HelperOptionsWidget::browseSlot()
{
    QString sCurrent = XOptions::convertPathName(m_pLineEditHintsPath->text());
    QString sFileName = QFileDialog::getOpenFileName(this, tr("Hints file"), QFileInfo(sCurrent).absolutePath(), tr("JSON files") + QString(" (*.json);;") + tr("All files") + QString(" (*)"));

    if (!sFileName.isEmpty()) {
        m_pLineEditHintsPath->setText(QDir::toNativeSeparators(sFileName));
    }
}

void HelperOptionsWidget::resetSlot()
{
    m_pLineEditHintsPath->setText(HelperSettings::getDefaultHintsPath());
}

void HelperOptionsWidget::updateStatus()
{
    QString sPath = m_pLineEditHintsPath->text().trimmed();

    if (sPath.isEmpty()) {
        sPath = HelperSettings::getDefaultHintsPath();
    }

    QString sResolved = XOptions::convertPathName(sPath);

    HelperHints hints;

    if (hints.load(sResolved)) {
        m_pLabelStatus->setText(tr("%1 hints loaded from %2").arg(hints.count()).arg(QDir::toNativeSeparators(sResolved)));
        m_pLabelStatus->setStyleSheet(QString());
    } else {
        m_pLabelStatus->setText(hints.getLastError());
        m_pLabelStatus->setStyleSheet(QString("color: #d9534f"));
    }
}
