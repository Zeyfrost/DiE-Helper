// DiE Helper (fork addition): inline progress strip of the Packing tab (worker thread + local event loop).
#include "helperprogress.h"

#include <QEventLoop>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QtConcurrent>

HelperProgress::HelperProgress(QWidget *pParent) : QWidget(pParent)
{
    m_bBusy = false;

    m_pLabelStatus = new QLabel(this);
    m_pLabelStatus->setTextFormat(Qt::PlainText);
    m_pProgressBar = new QProgressBar(this);
    m_pProgressBar->setMaximumWidth(260);
    m_pProgressBar->setTextVisible(false);
    m_pPushButtonCancel = new QPushButton(tr("Cancel"), this);

    QHBoxLayout *pLayout = new QHBoxLayout(this);
    pLayout->setContentsMargins(0, 0, 0, 0);
    pLayout->addWidget(m_pProgressBar);
    pLayout->addWidget(m_pLabelStatus, 1);
    pLayout->addWidget(m_pPushButtonCancel);

    m_timer.setInterval(100);
    connect(&m_timer, SIGNAL(timeout()), this, SLOT(onTimer()));
    connect(m_pPushButtonCancel, SIGNAL(clicked()), this, SLOT(onCancel()));

    setVisible(false);
}

bool HelperProgress::isBusy() const
{
    return m_bBusy;
}

bool HelperProgress::run(const QString &sTitle, const std::function<void(XBinary::PDSTRUCT *)> &function)
{
    if (m_bBusy) {
        return false;
    }

    m_bBusy = true;
    m_sTitle = sTitle;
    m_pdStruct = XBinary::createPdStruct();
    m_pProgressBar->setRange(0, 0);  // busy indicator until a step reports a total
    m_pLabelStatus->setText(sTitle);
    m_pPushButtonCancel->setEnabled(true);
    setVisible(true);
    emit busyChanged(true);

    QEventLoop loop;
    QFutureWatcher<void> watcher;
    connect(&watcher, &QFutureWatcher<void>::finished, &loop, &QEventLoop::quit);

    XBinary::PDSTRUCT *pPdStruct = &m_pdStruct;
    watcher.setFuture(QtConcurrent::run([pPdStruct, function, sTitle]() {
        // record 0 carries the job title; the job's own progress uses the next records
        qint32 nIndex = XBinary::getFreeIndex(pPdStruct);
        XBinary::setPdStructInit(pPdStruct, nIndex, 0);
        XBinary::setPdStructStatus(pPdStruct, nIndex, sTitle);
        function(pPdStruct);
        XBinary::setPdStructFinished(pPdStruct, nIndex);
    }));

    m_elapsed.start();
    m_timer.start();

    if (!watcher.isFinished()) {
        loop.exec();  // user input stays on so Cancel works; the Packing tab locks its other controls (busyChanged)
    }

    m_timer.stop();
    bool bCancelled = m_pdStruct.bIsStop.loadAcquire();

    setVisible(false);
    m_bBusy = false;
    emit busyChanged(false);

    return !bCancelled;
}

void HelperProgress::onTimer()
{
    const XBinary::PDSTRUCT snapshot = XBinary::getPdStructSnapshot(&m_pdStruct);

    // the deepest record that says something: "Step 3 of 10: Decompress and rebuild", then its own sub-status
    QStringList listParts;
    qint64 nCurrent = 0;
    qint64 nTotal = 0;

    for (qint32 i = 0; i < XBinary::N_NUMBER_PDRECORDS; i++) {
        const XBinary::PDRECORD &record = snapshot._pdRecord[i];

        if (!record.bIsValid.loadAcquire()) {
            continue;
        }

        if (!record.sStatus.isEmpty() && !listParts.contains(record.sStatus)) {
            listParts.append(record.sStatus);
        }

        if (record.nTotal.loadAcquire() > 0) {
            nCurrent = record.nCurrent.loadAcquire();
            nTotal = record.nTotal.loadAcquire();
        }
    }

    if (listParts.isEmpty()) {
        listParts.append(m_sTitle);
    }

    if (nTotal > 0) {
        m_pProgressBar->setRange(0, 100);
        m_pProgressBar->setValue((qint32)qBound((qint64)0, (nCurrent * 100) / nTotal, (qint64)100));
    } else {
        m_pProgressBar->setRange(0, 0);
    }

    m_pLabelStatus->setText(QString("%1   (%2 s)").arg(listParts.join(QString("  -  ")), QString::number(m_elapsed.elapsed() / 1000.0, 'f', 1)));
}

void HelperProgress::onCancel()
{
    XBinary::setPdStructStopped(&m_pdStruct);
    m_pPushButtonCancel->setEnabled(false);
    m_pLabelStatus->setText(tr("Cancelling: waiting for the current step to stop ..."));
}
