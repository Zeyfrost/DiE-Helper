// DiE Helper (fork addition): inline progress strip of the Packing tab. Runs one job on a worker thread, shows its
// status and progress in place (no popup) with a Cancel button, and returns when the job is done. While it runs,
// the GUI stays responsive; the Packing tab locks its own controls (busyChanged) so a job never overlaps another.
#ifndef HELPERPROGRESS_H
#define HELPERPROGRESS_H

#include <QElapsedTimer>
#include <QTimer>
#include <QWidget>
#include <functional>

#include "xbinary.h"

class QLabel;
class QProgressBar;
class QPushButton;

class HelperProgress : public QWidget {
    Q_OBJECT

public:
    explicit HelperProgress(QWidget *pParent = nullptr);

    // Blocks (with a local event loop) until the job is done. Returns false if it was cancelled or another job runs.
    bool run(const QString &sTitle, const std::function<void(XBinary::PDSTRUCT *)> &function);
    bool isBusy() const;

signals:
    void busyChanged(bool bBusy);

private slots:
    void onTimer();
    void onCancel();

private:
    QLabel *m_pLabelStatus;
    QProgressBar *m_pProgressBar;
    QPushButton *m_pPushButtonCancel;
    QTimer m_timer;
    QElapsedTimer m_elapsed;
    XBinary::PDSTRUCT m_pdStruct;
    bool m_bBusy;
    QString m_sTitle;
};

#endif  // HELPERPROGRESS_H
