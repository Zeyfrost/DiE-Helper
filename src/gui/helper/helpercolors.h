// DiE Helper (fork addition): the colours of a verdict: what was found and how hard it is to undo. The same in
// the tab title, the card, the Assistant, the batch table and the report.
#ifndef HELPERCOLORS_H
#define HELPERCOLORS_H

#include <QColor>
#include <QPalette>
#include <QWidget>

namespace HelperColors {
inline QColor protector()
{
    return QColor(220, 60, 60);  // red: VMProtect, Themida ...: encrypts or virtualizes code, cannot be undone statically
}

inline QColor packing()
{
    return QColor(230, 150, 30);  // orange: an unknown packer, or one without an unpacker here
}

inline QColor simplePacker()
{
    return QColor(70, 170, 90);  // green: the Helper unpacks it (UPX ...)
}

inline QColor obfuscation()
{
    return QColor(230, 150, 30);  // orange
}

inline QColor antiAnalysis()
{
    return QColor(200, 190, 60);  // yellow
}

inline QColor wrapper()
{
    return QColor(74, 144, 226);  // blue: installer, script in a wrapper
}

inline QColor nothing()
{
    return QColor(140, 148, 160);  // grey: nothing found, which is not a promise that the file is safe
}

// every second row a little lighter or darker: Windows' accent colour, the default there, looks like a warning
inline void setCalmRows(QWidget *pView)
{
    QPalette palette = pView->palette();

    for (QPalette::ColorGroup group : {QPalette::Active, QPalette::Inactive, QPalette::Disabled}) {
        QColor base = palette.color(group, QPalette::Base);
        qint32 nStep = (base.lightness() < 128) ? 9 : -9;
        palette.setColor(group, QPalette::AlternateBase,
                         QColor(qBound(0, base.red() + nStep, 255), qBound(0, base.green() + nStep, 255), qBound(0, base.blue() + nStep, 255)));
    }

    pView->setPalette(palette);
}
}  // namespace HelperColors

#endif  // HELPERCOLORS_H
