// DiE Helper (fork addition): calm alternating row colours for the Helper's lists. Apart from helpercolors.h,
// which diec uses too and which must stay free of widgets.
#ifndef HELPERCALMROWS_H
#define HELPERCALMROWS_H

#include <QColor>
#include <QPalette>
#include <QWidget>

namespace HelperColors {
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

#endif  // HELPERCALMROWS_H
