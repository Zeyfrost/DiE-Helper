// DiE Helper (fork addition): decompilers leave out loops, branches and error handlers without saying so. This compares
// decompiled Python source with the byte code it came from: every function, name, text and number, the loops, error
// handlers, with and raise statements must be there. It finds what is missing; it cannot prove that the rest is right.
#ifndef HELPERPYCHECK_H
#define HELPERPYCHECK_H

#include <QByteArray>
#include <QStringList>

class HelperPyCheck {
public:
    // what the source lacks, in a few words each ("value(): a loop"); empty = nothing found. baFile: a whole .pyc file
    static QStringList differences(const QByteArray &baFile, const QString &sSource);
};

#endif  // HELPERPYCHECK_H
