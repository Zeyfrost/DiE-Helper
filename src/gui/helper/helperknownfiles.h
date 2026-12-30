// DiE Helper (fork addition): files a program only brings along: Python's own modules, the Visual C++ and .NET runtimes,
// OpenSSL, Qt... They need no look of their own. The name alone is no proof (malware likes names such as python39.dll), so
// the contents must fit it too.
#ifndef HELPERKNOWNFILES_H
#define HELPERKNOWNFILES_H

#include <QString>

class HelperKnownFiles {
public:
    // what the library is ("Python", "OpenSSL"); empty = not known, or its contents do not fit its name
    static QString library(const QString &sFileName);
    // a module that comes with Python itself; the name as "json/decoder" or "json.decoder"
    static bool isPythonModule(const QString &sModule);
};

#endif  // HELPERKNOWNFILES_H
