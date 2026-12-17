// DiE Helper (fork addition): the Unpack Assistant without a window, for tests and scripts.
//   die.exe --assist <file> --out <folder> [--plan] [--no-decode] [--tls neutralize|remove|leave]
// Analyses the file exactly as the Packing tab does (same DiE scan settings from die.ini, same evidence and hints),
// plans and (without --plan) runs every step into a fresh <name>.assistant folder under <folder>, then writes a
// plain-text summary to stdout and to <work folder>/assist-summary.txt. Never runs the sample.
// Exit code: 0 finished and not packed (or nothing to do), 2 still packed, 1 usage or error.
#ifndef HELPERHEADLESS_H
#define HELPERHEADLESS_H

#include <QStringList>

class HelperHeadless {
public:
    static bool isRequested(const QStringList &listArguments);
    static int run(const QStringList &listArguments);
};

#endif  // HELPERHEADLESS_H
