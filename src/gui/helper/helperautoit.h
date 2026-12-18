// DiE Helper (fork addition): turns the compiled script of an AutoIt program back into .au3 text. Aut2Exe stores the
// script as tokens (keywords and functions by number, names and strings XOR-ed with their length); DiE's XAUTOIT
// decrypts and unpacks them, this class only reads them. Nothing is run.
#ifndef HELPERAUTOIT_H
#define HELPERAUTOIT_H

#include <QByteArray>
#include <QString>

class HelperAutoIt {
public:
    // false with an error when the tokens are damaged or of an unknown kind; the text read so far is kept in *psText
    static bool decompile(const QByteArray &baTokens, QString *psText, QString *psError);
};

#endif  // HELPERAUTOIT_H
