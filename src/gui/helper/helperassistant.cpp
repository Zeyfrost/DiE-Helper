// DiE Helper (fork addition): the Unpack Assistant engine (plan, run, re-check, clean up, report).
// Every step reads the previous file and writes a NEW one in the work folder; nothing is ever executed
// (the optional external upx.exe only ever sees a copy, and only when the user configured it).
#include "helperassistant.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <algorithm>

#include "helperapihash.h"
#include "helpercil.h"
#include "helperdecompressor.h"
#include "helperelfupx.h"
#include "helperfiles.h"
#include "helperhiddenimports.h"
#include "helperlibsigs.h"
#include "helpernetinfo.h"
#include "helperoepfinder.h"
#include "helperpesurgery.h"
#include "helperreadablecopy.h"
#include "helperrebuild.h"
#include "helperscan.h"
#include "helperstubdecrypt.h"
#include "helperstrings.h"
#include "xpe.h"

static QStringList _checkHints(const HelperEvidence::RESULT &evidence);

static const qint32 N_MAX_LAYERS = 3;          // a packer inside a packer inside a packer is enough
static const qint32 N_MIN_BLOB_SCORE = 50;     // below this a "decompressed" blob is too likely noise to build a file from
static const qint32 N_MIN_BLOB_SIZE = 0x200;
static const qint32 N_PROGRESS_SCORE = 15;     // packing score drop that counts as progress between layers
static const qint32 N_REPORT_STRINGS = 200;
static const qint32 N_REPORT_NAMES = 1000;

static QString _hex(quint64 nValue)
{
    return QString("0x%1").arg(nValue, 0, 16);
}

static bool _isUnpackKind(HelperAssistant::KIND kind)
{
    return (kind == HelperAssistant::KIND_REPAIR_UPX) || (kind == HelperAssistant::KIND_UNPACK_BUILTIN) || (kind == HelperAssistant::KIND_DECOMPRESS_REBUILD) ||
           (kind == HelperAssistant::KIND_EXTERNAL_UPX) || (kind == HelperAssistant::KIND_DECRYPT_STUB);
}

QByteArray HelperAssistant::_blobKey(const HelperDecompressor::BLOB &blob)
{
    return QByteArray::number((int)blob.algo) + ":" + QByteArray::number(blob.baData.size()) + ":" + QByteArray::number(qHash(blob.baData));
}

static bool _hasRwxSection(const HelperEvidence::RESULT &evidence)
{
    for (const HelperEvidence::SECTION &section : evidence.listSections) {
        if ((section.nIndex >= 0) && section.bWrite && section.bExecute) {
            return true;
        }
    }

    return false;
}

// the TLS callbacks are worth a step: their code checks for a debugger or could not be read. A compiler's own callbacks
// (MinGW, Rust, Visual C++ thread_local: the evidence calls them a neutral fact) are part of the program and stay
static bool _tlsCallbacksMatter(const HelperEvidence::RESULT &evidence)
{
    for (const HelperEvidence::INDICATOR &indicator : evidence.listIndicators) {
        if (indicator.sId == QString("tls_callbacks")) {
            return indicator.severity != HelperEvidence::SEVERITY_INFO;
        }
    }

    return false;
}

static bool _hasAntiAnalysis(const HelperEvidence::RESULT &evidence, QStringList *pListTitles)
{
    for (const HelperEvidence::INDICATOR &indicator : evidence.listIndicators) {
        if ((indicator.category == HelperEvidence::CATEGORY_ANTIANALYSIS) && (indicator.severity >= HelperEvidence::SEVERITY_MEDIUM)) {
            if (pListTitles && !pListTitles->contains(indicator.sTitle)) {
                pListTitles->append(indicator.sTitle);
            }
        }
    }

    return pListTitles ? !pListTitles->isEmpty() : false;
}

HelperAssistant::HelperAssistant()
{
    m_bIsValid = false;
    m_options = {};
    m_options.tlsMode = TLS_NEUTRALIZE;
    m_options.bDecode = true;
    m_original = {};
    m_data = {};
}

void HelperAssistant::clear()
{
    m_bIsValid = false;
    m_original = {};
    m_sWorkFolder.clear();
    m_sHeadline.clear();
    m_data = {};
}

// ---------------------------------------------------------------------------------------------------------------
// Plan

HelperAssistant::STEP HelperAssistant::_makeStep(KIND kind, qint32 nLayer, const QString &sWhy, bool bFallback) const
{
    STEP result = {};
    result.kind = kind;
    result.nLayer = nLayer;
    result.sWhy = sWhy;
    result.bFallback = bFallback;
    result.status = STEP_TODO;

    switch (kind) {
        case KIND_REPAIR_UPX:
            result.sTitle = tr("Repair the UPX header and unpack");
            result.sWhat = tr("Some malware renames UPX's sections or wipes its \"UPX!\" marker so that normal unpackers refuse the file. "
                              "This puts the names and the marker back in a copy, then unpacks it like any UPX file.");
            break;
        case KIND_UNPACK_BUILTIN:
            result.sTitle = tr("Unpack with DiE's built-in unpacker");
            result.sWhat = tr("DiE knows how this packer compresses files and reverses it directly, which gives back the original program.");
            break;
        case KIND_DECOMPRESS_REBUILD:
            result.sTitle = tr("Decompress and rebuild");
            result.sWhat = tr("Finds the compressed copy of the original program inside the file, decompresses it and builds a new EXE/DLL around it, "
                              "with the real entry point. For UPX it also restores the original imports, relocations and section names from data UPX keeps.");
            break;
        case KIND_DECRYPT_STUB:
            result.sTitle = tr("Decrypt the code (simple decryption loop)");
            result.sWhat = tr("Some packers do not compress: a short loop at the entry point XORs (or adds, rotates) the program's code with a "
                              "fixed key, then jumps to the original entry point. This reads the loop's key and range from its instructions, "
                              "reverses it in a copy and points the entry point at the original one. Nothing is run.");
            break;
        case KIND_EXTERNAL_UPX:
            result.sTitle = tr("Run the official upx -d on a copy");
            result.sWhat = tr("Uses the upx.exe set in Options -> Helper. It only ever sees a copy of the file.");
            break;
        case KIND_CHECK:
            result.sTitle = tr("Check the result");
            result.sWhat = tr("Scans the new file again with DiE and the Helper. If it is clean, unpacking is done. If another packer shows up inside, "
                              "steps for it are added to the plan.");
            break;
        case KIND_MANUAL_GUIDE:
            result.sTitle = tr("Write a manual guide");
            result.sWhat = tr("Static methods cannot finish this file. This writes step-by-step instructions, with this file's real addresses, "
                              "for finishing the job yourself in a debugger inside a virtual machine. DiE never runs the file.");
            break;
        case KIND_IMPORTS:
            result.sTitle = tr("Rebuild the import table (if missing)");
            result.sWhat = tr("The import table tells Windows and analysis tools which system functions the program uses. Packers hide it; "
                              "this rebuilds it from leftovers in the file when the unpacked file still lacks one.");
            break;
        case KIND_FLAGS:
            result.sTitle = tr("Restore normal section flags");
            result.sWhat = tr("Packers make sections writable AND executable so their stub can write code into them. This sets code back to "
                              "read + execute and data back to read + write, as a normal compiler does.");
            break;
        case KIND_TLS:
            result.sWhat = tr("TLS callbacks are code that runs before the program's entry point; malware hides anti-debug checks there. "
                              "\"Neutralize\" stops the callbacks but keeps the TLS data (rarely breaks the program). "
                              "\"Remove\" deletes the whole TLS directory (more likely to break programs that use thread-local variables).");
            break;
        case KIND_DECODE:
            result.sTitle = tr("Decode hidden strings and API hashes");
            result.sWhat = tr("Recovers text the program scrambled (web addresses, registry keys, ...) and turns API-hash numbers back into "
                              "Windows function names. The results go into the report; the file is not changed.");
            break;
        case KIND_HIDDEN_IMPORTS:
            result.sTitle = tr("Add the hidden imports to the import table");
            result.sWhat = tr("Some programs find Windows functions at run time (by a hash of the name, or by asking GetProcAddress for them) so "
                              "they do not show up as imports. This adds the ones the decode step found to the import table of a copy, so "
                              "disassemblers and DiE list them like any import. The program's own calls are unchanged; it runs the same.");
            break;
        case KIND_PAYLOADS:
            result.sTitle = tr("Extract the hidden programs");
            result.sWhat = tr("A file can carry whole programs in its resources, in its data or after its end; droppers encode them so that they are not "
                              "noticed. This decodes each one into a folder. The copies are named .bin so that a double-click cannot start them, and the "
                              "file itself is not changed.");
            break;
        case KIND_SOURCE:
            result.sTitle = tr("Extract the program's own files");
            result.sWhat = tr("Saves what the program carries into a folder: scripts or byte code, libraries and data files. Files that a double-click would "
                              "start get .bin or .txt appended. Nothing is run and the original is not changed.");
            break;
        case KIND_PY_DECOMPILE:
            result.sTitle = tr("Decompile to Python");
            result.sWhat = tr("The decompiler set in Options -> Helper turns the program's byte code back into source text. It gets a copy of each module and "
                              "only reads it; Python's own modules are left out.");
            break;
        case KIND_INSIDE:
            result.sTitle = tr("Unpack the programs inside");
            result.sWhat = tr("Each program among the extracted files gets the same treatment as the file itself, up to three levels deep. Known library files "
                              "(Python, Visual C++, .NET, Qt...) are left out. The results go into the folder \"inside\" and into this report.");
            break;
        case KIND_READABLE:
            result.sTitle = tr("Write a readable copy");
            result.sWhat = tr("Writes the decoded strings over their encoded bytes in a separate copy (<name>.readable), so a hex view or a "
                              "disassembler shows the text. For reading only: the program would decode the text a second time when run. "
                              "The next steps keep working on the program itself.");
            break;
        case KIND_NET_NAMES:
            result.sTitle = tr("List the .NET markers, scrambled names and strings");
            result.sWhat = tr(".NET programs keep the names of their classes and methods; obfuscators replace them with unreadable ones. This lists "
                              "every scrambled name with a readable stand-in (Class_0001, method_0007, ...), plus obfuscator markers, encrypted method "
                              "bodies and the program's own text strings. The results go into the report; the file is not changed.");
            break;
        case KIND_LIBRARIES:
            result.sTitle = tr("Recognise library functions");
            result.sWhat = tr("Programs carry copies of the libraries they were built with (the C runtime, zlib, OpenSSL...). This recognises those "
                              "functions by their bytes and names them, so what is left to read is the program's own code. The results go into the "
                              "report; the file is not changed.");
            break;
        case KIND_NET_UNWRAP:
            result.sTitle = tr("Extract the files the program carries");
            result.sWhat = tr(".NET programs can carry other assemblies inside them: a single-file bundle appends the application and its libraries to a "
                              "small native host, Costura.Fody compresses dependencies into resources, and packers hide the real program in a resource "
                              "and load it from memory. This extracts them (inflating compressed ones) into a folder next to the results, without running anything.");
            break;
        case KIND_NET_RENAME:
            result.sTitle = tr("Give the scrambled names readable ones");
            result.sWhat = tr("Writes a copy in which every scrambled class, method, field, property and event name gets a readable one (Class1, Method7, "
                              "field3, ...). The same scrambled name always gets the same new name, so overrides and references stay matched, and the "
                              "decompiled code becomes something a person can follow. The report lists every old and new name.");
            result.bMayBreak = true;
            break;
        case KIND_NET_DECOMPILE:
            result.sTitle = tr("Decompile to C#");
            result.sWhat = tr("ILSpy's command-line tool (ilspycmd) turns the .NET code back into a C# project: the closest thing to the original source. "
                              "It only reads the file. The project goes into a folder next to the results; the file itself is not changed.");
            break;
        case KIND_NET_STRINGS:
            result.sTitle = tr("Decrypt the hidden .NET strings");
            result.sWhat = tr("Obfuscators hide the program's text behind decryptor calls (Decrypt(0, 12) instead of \"http://...\"). This interprets each "
                              "decryptor call on its constant arguments, without running the program, and "
                              "writes a copy in which the text itself replaces the call. Calls that depend on anything outside the decryptor stay "
                              "as they are. The report lists every string found.");
            result.bMayBreak = true;
            break;
        case KIND_ANNOTATE:
            result.sTitle = tr("Write Ghidra and IDA scripts with the findings");
            result.sWhat = tr("Writes two small Python scripts that put what the steps above found (library function names, recovered strings, API-hash "
                              "names, the entry point, TLS callbacks) as names and comments into your own Ghidra or IDA project. Open the result file "
                              "there and run the script; it only adds names and comments. The file is not changed.");
            break;
        case KIND_SAVE:
            result.sTitle = tr("Save the final file");
            result.sWhat = tr("Copies the last result to <name>.clean.<ext> with a correct checksum.");
            break;
        case KIND_REPORT:
            result.sTitle = tr("Write the report");
            result.sWhat = tr("An HTML report with every step, the before/after comparison, what is left, the manual guide and the decoded strings.");
            break;
    }

    if (nLayer > 1) {
        result.sTitle = tr("Layer %1: %2").arg(nLayer).arg(result.sTitle);
    }

    return result;
}

void HelperAssistant::_updateCleanupTitles()
{
    for (STEP &step : m_data.listSteps) {
        if (step.kind == KIND_TLS) {
            if (m_options.tlsMode == TLS_NEUTRALIZE) {
                step.sTitle = tr("Neutralize TLS callbacks");
            } else if (m_options.tlsMode == TLS_REMOVE) {
                step.sTitle = tr("Remove the TLS directory");
            } else {
                step.sTitle = tr("TLS callbacks: leave as is");
            }

            // (a step that ran keeps what its run decided: a skipped one changed nothing)
            if (step.status == STEP_TODO) {
                step.bMayBreak = (m_options.tlsMode != TLS_LEAVE);
            }
        }
    }
}

bool HelperAssistant::_isNetObfuscated(const STATE &state)
{
    return state.evidence.bIsNET && ((state.evidence.nNetObfuscatedNames > 0) || HelperVerdict::isObfuscated(state.verdict));
}

bool HelperAssistant::_isPacked(const STATE &state)
{
    return HelperVerdict::isPacked(state.verdict, state.evidence) || state.evidence.bElfUpx;
}

QString HelperAssistant::_protectedSummary(const STATE &state)
{
    if (!state.verdict.listNamedPackers.isEmpty()) {
        return state.verdict.listNamedPackers.join(", ");
    }

    const QString &sLike = state.evidence.sPackerOfSections;

    return (sLike.isEmpty() ? tr("unknown packer, %1") : tr("looks like %1, %2").arg(sLike)).arg(HelperVerdict::certaintyToString(state.verdict.packing));
}

bool HelperAssistant::_isProtector(const STATE &state, QString *psName) const
{
    // a named protector / virtualizer: compression is not the main trick, so static decompression cannot remove it
    for (const XScanEngine::SCANSTRUCT &record : state.listRecords) {
        if (record.sName.isEmpty() || record.bIsHeuristic || record.bIsAHeuristic || HelperVerdict::isDoubtful(record, state.evidence, state.listRecords)) {
            continue;
        }

        QString sType = record.sType.toLower();

        if (sType.contains("protect") || sType.contains("virtualiz")) {
            if (psName) {
                *psName = record.sName;
            }

            return true;
        }
    }

    return false;
}

QList<HelperAssistant::STEP> HelperAssistant::_planLayer(const STATE &state, qint32 nLayer) const
{
    QList<STEP> listResult;
    QString sPacker = state.verdict.listNamedPackers.value(0);
    QString sProtector;
    bool bIsUpx = state.unpacker.sPacker.startsWith("UPX") || sPacker.startsWith("UPX", Qt::CaseInsensitive);
    bool bExternalUpx = !m_options.sUpxPath.isEmpty();

    if (state.evidence.bIsNET) {
        listResult.append(_makeStep(KIND_MANUAL_GUIDE, nLayer, tr("This is a .NET program. The assistant does not unpack .NET packers yet, so it explains how to do it by hand.")));
        return listResult;
    }

    if (state.evidence.bIsElf) {
        if (state.evidence.bElfUpx) {
            STEP unpack = _makeStep(KIND_UNPACK_BUILTIN, nLayer, tr("UPX keeps everything needed to restore the original file."));
            unpack.sTitle = (nLayer > 1) ? tr("Layer %1: %2").arg(nLayer).arg(tr("Unpack UPX")) : tr("Unpack UPX");
            unpack.sWhat = tr("Decodes UPX's compressed data and puts the original Linux file back together.");
            listResult.append(unpack);

            STEP check = _makeStep(KIND_CHECK, nLayer, tr("Packers can be stacked; only a fresh scan shows whether the result is really clean."));
            check.sInputPackers = state.verdict.listNamedPackers.join(", ");
            check.nInputScore = state.verdict.nPackingScore;
            listResult.append(check);
        }

        return listResult;
    }

    if (state.unpacker.bAvailable && bIsUpx) {
        // UPX (every version, 5.x included) is decoded by the Helper itself: one step, the official tool only if configured
        STEP unpack = _makeStep(KIND_UNPACK_BUILTIN, nLayer, tr("UPX keeps everything needed to restore the original program: the compressed code, imports, "
                                                                "relocations, section table and entry point."));
        unpack.sTitle = (nLayer > 1) ? tr("Layer %1: %2").arg(nLayer).arg(tr("Unpack UPX")) : tr("Unpack UPX");
        unpack.sWhat = tr("Decodes UPX's compressed data and rebuilds the original program from what UPX keeps: imports, relocations, section names "
                          "and the original entry point.");
        listResult.append(unpack);

        if (bExternalUpx) {
            listResult.append(_makeStep(KIND_EXTERNAL_UPX, nLayer, tr("Only if the Helper's own decoder fails: the official UPX tool, which you configured."), true));
        }
    } else if (state.unpacker.bAvailable) {
        STEP unpack = _makeStep(KIND_UNPACK_BUILTIN, nLayer, tr("DiE recognises %1 and has a built-in unpacker for it.").arg(state.unpacker.sPacker));
        unpack.sTitle = (nLayer > 1) ? tr("Layer %1: %2").arg(nLayer).arg(tr("Unpack %1").arg(state.unpacker.sPacker)) : tr("Unpack %1").arg(state.unpacker.sPacker);
        listResult.append(unpack);
        listResult.append(_makeStep(KIND_DECOMPRESS_REBUILD, nLayer,
                                    tr("Only if DiE's unpacker fails (a newer %1 version): the compressed data is decoded directly.").arg(state.unpacker.sPacker),
                                    true));
    } else if (state.unpacker.bLooksLikeBrokenUpx || bIsUpx) {
        listResult.append(_makeStep(KIND_REPAIR_UPX, nLayer, tr("The file has UPX's layout and entry code, but its section names or \"UPX!\" marker were changed.")));
        listResult.append(_makeStep(KIND_DECOMPRESS_REBUILD, nLayer, tr("Only if the repaired copy could not be unpacked directly."), true));

        if (bExternalUpx) {
            listResult.append(_makeStep(KIND_EXTERNAL_UPX, nLayer, tr("Last fallback: the official UPX tool, which you configured, on the repaired copy."), true));
        }
    } else if (_isProtector(state, &sProtector)) {
        listResult.append(_makeStep(KIND_MANUAL_GUIDE, nLayer,
                                    tr("%1 is a protector: it encrypts and virtualizes code and fights debuggers. That cannot be undone by reading the file, "
                                       "so the assistant explains how to do it by hand.")
                                        .arg(sProtector)));
        return listResult;
    } else if (!sPacker.isEmpty()) {
        listResult.append(_makeStep(KIND_DECOMPRESS_REBUILD, nLayer,
                                    tr("DiE names %1 but has no built-in unpacker for it. The generic decompressor tries the usual algorithms "
                                       "(NRV2B/D/E, LZMA, aPLib, zlib, deflate, LZNT1) on the data the entry code points at.")
                                        .arg(sPacker)));
    } else {
        listResult.append(_makeStep(KIND_DECOMPRESS_REBUILD, nLayer,
                                    tr("No signature matched, but the evidence says packed (%1). The generic decompressor tries the usual "
                                       "algorithms (NRV2B/D/E, LZMA, aPLib, zlib, deflate, LZNT1) on the data the entry code points at.")
                                        .arg(HelperVerdict::certaintyToString(state.verdict.packing))));
    }

    // packers that encrypt instead of compressing: a simple loop at the entry point can be reversed from its instructions
    // (only where no built-in unpacker or UPX path applies: the named-but-unsupported and the unknown packers)
    if (!state.unpacker.bAvailable && !state.unpacker.bLooksLikeBrokenUpx && !bIsUpx) {
        listResult.append(_makeStep(KIND_DECRYPT_STUB, nLayer, tr("Fallback: when nothing is compressed, the code may be encrypted by a simple loop."), true));
    }

    STEP check = _makeStep(KIND_CHECK, nLayer, tr("Packers can be stacked; only a fresh scan shows whether the result is really clean."));
    check.sInputPackers = state.verdict.listNamedPackers.join(", ");
    check.nInputScore = state.verdict.nPackingScore;
    listResult.append(check);

    return listResult;
}

QList<HelperAssistant::STEP> HelperAssistant::_planCleanup(const STATE &state, bool bAfterUnpack) const
{
    QList<STEP> listResult;
    const HelperEvidence::RESULT &evidence = state.evidence;
    bool bHasTls = _tlsCallbacksMatter(evidence);

    if (bAfterUnpack && !evidence.bIsNET) {
        // whether they apply is only known once the file is unpacked: "only if needed"
        listResult.append(_makeStep(KIND_IMPORTS, 0, tr("After unpacking, the import table is often missing or still the packer's own small one."), true));
        listResult.append(_makeStep(KIND_FLAGS, 0, tr("Packed files almost always have writable + executable sections, and unpacked copies keep them."), true));
        listResult.append(_makeStep(KIND_TLS, 0, tr("Runs if the unpacked file has TLS callbacks."), true));
    } else {
        if (_hasRwxSection(evidence) && !evidence.bIsNET) {
            listResult.append(_makeStep(KIND_FLAGS, 0, tr("The file has writable + executable sections, which normal compilers do not produce.")));
        }

        if (bHasTls) {
            listResult.append(_makeStep(KIND_TLS, 0, tr("The file has %1 TLS callback(s): code that runs before the entry point.").arg(evidence.listTLSCallbacks.count())));
        }
    }

    if (!evidence.listPayloads.isEmpty()) {
        listResult.append(_makeStep(KIND_PAYLOADS, 0, tr("%1 program(s) found inside the file.").arg(evidence.listPayloads.count())));
    } else if (bAfterUnpack && !evidence.bIsNET) {
        listResult.append(_makeStep(KIND_PAYLOADS, 0, tr("Programs hidden in a packed file only show once it is unpacked."), true));
    }

    bool bObfuscated = HelperVerdict::isObfuscated(state.verdict);

    // native files only: .NET files are planned by _planNet
    if (m_options.bDecode && !evidence.bIsNET) {
        // always for native files: the quick checks behind the verdict cannot see strings built on the stack, XOR-encoded
        // data or API hashes; only this deeper scan can
        QString sWhy;

        if (bObfuscated) {
            sWhy = tr("The file shows obfuscation signs.");
        } else if (bAfterUnpack) {
            sWhy = tr("Hidden strings often only become readable after unpacking.");
        } else {
            sWhy = tr("The quick checks found no obfuscation, but they cannot see strings built on the stack, encoded data or API hashes; this scan can.");
        }

        listResult.append(_makeStep(KIND_DECODE, 0, sWhy));
        listResult.append(_makeStep(KIND_HIDDEN_IMPORTS, 0, tr("Only if the decode step finds functions the program looks up at run time."), true));
        listResult.append(_makeStep(KIND_READABLE, 0, tr("Only if the decode step finds encoded data strings."), true));
        listResult.append(_makeStep(KIND_LIBRARIES, 0, tr("Naming the library code separates it from the program's own code: the part worth reading.")));
        listResult.append(_makeStep(KIND_ANNOTATE, 0, tr("Brings the findings into a disassembler, where the program's code is actually read.")));
    }

    if (!listResult.isEmpty()) {
        bool bChangesFile = false;

        for (const STEP &step : listResult) {
            bChangesFile |= (step.kind == KIND_IMPORTS) || (step.kind == KIND_FLAGS) || (step.kind == KIND_TLS);
        }

        if (bChangesFile) {
            listResult.append(_makeStep(KIND_SAVE, 0, tr("The result of all steps, under a clear name.")));
        }

        listResult.append(_makeStep(KIND_REPORT, 0, tr("A record of what was done and what is left.")));
    }

    return listResult;
}

HelperNetClean::PROBE HelperAssistant::_probeNet(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords)
{
    bool bBundle = false;

    for (const XScanEngine::SCANSTRUCT &record : listRecords) {
        bBundle |= record.sName.contains("single-file bundle", Qt::CaseInsensitive);
    }

    // the bundle search reads the host's sections, so native files are only probed when DiE names a bundle
    if (evidence.bIsNET || bBundle) {
        return HelperNetClean::probe(sFileName);
    }

    return HelperNetClean::PROBE();
}

QList<HelperAssistant::STEP> HelperAssistant::_planNet(const STATE &state, bool bFromBundle) const
{
    QList<STEP> listResult;
    const HelperNetClean::PROBE &net = state.net;
    bool bPacked = _isPacked(state);
    // Costura's loader (a module initializer) and its compressed libraries also raise the obfuscation score: only a named obfuscator counts then
    bool bObfuscator = !state.verdict.listNamedObfuscators.isEmpty() || (HelperVerdict::isObfuscated(state.verdict) && (net.nCostura == 0));
    bool bScrambled = (state.evidence.nNetObfuscatedNames > 0);
    QString sProtector;
    bool bProtector = _isProtector(state, &sProtector);

    if ((net.nCostura > 0) || (net.nEmbeddedPe > 0)) {
        QStringList listWhy;

        if (net.nCostura > 0) {
            listWhy.append(tr("Costura.Fody embeds %1 file(s) in the resources").arg(net.nCostura));
        }

        if (net.nEmbeddedPe > 0) {
            listWhy.append(tr("%1 resource(s) are whole PE files, which the program loads from memory at run time").arg(net.nEmbeddedPe));
        }

        listResult.append(_makeStep(KIND_NET_UNWRAP, 0, listWhy.join("; ") + "."));
    }

    if (bScrambled) {
        listResult.append(_makeStep(KIND_NET_RENAME, 0,
                                    tr("%1 of the program's names are scrambled. The copy may not run if the program looks up its own members by name "
                                       "(reflection, serialization); for reading the code that does not matter, and the original stays as it is.")
                                        .arg(state.evidence.nNetObfuscatedNames)));
    }

    // only where there is something to decrypt: the evidence saw decryptor calls, or the file is obfuscated (obfuscators
    // also hide strings in tables, which the evidence does not count)
    bool bDecryptorCalls = false;

    for (const HelperEvidence::INDICATOR &indicator : state.evidence.listIndicators) {
        bDecryptorCalls |= (indicator.sId == QString("net_string_decryptors"));
    }

    bool bStrings = m_options.bDecode && (bDecryptorCalls || bObfuscator || bScrambled);

    if (bStrings) {
        listResult.append(_makeStep(KIND_NET_STRINGS, 0,
                                    bDecryptorCalls ? tr("The program calls string decryptors with constant arguments.")
                                                    : tr("Obfuscators usually encrypt the program's text as well as its names.")));
    }

    if (m_options.bDecode && (bPacked || bObfuscator || bScrambled || bProtector || !net.listSigns.isEmpty())) {
        listResult.append(_makeStep(KIND_NET_NAMES, 0, tr("Lists the obfuscator and packer markers, encrypted-looking method bodies and the program's own text strings.")));
    }

    if (m_options.bDecode) {
        listResult.append(_makeStep(KIND_NET_DECOMPILE, 0, tr(".NET keeps enough information to rebuild readable C#: this is the closest the assistant gets to the original source.")));
    }

    // the guide comes after Save, so it can point at the final file
    bool bGuide = bPacked || bObfuscator || bProtector;
    STEP guide = {};

    if (bGuide) {
        QString sWhy;

        if (bProtector) {
            sWhy = tr("%1 protects .NET code in ways static steps cannot undo (encrypted method bodies, virtualization); this explains how to go on by hand.").arg(sProtector);
        } else if (!state.verdict.listNamedObfuscators.isEmpty()) {
            sWhy = tr("%1 obfuscates .NET code; this explains how to read what is still hidden (encrypted strings, packed resources).").arg(state.verdict.listNamedObfuscators.first());
        } else if (bPacked) {
            sWhy = tr("The file looks packed (%1); this explains how to get at the real program by hand.").arg(_protectedSummary(state));
        } else {
            sWhy = tr("The file shows obfuscation signs; this explains how to read what is still hidden.");
        }

        guide = _makeStep(KIND_MANUAL_GUIDE, 0, sWhy);
    }

    if (!listResult.isEmpty() || bFromBundle || bGuide) {
        if (bScrambled || bFromBundle || bStrings) {
            listResult.append(_makeStep(KIND_SAVE, 0,
                                        bFromBundle ? tr("The application's assembly from the bundle, under a clear name.")
                                                    : tr("The cleaned copy, under a clear name.")));
        }

        if (bGuide) {
            listResult.append(guide);
        }

        listResult.append(_makeStep(KIND_REPORT, 0, tr("A record of what was done and what is left.")));
    }

    return listResult;
}

QString HelperAssistant::_netHeadline(const STATE &state, bool bFromBundle) const
{
    bool bUnwrap = false;
    bool bRename = false;
    bool bDecompile = false;
    bool bStrings = false;

    for (const STEP &step : m_data.listSteps) {
        bUnwrap |= (step.kind == KIND_NET_UNWRAP);
        bRename |= (step.kind == KIND_NET_RENAME);
        bDecompile |= (step.kind == KIND_NET_DECOMPILE);
        bStrings |= (step.kind == KIND_NET_STRINGS);
    }

    // promise decryption only when the evidence saw decryptor calls; otherwise the step only checks
    QString sDecryptorCalls;

    for (const HelperEvidence::INDICATOR &indicator : state.evidence.listIndicators) {
        if (indicator.sId == QString("net_string_decryptors")) {
            // "6 call(s) pass ..." -> "6"; "at least 50 call(s) ..." -> "at least 50"
            sDecryptorCalls = indicator.sDetails.section(' ', 0, indicator.sDetails.startsWith("at least") ? 2 : 0);
        }
    }

    QString sStrings;

    if (bStrings) {
        sStrings = sDecryptorCalls.isEmpty() ? tr(" It also checks for encrypted strings.")
                                             : tr(" It decrypts the hidden strings (%1 decryptor call(s)) and writes the text in their place.").arg(sDecryptorCalls);
    }

    QString sDecompile = sStrings + (bDecompile ? tr(" Then it decompiles the program to a C# project with ILSpy.") : QString());
    QString sProtector;

    if (bFromBundle) {
        return tr("This is the application's own assembly, taken from the single-file bundle.");
    }

    if (_isPacked(state) || _isProtector(state, &sProtector)) {
        return tr("Packed or protected .NET program (%1). %2A manual guide covers what static steps cannot do.%3")
            .arg(sProtector.isEmpty() ? _protectedSummary(state) : sProtector)
            .arg(bUnwrap ? tr("The plan extracts the assemblies it carries. ") : QString())
            .arg(sDecompile);
    }

    if (bRename) {
        return tr("Nothing to unpack. This .NET program is obfuscated in its names (%1 scrambled): the plan writes a copy with "
                  "readable names.%2")
            .arg(state.evidence.nNetObfuscatedNames)
            .arg(sDecompile);
    }

    if (bUnwrap) {
        return tr("Nothing to unpack, but the program carries other assemblies inside it: the plan extracts them.%1").arg(sDecompile);
    }

    if (bDecompile) {
        return tr("Nothing to unpack, and the names are readable.%1 .NET code can be turned back into C#: the plan decompiles it with ILSpy.")
            .arg(sStrings);
    }

    return tr("Already clean: nothing to unpack or repair.");
}

QString HelperAssistant::_sourceWhy(const HelperWrapper::PROBE &wrapper)
{
    if (wrapper.bUninstaller) {
        return tr("An %1: it carries its uninstall script and a few helper files at most.").arg(wrapper.sName);
    }

    if (wrapper.bInstaller) {
        return tr("A %1 installer: the files it installs are inside it, compressed.").arg(wrapper.sName);
    }

    if (wrapper.format == HelperWrapper::FORMAT_NUITKA) {
        return wrapper.bOneFile ? tr("%1 compiled with Nuitka, with all its files packed in this one.").arg(wrapper.sLanguage) : tr("%1 compiled with Nuitka. Function names and texts are still in it.").arg(wrapper.sLanguage);
    }

    return tr("The program is %1 code; the program file is only its starter (%2).").arg(wrapper.sLanguage, wrapper.sName);
}

QString HelperAssistant::_sourceHeadline(const HelperWrapper::PROBE &wrapper)
{
    if (wrapper.bUninstaller) {
        return tr("%1: its own code is NSIS's, so there is nothing to unpack in it. The plan extracts the files it carries (nothing is run or removed).").arg(wrapper.sName);
    }

    if (wrapper.bInstaller) {
        return tr("%1 installer: its own code is %1's, so there is nothing to unpack in it. The plan extracts the files it would install (nothing is installed).").arg(wrapper.sName);
    }

    if (wrapper.format == HelperWrapper::FORMAT_NUITKA) {
        return wrapper.bOneFile ? tr("%1 program compiled with Nuitka. The plan extracts its files and an outline of each module; the source text is not in it.").arg(wrapper.sLanguage)
                                : tr("%1 program compiled with Nuitka. The plan writes an outline of each module; the source text is not in it.").arg(wrapper.sLanguage);
    }

    return tr("%1 program (%2): the program file only starts it, so there is nothing to unpack in its own code. The plan extracts the program's files.").arg(wrapper.sLanguage, wrapper.sName);
}

// the steps for a script program: its files, and for byte code the way back to source
QList<HelperAssistant::STEP> HelperAssistant::_planSource(const HelperWrapper::PROBE &wrapper) const
{
    QList<STEP> listResult = {_makeStep(KIND_SOURCE, 0, _sourceWhy(wrapper))};

    if (m_options.bDecode && (wrapper.format == HelperWrapper::FORMAT_PYINSTALLER)) {
        listResult.append(_makeStep(KIND_PY_DECOMPILE, 0, tr("Python byte code keeps enough to rebuild most of the source.")));
    }

    return listResult;
}

void HelperAssistant::start(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const OPTIONS &options,
                            const HelperHints &hints)
{
    _plan(sFileName, evidence, listRecords, options, hints);
    _addInsideStep();
}

void HelperAssistant::_plan(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const OPTIONS &options,
                            const HelperHints &hints)
{
    clear();

    m_options = options;
    m_hints = hints;

    if (sFileName.isEmpty() || !evidence.bIsValid) {
        return;
    }

    m_original.sFileName = sFileName;
    m_original.evidence = evidence;
    m_original.listRecords = listRecords;
    m_original.verdict = HelperVerdict::compute(evidence, listRecords);

    if (evidence.bIsElf) {
        // UPX is the only packer unpacked for Linux programs; the others are only documented
        m_original.bDatabaseLoaded = true;
        m_data.current = m_original;
        m_bIsValid = true;

        const bool bPacked = _isPacked(m_original);
        const bool bWrapped = evidence.wrapper.isValid();

        if (bWrapped) {
            m_data.listSteps.append(_planSource(evidence.wrapper));
        }

        m_data.listSteps.append(_planLayer(m_original, 1));

        if (!bWrapped && (!bPacked || evidence.bElfUpx)) {
            if (m_options.bDecode) {
                m_data.listSteps.append(_makeStep(KIND_DECODE, 0, tr("The quick checks cannot see strings built on the stack or encoded data; this scan can.")));
                m_data.listSteps.last().sTitle = tr("Decode hidden strings");
            }

            m_data.listSteps.append(_makeStep(KIND_ANNOTATE, 0, tr("Brings the findings into a disassembler, where the program's code is actually read.")));
        }

        if (evidence.bElfUpx) {
            m_data.listSteps.append(_makeStep(KIND_SAVE, 0, tr("The result of all steps, under a clear name.")));
        }

        m_data.listSteps.append(_makeStep(KIND_REPORT, 0, tr("A record of what was found.")));
        m_sHeadline = evidence.bElfUpx ? tr("Linux program packed with UPX. The plan restores the original file (%1 steps).").arg(m_data.listSteps.count())
                      : bWrapped         ? _sourceHeadline(evidence.wrapper)
                      : bPacked          ? tr("Packed Linux program. Only UPX can be unpacked here.")
                                         : tr("Nothing to unpack.");
        return;
    }

    m_original.unpacker = HelperUnpacker::detect(sFileName);
    m_original.upx = HelperUpx::readPackHeader(sFileName);
    m_original.net = _probeNet(sFileName, evidence, listRecords);
    m_original.bDatabaseLoaded = true;
    m_data.current = m_original;
    m_bIsValid = true;

    if (m_original.net.bBundle) {
        // a native host with the application appended: extract it first; the .NET steps are planned for what comes out
        m_data.listSteps.append(_makeStep(KIND_NET_UNWRAP, 1,
                                          tr("DiE found a .NET single-file bundle: %1 file(s) appended to a small native host. The program itself is a .NET "
                                             "assembly among them%2.")
                                              .arg(m_original.net.nBundleFiles)
                                              .arg(m_original.net.sBundleMain.isEmpty() ? QString() : QString(" (%1)").arg(m_original.net.sBundleMain))));
        m_data.listSteps.append(_makeStep(KIND_REPORT, 0, tr("A record of what was done and what is left.")));
        m_sHeadline = tr(".NET single-file bundle (manifest %1, %2 files): the application and its libraries are stored inside a native host. The plan "
                         "extracts them, then plans the .NET steps for the application itself.")
                          .arg(m_original.net.sBundleVersion)
                          .arg(m_original.net.nBundleFiles);
        return;
    }

    if (evidence.bIsNET) {
        m_data.listSteps = _planNet(m_original, false);
        m_sHeadline = _netHeadline(m_original, false);
        return;
    }

    bool bPacked = _isPacked(m_original);
    const bool bWrapper = evidence.wrapper.isValid();
    const QList<STEP> listSource = bWrapper ? _planSource(evidence.wrapper) : QList<STEP>();

    if (bWrapper && !bPacked) {
        // the native code is the wrapper's own starter: the same in every such program, nothing to decode or clean there
        m_data.listSteps.append(listSource);

        if (!evidence.listPayloads.isEmpty()) {
            m_data.listSteps.append(_makeStep(KIND_PAYLOADS, 0, tr("%1 program(s) found inside the file.").arg(evidence.listPayloads.count())));
        }

        m_data.listSteps.append(_makeStep(KIND_REPORT, 0, tr("A record of what was done and what is left.")));
        m_sHeadline = _sourceHeadline(evidence.wrapper);
        return;
    }

    QList<STEP> listLayer;
    QString sProtector;

    if (bPacked) {
        listLayer = _planLayer(m_original, 1);
    }

    bool bCanUnpack = false;

    for (const STEP &step : listLayer) {
        bCanUnpack |= _isUnpackKind(step.kind);
    }

    m_data.listSteps = listLayer;

    m_data.listSteps = listSource + m_data.listSteps;  // the archive is read from the original file, packed starter or not

    if (bCanUnpack) {
        m_data.listSteps.append(_planCleanup(m_original, true));
    } else if (bPacked) {
        if (!evidence.listPayloads.isEmpty()) {
            m_data.listSteps.append(_makeStep(KIND_PAYLOADS, 0, tr("%1 program(s) found inside the file.").arg(evidence.listPayloads.count())));
        }

        m_data.listSteps.append(_makeStep(KIND_REPORT, 0, tr("A record of what was found and the manual guide.")));
    } else {
        m_data.listSteps.append(_planCleanup(m_original, false));
    }

    _updateCleanupTitles();

    _addInsideStep();

    // --- the one sentence on top of the plan
    qint32 nSteps = m_data.listSteps.count();
    QString sName = m_original.verdict.listNamedPackers.value(0);

    if (bCanUnpack) {
        if (!sName.isEmpty()) {
            m_sHeadline = tr("%1 detected. The plan below unpacks it and cleans the result (%2 steps; fallbacks only run if needed).").arg(sName).arg(nSteps);
        } else {
            const QString &sLike = m_original.evidence.sPackerOfSections;
            m_sHeadline = tr("Packed by %1 (%2). The plan tries to decompress and rebuild it (%3 steps).")
                              .arg(sLike.isEmpty() ? tr("an unknown packer") : tr("what looks like %1").arg(sLike))
                              .arg(HelperVerdict::certaintyToString(m_original.verdict.packing))
                              .arg(nSteps);
        }
    } else if (bPacked && _isProtector(m_original, &sProtector)) {
        m_sHeadline = tr("%1 is a protector: it cannot be removed by static analysis. The assistant writes a manual guide with this file's addresses.").arg(sProtector);
    } else if (nSteps > 0) {
        bool bLookOnly = true;

        for (const STEP &step : m_data.listSteps) {
            // the two decode follow-ups only write copies when the decode step finds something
            bLookOnly &= (step.kind == KIND_DECODE) || (step.kind == KIND_LIBRARIES) || (step.kind == KIND_ANNOTATE) || (step.kind == KIND_REPORT) ||
                         (step.kind == KIND_HIDDEN_IMPORTS) || (step.kind == KIND_READABLE) || (step.kind == KIND_INSIDE);
        }

        if (!evidence.listPayloads.isEmpty()) {
            m_sHeadline = tr("Nothing to unpack, but the file carries %1 program(s) inside it. The plan extracts them and looks for hidden strings and API hashes (%2 steps).")
                              .arg(evidence.listPayloads.count())
                              .arg(nSteps);
        } else
        m_sHeadline = bLookOnly ? tr("Nothing to unpack. The steps look for hidden strings and API hashes and name the known library code, "
                                     "so the program's own code stands out.")
                                : tr("Nothing to unpack. %1 step(s) apply to clean it up and document it.").arg(nSteps);
    } else {
        m_sHeadline = tr("Already clean: nothing to unpack or repair.");
    }

    m_data.mapLayerDone.clear();
}

void HelperAssistant::setOptions(const OPTIONS &options)
{
    bool bDecodeChanged = (options.bDecode != m_options.bDecode);
    m_options = options;

    if (isStarted() || !m_bIsValid) {
        _updateCleanupTitles();
        return;
    }

    if (bDecodeChanged) {
        // the decode steps decide whether there is a plan at all for a clean file: plan again from the same inputs
        STATE original = m_original;
        HelperHints hints = m_hints;
        start(original.sFileName, original.evidence, original.listRecords, options, hints);
        return;
    }

    _updateCleanupTitles();
}

void HelperAssistant::setWorkFolder(const QString &sFolder)
{
    m_sWorkFolder = sFolder;
}

// ---------------------------------------------------------------------------------------------------------------
// State

bool HelperAssistant::isValid() const
{
    return m_bIsValid;
}

bool HelperAssistant::isStarted() const
{
    for (const STEP &step : m_data.listSteps) {
        if (step.status != STEP_TODO) {
            return true;
        }
    }

    return false;
}

bool HelperAssistant::isFinished() const
{
    return m_bIsValid && hasWork() && (getNextIndex() == -1);
}

bool HelperAssistant::hasWork() const
{
    return !m_data.listSteps.isEmpty();
}

QList<HelperAssistant::STEP> HelperAssistant::getSteps() const
{
    return m_data.listSteps;
}

bool HelperAssistant::_hasStep(KIND kind) const
{
    return std::any_of(m_data.listSteps.cbegin(), m_data.listSteps.cend(), [kind](const STEP &step) { return step.kind == kind; });
}

bool HelperAssistant::isOptional(KIND kind)
{
    return (kind != KIND_CHECK) && (kind != KIND_SAVE) && (kind != KIND_REPORT);
}

bool HelperAssistant::isOff(const STEP &step) const
{
    return (step.status == STEP_TODO) && isOptional(step.kind) && m_options.stOff.contains(step.kind);
}

QString HelperAssistant::kindToId(KIND kind)
{
    switch (kind) {
        case KIND_REPAIR_UPX: return QString("repair-upx");
        case KIND_UNPACK_BUILTIN: return QString("unpack");
        case KIND_DECOMPRESS_REBUILD: return QString("decompress");
        case KIND_EXTERNAL_UPX: return QString("upx-tool");
        case KIND_CHECK: return QString("check");
        case KIND_MANUAL_GUIDE: return QString("guide");
        case KIND_IMPORTS: return QString("imports");
        case KIND_FLAGS: return QString("flags");
        case KIND_TLS: return QString("tls");
        case KIND_DECODE: return QString("strings");
        case KIND_NET_NAMES: return QString("net-names");
        case KIND_LIBRARIES: return QString("libraries");
        case KIND_NET_UNWRAP: return QString("net-files");
        case KIND_NET_RENAME: return QString("net-rename");
        case KIND_NET_DECOMPILE: return QString("net-source");
        case KIND_ANNOTATE: return QString("scripts");
        case KIND_NET_STRINGS: return QString("net-strings");
        case KIND_DECRYPT_STUB: return QString("decrypt");
        case KIND_HIDDEN_IMPORTS: return QString("hidden-imports");
        case KIND_PAYLOADS: return QString("payloads");
        case KIND_SOURCE: return QString("files");
        case KIND_PY_DECOMPILE: return QString("python-source");
        case KIND_INSIDE: return QString("inside");
        case KIND_READABLE: return QString("readable");
        case KIND_SAVE: return QString("save");
        case KIND_REPORT: return QString("report");
    }

    return QString();
}

QSet<HelperAssistant::KIND> HelperAssistant::kindsFromIds(const QStringList &listIds, QStringList *pListUnknown)
{
    QSet<KIND> stResult;

    for (const QString &sId : listIds) {
        bool bFound = false;

        for (qint32 i = KIND_REPAIR_UPX; i <= KIND_REPORT; i++) {
            if (isOptional((KIND)i) && (kindToId((KIND)i) == sId.trimmed())) {
                stResult.insert((KIND)i);
                bFound = true;
            }
        }

        if (!bFound && pListUnknown) {
            pListUnknown->append(sId.trimmed());
        }
    }

    return stResult;
}

QStringList HelperAssistant::kindsToIds(const QSet<KIND> &stKinds)
{
    QStringList listResult;

    for (KIND kind : stKinds) {
        listResult.append(kindToId(kind));
    }

    listResult.sort();

    return listResult;
}

qint32 HelperAssistant::getNextIndex() const
{
    for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
        if ((m_data.listSteps.at(i).status == STEP_TODO) && !isOff(m_data.listSteps.at(i))) {
            return i;
        }
    }

    return -1;
}

QString HelperAssistant::getHeadline() const
{
    return m_sHeadline;
}

QString HelperAssistant::getWorkFolder() const
{
    return m_sWorkFolder;
}

QString HelperAssistant::getOriginalFileName() const
{
    return m_original.sFileName;
}

QString HelperAssistant::getFinalFileName() const
{
    return m_data.sFinalFileName;
}

QString HelperAssistant::getReportFileName() const
{
    return m_data.sReportFileName;
}

QList<HelperAssistant::OUTPUT> HelperAssistant::getOutputs() const
{
    QList<OUTPUT> listResult;
    const QString sRunsSame = tr("yes, the same program");
    const QString sNotProgram = tr("not a program");
    QString sLastRuns = sRunsSame;  // of the newest program version: what the final file inherits

    for (const STEP &step : m_data.listSteps) {
        // a repair that could not unpack still leaves the repaired copy, for the next steps or `upx -d`
        const bool bOnlyRepaired = (step.kind == KIND_REPAIR_UPX) && (step.status != STEP_DONE);

        // (folders and the report are added at the end)
        if (((step.status != STEP_DONE) && !bOnlyRepaired) || step.sOutput.isEmpty() || (step.kind == KIND_REPORT) || (step.kind == KIND_NET_DECOMPILE) ||
            QFileInfo(step.sOutput).isDir()) {
            continue;
        }

        OUTPUT output = {};
        output.sPath = step.sOutput;

        switch (step.kind) {
            case KIND_REPAIR_UPX:
                output.sWhat = bOnlyRepaired ? tr("UPX header repaired (still packed)") : tr("UPX header repaired, then unpacked");
                output.sRuns = bOnlyRepaired ? tr("yes, still packed") : sRunsSame;
                break;
            case KIND_UNPACK_BUILTIN:
            case KIND_DECOMPRESS_REBUILD:
            case KIND_EXTERNAL_UPX:
            case KIND_DECRYPT_STUB:
                output.sWhat = (step.nLayer > 1) ? tr("unpacked, layer %1").arg(step.nLayer) : tr("unpacked");
                output.sRuns = sRunsSame;
                break;
            case KIND_IMPORTS:
            case KIND_FLAGS:
                output.sWhat = step.sTitle;
                output.sRuns = sRunsSame;
                break;
            case KIND_TLS:
                output.sWhat = step.sTitle;
                output.sRuns = tr("probably; may behave differently");
                break;
            case KIND_NET_RENAME:
                output.sWhat = tr("readable names");
                output.sRuns = tr("for reading; may not run if it looks up its own members by name");
                break;
            case KIND_NET_STRINGS:
                output.sWhat = tr("decrypted strings in place of the decryptor calls");
                output.sRuns = tr("probably; for reading");
                break;
            case KIND_HIDDEN_IMPORTS:
                output.sWhat = tr("hidden imports added to the import table");
                output.sRuns = sRunsSame;
                break;
            case KIND_READABLE:
                // a side file: the next versions are made from the program, not from this copy
                listResult.append({step.sOutput, tr("readable copy: decoded strings in place"), tr("no, for reading only (it would decode them again)")});
                continue;
            case KIND_NET_UNWRAP:
                output.sWhat = tr("the application's assembly, taken from the bundle");
                output.sRuns = tr("yes, with the files extracted next to it");
                break;
            case KIND_SAVE:
                output.sWhat = m_original.evidence.bIsElf ? tr("the final file: the newest version above") : tr("the final file: the newest version above, checksum fixed");
                output.sRuns = _isPacked(m_data.current) ? tr("yes, but still packed") : sLastRuns;
                break;
            case KIND_ANNOTATE:
                for (const QString &sScript : m_data.listAnnotationScripts) {
                    listResult.append({sScript, sScript.endsWith(".ghidra.py") ? tr("Ghidra script: names and comments") : tr("IDA script: names and comments"), sNotProgram});
                }
                continue;
            default:
                output.sWhat = step.sTitle;
                output.sRuns = QString();
                break;
        }

        // the final file carries every change before it: it inherits the strongest warning, not just the last one
        auto rank = [](const QString &sRuns) { return sRuns.contains(tr("may not run")) ? 2 : (sRuns.startsWith(tr("probably")) ? 1 : 0); };

        if (!output.sRuns.isEmpty() && (step.kind != KIND_SAVE) && (rank(output.sRuns) >= rank(sLastRuns))) {
            sLastRuns = output.sRuns;
        }

        listResult.append(output);
    }

    if (!m_data.sNetFilesFolder.isEmpty() && QFileInfo(m_data.sNetFilesFolder).isDir()) {
        listResult.append({m_data.sNetFilesFolder, tr("folder: the files the program carries"), tr("some are programs")});
    }

    if (!m_data.sWrapperFolder.isEmpty() && QFileInfo(m_data.sWrapperFolder).isDir()) {
        listResult.append({m_data.sWrapperFolder, tr("folder: the program's own files"), tr("no (made safe to look at)")});
    }

    if (!m_data.sPayloadFolder.isEmpty() && QFileInfo(m_data.sPayloadFolder).isDir()) {
        listResult.append({m_data.sPayloadFolder, tr("folder: hidden programs"), tr("no (named .bin on purpose)")});
    }

    if (!m_data.sPythonFolder.isEmpty()) {
        listResult.append({m_data.sPythonFolder, tr("folder: Python source (decompiled)"), tr("source code")});
    }

    if (!m_data.sInsideFolder.isEmpty()) {
        listResult.append({m_data.sInsideFolder, tr("folder: results for the programs inside"), QString()});
    }

    if (!m_data.sSourceFolder.isEmpty()) {
        listResult.append({m_data.sSourceFolder, tr("folder: C# project (decompiled)"), tr("source code")});
    }

    if (!m_data.sReportFileName.isEmpty()) {
        listResult.append({m_data.sReportFileName, tr("this report"), sNotProgram});
    }

    return listResult;
}

bool HelperAssistant::isStillPacked() const
{
    return _isPacked(m_data.current);
}

bool HelperAssistant::isUnpackable() const
{
    const HelperEvidence::RESULT &evidence = m_original.evidence;

    return m_bIsValid && (_isPacked(m_original) || evidence.wrapper.isValid() || !evidence.listPayloads.isEmpty() || m_original.net.bBundle || (m_original.net.nCostura > 0) ||
                          (m_original.net.nEmbeddedPe > 0));
}

const HelperAssistant::STATE &HelperAssistant::getOriginalState() const
{
    return m_original;
}

const HelperAssistant::STATE &HelperAssistant::getCurrentState() const
{
    return m_data.current;
}

QStringList HelperAssistant::getWhatsLeft() const
{
    return m_data.listWhatsLeft;
}

QStringList HelperAssistant::getManualGuide() const
{
    return m_data.listGuide;
}

QString HelperAssistant::kindToString(KIND kind)
{
    switch (kind) {
        case KIND_REPAIR_UPX: return tr("unpack");
        case KIND_UNPACK_BUILTIN: return tr("unpack");
        case KIND_DECOMPRESS_REBUILD: return tr("unpack");
        case KIND_EXTERNAL_UPX: return tr("unpack");
        case KIND_DECRYPT_STUB: return tr("unpack");
        case KIND_CHECK: return tr("check");
        case KIND_MANUAL_GUIDE: return tr("guide");
        case KIND_IMPORTS: return tr("clean-up");
        case KIND_FLAGS: return tr("clean-up");
        case KIND_TLS: return tr("clean-up");
        case KIND_DECODE: return tr("decode");
        case KIND_NET_NAMES: return tr("decode");
        case KIND_LIBRARIES: return tr("decode");
        case KIND_NET_UNWRAP: return tr("unpack");
        case KIND_NET_RENAME: return tr("clean-up");
        case KIND_NET_DECOMPILE: return tr("source");
        case KIND_ANNOTATE: return tr("source");
        case KIND_NET_STRINGS: return tr("clean-up");
        case KIND_HIDDEN_IMPORTS: return tr("clean-up");
        case KIND_READABLE: return tr("decode");
        case KIND_PY_DECOMPILE: return tr("source");
        case KIND_INSIDE: return tr("unpack");
        case KIND_PAYLOADS: return tr("extract");
        case KIND_SOURCE: return tr("source");
        case KIND_SAVE: return tr("save");
        case KIND_REPORT: return tr("report");
    }

    return QString();
}

QString HelperAssistant::statusToString(STATUS status)
{
    switch (status) {
        case STEP_TODO: return tr("to do");
        case STEP_DONE: return tr("done");
        case STEP_FAILED: return tr("failed");
        case STEP_SKIPPED: return tr("skipped");
    }

    return QString();
}

// ---------------------------------------------------------------------------------------------------------------
// Run

QString HelperAssistant::_newFileName(const QString &sSlug)
{
    m_data.nFileCounter++;
    QString sSuffix = QFileInfo(m_data.current.sFileName).suffix();

    // Linux programs often have none
    if (sSuffix.isEmpty() && !m_original.evidence.bIsElf) {
        sSuffix = m_original.evidence.bIsDll ? QString("dll") : QString("exe");
    }

    QString sFileName = QDir(m_sWorkFolder).filePath(QString("%1_%2").arg(m_data.nFileCounter, 2, 10, QChar('0')).arg(sSlug) + (sSuffix.isEmpty() ? QString() : QString(".") + sSuffix));
    QFile::remove(sFileName);

    return sFileName;
}

HelperAssistant::STATE HelperAssistant::_analyze(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct) const
{
    STATE result = {};
    result.sFileName = sFileName;
    result.evidence = HelperEvidence::analyze(sFileName);
    result.listRecords = HelperScan::scanFile(sFileName, m_options.scanOptions, pPdStruct, &result.bDatabaseLoaded);
    result.verdict = HelperVerdict::compute(result.evidence, result.listRecords);
    result.unpacker = HelperUnpacker::detect(sFileName);
    result.upx = HelperUpx::readPackHeader(sFileName);
    result.net = _probeNet(sFileName, result.evidence, result.listRecords);

    return result;
}

static void _setCurrentFile(HelperAssistant::STATE *pState, const QString &sFileName)
{
    // a quick refresh after a step wrote a file (no DiE scan: the "Check" step does that)
    pState->sFileName = sFileName;
    pState->evidence = HelperEvidence::analyze(sFileName);
    pState->listRecords.clear();
    pState->verdict = HelperVerdict::compute(pState->evidence, pState->listRecords);
    pState->unpacker = HelperUnpacker::detect(sFileName);
    pState->upx = HelperUpx::readPackHeader(sFileName);
    pState->net = pState->evidence.bIsNET ? HelperNetClean::probe(sFileName) : HelperNetClean::PROBE();
}

bool HelperAssistant::runNext(XBinary::PDSTRUCT *pPdStruct)
{
    if (!m_bIsValid || m_sWorkFolder.isEmpty()) {
        return false;
    }

    qint32 nIndex = getNextIndex();

    if (nIndex == -1) {
        return false;
    }

    RUNDATA snapshot = m_data;

    // what was switched off on the way here is settled now
    for (qint32 i = 0; i < nIndex; i++) {
        STEP &step = m_data.listSteps[i];

        if (isOff(step)) {
            step.status = STEP_SKIPPED;
            step.bMayBreak = false;
            step.sResult = tr("Switched off.");
        }
    }

    _runStep(nIndex, pPdStruct);

    if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
        // undo the half-done step completely; it stays pending
        m_data = snapshot;
        m_data.listSteps[nIndex].sResult = tr("Cancelled. Press \"Next step\" or the main button to run it again.");
        return false;
    }

    _addInsideStep();  // a step may have found an archive the plan did not know of

    // a skipped step changed nothing: it no longer "may break the program"
    if ((nIndex < m_data.listSteps.count()) && (m_data.listSteps.at(nIndex).status == STEP_SKIPPED)) {
        m_data.listSteps[nIndex].bMayBreak = false;
    }

    // the fallbacks of a layer that is unpacked now are not needed: mark them at once, so "next" is a step that runs
    for (STEP &step : m_data.listSteps) {
        if ((step.status == STEP_TODO) && _isUnpackKind(step.kind) && m_data.mapLayerDone.value(step.nLayer)) {
            step.status = STEP_SKIPPED;
            step.sResult = tr("Not needed: an earlier step already unpacked this layer.");
        }
    }

    // an unpack step whose layer a fallback unpacked did not fail the run: its method just did not apply to this
    // packer (no compressed data in an encrypted file, ...). Shown as not applied, with its reason and the step that did it.
    for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
        STEP &step = m_data.listSteps[i];

        if ((step.status != STEP_FAILED) || !_isUnpackKind(step.kind) || !m_data.mapLayerDone.value(step.nLayer)) {
            continue;
        }

        for (qint32 j = i + 1; j < m_data.listSteps.count(); j++) {
            const STEP &other = m_data.listSteps.at(j);

            if ((other.nLayer == step.nLayer) && _isUnpackKind(other.kind) && (other.status == STEP_DONE)) {
                step.status = STEP_SKIPPED;
                step.bMayBreak = false;
                QString sWhy = step.sResult;

                if ((sWhy.size() > 1) && sWhy.at(1).isLower()) {
                    sWhy[0] = sWhy.at(0).toLower();
                }

                step.sResult = tr("Did not apply: %1 %2 step %3 (%4) unpacked this layer.").arg(sWhy).arg(QChar(0x2192)).arg(j + 1).arg(other.sTitle);
                break;
            }
        }
    }

    return true;
}

void HelperAssistant::runAll(XBinary::PDSTRUCT *pPdStruct)
{
    qint32 nProgressIndex = XBinary::getFreeIndex(pPdStruct);
    XBinary::setPdStructInit(pPdStruct, nProgressIndex, m_data.listSteps.count());

    while (XBinary::isPdStructNotCanceled(pPdStruct)) {
        qint32 nIndex = getNextIndex();

        if (nIndex == -1) {
            break;
        }

        XBinary::setPdStructTotal(pPdStruct, nProgressIndex, m_data.listSteps.count());
        XBinary::setPdStructCurrent(pPdStruct, nProgressIndex, nIndex);
        XBinary::setPdStructStatus(pPdStruct, nProgressIndex, tr("Step %1 of %2: %3").arg(nIndex + 1).arg(m_data.listSteps.count()).arg(m_data.listSteps.at(nIndex).sTitle));

        if (!runNext(pPdStruct)) {
            break;
        }
    }

    XBinary::setPdStructFinished(pPdStruct, nProgressIndex);
}

void HelperAssistant::_runStep(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct)
{
    KIND kind = m_data.listSteps.at(nIndex).kind;

    switch (kind) {
        case KIND_REPAIR_UPX:
        case KIND_UNPACK_BUILTIN: _runUnpack(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_DECOMPRESS_REBUILD: _runDecompress(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_DECRYPT_STUB: _runDecryptStub(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_EXTERNAL_UPX: _runExternalUpx(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_CHECK: _runCheck(nIndex, pPdStruct); break;  // may insert steps
        case KIND_MANUAL_GUIDE: {
            // .NET: nothing left to explain when the cleaned copy hides nothing any more (names renamed, strings decrypted, no
            // packer, protector or named obfuscator)
            const STATE &current = m_data.current;
            bool bDecryptorsLeft = false;

            for (const HelperEvidence::INDICATOR &indicator : current.evidence.listIndicators) {
                bDecryptorsLeft |= (indicator.sId == QString("net_string_decryptors"));
            }

            if (current.evidence.bIsNET && !_isPacked(current) && !_isProtector(m_original, nullptr) && !_isProtector(current, nullptr) &&
                m_original.verdict.listNamedObfuscators.isEmpty() && (current.verdict.nObfuscationScore < 25) && !bDecryptorsLeft) {
                STEP &step = m_data.listSteps[nIndex];
                step.status = STEP_SKIPPED;
                step.sResult = tr("Not needed: the cleaned copy hides nothing any more.");
                break;
            }

            // the file to work on: the saved final file when there is one (same content as the newest step's)
            STATE guideState = m_data.current;

            if (!m_data.sFinalFileName.isEmpty()) {
                guideState.sFileName = m_data.sFinalFileName;
            }

            m_data.listGuide = _buildManualGuide(guideState);
            STEP &step = m_data.listSteps[nIndex];
            step.status = STEP_DONE;
            step.sResult = tr("%1 instructions written.").arg(m_data.listGuide.count());
            step.listLog = m_data.listGuide;
            break;
        }
        case KIND_IMPORTS:
        case KIND_FLAGS:
        case KIND_TLS: _runCleanup(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_DECODE: _runDecode(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_NET_NAMES: _runNetNames(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_LIBRARIES: _runLibraries(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_NET_UNWRAP: _runNetUnwrap(nIndex, pPdStruct); break;  // may re-plan
        case KIND_NET_RENAME: _runNetRename(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_NET_DECOMPILE: _runNetDecompile(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_ANNOTATE: _runAnnotate(&m_data.listSteps[nIndex]); break;
        case KIND_NET_STRINGS: _runNetStrings(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_HIDDEN_IMPORTS: _runHiddenImports(nIndex); break;  // may insert a Save step
        case KIND_READABLE: _runReadable(&m_data.listSteps[nIndex]); break;
        case KIND_PAYLOADS: _runPayloads(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_SOURCE: _runSource(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_PY_DECOMPILE: _runPyDecompile(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_INSIDE: _runInside(&m_data.listSteps[nIndex], pPdStruct); break;
        case KIND_SAVE: _runSave(&m_data.listSteps[nIndex]); break;
        case KIND_REPORT: _runReport(&m_data.listSteps[nIndex]); break;
    }
}

void HelperAssistant::_runUnpackElf(STEP *pStep)
{
    HelperElfUpx::RESULT result = {};
    QFile input(m_data.current.sFileName);
    const char *pData = input.open(QIODevice::ReadOnly) ? (const char *)input.map(0, input.size()) : nullptr;

    if (pData) {
        result = HelperElfUpx::unpack(pData, input.size());
    } else {
        result.sError = tr("Cannot open the file");
    }

    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    const QString sOutput = _newFileName(QString("unpacked"));
    QFile output(sOutput);

    if (!output.open(QIODevice::WriteOnly) || (output.write(result.baData) != result.baData.size()) || !output.flush()) {
        output.close();
        QFile::remove(sOutput);
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("Cannot write %1").arg(QFileInfo(sOutput).fileName());
        return;
    }

    output.close();
    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = !result.bComplete  ? tr("Unpacked, but the end of the file is missing (sections, symbols).")
                     : result.bVerified ? tr("Original file restored; UPX's checksum is right.")
                                        : tr("Unpacked; the checksum could not confirm it.");
    m_data.mapLayerDone[pStep->nLayer] = true;
    _setCurrentFile(&m_data.current, sOutput);
}

void HelperAssistant::_runUnpack(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    if (m_data.current.evidence.bIsElf) {
        _runUnpackElf(pStep);
        return;
    }

    bool bRepair = (pStep->kind == KIND_REPAIR_UPX);
    QString sInput = m_data.current.sFileName;
    QString sOutput = _newFileName(bRepair ? QString("repaired") : QString("unpacked"));

    HelperUnpacker::RESULT result = bRepair ? HelperUnpacker::repairUpx(sInput, sOutput, pPdStruct) : HelperUnpacker::unpack(sInput, sOutput, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess || !QFileInfo::exists(sOutput)) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError.isEmpty() ? tr("The unpacker produced no file.") : result.sError;
        QFile::remove(sOutput);
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    _setCurrentFile(&m_data.current, sOutput);

    if (result.bStillPacked) {
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("Header repaired, but the file is still packed; the next steps try the repaired copy.");
    } else {
        m_data.mapLayerDone[pStep->nLayer] = true;
        // the Helper's own decoder says what it restored
        pStep->sResult = !result.sSummary.isEmpty() ? result.sSummary + QString(".")
                                                    : tr("Unpacked: %1 (%2 bytes).").arg(QFileInfo(sOutput).fileName()).arg(QFileInfo(sOutput).size());

        if (bRepair) {
            pStep->sResult = tr("Header repaired, then unpacked: %1").arg(pStep->sResult);
        }
    }
}

void HelperAssistant::_runDecryptStub(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    QString sOutput = _newFileName(QString("decrypted"));
    HelperStubDecrypt::RESULT result = HelperStubDecrypt::decrypt(m_data.current.sFileName, sOutput, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        QFile::remove(sOutput);
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("Code decrypted (%1 over RVA 0x%2, 0x%3 bytes, the section read-only again); entry point set to the original one, RVA 0x%4%5.")
                         .arg(result.sTransform)
                         .arg(result.nRegionRVA, 0, 16)
                         .arg(result.nRegionSize, 0, 16)
                         .arg(result.nOepRVA, 0, 16)
                         .arg(result.bLoaderRemoved ? tr("; the packer's loader section removed") : QString());
    m_data.mapLayerDone[pStep->nLayer] = true;
    _setCurrentFile(&m_data.current, sOutput);
}

void HelperAssistant::_runHiddenImports(qint32 nIndex)
{
    STEP *pStep = &m_data.listSteps[nIndex];

    if (_isPacked(m_data.current)) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not done: the file is still packed.");
        return;
    }

    // what the decode step found (it ran on this version of the file)
    HelperApiHash::RESULT scan = {};
    scan.bIsValid = true;
    scan.listHits = m_data.annotate.listHashes;
    scan.listCallSites = m_data.annotate.listCallSites;

    if (scan.listHits.isEmpty() && scan.listCallSites.isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: the decode step found no API hashes and no GetProcAddress calls.");
        return;
    }

    QString sOutput = _newFileName(QString("hidden_imports"));
    HelperHiddenImports::RESULT result = HelperHiddenImports::write(m_data.current.sFileName, sOutput, scan);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        QFile::remove(sOutput);
        // nothing new to add is not a failure: every function it looks up is imported already
        pStep->status = result.listAdded.isEmpty() ? STEP_SKIPPED : STEP_FAILED;
        pStep->sResult = result.listAdded.isEmpty() ? tr("Not needed: every function it looks up at run time is imported already.") : result.sError;
        return;
    }

    QStringList listNames;

    for (const HelperHiddenImports::FUNCTION &function : result.listAdded) {
        listNames.append(QString("%1!%2").arg(function.sLibrary, function.sName));
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("%1 function(s) added to the import table: %2. The original imports and their addresses are unchanged.")
                         .arg(result.listAdded.count())
                         .arg(listNames.join(", "));
    _setCurrentFile(&m_data.current, sOutput);

    // a file that was not packed may have no Save step yet: the new version deserves its clear name
    bool bHasSave = false;
    qint32 nReport = m_data.listSteps.count();

    for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
        bHasSave |= (m_data.listSteps.at(i).kind == KIND_SAVE);

        if (m_data.listSteps.at(i).kind == KIND_REPORT) {
            nReport = i;
        }
    }

    if (!bHasSave) {
        m_data.listSteps.insert(nReport, _makeStep(KIND_SAVE, 0, tr("The copy with the hidden imports, under a clear name.")));
    }
}

void HelperAssistant::_runPayloads(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;

    if (state.evidence.listPayloads.isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: no hidden programs were found.");
        return;
    }

    QString sFolder = QDir(m_sWorkFolder).filePath(QString("%1.payloads").arg(QFileInfo(m_original.sFileName).completeBaseName()));

    if (QFileInfo(sFolder).isDir()) {
        QDir(sFolder).removeRecursively();  // this assistant's own output of an earlier try
    }

    HelperPayload::EXTRACT_RESULT result = HelperPayload::extract(state.sFileName, state.evidence.listPayloads, sFolder, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Programs hidden inside the file (extracted to %1)").arg(QDir::toNativeSeparators(sFolder));
    extra.listHeaders = {tr("File"), tr("Type"), tr("Found in"), tr("Offset"), tr("How it was stored"), tr("Size"), tr("SHA-256")};
    qint32 nEncoded = 0;

    for (const HelperPayload::EXTRACTED &file : result.listFiles) {
        extra.listRows.append({QFileInfo(file.sPath).fileName(), file.payload.sType, file.payload.sWhere, _hex(file.payload.nOffset), HelperPayload::methodToString(file.payload),
                               HelperFiles::sizeText(file.payload.nSize), file.sSha256});
        nEncoded += HelperPayload::isEncoded(file.payload) ? 1 : 0;
    }

    m_data.listDecoded.append(extra);
    m_data.sPayloadFolder = sFolder;

    if (!_hasStep(KIND_INSIDE)) {
        m_data.listWhatsLeft.append(tr("%1 program(s) were inside the file (%2 of them encoded). They are programs of their own: open each one from %3 in DiE and run the assistant on it.")
                                        .arg(result.listFiles.count())
                                        .arg(nEncoded)
                                        .arg(QFileInfo(sFolder).fileName()));
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sFolder;
    pStep->sResult = tr("Extracted %1 of %2 program(s) (%3 encoded) into %4.").arg(result.listFiles.count()).arg(state.evidence.listPayloads.count()).arg(nEncoded).arg(QFileInfo(sFolder).fileName());
}

void HelperAssistant::_runSource(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    // a packed Linux program can hide its archive until it is unpacked
    const STATE &source = m_original.evidence.wrapper.isValid() ? m_original : m_data.current;
    const HelperWrapper::PROBE wrapper = source.evidence.wrapper;
    QString sFolder = QDir(m_sWorkFolder).filePath(QString("%1.files").arg(QFileInfo(m_original.sFileName).completeBaseName()));

    if (QFileInfo(sFolder).isDir()) {
        QDir(sFolder).removeRecursively();  // this assistant's own output of an earlier try
    }

    HelperWrapper::EXTRACT_RESULT result = HelperWrapper::extract(source.sFileName, wrapper, sFolder, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    HelperReport::EXTRA extra = {};
    extra.sTitle = wrapper.bInstaller ? tr("Files the %1 installer carries (extracted to %2)").arg(wrapper.sName, QDir::toNativeSeparators(sFolder))
                                      : tr("Files of the %1 program (extracted to %2)").arg(wrapper.sLanguage, QDir::toNativeSeparators(sFolder));
    extra.listHeaders = {tr("File"), tr("What"), tr("Size")};
    QStringList listMain;

    for (const HelperWrapper::EXTRACTED &file : result.listFiles) {
        QString sRelative = QDir(sFolder).relativeFilePath(file.sPath);

        if (file.bMain) {
            listMain.append(sRelative);
            extra.listRows.prepend({sRelative, file.sWhat, HelperFiles::sizeText(file.nSize)});  // the program's own start first
        } else if (extra.listRows.count() < N_REPORT_NAMES) {
            extra.listRows.append({sRelative, file.sWhat, HelperFiles::sizeText(file.nSize)});
        }
    }

    m_data.listDecoded.append(extra);
    m_data.sWrapperFolder = sFolder;
    m_data.listByteCode = result.listByteCode;
    m_data.bFilesMissing = (result.nSkipped > 0);

    // scripts are source already, unless a part could not be read (AutoIt) or is compiled (.jsc)
    m_data.bSourceComplete = !listMain.isEmpty() && !result.nSkipped && (wrapper.format != HelperWrapper::FORMAT_PYINSTALLER);

    for (const HelperWrapper::EXTRACTED &file : result.listFiles) {
        if (file.bRead) {
            m_data.stRead.insert(QFileInfo(file.sPath).absoluteFilePath());
        }

        if (file.sPath.endsWith(".jsc", Qt::CaseInsensitive) || file.sPath.endsWith(".tokens", Qt::CaseInsensitive)) {
            m_data.bSourceComplete = false;
        }
    }

    if ((wrapper.format == HelperWrapper::FORMAT_PYINSTALLER) && !_hasStep(KIND_PY_DECOMPILE)) {
        m_data.listWhatsLeft.append(tr("The Python files are byte code (.pyc), not source text. The folder \"readable\" shows what they do, instruction by instruction; a Python "
                                       "decompiler can turn many of them back into source."));
    } else if (wrapper.format == HelperWrapper::FORMAT_NUITKA) {
        m_data.listWhatsLeft.append(tr("Nuitka compiled the Python code to native code: the outlines give names, arguments and texts, not the source. What a function does has to be read "
                                       "in a disassembler."));
    } else if (wrapper.format == HelperWrapper::FORMAT_INNO) {
        m_data.listWhatsLeft.append(tr("Inno Setup's own install script ([Code] section) is compiled and is not among the files; the program to look at is one of the "
                                       "installed files (most often under app)."));
    } else if (wrapper.format == HelperWrapper::FORMAT_NSIS) {
        m_data.listWhatsLeft.append(tr("The NSIS install script itself is not rebuilt as text; the program to look at is one of the installed files (most often under "
                                       "INSTDIR)."));
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sFolder;
    pStep->sResult = tr("Extracted %1 file(s) into %2.").arg(result.listFiles.count()).arg(QFileInfo(sFolder).fileName());

    if (!listMain.isEmpty()) {
        pStep->sResult += tr(" Start reading at %1.").arg(QStringList(listMain.mid(0, 3)).join(", "));
    }

    if (result.nSkipped) {
        pStep->sResult += tr(" %1 entr(y/ies) could not be read.").arg(result.nSkipped);
    }
}

void HelperAssistant::_runReadable(STEP *pStep)
{
    if (m_data.annotate.listStrings.isEmpty()) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: the decode step found no hidden strings.");
        return;
    }

    // a side file next to the numbered versions: <name>.readable.<ext>
    QFileInfo original(m_original.sFileName);
    QString sSuffix = original.suffix().isEmpty() ? QString() : (QString(".") + original.suffix());
    QString sOutput = QDir(m_sWorkFolder).filePath(original.completeBaseName() + QString(".readable") + sSuffix);
    HelperReadableCopy::RESULT result = HelperReadableCopy::write(m_data.current.sFileName, sOutput, m_data.annotate.listStrings);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        QFile::remove(sOutput);
        QString sWhy = result.sError;

        if (!sWhy.isEmpty()) {
            sWhy[0] = sWhy.at(0).toLower();
        }

        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not needed: %1.").arg(sWhy);
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("%1 decoded string(s) written in place in %2 (for reading only; the next steps keep working on the program).")
                         .arg(result.nWritten)
                         .arg(QFileInfo(sOutput).fileName());
}

void HelperAssistant::_runDecompress(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    QString sInput = m_data.current.sFileName;
    HelperDecompressor::RESULT scan = HelperDecompressor::scan(sInput, pPdStruct);
    pStep->listLog = scan.listLog.mid(0, 40);

    if (!scan.bIsValid) {
        pStep->status = STEP_FAILED;
        pStep->sResult = scan.sError;
        return;
    }

    // UPX: the stream whose size matches the pack header is the payload; otherwise the best-scored blob
    HelperUpx::PACKINFO packInfo = HelperUpx::readPackHeader(sInput);
    qint32 nChosen = -1;

    if (packInfo.bIsValid) {
        for (qint32 i = 0; i < scan.listBlobs.count(); i++) {
            if ((qint64)packInfo.nUncompressedSize == scan.listBlobs.at(i).baData.size()) {
                nChosen = i;
                break;
            }
        }
    }

    if (nChosen == -1) {
        for (qint32 i = 0; i < scan.listBlobs.count(); i++) {
            const HelperDecompressor::BLOB &candidate = scan.listBlobs.at(i);

            if (m_data.stUsedBlobs.contains(_blobKey(candidate))) {
                // the same data an earlier layer already decompressed: a leftover, not a new layer
                pStep->listLog.append(tr("Skipped %1 at %2: same data as an earlier layer").arg(HelperDecompressor::algoToString(candidate.algo), _hex(candidate.nOffset)));
                continue;
            }

            if ((candidate.nScore >= N_MIN_BLOB_SCORE) && (candidate.baData.size() >= N_MIN_BLOB_SIZE)) {
                nChosen = i;
                break;
            }
        }
    }

    if (nChosen == -1) {
        pStep->status = STEP_FAILED;
        pStep->sResult = scan.listBlobs.isEmpty() ? tr("No compressed data recognised (tried NRV2B/D/E, LZMA, aPLib, zlib, deflate, LZNT1). The data may be encrypted rather than compressed.")
                                                  : tr("Only weak candidates found (best score %1/100); none is reliable enough to build a file from.").arg(scan.listBlobs.first().nScore);
        return;
    }

    HelperDecompressor::BLOB blob = scan.listBlobs.at(nChosen);
    m_data.stUsedBlobs.insert(_blobKey(blob));
    QString sOutput = _newFileName(QString("rebuilt"));
    pStep->listLog.append(tr("Chosen: %1 at %2 -> %3 bytes (score %4) %5")
                              .arg(HelperDecompressor::algoToString(blob.algo), _hex(blob.nOffset))
                              .arg(blob.baData.size())
                              .arg(blob.nScore)
                              .arg(blob.sDetails));

    // only when the import table is missing: a complete one (e.g. restored by an outer UPX layer) must not be
    // replaced by a leftover loader table found in the packer's data
    bool bRebuildImports = HelperVerdict::isImportTableMissing(m_data.current.evidence);
    HelperUnpacker::RESULT result = HelperUnpacker::rebuildFromBlob(sInput, sOutput, blob, bRebuildImports, pPdStruct);
    pStep->listLog.append(result.listLog);

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        QFile::remove(sOutput);
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = result.sSummary + QString(".");
    m_data.mapLayerDone[pStep->nLayer] = true;
    _setCurrentFile(&m_data.current, sOutput);
}

void HelperAssistant::_runExternalUpx(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    if (!QFileInfo(m_options.sUpxPath).isFile()) {
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("upx.exe not found: %1 (Options -> Helper)").arg(QDir::toNativeSeparators(m_options.sUpxPath));
        return;
    }

    QString sOutput = _newFileName(QString("upx_d"));
    QString sCopy = sOutput + QString(".input.tmp");  // the tool only ever gets a copy
    QFile::remove(sCopy);

    if (!QFile::copy(m_data.current.sFileName, sCopy)) {
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("Cannot create a working copy in %1").arg(QDir::toNativeSeparators(m_sWorkFolder));
        return;
    }

    QStringList listArguments = {"-d", "-o", sOutput, sCopy};
    pStep->listLog.append(QString("%1 %2").arg(QDir::toNativeSeparators(m_options.sUpxPath), listArguments.join(' ')));

    QProcess process;
    process.setProcessChannelMode(QProcess::MergedChannels);
    process.start(m_options.sUpxPath, listArguments);
    qint32 nExitCode = -1;

    if (process.waitForStarted(10000)) {
        bool bCancelled = false;

        while (!process.waitForFinished(200)) {
            if (!XBinary::isPdStructNotCanceled(pPdStruct)) {
                process.kill();
                process.waitForFinished(2000);
                bCancelled = true;
                break;
            }
        }

        if (!bCancelled) {
            nExitCode = process.exitCode();
            pStep->listLog.append(QString::fromLocal8Bit(process.readAll()).trimmed().split('\n'));
        }
    } else {
        pStep->listLog.append(tr("Cannot start: %1").arg(process.errorString()));
    }

    QFile::remove(sCopy);

    if ((nExitCode != 0) || !QFileInfo::exists(sOutput)) {
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("upx -d failed (exit code %1).").arg(nExitCode);
        QFile::remove(sOutput);
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("Unpacked by upx -d: %1.").arg(QFileInfo(sOutput).fileName());
    m_data.mapLayerDone[pStep->nLayer] = true;
    _setCurrentFile(&m_data.current, sOutput);
}

void HelperAssistant::_runCheck(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct)
{
    qint32 nLayer = m_data.listSteps.at(nIndex).nLayer;
    STATE before = m_data.current;  // the layer's input when nothing worked; the unpacked file otherwise

    if (!m_data.mapLayerDone.value(nLayer)) {
        // the check itself worked: it found the file still packed (the failed unpack steps above say why)
        STEP &step = m_data.listSteps[nIndex];
        step.status = STEP_DONE;

        // nothing failed when nothing was tried
        const bool bTried = std::any_of(m_data.listSteps.cbegin(), m_data.listSteps.cbegin() + nIndex, [nLayer](const STEP &other) {
            return (other.nLayer == nLayer) && _isUnpackKind(other.kind) && (other.status != STEP_SKIPPED);
        });

        if (!bTried) {
            step.sResult = tr("Still packed: the unpack steps are switched off.");
            m_data.listWhatsLeft.append(tr("Layer %1 (%2) is still packed: the unpack steps are switched off.").arg(nLayer).arg(_protectedSummary(before)));
            _dropUnpackedOnlySteps(nIndex + 1);
            return;
        }

        step.sResult = tr("Still packed: no static method could unpack this layer.");

        if (before.evidence.bIsElf) {
            m_data.listWhatsLeft.append(tr("Layer %1 (%2) is still packed: static unpacking failed.").arg(nLayer).arg(_protectedSummary(before)));
            _dropUnpackedOnlySteps(nIndex + 1);
            return;
        }

        m_data.listWhatsLeft.append(tr("Layer %1 (%2) is still packed: static unpacking failed. Follow the manual guide.").arg(nLayer).arg(_protectedSummary(before)));
        m_data.listSteps.insert(nIndex + 1, _makeStep(KIND_MANUAL_GUIDE, nLayer, tr("Static unpacking failed for this layer.")));
        _dropUnpackedOnlySteps(nIndex + 2);
        return;
    }

    STATE result = _analyze(m_data.current.sFileName, pPdStruct);
    m_data.current = result;

    STEP &step = m_data.listSteps[nIndex];
    step.listLog.append(tr("File: %1").arg(QFileInfo(result.sFileName).fileName()));
    step.listLog.append(tr("Verdict: %1 (packing %2/100, obfuscation %3/100)").arg(result.verdict.sShort).arg(result.verdict.nPackingScore).arg(result.verdict.nObfuscationScore));

    for (const XScanEngine::SCANSTRUCT &record : result.listRecords) {
        if (!record.sName.isEmpty()) {
            step.listLog.append(tr("DiE: %1").arg(HelperVerdict::getRecordTitle(record)));
        }
    }

    if (!result.bDatabaseLoaded) {
        step.listLog.append(tr("The DiE database could not be loaded; the check used the Helper evidence only."));
    }

    if (_isPacked(result)) {
        // an inner layer's sections (hidden by the outer packer) are leftovers too once it is unpacked
        for (const HelperEvidence::SECTION &section : result.evidence.listSections) {
            m_data.stPackerSectionNames.insert(section.sName);
        }
    }

    if (!_isPacked(result)) {
        step.status = STEP_DONE;
        step.sResult = (result.verdict.nPackingScore < 25)
                           ? tr("No packer left: %1.").arg(result.verdict.sShort)
                           : tr("Unpacked: no packer is left, only weak signs, usually leftovers of the packer's own sections.");

        if (result.evidence.bIsElf && result.evidence.wrapper.isValid() && !m_original.evidence.wrapper.isValid()) {
            // the starter's own code is the same in every such program: its files are what matters
            for (qint32 i = m_data.listSteps.count() - 1; i > nIndex; i--) {
                if ((m_data.listSteps.at(i).kind == KIND_DECODE) || (m_data.listSteps.at(i).kind == KIND_ANNOTATE)) {
                    m_data.listSteps.removeAt(i);
                }
            }

            const QList<STEP> listSource = _planSource(result.evidence.wrapper);

            for (qint32 i = 0; i < listSource.count(); i++) {
                m_data.listSteps.insert(nIndex + 1 + i, listSource.at(i));  // (invalidates "step")
            }
        }

        return;
    }

    // still packed: progress = another packer name, or a clearly lower packing score than this layer's input
    bool bProgress = (result.verdict.listNamedPackers.join(", ") != step.sInputPackers) || (result.verdict.nPackingScore <= step.nInputScore - N_PROGRESS_SCORE);

    if (bProgress && (nLayer < N_MAX_LAYERS) && (!result.evidence.bIsElf || result.evidence.bElfUpx)) {
        step.status = STEP_DONE;
        step.sResult = tr("Another layer found inside: %1. Steps for it were added below.").arg(_protectedSummary(result));

        QList<STEP> listNew = _planLayer(result, nLayer + 1);  // ends with its own CHECK, or is a manual guide

        for (qint32 i = 0; i < listNew.count(); i++) {
            m_data.listSteps.insert(nIndex + 1 + i, listNew.at(i));  // (invalidates "step")
        }

        return;
    }

    step.status = STEP_DONE;
    step.sResult = bProgress ? tr("Still packed after %1 layers (%2).").arg(nLayer).arg(_protectedSummary(result))
                             : tr("Still looks packed (%1): unpacking made no visible progress.").arg(_protectedSummary(result));

    if (result.evidence.bIsElf) {
        m_data.listWhatsLeft.append(tr("The result still looks packed (%1).").arg(_protectedSummary(result)));
        _dropUnpackedOnlySteps(nIndex + 1);
        return;
    }

    m_data.listWhatsLeft.append(tr("The result still looks packed (%1). Follow the manual guide.").arg(_protectedSummary(result)));
    m_data.listSteps.insert(nIndex + 1, _makeStep(KIND_MANUAL_GUIDE, nLayer, tr("The automatic steps did not get a clean file.")));
    _dropUnpackedOnlySteps(nIndex + 2);
}

void HelperAssistant::_dropUnpackedOnlySteps(qint32 nFrom)
{
    // the file stays packed: clean-up, decoding, library names and scripts would only report "still packed" one by one;
    // Save stays when an earlier step wrote a new file (a repaired header: <name>.partial)
    bool bNewFile = (m_data.current.sFileName != m_original.sFileName);

    for (qint32 i = m_data.listSteps.count() - 1; i >= nFrom; i--) {
        const STEP &step = m_data.listSteps.at(i);

        if (step.status != STEP_TODO) {
            continue;
        }

        bool bUnpackedOnly = (step.kind == KIND_IMPORTS) || (step.kind == KIND_FLAGS) || (step.kind == KIND_TLS) || (step.kind == KIND_DECODE) ||
                             (step.kind == KIND_LIBRARIES) || (step.kind == KIND_ANNOTATE) || (step.kind == KIND_HIDDEN_IMPORTS) ||
                             (step.kind == KIND_READABLE) || ((step.kind == KIND_SAVE) && !bNewFile);

        if (bUnpackedOnly) {
            m_data.listSteps.removeAt(i);
        }
    }
}

void HelperAssistant::_runCleanup(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;

    if (_isPacked(state)) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not done: the file is still packed, and its unpacking code needs it as it is.");
        return;
    }

    QString sInput = state.sFileName;
    HelperPeSurgery::RESULT result = {};
    QString sOutput;

    if (pStep->kind == KIND_IMPORTS) {
        if (!HelperVerdict::isImportTableMissing(state.evidence)) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Not needed: the import table lists %1 functions from %2 %3.")
                                 .arg(state.evidence.nImportFunctions)
                                 .arg(state.evidence.nImportLibraries)
                                 .arg((state.evidence.nImportLibraries == 1) ? tr("library") : tr("libraries"));
            return;
        }

        sOutput = _newFileName(QString("imports"));
        HelperRebuild::RESULT rebuild = HelperRebuild::reconstructImports(sInput, sOutput, pPdStruct);
        result.bSuccess = rebuild.bSuccess;
        result.sError = rebuild.sError;
        result.listLog = rebuild.listLog;

        if (!rebuild.bSuccess) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Could not rebuild: %1").arg(rebuild.sError);
            pStep->listLog = rebuild.listLog;
            m_data.listWhatsLeft.append(tr("The import table is missing (%1 functions) and no leftover import data was found. To restore it by hand: inside a virtual machine, "
                                           "run the ORIGINAL file in x64dbg to its original entry point, then use Scylla (IAT Autosearch, Get Imports, Dump, Fix Dump).")
                                            .arg(state.evidence.nImportFunctions));
            QFile::remove(sOutput);
            return;
        }
    } else if (pStep->kind == KIND_FLAGS) {
        if (!_hasRwxSection(state.evidence)) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Not needed: no section is writable and executable.");
            return;
        }

        sOutput = _newFileName(QString("flags"));
        result = HelperPeSurgery::restoreSectionFlags(sInput, sOutput);

        if (!result.bSuccess) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = result.sError;
            pStep->listLog = result.listLog;
            QFile::remove(sOutput);
            return;
        }
    } else if (pStep->kind == KIND_TLS) {
        if (state.evidence.listTLSCallbacks.isEmpty()) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Not needed: the file has no TLS callbacks.");
            return;
        }

        if (!_tlsCallbacksMatter(state.evidence)) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Not needed: the %1 TLS callback(s) are the compiler's own; their code checks for no debugger.").arg(state.evidence.listTLSCallbacks.count());
            return;
        }

        if (m_options.tlsMode == TLS_LEAVE) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = tr("Left as is (your choice): %1 TLS callback(s) still run before the entry point.").arg(state.evidence.listTLSCallbacks.count());
            m_data.listWhatsLeft.append(tr("%1 TLS callback(s) were left in place; they run before the entry point (often anti-debug).").arg(state.evidence.listTLSCallbacks.count()));
            return;
        }

        sOutput = _newFileName((m_options.tlsMode == TLS_NEUTRALIZE) ? QString("tls_neutralized") : QString("tls_removed"));
        result = (m_options.tlsMode == TLS_NEUTRALIZE) ? HelperPeSurgery::neutralizeTlsCallbacks(sInput, sOutput) : HelperPeSurgery::removeTls(sInput, sOutput);

        if (!result.bSuccess) {
            pStep->status = STEP_FAILED;
            pStep->sResult = result.sError;
            pStep->listLog = result.listLog;
            QFile::remove(sOutput);
            return;
        }
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->listLog = result.listLog;
    pStep->sResult = result.listLog.isEmpty() ? tr("Done.") : result.listLog.value((result.listLog.count() > 1) ? 1 : 0);
    _setCurrentFile(&m_data.current, sOutput);
}

void HelperAssistant::_runDecode(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;

    if (_isPacked(state)) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not done: the file is still packed, so its strings are still compressed or encrypted.");
        return;
    }

    HelperStrings::RESULT strings = HelperStrings::recover(state.sFileName, pPdStruct);
    qint32 nStrings = 0;

    if (strings.bIsValid) {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Recovered strings");
        extra.listHeaders = {tr("Score"), tr("Method"), tr("Address"), tr("String")};

        for (const HelperStrings::RECORD &record : strings.listRecords) {
            if (extra.listRows.count() >= N_REPORT_STRINGS) {
                break;
            }

            extra.listRows.append({QString::number(record.nScore), record.sMethod, ((record.nAddress != (XADDR)-1) && record.nAddress) ? _hex(record.nAddress) : QString(), record.sString});
        }

        nStrings = strings.listRecords.count();
        m_data.nDecodedStrings = nStrings;
        m_data.annotate.listStrings = strings.listRecords;
        m_data.listDecoded.append(extra);
    } else {
        pStep->listLog.append(tr("Strings: %1").arg(strings.sError));
    }

    if (state.evidence.bIsElf) {
        pStep->status = strings.bIsValid ? STEP_DONE : STEP_FAILED;
        pStep->sResult = !strings.bIsValid ? strings.sError : nStrings ? tr("%1 hidden string(s) found; they are in the report.").arg(nStrings) : tr("No hidden strings found.");

        for (qint32 i = 0; (i < strings.listRecords.count()) && (i < 15); i++) {
            pStep->listLog.append(QString("%1: %2").arg(strings.listRecords.at(i).sMethod, strings.listRecords.at(i).sString));
        }

        return;
    }

    HelperApiHash::RESULT hashes = HelperApiHash::scan(state.sFileName, pPdStruct);
    qint32 nHashes = 0;
    qint32 nCallSites = 0;

    if (hashes.bIsValid) {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("API hashes and dynamic API calls");
        extra.listHeaders = {tr("Kind"), tr("Address"), tr("Value / callee"), tr("API / argument")};

        for (const HelperApiHash::HIT &hit : hashes.listHits) {
            extra.listRows.append({tr("hash (%1)").arg(hit.sAlgorithm), _hex(hit.nAddress ? hit.nAddress : hit.nOffset), QString("0x%1").arg(hit.nHash, 8, 16, QChar('0')),
                                   hit.sLibrary.isEmpty() ? hit.sFunction : QString("%1!%2").arg(hit.sLibrary, hit.sFunction)});
        }

        for (const HelperApiHash::CALLSITE &callSite : hashes.listCallSites) {
            extra.listRows.append({tr("call site"), _hex(callSite.nAddress), callSite.sCallee, callSite.sArgument});
        }

        nHashes = hashes.listHits.count();
        nCallSites = hashes.listCallSites.count();
        m_data.annotate.listHashes = hashes.listHits;
        m_data.annotate.listCallSites = hashes.listCallSites;

        QStringList listHashed;

        for (const HelperApiHash::HIT &hit : hashes.listHits) {
            if (!listHashed.contains(hit.sFunction)) {
                listHashed.append(hit.sFunction);
            }
        }

        m_data.listHashedApis = listHashed;

        if (!extra.listRows.isEmpty()) {
            m_data.listDecoded.append(extra);
        }

        if (!hashes.sError.isEmpty()) {
            pStep->listLog.append(tr("API hashes: %1").arg(hashes.sError));
        }
    } else {
        pStep->listLog.append(tr("API hashes: %1").arg(hashes.sError));
    }

    pStep->status = STEP_DONE;
    pStep->sResult = tr("%1 hidden string(s), %2 API hash(es), %3 dynamic API call(s) found; they are in the report.").arg(nStrings).arg(nHashes).arg(nCallSites);

    for (qint32 i = 0; (i < strings.listRecords.count()) && (i < 15); i++) {
        pStep->listLog.append(QString("%1: %2").arg(strings.listRecords.at(i).sMethod, strings.listRecords.at(i).sString));
    }
}

void HelperAssistant::_runNetNames(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;
    // names, markers and encrypted bodies as the obfuscator left them (after renaming, the copy has none to show: the
    // rename table lists old and new names); the text strings as they are now (decrypted, only the ones code loads)
    bool bRenamed = !m_data.sBeforeRename.isEmpty();
    HelperNetInfo::RESULT net = HelperNetInfo::analyze(bRenamed ? m_data.sBeforeRename : state.sFileName, pPdStruct);

    if (!net.bIsValid) {
        pStep->status = STEP_FAILED;
        pStep->sResult = net.sError;
        return;
    }

    if (bRenamed) {
        HelperNetInfo::RESULT current = HelperNetInfo::analyze(state.sFileName, pPdStruct);
        net.listUserStrings = current.bIsValid ? current.listUserStrings : QStringList();
    }

    qint32 nObfuscated = 0;
    HelperReport::EXTRA names = {};
    names.sTitle = tr("Scrambled .NET names and readable stand-ins");
    names.listHeaders = {tr("Kind"), tr("Scrambled name"), tr("Readable stand-in")};

    for (const HelperNetInfo::NAME &name : net.listNames) {
        if (name.bObfuscated) {
            nObfuscated++;

            if (!bRenamed && (names.listRows.count() < N_REPORT_NAMES)) {
                names.listRows.append({name.sKind, name.sOriginal, name.sAlias});
            }

            // after renaming, the rename step's table has the real new names; stand-ins here would be a second naming
            if (!bRenamed && (pStep->listLog.count() < 15)) {
                pStep->listLog.append(QString("%1 %2 -> %3").arg(name.sKind, name.sOriginal, name.sAlias));
            }
        }
    }

    if (!names.listRows.isEmpty()) {
        m_data.listDecoded.append(names);
    }

    // the packing signs of the probe (bundle, Costura, assemblies in resources, anti-tamper, invalid streams) join the markers
    for (const HelperNetClean::SIGN &sign : state.net.listSigns) {
        bool bKnown = false;

        for (const HelperNetInfo::MARKER &existing : net.listMarkers) {
            bKnown |= (existing.sName == sign.sName);  // both scans find Costura: once is enough
        }

        if (!bKnown) {
            HelperNetInfo::MARKER marker = {};
            marker.sName = sign.sName;
            marker.sDetails = sign.sDetails;
            net.listMarkers.append(marker);
        }
    }

    // with Costura.Fody, its loader is the module initializer and its compressed libraries are the "encrypted" resources
    if (state.net.nCostura > 0) {
        for (HelperNetInfo::MARKER &marker : net.listMarkers) {
            if (marker.sName.startsWith("Module initializer")) {
                marker.sDetails += tr(" (Costura.Fody's loader)");
            } else if (marker.sName.startsWith("Encrypted resources") && marker.sDetails.contains("costura.", Qt::CaseInsensitive)) {
                marker.sDetails += tr(" (Costura.Fody's compressed libraries)");
            }
        }
    }

    if (!net.listMarkers.isEmpty()) {
        HelperReport::EXTRA markers = {};
        markers.sTitle = tr("Obfuscator / protector / packing markers");
        markers.listHeaders = {tr("Marker"), tr("Evidence")};

        for (const HelperNetInfo::MARKER &marker : net.listMarkers) {
            markers.listRows.append({marker.sName, marker.sDetails});
            pStep->listLog.append(tr("Marker: %1 (%2)").arg(marker.sName, marker.sDetails));
        }

        m_data.listDecoded.append(markers);
    }

    if (!net.listTopEntropyMethods.isEmpty()) {
        HelperReport::EXTRA methods = {};
        methods.sTitle = tr("Method bodies with the highest entropy (encrypted ones stand out above ~7)");
        methods.listHeaders = {tr("Method"), tr("IL size"), tr("Entropy"), tr("File offset")};

        for (const HelperNetInfo::METHOD &method : net.listTopEntropyMethods) {
            methods.listRows.append({method.sName, QString::number(method.nSize), QString::number(method.dEntropy, 'f', 2), _hex(method.nOffset)});
        }

        m_data.listDecoded.append(methods);
    }

    // only the strings code still loads: after decryption the decryptors' old arguments (Base64 blobs...) stay in the heap unused
    qint32 nUnused = 0;
    bool bUsedValid = false;
    const QStringList listUsed = HelperCil::usedUserStrings(state.sFileName, &bUsedValid);

    if (bUsedValid) {
        QStringList listKept;

        for (const QString &sString : net.listUserStrings) {
            if (listUsed.contains(sString)) {
                listKept.append(sString);
            } else {
                nUnused++;
            }
        }

        net.listUserStrings = listKept;
    }

    if (!net.listUserStrings.isEmpty()) {
        HelperReport::EXTRA strings = {};
        strings.sTitle = nUnused ? tr("The program's own text strings (#US heap, %1 unused left out)").arg(nUnused)
                                 : tr("The program's own text strings (#US heap)");
        strings.listHeaders = {tr("String")};

        for (const QString &sString : net.listUserStrings) {
            if (strings.listRows.count() >= N_REPORT_STRINGS) {
                break;
            }

            strings.listRows.append({sString});
        }

        m_data.listDecoded.append(strings);
    }

    if ((nObfuscated > 0) && !bRenamed) {
        m_data.listWhatsLeft.append(tr("%1 .NET names are still scrambled in the file. Read the code in ILSpy with the readable "
                                       "stand-ins from the report.")
                                        .arg(nObfuscated));
    }

    pStep->status = STEP_DONE;
    pStep->sResult = tr("%1 scrambled name(s) of %2, %3 marker(s), %4 text string(s); listed in the report%5.")
                         .arg(nObfuscated)
                         .arg(net.listNames.count())
                         .arg(net.listMarkers.count())
                         .arg(net.listUserStrings.count())
                         .arg((nObfuscated > 0) ? (bRenamed ? tr(" (renamed in the copy)") : tr(" with readable stand-ins"))
                                                : QString());
}

void HelperAssistant::_runLibraries(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;

    if (_isPacked(state)) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not done: the file is still packed, so its code is still compressed or encrypted.");
        return;
    }

    HelperLibSigs::RESULT result = HelperLibSigs::identify(state.sFileName, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bIsValid) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = result.sError;
        return;
    }

    QStringList listLibraries;
    m_data.annotate.listLibraries = result.listMatches;

    if (!result.listLibraries.isEmpty()) {
        HelperReport::EXTRA libraries = {};
        libraries.sTitle = tr("Library code inside the file");
        libraries.listHeaders = {tr("Library"), tr("Functions recognised"), tr("Signature set")};

        for (const HelperLibSigs::LIBRARY &library : result.listLibraries) {
            QString sName = library.sDescription.isEmpty() ? library.sKey : library.sDescription;
            libraries.listRows.append({sName, QString::number(library.nFunctions), library.sKey});
            listLibraries.append(QString("%1 (%2)").arg(sName.section(';', 0, 0)).arg(library.nFunctions));
        }

        m_data.listDecoded.append(libraries);

        HelperReport::EXTRA functions = {};
        functions.sTitle = tr("Library functions");
        functions.listHeaders = {tr("Address"), tr("Name"), tr("Library"), tr("Size")};

        for (const HelperLibSigs::MATCH &match : result.listMatches) {
            functions.listRows.append({_hex(match.nAddress), match.sName, match.sLibrary, QString::number(match.nSize)});
        }

        m_data.listDecoded.append(functions);
    }

    pStep->status = STEP_DONE;

    if (result.listMatches.isEmpty()) {
        pStep->sResult = result.sAdvice.isEmpty() ? tr("No library function recognised (%1 signature(s) tried).").arg(result.nSignatures) : result.sAdvice;
    } else {
        pStep->sResult = tr("%1 library function(s) named: %2. Built with %3.")
                             .arg(result.listMatches.count())
                             .arg(listLibraries.join(", "))
                             .arg(result.listToolchains.isEmpty() ? tr("an unknown toolchain") : HelperLibSigs::toolchainsToString(result.listToolchains));

        if (!result.sAdvice.isEmpty()) {
            pStep->sResult += QString(" ") + result.sAdvice;
        }
    }
}

void HelperAssistant::_runAnnotate(STEP *pStep)
{
    const STATE &state = m_data.current;

    if (_isPacked(state)) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Not done: the file is still packed, so names and comments would point into compressed or encrypted data.");
        return;
    }

    HelperAnnotate::INPUT input = m_data.annotate;
    QString sError;

    if (!HelperAnnotate::readHeader(state.sFileName, &input, &sError)) {
        pStep->status = STEP_FAILED;
        pStep->sResult = sError;
        return;
    }

    // a TLS step stopped the callbacks, but their code is still where the original had it (same layout when it was not packed)
    if (input.listTlsRVAs.isEmpty() && !_isPacked(m_original) && (m_original.evidence.nImageBase == input.nImageBase)) {
        for (XADDR nAddress : m_original.evidence.listTLSCallbacks) {
            if (nAddress > input.nImageBase) {
                input.listStoppedTlsRVAs.append((quint32)(nAddress - input.nImageBase));
            }
        }
    }

    HelperAnnotate::RESULT result = HelperAnnotate::write(input, m_sWorkFolder, QFileInfo(m_original.sFileName).completeBaseName());
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        bool bNothing = (result.nLabels + result.nComments) == 0;
        pStep->status = bNothing ? STEP_SKIPPED : STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    m_data.listAnnotationScripts = {result.sGhidraScript, result.sIdaScript};
    pStep->status = STEP_DONE;
    pStep->sOutput = result.sGhidraScript;
    pStep->sResult = tr("%1 name(s) and %2 comment(s) in %3 and %4. Open the result file in Ghidra or IDA and run the script.")
                         .arg(result.nLabels)
                         .arg(result.nComments)
                         .arg(QFileInfo(result.sGhidraScript).fileName(), QFileInfo(result.sIdaScript).fileName());

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Ghidra / IDA scripts");
    extra.listHeaders = {tr("Script"), tr("How to run it")};
    extra.listRows.append({QDir::toNativeSeparators(result.sGhidraScript), tr("Ghidra: open the result file, let the analysis finish, then run the script from the Script Manager.")});
    extra.listRows.append({QDir::toNativeSeparators(result.sIdaScript), tr("IDA 7.4 or newer: open the result file, then File -> Script file.")});
    m_data.listDecoded.append(extra);
}

void HelperAssistant::_runNetUnwrap(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE state = m_data.current;
    QString sFolder = QDir(m_sWorkFolder).filePath(QString("%1.files").arg(QFileInfo(state.sFileName).completeBaseName()));

    // the folder is this assistant's own output: files of an earlier run go, so the list matches what is there
    if (QFileInfo(sFolder).isDir()) {
        QDir(sFolder).removeRecursively();
    }

    HelperNetClean::UNWRAP_RESULT result = HelperNetClean::unwrap(state.sFileName, sFolder, pPdStruct);
    STEP step = m_data.listSteps.at(nIndex);
    step.listLog = result.listLog;

    if (!result.bSuccess) {
        step.status = STEP_FAILED;
        step.sResult = result.sError;
        m_data.listSteps[nIndex] = step;
        return;
    }

    m_data.sNetFilesFolder = sFolder;

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Files the program carries (extracted to %1)").arg(QDir::toNativeSeparators(sFolder));
    extra.listHeaders = {tr("File"), tr("What"), tr("Size"), tr("PE file")};
    qint32 nPe = 0;

    for (const HelperNetClean::EXTRACTED &file : result.listFiles) {
        extra.listRows.append({QDir::toNativeSeparators(QDir(sFolder).relativeFilePath(file.sPath)), file.sWhat, HelperFiles::sizeText(file.nSize), file.bAssembly ? tr("yes") : QString()});
        nPe += file.bAssembly ? 1 : 0;
        step.listLog.append(QString("%1 (%2, %3)").arg(QDir(sFolder).relativeFilePath(file.sPath), file.sWhat, HelperFiles::sizeText(file.nSize)));
    }

    m_data.listDecoded.append(extra);
    step.status = STEP_DONE;

    if (!state.net.bBundle) {
        step.sOutput = sFolder;
        step.sResult = tr("Extracted %1 file(s) (%2 PE file(s)) into %3. The program itself is unchanged.").arg(result.listFiles.count()).arg(nPe).arg(QFileInfo(sFolder).fileName());

        if ((state.net.nCostura > 0) && state.verdict.listNamedPackers.isEmpty() && (state.verdict.nPackingScore >= 50)) {
            step.listLog.append(tr("DiE's packing score (%1/100) comes from the libraries Costura.Fody stores compressed; they are extracted now, and the program's own code is not packed.").arg(state.verdict.nPackingScore));
        }

        if ((state.net.nEmbeddedPe > 0) && !_hasStep(KIND_INSIDE)) {
            m_data.listWhatsLeft.append(tr("The program loads %1 PE file(s) from its resources at run time; they were extracted to %2. They are programs of their own: "
                                           "open each in DiE and run the assistant on it.")
                                            .arg(state.net.nEmbeddedPe)
                                            .arg(QDir::toNativeSeparators(sFolder)));
        }

        m_data.listSteps[nIndex] = step;
        return;
    }

    if (result.sMainAssembly.isEmpty()) {
        step.sOutput = sFolder;
        step.sResult = tr("Extracted %1 file(s) into %2, but the application's own assembly was not recognised among them: open the .dll files in DiE.")
                           .arg(result.listFiles.count())
                           .arg(QFileInfo(sFolder).fileName());
        m_data.listWhatsLeft.append(step.sResult);
        m_data.listSteps[nIndex] = step;
        return;
    }

    // the bundle's application is the file to work on now (a full scan: obfuscators are named by DiE's signatures)
    step.sOutput = result.sMainAssembly;
    step.sResult = tr("Extracted %1 file(s) (%2 PE file(s)); the application is %3. The next steps work on it.")
                       .arg(result.listFiles.count())
                       .arg(nPe)
                       .arg(QFileInfo(result.sMainAssembly).fileName());
    m_data.mapLayerDone.insert(step.nLayer, true);
    m_data.stRead.insert(QFileInfo(result.sMainAssembly).absoluteFilePath());
    m_data.current = _analyze(result.sMainAssembly, pPdStruct);

    if (!m_data.current.evidence.bIsNET) {
        step.sResult += tr(" It is not a .NET assembly, so no .NET step follows.");
    }

    // the steps planned for the bundle make way for the steps for its application
    m_data.listSteps[nIndex] = step;

    while ((m_data.listSteps.count() > nIndex + 1) && (m_data.listSteps.last().status == STEP_TODO)) {
        m_data.listSteps.removeLast();
    }

    QList<STEP> listNext = m_data.current.evidence.bIsNET ? _planNet(m_data.current, true) : QList<STEP>();

    if (listNext.isEmpty()) {
        listNext.append(_makeStep(KIND_SAVE, 0, tr("The application's assembly from the bundle, under a clear name.")));
        listNext.append(_makeStep(KIND_REPORT, 0, tr("A record of what was done and what is left.")));
    }

    m_data.listSteps.append(listNext);
    _updateCleanupTitles();
}

void HelperAssistant::_runNetRename(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;
    QString sOutput = _newFileName("renamed");
    HelperNetClean::RENAME_RESULT result = HelperNetClean::rename(state.sFileName, sOutput, pPdStruct);

    if (result.bSuccess) {
        m_data.sBeforeRename = state.sFileName;  // the names step reports the names as the obfuscator left them
    }
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = (result.nTotal == 0) && result.sError.startsWith(tr("No scrambled")) ? STEP_SKIPPED : STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Scrambled .NET names and their new names");
    extra.listHeaders = {tr("Kind"), tr("Scrambled name"), tr("New name")};

    for (const HelperNetClean::RENAMED &renamed : result.listRenamed) {
        extra.listRows.append({renamed.sKind, renamed.sOld, renamed.sNew});
    }

    m_data.listDecoded.append(extra);

    QStringList listCounts;

    for (const QPair<QString, qint32> &count : result.listCounts) {
        if (count.second) {
            listCounts.append(QString("%1 %2").arg(count.second).arg(count.first));
        }
    }

    _setCurrentFile(&m_data.current, sOutput);
    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("Renamed %1 name(s) (%2). Written to %3.").arg(result.nTotal).arg(listCounts.join(", ")).arg(QFileInfo(sOutput).fileName());
    m_data.listWhatsLeft.append(tr("The renamed copy is for reading: if the program looks up its own members by name at run time (reflection, serialization), "
                                   "the copy may not run. The original is unchanged."));
}

void HelperAssistant::_runNetStrings(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;
    QString sOutput = _newFileName("strings");
    HelperCil::RESULT result = HelperCil::decryptStrings(state.sFileName, sOutput, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.listFailed.isEmpty()) {
        m_data.listWhatsLeft.append(tr("%1 encrypted string(s) could not be worked out statically and stay as decryptor calls.")
                                        .arg(result.nFailed));

        HelperReport::EXTRA failed = {};
        failed.sTitle = tr(".NET decryptor calls left as they were");
        failed.listHeaders = {tr("Where and why")};

        for (const QString &sFailed : result.listFailed) {
            failed.listRows.append({sFailed});
        }

        m_data.listDecoded.append(failed);
    }

    if (!result.bSuccess) {
        QFile::remove(sOutput);
        // nothing to decrypt is a finding, not a failure
        pStep->status = (result.nCandidates == 0) ? STEP_SKIPPED : STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("Decrypted .NET strings");
    extra.listHeaders = {tr("Method"), tr("IL offset"), tr("Decryptor"), tr("Text")};

    for (const HelperCil::SITE &site : result.listSites) {
        extra.listRows.append({site.sMethod, QString("IL_%1").arg(site.nOffset, 4, 16, QChar('0')), site.sDecryptor, site.sText});
    }

    m_data.listDecoded.append(extra);
    _setCurrentFile(&m_data.current, sOutput);
    pStep->status = STEP_DONE;
    pStep->sOutput = sOutput;
    pStep->sResult = tr("%1 string(s) decrypted and written in place of their decryptor calls%2. Written to %3.")
                         .arg(result.listSites.count())
                         .arg(result.nFailed ? tr("; %1 call(s) left as they were").arg(result.nFailed) : QString())
                         .arg(QFileInfo(sOutput).fileName());
}

void HelperAssistant::_runNetDecompile(STEP *pStep, XBinary::PDSTRUCT *pPdStruct)
{
    const STATE &state = m_data.current;
    QString sFolder = QDir(m_sWorkFolder).filePath(QString("%1.src").arg(QFileInfo(m_original.sFileName).completeBaseName()));

    // this assistant's own output folder: an earlier run's project goes, so files of both never mix
    if (QFileInfo(sFolder).isDir()) {
        QDir(sFolder).removeRecursively();
    }

    // where the decompiler finds the program's dependencies: the extracted files and the original's folder
    QStringList listReferences;

    if (!m_data.sNetFilesFolder.isEmpty()) {
        listReferences.append(m_data.sNetFilesFolder);
        listReferences.append(QDir(m_data.sNetFilesFolder).filePath("assemblies"));
    }

    listReferences.append(QFileInfo(m_original.sFileName).absolutePath());

    HelperNetClean::DECOMPILE_RESULT result = HelperNetClean::decompile(state.sFileName, sFolder, listReferences, pPdStruct);
    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        if (HelperNetClean::findIlSpyCmd().isEmpty()) {
            pStep->status = STEP_SKIPPED;
            pStep->sResult = result.sError;
            m_data.listWhatsLeft.append(tr("No C# source was written: %1").arg(result.sError));
        } else {
            pStep->status = STEP_FAILED;
            pStep->sResult = result.sError;
            m_data.listWhatsLeft.append(tr("ILSpy's command-line tool could not decompile the file (%1). The ILSpy window may still show most of the code.").arg(result.sError));
        }

        return;
    }

    m_data.sSourceFolder = sFolder;

    HelperReport::EXTRA extra = {};
    extra.sTitle = tr("C# source written by ILSpy (%1)").arg(QDir::toNativeSeparators(sFolder));
    extra.listHeaders = {tr("File")};

    if (!result.sProject.isEmpty()) {
        extra.listRows.append({tr("%1 (project: open it in Visual Studio or any editor)").arg(QDir(sFolder).relativeFilePath(result.sProject))});
    }

    for (const QString &sFile : result.listFiles) {
        extra.listRows.append({sFile});
    }

    m_data.listDecoded.append(extra);

    pStep->status = STEP_DONE;
    pStep->sOutput = sFolder;
    pStep->sResult = tr("%1 C# file(s), %2 lines, in %3.").arg(result.nFiles).arg(result.nLines).arg(QFileInfo(sFolder).fileName());

    if (state.evidence.nNetObfuscatedNames > 0) {
        pStep->sResult += tr(" %1 names were still scrambled in the decompiled file.").arg(state.evidence.nNetObfuscatedNames);
    }
}

void HelperAssistant::_runSave(STEP *pStep)
{
    if (m_data.current.sFileName == m_original.sFileName) {
        pStep->status = STEP_SKIPPED;
        pStep->sResult = tr("Nothing was changed, so there is no new file.");
        return;
    }

    QFileInfo fileInfo(m_original.sFileName);
    bool bPacked = _isPacked(m_data.current);
    QString sCurrentSuffix = QFileInfo(m_data.current.sFileName).suffix();
    QString sSuffix = sCurrentSuffix.isEmpty() ? QString() : QString(".") + sCurrentSuffix;
    QString sFinal = QDir(m_sWorkFolder).filePath(QString("%1.%2%3").arg(fileInfo.completeBaseName(), bPacked ? QString("partial") : QString("clean"), sSuffix));

    HelperPeSurgery::RESULT result = {};

    if (m_data.current.evidence.bIsElf) {
        QFile::remove(sFinal);  // this assistant's own output of an earlier try
        result.bSuccess = QFile::copy(m_data.current.sFileName, sFinal);
        result.sError = result.bSuccess ? QString() : tr("Cannot write %1").arg(QFileInfo(sFinal).fileName());
    } else {
        result = HelperPeSurgery::fixChecksum(m_data.current.sFileName, sFinal);
    }

    pStep->listLog = result.listLog;

    if (!result.bSuccess) {
        pStep->status = STEP_FAILED;
        pStep->sResult = result.sError;
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sFinal;
    pStep->sResult = bPacked ? tr("Saved %1 (partly unpacked: still packed).").arg(QFileInfo(sFinal).fileName()) : tr("Saved %1.").arg(QFileInfo(sFinal).fileName());
    m_data.sFinalFileName = sFinal;

    // the final verdict comes from a full scan of the saved file
    m_data.current = _analyze(sFinal, nullptr);
}

void HelperAssistant::_addRemainingClues()
{
    // "What is left" must also name what the steps did not touch: anti-analysis and obfuscation clues that are
    // still in the final file (the decoders only write the report, they do not change code)
    const STATE &state = m_data.current;

    if (_isPacked(state)) {
        if (state.evidence.bIsElf && state.verdict.listNamedPackers.join(' ').contains("UPX", Qt::CaseInsensitive)) {
            m_data.listWhatsLeft.append(tr("UPX's own \"upx -d\" also unpacks Linux programs: run it on a copy, then open the copy here."));
        }

        return;  // the manual guide covers a still-packed file
    }

    // a lone low-severity clue (IsDebuggerPresent, which every MSVC runtime imports) is normal, not something "left"
    bool bRealAntiAnalysis = false;

    for (const HelperEvidence::INDICATOR &indicator : state.evidence.listIndicators) {
        bRealAntiAnalysis |= (indicator.category == HelperEvidence::CATEGORY_ANTIANALYSIS) && (indicator.severity >= HelperEvidence::SEVERITY_MEDIUM) &&
                             (indicator.sId != QString("tls_callbacks"));
    }

    for (const HelperEvidence::INDICATOR &indicator : state.evidence.listIndicators) {
        bool bAnti = (indicator.category == HelperEvidence::CATEGORY_ANTIANALYSIS) && (bRealAntiAnalysis || (indicator.severity >= HelperEvidence::SEVERITY_MEDIUM));
        bool bObfuscation = (indicator.category == HelperEvidence::CATEGORY_OBFUSCATION) && (indicator.severity >= HelperEvidence::SEVERITY_MEDIUM);

        // Costura.Fody's compressed libraries explain high-entropy .NET data; they were extracted
        bool bCostura = (state.net.nCostura > 0) && (indicator.sId == QString("net_high_entropy"));

        if ((!bAnti && !bObfuscation) || bCostura || (indicator.sId == QString("tls_callbacks")) || (indicator.sId == QString("net_obfuscated_names")) ||
            ((indicator.sId == QString("hidden_program")) && !m_data.sPayloadFolder.isEmpty())) {
            continue;  // TLS, .NET names and extracted programs have their own steps and messages
        }

        QString sAdvice;

        if ((indicator.sId == QString("antidebug_imports")) || (indicator.sId == QString("antidebug_code"))) {
            sAdvice = state.evidence.bIsElf ? tr("The program can still detect a debugger; the checks are in its code.")
                                            : tr("The program can still detect a debugger; the checks are in its code. When debugging it (in a VM), ScyllaHide hides the debugger.");
        } else if (indicator.sId == QString("hidden_functions")) {
            sAdvice = tr("The API hashes table and the Ghidra script show the names that were found.");
        } else if (indicator.sId == QString("antivm_code")) {
            sAdvice = tr("The program can still tell that it runs in a virtual machine; in one it may behave differently or do nothing.");
        } else if (indicator.sId == QString("analysis_tools")) {
            sAdvice = tr("The program still looks for analysis tools by name; renamed copies of the tools are not found.");
        } else if (indicator.sId == QString("timing_checks")) {
            sAdvice = tr("Timing checks can still notice single-stepping; prefer breakpoints over stepping through them.");
        } else if (indicator.sId == QString("dynamic_api_resolution")) {
            sAdvice = tr("Some functions are still looked up at run time; the report's \"dynamic API calls\" table shows the names that could be recovered.");
        } else {
            sAdvice = tr("Still present in the file.");
        }

        QString sItem = tr("%1 (%2): %3").arg(indicator.sTitle, indicator.sDetails, sAdvice);

        if (!m_data.listWhatsLeft.contains(sItem)) {
            m_data.listWhatsLeft.append(sItem);
        }
    }

    // after unpacking, the packer's own sections stay (their data is not part of the program; the rebuilt imports live in .idata)
    // only names that were in the packed file already, or that the rebuild gave the rest of a packer block (.udata,
    // .udata1...): a section of the program's own with an unusual name is not a leftover
    if (_isPacked(m_original) && (state.sFileName != m_original.sFileName)) {
        QSet<QString> stPackedNames = m_data.stPackerSectionNames;  // inner layers'

        for (const HelperEvidence::SECTION &section : m_original.evidence.listSections) {
            stPackedNames.insert(section.sName);
        }

        QStringList listLeftovers;

        for (const HelperEvidence::SECTION &section : state.evidence.listSections) {
            if (section.bIsUnusualName && (stPackedNames.contains(section.sName) || section.sName.startsWith(".udata")) && !listLeftovers.contains(section.sName)) {
                listLeftovers.append(section.sName);
            }
        }

        if (!listLeftovers.isEmpty()) {
            m_data.listWhatsLeft.append(tr("Sections left over from the packer are still in the file (%1); the unpacked program does not use them.")
                                            .arg(listLeftovers.join(", ")));
        }
    }

    if (!m_data.listHashedApis.isEmpty()) {
        m_data.listWhatsLeft.append(tr("%1 Windows function(s) are found by hash at run time (%2): they do not appear in the import table, so other "
                                       "tools will not show them. The report names them.")
                                        .arg(m_data.listHashedApis.count())
                                        .arg(QStringList(m_data.listHashedApis.mid(0, 8)).join(", ")));
    }

    if (m_data.nDecodedStrings > 0) {
        m_data.listWhatsLeft.append(tr("%1 hidden string(s) were recovered for the report, but they stay hidden inside the file (built on the stack "
                                       "or encoded): the program still rebuilds them itself when it runs.")
                                        .arg(m_data.nDecodedStrings));
    }
}

void HelperAssistant::_runReport(STEP *pStep)
{
    _addRemainingClues();

    if (m_nDepth > 0) {
        pStep->status = STEP_DONE;
        pStep->sResult = tr("Part of the main report.");
        return;
    }

    QList<HelperReport::EXTRA> listExtras;

    {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Result");
        extra.listHeaders = {tr("File"), tr("Before"), tr("Result"), tr("Folder")};
        extra.listRows.append({QFileInfo(m_original.sFileName).fileName(), m_original.verdict.sShort, getOutcomeText(), QString()});

        for (const INSIDE &inside : m_data.listInside) {
            extra.listRows.append({tr("inside: %1").arg(inside.sName), inside.sBefore, inside.sOutcome,
                                   inside.sFolder.isEmpty() ? QString() : QDir::toNativeSeparators(QDir(m_sWorkFolder).relativeFilePath(inside.sFolder))});
        }

        listExtras.append(extra);
    }

    {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Unpack Assistant: steps");
        extra.listHeaders = {tr("#"), tr("Step"), tr("Status"), tr("Result"), tr("Why")};

        for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
            const STEP &step = m_data.listSteps.at(i);
            QString sTitle = step.sTitle + (step.bMayBreak ? tr(" [may break the program]") : QString());
            QString sStatus = (step.kind == KIND_REPORT) ? tr("done") : statusToString(step.status);
            QString sResult = (step.kind == KIND_REPORT) ? tr("This report.") : step.sResult;
            extra.listRows.append({QString::number(i + 1), sTitle, sStatus, sResult, step.sWhy});
        }

        listExtras.append(extra);
    }

    {
        const STATE &before = m_original;
        const STATE &after = m_data.current;

        auto describe = [](const STATE &state, qint32 nField) -> QString {
            const HelperEvidence::RESULT &evidence = state.evidence;

            switch (nField) {
                case 0: return QFileInfo(state.sFileName).fileName();
                case 1: return state.verdict.sShort;
                case 2: return QString::number(state.verdict.nPackingScore);
                case 3: return QString::number(state.verdict.nObfuscationScore);
                case 4: {
                    QStringList listNames;

                    for (const HelperEvidence::SECTION &section : evidence.listSections) {
                        if (section.nIndex >= 0) {
                            listNames.append(QString("%1%2").arg(section.sName, (section.bWrite && section.bExecute) ? QString("(RWX)") : QString()));
                        }
                    }

                    return listNames.join(", ");
                }
                case 5: return QString("%1 / %2").arg(evidence.nImportLibraries).arg(evidence.nImportFunctions);
                case 6: return QString("RVA 0x%1").arg(evidence.nEntryPointRVA, 0, 16);
                case 7: return QString::number(evidence.listTLSCallbacks.count());
                case 8: return QString::number(evidence.dFileEntropy, 'f', 2);
                case 9: return QString::number(evidence.nFileSize);
            }

            return QString();
        };

        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Before / after");
        extra.listHeaders = {QString(), tr("Before"), tr("After")};
        QStringList listFields = {tr("File"),    tr("Verdict"),        tr("Packing score"),  tr("Obfuscation score"), tr("Sections"), tr("Import libraries / functions"),
                                  tr("Entry point"), tr("TLS callbacks"), tr("File entropy"), tr("Size (bytes)")};

        for (qint32 i = 0; i < listFields.count(); i++) {
            if ((i == 7) && before.evidence.bIsElf) {
                continue;  // TLS callbacks are a Windows thing
            }

            extra.listRows.append({listFields.at(i), describe(before, i), describe(after, i)});
        }

        listExtras.append(extra);
    }

    QFileInfo fileInfo(m_original.sFileName);
    QString sReport = QDir(m_sWorkFolder).filePath(QString("%1.assistant-report.html").arg(fileInfo.completeBaseName()));

    {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Output versions: what this run wrote (in %1)").arg(QDir::toNativeSeparators(m_sWorkFolder));
        extra.listHeaders = {tr("File"), tr("What it contains"), tr("Runs like the original?")};

        for (const OUTPUT &output : getOutputs()) {
            if (output.sPath != sReport) {
                extra.listRows.append({QDir::toNativeSeparators(QDir(m_sWorkFolder).relativeFilePath(output.sPath)), output.sWhat, output.sRuns});
            }
        }

        extra.listRows.append({QFileInfo(sReport).fileName(), tr("this report"), tr("not a program")});
        listExtras.append(extra);
    }

    {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("What is left");
        extra.listHeaders = {tr("Item")};

        for (const QString &sItem : m_data.listWhatsLeft) {
            extra.listRows.append({sItem});
        }

        if (extra.listRows.isEmpty()) {
            extra.listRows.append({tr("Nothing: every planned step worked.")});
        }

        listExtras.append(extra);
    }

    if (!m_data.listGuide.isEmpty()) {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Manual guide (do this yourself, inside a virtual machine)");
        extra.listHeaders = {tr("#"), tr("Instruction")};

        for (qint32 i = 0; i < m_data.listGuide.count(); i++) {
            extra.listRows.append({QString::number(i + 1), m_data.listGuide.at(i)});
        }

        listExtras.append(extra);
    } else {
        // (the guide has them already)
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("How to get past the checks (debug it in a virtual machine)");
        extra.listHeaders = {tr("Hint")};

        for (const QString &sHint : _checkHints(m_data.current.evidence)) {
            extra.listRows.append({sHint});
        }

        if (!extra.listRows.isEmpty()) {
            listExtras.append(extra);
        }
    }

    listExtras.append(m_data.listDecoded);
    listExtras.append(m_data.listInsideReports);

    {
        HelperReport::EXTRA extra = {};
        extra.sTitle = tr("Step log");
        extra.listHeaders = {tr("#"), tr("Step"), tr("Log")};

        for (qint32 i = 0; i < m_data.listSteps.count(); i++) {
            const STEP &step = m_data.listSteps.at(i);

            if ((step.kind == KIND_MANUAL_GUIDE) || (step.kind == KIND_REPORT)) {
                continue;
            }

            for (const QString &sLine : step.listLog) {
                extra.listRows.append({QString::number(i + 1), step.sTitle, sLine});
            }
        }

        listExtras.append(extra);
    }

    QString sContent = HelperReport::build(HelperReport::FORMAT_HTML, m_original.sFileName, m_original.evidence, m_original.listRecords, listExtras);

    if (!HelperReport::save(sReport, sContent)) {
        pStep->status = STEP_FAILED;
        pStep->sResult = tr("Cannot write %1").arg(QDir::toNativeSeparators(sReport));
        return;
    }

    pStep->status = STEP_DONE;
    pStep->sOutput = sReport;
    pStep->sResult = tr("Saved %1.").arg(QFileInfo(sReport).fileName());
    m_data.sReportFileName = sReport;
}

// ---------------------------------------------------------------------------------------------------------------
// Manual guide: concrete instructions for the user's own work in a debugger (DiE never runs anything)

static QStringList _checkHints(const HelperEvidence::RESULT &evidence)
{
    QStringList listResult;

    for (const HelperEvidence::INDICATOR &indicator : evidence.listIndicators) {
        listResult.append(HelperVerdict::getCheckHints(indicator, evidence));
    }

    listResult.removeDuplicates();

    return listResult;
}

QStringList HelperAssistant::_buildManualGuide(const STATE &state) const
{
    QStringList listResult;
    const HelperEvidence::RESULT &evidence = state.evidence;
    QString sFile = QFileInfo(state.sFileName).fileName();
    const QStringList listCheckHints = _checkHints(evidence);

    // the hint of the most specific detection (named first), else the generic approach
    HelperHints::HINT hint = {};
    bool bHint = false;
    QString sDetection;

    for (qint32 nPass = 0; (nPass < 2) && !bHint; nPass++) {
        for (const XScanEngine::SCANSTRUCT &record : state.listRecords) {
            bool bHeuristic = record.bIsHeuristic || record.bIsAHeuristic;

            if (record.sName.isEmpty() || (bHeuristic != (nPass == 1)) || HelperVerdict::isDoubtful(record, evidence, state.listRecords)) {
                continue;
            }

            if ((HelperHints::isPackingType(record.sType) || HelperVerdict::isObfuscatorType(record.sType, record.sName)) && m_hints.lookup(record.sName, &hint)) {
                bHint = true;
                sDetection = record.sName;
                break;
            }
        }
    }

    if (!bHint && !evidence.bIsNET) {
        bHint = m_hints.getGeneric(&hint);  // the generic hint is about native stubs (PUSHAD, tail jumps)
    }

    if (evidence.bIsNET) {
        bool bPacked = _isPacked(state);

        listResult.append(tr("Read the code first, without running anything: open %1 in ILSpy (free), or the C# project "
                             "the assistant wrote. If the assistant renamed the scrambled names, read the renamed copy (*.clean.*): the report lists every "
                             "old and new name.")
                              .arg(sFile));
        listResult.append(tr("In ILSpy, start at the program's entry point (the assembly's root node shows it) and at <Module>'s static constructor: "
                             "obfuscators put their string decryption and anti-tamper code there."));
        listResult.append(tr("Look for encrypted text: calls to one small method that returns a string from a number (string decryption), large byte arrays, "
                             "and Assembly.Load(byte[]) loading code from a resource (a hidden or packed assembly)."));
        listResult.append(tr("The steps below RUN the program: do them only inside a virtual machine without network access, with a snapshot to go back to. "
                             "DiE never runs it."));
        listResult.append(tr("Encrypted strings stay encrypted in the assistant's copy. To decrypt them, de4dot (or a maintained fork) can run on a copy inside "
                             "the VM. Warning: de4dot is archived (no updates since 2020) and its string decryption RUNS code from the sample."));

        if (bPacked) {
            listResult.append(tr("For a packed .NET file: in dnSpyEx (ILSpy cannot debug), break when the real assembly gets loaded (Debug -> Windows -> "
                                 "Modules shows it appear), then right-click the module and choose Save Module. Open that file in DiE and run the assistant again."));
        } else {
            listResult.append(tr("To watch values at run time (decrypted strings, keys), debug it in dnSpyEx inside the VM; ILSpy is for reading only."));
        }

        listResult.append(listCheckHints);
    } else {
        listResult.append(tr("Do this only inside a virtual machine without network access, with a snapshot to go back to: these steps RUN the program. DiE never runs it."));
        QString sDebugger = evidence.bIs64 ? QString("x64dbg") : QString("x32dbg");
        listResult.append(tr("Open %1 in %2. Its entry point is 0x%3 (RVA 0x%4); the debugger stops there first.")
                              .arg(sFile, sDebugger)
                              .arg(evidence.nEntryPointAddress, 0, 16)
                              .arg(evidence.nEntryPointRVA, 0, 16));

        QStringList listAnti;

        if (_hasAntiAnalysis(evidence, &listAnti) || _tlsCallbacksMatter(evidence)) {
            listResult.append(tr("The file has anti-analysis tricks%1. Install ScyllaHide and enable it (Plugins -> ScyllaHide -> Options) before running, so the program "
                                 "cannot see the debugger.")
                                  .arg(listAnti.isEmpty() ? QString() : QString(" (%1)").arg(listAnti.mid(0, 3).join(", "))));
        }

        listResult.append(listCheckHints);

        if (!evidence.listTLSCallbacks.isEmpty()) {
            QStringList listCallbacks;

            for (XADDR nCallback : evidence.listTLSCallbacks) {
                listCallbacks.append(_hex(nCallback));
            }

            listResult.append(tr("It has TLS callbacks at %1: they run BEFORE the entry point. In Options -> Preferences -> Events, tick \"TLS Callbacks\" so the debugger stops on them.")
                                  .arg(listCallbacks.join(", ")));
        }

        HelperOepFinder::RESULT oep = HelperOepFinder::find(state.sFileName);
        bool bTail = !oep.listCandidates.isEmpty() && (oep.listCandidates.first().nConfidence >= 40) && oep.listCandidates.first().nJumpSiteAddress;

        if (bTail) {
            const HelperOepFinder::CANDIDATE &candidate = oep.listCandidates.first();
            listResult.append(tr("The static OEP finder found the final jump of the unpacking code: \"%1\" at 0x%2, which goes to 0x%3 (confidence %4%). "
                                 "Go to 0x%2 (Ctrl+G), set a hardware breakpoint on execution there (right-click -> Breakpoint -> Set Hardware on Execution), "
                                 "press F9 to run, then F7 once: you are now at the original entry point (OEP), 0x%3.")
                                  .arg(candidate.sRule)
                                  .arg(candidate.nJumpSiteAddress, 0, 16)
                                  .arg(candidate.nAddress, 0, 16)
                                  .arg(candidate.nConfidence));
        } else {
            if (bHint && !hint.sOepPattern.isEmpty()) {
                listResult.append(tr("How this packer reaches its original entry point (OEP): %1").arg(hint.sOepPattern));
            }

            QString sFirstSection;
            XADDR nFirstSection = 0;

            for (const HelperEvidence::SECTION &section : evidence.listSections) {
                if (section.nIndex >= 0) {
                    sFirstSection = section.sName;
                    nFirstSection = evidence.nImageBase + section.nRVA;
                    break;
                }
            }

            listResult.append(tr("No final jump was found statically. Generic way: in the Memory Map tab, right-click the first section (%1 at 0x%2) -> Set Memory Breakpoint "
                                 "on Execute, then press F9 (several times if the program stops elsewhere). When execution lands in that section, you are at the OEP.")
                                  .arg(sFirstSection.isEmpty() ? tr("first section") : sFirstSection)
                                  .arg(nFirstSection, 0, 16));
        }

        listResult.append(tr("At the OEP, open Scylla (Plugins -> Scylla). Check that the OEP field shows the current address, click \"IAT Autosearch\", then \"Get Imports\". "
                             "Right-click any entries marked invalid and cut them."));
        listResult.append(tr("Click \"Dump\" to save the memory image, then \"Fix Dump\" and pick that dump: Scylla writes a *_SCY file with a working import table."));

        if (evidence.bIsDll) {
            listResult.append(tr("This is a DLL: x64dbg loads DLLs directly through its loader. Stop at the DLL's own entry point, and in Scylla pick the DLL's module "
                                 "(not the loader) before dumping."));
        }
    }

    if (bHint) {
        for (const QString &sTip : hint.listTryFirst) {
            // the generic hint (no detection matched one) gets no packer name in front
            listResult.append(sDetection.isEmpty() ? tr("Tip: %1").arg(sTip) : tr("Tip for %1: %2").arg(sDetection, sTip));
        }

        if (!hint.listTools.isEmpty()) {
            listResult.append(tr("Tools that help: %1").arg(hint.listTools.join("; ")));
        }

        for (const QString &sPitfall : hint.listPitfalls) {
            listResult.append(tr("Watch out: %1").arg(sPitfall));
        }
    }

    QString sAllNames = (state.verdict.listNamedPackers + state.verdict.listNamedObfuscators).join(" ");

    if (sAllNames.contains("VMProtect", Qt::CaseInsensitive) || sAllNames.contains("Themida", Qt::CaseInsensitive) || sAllNames.contains("WinLicense", Qt::CaseInsensitive) ||
        sAllNames.contains("Code Virtualizer", Qt::CaseInsensitive) || sAllNames.contains("Enigma", Qt::CaseInsensitive)) {
        listResult.append(tr("This protector can turn parts of the code into its own virtual-machine code. Those parts cannot be turned back into the original "
                             "instructions; expect a dump that runs but stays partly unreadable."));
    }

    if (!evidence.bIsNET) {
        listResult.append(tr("Open the fixed dump in DiE and run the Unpack Assistant on it again: it finishes the clean-up (section flags, TLS, strings, report)."));
    }

    return listResult;
}
