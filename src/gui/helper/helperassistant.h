// DiE Helper (fork addition): the Unpack Assistant engine. From DiE's detections and the file evidence it plans
// the steps that take a packed EXE/DLL back as close as possible to the original program (unpack with fallbacks,
// re-check for further layers, clean-up, decoded strings, report) and runs them one by one or all at once.
// Every step reads the previous file and writes a NEW one in the work folder; the original is never touched and
// nothing is ever executed. When static methods are exhausted, it writes a manual guide with the real addresses.
// No GUI code; steps run on a worker thread.
#ifndef HELPERASSISTANT_H
#define HELPERASSISTANT_H

#include <QColor>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QMap>
#include <QSet>
#include <QStringList>
#include <memory>

#include "helperannotate.h"
#include "helperdecompressor.h"
#include "helperevidence.h"
#include "helperhints.h"
#include "helpernetclean.h"
#include "helperreport.h"
#include "helperunpacker.h"
#include "helperupx.h"
#include "helperverdict.h"
#include "xscanengine.h"

class HelperAssistant {
    Q_DECLARE_TR_FUNCTIONS(HelperAssistant)

public:
    enum TLS_MODE {
        TLS_NEUTRALIZE = 0,  // stop the callbacks, keep TLS data (rarely breaks the program)
        TLS_REMOVE,          // clear the TLS directory (more likely to break it)
        TLS_LEAVE
    };

    enum KIND {
        KIND_REPAIR_UPX = 0,      // unpack steps: alternatives of one layer, tried in order until one works
        KIND_UNPACK_BUILTIN,
        KIND_DECOMPRESS_REBUILD,
        KIND_EXTERNAL_UPX,
        KIND_CHECK,               // re-scan the result: clean, another layer, or stuck
        KIND_MANUAL_GUIDE,        // static methods are exhausted: what to do by hand
        KIND_IMPORTS,             // clean-up
        KIND_FLAGS,
        KIND_TLS,
        KIND_DECODE,              // strings + API hashes, for the report only
        KIND_NET_NAMES,           // .NET: scrambled names with readable stand-ins, markers, user strings (report only)
        KIND_LIBRARIES,           // known library functions (signatures), for the report only
        KIND_NET_UNWRAP,          // .NET: extract a single-file bundle, Costura files, assemblies inside resources
        KIND_NET_RENAME,          // .NET: a copy with readable names in place of the scrambled ones
        KIND_NET_DECOMPILE,       // .NET: a C# project written by ilspycmd (the file is not changed)
        KIND_ANNOTATE,            // Ghidra / IDA scripts with the decode and library findings (the file is not changed)
        KIND_NET_STRINGS,         // .NET: a copy in which decrypted strings replace the decryptor calls
        KIND_DECRYPT_STUB,        // unpack: reverse a simple xor / add / rol loop at the entry point (static)
        KIND_HIDDEN_IMPORTS,      // functions found by API hash / GetProcAddress name added to the import table (a copy that runs the same)
        KIND_PAYLOADS,            // programs hidden in resources, data or the overlay, extracted to a folder (the file is not changed)
        KIND_SOURCE,              // a script program in a native wrapper (PyInstaller, Electron): its files extracted to a folder
        KIND_PY_DECOMPILE,        // Python byte code to source with the decompiler set in Options (the file is not changed)
        KIND_INSIDE,              // the programs among the extracted files, each unpacked like the file itself
        KIND_READABLE,            // a reading copy with the decoded data strings in place (a side file, not the next version)
        KIND_SAVE,               // the final file
        KIND_REPORT
    };

    enum STATUS {
        STEP_TODO = 0,
        STEP_DONE,
        STEP_FAILED,
        STEP_SKIPPED
    };

    // how far a run got, in one word
    enum OUTCOME {
        OUTCOME_NONE = 0,    // did not run
        OUTCOME_SOURCE,      // source code
        OUTCOME_CLEAN,       // a program without a packer
        OUTCOME_PARTLY,      // something is readable now, something is not
        OUTCOME_PACKED
    };

    // a program found inside the file, and what its own run gave
    struct INSIDE {
        QString sName;       // relative path among the extracted files; deeper ones as "first > second"
        QString sBefore;
        OUTCOME outcome;
        QString sOutcome;
        QString sFolder;     // its results; empty = nothing was written
        qint32 nLevel;       // 1 = in the file itself
    };

    struct STEP {
        KIND kind;
        qint32 nLayer;        // 1.. for unpack / check steps, 0 otherwise
        QString sTitle;
        QString sWhat;        // what it does, in plain words
        QString sWhy;         // why it is in the plan
        bool bMayBreak;       // changes how the program behaves (marked in the GUI and the report)
        bool bFallback;       // "only if needed": an unpack fallback, or a clean-up that depends on what unpacking reveals
        STATUS status;
        QString sResult;      // one line
        QStringList listLog;
        QString sOutput;      // file written by this step
        // KIND_CHECK: the layer's input, to tell progress from "nothing changed"
        QString sInputPackers;
        qint32 nInputScore;
    };

    struct OPTIONS {
        TLS_MODE tlsMode;
        bool bDecode;
        QSet<KIND> stOff;     // steps the user switched off; isOptional only
        XScanEngine::SCAN_OPTIONS scanOptions;
        QString sUpxPath;     // external upx.exe, empty = not configured
    };

    // What the assistant knows about one file (the original or a result)
    struct STATE {
        QString sFileName;
        HelperEvidence::RESULT evidence;
        QList<XScanEngine::SCANSTRUCT> listRecords;
        HelperVerdict::RESULT verdict;
        HelperUnpacker::INFO unpacker;
        HelperUpx::PACKINFO upx;
        HelperNetClean::PROBE net;   // .NET assemblies and single-file bundles only
        bool bDatabaseLoaded;
    };

    HelperAssistant();

    // GUI thread: builds the plan for the file (reads only a few header bytes besides what is passed in)
    void start(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const OPTIONS &options,
               const HelperHints &hints);
    void clear();
    // The TLS choice and the decode option may change until the first step ran
    void setOptions(const OPTIONS &options);
    void setWorkFolder(const QString &sFolder);

    bool isValid() const;
    bool isStarted() const;   // at least one step ran
    bool isFinished() const;  // no pending step left
    bool hasWork() const;     // the plan has steps at all

    // Worker thread. runNext: the next step (skipped fallbacks are marked on the way). Both stop when cancelled;
    // a cancelled step stays pending.
    bool runNext(XBinary::PDSTRUCT *pPdStruct);
    void runAll(XBinary::PDSTRUCT *pPdStruct);

    QList<STEP> getSteps() const;
    qint32 getNextIndex() const;
    QString getHeadline() const;       // one plain sentence
    QString getWorkFolder() const;
    QString getOriginalFileName() const;
    QString getFinalFileName() const;  // empty until the final file is saved
    QString getReportFileName() const;

    // every file and folder the run wrote, in order ("Output versions" in the report and the finished summary)
    struct OUTPUT {
        QString sPath;
        QString sWhat;    // what it contains
        QString sRuns;    // whether it is a program that runs like the original
    };
    QList<OUTPUT> getOutputs() const;
    bool isStillPacked() const;        // the last result still looks packed
    OUTCOME getOutcome(QString *psDetails = nullptr) const;
    QString getOutcomeText() const;    // "Source code (C#)"; empty = did not run
    QList<INSIDE> getInside() const { return m_data.listInside; }
    const STATE &getOriginalState() const;
    bool isUnpackable() const;         // packed, or carries other programs or files: more than a look at its code
    bool isOriginalPacked() const { return _isPacked(getOriginalState()); }  // the plan's own rule (Costura.Fody is not packing)
    const STATE &getCurrentState() const;
    QStringList getWhatsLeft() const;
    QStringList getManualGuide() const;

    // steps can be switched off, except the checks, the final file and the report
    static bool isOptional(KIND kind);
    bool isOff(const STEP &step) const;  // switched off and not run
    static QString kindToId(KIND kind);  // for settings and the command line, never translated
    static QSet<KIND> kindsFromIds(const QStringList &listIds, QStringList *pListUnknown = nullptr);
    static QStringList kindsToIds(const QSet<KIND> &stKinds);

    static QString kindToString(KIND kind);
    static QString statusToString(STATUS status);
    static QString outcomeToString(OUTCOME outcome);
    static QColor outcomeToColor(OUTCOME outcome);

private:
    struct RUNDATA {
        QList<STEP> listSteps;
        STATE current;               // state of the newest file
        QMap<qint32, bool> mapLayerDone;
        QStringList listWhatsLeft;
        QStringList listGuide;
        QList<HelperReport::EXTRA> listDecoded;
        QSet<QByteArray> stUsedBlobs;  // decompressed streams already used by a layer
        QSet<QString> stPackerSectionNames;  // section names of still-packed inner layers (leftovers once unpacked)
        qint32 nDecodedStrings;        // hidden strings the decode step recovered (they stay encoded in the file)
        QStringList listHashedApis;    // functions the code finds by hash (not in the import table)
        QString sFinalFileName;
        QString sReportFileName;
        QString sNetFilesFolder;       // files the .NET unwrap step extracted (references for the decompiler)
        QString sPayloadFolder;        // hidden programs the payload step extracted
        QString sWrapperFolder;        // the script program's files (PyInstaller, Electron)
        QString sSourceFolder;         // the C# project the decompile step wrote
        QString sPythonFolder;         // Python source the decompiler wrote
        bool bSourceComplete;          // script programs: all of the source is there
        bool bFilesMissing;            // some of the program's files could not be extracted
        QList<HelperWrapper::BYTECODE> listByteCode;  // the Python program's own modules
        QSet<QString> stRead;          // extracted programs the steps already worked on
        QList<INSIDE> listInside;
        QList<HelperReport::EXTRA> listInsideReports;
        QString sInsideFolder;
        QString sBeforeRename;         // the file the rename step read (its names are the scrambled ones)
        HelperAnnotate::INPUT annotate;  // findings of the decode and library steps, for the annotation scripts
        QStringList listAnnotationScripts;
        qint32 nFileCounter;
    };

    struct SHARED {                    // one run, all levels
        QSet<QByteArray> stHashes;
        qint32 nPrograms = 0;
        QElapsedTimer timer;
    };

    void _plan(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords, const OPTIONS &options,
               const HelperHints &hints);
    QList<STEP> _planSource(const HelperWrapper::PROBE &wrapper) const;
    QList<STEP> _planLayer(const STATE &state, qint32 nLayer) const;
    QList<STEP> _planCleanup(const STATE &state, bool bAfterUnpack) const;
    QList<STEP> _planNet(const STATE &state, bool bFromBundle) const;
    QString _netHeadline(const STATE &state, bool bFromBundle) const;
    STEP _makeStep(KIND kind, qint32 nLayer, const QString &sWhy, bool bFallback = false) const;
    void _updateCleanupTitles();
    STATE _analyze(const QString &sFileName, XBinary::PDSTRUCT *pPdStruct) const;
    void _runStep(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct);
    void _runUnpack(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runUnpackElf(STEP *pStep);
    void _runDecompress(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runDecryptStub(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runHiddenImports(qint32 nIndex);
    void _runReadable(STEP *pStep);
    void _runPayloads(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runSource(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    static QString _sourceWhy(const HelperWrapper::PROBE &wrapper);
    static QString _sourceHeadline(const HelperWrapper::PROBE &wrapper);
    void _runExternalUpx(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runCheck(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct);
    void _dropUnpackedOnlySteps(qint32 nFrom);  // the file stays packed: steps that need an unpacked file go
    void _runCleanup(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runDecode(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runNetNames(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runLibraries(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runNetUnwrap(qint32 nIndex, XBinary::PDSTRUCT *pPdStruct);  // may re-plan the steps after it
    void _runNetRename(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runNetDecompile(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _runAnnotate(STEP *pStep);
    void _runNetStrings(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    static HelperNetClean::PROBE _probeNet(const QString &sFileName, const HelperEvidence::RESULT &evidence, const QList<XScanEngine::SCANSTRUCT> &listRecords);
    static bool _isNetObfuscated(const STATE &state);
    void _runPyDecompile(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    bool _hasStep(KIND kind) const;
    void _addInsideStep();
    void _runInside(STEP *pStep, XBinary::PDSTRUCT *pPdStruct);
    void _addInsideReport(const INSIDE &inside, const HelperAssistant &child);
    OUTCOME _ownOutcome(QString *psDetails) const;
    void _runSave(STEP *pStep);
    void _runReport(STEP *pStep);
    void _addRemainingClues();
    QStringList _buildManualGuide(const STATE &state) const;
    QString _newFileName(const QString &sSlug);
    bool _isProtector(const STATE &state, QString *psName) const;

    static bool _isPacked(const STATE &state);
    static QString _protectedSummary(const STATE &state);
    static QByteArray _blobKey(const HelperDecompressor::BLOB &blob);

    bool m_bIsValid;
    OPTIONS m_options;
    HelperHints m_hints;
    STATE m_original;
    QString m_sWorkFolder;
    QString m_sHeadline;
    RUNDATA m_data;
    qint32 m_nDepth = 0;               // 1.. = the assistant of a program inside another
    std::shared_ptr<SHARED> m_pShared;
};

#endif  // HELPERASSISTANT_H
