# DiE-Helper

Based on [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) (the [DIE-engine](https://github.com/horsicq/DIE-engine) GUI and console sources). Shows **how** an EXE or DLL is packed or obfuscated, and helps unpack it.

What it adds to DiE:
- **A Packing tab** next to the detection list: a verdict, a colour-coded section map (entropy, flags, entry point), ranked evidence with clickable hex/disassembly locations, and unpacking hints per packer.
- **An Unpack Assistant**: from DiE's detections it plans the steps back to the original program (unpack with fallbacks, re-check for further layers, clean up, decode, report) and runs them in one click or one step at a time. When static methods are not enough, it writes a manual guide with the file's real addresses.
- **Static unpacking**: DiE's built-in unpackers, a UPX header repair, an OEP finder, a generic decompressor that rebuilds a PE, and a reverser for simple decryption loops. It restores UPX 5 files including relocations and imports.
- **Deobfuscation views**: recovered strings, API-hash resolution, and a .NET view for obfuscated names.
- **.NET back to C#**: extracts what a .NET program carries (single-file bundles, Costura.Fody libraries, assemblies hidden in resources), writes a copy with readable names in place of scrambled ones and with its hidden strings decrypted, and decompiles it to a C# project with ILSpy's `ilspycmd` (metadata writer, renamer and string decryption adapted from [vmpeel](https://github.com/EGKrb/vmpeel)).
- **Programs inside programs**: finds complete programs hidden in resources, data or the overlay (also XOR-ed or compressed) and saves them so that a click cannot start them; extracts the scripts of PyInstaller (Python), Electron (JavaScript) and AutoIt programs (AutoIt as `.au3` text; decompiler ported from [AutoIt-Ripper](https://github.com/nazywam/AutoIt-Ripper), MIT), and the files inside Inno Setup and NSIS installers, without installing anything.
- **Linux programs (ELF)**: the Packing tab, debugger checks (x86/x64), hidden strings, Ghidra / IDA scripts and the report. Packed Linux programs are named, not unpacked.
- **Library functions**: recognises the library code inside a program (Visual C++ runtime, zlib, OpenSSL, MinGW runtimes...) by signatures and names it, so the program's own code stands out (signature format and matching ported from [Sextant](https://github.com/EGKrb/sextant)).
- **Tools**: PE edits on copies, HTML/Markdown/JSON reports, Ghidra / IDA scripts, a custom-signature maker, scanning or unpacking a whole folder, a mode without a window (`--assist`), and optional external tools (upx, de4dot).

Build: see [Build (Windows, MSVC)](#build-windows-msvc). Details of every feature are in the section below.

Detect It Easy is created and maintained by [horsicq](https://github.com/horsicq). This is an independent, unofficial project that is not affiliated with the original project.

**License:** DiE-Helper is distributed under the [MIT License](LICENSE), the license of Detect It Easy. The library-function signature support is ported from [Sextant](https://github.com/EGKrb/sextant) (Apache-2.0, see [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt)).

---

## DiE Helper: the Packing tab

DiE says **what** packed or protected a file. This fork adds a **Packing** tab next to DiE's detection
list that shows **why** it was flagged and **how** an EXE/DLL is packed or obfuscated, plus how to unpack it.

### Layout
One page, top to bottom: the status card with the main button, the section map, the tools with an inline progress
bar, the plan beside a details panel, and the evidence list (collapsible).
- The **main button** always does the most useful next thing: *Unpack & clean*, *Clean up*, *Continue*, then *Open the result in DiE*.
- **Details** shows whatever was clicked last: a plan step, an evidence row (with what it means), a tool's result
  table, a file result with *Open in DiE / Compare before/after / Show folder* links, or the *Action log*.
  Earlier results stay in the **Show** list.
- Jobs run in the background with an **inline progress bar and Cancel**; the tab's controls wait meanwhile.
  A cancelled tool discards its partial result; a cancelled plan step stays *to do*.

### What the Packing tab shows
- **Tab title = verdict.** It's coloured so you can read it without opening the tab:
  - red: a protector that can't be undone statically, like `Packing: VMProtect`
  - orange: any other packer, `Packing: likely packed` or `Obfuscated: ConfuserEx`
  - yellow: `Anti-analysis`
  - green: a packer the Helper unpacks, like `Packing: UPX 5.30`
  - blue: an installer or a script in a wrapper
  - grey: `Protection: none`
- **Verdict line:**
  - *PACKED / PROTECTED: \<name\>* when DiE has a signature for the packer
  - *PACKED*, *LIKELY PACKED* or *POSSIBLY PACKED* when it does not but the file evidence says so
  - *PROTECTED: Microsoft Warbird* for Windows files where only some functions are encrypted
  - *PROTECTED: VMProtect* when the program is protected but not packed (.NET and 64-bit Linux: always)
  - an *OBFUSCATION: ...* / *ANTI-ANALYSIS: ...* line naming what was found
  - *NO PROTECTION FOUND* when there is nothing of all this
  - how sure it is, e.g. *packing: likely (dense data, section layout)*:
    - *confirmed*: an exact signature, or proven in the code
    - *likely*: several independent kinds of signs
    - *weak signs*: only one kind, or the readable code speaks against it
  - PE32/64, EXE/DLL, .NET, file entropy
- **Section map:** the PE layout drawn to scale.
  - Each section is coloured by entropy: blue data, green code, yellow suspicious, orange packed/encrypted.
  - Virtual-only sections (e.g. `UPX0`, the unpacking target) are hatched.
  - R/W/X flags are shown, with RWX marked `!`.
  - The overlay is included, and an **EP** marker points at the entry point.
  - Hover a section for its offsets, sizes and flags; click it to open DiE's **hex view** on that section.
  - Click EP to open the **disassembler** at the entry point.
- **Entry point line:** RVA, file offset, section and flags, the first EP bytes, and *disassemble* / *hex* links.
- **Evidence**, ranked (strongest first; click a row for an explanation, the *Location* cell to open hex/disasm there):
  - **DiE's own detections**, including heuristic reasons and which signature file matched (main or custom DB)
  - **YARA:** DiE's packer rules (`yara_rules/packer.yar`); a match at the entry point counts as a packing sign
  - **Packing:** code sections that hold no machine code (almost no call leads into the program's own functions:
    compressed or encrypted, also when only part of it is; an XOR key of 1 to 16 bytes is found and named), high-entropy sections, EP in last / RWX / non-first section, virtual-only and empty sections,
    raw << virtual size, imports rebuilt at run time (LoadLibrary+GetProcAddress only), PUSHAD / `call $+5` stubs,
    unusual section names, high-entropy overlay
  - **Obfuscation:** dynamic API resolution, functions looked up by number, flattened code, virtual machines, very few strings, elevated code entropy, decryption APIs, programs hidden in encoded form, encrypted data in data sections and in .NET resources,
    **obfuscated .NET type/method names** (invisible / look-alike / 1-letter names, read from CLI metadata)
  - **Anti-analysis:** debugger, virtual machine and analysis-tool checks in native and .NET code, at their address. They
    count only when the program acts on the answer or the method has no normal use; others are listed as not confirmed.
    Also anti-debug and injection APIs, and TLS callbacks that check for a debugger or cannot be read
  - **VirtualProtect:** where the code calls it and with which protection
  - When the file is packed, facts that are just side effects of packing (few strings, GetProcAddress) are
    marked *expected while the file is packed* and do not count as obfuscation.
  - When the code is readable, dense data (pictures, compressed resources, the digital signature) and other weak
    signs count little, so ordinary programs are not called packed.
- **About this packer**: the hint for the detected packer from `helper/hints.json`, shown by the Assistant with its unpack steps.
  It covers what it does, the OEP pattern, what to try first, tools, pitfalls, notes, and DLL-specific advice for DLLs.
  - Unknown packers get the generic method.
  - Selecting another row in *Detections* shows that detection's hint.

Nothing is ever executed: all analysis is static, using DiE's own parsers (`XPE`, `XCLIAssembly`).

### Unpack Assistant (the Plan)
The Assistant turns DiE's detections into a plan that takes the file as close as possible to the original,
unobfuscated EXE/DLL. For a clean file the plan says so and the main button stays hidden.

- **The plan** is a checklist. Each step explains in plain words what it does and why it is there; steps that
  change how the program behaves are marked **[may break the program]**. Untick a step to leave it out, also for the
  next files; **All steps on** brings everything back.
  - **UPX**: built-in unpacker, then *Decompress and rebuild* if that fails (e.g. UPX 5), then `upx -d` if configured.
  - **Tampered UPX** (renamed sections, wiped `UPX!`): *Repair the UPX header* first.
  - **ASPack, FSG, MEW, NsPack, Petite, yC**: built-in unpacker, with *Decompress and rebuild* as fallback.
  - **Unknown packers** (likely or confirmed): *Decompress and rebuild*, or *Decrypt the code* when the entry point
    holds a simple decryption loop. A blob that decompresses to a complete EXE/DLL is saved as is.
  - **Protectors** (Themida, VMProtect, Enigma, ...): no static attempt; a manual guide straight away.
- **Check the result**: after each unpack, a fresh DiE + Helper scan. Another packer inside (a second layer) gets
  its own steps, up to 3 layers. No progress or nothing decompressible leads to the manual guide.
- **Clean-up** on the unpacked file, each only when needed: rebuild a missing import table, restore normal section
  flags (no RWX), and **TLS tricks** (option, only when the callbacks check for a debugger or cannot be read):
  *Neutralize callbacks* (callbacks stop, TLS data stays; rarely breaks), *Remove TLS directory* (more likely to
  break), or *Leave as is*.
- **Decode**: hidden strings, API hashes and recognised library functions go into the report and into Ghidra / IDA scripts. A readable copy gets the decoded strings in place, and functions found by API hash or GetProcAddress
  become real imports in a copy. Clean-looking native files get these steps too ("Look deeper"): the quick checks cannot see them.
- **.NET programs** get their own plan: **extract the files the program carries** (a single-file bundle's
  application and libraries, Costura.Fody's compressed libraries, assemblies inside resources), **give the scrambled
  names readable ones** (a copy where `lIlIl` / invisible / one-letter names become `Class1`, `Method4`,
  `Property2`...; overrides, interface members and references stay matched; marked *may break* because reflection
  by name can), **decrypt the hidden strings** (calls to the string decryptor are replaced by the text
  they return, worked out by a small IL interpreter; the program never runs), list the obfuscator and packer markers, and **decompile to C#** (option, with `ilspycmd`; the
  project lands in `<name>.src`). A single-file bundle is extracted first, then the application inside gets the
  .NET plan. Packed or protected .NET files also get a manual guide.
- **Programs hidden inside the file** are extracted to `<name>.payloads`. **PyInstaller, Electron and AutoIt programs** get
  *Extract the program's own files* (`<name>.files`; Python as `.pyc`, AutoIt as `script.au3` plus its FileInstall files)
  instead of an unpack: the EXE only starts the script. **Inno Setup and NSIS installers** are not called packed; the
  plan extracts the files they would install (nothing is installed). The Inno Setup `[Code]` script and the NSIS script are not rebuilt.
- **Run it**: the main button (**Unpack & clean**) runs everything; **Next step** runs one step so you can look at
  what it did; **Start over** plans again. When the run ends, Details shows a summary: before/after, the result
  file, the report, what is left and the manual guide.
- **Output**: a new folder `<name>.assistant` (in the auto folder from Options -> Helper, or a folder you pick)
  with every intermediate file (`01_rebuilt.exe`, ...), the final `<name>.clean.exe` (or `.partial.exe` when still
  packed) and `<name>.assistant-report.html`: steps, before/after, what is left, the manual guide, decoded strings.
  The result box offers **Open in DiE**, **Compare before/after**, **Open report** and **Show folder**.
- **Manual guide** (when static methods are not enough): numbered steps for x64dbg/x32dbg + ScyllaHide + Scylla
  inside a virtual machine, filled in with this file's entry point, the tail jump and OEP found statically, TLS
  callback addresses, and the packer's tips from `hints.json`. DiE itself never runs the file.

Tested on the samples in `_samples`: UPX 5.30 x86/x64 EXE/DLL, renamed and scrambled UPX, the LZMA/zlib blob packers,
UPX on top of a blob packer (two layers), an XOR packer (manual guide with the right OEP), random data (manual guide),
the TLS sample (callback neutralized), and clean/.NET files. Every unpacked result has byte-identical code and data
sections and the same imports as the original program.

### Tools menus: static unpacking and deobfuscation (in the Packing tab)
Every tool reads the original and writes a new copy.
The tools are grouped in four menus: **Unpack** (built-in unpack, Repair UPX, Decompress & rebuild, Decrypt the code, Find OEP, upx -d),
**Decode** (Strings, API hashes, .NET view, library functions, readable copy, .NET extract / readable names / decrypt strings / decompile to C#, de4dot), **Repair PE** (PE edits on a copy) and **Export** (report, Ghidra / IDA scripts,
signature, extraction, scan or unpack a folder). Each entry says what it does; entries that do not apply to the file are greyed out.
By default a *Save as* dialog asks where; **Options -> Helper -> Auto folder** writes results there without asking.
Results open in **Details**: tables with clickable *Location* cells, or a file result with **Open in DiE**,
**Compare before/after** (two section maps + scores) and **Show folder** links. The *Action log* records everything.

| Tool | What it does |
|---|---|
| **Unpack (built-in)** | DiE's built-in static unpackers (XStaticUnpacker): UPX, ASPack, FSG, MEW, NsPack, Petite, yC. Enabled only when one recognises the file. |
| **Repair UPX** | Shown for tampered UPX. Restores renamed `UPX0/UPX1/UPX2` names and a wiped `UPX!` magic in a copy, then unpacks it. If the built-in unpacker still fails, it saves the repaired copy, which `upx -d` then unpacks (tested: original 0 files, repaired 1 file). |
| **Find OEP** | Walks the unpacking stub with DiE's disassembler and ranks original-entry-point candidates: pushad/popad + far jmp, push/ret, `mov reg,imm; jmp reg`, `jmp [mem]`, jumps into virtual-only sections, UPX/NsPack/ASPack tails. Each comes with a confidence and the reason. |
| **Decompress** | Unknown packers: tries NRV2B/D/E, LZMA, aPLib, zlib/deflate and LZNT1 on blobs the stub points at. Then either saves the raw data or **rebuilds a PE**: the data goes back into the image, spread over the following sections when needed, and the entry point is set to the best OEP. |
| **Decrypt the code** | Reverses a simple decryption loop at the entry point (xor / add / sub / rol / ror), then removes the loader's section. |
| **Strings** | Stack strings, XOR/ADD/ROL/rolling-XOR brute force, texts decrypted by the program's own routine (calculated, never run), .NET user strings. **Readable copy** writes the decoded strings over their encoded bytes in a copy. |
| **API hashes** | ror13 / ror13+module / crc32 / djb2 / fnv1a / sdbm constants resolved against export names read from System32 DLLs. Also GetProcAddress/LoadLibrary call sites with their (stack-string) arguments. |
| **.NET** | Obfuscated type/method names with readable aliases, obfuscator markers (ConfuserEx, Dotfuscator, SmartAssembly, Babel, Agile.NET, .NET Reactor, ...), encrypted/high-entropy method bodies, user strings. |
| **.NET: extract / readable names / decrypt strings / decompile to C#** | *Extract carried files*: single-file bundle entries (compressed ones inflated), Costura.Fody files, resources (PE files to `assemblies\`). *Readable names*: a copy with every scrambled name replaced; the new metadata goes into a section of its own and the copy is read back before it is saved. *Decrypt strings*: a copy with the decrypted text in place of each call to the string decryptor. *Decompile to C#*: a C# project written by `ilspycmd` (install with `dotnet tool install -g ilspycmd`; found automatically or set in Options -> Helper). Tested: the decompiled C# of a renamed copy with interfaces, overrides, generics, properties and events compiles with no error. |
| **Repair PE** | Set entry point (pre-filled with the best OEP), rebuild imports (static), add hidden imports (functions found by API hash or GetProcAddress become real imports), restore section flags (drop RWX), rename section, remove TLS callbacks, strip overlay, fix checksum. (The Assistant also has a gentler TLS option that only stops the callbacks.) |
| **Export** | Report (HTML/Markdown/JSON), **Ghidra / IDA scripts** (`<name>.ghidra.py` / `<name>.ida.py`: library function names, recovered strings, API hashes, debugger checks, VirtualProtect calls, the entry point and TLS callbacks as names and comments), **custom signature** (EP pattern with wildcards -> `db_custom/PE/<type>_<name>.2.sg`), **extract hidden programs** (saved as `.bin` so that a click cannot start them), **extract the program's files** (PyInstaller, Electron, AutoIt, Inno Setup, NSIS), extract embedded files (DiE's extractor), save overlay / a section, **scan or unpack a folder** (table + CSV; every packed file gets a result folder of its own, `overview.html` lists them all). |
| **Library functions** | Names the library code inside the file (Decode menu): the Visual C++ runtime (signatures made once from your local Visual Studio / Build Tools, never shipped) and MinGW / Clang / GCC builds of zlib, OpenSSL, SQLite, curl, libxml2, zstd, xz, bzip2, Brotli, PCRE2... (Sextant's signature pack, about 50 MB, downloaded on request in **Options -> Helper**). Results: a table of addresses and names, and the libraries with their function counts. Measured against linker maps and symbol tables: about 70% of the Visual C++ runtime's functions named, **no wrong name** on any test program. |
| **External tools** | Optional, set in Options -> Helper: `upx -d` and a custom command line (`%in%` / `%out%`) appear under Unpack, `de4dot` under Decode. They only ever see a copy. `ilspycmd` (for *Decompile to C#*) only reads the file. |

Known limits:
- DiE's built-in UPX unpacker does not handle UPX 5.x output. **Decompress -> Rebuild PE** does, statically, using what UPX stores in its own stream:
  - undoes the call/jump filter (0x14/0x16/0x24/0x26/0x36/0x46/0x49);
  - restores relocated addresses, 32- and 64-bit (UPX stores them big-endian, relative to the image);
  - rebuilds the import table from UPX's packed import list into a new `.idata` section, keeping the original IAT addresses;
  - restores the original entry point and section table (names, layout, R/W/X flags) from the headers UPX stores, and clears the leftover `UPX!` header.

  Tested on MSVC x86/x64 EXEs and DLLs packed with UPX 5.30: `.text`, `.data` and `.pdata` are byte-identical to the original, the imports are the same set, and DiE reports the compiler with no packer. Only the old import-table bytes in `.rdata` differ, because the table now lives in `.idata`. **Tools -> upx -d** remains an alternative.
- Rebuilt files are meant for static analysis. Imports are reconstructed only when the loader data is recognisable.
- After a generic (non-UPX) rebuild, the packer's own sections stay in the file (their compressed data is cleared), so DiE's heuristic may still call the result "possibly packed".
- .NET: control-flow flattening, encrypted method bodies (anti-tamper) and MPRESS .NET are not undone yet, and strings are decrypted only when the decryptor is plain managed code (no native code, reflection or delegates); the Assistant names them and writes a manual guide. Renamed copies are meant for reading: programs that look up their own members by name may not run.
- **Future:** emulated unpacking with the unicorn engine (run only the stub in a CPU emulator until the OEP, then dump). It is not built because it adds a dependency.

### Without a window
`die.exe --assist <file> --out <folder> [--plan] [--no-decode] [--skip step,step] [--tls neutralize|remove|leave]` runs the Unpack Assistant
without a window, for scripts and tests. It analyses the file as the Packing tab does, runs every step into
`<folder>\<name>.assistant` (`--plan` only plans) and prints a plain-text summary, also saved as `assist-summary.txt`.
Exit code: 0 not packed, 2 still packed, 1 error (also for a file that is neither PE nor ELF).
`--assist-folder <folder>` instead of `--assist` does this for every packed file in a folder (`--all`: for every program,
`--no-subfolders`). An unknown name after `--skip` lists the steps.

### Hints file
- `helper/hints.json` is installed as `<exe dir>\helper\hints.json`. It is plain JSON keyed by DiE detection name.
- Fields: `name`, `category`, `aliases`, `what_it_does`, `oep_pattern`, `try_first[]`, `tools[]`, `pitfalls[]`, `notes`, `dll_notes`.
- Lookup ignores case and version numbers and understands aliases (`Confuser` -> `ConfuserEx`, `Themida` -> `Themida/Winlicense`).
- **Options -> Helper** points DiE to another hints file and shows "N hints loaded" or the exact JSON error (line/column).
  The setting is stored in `helper.ini` next to `die.exe`; `die.ini` is untouched.

### My own signatures: `db_custom/`
- `db_custom/` (repo top level) is installed to `<exe dir>\db_custom`, which is DiE's built-in **custom database** path (Options -> Scan).
- It uses the same layout as `db/` (`PE/`, `ELF/`, ...). Never put an `_init` there.
- Example: `db_custom/PE/packer_UPX_renamed_sections.2.sg` detects UPX whose sections were renamed. It reports e.g.
  `UPX (renamed sections) (5.30) [sections: abc0,abc1]`, and stays silent on normal UPX.

### Updating the signature database without touching this work
The official DB lives in the submodule `dep/Detect-It-Easy` (`db/`). The Helper and custom signatures live outside it
(`helper/`, `db_custom/`, `src/gui/helper/`). To update, do any one of:
- click **Update database** in DiE, or run `die-update`. These only replace the main `db`, never `db_custom`.
  `build_helper_win64.cmd` keeps such an updated database on later builds (it recognises it because the update
  removes the marker file `db\_helper_source.txt`); `set HELPER_RESET_DB=1` before building to go back to the repo's copy.
  The update improves DiE's packer names, which the Helper's verdict and Assistant use; the Helper's own clues,
  unpackers and `helper/hints.json` only change with a rebuild.
- or drop a newer `db` folder into `dep/Detect-It-Easy/db` and rebuild/install (the build copies it next to `die.exe`).
- or replace `release\die_win64_qt6\db` directly.

### Build (Windows, MSVC)
1. Visual Studio 2022 with the C++ workload. Its bundled CMake + Ninja are used.
2. Qt 6 for MSVC: `pip install aqtinstall` then `python -m aqt install-qt windows desktop 6.8.3 win64_msvc2022_64 -O C:\Qt`.
3. `git clone --recursive` this repo, then run **`build_helper_win64.cmd`**.
   - Output: `release\die_win64_qt6\die.exe`.
   - The first build takes ~25 min (2900 steps, all cores). Later builds are incremental (seconds to a couple of minutes) because `_build\` is kept.
   - Other Qt location: `set QT_PREFIX_PATH=C:\Qt\6.x.y\msvc2022_64` first.
   - Do not add `include_directories()` / global flags under `src/gui`: the `die` target compiles all widget libraries directly, so it would rebuild ~1000 files.

Test samples: `_samples\build_samples.cmd` builds hello-world EXEs/DLLs (x86/x64), a .NET sample, an anti-debug/TLS
sample, a program with debugger checks in its code (`antidebug_checks`, x86/x64), a .NET sample with obfuscated names, UPX-packed copies, renamed/scrambled UPX, a fake "unknown packer" and
UPX on top of the LZMA blob packer (`make_blobpacker.py` makes the blob packers), a program with other programs hidden inside, and PyInstaller- and
Electron-like programs (`make_wrapped_samples.py`), an AutoIt-like program (`make_autoit_sample.py`), and two Inno Setup
installers when `ISCC` is set to Inno Setup's compiler (`ISCC.exe`). `_samples\build_anti_samples.cmd` and `build_anti_net_samples.cmd` build the anti-analysis test programs, `build_anti_elf_samples.cmd` (needs Zig) the Linux ones, `make_crypt_samples.py` (needs Zig) encrypted and obfuscated programs for both. `_samples\build_net_samples.cmd`
(needs the .NET SDK) builds .NET single-file bundles, a Costura.Fody program, an assembly hidden in a resource and a
program with scrambled names in interfaces, generics, properties and events.
They are for scanning only.

### Where the code is
| What | Where |
|---|---|
| Packing tab page (status card, map, plan/details layout, evidence, hint) | `src/gui/helper/helperpackingview.*` |
| Details panel (selected item, results, history, log) / inline progress + Cancel | `helperdetailsview.*` / `helperprogress.*` |
| Unpack Assistant: engine (plan, run, layers, guide, report) / panel | `helperassistant.*` / `helperassistantpanel.*` |
| DiE scans outside the main window (Assistant, folders) | `helperscan.*` |
| Section map widget | `src/gui/helper/helpersectionmap.*` |
| Evidence + indicators (no GUI, worker thread) | `src/gui/helper/helperevidence.*` |
| Tools menus (actions, external tools, before/after) | `src/gui/helper/helperactions.*` |
| Verdict shared by the tab, reports and folder scans | `src/gui/helper/helperverdict.*` |
| Static unpack / PE surgery | `helperunpacker.*`, `helperpesurgery.*` |
| UPX finishing for Decompress -> Rebuild (filter, relocations, imports, entry point, section table) | `helperupx.*` |
| OEP finder / decompressor / PE rebuild | `helperoepfinder.*`, `helperdecompressor.*`, `helperrebuild.*` |
| Strings / calculator for the program's own decryption / API hashes / .NET view | `helperstrings.*`, `helperemulator.*`, `helperapihash.*`, `helpernetinfo.*` |
| Library-function signatures (Sextant format, pack download) / Visual C++ runtime signatures from the local Visual Studio | `helperlibsigs.*` / `helpermsvcsigs.*` |
| .NET metadata writer / extract, rename, decompile (adapted from vmpeel) | `helpernetmeta.*` / `helpernetclean.*` |
| .NET string decryption (an IL interpreter, adapted from vmpeel) / PE image in memory for the writers | `helpercil.*` / `helperpeimage.*` |
| Ghidra / IDA scripts | `helperannotate.*` |
| Linux (ELF) layout | `helperelf.*` |
| Debugger, VM and tool checks: native / .NET / .NET method bodies | `helpercodechecks.*` / `helpernetchecks.*` / `helperil.*` |
| Simple decryption loops at the entry point / YARA packer rules | `helperstubdecrypt.*` / `helperyara.*` |
| Without a window (`--assist`) | `helperheadless.*` |
| Packing analysis as JSON (`diec --helper <file>`) | `helperconsolereport.*`, `src/console/main_console.cpp` |
| Programs hidden inside a file / PyInstaller, Electron, AutoIt, Inno Setup, NSIS / AutoIt script to text / shared file writing | `helperpayload.*` / `helperwrapper.*` / `helperautoit.*` / `helperfiles.*` |
| Report / signature maker / whole folders: engine, window | `helperreport.*`, `helpersignaturemaker.*`, `helperfolder.*`, `helperbatch.*` |
| Hints loader / Options page / settings | `src/gui/helper/helperhints.*`, `helperoptionswidget.*`, `helpersettings.*` |
| Build list + install rules / the files `diec` shares | `src/gui/helper/helper.cmake` / `helperanalysis.cmake` |
| Hook points in existing files (marked `[Helper]`) | `dep/die_widget/die_widget.*` (signals `resultsReady`/`resultSelected`/`scanCleared`, `addResultTab`), `dep/FormatWidgets/formatswidget.*` (forwarding, getters), `src/gui/guimainwindow.*`, `src/gui/dialogoptions.*`, `src/gui/diegui.cmake` |

---

# Original DIE-engine README

[![GitHub tag (latest SemVer)](https://img.shields.io/github/tag/horsicq/DIE-engine.svg)](http://ntinfo.biz)
[![GitHub All Releases](https://img.shields.io/github/downloads/horsicq/DIE-engine/total.svg)](http://ntinfo.biz)

GUI & console sources for Detect It Easy (DiE): https://github.com/horsicq/Detect-It-Easy/ . To support the original author, see the [Detect It Easy repository](https://github.com/horsicq/Detect-It-Easy).

## Optional PEiD engine

The PEiD scan engine is disabled by default. Enable it for a CMake build with
`-DWITH_PEID=ON`; this defines `USE_PEID`, compiles the XPEID/peid_widget
sources, exposes the PEiD controls, and installs the `peid` database directory.
Packaging scripts use the matching `X_WITH_PEID=ON` environment switch and
forward it to CMake. With the default `OFF`, PEiD code, controls, help entries,
and package files are omitted.

## Updating the signature database

`die-update` checks and installs the database published in the
`current-database` release. It uses the same `Scan/Die/Database/Main/Path` and
`Scan/Die/Database/Main/UpdateUrl` settings as Detect It Easy, leaves
`db_custom` untouched, stages and validates a new `db` before replacing the old
one, and writes `db/die-update.ini` only after the replacement succeeds.

```text
die-update --check             check only (exit 1 when an update is available)
die-update                     install an available update
die-update --help              list paths, sources, JSON and other options
diec --checkupdate [-D path]   run die-update --check and return its exit code
diec --update [-D path]        run die-update and return its exit code
```

The GUI provides **Update database** beside its other main-window actions. The
operation runs in a separate process and the scan database is reloaded after a
successful update. Portable copies read `die.ini` beside the programs; other
copies use the native `NTInfo/die` settings store. Read-only installations put
updates in the per-user database folder, which the Qt frontends prefer on the
next load.

## Special Thanks

- [PELock Software Protection & Reverse Engineering](https://www.pelock.com)

![alt text](https://github.com/horsicq/Detect-It-Easy/blob/master/docs/logo2.png "logo")


# Thanks to all the people who already contributed!

<a href="https://github.com/horsicq/DIE-engine/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=horsicq/DIE-engine" />
</a>


