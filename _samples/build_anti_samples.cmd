@echo off
rem Builds the anti-analysis test programs (src\anti\*.c) into anti\ with every compiler that is available:
rem MSVC x86/x64 (always), MinGW-w64 GCC x86/x64 (set MINGW32 / MINGW64 to their bin folders) and Clang x86/x64
rem through Zig (set ZIG to zig.exe). Each family is built hostile (_h) and benign (_b, -DANTI_BENIGN).
rem The programs are only ever SCANNED by DiE - never run them.
setlocal enabledelayedexpansion
cd /d "%~dp0"
if not exist anti mkdir anti
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -property installationPath`) do set "VSDIR=%%i"
set "VCB=%VSDIR%\VC\Auxiliary\Build"
set "FAMILIES=anti_flags anti_objects anti_hw anti_timing anti_vm anti_hash"
set "LIBS=-lntdll -ladvapi32 -luser32"

for %%A in (32 64) do (
    setlocal
    if "%%A"=="32" (call "%VCB%\vcvars32.bat" >nul) else (call "%VCB%\vcvars64.bat" >nul)
    for %%F in (%FAMILIES%) do (
        cl /nologo /O2 /MT /W3 src\anti\%%F.c /Fo:anti\%%F_h_msvc%%A.obj /Fe:anti\%%F_h_msvc%%A.exe || exit /b 1
        cl /nologo /O2 /MT /W3 /DANTI_BENIGN src\anti\%%F.c /Fo:anti\%%F_b_msvc%%A.obj /Fe:anti\%%F_b_msvc%%A.exe || exit /b 1
    )
    for %%V in (PLAIN ENCODED MIXED) do (
        cl /nologo /O2 /GS- /W3 /DLOOKUP_%%V src\anti\lookup.c /Fo:anti\lookup_%%V_msvc%%A.obj /Fe:anti\lookup_%%V_msvc%%A.exe /link /nodefaultlib /entry:start /subsystem:console kernel32.lib || exit /b 1
    )
    cl /nologo /O2 /MT /LD src\anti\anti_dll.c /Fo:anti\anti_dll_h_msvc%%A.obj /Fe:anti\anti_dll_h_msvc%%A.dll || exit /b 1
    cl /nologo /O2 /MT /LD /DANTI_BENIGN src\anti\anti_dll.c /Fo:anti\anti_dll_b_msvc%%A.obj /Fe:anti\anti_dll_b_msvc%%A.dll || exit /b 1
    endlocal
)

for %%A in (32 64) do (
    set "GCC="
    if "%%A"=="32" if defined MINGW32 set "GCC=%MINGW32%\gcc.exe"
    if "%%A"=="64" if defined MINGW64 set "GCC=%MINGW64%\gcc.exe"
    if defined GCC (
        for %%F in (%FAMILIES%) do (
            "!GCC!" -O2 -o anti\%%F_h_gcc%%A.exe src\anti\%%F.c %LIBS% || exit /b 1
            "!GCC!" -O2 -DANTI_BENIGN -o anti\%%F_b_gcc%%A.exe src\anti\%%F.c %LIBS% || exit /b 1
        )
        "!GCC!" -O2 -shared -o anti\anti_dll_h_gcc%%A.dll src\anti\anti_dll.c || exit /b 1
        "!GCC!" -O2 -shared -DANTI_BENIGN -o anti\anti_dll_b_gcc%%A.dll src\anti\anti_dll.c || exit /b 1
    ) else (
        echo MINGW%%A is not set: the GCC %%A-bit programs are left out
    )
)

if defined ZIG (
    for %%T in ("32 x86-windows-gnu" "64 x86_64-windows-gnu") do (
        for /f "tokens=1,2" %%A in (%%T) do (
            for %%F in (%FAMILIES%) do (
                "%ZIG%" cc -target %%B -O2 -o anti\%%F_h_clang%%A.exe src\anti\%%F.c %LIBS% || exit /b 1
                "%ZIG%" cc -target %%B -O2 -DANTI_BENIGN -o anti\%%F_b_clang%%A.exe src\anti\%%F.c %LIBS% || exit /b 1
            )
            "%ZIG%" cc -target %%B -O2 -shared -o anti\anti_dll_h_clang%%A.dll src\anti\anti_dll.c || exit /b 1
            "%ZIG%" cc -target %%B -O2 -shared -DANTI_BENIGN -o anti\anti_dll_b_clang%%A.dll src\anti\anti_dll.c || exit /b 1
        )
    )
) else (
    echo ZIG is not set: the Clang programs are left out
)

del /q anti\*.obj anti\*.lib anti\*.exp anti\*.pdb 2>nul
echo ANTI_SAMPLES_OK
dir /b anti
endlocal
