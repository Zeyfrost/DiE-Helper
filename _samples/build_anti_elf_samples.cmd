@echo off
rem Builds the Linux anti-debug test programs (src\anti_elf\anti_elf.c) into anti_elf\ with Clang through Zig (set ZIG
rem to zig.exe): <h|b>_<case>_<build>.elf, hostile (h) or harmless (b).
rem   gnu64   x64, dynamic, PIE, -O2, stripped   dbg64    x64, dynamic, -O0, with symbols
rem   gnu32   x86, dynamic, -O2, with symbols    musl64   x64, static, -O2, stripped (some cases)
rem   upx64   musl64 packed with UPX (two cases, when upx is on the PATH)
rem   s_strings  texts hidden on the stack and in the data (x64, x86, ARM64), for the string decoder
rem The programs are only ever SCANNED by DiE - never run them.
setlocal enabledelayedexpansion
cd /d "%~dp0"
if not defined ZIG (
    echo ZIG is not set
    exit /b 1
)
if not exist anti_elf mkdir anti_elf
set "SRC=src\anti_elf\anti_elf.c"
set "CC="%ZIG%" cc -std=gnu11 -fno-sanitize=undefined"
set "HOSTILE=ptrace_libc ptrace_raw tracerpid parent nanomite scan_cc sigtrap rdtsc clock dumpable preload ptrace_mix ptrace_msg"
set "HARMLESS=b_tracer b_crash b_setname b_bench b_vmrss b_preload b_hello b_forkexec"
set "STATIC=ptrace_libc ptrace_raw tracerpid nanomite b_crash b_hello b_forkexec"

for %%C in (%HOSTILE% %HARMLESS%) do (
    call :name %%C
    %CC% -target x86_64-linux-gnu -O2 -s -fPIE -pie -DCASE_!CASE! -o anti_elf\!NAME!_gnu64.elf %SRC% || exit /b 1
    %CC% -target x86_64-linux-gnu -O0 -DCASE_!CASE! -o anti_elf\!NAME!_dbg64.elf %SRC% || exit /b 1
    %CC% -target x86-linux-gnu -O2 -DCASE_!CASE! -o anti_elf\!NAME!_gnu32.elf %SRC% || exit /b 1
)

for %%C in (%STATIC%) do (
    call :name %%C
    %CC% -target x86_64-linux-musl -static -O2 -s -DCASE_!CASE! -o anti_elf\!NAME!_musl64.elf %SRC% || exit /b 1
)

rem hidden strings, for the string decoder
%CC% -target x86_64-linux-gnu -O2 -s -fPIE -pie -o anti_elf\s_strings_gnu64.elf src\anti_elf\strings_elf.c || exit /b 1
%CC% -target x86-linux-gnu -O2 -o anti_elf\s_strings_gnu32.elf src\anti_elf\strings_elf.c || exit /b 1
%CC% -target aarch64-linux-gnu -O2 -s -o anti_elf\s_strings_arm64.elf src\anti_elf\strings_elf.c || exit /b 1
where upx >nul 2>nul
if errorlevel 1 (
    echo upx is not on the PATH: the packed programs are left out
) else (
    for %%N in (h_ptrace_libc b_hello) do (
        if exist anti_elf\%%N_upx64.elf del anti_elf\%%N_upx64.elf
        upx -q -o anti_elf\%%N_upx64.elf anti_elf\%%N_musl64.elf >nul || exit /b 1
    )
)

echo ANTI_ELF_SAMPLES_OK
dir /b anti_elf
exit /b 0

:name
set "NAME=%1"
set "CASE=%1"
for %%U in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do set "CASE=!CASE:%%U=%%U!"
if not "!NAME:~0,2!"=="b_" set "NAME=h_%1"
exit /b 0
