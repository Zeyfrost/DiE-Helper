@echo off
rem Builds the Helper test samples with MSVC (x86 + x64) and packs copies with UPX.
rem The samples are only ever SCANNED by DiE - never run or loaded them.
setlocal
cd /d "%~dp0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -property installationPath`) do set "VSDIR=%%i"
set "VCB=%VSDIR%\VC\Auxiliary\Build"
rem generated inputs of src\hello_res.rc (icon, text)
python -I "%~dp0make_res_files.py" || exit /b 1

setlocal
call "%VCB%\vcvars32.bat" >nul || exit /b 1
cl /nologo /O1 /MT src\hello.c /Fo:hello32.obj /Fe:hello32.exe || exit /b 1
cl /nologo /O1 /MT /LD src\hello_dll.c /Fo:hello_dll32.obj /Fe:hello_dll32.dll || exit /b 1
cl /nologo /O1 /MT src\strings_hash.c /Fo:strings_hash32.obj /Fe:strings_hash32.exe || exit /b 1
cl /nologo /O1 /MT src\antidebug_checks.c /Fo:antidebug_checks32.obj /Fe:antidebug_checks32.exe || exit /b 1
rc /nologo /fo hello_res32.res src\hello_res.rc || exit /b 1
cl /nologo /O1 /MT src\hello.c hello_res32.res /Fo:hello_res32.obj /Fe:hello_res32.exe || exit /b 1
endlocal
setlocal
call "%VCB%\vcvars64.bat" >nul || exit /b 1
cl /nologo /O1 /MT src\hello.c /Fo:hello64.obj /Fe:hello64.exe || exit /b 1
cl /nologo /O1 /MT /LD src\hello_dll.c /Fo:hello_dll64.obj /Fe:hello_dll64.dll || exit /b 1
cl /nologo /O1 /MT src\obfusc_native.c /Fo:obfusc_native64.obj /Fe:obfusc_native64.exe || exit /b 1
cl /nologo /O1 /MT src\strings_hash.c /Fo:strings_hash64.obj /Fe:strings_hash64.exe || exit /b 1
cl /nologo /O1 /MT src\antidebug_checks.c /Fo:antidebug_checks64.obj /Fe:antidebug_checks64.exe || exit /b 1
rc /nologo /fo hello_res64.res src\hello_res.rc || exit /b 1
cl /nologo /O1 /MT src\hello.c hello_res64.res /Fo:hello_res64.obj /Fe:hello_res64.exe || exit /b 1
rem a program that carries other programs (the hello builds), and script programs in a wrapper
python -I "%~dp0make_wrapped_samples.py" prepare || exit /b 1
rc /nologo /fo payload64.res src\payload.rc || exit /b 1
cl /nologo /O1 /MT src\payload.c payload64.res /Fo:payload64.obj /Fe:payload64.exe || exit /b 1
python -I "%~dp0make_wrapped_samples.py" finish || exit /b 1
rem an AutoIt program: our own script in Aut2Exe's container, in the SCRIPT resource and after the image
python -I "%~dp0make_autoit_sample.py" prepare || exit /b 1
rc /nologo /fo autoit64.res src\autoit.rc || exit /b 1
cl /nologo /O1 /MT src\hello.c autoit64.res /Fo:autoit_like64.obj /Fe:autoit_like64.exe || exit /b 1
python -I "%~dp0make_autoit_sample.py" finish || exit /b 1
endlocal
rem Inno Setup installers of our own files (only when ISCC points to Inno Setup's compiler, ISCC.exe)
if defined ISCC (
    "%ISCC%" /Q /O. /Finno_hello64 /DComp=lzma2 src\inno_hello.iss || exit /b 1
    "%ISCC%" /Q /O. /Finno_hello64_zip /DComp=zip src\inno_hello.iss || exit /b 1
) else (
    echo ISCC is not set: the Inno Setup samples are left out
)
rem .NET sample (Framework csc ships with Windows)
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /out:hello_net.exe src\hello_net.cs || exit /b 1
del /q *.obj *.lib *.exp *.res 2>nul

rem hello_res32/64: UPX on a program with resources (icon, version info, strings, data, manifest)
for %%F in (hello32.exe hello64.exe hello_dll32.dll hello_dll64.dll hello_res32.exe hello_res64.exe) do (
    if exist "%%~nF_upx%%~xF" del /q "%%~nF_upx%%~xF"
    upx -q -9 -o "%%~nF_upx%%~xF" "%%F" >nul || exit /b 1
)
rem the program with hidden programs, packed (it has an overlay, which UPX copies), and a packed PyInstaller starter
if exist payload64_upx.exe del /q payload64_upx.exe
upx -q -9 --overlay=copy -o payload64_upx.exe payload64.exe >nul || exit /b 1
python -I "%~dp0make_wrapped_samples.py" upx || exit /b 1
rem renamed-section / scrambled UPX variants (byte patching only)
python -I "%~dp0patch_samples.py" "%~dp0." || exit /b 1
rem two-layer sample for the Unpack Assistant: UPX on top of the LZMA blob packer (make_blobpacker.py)
if exist blobpacker_lzma64.exe (
    if exist blobpacker_lzma64_upx.exe del /q blobpacker_lzma64_upx.exe
    upx -q -9 -o blobpacker_lzma64_upx.exe blobpacker_lzma64.exe >nul || exit /b 1
)
echo SAMPLES_OK
dir /b *.exe *.dll
endlocal
