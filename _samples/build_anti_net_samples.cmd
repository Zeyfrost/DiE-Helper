@echo off
rem Builds the .NET anti-analysis test programs (src\anti_net\*.cs) into anti_net\, each hostile (_h) and harmless (_b):
rem _fw with the Framework's own C# compiler (ships with Windows), _core with the .NET SDK (a .dll, no starter EXE).
rem The programs are only ever SCANNED by DiE - never run them.
setlocal
cd /d "%~dp0"
if not exist anti_net mkdir anti_net
set "ART=%~dp0..\_build\antinetsamples"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "FAMILIES=net_flags net_init net_tools net_mix"
set DOTNET_CLI_TELEMETRY_OPTOUT=1
set DOTNET_NOLOGO=1

for %%F in (%FAMILIES%) do (
    "%CSC%" /nologo /optimize+ /define:HOSTILE /out:anti_net\%%F_h_fw.exe src\anti_net\%%F.cs src\anti_net\react.cs || exit /b 1
    "%CSC%" /nologo /optimize+ /out:anti_net\%%F_b_fw.exe src\anti_net\%%F.cs src\anti_net\react.cs || exit /b 1
)

for %%F in (%FAMILIES%) do for %%V in (h b) do (
    dotnet build src\anti_net\anti_net.csproj -c Release -v quiet -p:Family=%%F -p:Variant=%%V --artifacts-path "%ART%\%%F_%%V" || exit /b 1
    copy /y "%ART%\%%F_%%V\bin\anti_net\release\%%F_%%V_core.dll" anti_net\ >nul || exit /b 1
)

echo ANTI_NET_SAMPLES_OK
dir /b anti_net
endlocal
