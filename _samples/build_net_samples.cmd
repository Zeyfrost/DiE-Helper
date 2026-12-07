@echo off
rem Builds the Helper's .NET test samples (needs the .NET SDK; NuGet restores Costura.Fody and Newtonsoft.Json).
rem The samples are only ever SCANNED by DiE - never run them. Build output goes to ..\_build\netsamples.
setlocal
cd /d "%~dp0"
set "ART=%~dp0..\_build\netsamples"
set "PUB=%ART%\publish"
set DOTNET_CLI_TELEMETRY_OPTOUT=1
set DOTNET_NOLOGO=1

rem single-file bundle, framework-dependent (files stored as they are)
dotnet publish src\net_bundle -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true --artifacts-path "%ART%" -o "%PUB%\bundle" || exit /b 1
copy /y "%PUB%\bundle\net_bundle.exe" net_bundle.exe >nul || exit /b 1
rem single-file bundle, self-contained, trimmed and compressed (entries deflated)
dotnet publish src\net_bundle -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=true -p:EnableCompressionInSingleFile=true --artifacts-path "%ART%" -o "%PUB%\bundle_sc" || exit /b 1
copy /y "%PUB%\bundle_sc\net_bundle.exe" net_bundle_sc.exe >nul || exit /b 1

rem Costura.Fody: Newtonsoft.Json embedded as a compressed resource
dotnet build src\net_costura -c Release --artifacts-path "%ART%" || exit /b 1
for /r "%ART%\bin\net_costura" %%F in (net_costura.exe) do if exist "%%F" copy /y "%%F" net_costura.exe >nul

rem an assembly hidden in a manifest resource (Framework csc ships with Windows)
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
"%CSC%" /nologo /target:library /out:"%ART%\hidden.dll" src\net_embedded\hidden.cs || exit /b 1
"%CSC%" /nologo /out:net_embedded.exe /resource:"%ART%\hidden.dll",payload.bin src\net_embedded\loader.cs || exit /b 1

rem scrambled names in interfaces, overrides, generics, properties and events (renaming must keep them matched)
"%CSC%" /nologo /out:net_rich_obf.exe src\net_rich\rich_obf.cs || exit /b 1

rem strings behind decryptor calls (XOR over InitializeArray data, Base64, a string table filled in .cctor)
"%CSC%" /nologo /optimize+ /out:net_strings_obf.exe src\net_strings\strings_obf.cs || exit /b 1

echo NET_SAMPLES_OK
dir /b net_*.exe
endlocal
