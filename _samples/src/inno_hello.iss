; Inno Setup test sample: a setup that carries our own hello builds and a text file. Built by build_samples.cmd with
; Inno Setup's compiler (ISCC.exe, when ISCC is set); the setup is only scanned, never run.
;   ISCC /Q /O<folder> /F<name> /DComp=lzma2 inno_hello.iss    (Comp: lzma2, zip, bzip or none)
#ifndef Comp
  #define Comp "lzma2"
#endif

[Setup]
AppName=Inno hello sample
AppVersion=1.0
DefaultDirName={autopf}\InnoHelloSample
PrivilegesRequired=lowest
Compression={#Comp}
SolidCompression=yes
Uninstallable=no
DisableProgramGroupPage=yes

[Files]
Source: "..\hello64.exe"; DestDir: "{app}"
Source: "..\hello_dll64.dll"; DestDir: "{app}\lib"
Source: "inno_readme.txt"; DestDir: "{app}\doc"
