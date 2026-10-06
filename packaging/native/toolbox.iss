; One-folder payload; per-user install does not request administrator rights.
#ifndef PayloadDir
  #error PayloadDir is required
#endif
#ifndef OutputDir
  #error OutputDir is required
#endif
#ifndef BuildVersion
  #error BuildVersion is required
#endif
#ifndef ArtifactStem
  #error ArtifactStem is required
#endif
[Setup]
AppId={{523351F3-549B-4B66-9E44-04E686598042}
AppName=D-Central Toolbox
AppVersion={#BuildVersion}
AppPublisher=D-Central Technologies
AppPublisherURL=https://d-central.tech
AppSupportURL=https://d-central.tech/fund/
DefaultDirName={localappdata}\Programs\D-Central\Toolbox
DefaultGroupName=D-Central Toolbox
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#ArtifactStem}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\dcent.exe
DisableProgramGroupPage=yes
CloseApplications=no
SetupLogging=yes
[Files]
Source: "{#PayloadDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\D-Central Toolbox"; Filename: "{cmd}"; Parameters: "/K """"{app}\dcent.exe"" --help"""; WorkingDir: "{app}"
Name: "{group}\Support development"; Filename: "https://d-central.tech/fund/"
[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\dcent.exe"; ValueType: string; ValueData: "{app}\dcent.exe"; Flags: uninsdeletekey
