; RhinoSniff Installer - Inno Setup 6 script
; Lives in tools\  -  every path below is relative to this folder.
; Build: run tools\build_installer.bat (publishes the app first, works from anywhere).
; Keep MyAppVersion in sync with <Version> in RhinoSniff\RhinoSniff.csproj.

#define MyAppName      "RhinoSniff"
#define MyAppVersion   "3.0.3"
#define MyAppPublisher "Rhino"
#define MyAppURL       "https://github.com/udp241/RhinoSniff"
#define MyAppExeName   "RhinoSniff.exe"
#define RepoRoot       ".."
#define PublishDir     RepoRoot + "\RhinoSniff\bin\Release\net6.0-windows10.0.19041.0\win-x64\publish"

[Setup]
AppId={{8F3B2A1C-5D4E-4F6A-9B8C-7E2D1A3F5B6C}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
AppCopyright=Copyright (C) 2026 {#MyAppPublisher}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoDescription={#MyAppName} Setup
VersionInfoCompany={#MyAppPublisher}

DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableWelcomePage=no
DisableDirPage=auto
DisableReadyPage=no
UsePreviousAppDir=yes
CloseApplications=yes
RestartApplications=no

OutputDir={#RepoRoot}\installer_output
OutputBaseFilename=RhinoSniff_Setup_v{#MyAppVersion}
SetupIconFile={#RepoRoot}\RhinoSniff\rhinosniff-ico.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} v{#MyAppVersion}

WizardStyle=modern
WizardImageFile=wizard-sidebar.bmp,wizard-sidebar-2x.bmp,wizard-sidebar-3x.bmp
WizardSmallImageFile=wizard-small.bmp,wizard-small-2x.bmp,wizard-small-3x.bmp

Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=admin
MinVersion=10.0
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
UsedUserAreasWarning=no

[Messages]
WelcomeLabel1=Welcome to [name]
WelcomeLabel2=This will install [name/ver] on your computer.%n%nRhinoSniff is a free packet sniffer and network analysis tool for Windows: live capture, per-IP traffic stats, game filters, GeoIP, ARP and traffic control.%n%nClose RhinoSniff if it is running, then click Next.
FinishedHeadingLabel=[name] is ready
FinishedLabel=[name] has been installed. Launch it from your desktop or the Start menu.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "npcap.exe"; DestDir: "{tmp}"; Flags: ignoreversion deleteafterinstall skipifsourcedoesntexist; Check: not IsNpcapInstalled

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{tmp}\npcap.exe"; Parameters: "/winpcap_mode"; StatusMsg: "Installing the Npcap capture driver (follow the prompts)..."; Flags: waituntilterminated skipifdoesntexist; Check: not IsNpcapInstalled
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent shellexec

[Code]
function IsNpcapInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Npcap') or
            RegKeyExists(HKLM, 'SOFTWARE\Npcap') or
            RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\npcap');
end;

// If Npcap still isn't there when the wizard finishes (not bundled, or the
// user cancelled its installer), offer to open the official download page.
procedure CurPageChanged(CurPageID: Integer);
var
  ErrCode: Integer;
begin
  if (CurPageID = wpFinished) and (not WizardSilent) and (not IsNpcapInstalled) then
  begin
    if MsgBox('RhinoSniff needs the Npcap capture driver, which is not installed yet.' + #13#10#13#10 +
              'Open the Npcap download page now?', mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://npcap.com/#download', '', '', SW_SHOWNORMAL, ewNoWait, ErrCode);
  end;
end;

// Ask before wiping settings/labels/filters on uninstall (silent uninstall = wipe, as before).
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{userappdata}\RhinoSniff');
    if DirExists(DataDir) then
    begin
      if UninstallSilent or
         (MsgBox('Also delete your RhinoSniff settings, labels and saved filters?',
                 mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES) then
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
