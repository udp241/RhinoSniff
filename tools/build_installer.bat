@echo off
setlocal
title RhinoSniff Build + Installer
cd /d "%~dp0.."

echo ========================================
echo  RhinoSniff v3.0.4 - Build + Installer
echo ========================================
echo.

echo [1/4] Cleaning old build...
if exist RhinoSniff.Avalonia\bin rmdir /s /q RhinoSniff.Avalonia\bin
if exist RhinoSniff.Avalonia\obj rmdir /s /q RhinoSniff.Avalonia\obj
if exist installer_output rmdir /s /q installer_output

echo [2/4] Publishing RhinoSniff (.NET 8 Avalonia, win-x64, self-contained)...
dotnet publish RhinoSniff.Avalonia\RhinoSniff.Avalonia.csproj -c Release -r win-x64 --self-contained true
if errorlevel 1 (
    echo.
    echo BUILD FAILED!
    if not "%~1"=="--nopause" pause
    exit /b 1
)
echo Build OK.
echo.

echo [3/4] Looking for Npcap installer...
if exist "tools\npcap.exe" del /q "tools\npcap.exe"
for %%f in ("tools\npcap-*.exe" "npcap-*.exe") do (
    if not exist "tools\npcap.exe" (
        echo Found: %%~f
        copy /y "%%~f" "tools\npcap.exe" >nul
    )
)
if exist "tools\npcap.exe" (
    echo Npcap will be bundled.
) else (
    echo No npcap-*.exe found in tools\ or the repo root - building without it.
    echo Users without Npcap will be offered the download page at the end of setup.
)
echo.

echo [4/4] Compiling installer...
set "ISCC="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if exist "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LocalAppData%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    echo.
    echo ERROR: Inno Setup 6 not found.
    echo Install it from https://jrsoftware.org/isdl.php then run this again.
    if not "%~1"=="--nopause" pause
    exit /b 1
)

"%ISCC%" "tools\installer.iss"
set "RC=%errorlevel%"
if exist "tools\npcap.exe" del /q "tools\npcap.exe"
if not "%RC%"=="0" (
    echo.
    echo INSTALLER BUILD FAILED!
    if not "%~1"=="--nopause" pause
    exit /b 1
)

echo.
echo ========================================
echo  SUCCESS!
echo  Installer: installer_output\RhinoSniff_Setup_v3.0.4.exe
echo ========================================
echo.
if not "%~1"=="--nopause" pause
