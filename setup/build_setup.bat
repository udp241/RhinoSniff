@echo off
setlocal enabledelayedexpansion
title RhinoSniff - Build Custom Setup (single file)
cd /d "%~dp0.."

set "APPPUB=RhinoSniff.Avalonia\bin\Release\net8.0\win-x64\publish"
set "PROJ=setup\RhinoSniffSetup"
set "OUT=setup_output"

echo ============================================
echo  RhinoSniff v3.0.3 - Custom Installer (1 file)
echo ============================================
echo.

echo [1/6] Cleaning...
if exist "RhinoSniff.Avalonia\bin" rmdir /s /q "RhinoSniff.Avalonia\bin"
if exist "RhinoSniff.Avalonia\obj" rmdir /s /q "RhinoSniff.Avalonia\obj"
if exist "%PROJ%\bin" rmdir /s /q "%PROJ%\bin"
if exist "%PROJ%\obj" rmdir /s /q "%PROJ%\obj"
if exist "%PROJ%\RhinoSniff.payload.zip" del /q "%PROJ%\RhinoSniff.payload.zip"
if exist "%PROJ%\npcap.exe" del /q "%PROJ%\npcap.exe"
if exist "%OUT%" rmdir /s /q "%OUT%"
mkdir "%OUT%"
echo.

echo [2/6] Publishing RhinoSniff (.NET 8 Avalonia, self-contained win-x64)...
dotnet publish RhinoSniff.Avalonia\RhinoSniff.Avalonia.csproj -c Release -r win-x64 --self-contained true
if errorlevel 1 ( echo. & echo APP BUILD FAILED! & if not "%~1"=="--nopause" pause & exit /b 1 )
if not exist "%APPPUB%\RhinoSniff.Avalonia.exe" (
    echo. & echo ERROR: published app not found at %APPPUB%\RhinoSniff.Avalonia.exe
    if not "%~1"=="--nopause" pause & exit /b 1
)
echo App build OK.
echo.

echo [3/6] Packing payload into the installer project...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Compress-Archive -Path '%APPPUB%\*' -DestinationPath '%PROJ%\RhinoSniff.payload.zip' -Force"
if errorlevel 1 ( echo. & echo PAYLOAD ZIP FAILED! & if not "%~1"=="--nopause" pause & exit /b 1 )
echo Payload packed.
echo.

echo [4/6] Looking for Npcap to bundle...
for %%f in ("tools\npcap-*.exe" "npcap-*.exe") do (
    if not exist "%PROJ%\npcap.exe" (
        echo Found: %%~f  (will be bundled)
        copy /y "%%~f" "%PROJ%\npcap.exe" >nul
    )
)
if not exist "%PROJ%\npcap.exe" (
    echo No npcap-*.exe in tools\ or repo root.
    echo Installer will open the Npcap download page at the end instead.
)
echo.

echo [5/6] Publishing single-file installer...
dotnet publish "%PROJ%\RhinoSniffSetup.csproj" -c Release -r win-x64 ^
  --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true ^
  -p:EnableCompressionInSingleFile=true -o "%OUT%"
set "RC=%errorlevel%"

echo.
echo [6/6] Cleaning staged payload...
if exist "%PROJ%\RhinoSniff.payload.zip" del /q "%PROJ%\RhinoSniff.payload.zip"
if exist "%PROJ%\npcap.exe" del /q "%PROJ%\npcap.exe"
if exist "%OUT%\RhinoSniff_Setup.pdb" del /q "%OUT%\RhinoSniff_Setup.pdb"

if not "%RC%"=="0" ( echo. & echo INSTALLER BUILD FAILED! & if not "%~1"=="--nopause" pause & exit /b 1 )

echo.
echo ============================================
echo  SUCCESS
echo  Single file: %OUT%\RhinoSniff_Setup.exe
echo ============================================
echo.
if not "%~1"=="--nopause" pause
