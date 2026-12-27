@echo off
setlocal
echo ========================================
echo  RhinoSniff Build Script (Windows x64)
echo ========================================
echo.

cd /d "%~dp0"

echo Cleaning old build artifacts...
if exist RhinoSniff.Avalonia\bin rmdir /s /q RhinoSniff.Avalonia\bin
if exist RhinoSniff.Avalonia\obj rmdir /s /q RhinoSniff.Avalonia\obj
echo Done.
echo.

echo Restoring NuGet packages...
dotnet restore RhinoSniff.sln
if errorlevel 1 (
    echo ERROR: Restore failed!
    if not "%~1"=="--nopause" pause
    exit /b 1
)
echo.

echo Publishing RhinoSniff (.NET 8 Avalonia, win-x64)...
dotnet publish RhinoSniff.Avalonia\RhinoSniff.Avalonia.csproj -c Release -r win-x64 --self-contained true
if errorlevel 1 (
    echo ERROR: Build failed!
    if not "%~1"=="--nopause" pause
    exit /b 1
)
echo.

echo ========================================
echo  BUILD SUCCESSFUL
echo ========================================
echo.
echo Output folder:
echo   RhinoSniff.Avalonia\bin\Release\net8.0\win-x64\publish\
echo.
echo Executable:
echo   RhinoSniff.Avalonia\bin\Release\net8.0\win-x64\publish\RhinoSniff.Avalonia.exe
echo.
echo Copy the entire publish folder if moving it elsewhere.
echo.
if not "%~1"=="--nopause" pause
