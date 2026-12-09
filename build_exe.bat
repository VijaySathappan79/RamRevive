@echo off
setlocal
cd /d "%~dp0"

set "MODE=%~1"
if "%MODE%"=="" set "MODE=onefile"

if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

echo ==================================================
echo  RamRevive Windows .EXE Builder (%MODE%)
echo ==================================================

"%PY%" build_exe.py --mode %MODE%
if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. Check the messages above.
    exit /b 1
)

echo.
echo Build complete! Output is in the dist\ folder.
if "%MODE%"=="onefile" (
    echo Executable: "%cd%\dist\RamRevive.exe"
) else (
    echo Executable: "%cd%\dist\RamRevive\RamRevive.exe"
)
endlocal
