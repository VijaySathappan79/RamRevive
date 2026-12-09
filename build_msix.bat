@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    set "PY=python"
)

echo ==================================================
echo  RamRevive Microsoft Store MSIX Packager
echo ==================================================

"%PY%" build_msix.py %*
if errorlevel 1 (
    echo.
    echo [ERROR] MSIX packaging failed. Check the messages above.
    exit /b 1
)

echo.
echo MSIX packaging complete! Outputs are in dist\RamRevive_*_x64.msix and dist\RamRevive_*_x64.msixupload
endlocal
