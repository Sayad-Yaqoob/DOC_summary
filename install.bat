@echo off
setlocal
echo ============================================================================
echo   PKCERT Report Generator - Windows Installer
echo ============================================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set EXIT_CODE=%ERRORLEVEL%
echo.
if %EXIT_CODE% neq 0 (
    echo Installation failed with exit code %EXIT_CODE%.
) else (
    echo You can now launch "PKCERT Report Generator" from your Desktop, Start Menu,
    echo or directly by double-clicking "PKCERT Report Generator.exe" in this folder.
)
if not defined PKCERT_NO_PAUSE pause
exit /b %EXIT_CODE%
