@echo off
REM validate_rootkit.bat - one-click K2 harness launcher (host)
setlocal
set SCRIPT=%~dp0validate_rootkit.py
if "%~1"=="" (
    echo Usage: validate_rootkit.bat ^<dump.raw^>
    exit /b 1
)
python "%SCRIPT%" "%~1"
exit /b %errorlevel%
