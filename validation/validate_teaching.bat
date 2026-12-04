@echo off
REM validate_teaching.bat - one-click harness launcher (host)
setlocal
set SCRIPT=%~dp0validate_teaching.py
if "%~1"=="" (
    echo Usage: validate_teaching.bat ^<dump.raw^>
    exit /b 1
)
python "%SCRIPT%" "%~1"
exit /b %errorlevel%
