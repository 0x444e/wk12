@echo off
REM verify_all.cmd - Pre-capture verification for the combined teaching state
setlocal
set PASS=0
set FAIL=0

echo === Combined Teaching State Verification ===
echo.

net user | findstr /i "Alex" >nul
call :check "Primary user Alex present" %errorlevel%

net user | findstr /i "BackupUser" >nul
call :check "BackupUser account present" %errorlevel%

sc query CSTBackupAgent | findstr /i "RUNNING" >nul
call :check "CSTBackupAgent service RUNNING" %errorlevel%

reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword 2>nul | findstr /i "BlueLamp42" >nul
call :check "DefaultPassword LSA secret set" %errorlevel%

sc query CSTLabActive | findstr /i "RUNNING" >nul
call :check "CSTLabActive driver RUNNING" %errorlevel%

sc query CSTLabCycle | findstr /i "STOPPED" >nul
call :check "CSTLabCycle driver STOPPED (unloaded)" %errorlevel%

if exist "C:\ProgramData\CST3510\CSTLabActive.sys" (set EL=0) else (set EL=1)
call :check "Driver files staged in install dir" %EL%

echo.
echo === Result: %PASS% passed, %FAIL% failed ===
if %FAIL%==0 (
    echo ALL CHECKS PASSED - safe to capture.
) else (
    echo DO NOT CAPTURE - fix failures first.
)
goto :eof

:check
if "%~2"=="0" (
    echo [OK ] %~1
    set /a PASS+=1
) else (
    echo [FAIL] %~1
    set /a FAIL+=1
)
goto :eof
