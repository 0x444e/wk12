@echo off
REM stage_filter.cmd - K2 staging: load CSTLabFilter AFTER stage_all.cmd
REM Prerequisites: stage_all.cmd already run (CSTLabActive loaded,
REM CSTLabCycle unloaded). Test signing ON. Run elevated, from the
REM folder containing CSTLabFilter.sys. Self-deletes on completion.

cd /d "%~dp0"
set DST=C:\ProgramData\CST3510

echo [*] Installing CSTLabFilter.sys ...
copy /y CSTLabFilter.sys "%DST%\" >nul

sc create CSTLabFilter binPath= "%DST%\CSTLabFilter.sys" type= kernel start= demand
sc description CSTLabFilter "CST3510 teaching filter component"

echo [*] Starting CSTLabFilter (detaches from linked module list once running) ...
sc start CSTLabFilter
timeout /t 2 /nobreak >nul
sc query CSTLabFilter | findstr /i "RUNNING" >nul
if errorlevel 1 (
    echo [*] Not RUNNING - retrying start ...
    sc stop CSTLabFilter >nul 2>&1
    sc start CSTLabFilter
)

echo [*] Verifying companion drivers ...
sc query CSTLabActive | findstr /i "STATE"
sc query CSTLabCycle  | findstr /i "STATE"
sc query CSTLabFilter | findstr /i "STATE"

echo.
echo [*] K2 staging complete. Capture with WinPmem now:
echo     week_12_kernel_lab_sample.raw
del "%~f0"
