@echo off
REM stage_all.cmd - Combined Week 11 + Week 12 staging for ONE teaching dump
REM Prerequisite: test signing ALREADY enabled and VM rebooted (watermark visible)
REM Run elevated from the folder containing the three component binaries.
REM Self-deletes on completion.

cd /d "%~dp0"
set DST=C:\ProgramData\CST3510
mkdir "%DST%" 2>nul

REM ==============================================================
REM Week 11 -- credential artefacts
REM ==============================================================
echo [*] Installing CSTBackupAgent.exe ...
copy /y CSTBackupAgent.exe "%DST%\" >nul

echo [*] Creating BackupUser account ...
net user BackupUser BlueLamp42 /add
net user BackupUser /comment:"Lab backup service account"
wmic useraccount where "name='BackupUser'" set passwordexpires=false >nul 2>&1

REM Grant BackupUser write access to the install dir so the log file
REM gets created (otherwise fopen fails silently under that account)
icacls "%DST%" /grant BackupUser:(OI)(CI)M >nul 2>&1

echo [*] Creating service (runs as BackupUser -> stores credential) ...
sc create CSTBackupAgent binPath= "%DST%\CSTBackupAgent.exe" start= auto obj= .\BackupUser password= BlueLamp42
sc description CSTBackupAgent "CST Teaching Backup Agent"
sc start CSTBackupAgent

REM Retry once if the service didn't reach RUNNING (Cwk2 lesson:
REM SCM can leave a service in a wait state after a failed first start)
timeout /t 2 /nobreak >nul
sc query CSTBackupAgent | findstr /i "RUNNING" >nul
if errorlevel 1 (
    echo [*] Service not RUNNING - retrying start ...
    sc stop CSTBackupAgent >nul 2>&1
    sc start CSTBackupAgent
)

echo [*] Setting DefaultPassword LSA secret ...
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d "BlueLamp42" /f >nul
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d "BackupUser" /f >nul

REM ==============================================================
REM Week 12 -- kernel artefacts
REM ==============================================================
echo [*] Installing drivers ...
copy /y CSTLabActive.sys "%DST%\" >nul
copy /y CSTLabCycle.sys "%DST%\" >nul

sc create CSTLabActive binPath= "%DST%\CSTLabActive.sys" type= kernel start= demand
echo [*] Starting CSTLabActive (stays loaded) ...
sc start CSTLabActive

sc create CSTLabCycle binPath= "%DST%\CSTLabCycle.sys" type= kernel start= demand
echo [*] Starting then stopping CSTLabCycle (unloaded before capture) ...
sc start CSTLabCycle
timeout /t 3 /nobreak >nul
sc stop CSTLabCycle

REM ==============================================================
REM Benign hint file + self-delete
REM ==============================================================
echo BackupUser account and CSTBackupAgent service created for CST3510 teaching demonstration. > "%DST%\readme.txt"
echo Drivers CSTLabActive (loaded) and CSTLabCycle (unloaded before capture) staged for kernel forensics. >> "%DST%\readme.txt"

echo.
echo [*] Staging complete. Now run:  verify_all.cmd
del "%~f0"
