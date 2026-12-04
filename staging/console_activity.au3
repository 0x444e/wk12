; console_activity.au3 - Benign console activity for teaching images
; Generates discovery commands in a cmd window for forensic visibility.
; Distinct from Cwk2 console activity.

#RequireAdmin
Opt("WinWaitDelay", 100)

; Launch elevated cmd
Run(@ComSpec & " /k cd /d %USERPROFILE%\Desktop", "", @SW_SHOW)
WinWait("Administrator:", "", 5)

; Discovery commands
Sleep(500)
Send("whoami{ENTER}")
Sleep(800)
Send("hostname{ENTER}")
Sleep(800)
Send("systeminfo | findstr /B /C:\"OS\"{ENTER}")
Sleep(1200)
Send("net user{ENTER}")
Sleep(1200)
Send("net localgroup administrators{ENTER}")
Sleep(1200)
Send("net start{ENTER}")
Sleep(1200)
Send("sc query type= service state= all{ENTER}")
Sleep(2000)
Send("tasklist{ENTER}")
Sleep(1200)
Send("driverquery{ENTER}")
Sleep(1500)
Send("reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\" /v ProductName{ENTER}")
Sleep(1000)
Send("ipconfig /all{ENTER}")
Sleep(1500)
Send("netstat -ano{ENTER}")
Sleep(1500)
Send("echo --- Console activity complete ---{ENTER}")
Sleep(500)

; Keep window open
While 1
    Sleep(1000)
WEnd
