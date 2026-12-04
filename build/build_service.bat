@echo off
REM build_service.bat - Build CSTBackupAgent.exe (mingw-w64 i686)
setlocal
set OUT=C:\teaching_image_build\components\bundle
set SRC=C:\teaching_image_build\components\service

mkdir %OUT% 2>nul

echo [1/1] CSTBackupAgent.exe (teaching service)...
g++ -m32 -Os -s -static -o %OUT%\CSTBackupAgent.exe %SRC%\service.cpp || goto :fail

echo Build OK. Bundle contents:
dir %OUT%
goto :eof

:fail
echo BUILD FAILED
exit /b 1
