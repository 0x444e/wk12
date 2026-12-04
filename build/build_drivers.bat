@echo off
REM build_drivers.bat - Build CSTLabActive.sys, CSTLabCycle.sys and CSTLabFilter.sys
REM Run from WDK 7.1.0 Build Environment (Windows 7 x86 Free)
setlocal
set BASE=C:\teaching_image_build
set BUNDLE=%BASE%\components\bundle

mkdir %BUNDLE% 2>nul

REM --- Active driver ---
echo [1/3] CSTLabActive.sys ...
cd /d %BASE%\components\driver_active
build -ceZ
if errorlevel 1 goto :fail
if exist %BASE%\components\driver_active\objfre_win7_x86\i386\CSTLabActive.sys (
    copy /y %BASE%\components\driver_active\objfre_win7_x86\i386\CSTLabActive.sys %BUNDLE%\
) else if exist %BASE%\components\driver_active\obj\i386\CSTLabActive.sys (
    copy /y %BASE%\components\driver_active\obj\i386\CSTLabActive.sys %BUNDLE%\
) else (
    echo ERROR: CSTLabActive.sys not found after build
    goto :fail
)

REM --- Cycle driver ---
echo [2/3] CSTLabCycle.sys ...
cd /d %BASE%\components\driver_cycle
build -ceZ
if errorlevel 1 goto :fail
if exist %BASE%\components\driver_cycle\objfre_win7_x86\i386\CSTLabCycle.sys (
    copy /y %BASE%\components\driver_cycle\objfre_win7_x86\i386\CSTLabCycle.sys %BUNDLE%\
) else if exist %BASE%\components\driver_cycle\obj\i386\CSTLabCycle.sys (
    copy /y %BASE%\components\driver_cycle\obj\i386\CSTLabCycle.sys %BUNDLE%\
) else (
    echo ERROR: CSTLabCycle.sys not found after build
    goto :fail
)

REM --- Filter driver (K2 rootkit-style component) ---
echo [3/3] CSTLabFilter.sys ...
cd /d %BASE%\components\driver_filter
build -ceZ
if errorlevel 1 goto :fail
if exist %BASE%\components\driver_filter\objfre_win7_x86\i386\CSTLabFilter.sys (
    copy /y %BASE%\components\driver_filter\objfre_win7_x86\i386\CSTLabFilter.sys %BUNDLE%\
) else if exist %BASE%\components\driver_filter\obj\i386\CSTLabFilter.sys (
    copy /y %BASE%\components\driver_filter\obj\i386\CSTLabFilter.sys %BUNDLE%\
) else (
    echo ERROR: CSTLabFilter.sys not found after build
    goto :fail
)

echo.
echo Build OK. Bundle contents:
dir %BUNDLE%
goto :eof

:fail
echo BUILD FAILED
exit /b 1
