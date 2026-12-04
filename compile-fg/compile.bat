@echo off
rem Double-click to build FocusGuard: production + test MSI installers, Chrome CRX (+ Web Store zip)
rem and Firefox XPI, all collected in a version-number folder beside this file.
rem Options: -NoBump -Bump -SkipTests -ProdOnly -TestOnly -NoExtensions -SignFirefox -Redetect (see compile.ps1)
setlocal
title FocusGuard - local build
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0compile.ps1" %*
set "EXITCODE=%ERRORLEVEL%"
echo.
if "%EXITCODE%"=="0" (
    echo Done. The versioned downloads are in a version-number folder beside this file.
) else (
    echo The build did not finish. See the messages above.
)
pause
exit /b %EXITCODE%
