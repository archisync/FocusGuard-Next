@echo off
rem Double-click to build FocusGuard: production and test MSIs, Chromium CRXs, and Firefox XPIs.
rem The release files go in a version-number folder beside this file.
rem When Mozilla.txt is present, the build signs the selected Firefox XPIs before writing checksums.
rem Options: -NoBump -Bump -SkipTests -ProdOnly -TestOnly -NoExtensions -SignFirefox -Redetect (see compile.ps1)
setlocal
title FocusGuard - local build
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0compile.ps1" %*
set "EXITCODE=%ERRORLEVEL%"
echo.
if "%EXITCODE%"=="0" (
    echo Done. The versioned downloads, release notes and checksums are in the release folder.
) else (
    echo The build did not finish. See the messages above.
)
pause
exit /b %EXITCODE%
