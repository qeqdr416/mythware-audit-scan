@echo off
rem ===========================================================================
rem  Run-MythwareAudit.bat  -  Windows launcher for Scan-MythwareAudit.ps1
rem
rem  Two modes:
rem    (default) LOCAL  - run Scan-MythwareAudit.ps1 from the same folder
rem    (opt-in)  REMOTE - download the .ps1 at a pinned commit from GitHub raw
rem                       into %TEMP% and run it
rem
rem  Remote mode requires filling in REPO_OWNER / REPO_NAME / COMMIT_SHA and
rem  setting USE_REMOTE=1. Left as-is, only the local mode is used.
rem
rem  This launcher does exactly two things: self-elevate, and call PowerShell.
rem  It does not modify any system state.
rem ===========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "PS1_NAME=Scan-MythwareAudit.ps1"
set "OUT_FILE=%~dp0result.json"

rem ---- Remote mode config (keep USE_REMOTE=0 to use the local .ps1 only) ----
set "USE_REMOTE=0"
set "REPO_OWNER=<owner>"
set "REPO_NAME=<repo>"
set "COMMIT_SHA=<40-char-commit-sha>"

rem ---- Admin check; re-launch elevated via UAC if needed ----
net session >nul 2>&1
if not "%errorlevel%"=="0" (
    echo [*] Administrator privileges required. Requesting elevation...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

set "PS1=%~dp0%PS1_NAME%"

if "%USE_REMOTE%"=="1" (
    if "%REPO_OWNER%"=="<owner>" (
        echo [!] USE_REMOTE=1 but REPO_OWNER / REPO_NAME / COMMIT_SHA are unset.
        pause
        exit /b 1
    )
    set "PS1_URL=https://raw.githubusercontent.com/%REPO_OWNER%/%REPO_NAME%/%COMMIT_SHA%/%PS1_NAME%"
    set "PS1=%TEMP%\%PS1_NAME%"

    echo [*] Downloading scanner...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest -Uri '%PS1_URL%' -OutFile '%PS1%' -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop; exit 0 } catch { Write-Host $_.Exception.Message; exit 1 }"
    if errorlevel 1 (
        echo [!] Download failed. Check network, repo name and commit SHA, or use local mode.
        pause
        exit /b 1
    )
)

if not exist "%PS1%" (
    echo [!] Not found: %PS1%
    echo     Put %PS1_NAME% in the same folder as this .bat file.
    pause
    exit /b 1
)

echo [*] Running read-only scan...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -OutputPath "%OUT_FILE%"
set "RC=%errorlevel%"
echo.
if "%RC%"=="0" (
    echo [ok] Done. JSON: %OUT_FILE%
    echo [ok] Markdown: %~dp0result.md
) else (
    echo [!] Scanner exited with code %RC%. See output above.
)
pause
exit /b %RC%
