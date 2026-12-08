@echo off
rem ===========================================================================
rem  Run-MythwareAudit.bat  -  Windows launcher for Scan-MythwareAudit.ps1
rem
rem  Two modes:
rem    (default) LOCAL  - run Scan-MythwareAudit.ps1 from the same folder
rem    (opt-in)  REMOTE - download the .ps1 at a pinned commit from GitHub raw
rem                       into %TEMP% and run it
rem
rem  Remote mode is off by default (USE_REMOTE=0). The repository fields below
rem  are already filled in and pinned to an immutable commit SHA, so switching
rem  USE_REMOTE to 1 fetches exactly the reviewed revision, not "whatever main
rem  is today".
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
set "REPO_OWNER=qeqdr416"
set "REPO_NAME=mythware-audit-scan"
set "COMMIT_SHA=08a7cecb317ffad3b4cc665bf7fc33c1dc64ba8f"

rem ---- Admin check; re-launch elevated via UAC if needed ----
net session >nul 2>&1
if not "%errorlevel%"=="0" (
    echo [*] Administrator privileges required. Requesting elevation...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

set "PS1=%~dp0%PS1_NAME%"

if not "%USE_REMOTE%"=="1" goto :run_local

rem Delayed expansion is required here: %PS1% and %PS1_URL% are assigned inside
rem this block, and normal expansion would substitute their pre-block values.
setlocal EnableDelayedExpansion

if "!REPO_OWNER!"=="" goto :remote_misconfigured
if "!REPO_OWNER!"=="<owner>" goto :remote_misconfigured
if "!COMMIT_SHA!"=="" goto :remote_misconfigured
if "!COMMIT_SHA!"=="<40-char-commit-sha>" goto :remote_misconfigured

set "PS1_URL=https://raw.githubusercontent.com/!REPO_OWNER!/!REPO_NAME!/!COMMIT_SHA!/!PS1_NAME!"
set "PS1=!TEMP!\!PS1_NAME!"

echo [*] Downloading scanner from pinned commit !COMMIT_SHA! ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Invoke-WebRequest -Uri '!PS1_URL!' -OutFile '!PS1!' -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop; exit 0 } catch { Write-Host $_.Exception.Message; exit 1 }"
if errorlevel 1 goto :remote_download_failed

endlocal & set "PS1=%TEMP%\%PS1_NAME%"
goto :run_local

:remote_misconfigured
echo [!] USE_REMOTE=1 but REPO_OWNER / REPO_NAME / COMMIT_SHA are not filled in.
pause
exit /b 1

:remote_download_failed
echo [!] Download failed. Check network, repo name and commit SHA, or use local mode.
pause
exit /b 1

:run_local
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
