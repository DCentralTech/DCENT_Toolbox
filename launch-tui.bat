@echo off
REM ============================================================
REM  DCENT_OS Toolbox - launch the Textual keygen TUI
REM Repo: the toolbox (editable install -> live code)
REM
REM  Launches via the Windows Python launcher (`py -3 -m dcent_toolbox`)
REM  instead of a bare `dcent`. A bare `dcent` resolves through PATH and
REM  can land on an unrelated venv that lacks Textual (the TUI dependency),
REM  which fails with "Textual is not installed". `py -3` selects a
REM  registered base Python 3 install regardless of PATH/venv shadowing.
REM
REM  Discovery is OPT-IN: the TUI opens with an empty fleet.
REM  Press  R  to scan --scan's range; press  R  again to re-scan.
REM
REM  Usage:
REM    launch-tui.bat              opt-in, --scan defaults to .101.0/24
REM    launch-tui.bat --auto-scan  scan on launch (old behavior)
REM    launch-tui.bat --no-fx      pause animated FX and skip rainbow timer
REM    launch-tui.bat --mock       offline deterministic demo
REM    launch-tui.bat --targets 203.0.113.139,203.0.113.79
REM    launch-tui.bat <any dcent-tui args...>   pass-through
REM ============================================================
setlocal
cd /d "%~dp0"

REM Resolve a Python interpreter that can import dcent_toolbox + textual.
REM Prefer the Windows launcher (registry-based, ignores venv PATH shadowing);
REM fall back to `python`, then a bare `dcent` shim if neither launcher exists.
set "DCENT_PY="
where py >nul 2>&1 && set "DCENT_PY=py -3 -m dcent_toolbox"
if not defined DCENT_PY (
    where python >nul 2>&1 && set "DCENT_PY=python -m dcent_toolbox"
)
if not defined DCENT_PY (
    where dcent >nul 2>&1 && set "DCENT_PY=dcent"
)
if not defined DCENT_PY (
    echo [launch-tui] No Python launcher found. Install Python 3 from python.org
    echo              or run:  pip install -e projects\dcent-toolbox
    pause
    endlocal
    exit /b 1
)

REM Default: point the (R-triggered) scan at the D-Central live fleet subnet.
REM With explicit args, pass them straight through (set --scan yourself if needed).
if "%~1"=="" (
    %DCENT_PY% tui --scan 203.0.113.0/24
) else (
    %DCENT_PY% tui %*
)

set RC=%ERRORLEVEL%
if not "%RC%"=="0" (
    echo.
    echo [launch-tui] dcent tui exited with code %RC%   (launcher: %DCENT_PY%^)
    pause
)
endlocal
