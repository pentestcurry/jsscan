@echo off
rem JS Scanner desktop launcher (double-click friendly).
rem Starts the server in WSL detached, waits for health, opens the browser.
setlocal
set "PROJ=D:\Project_workspace\JS_SCANNER"
set "URL=http://127.0.0.1:8080"

rem Already up? Just open the browser.
powershell -NoProfile -Command "try { $h=Invoke-RestMethod -Uri '%URL%/api/health' -TimeoutSec 3; if ($h.status -eq 'ok') { exit 0 } else { exit 1 } } catch { exit 1 }"
if not errorlevel 1 (
    start "" "%URL%"
    exit /b 0
)

rem Start the server in WSL, detached, logging to data\server.log.
rem Use a minimised window (NOT hidden): wsl.exe needs a console to survive.
start "JS Scanner server" /min wsl --exec bash -c "cd /mnt/d/Project_workspace/JS_SCANNER && exec ./_start_serve.sh > data/server.log 2>&1"

rem Wait up to ~4 minutes for the dashboard to answer, then open it.
rem (ping as the sleep: `timeout` needs a console and fails without one.)
for /L %%i in (1,1,120) do (
    powershell -NoProfile -Command "try { $h=Invoke-RestMethod -Uri '%URL%/api/health' -TimeoutSec 2; if ($h.status -eq 'ok') { exit 0 } else { exit 1 } } catch { exit 1 }"
    if not errorlevel 1 (
        start "" "%URL%"
        exit /b 0
    )
    ping -n 3 127.0.0.1 >nul
)
echo.
echo JS Scanner did not come up within 4 minutes.
echo Server log: %PROJ%\data\server.log
pause
