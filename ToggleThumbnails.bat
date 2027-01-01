@echo off
setlocal
cd /d "%~dp0"

set "INJ=%~dp0TaskbarHookInjector.exe"
set "DLL=%~dp0TaskbarHook.dll"
set "RUNKEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
set "RUNVAL=TaskbarNoThumbnails"

if not exist "%INJ%" (
    echo [ERROR] TaskbarHookInjector.exe not found.
    pause
    exit /b 1
)
if not exist "%DLL%" (
    echo [ERROR] TaskbarHook.dll not found.
    pause
    exit /b 1
)

start "" /wait "%INJ%" --status
if "%errorlevel%"=="0" goto DEACTIVATE

:ACTIVATE
reg add "%RUNKEY%" /v "%RUNVAL%" /t REG_SZ /d "\"%INJ%\" --watch" /f >nul
start "" "%INJ%" --watch
timeout /t 1 /nobreak >nul
start "" /wait "%INJ%" --status
if "%errorlevel%"=="0" (
    echo [ON] Taskbar thumbnails disabled ^(watcher running + logon autostart added^).
) else (
    echo [WARN] Watcher started, waiting for explorer.exe...
)
timeout /t 2 /nobreak >nul
exit /b 0

:DEACTIVATE
reg delete "%RUNKEY%" /v "%RUNVAL%" /f >nul 2>&1
start "" /wait "%INJ%" --stop
echo [OFF] Taskbar thumbnails restored ^(hook unloaded + watcher stopped + autostart removed^).
timeout /t 2 /nobreak >nul
exit /b 0
