@echo off
echo [*] Stopping WEF.Server...
taskkill /IM WEF.Server.exe /F >nul 2>&1
if errorlevel 1 (
    echo [-] WEF.Server is not running.
) else (
    echo [+] WEF.Server stopped.
)
