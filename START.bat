@echo off
chcp 65001 >nul 2>&1
setlocal EnableDelayedExpansion

:: ============================================================
::  WEF Security Analytics Platform - Startup
::  Usage:
::    START.bat           -> run from publish\WEF.Server.exe  (default)
::    START.bat dev       -> run via dotnet run (requires SDK)
::    START.bat build     -> build solution then run (requires SDK)
::
::  Default credentials:
::    Username: eventadmin
::    Password: qw12!@
::
::  URL: http://localhost:5199
:: ============================================================

set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"
set "SERVER_PROJECT=%ROOT%\src\WEF.Server"
set "PUBLISH_EXE=%ROOT%\publish\WEF.Server.exe"
set "SOLUTION=%ROOT%\WEF.sln"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=prod"

:: ── Header ──────────────────────────────────────────────────
echo.
echo   WEF Security Analytics Platform
echo   ==================================
echo.

:: ── Check .NET 8 Runtime ────────────────────────────────────
echo [*] Checking .NET 8 Runtime...
dotnet --list-runtimes 2>nul | findstr /i "Microsoft.AspNetCore.App 8." >nul 2>&1
if errorlevel 1 (
    echo [-] ERROR: .NET 8 Runtime not found.
    echo.
    echo     Install the .NET 8 Hosting Bundle from the offline installer
    echo     included with this package, or contact your system administrator.
    echo.
    pause
    exit /b 1
)
echo [+] .NET 8 Runtime found.
echo.

:: ── Dispatch by mode ────────────────────────────────────────
if /i "%MODE%"=="prod"  goto :run_prod
if /i "%MODE%"=="dev"   goto :run_dev
if /i "%MODE%"=="build" goto :run_build

echo [-] Unknown mode: %MODE%
echo     Usage: START.bat [prod^|dev^|build]
pause
exit /b 1


:: ── PROD: run published exe (no SDK required) ───────────────
:run_prod
if not exist "%PUBLISH_EXE%" (
    echo [-] Published executable not found:
    echo     %PUBLISH_EXE%
    echo.
    echo     To publish the application, run on a machine with the .NET SDK:
    echo       dotnet publish src\WEF.Server -c Release -r win-x64 --self-contained false -o publish
    echo.
    pause
    exit /b 1
)

echo [*] Starting from published build...
echo     URL  : http://localhost:5199
echo     Stop : Ctrl+C
echo.

start "" cmd /c "timeout /t 5 /nobreak >nul 2>&1 & start http://localhost:5199"
cd /d "%ROOT%\publish"
WEF.Server.exe
echo.
echo [!] Server exited (code: %ERRORLEVEL%). Press any key to close.
pause >nul
goto :eof


:: ── DEV: dotnet run (requires .NET SDK + local NuGet cache) ─
:run_dev
dotnet --version >nul 2>&1
if errorlevel 1 (
    echo [-] .NET SDK not found. Dev mode requires the full SDK.
    echo     On air-gapped machines use:  START.bat prod
    pause
    exit /b 1
)

echo [*] Starting in development mode...
echo     URL  : http://localhost:5199
echo     Stop : Ctrl+C
echo.

start "" cmd /c "timeout /t 6 /nobreak >nul 2>&1 & start http://localhost:5199"
dotnet run --project "%~dp0src\WEF.Server\WEF.Server.csproj"
echo.
echo [!] Server exited. Press any key to close.
pause >nul
goto :eof


:: ── BUILD: compile then run ──────────────────────────────────
:run_build
dotnet --version >nul 2>&1
if errorlevel 1 (
    echo [-] .NET SDK not found. Build mode requires the full SDK.
    echo     On air-gapped machines use:  START.bat prod
    pause
    exit /b 1
)

echo [*] Building solution (Release)...
dotnet build "%SOLUTION%" -c Release --nologo
if errorlevel 1 (
    echo [-] Build failed. See errors above.
    pause
    exit /b 1
)
echo [+] Build succeeded.
echo.
echo [*] Starting...
echo     URL  : http://localhost:5199
echo     Stop : Ctrl+C
echo.

start "" cmd /c "timeout /t 6 /nobreak >nul 2>&1 & start http://localhost:5199"
dotnet run --project "%~dp0src\WEF.Server\WEF.Server.csproj" --no-build -c Release
echo.
echo [!] Server exited. Press any key to close.
pause >nul
goto :eof
