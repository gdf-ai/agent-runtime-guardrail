@echo off
echo === AIProtect: Uninstall Drivers ===
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Run this script as Administrator.
    pause
    exit /b 1
)

echo --- Stopping and removing Minifilter ---
fltmc unload AiProtectFs 2>nul
sc stop AiProtectFs 2>nul
sc delete AiProtectFs 2>nul
del "%WINDIR%\System32\drivers\aiprotect_fs.sys" 2>nul
echo.

echo --- Stopping and removing Network Driver ---
sc stop AiProtectNet 2>nul
sc delete AiProtectNet 2>nul
del "%WINDIR%\System32\drivers\aiprotect_net.sys" 2>nul
echo.

echo --- Stopping and removing Process Driver ---
sc stop AiProtectProc 2>nul
sc delete AiProtectProc 2>nul
del "%WINDIR%\System32\drivers\aiprotect_proc.sys" 2>nul
echo.

echo Done. All AIProtect drivers removed.
pause
