@echo off
echo === AIProtect: Install and Load Drivers ===
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Run this script as Administrator.
    pause
    exit /b 1
)

set DRIVER_DIR=%~dp0..\kernel
set SYS_DIR=%WINDIR%\System32\drivers

echo --- Installing Process Driver ---
copy /y "%DRIVER_DIR%\proc\x64\Debug\aiprotect_proc.sys" "%SYS_DIR%\" >nul
sc create AiProtectProc type= kernel start= demand binPath= "%SYS_DIR%\aiprotect_proc.sys"
sc start AiProtectProc
echo.

echo --- Installing Network Driver ---
copy /y "%DRIVER_DIR%\net\x64\Debug\aiprotect_net.sys" "%SYS_DIR%\" >nul
sc create AiProtectNet type= kernel start= demand binPath= "%SYS_DIR%\aiprotect_net.sys"
sc start AiProtectNet
echo.

echo --- Installing Minifilter Driver ---
copy /y "%DRIVER_DIR%\fs\x64\Debug\aiprotect_fs.sys" "%SYS_DIR%\" >nul
sc create AiProtectFs type= filesys start= demand binPath= "%SYS_DIR%\aiprotect_fs.sys"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\AiProtectFs\Instances" /v DefaultInstance /t REG_SZ /d "AiProtect Instance" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\AiProtectFs\Instances\AiProtect Instance" /v Altitude /t REG_SZ /d "370020" /f >nul
reg add "HKLM\SYSTEM\CurrentControlSet\Services\AiProtectFs\Instances\AiProtect Instance" /v Flags /t REG_DWORD /d 0 /f >nul
fltmc load AiProtectFs
echo.

echo --- Status ---
sc query AiProtectProc | findstr STATE
sc query AiProtectNet | findstr STATE
fltmc | findstr AiProtect
echo.
echo Done. Drivers are loaded and ready.
pause
