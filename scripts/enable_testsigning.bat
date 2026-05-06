@echo off
echo === AIProtect: Enable Test Signing ===
echo This requires Administrator privileges and a reboot.
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Run this script as Administrator.
    pause
    exit /b 1
)

bcdedit /set testsigning on
if %errorlevel% equ 0 (
    echo.
    echo Test signing enabled. Please reboot your computer.
    echo After reboot, you will see "Test Mode" watermark on the desktop.
) else (
    echo.
    echo ERROR: Failed to enable test signing.
    echo If Secure Boot is enabled, you may need to disable it in BIOS first.
)

pause
