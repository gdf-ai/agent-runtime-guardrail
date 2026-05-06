@echo off
echo === AIProtect: Test-Sign Drivers ===
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Run this script as Administrator.
    pause
    exit /b 1
)

REM Find signtool and makecert from Windows SDK
set SDK_BIN=
for /d %%d in ("C:\Program Files (x86)\Windows Kits\10\bin\10.*") do set SDK_BIN=%%d\x64
if "%SDK_BIN%"=="" (
    echo ERROR: Windows SDK not found. Install Windows SDK or WDK.
    pause
    exit /b 1
)
echo Using SDK tools from: %SDK_BIN%
echo.

set SIGNTOOL=%SDK_BIN%\signtool.exe
set MAKECERT=%SDK_BIN%\makecert.exe
set CERTMGR=%SDK_BIN%\certmgr.exe
set CERT_STORE=PrivateCertStore
set CERT_NAME=AiProtectTestCert

REM Create test certificate (if not already created)
echo --- Creating test certificate ---
"%MAKECERT%" -r -pe -ss %CERT_STORE% -n "CN=%CERT_NAME%" "%CERT_NAME%.cer" 2>nul
if %errorlevel% neq 0 (
    echo Certificate may already exist, continuing...
)

REM Install certificate to Trusted Root and Trusted Publishers
echo --- Installing certificate to trusted stores ---
certutil -addstore Root "%CERT_NAME%.cer" >nul 2>&1
certutil -addstore TrustedPublisher "%CERT_NAME%.cer" >nul 2>&1
echo.

set DRIVER_DIR=%~dp0..\kernel

echo --- Signing Process Driver ---
"%SIGNTOOL%" sign /s %CERT_STORE% /n %CERT_NAME% /t http://timestamp.digicert.com /fd sha256 "%DRIVER_DIR%\proc\x64\Debug\aiprotect_proc.sys"
echo.

echo --- Signing File System Driver ---
"%SIGNTOOL%" sign /s %CERT_STORE% /n %CERT_NAME% /t http://timestamp.digicert.com /fd sha256 "%DRIVER_DIR%\fs\x64\Debug\aiprotect_fs.sys"
echo.

echo --- Signing Network Driver ---
"%SIGNTOOL%" sign /s %CERT_STORE% /n %CERT_NAME% /t http://timestamp.digicert.com /fd sha256 "%DRIVER_DIR%\net\x64\Debug\aiprotect_net.sys"
echo.

echo --- Verifying signatures ---
"%SIGNTOOL%" verify /v /pa "%DRIVER_DIR%\proc\x64\Debug\aiprotect_proc.sys" 2>&1 | findstr "Successfully"
"%SIGNTOOL%" verify /v /pa "%DRIVER_DIR%\fs\x64\Debug\aiprotect_fs.sys" 2>&1 | findstr "Successfully"
"%SIGNTOOL%" verify /v /pa "%DRIVER_DIR%\net\x64\Debug\aiprotect_net.sys" 2>&1 | findstr "Successfully"
echo.

echo === Done. Drivers are now test-signed. ===
echo Next: Run install_drivers.bat to load them.
del "%CERT_NAME%.cer" 2>nul
pause
