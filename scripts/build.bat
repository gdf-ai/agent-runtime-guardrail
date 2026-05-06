@echo off
echo === AIProtect: Building Kernel Drivers ===
echo.

set MSBUILD="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"

echo --- Building Process Driver ---
cd /d C:\Users\ovilk\aiprotect\kernel\proc
%MSBUILD% aiprotect_proc.vcxproj /p:Configuration=Debug /p:Platform=x64 /verbosity:minimal
if %errorlevel% neq 0 (
    echo FAILED: aiprotect_proc
    pause
    exit /b 1
)
echo.

echo --- Building Minifilter Driver ---
cd /d C:\Users\ovilk\aiprotect\kernel\fs
%MSBUILD% aiprotect_fs.vcxproj /p:Configuration=Debug /p:Platform=x64 /verbosity:minimal
if %errorlevel% neq 0 (
    echo FAILED: aiprotect_fs
    pause
    exit /b 1
)
echo.

echo --- Building Network Driver ---
cd /d C:\Users\ovilk\aiprotect\kernel\net
%MSBUILD% aiprotect_net.vcxproj /p:Configuration=Debug /p:Platform=x64 /verbosity:minimal
if %errorlevel% neq 0 (
    echo FAILED: aiprotect_net
    pause
    exit /b 1
)
echo.

echo --- Building Bridge DLL ---
cd /d C:\Users\ovilk\aiprotect\bridge
%MSBUILD% bridge.vcxproj /p:Configuration=Debug /p:Platform=x64 /verbosity:minimal
if %errorlevel% neq 0 (
    echo FAILED: aiprotect_bridge
    pause
    exit /b 1
)
echo.

echo === All components built successfully ===
echo Drivers:
dir /b C:\Users\ovilk\aiprotect\kernel\proc\x64\Debug\*.sys 2>nul
dir /b C:\Users\ovilk\aiprotect\kernel\fs\x64\Debug\*.sys 2>nul
dir /b C:\Users\ovilk\aiprotect\kernel\net\x64\Debug\*.sys 2>nul
echo Bridge:
dir /b C:\Users\ovilk\aiprotect\bridge\x64\Debug\*.dll 2>nul
pause
