@echo off
rem PRR: changed by Project Resurrection (2026-11-30, issue #1223): no more
rem PRR: hard-coded Visual Studio and port folder paths (were on drive D:).
rem PRR: The port folder is this script's folder. Visual Studio is the one an
rem PRR: x64 Native Tools prompt already loaded, else PRR_VS_DIR if set, else
rem PRR: the newest VS with the x64 C++ tools (vswhere). CMake and Ninja come
rem PRR: from that VS, else from PATH. Stops early if third_party\ is missing
rem PRR: (fetch_deps.cmd fetches the pinned dependencies). No labels or goto,
rem PRR: so the script also works with LF line endings.
setlocal
set "PORT_DIR=%~dp0"
set "PORT_DIR=%PORT_DIR:~0,-1%"
set "BUILD_DIR=%PORT_DIR%\build"

rem PRR: dependencies present?
if not exist "%PORT_DIR%\third_party\dynarmic\CMakeLists.txt" (
    echo [ERROR] third_party\ is missing or incomplete. Run fetch_deps.cmd first.
    exit /b 1
)
if not exist "%PORT_DIR%\third_party\angle\angle-x64\bin\libEGL.dll" (
    echo [ERROR] third_party\ is missing or incomplete. Run fetch_deps.cmd first.
    exit /b 1
)

rem PRR: find Visual Studio
set "VS_DIR="
set "NEED_VCVARS=1"
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" if defined VSINSTALLDIR set "VS_DIR=%VSINSTALLDIR%"
if defined VS_DIR set "NEED_VCVARS="
if not defined VS_DIR if defined PRR_VS_DIR set "VS_DIR=%PRR_VS_DIR%"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VS_DIR if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS_DIR=%%i"
if not defined VS_DIR (
    echo [ERROR] Visual Studio with the x64 C++ tools not found.
    echo         Run this from an "x64 Native Tools Command Prompt", or set
    echo         PRR_VS_DIR to the Visual Studio folder, the one holding VC\.
    exit /b 1
)
if "%VS_DIR:~-1%"=="\" set "VS_DIR=%VS_DIR:~0,-1%"
if defined NEED_VCVARS if not exist "%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat" (
    echo [ERROR] No VC\Auxiliary\Build\vcvars64.bat under "%VS_DIR%".
    exit /b 1
)
if defined NEED_VCVARS call "%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1

rem PRR: CMake and Ninja bundled with VS, else whatever is on PATH
set "CMAKE=%VS_DIR%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set "NINJA=%VS_DIR%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if not exist "%CMAKE%" set "CMAKE=cmake"
if not exist "%NINJA%" set "NINJA=ninja"

if not exist "%BUILD_DIR%\build.ninja" (
    "%CMAKE%" -S "%PORT_DIR%" -B "%BUILD_DIR%" -G Ninja -DCMAKE_MAKE_PROGRAM="%NINJA%" -DCMAKE_BUILD_TYPE=RelWithDebInfo
    if errorlevel 1 exit /b 1
)
if "%~1"=="" (
    "%CMAKE%" --build "%BUILD_DIR%"
) else (
    "%CMAKE%" --build "%BUILD_DIR%" --target %*
)
exit /b %errorlevel%
