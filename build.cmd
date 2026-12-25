@echo off
setlocal
cd /d "%~dp0"
set "ROOT=%~dp0"
set "TEMP=%ROOT%cache\tmp"
set "TMP=%TEMP%"
set "VCPKG_DEFAULT_BINARY_CACHE=%ROOT%cache\vcpkg"
if not exist "%TEMP%" mkdir "%TEMP%"
if not exist "%VCPKG_DEFAULT_BINARY_CACHE%" mkdir "%VCPKG_DEFAULT_BINARY_CACHE%"
set "VS=D:\VS2026"
set "CMAKE=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set "NINJA=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if "%~1"=="" goto both
if not "%~1"=="x64" if not "%~1"=="x86" exit /b 2
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" %~1 10.0.26100.0 -vcvars_ver=14.44
if errorlevel 1 exit /b 1
set "BUILD=%ROOT%out\%~1"
"%CMAKE%" -S "%ROOT%." -B "%BUILD%" -G Ninja -DCMAKE_MAKE_PROGRAM="%NINJA%" -DCMAKE_BUILD_TYPE=Release
if errorlevel 1 exit /b 1
"%CMAKE%" --build "%BUILD%" --parallel 4
if errorlevel 1 exit /b 1
pushd "%BUILD%"
CandyWakeTests.exe
if errorlevel 1 (popd & exit /b 1)
start "" /wait /b CandyWake.exe --display-smoke-en
if errorlevel 1 (popd & exit /b 1)
start "" /wait /b CandyWake.exe --display-smoke-zh-hant
if errorlevel 1 (popd & exit /b 1)
start "" /wait /b CandyWake.exe --ui-smoke
if errorlevel 1 (popd & exit /b 1)
popd
if not defined CANDYWAKE_RELEASE_DIR set "CANDYWAKE_RELEASE_DIR=%ROOT%out\staging"
if not exist "%CANDYWAKE_RELEASE_DIR%" mkdir "%CANDYWAKE_RELEASE_DIR%"
copy /y "%BUILD%\CandyWake.exe" "%CANDYWAKE_RELEASE_DIR%\CandyWake-%~1.exe" >nul
if errorlevel 1 exit /b 1
copy /y "%ROOT%third_party\LICENSE.MIT" "%CANDYWAKE_RELEASE_DIR%\LICENSE-nlohmann-json.txt" >nul
if errorlevel 1 exit /b 1
copy /y "%ROOT%README.md" "%CANDYWAKE_RELEASE_DIR%\README.md" >nul
if errorlevel 1 exit /b 1
copy /y "%ROOT%docs\interchange-v1.md" "%CANDYWAKE_RELEASE_DIR%\interchange-v1.md" >nul
if errorlevel 1 exit /b 1
for %%F in (LICENSE NOTICE THIRD-PARTY-NOTICES.txt PRIVACY.md) do (copy /y "%ROOT%%%F" "%CANDYWAKE_RELEASE_DIR%\%%F" >nul || exit /b 1)
echo %~1 build and tests passed
exit /b 0
:both
call "%~f0" x64
if errorlevel 1 exit /b 1
call "%~f0" x86
if errorlevel 1 exit /b 1
exit /b 0
