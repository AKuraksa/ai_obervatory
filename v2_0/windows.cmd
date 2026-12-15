@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if "%~1"=="client" goto client
if "%~1"=="build" goto build
if "%~1"=="test" goto build
echo Windows: windows.cmd client ^| build ^| test
echo Install the server on Debian 13. See debian\README.md
exit /b 1
:client
dist\windows\ao-client.exe
exit /b %errorlevel%
:build
.runtime\py\python.exe -I -B -X utf8 build.py "%~1"
exit /b %errorlevel%
