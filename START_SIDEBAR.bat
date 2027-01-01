@echo off
cd /d "%~dp0"

set EXE=omnirtsp.exe
if exist "build\Release\omnirtsp.exe" set EXE=build\Release\omnirtsp.exe
if not exist "%EXE%" (
    call build_windows.bat
    if exist "build\Release\omnirtsp.exe" set EXE=build\Release\omnirtsp.exe
    if not exist "%EXE%" exit /b 1
)

start "" "%EXE%" --data-dir "%~dp0omniview_data" --port 8088 --sidebar
exit /b 0
