@echo off
cd /d "%~dp0"

if not exist omnirtsp.exe (
    call build_windows.bat
    if not exist omnirtsp.exe exit /b 1
)

start "" "%~dp0omnirtsp.exe" --data-dir "%~dp0omniview_data" --port 8088 --node
exit /b 0
