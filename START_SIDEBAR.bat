@echo off
title OmniView RTSP - Desktop Dock Sidebar
cd /d "%~dp0"

set EXE=omnirtsp.exe
if exist "build\Release\omnirtsp.exe" set EXE=build\Release\omnirtsp.exe
if not exist "%EXE%" (
    echo [INFO] omnirtsp.exe not found yet. Building it now...
    call build_windows.bat
    if exist "build\Release\omnirtsp.exe" set EXE=build\Release\omnirtsp.exe
)
if not exist "%EXE%" (
    echo [ERROR] Could not find or build omnirtsp.exe.
    pause
    exit /b 1
)

echo ============================================================
echo   OmniView RTSP - Always-on-Top Desktop Dock Sidebar
echo   Reserves a screen edge and pushes other windows aside!
echo   Drag the cyan inner bar to resize, or click L / R to flip.
echo ============================================================
start "OmniViewRTSP-Dock" /B "%EXE%" --data-dir "%~dp0omniview_data" --port 8088 --sidebar
exit /b 0
