@echo off
title OmniView RTSP - Portable NVR Hub
cd /d "%~dp0"

if not exist omnirtsp.exe (
    echo [INFO] omnirtsp.exe not found yet. Building it automatically...
    call build_windows.bat
    if not exist omnirtsp.exe (
        echo [ERROR] Could not build omnirtsp.exe. Please see README.md for easy setup.
        pause
        exit /b 1
    )
)

echo ============================================================
echo  Starting OmniView RTSP NVR Hub...
echo  Opening browser at http://127.0.0.1:8088
echo  Default Login: admin / omniview
echo  To stop safely: click "Close App" in browser or run STOP_OMNIVIEW.bat
echo ============================================================

start "" /B omnirtsp.exe --data-dir omniview_data --port 8088 --node
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8088"
echo.
echo OmniView is running! You can minimize this window.
echo Press any key to open the dashboard again, or run STOP_OMNIVIEW.bat to stop.
pause >nul
start "" "http://127.0.0.1:8088"
