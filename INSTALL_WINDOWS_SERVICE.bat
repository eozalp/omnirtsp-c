@echo off
title Install OmniView Windows Service
cd /d "%~dp0"
if not exist omnirtsp.exe (
    echo [ERROR] omnirtsp.exe not found. Double-click START_OMNIVIEW.bat or build_windows.bat first.
    pause
    exit /b 1
)
net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo Requesting Administrator permission...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
"%~dp0omnirtsp.exe" --install-service
sc start OmniViewRTSP
echo.
echo [DONE] OmniView RTSP is installed and will start automatically when Windows boots!
echo Open http://127.0.0.1:8088 in your browser.
pause
