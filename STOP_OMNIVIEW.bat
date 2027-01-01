@echo off
title Stop OmniView RTSP
echo Stopping OmniView RTSP cleanly...
taskkill /IM omnirtsp.exe >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [OK] OmniView RTSP has been stopped cleanly.
) else (
    echo [INFO] OmniView RTSP was not running.
)
timeout /t 2 /nobreak >nul
