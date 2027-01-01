@echo off
title Uninstall OmniView Windows Service
cd /d "%~dp0"
net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
sc stop OmniViewRTSP >nul 2>&1
"%~dp0omnirtsp.exe" --remove-service
echo [DONE] OmniView RTSP Windows Service removed.
pause
