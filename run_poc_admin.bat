@echo off
:: Auto-elevate to Administrator for WinDivert Inline Hotspot Packet Shaping
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for WinDivert Inline Hotspot QoS...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
title OpenFlow 1.3 SDN Controller Console [ADMIN - WinDivert Inline Hotspot Mode]
color 0a
echo ===============================================================================
echo   OpenFlow 1.3 SDN Controller & Linear Programming QoS Orchestrator
echo   ADMIN MODE: WinDivert Inline Mobile Hotspot Packet Shaper Enabled
echo   Connect phones/laptops to Windows Mobile Hotspot (192.168.137.0/24)
echo ===============================================================================
echo.
python run_poc.py
sc stop WinDivert >nul 2>&1
pause
