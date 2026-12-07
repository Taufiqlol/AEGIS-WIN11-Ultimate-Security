@echo off
title AEGIS-WIN11 v1.0.0 - Ultimate Security (Agents Only)
color 0B

:: Check for Administrator privileges and auto-elevate cleanly via UAC
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [AEGIS-WIN11] Requesting Administrator privileges via UAC...
    powershell.exe -NoProfile -Command "Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0Start-SecurityWizard.ps1\"' -Verb RunAs"
    exit /b 0
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-SecurityWizard.ps1"
pause
