@echo off
title SafeNet v2 Clean Installer
echo Cleaning old SafeNet processes and installing updated SafeNet v2...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\elevate_reinstall.ps1"
if errorlevel 1 (
    echo Installation was cancelled or requires Administrator approval.
    pause
)
