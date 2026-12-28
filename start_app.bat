@echo off
title SentinelMFA - AI-Based Multi-Factor Authentication System
echo ================================================================
echo   Starting SentinelMFA...
echo ================================================================
if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found.
    echo Please run the setup commands from README.md first.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" app.py
pause
