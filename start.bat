@echo off
setlocal enabledelayedexpansion
title Honeypot Security Monitoring Tool

cd /d "%~dp0"

:: ── Check venv ────────────────────────────────────────────────────────
if not exist "venv\Scripts\python.exe" (
    echo.
    echo  [ERROR] Virtual environment not found.
    echo          Please run install.bat first.
    echo.
    pause
    exit /b 1
)

echo.
echo  ================================================================
echo    Honeypot Security Monitoring Tool
echo  ================================================================
echo.
echo   SSH  Honeypot  ^>  localhost:2222
echo   Dashboard      ^>  http://localhost:5000
echo.
echo   Press Ctrl+C to stop.
echo  ================================================================
echo.

:: Launch
venv\Scripts\python main.py

echo.
echo  [INFO] Honeypot stopped.
pause
