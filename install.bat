@echo off
setlocal enabledelayedexpansion
title Honeypot — Install Dependencies

echo.
echo  =====================================================
echo   Honeypot Security Monitoring Tool — Setup
echo  =====================================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo  [ERROR] Python not found. Install Python 3.11+ from python.org
    pause
    exit /b 1
)

for /f "tokens=2 delims= " %%v in ('python --version 2^>^&1') do set PYVER=%%v
echo  [OK] Python %PYVER% found.

:: Move into the honeypot folder (same dir as this script)
cd /d "%~dp0"

:: Create venv if missing
if not exist "venv\" (
    echo  [..] Creating virtual environment...
    python -m venv venv
    if errorlevel 1 (
        echo  [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo  [OK] Virtual environment created.
) else (
    echo  [OK] Virtual environment already exists.
)

:: Install / upgrade requirements
echo  [..] Installing dependencies (this may take a minute)...
call venv\Scripts\pip install --upgrade pip --quiet
call venv\Scripts\pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo  [ERROR] pip install failed. Check requirements.txt and your internet connection.
    pause
    exit /b 1
)

echo  [OK] All dependencies installed.
echo.

:: Copy .env.example if no .env exists
if not exist ".env" (
    if exist ".env.example" (
        copy ".env.example" ".env" >nul
        echo  [OK] Created .env from .env.example — edit it to add Telegram credentials.
    )
)

echo.
echo  =====================================================
echo   Setup complete!  Run  start.bat  to launch.
echo  =====================================================
echo.
pause
