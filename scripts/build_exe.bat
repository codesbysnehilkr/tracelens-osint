@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0\.."

echo Building standalone Windows executable: dist\TraceLens.exe
echo.

where py >nul 2>nul
if %errorlevel%==0 (
  set "PY=py -3"
) else (
  where python >nul 2>nul
  if %errorlevel%==0 (
    set "PY=python"
  ) else (
    echo Error: Python 3.10+ is required to build TraceLens.exe.
    echo Download from https://www.python.org/downloads/
    pause
    exit /b 1
  )
)

if not exist ".build-venv\Scripts\python.exe" (
  %PY% -m venv ".build-venv"
  if errorlevel 1 exit /b 1
)

".build-venv\Scripts\python.exe" -m pip install --upgrade pip
".build-venv\Scripts\python.exe" -m pip install -r backend\requirements.txt pyinstaller
if errorlevel 1 exit /b 1

".build-venv\Scripts\pyinstaller.exe" --noconfirm --clean tracelens.spec
if errorlevel 1 exit /b 1

echo.
echo SUCCESS! Standalone Windows executable created at:
echo   dist\TraceLens.exe
echo.
pause
