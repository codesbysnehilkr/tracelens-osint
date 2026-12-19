@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  set "PY=py -3"
) else (
  where python >nul 2>nul
  if %errorlevel%==0 (
    set "PY=python"
  ) else (
    echo Error: Python 3.10+ is required. Download from https://www.python.org/downloads/
    pause
    exit /b 1
  )
)

set "VENV=.venv"
set "STAMP=%VENV%\.reqs_installed"

if not exist "%VENV%\Scripts\python.exe" (
  echo Creating isolated Python virtual environment...
  %PY% -m venv "%VENV%"
  if errorlevel 1 (
    pause
    exit /b 1
  )
)

if not exist "%STAMP%" (
  echo Installing TraceLens dependencies...
  "%VENV%\Scripts\python.exe" -m pip install --upgrade pip
  if exist "wheels\*.whl" (
    echo Detected bundled offline wheels\ directory - installing offline...
    "%VENV%\Scripts\python.exe" -m pip install --no-index --find-links wheels -r backend\requirements.txt
  ) else (
    "%VENV%\Scripts\python.exe" -m pip install -r backend\requirements.txt
  )
  if errorlevel 1 (
    echo Failed to install dependencies.
    pause
    exit /b 1
  )
  echo ok > "%STAMP%"
)

if not defined PORT set "PORT=8000"
set "URL=http://127.0.0.1:%PORT%"

echo.
echo Starting TraceLens OSINT Workbench on %URL%
echo Bound strictly to localhost (127.0.0.1). Press Ctrl+C to stop.
echo.

if not "%NO_BROWSER%"=="1" (
  start "" cmd /c "timeout /t 2 /nobreak >nul & start %URL%"
)

"%VENV%\Scripts\uvicorn.exe" backend.app.main:app --host 127.0.0.1 --port %PORT%
