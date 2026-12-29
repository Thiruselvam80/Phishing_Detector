@echo off
setlocal
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  where py >nul 2>nul
  if errorlevel 1 (python -m venv .venv) else (py -3 -m venv .venv)
  if errorlevel 1 goto fail
)
if not exist .venv\mailwatch-ready (
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 goto fail
  echo ok>.venv\mailwatch-ready
)
set OPEN_BROWSER=1
if /i "%~1"=="imap" set ASK_IMAP=1
if /i "%~1"=="train" (
  .venv\Scripts\python.exe train.py --public
  if errorlevel 1 goto fail
)
.venv\Scripts\python.exe app.py
if errorlevel 1 goto fail
exit /b 0
:fail
echo Setup failed. Check Python 3.11 or later and your internet connection.
pause
exit /b 1
