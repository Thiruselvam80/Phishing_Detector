@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || goto missing
if not exist "tests\test_mailwatch.py" goto missing
if not exist "app.py" goto missing
if not exist "detector\watch.py" goto missing
if not exist "templates\index.html" goto missing
echo Mailwatch project folder: "%CD%"
set "RUNTIME=python.exe"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -c "import flask, requests, sklearn, google_auth_oauthlib" >nul 2>&1
  if not errorlevel 1 set "RUNTIME=.venv\Scripts\python.exe"
)
echo Mailwatch - running automated tests with simulated messages...
setlocal
set "IMAP_HOST="
set "IMAP_USER="
set "IMAP_PASSWORD="
set "VIRUSTOTAL_API_KEY="
set "PHISHTANK_API_KEY="
set "MAILWATCH_POSTGRES="
set "MASK_SUBJECTS="
set "POLL_SECONDS=5"
"%RUNTIME%" -u -m unittest discover -s "%CD%\tests" -t "%CD%\tests" -v
if errorlevel 1 goto failed
endlocal
if /i "%~1"=="--test-only" goto success
set "MAILWATCH_CONTAINER=0"
if not defined OPEN_BROWSER set "OPEN_BROWSER=1"
echo Tests passed. Starting Mailwatch. Keep this window open. Press Ctrl+C to stop.
"%RUNTIME%" -u "%CD%\app.py"
if errorlevel 1 goto failed
:success
popd
exit /b 0
:missing
echo Mailwatch files are missing from "%~dp0".
echo Extract the entire project ZIP. Run this file beside app.py and the tests folder.
echo https://github.com/Thiruselvam80/Phishing_Detector/archive/refs/heads/main.zip
if not defined CI pause
exit /b 2
:failed
echo Mailwatch could not start. See the output above. If packages are missing, run start.cmd with internet access.
if not defined CI pause
popd
exit /b 1
