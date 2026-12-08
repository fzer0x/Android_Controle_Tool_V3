@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 main.py %*
    exit /b %ERRORLEVEL%
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
    python main.py %*
    exit /b %ERRORLEVEL%
)

echo [ERROR] Python 3 was not found on PATH. Install Python 3.10+ from https://www.python.org/
pause
exit /b 1
