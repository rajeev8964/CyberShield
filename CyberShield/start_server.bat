@echo off
setlocal
cd /d "%~dp0"
set "PYTHON=%~dp0..\.venv\Scripts\python.exe"
if not exist "%PYTHON%" set "PYTHON=python"
"%PYTHON%" manage.py migrate --noinput
if errorlevel 1 exit /b %errorlevel%
"%PYTHON%" manage.py runserver 127.0.0.1:8000
