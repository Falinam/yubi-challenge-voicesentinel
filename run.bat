@echo off
cd /d "%~dp0"
python -m src.evaluate
exit /b %errorlevel%
