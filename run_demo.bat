@echo off
rem SecureExam: double-click to start on Windows. Runs run_demo.ps1.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_demo.ps1"
pause
