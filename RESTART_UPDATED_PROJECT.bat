@echo off
title Restart Academic Project Lifecycle Management System
echo Closing the previous project server on port 5000, if one is running...
for /f "tokens=5" %%P in ('netstat -ano ^| findstr :5000 ^| findstr LISTENING') do taskkill /PID %%P /F >nul 2>&1
timeout /t 1 /nobreak >nul
cd /d "%~dp0"
echo.
echo Starting the updated Admin, Faculty/Guide, and Student system...
echo Open http://127.0.0.1:5000 in your browser when ready.
echo.
python app.py
pause
