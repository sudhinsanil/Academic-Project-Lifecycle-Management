@echo off
title Academic Project Lifecycle Management System
cd /d "%~dp0"
echo Starting the updated Academic Project Lifecycle Management System...
echo Folder: %CD%
echo.
echo Open http://127.0.0.1:5000 after the server starts.
echo Keep this window open while using the project.
echo.
python app.py
pause
