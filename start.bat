@echo off
title Quesitor Intelligence Platform
if not exist ".env" copy ".env.example" ".env" >nul
echo Starting Quesitor on http://127.0.0.1:8000 ...
if exist ".venv\Scripts\python.exe" (
  .venv\Scripts\python.exe main.py
) else (
  python main.py
)
pause
