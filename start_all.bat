@echo off
title Quesitor Unified Suite (localhost:8000)
if exist ".venv\Scripts\python.exe" (
  .venv\Scripts\python.exe run_suite.py
) else (
  python run_suite.py
)
pause
