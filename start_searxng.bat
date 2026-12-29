@echo off
setlocal
cd /d "%~dp0"

echo Checking Docker daemon...
docker info >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker Desktop is not running.
    echo Please start Docker Desktop, wait until it says "Engine running", then re-run this script.
    pause
    exit /b 1
)

echo Starting local SearXNG metasearch container on http://127.0.0.1:8888 ...
docker compose -f docker-compose.searxng.yml up -d
if errorlevel 1 (
    echo [ERROR] Failed to start SearXNG container.
    pause
    exit /b 1
)

if not exist ".env" type nul > ".env"
findstr /b /i "SEARXNG_URL=" ".env" >nul 2>&1
if errorlevel 1 (
    echo SEARXNG_URL=http://127.0.0.1:8888>> ".env"
    echo Added SEARXNG_URL=http://127.0.0.1:8888 to .env
)

echo.
echo SearXNG is starting at http://127.0.0.1:8888
echo Open Quesitor Settings and set SearXNG Local Metasearch URL to http://127.0.0.1:8888 (or restart run_suite.py).
pause
