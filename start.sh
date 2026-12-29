#!/usr/bin/env bash
set -euo pipefail
if [ ! -f ".env" ]; then
  cp .env.example .env
fi
echo "Starting Quesitor on http://127.0.0.1:8000 ..."
if [ -x ".venv/bin/python" ]; then
  .venv/bin/python main.py
else
  python3 main.py
fi
