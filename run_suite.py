"""Single-command launcher for Quesitor + OSINT Workbench + Browser Privacy Demo.

Starts each isolated service on loopback and exposes all three through one unified
localhost URL: http://127.0.0.1:8000/
  - Quesitor         : http://127.0.0.1:8000/
  - OSINT Workbench      : http://127.0.0.1:8000/osint/
  - Browser Privacy Demo : http://127.0.0.1:8000/browser-demo/
  - Suite Health         : http://127.0.0.1:8000/suite/health
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PYTHON = sys.executable

SERVICES = [
    ("quesitor", ROOT, ["app.main:app", "--host", "127.0.0.1", "--port", "8001"], "http://127.0.0.1:8001/health"),
    ("osint-workbench", ROOT / "osint-workbench", ["app.main:app", "--host", "127.0.0.1", "--port", "8787"], "http://127.0.0.1:8787/health"),
    ("browser-recon-demo", ROOT / "browser-recon-demo", ["app.main:app", "--host", "127.0.0.1", "--port", "8080"], "http://127.0.0.1:8080/"),
    ("gateway", ROOT, ["gateway:app", "--host", "127.0.0.1", "--port", "8000"], "http://127.0.0.1:8000/suite/health"),
]


def _wait_ready(name: str, url: str, timeout_s: float = 25.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with opener.open(url, timeout=2) as resp:
                if resp.status < 400:
                    print(f"[ready] {name} -> {url}")
                    return True
        except Exception:
            time.sleep(0.35)
    print(f"[warn] {name} did not respond within {timeout_s}s at {url}")
    return False


def main() -> int:
    procs: list[tuple[str, subprocess.Popen]] = []

    def _shutdown(*_args) -> None:
        for name, proc in reversed(procs):
            if proc.poll() is None:
                print(f"[stop] {name}")
                proc.terminate()
        for _, proc in reversed(procs):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    signal.signal(signal.SIGINT, lambda *_: (_shutdown(), sys.exit(0)))
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: (_shutdown(), sys.exit(0)))

    try:
        for name, cwd, args, health_url in SERVICES:
            env = os.environ.copy()
            env["PYTHONPATH"] = str(cwd)
            env["PYTHONUNBUFFERED"] = "1"
            cmd = [PYTHON, "-m", "uvicorn", *args]
            print(f"[start] {name} ({cwd})")
            proc = subprocess.Popen(cmd, cwd=str(cwd), env=env)
            procs.append((name, proc))
            _wait_ready(name, health_url)

        print("=" * 64)
        print("  ALL SERVICES LIVE ON ONE LOCALHOST PORT")
        print("  Quesitor         : http://127.0.0.1:8000/")
        print("  OSINT Workbench      : http://127.0.0.1:8000/osint/")
        print("  Browser Privacy Demo : http://127.0.0.1:8000/browser-demo/")
        print("  Suite Health         : http://127.0.0.1:8000/suite/health")
        print("  Press Ctrl+C to stop all services.")
        print("=" * 64)

        while True:
            for name, proc in procs:
                code = proc.poll()
                if code is not None:
                    print(f"[exit] {name} exited unexpectedly with code {code}")
                    _shutdown()
                    return code
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        _shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
