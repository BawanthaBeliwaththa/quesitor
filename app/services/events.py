"""In-process SSE event broadcaster for live dashboard updates."""

from __future__ import annotations

import json
import queue
import threading
from datetime import datetime, timezone
from typing import Any

_subscribers: list[queue.Queue[str]] = []
_lock = threading.Lock()


def subscribe() -> queue.Queue[str]:
    q: queue.Queue[str] = queue.Queue(maxsize=100)
    with _lock:
        _subscribers.append(q)
    return q


def unsubscribe(q: queue.Queue[str]) -> None:
    with _lock:
        if q in _subscribers:
            _subscribers.remove(q)


def broadcast(event_type: str, data: dict[str, Any] | None = None) -> None:
    payload = json.dumps(
        {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **(data or {}),
        }
    )
    with _lock:
        dead: list[queue.Queue[str]] = []
        for q in _subscribers:
            try:
                q.put_nowait(payload)
            except queue.Full:
                dead.append(q)
            except Exception:
                dead.append(q)
        for q in dead:
            _subscribers.remove(q)
