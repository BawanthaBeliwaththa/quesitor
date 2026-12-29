"""Dedicated Windows ProactorEventLoop bridge for Playwright Chromium."""

from __future__ import annotations

import asyncio
import sys
import threading
from typing import Any, Coroutine, Optional

_scraper_loop: Optional[asyncio.AbstractEventLoop] = None
_scraper_thread: Optional[threading.Thread] = None
_scraper_async_lock: Optional[asyncio.Lock] = None
_lock = threading.Lock()


def get_scraper_loop() -> asyncio.AbstractEventLoop:
    global _scraper_loop, _scraper_thread, _scraper_async_lock
    with _lock:
        if _scraper_loop is None or _scraper_loop.is_closed():
            if sys.platform == "win32":
                _scraper_loop = asyncio.ProactorEventLoop()
            else:
                _scraper_loop = asyncio.new_event_loop()

            def _runner() -> None:
                asyncio.set_event_loop(_scraper_loop)
                _scraper_loop.run_forever()

            _scraper_thread = threading.Thread(
                target=_runner,
                daemon=True,
                name="playwright-proactor-loop",
            )
            _scraper_thread.start()
            _scraper_async_lock = None
        return _scraper_loop


def get_scraper_lock() -> asyncio.Lock:
    global _scraper_async_lock
    loop = get_scraper_loop()
    with _lock:
        if _scraper_async_lock is None:
            async def _init_lock() -> None:
                global _scraper_async_lock
                _scraper_async_lock = asyncio.Lock()

            asyncio.run_coroutine_threadsafe(_init_lock(), loop).result(timeout=5)
        return _scraper_async_lock  # type: ignore[return-value]


async def _run_with_lock(coro: Coroutine[Any, Any, Any]) -> Any:
    async with get_scraper_lock():
        return await coro


async def run_scraper_coro(coro: Coroutine[Any, Any, Any], locked: bool = False) -> Any:
    loop = get_scraper_loop()
    target = _run_with_lock(coro) if locked else coro
    future = asyncio.run_coroutine_threadsafe(target, loop)
    return await asyncio.wrap_future(future)


def run_scraper_coro_sync(
    coro: Coroutine[Any, Any, Any],
    timeout: Optional[float] = None,
    locked: bool = False,
) -> Any:
    loop = get_scraper_loop()
    target = _run_with_lock(coro) if locked else coro
    future = asyncio.run_coroutine_threadsafe(target, loop)
    return future.result(timeout=timeout)


def shutdown_scraper_loop() -> None:
    global _scraper_loop
    with _lock:
        if _scraper_loop and not _scraper_loop.is_closed():
            _scraper_loop.call_soon_threadsafe(_scraper_loop.stop)
            _scraper_loop = None
