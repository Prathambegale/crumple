"""The local dashboard: the report page plus a button that runs a crash test and streams it.

It listens on this computer only. The Host header is checked so that a web page open in the same
browser cannot reach it through a DNS trick, and starting a run needs a token that is only in the page.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import threading
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .bench import lab_target
from .defenses import REGISTRY
from .report import render
from .runner import crash_test

MAX_BUDGET = 5000


def create_app(data: dict[str, Any] | None, token: str) -> Starlette:
    running = threading.Semaphore(2)

    async def page(request: Request) -> Response:
        html = render(data, live=True).replace("/*TOKEN*/", token)
        policy = (
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            "font-src data:; img-src data:; connect-src 'self'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'"
        )
        return HTMLResponse(
            html,
            headers={
                "Content-Security-Policy": policy,
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
            },
        )

    async def run(request: Request) -> Response:
        if not hmac.compare_digest(request.headers.get("x-crumple-token", ""), token):
            return JSONResponse({"error": "missing or wrong token"}, 403)
        try:
            body = await request.json()
            defense, budget, seed = str(body["defense"]), int(body["budget"]), int(body.get("seed", 1))
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "send defense, budget and seed"}, 400)
        if defense not in REGISTRY or not 1 <= budget <= MAX_BUDGET or not 0 <= seed < 2**31:
            return JSONResponse({"error": "unknown defense, or budget or seed out of range"}, 400)
        if not running.acquire(blocking=False):
            return JSONResponse({"error": "two runs are already going"}, 429)
        return StreamingResponse(_stream(defense, budget, seed, running), media_type="application/x-ndjson")

    return Starlette(
        routes=[Route("/", page), Route("/run", run, methods=["POST"])],
        middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])],
    )


class _Stopped(Exception):
    pass


async def _stream(defense: str, budget: int, seed: int, slot: threading.Semaphore) -> AsyncIterator[bytes]:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    stop = threading.Event()

    def send(event: dict[str, Any] | None) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, event)

    def on_event(event: dict[str, Any]) -> None:
        if stop.is_set():
            raise _Stopped
        send(event)

    def work() -> None:
        try:
            test = crash_test(lab_target(defense), budget, seed, on_event=on_event)
            send({"done": test.to_dict()})
        except _Stopped:
            pass
        finally:
            slot.release()
            send(None)

    threading.Thread(target=work, daemon=True).start()
    try:
        while (event := await queue.get()) is not None:
            yield json.dumps(event).encode() + b"\n"
    finally:
        stop.set()


def serve(port: int, data_file: Path | None) -> None:
    import uvicorn

    data = json.loads(data_file.read_text(encoding="utf-8")) if data_file else None
    app = create_app(data, secrets.token_urlsafe(24))
    print(f"Crumple dashboard: http://127.0.0.1:{port}")
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
