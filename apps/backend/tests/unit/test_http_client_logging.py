# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a process writes when it sends an HTTP request: no address, no headers.

Each case is its own process, since the logging setup is per process.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]

REQUEST = """
import asyncio, logging, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(int(self.path.split("?")[0].rsplit("-", 1)[1]))
        self.end_headers()
    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Receiver)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_port}/path-in-address-"

import httpx
from notifications.slack import send_slack
from notifications.teams import send_teams

async def go():
    async with httpx.AsyncClient() as client:
        await client.post(base + "200?query-in-address", headers={"X-Key": "in-header"}, json={})
    httpx.post(base + "200", headers={"X-Key": "in-header"}, json={})
    for url in (base + "200", base + "404", base + "500", "http://127.0.0.1:1/path-in-address"):
        for send in (send_slack, send_teams):
            title = {"title": "t"} if send is send_teams else {}
            try:
                await send(text="t", webhook_url=url, **title)
            except Exception:
                logging.getLogger("probe").exception("send failed")

asyncio.run(go())
logging.getLogger("probe").info("probe-ran")
"""


@pytest.mark.parametrize(
    "setup",
    [
        "from core.logging import configure_logging; configure_logging('INFO')",
        "from core.logging import configure_logging; configure_logging('DEBUG')",
        # The worker and beat: Celery sets the root logger again after the import.
        "from tasks.celery_app import celery_app; celery_app.log.setup(loglevel='DEBUG')",
    ],
    ids=["api", "api-debug", "worker"],
)
def test_a_request_leaves_no_address_or_header_in_the_log(setup: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST")}
    result = subprocess.run(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-c", setup + "\n" + REQUEST],
        cwd=BACKEND,
        env={**env, "PYTHONPATH": "."},
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "probe-ran" in output
    assert "slack_send_ok" in output
    for secret in ("path-in-address", "query-in-address", "in-header"):
        assert secret not in output, output
