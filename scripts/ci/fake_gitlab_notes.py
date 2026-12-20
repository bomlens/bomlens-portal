#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A GitLab stand-in for the merge request notes the portal writes.

Used by upgrade-uat: it keeps the notes it receives and records, per write, the
verb, the path and the PRIVATE-TOKEN header, so the test can tell which token
posted a comment and whether a later post updated the same note.

Usage: fake_gitlab_notes.py <port> <log-file>
"""

from __future__ import annotations

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

NOTES = re.compile(r"^/api/v4/projects/[^/]+/merge_requests/(\d+)/notes(?:/(\d+))?$")


def main() -> None:
    port, log_path = int(sys.argv[1]), Path(sys.argv[2])
    notes: dict[str, list[dict[str, object]]] = {}
    writes: list[dict[str, object]] = []
    log_path.write_text("[]")

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, status: int, body: object) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            match = NOTES.match(self.path.split("?", 1)[0])
            if not match:
                self._answer(404, {"message": "404 Not Found"})
                return
            mr, note_id = match.group(1), match.group(2)
            found = notes.setdefault(mr, [])
            if self.command == "GET":
                page = 1 if "page=1" in self.path else 2
                self._answer(200, found if page == 1 else [])
                return
            if self.command == "POST":
                note = {"id": 100 + len(found), "body": body.get("body", "")}
                found.append(note)
                status = 201
            else:
                note = next((n for n in found if str(n["id"]) == note_id), None)
                if note is None:
                    self._answer(404, {"message": "404 Not Found"})
                    return
                note["body"] = body.get("body", "")
                status = 200
            writes.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "token": self.headers.get("PRIVATE-TOKEN"),
                    "note_id": note["id"],
                }
            )
            log_path.write_text(json.dumps(writes))
            self._answer(status, note)

        do_GET = do_POST = do_PUT = _handle

        def log_message(self, format: str, *args: object) -> None:
            sys.stderr.write("fake-gitlab: " + format % args + "\n")

    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
