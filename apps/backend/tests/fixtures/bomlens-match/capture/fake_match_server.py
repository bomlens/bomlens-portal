#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A stand-in match service for capturing engine results.

    fake_match_server.py <answers.json>

The engine's client keeps only the host and port of the address it is given, so
each kind of answer has its own port:

* 8080: what ``answers.json`` holds for each file path it was sent.
* 8081: HTTP 410 with a text body.
* 8082: JSON in which a component name is a number.
* 8083: a web page with status 200, as a proxy may answer.
* 8084 to 8089: status 200 and JSON that is not a result (``OTHER_JSON``).

Every answer is made up. Nothing is looked up or passed on.
"""

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ANSWERS = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
#: Files nobody sent that the service answers for, by a file that was sent.
NOT_SENT = ANSWERS.pop("not sent", {})

OTHER_JSON: dict[int, object] = {
    8084: {"error": "quota used up"},
    8085: {"status": "failed", "message": "the engine is starting"},
    8086: {},
    8087: None,
    8088: [],
    8089: {"errors": [{"code": 429, "message": "quota used up"}]},
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        paths = re.findall(r"^file=[0-9a-f]{32},\d+,(.+?)\r?$", body, flags=re.MULTILINE)
        port = self.connection.getsockname()[1]
        if port == 8081:
            self.answer(410, "the service has ended")
        elif port == 8082:
            self.answer(200, json.dumps({p: [{"id": "file", "component": 5}] for p in paths}))
        elif port == 8083:
            self.answer(200, "<html>a proxy's page</html>")
        elif port in OTHER_JSON:
            self.answer(200, json.dumps(OTHER_JSON[port]))
        else:
            found = {p: ANSWERS.get(p, [{"id": "none"}]) for p in paths}
            for path in paths:
                found |= NOT_SENT.get(path, {})
            self.answer(200, json.dumps(found))

    def answer(self, status: int, text: str) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


for port in (8081, 8082, 8083, *OTHER_JSON):
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104
    threading.Thread(target=server.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # noqa: S104
