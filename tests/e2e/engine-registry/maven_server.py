# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A Maven repository that asks for a login, for the engine registry checks.

Standard library only: golden-nightly.yml runs it on the runner and
engine-kind.yml in a pod. It serves two libraries nobody publishes. ``corp-lib``
is what the scanned project names; ``corp-base`` is named only in
``corp-lib``'s POM, so it can reach an SBOM only when a build read that POM
with the login.

The login comes from ``REGISTRY_USER`` and ``REGISTRY_PASSWORD``, made for each
run. Every request is one line in the log: the path, the answer and whether a
login came with it, never the login.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import sys
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GROUP = "com.example.corp"
VERSION = "1.0.0"
DIRECT, TRANSITIVE = "corp-lib", "corp-base"
PREFIX = "/repository/maven/"


def _pom(artifact: str, dependency: str | None = None) -> bytes:
    depends = (
        f"<dependencies><dependency><groupId>{GROUP}</groupId><artifactId>{dependency}"
        f"</artifactId><version>{VERSION}</version></dependency></dependencies>"
        if dependency
        else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        f"<modelVersion>4.0.0</modelVersion><groupId>{GROUP}</groupId>"
        f"<artifactId>{artifact}</artifactId><version>{VERSION}</version>"
        f"<packaging>jar</packaging>{depends}</project>\n"
    ).encode()


def _jar(artifact: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
        jar.writestr(f"{artifact}.txt", artifact)
    return buffer.getvalue()


def repository() -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for artifact, dependency in ((DIRECT, TRANSITIVE), (TRANSITIVE, None)):
        base = f"{GROUP.replace('.', '/')}/{artifact}/{VERSION}/{artifact}-{VERSION}"
        files[f"{base}.pom"] = _pom(artifact, dependency)
        files[f"{base}.jar"] = _jar(artifact)
    for name, data in list(files.items()):
        files[f"{name}.sha1"] = hashlib.sha1(data).hexdigest().encode()  # noqa: S324
    return files


def handler(user: str, password: str) -> type[BaseHTTPRequestHandler]:
    files = repository()
    expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            given = self.headers.get("Authorization")
            data = b""
            if self.path == "/healthz":
                status = 200
            elif given is None or not hmac.compare_digest(given, expected):
                status = 401
            else:
                data = files.get(self.path.removeprefix(PREFIX), b"")
                status = 200 if data else 404
            self.send_response(status)
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="corp"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(data)
            login = "none" if given is None else "good" if status != 401 else "bad"
            if self.path != "/healthz":
                print(f"{self.command} {self.path} {status} login={login}", flush=True)

        do_GET = do_HEAD = _answer  # noqa: N815

        def log_message(self, *_args: object) -> None:
            """The line above is the log."""

    return Handler


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    handle = handler(os.environ["REGISTRY_USER"], os.environ["REGISTRY_PASSWORD"])
    ThreadingHTTPServer(("0.0.0.0", port), handle).serve_forever()  # noqa: S104


if __name__ == "__main__":
    main()
