# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A TCP proxy in front of a real server that can stop answering.

A server that refuses connections is easy to stand in for. One that accepts
and then says nothing (a paused container, a dropped route) is what leaves
readers waiting, and it needs a socket that stays open in silence.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Iterator


class StallingProxy:
    def __init__(self, host: str, port: int) -> None:
        self._target = (host, port)
        #: No server byte passes while set, on any connection.
        self.stalled = False
        #: Server chunks each new connection passes on before it goes silent.
        self.stall_after: int | None = None
        self.accepted = 0
        self._open: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def open_connections(self) -> int:
        """Connections whose client side has not closed yet."""
        with self._lock:
            return len(self._open)

    def wait_until_empty(self, seconds: float = 5.0) -> bool:
        end = time.monotonic() + seconds
        while self.open_connections and time.monotonic() < end:
            time.sleep(0.02)
        return self.open_connections == 0

    def stall_open_connections(self) -> None:
        """Silence the connections there are now; later ones work."""
        with self._lock:
            self._silenced = set(self._open)

    _silenced: set[socket.socket] = set()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            self.accepted += 1
            with self._lock:
                self._open.add(client)
            try:
                server = socket.create_connection(self._target)
            except OSError:
                self._forget(client)
                continue
            threading.Thread(target=self._to_server, args=(client, server), daemon=True).start()
            threading.Thread(target=self._to_client, args=(client, server), daemon=True).start()

    def _forget(self, client: socket.socket) -> None:
        with self._lock:
            self._open.discard(client)
        with contextlib.suppress(OSError):
            client.close()

    def _to_server(self, client: socket.socket, server: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := client.recv(65536):
                # A silent server does not read either.
                if not (self.stalled or client in self._silenced):
                    server.sendall(data)
        self._forget(client)
        with contextlib.suppress(OSError):
            server.shutdown(socket.SHUT_RDWR)
        server.close()

    def _to_client(self, client: socket.socket, server: socket.socket) -> None:
        passed = 0
        with contextlib.suppress(OSError):
            while data := server.recv(65536):
                limit = self.stall_after
                if self.stalled or client in self._silenced:
                    continue
                if limit is not None and passed >= limit:
                    continue
                passed += 1
                client.sendall(data)
            client.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self._listener.shutdown(socket.SHUT_RDWR)
        self._listener.close()
        with self._lock:
            left = list(self._open)
        for client in left:
            with contextlib.suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)


@contextlib.contextmanager
def stalling_proxy(host: str, port: int) -> Iterator[StallingProxy]:
    proxy = StallingProxy(host, port)
    try:
        yield proxy
    finally:
        proxy.close()


__all__ = ["StallingProxy", "stalling_proxy"]
