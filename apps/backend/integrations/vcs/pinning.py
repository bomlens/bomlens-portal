# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Connect a code host client to the one address that was screened (unit 4-07).

A connection's host name is resolved once, every address it resolves to is
screened (``core.url_guard.screen_code_host``), and the client then dials the
first of them for the whole life of the adapter. A second resolution never
happens, so a name that answers with a public address for the screen and a
loopback address a moment later (DNS rebinding) cannot move the request.

Only the TCP dial changes. The URL keeps the host name, so the ``Host``
header, the TLS SNI name and certificate verification all use the name, not
the address. The client is built with ``trust_env=False``: no proxy from the
environment and no ``.netrc``. A deployment proxy is not used for code host
connections, because a proxy would make its own resolution and the screened
address would no longer be the one reached. The TLS trust set still honours
``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` (``httpx.create_ssl_context``), so a
private certificate authority keeps working.
"""

from __future__ import annotations

import typing

import httpcore
import httpx


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Dial ``address`` whenever the pool asks for ``host``; refuse anything else."""

    def __init__(
        self, *, host: str, address: str, inner: httpcore.AsyncNetworkBackend | None = None
    ) -> None:
        self._host = host.lower()
        self._address = address
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()

    @property
    def address(self) -> str:
        return self._address

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if host.lower() != self._host:
            # The adapter already refuses a URL off its API host; this is the
            # same rule one layer down. The message names no host.
            raise httpcore.ConnectError("refused a connection to a host other than the pinned one")
        return await self._inner.connect_tcp(
            self._address,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        del path, timeout, socket_options
        raise httpcore.ConnectError("unix sockets are not used for code host connections")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """An httpx transport whose connection pool dials one screened address."""

    def __init__(self, *, host: str, address: str) -> None:
        ssl_context = httpx.create_ssl_context()
        super().__init__(verify=ssl_context, trust_env=False)
        self.backend = PinnedNetworkBackend(host=host, address=address)
        # Same pool httpx builds, with the dial replaced. Set after the parent
        # so every other default (HTTP/1.1, limits, no retries) stays httpx's.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            network_backend=self.backend,
        )


def pinned_client(*, host: str, address: str, timeout: float) -> httpx.AsyncClient:
    """A client for one code host that never resolves the name again."""
    return httpx.AsyncClient(
        timeout=timeout,
        transport=PinnedTransport(host=host, address=address),
        trust_env=False,
    )


__all__ = ["PinnedNetworkBackend", "PinnedTransport", "pinned_client"]
