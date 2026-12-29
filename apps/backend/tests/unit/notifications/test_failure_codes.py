# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every failure code of the delivery history, from a real failure against a
local server, through the code that classifies it in production."""

from __future__ import annotations

import http.server
import socket
import socketserver
import ssl
import struct
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from notifications.dispatcher import dispatch
from notifications.outcome import CODES, DeliverySummary, attached_result
from tasks import ticket_webhook

SEEN: set[str] = set()


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    #: What this server does with a connection.
    mode = "200"


class _Http(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        mode = self.server.mode  # type: ignore[attr-defined]
        if mode == "reset":
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.connection.close()
        elif mode == "slow":
            time.sleep(2)
        elif mode == "garbage":
            self.wfile.write(b"not http at all\r\n\r\n")
        else:
            self.send_response(int(mode))
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


class _Smtp(socketserver.StreamRequestHandler):
    def say(self, line: str) -> None:
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self) -> None:
        mode = self.server.mode  # type: ignore[attr-defined]
        if mode == "slow":
            # Longer than the lowest timeout the setting accepts, one second.
            time.sleep(2)
            return
        self.say("220 local")
        while line := self.rfile.readline().decode(errors="replace").strip():
            verb = line.split()[0].upper()
            if verb == "EHLO":
                if mode == "drop":
                    return
                if mode == "auth":
                    self.say("250-local")
                    self.say("250 AUTH PLAIN LOGIN")
                elif mode == "starttls":
                    self.say("250-local")
                    self.say("250 STARTTLS")
                else:
                    self.say("250 local")
            elif verb == "STARTTLS":
                self.say("220 go")
                # A certificate nobody signed, which the client refuses.
                try:
                    self.server.tls.wrap_socket(  # type: ignore[attr-defined]
                        self.connection, server_side=True
                    )
                except OSError:
                    pass
                return
            elif verb == "AUTH":
                self.say("535 5.7.8 no")
            elif verb == "MAIL" and mode.startswith("mail:"):
                self.say(f"{mode[5:]} no")
            elif verb == "RCPT" and mode.startswith("rcpt:"):
                self.say(f"{mode[5:]} no")
            elif verb == "DATA":
                if mode.startswith("data:"):
                    self.say(f"{mode[5:]} no")
                    continue
                self.say("354 go")
                while self.rfile.readline().strip() != b".":
                    pass
                self.say("250 ok")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


def _self_signed(folder: Path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(tz=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = folder / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    return context


@pytest.fixture(scope="module")
def servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[_Server, _Server]]:
    pair = (_Server(("127.0.0.1", 0), _Http), _Server(("127.0.0.1", 0), _Smtp))
    pair[1].tls = _self_signed(tmp_path_factory.mktemp("tls"))  # type: ignore[attr-defined]
    for server in pair:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield pair
    for server in pair:
        server.shutdown()
        server.server_close()


@pytest.fixture
def env(servers: tuple[_Server, _Server], monkeypatch: pytest.MonkeyPatch) -> Any:
    web, mail = servers
    values = {
        "SLACK_WEBHOOK_URL": f"http://127.0.0.1:{web.server_address[1]}/hook",
        "TICKET_WEBHOOK_URL": f"http://127.0.0.1:{web.server_address[1]}/ticket",
        "TICKET_WEBHOOK_TOKEN": "",
        "NOTIFICATION_HTTP_TIMEOUT_SECONDS": "10",
        "SMTP_HOST": "127.0.0.1",
        "SMTP_PORT": str(mail.server_address[1]),
        "SMTP_USE_STARTTLS": "false",
        "SMTP_USER": "",
        "SMTP_PASSWORD": "",
        "SMTP_TIMEOUT_SECONDS": "10",
        "TEAMS_WEBHOOK_URL": "",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return monkeypatch


def _closed_port() -> int:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        return int(taken.getsockname()[1])


async def _send(
    channel: str, *, recipients: list[str] | None = None, kind: str = "scan_completed"
) -> dict[str, Any]:
    summary = DeliverySummary(kind=kind)
    try:
        await dispatch(
            kind=kind,
            context={},
            channels=[channel],
            recipients=recipients,
            summary=summary,
        )
    except Exception as exc:  # noqa: BLE001 - what the history gets either way
        if attached_result(exc) is None and not summary.channels:
            raise
    result: dict[str, Any] = summary.params()["channels"][channel]
    SEEN.update(code for codes in result["codes"].values() for code in codes)
    return result


def _is(result: dict[str, Any], state: str, code: str, status: int | None = None) -> None:
    assert (result["state"], result["codes"]) == (state, {state: [code]}), result
    assert result["statuses"] == ({code: [status]} if status else {})


@pytest.mark.parametrize(
    ("mode", "state", "code", "status"),
    [
        ("reset", "temporary", "connection_lost", None),
        ("slow", "temporary", "timeout", None),
        ("500", "temporary", "http_5xx", 500),
        ("404", "permanent", "http_4xx", 404),
        ("401", "permanent", "auth_rejected", 401),
        ("429", "permanent", "rate_limited", 429),
        ("302", "permanent", "invalid_response", 302),
        ("999", "permanent", "invalid_response", 999),
        ("garbage", "permanent", "invalid_response", None),
    ],
)
async def test_webhook_answers(
    env: Any,
    servers: tuple[_Server, _Server],
    mode: str,
    state: str,
    code: str,
    status: int | None,
) -> None:
    servers[0].mode = mode
    if mode == "slow":
        # Short only here; a busy machine must not time the other cases out.
        # One second is the lowest value the setting accepts.
        env.setenv("NOTIFICATION_HTTP_TIMEOUT_SECONDS", "1")
    _is(await _send("slack"), state, code, status)


async def test_teams_marks_a_redirect_too(env: Any, servers: tuple[_Server, _Server]) -> None:
    servers[0].mode = "307"
    env.setenv("TEAMS_WEBHOOK_URL", f"http://127.0.0.1:{servers[0].server_address[1]}/t")
    _is(await _send("teams"), "permanent", "invalid_response", 307)


@pytest.mark.parametrize(
    ("url", "state", "code"),
    [
        ("http://127.0.0.1:{closed}/x", "temporary", "connect_failed"),
        ("https://127.0.0.1:{web}/x", "temporary", "tls_failed"),
        ("ftp://127.0.0.1/x", "permanent", "invalid_config"),
        ("", "not_configured", "not_configured"),
    ],
)
async def test_webhook_addresses(
    env: Any, servers: tuple[_Server, _Server], url: str, state: str, code: str
) -> None:
    servers[0].mode = "200"
    env.setenv(
        "SLACK_WEBHOOK_URL",
        url.format(closed=_closed_port(), web=servers[0].server_address[1]),
    )
    _is(await _send("slack"), state, code)


@pytest.mark.parametrize(
    ("mode", "settings", "state", "code", "status"),
    [
        ("drop", {}, "temporary", "connection_lost", None),
        ("slow", {}, "temporary", "timeout", None),
        ("auth", {"SMTP_USER": "u", "SMTP_PASSWORD": "p"}, "temporary", "auth_rejected", 535),
        ("starttls", {"SMTP_USE_STARTTLS": "true"}, "temporary", "tls_failed", None),
        ("ok", {"SMTP_USE_STARTTLS": "true"}, "temporary", "invalid_config", None),
        ("mail:550", {}, "permanent", "sender_rejected", 550),
        ("rcpt:550", {}, "permanent", "recipient_rejected", 550),
        ("rcpt:451", {}, "temporary", "recipient_deferred", 451),
        ("data:451", {}, "temporary", "smtp_4xx", 451),
        ("data:554", {}, "permanent", "smtp_5xx", 554),
        ("ok", {"SMTP_HOST": ""}, "not_configured", "not_configured", None),
    ],
)
async def test_mail_server_answers(
    env: Any,
    servers: tuple[_Server, _Server],
    mode: str,
    settings: dict[str, str],
    state: str,
    code: str,
    status: int | None,
) -> None:
    servers[1].mode = mode
    if mode == "slow":
        env.setenv("SMTP_TIMEOUT_SECONDS", "1")
    for key, value in settings.items():
        env.setenv(key, value)
    _is(await _send("email", recipients=["a@example.test"]), state, code, status)


async def test_no_mail_server_listening(env: Any) -> None:
    env.setenv("SMTP_PORT", str(_closed_port()))
    _is(await _send("email", recipients=["a@example.test"]), "temporary", "connect_failed")


async def test_channels_after_an_unexpected_error_are_not_tried(env: Any) -> None:
    env.setenv("SLACK_WEBHOOK_URL", "ftp://127.0.0.1/x")
    summary = DeliverySummary(kind="scan_completed")
    with pytest.raises(Exception) as raised:
        await dispatch(
            kind="scan_completed",
            context={},
            channels=["slack", "teams", "email"],
            recipients=["a@example.test"],
            summary=summary,
        )
    result = attached_result(raised.value)
    assert result is not None
    channels = result["detail_params"]["channels"]
    # Teams has no URL here, so nothing was left to send there.
    assert channels["teams"]["state"] == "not_configured"
    assert (channels["email"]["state"], channels["email"]["codes"]) == (
        "permanent",
        {"permanent": ["not_tried"]},
    )
    SEEN.add("not_tried")


async def test_messages_that_cannot_go(env: Any, servers: tuple[_Server, _Server]) -> None:
    servers[1].mode = "ok"
    _is(await _send("email"), "not_configured", "no_recipients")
    _is(await _send("email", recipients=["a\nb@example.test"]), "permanent", "invalid_message")
    _is(await _send("slack", kind="license_violation"), "not_configured", "no_builder")


@pytest.mark.parametrize(
    ("mode", "token", "state", "code"),
    [
        # A header the client refuses to send: none of the named failures.
        ("200", "a\nb", "permanent", "unexpected"),
        ("reset", "", "temporary", "connection_lost"),
        ("302", "", "permanent", "invalid_response"),
        ("429", "", "permanent", "rate_limited"),
    ],
)
def test_the_ticket_task(
    env: Any, servers: tuple[_Server, _Server], mode: str, token: str, state: str, code: str
) -> None:
    servers[0].mode = mode
    env.setenv("TICKET_WEBHOOK_TOKEN", token)
    try:
        result = ticket_webhook._run(None, "new_critical_cve", {})
    except Exception as exc:  # noqa: BLE001 - the task fails with these
        result = attached_result(exc) or {}
    tally = result["detail_params"]["channels"]["ticket"]
    SEEN.update(code for codes in tally["codes"].values() for code in codes)
    assert (tally["state"], tally["codes"]) == (state, {state: [code]})


def test_every_code_has_been_produced() -> None:
    """Runs last in this file: a code nothing here produces has no test."""
    if len(SEEN) < 2:
        pytest.skip("needs the whole file")
    assert SEEN == set(CODES)
