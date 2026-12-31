# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Ask the registered match service about one made-up file.

The request has the form the engine's client uses, and the key goes to the
registered address only. It is sent from this process, not from the engine's
container: the two can be in different networks and behind different proxies, so
the answer is a hint, and nothing is refused because of it. The audit log keeps
who asked and what came of it.

On Kubernetes the key is in a Secret nobody here can read, so there is no test.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import get_audit_context
from core.crypto import SecretDecryptionError, SecretEncryptionError, decrypt_secret
from core.security import CurrentUser
from core.url_guard import (
    CodeHostValidationError,
    screen_code_host,
    screen_code_host_name,
)
from integrations.bomlens.source_match import (
    SCAN_PATH,
    MatchAddressRefused,
    match_origin,
    match_proxy,
)
from integrations.vcs.pinning import pinned_client, proxied_client
from models.auth import AuditLog
from models.source_match_registration import SourceMatchRegistration
from schemas.source_match_settings import ProbeOutcome
from services.source_match_access import SourceMatchConflict
from services.source_match_registration import get_registration, refuse_in_demo

log = structlog.get_logger("source_match.probe")

PROBE_SECONDS: Final = 15.0
#: More than any service says about one unknown file.
MAX_ANSWER_BYTES: Final = 256 * 1024
#: A file that exists nowhere: its hash, its size and its name, no contents.
FILE_NAME: Final = "bomlens-connection-test.txt"
FINGERPRINT: Final = f"file=00000000000000000000000000000000,1,{FILE_NAME}\n"


@dataclass(frozen=True)
class ProbeResult:
    outcome: ProbeOutcome
    http_status: int | None = None


async def _client(origin: str) -> httpx.AsyncClient:
    host = urlsplit(origin).hostname or ""
    proxy = match_proxy(origin)
    if proxy is not None:
        screen_code_host_name(host, what="match service")
        return proxied_client(proxy=proxy, timeout=PROBE_SECONDS)
    address = await asyncio.to_thread(screen_code_host, host, what="match service")
    return pinned_client(host=host, address=address, timeout=PROBE_SECONDS)


def _judge(status: int, body: bytes | None) -> ProbeOutcome:
    if 300 <= status < 400:
        return "redirected"
    if status in (401, 403):
        return "key_refused"
    if status != 200 or body is None:
        return "unexpected_answer"
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        return "unexpected_answer"
    # The answer names each file it was asked about.
    return "ok" if isinstance(answer, dict) and FILE_NAME in answer else "unexpected_answer"


async def _ask(url: str, key: str | None) -> ProbeResult:
    origin = match_origin(url)
    # Not compressed: a small answer could unpack to one of any size.
    headers = {"Accept-Encoding": "identity"}
    if key is not None:
        headers |= {"X-Session": key, "x-api-key": key}
    async with (
        await _client(origin) as client,
        client.stream(
            "POST",
            origin + SCAN_PATH,
            headers=headers,
            data={"format": "plain"},
            files={"file": ("test.wfp", FINGERPRINT.encode())},
        ) as answer,
    ):
        unread = ProbeResult(_judge(answer.status_code, None), answer.status_code)
        if answer.headers.get("Content-Encoding", "identity").strip().lower() != "identity":
            return unread
        body = bytearray()
        async for chunk in answer.aiter_raw():
            body += chunk
            if len(body) > MAX_ANSWER_BYTES:
                return unread
        return ProbeResult(_judge(answer.status_code, bytes(body)), answer.status_code)


def _is_certificate_error(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ssl.SSLError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


async def ask_service(url: str, key: str | None) -> ProbeResult:
    """What came of asking. Raises nothing for a service that does not work."""
    try:
        return await asyncio.wait_for(_ask(url, key), PROBE_SECONDS)
    except MatchAddressRefused:
        return ProbeResult("address_refused")
    except CodeHostValidationError as exc:
        # One raised for a name that nobody knows carries what the lookup said.
        unknown = isinstance(exc.__cause__, OSError)
        return ProbeResult("name_not_found" if unknown else "address_refused")
    except (TimeoutError, httpx.TimeoutException):
        return ProbeResult("timed_out")
    except httpx.HTTPError as exc:
        return ProbeResult("certificate_error" if _is_certificate_error(exc) else "unreachable")


async def try_registration(session: AsyncSession, actor: CurrentUser) -> ProbeResult:
    row = await get_registration(session, actor)
    refuse_in_demo()
    if row is None:
        raise SourceMatchConflict("not_registered", "no match service is registered")
    if row.secret_name is not None:
        raise SourceMatchConflict(
            "kubernetes_secret", "the key is in a Secret that BomLens Portal cannot read"
        )
    try:
        key = None if row.api_key_encrypted is None else decrypt_secret(row.api_key_encrypted)
    except (SecretDecryptionError, SecretEncryptionError):
        raise SourceMatchConflict(
            "key_unreadable", "the stored key cannot be read; enter it again"
        ) from None
    url, generation, row_id = row.url, row.generation, row.id
    # No connection is held while the service takes its time.
    await session.rollback()
    result = await ask_service(url, key)
    log.info(
        "source_match_connection_tested",
        generation=generation,
        outcome=result.outcome,
        http_status=result.http_status,
    )
    context = get_audit_context()
    session.add(
        AuditLog(
            actor_user_id=actor.id,
            action="source_match.connection_tested",
            target_table=SourceMatchRegistration.__tablename__,
            target_id=str(row_id),
            request_id=context.get("request_id"),
            ip=context.get("ip"),
            user_agent=context.get("user_agent"),
            diff={"generation": generation, "outcome": result.outcome},
        )
    )
    await session.commit()
    return result


__all__ = ["ProbeResult", "ask_service", "try_registration"]
