# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The two events that leave a pending status (stage 4, unit 4-14, G5-5).

``POST /v1/webhooks/gitlab/projects/{id}/pipeline``
    A token host's Pipeline Hook. The project is named in the path, so its
    shared secret is found without reading the body: ``X-Gitlab-Token`` is
    compared (constant time) before a byte of the body is parsed. The
    pending goes on ``object_attributes.sha`` with ``object_attributes.id``
    as the pipeline, never on ``ref`` (4-00 c: in a merge request pipeline
    the hook's ``ref`` is the source branch, and the merged results
    pipeline's SHA is the merge commit, which is where the merge request
    reads statuses).

``POST /v1/webhooks/github-app``
    An app installation's ``pull_request`` event. The app is named by the
    ``X-GitHub-Hook-Installation-Target-ID`` header, so the app's webhook
    secret is found without reading the body; the HMAC
    (``X-Hub-Signature-256``) over the raw bytes is checked before they are
    parsed. The pending goes on ``pull_request.head.sha`` of every project
    the installation serves for that repository (4-07 resolution).

Defences, each on its own (rule 8):

* Credential before parsing, as above. A project or app that does not exist,
  has no secret, or whose secret cannot be decrypted is answered exactly as a
  wrong token or signature (401), after the same comparison against a
  throwaway key, so the answer does not tell which projects or apps exist.
* Replay: every delivery is recorded in ``webhook_deliveries`` under its id
  (GitLab: :func:`gitlab_delivery_id`; app: ``X-GitHub-Delivery``, required);
  a delivery seen before is answered ``duplicate`` and does nothing. An event whose own time
  (``object_attributes.created_at``, ``pull_request.updated_at``) is older
  than :data:`EVENT_MAX_AGE` is recorded and ignored, so a captured body
  sent again under a new id cannot post onto an old commit.
* Rate limit: per source address, before anything else (the route's
  decorator): ``PIPELINE_WEBHOOK_RATE_LIMIT`` for the Pipeline Hook, which
  fires on every status change of every pipeline of a GitLab instance from
  one address, ``WEBHOOK_RATE_LIMIT`` for the app.
* Receipts: a verified delivery stamps ``commit_status_hook_receipts`` for
  its projects, so an admin can see when a host stopped sending.
* Size: ``WEBHOOK_MAX_BODY_BYTES`` before buffering (``_body.read_capped_body``).

Neither the token, the signature nor the body is logged.
"""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import COMMIT_STATUS_PENDING_TASK
from core.crypto import SecretDecryptionError, decrypt_secret
from integrations.vcs.base import SHA_RE
from models import CommitStatusHookReceipt, GitHubAppCredential, GitHubAppInstallation, Project
from services.commit_status_guard import pending_status_name, record_pending
from services.gate_verdict_service import repository_key
from services.webhook_service import (
    GITHUB_APP_DELIVERY_PREFIX,
    WebhookError,
    WebhookHeaderMissing,
    WebhookSignatureInvalid,
    _finish_delivery,
    _readable_webhook_secret,
    _record_delivery,
    compute_payload_hash,
    verify_github_signature,
    verify_gitlab_token,
)

log = structlog.get_logger("services.commit_status_hooks")

#: The oldest event a pending is posted for. A pipeline or a pull request
#: update is announced within seconds; a day leaves room for a host that
#: queued its hooks, not for a body captured and sent again.
EVENT_MAX_AGE = timedelta(hours=24)
#: The ``pull_request`` actions that move the head commit or open the change.
PULL_REQUEST_ACTIONS = frozenset({"opened", "synchronize", "reopened"})
GITLAB_PIPELINE_EVENT = "Pipeline Hook"
#: What the ids of recorded pipeline hooks start with. Like
#: ``GITHUB_APP_DELIVERY_PREFIX``, no scan receiver builds one like it, so the
#: admin delivery history tells the rows apart.
PIPELINE_DELIVERY_PREFIX = "pipeline:"
#: Longest delivery id kept (``webhook_deliveries.delivery_id`` is 128).
_DELIVERY_ID_MAX = 100
#: Longest ``Idempotency-Key`` taken (GitLab sends a UUID); with the project
#: prefix the id stays inside ``webhook_deliveries.delivery_id`` (128).
_RETRY_KEY_MAX = 64

BodyReader = Callable[[], Awaitable[bytes | None]]


class WebhookBodyTooLarge(WebhookError):
    status_code = 413
    title = "Payload Too Large"


class WebhookBadPayload(WebhookError):
    status_code = 400
    title = "Invalid Payload"


@dataclass
class HookResult:
    """``status``: ``queued`` (at least one pending was written),
    ``duplicate`` (delivery seen before) or ``ignored`` (verified, nothing
    to do; ``reason`` says why)."""

    status: str
    reason: str | None = None
    pending_ids: list[uuid.UUID] = field(default_factory=list)


def send_pending_task(pending_id: uuid.UUID) -> None:
    """Ask a worker to post the pending. Best effort: when the broker is
    down the guard beat posts it (the row is ``queued``)."""
    try:
        from tasks.celery_app import celery_app

        celery_app.send_task(COMMIT_STATUS_PENDING_TASK, kwargs={"pending_id": str(pending_id)})
    except Exception as exc:  # noqa: BLE001 - the beat picks the row up
        log.warning("commit_status_hooks.send_failed", error_type=type(exc).__name__)


def _parse_time(value: Any) -> datetime | None:
    """A host timestamp: ISO 8601 (GitHub, newer GitLab) or GitLab's
    ``2026-12-18 10:00:00 UTC``."""
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        return None
    text_value = value.strip()
    if text_value.endswith(" UTC"):
        text_value = text_value[: -len(" UTC")].replace(" ", "T") + "+00:00"
    try:
        parsed = datetime.fromisoformat(text_value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _fresh(value: Any, now: datetime) -> bool:
    moment = _parse_time(value)
    return moment is not None and now - EVENT_MAX_AGE <= moment <= now + timedelta(minutes=5)


def _sha(value: Any) -> str | None:
    if isinstance(value, str) and SHA_RE.match(value):
        return value
    return None


def _parse(body: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise WebhookBadPayload("body did not parse as JSON") from exc
    if not isinstance(payload, dict):
        raise WebhookBadPayload("payload must be a JSON object")
    return payload


async def _read(read_body: BodyReader) -> bytes:
    body = await read_body()
    if body is None:
        raise WebhookBodyTooLarge("body exceeds WEBHOOK_MAX_BODY_BYTES")
    if not body:
        raise WebhookBadPayload("body must be a non-empty JSON document")
    return body


def _delivery_id(value: str | None, prefix: str) -> str:
    if not value or len(value) > _DELIVERY_ID_MAX or not value.isprintable():
        raise WebhookHeaderMissing("a delivery id header is required")
    return f"{prefix}{value}"


async def record_receipt(
    session: AsyncSession, project_ids: Sequence[uuid.UUID], source: str
) -> None:
    """Stamp when a verified delivery last reached the portal for each
    project (``commit_status_hook_receipts``), committed. Bookkeeping: a
    Core upsert, outside the audit log."""
    if not project_ids:
        return
    statement = pg_insert(CommitStatusHookReceipt).values(
        [{"project_id": project_id, "source": source} for project_id in project_ids]
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=["project_id", "source"], set_={"received_at": func.now()}
        )
    )
    await session.commit()


def gitlab_delivery_id(
    project_id: uuid.UUID,
    payload: dict[str, Any],
    idempotency_key: str | None,
    event_uuid: str | None,
) -> str | None:
    """The id one Pipeline Hook delivery is recorded under.

    GitLab keeps one id across the retries and the manual resends of a
    delivery: ``webhook-id`` (19.0+), equal to ``Idempotency-Key`` (17.4+).
    ``X-Gitlab-Webhook-UUID`` is a fresh random value on every request
    (``SecureRandom.uuid`` in GitLab's ``WebHookService``), so it does not
    catch a resend, and is not used. Without the key, the delivery is named
    by the pipeline and the status it announces, with ``X-Gitlab-Event-UUID``
    (shared by the hooks of one request chain, so not unique on its own)
    when sent: a resend of the same status change is then a duplicate, and
    each later status change of the pipeline is new. None when the payload
    names no pipeline."""
    if idempotency_key:
        # Scoped by project like the fallback: one project's token cannot
        # take a key another project's delivery will use.
        if len(idempotency_key) > _RETRY_KEY_MAX:
            raise WebhookHeaderMissing("the Idempotency-Key header is too long")
        return _delivery_id(
            idempotency_key, f"{PIPELINE_DELIVERY_PREFIX}key:{project_id.hex}:"
        )
    attributes = payload.get("object_attributes")
    if not isinstance(attributes, dict):
        return None
    pipeline_id = attributes.get("id")
    raw_status = attributes.get("status")
    if not isinstance(pipeline_id, int) or isinstance(pipeline_id, bool) or pipeline_id <= 0:
        return None
    pipeline_status = raw_status if isinstance(raw_status, str) else ""
    pipeline_status = "".join(c for c in pipeline_status[:24] if c.isalnum() or c == "_")
    event = ""
    if event_uuid and len(event_uuid) <= 40 and event_uuid.isprintable():
        event = f":{event_uuid}"
    return f"{PIPELINE_DELIVERY_PREFIX}{project_id.hex}:{pipeline_id}:{pipeline_status}{event}"


# ---------------------------------------------------------------------------
# GitLab Pipeline Hook
# ---------------------------------------------------------------------------


async def _gitlab_project(session: AsyncSession, project_ref: str) -> Project | None:
    try:
        project_id = uuid.UUID(project_ref)
    except (ValueError, AttributeError):
        return None
    project: Project | None = await session.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.webhook_provider == "gitlab",
            Project.webhook_secret_encrypted.isnot(None),
            Project.archived_at.is_(None),
        )
    )
    return project


def _payload_repository(payload: dict[str, Any]) -> str | None:
    project = payload.get("project")
    if not isinstance(project, dict):
        return None
    for key in ("git_http_url", "web_url", "git_ssh_url"):
        value = project.get(key)
        if isinstance(value, str) and value:
            return repository_key(value)
    return None


async def receive_gitlab_pipeline(
    session: AsyncSession,
    *,
    project_ref: str,
    token: str | None,
    event: str | None,
    read_body: BodyReader,
    idempotency_key: str | None = None,
    event_uuid: str | None = None,
    now: datetime | None = None,
) -> HookResult:
    """Verify, record and turn one Pipeline Hook into a pending row (see
    the module text). Raises a :class:`WebhookError` for the answer.

    ``idempotency_key``: ``webhook-id`` or ``Idempotency-Key``, the one id
    GitLab keeps across retries and resends. ``event_uuid``:
    ``X-Gitlab-Event-UUID``. See :func:`gitlab_delivery_id`."""
    project = await _gitlab_project(session, project_ref)
    secret = None if project is None else _readable_webhook_secret(project, delivery_id=None)
    if project is None or secret is None:
        verify_gitlab_token(token or "", secrets.token_urlsafe(32))
        log.warning("commit_status_hooks.unknown_project", provider="gitlab")
        raise WebhookSignatureInvalid("X-Gitlab-Token mismatch")
    if not token or not verify_gitlab_token(token, secret):
        log.warning("commit_status_hooks.token_invalid", project_id=str(project.id))
        raise WebhookSignatureInvalid("X-Gitlab-Token mismatch")
    project_id = project.id

    body = await _read(read_body)
    payload = _parse(body)
    # Stamped before the duplicate check on purpose: the receipt says that
    # verified deliveries arrive (a resend or retry counts), not that a
    # new event was processed.
    await record_receipt(session, [project_id], "gitlab_pipeline_hook")
    delivery_id = gitlab_delivery_id(project_id, payload, idempotency_key, event_uuid)
    if delivery_id is None:
        log.info("commit_status_hooks.ignored", project_id=str(project_id), reason="malformed")
        return HookResult("ignored", "malformed")
    delivery, is_new = await _record_delivery(
        session,
        provider="gitlab",
        delivery_id=delivery_id,
        event_type=(event or "")[:64] or "unknown",
        payload_hash=compute_payload_hash(body),
        project_id=project_id,
    )
    if not is_new:
        return HookResult("duplicate")

    async def ignore(reason: str) -> HookResult:
        await _finish_delivery(session, delivery, "ignored")
        log.info("commit_status_hooks.ignored", project_id=str(project_id), reason=reason)
        return HookResult("ignored", reason)

    if event != GITLAB_PIPELINE_EVENT or payload.get("object_kind") != "pipeline":
        return await ignore("not_a_pipeline")
    attributes = payload.get("object_attributes")
    if not isinstance(attributes, dict):
        return await ignore("malformed")
    pipeline_id = attributes.get("id")
    sha = _sha(attributes.get("sha"))
    if (
        not isinstance(pipeline_id, int)
        or isinstance(pipeline_id, bool)
        or not 0 < pipeline_id < 2**63
        or sha is None
    ):
        return await ignore("malformed")
    if not _fresh(attributes.get("created_at"), now or datetime.now(tz=UTC)):
        return await ignore("stale")
    # Recording the delivery committed, which expired the instance.
    project = await session.get(Project, project_id, populate_existing=True)
    if project is None:  # pragma: no cover - deleted while the hook ran
        return await ignore("no_project")
    expected = repository_key(project.git_url)
    if expected is None or _payload_repository(payload) != expected:
        return await ignore("other_repository")
    eligibility = await pending_status_name(session, project, host_kind="gitlab")
    if eligibility.status_name is None:
        return await ignore(eligibility.reason or "not_eligible")
    pending_id = await record_pending(
        session,
        project_id=project_id,
        commit_sha=sha,
        status_name=eligibility.status_name,
        pipeline_id=pipeline_id,
        source="gitlab_pipeline_hook",
    )
    await session.commit()
    if pending_id is None:
        return await ignore("pending_exists")
    await _finish_delivery(session, delivery, "enqueued")
    send_pending_task(pending_id)
    log.info("commit_status_hooks.pending_queued", project_id=str(project_id), source="gitlab")
    return HookResult("queued", pending_ids=[pending_id])


# ---------------------------------------------------------------------------
# GitHub App pull_request
# ---------------------------------------------------------------------------


async def _app_secrets(session: AsyncSession, app_id: str | None) -> list[tuple[uuid.UUID, str]]:
    """Live credentials of the app with a readable webhook secret."""
    if not app_id or len(app_id) > 64 or not app_id.isdigit():
        return []
    rows = (
        await session.execute(
            select(GitHubAppCredential.id, GitHubAppCredential.webhook_secret_encrypted).where(
                GitHubAppCredential.app_id == app_id,
                GitHubAppCredential.revoked_at.is_(None),
                GitHubAppCredential.webhook_secret_encrypted.isnot(None),
            )
        )
    ).all()
    found = []
    for credential_id, ciphertext in rows:
        try:
            found.append((credential_id, decrypt_secret(ciphertext)))
        except SecretDecryptionError:
            log.error(
                "commit_status_hooks.secret_undecryptable",
                credential_id=str(credential_id),
            )
    return found


async def receive_github_app(
    session: AsyncSession,
    *,
    signature: str | None,
    target_type: str | None,
    target_id: str | None,
    event: str | None,
    delivery_header: str | None,
    read_body: BodyReader,
    now: datetime | None = None,
) -> HookResult:
    """Verify, record and turn one app ``pull_request`` event into pending
    rows (see the module text). Raises a :class:`WebhookError`."""
    body = await _read(read_body)
    candidates = await _app_secrets(session, target_id) if target_type == "integration" else []
    verified = [
        credential_id
        for credential_id, secret in candidates
        if signature and verify_github_signature(body, signature, secret)
    ]
    if not verified:
        if not candidates:
            # The same HMAC work as a real comparison, against a key that
            # cannot match: an unknown app answers like a wrong signature.
            verify_github_signature(body, signature or "sha256=", secrets.token_urlsafe(32))
        log.warning("commit_status_hooks.signature_invalid", provider="github_app")
        raise WebhookSignatureInvalid("HMAC verification failed")

    delivery_id = _delivery_id(delivery_header, GITHUB_APP_DELIVERY_PREFIX)
    payload = _parse(body)
    delivery, is_new = await _record_delivery(
        session,
        provider="github",
        delivery_id=delivery_id,
        event_type=(event or "")[:64] or "unknown",
        payload_hash=compute_payload_hash(body),
        project_id=None,
    )
    if not is_new:
        return HookResult("duplicate")

    async def ignore(reason: str) -> HookResult:
        await _finish_delivery(session, delivery, "ignored")
        log.info("commit_status_hooks.ignored", provider="github_app", reason=reason)
        return HookResult("ignored", reason)

    if event != "pull_request" or payload.get("action") not in PULL_REQUEST_ACTIONS:
        return await ignore("not_a_pull_request_update")
    pull = payload.get("pull_request")
    installation = payload.get("installation")
    repository = payload.get("repository")
    head = pull.get("head") if isinstance(pull, dict) else None
    sha = _sha(head.get("sha")) if isinstance(head, dict) else None
    installation_id = installation.get("id") if isinstance(installation, dict) else None
    repo = repository.get("full_name") if isinstance(repository, dict) else None
    if (
        sha is None
        or not isinstance(installation_id, int)
        or isinstance(installation_id, bool)
        or not isinstance(repo, str)
        or not repo
        or len(repo) > 512
    ):
        return await ignore("malformed")
    if not _fresh(
        pull.get("updated_at") if isinstance(pull, dict) else None, now or datetime.now(tz=UTC)
    ):
        return await ignore("stale")

    project_ids = list(
        dict.fromkeys(
            (
                await session.scalars(
                    select(GitHubAppInstallation.project_id).where(
                        GitHubAppInstallation.credential_id.in_(verified),
                        GitHubAppInstallation.installation_id == str(installation_id),
                        GitHubAppInstallation.project_id.isnot(None),
                    )
                )
            ).all()
        )
    )
    await record_receipt(
        session, [pid for pid in project_ids if pid is not None], "github_pull_request"
    )
    written: list[uuid.UUID] = []
    for project_id in project_ids:
        project = await session.get(Project, project_id)
        if project is None:
            continue
        eligibility = await pending_status_name(
            session,
            project,
            host_kind="github",
            app_credential_ids=verified,
            repo_full_name=repo,
        )
        if eligibility.status_name is None:
            continue
        pending_id = await record_pending(
            session,
            project_id=project.id,
            commit_sha=sha,
            status_name=eligibility.status_name,
            pipeline_id=None,
            source="github_pull_request",
        )
        if pending_id is not None:
            written.append(pending_id)
    await session.commit()
    if not written:
        return await ignore("no_project")
    await _finish_delivery(session, delivery, "enqueued")
    for pending_id in written:
        send_pending_task(pending_id)
    log.info("commit_status_hooks.pending_queued", provider="github_app", count=len(written))
    return HookResult("queued", pending_ids=written)


__all__ = [
    "EVENT_MAX_AGE",
    "gitlab_delivery_id",
    "record_receipt",
    "GITLAB_PIPELINE_EVENT",
    "PIPELINE_DELIVERY_PREFIX",
    "PULL_REQUEST_ACTIONS",
    "HookResult",
    "WebhookBadPayload",
    "WebhookBodyTooLarge",
    "receive_github_app",
    "receive_gitlab_pipeline",
    "send_pending_task",
]
